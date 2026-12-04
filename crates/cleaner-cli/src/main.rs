//! Cross-platform companion CLI (`agent-sweep`) for AgentSweep.

mod output;

use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use cleaner_core::{
    AppConfig, CallbackSink, Category, CleanStrategy, DeleteMode, DiscoveryContext, MountGuard,
    NoopSink, PathProvider, PlanManifest, RealPathProvider, RiskTier, ScanCoordinator, ScanEvent,
    ScanOptions, ScanProgressSink, ScanReport, SystemClock,
};
use cleaner_rules::RuleRegistry;
use cleaner_safety::{AuditJournal, DefaultSafetyEvaluator, PlanBuilder, PlanExecutor, run_doctor};
use tracing_subscriber::EnvFilter;

use crate::output::{CleanDryRunJson, WhitelistJson, WhitelistMutationJson};

#[derive(Debug, Parser)]
#[command(
    name = "agent-sweep",
    version,
    about = "Cross-platform AI agent, build artifact, and developer cache disk cleaner"
)]
struct Cli {
    /// Override path to the AgentSweep TOML configuration file.
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Override path to the append-only JSONL audit journal file.
    #[arg(long, global = true, value_name = "PATH")]
    journal: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Read-only scan across AI agent data, project builds, tool caches, and models/Docker.
    Scan(ScanArgs),
    /// Preview (dry-run by default) or execute a tamper-evident cleanup plan.
    Clean(CleanArgs),
    /// Manage protected whitelist paths and glob patterns.
    Whitelist(WhitelistArgs),
    /// Display recent cleanup and undo audit journal entries.
    History(HistoryArgs),
    /// Attempt to restore trashed items from a previous cleanup run.
    Undo(UndoArgs),
    /// Inspect OS permissions, external CLI tools, disk volumes, and platform advisories.
    Doctor(DoctorArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliCategory {
    #[value(name = "agent-data")]
    AgentData,
    #[value(name = "project-builds")]
    ProjectBuilds,
    #[value(name = "tool-caches")]
    ToolCaches,
    #[value(name = "models-docker")]
    ModelsDocker,
}

impl From<CliCategory> for Category {
    fn from(value: CliCategory) -> Self {
        match value {
            CliCategory::AgentData => Category::AgentData,
            CliCategory::ProjectBuilds => Category::ProjectBuilds,
            CliCategory::ToolCaches => Category::ToolCaches,
            CliCategory::ModelsDocker => Category::ModelsDocker,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliDeleteMode {
    Trash,
    Permanent,
}

impl From<CliDeleteMode> for DeleteMode {
    fn from(value: CliDeleteMode) -> Self {
        match value {
            CliDeleteMode::Trash => DeleteMode::Trash,
            CliDeleteMode::Permanent => DeleteMode::Permanent,
        }
    }
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Filter scan to one or more categories (repeatable).
    #[arg(long = "category", value_enum, value_delimiter = ',')]
    categories: Vec<CliCategory>,

    /// Override workspace scan root directory (repeatable).
    #[arg(long = "root", value_name = "PATH")]
    roots: Vec<PathBuf>,

    /// Override active project protection window in days.
    #[arg(long = "active-days", value_name = "DAYS")]
    active_days: Option<u32>,

    /// Emit machine-readable JSON (`ScanReport`) to stdout.
    #[arg(long)]
    json: bool,

    /// Write a tamper-evident `PlanManifest` JSON file for matching selectable items.
    #[arg(long, value_name = "FILE")]
    plan: Option<PathBuf>,

    /// Also include selectable Tier 2 caution/history items when writing `--plan`.
    #[arg(long = "include-caution")]
    include_caution: bool,

    /// Deletion mode pinned into the generated `--plan` manifest.
    #[arg(long, value_enum, default_value_t = CliDeleteMode::Trash)]
    mode: CliDeleteMode,
}

#[derive(Debug, Args)]
struct CleanArgs {
    /// Path to a `PlanManifest` JSON file produced by `agent-sweep scan --plan`.
    #[arg(long, value_name = "FILE")]
    plan: PathBuf,

    /// Preview planned cleanup actions without modifying any files (default unless `--yes`).
    #[arg(long = "dry-run")]
    dry_run: bool,

    /// Execute the plan (moves eligible items to Trash, or permanent delete with explicit flags).
    #[arg(long)]
    yes: bool,

    /// Acknowledge permanent deletion mode (valid ONLY if plan mode is `permanent` AND paired with `--i-understand-permanent`).
    #[arg(long)]
    permanent: bool,

    /// Secondary explicit confirmation required alongside `--permanent` for irreversible removal.
    #[arg(long = "i-understand-permanent")]
    i_understand_permanent: bool,

    /// Emit machine-readable JSON to stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct WhitelistArgs {
    #[command(subcommand)]
    action: WhitelistCommand,
}

#[derive(Debug, Subcommand)]
enum WhitelistCommand {
    /// List all whitelisted paths and glob patterns.
    List {
        /// Emit machine-readable JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Add a protected path (or glob pattern with `--glob`) to the whitelist.
    Add {
        /// Filesystem path or glob pattern to protect.
        path: String,
        /// Treat the argument as a glob pattern rather than a literal filesystem path.
        #[arg(long)]
        glob: bool,
        /// Emit machine-readable JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Remove a path (or glob pattern with `--glob`) from the whitelist.
    Remove {
        /// Filesystem path or glob pattern to remove.
        path: String,
        /// Treat the argument as a glob pattern rather than a literal filesystem path.
        #[arg(long)]
        glob: bool,
        /// Emit machine-readable JSON to stdout.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct HistoryArgs {
    /// Maximum number of recent audit entries to display.
    #[arg(long, default_value_t = 50)]
    limit: usize,

    /// Emit machine-readable JSON (`Vec<AuditEntry>`) to stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct UndoArgs {
    /// Run ID from a previous cleanup execution or `agent-sweep history`.
    run_id: String,

    /// Emit machine-readable JSON (`UndoReport`) to stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Emit machine-readable JSON (`DoctorReport`) to stdout.
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    init_tracing();
    let cli = Cli::parse();

    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_target(false)
        .try_init();
}

fn run(cli: Cli) -> Result<ExitCode> {
    let config_override = cli.config.as_deref();
    let journal_override = cli.journal.as_deref();

    match cli.command {
        Commands::Scan(args) => cmd_scan(args, config_override),
        Commands::Clean(args) => cmd_clean(args, config_override, journal_override),
        Commands::Whitelist(args) => cmd_whitelist(args, config_override),
        Commands::History(args) => cmd_history(args, journal_override),
        Commands::Undo(args) => cmd_undo(args, journal_override),
        Commands::Doctor(args) => cmd_doctor(args, config_override),
    }
}

fn load_config(config_override: Option<&Path>) -> Result<AppConfig> {
    match config_override {
        Some(path) => AppConfig::load_from_path(path)
            .with_context(|| format!("failed to load config from '{}'", path.display())),
        None => AppConfig::load().context("failed to load default AgentSweep config"),
    }
}

fn save_config(config: &AppConfig, config_override: Option<&Path>) -> Result<PathBuf> {
    match config_override {
        Some(path) => {
            config
                .save_to_path(path)
                .with_context(|| format!("failed to save config to '{}'", path.display()))?;
            Ok(path.to_path_buf())
        }
        None => config
            .save()
            .context("failed to save default AgentSweep config"),
    }
}

fn open_journal(journal_override: Option<&Path>) -> Result<AuditJournal> {
    match journal_override {
        Some(path) => Ok(AuditJournal::from_path(path)),
        None => AuditJournal::open_default().context("failed to open default audit journal"),
    }
}

fn cmd_scan(args: ScanArgs, config_override: Option<&Path>) -> Result<ExitCode> {
    let base_config = load_config(config_override)?;
    let paths = RealPathProvider;

    let mut effective_config = base_config;
    if let Some(days) = args.active_days {
        effective_config.active_days_threshold = days;
    }
    if !args.roots.is_empty() {
        effective_config.scan_roots = args.roots.clone();
        effective_config.sanitize_scan_roots(paths.home_dir().as_deref());
    }

    let options = ScanOptions {
        categories: if args.categories.is_empty() {
            None
        } else {
            Some(
                args.categories
                    .iter()
                    .copied()
                    .map(Category::from)
                    .collect(),
            )
        },
        roots: if args.roots.is_empty() {
            None
        } else {
            Some(args.roots.clone())
        },
        active_days: args.active_days,
    };

    let mount_guard = MountGuard::from_system();
    let cancel = Arc::new(AtomicBool::new(false));
    let registry = RuleRegistry::default_registry();
    let evaluator = DefaultSafetyEvaluator::new(effective_config.clone());

    let ctx = DiscoveryContext {
        paths: &paths,
        config: &effective_config,
        options: &options,
        mount_guard: &mount_guard,
        cancel: &cancel,
    };

    let sink = build_progress_sink(args.json);
    let candidates = registry.discover_all(&ctx);
    let report = ScanCoordinator::run(
        candidates,
        &options,
        &effective_config,
        &paths,
        &evaluator,
        sink.as_ref(),
        &cancel,
        &SystemClock,
        &mount_guard,
    )
    .context("scan failed")?;

    let mut written_plan: Option<(PathBuf, PlanManifest)> = None;
    if let Some(ref plan_path) = args.plan {
        let selected_ids = select_plan_item_ids(&report, args.include_caution);
        let delete_mode = DeleteMode::from(args.mode);
        let manifest = PlanBuilder::build_plan(
            &report,
            &selected_ids,
            delete_mode,
            &effective_config,
            &evaluator,
        )
        .context("failed to build cleanup plan manifest")?;
        write_plan_manifest(plan_path, &manifest)?;
        written_plan = Some((plan_path.clone(), manifest));
    }

    if args.json {
        println!("{}", output::render_json(&report)?);
    } else {
        print!("{}", output::render_scan_report(&report));
        if let Some((plan_path, manifest)) = written_plan {
            println!();
            println!(
                "Plan written to {} ({} item(s), {} reclaimable, mode: {}).",
                dunce::simplified(&plan_path).display(),
                manifest.items.len(),
                output::format_bytes(manifest.total_reclaimable_bytes),
                output::delete_mode_label(manifest.mode)
            );
            println!(
                "Preview with: agent-sweep clean --plan {} --dry-run",
                dunce::simplified(&plan_path).display()
            );
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn select_plan_item_ids(report: &ScanReport, include_caution: bool) -> Vec<String> {
    report
        .items
        .iter()
        .filter(|item| {
            if item.safety.is_blocked() {
                return false;
            }
            if matches!(
                item.strategy,
                CleanStrategy::VacuumOffline { .. } | CleanStrategy::AdvisoryOnly { .. }
            ) {
                return false;
            }
            if include_caution {
                item.selected_by_default
                    || matches!(
                        item.risk_tier,
                        RiskTier::SafeRebuildable | RiskTier::CautionHistory
                    )
            } else {
                item.selected_by_default
                    && item.risk_tier == RiskTier::SafeRebuildable
                    && item.safety.is_allowed()
            }
        })
        .map(|item| item.id.clone())
        .collect()
}

fn write_plan_manifest(path: &Path, manifest: &PlanManifest) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create parent directory for plan '{}'",
                path.display()
            )
        })?;
    }
    let json = output::render_json(manifest).context("failed to serialize PlanManifest")?;
    fs::write(path, format!("{json}\n"))
        .with_context(|| format!("failed to write plan manifest to '{}'", path.display()))?;
    Ok(())
}

fn cmd_clean(
    args: CleanArgs,
    config_override: Option<&Path>,
    journal_override: Option<&Path>,
) -> Result<ExitCode> {
    let raw = fs::read_to_string(&args.plan)
        .with_context(|| format!("failed to read plan file '{}'", args.plan.display()))?;
    let plan: PlanManifest = serde_json::from_str(&raw).with_context(|| {
        format!(
            "failed to parse PlanManifest JSON '{}'",
            args.plan.display()
        )
    })?;

    if !plan
        .verify_sha256()
        .context("failed to verify PlanManifest SHA-256 digest")?
    {
        bail!(
            "Plan SHA-256 verification failed for '{}'; refusing to inspect or execute a tampered or unsigned plan.",
            args.plan.display()
        );
    }

    let requires_permanent = plan_requires_permanent(&plan);
    let is_dry_run = args.dry_run || !args.yes;

    validate_permanent_flags(
        plan.mode,
        requires_permanent,
        is_dry_run,
        args.permanent,
        args.i_understand_permanent,
    )?;

    if is_dry_run {
        if args.json {
            let payload = CleanDryRunJson {
                dry_run: true,
                plan: &plan,
            };
            println!("{}", output::render_json(&payload)?);
        } else {
            print!("{}", output::render_dry_run_preview(&plan));
        }
        return Ok(ExitCode::SUCCESS);
    }

    let confirm_permanent = args.permanent && args.i_understand_permanent;
    let config = load_config(config_override)?;
    let evaluator = Arc::new(DefaultSafetyEvaluator::new(config));
    let journal = open_journal(journal_override)?;
    let executor = PlanExecutor::with_default_evaluator(evaluator, journal);

    let report = executor
        .execute_plan(&plan, confirm_permanent)
        .context("plan execution failed")?;

    if args.json {
        println!("{}", output::render_json(&report)?);
    } else {
        print!("{}", output::render_execution_report(&report));
    }

    if report.failed_count > 0 {
        Ok(ExitCode::from(2))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn plan_requires_permanent(plan: &PlanManifest) -> bool {
    plan.mode == DeleteMode::Permanent
        || plan.items.iter().any(|item| {
            !item.safety.is_blocked()
                && !matches!(
                    item.strategy,
                    CleanStrategy::VacuumOffline { .. } | CleanStrategy::AdvisoryOnly { .. }
                )
                && (item.mode == DeleteMode::Permanent
                    || matches!(item.strategy, CleanStrategy::PermanentOptIn))
        })
}

fn validate_permanent_flags(
    plan_mode: DeleteMode,
    requires_permanent: bool,
    is_dry_run: bool,
    permanent_flag: bool,
    understand_flag: bool,
) -> Result<()> {
    if permanent_flag && plan_mode != DeleteMode::Permanent && !requires_permanent {
        bail!(
            "--permanent is only valid when the plan mode is 'permanent' (this plan uses '{}' mode). Re-run `agent-sweep scan --mode permanent --plan ...` to create a permanent plan.",
            output::delete_mode_label(plan_mode)
        );
    }

    if permanent_flag && !understand_flag {
        bail!(
            "Permanent deletion requires BOTH `--permanent` AND `--i-understand-permanent` to confirm irreversible removal."
        );
    }

    if understand_flag && !permanent_flag {
        bail!(
            "`--i-understand-permanent` must be paired with `--permanent` on a permanent deletion plan."
        );
    }

    if !is_dry_run && requires_permanent && !(permanent_flag && understand_flag) {
        bail!(
            "Refusing to execute permanent deletion plan without BOTH `--permanent` and `--i-understand-permanent`."
        );
    }

    Ok(())
}

fn cmd_whitelist(args: WhitelistArgs, config_override: Option<&Path>) -> Result<ExitCode> {
    let mut config = load_config(config_override)?;

    match args.action {
        WhitelistCommand::List { json } => {
            if json {
                let payload = WhitelistJson {
                    paths: config.whitelist_paths.clone(),
                    globs: config.whitelist_globs.clone(),
                };
                println!("{}", output::render_json(&payload)?);
            } else {
                print!(
                    "{}",
                    output::render_whitelist(&config.whitelist_paths, &config.whitelist_globs)
                );
            }
        }
        WhitelistCommand::Add { path, glob, json } => {
            let (kind, value, changed) = if glob {
                let trimmed = path.trim();
                if trimmed.is_empty() {
                    bail!("whitelist glob pattern cannot be empty");
                }
                globset::Glob::new(trimmed)
                    .with_context(|| format!("invalid whitelist glob pattern '{trimmed}'"))?;
                let inserted = if config.whitelist_globs.iter().any(|g| g == trimmed) {
                    false
                } else {
                    config.whitelist_globs.push(trimmed.to_string());
                    true
                };
                ("glob", trimmed.to_string(), inserted)
            } else {
                let trimmed = path.trim();
                if trimmed.is_empty() {
                    bail!("whitelist path cannot be empty");
                }
                let raw = PathBuf::from(trimmed);
                let normalized = dunce::canonicalize(&raw).unwrap_or_else(|_| raw.clone());
                let inserted = config.add_whitelist_path(raw);
                (
                    "path",
                    dunce::simplified(&normalized)
                        .to_string_lossy()
                        .into_owned(),
                    inserted,
                )
            };

            if changed {
                save_config(&config, config_override)?;
            }

            if json {
                let payload = WhitelistMutationJson {
                    action: "add",
                    kind,
                    value,
                    changed,
                };
                println!("{}", output::render_json(&payload)?);
            } else if changed {
                println!("Added {kind} to whitelist: {value}");
            } else {
                println!("Already whitelisted ({kind}): {value}");
            }
        }
        WhitelistCommand::Remove { path, glob, json } => {
            let (kind, value, removed) = if glob {
                let trimmed = path.trim();
                let before = config.whitelist_globs.len();
                config.whitelist_globs.retain(|g| g != trimmed);
                let changed = config.whitelist_globs.len() != before;
                ("glob", trimmed.to_string(), changed)
            } else {
                let trimmed = path.trim();
                let target_raw = PathBuf::from(trimmed);
                let target_canon = dunce::canonicalize(&target_raw).ok();
                let target_simple = dunce::simplified(&target_raw).to_path_buf();

                let before = config.whitelist_paths.len();
                config.whitelist_paths.retain(|existing| {
                    if existing == &target_raw || dunce::simplified(existing) == target_simple {
                        return false;
                    }
                    if let Some(ref tc) = target_canon {
                        if existing == tc {
                            return false;
                        }
                        if let Ok(ec) = dunce::canonicalize(existing)
                            && &ec == tc
                        {
                            return false;
                        }
                    }
                    true
                });
                let changed = config.whitelist_paths.len() != before;
                let display_val = target_canon
                    .as_deref()
                    .map(|p| dunce::simplified(p).to_string_lossy().into_owned())
                    .unwrap_or_else(|| target_simple.to_string_lossy().into_owned());
                ("path", display_val, changed)
            };

            if removed {
                save_config(&config, config_override)?;
            }

            if json {
                let payload = WhitelistMutationJson {
                    action: "remove",
                    kind,
                    value,
                    changed: removed,
                };
                println!("{}", output::render_json(&payload)?);
            } else if removed {
                println!("Removed {kind} from whitelist: {value}");
            } else {
                println!("Not found in whitelist ({kind}): {value}");
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_history(args: HistoryArgs, journal_override: Option<&Path>) -> Result<ExitCode> {
    let journal = open_journal(journal_override)?;
    let entries = journal
        .read_history(args.limit)
        .context("failed to read audit journal history")?;

    if args.json {
        println!("{}", output::render_json(&entries)?);
    } else {
        print!("{}", output::render_history(&entries));
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_undo(args: UndoArgs, journal_override: Option<&Path>) -> Result<ExitCode> {
    let journal = open_journal(journal_override)?;
    let report = journal
        .undo_run(&args.run_id)
        .with_context(|| format!("failed to undo run '{}'", args.run_id))?;

    if args.json {
        println!("{}", output::render_json(&report)?);
    } else {
        print!("{}", output::render_undo_report(&args.run_id, &report));
    }

    if report.failed_count > 0 {
        Ok(ExitCode::from(2))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn cmd_doctor(args: DoctorArgs, config_override: Option<&Path>) -> Result<ExitCode> {
    let config = load_config(config_override)?;
    let report = run_doctor(&config);

    if args.json {
        println!("{}", output::render_json(&report)?);
    } else {
        print!("{}", output::render_doctor_report(&report));
    }

    Ok(ExitCode::SUCCESS)
}

fn build_progress_sink(json: bool) -> Box<dyn ScanProgressSink> {
    if json {
        return Box::new(NoopSink);
    }
    let is_tty = io::stderr().is_terminal();
    let initial = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    let last_update = Mutex::new(initial);

    Box::new(CallbackSink::new(move |event: ScanEvent| match event {
        ScanEvent::Started { .. } => {
            let mut err = io::stderr().lock();
            if is_tty {
                let _ = write!(err, "\r\x1b[2KScanning...");
                let _ = err.flush();
            } else {
                let _ = writeln!(err, "Scanning...");
            }
        }
        ScanEvent::Progress {
            scanned_entries,
            found_items,
            current_path,
        } => {
            if !is_tty {
                return;
            }
            if let Ok(mut last) = last_update.lock() {
                if last.elapsed() < Duration::from_millis(80) {
                    return;
                }
                *last = Instant::now();
            }
            let short = output::middle_truncate(&current_path, 48);
            let mut err = io::stderr().lock();
            let _ = write!(
                err,
                "\r\x1b[2KScanning... {found_items} item(s), {scanned_entries} entries | {short}"
            );
            let _ = err.flush();
        }
        ScanEvent::Completed { report } => {
            let mut err = io::stderr().lock();
            if is_tty {
                let _ = write!(err, "\r\x1b[2K");
            }
            let _ = writeln!(
                err,
                "Scan complete: {} item(s) in {}.",
                report.items.len(),
                output::format_duration(report.duration_ms)
            );
            let _ = err.flush();
        }
        ScanEvent::Cancelled => {
            let mut err = io::stderr().lock();
            if is_tty {
                let _ = write!(err, "\r\x1b[2K");
            }
            let _ = writeln!(err, "Scan cancelled.");
            let _ = err.flush();
        }
        ScanEvent::ItemFound { .. } | ScanEvent::PermissionSkipped { .. } => {}
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permanent_flag_guard_rejects_all_unsafe_combinations() {
        // Trash plan rejects --permanent even with --i-understand-permanent
        assert!(
            validate_permanent_flags(DeleteMode::Trash, false, true, true, true).is_err(),
            "trash plan must reject --permanent"
        );
        // Permanent plan rejects --permanent without --i-understand-permanent
        assert!(
            validate_permanent_flags(DeleteMode::Permanent, true, true, true, false).is_err(),
            "--permanent without --i-understand-permanent must fail"
        );
        // Permanent plan rejects --i-understand-permanent without --permanent
        assert!(
            validate_permanent_flags(DeleteMode::Permanent, true, false, false, true).is_err(),
            "--i-understand-permanent without --permanent must fail"
        );
        // Executing permanent plan with neither flag fails
        assert!(
            validate_permanent_flags(DeleteMode::Permanent, true, false, false, false).is_err(),
            "executing permanent plan without confirmation flags must fail"
        );
        // Dry-run preview of permanent plan with neither flag succeeds
        assert!(validate_permanent_flags(DeleteMode::Permanent, true, true, false, false).is_ok());
        // Executing permanent plan with BOTH flags succeeds
        assert!(validate_permanent_flags(DeleteMode::Permanent, true, false, true, true).is_ok());
        // Executing trash plan with neither flag succeeds
        assert!(validate_permanent_flags(DeleteMode::Trash, false, false, false, false).is_ok());
    }

    #[test]
    fn cli_parses_all_subcommands_and_global_flags() {
        let cli = Cli::try_parse_from([
            "agent-sweep",
            "--config",
            "/tmp/cfg.toml",
            "--journal",
            "/tmp/j.jsonl",
            "scan",
            "--category",
            "project-builds",
            "--category",
            "tool-caches",
            "--root",
            "/tmp/ws",
            "--active-days",
            "14",
            "--json",
            "--plan",
            "/tmp/plan.json",
            "--include-caution",
            "--mode",
            "permanent",
        ])
        .expect("scan CLI flags should parse");

        assert_eq!(cli.config, Some(PathBuf::from("/tmp/cfg.toml")));
        assert_eq!(cli.journal, Some(PathBuf::from("/tmp/j.jsonl")));
        match cli.command {
            Commands::Scan(args) => {
                assert_eq!(
                    args.categories,
                    vec![CliCategory::ProjectBuilds, CliCategory::ToolCaches]
                );
                assert_eq!(args.roots, vec![PathBuf::from("/tmp/ws")]);
                assert_eq!(args.active_days, Some(14));
                assert!(args.json);
                assert_eq!(args.plan, Some(PathBuf::from("/tmp/plan.json")));
                assert!(args.include_caution);
                assert_eq!(args.mode, CliDeleteMode::Permanent);
            }
            _ => panic!("expected scan command"),
        }
    }
}
