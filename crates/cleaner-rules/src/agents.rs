use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use cleaner_core::{
    Category, CleanStrategy, DiscoveryContext, RiskTier, RuleCandidate, RuleDetector,
    deduplicate_candidates, walk_root_parallel,
};
use ignore::WalkState;
use serde_json::Value;

use crate::paths::{
    TargetOs, VsCodeFork, dedup_paths, effective_scan_roots, env_path, exists_no_follow,
    is_older_than_days, is_real_dir, is_real_file, measure_advisory_file, os_app_support_bases,
    os_cache_bases, resolve_env_or_defaults, vscode_family_data_dirs_for_os,
    windows_local_appdata_dir, xdg_cache_home, xdg_data_home, xdg_state_home,
};

/// Discovers AI coding agent caches, recordings, transcripts, checkpoints,
/// workspace storage, and offline-compactible databases (`Category::AgentData`).
#[derive(Debug, Clone, Copy)]
pub struct AgentDataDetector {
    os: TargetOs,
}

impl Default for AgentDataDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentDataDetector {
    pub const fn new() -> Self {
        Self {
            os: TargetOs::current(),
        }
    }

    pub const fn for_os(os: TargetOs) -> Self {
        Self { os }
    }
}

impl RuleDetector for AgentDataDetector {
    fn id(&self) -> &str {
        "agents"
    }

    fn category(&self) -> Category {
        Category::AgentData
    }

    fn detect(&self, ctx: &DiscoveryContext<'_>) -> Vec<RuleCandidate> {
        if ctx.cancel.load(Ordering::Relaxed) {
            return Vec::new();
        }

        let mut out = Vec::new();
        detect_vscode_family_ides(ctx, self.os, &mut out);
        detect_antigravity(ctx, &mut out);
        detect_gemini_cli(ctx, &mut out);
        detect_claude_code(ctx, &mut out);
        detect_cursor_home(ctx, &mut out);
        detect_windsurf_home(ctx, &mut out);
        detect_kiro_and_trae_home(ctx, &mut out);
        detect_codex_cli(ctx, &mut out);
        detect_opencode(ctx, self.os, &mut out);
        detect_cline_and_roo(ctx, self.os, &mut out);
        detect_zed(ctx, self.os, &mut out);
        detect_aider(ctx, &mut out);
        detect_copilot(ctx, self.os, &mut out);
        detect_goose(ctx, self.os, &mut out);
        detect_jetbrains(ctx, self.os, &mut out);

        deduplicate_candidates(out)
    }
}

/// 1.0 Unified VS Code-family IDE caches, `User/History`, orphaned vs active `workspaceStorage`,
/// and offline-compactible `state.vscdb` across VS Code, VS Code Insiders, Cursor, Windsurf,
/// Antigravity, VSCodium, Kiro, and Trae.
fn detect_vscode_family_ides(
    ctx: &DiscoveryContext<'_>,
    os: TargetOs,
    out: &mut Vec<RuleCandidate>,
) {
    const IDE_CACHE_SUBDIRS: &[&str] = &[
        "Cache",
        "Code Cache",
        "GPUCache",
        "DawnCache",
        "CachedData",
        "CachedExtensionVSIXs",
        "logs",
        "Crashpad",
    ];

    for &fork in VsCodeFork::ALL {
        let procs = fork.process_names();
        let slug = fork.slug();
        let display = fork.display_name();
        let cache_rule_id = format!("agent.{slug}.ide_cache");
        let history_rule_id = format!("agent.{slug}.user_history");
        let ws_orphan_rule_id = format!("agent.{slug}.workspace_storage_orphaned");
        let ws_active_rule_id = format!("agent.{slug}.workspace_storage_active");
        let state_db_rule_id = format!("agent.{slug}.state_vscdb");
        let guidance_key = if fork == VsCodeFork::Cursor {
            "cursor_state_vscdb_vacuum"
        } else {
            "sqlite_vacuum_offline"
        };

        for ide_dir in vscode_family_data_dirs_for_os(ctx.paths, os, fork) {
            if !is_real_dir(&ide_dir) {
                continue;
            }

            emit_ide_caches(
                &ide_dir,
                IDE_CACHE_SUBDIRS,
                &cache_rule_id,
                display,
                &["agent", slug, "ide-cache"],
                procs,
                out,
            );

            let user_dir = ide_dir.join("User");

            // User/History -> T2
            let history_dir = user_dir.join("History");
            if is_real_dir(&history_dir) {
                out.push(
                    RuleCandidate::new(
                        &history_rule_id,
                        format!("{display} local file History"),
                        Category::AgentData,
                        RiskTier::CautionHistory,
                        history_dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["agent", slug, "history"])
                    .with_active_processes(procs.iter().copied())
                    .with_selected_by_default(false),
                );
            }

            // User/workspaceStorage/<hash>: inspect `workspace.json` to distinguish orphaned (T1)
            // vs active (T2), never emitting parent `workspaceStorage` alongside per-hash dirs.
            let ws_storage_dir = user_dir.join("workspaceStorage");
            if is_real_dir(&ws_storage_dir)
                && let Ok(entries) = fs::read_dir(&ws_storage_dir)
            {
                for entry in entries.flatten() {
                    let hash_dir = entry.path();
                    if !is_real_dir(&hash_dir) {
                        continue;
                    }
                    let hash_name = entry.file_name().to_string_lossy().into_owned();
                    match inspect_workspace_storage_dir(&hash_dir) {
                        WorkspaceStorageStatus::Orphaned(missing_target) => {
                            out.push(
                                RuleCandidate::new(
                                    &ws_orphan_rule_id,
                                    format!(
                                        "{display} orphaned workspaceStorage ({hash_name} -> {})",
                                        missing_target.display()
                                    ),
                                    Category::AgentData,
                                    RiskTier::SafeRebuildable,
                                    hash_dir,
                                    CleanStrategy::Trash,
                                )
                                .with_tags(["agent", slug, "orphaned"])
                                .with_active_processes(procs.iter().copied()),
                            );
                        }
                        WorkspaceStorageStatus::Active => {
                            out.push(
                                RuleCandidate::new(
                                    &ws_active_rule_id,
                                    format!("{display} workspaceStorage ({hash_name})"),
                                    Category::AgentData,
                                    RiskTier::CautionHistory,
                                    hash_dir,
                                    CleanStrategy::Trash,
                                )
                                .with_tags(["agent", slug, "history"])
                                .with_active_processes(procs.iter().copied())
                                .with_selected_by_default(false),
                            );
                        }
                    }
                }
            }

            // User/globalStorage/state.vscdb -> T3 VacuumOffline (NEVER raw delete!)
            let state_db = user_dir.join("globalStorage").join("state.vscdb");
            if let Some((size, mtime)) = measure_advisory_file(&state_db) {
                out.push(
                    RuleCandidate::new(
                        &state_db_rule_id,
                        format!("{display} state.vscdb (Offline SQLite VACUUM)"),
                        Category::AgentData,
                        RiskTier::HighRiskExternal,
                        state_db,
                        CleanStrategy::VacuumOffline {
                            guidance_key: guidance_key.to_string(),
                        },
                    )
                    .with_tags(["agent", slug, "sqlite", "advisory"])
                    .with_active_processes(procs.iter().copied())
                    .with_precomputed_size(size)
                    .with_precomputed_mtime_ms(mtime)
                    .with_selected_by_default(false),
                );
            }
        }
    }
}

/// 1.1 Antigravity (IDE & CLI `agy`) home session/recording/brain data
fn detect_antigravity(ctx: &DiscoveryContext<'_>, out: &mut Vec<RuleCandidate>) {
    let active_days = ctx.options.effective_active_days(ctx.config);
    let procs = VsCodeFork::Antigravity.process_names();

    let mut roots = Vec::new();
    if let Some(override_root) = env_path(ctx.paths, "ANTIGRAVITY_HOME") {
        roots.push(override_root);
    } else if let Some(home) = ctx.paths.home_dir() {
        roots.push(home.join(".gemini").join("antigravity"));
        roots.push(home.join(".gemini").join("antigravity-cli"));
    }

    for root in dedup_paths(roots) {
        if !is_real_dir(&root) {
            continue;
        }

        // browser_recordings/<uuid>/* (each recording dir or artifact) -> T1
        let recordings_dir = root.join("browser_recordings");
        if is_real_dir(&recordings_dir)
            && let Ok(entries) = fs::read_dir(&recordings_dir)
        {
            for entry in entries.flatten() {
                let path = entry.path();
                if is_real_dir(&path) || is_real_file(&path) {
                    let label = entry.file_name().to_string_lossy().into_owned();
                    out.push(
                        RuleCandidate::new(
                            "agent.antigravity.browser_recordings",
                            format!("Antigravity browser recording ({label})"),
                            Category::AgentData,
                            RiskTier::SafeRebuildable,
                            path,
                            CleanStrategy::Trash,
                        )
                        .with_tags(["agent", "antigravity", "media"])
                        .with_active_processes(procs.iter().copied()),
                    );
                }
            }
        }

        // brain/<uuid>: aged -> whole dir T2; recent -> ephemeral scratch/temp/logs T1 only.
        // Never emit both parent brain/<uuid> and its child subdirs to prevent double-counting.
        let brain_dir = root.join("brain");
        if is_real_dir(&brain_dir)
            && let Ok(entries) = fs::read_dir(&brain_dir)
        {
            for entry in entries.flatten() {
                let session_dir = entry.path();
                if !is_real_dir(&session_dir) {
                    continue;
                }
                let uuid_label = entry.file_name().to_string_lossy().into_owned();
                if is_older_than_days(&session_dir, active_days) {
                    out.push(
                        RuleCandidate::new(
                            "agent.antigravity.brain_session",
                            format!("Antigravity aged brain session ({uuid_label})"),
                            Category::AgentData,
                            RiskTier::CautionHistory,
                            session_dir,
                            CleanStrategy::Trash,
                        )
                        .with_tags(["agent", "antigravity", "history"])
                        .with_active_processes(procs.iter().copied())
                        .with_selected_by_default(false),
                    );
                } else {
                    let ephemeral_subpaths: &[(&[&str], &str, &str)] = &[
                        (&["scratch"], "agent.antigravity.brain_scratch", "scratch"),
                        (
                            &[".tempmediaStorage"],
                            "agent.antigravity.brain_temp_media",
                            "temp media",
                        ),
                        (
                            &[".system_generated", "logs"],
                            "agent.antigravity.brain_logs",
                            "logs",
                        ),
                        (
                            &[".system_generated", "steps"],
                            "agent.antigravity.brain_steps",
                            "steps",
                        ),
                        (
                            &["browser_sandbox"],
                            "agent.antigravity.brain_browser_sandbox",
                            "browser sandbox",
                        ),
                    ];
                    for (parts, rule_id, desc) in ephemeral_subpaths {
                        let sub = parts
                            .iter()
                            .fold(session_dir.clone(), |acc, part| acc.join(part));
                        if is_real_dir(&sub) {
                            out.push(
                                RuleCandidate::new(
                                    *rule_id,
                                    format!("Antigravity brain {desc} ({uuid_label})"),
                                    Category::AgentData,
                                    RiskTier::SafeRebuildable,
                                    sub,
                                    CleanStrategy::Trash,
                                )
                                .with_tags(["agent", "antigravity"])
                                .with_active_processes(procs.iter().copied()),
                            );
                        }
                    }
                }
            }
        }

        // Ephemeral top-level Antigravity caches -> T1
        for (sub_name, rule_id, label) in [
            (
                "browser_sandbox",
                "agent.antigravity.browser_sandbox",
                "Antigravity browser sandbox",
            ),
            (
                "code_tracker",
                "agent.antigravity.code_tracker",
                "Antigravity code tracker cache",
            ),
            (
                "implicit",
                "agent.antigravity.implicit",
                "Antigravity implicit context cache",
            ),
        ] {
            let dir = root.join(sub_name);
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        rule_id,
                        label,
                        Category::AgentData,
                        RiskTier::SafeRebuildable,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["agent", "antigravity"])
                    .with_active_processes(procs.iter().copied()),
                );
            }
        }

        // conversations/*.pb (only aged > active_days) -> T2
        let conv_dir = root.join("conversations");
        if is_real_dir(&conv_dir)
            && let Ok(entries) = fs::read_dir(&conv_dir)
        {
            for entry in entries.flatten() {
                let path = entry.path();
                if is_real_file(&path)
                    && path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("pb"))
                    && is_older_than_days(&path, active_days)
                {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    out.push(
                        RuleCandidate::new(
                            "agent.antigravity.conversation",
                            format!("Antigravity aged conversation ({name})"),
                            Category::AgentData,
                            RiskTier::CautionHistory,
                            path,
                            CleanStrategy::Trash,
                        )
                        .with_tags(["agent", "antigravity", "history"])
                        .with_active_processes(procs.iter().copied())
                        .with_selected_by_default(false),
                    );
                }
            }
        }
    }
}

/// 1.1b Gemini CLI (`~/.gemini/tmp` ONLY — strictly protects `settings.json`,
/// `oauth_creds.json`, `GEMINI.md`, and sibling `~/.gemini/antigravity`).
fn detect_gemini_cli(ctx: &DiscoveryContext<'_>, out: &mut Vec<RuleCandidate>) {
    let mut roots = Vec::new();
    if let Some(override_home) = env_path(ctx.paths, "GEMINI_CLI_HOME") {
        roots.push(override_home.join(".gemini"));
    } else if let Some(home) = ctx.paths.home_dir() {
        roots.push(home.join(".gemini"));
    }

    for root in dedup_paths(roots) {
        let tmp_dir = root.join("tmp");
        if is_real_dir(&tmp_dir) {
            out.push(
                RuleCandidate::new(
                    "agent.gemini_cli.tmp",
                    "Gemini CLI temporary cache (~/.gemini/tmp)",
                    Category::AgentData,
                    RiskTier::SafeRebuildable,
                    tmp_dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["agent", "gemini-cli", "tmp"])
                .with_active_processes(["gemini"]),
            );
        }
    }
}

/// 1.2 Claude Code (`$CLAUDE_CONFIG_DIR` / `~/.claude`)
fn detect_claude_code(ctx: &DiscoveryContext<'_>, out: &mut Vec<RuleCandidate>) {
    let defaults = ctx
        .paths
        .home_dir()
        .map(|h| vec![h.join(".claude")])
        .unwrap_or_default();
    let roots = resolve_env_or_defaults(ctx.paths, &["CLAUDE_CONFIG_DIR"], defaults);
    let procs = ["claude", "Claude"];

    for root in roots {
        if !is_real_dir(&root) {
            continue;
        }

        // T1 safe caches
        for (rel, rule_id, label) in [
            ("debug", "agent.claude.debug", "Claude Code debug logs"),
            (
                "shell-snapshots",
                "agent.claude.shell_snapshots",
                "Claude Code shell snapshots",
            ),
            (
                "session-env",
                "agent.claude.session_env",
                "Claude Code session environment",
            ),
            (
                "statsig",
                "agent.claude.statsig",
                "Claude Code statsig cache",
            ),
            (
                "telemetry",
                "agent.claude.telemetry",
                "Claude Code telemetry cache",
            ),
            (
                "plugins/cache",
                "agent.claude.plugins_cache",
                "Claude Code plugins cache",
            ),
        ] {
            let dir = root.join(rel);
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        rule_id,
                        label,
                        Category::AgentData,
                        RiskTier::SafeRebuildable,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["agent", "claude-code"])
                    .with_active_processes(procs),
                );
            }
        }

        // T2 history & snapshots
        for (rel, rule_id, label) in [
            (
                "file-history",
                "agent.claude.file_history",
                "Claude Code file edit history",
            ),
            ("todos", "agent.claude.todos", "Claude Code todos history"),
            ("plans", "agent.claude.plans", "Claude Code plans history"),
        ] {
            let dir = root.join(rel);
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        rule_id,
                        label,
                        Category::AgentData,
                        RiskTier::CautionHistory,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["agent", "claude-code", "history"])
                    .with_active_processes(procs)
                    .with_selected_by_default(false),
                );
            }
        }

        // Per-file `projects/<enc>/*.jsonl` ONLY — NEVER whole project dir, NEVER `memory/`!
        let projects_dir = root.join("projects");
        if is_real_dir(&projects_dir)
            && let Ok(proj_entries) = fs::read_dir(&projects_dir)
        {
            for proj_entry in proj_entries.flatten() {
                let proj_dir = proj_entry.path();
                if !is_real_dir(&proj_dir) {
                    continue;
                }
                let proj_name = proj_entry.file_name().to_string_lossy().into_owned();
                if let Ok(files) = fs::read_dir(&proj_dir) {
                    for file_entry in files.flatten() {
                        let file_path = file_entry.path();
                        if !is_real_file(&file_path) {
                            continue;
                        }
                        if file_path
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"))
                        {
                            let fname = file_entry.file_name().to_string_lossy().into_owned();
                            out.push(
                                RuleCandidate::new(
                                    "agent.claude.project_transcript",
                                    format!("Claude Code transcript ({proj_name}/{fname})"),
                                    Category::AgentData,
                                    RiskTier::CautionHistory,
                                    file_path,
                                    CleanStrategy::Trash,
                                )
                                .with_tags(["agent", "claude-code", "history", "transcript"])
                                .with_active_processes(procs)
                                .with_selected_by_default(false),
                            );
                        }
                    }
                }
            }
        }
    }
}

/// 1.3 Cursor home agent data (`~/.cursor/projects`)
fn detect_cursor_home(ctx: &DiscoveryContext<'_>, out: &mut Vec<RuleCandidate>) {
    let procs = VsCodeFork::Cursor.process_names();

    // ~/.cursor/projects -> T2
    if let Some(home) = ctx.paths.home_dir() {
        let cursor_projects = home.join(".cursor").join("projects");
        if is_real_dir(&cursor_projects) {
            out.push(
                RuleCandidate::new(
                    "agent.cursor.projects",
                    "Cursor agent project transcripts",
                    Category::AgentData,
                    RiskTier::CautionHistory,
                    cursor_projects,
                    CleanStrategy::Trash,
                )
                .with_tags(["agent", "cursor", "history"])
                .with_active_processes(procs.iter().copied())
                .with_selected_by_default(false),
            );
        }
    }
}

/// 1.4 Windsurf / Codeium home agent data (`~/.codeium/windsurf`)
fn detect_windsurf_home(ctx: &DiscoveryContext<'_>, out: &mut Vec<RuleCandidate>) {
    let procs = VsCodeFork::Windsurf.process_names();

    if let Some(home) = ctx.paths.home_dir() {
        let ws_root = home.join(".codeium").join("windsurf");
        if is_real_dir(&ws_root) {
            for (sub, rule_id, label) in [
                (
                    "implicit",
                    "agent.windsurf.implicit",
                    "Windsurf implicit context cache",
                ),
                (
                    "code_tracker",
                    "agent.windsurf.code_tracker",
                    "Windsurf code tracker cache",
                ),
                ("logs", "agent.windsurf.logs", "Windsurf logs"),
            ] {
                let dir = ws_root.join(sub);
                if is_real_dir(&dir) {
                    out.push(
                        RuleCandidate::new(
                            rule_id,
                            label,
                            Category::AgentData,
                            RiskTier::SafeRebuildable,
                            dir,
                            CleanStrategy::Trash,
                        )
                        .with_tags(["agent", "windsurf"])
                        .with_active_processes(procs.iter().copied()),
                    );
                }
            }

            let cascade = ws_root.join("cascade");
            if is_real_dir(&cascade) {
                out.push(
                    RuleCandidate::new(
                        "agent.windsurf.cascade",
                        "Windsurf Cascade sessions",
                        Category::AgentData,
                        RiskTier::CautionHistory,
                        cascade,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["agent", "windsurf", "history"])
                    .with_active_processes(procs.iter().copied())
                    .with_selected_by_default(false),
                );
            }
        }
    }
}

/// 1.4b Kiro (`~/.kiro`) & Trae (`~/.trae`) home agent data dirs across macOS/Windows/Linux.
/// Strictly protects settings, steering, hooks, rules, and auth/MCP configs.
fn detect_kiro_and_trae_home(ctx: &DiscoveryContext<'_>, out: &mut Vec<RuleCandidate>) {
    let kiro_procs = VsCodeFork::Kiro.process_names();
    let kiro_defaults = ctx
        .paths
        .home_dir()
        .map(|h| vec![h.join(".kiro")])
        .unwrap_or_default();
    for kiro_root in resolve_env_or_defaults(ctx.paths, &["KIRO_HOME"], kiro_defaults) {
        if !is_real_dir(&kiro_root) {
            continue;
        }
        for (sub, rule_id, label) in [
            ("logs", "agent.kiro.logs", "Kiro agent logs"),
            ("cache", "agent.kiro.cache", "Kiro agent cache"),
            ("tmp", "agent.kiro.tmp", "Kiro temporary files"),
        ] {
            let dir = kiro_root.join(sub);
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        rule_id,
                        label,
                        Category::AgentData,
                        RiskTier::SafeRebuildable,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["agent", "kiro"])
                    .with_active_processes(kiro_procs.iter().copied()),
                );
            }
        }
        for (sub, rule_id, label) in [
            ("sessions", "agent.kiro.sessions", "Kiro agent sessions"),
            ("history", "agent.kiro.history", "Kiro agent history"),
        ] {
            let dir = kiro_root.join(sub);
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        rule_id,
                        label,
                        Category::AgentData,
                        RiskTier::CautionHistory,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["agent", "kiro", "history"])
                    .with_active_processes(kiro_procs.iter().copied())
                    .with_selected_by_default(false),
                );
            }
        }
    }

    let trae_procs = VsCodeFork::Trae.process_names();
    let trae_defaults = ctx
        .paths
        .home_dir()
        .map(|h| vec![h.join(".trae")])
        .unwrap_or_default();
    for trae_root in resolve_env_or_defaults(ctx.paths, &["TRAE_HOME"], trae_defaults) {
        if !is_real_dir(&trae_root) {
            continue;
        }
        for (sub, rule_id, label) in [
            ("logs", "agent.trae.logs", "Trae agent logs"),
            ("cache", "agent.trae.cache", "Trae agent cache"),
            ("tmp", "agent.trae.tmp", "Trae temporary files"),
            (
                "code_tracker",
                "agent.trae.code_tracker",
                "Trae code tracker cache",
            ),
            (
                "implicit",
                "agent.trae.implicit",
                "Trae implicit context cache",
            ),
        ] {
            let dir = trae_root.join(sub);
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        rule_id,
                        label,
                        Category::AgentData,
                        RiskTier::SafeRebuildable,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["agent", "trae"])
                    .with_active_processes(trae_procs.iter().copied()),
                );
            }
        }
        for (sub, rule_id, label) in [
            ("sessions", "agent.trae.sessions", "Trae agent sessions"),
            ("history", "agent.trae.history", "Trae agent history"),
            (
                "projects",
                "agent.trae.projects",
                "Trae agent project transcripts",
            ),
        ] {
            let dir = trae_root.join(sub);
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        rule_id,
                        label,
                        Category::AgentData,
                        RiskTier::CautionHistory,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["agent", "trae", "history"])
                    .with_active_processes(trae_procs.iter().copied())
                    .with_selected_by_default(false),
                );
            }
        }
    }
}

/// 1.5 Codex CLI (`$CODEX_HOME` / `~/.codex`)
fn detect_codex_cli(ctx: &DiscoveryContext<'_>, out: &mut Vec<RuleCandidate>) {
    let defaults = ctx
        .paths
        .home_dir()
        .map(|h| vec![h.join(".codex")])
        .unwrap_or_default();
    let roots = resolve_env_or_defaults(ctx.paths, &["CODEX_HOME"], defaults);
    let procs = ["codex"];

    for root in roots {
        if !is_real_dir(&root) {
            continue;
        }

        for (sub, rule_id, label) in [
            ("log", "agent.codex.log", "Codex CLI logs"),
            (
                "shell_snapshots",
                "agent.codex.shell_snapshots",
                "Codex CLI shell snapshots",
            ),
            ("tmp", "agent.codex.tmp", "Codex CLI temporary files"),
        ] {
            let dir = root.join(sub);
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        rule_id,
                        label,
                        Category::AgentData,
                        RiskTier::SafeRebuildable,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["agent", "codex"])
                    .with_active_processes(procs),
                );
            }
        }

        for (sub, rule_id, label) in [
            ("sessions", "agent.codex.sessions", "Codex CLI sessions"),
            (
                "archived_sessions",
                "agent.codex.archived_sessions",
                "Codex CLI archived sessions",
            ),
        ] {
            let dir = root.join(sub);
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        rule_id,
                        label,
                        Category::AgentData,
                        RiskTier::CautionHistory,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["agent", "codex", "history"])
                    .with_active_processes(procs)
                    .with_selected_by_default(false),
                );
            }
        }

        // Managed git worktrees -> T3 DelegateCli (`git worktree remove`, NO `--force`)
        let worktrees_dir = root.join("worktrees");
        if is_real_dir(&worktrees_dir)
            && let Ok(entries) = fs::read_dir(&worktrees_dir)
        {
            for entry in entries.flatten() {
                let wt_path = entry.path();
                if !is_real_dir(&wt_path) {
                    continue;
                }
                let wt_name = entry.file_name().to_string_lossy().into_owned();
                let main_repo = resolve_git_worktree_main_repo(&wt_path);
                let strategy = build_git_worktree_remove_strategy(main_repo.as_deref(), &wt_path);
                let mut candidate = RuleCandidate::new(
                    "agent.codex.worktree",
                    format!("Codex CLI git worktree ({wt_name})"),
                    Category::AgentData,
                    RiskTier::HighRiskExternal,
                    wt_path,
                    strategy,
                )
                .with_tags(["agent", "codex", "git", "worktree"])
                .with_active_processes(procs)
                .with_selected_by_default(false)
                // Priority 110 so canonical ProjectBuildDetector worktree rule (priority 50)
                // takes ownership when both categories are enabled, merging tags cleanly.
                .with_priority(110);

                if let Some(repo) = main_repo {
                    candidate = candidate.with_project_root(repo);
                }
                out.push(candidate);
            }
        }
    }
}

/// 1.6 OpenCode (`$OPENCODE_DATA_DIR`, XDG/OS defaults)
fn detect_opencode(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let procs = ["opencode"];

    let mut data_defaults = Vec::new();
    match os {
        TargetOs::MacOs => {
            for base in os_app_support_bases(ctx.paths, os) {
                data_defaults.push(base.join("opencode"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                data_defaults.push(home.join(".local").join("share").join("opencode"));
            }
        }
        TargetOs::Linux => {
            if let Some(data) = xdg_data_home(ctx.paths) {
                data_defaults.push(data.join("opencode"));
            }
        }
        TargetOs::Windows => {
            for base in os_app_support_bases(ctx.paths, os) {
                data_defaults.push(base.join("opencode"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                data_defaults.push(home.join(".local").join("share").join("opencode"));
            }
        }
    }

    let data_dirs = resolve_env_or_defaults(ctx.paths, &["OPENCODE_DATA_DIR"], data_defaults);

    let mut cache_dirs = Vec::new();
    match os {
        TargetOs::MacOs | TargetOs::Linux => {
            if let Some(xdg_cache) = xdg_cache_home(ctx.paths) {
                cache_dirs.push(xdg_cache.join("opencode"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                cache_dirs.push(home.join(".cache").join("opencode"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                cache_dirs.push(local.join("opencode").join("cache"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                cache_dirs.push(home.join(".cache").join("opencode"));
            }
        }
    }

    for cache_dir in dedup_paths(cache_dirs) {
        let packages = cache_dir.join("packages");
        if is_real_dir(&packages) {
            out.push(
                RuleCandidate::new(
                    "agent.opencode.packages_cache",
                    "OpenCode packages cache",
                    Category::AgentData,
                    RiskTier::SafeRebuildable,
                    packages,
                    CleanStrategy::Trash,
                )
                .with_tags(["agent", "opencode"])
                .with_active_processes(procs),
            );
        }
    }

    for data_dir in data_dirs {
        if !is_real_dir(&data_dir) {
            continue;
        }
        let log_dir = data_dir.join("log");
        if is_real_dir(&log_dir) {
            out.push(
                RuleCandidate::new(
                    "agent.opencode.logs",
                    "OpenCode logs",
                    Category::AgentData,
                    RiskTier::SafeRebuildable,
                    log_dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["agent", "opencode"])
                .with_active_processes(procs),
            );
        }

        let project_dir = data_dir.join("project");
        if is_real_dir(&project_dir) {
            out.push(
                RuleCandidate::new(
                    "agent.opencode.projects",
                    "OpenCode project transcripts",
                    Category::AgentData,
                    RiskTier::CautionHistory,
                    project_dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["agent", "opencode", "history"])
                .with_active_processes(procs)
                .with_selected_by_default(false),
            );
        }

        let db_path = data_dir.join("opencode.db");
        if let Some((size, mtime)) = measure_advisory_file(&db_path) {
            out.push(
                RuleCandidate::new(
                    "agent.opencode.db",
                    "OpenCode opencode.db (Offline SQLite VACUUM)",
                    Category::AgentData,
                    RiskTier::HighRiskExternal,
                    db_path,
                    CleanStrategy::VacuumOffline {
                        guidance_key: "sqlite_vacuum_offline".to_string(),
                    },
                )
                .with_tags(["agent", "opencode", "sqlite", "advisory"])
                .with_active_processes(procs)
                .with_precomputed_size(size)
                .with_precomputed_mtime_ms(mtime)
                .with_selected_by_default(false),
            );
        }
    }
}

/// 1.7 Cline & Roo Code across ALL VS Code-family forks
fn detect_cline_and_roo(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    const EXTENSIONS: &[(&str, &str, &str)] = &[
        ("saoudrizwan.claude-dev", "cline", "Cline"),
        ("rooveterinaryinc.roo-cline", "roo_code", "Roo Code"),
    ];

    for &fork in VsCodeFork::ALL {
        let procs = fork.process_names();
        for ide_dir in vscode_family_data_dirs_for_os(ctx.paths, os, fork) {
            let global_storage = ide_dir.join("User").join("globalStorage");
            if !is_real_dir(&global_storage) {
                continue;
            }

            for &(ext_id, ext_slug, ext_label) in EXTENSIONS {
                let ext_root = global_storage.join(ext_id);
                if !is_real_dir(&ext_root) {
                    continue;
                }

                // T1: puppeteer/ (bundled Chromium) & cache/
                for (sub, sub_id, sub_desc) in [
                    ("puppeteer", "puppeteer", "Puppeteer browser cache"),
                    ("cache", "cache", "cache"),
                ] {
                    let dir = ext_root.join(sub);
                    if is_real_dir(&dir) {
                        out.push(
                            RuleCandidate::new(
                                format!("agent.{ext_slug}.{sub_id}"),
                                format!("{ext_label} {sub_desc} ({})", fork.display_name()),
                                Category::AgentData,
                                RiskTier::SafeRebuildable,
                                dir,
                                CleanStrategy::Trash,
                            )
                            .with_tags(["agent", ext_slug, fork.slug()])
                            .with_active_processes(procs.iter().copied()),
                        );
                    }
                }

                // T2: checkpoints/ (shadow git repos)
                let checkpoints = ext_root.join("checkpoints");
                if is_real_dir(&checkpoints) {
                    out.push(
                        RuleCandidate::new(
                            format!("agent.{ext_slug}.checkpoints"),
                            format!(
                                "{ext_label} shadow-git checkpoints ({})",
                                fork.display_name()
                            ),
                            Category::AgentData,
                            RiskTier::CautionHistory,
                            checkpoints,
                            CleanStrategy::Trash,
                        )
                        .with_tags(["agent", ext_slug, fork.slug(), "history"])
                        .with_active_processes(procs.iter().copied())
                        .with_selected_by_default(false),
                    );
                }

                // T2: tasks/<timestamp-id>/ (or tasks/ if flat files without subdirs)
                let tasks_dir = ext_root.join("tasks");
                if is_real_dir(&tasks_dir) {
                    let mut emitted_task_subdir = false;
                    if let Ok(entries) = fs::read_dir(&tasks_dir) {
                        for entry in entries.flatten() {
                            let task_path = entry.path();
                            if is_real_dir(&task_path) {
                                emitted_task_subdir = true;
                                let task_id = entry.file_name().to_string_lossy().into_owned();
                                out.push(
                                    RuleCandidate::new(
                                        format!("agent.{ext_slug}.task"),
                                        format!(
                                            "{ext_label} task {task_id} ({})",
                                            fork.display_name()
                                        ),
                                        Category::AgentData,
                                        RiskTier::CautionHistory,
                                        task_path,
                                        CleanStrategy::Trash,
                                    )
                                    .with_tags(["agent", ext_slug, fork.slug(), "history"])
                                    .with_active_processes(procs.iter().copied())
                                    .with_selected_by_default(false),
                                );
                            }
                        }
                    }
                    if !emitted_task_subdir {
                        out.push(
                            RuleCandidate::new(
                                format!("agent.{ext_slug}.tasks"),
                                format!("{ext_label} tasks ({})", fork.display_name()),
                                Category::AgentData,
                                RiskTier::CautionHistory,
                                tasks_dir,
                                CleanStrategy::Trash,
                            )
                            .with_tags(["agent", ext_slug, fork.slug(), "history"])
                            .with_active_processes(procs.iter().copied())
                            .with_selected_by_default(false),
                        );
                    }
                }
            }
        }
    }
}

/// 1.8 Zed AI
fn detect_zed(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let procs = ["zed", "Zed", "zed-editor"];
    let mut data_dirs = Vec::new();
    let mut cache_dirs = Vec::new();
    let mut log_dirs = Vec::new();

    match os {
        TargetOs::MacOs => {
            for base in os_app_support_bases(ctx.paths, os) {
                data_dirs.push(base.join("Zed"));
            }
            for cache_base in os_cache_bases(ctx.paths, os) {
                cache_dirs.push(cache_base.join("Zed"));
                cache_dirs.push(cache_base.join("dev.zed.Zed"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                log_dirs.push(home.join("Library").join("Logs").join("Zed"));
            }
        }
        TargetOs::Linux => {
            if let Some(data) = xdg_data_home(ctx.paths) {
                data_dirs.push(data.join("zed"));
                log_dirs.push(data.join("zed").join("logs"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                data_dirs.push(
                    home.join(".var")
                        .join("app")
                        .join("dev.zed.Zed")
                        .join("data")
                        .join("zed"),
                );
            }
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                cache_dirs.push(cache.join("zed"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                let zed = local.join("Zed");
                log_dirs.push(zed.join("logs"));
                data_dirs.push(zed);
            }
        }
    }

    for cache_dir in dedup_paths(cache_dirs) {
        if is_real_dir(&cache_dir) {
            out.push(
                RuleCandidate::new(
                    "agent.zed.cache",
                    "Zed cache",
                    Category::AgentData,
                    RiskTier::SafeRebuildable,
                    cache_dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["agent", "zed"])
                .with_active_processes(procs),
            );
        }
    }

    for log_dir in dedup_paths(log_dirs) {
        if is_real_dir(&log_dir) {
            out.push(
                RuleCandidate::new(
                    "agent.zed.logs",
                    "Zed logs",
                    Category::AgentData,
                    RiskTier::SafeRebuildable,
                    log_dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["agent", "zed", "logs"])
                .with_active_processes(procs),
            );
        }
    }

    for data_dir in dedup_paths(data_dirs) {
        if !is_real_dir(&data_dir) {
            continue;
        }
        for (rel, rule_id, label) in [
            (
                "extensions/work",
                "agent.zed.ext_work",
                "Zed extension workdir",
            ),
            (
                "languages",
                "agent.zed.languages",
                "Zed managed language servers",
            ),
            ("node", "agent.zed.node", "Zed managed Node runtime"),
            ("copilot", "agent.zed.copilot", "Zed Copilot adapter cache"),
            (
                "prettier",
                "agent.zed.prettier",
                "Zed managed Prettier cache",
            ),
        ] {
            let dir = data_dir.join(rel);
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        rule_id,
                        label,
                        Category::AgentData,
                        RiskTier::SafeRebuildable,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["agent", "zed"])
                    .with_active_processes(procs),
                );
            }
        }

        // <data>/db/*/db.sqlite -> T3 VacuumOffline
        let db_root = data_dir.join("db");
        if is_real_dir(&db_root)
            && let Ok(entries) = fs::read_dir(&db_root)
        {
            for entry in entries.flatten() {
                let sub = entry.path();
                if !is_real_dir(&sub) {
                    continue;
                }
                let sqlite = sub.join("db.sqlite");
                if let Some((size, mtime)) = measure_advisory_file(&sqlite) {
                    let channel = entry.file_name().to_string_lossy().into_owned();
                    out.push(
                        RuleCandidate::new(
                            "agent.zed.db",
                            format!("Zed db.sqlite ({channel}, Offline SQLite VACUUM)"),
                            Category::AgentData,
                            RiskTier::HighRiskExternal,
                            sqlite,
                            CleanStrategy::VacuumOffline {
                                guidance_key: "sqlite_vacuum_offline".to_string(),
                            },
                        )
                        .with_tags(["agent", "zed", "sqlite", "advisory"])
                        .with_active_processes(procs)
                        .with_precomputed_size(size)
                        .with_precomputed_mtime_ms(mtime)
                        .with_selected_by_default(false),
                    );
                }
            }
        }
    }
}

/// 1.9 Aider (Project-local inside configured `scan_roots`)
fn detect_aider(ctx: &DiscoveryContext<'_>, out: &mut Vec<RuleCandidate>) {
    const PRUNE_DIRS: &[&str] = &[
        ".git",
        "node_modules",
        "target",
        ".venv",
        "venv",
        "__pycache__",
        ".next",
        ".nuxt",
        ".turbo",
        "dist",
        "build",
        ".build",
        ".zig-cache",
        ".dart_tool",
    ];
    let roots = effective_scan_roots(ctx);
    let collected: Mutex<Vec<RuleCandidate>> = Mutex::new(Vec::new());

    for root in roots {
        if ctx.cancel.load(Ordering::Relaxed) {
            break;
        }
        let scan_root = root.clone();
        let collected_ref = &collected;
        let _ = walk_root_parallel(&root, ctx.mount_guard, ctx.cancel, Some(8), |entry| {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                return WalkState::Continue;
            };
            let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());

            if is_dir && entry.depth() > 0 && PRUNE_DIRS.contains(&name) {
                return WalkState::Skip;
            }

            let Some(parent) = path.parent() else {
                return WalkState::Continue;
            };

            if name.starts_with(".aider.tags.cache.") {
                if has_aider_project_marker(parent)
                    && let Ok(mut guard) = collected_ref.lock()
                {
                    guard.push(
                        RuleCandidate::new(
                            "agent.aider.tags_cache",
                            format!("Aider repo-map cache ({name})"),
                            Category::AgentData,
                            RiskTier::SafeRebuildable,
                            path,
                            CleanStrategy::Trash,
                        )
                        .with_project_root(parent)
                        .with_scan_root(&scan_root)
                        .with_tags(["agent", "aider"])
                        .with_active_processes(["aider"]),
                    );
                }
                return if is_dir {
                    WalkState::Skip
                } else {
                    WalkState::Continue
                };
            }

            if !is_dir
                && is_aider_history_file(name)
                && has_aider_project_marker(parent)
                && let Ok(mut guard) = collected_ref.lock()
            {
                guard.push(
                    RuleCandidate::new(
                        "agent.aider.history",
                        format!("Aider chat/input history ({name})"),
                        Category::AgentData,
                        RiskTier::CautionHistory,
                        path,
                        CleanStrategy::Trash,
                    )
                    .with_project_root(parent)
                    .with_scan_root(&scan_root)
                    .with_tags(["agent", "aider", "history"])
                    .with_active_processes(["aider"])
                    .with_selected_by_default(false),
                );
            }

            WalkState::Continue
        });
    }

    if let Ok(mut guard) = collected.into_inner() {
        out.append(&mut guard);
    }
}

fn is_aider_history_file(name: &str) -> bool {
    if !name.starts_with(".aider.") {
        return false;
    }
    // Explicitly protect config/settings/ignore files.
    if name.contains("conf")
        || name.contains("settings")
        || name.contains("metadata")
        || name == ".aiderignore"
    {
        return false;
    }
    name.contains(".history")
}

fn has_aider_project_marker(dir: &Path) -> bool {
    const MARKERS: &[&str] = &[
        ".git",
        "package.json",
        "Cargo.toml",
        "pyproject.toml",
        "go.mod",
        "Makefile",
        "src",
    ];
    MARKERS.iter().any(|m| exists_no_follow(&dir.join(m)))
}

/// 1.10 GitHub Copilot (IDE & CLI)
fn detect_copilot(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    for &fork in VsCodeFork::ALL {
        let procs = fork.process_names();
        for ide_dir in vscode_family_data_dirs_for_os(ctx.paths, os, fork) {
            let copilot_chat = ide_dir
                .join("User")
                .join("globalStorage")
                .join("github.copilot-chat");
            if !is_real_dir(&copilot_chat) {
                continue;
            }
            for sub in ["logs", "cache", "workspace-chunks", "debug-logs"] {
                let dir = copilot_chat.join(sub);
                if is_real_dir(&dir) {
                    out.push(
                        RuleCandidate::new(
                            "agent.copilot.ide_cache",
                            format!("GitHub Copilot Chat {sub} ({})", fork.display_name()),
                            Category::AgentData,
                            RiskTier::SafeRebuildable,
                            dir,
                            CleanStrategy::Trash,
                        )
                        .with_tags(["agent", "copilot", fork.slug()])
                        .with_active_processes(procs.iter().copied()),
                    );
                }
            }
        }
    }

    if let Some(home) = ctx.paths.home_dir() {
        let cli_root = home.join(".copilot");
        if is_real_dir(&cli_root) {
            for (sub, rule_id, label) in [
                ("logs", "agent.copilot.cli_logs", "GitHub Copilot CLI logs"),
                (
                    "pkg",
                    "agent.copilot.cli_pkg",
                    "GitHub Copilot CLI package cache",
                ),
            ] {
                let dir = cli_root.join(sub);
                if is_real_dir(&dir) {
                    out.push(
                        RuleCandidate::new(
                            rule_id,
                            label,
                            Category::AgentData,
                            RiskTier::SafeRebuildable,
                            dir,
                            CleanStrategy::Trash,
                        )
                        .with_tags(["agent", "copilot"])
                        .with_active_processes(["copilot"]),
                    );
                }
            }

            let session_state = cli_root.join("session-state");
            if is_real_dir(&session_state) {
                out.push(
                    RuleCandidate::new(
                        "agent.copilot.session_state",
                        "GitHub Copilot CLI session state",
                        Category::AgentData,
                        RiskTier::CautionHistory,
                        session_state,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["agent", "copilot", "history"])
                    .with_active_processes(["copilot"])
                    .with_selected_by_default(false),
                );
            }
        }
    }
}

/// 1.11 Goose (Block)
fn detect_goose(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let procs = ["goose", "Goose"];
    let mut data_dirs = Vec::new();
    let mut state_dirs = Vec::new();
    let mut cache_dirs = Vec::new();

    if let Some(override_root) = env_path(ctx.paths, "GOOSE_PATH_ROOT") {
        data_dirs.push(override_root.join("data"));
        state_dirs.push(override_root.join("state"));
        cache_dirs.push(override_root.join("cache"));
    } else {
        match os {
            TargetOs::MacOs => {
                for base in os_app_support_bases(ctx.paths, os) {
                    data_dirs.push(base.join("Block").join("goose"));
                    data_dirs.push(base.join("Goose"));
                }
                for cache_base in os_cache_bases(ctx.paths, os) {
                    cache_dirs.push(cache_base.join("Goose"));
                }
                if let Some(state) = xdg_state_home(ctx.paths) {
                    state_dirs.push(state.join("goose"));
                }
            }
            TargetOs::Linux => {
                if let Some(data) = xdg_data_home(ctx.paths) {
                    data_dirs.push(data.join("goose"));
                }
                if let Some(state) = xdg_state_home(ctx.paths) {
                    state_dirs.push(state.join("goose"));
                }
                if let Some(cache) = xdg_cache_home(ctx.paths) {
                    cache_dirs.push(cache.join("goose"));
                }
            }
            TargetOs::Windows => {
                for base in os_app_support_bases(ctx.paths, os) {
                    data_dirs.push(base.join("Block").join("goose").join("data"));
                }
                if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                    let g = local.join("Block").join("goose");
                    data_dirs.push(g.join("data"));
                    state_dirs.push(g.join("state"));
                    cache_dirs.push(g.join("cache"));
                }
            }
        }
    }

    for state_dir in dedup_paths(state_dirs) {
        let logs = state_dir.join("logs");
        if is_real_dir(&logs) {
            out.push(
                RuleCandidate::new(
                    "agent.goose.state_logs",
                    "Goose state logs",
                    Category::AgentData,
                    RiskTier::SafeRebuildable,
                    logs,
                    CleanStrategy::Trash,
                )
                .with_tags(["agent", "goose", "logs"])
                .with_active_processes(procs),
            );
        }
    }

    for cache_dir in dedup_paths(cache_dirs) {
        if is_real_dir(&cache_dir) {
            out.push(
                RuleCandidate::new(
                    "agent.goose.cache",
                    "Goose cache",
                    Category::AgentData,
                    RiskTier::SafeRebuildable,
                    cache_dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["agent", "goose"])
                .with_active_processes(procs),
            );
        }
    }

    for data_dir in dedup_paths(data_dirs) {
        if !is_real_dir(&data_dir) {
            continue;
        }
        let logs = data_dir.join("logs");
        if is_real_dir(&logs) {
            out.push(
                RuleCandidate::new(
                    "agent.goose.logs",
                    "Goose logs",
                    Category::AgentData,
                    RiskTier::SafeRebuildable,
                    logs,
                    CleanStrategy::Trash,
                )
                .with_tags(["agent", "goose", "logs"])
                .with_active_processes(procs),
            );
        }

        let sessions = data_dir.join("sessions");
        if is_real_dir(&sessions) {
            out.push(
                RuleCandidate::new(
                    "agent.goose.sessions",
                    "Goose agent sessions",
                    Category::AgentData,
                    RiskTier::CautionHistory,
                    sessions,
                    CleanStrategy::Trash,
                )
                .with_tags(["agent", "goose", "history"])
                .with_active_processes(procs)
                .with_selected_by_default(false),
            );
        }
    }
}

/// 1.12 JetBrains IDEs & AI Assistant caches/logs (`~/Library/Caches/JetBrains/*`,
/// `~/Library/Logs/JetBrains/*`, `%LOCALAPPDATA%\JetBrains\*`, `$XDG_CACHE_HOME/JetBrains/*`).
/// Strictly protects IDE config/options (`Application Support/JetBrains`, `%APPDATA%\JetBrains`,
/// `$XDG_CONFIG_HOME/JetBrains`) and Windows `%LOCALAPPDATA%\JetBrains\Toolbox` installed apps.
fn detect_jetbrains(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let procs = [
        "idea",
        "pycharm",
        "webstorm",
        "goland",
        "rustrover",
        "clion",
        "rider",
        "phpstorm",
        "rubymine",
        "datagrip",
        "fleet",
        "studio",
    ];

    let mut cache_roots = Vec::new();
    let mut log_roots = Vec::new();

    match os {
        TargetOs::MacOs => {
            if let Some(home) = ctx.paths.home_dir() {
                cache_roots.push(home.join("Library").join("Caches").join("JetBrains"));
                log_roots.push(home.join("Library").join("Logs").join("JetBrains"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                cache_roots.push(local.join("JetBrains"));
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                cache_roots.push(cache.join("JetBrains"));
            }
        }
    }

    for cache_root in dedup_paths(cache_roots) {
        if !is_real_dir(&cache_root) {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&cache_root) {
            for entry in entries.flatten() {
                let child = entry.path();
                if !is_real_dir(&child) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.')
                    || name.eq_ignore_ascii_case("config")
                    || name.eq_ignore_ascii_case("options")
                    || name.eq_ignore_ascii_case("consentoptions")
                {
                    continue;
                }
                // On Windows, `%LOCALAPPDATA%\JetBrains\Toolbox` hosts installed IDE binaries;
                // only expose its ephemeral `cache` / `logs` subdirs, never the whole Toolbox dir.
                if os == TargetOs::Windows && name.eq_ignore_ascii_case("toolbox") {
                    for (sub, rule_id, label) in [
                        (
                            "cache",
                            "agent.jetbrains.toolbox_cache",
                            "JetBrains Toolbox cache",
                        ),
                        (
                            "logs",
                            "agent.jetbrains.toolbox_logs",
                            "JetBrains Toolbox logs",
                        ),
                    ] {
                        let sub_dir = child.join(sub);
                        if is_real_dir(&sub_dir) {
                            out.push(
                                RuleCandidate::new(
                                    rule_id,
                                    label,
                                    Category::AgentData,
                                    RiskTier::SafeRebuildable,
                                    sub_dir,
                                    CleanStrategy::Trash,
                                )
                                .with_tags(["agent", "jetbrains", "ide-cache"])
                                .with_active_processes(procs),
                            );
                        }
                    }
                    continue;
                }

                out.push(
                    RuleCandidate::new(
                        "agent.jetbrains.cache",
                        format!("JetBrains IDE & AI cache ({name})"),
                        Category::AgentData,
                        RiskTier::SafeRebuildable,
                        child,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["agent", "jetbrains", "ide-cache"])
                    .with_active_processes(procs),
                );
            }
        }
    }

    for log_root in dedup_paths(log_roots) {
        if !is_real_dir(&log_root) {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&log_root) {
            for entry in entries.flatten() {
                let child = entry.path();
                if !is_real_dir(&child) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') {
                    continue;
                }
                out.push(
                    RuleCandidate::new(
                        "agent.jetbrains.logs",
                        format!("JetBrains IDE logs ({name})"),
                        Category::AgentData,
                        RiskTier::SafeRebuildable,
                        child,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["agent", "jetbrains", "logs"])
                    .with_active_processes(procs),
                );
            }
        }
    }
}

fn emit_ide_caches(
    ide_dir: &Path,
    subdirs: &[&str],
    rule_id: &str,
    ide_label: &str,
    tags: &[&str],
    procs: &[&str],
    out: &mut Vec<RuleCandidate>,
) {
    if !is_real_dir(ide_dir) {
        return;
    }
    for sub in subdirs {
        let dir = ide_dir.join(sub);
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    rule_id,
                    format!("{ide_label} {sub}"),
                    Category::AgentData,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(tags.iter().copied())
                .with_active_processes(procs.iter().copied()),
            );
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum WorkspaceStorageStatus {
    Orphaned(PathBuf),
    Active,
}

/// Inspects a VS Code / Cursor `workspaceStorage/<hash>` directory's `workspace.json`.
/// Only marks it `Orphaned` when `workspace.json` explicitly points to a local `file://`
/// path that no longer exists on disk (never misclassifies remote SSH/WSL URIs).
fn inspect_workspace_storage_dir(ws_dir: &Path) -> WorkspaceStorageStatus {
    let ws_json = ws_dir.join("workspace.json");
    let Ok(raw) = fs::read_to_string(&ws_json) else {
        return WorkspaceStorageStatus::Active;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return WorkspaceStorageStatus::Active;
    };

    let uri = val
        .get("folder")
        .and_then(Value::as_str)
        .or_else(|| val.get("workspace").and_then(Value::as_str));

    let Some(uri) = uri else {
        return WorkspaceStorageStatus::Active;
    };

    let Some(local_path) = parse_local_file_uri(uri) else {
        // Remote URI (`vscode-remote://`, `vscode-vfs://`, etc.) — treat as active.
        return WorkspaceStorageStatus::Active;
    };

    if exists_no_follow(&local_path) {
        WorkspaceStorageStatus::Active
    } else {
        WorkspaceStorageStatus::Orphaned(local_path)
    }
}

/// Decodes a `file://` URI into a local `PathBuf`, returning `None` for non-local schemes.
pub(crate) fn parse_local_file_uri(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let path_part = if let Some(after_localhost) = rest.strip_prefix("localhost/") {
        format!("/{after_localhost}")
    } else if rest.starts_with('/') {
        rest.to_string()
    } else {
        return None;
    };

    let decoded = percent_decode(&path_part);

    // Handle Windows drive paths formatted as `/C:/Users/...` or `/c:/Users/...`.
    let bytes = decoded.as_bytes();
    if bytes.len() >= 3 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() && bytes[2] == b':' {
        return Some(PathBuf::from(&decoded[1..]));
    }

    Some(PathBuf::from(decoded))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Resolves the main repository root for a linked git worktree by reading its `.git` file
/// (`gitdir: /path/to/main/.git/worktrees/<name>`).
pub(crate) fn resolve_git_worktree_main_repo(wt_path: &Path) -> Option<PathBuf> {
    let dot_git = wt_path.join(".git");
    if !is_real_file(&dot_git) {
        return None;
    }
    let content = fs::read_to_string(&dot_git).ok()?;
    let raw_gitdir = content
        .lines()
        .find_map(|line| line.trim().strip_prefix("gitdir:"))
        .map(str::trim)?;
    if raw_gitdir.is_empty() {
        return None;
    }
    let gitdir_path = PathBuf::from(raw_gitdir);
    let resolved_gitdir = if gitdir_path.is_absolute() {
        gitdir_path
    } else {
        wt_path.join(gitdir_path)
    };
    let canonical = dunce::canonicalize(&resolved_gitdir).unwrap_or(resolved_gitdir);
    // Expected: <main_repo>/.git/worktrees/<worktree_name>
    let worktrees_parent = canonical.parent()?;
    if worktrees_parent.file_name().and_then(|n| n.to_str()) != Some("worktrees") {
        return None;
    }
    let git_common_dir = worktrees_parent.parent()?;
    if git_common_dir.file_name().and_then(|n| n.to_str()) == Some(".git") {
        git_common_dir.parent().map(Path::to_path_buf)
    } else {
        // Bare repository worktree layout
        Some(git_common_dir.to_path_buf())
    }
}

/// Builds a safe `DelegateCli` strategy for `git worktree remove` (NEVER uses `--force`).
pub(crate) fn build_git_worktree_remove_strategy(
    main_repo: Option<&Path>,
    wt_path: &Path,
) -> CleanStrategy {
    let wt_str = dunce::simplified(wt_path).to_string_lossy().into_owned();
    if let Some(repo) = main_repo {
        let repo_str = dunce::simplified(repo).to_string_lossy().into_owned();
        CleanStrategy::DelegateCli {
            program: "git".to_string(),
            args: vec![
                "-C".to_string(),
                repo_str.clone(),
                "worktree".to_string(),
                "remove".to_string(),
                wt_str.clone(),
            ],
            preview_cmd: format!("git -C {repo_str} worktree remove {wt_str}"),
        }
    } else {
        CleanStrategy::DelegateCli {
            program: "git".to_string(),
            args: vec!["worktree".to_string(), "remove".to_string(), wt_str.clone()],
            preview_cmd: format!("git worktree remove {wt_str}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, SystemTime};

    use cleaner_core::{AppConfig, MountGuard, ScanOptions, StaticPathProvider};
    #[allow(deprecated)]
    use filetime::{FileTime, set_file_mtime};
    use tempfile::TempDir;

    use super::*;

    fn test_ctx<'a>(
        paths: &'a StaticPathProvider,
        config: &'a AppConfig,
        options: &'a ScanOptions,
        mount_guard: &'a MountGuard,
        cancel: &'a Arc<AtomicBool>,
    ) -> DiscoveryContext<'a> {
        DiscoveryContext {
            paths,
            config,
            options,
            mount_guard,
            cancel,
        }
    }

    #[test]
    #[allow(deprecated)]
    fn antigravity_recent_vs_aged_brain_and_protected_files() {
        let tmp = TempDir::new().unwrap();
        let provider = StaticPathProvider::from_root(tmp.path());
        let ag_root = provider.home.join(".gemini").join("antigravity");

        // Browser recording (T1)
        let rec_dir = ag_root.join("browser_recordings").join("rec-1");
        fs::create_dir_all(&rec_dir).unwrap();
        fs::write(rec_dir.join("frame.webp"), b"img").unwrap();

        // Recent brain session -> should emit scratch/.tempmediaStorage/logs as T1, NOT whole brain dir
        let recent_brain = ag_root.join("brain").join("recent-uuid");
        fs::create_dir_all(recent_brain.join("scratch")).unwrap();
        fs::create_dir_all(recent_brain.join(".tempmediaStorage")).unwrap();
        fs::create_dir_all(recent_brain.join(".system_generated").join("logs")).unwrap();
        fs::write(recent_brain.join("scratch").join("tmp.txt"), b"x").unwrap();

        // Aged brain session (15 days old) -> should emit whole brain dir as T2, NOT child scratch separately
        let aged_brain = ag_root.join("brain").join("aged-uuid");
        fs::create_dir_all(aged_brain.join("scratch")).unwrap();
        let aged_file = aged_brain.join("scratch").join("old.txt");
        fs::write(&aged_file, b"old").unwrap();
        let fifteen_days_ago =
            FileTime::from_system_time(SystemTime::now() - Duration::from_secs(15 * 86_400));
        set_file_mtime(&aged_file, fifteen_days_ago).unwrap();
        set_file_mtime(aged_brain.join("scratch"), fifteen_days_ago).unwrap();
        set_file_mtime(&aged_brain, fifteen_days_ago).unwrap();

        // Conversations: one recent, one aged
        let conv_dir = ag_root.join("conversations");
        fs::create_dir_all(&conv_dir).unwrap();
        let recent_pb = conv_dir.join("active.pb");
        let aged_pb = conv_dir.join("old.pb");
        fs::write(&recent_pb, b"active").unwrap();
        fs::write(&aged_pb, b"old").unwrap();
        set_file_mtime(&aged_pb, fifteen_days_ago).unwrap();

        // Ephemeral caches & protected files
        fs::create_dir_all(ag_root.join("browser_sandbox")).unwrap();
        fs::create_dir_all(ag_root.join("code_tracker")).unwrap();
        fs::create_dir_all(ag_root.join("implicit")).unwrap();
        fs::create_dir_all(ag_root.join("knowledge")).unwrap();
        fs::create_dir_all(ag_root.join("skills")).unwrap();
        fs::write(ag_root.join("mcp_config.json"), b"{}").unwrap();
        fs::write(ag_root.join("GEMINI.md"), b"# rules").unwrap();

        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = AgentDataDetector::for_os(TargetOs::MacOs).detect(&ctx);
        let by_path = |p: &Path| items.iter().find(|c| c.path == p);

        assert_eq!(
            by_path(&rec_dir).unwrap().risk_tier,
            RiskTier::SafeRebuildable
        );
        assert!(by_path(&recent_brain).is_none());
        assert_eq!(
            by_path(&recent_brain.join("scratch")).unwrap().risk_tier,
            RiskTier::SafeRebuildable
        );
        assert_eq!(
            by_path(&recent_brain.join(".tempmediaStorage"))
                .unwrap()
                .risk_tier,
            RiskTier::SafeRebuildable
        );
        assert_eq!(
            by_path(&recent_brain.join(".system_generated").join("logs"))
                .unwrap()
                .risk_tier,
            RiskTier::SafeRebuildable
        );

        // Aged brain emitted once as whole T2 dir, without double-counting child scratch
        assert_eq!(
            by_path(&aged_brain).unwrap().risk_tier,
            RiskTier::CautionHistory
        );
        assert!(by_path(&aged_brain.join("scratch")).is_none());

        // Conversations: only aged .pb emitted
        assert!(by_path(&recent_pb).is_none());
        assert_eq!(
            by_path(&aged_pb).unwrap().risk_tier,
            RiskTier::CautionHistory
        );

        // Protected items never emitted
        assert!(by_path(&ag_root.join("knowledge")).is_none());
        assert!(by_path(&ag_root.join("skills")).is_none());
        assert!(by_path(&ag_root.join("mcp_config.json")).is_none());
        assert!(by_path(&ag_root.join("GEMINI.md")).is_none());
    }

    #[test]
    fn claude_code_scans_per_file_jsonl_and_protects_memory_and_root_json() {
        let tmp = TempDir::new().unwrap();
        let custom_claude = tmp.path().join("custom-claude");
        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("CLAUDE_CONFIG_DIR", custom_claude.to_string_lossy());

        fs::create_dir_all(custom_claude.join("debug")).unwrap();
        fs::create_dir_all(custom_claude.join("plugins").join("cache")).unwrap();
        fs::create_dir_all(custom_claude.join("file-history")).unwrap();
        fs::create_dir_all(
            custom_claude
                .join("projects")
                .join("-Users-me-app")
                .join("memory"),
        )
        .unwrap();
        fs::write(
            custom_claude
                .join("projects")
                .join("-Users-me-app")
                .join("memory")
                .join("MEMORY.md"),
            b"precious",
        )
        .unwrap();
        let transcript = custom_claude
            .join("projects")
            .join("-Users-me-app")
            .join("sess-1.jsonl");
        fs::write(&transcript, b"{}\n").unwrap();
        fs::create_dir_all(&provider.home).unwrap();
        fs::write(provider.home.join(".claude.json"), b"{}").unwrap();
        fs::write(custom_claude.join("settings.json"), b"{}").unwrap();
        fs::write(custom_claude.join("history.jsonl"), b"{}\n").unwrap();

        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = AgentDataDetector::for_os(TargetOs::Linux).detect(&ctx);
        assert!(
            items.iter().any(|c| c.path == custom_claude.join("debug")
                && c.risk_tier == RiskTier::SafeRebuildable)
        );
        assert!(
            items
                .iter()
                .any(|c| c.path == custom_claude.join("plugins").join("cache"))
        );
        assert!(
            items
                .iter()
                .any(|c| c.path == custom_claude.join("file-history")
                    && c.risk_tier == RiskTier::CautionHistory)
        );
        assert!(
            items
                .iter()
                .any(|c| c.path == transcript && c.risk_tier == RiskTier::CautionHistory)
        );

        // NEVER whole project dir, NEVER memory/, NEVER ~/.claude.json or settings.json
        assert!(
            !items
                .iter()
                .any(|c| c.path == custom_claude.join("projects").join("-Users-me-app"))
        );
        assert!(
            !items
                .iter()
                .any(|c| c.path.to_string_lossy().contains("memory"))
        );
        assert!(
            !items
                .iter()
                .any(|c| c.path == provider.home.join(".claude.json"))
        );
        assert!(
            !items
                .iter()
                .any(|c| c.path == custom_claude.join("settings.json"))
        );
        assert!(
            !items
                .iter()
                .any(|c| c.path == custom_claude.join("history.jsonl"))
        );
    }

    #[test]
    fn cursor_workspace_storage_distinguishes_orphaned_vs_active_and_vacuums_vscdb() {
        let tmp = TempDir::new().unwrap();
        let provider = StaticPathProvider::from_root(tmp.path());
        let cursor_dir = provider
            .home
            .join("Library")
            .join("Application Support")
            .join("Cursor");
        let ws_root = cursor_dir.join("User").join("workspaceStorage");

        let path_to_file_uri = |p: &Path| {
            let normalized = p.to_string_lossy().replace('\\', "/").replace(' ', "%20");
            if normalized.starts_with('/') {
                format!("file://{normalized}")
            } else {
                format!("file:///{normalized}")
            }
        };

        // Existing active project
        let existing_proj = tmp.path().join("my existing project");
        fs::create_dir_all(&existing_proj).unwrap();
        let active_ws = ws_root.join("hash-active");
        fs::create_dir_all(&active_ws).unwrap();
        fs::write(
            active_ws.join("workspace.json"),
            serde_json::json!({ "folder": path_to_file_uri(&existing_proj) }).to_string(),
        )
        .unwrap();

        // Missing orphaned project
        let orphaned_ws = ws_root.join("hash-orphaned");
        fs::create_dir_all(&orphaned_ws).unwrap();
        let missing_proj = tmp.path().join("deleted-project-xyz");
        fs::write(
            orphaned_ws.join("workspace.json"),
            serde_json::json!({ "folder": path_to_file_uri(&missing_proj) }).to_string(),
        )
        .unwrap();

        // Remote SSH workspace should stay Active (T2), never marked orphaned
        let remote_ws = ws_root.join("hash-remote");
        fs::create_dir_all(&remote_ws).unwrap();
        fs::write(
            remote_ws.join("workspace.json"),
            r#"{"folder": "vscode-remote://ssh-remote+prod/home/ubuntu/app"}"#,
        )
        .unwrap();

        // state.vscdb -> T3 VacuumOffline
        let global_storage = cursor_dir.join("User").join("globalStorage");
        fs::create_dir_all(&global_storage).unwrap();
        let state_db = global_storage.join("state.vscdb");
        fs::write(&state_db, vec![0u8; 4096]).unwrap();

        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = AgentDataDetector::for_os(TargetOs::MacOs).detect(&ctx);
        let active_item = items.iter().find(|c| c.path == active_ws).unwrap();
        assert_eq!(active_item.risk_tier, RiskTier::CautionHistory);

        let orphan_item = items.iter().find(|c| c.path == orphaned_ws).unwrap();
        assert_eq!(orphan_item.risk_tier, RiskTier::SafeRebuildable);

        let remote_item = items.iter().find(|c| c.path == remote_ws).unwrap();
        assert_eq!(remote_item.risk_tier, RiskTier::CautionHistory);

        let db_item = items.iter().find(|c| c.path == state_db).unwrap();
        assert_eq!(db_item.risk_tier, RiskTier::HighRiskExternal);
        assert_eq!(
            db_item.strategy,
            CleanStrategy::VacuumOffline {
                guidance_key: "cursor_state_vscdb_vacuum".to_string()
            }
        );
        assert_eq!(db_item.precomputed_size.unwrap().reclaimable_now_bytes, 0);
        assert_eq!(db_item.precomputed_size.unwrap().logical_bytes, 4096);
    }

    #[test]
    fn cline_roo_codex_opencode_zed_aider_discovered_and_protected() {
        let tmp = TempDir::new().unwrap();
        let codex_home = tmp.path().join("codex-home");
        let opencode_data = tmp.path().join("opencode-data");
        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("CODEX_HOME", codex_home.to_string_lossy())
            .with_env("OPENCODE_DATA_DIR", opencode_data.to_string_lossy());

        // Cline under VS Code + Roo Code under Cursor
        let cline_root = provider
            .home
            .join("Library")
            .join("Application Support")
            .join("Code")
            .join("User")
            .join("globalStorage")
            .join("saoudrizwan.claude-dev");
        fs::create_dir_all(cline_root.join("puppeteer")).unwrap();
        fs::create_dir_all(cline_root.join("checkpoints")).unwrap();
        fs::create_dir_all(cline_root.join("tasks").join("1700000000")).unwrap();
        fs::create_dir_all(cline_root.join("settings")).unwrap();

        let roo_root = provider
            .home
            .join("Library")
            .join("Application Support")
            .join("Cursor")
            .join("User")
            .join("globalStorage")
            .join("rooveterinaryinc.roo-cline");
        fs::create_dir_all(roo_root.join("checkpoints")).unwrap();

        // Codex CLI
        fs::create_dir_all(codex_home.join("log")).unwrap();
        fs::create_dir_all(codex_home.join("sessions")).unwrap();
        fs::create_dir_all(codex_home.join("worktrees").join("wt-1")).unwrap();
        fs::write(codex_home.join("auth.json"), b"{}").unwrap();

        // OpenCode
        fs::create_dir_all(&opencode_data).unwrap();
        fs::write(opencode_data.join("opencode.db"), b"sqlite").unwrap();
        fs::write(opencode_data.join("auth.json"), b"{}").unwrap();

        // Zed
        let zed_db_dir = provider
            .home
            .join("Library")
            .join("Application Support")
            .join("Zed")
            .join("db")
            .join("0-stable");
        fs::create_dir_all(&zed_db_dir).unwrap();
        fs::write(zed_db_dir.join("db.sqlite"), b"sqlite").unwrap();

        // Aider inside scan root
        let proj = provider.home.join("Projects").join("aider-app");
        fs::create_dir_all(proj.join(".git")).unwrap();
        fs::create_dir_all(proj.join(".aider.tags.cache.v4")).unwrap();
        fs::write(proj.join(".aider.chat.history.md"), b"hi").unwrap();
        fs::write(proj.join(".aider.conf.yml"), b"model: x").unwrap();

        let mut cfg = AppConfig::default_for_provider(&provider);
        cfg.scan_roots = vec![provider.home.join("Projects")];
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = AgentDataDetector::for_os(TargetOs::MacOs).detect(&ctx);

        assert!(
            items.iter().any(|c| c.path == cline_root.join("puppeteer")
                && c.risk_tier == RiskTier::SafeRebuildable)
        );
        assert!(
            items
                .iter()
                .any(|c| c.path == cline_root.join("checkpoints")
                    && c.risk_tier == RiskTier::CautionHistory)
        );
        assert!(
            items
                .iter()
                .any(|c| c.path == cline_root.join("tasks").join("1700000000"))
        );
        assert!(!items.iter().any(|c| c.path == cline_root.join("settings")));
        assert!(items.iter().any(|c| c.path == roo_root.join("checkpoints")));

        let codex_wt = items
            .iter()
            .find(|c| c.path == codex_home.join("worktrees").join("wt-1"))
            .unwrap();
        assert_eq!(codex_wt.risk_tier, RiskTier::HighRiskExternal);
        assert!(
            matches!(codex_wt.strategy, CleanStrategy::DelegateCli { ref program, .. } if program == "git")
        );
        assert!(!items.iter().any(|c| c.path == codex_home.join("auth.json")));

        let oc_db = items
            .iter()
            .find(|c| c.path == opencode_data.join("opencode.db"))
            .unwrap();
        assert!(matches!(
            oc_db.strategy,
            CleanStrategy::VacuumOffline { .. }
        ));

        let zed_db = items
            .iter()
            .find(|c| c.path == zed_db_dir.join("db.sqlite"))
            .unwrap();
        assert!(matches!(
            zed_db.strategy,
            CleanStrategy::VacuumOffline { .. }
        ));

        assert!(
            items
                .iter()
                .any(|c| c.path == proj.join(".aider.tags.cache.v4")
                    && c.risk_tier == RiskTier::SafeRebuildable)
        );
        assert!(
            items
                .iter()
                .any(|c| c.path == proj.join(".aider.chat.history.md")
                    && c.risk_tier == RiskTier::CautionHistory)
        );
        assert!(!items.iter().any(|c| c.path == proj.join(".aider.conf.yml")));
    }

    #[test]
    fn windsurf_copilot_and_goose_discovered_while_protecting_configs() {
        let tmp = TempDir::new().unwrap();
        let goose_root = tmp.path().join("goose-root");
        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("GOOSE_PATH_ROOT", goose_root.to_string_lossy());

        // Windsurf
        let ws_codeium = provider.home.join(".codeium").join("windsurf");
        fs::create_dir_all(ws_codeium.join("implicit")).unwrap();
        fs::create_dir_all(ws_codeium.join("cascade")).unwrap();
        fs::create_dir_all(ws_codeium.join("memories")).unwrap();
        fs::write(ws_codeium.join("mcp_config.json"), b"{}").unwrap();

        // GitHub Copilot (IDE + CLI)
        let copilot_ide = provider
            .home
            .join("Library")
            .join("Application Support")
            .join("Code")
            .join("User")
            .join("globalStorage")
            .join("github.copilot-chat");
        fs::create_dir_all(copilot_ide.join("workspace-chunks")).unwrap();
        let copilot_cli = provider.home.join(".copilot");
        fs::create_dir_all(copilot_cli.join("logs")).unwrap();
        fs::create_dir_all(copilot_cli.join("session-state")).unwrap();
        fs::write(copilot_cli.join("config.json"), b"{}").unwrap();
        fs::create_dir_all(provider.home.join(".config").join("github-copilot")).unwrap();
        fs::write(
            provider
                .home
                .join(".config")
                .join("github-copilot")
                .join("hosts.json"),
            b"{}",
        )
        .unwrap();

        // Goose via GOOSE_PATH_ROOT
        fs::create_dir_all(goose_root.join("state").join("logs")).unwrap();
        fs::create_dir_all(goose_root.join("data").join("sessions")).unwrap();
        fs::create_dir_all(goose_root.join("config")).unwrap();
        fs::write(goose_root.join("config").join("secrets.yaml"), b"k: v").unwrap();

        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = AgentDataDetector::for_os(TargetOs::MacOs).detect(&ctx);

        assert!(
            items.iter().any(|c| c.path == ws_codeium.join("implicit")
                && c.risk_tier == RiskTier::SafeRebuildable)
        );
        assert!(items.iter().any(
            |c| c.path == ws_codeium.join("cascade") && c.risk_tier == RiskTier::CautionHistory
        ));
        assert!(!items.iter().any(|c| c.path == ws_codeium.join("memories")));
        assert!(
            !items
                .iter()
                .any(|c| c.path == ws_codeium.join("mcp_config.json"))
        );

        assert!(
            items
                .iter()
                .any(|c| c.path == copilot_ide.join("workspace-chunks"))
        );
        assert!(items.iter().any(|c| c.path == copilot_cli.join("logs")));
        assert!(
            items
                .iter()
                .any(|c| c.path == copilot_cli.join("session-state")
                    && c.risk_tier == RiskTier::CautionHistory)
        );
        assert!(
            !items
                .iter()
                .any(|c| c.path == copilot_cli.join("config.json"))
        );
        assert!(
            !items
                .iter()
                .any(|c| c.path.to_string_lossy().contains("hosts.json"))
        );

        assert!(
            items
                .iter()
                .any(|c| c.path == goose_root.join("state").join("logs")
                    && c.risk_tier == RiskTier::SafeRebuildable)
        );
        assert!(
            items
                .iter()
                .any(|c| c.path == goose_root.join("data").join("sessions")
                    && c.risk_tier == RiskTier::CautionHistory)
        );
        assert!(
            !items
                .iter()
                .any(|c| c.path.to_string_lossy().contains("secrets.yaml"))
        );
    }

    #[test]
    #[allow(deprecated)]
    fn antigravity_brain_steps_and_per_session_browser_sandbox_non_overlapping() {
        let tmp = TempDir::new().unwrap();
        let provider = StaticPathProvider::from_root(tmp.path());
        let ag_root = provider.home.join(".gemini").join("antigravity");

        // Recent session: root/depth-1/depth-2 are aged 15 days, ONLY depth-3 step file is fresh!
        // Depth-3 mtime bump MUST keep this session recent (emitting T1 ephemeral subpaths, NOT T2 whole dir).
        let active_session = ag_root.join("brain").join("active-by-step");
        let steps_dir = active_session.join(".system_generated").join("steps");
        let per_session_sandbox = active_session.join("browser_sandbox");
        fs::create_dir_all(&steps_dir).unwrap();
        fs::create_dir_all(&per_session_sandbox).unwrap();
        let fresh_step = steps_dir.join("step-99.json");
        fs::write(&fresh_step, b"{}").unwrap();
        fs::write(per_session_sandbox.join("profile.tmp"), b"x").unwrap();

        let fifteen_days_ago =
            FileTime::from_system_time(SystemTime::now() - Duration::from_secs(15 * 86_400));
        set_file_mtime(per_session_sandbox.join("profile.tmp"), fifteen_days_ago).unwrap();
        set_file_mtime(&per_session_sandbox, fifteen_days_ago).unwrap();
        set_file_mtime(&steps_dir, fifteen_days_ago).unwrap();
        set_file_mtime(active_session.join(".system_generated"), fifteen_days_ago).unwrap();
        set_file_mtime(&active_session, fifteen_days_ago).unwrap();

        // Aged session with steps & browser_sandbox -> emits ONLY whole T2 session dir, ZERO overlap!
        let aged_session = ag_root.join("brain").join("aged-with-steps");
        let aged_steps = aged_session.join(".system_generated").join("steps");
        let aged_sandbox = aged_session.join("browser_sandbox");
        fs::create_dir_all(&aged_steps).unwrap();
        fs::create_dir_all(&aged_sandbox).unwrap();
        let old_step = aged_steps.join("step-1.json");
        fs::write(&old_step, b"{}").unwrap();
        set_file_mtime(&old_step, fifteen_days_ago).unwrap();
        set_file_mtime(&aged_steps, fifteen_days_ago).unwrap();
        set_file_mtime(aged_session.join(".system_generated"), fifteen_days_ago).unwrap();
        set_file_mtime(&aged_sandbox, fifteen_days_ago).unwrap();
        set_file_mtime(&aged_session, fifteen_days_ago).unwrap();

        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = AgentDataDetector::for_os(TargetOs::MacOs).detect(&ctx);
        let by_path = |p: &Path| items.iter().find(|c| c.path == p);

        // Active session protected by depth-3 step mtime
        assert!(by_path(&active_session).is_none());
        assert_eq!(
            by_path(&steps_dir).unwrap().risk_tier,
            RiskTier::SafeRebuildable
        );
        assert_eq!(
            by_path(&per_session_sandbox).unwrap().risk_tier,
            RiskTier::SafeRebuildable
        );

        // Aged session emits whole T2 dir and NEVER child steps/sandbox
        assert_eq!(
            by_path(&aged_session).unwrap().risk_tier,
            RiskTier::CautionHistory
        );
        assert!(by_path(&aged_steps).is_none());
        assert!(by_path(&aged_sandbox).is_none());
    }

    #[test]
    fn vscode_insiders_vscodium_antigravity_kiro_trae_full_ide_and_home_rules() {
        let tmp = TempDir::new().unwrap();
        let roaming = tmp.path().join("Roaming");
        let xdg_cfg = tmp.path().join("xdg-cfg");
        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("APPDATA", roaming.to_string_lossy())
            .with_env("XDG_CONFIG_HOME", xdg_cfg.to_string_lossy());

        let path_to_file_uri = |p: &Path| {
            let normalized = p.to_string_lossy().replace('\\', "/").replace(' ', "%20");
            if normalized.starts_with('/') {
                format!("file://{normalized}")
            } else {
                format!("file:///{normalized}")
            }
        };

        let existing_proj = tmp.path().join("alive-repo");
        fs::create_dir_all(&existing_proj).unwrap();
        let missing_proj = tmp.path().join("removed-repo");

        // Populate macOS IDE dirs for VS Code, VS Code Insiders, VSCodium, Antigravity, Kiro, Trae
        let app_support = provider.home.join("Library").join("Application Support");
        for fork in [
            VsCodeFork::Code,
            VsCodeFork::CodeInsiders,
            VsCodeFork::VSCodium,
            VsCodeFork::Antigravity,
            VsCodeFork::Kiro,
            VsCodeFork::Trae,
        ] {
            let ide = app_support.join(fork.dir_name());
            fs::create_dir_all(ide.join("GPUCache")).unwrap();
            let orphan_ws = ide.join("User").join("workspaceStorage").join("h-orphan");
            let active_ws = ide.join("User").join("workspaceStorage").join("h-active");
            fs::create_dir_all(&orphan_ws).unwrap();
            fs::create_dir_all(&active_ws).unwrap();
            fs::write(
                orphan_ws.join("workspace.json"),
                serde_json::json!({ "folder": path_to_file_uri(&missing_proj) }).to_string(),
            )
            .unwrap();
            fs::write(
                active_ws.join("workspace.json"),
                serde_json::json!({ "folder": path_to_file_uri(&existing_proj) }).to_string(),
            )
            .unwrap();
            let global_storage = ide.join("User").join("globalStorage");
            fs::create_dir_all(&global_storage).unwrap();
            fs::write(global_storage.join("state.vscdb"), vec![1u8; 2048]).unwrap();
        }

        // Home agent data dirs for ~/.kiro & ~/.trae + protected configs
        let kiro_home = provider.home.join(".kiro");
        fs::create_dir_all(kiro_home.join("logs")).unwrap();
        fs::create_dir_all(kiro_home.join("sessions")).unwrap();
        fs::create_dir_all(kiro_home.join("steering")).unwrap();
        fs::write(kiro_home.join("settings.json"), b"{}").unwrap();

        let trae_home = provider.home.join(".trae");
        fs::create_dir_all(trae_home.join("cache")).unwrap();
        fs::create_dir_all(trae_home.join("projects")).unwrap();
        fs::write(trae_home.join("mcp.json"), b"{}").unwrap();

        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = AgentDataDetector::for_os(TargetOs::MacOs).detect(&ctx);
        for fork in [
            VsCodeFork::Code,
            VsCodeFork::CodeInsiders,
            VsCodeFork::VSCodium,
            VsCodeFork::Antigravity,
            VsCodeFork::Kiro,
            VsCodeFork::Trae,
        ] {
            let ide = app_support.join(fork.dir_name());
            assert_eq!(
                items
                    .iter()
                    .find(|c| c.path == ide.join("GPUCache"))
                    .unwrap()
                    .risk_tier,
                RiskTier::SafeRebuildable
            );
            assert_eq!(
                items
                    .iter()
                    .find(|c| c.path == ide.join("User").join("workspaceStorage").join("h-orphan"))
                    .unwrap()
                    .risk_tier,
                RiskTier::SafeRebuildable
            );
            assert_eq!(
                items
                    .iter()
                    .find(|c| c.path == ide.join("User").join("workspaceStorage").join("h-active"))
                    .unwrap()
                    .risk_tier,
                RiskTier::CautionHistory
            );
            let db = items
                .iter()
                .find(|c| c.path == ide.join("User").join("globalStorage").join("state.vscdb"))
                .unwrap();
            assert_eq!(db.risk_tier, RiskTier::HighRiskExternal);
            assert_eq!(
                db.strategy,
                CleanStrategy::VacuumOffline {
                    guidance_key: "sqlite_vacuum_offline".to_string()
                }
            );
            assert_eq!(db.precomputed_size.unwrap().reclaimable_now_bytes, 0);
        }

        // Kiro & Trae home data discovered while protecting configs/steering
        assert_eq!(
            items
                .iter()
                .find(|c| c.path == kiro_home.join("logs"))
                .unwrap()
                .risk_tier,
            RiskTier::SafeRebuildable
        );
        assert_eq!(
            items
                .iter()
                .find(|c| c.path == kiro_home.join("sessions"))
                .unwrap()
                .risk_tier,
            RiskTier::CautionHistory
        );
        assert!(!items.iter().any(|c| c.path == kiro_home.join("steering")));
        assert!(
            !items
                .iter()
                .any(|c| c.path == kiro_home.join("settings.json"))
        );

        assert_eq!(
            items
                .iter()
                .find(|c| c.path == trae_home.join("cache"))
                .unwrap()
                .risk_tier,
            RiskTier::SafeRebuildable
        );
        assert_eq!(
            items
                .iter()
                .find(|c| c.path == trae_home.join("projects"))
                .unwrap()
                .risk_tier,
            RiskTier::CautionHistory
        );
        assert!(!items.iter().any(|c| c.path == trae_home.join("mcp.json")));

        // Verify Windows & Linux Kiro/Trae paths resolve too
        let win_kiro = roaming.join("Kiro").join("Cache");
        fs::create_dir_all(&win_kiro).unwrap();
        let win_items = AgentDataDetector::for_os(TargetOs::Windows).detect(&ctx);
        assert!(win_items.iter().any(|c| c.path == win_kiro));

        let lin_trae = xdg_cfg.join("Trae").join("Cache");
        fs::create_dir_all(&lin_trae).unwrap();
        let lin_items = AgentDataDetector::for_os(TargetOs::Linux).detect(&ctx);
        assert!(lin_items.iter().any(|c| c.path == lin_trae));
    }

    #[test]
    fn gemini_cli_tmp_discovered_while_protecting_oauth_and_settings() {
        let tmp = TempDir::new().unwrap();
        let provider = StaticPathProvider::from_root(tmp.path());
        let gemini_dir = provider.home.join(".gemini");
        let gemini_tmp = gemini_dir.join("tmp");
        fs::create_dir_all(&gemini_tmp).unwrap();
        fs::write(gemini_tmp.join("session.tmp"), b"scratch").unwrap();
        fs::write(gemini_dir.join("settings.json"), b"{}").unwrap();
        fs::write(gemini_dir.join("oauth_creds.json"), b"{\"token\":\"x\"}").unwrap();
        fs::write(gemini_dir.join("GEMINI.md"), b"# user rules").unwrap();

        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = AgentDataDetector::for_os(TargetOs::MacOs).detect(&ctx);
        let tmp_item = items.iter().find(|c| c.path == gemini_tmp).unwrap();
        assert_eq!(tmp_item.rule_id, "agent.gemini_cli.tmp");
        assert_eq!(tmp_item.risk_tier, RiskTier::SafeRebuildable);

        assert!(!items.iter().any(|c| c.path == gemini_dir));
        assert!(
            !items
                .iter()
                .any(|c| c.path == gemini_dir.join("settings.json"))
        );
        assert!(
            !items
                .iter()
                .any(|c| c.path == gemini_dir.join("oauth_creds.json"))
        );
        assert!(!items.iter().any(|c| c.path == gemini_dir.join("GEMINI.md")));
    }

    #[test]
    fn jetbrains_caches_and_logs_discovered_cross_os_protecting_config_and_win_toolbox() {
        let tmp = TempDir::new().unwrap();
        let local_app = tmp.path().join("LocalAppData");
        let roaming = tmp.path().join("Roaming");
        let xdg_cache = tmp.path().join("xdg-cache");
        let xdg_config = tmp.path().join("xdg-config");
        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("LOCALAPPDATA", local_app.to_string_lossy())
            .with_env("APPDATA", roaming.to_string_lossy())
            .with_env("XDG_CACHE_HOME", xdg_cache.to_string_lossy())
            .with_env("XDG_CONFIG_HOME", xdg_config.to_string_lossy());

        // macOS
        let mac_cache = provider
            .home
            .join("Library")
            .join("Caches")
            .join("JetBrains")
            .join("RustRover2025.1");
        let mac_logs = provider
            .home
            .join("Library")
            .join("Logs")
            .join("JetBrains")
            .join("RustRover2025.1");
        let mac_cfg = provider
            .home
            .join("Library")
            .join("Application Support")
            .join("JetBrains")
            .join("RustRover2025.1");
        fs::create_dir_all(&mac_cache).unwrap();
        fs::create_dir_all(&mac_logs).unwrap();
        fs::create_dir_all(&mac_cfg).unwrap();

        // Windows
        let win_idea = local_app.join("JetBrains").join("IntelliJIdea2025.1");
        let win_toolbox_apps = local_app.join("JetBrains").join("Toolbox").join("apps");
        let win_toolbox_cache = local_app.join("JetBrains").join("Toolbox").join("cache");
        let win_cfg = roaming
            .join("JetBrains")
            .join("IntelliJIdea2025.1")
            .join("options");
        fs::create_dir_all(&win_idea).unwrap();
        fs::create_dir_all(&win_toolbox_apps).unwrap();
        fs::create_dir_all(&win_toolbox_cache).unwrap();
        fs::create_dir_all(&win_cfg).unwrap();

        // Linux
        let lin_pycharm = xdg_cache.join("JetBrains").join("PyCharm2025.1");
        let lin_cfg = xdg_config.join("JetBrains").join("PyCharm2025.1");
        fs::create_dir_all(&lin_pycharm).unwrap();
        fs::create_dir_all(&lin_cfg).unwrap();

        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let mac_items = AgentDataDetector::for_os(TargetOs::MacOs).detect(&ctx);
        assert!(
            mac_items
                .iter()
                .any(|c| c.path == mac_cache && c.risk_tier == RiskTier::SafeRebuildable)
        );
        assert!(
            mac_items
                .iter()
                .any(|c| c.path == mac_logs && c.risk_tier == RiskTier::SafeRebuildable)
        );
        assert!(!mac_items.iter().any(|c| c.path == mac_cfg));

        let win_items = AgentDataDetector::for_os(TargetOs::Windows).detect(&ctx);
        assert!(
            win_items
                .iter()
                .any(|c| c.path == win_idea && c.risk_tier == RiskTier::SafeRebuildable)
        );
        assert!(win_items.iter().any(|c| c.path == win_toolbox_cache));
        assert!(
            !win_items
                .iter()
                .any(|c| c.path == local_app.join("JetBrains").join("Toolbox"))
        );
        assert!(!win_items.iter().any(|c| c.path == win_toolbox_apps));
        assert!(
            !win_items
                .iter()
                .any(|c| c.path == roaming.join("JetBrains").join("IntelliJIdea2025.1"))
        );

        let lin_items = AgentDataDetector::for_os(TargetOs::Linux).detect(&ctx);
        assert!(
            lin_items
                .iter()
                .any(|c| c.path == lin_pycharm && c.risk_tier == RiskTier::SafeRebuildable)
        );
        assert!(!lin_items.iter().any(|c| c.path == lin_cfg));
    }
}
