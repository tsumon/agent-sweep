//! Stage 7b `PlanExecutor`: verifies SHA-256 plan integrity, re-verifies TOCTOU identity
//! and all 7 safety stages before every action, writes crash-safe `"started"` + terminal
//! audit journal entries, executes safe OS Trash / opt-in Permanent Delete / allowlisted CLI.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use cleaner_core::{
    AuditEntry, Category, CleanStrategy, Clock, CoreError, CoreResult, DeleteMode,
    ExecutionItemResult, ExecutionItemStatus, ExecutionReport, PathProvider, PlanItem,
    PlanManifest, RealPathProvider, RuleCandidate, SafetyEvaluator, SystemClock,
    is_symlink_or_reparse_point, metadata_mtime_ms,
};
use uuid::Uuid;

use crate::guards::{
    RecycleBinPreflight, check_forbidden_path, check_os_flags, preflight_windows_recycle_bin,
    verify_toctou,
};
use crate::journal::AuditJournal;
use crate::planner::infer_active_processes;

/// Strict executable allowlist for `CleanStrategy::DelegateCli`.
/// Commands are spawned directly via `std::process::Command` without a shell.
pub const ALLOWED_CLI_PROGRAMS: &[&str] = &[
    "docker", "ollama", "pnpm", "uv", "go", "brew", "git", "xcrun", "npm", "yarn", "pip",
];

/// Default subprocess timeout for delegated CLI commands (2 minutes).
pub const DEFAULT_CLI_TIMEOUT: Duration = Duration::from_secs(120);

type TrashHandler = Arc<dyn Fn(&Path) -> Result<Option<String>, String> + Send + Sync>;
type PreExecuteHook = Arc<dyn Fn() + Send + Sync>;

/// Executes an approved `PlanManifest` with full TOCTOU verification, 7-stage safety
/// re-evaluation, append-only audit journaling, and fail-closed deletion semantics.
pub struct PlanExecutor {
    evaluator: Arc<dyn SafetyEvaluator>,
    journal: AuditJournal,
    paths: Arc<dyn PathProvider>,
    clock: Arc<dyn Clock>,
    cli_timeout: Duration,
    trash_override: Option<TrashHandler>,
    pre_execute_hook: Option<PreExecuteHook>,
}

impl PlanExecutor {
    /// Creates a production `PlanExecutor` backed by the provided `SafetyEvaluator` and `AuditJournal`.
    pub fn new(evaluator: Arc<dyn SafetyEvaluator>, journal: AuditJournal) -> Self {
        Self {
            evaluator,
            journal,
            paths: Arc::new(RealPathProvider),
            clock: Arc::new(SystemClock),
            cli_timeout: DEFAULT_CLI_TIMEOUT,
            trash_override: None,
            pre_execute_hook: None,
        }
    }

    /// Creates a `PlanExecutor` wired to a [`crate::DefaultSafetyEvaluator`] whose process
    /// snapshot cache is invalidated immediately before every `execute_plan` run.
    pub fn with_default_evaluator(
        evaluator: Arc<crate::DefaultSafetyEvaluator>,
        journal: AuditJournal,
    ) -> Self {
        let hook_eval = Arc::clone(&evaluator);
        Self {
            evaluator,
            journal,
            paths: Arc::new(RealPathProvider),
            clock: Arc::new(SystemClock),
            cli_timeout: DEFAULT_CLI_TIMEOUT,
            trash_override: None,
            pre_execute_hook: Some(Arc::new(move || hook_eval.invalidate_process_cache())),
        }
    }

    /// Injects a custom [`PathProvider`] (used in isolated `TempDir` tests).
    pub fn with_paths(mut self, paths: Arc<dyn PathProvider>) -> Self {
        self.paths = paths;
        self
    }

    /// Injects a custom [`Clock`] for deterministic timestamps.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Overrides the subprocess timeout for `CleanStrategy::DelegateCli`.
    pub fn with_cli_timeout(mut self, timeout: Duration) -> Self {
        self.cli_timeout = timeout;
        self
    }

    /// Injects a custom trash handler so tests can verify trash execution end-to-end
    /// without mutating the host user's real OS Trash.
    pub fn with_trash_handler<F>(mut self, handler: F) -> Self
    where
        F: Fn(&Path) -> Result<Option<String>, String> + Send + Sync + 'static,
    {
        self.trash_override = Some(Arc::new(handler));
        self
    }

    /// Executes an approved `PlanManifest`.
    ///
    /// Fails closed before touching any file if:
    /// - `plan.verify_sha256()` returns `false` (tampered or missing digest), or
    /// - any executable permanent deletion is requested while `confirm_permanent == false`.
    pub fn execute_plan(
        &self,
        plan: &PlanManifest,
        confirm_permanent: bool,
    ) -> CoreResult<ExecutionReport> {
        if !plan.verify_sha256()? {
            return Err(CoreError::Other(
                "PlanManifest SHA-256 verification failed; refusing to execute tampered or unsigned plan"
                    .to_string(),
            ));
        }

        let requires_permanent_confirmation = plan.mode == DeleteMode::Permanent
            || plan.items.iter().any(|item| {
                !item.safety.is_blocked()
                    && !matches!(
                        item.strategy,
                        CleanStrategy::VacuumOffline { .. } | CleanStrategy::AdvisoryOnly { .. }
                    )
                    && (item.mode == DeleteMode::Permanent
                        || matches!(item.strategy, CleanStrategy::PermanentOptIn))
            });

        if requires_permanent_confirmation && !confirm_permanent {
            return Err(CoreError::Other(
                "Permanent deletion requires explicit confirm_permanent = true".to_string(),
            ));
        }

        if let Some(ref hook) = self.pre_execute_hook {
            hook();
        }

        let run_id = Uuid::new_v4().to_string();
        let mut results = Vec::with_capacity(plan.items.len());
        let mut freed_bytes: u64 = 0;
        let mut succeeded_count: usize = 0;
        let mut skipped_count: usize = 0;
        let mut failed_count: usize = 0;

        for item in &plan.items {
            let outcome = self.execute_single_item(&run_id, plan.mode, item, confirm_permanent)?;
            match outcome.status {
                ExecutionItemStatus::Trashed
                | ExecutionItemStatus::Deleted
                | ExecutionItemStatus::Delegated => {
                    succeeded_count += 1;
                    freed_bytes = freed_bytes.saturating_add(outcome.freed_bytes);
                }
                ExecutionItemStatus::Skipped => {
                    skipped_count += 1;
                }
                ExecutionItemStatus::Failed => {
                    failed_count += 1;
                }
            }
            results.push(outcome);
        }

        Ok(ExecutionReport {
            run_id,
            plan_id: plan.plan_id.clone(),
            completed_at: self.clock.now_rfc3339(),
            freed_bytes,
            succeeded_count,
            skipped_count,
            failed_count,
            results,
        })
    }

    fn execute_single_item(
        &self,
        run_id: &str,
        plan_mode: DeleteMode,
        item: &PlanItem,
        confirm_permanent: bool,
    ) -> CoreResult<ExecutionItemResult> {
        let path_str = dunce::simplified(&item.canonical_path)
            .to_string_lossy()
            .into_owned();

        // 1. Non-destructive advisory strategies ALWAYS skip with guidance.
        match &item.strategy {
            CleanStrategy::VacuumOffline { guidance_key } => {
                let note = format!(
                    "Offline VACUUM required (guidance: {guidance_key}). Close the owning application and run VACUUM manually."
                );
                self.record_audit(
                    run_id,
                    "vacuumOffline",
                    &path_str,
                    &item.rule_id,
                    0,
                    "skipped",
                    None,
                    None,
                )?;
                return Ok(ExecutionItemResult {
                    item_id: item.item_id.clone(),
                    path: path_str,
                    status: ExecutionItemStatus::Skipped,
                    freed_bytes: 0,
                    error: None,
                    cli_output: Some(note),
                });
            }
            CleanStrategy::AdvisoryOnly { guidance_key } => {
                let note = format!(
                    "Advisory-only target (guidance: {guidance_key}). Manual compaction or review required; file was not modified."
                );
                self.record_audit(
                    run_id,
                    "advisoryOnly",
                    &path_str,
                    &item.rule_id,
                    0,
                    "skipped",
                    None,
                    None,
                )?;
                return Ok(ExecutionItemResult {
                    item_id: item.item_id.clone(),
                    path: path_str,
                    status: ExecutionItemStatus::Skipped,
                    freed_bytes: 0,
                    error: None,
                    cli_output: Some(note),
                });
            }
            _ => {}
        }

        // 2. Skip items already blocked in the plan manifest.
        if item.safety.is_blocked() {
            let reason_text = summarize_safety_reasons(&item.safety.reasons);
            self.record_audit(
                run_id,
                "blocked",
                &path_str,
                &item.rule_id,
                0,
                "skipped",
                None,
                Some(reason_text.clone()),
            )?;
            return Ok(ExecutionItemResult {
                item_id: item.item_id.clone(),
                path: path_str,
                status: ExecutionItemStatus::Skipped,
                freed_bytes: 0,
                error: Some(reason_text),
                cli_output: None,
            });
        }

        // 3. Dispatch DelegateCli vs filesystem deletion.
        if let CleanStrategy::DelegateCli {
            program,
            args,
            preview_cmd,
        } = &item.strategy
        {
            return self.execute_delegate_cli(run_id, item, &path_str, program, args, preview_cmd);
        }

        // 4. Filesystem deletion path (`Trash` or `PermanentOptIn`).
        //    Step A: TOCTOU re-verification (detects symlink swap, inode/dev change, or mtime drift).
        if let Err(stale_reason) = verify_toctou(
            &item.canonical_path,
            item.expected_file_id,
            item.expected_mtime_ms,
        ) {
            let msg = format_reason(&stale_reason);
            self.record_audit(
                run_id,
                "toctou_abort",
                &path_str,
                &item.rule_id,
                0,
                "failed",
                None,
                Some(msg.clone()),
            )?;
            return Ok(ExecutionItemResult {
                item_id: item.item_id.clone(),
                path: path_str,
                status: ExecutionItemStatus::Failed,
                freed_bytes: 0,
                error: Some(msg),
                cli_output: None,
            });
        }

        //    Step B: Defense-in-depth un-overridable OS blacklist + flags check (even if custom evaluator).
        let home_dir = self.paths.home_dir();
        if let Some(reason) = check_forbidden_path(&item.canonical_path, home_dir.as_deref()) {
            let msg = format_reason(&reason);
            self.record_audit(
                run_id,
                "safety_abort",
                &path_str,
                &item.rule_id,
                0,
                "failed",
                None,
                Some(msg.clone()),
            )?;
            return Ok(ExecutionItemResult {
                item_id: item.item_id.clone(),
                path: path_str,
                status: ExecutionItemStatus::Failed,
                freed_bytes: 0,
                error: Some(msg),
                cli_output: None,
            });
        }

        if let Ok(meta) = fs::symlink_metadata(&item.canonical_path)
            && let Some(reason) = check_os_flags(&item.canonical_path, &meta)
        {
            let msg = format_reason(&reason);
            self.record_audit(
                run_id,
                "safety_abort",
                &path_str,
                &item.rule_id,
                0,
                "failed",
                None,
                Some(msg.clone()),
            )?;
            return Ok(ExecutionItemResult {
                item_id: item.item_id.clone(),
                path: path_str,
                status: ExecutionItemStatus::Failed,
                freed_bytes: 0,
                error: Some(msg),
                cli_output: None,
            });
        }

        //    Step C: Full 7-stage safety re-evaluation right before deletion.
        let candidate = reconstruct_candidate_from_plan_item(item, false);
        let live_mtime = fs::symlink_metadata(&item.canonical_path)
            .map(|m| metadata_mtime_ms(&m))
            .unwrap_or(item.expected_mtime_ms);
        let live_decision = self.evaluator.evaluate(&candidate, &item.size, live_mtime);
        if live_decision.is_blocked() {
            let msg = format!(
                "Blocked at execution time: {}",
                summarize_safety_reasons(&live_decision.reasons)
            );
            self.record_audit(
                run_id,
                "safety_abort",
                &path_str,
                &item.rule_id,
                0,
                "failed",
                None,
                Some(msg.clone()),
            )?;
            return Ok(ExecutionItemResult {
                item_id: item.item_id.clone(),
                path: path_str,
                status: ExecutionItemStatus::Failed,
                freed_bytes: 0,
                error: Some(msg),
                cli_output: None,
            });
        }

        let effective_mode = if matches!(item.strategy, CleanStrategy::PermanentOptIn)
            || item.mode == DeleteMode::Permanent
            || plan_mode == DeleteMode::Permanent
        {
            DeleteMode::Permanent
        } else {
            DeleteMode::Trash
        };

        match effective_mode {
            DeleteMode::Trash => self.execute_trash(run_id, item, &path_str),
            DeleteMode::Permanent => {
                if !confirm_permanent {
                    return Err(CoreError::Other(
                        "Permanent deletion requires explicit confirm_permanent = true".to_string(),
                    ));
                }
                self.execute_permanent(run_id, item, &path_str)
            }
        }
    }

    fn execute_trash(
        &self,
        run_id: &str,
        item: &PlanItem,
        path_str: &str,
    ) -> CoreResult<ExecutionItemResult> {
        // Windows Recycle Bin capacity / NukeOnDelete pre-flight (NEVER silently permanent-delete).
        let rb = preflight_windows_recycle_bin(&item.canonical_path, item.size.physical_bytes);
        if !matches!(rb, RecycleBinPreflight::Ok) {
            let msg = rb
                .to_safety_reason()
                .map(|r| format_reason(&r))
                .unwrap_or_else(|| "Windows Recycle Bin pre-flight check failed".to_string());
            self.record_audit(
                run_id,
                "trash",
                path_str,
                &item.rule_id,
                0,
                "failed",
                None,
                Some(msg.clone()),
            )?;
            return Ok(ExecutionItemResult {
                item_id: item.item_id.clone(),
                path: path_str.to_string(),
                status: ExecutionItemStatus::Failed,
                freed_bytes: 0,
                error: Some(msg),
                cli_output: None,
            });
        }

        // Write `started` audit intent BEFORE OS call.
        self.record_audit(
            run_id,
            "trash",
            path_str,
            &item.rule_id,
            0,
            "started",
            None,
            None,
        )?;

        let trash_res: Result<Option<String>, String> =
            if let Some(ref custom) = self.trash_override {
                custom(&item.canonical_path)
            } else {
                trash_path_os(&item.canonical_path)
            };

        match trash_res {
            Ok(trashed_location) => {
                let freed = item.size.reclaimable_now_bytes;
                self.record_audit(
                    run_id,
                    "trash",
                    path_str,
                    &item.rule_id,
                    freed,
                    "trashed",
                    trashed_location,
                    None,
                )?;
                Ok(ExecutionItemResult {
                    item_id: item.item_id.clone(),
                    path: path_str.to_string(),
                    status: ExecutionItemStatus::Trashed,
                    freed_bytes: freed,
                    error: None,
                    cli_output: None,
                })
            }
            Err(err_msg) => {
                self.record_audit(
                    run_id,
                    "trash",
                    path_str,
                    &item.rule_id,
                    0,
                    "failed",
                    None,
                    Some(err_msg.clone()),
                )?;
                Ok(ExecutionItemResult {
                    item_id: item.item_id.clone(),
                    path: path_str.to_string(),
                    status: ExecutionItemStatus::Failed,
                    freed_bytes: 0,
                    error: Some(err_msg),
                    cli_output: None,
                })
            }
        }
    }

    fn execute_permanent(
        &self,
        run_id: &str,
        item: &PlanItem,
        path_str: &str,
    ) -> CoreResult<ExecutionItemResult> {
        // Write `started` audit intent BEFORE OS call.
        self.record_audit(
            run_id,
            "permanent_delete",
            path_str,
            &item.rule_id,
            0,
            "started",
            None,
            None,
        )?;

        let delete_res = safe_permanent_delete(&item.canonical_path);
        match delete_res {
            Ok(()) => {
                let freed = item.size.reclaimable_now_bytes;
                self.record_audit(
                    run_id,
                    "permanent_delete",
                    path_str,
                    &item.rule_id,
                    freed,
                    "deleted",
                    None,
                    None,
                )?;
                Ok(ExecutionItemResult {
                    item_id: item.item_id.clone(),
                    path: path_str.to_string(),
                    status: ExecutionItemStatus::Deleted,
                    freed_bytes: freed,
                    error: None,
                    cli_output: None,
                })
            }
            Err(err_msg) => {
                self.record_audit(
                    run_id,
                    "permanent_delete",
                    path_str,
                    &item.rule_id,
                    0,
                    "failed",
                    None,
                    Some(err_msg.clone()),
                )?;
                Ok(ExecutionItemResult {
                    item_id: item.item_id.clone(),
                    path: path_str.to_string(),
                    status: ExecutionItemStatus::Failed,
                    freed_bytes: 0,
                    error: Some(err_msg),
                    cli_output: None,
                })
            }
        }
    }

    fn execute_delegate_cli(
        &self,
        run_id: &str,
        item: &PlanItem,
        path_str: &str,
        program: &str,
        args: &[String],
        preview_cmd: &str,
    ) -> CoreResult<ExecutionItemResult> {
        // 1. Validate executable against strict allowlist.
        if let Err(msg) = validate_delegated_cli(program, args) {
            self.record_audit(
                run_id,
                "delegate_cli",
                path_str,
                &item.rule_id,
                0,
                "failed",
                None,
                Some(msg.clone()),
            )?;
            return Ok(ExecutionItemResult {
                item_id: item.item_id.clone(),
                path: path_str.to_string(),
                status: ExecutionItemStatus::Failed,
                freed_bytes: 0,
                error: Some(msg),
                cli_output: None,
            });
        }

        // 2. If this CLI command targets a real pinned path (e.g. `git worktree remove`),
        //    re-verify TOCTOU and full safety evaluation before spawning the subprocess.
        let is_virtual =
            item.expected_file_id.is_none() && fs::symlink_metadata(&item.canonical_path).is_err();
        if !is_virtual
            && let Err(stale) = verify_toctou(
                &item.canonical_path,
                item.expected_file_id,
                item.expected_mtime_ms,
            )
        {
            let msg = format_reason(&stale);
            self.record_audit(
                run_id,
                "toctou_abort",
                path_str,
                &item.rule_id,
                0,
                "failed",
                None,
                Some(msg.clone()),
            )?;
            return Ok(ExecutionItemResult {
                item_id: item.item_id.clone(),
                path: path_str.to_string(),
                status: ExecutionItemStatus::Failed,
                freed_bytes: 0,
                error: Some(msg),
                cli_output: None,
            });
        }

        let candidate = reconstruct_candidate_from_plan_item(item, is_virtual);
        let live_mtime = if is_virtual {
            item.expected_mtime_ms
        } else {
            fs::symlink_metadata(&item.canonical_path)
                .map(|m| metadata_mtime_ms(&m))
                .unwrap_or(item.expected_mtime_ms)
        };
        let decision = self.evaluator.evaluate(&candidate, &item.size, live_mtime);
        if decision.is_blocked() {
            let msg = format!(
                "Blocked at execution time: {}",
                summarize_safety_reasons(&decision.reasons)
            );
            self.record_audit(
                run_id,
                "safety_abort",
                path_str,
                &item.rule_id,
                0,
                "failed",
                None,
                Some(msg.clone()),
            )?;
            return Ok(ExecutionItemResult {
                item_id: item.item_id.clone(),
                path: path_str.to_string(),
                status: ExecutionItemStatus::Failed,
                freed_bytes: 0,
                error: Some(msg),
                cli_output: None,
            });
        }

        // 3. Write `started` intent BEFORE spawning subprocess.
        self.record_audit(
            run_id,
            "delegate_cli",
            path_str,
            &item.rule_id,
            0,
            "started",
            None,
            None,
        )?;

        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if program == "git" {
            cmd.env("GIT_OPTIONAL_LOCKS", "0");
        }

        match run_command_with_timeout(cmd, self.cli_timeout) {
            Ok((success, combined_output)) => {
                if success {
                    let freed = item.size.reclaimable_now_bytes;
                    self.record_audit(
                        run_id,
                        "delegate_cli",
                        path_str,
                        &item.rule_id,
                        freed,
                        "delegated",
                        None,
                        None,
                    )?;
                    Ok(ExecutionItemResult {
                        item_id: item.item_id.clone(),
                        path: path_str.to_string(),
                        status: ExecutionItemStatus::Delegated,
                        freed_bytes: freed,
                        error: None,
                        cli_output: Some(if combined_output.is_empty() {
                            format!("Completed: {preview_cmd}")
                        } else {
                            combined_output
                        }),
                    })
                } else {
                    let err_msg = format!("Command '{preview_cmd}' exited with non-zero status");
                    self.record_audit(
                        run_id,
                        "delegate_cli",
                        path_str,
                        &item.rule_id,
                        0,
                        "failed",
                        None,
                        Some(err_msg.clone()),
                    )?;
                    Ok(ExecutionItemResult {
                        item_id: item.item_id.clone(),
                        path: path_str.to_string(),
                        status: ExecutionItemStatus::Failed,
                        freed_bytes: 0,
                        error: Some(err_msg),
                        cli_output: (!combined_output.is_empty()).then_some(combined_output),
                    })
                }
            }
            Err(err_msg) => {
                self.record_audit(
                    run_id,
                    "delegate_cli",
                    path_str,
                    &item.rule_id,
                    0,
                    "failed",
                    None,
                    Some(err_msg.clone()),
                )?;
                Ok(ExecutionItemResult {
                    item_id: item.item_id.clone(),
                    path: path_str.to_string(),
                    status: ExecutionItemStatus::Failed,
                    freed_bytes: 0,
                    error: Some(err_msg),
                    cli_output: None,
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        run_id: &str,
        action: &str,
        path: &str,
        rule_id: &str,
        freed_bytes: u64,
        status: &str,
        trashed_location: Option<String>,
        error: Option<String>,
    ) -> CoreResult<()> {
        self.journal.append(&AuditEntry {
            run_id: run_id.to_string(),
            timestamp: self.clock.now_rfc3339(),
            action: action.to_string(),
            path: path.to_string(),
            rule_id: rule_id.to_string(),
            freed_bytes,
            status: status.to_string(),
            trashed_location,
            error,
        })
    }
}

/// Validates that `program` is strictly on [`ALLOWED_CLI_PROGRAMS`] and blocks dangerous flags
/// such as `git worktree remove --force`.
pub fn validate_delegated_cli(program: &str, args: &[String]) -> Result<(), String> {
    if program.contains(['/', '\\']) || !ALLOWED_CLI_PROGRAMS.contains(&program) {
        return Err(format!(
            "Refusing to execute non-allowlisted CLI program '{program}'"
        ));
    }

    if program == "git" {
        let is_worktree_remove = args
            .windows(2)
            .any(|w| w[0] == "worktree" && w[1] == "remove");
        if is_worktree_remove
            && args
                .iter()
                .any(|a| a == "--force" || a == "-f" || a == "-ff")
        {
            return Err("Refusing to run 'git worktree remove' with --force/-f flag".to_string());
        }
    }

    Ok(())
}

/// Moves `canonical_path` to the OS Trash cleanly:
/// - macOS: `DeleteMethod::NsFileManager` (silent O(1) atomic rename on APFS, zero Automation TCC).
/// - Linux: catches `CrossesDevices` (`EXDEV`) explicitly and never falls back to permanent delete.
/// - Windows: surfaces exact Restart Manager locker PIDs on sharing/lock violations.
fn trash_path_os(canonical_path: &Path) -> Result<Option<String>, String> {
    #[allow(unused_mut)]
    let mut ctx = trash::TrashContext::new();
    #[cfg(target_os = "macos")]
    {
        use trash::macos::{DeleteMethod, TrashContextExtMacos};
        ctx.set_delete_method(DeleteMethod::NsFileManager);
    }

    let simplified = dunce::simplified(canonical_path);
    match ctx.delete(simplified) {
        Ok(()) => Ok(None),
        Err(err) => Err(format_trash_error(canonical_path, err)),
    }
}

fn format_trash_error(path: &Path, err: trash::Error) -> String {
    #[cfg(all(
        unix,
        not(target_os = "macos"),
        not(target_os = "ios"),
        not(target_os = "android")
    ))]
    if let trash::Error::FileSystem { ref source, .. } = err
        && (source.kind() == std::io::ErrorKind::CrossesDevices
            || source.raw_os_error() == Some(libc::EXDEV))
    {
        return format!(
            "Cross-device Trash error (EXDEV) for '{}': cannot move across mounts without copying. Create <mount>/.Trash-<uid>, move to same-mount quarantine, or explicitly opt in to Permanent Delete.",
            path.display()
        );
    }

    #[cfg(windows)]
    {
        let lockers = crate::activity::find_windows_file_lockers(&[path.to_path_buf()]);
        if let Some(first) = lockers.first() {
            return format!(
                "Failed to move '{}' to Recycle Bin: locked by {} (PID {}) ({err})",
                path.display(),
                first.app_name,
                first.pid
            );
        }
    }

    format!("Failed to move '{}' to Trash: {err}", path.display())
}

/// Safe permanent deletion that NEVER follows a top-level or nested symlink/NTFS junction.
fn safe_permanent_delete(canonical_path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(canonical_path)
        .map_err(|err| format!("Unable to stat '{}': {err}", canonical_path.display()))?;

    // If target itself is a symlink/junction, remove ONLY the link entry itself and never traverse.
    if is_symlink_or_reparse_point(&meta) {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
            if meta.is_dir() || (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                return fs::remove_dir(canonical_path).map_err(|err| {
                    format!(
                        "Failed to unlink junction '{}': {err}",
                        canonical_path.display()
                    )
                });
            }
        }
        return fs::remove_file(canonical_path).map_err(|err| {
            format!(
                "Failed to unlink symlink '{}': {err}",
                canonical_path.display()
            )
        });
    }

    if meta.is_dir() {
        // Rust's `std::fs::remove_dir_all` never follows child symlinks or NTFS junctions.
        fs::remove_dir_all(canonical_path)
            .map_err(|err| format_delete_io_error(canonical_path, err))
    } else {
        fs::remove_file(canonical_path).map_err(|err| format_delete_io_error(canonical_path, err))
    }
}

fn format_delete_io_error(path: &Path, err: std::io::Error) -> String {
    #[cfg(windows)]
    {
        // ERROR_SHARING_VIOLATION (32) / ERROR_LOCK_VIOLATION (33)
        if matches!(err.raw_os_error(), Some(32 | 33)) {
            let lockers = crate::activity::find_windows_file_lockers(&[path.to_path_buf()]);
            if let Some(first) = lockers.first() {
                return format!(
                    "Cannot delete '{}': locked by {} (PID {})",
                    path.display(),
                    first.app_name,
                    first.pid
                );
            }
        }
    }
    format!("Failed to permanently delete '{}': {err}", path.display())
}

/// Runs a `Command` with a hard wall-clock timeout and captures combined stdout + stderr
/// without pipe deadlocks.
pub(crate) fn run_command_with_timeout(
    mut cmd: Command,
    timeout: Duration,
) -> Result<(bool, String), String> {
    let mut child = cmd
        .spawn()
        .map_err(|err| format!("Failed to spawn subprocess: {err}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut out) = stdout_pipe {
            let _ = out.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut err) = stderr_pipe {
            let _ = err.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_thread.join();
                    let _ = stderr_thread.join();
                    return Err(format!(
                        "Subprocess timed out after {}s and was terminated",
                        timeout.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(format!("Failed while waiting for subprocess: {err}"));
            }
        }
    };

    let stdout_bytes = stdout_thread.join().unwrap_or_default();
    let stderr_bytes = stderr_thread.join().unwrap_or_default();

    let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_string();
    let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
    let combined = match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout,
        (true, false) => stderr,
        (false, false) => format!("{stdout}\n{stderr}"),
    };

    Ok((status.success(), combined))
}

fn reconstruct_candidate_from_plan_item(item: &PlanItem, is_virtual: bool) -> RuleCandidate {
    let mut candidate = RuleCandidate::new(
        item.rule_id.clone(),
        item.name.clone(),
        item.category,
        item.risk_tier,
        item.canonical_path.clone(),
        item.strategy.clone(),
    )
    .with_virtual(is_virtual);

    if let Some(ref proj) = item.project_root {
        candidate = candidate.with_project_root(proj.clone());
    } else if item.category == Category::ProjectBuilds
        && let Some(parent) = item.canonical_path.parent()
        && looks_like_project_root(parent)
    {
        candidate = candidate.with_project_root(parent.to_path_buf());
    }

    let mut procs = item.active_process_names.clone();
    for inferred in infer_active_processes(&item.rule_id) {
        if !procs.iter().any(|existing| existing == &inferred) {
            procs.push(inferred);
        }
    }
    if !procs.is_empty() {
        candidate = candidate.with_active_processes(procs);
    }

    candidate
}

fn looks_like_project_root(dir: &Path) -> bool {
    const MARKERS: &[&str] = &[
        "package.json",
        "Cargo.toml",
        "pyproject.toml",
        "Package.swift",
        "go.mod",
        ".git",
        ".agent-cleaner-ignore",
    ];
    MARKERS
        .iter()
        .any(|m| fs::symlink_metadata(dir.join(m)).is_ok())
}

fn format_reason(reason: &cleaner_core::SafetyReason) -> String {
    match &reason.detail {
        Some(detail) if !detail.is_empty() => format!("{} ({detail})", reason.message),
        _ => reason.message.clone(),
    }
}

fn summarize_safety_reasons(reasons: &[cleaner_core::SafetyReason]) -> String {
    if reasons.is_empty() {
        return "Blocked by safety engine".to_string();
    }
    reasons
        .iter()
        .map(format_reason)
        .collect::<Vec<_>>()
        .join("; ")
}
