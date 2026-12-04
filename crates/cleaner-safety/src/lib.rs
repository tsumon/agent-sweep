//! Fail-closed 7-stage safety protection engine, dry-run planner, Trash/Permanent/CLI
//! executor, append-only audit/undo journal, and cross-platform System Doctor.

pub mod activity;
pub mod doctor;
pub mod executor;
pub mod git_guard;
pub mod guards;
pub mod journal;
pub mod planner;
pub mod whitelist;

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cleaner_core::{
    AppConfig, CleanStrategy, Clock, PathProvider, RealPathProvider, RuleCandidate, SizeBreakdown,
    SystemClock,
};

pub use activity::{
    FileLockerInfo, LIVE_SESSION_FLOOR_MS, MAX_ACTIVITY_WALK_ENTRIES, MS_PER_DAY, MS_PER_MINUTE,
    MockProcessInspector, ProcessInspector, RunningProcess, SysinfoProcessInspector,
    check_lockfiles, check_sqlite_wal_locks, check_stage4_activity, check_stage6_locks,
    find_recent_project_activity, find_windows_file_lockers, probe_unix_advisory_lock,
};
pub use cleaner_core::{
    AuditEntry, DeleteMode, ExecutionItemResult, ExecutionItemStatus, ExecutionReport, PlanItem,
    PlanManifest, SafetyDecision, SafetyEvaluator, SafetyReason, SafetyStatus, UndoReport,
};
pub use doctor::{run_doctor, run_doctor_with_provider};
pub use executor::{
    ALLOWED_CLI_PROGRAMS, DEFAULT_CLI_TIMEOUT, PlanExecutor, validate_delegated_cli,
};
pub use git_guard::{CliGitInspector, GitInspector, GitWorktreeStatus};
pub use guards::{
    RecycleBinPreflight, ResolvedTarget, canonicalize_without_following, check_forbidden_path,
    check_os_flags, evaluate_recycle_bin_limits, has_macos_immutable_or_sip_flags,
    preflight_windows_recycle_bin, probe_macos_fda, resolve_target_safely, verify_root_containment,
    verify_toctou,
};
pub use journal::{AuditJournal, JOURNAL_FILE_NAME, MAX_JOURNAL_AGE_DAYS, MAX_JOURNAL_BYTES};
pub use planner::PlanBuilder;
pub use whitelist::{
    IGNORE_SENTINEL_FILE, WhitelistMatcher, check_credential_denylist, find_ignore_sentinel,
    is_protected_credential_name,
};

const DEFAULT_PROCESS_CACHE_TTL: Duration = Duration::from_secs(2);

/// Production fail-closed 7-stage [`SafetyEvaluator`] combining:
/// 1. Canonical path resolution, symlink-escape & OS SIP/immutable/cloud-placeholder guards,
/// 2. Un-overridable OS root / sensitive `$HOME` blacklist + credential/config denylist,
/// 3. User `whitelist_paths`, compiled `whitelist_globs`, and `.agent-cleaner-ignore`,
/// 4. Project active-days protection + hard 30-minute live-session floor on `AgentData`,
/// 5. Read-only Git worktree dirty / unpushed / detached / in-progress / locked guard,
/// 6. Active agent/IDE processes, project CWD locks, SQLite WAL/SHM, lockfiles & Restart Manager.
pub struct DefaultSafetyEvaluator {
    config: AppConfig,
    whitelist: WhitelistMatcher,
    paths: Arc<dyn PathProvider>,
    clock: Arc<dyn Clock>,
    processes: Arc<dyn ProcessInspector>,
    git: Arc<dyn GitInspector>,
    process_cache: Mutex<Option<(Instant, Arc<Vec<RunningProcess>>)>>,
    process_cache_ttl: Option<Duration>,
}

impl DefaultSafetyEvaluator {
    /// Creates a production evaluator wired to host OS environment, wall clock, `sysinfo`,
    /// and read-only `git` CLI inspection.
    pub fn new(config: AppConfig) -> Self {
        let whitelist = WhitelistMatcher::from_config(&config);
        Self {
            config,
            whitelist,
            paths: Arc::new(RealPathProvider),
            clock: Arc::new(SystemClock),
            processes: Arc::new(SysinfoProcessInspector),
            git: Arc::new(CliGitInspector),
            process_cache: Mutex::new(None),
            process_cache_ttl: Some(DEFAULT_PROCESS_CACHE_TTL),
        }
    }

    /// Creates an evaluator with injected `PathProvider`, `Clock`, `ProcessInspector`, and
    /// `GitInspector` (process snapshot caching disabled for 100% deterministic tests).
    pub fn with_dependencies(
        config: AppConfig,
        paths: Arc<dyn PathProvider>,
        clock: Arc<dyn Clock>,
        processes: Arc<dyn ProcessInspector>,
        git: Arc<dyn GitInspector>,
    ) -> Self {
        let whitelist = WhitelistMatcher::from_config(&config);
        Self {
            config,
            whitelist,
            paths,
            clock,
            processes,
            git,
            process_cache: Mutex::new(None),
            process_cache_ttl: None,
        }
    }

    /// Clears any cached OS process table snapshot so the next evaluation inspects fresh processes.
    pub fn invalidate_process_cache(&self) {
        if let Ok(mut guard) = self.process_cache.lock() {
            *guard = None;
        }
    }

    pub fn config(&self) -> &AppConfig {
        &self.config
    }

    fn snapshot_processes(&self) -> Arc<Vec<RunningProcess>> {
        if let Some(ttl) = self.process_cache_ttl
            && let Ok(mut guard) = self.process_cache.lock()
        {
            if let Some((captured_at, ref cached)) = *guard
                && captured_at.elapsed() < ttl
            {
                return Arc::clone(cached);
            }
            let fresh = Arc::new(self.processes.snapshot());
            *guard = Some((Instant::now(), Arc::clone(&fresh)));
            return fresh;
        }
        Arc::new(self.processes.snapshot())
    }
}

impl SafetyEvaluator for DefaultSafetyEvaluator {
    fn evaluate(
        &self,
        candidate: &RuleCandidate,
        size: &SizeBreakdown,
        last_modified_ms: i64,
    ) -> SafetyDecision {
        let mut decision = SafetyDecision::allow();
        let home_dir = self.paths.home_dir();

        // Virtual daemon-managed targets (e.g. Docker BuildKit cache, Ollama model tags)
        // skip filesystem-only canonicalization/traversal checks while still honoring user
        // whitelists and active process conflicts.
        if candidate.is_virtual {
            if let Some(reason) = self
                .whitelist
                .check(&candidate.path, candidate.project_root.as_deref())
            {
                decision.push_block(reason);
            }
            if !candidate.active_process_names.is_empty() {
                let procs = self.snapshot_processes();
                for reason in check_stage6_locks(candidate, &candidate.path, &procs) {
                    decision.push_block(reason);
                }
            }
            return decision;
        }

        // Stage 2a pre-check on raw path first so cross-platform forbidden roots (e.g. `C:\Windows`
        // or `/proc` tested on macOS) always return `forbidden_system_root` before parent resolution.
        if let Some(reason) = check_forbidden_path(&candidate.path, home_dir.as_deref()) {
            decision.push_block(reason);
            return decision;
        }

        // Stage 1 — Canonical parent resolution, non-following symlink inspection & root containment.
        let resolved = match resolve_target_safely(&candidate.path) {
            Ok(r) => r,
            Err(reason) => {
                decision.push_block(reason);
                return decision;
            }
        };

        if resolved.is_symlink_or_reparse {
            decision.push_block(
                SafetyReason::new(
                    "symlink_target",
                    "Target itself is a symlink or NTFS reparse point; refusing to follow or delete",
                )
                .with_detail(resolved.canonical_path.display().to_string()),
            );
        }

        if let Some(ref scan_root) = candidate.scan_root
            && let Err(reason) = verify_root_containment(&resolved.canonical_path, scan_root, false)
        {
            decision.push_block(reason);
        }

        if let Some(ref project_root) = candidate.project_root
            && let Err(reason) =
                verify_root_containment(&resolved.canonical_path, project_root, true)
        {
            decision.push_block(reason);
        }

        // Stage 2a post-canonicalization OS root & sensitive `$HOME` blacklist (catches symlinked parents).
        if let Some(reason) = check_forbidden_path(&resolved.canonical_path, home_dir.as_deref()) {
            decision.push_block(reason);
            // Never walk inside forbidden OS/home directories.
            return decision;
        }

        // Stage 1 OS metadata flags (macOS SIP/immutable & iCloud/OneDrive placeholders).
        if let Ok(meta) = fs::symlink_metadata(&resolved.canonical_path)
            && let Some(reason) = check_os_flags(&resolved.canonical_path, &meta)
        {
            decision.push_block(reason);
        }

        // Stage 2b — Defense-in-depth built-in credential/config denylist.
        if let Some(reason) = check_credential_denylist(
            &resolved.canonical_path,
            candidate.category,
            &candidate.strategy,
        ) {
            decision.push_block(reason);
        }

        // Stage 3 — User whitelist paths, compiled globs, and `.agent-cleaner-ignore`.
        if let Some(reason) = self
            .whitelist
            .check(&resolved.canonical_path, candidate.project_root.as_deref())
        {
            decision.push_block(reason);
        }

        // Stage 4 — Active-days protection + hard 30-minute live-session floor on `AgentData`.
        if let Some(reason) = check_stage4_activity(
            candidate,
            &resolved.canonical_path,
            last_modified_ms,
            self.config.active_days_threshold,
            self.clock.now_ms(),
        ) {
            decision.push_block(reason);
        }

        // Stage 5 — Read-only Git worktree / agent clone guard.
        if should_check_git_worktree(candidate, &resolved.canonical_path) {
            match self.git.inspect_worktree(&resolved.canonical_path) {
                GitWorktreeStatus::NotAGitWorktree | GitWorktreeStatus::CleanPushed => {}
                GitWorktreeStatus::Unsafe { reasons } => {
                    for reason in reasons {
                        decision.push_block(reason);
                    }
                }
            }
        }

        // Stage 6 — Running agent/IDE processes, project CWD locks, SQLite WAL, lockfiles, RM.
        let procs = self.snapshot_processes();
        for reason in check_stage6_locks(candidate, &resolved.canonical_path, &procs) {
            decision.push_block(reason);
        }

        // Windows Recycle Bin pre-flight advisory (PlanExecutor enforces hard abort before trash).
        if matches!(candidate.strategy, CleanStrategy::Trash) {
            let rb = preflight_windows_recycle_bin(&resolved.canonical_path, size.physical_bytes);
            if let Some(reason) = rb.to_safety_reason() {
                decision.push_warn(reason);
            }
        }

        decision
    }
}

fn should_check_git_worktree(candidate: &RuleCandidate, canonical_target: &Path) -> bool {
    if fs::symlink_metadata(canonical_target.join(".git")).is_ok() {
        return true;
    }
    let rule_lower = candidate.rule_id.to_ascii_lowercase();
    if rule_lower.contains("worktree") {
        return true;
    }
    candidate
        .tags
        .iter()
        .any(|t| t.eq_ignore_ascii_case("worktree") || t.eq_ignore_ascii_case("git-worktree"))
}
