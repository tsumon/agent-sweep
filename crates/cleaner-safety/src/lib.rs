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
    AuditEntry, DailySavingsPoint, DeleteMode, ExecutionItemResult, ExecutionItemStatus,
    ExecutionReport, PlanItem, PlanManifest, SafetyDecision, SafetyEvaluator, SafetyReason,
    SafetyStageCheck, SafetyStatus, SavingsStats, UndoReport,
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
pub use journal::{
    AuditJournal, JOURNAL_FILE_NAME, MAX_JOURNAL_AGE_DAYS, MAX_JOURNAL_BYTES,
    infer_category_from_rule_id,
};
pub use planner::PlanBuilder;
pub use whitelist::{
    IGNORE_SENTINEL_FILE, WhitelistMatcher, check_credential_denylist, find_ignore_sentinel,
    is_protected_credential_name,
};

/// Canonical 7-stage safety keys matching the UI Inspector checklist (`ui/js/views/inspector.js`) 1:1.
pub const SAFETY_STAGE_KEYS: [(u8, &str); 7] = [
    (1, "path_containment"),
    (2, "system_credentials"),
    (3, "user_whitelist"),
    (4, "activity_floor"),
    (5, "git_integrity"),
    (6, "process_locks"),
    (7, "strategy_integrity"),
];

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
        let mut stages = StageTracker::new();
        let home_dir = self.paths.home_dir();

        // Virtual daemon-managed targets (e.g. Docker BuildKit cache, Ollama model tags)
        // skip filesystem-only canonicalization/traversal checks while still honoring user
        // whitelists, active process conflicts, and strategy advisories.
        if candidate.is_virtual {
            if let Some(reason) = self
                .whitelist
                .check(&candidate.path, candidate.project_root.as_deref())
            {
                stages.record_block(&mut decision, 3, reason);
            }
            if !candidate.active_process_names.is_empty() {
                let procs = self.snapshot_processes();
                for reason in check_stage6_locks(candidate, &candidate.path, &procs) {
                    let stage = if reason.code == "git_index_lock" {
                        5
                    } else {
                        6
                    };
                    stages.record_block(&mut decision, stage, reason);
                }
            }
            evaluate_stage7_strategy_advisory(&candidate.strategy, &mut decision, &mut stages);
            return decision.with_stages(stages.into_stages());
        }

        // Stage 2a pre-check on raw path first so cross-platform forbidden roots (e.g. `C:\Windows`
        // or `/proc` tested on macOS) always return `forbidden_system_root` before parent resolution.
        if let Some(reason) = check_forbidden_path(&candidate.path, home_dir.as_deref()) {
            stages.record_block(&mut decision, 2, reason);
            evaluate_stage7_strategy_advisory(&candidate.strategy, &mut decision, &mut stages);
            return decision.with_stages(stages.into_stages());
        }

        // Stage 1 — Canonical parent resolution, non-following symlink inspection & root containment.
        let resolved = match resolve_target_safely(&candidate.path) {
            Ok(r) => r,
            Err(reason) => {
                stages.record_block(&mut decision, 1, reason);
                evaluate_stage7_strategy_advisory(&candidate.strategy, &mut decision, &mut stages);
                return decision.with_stages(stages.into_stages());
            }
        };

        if resolved.is_symlink_or_reparse {
            stages.record_block(
                &mut decision,
                1,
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
            stages.record_block(&mut decision, 1, reason);
        }

        if let Some(ref project_root) = candidate.project_root
            && let Err(reason) =
                verify_root_containment(&resolved.canonical_path, project_root, true)
        {
            stages.record_block(&mut decision, 1, reason);
        }

        // Stage 2a post-canonicalization OS root & sensitive `$HOME` blacklist (catches symlinked parents).
        if let Some(reason) = check_forbidden_path(&resolved.canonical_path, home_dir.as_deref()) {
            stages.record_block(&mut decision, 2, reason);
            evaluate_stage7_strategy_advisory(&candidate.strategy, &mut decision, &mut stages);
            // Never walk inside forbidden OS/home directories.
            return decision.with_stages(stages.into_stages());
        }

        // Stage 1 OS metadata flags (macOS SIP/immutable & iCloud/OneDrive placeholders).
        if let Ok(meta) = fs::symlink_metadata(&resolved.canonical_path)
            && let Some(reason) = check_os_flags(&resolved.canonical_path, &meta)
        {
            stages.record_block(&mut decision, 1, reason);
        }

        // Stage 2b — Defense-in-depth built-in credential/config denylist.
        if let Some(reason) = check_credential_denylist(
            &resolved.canonical_path,
            candidate.category,
            &candidate.strategy,
        ) {
            stages.record_block(&mut decision, 2, reason);
        }

        // Stage 3 — User whitelist paths, compiled globs, and `.agent-cleaner-ignore`.
        if let Some(reason) = self
            .whitelist
            .check(&resolved.canonical_path, candidate.project_root.as_deref())
        {
            stages.record_block(&mut decision, 3, reason);
        }

        // Stage 4 — Active-days protection + hard 30-minute live-session floor on `AgentData`.
        if let Some(reason) = check_stage4_activity(
            candidate,
            &resolved.canonical_path,
            last_modified_ms,
            self.config.active_days_threshold,
            self.clock.now_ms(),
        ) {
            stages.record_block(&mut decision, 4, reason);
        }

        // Stage 5 — Read-only Git worktree / agent clone guard.
        if should_check_git_worktree(candidate, &resolved.canonical_path) {
            match self.git.inspect_worktree(&resolved.canonical_path) {
                GitWorktreeStatus::NotAGitWorktree | GitWorktreeStatus::CleanPushed => {}
                GitWorktreeStatus::Unsafe { reasons } => {
                    for reason in reasons {
                        stages.record_block(&mut decision, 5, reason);
                    }
                }
            }
        }

        // Stage 6 — Running agent/IDE processes, project CWD locks, SQLite WAL, lockfiles, RM.
        let procs = self.snapshot_processes();
        for reason in check_stage6_locks(candidate, &resolved.canonical_path, &procs) {
            let stage = if reason.code == "git_index_lock" {
                5
            } else {
                6
            };
            stages.record_block(&mut decision, stage, reason);
        }

        // Stage 7 — Strategy & Plan Integrity (Windows Recycle Bin pre-flight + advisory/VACUUM).
        if matches!(candidate.strategy, CleanStrategy::Trash) {
            let rb = preflight_windows_recycle_bin(&resolved.canonical_path, size.physical_bytes);
            if let Some(reason) = rb.to_safety_reason() {
                stages.record_warn(&mut decision, 7, reason);
            }
        }
        evaluate_stage7_strategy_advisory(&candidate.strategy, &mut decision, &mut stages);

        decision.with_stages(stages.into_stages())
    }
}

struct StageTracker {
    stages: Vec<SafetyStageCheck>,
}

impl StageTracker {
    fn new() -> Self {
        Self {
            stages: SAFETY_STAGE_KEYS
                .iter()
                .map(|&(stage, key)| SafetyStageCheck::pass(stage, key))
                .collect(),
        }
    }

    fn record_block(&mut self, decision: &mut SafetyDecision, stage: u8, reason: SafetyReason) {
        self.record_code(stage, SafetyStatus::Block, &reason.code);
        decision.push_block(reason);
    }

    fn record_warn(&mut self, decision: &mut SafetyDecision, stage: u8, reason: SafetyReason) {
        self.record_code(stage, SafetyStatus::Warn, &reason.code);
        decision.push_warn(reason);
    }

    fn record_code(&mut self, stage: u8, status: SafetyStatus, reason_code: &str) {
        if let Some(entry) = self.stages.get_mut(usize::from(stage.saturating_sub(1))) {
            if status > entry.status {
                entry.status = status;
            }
            if !reason_code.is_empty() && !entry.reason_codes.iter().any(|c| c == reason_code) {
                entry.reason_codes.push(reason_code.to_string());
            }
        }
    }

    fn into_stages(self) -> Vec<SafetyStageCheck> {
        self.stages
    }
}

fn evaluate_stage7_strategy_advisory(
    strategy: &CleanStrategy,
    decision: &mut SafetyDecision,
    stages: &mut StageTracker,
) {
    let reason = match strategy {
        CleanStrategy::AdvisoryOnly { .. } => Some(SafetyReason::new(
            "advisory_only",
            "Advisory-only target; manual compaction or review required (never auto-deleted)",
        )),
        CleanStrategy::VacuumOffline { .. } => Some(SafetyReason::new(
            "advisory_only",
            "Offline SQLite VACUUM guidance only; never raw-deleted automatically",
        )),
        _ => None,
    };
    if let Some(reason) = reason {
        stages.record_warn(decision, 7, reason);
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
