//! Stages 4 & 6: active-days project/session protection (with hard 30-minute live-session floor),
//! injectable process table inspection (`sysinfo`), project CWD/cmdline lock detection, SQLite
//! WAL/SHM/journal guards, lockfiles/sockets, Unix advisory lock probes, and Windows Restart Manager.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use cleaner_core::{
    Category, RuleCandidate, SafetyReason, is_cloud_placeholder, is_symlink_or_reparse_point,
    metadata_mtime_ms,
};
use sysinfo::{ProcessRefreshKind, RefreshKind, System, UpdateKind};
use walkdir::WalkDir;

use crate::guards::best_effort_canonicalize;

/// Milliseconds in one minute.
pub const MS_PER_MINUTE: i64 = 60 * 1_000;
/// Milliseconds in one day.
pub const MS_PER_DAY: i64 = 24 * 60 * 60 * 1_000;
/// Hard 30-minute live-session protection floor enforced on `Category::AgentData`
/// regardless of user `active_days_threshold`.
pub const LIVE_SESSION_FLOOR_MS: i64 = 30 * MS_PER_MINUTE;
/// Maximum entries inspected during bounded Stage 4 source activity walks.
pub const MAX_ACTIVITY_WALK_ENTRIES: usize = 5_000;
/// Maximum entries inspected during bounded Stage 6 lockfile/WAL scans.
pub const MAX_LOCK_SCAN_ENTRIES: usize = 1_000;

/// Manifest and lockfile names checked first during Stage 4 project activity detection.
const PROJECT_ACTIVITY_MANIFESTS: &[&str] = &[
    "package.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "package-lock.json",
    "bun.lock",
    "bun.lockb",
    "Cargo.toml",
    "Cargo.lock",
    "pyproject.toml",
    "uv.lock",
    "poetry.lock",
    "go.mod",
    "go.sum",
    "Package.swift",
];

/// Build/VCS directories skipped during Stage 4 source-file activity walks.
const SKIPPED_BUILD_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "env",
    ".next",
    ".nuxt",
    ".turbo",
    ".svelte-kit",
    ".vite",
    ".parcel-cache",
    ".astro",
    "dist",
    "build",
    "out",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    ".build",
    ".gradle",
    "vendor",
    ".cache",
];

/// Exact lockfile / active socket filenames that hard-block cleanup in Stage 6.
const LOCKFILE_EXACT_NAMES: &[&str] = &[
    "SingletonLock",
    "SingletonSocket",
    "SingletonCookie",
    "DevToolsActivePort",
    "LOCK",
    ".cargo-lock",
    ".package-cache",
];

/// Toolchain, runtime, and IDE/agent process names checked for project CWD or cmdline locks.
const PROJECT_LOCK_PROCESS_NAMES: &[&str] = &[
    "cargo",
    "rustc",
    "rust-analyzer",
    "node",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "deno",
    "tsx",
    "vite",
    "next",
    "python",
    "python3",
    "pytest",
    "uv",
    "pip",
    "go",
    "swift",
    "gradle",
    "java",
    "mvn",
    "claude",
    "codex",
    "cursor",
    "code",
    "windsurf",
    "zed",
    "antigravity",
    "language_server",
    "aider",
];

/// Interactive shell process names whose CWD inside `canonical_target` hard-blocks cleanup
/// (preventing deletion of a worktree or build directory out from under an open terminal).
const SHELL_CWD_PROCESS_NAMES: &[&str] = &["zsh", "bash", "fish", "pwsh"];

/// Snapshot of a single running OS process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProcess {
    pub pid: u32,
    pub name: String,
    pub cwd: Option<PathBuf>,
    pub cmdline: Vec<String>,
}

/// Injectable process table inspector so Stage 6 runs deterministically in unit tests.
pub trait ProcessInspector: Send + Sync {
    fn snapshot(&self) -> Vec<RunningProcess>;
}

/// Production `ProcessInspector` backed by `sysinfo`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SysinfoProcessInspector;

impl ProcessInspector for SysinfoProcessInspector {
    fn snapshot(&self) -> Vec<RunningProcess> {
        let refresh = RefreshKind::nothing().with_processes(
            ProcessRefreshKind::nothing()
                .with_cwd(UpdateKind::Always)
                .with_cmd(UpdateKind::Always)
                .without_tasks(),
        );

        let Ok(sys) = System::new_with_specifics(refresh) else {
            tracing::warn!("sysinfo::System::new_with_specifics failed; process list unavailable");
            return Vec::new();
        };

        sys.processes()
            .iter()
            .map(|(pid, proc_info)| RunningProcess {
                pid: pid.as_u32(),
                name: proc_info.name().to_string_lossy().into_owned(),
                cwd: proc_info.cwd().map(Path::to_path_buf),
                cmdline: proc_info
                    .cmd()
                    .iter()
                    .map(|arg| arg.to_string_lossy().into_owned())
                    .collect(),
            })
            .collect()
    }
}

/// Deterministic mock `ProcessInspector` for isolated unit and integration tests.
#[derive(Debug, Default)]
pub struct MockProcessInspector {
    processes: RwLock<Vec<RunningProcess>>,
}

impl MockProcessInspector {
    pub fn empty() -> Self {
        Self {
            processes: RwLock::new(Vec::new()),
        }
    }

    pub fn new(processes: Vec<RunningProcess>) -> Self {
        Self {
            processes: RwLock::new(processes),
        }
    }

    pub fn set_processes(&self, processes: Vec<RunningProcess>) {
        if let Ok(mut guard) = self.processes.write() {
            *guard = processes;
        }
    }

    pub fn add_process(&self, process: RunningProcess) {
        if let Ok(mut guard) = self.processes.write() {
            guard.push(process);
        }
    }
}

impl ProcessInspector for MockProcessInspector {
    fn snapshot(&self) -> Vec<RunningProcess> {
        self.processes
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

/// Information about a process holding a Windows file lock reported by Restart Manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLockerInfo {
    pub pid: u32,
    pub app_name: String,
}

/// Stage 4: evaluates active-days protection and the hard 30-minute live-session floor on
/// `Category::AgentData`.
pub fn check_stage4_activity(
    candidate: &RuleCandidate,
    canonical_target: &Path,
    last_modified_ms: i64,
    active_days_threshold: u32,
    now_ms: i64,
) -> Option<SafetyReason> {
    let active_cutoff_ms = now_ms.saturating_sub(i64::from(active_days_threshold) * MS_PER_DAY);

    // 1. Hard 30-minute live-session protection floor on `Category::AgentData`,
    //    enforced regardless of `active_days_threshold` (even if set to 0).
    if candidate.category == Category::AgentData {
        let live_floor_cutoff_ms = now_ms.saturating_sub(LIVE_SESSION_FLOOR_MS);
        let newest_session_mtime = newest_target_file_mtime(
            canonical_target,
            last_modified_ms,
            live_floor_cutoff_ms,
            MAX_ACTIVITY_WALK_ENTRIES,
        );
        if newest_session_mtime > live_floor_cutoff_ms {
            let age_mins = now_ms.saturating_sub(newest_session_mtime).max(0) / MS_PER_MINUTE;
            return Some(
                SafetyReason::new(
                    "live_agent_session",
                    format!(
                        "AI agent data was modified {age_mins}m ago (inside hard 30-minute live-session floor)"
                    ),
                )
                .with_detail(canonical_target.display().to_string()),
            );
        }

        if active_days_threshold > 0 {
            let newest_for_days = if newest_session_mtime > active_cutoff_ms {
                newest_session_mtime
            } else {
                newest_target_file_mtime(
                    canonical_target,
                    last_modified_ms,
                    active_cutoff_ms,
                    MAX_ACTIVITY_WALK_ENTRIES,
                )
            };
            if newest_for_days > active_cutoff_ms {
                let age_hours =
                    now_ms.saturating_sub(newest_for_days).max(0) / (60 * MS_PER_MINUTE);
                return Some(
                    SafetyReason::new(
                        "recently_active_agent_data",
                        format!(
                            "AI agent data was active {age_hours}h ago (within {active_days_threshold}-day protection window)"
                        ),
                    )
                    .with_detail(canonical_target.display().to_string()),
                );
            }
        }
    }

    // 2. Project active-days protection (`Category::ProjectBuilds` or any candidate with `project_root`).
    if active_days_threshold > 0
        && (candidate.project_root.is_some() || candidate.category == Category::ProjectBuilds)
    {
        if let Some(ref proj_root) = candidate.project_root {
            let canonical_proj = best_effort_canonicalize(proj_root);
            if let Some((recent_path, mtime_ms)) =
                find_recent_project_activity(&canonical_proj, active_cutoff_ms)
            {
                let age_hours = now_ms.saturating_sub(mtime_ms).max(0) / (60 * MS_PER_MINUTE);
                return Some(
                    SafetyReason::new(
                        "active_project",
                        format!(
                            "Project had recent activity {age_hours}h ago (within {active_days_threshold}-day threshold)"
                        ),
                    )
                    .with_detail(recent_path.display().to_string()),
                );
            }
        }

        // Also check the target's own files/last_modified_ms.
        let target_newest = newest_target_file_mtime(
            canonical_target,
            last_modified_ms,
            active_cutoff_ms,
            MAX_ACTIVITY_WALK_ENTRIES,
        );
        if target_newest > active_cutoff_ms {
            let age_hours = now_ms.saturating_sub(target_newest).max(0) / (60 * MS_PER_MINUTE);
            return Some(
                SafetyReason::new(
                    "active_project",
                    format!(
                        "Target artifact was modified {age_hours}h ago (within {active_days_threshold}-day threshold)"
                    ),
                )
                .with_detail(canonical_target.display().to_string()),
            );
        }
    }

    None
}

/// Short-circuiting project activity check over:
/// (a) `.git/{index,HEAD,logs/HEAD}` (supporting both `.git` dirs and worktree `gitdir:` files),
/// (b) manifests/lockfiles (`package.json`, `pnpm-lock.yaml`, `Cargo.toml`, `Cargo.lock`,
///     `pyproject.toml`, `uv.lock`, etc.), and
/// (c) bounded recursive non-build source walk (cap 5,000 entries, immediately stops once
///     any file is newer than `cutoff_ms`).
pub fn find_recent_project_activity(project_root: &Path, cutoff_ms: i64) -> Option<(PathBuf, i64)> {
    // (a) Git state files.
    if let Some(git_dir) = resolve_git_dir(project_root) {
        for rel in ["index", "HEAD", "logs/HEAD"] {
            let candidate = git_dir.join(rel);
            if let Ok(meta) = fs::symlink_metadata(&candidate) {
                let mtime = metadata_mtime_ms(&meta);
                if mtime > cutoff_ms {
                    return Some((candidate, mtime));
                }
            }
        }
    }

    // (b) Project manifests & lockfiles.
    for manifest in PROJECT_ACTIVITY_MANIFESTS {
        let candidate = project_root.join(manifest);
        if let Ok(meta) = fs::symlink_metadata(&candidate)
            && meta.is_file()
        {
            let mtime = metadata_mtime_ms(&meta);
            if mtime > cutoff_ms {
                return Some((candidate, mtime));
            }
        }
    }

    // (c) Bounded recursive non-build source walk with immediate short-circuit.
    let mut visited = 0usize;
    let walker = WalkDir::new(project_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            if entry.file_type().is_symlink() {
                return false;
            }
            if entry.file_type().is_dir()
                && let Some(name) = entry.file_name().to_str()
                && SKIPPED_BUILD_DIRS.contains(&name)
            {
                return false;
            }
            true
        });

    for entry_res in walker {
        visited += 1;
        if visited > MAX_ACTIVITY_WALK_ENTRIES {
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.depth() == 0 || !entry.file_type().is_file() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if is_symlink_or_reparse_point(&meta) {
            continue;
        }
        let mtime = metadata_mtime_ms(&meta);
        if mtime > cutoff_ms {
            return Some((entry.into_path(), mtime));
        }
    }

    None
}

/// Computes the newest file mtime inside `target` (bounded walk, short-circuiting as soon as
/// any file exceeds `short_circuit_cutoff_ms`), combined with `reported_mtime_ms`.
fn newest_target_file_mtime(
    target: &Path,
    reported_mtime_ms: i64,
    short_circuit_cutoff_ms: i64,
    max_entries: usize,
) -> i64 {
    if reported_mtime_ms > short_circuit_cutoff_ms {
        return reported_mtime_ms;
    }

    let Ok(root_meta) = fs::symlink_metadata(target) else {
        return reported_mtime_ms;
    };
    if is_symlink_or_reparse_point(&root_meta) {
        return reported_mtime_ms;
    }
    if root_meta.is_file() {
        return reported_mtime_ms.max(metadata_mtime_ms(&root_meta));
    }
    if !root_meta.is_dir() {
        return reported_mtime_ms;
    }

    let mut max_mtime = reported_mtime_ms;
    let mut visited = 0usize;
    let mut saw_file = false;

    let walker = WalkDir::new(target)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !e.file_type().is_symlink());

    for entry_res in walker {
        visited += 1;
        if visited > max_entries {
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.depth() == 0 || !entry.file_type().is_file() {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && !is_symlink_or_reparse_point(&meta)
        {
            saw_file = true;
            let mtime = metadata_mtime_ms(&meta);
            if mtime > max_mtime {
                max_mtime = mtime;
                if max_mtime > short_circuit_cutoff_ms {
                    return max_mtime;
                }
            }
        }
    }

    if !saw_file && max_mtime == 0 {
        metadata_mtime_ms(&root_meta)
    } else {
        max_mtime
    }
}

/// Resolves the `.git` directory for a repository or linked worktree without invoking `git`.
pub(crate) fn resolve_git_dir(repo_or_worktree: &Path) -> Option<PathBuf> {
    let dot_git = repo_or_worktree.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    if meta.is_dir() {
        return Some(dot_git);
    }
    if meta.is_file() && !is_cloud_placeholder(&dot_git, &meta) && meta.len() <= 4096 {
        let content = fs::read_to_string(&dot_git).ok()?;
        let line = content.lines().next()?.trim();
        let raw_dir = line.strip_prefix("gitdir:")?.trim();
        if raw_dir.is_empty() {
            return None;
        }
        let parsed = PathBuf::from(raw_dir);
        return Some(if parsed.is_absolute() {
            parsed
        } else {
            repo_or_worktree.join(parsed)
        });
    }
    None
}

/// Stage 6: checks running agent/IDE/toolchain processes, project CWD/cmdline locks,
/// SQLite `-wal`/`-shm`/`-journal` files, lockfiles/sockets/live `*.pid`, and Windows Restart Manager.
pub fn check_stage6_locks(
    candidate: &RuleCandidate,
    canonical_target: &Path,
    processes: &[RunningProcess],
) -> Vec<SafetyReason> {
    let mut reasons = Vec::new();

    let project_scoped_processes =
        candidate.category == Category::ProjectBuilds && candidate.project_root.is_some();

    // 1. Running process matching candidate's declared `active_process_names`.
    //    Project-local `ProjectBuilds` candidates (`node_modules`, `target/`, `.venv`, etc.)
    //    are scoped to project CWD/cmdline in step 2 so unrelated host `node`/`cargo`/`python`
    //    processes do not false-block cold projects.
    if !project_scoped_processes
        && !candidate.active_process_names.is_empty()
        && let Some(reason) =
            check_matching_active_processes(&candidate.active_process_names, processes)
    {
        reasons.push(reason);
    }

    // 2. Project CWD / cmdline lock check (includes candidate's declared `active_process_names`).
    let canonical_proj = candidate
        .project_root
        .as_deref()
        .map(best_effort_canonicalize);
    if let Some(reason) = check_process_cwd_and_cmdline_locks(
        canonical_target,
        canonical_proj.as_deref(),
        &candidate.active_process_names,
        processes,
    ) {
        reasons.push(reason);
    }

    // 3. SQLite `-wal` / `-shm` / `-journal` check (target siblings + bounded subtree).
    if let Some(reason) = check_sqlite_wal_locks(canonical_target) {
        reasons.push(reason);
    }

    // 4. Lockfiles, sockets, `.git/index.lock`, and live `*.pid` check.
    let live_pids: HashSet<u32> = processes.iter().map(|p| p.pid).collect();
    if let Some(reason) = check_lockfiles(canonical_target, canonical_proj.as_deref(), &live_pids) {
        reasons.push(reason);
    }

    // 5. Non-mutating Unix POSIX advisory lock probe (`fcntl(F_GETLK)`) for single-file,
    //    SQLite, and lockfile targets (no-op on Windows).
    if let Some(reason) = check_unix_advisory_locks(canonical_target) {
        reasons.push(reason);
    }

    // 6. Windows Restart Manager pre-flight check (no-op on Unix).
    #[cfg(windows)]
    {
        let probe_files = collect_windows_rm_probe_files(canonical_target);
        if !probe_files.is_empty() {
            let lockers = find_windows_file_lockers(&probe_files);
            if let Some(first) = lockers.first() {
                reasons.push(
                    SafetyReason::new(
                        "windows_file_lock",
                        format!("Locked by {} (PID {})", first.app_name, first.pid),
                    )
                    .with_detail(canonical_target.display().to_string()),
                );
            }
        }
    }

    reasons
}

fn normalize_proc_name(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

/// Token-safe matching between a running process name/cmdline and an expected agent/IDE name
/// so short names like `"code"` or `"go"` do not false-match unrelated executables.
pub fn process_matches_expected(proc_info: &RunningProcess, expected: &str) -> bool {
    let norm_expected = normalize_proc_name(expected);
    if norm_expected.is_empty() {
        return false;
    }

    let norm_name = normalize_proc_name(&proc_info.name);
    if name_matches_token(&norm_name, &norm_expected) {
        return true;
    }

    // Also inspect argv[0] basename when process name is truncated (e.g. Linux 15-char comm).
    if let Some(argv0) = proc_info.cmdline.first()
        && let Some(base) = Path::new(argv0).file_name().and_then(|s| s.to_str())
    {
        let norm_argv0 = normalize_proc_name(base);
        return name_matches_token(&norm_argv0, &norm_expected);
    }

    false
}

fn name_matches_token(norm_proc: &str, norm_expected: &str) -> bool {
    if norm_proc == norm_expected {
        return true;
    }
    // Helper / sub-process prefix forms: `cursor helper`, `code - insiders`, `claude-code`
    if let Some(rest) = norm_proc.strip_prefix(norm_expected)
        && rest.starts_with([' ', '-', '_', '.'])
    {
        return true;
    }
    // Longer unambiguous agent identifiers allow substring match (e.g. `com.docker.backend`,
    // `language_server_macos_arm`, `antigravity`).
    norm_expected.len() >= 6 && norm_proc.contains(norm_expected)
}

fn check_matching_active_processes(
    expected_names: &[String],
    processes: &[RunningProcess],
) -> Option<SafetyReason> {
    for expected in expected_names {
        for proc_info in processes {
            if process_matches_expected(proc_info, expected) {
                return Some(
                    SafetyReason::new(
                        "active_process",
                        format!(
                            "Locked by running process {} (PID {})",
                            proc_info.name, proc_info.pid
                        ),
                    )
                    .with_detail(format!("matched rule process '{expected}'")),
                );
            }
        }
    }
    None
}

fn is_shell_cwd_process(proc_info: &RunningProcess) -> bool {
    let norm_name = normalize_proc_name(&proc_info.name);
    let trimmed_name = norm_name.strip_prefix('-').unwrap_or(&norm_name);
    if SHELL_CWD_PROCESS_NAMES.contains(&trimmed_name) {
        return true;
    }
    if let Some(argv0) = proc_info.cmdline.first()
        && let Some(base) = Path::new(argv0).file_name().and_then(|s| s.to_str())
    {
        let norm_argv0 = normalize_proc_name(base);
        let trimmed_argv0 = norm_argv0.strip_prefix('-').unwrap_or(&norm_argv0);
        return SHELL_CWD_PROCESS_NAMES.contains(&trimmed_argv0);
    }
    false
}

fn is_project_lock_process(proc_info: &RunningProcess, extra_names: &[String]) -> bool {
    PROJECT_LOCK_PROCESS_NAMES
        .iter()
        .any(|expected| process_matches_expected(proc_info, expected))
        || extra_names
            .iter()
            .any(|expected| process_matches_expected(proc_info, expected))
}

fn check_process_cwd_and_cmdline_locks(
    canonical_target: &Path,
    canonical_project_root: Option<&Path>,
    extra_process_names: &[String],
    processes: &[RunningProcess],
) -> Option<SafetyReason> {
    for proc_info in processes {
        // Interactive shells (`zsh`/`bash`/`fish`/`pwsh`) block strictly when their CWD is
        // inside `canonical_target` itself (e.g. an open terminal inside a git worktree),
        // without blocking sibling artifacts of an owning project root.
        if is_shell_cwd_process(proc_info)
            && let Some(ref raw_cwd) = proc_info.cwd
        {
            let proc_cwd = best_effort_canonicalize(raw_cwd);
            if proc_cwd.starts_with(canonical_target) {
                return Some(
                    SafetyReason::new(
                        "process_cwd_lock",
                        format!(
                            "Shell {} (PID {}) has active working directory inside target",
                            proc_info.name, proc_info.pid
                        ),
                    )
                    .with_detail(proc_cwd.display().to_string()),
                );
            }
        }

        if !is_project_lock_process(proc_info, extra_process_names) {
            continue;
        }

        if let Some(ref raw_cwd) = proc_info.cwd {
            let proc_cwd = best_effort_canonicalize(raw_cwd);
            if proc_cwd.starts_with(canonical_target) {
                return Some(
                    SafetyReason::new(
                        "process_cwd_lock",
                        format!(
                            "Process {} (PID {}) has active working directory inside target",
                            proc_info.name, proc_info.pid
                        ),
                    )
                    .with_detail(proc_cwd.display().to_string()),
                );
            }
            if let Some(proj) = canonical_project_root
                && proc_cwd.starts_with(proj)
            {
                return Some(
                    SafetyReason::new(
                        "process_cwd_lock",
                        format!(
                            "Process {} (PID {}) has active working directory inside project",
                            proc_info.name, proc_info.pid
                        ),
                    )
                    .with_detail(proc_cwd.display().to_string()),
                );
            }
        }

        // Check if any command-line argument references a path inside `canonical_target` or `project_root`.
        for arg in proc_info.cmdline.iter().skip(1) {
            if arg.len() < 3 || (!arg.contains('/') && !arg.contains('\\')) {
                continue;
            }
            let arg_path = Path::new(arg);
            if !arg_path.is_absolute() {
                continue;
            }
            let norm_arg = best_effort_canonicalize(arg_path);
            if norm_arg.starts_with(canonical_target) {
                return Some(
                    SafetyReason::new(
                        "process_cmdline_lock",
                        format!(
                            "Process {} (PID {}) references target path in command line",
                            proc_info.name, proc_info.pid
                        ),
                    )
                    .with_detail(norm_arg.display().to_string()),
                );
            }
            if let Some(proj) = canonical_project_root
                && norm_arg.starts_with(proj)
            {
                return Some(
                    SafetyReason::new(
                        "process_cmdline_lock",
                        format!(
                            "Process {} (PID {}) references owning project in command line",
                            proc_info.name, proc_info.pid
                        ),
                    )
                    .with_detail(norm_arg.display().to_string()),
                );
            }
        }
    }

    None
}

/// Checks for active SQLite `-wal`, `-shm`, or `-journal` sibling files on `target` itself
/// or inside `target` (bounded walk, `follow_links(false)`).
pub fn check_sqlite_wal_locks(target: &Path) -> Option<SafetyReason> {
    // 1. Sibling WAL/SHM/journal files next to `target` (e.g. `state.vscdb` -> `state.vscdb-wal`).
    if let Some(file_name) = target.file_name().and_then(|n| n.to_str())
        && let Some(parent) = target.parent()
    {
        for suffix in ["-wal", "-shm", "-journal"] {
            let sibling = parent.join(format!("{file_name}{suffix}"));
            if fs::symlink_metadata(&sibling).is_ok() {
                return Some(
                    SafetyReason::new(
                        "active_sqlite_wal",
                        format!(
                            "Active SQLite journal/WAL sibling detected ('{file_name}{suffix}')"
                        ),
                    )
                    .with_detail(sibling.display().to_string()),
                );
            }
        }
    }

    // 2. Bounded subtree scan if `target` is a directory.
    let Ok(meta) = fs::symlink_metadata(target) else {
        return None;
    };
    if is_symlink_or_reparse_point(&meta) || !meta.is_dir() {
        return None;
    }

    let mut visited = 0usize;
    let walker = WalkDir::new(target)
        .max_depth(4)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !e.file_type().is_symlink());

    for entry_res in walker {
        visited += 1;
        if visited > MAX_LOCK_SCAN_ENTRIES {
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.depth() == 0 || !entry.file_type().is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str() else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        for suffix in ["-wal", "-shm", "-journal"] {
            if let Some(base) = lower.strip_suffix(suffix) {
                let looks_like_sqlite = base.ends_with(".db")
                    || base.ends_with(".sqlite")
                    || base.ends_with(".sqlite3")
                    || base.ends_with(".vscdb");
                let sibling_exists = entry
                    .path()
                    .parent()
                    .and_then(|p| {
                        let orig_base = &name[..name.len() - suffix.len()];
                        fs::symlink_metadata(p.join(orig_base)).ok()
                    })
                    .is_some();
                if looks_like_sqlite || sibling_exists {
                    return Some(
                        SafetyReason::new(
                            "active_sqlite_wal",
                            format!("Active SQLite WAL/SHM/journal file detected ('{name}')"),
                        )
                        .with_detail(entry.path().display().to_string()),
                    );
                }
            }
        }
    }

    None
}

/// Checks for browser/IDE/toolchain lockfiles, sockets, `.git/index.lock`, and live `*.pid` files.
pub fn check_lockfiles(
    target: &Path,
    project_root: Option<&Path>,
    live_pids: &HashSet<u32>,
) -> Option<SafetyReason> {
    // Check `.git/index.lock` on both target and owning project root.
    for root in std::iter::once(target).chain(project_root) {
        if let Some(git_dir) = resolve_git_dir(root) {
            let index_lock = git_dir.join("index.lock");
            if fs::symlink_metadata(&index_lock).is_ok() {
                return Some(
                    SafetyReason::new(
                        "git_index_lock",
                        "Active '.git/index.lock' detected; a git operation is in progress",
                    )
                    .with_detail(index_lock.display().to_string()),
                );
            }
        }
    }

    let Ok(meta) = fs::symlink_metadata(target) else {
        return None;
    };
    if is_symlink_or_reparse_point(&meta) {
        return None;
    }

    if !meta.is_dir() {
        if let Some(name) = target.file_name().and_then(|n| n.to_str()) {
            if LOCKFILE_EXACT_NAMES.contains(&name) {
                return Some(
                    SafetyReason::new(
                        "lockfile_present",
                        format!("Active lockfile/socket '{name}' detected"),
                    )
                    .with_detail(target.display().to_string()),
                );
            }
            if let Some(reason) = check_live_pid_file(target, &meta, name, live_pids) {
                return Some(reason);
            }
        }
        return None;
    }

    let mut visited = 0usize;
    let walker = WalkDir::new(target)
        .max_depth(3)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            // Note: SingletonLock on Linux/macOS is often a symlink (`hostname-pid`), so do NOT
            // filter out exact lockfile names even when they are symlinks!
            if e.file_name()
                .to_str()
                .is_some_and(|n| LOCKFILE_EXACT_NAMES.contains(&n))
            {
                return true;
            }
            !e.file_type().is_symlink()
        });

    for entry_res in walker {
        visited += 1;
        if visited > MAX_LOCK_SCAN_ENTRIES {
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.depth() == 0 {
            continue;
        }
        let Some(name) = entry.file_name().to_str() else {
            continue;
        };
        if LOCKFILE_EXACT_NAMES.contains(&name) {
            return Some(
                SafetyReason::new(
                    "lockfile_present",
                    format!("Active lockfile or socket '{name}' detected"),
                )
                .with_detail(entry.path().display().to_string()),
            );
        }
        if entry.file_type().is_file()
            && let Ok(entry_meta) = entry.metadata()
            && let Some(reason) = check_live_pid_file(entry.path(), &entry_meta, name, live_pids)
        {
            return Some(reason);
        }
    }

    None
}

fn check_live_pid_file(
    path: &Path,
    meta: &fs::Metadata,
    name: &str,
    live_pids: &HashSet<u32>,
) -> Option<SafetyReason> {
    if !name.to_ascii_lowercase().ends_with(".pid") {
        return None;
    }
    if is_cloud_placeholder(path, meta) || meta.len() == 0 || meta.len() > 64 {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    let pid: u32 = text.trim().parse().ok()?;
    if live_pids.contains(&pid) {
        return Some(
            SafetyReason::new(
                "live_pid_lock",
                format!("PID file '{name}' references running process (PID {pid})"),
            )
            .with_detail(path.display().to_string()),
        );
    }
    None
}

/// Probes POSIX advisory locks (`fcntl(F_GETLK)`) on single-file targets or shallow
/// SQLite/lockfile entries inside a directory target. No-op on non-Unix platforms.
fn check_unix_advisory_locks(target: &Path) -> Option<SafetyReason> {
    #[cfg(unix)]
    {
        let Ok(meta) = fs::symlink_metadata(target) else {
            return None;
        };
        if is_symlink_or_reparse_point(&meta) || is_cloud_placeholder(target, &meta) {
            return None;
        }
        if meta.is_file() {
            if let Some(pid) = probe_unix_advisory_lock(target) {
                return Some(
                    SafetyReason::new(
                        "locked_file",
                        format!("File holds an active POSIX advisory lock (PID {pid})"),
                    )
                    .with_detail(target.display().to_string()),
                );
            }
            return None;
        }
        if !meta.is_dir() {
            return None;
        }

        let mut visited = 0usize;
        let walker = WalkDir::new(target)
            .max_depth(3)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| e.depth() == 0 || !e.file_type().is_symlink());

        for entry_res in walker {
            visited += 1;
            if visited > MAX_LOCK_SCAN_ENTRIES {
                break;
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            if entry.depth() == 0 || !entry.file_type().is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str() else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            let is_probe_candidate = LOCKFILE_EXACT_NAMES.contains(&name)
                || lower.ends_with(".db")
                || lower.ends_with(".sqlite")
                || lower.ends_with(".sqlite3")
                || lower.ends_with(".vscdb")
                || lower.ends_with(".lock")
                || lower.ends_with(".lck");
            if is_probe_candidate && let Some(pid) = probe_unix_advisory_lock(entry.path()) {
                return Some(
                    SafetyReason::new(
                        "locked_file",
                        format!("File '{name}' holds an active POSIX advisory lock (PID {pid})"),
                    )
                    .with_detail(entry.path().display().to_string()),
                );
            }
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = target;
        None
    }
}

/// Non-mutating Unix advisory lock probe (`fcntl(F_GETLK)`). Returns the blocking process PID
/// if another process holds a POSIX `fcntl` lock on `path`, or `None` if unlocked / non-Unix.
pub fn probe_unix_advisory_lock(path: &Path) -> Option<i32> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let Ok(meta) = fs::symlink_metadata(path) else {
            return None;
        };
        if !meta.is_file() || is_cloud_placeholder(path, &meta) {
            return None;
        }
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        // SAFETY: `O_RDONLY | O_NONBLOCK` never mutates file contents or mtime.
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
        if fd < 0 {
            return None;
        }
        let mut fl: libc::flock = unsafe { std::mem::zeroed() };
        fl.l_type = libc::F_WRLCK as libc::c_short;
        fl.l_whence = libc::SEEK_SET as libc::c_short;
        fl.l_start = 0;
        fl.l_len = 0;

        let res = unsafe { libc::fcntl(fd, libc::F_GETLK, &mut fl) };
        unsafe {
            libc::close(fd);
        }
        if res == 0 && fl.l_type != libc::F_UNLCK as libc::c_short {
            return Some(fl.l_pid);
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Queries the Windows Restart Manager (`RmStartSession` / `RmRegisterResources` / `RmGetList`)
/// for processes currently holding open handles to any file in `paths`.
///
/// Returns an empty vector on non-Windows platforms.
pub fn find_windows_file_lockers(paths: &[PathBuf]) -> Vec<FileLockerInfo> {
    #[cfg(windows)]
    {
        find_windows_file_lockers_impl(paths)
    }
    #[cfg(not(windows))]
    {
        let _ = paths;
        Vec::new()
    }
}

#[cfg(windows)]
fn collect_windows_rm_probe_files(target: &Path) -> Vec<PathBuf> {
    let Ok(meta) = fs::symlink_metadata(target) else {
        return Vec::new();
    };
    if is_symlink_or_reparse_point(&meta) || is_cloud_placeholder(target, &meta) {
        return Vec::new();
    }
    if meta.is_file() {
        return vec![target.to_path_buf()];
    }
    if !meta.is_dir() {
        return Vec::new();
    }
    let mut files = Vec::new();
    for entry_res in WalkDir::new(target)
        .max_depth(2)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if entry_res.file_type().is_file()
            && let Ok(m) = entry_res.metadata()
            && !is_cloud_placeholder(entry_res.path(), &m)
        {
            files.push(entry_res.into_path());
            if files.len() >= 12 {
                break;
            }
        }
    }
    files
}

#[cfg(windows)]
fn find_windows_file_lockers_impl(paths: &[PathBuf]) -> Vec<FileLockerInfo> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::RestartManager::{
        CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources,
        RmStartSession,
    };

    if paths.is_empty() {
        return Vec::new();
    }

    struct RmSessionGuard(u32);
    impl Drop for RmSessionGuard {
        fn drop(&mut self) {
            unsafe {
                RmEndSession(self.0);
            }
        }
    }

    let mut session: u32 = 0;
    let mut session_key = vec![0u16; (CCH_RM_SESSION_KEY as usize) + 1];
    let status = unsafe { RmStartSession(&mut session, 0, session_key.as_mut_ptr()) };
    if status != ERROR_SUCCESS {
        return Vec::new();
    }
    let _guard = RmSessionGuard(session);

    let wide_paths: Vec<Vec<u16>> = paths
        .iter()
        .map(|p| {
            dunce::simplified(p)
                .as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect()
        })
        .collect();
    let ptrs: Vec<*const u16> = wide_paths.iter().map(|w| w.as_ptr()).collect();

    let reg_status = unsafe {
        RmRegisterResources(
            session,
            ptrs.len() as u32,
            ptrs.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        )
    };
    if reg_status != ERROR_SUCCESS {
        return Vec::new();
    }

    let mut proc_info_needed: u32 = 0;
    let mut proc_info_count: u32 = 0;
    let mut reboot_reasons: u32 = 0;

    let first_status = unsafe {
        RmGetList(
            session,
            &mut proc_info_needed,
            &mut proc_info_count,
            std::ptr::null_mut(),
            &mut reboot_reasons,
        )
    };

    if first_status != ERROR_MORE_DATA || proc_info_needed == 0 {
        return Vec::new();
    }

    let mut infos: Vec<RM_PROCESS_INFO> =
        vec![unsafe { std::mem::zeroed() }; proc_info_needed as usize];
    proc_info_count = proc_info_needed;
    let second_status = unsafe {
        RmGetList(
            session,
            &mut proc_info_needed,
            &mut proc_info_count,
            infos.as_mut_ptr(),
            &mut reboot_reasons,
        )
    };

    if second_status != ERROR_SUCCESS {
        return Vec::new();
    }

    infos
        .into_iter()
        .take(proc_info_count as usize)
        .map(|info| {
            let end = info
                .strAppName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(info.strAppName.len());
            let app_name = String::from_utf16_lossy(&info.strAppName[..end]);
            FileLockerInfo {
                pid: info.Process.dwProcessId,
                app_name,
            }
        })
        .collect()
}
