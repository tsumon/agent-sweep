//! Stage 5: Read-only Git worktree and agent clone protection guard.
//!
//! All `git` invocations strictly set `GIT_OPTIONAL_LOCKS=0` and `--no-optional-locks`
//! so scanning and dry-run planning NEVER create `.git/index.lock` or mutate `.git/index` mtime.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use cleaner_core::{SafetyReason, is_cloud_placeholder};

/// Result of inspecting a candidate directory as a Git repository or linked worktree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitWorktreeStatus {
    /// Directory does not contain a `.git` file or directory.
    NotAGitWorktree,
    /// Worktree is clean, unlocked, has no in-progress git operation or stash,
    /// and `HEAD` is pushed / reachable from a remote-tracking ref.
    CleanPushed,
    /// One or more safety hazards were detected (or `git` failed — fail-closed).
    Unsafe { reasons: Vec<SafetyReason> },
}

impl GitWorktreeStatus {
    pub fn is_safe(&self) -> bool {
        !matches!(self, Self::Unsafe { .. })
    }
}

/// Injectable Git worktree inspector for Stage 5 safety evaluation.
pub trait GitInspector: Send + Sync {
    fn inspect_worktree(&self, path: &Path) -> GitWorktreeStatus;
}

/// Production `GitInspector` combining pure-Rust `.git` pre-filtering/state checks with
/// read-only `git -C <dir> --no-optional-locks` queries (`GIT_OPTIONAL_LOCKS=0`).
#[derive(Debug, Default, Clone, Copy)]
pub struct CliGitInspector;

/// Git administrative marker files/directories indicating an unfinished in-progress operation.
const IN_PROGRESS_GIT_MARKERS: &[&str] = &[
    "MERGE_HEAD",
    "REBASE_HEAD",
    "rebase-merge",
    "rebase-apply",
    "CHERRY_PICK_HEAD",
    "BISECT_LOG",
    "REVERT_HEAD",
];

impl GitInspector for CliGitInspector {
    fn inspect_worktree(&self, path: &Path) -> GitWorktreeStatus {
        // 1. Pure-Rust `.git` pre-filter (zero subprocess overhead for non-git paths).
        let dot_git = path.join(".git");
        let Ok(dot_git_meta) = fs::symlink_metadata(&dot_git) else {
            return GitWorktreeStatus::NotAGitWorktree;
        };

        let mut reasons = Vec::new();

        // 2. Resolve `.git` directory (handles both standalone clones and linked worktrees).
        let git_dir = match resolve_git_admin_dir(path, &dot_git, &dot_git_meta) {
            Ok(dir) => dir,
            Err(reason) => {
                reasons.push(reason);
                return GitWorktreeStatus::Unsafe { reasons };
            }
        };

        // 3. Pure-Rust checks inside `git_dir` (in-progress ops, locked worktree, index.lock).
        for marker in IN_PROGRESS_GIT_MARKERS {
            let marker_path = git_dir.join(marker);
            if fs::symlink_metadata(&marker_path).is_ok() {
                reasons.push(
                    SafetyReason::new(
                        "git_in_progress_op",
                        format!("Git operation in progress ('{marker}' present)"),
                    )
                    .with_detail(marker_path.display().to_string()),
                );
            }
        }

        let locked_marker = git_dir.join("locked");
        if fs::symlink_metadata(&locked_marker).is_ok() {
            reasons.push(
                SafetyReason::new(
                    "git_worktree_locked",
                    "Git worktree is locked ('locked' marker present)",
                )
                .with_detail(locked_marker.display().to_string()),
            );
        }

        let index_lock = git_dir.join("index.lock");
        if fs::symlink_metadata(&index_lock).is_ok() {
            reasons.push(
                SafetyReason::new(
                    "git_index_lock",
                    "Git '.git/index.lock' exists; repository is currently busy",
                )
                .with_detail(index_lock.display().to_string()),
            );
        }

        // 4. Read-only `git status --porcelain=v2 --branch` with `GIT_OPTIONAL_LOCKS=0`.
        let status_out = match run_git_readonly(
            path,
            &[
                "status",
                "--porcelain=v2",
                "--branch",
                "--untracked-files=normal",
            ],
        ) {
            Ok(out) => out,
            Err(err) => {
                reasons.push(
                    SafetyReason::new(
                        "git_error",
                        format!("Fail-closed: unable to inspect git status: {err}"),
                    )
                    .with_detail(path.display().to_string()),
                );
                return GitWorktreeStatus::Unsafe { reasons };
            }
        };

        if !status_out.status.success() {
            let stderr = String::from_utf8_lossy(&status_out.stderr)
                .trim()
                .to_string();
            reasons.push(
                SafetyReason::new(
                    "git_error",
                    format!("Fail-closed: git status failed: {stderr}"),
                )
                .with_detail(path.display().to_string()),
            );
            return GitWorktreeStatus::Unsafe { reasons };
        }

        let stdout = String::from_utf8_lossy(&status_out.stdout);
        let parsed = parse_porcelain_v2_status(&stdout);

        if parsed.dirty_or_untracked_count > 0 {
            reasons.push(
                SafetyReason::new(
                    "git_dirty_worktree",
                    format!(
                        "Worktree has {} uncommitted or untracked file(s)",
                        parsed.dirty_or_untracked_count
                    ),
                )
                .with_detail(path.display().to_string()),
            );
        }

        if parsed.unborn_head {
            reasons.push(
                SafetyReason::new(
                    "git_unborn_head",
                    "Worktree has an unborn/initial branch with no pushed commits",
                )
                .with_detail(path.display().to_string()),
            );
        } else if parsed.has_upstream {
            match parsed.ahead_count {
                Some(ahead) if ahead > 0 => {
                    reasons.push(
                        SafetyReason::new(
                            "git_unpushed_commits",
                            format!("Worktree has {ahead} unpushed commit(s) ahead of upstream"),
                        )
                        .with_detail(path.display().to_string()),
                    );
                }
                Some(0) => {}
                _ => {
                    // Fallback explicit `rev-list --count @{u}..HEAD` check (fail-closed).
                    match check_upstream_ahead(path) {
                        Ok(0) => {}
                        Ok(ahead) => {
                            reasons.push(
                                SafetyReason::new(
                                    "git_unpushed_commits",
                                    format!(
                                        "Worktree has {ahead} unpushed commit(s) ahead of upstream"
                                    ),
                                )
                                .with_detail(path.display().to_string()),
                            );
                        }
                        Err(err) => {
                            reasons.push(
                                SafetyReason::new(
                                    "git_error",
                                    format!(
                                        "Fail-closed: unable to verify upstream commits: {err}"
                                    ),
                                )
                                .with_detail(path.display().to_string()),
                            );
                        }
                    }
                }
            }
        } else {
            // Detached HEAD or branch without an upstream: verify HEAD is reachable from at least
            // one remote-tracking ref (`git branch -r --contains HEAD`).
            match check_head_reachable_from_remote(path) {
                Ok(true) => {}
                Ok(false) => {
                    let msg = if parsed.detached_head {
                        "Detached HEAD commit is not reachable from any remote-tracking branch"
                    } else {
                        "Current branch has no upstream and HEAD is not reachable from any remote-tracking branch"
                    };
                    reasons.push(
                        SafetyReason::new("git_unreachable_head", msg)
                            .with_detail(path.display().to_string()),
                    );
                }
                Err(err) => {
                    reasons.push(
                        SafetyReason::new(
                            "git_error",
                            format!("Fail-closed: unable to check remote reachability: {err}"),
                        )
                        .with_detail(path.display().to_string()),
                    );
                }
            }
        }

        // 5. Non-empty stash check (`refs/stash`).
        match check_has_stash(path) {
            Ok(true) => {
                reasons.push(
                    SafetyReason::new(
                        "git_stash_present",
                        "Repository contains stashed changes in refs/stash",
                    )
                    .with_detail(path.display().to_string()),
                );
            }
            Ok(false) => {}
            Err(err) => {
                reasons.push(
                    SafetyReason::new(
                        "git_error",
                        format!("Fail-closed: unable to verify git stash state: {err}"),
                    )
                    .with_detail(path.display().to_string()),
                );
            }
        }

        if reasons.is_empty() {
            GitWorktreeStatus::CleanPushed
        } else {
            GitWorktreeStatus::Unsafe { reasons }
        }
    }
}

fn resolve_git_admin_dir(
    worktree_root: &Path,
    dot_git: &Path,
    meta: &fs::Metadata,
) -> Result<PathBuf, SafetyReason> {
    if meta.is_dir() {
        return Ok(dot_git.to_path_buf());
    }
    if meta.is_file() && !is_cloud_placeholder(dot_git, meta) {
        let raw = fs::read_to_string(dot_git).map_err(|err| {
            SafetyReason::new(
                "git_error",
                format!("Fail-closed: unable to read .git pointer file: {err}"),
            )
            .with_detail(dot_git.display().to_string())
        })?;
        let first_line = raw.lines().next().unwrap_or_default().trim();
        let Some(target) = first_line.strip_prefix("gitdir:").map(str::trim) else {
            return Err(SafetyReason::new(
                "git_error",
                "Fail-closed: malformed .git pointer file (missing 'gitdir:')",
            )
            .with_detail(dot_git.display().to_string()));
        };
        if target.is_empty() {
            return Err(SafetyReason::new(
                "git_error",
                "Fail-closed: empty gitdir target in .git file",
            )
            .with_detail(dot_git.display().to_string()));
        }
        let path = PathBuf::from(target);
        return Ok(if path.is_absolute() {
            path
        } else {
            worktree_root.join(path)
        });
    }

    Err(
        SafetyReason::new("git_error", "Fail-closed: unsupported .git entry type")
            .with_detail(dot_git.display().to_string()),
    )
}

fn run_git_readonly(path: &Path, args: &[&str]) -> Result<Output, String> {
    let simplified = dunce::simplified(path);
    Command::new("git")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .arg("-C")
        .arg(simplified)
        .arg("--no-optional-locks")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|err| err.to_string())
}

#[derive(Debug, Default)]
struct ParsedPorcelainV2 {
    unborn_head: bool,
    detached_head: bool,
    has_upstream: bool,
    ahead_count: Option<u64>,
    dirty_or_untracked_count: usize,
}

fn parse_porcelain_v2_status(stdout: &str) -> ParsedPorcelainV2 {
    let mut parsed = ParsedPorcelainV2::default();
    for line in stdout.lines() {
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# ") {
            if let Some(oid) = rest.strip_prefix("branch.oid ") {
                if oid.trim() == "(initial)" {
                    parsed.unborn_head = true;
                }
            } else if let Some(head) = rest.strip_prefix("branch.head ") {
                if head.trim() == "(detached)" {
                    parsed.detached_head = true;
                }
            } else if rest.starts_with("branch.upstream ") {
                parsed.has_upstream = true;
            } else if let Some(ab) = rest.strip_prefix("branch.ab ") {
                // Format: `+<ahead> -<behind>`
                if let Some(ahead_tok) = ab.split_whitespace().next()
                    && let Some(num) = ahead_tok.strip_prefix('+')
                    && let Ok(n) = num.parse::<u64>()
                {
                    parsed.ahead_count = Some(n);
                }
            }
        } else {
            // `1 ...` (ordinary changed), `2 ...` (renamed/copied), `u ...` (unmerged),
            // `? ...` (untracked non-ignored).
            parsed.dirty_or_untracked_count += 1;
        }
    }
    parsed
}

fn check_upstream_ahead(path: &Path) -> Result<u64, String> {
    let out = run_git_readonly(path, &["rev-list", "--count", "@{u}..HEAD"])?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.trim()
        .parse::<u64>()
        .map_err(|err| format!("failed to parse ahead count '{}': {err}", text.trim()))
}

fn check_head_reachable_from_remote(path: &Path) -> Result<bool, String> {
    let out = run_git_readonly(path, &["branch", "-r", "--contains", "HEAD"])?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(!text.trim().is_empty())
}

fn check_has_stash(path: &Path) -> Result<bool, String> {
    let out = run_git_readonly(path, &["rev-parse", "--verify", "--quiet", "refs/stash"])?;
    // `git rev-parse --verify --quiet refs/stash` exits 0 if refs/stash exists, 1 if absent.
    if out.status.success() {
        return Ok(true);
    }
    if out.status.code() == Some(1) {
        return Ok(false);
    }
    Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
}
