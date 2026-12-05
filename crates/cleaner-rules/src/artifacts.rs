use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use cleaner_core::{
    Category, CleanStrategy, DiscoveryContext, RiskTier, RuleCandidate, RuleDetector,
    deduplicate_candidates, walk_root_parallel,
};
use ignore::WalkState;
use rayon::prelude::*;

use crate::agents::{build_git_worktree_remove_strategy, resolve_git_worktree_main_repo};
use crate::paths::{
    TargetOs, dedup_paths, effective_scan_roots, env_path, exists_no_follow, is_real_dir,
    is_real_file, measure_advisory_dir, resolve_env_or_defaults, windows_local_appdata_dir,
    xdg_cache_home,
};

/// Parsed entry from `git worktree list --porcelain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWorktree {
    pub path: PathBuf,
    pub head: Option<String>,
    pub branch: Option<String>,
    pub bare: bool,
    pub detached: bool,
    pub locked: bool,
    pub locked_reason: Option<String>,
    pub prunable: bool,
    pub prunable_reason: Option<String>,
}

/// Pure parser for `git worktree list --porcelain` output.
pub fn parse_git_worktree_porcelain(output: &str) -> Vec<ParsedWorktree> {
    let mut result = Vec::new();
    let mut current: Option<ParsedWorktree> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if let Some(wt) = current.take() {
                result.push(wt);
            }
            continue;
        }
        if let Some(path_str) = line.strip_prefix("worktree ") {
            if let Some(wt) = current.take() {
                result.push(wt);
            }
            current = Some(ParsedWorktree {
                path: PathBuf::from(path_str.trim()),
                head: None,
                branch: None,
                bare: false,
                detached: false,
                locked: false,
                locked_reason: None,
                prunable: false,
                prunable_reason: None,
            });
            continue;
        }
        let Some(wt) = current.as_mut() else {
            continue;
        };
        if let Some(head) = line.strip_prefix("HEAD ") {
            wt.head = Some(head.trim().to_string());
        } else if let Some(branch) = line.strip_prefix("branch ") {
            wt.branch = Some(branch.trim().to_string());
        } else if line == "bare" {
            wt.bare = true;
        } else if line == "detached" {
            wt.detached = true;
        } else if line == "locked" {
            wt.locked = true;
        } else if let Some(reason) = line.strip_prefix("locked ") {
            wt.locked = true;
            wt.locked_reason = Some(reason.trim().to_string());
        } else if line == "prunable" {
            wt.prunable = true;
        } else if let Some(reason) = line.strip_prefix("prunable ") {
            wt.prunable = true;
            wt.prunable_reason = Some(reason.trim().to_string());
        }
    }

    if let Some(wt) = current {
        result.push(wt);
    }

    result
}

/// Discovers project-local build outputs, virtualenvs, global build caches, Xcode caches,
/// git worktrees/agent copies, and test verification media (`Category::ProjectBuilds`).
#[derive(Debug, Clone, Copy)]
pub struct ProjectBuildDetector {
    os: TargetOs,
}

impl Default for ProjectBuildDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl ProjectBuildDetector {
    pub const fn new() -> Self {
        Self {
            os: TargetOs::current(),
        }
    }

    pub const fn for_os(os: TargetOs) -> Self {
        Self { os }
    }
}

impl RuleDetector for ProjectBuildDetector {
    fn id(&self) -> &str {
        "project-builds"
    }

    fn category(&self) -> Category {
        Category::ProjectBuilds
    }

    fn detect(&self, ctx: &DiscoveryContext<'_>) -> Vec<RuleCandidate> {
        if ctx.cancel.load(Ordering::Relaxed) {
            return Vec::new();
        }

        let mut out = Vec::new();
        detect_project_local_artifacts(ctx, &mut out);
        detect_global_build_caches(ctx, self.os, &mut out);
        detect_xcode(ctx, self.os, &mut out);
        detect_android(ctx, &mut out);
        detect_rustup(ctx, &mut out);
        detect_global_agent_worktrees(ctx, &mut out);

        deduplicate_candidates(out)
    }
}

/// Walks user-configured `scan_roots` in parallel using `walk_root_parallel`,
/// pruning immediately upon entering matched build/VCS directories.
fn detect_project_local_artifacts(ctx: &DiscoveryContext<'_>, out: &mut Vec<RuleCandidate>) {
    let scan_roots = effective_scan_roots(ctx);
    let active_venv_canon =
        env_path(ctx.paths, "VIRTUAL_ENV").map(|p| dunce::canonicalize(&p).unwrap_or(p));
    let home_dir = ctx.paths.home_dir();

    let collected: Mutex<Vec<RuleCandidate>> = Mutex::new(Vec::new());
    let git_repos: Mutex<HashSet<PathBuf>> = Mutex::new(HashSet::new());

    for root in scan_roots {
        if ctx.cancel.load(Ordering::Relaxed) {
            break;
        }
        let scan_root = root.clone();
        let collected_ref = &collected;
        let git_repos_ref = &git_repos;
        let active_venv_ref = &active_venv_canon;
        let home_ref = &home_dir;

        let _ = walk_root_parallel(&root, ctx.mount_guard, ctx.cancel, None, |entry| {
            if entry.depth() == 0 {
                return WalkState::Continue;
            }
            if !entry.file_type().is_some_and(|ft| ft.is_dir()) {
                return WalkState::Continue;
            }

            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                return WalkState::Continue;
            };
            let Some(parent) = path.parent() else {
                return WalkState::Continue;
            };

            // Explicit golden-baseline / asset exclusions — NEVER emit or prune erroneously.
            if matches!(
                name,
                "__snapshots__" | "fixtures" | "docs" | "public" | "assets"
            ) {
                return WalkState::Continue;
            }

            // `.git` directory: record owning repo for worktree discovery and skip recursing `.git/*`.
            if name == ".git" {
                if is_real_dir(&path.join("worktrees"))
                    && let Ok(mut repos) = git_repos_ref.lock()
                {
                    repos.insert(parent.to_path_buf());
                }
                return WalkState::Skip;
            }

            // `.claude/worktrees` inside a project repo
            if name == ".claude" {
                let wt_root = path.join("worktrees");
                if is_real_dir(&wt_root) {
                    let mut wts = Vec::new();
                    collect_worktrees_under_dir(&wt_root, "claude", Some(&scan_root), &mut wts);
                    if !wts.is_empty()
                        && let Ok(mut guard) = collected_ref.lock()
                    {
                        guard.extend(wts);
                    }
                }
                return WalkState::Skip;
            }

            // JS/TS `node_modules` (requires sibling `package.json`)
            if name == "node_modules" {
                if is_real_file(&parent.join("package.json")) {
                    let is_pnpm = exists_no_follow(&parent.join("pnpm-lock.yaml"))
                        || is_real_dir(&path.join(".pnpm"));
                    let cand = RuleCandidate::new(
                        "build.js.node_modules",
                        project_label("node_modules", parent),
                        Category::ProjectBuilds,
                        RiskTier::SafeRebuildable,
                        path,
                        CleanStrategy::Trash,
                    )
                    .with_project_root(parent)
                    .with_scan_root(&scan_root)
                    .with_tags(["build", "js", "node_modules"])
                    .with_active_processes(["node", "npm", "pnpm", "yarn", "bun", "vite", "next"])
                    .with_cow_capable(cfg!(target_os = "macos") || is_pnpm)
                    .with_hardlink_heavy(is_pnpm);
                    if let Ok(mut guard) = collected_ref.lock() {
                        guard.push(cand);
                    }
                }
                // Always prune inside node_modules for traversal speed.
                return WalkState::Skip;
            }

            // JS/TS framework caches (require sibling `package.json`)
            if matches!(
                name,
                ".next"
                    | ".nuxt"
                    | ".turbo"
                    | ".svelte-kit"
                    | ".vite"
                    | ".parcel-cache"
                    | ".astro"
                    | ".docusaurus"
            ) {
                if is_real_file(&parent.join("package.json")) {
                    let cand = RuleCandidate::new(
                        "build.js.framework_cache",
                        project_label(name, parent),
                        Category::ProjectBuilds,
                        RiskTier::SafeRebuildable,
                        path,
                        CleanStrategy::Trash,
                    )
                    .with_project_root(parent)
                    .with_scan_root(&scan_root)
                    .with_tags(["build", "js", "framework-cache"])
                    .with_active_processes(["node", "next", "nuxt", "vite", "turbo", "astro"]);
                    if let Ok(mut guard) = collected_ref.lock() {
                        guard.push(cand);
                    }
                    return WalkState::Skip;
                }
                return WalkState::Continue;
            }

            // Angular `.angular/cache`
            if name == ".angular" {
                let angular_cache = path.join("cache");
                if is_real_dir(&angular_cache) && is_real_file(&parent.join("package.json")) {
                    let cand = RuleCandidate::new(
                        "build.js.angular_cache",
                        project_label(".angular/cache", parent),
                        Category::ProjectBuilds,
                        RiskTier::SafeRebuildable,
                        angular_cache,
                        CleanStrategy::Trash,
                    )
                    .with_project_root(parent)
                    .with_scan_root(&scan_root)
                    .with_tags(["build", "js", "angular"])
                    .with_active_processes(["node", "ng"]);
                    if let Ok(mut guard) = collected_ref.lock() {
                        guard.push(cand);
                    }
                }
                return WalkState::Skip;
            }

            // JS/TS / Gradle build outputs (`dist`, `build`, `out`):
            // MUST have build config marker AND verify NO tracked files via `git ls-files`.
            if matches!(name, "dist" | "build" | "out") {
                let is_gradle = name == "build" && has_gradle_marker(parent);
                let is_js_build = has_js_build_marker(parent);
                if (is_gradle || is_js_build)
                    && is_dir_git_untracked(parent, name, home_ref.as_deref())
                {
                    let (rule_id, tags, procs): (&str, &[&str], &[&str]) = if is_gradle {
                        (
                            "build.gradle.output",
                            &["build", "gradle"],
                            &["gradle", "java"],
                        )
                    } else {
                        (
                            "build.js.output",
                            &["build", "js"],
                            &["node", "vite", "next", "tsc", "webpack"],
                        )
                    };
                    let cand = RuleCandidate::new(
                        rule_id,
                        project_label(name, parent),
                        Category::ProjectBuilds,
                        RiskTier::SafeRebuildable,
                        path,
                        CleanStrategy::Trash,
                    )
                    .with_project_root(parent)
                    .with_scan_root(&scan_root)
                    .with_tags(tags.iter().copied())
                    .with_active_processes(procs.iter().copied());
                    if let Ok(mut guard) = collected_ref.lock() {
                        guard.push(cand);
                    }
                    return WalkState::Skip;
                }
                return WalkState::Continue;
            }

            // Python virtual environments (`.venv`, `venv`, `env`) — MUST contain `pyvenv.cfg`!
            if matches!(name, ".venv" | "venv" | "env") {
                if !is_real_file(&path.join("pyvenv.cfg")) {
                    // Never mistake a source directory named `env/` for a Python virtualenv!
                    return WalkState::Continue;
                }
                // Skip if currently activated via `$VIRTUAL_ENV`.
                if let Some(active) = active_venv_ref.as_ref() {
                    let canon = dunce::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
                    if &canon == active {
                        return WalkState::Skip;
                    }
                }
                let cand = RuleCandidate::new(
                    "build.python.venv",
                    project_label(name, parent),
                    Category::ProjectBuilds,
                    RiskTier::SafeRebuildable,
                    path,
                    CleanStrategy::Trash,
                )
                .with_project_root(parent)
                .with_scan_root(&scan_root)
                .with_tags(["build", "python", "venv"])
                .with_active_processes(["python", "python3", "pytest", "uvicorn"]);
                if let Ok(mut guard) = collected_ref.lock() {
                    guard.push(cand);
                }
                return WalkState::Skip;
            }

            // Python caches (`__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.tox`, `.nox`, `.hypothesis`, `*.egg-info`)
            if matches!(
                name,
                "__pycache__"
                    | ".pytest_cache"
                    | ".mypy_cache"
                    | ".ruff_cache"
                    | ".tox"
                    | ".nox"
                    | ".hypothesis"
            ) || name.ends_with(".egg-info")
            {
                let cand = RuleCandidate::new(
                    "build.python.cache",
                    project_label(name, parent),
                    Category::ProjectBuilds,
                    RiskTier::SafeRebuildable,
                    path,
                    CleanStrategy::Trash,
                )
                .with_project_root(parent)
                .with_scan_root(&scan_root)
                .with_tags(["build", "python", "cache"])
                .with_active_processes(["python", "python3", "pytest", "mypy", "ruff"]);
                if let Ok(mut guard) = collected_ref.lock() {
                    guard.push(cand);
                }
                return WalkState::Skip;
            }

            // Rust `target/` (sibling `Cargo.toml`) OR Maven `target/` (sibling `pom.xml`)
            if name == "target" {
                if is_real_file(&parent.join("Cargo.toml")) {
                    let cand = RuleCandidate::new(
                        "build.rust.target",
                        project_label("target (Rust)", parent),
                        Category::ProjectBuilds,
                        RiskTier::SafeRebuildable,
                        path,
                        CleanStrategy::Trash,
                    )
                    .with_project_root(parent)
                    .with_scan_root(&scan_root)
                    .with_tags(["build", "rust"])
                    .with_active_processes(["cargo", "rustc", "rust-analyzer"]);
                    if let Ok(mut guard) = collected_ref.lock() {
                        guard.push(cand);
                    }
                    return WalkState::Skip;
                }
                if is_real_file(&parent.join("pom.xml")) {
                    let cand = RuleCandidate::new(
                        "build.maven.target",
                        project_label("target (Maven)", parent),
                        Category::ProjectBuilds,
                        RiskTier::SafeRebuildable,
                        path,
                        CleanStrategy::Trash,
                    )
                    .with_project_root(parent)
                    .with_scan_root(&scan_root)
                    .with_tags(["build", "java", "maven"])
                    .with_active_processes(["mvn", "java"]);
                    if let Ok(mut guard) = collected_ref.lock() {
                        guard.push(cand);
                    }
                    return WalkState::Skip;
                }
                return WalkState::Continue;
            }

            // Swift `.build/` (sibling `Package.swift`)
            if name == ".build" && is_real_file(&parent.join("Package.swift")) {
                let cand = RuleCandidate::new(
                    "build.swift.build",
                    project_label(".build (Swift)", parent),
                    Category::ProjectBuilds,
                    RiskTier::SafeRebuildable,
                    path,
                    CleanStrategy::Trash,
                )
                .with_project_root(parent)
                .with_scan_root(&scan_root)
                .with_tags(["build", "swift"])
                .with_active_processes(["swift", "swift-build", "sourcekit-lsp"]);
                if let Ok(mut guard) = collected_ref.lock() {
                    guard.push(cand);
                }
                return WalkState::Skip;
            }

            // Project-local `.gradle/` (sibling `build.gradle*` / `settings.gradle*`)
            if name == ".gradle" && has_gradle_marker(parent) {
                let cand = RuleCandidate::new(
                    "build.gradle.local_cache",
                    project_label(".gradle", parent),
                    Category::ProjectBuilds,
                    RiskTier::SafeRebuildable,
                    path,
                    CleanStrategy::Trash,
                )
                .with_project_root(parent)
                .with_scan_root(&scan_root)
                .with_tags(["build", "gradle"])
                .with_active_processes(["gradle", "java"]);
                if let Ok(mut guard) = collected_ref.lock() {
                    guard.push(cand);
                }
                return WalkState::Skip;
            }

            // Zig `.zig-cache/` (sibling `build.zig`)
            if name == ".zig-cache" && is_real_file(&parent.join("build.zig")) {
                let cand = RuleCandidate::new(
                    "build.zig.cache",
                    project_label(".zig-cache", parent),
                    Category::ProjectBuilds,
                    RiskTier::SafeRebuildable,
                    path,
                    CleanStrategy::Trash,
                )
                .with_project_root(parent)
                .with_scan_root(&scan_root)
                .with_tags(["build", "zig"])
                .with_active_processes(["zig", "zls"]);
                if let Ok(mut guard) = collected_ref.lock() {
                    guard.push(cand);
                }
                return WalkState::Skip;
            }

            // CMake `cmake-build-*` (sibling `CMakeLists.txt`)
            if name.starts_with("cmake-build-") && is_real_file(&parent.join("CMakeLists.txt")) {
                let cand = RuleCandidate::new(
                    "build.cmake.output",
                    project_label(name, parent),
                    Category::ProjectBuilds,
                    RiskTier::SafeRebuildable,
                    path,
                    CleanStrategy::Trash,
                )
                .with_project_root(parent)
                .with_scan_root(&scan_root)
                .with_tags(["build", "cmake", "cpp"])
                .with_active_processes([
                    "cmake", "ninja", "make", "clang", "clang++", "gcc", "g++", "clion",
                ]);
                if let Ok(mut guard) = collected_ref.lock() {
                    guard.push(cand);
                }
                return WalkState::Skip;
            }

            // Dart / Flutter `.dart_tool/` (sibling `pubspec.yaml`)
            if name == ".dart_tool" && is_real_file(&parent.join("pubspec.yaml")) {
                let cand = RuleCandidate::new(
                    "build.dart.tool_cache",
                    project_label(".dart_tool", parent),
                    Category::ProjectBuilds,
                    RiskTier::SafeRebuildable,
                    path,
                    CleanStrategy::Trash,
                )
                .with_project_root(parent)
                .with_scan_root(&scan_root)
                .with_tags(["build", "dart", "flutter"])
                .with_active_processes(["dart", "flutter"]);
                if let Ok(mut guard) = collected_ref.lock() {
                    guard.push(cand);
                }
                return WalkState::Skip;
            }

            // Cypress media outputs (`cypress/videos`, `cypress/screenshots`) — NEVER `cypress/fixtures`!
            if name == "cypress" {
                if has_test_project_marker(parent) {
                    for sub in ["videos", "screenshots"] {
                        let media_dir = path.join(sub);
                        if is_real_dir(&media_dir) {
                            let cand = RuleCandidate::new(
                                "build.test_media.cypress",
                                project_label(&format!("cypress/{sub}"), parent),
                                Category::ProjectBuilds,
                                RiskTier::CautionHistory,
                                media_dir,
                                CleanStrategy::Trash,
                            )
                            .with_project_root(parent)
                            .with_scan_root(&scan_root)
                            .with_tags(["test-media", "cypress"])
                            .with_selected_by_default(false);
                            if let Ok(mut guard) = collected_ref.lock() {
                                guard.push(cand);
                            }
                        }
                    }
                }
                return WalkState::Skip;
            }

            // Test & verification media / coverage reports (T2)
            if matches!(
                name,
                "playwright-report"
                    | "test-results"
                    | "blob-report"
                    | ".playwright-mcp"
                    | "coverage"
                    | "htmlcov"
                    | ".nyc_output"
            ) && has_test_project_marker(parent)
            {
                let mut tags = vec!["test-media"];
                if name == ".playwright-mcp" {
                    tags.push("mcp");
                }
                let cand = RuleCandidate::new(
                    "build.test_media",
                    project_label(name, parent),
                    Category::ProjectBuilds,
                    RiskTier::CautionHistory,
                    path,
                    CleanStrategy::Trash,
                )
                .with_project_root(parent)
                .with_scan_root(&scan_root)
                .with_tags(tags)
                .with_selected_by_default(false);
                if let Ok(mut guard) = collected_ref.lock() {
                    guard.push(cand);
                }
                return WalkState::Skip;
            }

            WalkState::Continue
        });
    }

    if let Ok(mut guard) = collected.into_inner() {
        out.append(&mut guard);
    }

    // Discover git worktrees via `git worktree list --porcelain` (GIT_OPTIONAL_LOCKS=0) in parallel.
    if let Ok(repos) = git_repos.into_inner() {
        let repos_vec: Vec<PathBuf> = repos.into_iter().collect();
        let wt_candidates: Vec<RuleCandidate> = repos_vec
            .par_iter()
            .flat_map_iter(|repo| {
                if ctx.cancel.load(Ordering::Relaxed) {
                    return Vec::new();
                }
                let mut local = Vec::new();
                inspect_repo_git_worktrees(repo, &mut local);
                local
            })
            .collect();
        out.extend(wt_candidates);
    }
}

/// Inspects a git repository's linked worktrees via `git worktree list --porcelain`
/// using `GIT_OPTIONAL_LOCKS=0` and `--no-optional-locks` (never mutates `.git/index`).
fn inspect_repo_git_worktrees(repo: &Path, out: &mut Vec<RuleCandidate>) {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .arg("--no-optional-locks")
        .arg("worktree")
        .arg("list")
        .arg("--porcelain")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output();

    let Ok(output) = output else {
        return;
    };
    if !output.status.success() {
        return;
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let worktrees = parse_git_worktree_porcelain(&stdout);
    let repo_canon = dunce::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf());
    let repo_str = dunce::simplified(&repo_canon)
        .to_string_lossy()
        .into_owned();

    let mut emitted_prune = false;

    // Skip index 0 (the main working tree is NEVER a cleanup target).
    for wt in worktrees.into_iter().skip(1) {
        if wt.bare {
            continue;
        }
        if wt.prunable {
            if !emitted_prune {
                emitted_prune = true;
                let missing = !exists_no_follow(&wt.path);
                let mut cand = RuleCandidate::new(
                    "build.git.worktree_prune",
                    format!("Prunable git worktree metadata ({repo_str})"),
                    Category::ProjectBuilds,
                    RiskTier::SafeRebuildable,
                    repo.join(".git").join("worktrees"),
                    CleanStrategy::DelegateCli {
                        program: "git".to_string(),
                        args: vec![
                            "-C".to_string(),
                            repo_str.clone(),
                            "worktree".to_string(),
                            "prune".to_string(),
                        ],
                        preview_cmd: format!("git -C {repo_str} worktree prune"),
                    },
                )
                .with_project_root(repo)
                .with_tags(["git", "worktree", "prunable"])
                .with_deduplicate_key(format!("git-worktree-prune:{}", repo_canon.display()))
                .with_priority(50);

                if missing {
                    cand = cand.with_virtual(true);
                }
                out.push(cand);
            }
            continue;
        }

        if !exists_no_follow(&wt.path) {
            continue;
        }

        let wt_label = wt
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("worktree");
        let mut tags = vec!["git", "worktree"];
        if wt.locked {
            tags.push("locked");
        }
        let strategy = build_git_worktree_remove_strategy(Some(repo), &wt.path);
        out.push(
            RuleCandidate::new(
                "build.git.worktree",
                format!("Git worktree ({wt_label})"),
                Category::ProjectBuilds,
                RiskTier::HighRiskExternal,
                wt.path,
                strategy,
            )
            .with_project_root(repo)
            .with_tags(tags)
            .with_selected_by_default(false)
            .with_priority(50),
        );
    }
}

/// Global agent worktree roots (`~/.cursor/worktrees/*`, `$CODEX_HOME/worktrees/*`, `~/.gemini/antigravity/worktrees/*`).
fn detect_global_agent_worktrees(ctx: &DiscoveryContext<'_>, out: &mut Vec<RuleCandidate>) {
    if let Some(home) = ctx.paths.home_dir() {
        let cursor_wt = home.join(".cursor").join("worktrees");
        if is_real_dir(&cursor_wt) {
            collect_worktrees_under_dir(&cursor_wt, "cursor", None, out);
        }

        let ag_wt = home.join(".gemini").join("antigravity").join("worktrees");
        if is_real_dir(&ag_wt) {
            collect_worktrees_under_dir(&ag_wt, "antigravity", None, out);
        }
    }

    let codex_defaults = ctx
        .paths
        .home_dir()
        .map(|h| vec![h.join(".codex")])
        .unwrap_or_default();
    for codex_root in resolve_env_or_defaults(ctx.paths, &["CODEX_HOME"], codex_defaults) {
        let wt_dir = codex_root.join("worktrees");
        if is_real_dir(&wt_dir) {
            collect_worktrees_under_dir(&wt_dir, "codex", None, out);
        }
    }
}

fn collect_worktrees_under_dir(
    wt_root: &Path,
    agent_tag: &str,
    scan_root: Option<&Path>,
    out: &mut Vec<RuleCandidate>,
) {
    let Ok(entries) = fs::read_dir(wt_root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !is_real_dir(&path) {
            continue;
        }
        // Some agents (e.g. Cursor) group worktrees under `<root>/<repo-slug>/<wt-id>`.
        // If this dir has no `.git` directly, inspect 1 level deeper for actual worktrees.
        if !exists_no_follow(&path.join(".git"))
            && let Ok(sub_entries) = fs::read_dir(&path)
        {
            let mut found_nested = false;
            for sub in sub_entries.flatten() {
                let sub_path = sub.path();
                if is_real_dir(&sub_path) && exists_no_follow(&sub_path.join(".git")) {
                    found_nested = true;
                    push_agent_worktree_candidate(&sub_path, agent_tag, scan_root, out);
                }
            }
            if found_nested {
                continue;
            }
        }
        push_agent_worktree_candidate(&path, agent_tag, scan_root, out);
    }
}

fn push_agent_worktree_candidate(
    wt_path: &Path,
    agent_tag: &str,
    scan_root: Option<&Path>,
    out: &mut Vec<RuleCandidate>,
) {
    let name = wt_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("worktree");
    let main_repo = resolve_git_worktree_main_repo(wt_path);
    let strategy = build_git_worktree_remove_strategy(main_repo.as_deref(), wt_path);

    let mut cand = RuleCandidate::new(
        "build.git.agent_worktree",
        format!("Agent git worktree ({agent_tag}/{name})"),
        Category::ProjectBuilds,
        RiskTier::HighRiskExternal,
        wt_path,
        strategy,
    )
    .with_tags(["git", "worktree", agent_tag])
    .with_selected_by_default(false)
    .with_priority(50);

    if let Some(repo) = main_repo {
        cand = cand.with_project_root(repo);
    }
    if let Some(sr) = scan_root {
        cand = cand.with_scan_root(sr);
    }
    out.push(cand);
}

/// Global Gradle, Maven, Rust `$CARGO_TARGET_DIR`, and Go build/module caches.
fn detect_global_build_caches(
    ctx: &DiscoveryContext<'_>,
    os: TargetOs,
    out: &mut Vec<RuleCandidate>,
) {
    // Shared Rust target dir if explicitly configured via `$CARGO_TARGET_DIR`
    if let Some(cargo_target) = env_path(ctx.paths, "CARGO_TARGET_DIR")
        && is_real_dir(&cargo_target)
    {
        out.push(
            RuleCandidate::new(
                "build.rust.shared_target",
                "Rust shared CARGO_TARGET_DIR",
                Category::ProjectBuilds,
                RiskTier::SafeRebuildable,
                cargo_target,
                CleanStrategy::Trash,
            )
            .with_tags(["build", "rust"])
            .with_active_processes(["cargo", "rustc", "rust-analyzer"]),
        );
    }

    // Gradle global caches (`$GRADLE_USER_HOME` or `~/.gradle`): caches, wrapper/dists, daemon
    let gradle_defaults = ctx
        .paths
        .home_dir()
        .map(|h| vec![h.join(".gradle")])
        .unwrap_or_default();
    for gradle_home in resolve_env_or_defaults(ctx.paths, &["GRADLE_USER_HOME"], gradle_defaults) {
        if !is_real_dir(&gradle_home) {
            continue;
        }
        for (rel, rule_id, label) in [
            (
                "caches",
                "build.gradle.global_caches",
                "Gradle global caches",
            ),
            (
                "wrapper/dists",
                "build.gradle.wrapper_dists",
                "Gradle wrapper distributions",
            ),
            ("daemon", "build.gradle.daemon", "Gradle daemon logs"),
        ] {
            let dir = gradle_home.join(rel);
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        rule_id,
                        label,
                        Category::ProjectBuilds,
                        RiskTier::SafeRebuildable,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["build", "java", "gradle"])
                    .with_active_processes(["gradle", "java"]),
                );
            }
        }
    }

    // Maven local repository (`~/.m2/repository` — NEVER `~/.m2/settings.xml`)
    if let Some(home) = ctx.paths.home_dir() {
        let m2_repo = home.join(".m2").join("repository");
        if is_real_dir(&m2_repo) {
            out.push(
                RuleCandidate::new(
                    "build.maven.repository",
                    "Maven local repository cache",
                    Category::ProjectBuilds,
                    RiskTier::SafeRebuildable,
                    m2_repo,
                    CleanStrategy::Trash,
                )
                .with_tags(["build", "java", "maven"])
                .with_active_processes(["mvn", "java"]),
            );
        }
    }

    // Go GOCACHE (`DelegateCli(go clean -cache -testcache)`)
    let mut gocache_defaults = Vec::new();
    match os {
        TargetOs::MacOs => {
            if let Some(home) = ctx.paths.home_dir() {
                gocache_defaults.push(home.join("Library").join("Caches").join("go-build"));
            }
            if let Some(cache) = ctx.paths.cache_dir() {
                gocache_defaults.push(cache.join("go-build"));
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                gocache_defaults.push(cache.join("go-build"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                gocache_defaults.push(local.join("go-build"));
            }
        }
    }
    for dir in resolve_env_or_defaults(ctx.paths, &["GOCACHE"], gocache_defaults) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "build.go.cache",
                    "Go build & test cache (GOCACHE)",
                    Category::ProjectBuilds,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::DelegateCli {
                        program: "go".to_string(),
                        args: vec![
                            "clean".to_string(),
                            "-cache".to_string(),
                            "-testcache".to_string(),
                        ],
                        preview_cmd: "go clean -cache -testcache".to_string(),
                    },
                )
                .with_tags(["build", "go"])
                .with_active_processes(["go", "gopls"]),
            );
        }
    }

    // Go GOMODCACHE (`DelegateCli(go clean -modcache)` — files are 0444 read-only!)
    let mut gomod_defaults = Vec::new();
    if let Some(gopath_raw) = ctx.paths.env_var("GOPATH") {
        let sep = if os == TargetOs::Windows { ';' } else { ':' };
        if let Some(first) = gopath_raw.split(sep).find(|s| !s.trim().is_empty()) {
            let gp = crate::paths::expand_tilde(first, ctx.paths);
            gomod_defaults.push(gp.join("pkg").join("mod"));
        }
    }
    if gomod_defaults.is_empty()
        && let Some(home) = ctx.paths.home_dir()
    {
        gomod_defaults.push(home.join("go").join("pkg").join("mod"));
    }
    for dir in resolve_env_or_defaults(ctx.paths, &["GOMODCACHE"], dedup_paths(gomod_defaults)) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "build.go.modcache",
                    "Go module download cache (GOMODCACHE)",
                    Category::ProjectBuilds,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::DelegateCli {
                        program: "go".to_string(),
                        args: vec!["clean".to_string(), "-modcache".to_string()],
                        preview_cmd: "go clean -modcache".to_string(),
                    },
                )
                .with_tags(["build", "go"])
                .with_active_processes(["go", "gopls"]),
            );
        }
    }
}

/// macOS Xcode, CoreSimulator, CocoaPods, and Carthage build caches (T1) plus Archives (T2).
fn detect_xcode(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    if os != TargetOs::MacOs {
        return;
    }
    let Some(home) = ctx.paths.home_dir() else {
        return;
    };
    let procs = ["Xcode", "xcodebuild", "Simulator", "swift"];
    let dev = home.join("Library").join("Developer");
    let caches = home.join("Library").join("Caches");
    let xcode = dev.join("Xcode");
    let core_sim = dev.join("CoreSimulator");

    for (path, rule_id, label, risk) in [
        (
            xcode.join("DerivedData"),
            "build.xcode.derived_data",
            "Xcode DerivedData",
            RiskTier::SafeRebuildable,
        ),
        (
            xcode.join("iOS DeviceSupport"),
            "build.xcode.ios_device_support",
            "Xcode iOS DeviceSupport",
            RiskTier::SafeRebuildable,
        ),
        (
            xcode.join("watchOS DeviceSupport"),
            "build.xcode.watchos_device_support",
            "Xcode watchOS DeviceSupport",
            RiskTier::SafeRebuildable,
        ),
        (
            xcode.join("tvOS DeviceSupport"),
            "build.xcode.tvos_device_support",
            "Xcode tvOS DeviceSupport",
            RiskTier::SafeRebuildable,
        ),
        (
            xcode.join("visionOS DeviceSupport"),
            "build.xcode.visionos_device_support",
            "Xcode visionOS DeviceSupport",
            RiskTier::SafeRebuildable,
        ),
        (
            caches.join("com.apple.dt.Xcode"),
            "build.xcode.app_cache",
            "Xcode application cache (com.apple.dt.Xcode)",
            RiskTier::SafeRebuildable,
        ),
        (
            core_sim.join("Caches"),
            "build.xcode.simulator_caches",
            "Xcode CoreSimulator Caches",
            RiskTier::SafeRebuildable,
        ),
        (
            caches.join("org.swift.swiftpm"),
            "build.xcode.swiftpm_cache",
            "Swift Package Manager cache",
            RiskTier::SafeRebuildable,
        ),
        (
            xcode.join("Archives"),
            "build.xcode.archives",
            "Xcode Archives (signed .xcarchive / dSYMs)",
            RiskTier::CautionHistory,
        ),
    ] {
        if is_real_dir(&path) {
            let mut cand = RuleCandidate::new(
                rule_id,
                label,
                Category::ProjectBuilds,
                risk,
                path,
                CleanStrategy::Trash,
            )
            .with_tags(["build", "xcode", "macos"])
            .with_active_processes(procs);
            if risk != RiskTier::SafeRebuildable {
                cand = cand.with_selected_by_default(false);
            }
            out.push(cand);
        }
    }

    // CocoaPods download cache (`~/Library/Caches/CocoaPods`) -> T1
    let cocoapods = caches.join("CocoaPods");
    if is_real_dir(&cocoapods) {
        out.push(
            RuleCandidate::new(
                "build.cocoapods.cache",
                "CocoaPods download cache",
                Category::ProjectBuilds,
                RiskTier::SafeRebuildable,
                cocoapods,
                CleanStrategy::Trash,
            )
            .with_tags(["build", "cocoapods", "ios", "macos"])
            .with_active_processes(["pod", "xcodebuild", "Xcode"]),
        );
    }

    // Carthage build cache (`~/Library/Caches/org.carthage.CarthageKit`) -> T1
    let carthage = caches.join("org.carthage.CarthageKit");
    if is_real_dir(&carthage) {
        out.push(
            RuleCandidate::new(
                "build.carthage.cache",
                "Carthage build cache",
                Category::ProjectBuilds,
                RiskTier::SafeRebuildable,
                carthage,
                CleanStrategy::Trash,
            )
            .with_tags(["build", "carthage", "ios", "macos"])
            .with_active_processes(["carthage", "xcodebuild", "Xcode"]),
        );
    }

    // Unavailable CoreSimulator devices -> T1 DelegateCli (`xcrun simctl delete unavailable`),
    // emitted ONLY when CoreSimulator exists (virtual so we never over-count active simulators).
    if is_real_dir(&core_sim.join("Devices")) || is_real_dir(&core_sim) {
        out.push(
            RuleCandidate::new(
                "build.xcode.simulators_unavailable",
                "Xcode unavailable simulators (xcrun simctl delete unavailable)",
                Category::ProjectBuilds,
                RiskTier::SafeRebuildable,
                PathBuf::from("xcode://simctl-unavailable"),
                CleanStrategy::DelegateCli {
                    program: "xcrun".to_string(),
                    args: vec![
                        "simctl".to_string(),
                        "delete".to_string(),
                        "unavailable".to_string(),
                    ],
                    preview_cmd: "xcrun simctl delete unavailable".to_string(),
                },
            )
            .with_display_path("xcode://simctl-unavailable (xcrun simctl)")
            .with_tags(["build", "xcode", "simulator", "macos"])
            .with_active_processes(procs)
            .with_virtual(true),
        );
    }
}

/// Android build/tool caches (`~/.android/{build-cache,cache}` T1) & emulator snapshots
/// (`~/.android/avd/*.avd/snapshots` T2). Strictly protects `debug.keystore` & `adbkey*`!
fn detect_android(ctx: &DiscoveryContext<'_>, out: &mut Vec<RuleCandidate>) {
    let defaults = ctx
        .paths
        .home_dir()
        .map(|h| vec![h.join(".android")])
        .unwrap_or_default();
    let android_homes = resolve_env_or_defaults(ctx.paths, &["ANDROID_USER_HOME"], defaults);

    let mut avd_roots = Vec::new();
    for android_home in &android_homes {
        if !is_real_dir(android_home) {
            continue;
        }
        for (sub, rule_id, label) in [
            (
                "build-cache",
                "build.android.build_cache",
                "Android build cache",
            ),
            ("cache", "build.android.cache", "Android SDK / tool cache"),
        ] {
            let dir = android_home.join(sub);
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        rule_id,
                        label,
                        Category::ProjectBuilds,
                        RiskTier::SafeRebuildable,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["build", "android"])
                    .with_active_processes(["gradle", "java", "adb", "studio"]),
                );
            }
        }
        avd_roots.push(android_home.join("avd"));
    }

    for avd_root in resolve_env_or_defaults(ctx.paths, &["ANDROID_AVD_HOME"], avd_roots) {
        if !is_real_dir(&avd_root) {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&avd_root) {
            for entry in entries.flatten() {
                let avd_dir = entry.path();
                if !is_real_dir(&avd_dir) {
                    continue;
                }
                let avd_name = entry.file_name().to_string_lossy().into_owned();
                if !avd_name.to_ascii_lowercase().ends_with(".avd") {
                    continue;
                }
                let snapshots = avd_dir.join("snapshots");
                if is_real_dir(&snapshots) {
                    out.push(
                        RuleCandidate::new(
                            "build.android.avd_snapshots",
                            format!("Android emulator snapshots ({avd_name})"),
                            Category::ProjectBuilds,
                            RiskTier::CautionHistory,
                            snapshots,
                            CleanStrategy::Trash,
                        )
                        .with_tags(["build", "android", "emulator", "history"])
                        .with_active_processes([
                            "qemu-system-x86_64",
                            "qemu-system-aarch64",
                            "emulator",
                            "studio",
                        ])
                        .with_selected_by_default(false),
                    );
                }
            }
        }
    }
}

/// Rustup transient caches (`$RUSTUP_HOME/{downloads,tmp}` T1) and installed toolchains
/// (`$RUSTUP_HOME/toolchains/*` T3 `AdvisoryOnly` with honest physical size & `reclaimable_now_bytes = 0`).
fn detect_rustup(ctx: &DiscoveryContext<'_>, out: &mut Vec<RuleCandidate>) {
    let defaults = ctx
        .paths
        .home_dir()
        .map(|h| vec![h.join(".rustup")])
        .unwrap_or_default();
    let procs = ["rustup", "cargo", "rustc", "rust-analyzer"];

    for rustup_home in resolve_env_or_defaults(ctx.paths, &["RUSTUP_HOME"], defaults) {
        if !is_real_dir(&rustup_home) {
            continue;
        }

        for (sub, rule_id, label) in [
            (
                "downloads",
                "build.rustup.downloads",
                "Rustup download cache",
            ),
            ("tmp", "build.rustup.tmp", "Rustup temporary staging files"),
        ] {
            let dir = rustup_home.join(sub);
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        rule_id,
                        label,
                        Category::ProjectBuilds,
                        RiskTier::SafeRebuildable,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["build", "rust", "rustup"])
                    .with_active_processes(procs),
                );
            }
        }

        let toolchains_dir = rustup_home.join("toolchains");
        if is_real_dir(&toolchains_dir)
            && let Ok(entries) = fs::read_dir(&toolchains_dir)
        {
            for entry in entries.flatten() {
                let tc_dir = entry.path();
                if !is_real_dir(&tc_dir) {
                    continue;
                }
                let tc_name = entry.file_name().to_string_lossy().into_owned();
                let (size, mtime) = measure_advisory_dir(&tc_dir, ctx.mount_guard, ctx.cancel);
                out.push(
                    RuleCandidate::new(
                        "build.rustup.toolchain",
                        format!("Rustup toolchain ({tc_name} — advisory)"),
                        Category::ProjectBuilds,
                        RiskTier::HighRiskExternal,
                        tc_dir,
                        CleanStrategy::AdvisoryOnly {
                            guidance_key: "generic_advisory".to_string(),
                        },
                    )
                    .with_tags(["build", "rust", "rustup", "toolchain", "advisory"])
                    .with_active_processes(procs)
                    .with_precomputed_size(size)
                    .with_precomputed_mtime_ms(mtime)
                    .with_selected_by_default(false),
                );
            }
        }
    }
}

fn project_label(artifact: &str, project_dir: &Path) -> String {
    let proj_name = project_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("project");
    format!("{proj_name}/{artifact}")
}

fn has_js_build_marker(dir: &Path) -> bool {
    const MARKERS: &[&str] = &[
        "package.json",
        "tsconfig.json",
        "vite.config.ts",
        "vite.config.js",
        "vite.config.mjs",
        "vite.config.cjs",
        "next.config.js",
        "next.config.mjs",
        "next.config.ts",
        "webpack.config.js",
        "webpack.config.ts",
        "rollup.config.js",
        "rollup.config.mjs",
        "esbuild.config.js",
        "tsup.config.ts",
        "astro.config.mjs",
        "astro.config.ts",
        "nuxt.config.ts",
    ];
    MARKERS.iter().any(|m| is_real_file(&dir.join(m)))
}

fn has_gradle_marker(dir: &Path) -> bool {
    const MARKERS: &[&str] = &[
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
    ];
    MARKERS.iter().any(|m| is_real_file(&dir.join(m)))
}

fn has_test_project_marker(dir: &Path) -> bool {
    const MARKERS: &[&str] = &[
        "package.json",
        "pyproject.toml",
        "Cargo.toml",
        "pytest.ini",
        "setup.py",
        "playwright.config.ts",
        "playwright.config.js",
        "cypress.config.ts",
        "cypress.config.js",
        "jest.config.js",
        "jest.config.ts",
        "vitest.config.ts",
        "vitest.config.js",
        ".git",
    ];
    MARKERS.iter().any(|m| exists_no_follow(&dir.join(m)))
}

/// Checks whether `proj_dir/<rel_dir>` contains ZERO git-tracked files using
/// `git -C <proj_dir> --no-optional-locks ls-files -- <rel_dir>` with `GIT_OPTIONAL_LOCKS=0`.
/// Fails closed (returns `false`) if inside a git repository and `git` returns an error.
fn is_dir_git_untracked(proj_dir: &Path, rel_dir: &str, home_dir: Option<&Path>) -> bool {
    if !is_inside_git_repo(proj_dir, home_dir) {
        return true;
    }
    let output = Command::new("git")
        .arg("-C")
        .arg(proj_dir)
        .arg("--no-optional-locks")
        .arg("ls-files")
        .arg("--")
        .arg(rel_dir)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output();

    match output {
        Ok(out) if out.status.success() => {
            // Empty stdout means zero files inside `rel_dir` are tracked by git.
            out.stdout.iter().all(u8::is_ascii_whitespace)
        }
        // Fail-closed: if git errored on a git repo, do NOT treat `dist/`/`build/`/`out/` as safe.
        _ => false,
    }
}

fn is_inside_git_repo(dir: &Path, home_dir: Option<&Path>) -> bool {
    let mut cur = Some(dir);
    let mut depth = 0usize;
    while let Some(d) = cur {
        if exists_no_follow(&d.join(".git")) {
            return true;
        }
        if let Some(home) = home_dir
            && d == home
        {
            break;
        }
        depth += 1;
        if depth >= 16 {
            break;
        }
        cur = d.parent();
    }
    false
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use cleaner_core::{AppConfig, MountGuard, ScanOptions, StaticPathProvider};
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

    fn run_git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .expect("git executable should be available in test environment");
        assert!(status.success(), "git {args:?} failed in {}", dir.display());
    }

    #[test]
    fn python_env_without_pyvenv_cfg_ignored_and_active_venv_skipped() {
        let tmp = TempDir::new().unwrap();
        let projects = tmp.path().join("home").join("Projects");
        let app = projects.join("py-app");

        // Regular source folder named `env/` WITHOUT pyvenv.cfg -> MUST be ignored!
        fs::create_dir_all(app.join("env")).unwrap();
        fs::write(app.join("env").join("settings.py"), b"DEBUG = True").unwrap();

        // Real `.venv` WITH pyvenv.cfg -> MUST be matched!
        let dot_venv = app.join(".venv");
        fs::create_dir_all(&dot_venv).unwrap();
        fs::write(dot_venv.join("pyvenv.cfg"), b"home = /usr/bin").unwrap();

        // Active `venv` matching `$VIRTUAL_ENV` -> MUST be skipped!
        let active_venv = app.join("venv");
        fs::create_dir_all(&active_venv).unwrap();
        fs::write(active_venv.join("pyvenv.cfg"), b"home = /usr/bin").unwrap();

        // `__pycache__` -> MUST be matched!
        let pycache = app.join("__pycache__");
        fs::create_dir_all(&pycache).unwrap();

        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("VIRTUAL_ENV", active_venv.to_string_lossy());
        let mut cfg = AppConfig::default_for_provider(&provider);
        cfg.scan_roots = vec![projects];
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = ProjectBuildDetector::for_os(TargetOs::Linux).detect(&ctx);
        assert!(items.iter().any(|c| c.path == dot_venv));
        assert!(items.iter().any(|c| c.path == pycache));
        assert!(!items.iter().any(|c| c.path == app.join("env")));
        assert!(!items.iter().any(|c| c.path == active_venv));
    }

    #[test]
    fn git_tracked_dist_is_skipped_while_untracked_dist_and_node_modules_match() {
        let tmp = TempDir::new().unwrap();
        let projects = tmp.path().join("home").join("Projects");

        // Repo A: `dist/` has a git-tracked file -> MUST be skipped!
        let repo_tracked = projects.join("tracked-app");
        fs::create_dir_all(repo_tracked.join("dist")).unwrap();
        fs::write(repo_tracked.join("package.json"), b"{}").unwrap();
        fs::write(repo_tracked.join("dist").join("index.js"), b"export {}").unwrap();
        run_git(&repo_tracked, &["init", "-q"]);
        run_git(&repo_tracked, &["add", "package.json", "dist/index.js"]);
        run_git(&repo_tracked, &["commit", "-q", "-m", "initial"]);

        // Repo B: `dist/` is untracked/ignored -> MUST be matched!
        let repo_untracked = projects.join("untracked-app");
        fs::create_dir_all(repo_untracked.join("dist")).unwrap();
        fs::create_dir_all(repo_untracked.join("node_modules").join(".pnpm")).unwrap();
        fs::create_dir_all(repo_untracked.join(".next")).unwrap();
        fs::create_dir_all(repo_untracked.join("__snapshots__")).unwrap();
        fs::create_dir_all(repo_untracked.join("fixtures")).unwrap();
        fs::create_dir_all(repo_untracked.join("playwright-report")).unwrap();
        fs::write(repo_untracked.join("package.json"), b"{}").unwrap();
        fs::write(repo_untracked.join("pnpm-lock.yaml"), b"lockfileVersion: 9").unwrap();
        fs::write(
            repo_untracked.join("dist").join("bundle.js"),
            b"console.log(1)",
        )
        .unwrap();
        run_git(&repo_untracked, &["init", "-q"]);
        run_git(&repo_untracked, &["add", "package.json"]);
        run_git(&repo_untracked, &["commit", "-q", "-m", "initial"]);

        let provider = StaticPathProvider::from_root(tmp.path());
        let mut cfg = AppConfig::default_for_provider(&provider);
        cfg.scan_roots = vec![projects];
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = ProjectBuildDetector::for_os(TargetOs::MacOs).detect(&ctx);

        // Tracked dist skipped, untracked dist matched
        assert!(!items.iter().any(|c| c.path == repo_tracked.join("dist")));
        assert!(items.iter().any(|c| c.path == repo_untracked.join("dist")));

        // pnpm node_modules flags cow_capable + hardlink_heavy
        let nm = items
            .iter()
            .find(|c| c.path == repo_untracked.join("node_modules"))
            .unwrap();
        assert!(nm.cow_capable);
        assert!(nm.hardlink_heavy);

        // .next matched (T1), playwright-report matched (T2), golden baselines NEVER matched
        assert!(
            items.iter().any(|c| c.path == repo_untracked.join(".next")
                && c.risk_tier == RiskTier::SafeRebuildable)
        );
        assert!(
            items
                .iter()
                .any(|c| c.path == repo_untracked.join("playwright-report")
                    && c.risk_tier == RiskTier::CautionHistory)
        );
        assert!(
            !items
                .iter()
                .any(|c| c.path == repo_untracked.join("__snapshots__"))
        );
        assert!(
            !items
                .iter()
                .any(|c| c.path == repo_untracked.join("fixtures"))
        );
    }

    #[test]
    fn real_git_worktree_detected_with_delegate_cli_without_force() {
        let tmp = TempDir::new().unwrap();
        let projects = tmp.path().join("home").join("Projects");
        let main_repo = projects.join("main-repo");
        fs::create_dir_all(&main_repo).unwrap();
        fs::write(main_repo.join("README.md"), b"hello").unwrap();
        run_git(&main_repo, &["init", "-q"]);
        run_git(&main_repo, &["add", "README.md"]);
        run_git(&main_repo, &["commit", "-q", "-m", "init"]);

        let wt_dir = main_repo.join(".claude").join("worktrees").join("feat-1");
        fs::create_dir_all(wt_dir.parent().unwrap()).unwrap();
        run_git(
            &main_repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "feat-1",
                wt_dir.to_str().unwrap(),
            ],
        );

        let provider = StaticPathProvider::from_root(tmp.path());
        let mut cfg = AppConfig::default_for_provider(&provider);
        cfg.scan_roots = vec![projects];
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = ProjectBuildDetector::for_os(TargetOs::MacOs).detect(&ctx);

        // Main repo itself is NEVER emitted as a worktree
        assert!(!items.iter().any(|c| c.path == main_repo));

        let wt_canon = dunce::canonicalize(&wt_dir).unwrap();
        let matched: Vec<_> = items
            .iter()
            .filter(|c| dunce::canonicalize(&c.path).ok().as_ref() == Some(&wt_canon))
            .collect();
        // Single-owner deduplication between `.git/worktrees` and `.claude/worktrees`
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].risk_tier, RiskTier::HighRiskExternal);
        match &matched[0].strategy {
            CleanStrategy::DelegateCli { program, args, .. } => {
                assert_eq!(program, "git");
                assert!(args.iter().any(|a| a == "worktree"));
                assert!(args.iter().any(|a| a == "remove"));
                assert!(!args.iter().any(|a| a == "--force" || a == "-f"));
            }
            other => panic!("expected DelegateCli, got {other:?}"),
        }
    }

    #[test]
    fn porcelain_parser_handles_locked_and_prunable_entries() {
        let sample = "\
worktree /repo/main
HEAD 1111111111111111111111111111111111111111
branch refs/heads/main

worktree /repo/wt-locked
HEAD 2222222222222222222222222222222222222222
detached
locked active task

worktree /repo/wt-gone
HEAD 3333333333333333333333333333333333333333
branch refs/heads/old
prunable gitdir file points to non-existent location
";
        let parsed = parse_git_worktree_porcelain(sample);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].path, PathBuf::from("/repo/main"));
        assert!(parsed[1].locked);
        assert!(parsed[1].detached);
        assert_eq!(parsed[1].locked_reason.as_deref(), Some("active task"));
        assert!(parsed[2].prunable);
    }

    #[test]
    fn go_rust_swift_xcode_and_gradle_global_caches_detected() {
        let tmp = TempDir::new().unwrap();
        let gocache = tmp.path().join("go-cache");
        let gomodcache = tmp.path().join("go-modcache");
        let gradle_home = tmp.path().join("gradle-home");
        fs::create_dir_all(&gocache).unwrap();
        fs::create_dir_all(&gomodcache).unwrap();
        fs::create_dir_all(gradle_home.join("caches")).unwrap();
        fs::write(gradle_home.join("gradle.properties"), b"secret=1").unwrap();

        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("GOCACHE", gocache.to_string_lossy())
            .with_env("GOMODCACHE", gomodcache.to_string_lossy())
            .with_env("GRADLE_USER_HOME", gradle_home.to_string_lossy());

        // Xcode DerivedData (T1) and Archives (T2)
        let xcode_dd = provider
            .home
            .join("Library")
            .join("Developer")
            .join("Xcode")
            .join("DerivedData");
        let xcode_arch = provider
            .home
            .join("Library")
            .join("Developer")
            .join("Xcode")
            .join("Archives");
        fs::create_dir_all(&xcode_dd).unwrap();
        fs::create_dir_all(&xcode_arch).unwrap();

        // Rust & Swift projects
        let projects = provider.home.join("Projects");
        let rust_proj = projects.join("rs-app");
        fs::create_dir_all(rust_proj.join("target")).unwrap();
        fs::write(rust_proj.join("Cargo.toml"), b"[package]\nname=\"a\"").unwrap();

        let swift_proj = projects.join("sw-app");
        fs::create_dir_all(swift_proj.join(".build")).unwrap();
        fs::write(
            swift_proj.join("Package.swift"),
            b"// swift-tools-version:5.9",
        )
        .unwrap();

        let mut cfg = AppConfig::default_for_provider(&provider);
        cfg.scan_roots = vec![projects];
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = ProjectBuildDetector::for_os(TargetOs::MacOs).detect(&ctx);

        let go_c = items.iter().find(|c| c.path == gocache).unwrap();
        assert!(
            matches!(go_c.strategy, CleanStrategy::DelegateCli { ref program, .. } if program == "go")
        );
        let go_m = items.iter().find(|c| c.path == gomodcache).unwrap();
        assert!(
            matches!(go_m.strategy, CleanStrategy::DelegateCli { ref program, .. } if program == "go")
        );

        assert!(items.iter().any(|c| c.path == gradle_home.join("caches")));
        assert!(
            !items
                .iter()
                .any(|c| c.path == gradle_home.join("gradle.properties"))
        );

        assert_eq!(
            items.iter().find(|c| c.path == xcode_dd).unwrap().risk_tier,
            RiskTier::SafeRebuildable
        );
        assert_eq!(
            items
                .iter()
                .find(|c| c.path == xcode_arch)
                .unwrap()
                .risk_tier,
            RiskTier::CautionHistory
        );
        assert!(items.iter().any(|c| c.path == rust_proj.join("target")));
        assert!(items.iter().any(|c| c.path == swift_proj.join(".build")));
    }

    #[test]
    fn cypress_media_detected_while_fixtures_docs_assets_protected_and_prunable_worktree_detected()
    {
        let tmp = TempDir::new().unwrap();
        let projects = tmp.path().join("home").join("Projects");

        let web = projects.join("e2e-web");
        fs::create_dir_all(web.join("cypress").join("videos")).unwrap();
        fs::create_dir_all(web.join("cypress").join("screenshots")).unwrap();
        fs::create_dir_all(web.join("cypress").join("fixtures")).unwrap();
        fs::create_dir_all(web.join(".playwright-mcp")).unwrap();
        fs::create_dir_all(web.join("docs")).unwrap();
        fs::create_dir_all(web.join("public")).unwrap();
        fs::create_dir_all(web.join("assets")).unwrap();
        fs::write(web.join("package.json"), b"{}").unwrap();

        // Create a git worktree then remove its directory on disk so git marks it `prunable`.
        run_git(&web, &["init", "-q"]);
        run_git(&web, &["add", "package.json"]);
        run_git(&web, &["commit", "-q", "-m", "init"]);
        let stale_wt = tmp.path().join("stale-wt");
        run_git(
            &web,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "stale-branch",
                stale_wt.to_str().unwrap(),
            ],
        );
        fs::remove_dir_all(&stale_wt).unwrap();

        let provider = StaticPathProvider::from_root(tmp.path());
        let mut cfg = AppConfig::default_for_provider(&provider);
        cfg.scan_roots = vec![projects];
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = ProjectBuildDetector::for_os(TargetOs::Linux).detect(&ctx);

        assert!(
            items
                .iter()
                .any(|c| c.path == web.join("cypress").join("videos")
                    && c.risk_tier == RiskTier::CautionHistory)
        );
        assert!(
            items
                .iter()
                .any(|c| c.path == web.join("cypress").join("screenshots"))
        );
        let pw_mcp = items
            .iter()
            .find(|c| c.path == web.join(".playwright-mcp"))
            .unwrap();
        assert!(pw_mcp.tags.iter().any(|t| t == "mcp"));

        // Golden baselines & static assets NEVER matched
        assert!(
            !items
                .iter()
                .any(|c| c.path == web.join("cypress").join("fixtures"))
        );
        assert!(!items.iter().any(|c| c.path == web.join("docs")));
        assert!(!items.iter().any(|c| c.path == web.join("public")));
        assert!(!items.iter().any(|c| c.path == web.join("assets")));

        // Prunable worktree ref emitted as T1 `git -C <repo> worktree prune`
        let prune = items
            .iter()
            .find(|c| c.rule_id == "build.git.worktree_prune")
            .unwrap();
        assert_eq!(prune.risk_tier, RiskTier::SafeRebuildable);
        assert!(matches!(
            prune.strategy,
            CleanStrategy::DelegateCli { ref args, .. } if args.iter().any(|a| a == "prune")
        ));
    }

    #[test]
    fn xcode_cocoapods_carthage_android_rustup_and_zig_cmake_dart_detected() {
        let tmp = TempDir::new().unwrap();
        let rustup_home = tmp.path().join("rustup-home");
        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("RUSTUP_HOME", rustup_home.to_string_lossy());

        // macOS Xcode expansions + CocoaPods + Carthage + CoreSimulator
        let caches = provider.home.join("Library").join("Caches");
        let dev = provider.home.join("Library").join("Developer");
        let tvos = dev.join("Xcode").join("tvOS DeviceSupport");
        let visionos = dev.join("Xcode").join("visionOS DeviceSupport");
        let xcode_cache = caches.join("com.apple.dt.Xcode");
        let cocoapods = caches.join("CocoaPods");
        let carthage = caches.join("org.carthage.CarthageKit");
        let sim_devices = dev.join("CoreSimulator").join("Devices");
        for dir in [
            &tvos,
            &visionos,
            &xcode_cache,
            &cocoapods,
            &carthage,
            &sim_devices,
        ] {
            fs::create_dir_all(dir).unwrap();
        }

        // Android (~/.android/{build-cache,cache,avd/*.avd/snapshots}) + protected debug.keystore & adbkey
        let android_home = provider.home.join(".android");
        let android_bc = android_home.join("build-cache");
        let android_cache = android_home.join("cache");
        let avd_dir = android_home.join("avd").join("Pixel_8.avd");
        let avd_snaps = avd_dir.join("snapshots");
        fs::create_dir_all(&android_bc).unwrap();
        fs::create_dir_all(&android_cache).unwrap();
        fs::create_dir_all(&avd_snaps).unwrap();
        fs::write(android_home.join("debug.keystore"), b"keystore-secret").unwrap();
        fs::write(android_home.join("adbkey"), b"private-key").unwrap();
        fs::write(android_home.join("adbkey.pub"), b"public-key").unwrap();

        // Rustup ($RUSTUP_HOME/{downloads,tmp,toolchains/*}) + protected settings.toml
        let rustup_dl = rustup_home.join("downloads");
        let rustup_tmp = rustup_home.join("tmp");
        let rustup_tc = rustup_home
            .join("toolchains")
            .join("stable-aarch64-apple-darwin");
        fs::create_dir_all(&rustup_dl).unwrap();
        fs::create_dir_all(&rustup_tmp).unwrap();
        fs::create_dir_all(&rustup_tc).unwrap();
        fs::write(rustup_tc.join("rustc.bin"), vec![1u8; 4096]).unwrap();
        fs::write(
            rustup_home.join("settings.toml"),
            b"default_toolchain = \"stable\"",
        )
        .unwrap();

        // Project-local: .zig-cache, cmake-build-debug, .dart_tool (with and without sibling markers)
        let projects = provider.home.join("Projects");
        let zig_proj = projects.join("zig-app");
        fs::create_dir_all(zig_proj.join(".zig-cache")).unwrap();
        fs::write(zig_proj.join("build.zig"), b"const std = @import(\"std\");").unwrap();

        let cmake_proj = projects.join("cpp-app");
        fs::create_dir_all(cmake_proj.join("cmake-build-debug")).unwrap();
        fs::write(
            cmake_proj.join("CMakeLists.txt"),
            b"cmake_minimum_required(VERSION 3.20)",
        )
        .unwrap();

        let dart_proj = projects.join("flutter-app");
        fs::create_dir_all(dart_proj.join(".dart_tool")).unwrap();
        fs::write(dart_proj.join("pubspec.yaml"), b"name: demo").unwrap();

        // Marker-less dirs MUST NOT match
        let stray = projects.join("stray");
        fs::create_dir_all(stray.join(".zig-cache")).unwrap();
        fs::create_dir_all(stray.join("cmake-build-release")).unwrap();
        fs::create_dir_all(stray.join(".dart_tool")).unwrap();

        let mut cfg = AppConfig::default_for_provider(&provider);
        cfg.scan_roots = vec![projects];
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = ProjectBuildDetector::for_os(TargetOs::MacOs).detect(&ctx);

        for p in [&tvos, &visionos, &xcode_cache, &cocoapods, &carthage] {
            assert_eq!(
                items.iter().find(|c| &c.path == p).unwrap().risk_tier,
                RiskTier::SafeRebuildable
            );
        }
        let sim_unavail = items
            .iter()
            .find(|c| c.rule_id == "build.xcode.simulators_unavailable")
            .unwrap();
        assert_eq!(sim_unavail.risk_tier, RiskTier::SafeRebuildable);
        assert!(sim_unavail.is_virtual);
        assert_eq!(
            sim_unavail.strategy,
            CleanStrategy::DelegateCli {
                program: "xcrun".to_string(),
                args: vec![
                    "simctl".to_string(),
                    "delete".to_string(),
                    "unavailable".to_string(),
                ],
                preview_cmd: "xcrun simctl delete unavailable".to_string(),
            }
        );

        // Android
        assert_eq!(
            items
                .iter()
                .find(|c| c.path == android_bc)
                .unwrap()
                .risk_tier,
            RiskTier::SafeRebuildable
        );
        assert_eq!(
            items
                .iter()
                .find(|c| c.path == android_cache)
                .unwrap()
                .risk_tier,
            RiskTier::SafeRebuildable
        );
        assert_eq!(
            items
                .iter()
                .find(|c| c.path == avd_snaps)
                .unwrap()
                .risk_tier,
            RiskTier::CautionHistory
        );
        assert!(!items.iter().any(|c| c.path == android_home));
        assert!(
            !items
                .iter()
                .any(|c| c.path == android_home.join("debug.keystore"))
        );
        assert!(!items.iter().any(|c| c.path == android_home.join("adbkey")));
        assert!(
            !items
                .iter()
                .any(|c| c.path == android_home.join("adbkey.pub"))
        );
        assert!(!items.iter().any(|c| c.path == avd_dir));

        // Rustup
        assert_eq!(
            items
                .iter()
                .find(|c| c.path == rustup_dl)
                .unwrap()
                .risk_tier,
            RiskTier::SafeRebuildable
        );
        assert_eq!(
            items
                .iter()
                .find(|c| c.path == rustup_tmp)
                .unwrap()
                .risk_tier,
            RiskTier::SafeRebuildable
        );
        let tc = items.iter().find(|c| c.path == rustup_tc).unwrap();
        assert_eq!(tc.risk_tier, RiskTier::HighRiskExternal);
        assert_eq!(
            tc.strategy,
            CleanStrategy::AdvisoryOnly {
                guidance_key: "generic_advisory".to_string(),
            }
        );
        assert_eq!(tc.selected_by_default, Some(false));
        let tc_size = tc.precomputed_size.unwrap();
        assert_eq!(tc_size.reclaimable_now_bytes, 0);
        assert!(tc_size.logical_bytes >= 4096);
        assert!(
            !items
                .iter()
                .any(|c| c.path == rustup_home.join("settings.toml"))
        );

        // Project-local Zig / CMake / Dart
        assert_eq!(
            items
                .iter()
                .find(|c| c.path == zig_proj.join(".zig-cache"))
                .unwrap()
                .risk_tier,
            RiskTier::SafeRebuildable
        );
        assert_eq!(
            items
                .iter()
                .find(|c| c.path == cmake_proj.join("cmake-build-debug"))
                .unwrap()
                .risk_tier,
            RiskTier::SafeRebuildable
        );
        assert_eq!(
            items
                .iter()
                .find(|c| c.path == dart_proj.join(".dart_tool"))
                .unwrap()
                .risk_tier,
            RiskTier::SafeRebuildable
        );
        assert!(!items.iter().any(|c| c.path == stray.join(".zig-cache")));
        assert!(
            !items
                .iter()
                .any(|c| c.path == stray.join("cmake-build-release"))
        );
        assert!(!items.iter().any(|c| c.path == stray.join(".dart_tool")));

        // On Linux, macOS-only Xcode/CocoaPods/Carthage MUST NOT be emitted
        let linux_items = ProjectBuildDetector::for_os(TargetOs::Linux).detect(&ctx);
        assert!(!linux_items.iter().any(|c| c.path == cocoapods));
        assert!(!linux_items.iter().any(|c| c.path == carthage));
        assert!(
            !linux_items
                .iter()
                .any(|c| c.rule_id == "build.xcode.simulators_unavailable")
        );
    }

    #[test]
    fn parallel_git_worktree_inspection_discovers_worktrees_across_multiple_repos() {
        let tmp = TempDir::new().unwrap();
        let projects = tmp.path().join("home").join("Projects");

        let mut expected_wts = Vec::new();
        for idx in 1..=2 {
            let repo = projects.join(format!("repo-{idx}"));
            fs::create_dir_all(&repo).unwrap();
            fs::write(repo.join("README.md"), b"hello").unwrap();
            run_git(&repo, &["init", "-q"]);
            run_git(&repo, &["add", "README.md"]);
            run_git(&repo, &["commit", "-q", "-m", "init"]);

            let wt = tmp.path().join(format!("wt-repo-{idx}"));
            run_git(
                &repo,
                &[
                    "worktree",
                    "add",
                    "-q",
                    "-b",
                    &format!("branch-{idx}"),
                    wt.to_str().unwrap(),
                ],
            );
            expected_wts.push(dunce::canonicalize(&wt).unwrap());
        }

        let provider = StaticPathProvider::from_root(tmp.path());
        let mut cfg = AppConfig::default_for_provider(&provider);
        cfg.scan_roots = vec![projects];
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = ProjectBuildDetector::for_os(TargetOs::Linux).detect(&ctx);
        for wt_canon in expected_wts {
            assert!(items.iter().any(|c| c.rule_id == "build.git.worktree"
                && dunce::canonicalize(&c.path).ok().as_ref() == Some(&wt_canon)));
        }
    }
}
