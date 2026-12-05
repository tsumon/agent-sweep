use std::fs;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use cleaner_core::{
    Category, CleanStrategy, DiscoveryContext, RiskTier, RuleCandidate, RuleDetector,
    deduplicate_candidates,
};

use crate::paths::{
    TargetOs, dedup_paths, env_path, is_real_dir, is_real_file, os_cache_bases,
    resolve_env_or_defaults, windows_appdata_dir, windows_local_appdata_dir, xdg_cache_home,
    xdg_config_home, xdg_data_home,
};

/// Discovers browser automation caches, package manager caches, and ephemeral MCP
/// server caches/logs (`Category::ToolCaches`), with canonical single-owner deduplication.
#[derive(Debug, Clone, Copy)]
pub struct ToolCacheDetector {
    os: TargetOs,
}

impl Default for ToolCacheDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolCacheDetector {
    pub const fn new() -> Self {
        Self {
            os: TargetOs::current(),
        }
    }

    pub const fn for_os(os: TargetOs) -> Self {
        Self { os }
    }
}

impl RuleDetector for ToolCacheDetector {
    fn id(&self) -> &str {
        "tool-caches"
    }

    fn category(&self) -> Category {
        Category::ToolCaches
    }

    fn detect(&self, ctx: &DiscoveryContext<'_>) -> Vec<RuleCandidate> {
        if ctx.cancel.load(Ordering::Relaxed) {
            return Vec::new();
        }

        let mut out = Vec::new();
        detect_browser_caches(ctx, self.os, &mut out);
        detect_npm(ctx, self.os, &mut out);
        detect_pnpm(ctx, self.os, &mut out);
        detect_yarn(ctx, self.os, &mut out);
        detect_bun(ctx, &mut out);
        detect_deno(ctx, self.os, &mut out);
        detect_uv(ctx, self.os, &mut out);
        detect_pip(ctx, self.os, &mut out);
        detect_poetry(ctx, self.os, &mut out);
        detect_conda_mamba(ctx, self.os, &mut out);
        detect_cargo(ctx, &mut out);
        detect_compiler_caches(ctx, self.os, &mut out);
        detect_nuget(ctx, self.os, &mut out);
        detect_scoop(ctx, self.os, &mut out);
        detect_electron_caches(ctx, self.os, &mut out);
        detect_homebrew(ctx, self.os, &mut out);
        detect_temp_dev_leftovers(ctx, &mut out);
        detect_mcp_caches_and_logs(ctx, self.os, &mut out);

        // Enforce single-owner canonical deduplication while merging `"mcp"` tags/processes.
        deduplicate_candidates(out)
    }
}

/// Playwright (`ms-playwright`), Puppeteer, and Selenium Manager browser caches.
fn detect_browser_caches(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    // Playwright — ignore `PLAYWRIGHT_BROWSERS_PATH=0` (means project-local inside node_modules).
    let mut pw_dirs = Vec::new();
    if let Some(raw) = ctx.paths.env_var("PLAYWRIGHT_BROWSERS_PATH") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed != "0" {
            pw_dirs.push(crate::paths::expand_tilde(trimmed, ctx.paths));
        }
    }
    if pw_dirs.is_empty() {
        for base in os_cache_bases(ctx.paths, os) {
            pw_dirs.push(base.join("ms-playwright"));
        }
    }
    for dir in dedup_paths(pw_dirs) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "cache.browser.playwright",
                    "Playwright downloaded browsers (ms-playwright)",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "browser", "playwright"])
                .with_active_processes([
                    "playwright",
                    "chromium",
                    "chrome",
                    "firefox",
                    "webkit",
                ]),
            );
        }
    }

    // Puppeteer / Chrome-for-Testing
    let mut pup_defaults = Vec::new();
    match os {
        TargetOs::MacOs => {
            for base in os_cache_bases(ctx.paths, os) {
                pup_defaults.push(base.join("puppeteer"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                pup_defaults.push(home.join(".cache").join("puppeteer"));
            }
        }
        TargetOs::Windows => {
            if let Some(home) = ctx.paths.home_dir() {
                pup_defaults.push(home.join(".cache").join("puppeteer"));
            }
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                pup_defaults.push(local.join("puppeteer"));
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                pup_defaults.push(cache.join("puppeteer"));
            }
        }
    }
    for dir in resolve_env_or_defaults(ctx.paths, &["PUPPETEER_CACHE_DIR"], pup_defaults) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "cache.browser.puppeteer",
                    "Puppeteer / Chrome-for-Testing cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "browser", "puppeteer"])
                .with_active_processes([
                    "chromium",
                    "chrome",
                    "Google Chrome for Testing",
                ]),
            );
        }
    }

    // Selenium Manager
    let mut se_defaults = Vec::new();
    match os {
        TargetOs::MacOs => {
            for base in os_cache_bases(ctx.paths, os) {
                se_defaults.push(base.join("selenium"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                se_defaults.push(home.join(".cache").join("selenium"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                se_defaults.push(local.join("selenium"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                se_defaults.push(home.join(".cache").join("selenium"));
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                se_defaults.push(cache.join("selenium"));
            }
        }
    }
    for dir in resolve_env_or_defaults(ctx.paths, &["SE_CACHE_PATH"], se_defaults) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "cache.browser.selenium",
                    "Selenium Manager browser/driver cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "browser", "selenium"]),
            );
        }
    }

    // Cypress binary cache (`$CYPRESS_CACHE_FOLDER` / OS defaults)
    let mut cypress_defaults = Vec::new();
    match os {
        TargetOs::MacOs => {
            for base in os_cache_bases(ctx.paths, os) {
                cypress_defaults.push(base.join("Cypress"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                cypress_defaults.push(local.join("Cypress").join("Cache"));
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                cypress_defaults.push(cache.join("Cypress"));
            }
        }
    }
    for dir in resolve_env_or_defaults(ctx.paths, &["CYPRESS_CACHE_FOLDER"], cypress_defaults) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "cache.browser.cypress",
                    "Cypress downloaded binary cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "browser", "cypress"])
                .with_active_processes(["Cypress", "cypress"]),
            );
        }
    }
}

fn npm_cache_roots(ctx: &DiscoveryContext<'_>, os: TargetOs) -> Vec<PathBuf> {
    let mut defaults = Vec::new();
    match os {
        TargetOs::MacOs | TargetOs::Linux => {
            if let Some(home) = ctx.paths.home_dir() {
                defaults.push(home.join(".npm"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                defaults.push(local.join("npm-cache"));
            }
            if let Some(roaming) = windows_appdata_dir(ctx.paths) {
                defaults.push(roaming.join("npm-cache"));
            }
        }
    }
    resolve_env_or_defaults(
        ctx.paths,
        &["npm_config_cache", "NPM_CONFIG_CACHE"],
        defaults,
    )
}

/// npm `_cacache`, `_npx` (MCP-tagged), and `_logs` — NEVER `~/.npmrc`.
fn detect_npm(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    for root in npm_cache_roots(ctx, os) {
        if !is_real_dir(&root) {
            continue;
        }

        let cacache = root.join("_cacache");
        if is_real_dir(&cacache) {
            out.push(
                RuleCandidate::new(
                    "cache.npm.cacache",
                    "npm package cache (_cacache)",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    cacache,
                    CleanStrategy::DelegateCli {
                        program: "npm".to_string(),
                        args: vec![
                            "cache".to_string(),
                            "clean".to_string(),
                            "--force".to_string(),
                        ],
                        preview_cmd: "npm cache clean --force".to_string(),
                    },
                )
                .with_tags(["cache", "package-manager", "npm"])
                .with_active_processes(["npm", "node"])
                .with_priority(50),
            );
        }

        let npx = root.join("_npx");
        if is_real_dir(&npx) {
            out.push(
                RuleCandidate::new(
                    "cache.npm.npx",
                    "npm ephemeral _npx / MCP server cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    npx,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "package-manager", "npm", "mcp"])
                .with_active_processes(["npm", "npx", "node"])
                .with_priority(50),
            );
        }

        let logs = root.join("_logs");
        if is_real_dir(&logs) {
            out.push(
                RuleCandidate::new(
                    "cache.npm.logs",
                    "npm debug logs (_logs)",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    logs,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "package-manager", "npm", "logs"])
                .with_priority(50),
            );
        }
    }
}

fn pnpm_dlx_dirs(ctx: &DiscoveryContext<'_>, os: TargetOs) -> Vec<PathBuf> {
    let mut out = Vec::new();
    match os {
        TargetOs::MacOs => {
            for base in os_cache_bases(ctx.paths, os) {
                out.push(base.join("pnpm").join("dlx"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                out.push(local.join("pnpm-cache").join("dlx"));
                out.push(local.join("pnpm").join("dlx"));
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                out.push(cache.join("pnpm").join("dlx"));
            }
        }
    }
    dedup_paths(out)
}

/// pnpm content-addressable store (`DelegateCli(pnpm store prune)`) and `dlx` cache (MCP-tagged).
fn detect_pnpm(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let mut store_dirs = Vec::new();
    if let Some(store_override) = env_path(ctx.paths, "PNPM_STORE_DIR") {
        store_dirs.push(store_override);
    } else if let Some(pnpm_home) = env_path(ctx.paths, "PNPM_HOME") {
        store_dirs.push(pnpm_home.join("store"));
    }
    if store_dirs.is_empty() {
        match os {
            TargetOs::MacOs => {
                if let Some(home) = ctx.paths.home_dir() {
                    store_dirs.push(home.join("Library").join("pnpm").join("store"));
                }
            }
            TargetOs::Windows => {
                if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                    store_dirs.push(local.join("pnpm").join("store"));
                }
            }
            TargetOs::Linux => {
                if let Some(data) = xdg_data_home(ctx.paths) {
                    store_dirs.push(data.join("pnpm").join("store"));
                }
            }
        }
    }

    for store in dedup_paths(store_dirs) {
        if is_real_dir(&store) {
            out.push(
                RuleCandidate::new(
                    "cache.pnpm.store",
                    "pnpm content-addressable store (prune unreferenced)",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    store,
                    CleanStrategy::DelegateCli {
                        program: "pnpm".to_string(),
                        args: vec!["store".to_string(), "prune".to_string()],
                        preview_cmd: "pnpm store prune".to_string(),
                    },
                )
                .with_tags(["cache", "package-manager", "pnpm"])
                .with_active_processes(["pnpm", "node"])
                .with_hardlink_heavy(true)
                .with_cow_capable(cfg!(target_os = "macos"))
                .with_priority(50),
            );
        }
    }

    for dlx in pnpm_dlx_dirs(ctx, os) {
        if is_real_dir(&dlx) {
            out.push(
                RuleCandidate::new(
                    "cache.pnpm.dlx",
                    "pnpm dlx ephemeral / MCP cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dlx,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "package-manager", "pnpm", "mcp"])
                .with_active_processes(["pnpm", "node"])
                .with_priority(50),
            );
        }
    }
}

/// Yarn Classic and Berry caches (avoiding parent/child double-counting).
fn detect_yarn(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    if let Some(override_dir) = env_path(ctx.paths, "YARN_CACHE_FOLDER") {
        if is_real_dir(&override_dir) {
            out.push(
                RuleCandidate::new(
                    "cache.yarn.cache",
                    "Yarn package cache (YARN_CACHE_FOLDER)",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    override_dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "package-manager", "yarn"])
                .with_active_processes(["yarn", "node"]),
            );
        }
        return;
    }

    let mut classic_dirs = Vec::new();
    let mut berry_dirs = Vec::new();
    match os {
        TargetOs::MacOs => {
            for base in os_cache_bases(ctx.paths, os) {
                classic_dirs.push(base.join("Yarn"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                berry_dirs.push(home.join(".yarn").join("berry").join("cache"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                classic_dirs.push(local.join("Yarn").join("Cache"));
                berry_dirs.push(local.join("Yarn").join("Berry").join("cache"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                berry_dirs.push(home.join(".yarn").join("berry").join("cache"));
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                classic_dirs.push(cache.join("yarn"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                berry_dirs.push(home.join(".yarn").join("berry").join("cache"));
            }
        }
    }

    let mut emitted_parents = Vec::new();
    for dir in dedup_paths(classic_dirs) {
        if is_real_dir(&dir) {
            emitted_parents.push(dunce::canonicalize(&dir).unwrap_or_else(|_| dir.clone()));
            out.push(
                RuleCandidate::new(
                    "cache.yarn.classic",
                    "Yarn cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "package-manager", "yarn"])
                .with_active_processes(["yarn", "node"]),
            );
        }
    }

    for dir in dedup_paths(berry_dirs) {
        if !is_real_dir(&dir) {
            continue;
        }
        let canon = dunce::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if emitted_parents.iter().any(|p| canon.starts_with(p)) {
            continue;
        }
        out.push(
            RuleCandidate::new(
                "cache.yarn.berry",
                "Yarn Berry global cache",
                Category::ToolCaches,
                RiskTier::SafeRebuildable,
                dir,
                CleanStrategy::Trash,
            )
            .with_tags(["cache", "package-manager", "yarn"])
            .with_active_processes(["yarn", "node"]),
        );
    }
}

fn bunx_temp_entries(ctx: &DiscoveryContext<'_>) -> Vec<PathBuf> {
    let temp = ctx.paths.temp_dir();
    let mut found = Vec::new();
    if is_real_dir(&temp)
        && let Ok(entries) = fs::read_dir(&temp)
    {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_str().is_some_and(|s| s.starts_with("bunx-")) {
                let path = entry.path();
                if is_real_dir(&path) || is_real_file(&path) {
                    found.push(path);
                }
            }
        }
    }
    found
}

/// Bun `install/cache` and `$TMPDIR/bunx-*` (MCP-tagged) — NEVER `~/.bun/bin` or `bunfig.toml`.
fn detect_bun(ctx: &DiscoveryContext<'_>, out: &mut Vec<RuleCandidate>) {
    let cache_dir = env_path(ctx.paths, "BUN_INSTALL_CACHE_DIR").or_else(|| {
        env_path(ctx.paths, "BUN_INSTALL")
            .or_else(|| ctx.paths.home_dir().map(|h| h.join(".bun")))
            .map(|b| b.join("install").join("cache"))
    });

    if let Some(dir) = cache_dir
        && is_real_dir(&dir)
    {
        out.push(
            RuleCandidate::new(
                "cache.bun.install_cache",
                "Bun package install cache",
                Category::ToolCaches,
                RiskTier::SafeRebuildable,
                dir,
                CleanStrategy::Trash,
            )
            .with_tags(["cache", "package-manager", "bun"])
            .with_active_processes(["bun"])
            .with_hardlink_heavy(true)
            .with_priority(50),
        );
    }

    for bunx in bunx_temp_entries(ctx) {
        let label = bunx.file_name().and_then(|n| n.to_str()).unwrap_or("bunx");
        out.push(
            RuleCandidate::new(
                "cache.bun.bunx",
                format!("Bun ephemeral bunx / MCP cache ({label})"),
                Category::ToolCaches,
                RiskTier::SafeRebuildable,
                bunx,
                CleanStrategy::Trash,
            )
            .with_tags(["cache", "package-manager", "bun", "mcp"])
            .with_active_processes(["bun"])
            .with_priority(50),
        );
    }
}

/// Deno module & compilation cache (`$DENO_DIR` / OS cache defaults).
fn detect_deno(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let mut defaults = Vec::new();
    match os {
        TargetOs::MacOs => {
            for base in os_cache_bases(ctx.paths, os) {
                defaults.push(base.join("deno"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                defaults.push(local.join("deno"));
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                defaults.push(cache.join("deno"));
            }
        }
    }

    for dir in resolve_env_or_defaults(ctx.paths, &["DENO_DIR"], defaults) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "cache.deno",
                    "Deno module & compilation cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "package-manager", "deno"])
                .with_active_processes(["deno"]),
            );
        }
    }
}

fn uv_cache_roots(ctx: &DiscoveryContext<'_>, os: TargetOs) -> Vec<PathBuf> {
    let mut defaults = Vec::new();
    match os {
        TargetOs::MacOs => {
            for base in os_cache_bases(ctx.paths, os) {
                defaults.push(base.join("uv"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                defaults.push(local.join("uv").join("cache"));
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                defaults.push(cache.join("uv"));
            }
        }
    }
    resolve_env_or_defaults(ctx.paths, &["UV_CACHE_DIR"], defaults)
}

/// uv cache (`DelegateCli(uv cache prune)`), tagging `archive-v0` & `environments-v0` as `"mcp"`
/// without double-counting parent vs child directories.
fn detect_uv(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let uv_strategy = || CleanStrategy::DelegateCli {
        program: "uv".to_string(),
        args: vec!["cache".to_string(), "prune".to_string()],
        preview_cmd: "uv cache prune".to_string(),
    };

    for root in uv_cache_roots(ctx, os) {
        if !is_real_dir(&root) {
            continue;
        }

        let archive_dir = root.join("archive-v0");
        let env_dir = root.join("environments-v0");
        let has_mcp_subdirs = is_real_dir(&archive_dir) || is_real_dir(&env_dir);

        if has_mcp_subdirs {
            if is_real_dir(&archive_dir) {
                out.push(
                    RuleCandidate::new(
                        "cache.uv.archive",
                        "uv archive cache (uvx / MCP)",
                        Category::ToolCaches,
                        RiskTier::SafeRebuildable,
                        archive_dir,
                        uv_strategy(),
                    )
                    .with_tags(["cache", "package-manager", "python", "uv", "mcp"])
                    .with_active_processes(["uv", "uvx", "python", "python3"])
                    .with_hardlink_heavy(true)
                    .with_cow_capable(cfg!(target_os = "macos"))
                    .with_priority(50),
                );
            }
            if is_real_dir(&env_dir) {
                out.push(
                    RuleCandidate::new(
                        "cache.uv.environments",
                        "uv ephemeral environments (uvx / MCP)",
                        Category::ToolCaches,
                        RiskTier::SafeRebuildable,
                        env_dir,
                        uv_strategy(),
                    )
                    .with_tags(["cache", "package-manager", "python", "uv", "mcp"])
                    .with_active_processes(["uv", "uvx", "python", "python3"])
                    .with_hardlink_heavy(true)
                    .with_cow_capable(cfg!(target_os = "macos"))
                    .with_priority(50),
                );
            }

            // Emit remaining disjoint top-level cache subdirs (`wheels-v*`, `builds-v0`, etc.)
            // instead of `root` so `archive-v0` / `environments-v0` are never double-counted.
            if let Ok(entries) = fs::read_dir(&root) {
                for entry in entries.flatten() {
                    let sub_path = entry.path();
                    if !is_real_dir(&sub_path) {
                        continue;
                    }
                    let sub_name = entry.file_name().to_string_lossy().into_owned();
                    if sub_name == "archive-v0" || sub_name == "environments-v0" {
                        continue;
                    }
                    out.push(
                        RuleCandidate::new(
                            "cache.uv.cache",
                            format!("uv cache ({sub_name})"),
                            Category::ToolCaches,
                            RiskTier::SafeRebuildable,
                            sub_path,
                            uv_strategy(),
                        )
                        .with_tags(["cache", "package-manager", "python", "uv"])
                        .with_active_processes(["uv", "uvx"])
                        .with_hardlink_heavy(true)
                        .with_priority(50),
                    );
                }
            }
        } else {
            out.push(
                RuleCandidate::new(
                    "cache.uv.cache",
                    "uv Python package cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    root,
                    uv_strategy(),
                )
                .with_tags(["cache", "package-manager", "python", "uv"])
                .with_active_processes(["uv", "uvx"])
                .with_hardlink_heavy(true)
                .with_cow_capable(cfg!(target_os = "macos"))
                .with_priority(50),
            );
        }
    }
}

/// pip download & wheel cache.
fn detect_pip(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let mut defaults = Vec::new();
    match os {
        TargetOs::MacOs => {
            for base in os_cache_bases(ctx.paths, os) {
                defaults.push(base.join("pip"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                defaults.push(local.join("pip").join("Cache"));
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                defaults.push(cache.join("pip"));
            }
        }
    }

    for dir in resolve_env_or_defaults(ctx.paths, &["PIP_CACHE_DIR"], defaults) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "cache.pip",
                    "pip wheel & HTTP cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "package-manager", "python", "pip"])
                .with_active_processes(["pip", "pip3", "python", "python3"]),
            );
        }
    }
}

/// Poetry cache (`artifacts/` & `cache/` ONLY — NEVER `virtualenvs/`!).
fn detect_poetry(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let mut defaults = Vec::new();
    match os {
        TargetOs::MacOs => {
            for base in os_cache_bases(ctx.paths, os) {
                defaults.push(base.join("pypoetry"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                defaults.push(local.join("pypoetry").join("Cache"));
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                defaults.push(cache.join("pypoetry"));
            }
        }
    }

    for root in resolve_env_or_defaults(ctx.paths, &["POETRY_CACHE_DIR"], defaults) {
        if !is_real_dir(&root) {
            continue;
        }
        for (sub, rule_id, label) in [
            (
                "artifacts",
                "cache.poetry.artifacts",
                "Poetry artifacts cache",
            ),
            ("cache", "cache.poetry.cache", "Poetry repository cache"),
        ] {
            let dir = root.join(sub);
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        rule_id,
                        label,
                        Category::ToolCaches,
                        RiskTier::SafeRebuildable,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["cache", "package-manager", "python", "poetry"])
                    .with_active_processes(["poetry"]),
                );
            }
        }
    }
}

/// Conda / Mamba repodata cache (`pkgs/cache` ONLY — strictly protects `envs/` and hardlinked `pkgs/*`!).
fn detect_conda_mamba(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let mut candidates = Vec::new();

    if let Some(raw_pkgs) = ctx.paths.env_var("CONDA_PKGS_DIRS") {
        let sep = if os == TargetOs::Windows { ';' } else { ':' };
        for part in raw_pkgs.split(sep) {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                let p = crate::paths::expand_tilde(trimmed, ctx.paths);
                candidates.push(p.join("cache"));
            }
        }
    }

    if let Some(mamba_root) = env_path(ctx.paths, "MAMBA_ROOT_PREFIX") {
        candidates.push(mamba_root.join("pkgs").join("cache"));
    }

    if let Some(home) = ctx.paths.home_dir() {
        for dir_name in [
            "miniconda3",
            "anaconda3",
            "miniforge3",
            "mambaforge",
            "micromamba",
            ".conda",
            ".mamba",
        ] {
            candidates.push(home.join(dir_name).join("pkgs").join("cache"));
        }
    }

    match os {
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                for dir_name in [
                    "miniconda3",
                    "anaconda3",
                    "miniforge3",
                    "mamba",
                    "micromamba",
                ] {
                    candidates.push(local.join(dir_name).join("pkgs").join("cache"));
                }
            }
        }
        TargetOs::MacOs | TargetOs::Linux => {
            if let Some(data) = xdg_data_home(ctx.paths) {
                candidates.push(data.join("mamba").join("pkgs").join("cache"));
            }
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                candidates.push(cache.join("conda").join("pkgs").join("cache"));
            }
        }
    }

    for dir in dedup_paths(candidates) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "cache.conda.pkgs_cache",
                    "Conda / Mamba package index cache (pkgs/cache)",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "package-manager", "python", "conda"])
                .with_active_processes([
                    "conda",
                    "mamba",
                    "micromamba",
                    "python",
                    "python3",
                ]),
            );
        }
    }
}

/// Cargo caches (`registry/cache`, `registry/src`, `git/checkouts`, `git/db` ONLY —
/// NEVER `bin`, `credentials.toml`, `config.toml`).
fn detect_cargo(ctx: &DiscoveryContext<'_>, out: &mut Vec<RuleCandidate>) {
    let defaults = ctx
        .paths
        .home_dir()
        .map(|h| vec![h.join(".cargo")])
        .unwrap_or_default();

    for cargo_home in resolve_env_or_defaults(ctx.paths, &["CARGO_HOME"], defaults) {
        if !is_real_dir(&cargo_home) {
            continue;
        }
        for (rel, rule_id, label) in [
            (
                "registry/cache",
                "cache.cargo.registry_cache",
                "Cargo downloaded crate tarballs (registry/cache)",
            ),
            (
                "registry/src",
                "cache.cargo.registry_src",
                "Cargo extracted crate sources (registry/src)",
            ),
            (
                "git/checkouts",
                "cache.cargo.git_checkouts",
                "Cargo git dependency checkouts",
            ),
            (
                "git/db",
                "cache.cargo.git_db",
                "Cargo git dependency bare repos (git/db)",
            ),
        ] {
            let dir = cargo_home.join(rel);
            if is_real_dir(&dir) {
                out.push(
                    RuleCandidate::new(
                        rule_id,
                        label,
                        Category::ToolCaches,
                        RiskTier::SafeRebuildable,
                        dir,
                        CleanStrategy::Trash,
                    )
                    .with_tags(["cache", "package-manager", "rust", "cargo"])
                    .with_active_processes(["cargo", "rustc", "rust-analyzer"]),
                );
            }
        }
    }
}

/// Cross-platform compiler caches (`ccache` & `sccache`).
fn detect_compiler_caches(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    // ccache (`$CCACHE_DIR` / OS defaults)
    let mut ccache_defaults = Vec::new();
    match os {
        TargetOs::MacOs => {
            for base in os_cache_bases(ctx.paths, os) {
                ccache_defaults.push(base.join("ccache"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                ccache_defaults.push(home.join(".ccache"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                ccache_defaults.push(local.join("ccache"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                ccache_defaults.push(home.join(".ccache"));
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                ccache_defaults.push(cache.join("ccache"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                ccache_defaults.push(home.join(".ccache"));
            }
        }
    }
    for dir in resolve_env_or_defaults(ctx.paths, &["CCACHE_DIR"], ccache_defaults) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "cache.compiler.ccache",
                    "ccache C/C++ compiler cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "compiler", "ccache"])
                .with_active_processes(["ccache", "clang", "clang++", "gcc", "g++"]),
            );
        }
    }

    // sccache (`$SCCACHE_DIR` / OS defaults)
    let mut sccache_defaults = Vec::new();
    match os {
        TargetOs::MacOs => {
            for base in os_cache_bases(ctx.paths, os) {
                sccache_defaults.push(base.join("Mozilla.sccache"));
                sccache_defaults.push(base.join("sccache"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                sccache_defaults.push(local.join("Mozilla").join("sccache").join("cache"));
                sccache_defaults.push(local.join("sccache"));
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                sccache_defaults.push(cache.join("sccache"));
            }
        }
    }
    for dir in resolve_env_or_defaults(ctx.paths, &["SCCACHE_DIR"], sccache_defaults) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "cache.compiler.sccache",
                    "sccache compiler cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "compiler", "sccache", "rust"])
                .with_active_processes(["sccache", "cargo", "rustc"]),
            );
        }
    }
}

/// NuGet global packages (`~/.nuget/packages`) and HTTP v3 cache (`%LOCALAPPDATA%\NuGet\v3-cache`).
/// Strictly protects `NuGet.Config` feed credentials.
fn detect_nuget(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let procs = ["dotnet", "msbuild", "nuget", "rider"];

    let pkg_defaults = ctx
        .paths
        .home_dir()
        .map(|h| vec![h.join(".nuget").join("packages")])
        .unwrap_or_default();
    for dir in resolve_env_or_defaults(ctx.paths, &["NUGET_PACKAGES"], pkg_defaults) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "cache.nuget.packages",
                    "NuGet global packages cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "package-manager", "dotnet", "nuget"])
                .with_active_processes(procs),
            );
        }
    }

    let mut http_defaults = Vec::new();
    match os {
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                http_defaults.push(local.join("NuGet").join("v3-cache"));
            }
        }
        TargetOs::MacOs | TargetOs::Linux => {
            if let Some(data) = xdg_data_home(ctx.paths) {
                http_defaults.push(data.join("NuGet").join("v3-cache"));
            }
            if let Some(home) = ctx.paths.home_dir() {
                http_defaults.push(
                    home.join(".local")
                        .join("share")
                        .join("NuGet")
                        .join("v3-cache"),
                );
            }
        }
    }
    for dir in resolve_env_or_defaults(ctx.paths, &["NUGET_HTTP_CACHE_PATH"], http_defaults) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "cache.nuget.http_cache",
                    "NuGet HTTP v3 cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "package-manager", "dotnet", "nuget"])
                .with_active_processes(procs),
            );
        }
    }
}

/// Windows Scoop installer archive cache (`~/scoop/cache` ONLY — protects `apps/` and `persist/`).
fn detect_scoop(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    if os != TargetOs::Windows {
        return;
    }

    let mut cache_dirs = Vec::new();
    if let Some(explicit) = env_path(ctx.paths, "SCOOP_CACHE") {
        cache_dirs.push(explicit);
    } else if let Some(scoop_root) = env_path(ctx.paths, "SCOOP") {
        cache_dirs.push(scoop_root.join("cache"));
    } else if let Some(home) = ctx.paths.home_dir() {
        cache_dirs.push(home.join("scoop").join("cache"));
    }

    for dir in dedup_paths(cache_dirs) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "cache.scoop",
                    "Scoop downloaded package cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "package-manager", "windows", "scoop"])
                .with_active_processes(["scoop", "pwsh", "powershell"]),
            );
        }
    }
}

/// Electron binary download cache and `electron-builder` packaging cache across OSes.
fn detect_electron_caches(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let mut electron_defaults = Vec::new();
    let mut builder_defaults = Vec::new();

    match os {
        TargetOs::MacOs => {
            for base in os_cache_bases(ctx.paths, os) {
                electron_defaults.push(base.join("electron"));
                builder_defaults.push(base.join("electron-builder"));
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(ctx.paths) {
                electron_defaults.push(local.join("electron").join("Cache"));
                builder_defaults.push(local.join("electron-builder").join("Cache"));
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                electron_defaults.push(cache.join("electron"));
                builder_defaults.push(cache.join("electron-builder"));
            }
        }
    }

    for dir in resolve_env_or_defaults(
        ctx.paths,
        &["electron_config_cache", "ELECTRON_CACHE"],
        electron_defaults,
    ) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "cache.electron",
                    "Electron binary download cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "electron"])
                .with_active_processes(["electron", "node"]),
            );
        }
    }

    for dir in resolve_env_or_defaults(ctx.paths, &["ELECTRON_BUILDER_CACHE"], builder_defaults) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "cache.electron_builder",
                    "electron-builder packaging cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::Trash,
                )
                .with_tags(["cache", "electron", "electron-builder"])
                .with_active_processes(["electron-builder", "node"]),
            );
        }
    }
}

/// Targeted ephemeral developer tool leftovers in the OS temp directory (`npm-*`, `playwright-*`,
/// `electron-*`, `ts-node*`). Never touches unrelated OS/user temp files.
fn detect_temp_dev_leftovers(ctx: &DiscoveryContext<'_>, out: &mut Vec<RuleCandidate>) {
    let temp = ctx.paths.temp_dir();
    if !is_real_dir(&temp) {
        return;
    }
    let Ok(entries) = fs::read_dir(&temp) else {
        return;
    };

    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        let path = entry.path();
        if !(is_real_dir(&path) || is_real_file(&path)) {
            continue;
        }

        let matched: Option<(&str, &str, &[&str], &[&str])> = if name.starts_with("npm-") {
            Some((
                "cache.temp.npm",
                "npm",
                &["cache", "temp", "npm"],
                &["npm", "node"],
            ))
        } else if name.starts_with("playwright-") {
            Some((
                "cache.temp.playwright",
                "Playwright",
                &["cache", "temp", "playwright"],
                &["playwright", "chromium", "node"],
            ))
        } else if name.starts_with("electron-") {
            Some((
                "cache.temp.electron",
                "Electron",
                &["cache", "temp", "electron"],
                &["electron", "node"],
            ))
        } else if name.starts_with("ts-node") {
            Some((
                "cache.temp.ts_node",
                "ts-node",
                &["cache", "temp", "ts-node"],
                &["node", "ts-node"],
            ))
        } else {
            None
        };

        if let Some((rule_id, tool_label, tags, procs)) = matched {
            out.push(
                RuleCandidate::new(
                    rule_id,
                    format!("Temporary {tool_label} leftover ({name})"),
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    path,
                    CleanStrategy::Trash,
                )
                .with_tags(tags.iter().copied())
                .with_active_processes(procs.iter().copied()),
            );
        }
    }
}

/// Homebrew download cache (`DelegateCli(brew cleanup --prune=all)`).
fn detect_homebrew(ctx: &DiscoveryContext<'_>, os: TargetOs, out: &mut Vec<RuleCandidate>) {
    let mut defaults = Vec::new();
    match os {
        TargetOs::MacOs => {
            for base in os_cache_bases(ctx.paths, os) {
                defaults.push(base.join("Homebrew"));
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(ctx.paths) {
                defaults.push(cache.join("Homebrew"));
            }
        }
        TargetOs::Windows => {}
    }

    for dir in resolve_env_or_defaults(ctx.paths, &["HOMEBREW_CACHE"], defaults) {
        if is_real_dir(&dir) {
            out.push(
                RuleCandidate::new(
                    "cache.homebrew",
                    "Homebrew downloaded bottles & casks cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    dir,
                    CleanStrategy::DelegateCli {
                        program: "brew".to_string(),
                        args: vec!["cleanup".to_string(), "--prune=all".to_string()],
                        preview_cmd: "brew cleanup --prune=all".to_string(),
                    },
                )
                .with_tags(["cache", "package-manager", "homebrew"])
                .with_active_processes(["brew"]),
            );
        }
    }
}

/// Emits Claude Desktop `mcp*.log` files (sole owner) plus low-priority MCP overlay
/// candidates for `_npx`, `uv/{archive-v0,environments-v0}`, `pnpm/dlx`, and `bunx-*`
/// so `deduplicate_candidates` guarantees canonical single-owner accounting + `"mcp"` tags.
fn detect_mcp_caches_and_logs(
    ctx: &DiscoveryContext<'_>,
    os: TargetOs,
    out: &mut Vec<RuleCandidate>,
) {
    // 1. Claude Desktop `mcp*.log` files (canonical owner)
    let mut claude_log_dirs = Vec::new();
    match os {
        TargetOs::MacOs => {
            if let Some(home) = ctx.paths.home_dir() {
                claude_log_dirs.push(home.join("Library").join("Logs").join("Claude"));
            }
        }
        TargetOs::Windows => {
            if let Some(roaming) = windows_appdata_dir(ctx.paths) {
                claude_log_dirs.push(roaming.join("Claude").join("logs"));
            }
        }
        TargetOs::Linux => {
            if let Some(cfg) = xdg_config_home(ctx.paths) {
                claude_log_dirs.push(cfg.join("Claude").join("logs"));
            }
        }
    }

    for log_dir in dedup_paths(claude_log_dirs) {
        if !is_real_dir(&log_dir) {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&log_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !is_real_file(&path) {
                    continue;
                }
                let fname = entry.file_name();
                if let Some(s) = fname.to_str()
                    && s.starts_with("mcp")
                    && s.ends_with(".log")
                {
                    out.push(
                        RuleCandidate::new(
                            "cache.mcp.claude_logs",
                            format!("Claude Desktop MCP log ({s})"),
                            Category::ToolCaches,
                            RiskTier::SafeRebuildable,
                            path,
                            CleanStrategy::Trash,
                        )
                        .with_tags(["cache", "mcp", "claude", "logs"])
                        .with_active_processes(["Claude", "claude"])
                        .with_priority(50),
                    );
                }
            }
        }
    }

    // 2. Low-priority MCP overlay tags (priority 150 > package-manager owner priority 50)
    // to exercise & guarantee canonical deduplication + `"mcp"` tag propagation.
    let mut mcp_overlays: Vec<PathBuf> = Vec::new();
    for npm_root in npm_cache_roots(ctx, os) {
        mcp_overlays.push(npm_root.join("_npx"));
    }
    for uv_root in uv_cache_roots(ctx, os) {
        mcp_overlays.push(uv_root.join("archive-v0"));
        mcp_overlays.push(uv_root.join("environments-v0"));
    }
    mcp_overlays.extend(pnpm_dlx_dirs(ctx, os));
    mcp_overlays.extend(bunx_temp_entries(ctx));

    for path in mcp_overlays {
        if is_real_dir(&path) || is_real_file(&path) {
            out.push(
                RuleCandidate::new(
                    "cache.mcp.temp_server",
                    "MCP temporary server cache",
                    Category::ToolCaches,
                    RiskTier::SafeRebuildable,
                    path,
                    CleanStrategy::Trash,
                )
                .with_tags(["mcp"])
                .with_active_processes(["node", "npx", "uvx", "python", "python3", "bun"])
                .with_priority(150),
            );
        }
    }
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

    #[test]
    fn mcp_overlap_paths_have_single_owner_and_mcp_tag() {
        let tmp = TempDir::new().unwrap();
        let provider = StaticPathProvider::from_root(tmp.path());

        // npm/_npx + _cacache + protected .npmrc
        let npm_dir = provider.home.join(".npm");
        fs::create_dir_all(npm_dir.join("_npx")).unwrap();
        fs::create_dir_all(npm_dir.join("_cacache")).unwrap();
        fs::create_dir_all(npm_dir.join("_logs")).unwrap();
        fs::write(
            provider.home.join(".npmrc"),
            b"//registry/:_authToken=secret",
        )
        .unwrap();

        // uv/{archive-v0, environments-v0, wheels-v3}
        let uv_dir = provider.home.join("Library").join("Caches").join("uv");
        fs::create_dir_all(uv_dir.join("archive-v0")).unwrap();
        fs::create_dir_all(uv_dir.join("environments-v0")).unwrap();
        fs::create_dir_all(uv_dir.join("wheels-v3")).unwrap();

        // pnpm store + dlx
        let pnpm_store = provider.home.join("Library").join("pnpm").join("store");
        let pnpm_dlx = provider
            .home
            .join("Library")
            .join("Caches")
            .join("pnpm")
            .join("dlx");
        fs::create_dir_all(&pnpm_store).unwrap();
        fs::create_dir_all(&pnpm_dlx).unwrap();

        // bunx-* in isolated temp dir
        let bunx_dir = provider.temp.join("bunx-1000-mcp-server");
        fs::create_dir_all(&bunx_dir).unwrap();

        // Claude mcp*.log
        let claude_logs = provider.home.join("Library").join("Logs").join("Claude");
        fs::create_dir_all(&claude_logs).unwrap();
        let mcp_log = claude_logs.join("mcp-server-filesystem.log");
        fs::write(&mcp_log, b"started\n").unwrap();
        let non_mcp_log = claude_logs.join("main.log");
        fs::write(&non_mcp_log, b"main\n").unwrap();

        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = ToolCacheDetector::for_os(TargetOs::MacOs).detect(&ctx);

        // Verify single-owner deduplication + `"mcp"` tag on every MCP-overlapping path
        for (path, expected_owner) in [
            (npm_dir.join("_npx"), "cache.npm.npx"),
            (uv_dir.join("archive-v0"), "cache.uv.archive"),
            (uv_dir.join("environments-v0"), "cache.uv.environments"),
            (pnpm_dlx.clone(), "cache.pnpm.dlx"),
            (bunx_dir.clone(), "cache.bun.bunx"),
            (mcp_log.clone(), "cache.mcp.claude_logs"),
        ] {
            let matches: Vec<_> = items.iter().filter(|c| c.path == path).collect();
            assert_eq!(
                matches.len(),
                1,
                "expected single canonical owner for {}",
                path.display()
            );
            assert_eq!(matches[0].rule_id, expected_owner);
            assert!(
                matches[0].tags.iter().any(|t| t == "mcp"),
                "expected 'mcp' tag on {}",
                path.display()
            );
        }

        // uv parent root MUST NOT also be emitted when subdirs are emitted (no double counting!)
        assert!(!items.iter().any(|c| c.path == uv_dir));
        assert!(items.iter().any(|c| c.path == uv_dir.join("wheels-v3")));

        // Verify CLI delegation on pnpm store & uv cache
        let store_item = items.iter().find(|c| c.path == pnpm_store).unwrap();
        assert!(matches!(
            store_item.strategy,
            CleanStrategy::DelegateCli { ref preview_cmd, .. } if preview_cmd == "pnpm store prune"
        ));
        let uv_arch = items
            .iter()
            .find(|c| c.path == uv_dir.join("archive-v0"))
            .unwrap();
        assert!(matches!(
            uv_arch.strategy,
            CleanStrategy::DelegateCli { ref preview_cmd, .. } if preview_cmd == "uv cache prune"
        ));

        // Protected files never emitted
        assert!(!items.iter().any(|c| c.path == provider.home.join(".npmrc")));
        assert!(!items.iter().any(|c| c.path == non_mcp_log));
    }

    #[test]
    fn poetry_protects_virtualenvs_and_cargo_protects_bin_and_credentials() {
        let tmp = TempDir::new().unwrap();
        let cargo_home = tmp.path().join("cargo-home");
        let poetry_cache = tmp.path().join("poetry-cache");
        let brew_cache = tmp.path().join("brew-cache");
        let pw_cache = tmp.path().join("pw-browsers");

        fs::create_dir_all(cargo_home.join("registry").join("cache")).unwrap();
        fs::create_dir_all(cargo_home.join("registry").join("src")).unwrap();
        fs::create_dir_all(cargo_home.join("git").join("checkouts")).unwrap();
        fs::create_dir_all(cargo_home.join("git").join("db")).unwrap();
        fs::create_dir_all(cargo_home.join("bin")).unwrap();
        fs::write(cargo_home.join("credentials.toml"), b"token = \"x\"").unwrap();

        fs::create_dir_all(poetry_cache.join("artifacts")).unwrap();
        fs::create_dir_all(poetry_cache.join("cache")).unwrap();
        fs::create_dir_all(poetry_cache.join("virtualenvs")).unwrap();

        fs::create_dir_all(&brew_cache).unwrap();
        fs::create_dir_all(&pw_cache).unwrap();

        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("CARGO_HOME", cargo_home.to_string_lossy())
            .with_env("POETRY_CACHE_DIR", poetry_cache.to_string_lossy())
            .with_env("HOMEBREW_CACHE", brew_cache.to_string_lossy())
            .with_env("PLAYWRIGHT_BROWSERS_PATH", pw_cache.to_string_lossy());

        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let items = ToolCacheDetector::for_os(TargetOs::MacOs).detect(&ctx);

        assert!(
            items
                .iter()
                .any(|c| c.path == cargo_home.join("registry").join("cache"))
        );
        assert!(
            items
                .iter()
                .any(|c| c.path == cargo_home.join("registry").join("src"))
        );
        assert!(
            items
                .iter()
                .any(|c| c.path == cargo_home.join("git").join("checkouts"))
        );
        assert!(
            items
                .iter()
                .any(|c| c.path == cargo_home.join("git").join("db"))
        );
        assert!(!items.iter().any(|c| c.path == cargo_home.join("bin")));
        assert!(
            !items
                .iter()
                .any(|c| c.path == cargo_home.join("credentials.toml"))
        );

        assert!(
            items
                .iter()
                .any(|c| c.path == poetry_cache.join("artifacts"))
        );
        assert!(items.iter().any(|c| c.path == poetry_cache.join("cache")));
        assert!(
            !items
                .iter()
                .any(|c| c.path == poetry_cache.join("virtualenvs"))
        );

        let brew = items.iter().find(|c| c.path == brew_cache).unwrap();
        assert!(matches!(
            brew.strategy,
            CleanStrategy::DelegateCli { ref preview_cmd, .. } if preview_cmd == "brew cleanup --prune=all"
        ));
        assert!(items.iter().any(|c| c.path == pw_cache));
    }

    #[test]
    fn nuget_scoop_temp_leftovers_compiler_deno_cypress_electron_and_conda_detected() {
        let tmp = TempDir::new().unwrap();
        let local_app = tmp.path().join("LocalAppData");
        let ccache_dir = tmp.path().join("custom-ccache");
        let sccache_dir = tmp.path().join("custom-sccache");
        let deno_dir = tmp.path().join("custom-deno");
        let cypress_dir = tmp.path().join("custom-cypress");

        fs::create_dir_all(&ccache_dir).unwrap();
        fs::create_dir_all(&sccache_dir).unwrap();
        fs::create_dir_all(&deno_dir).unwrap();
        fs::create_dir_all(&cypress_dir).unwrap();

        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("LOCALAPPDATA", local_app.to_string_lossy())
            .with_env("CCACHE_DIR", ccache_dir.to_string_lossy())
            .with_env("SCCACHE_DIR", sccache_dir.to_string_lossy())
            .with_env("DENO_DIR", deno_dir.to_string_lossy())
            .with_env("CYPRESS_CACHE_FOLDER", cypress_dir.to_string_lossy());

        // NuGet packages + Windows v3-cache + protected NuGet.Config
        let nuget_pkgs = provider.home.join(".nuget").join("packages");
        let nuget_v3 = local_app.join("NuGet").join("v3-cache");
        let nuget_cfg = provider
            .home
            .join(".nuget")
            .join("NuGet")
            .join("NuGet.Config");
        fs::create_dir_all(&nuget_pkgs).unwrap();
        fs::create_dir_all(&nuget_v3).unwrap();
        fs::create_dir_all(nuget_cfg.parent().unwrap()).unwrap();
        fs::write(&nuget_cfg, b"<configuration/>").unwrap();

        // Scoop cache (Windows-only) + protected apps/
        let scoop_cache = provider.home.join("scoop").join("cache");
        let scoop_apps = provider.home.join("scoop").join("apps");
        fs::create_dir_all(&scoop_cache).unwrap();
        fs::create_dir_all(&scoop_apps).unwrap();

        // Electron & electron-builder caches (Windows)
        let electron_cache = local_app.join("electron").join("Cache");
        let builder_cache = local_app.join("electron-builder").join("Cache");
        fs::create_dir_all(&electron_cache).unwrap();
        fs::create_dir_all(&builder_cache).unwrap();

        // Conda/Mamba pkgs/cache + protected envs/
        let conda_pkgs_cache = provider.home.join("miniconda3").join("pkgs").join("cache");
        let conda_envs = provider.home.join("miniconda3").join("envs").join("ml");
        fs::create_dir_all(&conda_pkgs_cache).unwrap();
        fs::create_dir_all(&conda_envs).unwrap();

        // Targeted temp dev leftovers + unrelated temp file that MUST NOT match
        let tmp_npm = provider.temp.join("npm-12345");
        let tmp_pw = provider.temp.join("playwright-artifacts-1");
        let tmp_el = provider.temp.join("electron-download-abc");
        let tmp_ts = provider.temp.join("ts-node-cache");
        let tmp_other = provider.temp.join("user-notes.txt");
        fs::create_dir_all(&tmp_npm).unwrap();
        fs::create_dir_all(&tmp_pw).unwrap();
        fs::create_dir_all(&tmp_el).unwrap();
        fs::create_dir_all(&tmp_ts).unwrap();
        fs::write(&tmp_other, b"keep").unwrap();

        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let win_items = ToolCacheDetector::for_os(TargetOs::Windows).detect(&ctx);
        for expected in [
            &nuget_pkgs,
            &nuget_v3,
            &scoop_cache,
            &ccache_dir,
            &sccache_dir,
            &deno_dir,
            &cypress_dir,
            &electron_cache,
            &builder_cache,
            &conda_pkgs_cache,
            &tmp_npm,
            &tmp_pw,
            &tmp_el,
            &tmp_ts,
        ] {
            assert_eq!(
                win_items
                    .iter()
                    .find(|c| &c.path == expected)
                    .unwrap_or_else(|| panic!("missing expected cache: {}", expected.display()))
                    .risk_tier,
                RiskTier::SafeRebuildable
            );
        }

        // Protected paths MUST NEVER be emitted
        assert!(!win_items.iter().any(|c| c.path == nuget_cfg));
        assert!(!win_items.iter().any(|c| c.path == scoop_apps));
        assert!(!win_items.iter().any(|c| c.path == conda_envs));
        assert!(
            !win_items
                .iter()
                .any(|c| c.path == provider.home.join("miniconda3").join("pkgs"))
        );
        assert!(!win_items.iter().any(|c| c.path == tmp_other));

        // Scoop is Windows-only; Linux scan must NOT emit Scoop
        let linux_items = ToolCacheDetector::for_os(TargetOs::Linux).detect(&ctx);
        assert!(!linux_items.iter().any(|c| c.path == scoop_cache));
        assert!(linux_items.iter().any(|c| c.path == conda_pkgs_cache));
        assert!(linux_items.iter().any(|c| c.path == ccache_dir));
        assert!(linux_items.iter().any(|c| c.path == deno_dir));
    }

    #[test]
    fn macos_and_linux_default_compiler_deno_cypress_electron_paths_detected() {
        let tmp = TempDir::new().unwrap();
        let xdg_cache = tmp.path().join("xdg-cache");
        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("XDG_CACHE_HOME", xdg_cache.to_string_lossy());

        let mac_caches = provider.home.join("Library").join("Caches");
        let mac_sccache = mac_caches.join("Mozilla.sccache");
        let mac_deno = mac_caches.join("deno");
        let mac_cypress = mac_caches.join("Cypress");
        let mac_electron = mac_caches.join("electron");
        let mac_builder = mac_caches.join("electron-builder");
        let dot_ccache = provider.home.join(".ccache");
        for dir in [
            &mac_sccache,
            &mac_deno,
            &mac_cypress,
            &mac_electron,
            &mac_builder,
            &dot_ccache,
        ] {
            fs::create_dir_all(dir).unwrap();
        }

        let lin_sccache = xdg_cache.join("sccache");
        let lin_deno = xdg_cache.join("deno");
        let lin_cypress = xdg_cache.join("Cypress");
        for dir in [&lin_sccache, &lin_deno, &lin_cypress] {
            fs::create_dir_all(dir).unwrap();
        }

        let cfg = AppConfig::default_for_provider(&provider);
        let opts = ScanOptions::default();
        let mg = MountGuard::empty();
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = test_ctx(&provider, &cfg, &opts, &mg, &cancel);

        let mac_items = ToolCacheDetector::for_os(TargetOs::MacOs).detect(&ctx);
        for p in [
            &mac_sccache,
            &mac_deno,
            &mac_cypress,
            &mac_electron,
            &mac_builder,
            &dot_ccache,
        ] {
            assert!(
                mac_items.iter().any(|c| &c.path == p),
                "missing macOS default cache {}",
                p.display()
            );
        }

        let lin_items = ToolCacheDetector::for_os(TargetOs::Linux).detect(&ctx);
        for p in [&lin_sccache, &lin_deno, &lin_cypress, &dot_ccache] {
            assert!(
                lin_items.iter().any(|c| &c.path == p),
                "missing Linux default cache {}",
                p.display()
            );
        }
    }
}
