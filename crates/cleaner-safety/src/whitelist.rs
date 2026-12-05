//! Stage 2b defense-in-depth credential/config denylist and Stage 3 user whitelist
//! (canonical path prefix, compiled `globset::GlobSet`, and `.agent-cleaner-ignore` sentinel).

use std::fs;
use std::path::{Path, PathBuf};

use cleaner_core::{AppConfig, Category, CleanStrategy, SafetyReason, is_symlink_or_reparse_point};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use walkdir::WalkDir;

use crate::guards::best_effort_canonicalize;

/// Sentinel filename that protects any target or owning project directory containing it.
pub const IGNORE_SENTINEL_FILE: &str = ".agent-cleaner-ignore";

/// Maximum directory traversal depth for defense-in-depth credential scanning inside a target.
pub const CREDENTIAL_SCAN_MAX_DEPTH: usize = 3;

/// Maximum filesystem entries inspected during a single target's shallow credential scan.
pub const CREDENTIAL_SCAN_MAX_ENTRIES: usize = 500;

/// Exact case-insensitive real secret/auth filenames blocked at all depths & categories.
const PROTECTED_SECRET_EXACT_NAMES: &[&str] = &[
    ".env",
    "hosts.json",
    "state.vscdb",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "cookies",
    "login data",
    "stored_tokens",
];

/// Non-secret config/instruction filenames protected at top level, depth 1, or anywhere
/// inside `Category::AgentData` (scoped so nested third-party package/cache files such as
/// `node_modules/<pkg>/AGENTS.md` or `.cargo/registry/src/<crate>/config.toml` do not
/// trigger false blocks).
const SCOPED_CONFIG_EXACT_NAMES: &[&str] = &[
    "settings.json",
    "settings.local.json",
    "config.toml",
    "config.yaml",
    "config.yml",
    "claude.md",
    "agents.md",
    "gemini.md",
];

/// Source/build artifact extensions exempt from broad `*credential*` / `*secret*` / `*token*`
/// substring checks inside nested build/package directories (depth >= 2) so legitimate
/// dependencies such as `node_modules/jsonwebtoken/token.js` do not cause false blocks.
const CODE_EXTENSIONS_EXEMPT_AT_NESTED_BUILD_DEPTH: &[&str] = &[
    "js", "mjs", "cjs", "ts", "mts", "cts", "jsx", "tsx", "map", "rs", "rlib", "rmeta", "d", "o",
    "a", "so", "dylib", "dll", "pyc", "pyo", "pyi", "py", "go", "java", "class", "c", "h", "cpp",
    "hpp", "css", "scss", "html", "svg", "wasm",
];

/// Returns `true` for standard ML model tokenizer artifacts (`tokenizer*.json`,
/// `tokenizer.model`, `special_tokens_map.json`) that should not trigger `*token*` blocks
/// inside HuggingFace or LM Studio model caches.
fn is_exempt_ml_tokenizer_name(lower_name: &str) -> bool {
    (lower_name.starts_with("tokenizer") && lower_name.ends_with(".json"))
        || lower_name == "tokenizer.model"
        || lower_name == "special_tokens_map.json"
}

/// Returns `true` if `file_name` matches the immutable built-in credential or config denylist:
/// `*auth*.json`, `*credential*`, `*secret*`, `*token*` (excluding ML tokenizer artifacts),
/// `id_ed25519*`, `id_rsa*`, `.env`, `.env.*`, `settings.json`, `settings.local.json`,
/// `config.toml`, `config.yaml`, `mcp*.json`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`,
/// `hosts.json`, `state.vscdb`, `.npmrc`, `.pypirc`, `.netrc`, `*.pem`, `*.key`, `Cookies`,
/// `Login Data`.
pub fn is_protected_credential_name(file_name: &str) -> bool {
    match_protected_name(file_name, true, false)
}

fn match_protected_name(
    file_name: &str,
    include_scoped_configs: bool,
    relax_broad_wildcards_for_code: bool,
) -> bool {
    let lower = file_name.to_ascii_lowercase();

    // Real secrets & auth stores — always blocked at every depth & category.
    if PROTECTED_SECRET_EXACT_NAMES.contains(&lower.as_str()) {
        return true;
    }

    // `.env.*`
    if lower.starts_with(".env.") {
        return true;
    }

    // SSH keys: `id_ed25519*`, `id_rsa*`
    if lower.starts_with("id_ed25519") || lower.starts_with("id_rsa") {
        return true;
    }

    // Private keys: `*.key` (always blocked at all depths)
    if lower.ends_with(".key") {
        return true;
    }

    // `*auth*.json`
    if lower.ends_with(".json") && lower.contains("auth") {
        return true;
    }

    // `mcp*.json`
    if lower.starts_with("mcp") && lower.ends_with(".json") {
        return true;
    }

    // Scoped non-secret config filenames & certificates (`*.pem`): blocked at top level,
    // depth 1, or anywhere inside `Category::AgentData`.
    if include_scoped_configs
        && (SCOPED_CONFIG_EXACT_NAMES.contains(&lower.as_str()) || lower.ends_with(".pem"))
    {
        return true;
    }

    // Broad secret wildcards: `*credential*`, `*secret*`
    if lower.contains("credential") || lower.contains("secret") {
        return !(relax_broad_wildcards_for_code && has_exempt_code_extension(&lower));
    }

    // Broad token wildcard: `*token*` (exempting standard ML tokenizer artifacts)
    if lower.contains("token") {
        if is_exempt_ml_tokenizer_name(&lower) {
            return false;
        }
        return !(relax_broad_wildcards_for_code && has_exempt_code_extension(&lower));
    }

    false
}

fn has_exempt_code_extension(lower_name: &str) -> bool {
    if lower_name.ends_with(".d.ts") {
        return true;
    }
    let Some((_, ext)) = lower_name.rsplit_once('.') else {
        return false;
    };
    CODE_EXTENSIONS_EXEMPT_AT_NESTED_BUILD_DEPTH.contains(&ext)
}

/// Stage 2b defense-in-depth check: inspects the target filename itself AND performs a bounded,
/// non-following shallow scan (`max_depth = 3`, cap 500 entries) inside a target directory so a
/// buggy discovery rule can NEVER delete credentials, keys, or agent config files.
pub fn check_credential_denylist(
    canonical_target: &Path,
    category: Category,
    strategy: &CleanStrategy,
) -> Option<SafetyReason> {
    // 1. Check the target's own filename first.
    if let Some(name) = canonical_target.file_name().and_then(|n| n.to_str())
        && is_protected_credential_name(name)
    {
        // Allow non-destructive offline VACUUM guidance for `state.vscdb` (executor always
        // skips VacuumOffline and Stage 6 still blocks if WAL or IDE process is active).
        let is_offline_vacuum_vscdb = matches!(strategy, CleanStrategy::VacuumOffline { .. })
            && name.eq_ignore_ascii_case("state.vscdb");
        if !is_offline_vacuum_vscdb {
            return Some(
                SafetyReason::new(
                    "protected_credential",
                    format!("Target matches protected credential/config denylist ('{name}')"),
                )
                .with_detail(canonical_target.display().to_string()),
            );
        }
    }

    // 2. If target is a real directory, perform a bounded shallow scan (`follow_links(false)`).
    let Ok(root_meta) = fs::symlink_metadata(canonical_target) else {
        return None;
    };
    if is_symlink_or_reparse_point(&root_meta) || !root_meta.is_dir() {
        return None;
    }

    let is_build_or_cache = matches!(category, Category::ProjectBuilds | Category::ToolCaches);
    let mut visited = 0usize;

    let walker = WalkDir::new(canonical_target)
        .max_depth(CREDENTIAL_SCAN_MAX_DEPTH)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            if entry.file_type().is_symlink() {
                return false;
            }
            entry
                .metadata()
                .map(|m| !is_symlink_or_reparse_point(&m))
                .unwrap_or(false)
        });

    for entry_res in walker {
        visited += 1;
        if visited > CREDENTIAL_SCAN_MAX_ENTRIES {
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.depth() == 0 {
            continue;
        }
        // Only check files (never package directory names like `node_modules/jsonwebtoken/`).
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str() else {
            continue;
        };
        let include_scoped_configs = category == Category::AgentData || entry.depth() <= 1;
        let relax_code = is_build_or_cache && entry.depth() >= 2;
        if match_protected_name(name, include_scoped_configs, relax_code) {
            return Some(
                SafetyReason::new(
                    "embedded_protected_credential",
                    format!("Directory contains protected credential/config file '{name}'"),
                )
                .with_detail(entry.path().display().to_string()),
            );
        }
    }

    None
}

/// Compiled Stage 3 matcher for user `whitelist_paths`, `whitelist_globs`, and
/// `.agent-cleaner-ignore` sentinel files.
#[derive(Debug, Clone)]
pub struct WhitelistMatcher {
    canonical_paths: Vec<PathBuf>,
    glob_set: GlobSet,
    invalid_globs: Vec<String>,
}

impl WhitelistMatcher {
    /// Compiles user whitelist paths and glob patterns from `AppConfig`.
    pub fn from_config(config: &AppConfig) -> Self {
        Self::new(&config.whitelist_paths, &config.whitelist_globs)
    }

    /// Builds a `WhitelistMatcher` from explicit path and glob lists.
    pub fn new(paths: &[PathBuf], globs: &[String]) -> Self {
        let mut canonical_paths = Vec::with_capacity(paths.len());
        for p in paths {
            if p.as_os_str().is_empty() {
                continue;
            }
            let canon = best_effort_canonicalize(p);
            if !canonical_paths.contains(&canon) {
                canonical_paths.push(canon);
            }
            let simplified = dunce::simplified(p).to_path_buf();
            if !canonical_paths.contains(&simplified) {
                canonical_paths.push(simplified);
            }
        }

        let mut builder = GlobSetBuilder::new();
        let mut invalid_globs = Vec::new();
        for raw_pat in globs {
            let trimmed = raw_pat.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = trimmed.replace('\\', "/");
            match GlobBuilder::new(&normalized)
                .case_insensitive(cfg!(windows))
                .build()
            {
                Ok(glob) => {
                    builder.add(glob);
                }
                Err(err) => {
                    tracing::warn!(pattern = %raw_pat, error = %err, "Ignoring invalid whitelist glob");
                    invalid_globs.push(raw_pat.clone());
                }
            }
        }

        let glob_set = builder.build().unwrap_or_else(|_| GlobSet::empty());
        Self {
            canonical_paths,
            glob_set,
            invalid_globs,
        }
    }

    /// Returns any glob patterns from config that failed to compile.
    pub fn invalid_globs(&self) -> &[String] {
        &self.invalid_globs
    }

    /// Evaluates Stage 3 whitelist rules against both `canonical_target` and its optional
    /// owning `project_root`, plus `.agent-cleaner-ignore` sentinel files.
    pub fn check(
        &self,
        canonical_target: &Path,
        project_root: Option<&Path>,
    ) -> Option<SafetyReason> {
        let canonical_proj = project_root.map(best_effort_canonicalize);

        // 1. Canonical path prefix matching on both target and project root.
        for wl in &self.canonical_paths {
            if canonical_target.starts_with(wl) {
                return Some(
                    SafetyReason::new(
                        "whitelisted_path",
                        "Target path is protected by user whitelist",
                    )
                    .with_detail(wl.display().to_string()),
                );
            }
            if let Some(ref proj) = canonical_proj
                && proj.starts_with(wl)
            {
                return Some(
                    SafetyReason::new(
                        "whitelisted_path",
                        "Owning project root is protected by user whitelist",
                    )
                    .with_detail(wl.display().to_string()),
                );
            }
        }

        // 2. Compiled globset matching on target and project root (forward-slash normalized).
        if !self.glob_set.is_empty() {
            if self.matches_glob_path(canonical_target) {
                return Some(
                    SafetyReason::new(
                        "whitelisted_glob",
                        "Target path matches a user whitelist glob pattern",
                    )
                    .with_detail(canonical_target.display().to_string()),
                );
            }
            if let Some(ref proj) = canonical_proj
                && self.matches_glob_path(proj)
            {
                return Some(
                    SafetyReason::new(
                        "whitelisted_glob",
                        "Owning project root matches a user whitelist glob pattern",
                    )
                    .with_detail(proj.display().to_string()),
                );
            }
        }

        // 3. `.agent-cleaner-ignore` sentinel file in target, owning project_root, or ancestors
        // between target and project_root.
        if let Some(sentinel) = find_ignore_sentinel(canonical_target, canonical_proj.as_deref()) {
            return Some(
                SafetyReason::new(
                    "ignore_sentinel",
                    format!("Protected by '{IGNORE_SENTINEL_FILE}' sentinel file"),
                )
                .with_detail(sentinel.display().to_string()),
            );
        }

        None
    }

    fn matches_glob_path(&self, path: &Path) -> bool {
        if self.glob_set.is_match(path) {
            return true;
        }
        let normalized = dunce::simplified(path).to_string_lossy().replace('\\', "/");
        self.glob_set.is_match(&normalized)
    }
}

/// Checks for `.agent-cleaner-ignore` inside `target`, inside `project_root`, and along any
/// intermediate directories between `target` and `project_root` using non-following `symlink_metadata`.
pub fn find_ignore_sentinel(target: &Path, project_root: Option<&Path>) -> Option<PathBuf> {
    // Check inside target itself (if target is a directory).
    let inside_target = target.join(IGNORE_SENTINEL_FILE);
    if fs::symlink_metadata(&inside_target).is_ok() {
        return Some(inside_target);
    }

    if let Some(proj) = project_root {
        // Walk from target's parent up to `proj` (inclusive).
        let mut cur = target.parent();
        let mut depth = 0usize;
        while let Some(dir) = cur {
            if depth > 32 {
                break;
            }
            depth += 1;
            let sentinel = dir.join(IGNORE_SENTINEL_FILE);
            if fs::symlink_metadata(&sentinel).is_ok() {
                return Some(sentinel);
            }
            if dir == proj {
                break;
            }
            if !dir.starts_with(proj) {
                break;
            }
            cur = dir.parent();
        }

        let in_proj = proj.join(IGNORE_SENTINEL_FILE);
        if fs::symlink_metadata(&in_proj).is_ok() {
            return Some(in_proj);
        }
    }

    None
}
