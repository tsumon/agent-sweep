use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;

use crate::error::{CoreError, CoreResult};
use crate::model::{AppConfig, Category, sha256_hex};
use crate::scanner::{PathProvider, RealPathProvider};

pub const APP_QUALIFIER: &str = "dev";
pub const APP_ORGANIZATION: &str = "agentsweep";
pub const APP_NAME: &str = "AgentSweep";
pub const CONFIG_FILE_NAME: &str = "config.toml";
pub const DEFAULT_ACTIVE_DAYS_THRESHOLD: u32 = 7;

/// Common developer workspace subdirectories under `$HOME` checked when
/// auto-detecting default `scan_roots`. Never includes `/` or `$HOME` itself.
const DEFAULT_WORKSPACE_CANDIDATES: &[&str] = &[
    "Projects",
    "projects",
    "Developer",
    "Code",
    "code",
    "workspace",
    "Workspace",
    "src",
    "repos",
    "dev",
];

impl Default for AppConfig {
    fn default() -> Self {
        Self::default_for_provider(&RealPathProvider)
    }
}

impl AppConfig {
    /// Builds a default configuration using the supplied `PathProvider`
    /// (allowing fully isolated deterministic tests).
    pub fn default_for_provider(provider: &dyn PathProvider) -> Self {
        Self {
            scan_roots: detect_default_scan_roots(provider),
            active_days_threshold: DEFAULT_ACTIVE_DAYS_THRESHOLD,
            whitelist_paths: Vec::new(),
            whitelist_globs: Vec::new(),
            enabled_categories: Category::all(),
            language: "auto".to_string(),
            theme: "system".to_string(),
        }
    }

    /// Returns OS-standard application directories for AgentSweep.
    pub fn project_dirs() -> Option<ProjectDirs> {
        ProjectDirs::from(APP_QUALIFIER, APP_ORGANIZATION, APP_NAME)
    }

    /// Returns the default TOML config file path (`<config_dir>/config.toml`).
    pub fn default_config_path() -> CoreResult<PathBuf> {
        let dirs = Self::project_dirs().ok_or(CoreError::ConfigDirUnavailable)?;
        Ok(dirs.config_dir().join(CONFIG_FILE_NAME))
    }

    /// Loads config from the OS default path, returning defaults if the file does not yet exist.
    pub fn load() -> CoreResult<Self> {
        let path = Self::default_config_path()?;
        Self::load_from_path(&path)
    }

    /// Loads config from a specific TOML file path, returning defaults if absent.
    pub fn load_from_path(path: &Path) -> CoreResult<Self> {
        Self::load_from_path_with_provider(path, &RealPathProvider)
    }

    /// Loads config from a specific TOML file path using a custom `PathProvider`
    /// for fallback defaults when the file does not exist.
    pub fn load_from_path_with_provider(
        path: &Path,
        provider: &dyn PathProvider,
    ) -> CoreResult<Self> {
        if !path.exists() {
            return Ok(Self::default_for_provider(provider));
        }
        let raw = fs::read_to_string(path).map_err(|e| CoreError::io(path, e))?;
        let mut cfg: AppConfig = toml::from_str(&raw)?;
        cfg.sanitize_scan_roots(provider.home_dir().as_deref());
        Ok(cfg)
    }

    /// Saves config to the OS default path and returns that path.
    pub fn save(&self) -> CoreResult<PathBuf> {
        let path = Self::default_config_path()?;
        self.save_to_path(&path)?;
        Ok(path)
    }

    /// Saves config to a specific TOML file path using write-to-temp + rename
    /// for crash-safe persistence.
    pub fn save_to_path(&self, path: &Path) -> CoreResult<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| CoreError::io(parent, e))?;
        }
        let encoded = toml::to_string_pretty(self)?;
        let tmp_name = format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(CONFIG_FILE_NAME),
            uuid::Uuid::new_v4()
        );
        let tmp_path = path.with_file_name(tmp_name);
        fs::write(&tmp_path, encoded).map_err(|e| CoreError::io(&tmp_path, e))?;
        if let Err(rename_err) = fs::rename(&tmp_path, path) {
            // Fallback on Windows if target exists and atomic rename is rejected.
            let _ = fs::remove_file(path);
            if let Err(retry_err) = fs::rename(&tmp_path, path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(CoreError::io(path, retry_err));
            }
            let _ = rename_err;
        }
        Ok(())
    }

    /// Computes a stable SHA-256 hex digest of this configuration for pinning in `PlanManifest`.
    pub fn config_hash(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        sha256_hex(&bytes)
    }

    /// Adds a path to `whitelist_paths` (canonicalized when possible, deduplicated).
    /// Returns `true` if newly inserted, `false` if already present.
    pub fn add_whitelist_path(&mut self, path: PathBuf) -> bool {
        let normalized = dunce::canonicalize(&path).unwrap_or(path);
        if self.whitelist_paths.iter().any(|p| p == &normalized) {
            return false;
        }
        self.whitelist_paths.push(normalized);
        true
    }

    /// Removes unsafe scan roots (such as `/` or OS system directories or `$HOME` itself)
    /// and deduplicates remaining roots.
    pub fn sanitize_scan_roots(&mut self, home: Option<&Path>) {
        let canonical_home =
            home.map(|h| dunce::canonicalize(h).unwrap_or_else(|_| h.to_path_buf()));
        let mut seen = HashSet::new();
        let mut cleaned = Vec::with_capacity(self.scan_roots.len());
        for root in self.scan_roots.drain(..) {
            if is_forbidden_scan_root(&root) {
                continue;
            }
            let canonical = dunce::canonicalize(&root).unwrap_or_else(|_| root.clone());
            if is_forbidden_scan_root(&canonical) {
                continue;
            }
            if let Some(ref ch) = canonical_home
                && &canonical == ch
            {
                continue;
            }
            if seen.insert(canonical) {
                cleaned.push(root);
            }
        }
        self.scan_roots = cleaned;
    }
}

/// Detects existing user workspace directories under `$HOME` (e.g. `~/Projects`,
/// `~/Developer`, `~/Code`, `~/workspace`). Never returns `/` or `$HOME` itself,
/// and deduplicates aliases on case-insensitive filesystems (macOS/Windows).
pub fn detect_default_scan_roots(provider: &dyn PathProvider) -> Vec<PathBuf> {
    let Some(home) = provider.home_dir() else {
        return Vec::new();
    };

    let mut roots = Vec::new();
    let mut seen_handles: Vec<same_file::Handle> = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();

    for name in DEFAULT_WORKSPACE_CANDIDATES {
        let candidate = home.join(name);
        let Ok(meta) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }

        // Deduplicate on case-insensitive filesystems (`Projects` vs `projects`).
        if let Ok(handle) = same_file::Handle::from_path(&candidate) {
            if seen_handles.iter().any(|existing| existing == &handle) {
                continue;
            }
            seen_handles.push(handle);
        }

        let canonical = dunce::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
        if is_forbidden_scan_root(&canonical) {
            continue;
        }
        if seen_paths.insert(canonical.clone()) {
            roots.push(canonical);
        }
    }

    roots
}

/// Returns `true` if the path is a root volume or OS system directory that must
/// never be scanned as a project workspace root.
pub fn is_forbidden_scan_root(path: &Path) -> bool {
    // Reject `/` on Unix or `C:\` / drive root on Windows (no parent component).
    if path.parent().is_none() {
        return true;
    }

    let s = path.to_string_lossy();
    let trimmed = s.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return true;
    }

    #[cfg(unix)]
    {
        const UNIX_FORBIDDEN: &[&str] = &[
            "/System",
            "/System/Volumes/Data",
            "/Applications",
            "/Library",
            "/usr",
            "/bin",
            "/sbin",
            "/etc",
            "/var",
            "/private/var",
            "/proc",
            "/sys",
            "/dev",
        ];
        if UNIX_FORBIDDEN.contains(&trimmed) {
            return true;
        }
    }

    #[cfg(windows)]
    {
        let lower = trimmed.to_ascii_lowercase();
        const WIN_FORBIDDEN: &[&str] = &[
            "c:\\windows",
            "c:\\program files",
            "c:\\program files (x86)",
            "c:\\programdata",
            "c:\\users",
        ];
        if WIN_FORBIDDEN.contains(&lower.as_str()) {
            return true;
        }
        // Drive root like `C:`
        if lower.len() == 2 && lower.ends_with(':') {
            return true;
        }
    }

    false
}
