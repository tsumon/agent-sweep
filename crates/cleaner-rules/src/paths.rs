use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime};

use cleaner_core::{
    DiscoveryContext, InodeTracker, MeasureOptions, MountGuard, PathProvider, SizeBreakdown,
    is_forbidden_scan_root, measure_path, metadata_mtime_ms, physical_file_size,
};

/// Operating system target for cross-platform path resolution.
/// Separating this from `cfg!(...)` allows unit tests to verify macOS, Windows,
/// and Linux path catalogs deterministically on any host OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetOs {
    MacOs,
    Windows,
    Linux,
}

impl TargetOs {
    /// Returns the host operating system compiled into this binary.
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Self::Linux
        }
    }
}

/// Supported VS Code-family editors sharing standard `<IDE_DATA>` layouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VsCodeFork {
    Code,
    CodeInsiders,
    Cursor,
    Windsurf,
    Antigravity,
    VSCodium,
    Kiro,
    Trae,
}

impl VsCodeFork {
    /// All supported VS Code-family forks in canonical order.
    pub const ALL: &'static [Self] = &[
        Self::Code,
        Self::CodeInsiders,
        Self::Cursor,
        Self::Windsurf,
        Self::Antigravity,
        Self::VSCodium,
        Self::Kiro,
        Self::Trae,
    ];

    /// Directory name under `Application Support` / `%APPDATA%` / `$XDG_CONFIG_HOME`.
    pub const fn dir_name(self) -> &'static str {
        match self {
            Self::Code => "Code",
            Self::CodeInsiders => "Code - Insiders",
            Self::Cursor => "Cursor",
            Self::Windsurf => "Windsurf",
            Self::Antigravity => "Antigravity",
            Self::VSCodium => "VSCodium",
            Self::Kiro => "Kiro",
            Self::Trae => "Trae",
        }
    }

    /// Stable lowercase identifier used in rule IDs and tags.
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Code => "vscode",
            Self::CodeInsiders => "vscode-insiders",
            Self::Cursor => "cursor",
            Self::Windsurf => "windsurf",
            Self::Antigravity => "antigravity",
            Self::VSCodium => "vscodium",
            Self::Kiro => "kiro",
            Self::Trae => "trae",
        }
    }

    /// Human-friendly display name.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Code => "VS Code",
            Self::CodeInsiders => "VS Code Insiders",
            Self::Cursor => "Cursor",
            Self::Windsurf => "Windsurf",
            Self::Antigravity => "Antigravity",
            Self::VSCodium => "VSCodium",
            Self::Kiro => "Kiro",
            Self::Trae => "Trae",
        }
    }

    /// Process names checked by the safety engine when cleaning caches for this IDE.
    pub const fn process_names(self) -> &'static [&'static str] {
        match self {
            Self::Code => &["Code", "code", "Code Helper"],
            Self::CodeInsiders => &["Code - Insiders", "code-insiders"],
            Self::Cursor => &["Cursor", "cursor", "Cursor Helper"],
            Self::Windsurf => &["Windsurf", "windsurf"],
            Self::Antigravity => &["Antigravity", "antigravity", "agy"],
            Self::VSCodium => &["VSCodium", "codium"],
            Self::Kiro => &["Kiro", "kiro", "Kiro Helper"],
            Self::Trae => &["Trae", "trae", "Trae Helper"],
        }
    }

    /// Remote / WSL server directory name under `$HOME` on Linux.
    pub const fn linux_remote_server_dir(self) -> Option<&'static str> {
        match self {
            Self::Code => Some(".vscode-server"),
            Self::CodeInsiders => Some(".vscode-server-insiders"),
            Self::Cursor => Some(".cursor-server"),
            Self::Windsurf => Some(".windsurf-server"),
            Self::Antigravity => Some(".antigravity-server"),
            Self::VSCodium => Some(".vscodium-server"),
            Self::Kiro => Some(".kiro-server"),
            Self::Trae => Some(".trae-server"),
        }
    }
}

/// Expands a leading `~`, `~/`, or `~\` using `paths.home_dir()` without reading real `$HOME`.
pub fn expand_tilde(raw: &str, paths: &dyn PathProvider) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        return paths.home_dir().unwrap_or_else(|| PathBuf::from(trimmed));
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
        && let Some(home) = paths.home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(trimmed)
}

/// Reads an environment variable through `PathProvider`, trimming whitespace and expanding `~`.
pub fn env_path(paths: &dyn PathProvider, key: &str) -> Option<PathBuf> {
    let raw = paths.env_var(key)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(expand_tilde(trimmed, paths))
}

/// Returns the first non-empty environment override path from `keys`.
pub fn env_path_first(paths: &dyn PathProvider, keys: &[&str]) -> Option<PathBuf> {
    keys.iter().find_map(|key| env_path(paths, key))
}

/// Resolves tool-specific environment overrides first, falling back to deduplicated OS defaults.
pub fn resolve_env_or_defaults(
    paths: &dyn PathProvider,
    env_keys: &[&str],
    defaults: Vec<PathBuf>,
) -> Vec<PathBuf> {
    if let Some(override_path) = env_path_first(paths, env_keys) {
        return vec![override_path];
    }
    dedup_paths(defaults)
}

/// Returns `$XDG_CONFIG_HOME` if absolute, otherwise `<home>/.config`.
pub fn xdg_config_home(paths: &dyn PathProvider) -> Option<PathBuf> {
    paths
        .xdg_dir("XDG_CONFIG_HOME", ".config")
        .or_else(|| paths.config_dir())
}

/// Returns `$XDG_DATA_HOME` if absolute, otherwise `<home>/.local/share`.
pub fn xdg_data_home(paths: &dyn PathProvider) -> Option<PathBuf> {
    paths
        .xdg_dir("XDG_DATA_HOME", ".local/share")
        .or_else(|| paths.data_dir())
}

/// Returns `$XDG_CACHE_HOME` if absolute, otherwise `<home>/.cache`.
pub fn xdg_cache_home(paths: &dyn PathProvider) -> Option<PathBuf> {
    paths
        .xdg_dir("XDG_CACHE_HOME", ".cache")
        .or_else(|| paths.cache_dir())
}

/// Returns `$XDG_STATE_HOME` if absolute, otherwise `<home>/.local/state`.
pub fn xdg_state_home(paths: &dyn PathProvider) -> Option<PathBuf> {
    paths
        .xdg_dir("XDG_STATE_HOME", ".local/state")
        .or_else(|| paths.state_dir())
}

/// Resolves Windows `%APPDATA%` through `PathProvider` env first, then `config_dir`.
pub fn windows_appdata_dir(paths: &dyn PathProvider) -> Option<PathBuf> {
    env_path(paths, "APPDATA").or_else(|| paths.config_dir())
}

/// Resolves Windows `%LOCALAPPDATA%` through `PathProvider` env first, then `data_local_dir`.
pub fn windows_local_appdata_dir(paths: &dyn PathProvider) -> Option<PathBuf> {
    env_path(paths, "LOCALAPPDATA")
        .or_else(|| paths.data_local_dir())
        .or_else(|| paths.cache_dir())
}

/// Resolves the primary OS cache base directory for `os`.
pub fn os_cache_bases(paths: &dyn PathProvider, os: TargetOs) -> Vec<PathBuf> {
    let mut out = Vec::new();
    match os {
        TargetOs::MacOs => {
            if let Some(home) = paths.home_dir() {
                out.push(home.join("Library").join("Caches"));
            }
            if let Some(cache) = paths.cache_dir() {
                out.push(cache);
            }
        }
        TargetOs::Windows => {
            if let Some(local) = windows_local_appdata_dir(paths) {
                out.push(local);
            }
            if let Some(cache) = paths.cache_dir() {
                out.push(cache);
            }
        }
        TargetOs::Linux => {
            if let Some(cache) = xdg_cache_home(paths) {
                out.push(cache);
            }
        }
    }
    dedup_paths(out)
}

/// Resolves OS application support / roaming config base directories for `os`.
pub fn os_app_support_bases(paths: &dyn PathProvider, os: TargetOs) -> Vec<PathBuf> {
    let mut out = Vec::new();
    match os {
        TargetOs::MacOs => {
            if let Some(home) = paths.home_dir() {
                out.push(home.join("Library").join("Application Support"));
            }
            if let Some(cfg) = paths.config_dir() {
                out.push(cfg);
            }
        }
        TargetOs::Windows => {
            if let Some(roaming) = windows_appdata_dir(paths) {
                out.push(roaming);
            }
        }
        TargetOs::Linux => {
            if let Some(cfg) = xdg_config_home(paths) {
                out.push(cfg);
            }
        }
    }
    dedup_paths(out)
}

/// Resolves all candidate `<IDE_DATA>` directories for a VS Code-family fork on the current OS.
pub fn vscode_family_data_dirs(paths: &dyn PathProvider, fork: VsCodeFork) -> Vec<PathBuf> {
    vscode_family_data_dirs_for_os(paths, TargetOs::current(), fork)
}

/// Resolves all candidate `<IDE_DATA>` directories for a VS Code-family fork on a target OS:
/// - macOS: `~/Library/Application Support/<IDE>` (+ `config_dir/<IDE>` if synthetic provider differs)
/// - Windows: `%APPDATA%\<IDE>`
/// - Linux: `$XDG_CONFIG_HOME/<IDE>` + `~/.vscode-server/data` / `~/.cursor-server/data` etc.
pub fn vscode_family_data_dirs_for_os(
    paths: &dyn PathProvider,
    os: TargetOs,
    fork: VsCodeFork,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let dir_name = fork.dir_name();

    match os {
        TargetOs::MacOs => {
            if let Some(home) = paths.home_dir() {
                out.push(
                    home.join("Library")
                        .join("Application Support")
                        .join(dir_name),
                );
            }
            if let Some(cfg) = paths.config_dir() {
                out.push(cfg.join(dir_name));
            }
        }
        TargetOs::Windows => {
            if let Some(roaming) = windows_appdata_dir(paths) {
                out.push(roaming.join(dir_name));
            }
        }
        TargetOs::Linux => {
            if let Some(cfg) = xdg_config_home(paths) {
                out.push(cfg.join(dir_name));
            }
            if let Some(home) = paths.home_dir()
                && let Some(remote_dir) = fork.linux_remote_server_dir()
            {
                out.push(home.join(remote_dir).join("data"));
            }
        }
    }

    dedup_paths(out)
}

/// Deduplicates paths while preserving first-seen order.
/// Uses `dunce::canonicalize` when a path exists so symlink/case aliases collapse cleanly.
pub fn dedup_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen: HashSet<PathBuf> = HashSet::with_capacity(paths.len());
    let mut result = Vec::with_capacity(paths.len());
    for p in paths {
        let key = dunce::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if seen.insert(key) {
            result.push(p);
        }
    }
    result
}

/// Returns `true` if `path` exists according to `symlink_metadata` (never follows symlinks).
pub fn exists_no_follow(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Returns `true` if `path` is a real directory (not a symlink or reparse point).
pub fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
}

/// Returns `true` if `path` is a real regular file (not a symlink).
pub fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

/// Returns sanitized, existing, deduplicated project scan roots from `DiscoveryContext`.
/// Never allows `/`, OS system directories, or `$HOME` itself as a workspace scan root.
pub fn effective_scan_roots(ctx: &DiscoveryContext<'_>) -> Vec<PathBuf> {
    let canonical_home = ctx
        .paths
        .home_dir()
        .map(|h| dunce::canonicalize(&h).unwrap_or(h));

    let mut seen = HashSet::new();
    let mut roots = Vec::new();

    for raw in ctx.options.effective_roots(ctx.config) {
        if is_forbidden_scan_root(&raw) || !is_real_dir(&raw) {
            continue;
        }
        let canonical = dunce::canonicalize(&raw).unwrap_or_else(|_| raw.clone());
        if is_forbidden_scan_root(&canonical) {
            continue;
        }
        if let Some(ref home) = canonical_home
            && &canonical == home
        {
            continue;
        }
        if ctx.mount_guard.is_forbidden_mount(&canonical) {
            continue;
        }
        if seen.insert(canonical) {
            roots.push(raw);
        }
    }

    roots
}

/// Computes the newest modification time (Unix epoch ms) of a path and its non-symlink
/// descendants up to depth 3 (so nested `.system_generated/{steps,logs}/*` mtimes accurately
/// protect active agent sessions), without opening any files.
pub fn shallow_max_mtime_ms(path: &Path) -> Option<i64> {
    let meta = fs::symlink_metadata(path).ok()?;
    let mut max_ms = metadata_mtime_ms(&meta);

    if meta.file_type().is_dir() {
        shallow_max_mtime_walk(path, 1, 3, &mut max_ms);
    }

    Some(max_ms)
}

fn shallow_max_mtime_walk(dir: &Path, depth: usize, max_depth: usize, max_ms: &mut i64) {
    let cap = match depth {
        1 => 256,
        2 => 128,
        _ => 64,
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(cap) {
        let child_path = entry.path();
        let Ok(child_meta) = fs::symlink_metadata(&child_path) else {
            continue;
        };
        *max_ms = (*max_ms).max(metadata_mtime_ms(&child_meta));
        if depth < max_depth && child_meta.file_type().is_dir() {
            shallow_max_mtime_walk(&child_path, depth + 1, max_depth, max_ms);
        }
    }
}

/// Returns `true` if `path` has not been modified within the last `active_days` days.
pub fn is_older_than_days(path: &Path, active_days: u32) -> bool {
    let Some(mtime_ms) = shallow_max_mtime_ms(path) else {
        return false;
    };
    let now_ms = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let threshold_ms = i64::try_from(
        Duration::from_secs(u64::from(active_days).saturating_mul(86_400)).as_millis(),
    )
    .unwrap_or(i64::MAX);
    now_ms.saturating_sub(mtime_ms) > threshold_ms
}

/// Measures a single advisory/offline file (such as `state.vscdb` or `Docker.raw`) reporting
/// honest physical & logical bytes while keeping `reclaimable_now_bytes = 0` so read-only
/// advisory items never inflate the automated reclaimable total.
pub fn measure_advisory_file(path: &Path) -> Option<(SizeBreakdown, i64)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let physical = physical_file_size(path, &meta);
    let logical = meta.len();
    let mtime = metadata_mtime_ms(&meta);
    Some((
        SizeBreakdown {
            physical_bytes: physical,
            logical_bytes: logical,
            reclaimable_now_bytes: 0,
            shared_hardlink_bytes: 0,
            cow_estimated: false,
            file_count: 1,
        },
        mtime,
    ))
}

/// Measures a read-only advisory directory (such as a Rustup toolchain or Colima profile dir),
/// reporting honest physical & logical bytes while keeping `reclaimable_now_bytes = 0`.
pub fn measure_advisory_dir(
    path: &Path,
    mount_guard: &MountGuard,
    cancel: &AtomicBool,
) -> (SizeBreakdown, i64) {
    let tracker = InodeTracker::new();
    let opts = MeasureOptions {
        mount_guard: Some(mount_guard),
        cancel: Some(cancel),
        ..MeasureOptions::default()
    };
    match measure_path(path, &tracker, &opts) {
        Ok(mut m) => {
            m.size.reclaimable_now_bytes = 0;
            (m.size, m.last_modified_ms)
        }
        Err(_) => (SizeBreakdown::default(), 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cleaner_core::StaticPathProvider;
    use tempfile::TempDir;

    #[test]
    fn env_override_takes_precedence_and_expands_tilde() {
        let tmp = TempDir::new().unwrap();
        let provider =
            StaticPathProvider::from_root(tmp.path()).with_env("CLAUDE_CONFIG_DIR", "~/custom-cl");

        let resolved = resolve_env_or_defaults(
            &provider,
            &["CLAUDE_CONFIG_DIR"],
            vec![provider.home.join(".claude")],
        );
        assert_eq!(resolved, vec![provider.home.join("custom-cl")]);
    }

    #[test]
    fn vscode_family_resolves_across_all_three_operating_systems() {
        let tmp = TempDir::new().unwrap();
        let provider = StaticPathProvider::from_root(tmp.path())
            .with_env("APPDATA", tmp.path().join("Roaming").to_string_lossy())
            .with_env(
                "XDG_CONFIG_HOME",
                tmp.path().join("xdg-cfg").to_string_lossy(),
            );

        let mac_cursor =
            vscode_family_data_dirs_for_os(&provider, TargetOs::MacOs, VsCodeFork::Cursor);
        assert!(
            mac_cursor.contains(
                &provider
                    .home
                    .join("Library")
                    .join("Application Support")
                    .join("Cursor")
            )
        );

        let win_code =
            vscode_family_data_dirs_for_os(&provider, TargetOs::Windows, VsCodeFork::Code);
        assert_eq!(win_code, vec![tmp.path().join("Roaming").join("Code")]);

        let linux_cursor =
            vscode_family_data_dirs_for_os(&provider, TargetOs::Linux, VsCodeFork::Cursor);
        assert!(linux_cursor.contains(&tmp.path().join("xdg-cfg").join("Cursor")));
        assert!(linux_cursor.contains(&provider.home.join(".cursor-server").join("data")));

        let linux_code =
            vscode_family_data_dirs_for_os(&provider, TargetOs::Linux, VsCodeFork::Code);
        assert!(linux_code.contains(&provider.home.join(".vscode-server").join("data")));

        // Kiro & Trae resolve across macOS, Windows, and Linux
        for (fork, dir_name, remote_dir) in [
            (VsCodeFork::Kiro, "Kiro", ".kiro-server"),
            (VsCodeFork::Trae, "Trae", ".trae-server"),
        ] {
            let mac = vscode_family_data_dirs_for_os(&provider, TargetOs::MacOs, fork);
            assert!(
                mac.contains(
                    &provider
                        .home
                        .join("Library")
                        .join("Application Support")
                        .join(dir_name)
                )
            );
            let win = vscode_family_data_dirs_for_os(&provider, TargetOs::Windows, fork);
            assert_eq!(win, vec![tmp.path().join("Roaming").join(dir_name)]);
            let lin = vscode_family_data_dirs_for_os(&provider, TargetOs::Linux, fork);
            assert!(lin.contains(&tmp.path().join("xdg-cfg").join(dir_name)));
            assert!(lin.contains(&provider.home.join(remote_dir).join("data")));
        }
    }

    #[test]
    #[allow(deprecated)]
    fn shallow_max_mtime_ms_checks_depth_three_nested_steps() {
        use filetime::{FileTime, set_file_mtime};

        let tmp = TempDir::new().unwrap();
        let session = tmp.path().join("session-1");
        let sys_gen = session.join(".system_generated");
        let steps = sys_gen.join("steps");
        let depth3_file = steps.join("step-1.json");
        fs::create_dir_all(&steps).unwrap();
        fs::write(&depth3_file, b"{}").unwrap();

        let fifteen_days_ago =
            FileTime::from_system_time(SystemTime::now() - Duration::from_secs(15 * 86_400));
        // Age root, depth-1, and depth-2 dirs while keeping depth-3 file fresh!
        set_file_mtime(&steps, fifteen_days_ago).unwrap();
        set_file_mtime(&sys_gen, fifteen_days_ago).unwrap();
        set_file_mtime(&session, fifteen_days_ago).unwrap();

        // Depth-3 fresh file must keep the session protected as NOT older than 7 days.
        assert!(!is_older_than_days(&session, 7));

        // Once the depth-3 file is also aged, the session becomes older than 7 days.
        set_file_mtime(&depth3_file, fifteen_days_ago).unwrap();
        set_file_mtime(&steps, fifteen_days_ago).unwrap();
        set_file_mtime(&sys_gen, fifteen_days_ago).unwrap();
        set_file_mtime(&session, fifteen_days_ago).unwrap();
        assert!(is_older_than_days(&session, 7));
    }
}
