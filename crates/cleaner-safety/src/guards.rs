//! Stages 1 & 2 path canonicalization, symlink/TOCTOU defense, OS root blacklists,
//! macOS SIP/FDA probes, and Windows Recycle Bin capacity pre-flight checks.

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use cleaner_core::{
    SafetyReason, file_identity, has_macos_immutable_or_sip_flags as core_has_sip_or_immutable,
    is_cloud_placeholder, is_symlink_or_reparse_point, metadata_mtime_ms,
};

/// Result of resolving a cleanup target without ever following a top-level symlink or junction.
#[derive(Debug, Clone)]
pub struct ResolvedTarget {
    pub raw_path: PathBuf,
    pub canonical_path: PathBuf,
    pub is_symlink_or_reparse: bool,
    pub exists: bool,
    pub is_dir: bool,
    pub file_id: Option<(u64, u64)>,
    pub mtime_ms: i64,
}

/// Re-exported macOS SIP / immutable `st_flags` guard (`SF_RESTRICTED`, `SF_IMMUTABLE`,
/// `UF_IMMUTABLE`, `SF_NOUNLINK`). Returns `false` on non-macOS targets.
pub fn has_macos_immutable_or_sip_flags(meta: &fs::Metadata) -> bool {
    core_has_sip_or_immutable(meta)
}

/// Returns `true` if `path` contains an explicit `..` (`Component::ParentDir`) traversal segment.
pub fn has_parent_dir_traversal(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

/// Canonicalizes the parent of `path` using `dunce::canonicalize` and re-joins the final
/// filename component WITHOUT following a symlink or NTFS junction at the target itself.
pub fn canonicalize_without_following(path: &Path) -> Result<PathBuf, SafetyReason> {
    if path.as_os_str().is_empty() {
        return Err(SafetyReason::new(
            "invalid_path",
            "Target path must not be empty",
        ));
    }

    if has_parent_dir_traversal(path) {
        return Err(SafetyReason::new(
            "path_traversal",
            "Target path contains '..' parent traversal segments",
        )
        .with_detail(path.display().to_string()));
    }

    // Root path (e.g. `/` or `C:\`) has no parent.
    let Some(parent) = path.parent() else {
        return Ok(dunce::simplified(path).to_path_buf());
    };
    let Some(file_name) = path.file_name() else {
        return Ok(dunce::simplified(path).to_path_buf());
    };

    if parent.as_os_str().is_empty() {
        return Err(
            SafetyReason::new("relative_path", "Target path must be absolute")
                .with_detail(path.display().to_string()),
        );
    }

    let canonical_parent = dunce::canonicalize(parent).map_err(|err| {
        SafetyReason::new(
            "parent_canonicalize_failed",
            format!("Unable to resolve parent directory: {err}"),
        )
        .with_detail(parent.display().to_string())
    })?;

    Ok(canonical_parent.join(file_name))
}

/// Best-effort canonicalization helper used for root / whitelist comparisons without failing
/// when the path does not yet exist on disk.
pub fn best_effort_canonicalize(path: &Path) -> PathBuf {
    if let Ok(canon) = dunce::canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        && let Ok(canon_parent) = dunce::canonicalize(parent)
    {
        return canon_parent.join(name);
    }
    dunce::simplified(path).to_path_buf()
}

/// Stage 1 resolution: inspects `path` with `symlink_metadata` (never following symlinks
/// or hydrating cloud placeholders) and resolves its parent canonically via `dunce`.
pub fn resolve_target_safely(path: &Path) -> Result<ResolvedTarget, SafetyReason> {
    let canonical_path = canonicalize_without_following(path)?;

    match fs::symlink_metadata(&canonical_path) {
        Ok(meta) => {
            let is_symlink_or_reparse = is_symlink_or_reparse_point(&meta);
            let is_dir = !is_symlink_or_reparse && meta.is_dir();
            let file_id = file_identity(&canonical_path);
            let mtime_ms = metadata_mtime_ms(&meta);

            Ok(ResolvedTarget {
                raw_path: path.to_path_buf(),
                canonical_path,
                is_symlink_or_reparse,
                exists: true,
                is_dir,
                file_id,
                mtime_ms,
            })
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(ResolvedTarget {
            raw_path: path.to_path_buf(),
            canonical_path,
            is_symlink_or_reparse: false,
            exists: false,
            is_dir: false,
            file_id: None,
            mtime_ms: 0,
        }),
        Err(err) => Err(SafetyReason::new(
            "metadata_error",
            format!("Cannot inspect target metadata (fail-closed): {err}"),
        )
        .with_detail(canonical_path.display().to_string())),
    }
}

/// Verifies strict containment of `canonical_path` within `declared_root`.
///
/// When `allow_equal` is `false` (used for workspace `scan_root`), the target must be a strict
/// descendant of `declared_root` so a scan root itself can never be deleted.
pub fn verify_root_containment(
    canonical_path: &Path,
    declared_root: &Path,
    allow_equal: bool,
) -> Result<(), SafetyReason> {
    let canonical_root = dunce::canonicalize(declared_root).map_err(|err| {
        SafetyReason::new(
            "root_canonicalize_failed",
            format!("Unable to resolve declared root (fail-closed): {err}"),
        )
        .with_detail(declared_root.display().to_string())
    })?;

    if !canonical_path.starts_with(&canonical_root) {
        return Err(SafetyReason::new(
            "symlink_escape",
            "Target resolves outside its declared root directory",
        )
        .with_detail(format!(
            "target='{}', root='{}'",
            canonical_path.display(),
            canonical_root.display()
        )));
    }

    if !allow_equal && canonical_path == canonical_root {
        return Err(SafetyReason::new(
            "root_self_target",
            "Target cannot be the scan root directory itself",
        )
        .with_detail(canonical_root.display().to_string()));
    }

    Ok(())
}

/// Checks OS-level metadata flags (macOS SIP/immutable flags and cloud-evicted placeholders)
/// using `symlink_metadata` without opening or hydrating the target.
pub fn check_os_flags(path: &Path, meta: &fs::Metadata) -> Option<SafetyReason> {
    if has_macos_immutable_or_sip_flags(meta) {
        return Some(
            SafetyReason::new(
                "macos_sip_or_immutable",
                "Target is protected by macOS SIP or immutable file flags",
            )
            .with_detail(path.display().to_string()),
        );
    }

    if is_cloud_placeholder(path, meta) {
        return Some(
            SafetyReason::new(
                "cloud_placeholder",
                "Target is a cloud-evicted placeholder (iCloud/OneDrive); refusing to touch or hydrate",
            )
            .with_detail(path.display().to_string()),
        );
    }

    None
}

/// Execution-time TOCTOU verification comparing live non-following `symlink_metadata`,
/// `(dev, ino)` / Windows file index, and top-level `mtime_ms` against the pinned `PlanItem`.
pub fn verify_toctou(
    canonical_path: &Path,
    expected_file_id: Option<(u64, u64)>,
    expected_mtime_ms: i64,
) -> Result<(), SafetyReason> {
    let meta = match fs::symlink_metadata(canonical_path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(SafetyReason::new(
                "stale_target",
                "StaleTarget: target no longer exists on disk",
            )
            .with_detail(canonical_path.display().to_string()));
        }
        Err(err) => {
            return Err(SafetyReason::new(
                "stale_target",
                format!("StaleTarget: unable to re-stat target before execution: {err}"),
            )
            .with_detail(canonical_path.display().to_string()));
        }
    };

    if is_symlink_or_reparse_point(&meta) {
        return Err(SafetyReason::new(
            "stale_target",
            "StaleTarget: target was replaced by a symlink or NTFS reparse point",
        )
        .with_detail(canonical_path.display().to_string()));
    }

    if let Some(expected_id) = expected_file_id {
        let current_id = file_identity(canonical_path);
        if current_id != Some(expected_id) {
            return Err(SafetyReason::new(
                "stale_target",
                "StaleTarget: file identity (device/inode) changed since plan creation",
            )
            .with_detail(format!(
                "expected={expected_id:?}, actual={current_id:?}, path='{}'",
                canonical_path.display()
            )));
        }
    }

    if expected_mtime_ms != 0 {
        let current_mtime = metadata_mtime_ms(&meta);
        if current_mtime != expected_mtime_ms {
            return Err(SafetyReason::new(
                "stale_target",
                "StaleTarget: target modification timestamp changed since plan creation",
            )
            .with_detail(format!(
                "expected_mtime_ms={expected_mtime_ms}, actual_mtime_ms={current_mtime}, path='{}'",
                canonical_path.display()
            )));
        }
    }

    Ok(())
}

/// Stage 2a un-overridable OS root, system directory, and sensitive `$HOME` blacklist.
///
/// Checks both Unix and Windows system paths cross-platform so tests on any OS can verify
/// every blacklist rule deterministically.
pub fn check_forbidden_path(path: &Path, home_dir: Option<&Path>) -> Option<SafetyReason> {
    let raw_str = path.to_string_lossy();
    let trimmed = raw_str.trim_end_matches(['/', '\\']);

    // Empty or filesystem root (`/`, `\`, `C:\`, `C:`)
    if trimmed.is_empty() || is_windows_drive_root(trimmed) {
        return Some(
            SafetyReason::new(
                "forbidden_system_root",
                "Target is an un-overridable OS filesystem root",
            )
            .with_detail(path.display().to_string()),
        );
    }

    // Check Unix system directories & forbidden subtrees.
    if let Some(reason) = check_unix_forbidden(trimmed, path) {
        return Some(reason);
    }

    // Check Windows system directories (also works on non-Windows for cross-platform unit tests).
    if let Some(reason) = check_windows_forbidden(trimmed, path) {
        return Some(reason);
    }

    // Check `$HOME` itself and sensitive user subdirectories.
    if let Some(home) = home_dir {
        let canonical_target = best_effort_canonicalize(path);
        let canonical_home = best_effort_canonicalize(home);

        if canonical_target == canonical_home {
            return Some(
                SafetyReason::new(
                    "forbidden_home_root",
                    "Target cannot be the user's home directory ($HOME)",
                )
                .with_detail(canonical_target.display().to_string()),
            );
        }

        // Protected `$HOME` subtrees (both exact match and any descendant).
        const SENSITIVE_HOME_SUBTREES: &[&str] = &[
            "Desktop",
            "Documents",
            "Downloads",
            ".ssh",
            ".gnupg",
            ".aws",
            ".kube",
            ".config/gh",
        ];
        for rel in SENSITIVE_HOME_SUBTREES {
            let protected = canonical_home.join(rel);
            if path_is_same_or_descendant(&canonical_target, &protected) {
                return Some(
                    SafetyReason::new(
                        "forbidden_sensitive_home_dir",
                        format!("Target lies inside protected user directory '~/{rel}'"),
                    )
                    .with_detail(canonical_target.display().to_string()),
                );
            }
        }

        // Exact container directories under `$HOME` that must never be deleted as a whole
        // (descendant cache directories are allowed).
        const PROTECTED_HOME_CONTAINERS: &[&str] = &[
            ".config",
            ".local",
            ".local/share",
            ".cache",
            "Library",
            "Library/Application Support",
            "Library/Caches",
        ];
        for rel in PROTECTED_HOME_CONTAINERS {
            let protected = canonical_home.join(rel);
            if canonical_target == protected {
                return Some(
                    SafetyReason::new(
                        "forbidden_home_container",
                        format!("Refusing to delete top-level user container '~/{rel}'"),
                    )
                    .with_detail(canonical_target.display().to_string()),
                );
            }
        }
    }

    None
}

fn check_unix_forbidden(trimmed: &str, original: &Path) -> Option<SafetyReason> {
    if !trimmed.starts_with('/') {
        return None;
    }

    // Exact-only protected containers (descendants like `/Users/alice/Projects/...` or
    // `/private/var/folders/...` for TempDir are permitted).
    const UNIX_EXACT_ONLY: &[&str] = &[
        "/var",
        "/private",
        "/private/var",
        "/Library",
        "/Users",
        "/home",
        "/root",
        "/Volumes",
        "/System/Volumes",
        "/System/Volumes/Data",
    ];
    if UNIX_EXACT_ONLY.contains(&trimmed) {
        return Some(
            SafetyReason::new(
                "forbidden_system_root",
                "Target is a protected OS top-level directory",
            )
            .with_detail(original.display().to_string()),
        );
    }

    // Un-overridable system subtrees (exact match AND any descendant).
    const UNIX_FORBIDDEN_SUBTREES: &[&str] = &[
        "/System",
        "/Applications",
        "/usr",
        "/bin",
        "/sbin",
        "/etc",
        "/private/etc",
        "/Library/Apple",
        "/var/db",
        "/private/var/db",
        "/var/root",
        "/private/var/root",
        "/var/lib",
        "/var/run",
        "/private/var/run",
        "/proc",
        "/sys",
        "/dev",
    ];

    for prefix in UNIX_FORBIDDEN_SUBTREES {
        if trimmed == *prefix
            || trimmed
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return Some(
                SafetyReason::new(
                    "forbidden_system_root",
                    format!("Target is inside protected OS system path '{prefix}'"),
                )
                .with_detail(original.display().to_string()),
            );
        }
    }

    None
}

fn is_windows_drive_root(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn check_windows_forbidden(trimmed: &str, original: &Path) -> Option<SafetyReason> {
    // Strip optional Windows verbatim prefix (`\\?\`) and normalize `/` -> `\`.
    let normalized = trimmed
        .strip_prefix(r"\\?\")
        .unwrap_or(trimmed)
        .replace('/', "\\")
        .to_ascii_lowercase();

    if is_windows_drive_root(&normalized) {
        return Some(
            SafetyReason::new(
                "forbidden_system_root",
                "Target is an un-overridable Windows drive root",
            )
            .with_detail(original.display().to_string()),
        );
    }

    let bytes = normalized.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }

    let after_drive = &normalized[2..]; // starts with `\`

    // Exact-only protected Windows top-level directories (`C:\Users` itself, not user subpaths).
    if after_drive == r"\users" {
        return Some(
            SafetyReason::new(
                "forbidden_system_root",
                "Target is the protected Windows Users root directory",
            )
            .with_detail(original.display().to_string()),
        );
    }

    const WIN_FORBIDDEN_SUBTREES: &[&str] = &[
        r"\windows",
        r"\program files",
        r"\program files (x86)",
        r"\programdata",
    ];

    for prefix in WIN_FORBIDDEN_SUBTREES {
        if after_drive == *prefix
            || after_drive
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('\\'))
        {
            return Some(
                SafetyReason::new(
                    "forbidden_system_root",
                    format!("Target is inside protected Windows system directory '{prefix}'"),
                )
                .with_detail(original.display().to_string()),
            );
        }
    }

    None
}

fn path_is_same_or_descendant(candidate: &Path, protected: &Path) -> bool {
    #[cfg(any(target_os = "macos", windows))]
    {
        if candidate == protected || candidate.starts_with(protected) {
            return true;
        }
        // Case-insensitive comparison on macOS/Windows where `~/Desktop` == `~/desktop`.
        let c = candidate.to_string_lossy().to_ascii_lowercase();
        let p = protected.to_string_lossy().to_ascii_lowercase();
        let p_trimmed = p.trim_end_matches(['/', '\\']);
        let c_trimmed = c.trim_end_matches(['/', '\\']);
        c_trimmed == p_trimmed
            || c_trimmed
                .strip_prefix(p_trimmed)
                .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('\\'))
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        candidate == protected || candidate.starts_with(protected)
    }
}

/// Non-prompting macOS Full Disk Access (FDA) probe.
///
/// Checks readability of `/Library/Preferences/com.apple.TimeMachine.plist` (falling back to
/// `/Library/Application Support/com.apple.TCC/TCC.db` if absent) for `EPERM`/`EACCES`.
/// Never probes `~/Desktop`, `~/Documents`, or `~/Downloads` so macOS never shows an
/// unsolicited consent popup at startup.
///
/// Returns `Some(true)` if granted, `Some(false)` if not granted on macOS, or `None` on
/// non-macOS platforms.
pub fn probe_macos_fda() -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        Some(probe_macos_fda_impl())
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

#[cfg(target_os = "macos")]
fn probe_macos_fda_impl() -> bool {
    const PROBE_PATHS: &[&str] = &[
        "/Library/Preferences/com.apple.TimeMachine.plist",
        "/Library/Application Support/com.apple.TCC/TCC.db",
    ];

    for probe in PROBE_PATHS {
        match fs::File::open(probe) {
            Ok(_) => return true,
            Err(err) => {
                if err.kind() == ErrorKind::PermissionDenied
                    || matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES))
                {
                    return false;
                }
                if err.kind() == ErrorKind::NotFound {
                    continue;
                }
            }
        }
    }
    false
}

/// Pre-flight verdict for Windows Recycle Bin safety before calling `trash::delete`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecycleBinPreflight {
    /// Safe to move target to Recycle Bin without risking silent permanent deletion.
    Ok,
    /// `NukeOnDelete == 1` is configured on this volume's Recycle Bin.
    DisabledNukeOnDelete { volume: String },
    /// Target exceeds the volume's configured Recycle Bin `MaxCapacity`.
    ExceedsCapacity {
        volume: String,
        target_bytes: u64,
        max_capacity_bytes: u64,
        used_bytes: u64,
    },
    /// Volume does not support a Recycle Bin (e.g. UNC network share or removable drive).
    UnsupportedVolume { volume: String, reason: String },
}

impl RecycleBinPreflight {
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok)
    }

    pub fn to_safety_reason(&self) -> Option<SafetyReason> {
        match self {
            Self::Ok => None,
            Self::DisabledNukeOnDelete { volume } => Some(
                SafetyReason::new(
                    "recycle_bin_disabled",
                    format!(
                        "Windows Recycle Bin is disabled (NukeOnDelete=1) on volume {volume}; refusing auto-trash to prevent silent permanent deletion"
                    ),
                )
                .with_detail(volume.clone()),
            ),
            Self::ExceedsCapacity {
                volume,
                target_bytes,
                max_capacity_bytes,
                used_bytes,
            } => Some(
                SafetyReason::new(
                    "recycle_bin_capacity_exceeded",
                    format!(
                        "Target ({target_bytes} bytes) exceeds Windows Recycle Bin MaxCapacity ({max_capacity_bytes} bytes, used {used_bytes} bytes) on {volume}; refusing auto-trash to prevent silent permanent deletion"
                    ),
                )
                .with_detail(volume.clone()),
            ),
            Self::UnsupportedVolume { volume, reason } => Some(
                SafetyReason::new(
                    "recycle_bin_unsupported",
                    format!(
                        "Volume {volume} does not support the Windows Recycle Bin ({reason}); refusing auto-trash"
                    ),
                )
                .with_detail(volume.clone()),
            ),
        }
    }
}

/// Pure cross-platform evaluator for Windows Recycle Bin limits so capacity and
/// `NukeOnDelete` guard logic is deterministically unit-testable on every OS.
pub fn evaluate_recycle_bin_limits(
    volume: &str,
    nuke_on_delete: bool,
    max_capacity_bytes: Option<u64>,
    used_bytes: u64,
    target_bytes: u64,
) -> RecycleBinPreflight {
    if nuke_on_delete {
        return RecycleBinPreflight::DisabledNukeOnDelete {
            volume: volume.to_string(),
        };
    }

    if let Some(max_cap) = max_capacity_bytes
        && (max_cap == 0 || target_bytes > max_cap)
    {
        return RecycleBinPreflight::ExceedsCapacity {
            volume: volume.to_string(),
            target_bytes,
            max_capacity_bytes: max_cap,
            used_bytes,
        };
    }

    RecycleBinPreflight::Ok
}

/// Pre-flights Windows Recycle Bin configuration (`NukeOnDelete`, `MaxCapacity`, drive type,
/// and `SHQueryRecycleBinW`) before attempting Trash deletion so oversized or disabled-bin
/// items NEVER silently permanently delete.
///
/// Stubbed cleanly to `RecycleBinPreflight::Ok` on non-Windows platforms.
pub fn preflight_windows_recycle_bin(path: &Path, target_bytes: u64) -> RecycleBinPreflight {
    #[cfg(windows)]
    {
        preflight_windows_recycle_bin_impl(path, target_bytes)
    }
    #[cfg(not(windows))]
    {
        let _ = (path, target_bytes);
        RecycleBinPreflight::Ok
    }
}

#[cfg(windows)]
fn preflight_windows_recycle_bin_impl(path: &Path, target_bytes: u64) -> RecycleBinPreflight {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetVolumeNameForVolumeMountPointW, GetVolumePathNameW,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, RegCloseKey, RegOpenKeyExW,
    };
    use windows_sys::Win32::UI::Shell::{SHQUERYRBINFO, SHQueryRecycleBinW};

    const DRIVE_FIXED: u32 = 3;

    let simplified = dunce::simplified(path);
    let raw_display = simplified.to_string_lossy();
    if raw_display.starts_with(r"\\") {
        return RecycleBinPreflight::UnsupportedVolume {
            volume: raw_display.into_owned(),
            reason: "UNC network paths do not have a Windows Recycle Bin".to_string(),
        };
    }

    let wide_path: Vec<u16> = simplified
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut vol_mount = vec![0u16; 260];
    // SAFETY: valid NUL-terminated path and writable output buffer.
    let ok = unsafe {
        GetVolumePathNameW(
            wide_path.as_ptr(),
            vol_mount.as_mut_ptr(),
            vol_mount.len() as u32,
        )
    };
    if ok == 0 {
        return RecycleBinPreflight::UnsupportedVolume {
            volume: raw_display.into_owned(),
            reason: "unable to resolve Windows volume mount point".to_string(),
        };
    }

    let drive_type = unsafe { GetDriveTypeW(vol_mount.as_ptr()) };
    let mount_str = wide_z_to_string(&vol_mount);
    if drive_type != DRIVE_FIXED {
        return RecycleBinPreflight::UnsupportedVolume {
            volume: mount_str,
            reason: format!("drive type {drive_type} is not a local fixed disk"),
        };
    }

    let mut vol_guid = vec![0u16; 128];
    let guid_ok = unsafe {
        GetVolumeNameForVolumeMountPointW(
            vol_mount.as_ptr(),
            vol_guid.as_mut_ptr(),
            vol_guid.len() as u32,
        )
    };

    let mut used_bytes: u64 = 0;
    let mut rb_info: SHQUERYRBINFO = unsafe { std::mem::zeroed() };
    rb_info.cbSize = std::mem::size_of::<SHQUERYRBINFO>() as u32;
    if unsafe { SHQueryRecycleBinW(vol_mount.as_ptr(), &mut rb_info) } == 0 {
        used_bytes = u64::try_from(rb_info.i64Size).unwrap_or(0);
    }

    if guid_ok == 0 {
        return RecycleBinPreflight::Ok;
    }

    let guid_full = wide_z_to_string(&vol_guid);
    // Extract `{GUID}` from `\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\`
    let Some(start) = guid_full.find('{') else {
        return RecycleBinPreflight::Ok;
    };
    let Some(end) = guid_full[start..].find('}') else {
        return RecycleBinPreflight::Ok;
    };
    let guid_braced = &guid_full[start..=start + end];

    let subkey = format!(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{guid_braced}"
    );
    let wide_subkey: Vec<u16> = OsStr::new(&subkey).encode_wide().chain(Some(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    let open_res = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide_subkey.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if open_res != ERROR_SUCCESS {
        return RecycleBinPreflight::Ok;
    }

    let nuke = read_reg_dword(hkey, "NukeOnDelete").unwrap_or(0) != 0;
    let max_cap_mb = read_reg_dword(hkey, "MaxCapacity");
    unsafe {
        RegCloseKey(hkey);
    }

    let max_cap_bytes = max_cap_mb.map(|mb| u64::from(mb).saturating_mul(1024 * 1024));
    evaluate_recycle_bin_limits(&mount_str, nuke, max_cap_bytes, used_bytes, target_bytes)
}

#[cfg(windows)]
fn read_reg_dword(hkey: windows_sys::Win32::System::Registry::HKEY, name: &str) -> Option<u32> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{REG_DWORD, RegQueryValueExW};

    let wide_name: Vec<u16> = OsStr::new(name).encode_wide().chain(Some(0)).collect();
    let mut value_type: u32 = 0;
    let mut data: u32 = 0;
    let mut data_len: u32 = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            std::ptr::null_mut(),
            &mut value_type,
            (&mut data as *mut u32).cast::<u8>(),
            &mut data_len,
        )
    };
    if status == ERROR_SUCCESS && value_type == REG_DWORD {
        Some(data)
    } else {
        None
    }
}

#[cfg(windows)]
fn wide_z_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}
