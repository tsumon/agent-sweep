use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use dashmap::DashMap;
use walkdir::WalkDir;

use crate::error::{CoreError, CoreResult};
use crate::model::SizeBreakdown;

/// macOS `st_flags` bit marking an iCloud / FileProvider evicted dataless placeholder.
pub const MACOS_SF_DATALESS: u32 = 0x4000_0000;
/// macOS SIP-restricted file flag (`SF_RESTRICTED`).
pub const MACOS_SF_RESTRICTED: u32 = 0x0008_0000;
/// macOS system immutable flag (`SF_IMMUTABLE`).
pub const MACOS_SF_IMMUTABLE: u32 = 0x0002_0000;
/// macOS user immutable flag (`UF_IMMUTABLE`).
pub const MACOS_UF_IMMUTABLE: u32 = 0x0000_0002;
/// macOS system non-unlinkable flag (`SF_NOUNLINK`).
pub const MACOS_SF_NOUNLINK: u32 = 0x0010_0000;

/// Windows file attribute marking an NTFS reparse point (junction, symlink, cloud filter).
pub const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
/// Windows file attribute marking an offline / cloud-evicted file.
pub const WIN_FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
/// Windows file attribute marking a placeholder hydrated on open.
pub const WIN_FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
/// Windows file attribute marking a placeholder hydrated on data access.
pub const WIN_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

/// Filesystem types that must never be traversed or cleaned on Linux.
const FORBIDDEN_LINUX_FS_TYPES: &[&str] = &[
    // Pseudo / virtual kernel filesystems
    "proc",
    "sysfs",
    "devtmpfs",
    "devpts",
    "cgroup",
    "cgroup2",
    "securityfs",
    "debugfs",
    "tracefs",
    "pstore",
    "bpf",
    "configfs",
    "efivarfs",
    "hugetlbfs",
    "mqueue",
    "autofs",
    "rpc_pipefs",
    "fusectl",
    "binfmt_misc",
    // Network / remote FUSE / container overlays
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "smbfs",
    "fuse.sshfs",
    "fuse.rclone",
    "fuse.gvfsd-fuse",
    "fuse.encfs",
    "overlay",
];

/// Parsed entry from Linux `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub mount_id: u64,
    pub parent_id: u64,
    pub major_minor: String,
    pub root: String,
    pub mount_point: PathBuf,
    pub fs_type: String,
    pub mount_source: String,
}

/// Parses Linux `/proc/self/mountinfo` text into structured `MountEntry` rows.
/// Pure and deterministic so it can be unit-tested on any OS.
pub fn parse_mountinfo(content: &str) -> Vec<MountEntry> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split(' ').filter(|t| !t.is_empty()).collect();
        // Minimum mountinfo line has: id parent major:minor root mount_point opts - fstype source super_opts
        let Some(sep_idx) = tokens.iter().position(|t| *t == "-") else {
            continue;
        };
        if sep_idx < 6 || sep_idx + 2 >= tokens.len() {
            continue;
        }
        let Ok(mount_id) = tokens[0].parse::<u64>() else {
            continue;
        };
        let Ok(parent_id) = tokens[1].parse::<u64>() else {
            continue;
        };
        let major_minor = tokens[2].to_string();
        let root = unescape_mountinfo_path(tokens[3]);
        let mount_point = PathBuf::from(unescape_mountinfo_path(tokens[4]));
        let fs_type = tokens[sep_idx + 1].to_string();
        let mount_source = unescape_mountinfo_path(tokens[sep_idx + 2]);

        entries.push(MountEntry {
            mount_id,
            parent_id,
            major_minor,
            root,
            mount_point,
            fs_type,
            mount_source,
        });
    }
    entries
}

/// Decodes kernel octal escape sequences used in `/proc/self/mountinfo` paths
/// (e.g. `\040` space, `\011` tab, `\012` newline, `\134` backslash).
fn unescape_mountinfo_path(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            let b3 = bytes[i + 3];
            if (b'0'..=b'7').contains(&b1)
                && (b'0'..=b'7').contains(&b2)
                && (b'0'..=b'7').contains(&b3)
            {
                let val = ((b1 - b'0') << 6) | ((b2 - b'0') << 3) | (b3 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Returns `true` if the given Linux filesystem type is a pseudo-FS, network mount,
/// remote FUSE mount, or overlay that must never be traversed.
pub fn is_forbidden_fs_type(fs_type: &str) -> bool {
    FORBIDDEN_LINUX_FS_TYPES.contains(&fs_type)
}

/// Guards directory walks against crossing into virtual, remote, or cross-device mounts.
#[derive(Debug, Default, Clone)]
pub struct MountGuard {
    forbidden_mounts: HashSet<PathBuf>,
}

impl MountGuard {
    /// Creates an empty `MountGuard` (still enforces `same_device` checks).
    pub fn empty() -> Self {
        Self::default()
    }

    /// Builds a `MountGuard` from raw `/proc/self/mountinfo` contents.
    pub fn from_mountinfo(content: &str) -> Self {
        let mut forbidden_mounts = HashSet::new();
        for entry in parse_mountinfo(content) {
            if is_forbidden_fs_type(&entry.fs_type) {
                // Never add `/` itself as forbidden even if rootfs is an overlay in a container,
                // unless explicitly handled by root blacklist elsewhere.
                if entry.mount_point != Path::new("/") {
                    forbidden_mounts.insert(entry.mount_point);
                }
            }
        }
        Self { forbidden_mounts }
    }

    /// Reads `/proc/self/mountinfo` once on Linux; returns an empty guard on macOS/Windows
    /// (where `same_device` / `same_file_system(true)` prevents crossing APFS firmlinks and volumes).
    pub fn from_system() -> Self {
        #[cfg(target_os = "linux")]
        {
            if let Ok(content) = fs::read_to_string("/proc/self/mountinfo") {
                return Self::from_mountinfo(&content);
            }
        }
        Self::empty()
    }

    /// Returns the set of forbidden mount points loaded into this guard.
    pub fn forbidden_mounts(&self) -> &HashSet<PathBuf> {
        &self.forbidden_mounts
    }

    /// Returns `true` if `path` is itself a forbidden mount point or lies beneath one.
    pub fn is_forbidden_mount(&self, path: &Path) -> bool {
        if self.forbidden_mounts.is_empty() {
            return false;
        }
        for ancestor in path.ancestors() {
            if self.forbidden_mounts.contains(ancestor) {
                return true;
            }
        }
        false
    }

    /// Returns the Unix device ID (`st_dev`) from metadata, or `None` on Windows.
    pub fn device_id(meta: &fs::Metadata) -> Option<u64> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(meta.dev())
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            None
        }
    }

    /// Verifies that an entry resides on the same filesystem device as its scan root.
    pub fn same_device(root_dev: Option<u64>, entry_dev: Option<u64>) -> bool {
        match (root_dev, entry_dev) {
            (Some(r), Some(e)) => r == e,
            _ => true,
        }
    }
}

/// Returns `true` if a path's filename is a macOS `.icloud` placeholder stub.
pub fn is_icloud_placeholder_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.ends_with(".icloud"))
}

/// Zero-hydration check for cloud-evicted placeholder files using ONLY `symlink_metadata`.
/// Never opens or reads the file.
pub fn is_cloud_placeholder(path: &Path, meta: &fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        if (meta.st_flags() & MACOS_SF_DATALESS) != 0 {
            return true;
        }
        is_icloud_placeholder_name(path)
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let attrs = meta.file_attributes();
        (attrs
            & (WIN_FILE_ATTRIBUTE_OFFLINE
                | WIN_FILE_ATTRIBUTE_RECALL_ON_OPEN
                | WIN_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))
            != 0
            || is_icloud_placeholder_name(path)
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = meta;
        is_icloud_placeholder_name(path)
    }
}

/// Returns `true` if metadata indicates a symlink or Windows NTFS reparse point (e.g. junction).
pub fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Returns `true` on macOS if any SIP or immutable flag is set on the file/directory.
pub fn has_macos_immutable_or_sip_flags(meta: &fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        let flags = meta.st_flags();
        (flags
            & (MACOS_SF_RESTRICTED | MACOS_SF_IMMUTABLE | MACOS_UF_IMMUTABLE | MACOS_SF_NOUNLINK))
            != 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = meta;
        false
    }
}

/// Computes actual physical bytes occupied on disk for a single file without hydrating
/// cloud placeholders or following symlinks.
pub fn physical_file_size(path: &Path, meta: &fs::Metadata) -> u64 {
    if is_symlink_or_reparse_point(meta) || is_cloud_placeholder(path, meta) {
        return 0;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // POSIX `st_blocks` is always reported in 512-byte units (including on 4096-byte APFS).
        meta.blocks().saturating_mul(512)
    }

    #[cfg(windows)]
    {
        use filesize::PathExt;
        path.size_on_disk_fast(meta).unwrap_or(meta.len())
    }
}

/// Extracts Unix epoch milliseconds from file metadata `modified()` timestamp.
pub fn metadata_mtime_ms(meta: &fs::Metadata) -> i64 {
    match meta.modified() {
        Ok(sys_time) => match sys_time.duration_since(UNIX_EPOCH) {
            Ok(dur) => i64::try_from(dur.as_millis()).unwrap_or(i64::MAX),
            Err(err) => {
                let before = err.duration().as_millis();
                -i64::try_from(before).unwrap_or(i64::MAX)
            }
        },
        Err(_) => 0,
    }
}

/// Returns stable OS-native file identity `(device_or_volume, inode_or_file_index)` for TOCTOU checks.
/// Uses `symlink_metadata` on Unix and `FILE_FLAG_OPEN_REPARSE_POINT` on Windows so it never
/// follows symlinks or hydrates cloud placeholders.
pub fn file_identity(path: &Path) -> Option<(u64, u64)> {
    let meta = fs::symlink_metadata(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((meta.dev(), meta.ino()))
    }
    #[cfg(windows)]
    {
        if is_cloud_placeholder(path, &meta) {
            return None;
        }
        windows_file_identity_and_nlink(path).map(|(id, _)| id)
    }
}

/// Returns `((dev, ino), nlink)` for hardlink deduplication.
fn file_identity_and_nlink(
    path: &Path,
    meta: &fs::Metadata,
    hardlink_heavy: bool,
) -> Option<((u64, u64), u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = (path, hardlink_heavy);
        Some(((meta.dev(), meta.ino()), meta.nlink()))
    }
    #[cfg(windows)]
    {
        if !hardlink_heavy || is_cloud_placeholder(path, meta) {
            return None;
        }
        windows_file_identity_and_nlink(path)
    }
}

#[cfg(windows)]
fn windows_file_identity_and_nlink(path: &Path) -> Option<((u64, u64), u64)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetFileInformationByHandle, OPEN_EXISTING,
    };

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `wide` is NUL-terminated; desired_access = 0 performs metadata-only open without
    // reading file data, and `FILE_FLAG_OPEN_REPARSE_POINT` prevents symlink/placeholder traversal.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    unsafe {
        CloseHandle(handle);
    }

    if ok == 0 {
        return None;
    }
    let volume = info.dwVolumeSerialNumber as u64;
    let index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    let nlink = info.nNumberOfLinks as u64;
    Some(((volume, index), nlink))
}

/// Per-inode accounting record for files with `nlink > 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InodeEntry {
    pub phys_bytes: u64,
    pub total_nlink: u64,
    pub seen_links: u64,
}

/// Multi-link inode contribution recorded inside a single scanned item,
/// enabling exact cross-item hardlink reconciliation for any subset of items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItemInodeRef {
    pub inode: (u64, u64),
    pub phys_bytes: u64,
    pub total_nlink: u64,
    pub links_in_item: u64,
}

/// Concurrent hardlink tracker using a lock-free fast path for single-link files (`nlink == 1`)
/// and a `DashMap` strictly for multi-link inodes (`nlink > 1`).
#[derive(Debug, Default)]
pub struct InodeTracker {
    inodes: DashMap<(u64, u64), InodeEntry>,
    unique_physical_bytes: AtomicU64,
    logical_bytes: AtomicU64,
    file_count: AtomicU64,
}

impl InodeTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fast path for files with `nlink == 1`: zero map allocations or contention.
    pub fn record_unique(&self, phys_bytes: u64, logical_bytes: u64) {
        self.unique_physical_bytes
            .fetch_add(phys_bytes, Ordering::Relaxed);
        self.logical_bytes
            .fetch_add(logical_bytes, Ordering::Relaxed);
        self.file_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Records `links_added` hardlink occurrences of a multi-link inode (`total_nlink > 1`).
    pub fn record_hardlink(
        &self,
        inode: (u64, u64),
        phys_bytes: u64,
        logical_bytes: u64,
        total_nlink: u64,
        links_added: u64,
    ) {
        self.logical_bytes
            .fetch_add(logical_bytes, Ordering::Relaxed);
        self.file_count.fetch_add(links_added, Ordering::Relaxed);
        self.inodes
            .entry(inode)
            .and_modify(|entry| {
                entry.seen_links = entry.seen_links.saturating_add(links_added);
                entry.phys_bytes = entry.phys_bytes.max(phys_bytes);
                entry.total_nlink = entry.total_nlink.max(total_nlink);
            })
            .or_insert(InodeEntry {
                phys_bytes,
                total_nlink,
                seen_links: links_added,
            });
    }

    /// Number of distinct multi-link inodes currently tracked (single-link files are never inserted).
    pub fn tracked_multi_link_count(&self) -> usize {
        self.inodes.len()
    }

    /// Computes honest deduplicated totals across all paths recorded in this tracker:
    /// - `reclaimable_now_bytes`: unique files + multi-link inodes where `seen_links >= total_nlink` (counted once).
    /// - `shared_hardlink_bytes`: multi-link inodes where `0 < seen_links < total_nlink` (counted once).
    /// - `physical_bytes`: `reclaimable_now_bytes + shared_hardlink_bytes`.
    pub fn totals(&self, cow_estimated: bool) -> SizeBreakdown {
        let unique = self.unique_physical_bytes.load(Ordering::Relaxed);
        let logical = self.logical_bytes.load(Ordering::Relaxed);
        let files = self.file_count.load(Ordering::Relaxed);

        let mut reclaimable = unique;
        let mut shared: u64 = 0;

        for entry in self.inodes.iter() {
            let e = *entry.value();
            if e.seen_links >= e.total_nlink {
                reclaimable = reclaimable.saturating_add(e.phys_bytes);
            } else if e.seen_links > 0 {
                shared = shared.saturating_add(e.phys_bytes);
            }
        }

        SizeBreakdown {
            physical_bytes: reclaimable.saturating_add(shared),
            logical_bytes: logical,
            reclaimable_now_bytes: reclaimable,
            shared_hardlink_bytes: shared,
            cow_estimated,
            file_count: files,
        }
    }
}

/// Reconciles sizes across any subset of scanned items (e.g. a category, a full report,
/// or a user's selected plan items), ensuring hardlinks spanning multiple items are never
/// double-counted and flip from `shared_hardlink_bytes` to `reclaimable_now_bytes` only
/// once all links (`seen_links >= total_nlink`) are included in the subset.
pub fn reconcile_item_sizes<'a>(
    items: impl IntoIterator<Item = (&'a SizeBreakdown, &'a [ItemInodeRef])>,
) -> SizeBreakdown {
    let mut unique_phys: u64 = 0;
    let mut precomputed_reclaimable: u64 = 0;
    let mut precomputed_shared: u64 = 0;
    let mut precomputed_phys: u64 = 0;
    let mut logical: u64 = 0;
    let mut file_count: u64 = 0;
    let mut cow_estimated = false;

    let mut multi: HashMap<(u64, u64), InodeEntry> = HashMap::new();

    for (size, refs) in items {
        logical = logical.saturating_add(size.logical_bytes);
        file_count = file_count.saturating_add(size.file_count);
        cow_estimated |= size.cow_estimated;

        if refs.is_empty() {
            precomputed_phys = precomputed_phys.saturating_add(size.physical_bytes);
            precomputed_reclaimable =
                precomputed_reclaimable.saturating_add(size.reclaimable_now_bytes);
            precomputed_shared = precomputed_shared.saturating_add(size.shared_hardlink_bytes);
            continue;
        }

        let item_multi_phys: u64 = refs
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.phys_bytes));
        let item_unique = size.physical_bytes.saturating_sub(item_multi_phys);
        unique_phys = unique_phys.saturating_add(item_unique);

        for r in refs {
            multi
                .entry(r.inode)
                .and_modify(|e| {
                    e.seen_links = e.seen_links.saturating_add(r.links_in_item);
                    e.phys_bytes = e.phys_bytes.max(r.phys_bytes);
                    e.total_nlink = e.total_nlink.max(r.total_nlink);
                })
                .or_insert(InodeEntry {
                    phys_bytes: r.phys_bytes,
                    total_nlink: r.total_nlink,
                    seen_links: r.links_in_item,
                });
        }
    }

    let mut multi_reclaimable: u64 = 0;
    let mut multi_shared: u64 = 0;
    for entry in multi.values() {
        if entry.seen_links >= entry.total_nlink {
            multi_reclaimable = multi_reclaimable.saturating_add(entry.phys_bytes);
        } else if entry.seen_links > 0 {
            multi_shared = multi_shared.saturating_add(entry.phys_bytes);
        }
    }

    let total_reclaimable = precomputed_reclaimable
        .saturating_add(unique_phys)
        .saturating_add(multi_reclaimable);
    let total_shared = precomputed_shared.saturating_add(multi_shared);
    let total_physical = precomputed_phys
        .saturating_add(unique_phys)
        .saturating_add(multi_reclaimable)
        .saturating_add(multi_shared);

    SizeBreakdown {
        physical_bytes: total_physical,
        logical_bytes: logical,
        reclaimable_now_bytes: total_reclaimable,
        shared_hardlink_bytes: total_shared,
        cow_estimated,
        file_count,
    }
}

/// Entry-count stride for throttled [`MeasureOptions::progress_callback`] invocations.
pub const MEASURE_PROGRESS_ENTRY_STRIDE: u64 = 512;
/// Minimum elapsed duration between time-based [`MeasureOptions::progress_callback`] invocations.
pub const MEASURE_PROGRESS_MIN_INTERVAL: Duration = Duration::from_millis(60);

/// Throttled callback invoked during [`measure_path`] traversal with `(scanned_entries, current_path)`.
pub type MeasureProgressCallback<'a> = dyn Fn(u64, &Path) + Send + Sync + 'a;

/// Options governing a `measure_path` walk.
#[derive(Default, Clone, Copy)]
pub struct MeasureOptions<'a> {
    pub mount_guard: Option<&'a MountGuard>,
    pub cow_estimated: bool,
    pub hardlink_heavy: bool,
    pub cancel: Option<&'a AtomicBool>,
    pub progress_counter: Option<&'a AtomicU64>,
    pub progress_callback: Option<&'a MeasureProgressCallback<'a>>,
}

impl fmt::Debug for MeasureOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeasureOptions")
            .field("mount_guard", &self.mount_guard)
            .field("cow_estimated", &self.cow_estimated)
            .field("hardlink_heavy", &self.hardlink_heavy)
            .field("cancel", &self.cancel)
            .field("progress_counter", &self.progress_counter)
            .field(
                "progress_callback",
                &self.progress_callback.map(|_| "<callback>"),
            )
            .finish()
    }
}

/// Full measurement output for a single candidate path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemMeasurement {
    pub size: SizeBreakdown,
    pub last_modified_ms: i64,
    pub skipped_permissions: Vec<String>,
    pub cloud_placeholders_skipped: u64,
    pub multi_link_inodes: Vec<ItemInodeRef>,
}

/// Recursively measures physical size, logical size, hardlinks, and newest mtime for `path`.
/// - Never follows symlinks or NTFS junctions (`follow_links(false)`).
/// - Never crosses mount points or APFS firmlinks (`same_file_system(true)` + `MountGuard`).
/// - Never opens/hydrates iCloud or OneDrive cloud placeholders (`symlink_metadata` only).
/// - Records permission-denied paths without aborting the scan.
pub fn measure_path(
    path: &Path,
    tracker: &InodeTracker,
    opts: &MeasureOptions<'_>,
) -> CoreResult<ItemMeasurement> {
    if is_cancelled(opts.cancel) {
        return Err(CoreError::Cancelled);
    }

    if let Some(guard) = opts.mount_guard
        && guard.is_forbidden_mount(path)
    {
        return Ok(empty_measurement(opts.cow_estimated));
    }

    let root_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            let mut m = empty_measurement(opts.cow_estimated);
            m.skipped_permissions
                .push(dunce::simplified(path).to_string_lossy().into_owned());
            return Ok(m);
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok(empty_measurement(opts.cow_estimated));
        }
        Err(err) => return Err(CoreError::io(path, err)),
    };

    let mut max_mtime_ms = metadata_mtime_ms(&root_meta);

    // Never follow symlinks or NTFS junctions at the target root itself.
    if is_symlink_or_reparse_point(&root_meta) {
        let mut m = empty_measurement(opts.cow_estimated);
        m.last_modified_ms = max_mtime_ms;
        return Ok(m);
    }

    if root_meta.is_file() {
        return Ok(measure_single_file(
            path,
            &root_meta,
            max_mtime_ms,
            tracker,
            opts,
        ));
    }

    if !root_meta.is_dir() {
        let mut m = empty_measurement(opts.cow_estimated);
        m.last_modified_ms = max_mtime_ms;
        return Ok(m);
    }

    let root_dev = MountGuard::device_id(&root_meta);
    let mount_guard = opts.mount_guard;

    let mut item_unique_phys: u64 = 0;
    let mut item_logical: u64 = 0;
    let mut item_file_count: u64 = 0;
    let mut cloud_placeholders_skipped: u64 = 0;
    let mut skipped_permissions: Vec<String> = Vec::new();
    let mut local_multi: HashMap<(u64, u64), (u64, u64, u64)> = HashMap::new();
    let mut visited_entries: u64 = 0;
    let mut last_progress_emit = Instant::now();

    let walker = WalkDir::new(path)
        .follow_links(false)
        .same_file_system(true)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let ft = entry.file_type();
            if ft.is_symlink() {
                return false;
            }
            if let Some(guard) = mount_guard
                && guard.is_forbidden_mount(entry.path())
            {
                return false;
            }
            // Avoid calling `entry.metadata()` (an uncached `lstat()` syscall on Unix)
            // for regular files inside `filter_entry` — only inspect directories here to
            // enforce cross-device mount boundaries (and NTFS junctions on Windows).
            if ft.is_dir() {
                return !entry.metadata().is_ok_and(|meta| {
                    is_symlink_or_reparse_point(&meta)
                        || !MountGuard::same_device(root_dev, MountGuard::device_id(&meta))
                });
            }
            #[cfg(windows)]
            {
                !entry
                    .metadata()
                    .is_ok_and(|meta| is_symlink_or_reparse_point(&meta))
            }
            #[cfg(not(windows))]
            {
                true
            }
        });

    for entry_res in walker {
        visited_entries = visited_entries.saturating_add(1);
        if (visited_entries & 0xFF) == 0 && is_cancelled(opts.cancel) {
            return Err(CoreError::Cancelled);
        }
        let total_entries = if let Some(counter) = opts.progress_counter {
            counter.fetch_add(1, Ordering::Relaxed).saturating_add(1)
        } else {
            visited_entries
        };

        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                if err
                    .io_error()
                    .is_some_and(|io_err| io_err.kind() == ErrorKind::PermissionDenied)
                    && let Some(p) = err.path()
                {
                    skipped_permissions.push(dunce::simplified(p).to_string_lossy().into_owned());
                }
                continue;
            }
        };

        if let Some(cb) = opts.progress_callback
            && ((visited_entries & (MEASURE_PROGRESS_ENTRY_STRIDE - 1)) == 0
                || ((visited_entries & 0x3F) == 0
                    && last_progress_emit.elapsed() >= MEASURE_PROGRESS_MIN_INTERVAL))
        {
            last_progress_emit = Instant::now();
            cb(total_entries, entry.path());
        }

        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(err) => {
                if err
                    .io_error()
                    .is_some_and(|io_err| io_err.kind() == ErrorKind::PermissionDenied)
                {
                    skipped_permissions.push(
                        dunce::simplified(entry.path())
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
                continue;
            }
        };

        let mtime = metadata_mtime_ms(&meta);
        if mtime > max_mtime_ms {
            max_mtime_ms = mtime;
        }

        if !meta.is_file() || is_symlink_or_reparse_point(&meta) {
            continue;
        }

        item_file_count = item_file_count.saturating_add(1);
        let logical = meta.len();
        item_logical = item_logical.saturating_add(logical);

        if is_cloud_placeholder(entry.path(), &meta) {
            cloud_placeholders_skipped = cloud_placeholders_skipped.saturating_add(1);
            tracker.record_unique(0, logical);
            continue;
        }

        let phys = physical_file_size(entry.path(), &meta);
        match file_identity_and_nlink(entry.path(), &meta, opts.hardlink_heavy) {
            Some((inode, nlink)) if nlink > 1 => {
                local_multi
                    .entry(inode)
                    .and_modify(|(stored_phys, stored_nlink, links_in_item)| {
                        *stored_phys = (*stored_phys).max(phys);
                        *stored_nlink = (*stored_nlink).max(nlink);
                        *links_in_item = links_in_item.saturating_add(1);
                    })
                    .or_insert((phys, nlink, 1));
                tracker.record_hardlink(inode, phys, logical, nlink, 1);
            }
            _ => {
                item_unique_phys = item_unique_phys.saturating_add(phys);
                tracker.record_unique(phys, logical);
            }
        }
    }

    let mut item_reclaimable = item_unique_phys;
    let mut item_shared: u64 = 0;
    let mut multi_link_inodes = Vec::with_capacity(local_multi.len());

    for (inode, (phys, total_nlink, links_in_item)) in local_multi {
        if links_in_item >= total_nlink {
            item_reclaimable = item_reclaimable.saturating_add(phys);
        } else {
            item_shared = item_shared.saturating_add(phys);
        }
        multi_link_inodes.push(ItemInodeRef {
            inode,
            phys_bytes: phys,
            total_nlink,
            links_in_item,
        });
    }

    Ok(ItemMeasurement {
        size: SizeBreakdown {
            physical_bytes: item_reclaimable.saturating_add(item_shared),
            logical_bytes: item_logical,
            reclaimable_now_bytes: item_reclaimable,
            shared_hardlink_bytes: item_shared,
            cow_estimated: opts.cow_estimated,
            file_count: item_file_count,
        },
        last_modified_ms: max_mtime_ms,
        skipped_permissions,
        cloud_placeholders_skipped,
        multi_link_inodes,
    })
}

fn measure_single_file(
    path: &Path,
    meta: &fs::Metadata,
    mtime_ms: i64,
    tracker: &InodeTracker,
    opts: &MeasureOptions<'_>,
) -> ItemMeasurement {
    if let Some(counter) = opts.progress_counter {
        counter.fetch_add(1, Ordering::Relaxed);
    }
    let logical = meta.len();

    if is_cloud_placeholder(path, meta) {
        tracker.record_unique(0, logical);
        return ItemMeasurement {
            size: SizeBreakdown {
                physical_bytes: 0,
                logical_bytes: logical,
                reclaimable_now_bytes: 0,
                shared_hardlink_bytes: 0,
                cow_estimated: opts.cow_estimated,
                file_count: 1,
            },
            last_modified_ms: mtime_ms,
            skipped_permissions: Vec::new(),
            cloud_placeholders_skipped: 1,
            multi_link_inodes: Vec::new(),
        };
    }

    let phys = physical_file_size(path, meta);
    match file_identity_and_nlink(path, meta, opts.hardlink_heavy) {
        Some((inode, nlink)) if nlink > 1 => {
            tracker.record_hardlink(inode, phys, logical, nlink, 1);
            ItemMeasurement {
                size: SizeBreakdown {
                    physical_bytes: phys,
                    logical_bytes: logical,
                    reclaimable_now_bytes: 0,
                    shared_hardlink_bytes: phys,
                    cow_estimated: opts.cow_estimated,
                    file_count: 1,
                },
                last_modified_ms: mtime_ms,
                skipped_permissions: Vec::new(),
                cloud_placeholders_skipped: 0,
                multi_link_inodes: vec![ItemInodeRef {
                    inode,
                    phys_bytes: phys,
                    total_nlink: nlink,
                    links_in_item: 1,
                }],
            }
        }
        _ => {
            tracker.record_unique(phys, logical);
            ItemMeasurement {
                size: SizeBreakdown {
                    physical_bytes: phys,
                    logical_bytes: logical,
                    reclaimable_now_bytes: phys,
                    shared_hardlink_bytes: 0,
                    cow_estimated: opts.cow_estimated,
                    file_count: 1,
                },
                last_modified_ms: mtime_ms,
                skipped_permissions: Vec::new(),
                cloud_placeholders_skipped: 0,
                multi_link_inodes: Vec::new(),
            }
        }
    }
}

fn empty_measurement(cow_estimated: bool) -> ItemMeasurement {
    ItemMeasurement {
        size: SizeBreakdown {
            cow_estimated,
            ..SizeBreakdown::default()
        },
        last_modified_ms: 0,
        skipped_permissions: Vec::new(),
        cloud_placeholders_skipped: 0,
        multi_link_inodes: Vec::new(),
    }
}

#[inline]
fn is_cancelled(flag: Option<&AtomicBool>) -> bool {
    flag.is_some_and(|c| c.load(Ordering::Relaxed))
}
