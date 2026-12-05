use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use walkdir::WalkDir;

use crate::config::is_forbidden_scan_root;
use crate::error::{CoreError, CoreResult};
use crate::model::{ChildEntryInfo, ItemChildrenReport};
use crate::size::{
    MountGuard, is_cloud_placeholder, is_symlink_or_reparse_point, physical_file_size,
};

/// Default maximum directory traversal depth relative to the inspected root (depth 0).
pub const DEFAULT_INSPECT_MAX_DEPTH: usize = 6;
/// Default maximum filesystem entries visited across a single inspection call.
pub const DEFAULT_INSPECT_MAX_ENTRIES: usize = 25_000;
/// Default wall-clock budget for a single inspection call.
pub const DEFAULT_INSPECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Minimum allowed `limit` for returned immediate children.
pub const MIN_INSPECT_LIMIT: usize = 1;
/// Maximum allowed `limit` for returned immediate children.
pub const MAX_INSPECT_LIMIT: usize = 50;
/// Cap on counting remaining immediate directory entries after hitting budget.
const MAX_UNMEASURED_COUNT_SCAN: usize = 50_000;

/// Bounds governing [`inspect_item_children_with_limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InspectLimits {
    pub max_depth: usize,
    pub max_entries: usize,
    pub timeout: Duration,
}

impl Default for InspectLimits {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_INSPECT_MAX_DEPTH,
            max_entries: DEFAULT_INSPECT_MAX_ENTRIES,
            timeout: DEFAULT_INSPECT_TIMEOUT,
        }
    }
}

/// Strictly read-only, bounded breakdown of the largest immediate children inside `path`.
///
/// Safety & performance guarantees:
/// - Rejects virtual URIs (`docker://...`), empty paths, forbidden OS roots, forbidden mounts,
///   and top-level symlinks / NTFS reparse points.
/// - Never follows symlinks or NTFS junctions (`follow_links(false)`).
/// - Never crosses filesystems or forbidden mounts (`same_file_system(true)` + `MountGuard`).
/// - Never opens or hydrates iCloud / OneDrive cloud-evicted placeholders (`symlink_metadata` only).
/// - Bounded to depth 6, 25,000 visited entries, 2s timeout, and `limit` clamped to `1..=50`.
pub fn inspect_item_children(path: &Path, limit: usize) -> CoreResult<ItemChildrenReport> {
    let guard = MountGuard::from_system();
    inspect_item_children_with_limits(path, limit, InspectLimits::default(), Some(&guard))
}

/// Deterministic variant of [`inspect_item_children`] accepting explicit traversal bounds
/// and an optional [`MountGuard`].
pub fn inspect_item_children_with_limits(
    path: &Path,
    limit: usize,
    limits: InspectLimits,
    mount_guard: Option<&MountGuard>,
) -> CoreResult<ItemChildrenReport> {
    validate_inspect_path(path, mount_guard)?;

    let root_meta = fs::symlink_metadata(path).map_err(|err| CoreError::io(path, err))?;

    if is_symlink_or_reparse_point(&root_meta) {
        return Err(CoreError::InvalidPath {
            path: path.to_path_buf(),
            reason: "refusing to follow symlink or reparse point".to_string(),
        });
    }

    if let Ok(canon) = dunce::canonicalize(path) {
        if is_forbidden_scan_root(&canon) {
            return Err(CoreError::InvalidPath {
                path: path.to_path_buf(),
                reason: "forbidden OS root path".to_string(),
            });
        }
        if mount_guard.is_some_and(|g| g.is_forbidden_mount(&canon)) {
            return Err(CoreError::InvalidPath {
                path: path.to_path_buf(),
                reason: "forbidden virtual or remote mount".to_string(),
            });
        }
    }

    if root_meta.is_file() {
        let phys = physical_file_size(path, &root_meta);
        return Ok(ItemChildrenReport {
            total_physical_bytes: phys,
            total_children_count: 1,
            truncated: false,
            other_bytes: 0,
            other_count: 0,
            children: vec![ChildEntryInfo {
                name: file_name_string(path),
                path: dunce::simplified(path).to_path_buf(),
                is_dir: false,
                physical_bytes: phys,
                file_count: 1,
            }],
        });
    }

    if !root_meta.is_dir() {
        return Ok(ItemChildrenReport::default());
    }

    let effective_limit = limit.clamp(MIN_INSPECT_LIMIT, MAX_INSPECT_LIMIT);
    let effective_max_depth = limits.max_depth.max(1);
    let sub_max_depth = effective_max_depth.saturating_sub(1);
    let root_dev = MountGuard::device_id(&root_meta);
    let started = Instant::now();

    let mut entries_visited: usize = 0;
    let mut budget_exhausted = false;
    let mut depth_truncated = false;
    let mut children: Vec<ChildEntryInfo> = Vec::new();
    let mut unmeasured_children_count: usize = 0;

    let read_dir = fs::read_dir(path).map_err(|err| CoreError::io(path, err))?;
    for dir_entry_res in read_dir {
        let Ok(dir_entry) = dir_entry_res else {
            continue;
        };

        if budget_exhausted
            || entries_visited >= limits.max_entries
            || started.elapsed() >= limits.timeout
        {
            budget_exhausted = true;
            unmeasured_children_count = unmeasured_children_count.saturating_add(1);
            if unmeasured_children_count >= MAX_UNMEASURED_COUNT_SCAN {
                break;
            }
            continue;
        }

        let child_path = dir_entry.path();
        let Ok(child_meta) = fs::symlink_metadata(&child_path) else {
            continue;
        };

        if is_symlink_or_reparse_point(&child_meta) {
            continue;
        }

        if mount_guard.is_some_and(|g| g.is_forbidden_mount(&child_path)) {
            continue;
        }

        if child_meta.is_dir()
            && !MountGuard::same_device(root_dev, MountGuard::device_id(&child_meta))
        {
            continue;
        }

        if child_meta.is_file() {
            entries_visited = entries_visited.saturating_add(1);
            let phys = physical_file_size(&child_path, &child_meta);
            children.push(ChildEntryInfo {
                name: file_name_string(&child_path),
                path: dunce::simplified(&child_path).to_path_buf(),
                is_dir: false,
                physical_bytes: phys,
                file_count: 1,
            });
        } else if child_meta.is_dir() {
            entries_visited = entries_visited.saturating_add(1);
            let measured = measure_child_directory(
                &child_path,
                root_dev,
                sub_max_depth,
                mount_guard,
                &limits,
                started,
                &mut entries_visited,
            );
            depth_truncated |= measured.depth_truncated;
            budget_exhausted |= measured.budget_exhausted;
            children.push(ChildEntryInfo {
                name: file_name_string(&child_path),
                path: dunce::simplified(&child_path).to_path_buf(),
                is_dir: true,
                physical_bytes: measured.phys_bytes,
                file_count: measured.file_count,
            });
        }
    }

    // Sort descending by physical footprint, tie-breaking deterministically by child name.
    children.sort_by(|a, b| {
        b.physical_bytes
            .cmp(&a.physical_bytes)
            .then_with(|| a.name.cmp(&b.name))
    });

    let total_physical_bytes = children
        .iter()
        .fold(0u64, |acc, c| acc.saturating_add(c.physical_bytes));
    let total_children_count = children.len().saturating_add(unmeasured_children_count);

    let (other_bytes, other_count, truncated) = if children.len() > effective_limit {
        let overflow = children.split_off(effective_limit);
        let overflow_bytes = overflow
            .iter()
            .fold(0u64, |acc, c| acc.saturating_add(c.physical_bytes));
        let overflow_count = overflow.len().saturating_add(unmeasured_children_count);
        (overflow_bytes, overflow_count, true)
    } else {
        (
            0,
            unmeasured_children_count,
            budget_exhausted || depth_truncated || unmeasured_children_count > 0,
        )
    };

    Ok(ItemChildrenReport {
        total_physical_bytes,
        total_children_count,
        truncated,
        other_bytes,
        other_count,
        children,
    })
}

fn validate_inspect_path(path: &Path, mount_guard: Option<&MountGuard>) -> CoreResult<()> {
    if path.as_os_str().is_empty() {
        return Err(CoreError::InvalidPath {
            path: path.to_path_buf(),
            reason: "empty path".to_string(),
        });
    }
    if path.to_string_lossy().contains("://") {
        return Err(CoreError::InvalidPath {
            path: path.to_path_buf(),
            reason: "virtual URI target cannot be inspected on filesystem".to_string(),
        });
    }
    if is_forbidden_scan_root(path) {
        return Err(CoreError::InvalidPath {
            path: path.to_path_buf(),
            reason: "forbidden OS root path".to_string(),
        });
    }
    if mount_guard.is_some_and(|g| g.is_forbidden_mount(path)) {
        return Err(CoreError::InvalidPath {
            path: path.to_path_buf(),
            reason: "forbidden virtual or remote mount".to_string(),
        });
    }
    Ok(())
}

struct ChildMeasureResult {
    phys_bytes: u64,
    file_count: u64,
    depth_truncated: bool,
    budget_exhausted: bool,
}

fn measure_child_directory(
    child_dir: &Path,
    root_dev: Option<u64>,
    sub_max_depth: usize,
    mount_guard: Option<&MountGuard>,
    limits: &InspectLimits,
    started: Instant,
    entries_visited: &mut usize,
) -> ChildMeasureResult {
    if sub_max_depth == 0 {
        let has_nested = fs::read_dir(child_dir)
            .ok()
            .and_then(|mut it| it.next())
            .is_some();
        return ChildMeasureResult {
            phys_bytes: 0,
            file_count: 0,
            depth_truncated: has_nested,
            budget_exhausted: false,
        };
    }

    let mut phys_bytes: u64 = 0;
    let mut file_count: u64 = 0;
    let mut depth_truncated = false;
    let mut budget_exhausted = false;

    #[cfg(unix)]
    let mut seen_multi_inodes: std::collections::HashSet<(u64, u64)> =
        std::collections::HashSet::new();

    let walker = WalkDir::new(child_dir)
        .max_depth(sub_max_depth)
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
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.depth() == 0 {
            continue;
        }

        if *entries_visited >= limits.max_entries
            || ((*entries_visited & 0xFF) == 0 && started.elapsed() >= limits.timeout)
        {
            budget_exhausted = true;
            break;
        }
        *entries_visited = entries_visited.saturating_add(1);

        let ft = entry.file_type();
        if ft.is_dir() {
            if entry.depth() == sub_max_depth
                && !depth_truncated
                && fs::read_dir(entry.path())
                    .ok()
                    .and_then(|mut it| it.next())
                    .is_some()
            {
                depth_truncated = true;
            }
            continue;
        }

        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() || is_symlink_or_reparse_point(&meta) {
            continue;
        }

        file_count = file_count.saturating_add(1);

        if is_cloud_placeholder(entry.path(), &meta) {
            continue;
        }

        let phys = physical_file_size(entry.path(), &meta);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 {
                if seen_multi_inodes.insert((meta.dev(), meta.ino())) {
                    phys_bytes = phys_bytes.saturating_add(phys);
                }
            } else {
                phys_bytes = phys_bytes.saturating_add(phys);
            }
        }
        #[cfg(not(unix))]
        {
            phys_bytes = phys_bytes.saturating_add(phys);
        }
    }

    ChildMeasureResult {
        phys_bytes,
        file_count,
        depth_truncated,
        budget_exhausted,
    }
}

fn file_name_string(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| dunce::simplified(path).to_string_lossy().into_owned())
}
