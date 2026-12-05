use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use directories::{BaseDirs, ProjectDirs};
use ignore::{WalkBuilder, WalkState};
use jiff::Timestamp;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{APP_NAME, APP_ORGANIZATION, APP_QUALIFIER};
use crate::error::{CoreError, CoreResult};
use crate::model::{
    AppConfig, Category, CategorySummary, CleanStrategy, RiskTier, SafetyDecision, SafetyStatus,
    ScanEvent, ScanItem, ScanReport, SizeBreakdown,
};
use crate::progress::ScanProgressSink;
use crate::size::{
    InodeTracker, ItemInodeRef, MEASURE_PROGRESS_ENTRY_STRIDE, MEASURE_PROGRESS_MIN_INTERVAL,
    MeasureOptions, MountGuard, measure_path, reconcile_item_sizes,
};

/// Injectable OS directory and environment resolver so discovery rules and config
/// tests run in isolated `TempDir` fixtures without ever touching the real `$HOME`.
pub trait PathProvider: Send + Sync {
    fn home_dir(&self) -> Option<PathBuf>;
    fn config_dir(&self) -> Option<PathBuf>;
    fn data_dir(&self) -> Option<PathBuf>;
    fn data_local_dir(&self) -> Option<PathBuf>;
    fn cache_dir(&self) -> Option<PathBuf>;
    fn state_dir(&self) -> Option<PathBuf>;
    fn temp_dir(&self) -> PathBuf;
    fn env_var(&self, key: &str) -> Option<String>;

    /// Application-specific config directory (`ProjectDirs::config_dir`).
    fn app_config_dir(&self) -> Option<PathBuf> {
        self.config_dir().map(|d| d.join(APP_NAME))
    }

    /// Application-specific data directory for audit journal (`ProjectDirs::data_dir`).
    fn app_data_dir(&self) -> Option<PathBuf> {
        self.data_local_dir().map(|d| d.join(APP_NAME))
    }

    /// Resolves an XDG environment variable per the XDG Base Directory Specification:
    /// empty or non-absolute values fall back to `<home>/<fallback_rel>`.
    fn xdg_dir(&self, env_key: &str, fallback_rel: &str) -> Option<PathBuf> {
        if let Some(raw) = self.env_var(env_key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let candidate = PathBuf::from(trimmed);
                if candidate.is_absolute() {
                    return Some(candidate);
                }
            }
        }
        self.home_dir().map(|home| home.join(fallback_rel))
    }
}

/// Production `PathProvider` backed by the host OS environment and `directories`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealPathProvider;

impl RealPathProvider {
    /// Optional test-only home override checked before `directories::BaseDirs::new()` so
    /// Windows CLI integration tests remain isolated from `SHGetKnownFolderPath`.
    fn test_home_override(&self) -> Option<PathBuf> {
        let raw = std::env::var("AGENTSWEEP_TEST_HOME").ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        Some(PathBuf::from(trimmed))
    }
}

impl PathProvider for RealPathProvider {
    fn home_dir(&self) -> Option<PathBuf> {
        if let Some(home) = self.test_home_override() {
            return Some(home);
        }
        BaseDirs::new().map(|d| d.home_dir().to_path_buf())
    }

    fn config_dir(&self) -> Option<PathBuf> {
        if self.test_home_override().is_some() {
            return self.xdg_dir("XDG_CONFIG_HOME", ".config");
        }
        #[cfg(target_os = "linux")]
        {
            self.xdg_dir("XDG_CONFIG_HOME", ".config")
        }
        #[cfg(not(target_os = "linux"))]
        {
            BaseDirs::new().map(|d| d.config_dir().to_path_buf())
        }
    }

    fn data_dir(&self) -> Option<PathBuf> {
        if self.test_home_override().is_some() {
            return self.xdg_dir("XDG_DATA_HOME", ".local/share");
        }
        #[cfg(target_os = "linux")]
        {
            self.xdg_dir("XDG_DATA_HOME", ".local/share")
        }
        #[cfg(not(target_os = "linux"))]
        {
            BaseDirs::new().map(|d| d.data_dir().to_path_buf())
        }
    }

    fn data_local_dir(&self) -> Option<PathBuf> {
        if self.test_home_override().is_some() {
            return self.xdg_dir("XDG_DATA_HOME", ".local/share");
        }
        #[cfg(target_os = "linux")]
        {
            self.xdg_dir("XDG_DATA_HOME", ".local/share")
        }
        #[cfg(not(target_os = "linux"))]
        {
            BaseDirs::new().map(|d| d.data_local_dir().to_path_buf())
        }
    }

    fn cache_dir(&self) -> Option<PathBuf> {
        if self.test_home_override().is_some() {
            return self.xdg_dir("XDG_CACHE_HOME", ".cache");
        }
        #[cfg(target_os = "linux")]
        {
            self.xdg_dir("XDG_CACHE_HOME", ".cache")
        }
        #[cfg(not(target_os = "linux"))]
        {
            BaseDirs::new().map(|d| d.cache_dir().to_path_buf())
        }
    }

    fn state_dir(&self) -> Option<PathBuf> {
        if self.test_home_override().is_some() {
            return self.xdg_dir("XDG_STATE_HOME", ".local/state");
        }
        #[cfg(target_os = "linux")]
        {
            self.xdg_dir("XDG_STATE_HOME", ".local/state")
        }
        #[cfg(target_os = "macos")]
        {
            self.home_dir().map(|h| h.join("Library").join("Logs"))
        }
        #[cfg(windows)]
        {
            self.data_local_dir()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            self.xdg_dir("XDG_STATE_HOME", ".local/state")
        }
    }

    fn temp_dir(&self) -> PathBuf {
        std::env::temp_dir()
    }

    fn env_var(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }

    fn app_config_dir(&self) -> Option<PathBuf> {
        if self.test_home_override().is_some() {
            return self.config_dir().map(|d| d.join(APP_NAME));
        }
        ProjectDirs::from(APP_QUALIFIER, APP_ORGANIZATION, APP_NAME)
            .map(|d| d.config_dir().to_path_buf())
    }

    fn app_data_dir(&self) -> Option<PathBuf> {
        if self.test_home_override().is_some() {
            return self.data_local_dir().map(|d| d.join(APP_NAME));
        }
        ProjectDirs::from(APP_QUALIFIER, APP_ORGANIZATION, APP_NAME)
            .map(|d| d.data_dir().to_path_buf())
    }
}

/// Deterministic `PathProvider` rooted inside a synthetic directory (e.g. `tempfile::TempDir`).
/// Reusable across `cleaner-core`, `cleaner-rules`, and `cleaner-safety` tests.
#[derive(Debug, Clone)]
pub struct StaticPathProvider {
    pub home: PathBuf,
    pub config: PathBuf,
    pub data: PathBuf,
    pub data_local: PathBuf,
    pub cache: PathBuf,
    pub state: PathBuf,
    pub temp: PathBuf,
    pub env: HashMap<String, String>,
}

impl StaticPathProvider {
    /// Creates an isolated directory tree layout rooted at `root`.
    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let home = root.join("home");
        let config = home.join(".config");
        let data = home.join(".local").join("share");
        let data_local = data.clone();
        let cache = home.join(".cache");
        let state = home.join(".local").join("state");
        let temp = root.join("tmp");
        Self {
            home,
            config,
            data,
            data_local,
            cache,
            state,
            temp,
            env: HashMap::new(),
        }
    }

    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }
}

impl PathProvider for StaticPathProvider {
    fn home_dir(&self) -> Option<PathBuf> {
        Some(self.home.clone())
    }

    fn config_dir(&self) -> Option<PathBuf> {
        Some(self.config.clone())
    }

    fn data_dir(&self) -> Option<PathBuf> {
        Some(self.data.clone())
    }

    fn data_local_dir(&self) -> Option<PathBuf> {
        Some(self.data_local.clone())
    }

    fn cache_dir(&self) -> Option<PathBuf> {
        Some(self.cache.clone())
    }

    fn state_dir(&self) -> Option<PathBuf> {
        Some(self.state.clone())
    }

    fn temp_dir(&self) -> PathBuf {
        self.temp.clone()
    }

    fn env_var(&self, key: &str) -> Option<String> {
        self.env.get(key).cloned()
    }
}

/// Injectable clock for deterministic timestamps and active-days calculations.
pub trait Clock: Send + Sync {
    fn now(&self) -> Timestamp;

    fn now_ms(&self) -> i64 {
        self.now().as_millisecond()
    }

    fn now_rfc3339(&self) -> String {
        self.now().to_string()
    }
}

/// Production wall clock backed by `jiff::Timestamp::now()`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}

/// Deterministic clock fixed at a specific timestamp for unit tests.
#[derive(Debug, Clone, Copy)]
pub struct FixedClock {
    now: Timestamp,
}

impl FixedClock {
    pub fn from_ms(epoch_ms: i64) -> Self {
        let ts = Timestamp::from_millisecond(epoch_ms).unwrap_or(Timestamp::UNIX_EPOCH);
        Self { now: ts }
    }
}

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.now
    }
}

/// Optional scan-time overrides sent from UI or CLI.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ScanOptions {
    pub categories: Option<Vec<Category>>,
    pub roots: Option<Vec<PathBuf>>,
    pub active_days: Option<u32>,
}

impl ScanOptions {
    /// Resolves effective enabled categories, falling back to `AppConfig`.
    pub fn effective_categories(&self, config: &AppConfig) -> Vec<Category> {
        self.categories
            .clone()
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| {
                if config.enabled_categories.is_empty() {
                    Category::all()
                } else {
                    config.enabled_categories.clone()
                }
            })
    }

    /// Resolves effective workspace scan roots, falling back to `AppConfig`.
    pub fn effective_roots(&self, config: &AppConfig) -> Vec<PathBuf> {
        self.roots
            .clone()
            .unwrap_or_else(|| config.scan_roots.clone())
    }

    /// Resolves effective active-days threshold, falling back to `AppConfig`.
    pub fn effective_active_days(&self, config: &AppConfig) -> u32 {
        self.active_days.unwrap_or(config.active_days_threshold)
    }
}

/// Raw discovery item produced by `cleaner-rules` before sizing and safety evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleCandidate {
    pub rule_id: String,
    pub name: String,
    pub category: Category,
    pub risk_tier: RiskTier,
    pub path: PathBuf,
    pub display_path: Option<String>,
    pub project_root: Option<PathBuf>,
    pub scan_root: Option<PathBuf>,
    pub tags: Vec<String>,
    pub strategy: CleanStrategy,
    pub active_process_names: Vec<String>,
    pub cow_capable: bool,
    pub hardlink_heavy: bool,
    pub precomputed_size: Option<SizeBreakdown>,
    pub precomputed_mtime_ms: Option<i64>,
    pub is_virtual: bool,
    pub deduplicate_key: Option<String>,
    pub selected_by_default: Option<bool>,
    /// Lower number wins ownership during canonical-path deduplication (default: 100).
    pub priority: u8,
}

impl RuleCandidate {
    pub fn new(
        rule_id: impl Into<String>,
        name: impl Into<String>,
        category: Category,
        risk_tier: RiskTier,
        path: impl Into<PathBuf>,
        strategy: CleanStrategy,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            name: name.into(),
            category,
            risk_tier,
            path: path.into(),
            display_path: None,
            project_root: None,
            scan_root: None,
            tags: Vec::new(),
            strategy,
            active_process_names: Vec::new(),
            cow_capable: false,
            hardlink_heavy: false,
            precomputed_size: None,
            precomputed_mtime_ms: None,
            is_virtual: false,
            deduplicate_key: None,
            selected_by_default: None,
            priority: 100,
        }
    }

    pub fn with_display_path(mut self, display_path: impl Into<String>) -> Self {
        self.display_path = Some(display_path.into());
        self
    }

    pub fn with_project_root(mut self, project_root: impl Into<PathBuf>) -> Self {
        self.project_root = Some(project_root.into());
        self
    }

    pub fn with_scan_root(mut self, scan_root: impl Into<PathBuf>) -> Self {
        self.scan_root = Some(scan_root.into());
        self
    }

    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.tags = tags.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_active_processes<I, S>(mut self, procs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.active_process_names = procs.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_cow_capable(mut self, cow_capable: bool) -> Self {
        self.cow_capable = cow_capable;
        self
    }

    pub fn with_hardlink_heavy(mut self, hardlink_heavy: bool) -> Self {
        self.hardlink_heavy = hardlink_heavy;
        self
    }

    pub fn with_precomputed_size(mut self, size: SizeBreakdown) -> Self {
        self.precomputed_size = Some(size);
        self
    }

    pub fn with_precomputed_mtime_ms(mut self, mtime_ms: i64) -> Self {
        self.precomputed_mtime_ms = Some(mtime_ms);
        self
    }

    pub fn with_virtual(mut self, is_virtual: bool) -> Self {
        self.is_virtual = is_virtual;
        self
    }

    pub fn with_deduplicate_key(mut self, key: impl Into<String>) -> Self {
        self.deduplicate_key = Some(key.into());
        self
    }

    pub fn with_selected_by_default(mut self, selected: bool) -> Self {
        self.selected_by_default = Some(selected);
        self
    }

    pub fn with_priority(mut self, priority: u8) -> Self {
        self.priority = priority;
        self
    }
}

/// Shared context passed into discovery rules.
pub struct DiscoveryContext<'a> {
    pub paths: &'a dyn PathProvider,
    pub config: &'a AppConfig,
    pub options: &'a ScanOptions,
    pub mount_guard: &'a MountGuard,
    pub cancel: &'a Arc<AtomicBool>,
}

/// Discovery rule trait implemented by `cleaner-rules`.
pub trait RuleDetector: Send + Sync {
    fn id(&self) -> &str;
    fn category(&self) -> Category;
    fn detect(&self, ctx: &DiscoveryContext<'_>) -> Vec<RuleCandidate>;
}

/// Safety evaluator hook invoked by `ScanCoordinator` for each measured candidate.
/// Implemented in production by `cleaner-safety`.
pub trait SafetyEvaluator: Send + Sync {
    fn evaluate(
        &self,
        candidate: &RuleCandidate,
        size: &SizeBreakdown,
        last_modified_ms: i64,
    ) -> SafetyDecision;
}

/// Permissive evaluator used by `cleaner-core` unit tests when testing sizing/dedup independently.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllEvaluator;

impl SafetyEvaluator for AllowAllEvaluator {
    fn evaluate(
        &self,
        _candidate: &RuleCandidate,
        _size: &SizeBreakdown,
        _last_modified_ms: i64,
    ) -> SafetyDecision {
        SafetyDecision::allow()
    }
}

/// Performs canonical single-owner deduplication so overlapping rules (e.g., `npm/_npx`
/// and `mcp` temp server cache) never double-count the same canonical path.
///
/// - Lower `priority` wins ownership (tie-breaker: first candidate encountered).
/// - Unique `tags` and `active_process_names` from deduplicated siblings are merged
///   onto the winning owner so UI filters (such as `"mcp"`) continue to match.
pub fn deduplicate_candidates(candidates: Vec<RuleCandidate>) -> Vec<RuleCandidate> {
    let mut owners: Vec<RuleCandidate> = Vec::with_capacity(candidates.len());
    let mut index_by_key: HashMap<String, usize> = HashMap::with_capacity(candidates.len());

    for candidate in candidates {
        let key = canonical_dedup_key(&candidate);
        if let Some(&existing_idx) = index_by_key.get(&key) {
            let existing = &mut owners[existing_idx];
            if candidate.priority < existing.priority {
                // Incoming candidate has higher priority: promote it while preserving merged tags/procs.
                let old = std::mem::replace(existing, candidate);
                merge_unique_strings(&mut existing.tags, old.tags);
                merge_unique_strings(&mut existing.active_process_names, old.active_process_names);
                existing.cow_capable |= old.cow_capable;
                existing.hardlink_heavy |= old.hardlink_heavy;
            } else {
                merge_unique_strings(&mut existing.tags, candidate.tags);
                merge_unique_strings(
                    &mut existing.active_process_names,
                    candidate.active_process_names,
                );
                existing.cow_capable |= candidate.cow_capable;
                existing.hardlink_heavy |= candidate.hardlink_heavy;
            }
        } else {
            let idx = owners.len();
            index_by_key.insert(key, idx);
            owners.push(candidate);
        }
    }

    owners
}

fn canonical_dedup_key(candidate: &RuleCandidate) -> String {
    if let Some(ref explicit) = candidate.deduplicate_key {
        return format!("key:{explicit}");
    }
    if candidate.is_virtual {
        return format!(
            "virtual:{}:{}",
            candidate.rule_id,
            candidate.path.to_string_lossy()
        );
    }
    let resolved = dunce::canonicalize(&candidate.path).unwrap_or_else(|_| {
        // Fallback when path doesn't exist or cannot be canonicalized: normalize parent if possible.
        if let (Some(parent), Some(name)) = (candidate.path.parent(), candidate.path.file_name())
            && let Ok(canon_parent) = dunce::canonicalize(parent)
        {
            return canon_parent.join(name);
        }
        candidate.path.clone()
    });
    format!("path:{}", resolved.to_string_lossy())
}

fn merge_unique_strings(target: &mut Vec<String>, incoming: Vec<String>) {
    for val in incoming {
        if !target.iter().any(|existing| existing == &val) {
            target.push(val);
        }
    }
}

/// Formats a filesystem path cleanly for display, stripping Windows `\\?\` prefixes
/// via `dunce::simplified` and contracting the user's home directory to `~`.
pub fn shorten_display_path(path: &Path, home: Option<&Path>) -> String {
    let simplified = dunce::simplified(path);
    if let Some(home_dir) = home {
        let home_simplified = dunce::simplified(home_dir);
        if let Ok(rel) = simplified.strip_prefix(home_simplified) {
            if rel.as_os_str().is_empty() {
                return "~".to_string();
            }
            return format!("~{}{}", std::path::MAIN_SEPARATOR, rel.display());
        }
    }
    simplified.to_string_lossy().into_owned()
}

/// Multi-threaded directory walker helper backed by `ignore::WalkBuilder::build_parallel()`
/// configured with `standard_filters(false)`, `follow_links(false)`, `same_file_system(true)`,
/// `MountGuard` enforcement, and `Arc<AtomicBool>` cancellation.
pub fn walk_root_parallel<F>(
    root: &Path,
    mount_guard: &MountGuard,
    cancel: &Arc<AtomicBool>,
    max_depth: Option<usize>,
    visitor: F,
) -> CoreResult<Vec<String>>
where
    F: Fn(&ignore::DirEntry) -> WalkState + Send + Sync,
{
    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }
    if mount_guard.is_forbidden_mount(root) {
        return Ok(Vec::new());
    }

    let root_meta = match std::fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            return Ok(vec![dunce::simplified(root).to_string_lossy().into_owned()]);
        }
        Err(_) => return Ok(Vec::new()),
    };
    let root_dev = MountGuard::device_id(&root_meta);

    let mut builder = WalkBuilder::new(root);
    builder
        .standard_filters(false)
        .hidden(false)
        .parents(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .ignore(false)
        .follow_links(false)
        .same_file_system(true);
    if let Some(depth) = max_depth {
        builder.max_depth(Some(depth));
    }

    let skipped_permissions: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let visitor_ref = &visitor;
    let skipped_ref = &skipped_permissions;

    builder.build_parallel().run(|| {
        Box::new(move |entry_res| {
            if cancel.load(Ordering::Relaxed) {
                return WalkState::Quit;
            }
            match entry_res {
                Ok(entry) => {
                    if entry.depth() > 0 {
                        if entry.file_type().is_some_and(|ft| ft.is_symlink()) {
                            return WalkState::Skip;
                        }
                        if mount_guard.is_forbidden_mount(entry.path()) {
                            return WalkState::Skip;
                        }
                        if entry.file_type().is_some_and(|ft| ft.is_dir())
                            && let Ok(meta) = entry.metadata()
                            && !MountGuard::same_device(root_dev, MountGuard::device_id(&meta))
                        {
                            return WalkState::Skip;
                        }
                    }
                    visitor_ref(&entry)
                }
                Err(err) => {
                    if let Some(io_err) = err.io_error()
                        && io_err.kind() == std::io::ErrorKind::PermissionDenied
                        && let Ok(mut guard) = skipped_ref.lock()
                    {
                        guard.push(err.to_string());
                    }
                    WalkState::Continue
                }
            }
        })
    });

    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    Ok(skipped_permissions.into_inner().unwrap_or_default())
}

/// Internal pair holding a finalized `ScanItem` alongside its multi-link inode refs
/// so `ScanCoordinator` can compute exact cross-item reconciled totals.
struct MeasuredScanItem {
    item: ScanItem,
    multi_link_inodes: Vec<ItemInodeRef>,
    skipped_permissions: Vec<String>,
    cloud_placeholders_skipped: u64,
}

/// Full output of a scan pass including per-item multi-link inode references so callers
/// (such as `src-tauri` after cleanup pruning) can preserve exact cross-item hardlink
/// reconciliation via [`recompute_report_aggregates_with_inodes`].
#[derive(Debug, Clone)]
pub struct ScanRunOutput {
    pub report: ScanReport,
    pub item_inode_refs: HashMap<String, Vec<ItemInodeRef>>,
}

/// Coordinates canonical candidate deduplication, parallel measurement (`rayon`),
/// safety evaluation, live `ScanEvent` streaming, and cross-item hardlink reconciliation.
pub struct ScanCoordinator;

impl ScanCoordinator {
    /// Runs the full measurement, safety evaluation, and aggregation pipeline on discovered candidates.
    #[allow(clippy::too_many_arguments)]
    pub fn run(
        candidates: Vec<RuleCandidate>,
        options: &ScanOptions,
        config: &AppConfig,
        paths: &dyn PathProvider,
        evaluator: &dyn SafetyEvaluator,
        sink: &dyn ScanProgressSink,
        cancel: &Arc<AtomicBool>,
        clock: &dyn Clock,
        mount_guard: &MountGuard,
    ) -> CoreResult<ScanReport> {
        Self::run_with_inodes(
            candidates,
            options,
            config,
            paths,
            evaluator,
            sink,
            cancel,
            clock,
            mount_guard,
        )
        .map(|out| out.report)
    }

    /// Runs the full measurement, safety evaluation, and aggregation pipeline and also returns
    /// per-item multi-link inode references keyed by `ScanItem.id`.
    #[allow(clippy::too_many_arguments)]
    pub fn run_with_inodes(
        candidates: Vec<RuleCandidate>,
        options: &ScanOptions,
        config: &AppConfig,
        paths: &dyn PathProvider,
        evaluator: &dyn SafetyEvaluator,
        sink: &dyn ScanProgressSink,
        cancel: &Arc<AtomicBool>,
        clock: &dyn Clock,
        mount_guard: &MountGuard,
    ) -> CoreResult<ScanRunOutput> {
        let scan_id = Uuid::new_v4().to_string();
        let started_at = clock.now_rfc3339();
        let started_instant = Instant::now();

        sink.on_event(ScanEvent::Started {
            scan_id: scan_id.clone(),
        });

        if cancel.load(Ordering::Relaxed) {
            sink.on_event(ScanEvent::Cancelled);
            return Err(CoreError::Cancelled);
        }

        let enabled_set: HashSet<Category> =
            options.effective_categories(config).into_iter().collect();

        let filtered: Vec<RuleCandidate> = candidates
            .into_iter()
            .filter(|c| enabled_set.contains(&c.category))
            .collect();

        let deduped = deduplicate_candidates(filtered);
        let home_dir = paths.home_dir();
        let tracker = InodeTracker::new();
        let scanned_entries = AtomicU64::new(0);
        let found_items = AtomicU64::new(0);
        let found_reclaimable_bytes = AtomicU64::new(0);
        let found_physical_bytes = AtomicU64::new(0);
        let last_walk_progress_ms = AtomicU64::new(0);
        let last_walk_progress_entries = AtomicU64::new(0);
        let emit_lock = Mutex::new(());
        let min_interval_ms =
            u64::try_from(MEASURE_PROGRESS_MIN_INTERVAL.as_millis()).unwrap_or(60);

        let walk_progress_cb = |entries: u64, current_path: &Path| {
            let elapsed_ms =
                u64::try_from(started_instant.elapsed().as_millis()).unwrap_or(u64::MAX);
            let prev_ms = last_walk_progress_ms.load(Ordering::Relaxed);
            let prev_entries = last_walk_progress_entries.load(Ordering::Relaxed);
            if elapsed_ms.saturating_sub(prev_ms) < min_interval_ms
                && entries.saturating_sub(prev_entries) < MEASURE_PROGRESS_ENTRY_STRIDE
            {
                return;
            }
            let display = shorten_display_path(current_path, home_dir.as_deref());
            if let Ok(_guard) = emit_lock.lock() {
                let cur_entries = scanned_entries.load(Ordering::Relaxed);
                let locked_prev_ms = last_walk_progress_ms.load(Ordering::Relaxed);
                let locked_prev_entries = last_walk_progress_entries.load(Ordering::Relaxed);
                if elapsed_ms.saturating_sub(locked_prev_ms) < min_interval_ms
                    && cur_entries.saturating_sub(locked_prev_entries)
                        < MEASURE_PROGRESS_ENTRY_STRIDE
                {
                    return;
                }
                last_walk_progress_ms.store(elapsed_ms, Ordering::Relaxed);
                last_walk_progress_entries.store(cur_entries, Ordering::Relaxed);
                sink.on_event(ScanEvent::Progress {
                    scanned_entries: cur_entries,
                    found_items: found_items.load(Ordering::Relaxed),
                    current_path: display,
                    found_reclaimable_bytes: found_reclaimable_bytes.load(Ordering::Relaxed),
                    found_physical_bytes: found_physical_bytes.load(Ordering::Relaxed),
                });
            }
        };

        let measured_results: Vec<CoreResult<Option<MeasuredScanItem>>> =
            deduped
                .into_par_iter()
                .map(|candidate| {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(CoreError::Cancelled);
                    }

                    let display_path = candidate.display_path.clone().unwrap_or_else(|| {
                        shorten_display_path(&candidate.path, home_dir.as_deref())
                    });

                    let (
                        size,
                        last_modified_ms,
                        skipped_permissions,
                        cloud_skipped,
                        multi_link_inodes,
                    ) = if let Some(precomputed) = candidate.precomputed_size {
                        let mtime = candidate.precomputed_mtime_ms.unwrap_or_else(|| {
                            std::fs::symlink_metadata(&candidate.path)
                                .map(|m| crate::size::metadata_mtime_ms(&m))
                                .unwrap_or(0)
                        });
                        scanned_entries.fetch_add(1, Ordering::Relaxed);
                        (precomputed, mtime, Vec::new(), 0u64, Vec::new())
                    } else if candidate.is_virtual {
                        scanned_entries.fetch_add(1, Ordering::Relaxed);
                        (
                            SizeBreakdown::default(),
                            candidate.precomputed_mtime_ms.unwrap_or(0),
                            Vec::new(),
                            0u64,
                            Vec::new(),
                        )
                    } else {
                        let opts = MeasureOptions {
                            mount_guard: Some(mount_guard),
                            cow_estimated: candidate.cow_capable,
                            hardlink_heavy: candidate.hardlink_heavy,
                            cancel: Some(cancel.as_ref()),
                            progress_counter: Some(&scanned_entries),
                            progress_callback: Some(&walk_progress_cb),
                        };
                        let m = measure_path(&candidate.path, &tracker, &opts)?;
                        (
                            m.size,
                            candidate.precomputed_mtime_ms.unwrap_or(m.last_modified_ms),
                            m.skipped_permissions,
                            m.cloud_placeholders_skipped,
                            m.multi_link_inodes,
                        )
                    };

                    if cancel.load(Ordering::Relaxed) {
                        return Err(CoreError::Cancelled);
                    }

                    for perm_path in &skipped_permissions {
                        sink.on_event(ScanEvent::PermissionSkipped {
                            path: perm_path.clone(),
                        });
                    }

                    let safety = evaluator.evaluate(&candidate, &size, last_modified_ms);
                    let selected_by_default = compute_default_selection(&candidate, &safety);
                    let mut item_size = size;
                    if !is_reclaimable_item(&candidate.strategy, safety.status) {
                        item_size.reclaimable_now_bytes = 0;
                    }

                    let item = ScanItem {
                        id: Uuid::new_v4().to_string(),
                        rule_id: candidate.rule_id,
                        name: candidate.name,
                        category: candidate.category,
                        risk_tier: candidate.risk_tier,
                        path: candidate.path,
                        display_path: display_path.clone(),
                        project_root: candidate.project_root,
                        tags: candidate.tags,
                        active_process_names: candidate.active_process_names,
                        size: item_size,
                        last_modified_ms,
                        strategy: candidate.strategy,
                        safety,
                        selected_by_default,
                    };

                    // Serialize `ItemFound` + cumulative `Progress` emission so streaming counters
                    // (`scanned_entries`, `found_items`, `found_reclaimable_bytes`,
                    // `found_physical_bytes`) remain strictly monotonically non-decreasing
                    // across parallel rayon workers.
                    if let Ok(_guard) = emit_lock.lock() {
                        let total_found = found_items.fetch_add(1, Ordering::Relaxed) + 1;
                        let total_reclaim = found_reclaimable_bytes
                            .fetch_add(item.size.reclaimable_now_bytes, Ordering::Relaxed)
                            .saturating_add(item.size.reclaimable_now_bytes);
                        let total_phys = found_physical_bytes
                            .fetch_add(item.size.physical_bytes, Ordering::Relaxed)
                            .saturating_add(item.size.physical_bytes);
                        let cur_entries = scanned_entries.load(Ordering::Relaxed);

                        sink.on_event(ScanEvent::ItemFound { item: item.clone() });
                        sink.on_event(ScanEvent::Progress {
                            scanned_entries: cur_entries,
                            found_items: total_found,
                            current_path: display_path,
                            found_reclaimable_bytes: total_reclaim,
                            found_physical_bytes: total_phys,
                        });
                    }

                    Ok(Some(MeasuredScanItem {
                        item,
                        multi_link_inodes,
                        skipped_permissions,
                        cloud_placeholders_skipped: cloud_skipped,
                    }))
                })
                .collect();

        let mut measured_items = Vec::with_capacity(measured_results.len());
        let mut skipped_permissions_set: HashSet<String> = HashSet::new();
        let mut skipped_permissions: Vec<String> = Vec::new();
        let mut total_cloud_placeholders: u64 = 0;

        for res in measured_results {
            match res {
                Ok(Some(mut measured)) => {
                    for p in measured.skipped_permissions.drain(..) {
                        if skipped_permissions_set.insert(p.clone()) {
                            skipped_permissions.push(p);
                        }
                    }
                    total_cloud_placeholders = total_cloud_placeholders
                        .saturating_add(measured.cloud_placeholders_skipped);
                    measured_items.push(measured);
                }
                Ok(None) => {}
                Err(CoreError::Cancelled) => {
                    sink.on_event(ScanEvent::Cancelled);
                    return Err(CoreError::Cancelled);
                }
                Err(other) => return Err(other),
            }
        }

        if cancel.load(Ordering::Relaxed) {
            sink.on_event(ScanEvent::Cancelled);
            return Err(CoreError::Cancelled);
        }

        // Deterministic sort: largest physical footprint first, then path ascending.
        measured_items.sort_by(|a, b| {
            b.item
                .size
                .physical_bytes
                .cmp(&a.item.size.physical_bytes)
                .then_with(|| a.item.path.cmp(&b.item.path))
        });

        let mut item_inode_refs: HashMap<String, Vec<ItemInodeRef>> = HashMap::new();
        let mut items: Vec<ScanItem> = Vec::with_capacity(measured_items.len());
        for measured in measured_items {
            if !measured.multi_link_inodes.is_empty() {
                item_inode_refs.insert(measured.item.id.clone(), measured.multi_link_inodes);
            }
            items.push(measured.item);
        }

        let mut warnings = Vec::new();
        if total_cloud_placeholders > 0 {
            warnings.push(format!(
                "Skipped {total_cloud_placeholders} cloud-evicted placeholder file(s) without triggering downloads."
            ));
        }

        skipped_permissions.sort();

        let completed_at = clock.now_rfc3339();
        let duration_ms = u64::try_from(started_instant.elapsed().as_millis()).unwrap_or(u64::MAX);

        let mut report = ScanReport {
            scan_id,
            started_at,
            completed_at,
            duration_ms,
            totals: SizeBreakdown::default(),
            categories: Vec::new(),
            items,
            skipped_permissions,
            warnings,
        };
        recompute_report_aggregates_with_inodes(&mut report, &item_inode_refs);

        sink.on_event(ScanEvent::Completed {
            report: report.clone(),
        });

        Ok(ScanRunOutput {
            report,
            item_inode_refs,
        })
    }
}

/// Recomputes `report.totals` and `report.categories` after items are pruned or updated
/// (for example after cleanup execution or whitelist edits), preserving exact cross-item
/// hardlink reconciliation using `item_inode_refs` keyed by `ScanItem.id`.
pub fn recompute_report_aggregates_with_inodes(
    report: &mut ScanReport,
    item_inode_refs: &HashMap<String, Vec<ItemInodeRef>>,
) {
    let empty: &[ItemInodeRef] = &[];
    let item_pairs: Vec<(&ScanItem, &[ItemInodeRef])> = report
        .items
        .iter()
        .map(|item| {
            let refs = item_inode_refs
                .get(&item.id)
                .map(Vec::as_slice)
                .unwrap_or(empty);
            (item, refs)
        })
        .collect();

    // Reconcile global totals across all items (honest cross-item hardlink deduplication).
    // Physical/logical footprints include all discovered items, while `reclaimable_now_bytes`
    // and `shared_hardlink_bytes` reconcile strictly across non-blocked, actionable items.
    report.totals = reconcile_items_subset(item_pairs.iter().copied());

    // Reconcile per-category summaries in canonical 4-category order.
    report.categories = Category::all()
        .into_iter()
        .map(|cat| {
            let mut count = 0usize;
            let cat_items: Vec<(&ScanItem, &[ItemInodeRef])> = item_pairs
                .iter()
                .copied()
                .filter(|(item, _)| item.category == cat)
                .inspect(|_| count += 1)
                .collect();
            let cat_reconciled = reconcile_items_subset(cat_items.into_iter());
            CategorySummary {
                category: cat,
                item_count: count,
                physical_bytes: cat_reconciled.physical_bytes,
                reclaimable_now_bytes: cat_reconciled.reclaimable_now_bytes,
                shared_hardlink_bytes: cat_reconciled.shared_hardlink_bytes,
            }
        })
        .collect();
}

fn is_reclaimable_item(strategy: &CleanStrategy, status: SafetyStatus) -> bool {
    status != SafetyStatus::Block
        && !matches!(
            strategy,
            CleanStrategy::AdvisoryOnly { .. } | CleanStrategy::VacuumOffline { .. }
        )
}

fn reconcile_items_subset<'a>(
    items: impl Iterator<Item = (&'a ScanItem, &'a [ItemInodeRef])> + Clone,
) -> SizeBreakdown {
    let all = reconcile_item_sizes(items.clone().map(|(item, refs)| (&item.size, refs)));
    let reclaimable = reconcile_item_sizes(
        items
            .filter(|(item, _)| is_reclaimable_item(&item.strategy, item.safety.status))
            .map(|(item, refs)| (&item.size, refs)),
    );
    SizeBreakdown {
        physical_bytes: all.physical_bytes,
        logical_bytes: all.logical_bytes,
        reclaimable_now_bytes: reclaimable.reclaimable_now_bytes,
        shared_hardlink_bytes: reclaimable.shared_hardlink_bytes,
        cow_estimated: all.cow_estimated,
        file_count: all.file_count,
    }
}

fn compute_default_selection(candidate: &RuleCandidate, safety: &SafetyDecision) -> bool {
    if safety.status != SafetyStatus::Allow {
        return false;
    }
    if let Some(explicit) = candidate.selected_by_default {
        return explicit;
    }
    candidate.risk_tier == RiskTier::SafeRebuildable
        && matches!(candidate.strategy, CleanStrategy::Trash)
}
