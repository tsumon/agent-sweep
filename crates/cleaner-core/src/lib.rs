pub mod config;
pub mod error;
pub mod inspect;
pub mod model;
pub mod presets;
pub mod progress;
pub mod scanner;
pub mod size;

pub use config::{
    APP_NAME, APP_ORGANIZATION, APP_QUALIFIER, CONFIG_FILE_NAME, DEFAULT_ACTIVE_DAYS_THRESHOLD,
    detect_default_scan_roots, is_forbidden_scan_root,
};
pub use error::{CoreError, CoreResult};
pub use inspect::{
    DEFAULT_INSPECT_MAX_DEPTH, DEFAULT_INSPECT_MAX_ENTRIES, DEFAULT_INSPECT_TIMEOUT, InspectLimits,
    MAX_INSPECT_LIMIT, MIN_INSPECT_LIMIT, inspect_item_children, inspect_item_children_with_limits,
};
pub use model::{
    AppConfig, AuditEntry, Category, CategorySummary, ChildEntryInfo, CleanStrategy,
    DailySavingsPoint, DeleteMode, DiskVolumeInfo, DoctorNotice, DoctorReport, DoctorToolStatus,
    ExecutionItemResult, ExecutionItemStatus, ExecutionReport, ItemChildrenReport, PlanItem,
    PlanManifest, PresetId, PresetSummary, RiskTier, SafetyDecision, SafetyReason,
    SafetyStageCheck, SafetyStatus, SavingsStats, ScanEvent, ScanItem, ScanReport, SizeBreakdown,
    UndoReport, sha256_hex,
};
pub use presets::{evaluate_presets, is_selectable_preset_item, item_matches_preset, preset_by_id};
pub use progress::{CallbackSink, CollectingSink, NoopSink, ScanProgressSink};
pub use scanner::{
    AllowAllEvaluator, Clock, DiscoveryContext, FixedClock, PathProvider, RealPathProvider,
    RuleCandidate, RuleDetector, SafetyEvaluator, ScanCoordinator, ScanOptions, ScanRunOutput,
    StaticPathProvider, SystemClock, deduplicate_candidates,
    recompute_report_aggregates_with_inodes, shorten_display_path, walk_root_parallel,
};
pub use size::{
    InodeEntry, InodeTracker, ItemInodeRef, ItemMeasurement, MACOS_SF_DATALESS, MACOS_SF_IMMUTABLE,
    MACOS_SF_NOUNLINK, MACOS_SF_RESTRICTED, MACOS_UF_IMMUTABLE, MEASURE_PROGRESS_ENTRY_STRIDE,
    MEASURE_PROGRESS_MIN_INTERVAL, MeasureOptions, MeasureProgressCallback, MountEntry, MountGuard,
    WIN_FILE_ATTRIBUTE_OFFLINE, WIN_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
    WIN_FILE_ATTRIBUTE_RECALL_ON_OPEN, WIN_FILE_ATTRIBUTE_REPARSE_POINT, file_identity,
    has_macos_immutable_or_sip_flags, is_cloud_placeholder, is_forbidden_fs_type,
    is_icloud_placeholder_name, is_symlink_or_reparse_point, measure_path, metadata_mtime_ms,
    parse_mountinfo, physical_file_size, reconcile_item_sizes,
};
