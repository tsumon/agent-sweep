pub mod config;
pub mod error;
pub mod model;
pub mod progress;
pub mod scanner;
pub mod size;

pub use config::{
    APP_NAME, APP_ORGANIZATION, APP_QUALIFIER, CONFIG_FILE_NAME, DEFAULT_ACTIVE_DAYS_THRESHOLD,
    detect_default_scan_roots, is_forbidden_scan_root,
};
pub use error::{CoreError, CoreResult};
pub use model::{
    AppConfig, AuditEntry, Category, CategorySummary, CleanStrategy, DeleteMode, DiskVolumeInfo,
    DoctorNotice, DoctorReport, DoctorToolStatus, ExecutionItemResult, ExecutionItemStatus,
    ExecutionReport, PlanItem, PlanManifest, RiskTier, SafetyDecision, SafetyReason, SafetyStatus,
    ScanEvent, ScanItem, ScanReport, SizeBreakdown, UndoReport, sha256_hex,
};
pub use progress::{CallbackSink, CollectingSink, NoopSink, ScanProgressSink};
pub use scanner::{
    AllowAllEvaluator, Clock, DiscoveryContext, FixedClock, PathProvider, RealPathProvider,
    RuleCandidate, RuleDetector, SafetyEvaluator, ScanCoordinator, ScanOptions, StaticPathProvider,
    SystemClock, deduplicate_candidates, shorten_display_path, walk_root_parallel,
};
pub use size::{
    InodeEntry, InodeTracker, ItemInodeRef, ItemMeasurement, MACOS_SF_DATALESS, MACOS_SF_IMMUTABLE,
    MACOS_SF_NOUNLINK, MACOS_SF_RESTRICTED, MACOS_UF_IMMUTABLE, MeasureOptions, MountEntry,
    MountGuard, WIN_FILE_ATTRIBUTE_OFFLINE, WIN_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
    WIN_FILE_ATTRIBUTE_RECALL_ON_OPEN, WIN_FILE_ATTRIBUTE_REPARSE_POINT, file_identity,
    has_macos_immutable_or_sip_flags, is_cloud_placeholder, is_forbidden_fs_type,
    is_icloud_placeholder_name, is_symlink_or_reparse_point, measure_path, metadata_mtime_ms,
    parse_mountinfo, physical_file_size, reconcile_item_sizes,
};
