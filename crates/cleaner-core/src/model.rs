use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::CoreResult;

/// Top-level cleanup category shown in both Desktop UI and CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Category {
    AgentData,
    ProjectBuilds,
    ToolCaches,
    ModelsDocker,
}

impl Category {
    /// Returns all 4 categories in canonical display order.
    pub fn all() -> Vec<Category> {
        vec![
            Category::AgentData,
            Category::ProjectBuilds,
            Category::ToolCaches,
            Category::ModelsDocker,
        ]
    }
}

/// Risk tier governing default selection and confirmation UX.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RiskTier {
    /// T1: caches, build outputs, logs; safely auto-recreated.
    SafeRebuildable,
    /// T2: transcripts, checkpoints, undo snapshots, local file history.
    CautionHistory,
    /// T3: multi-GB LLM weights, Docker volumes/images, git worktrees.
    HighRiskExternal,
}

/// Safety evaluation verdict produced by the 7-stage protection pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SafetyStatus {
    Allow,
    Warn,
    Block,
}

/// Execution deletion mode selected by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DeleteMode {
    Trash,
    Permanent,
}

/// Strategy used to clean or advise on a discovered target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum CleanStrategy {
    Trash,
    PermanentOptIn,
    DelegateCli {
        program: String,
        args: Vec<String>,
        preview_cmd: String,
    },
    VacuumOffline {
        guidance_key: String,
    },
    AdvisoryOnly {
        guidance_key: String,
    },
}

/// Honest disk footprint breakdown distinguishing real reclaimable space
/// from shared hardlinks, sparse logical size, and APFS CoW estimates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SizeBreakdown {
    pub physical_bytes: u64,
    pub logical_bytes: u64,
    pub reclaimable_now_bytes: u64,
    pub shared_hardlink_bytes: u64,
    pub cow_estimated: bool,
    pub file_count: u64,
}

impl SizeBreakdown {
    /// Adds another non-overlapping size breakdown directly.
    /// For items that may share hardlinks across items, prefer `size::reconcile_item_sizes`.
    pub fn add_plain(&mut self, other: &SizeBreakdown) {
        self.physical_bytes = self.physical_bytes.saturating_add(other.physical_bytes);
        self.logical_bytes = self.logical_bytes.saturating_add(other.logical_bytes);
        self.reclaimable_now_bytes = self
            .reclaimable_now_bytes
            .saturating_add(other.reclaimable_now_bytes);
        self.shared_hardlink_bytes = self
            .shared_hardlink_bytes
            .saturating_add(other.shared_hardlink_bytes);
        self.cow_estimated |= other.cow_estimated;
        self.file_count = self.file_count.saturating_add(other.file_count);
    }
}

/// Structured explanation for a safety warning or block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafetyReason {
    pub code: String,
    pub message: String,
    pub detail: Option<String>,
}

impl SafetyReason {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            detail: None,
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

/// Result of a single stage in the 7-stage fail-closed safety pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafetyStageCheck {
    pub stage: u8,
    pub key: String,
    pub status: SafetyStatus,
    #[serde(default)]
    pub reason_codes: Vec<String>,
}

impl SafetyStageCheck {
    pub fn new(
        stage: u8,
        key: impl Into<String>,
        status: SafetyStatus,
        reason_codes: Vec<String>,
    ) -> Self {
        Self {
            stage,
            key: key.into(),
            status,
            reason_codes,
        }
    }

    pub fn pass(stage: u8, key: impl Into<String>) -> Self {
        Self::new(stage, key, SafetyStatus::Allow, Vec::new())
    }
}

/// Result of evaluating a candidate against the protection engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafetyDecision {
    pub status: SafetyStatus,
    pub reasons: Vec<SafetyReason>,
    #[serde(default)]
    pub stages: Vec<SafetyStageCheck>,
}

impl Default for SafetyDecision {
    fn default() -> Self {
        Self::allow()
    }
}

impl SafetyDecision {
    pub fn allow() -> Self {
        Self {
            status: SafetyStatus::Allow,
            reasons: Vec::new(),
            stages: Vec::new(),
        }
    }

    pub fn warn(reasons: Vec<SafetyReason>) -> Self {
        Self {
            status: SafetyStatus::Warn,
            reasons,
            stages: Vec::new(),
        }
    }

    pub fn block(reasons: Vec<SafetyReason>) -> Self {
        Self {
            status: SafetyStatus::Block,
            reasons,
            stages: Vec::new(),
        }
    }

    pub fn with_stages(mut self, stages: Vec<SafetyStageCheck>) -> Self {
        self.stages = stages;
        self
    }

    pub fn is_blocked(&self) -> bool {
        self.status == SafetyStatus::Block
    }

    pub fn is_allowed(&self) -> bool {
        self.status == SafetyStatus::Allow
    }

    /// Merges another decision, escalating status (`Allow < Warn < Block`), appending reasons,
    /// and reconciling any stage breakdowns.
    pub fn merge(&mut self, other: SafetyDecision) {
        if other.status > self.status {
            self.status = other.status;
        }
        self.reasons.extend(other.reasons);
        if self.stages.is_empty() {
            self.stages = other.stages;
        } else if !other.stages.is_empty() {
            let mut appended = false;
            for incoming in other.stages {
                if let Some(existing) = self.stages.iter_mut().find(|s| s.stage == incoming.stage) {
                    if incoming.status > existing.status {
                        existing.status = incoming.status;
                    }
                    for code in incoming.reason_codes {
                        if !existing.reason_codes.iter().any(|c| c == &code) {
                            existing.reason_codes.push(code);
                        }
                    }
                } else {
                    self.stages.push(incoming);
                    appended = true;
                }
            }
            if appended {
                self.stages.sort_by_key(|s| s.stage);
            }
        }
    }

    pub fn push_warn(&mut self, reason: SafetyReason) {
        if self.status < SafetyStatus::Warn {
            self.status = SafetyStatus::Warn;
        }
        self.reasons.push(reason);
    }

    pub fn push_block(&mut self, reason: SafetyReason) {
        self.status = SafetyStatus::Block;
        self.reasons.push(reason);
    }
}

/// Single discovered cleanup candidate with computed size and safety verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanItem {
    pub id: String,
    pub rule_id: String,
    pub name: String,
    pub category: Category,
    pub risk_tier: RiskTier,
    pub path: PathBuf,
    pub display_path: String,
    pub project_root: Option<PathBuf>,
    pub tags: Vec<String>,
    #[serde(default)]
    pub active_process_names: Vec<String>,
    pub size: SizeBreakdown,
    pub last_modified_ms: i64,
    pub strategy: CleanStrategy,
    pub safety: SafetyDecision,
    pub selected_by_default: bool,
}

/// Per-category aggregate numbers displayed in the dashboard summary cards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CategorySummary {
    pub category: Category,
    pub item_count: usize,
    pub physical_bytes: u64,
    pub reclaimable_now_bytes: u64,
    pub shared_hardlink_bytes: u64,
}

/// Complete output of a scan pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanReport {
    pub scan_id: String,
    pub started_at: String,
    pub completed_at: String,
    pub duration_ms: u64,
    pub totals: SizeBreakdown,
    pub categories: Vec<CategorySummary>,
    pub items: Vec<ScanItem>,
    pub skipped_permissions: Vec<String>,
    pub warnings: Vec<String>,
}

/// Streaming events emitted over Tauri IPC `Channel<ScanEvent>` or CLI progress sinks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "event",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ScanEvent {
    Started {
        scan_id: String,
    },
    Progress {
        scanned_entries: u64,
        found_items: u64,
        current_path: String,
        #[serde(default)]
        found_reclaimable_bytes: u64,
        #[serde(default)]
        found_physical_bytes: u64,
    },
    ItemFound {
        item: ScanItem,
    },
    PermissionSkipped {
        path: String,
    },
    Completed {
        report: ScanReport,
    },
    Cancelled,
}

/// Single item pinned inside a Dry-Run `PlanManifest` with TOCTOU identity fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanItem {
    pub item_id: String,
    pub canonical_path: PathBuf,
    pub rule_id: String,
    pub name: String,
    pub category: Category,
    pub risk_tier: RiskTier,
    #[serde(default)]
    pub project_root: Option<PathBuf>,
    #[serde(default)]
    pub active_process_names: Vec<String>,
    pub mode: DeleteMode,
    pub strategy: CleanStrategy,
    pub size: SizeBreakdown,
    pub expected_file_id: Option<(u64, u64)>,
    pub expected_mtime_ms: i64,
    pub safety: SafetyDecision,
}

/// Tamper-evident dry-run execution plan shared between GUI and CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanManifest {
    pub plan_id: String,
    pub created_at: String,
    pub app_version: String,
    pub config_hash: String,
    pub plan_sha256: String,
    pub mode: DeleteMode,
    pub items: Vec<PlanItem>,
    pub total_reclaimable_bytes: u64,
    pub total_shared_bytes: u64,
    pub blocked_count: usize,
    pub warning_count: usize,
}

impl PlanManifest {
    /// Computes the deterministic SHA-256 hex digest of this manifest with `plan_sha256` blanked.
    pub fn compute_sha256(&self) -> CoreResult<String> {
        let mut normalized = self.clone();
        normalized.plan_sha256.clear();
        let bytes = serde_json::to_vec(&normalized)?;
        Ok(sha256_hex(&bytes))
    }

    /// Recomputes and verifies that `self.plan_sha256` matches the manifest body.
    pub fn verify_sha256(&self) -> CoreResult<bool> {
        if self.plan_sha256.is_empty() {
            return Ok(false);
        }
        Ok(self.compute_sha256()? == self.plan_sha256)
    }
}

/// Outcome status for an individual executed plan item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ExecutionItemStatus {
    Trashed,
    Deleted,
    Delegated,
    Skipped,
    Failed,
}

/// Per-item execution outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionItemResult {
    pub item_id: String,
    pub path: String,
    pub status: ExecutionItemStatus,
    pub freed_bytes: u64,
    pub error: Option<String>,
    pub cli_output: Option<String>,
}

/// Aggregate result returned after executing a `PlanManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionReport {
    pub run_id: String,
    pub plan_id: String,
    pub completed_at: String,
    pub freed_bytes: u64,
    pub succeeded_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub results: Vec<ExecutionItemResult>,
}

/// Persisted user configuration stored as TOML and synced with the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppConfig {
    pub scan_roots: Vec<PathBuf>,
    pub active_days_threshold: u32,
    pub whitelist_paths: Vec<PathBuf>,
    pub whitelist_globs: Vec<String>,
    pub enabled_categories: Vec<Category>,
    pub language: String,
    pub theme: String,
}

/// External CLI tool availability reported by System Doctor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorToolStatus {
    pub name: String,
    pub available: bool,
    pub version: Option<String>,
}

/// Mounted volume capacity snapshot reported by System Doctor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskVolumeInfo {
    pub name: String,
    pub mount_point: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

/// Non-blocking platform or runtime advisory emitted by System Doctor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorNotice {
    pub code: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
}

/// Diagnostic snapshot covering OS permissions, CLIs, disk volumes, and advisories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorReport {
    pub os: String,
    pub arch: String,
    pub has_full_disk_access: Option<bool>,
    pub available_tools: Vec<DoctorToolStatus>,
    pub disk_volumes: Vec<DiskVolumeInfo>,
    pub notices: Vec<DoctorNotice>,
}

/// Single append-only JSONL audit journal entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub run_id: String,
    pub timestamp: String,
    pub action: String,
    pub path: String,
    pub rule_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<Category>,
    pub freed_bytes: u64,
    pub status: String,
    pub trashed_location: Option<String>,
    pub error: Option<String>,
}

/// Immediate child file or subdirectory summary returned by the read-only item inspector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChildEntryInfo {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    pub physical_bytes: u64,
    pub file_count: u64,
}

/// Bounded read-only breakdown of the largest immediate children inside a scanned item.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemChildrenReport {
    pub total_physical_bytes: u64,
    pub total_children_count: usize,
    pub truncated: bool,
    pub other_bytes: u64,
    pub other_count: usize,
    pub children: Vec<ChildEntryInfo>,
}

/// Single calendar-day bucket in the cumulative savings sparkline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DailySavingsPoint {
    pub date: String,
    pub freed_bytes: u64,
    pub run_count: usize,
}

/// Cumulative lifetime savings telemetry computed from the audit journal.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavingsStats {
    pub total_freed_bytes: u64,
    pub total_runs: usize,
    pub total_items_cleaned: usize,
    pub by_category: BTreeMap<Category, u64>,
    pub daily_series: Vec<DailySavingsPoint>,
}

impl SavingsStats {
    /// Returns an empty `SavingsStats` pre-seeded with `0` for every canonical `Category`.
    pub fn empty_with_categories() -> Self {
        let mut by_category = BTreeMap::new();
        for cat in Category::all() {
            by_category.insert(cat, 0);
        }
        Self {
            total_freed_bytes: 0,
            total_runs: 0,
            total_items_cleaned: 0,
            by_category,
            daily_series: Vec::new(),
        }
    }
}

/// Identifier for one of the four built-in Quick Cleanup Presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PresetId {
    SafeQuick,
    AiMediaLogs,
    StaleBuilds,
    DeepCaches,
}

impl PresetId {
    /// Returns all 4 presets in canonical display order.
    pub fn all() -> [PresetId; 4] {
        [
            PresetId::SafeQuick,
            PresetId::AiMediaLogs,
            PresetId::StaleBuilds,
            PresetId::DeepCaches,
        ]
    }

    /// Returns the kebab-case CLI slug for this preset.
    pub fn as_slug(self) -> &'static str {
        match self {
            PresetId::SafeQuick => "safe-quick",
            PresetId::AiMediaLogs => "ai-media-logs",
            PresetId::StaleBuilds => "stale-builds",
            PresetId::DeepCaches => "deep-caches",
        }
    }
}

/// Computed selection summary for a Quick Cleanup Preset over a `ScanReport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PresetSummary {
    pub id: PresetId,
    pub item_ids: Vec<String>,
    pub item_count: usize,
    pub reclaimable_bytes: u64,
    pub physical_bytes: u64,
    pub shared_hardlink_bytes: u64,
}

/// Summary returned after attempting to restore a previous run from Trash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UndoReport {
    pub restored_count: usize,
    pub failed_count: usize,
    pub messages: Vec<String>,
}

/// Computes lowercase hex-encoded SHA-256 digest of the given bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}
