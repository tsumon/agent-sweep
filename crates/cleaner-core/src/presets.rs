use std::str::FromStr;

use crate::error::CoreError;
use crate::model::{
    Category, CleanStrategy, PresetId, PresetSummary, RiskTier, SafetyStatus, ScanItem, ScanReport,
};

impl FromStr for PresetId {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "safe-quick" | "safequick" | "safe_quick" => Ok(PresetId::SafeQuick),
            "ai-media-logs" | "aimedialogs" | "ai_media_logs" => Ok(PresetId::AiMediaLogs),
            "stale-builds" | "stalebuilds" | "stale_builds" => Ok(PresetId::StaleBuilds),
            "deep-caches" | "deepcaches" | "deep_caches" => Ok(PresetId::DeepCaches),
            other => Err(CoreError::Other(format!(
                "unknown preset '{other}' (expected one of: safe-quick, ai-media-logs, stale-builds, deep-caches)"
            ))),
        }
    }
}

/// Returns `true` if `item` can be selected by a Quick Cleanup Preset:
/// not blocked by the safety pipeline and backed by an actionable cleanup strategy.
pub fn is_selectable_preset_item(item: &ScanItem) -> bool {
    item.safety.status != SafetyStatus::Block
        && !matches!(
            item.strategy,
            CleanStrategy::AdvisoryOnly { .. } | CleanStrategy::VacuumOffline { .. }
        )
}

/// Returns `true` if `item` belongs to the requested Quick Cleanup Preset.
///
/// Semantics mirror `ui/js/ipc.js` (`computePresetsFromItems`) 1:1:
/// - [`PresetId::SafeQuick`]: actionable `RiskTier::SafeRebuildable` (T1) items with `SafetyStatus::Allow`.
/// - [`PresetId::AiMediaLogs`]: actionable `Category::AgentData` items.
/// - [`PresetId::StaleBuilds`]: actionable `Category::ProjectBuilds` items.
/// - [`PresetId::DeepCaches`]: actionable `Category::ModelsDocker` items ("Models & Docker Audit").
pub fn item_matches_preset(item: &ScanItem, preset: PresetId) -> bool {
    if !is_selectable_preset_item(item) {
        return false;
    }
    match preset {
        PresetId::SafeQuick => {
            item.risk_tier == RiskTier::SafeRebuildable && item.safety.status == SafetyStatus::Allow
        }
        PresetId::AiMediaLogs => item.category == Category::AgentData,
        PresetId::StaleBuilds => item.category == Category::ProjectBuilds,
        PresetId::DeepCaches => item.category == Category::ModelsDocker,
    }
}

/// Evaluates a single Quick Cleanup Preset against a [`ScanReport`].
pub fn preset_by_id(report: &ScanReport, id: PresetId) -> PresetSummary {
    let mut item_ids = Vec::new();
    let mut reclaimable_bytes: u64 = 0;
    let mut physical_bytes: u64 = 0;
    let mut shared_hardlink_bytes: u64 = 0;

    for item in &report.items {
        if item_matches_preset(item, id) {
            item_ids.push(item.id.clone());
            reclaimable_bytes = reclaimable_bytes.saturating_add(item.size.reclaimable_now_bytes);
            physical_bytes = physical_bytes.saturating_add(item.size.physical_bytes);
            shared_hardlink_bytes =
                shared_hardlink_bytes.saturating_add(item.size.shared_hardlink_bytes);
        }
    }

    let item_count = item_ids.len();
    PresetSummary {
        id,
        item_ids,
        item_count,
        reclaimable_bytes,
        physical_bytes,
        shared_hardlink_bytes,
    }
}

/// Evaluates all 4 built-in Quick Cleanup Presets in canonical display order.
pub fn evaluate_presets(report: &ScanReport) -> Vec<PresetSummary> {
    PresetId::all()
        .into_iter()
        .map(|id| preset_by_id(report, id))
        .collect()
}
