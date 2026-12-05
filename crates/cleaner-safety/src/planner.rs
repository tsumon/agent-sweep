//! Stage 7a Dry-Run `PlanBuilder` producing SHA-256 tamper-evident `PlanManifest`s
//! with pinned TOCTOU file identities and modification timestamps.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use cleaner_core::{
    AppConfig, CleanStrategy, Clock, CoreResult, DeleteMode, PlanItem, PlanManifest, RuleCandidate,
    SafetyDecision, SafetyEvaluator, SafetyStatus, ScanItem, ScanReport, SystemClock,
    file_identity, metadata_mtime_ms,
};
use uuid::Uuid;

use crate::guards::{best_effort_canonicalize, canonicalize_without_following};

/// Builds a tamper-evident, read-only `PlanManifest` from a `ScanReport` and user selection.
///
/// Building a plan NEVER mutates, touches, or deletes any filesystem entry.
pub struct PlanBuilder;

impl PlanBuilder {
    /// Re-evaluates safety for every selected item in `report`, pins `expected_file_id` and
    /// `expected_mtime_ms` for TOCTOU verification, computes `config_hash` and `plan_sha256`,
    /// and summarizes reclaimable/shared bytes and blocked/warning counts.
    pub fn build_plan(
        report: &ScanReport,
        selected_item_ids: &[String],
        mode: DeleteMode,
        config: &AppConfig,
        evaluator: &dyn SafetyEvaluator,
    ) -> CoreResult<PlanManifest> {
        Self::build_plan_with_clock(
            report,
            selected_item_ids,
            mode,
            config,
            evaluator,
            &SystemClock,
        )
    }

    /// Deterministic variant of [`Self::build_plan`] accepting an injected [`Clock`].
    pub fn build_plan_with_clock(
        report: &ScanReport,
        selected_item_ids: &[String],
        mode: DeleteMode,
        config: &AppConfig,
        evaluator: &dyn SafetyEvaluator,
        clock: &dyn Clock,
    ) -> CoreResult<PlanManifest> {
        let items_by_id: HashMap<&str, &ScanItem> = report
            .items
            .iter()
            .map(|item| (item.id.as_str(), item))
            .collect();

        let canonical_scan_roots: Vec<PathBuf> = config
            .scan_roots
            .iter()
            .map(|r| best_effort_canonicalize(r))
            .collect();

        let mut seen_ids: HashSet<&str> = HashSet::with_capacity(selected_item_ids.len());
        let mut plan_items = Vec::with_capacity(selected_item_ids.len());
        let mut total_reclaimable_bytes: u64 = 0;
        let mut total_shared_bytes: u64 = 0;
        let mut blocked_count: usize = 0;
        let mut warning_count: usize = 0;

        for selected_id in selected_item_ids {
            if !seen_ids.insert(selected_id.as_str()) {
                continue;
            }
            let Some(&scan_item) = items_by_id.get(selected_id.as_str()) else {
                continue;
            };

            let is_virtual = is_virtual_item(&scan_item.path, &scan_item.strategy);
            let candidate =
                reconstruct_candidate_from_scan_item(scan_item, &canonical_scan_roots, is_virtual);

            let mut safety =
                evaluator.evaluate(&candidate, &scan_item.size, scan_item.last_modified_ms);
            // Fail-closed: preserve any scan-time Block decision (e.g. from rule-specific
            // active_process_names) without duplicating identical reason codes.
            if scan_item.safety.is_blocked() {
                merge_unique_decision(&mut safety, &scan_item.safety);
            }

            let canonical_path = if is_virtual {
                dunce::simplified(&scan_item.path).to_path_buf()
            } else {
                canonicalize_without_following(&scan_item.path)
                    .unwrap_or_else(|_| dunce::simplified(&scan_item.path).to_path_buf())
            };

            let (expected_file_id, expected_mtime_ms) = if is_virtual {
                (None, scan_item.last_modified_ms)
            } else {
                let fid = file_identity(&canonical_path);
                let mtime = fs::symlink_metadata(&canonical_path)
                    .map(|m| metadata_mtime_ms(&m))
                    .unwrap_or(scan_item.last_modified_ms);
                (fid, mtime)
            };

            match safety.status {
                SafetyStatus::Block => blocked_count += 1,
                SafetyStatus::Warn => warning_count += 1,
                SafetyStatus::Allow => {}
            }

            if !safety.is_blocked() {
                total_reclaimable_bytes =
                    total_reclaimable_bytes.saturating_add(scan_item.size.reclaimable_now_bytes);
                total_shared_bytes =
                    total_shared_bytes.saturating_add(scan_item.size.shared_hardlink_bytes);
            }

            let item_mode = match scan_item.strategy {
                CleanStrategy::PermanentOptIn => DeleteMode::Permanent,
                _ => mode,
            };

            plan_items.push(PlanItem {
                item_id: scan_item.id.clone(),
                canonical_path,
                rule_id: scan_item.rule_id.clone(),
                name: scan_item.name.clone(),
                category: scan_item.category,
                risk_tier: scan_item.risk_tier,
                project_root: scan_item.project_root.clone(),
                active_process_names: candidate.active_process_names.clone(),
                mode: item_mode,
                strategy: scan_item.strategy.clone(),
                size: scan_item.size,
                expected_file_id,
                expected_mtime_ms,
                safety,
            });
        }

        let mut manifest = PlanManifest {
            plan_id: Uuid::new_v4().to_string(),
            created_at: clock.now_rfc3339(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            config_hash: config.config_hash(),
            plan_sha256: String::new(),
            mode,
            items: plan_items,
            total_reclaimable_bytes,
            total_shared_bytes,
            blocked_count,
            warning_count,
        };
        manifest.plan_sha256 = manifest.compute_sha256()?;
        Ok(manifest)
    }
}

pub(crate) fn is_virtual_item(path: &Path, strategy: &CleanStrategy) -> bool {
    matches!(
        strategy,
        CleanStrategy::DelegateCli { .. } | CleanStrategy::AdvisoryOnly { .. }
    ) && fs::symlink_metadata(path).is_err()
}

fn reconstruct_candidate_from_scan_item(
    item: &ScanItem,
    canonical_scan_roots: &[PathBuf],
    is_virtual: bool,
) -> RuleCandidate {
    let mut candidate = RuleCandidate::new(
        item.rule_id.clone(),
        item.name.clone(),
        item.category,
        item.risk_tier,
        item.path.clone(),
        item.strategy.clone(),
    )
    .with_display_path(item.display_path.clone())
    .with_tags(item.tags.clone())
    .with_virtual(is_virtual);

    if let Some(ref proj) = item.project_root {
        candidate = candidate.with_project_root(proj.clone());
    }

    if !is_virtual {
        let probe_path = best_effort_canonicalize(&item.path);
        if let Some(root) = canonical_scan_roots
            .iter()
            .find(|root| probe_path.starts_with(root) && probe_path != **root)
        {
            candidate = candidate.with_scan_root(root.clone());
        }
    }

    let mut procs = item.active_process_names.clone();
    for inferred in infer_active_processes(&item.rule_id) {
        if !procs.iter().any(|existing| existing == &inferred) {
            procs.push(inferred);
        }
    }
    if !procs.is_empty() {
        candidate = candidate.with_active_processes(procs);
    }

    candidate
}

pub(crate) fn infer_active_processes(rule_id: &str) -> Vec<String> {
    let lower = rule_id.to_ascii_lowercase();
    let mut procs = Vec::new();
    if lower.contains("cursor") {
        procs.push("Cursor".to_string());
    }
    if lower.contains("windsurf") || lower.contains("codeium") {
        procs.push("Windsurf".to_string());
    }
    if lower.contains("antigravity") {
        procs.push("Antigravity".to_string());
        procs.push("language_server".to_string());
    }
    if lower.contains("zed") {
        procs.push("zed".to_string());
    }
    procs
}

fn merge_unique_decision(target: &mut SafetyDecision, other: &SafetyDecision) {
    if other.status > target.status {
        target.status = other.status;
    }
    for reason in &other.reasons {
        let already_present = target
            .reasons
            .iter()
            .any(|existing| existing.code == reason.code && existing.detail == reason.detail);
        if !already_present {
            target.reasons.push(reason.clone());
        }
    }
    if target.stages.is_empty() {
        target.stages = other.stages.clone();
    } else if !other.stages.is_empty() {
        let mut appended = false;
        for incoming in &other.stages {
            if let Some(existing) = target.stages.iter_mut().find(|s| s.stage == incoming.stage) {
                if incoming.status > existing.status {
                    existing.status = incoming.status;
                }
                for code in &incoming.reason_codes {
                    if !existing.reason_codes.iter().any(|c| c == code) {
                        existing.reason_codes.push(code.clone());
                    }
                }
            } else {
                target.stages.push(incoming.clone());
                appended = true;
            }
        }
        if appended {
            target.stages.sort_by_key(|s| s.stage);
        }
    }
}
