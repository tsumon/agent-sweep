use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use cleaner_core::{
    AllowAllEvaluator, AppConfig, AuditEntry, Category, ChildEntryInfo, CleanStrategy,
    CollectingSink, CoreError, DailySavingsPoint, DeleteMode, DiskVolumeInfo, DoctorNotice,
    DoctorReport, DoctorToolStatus, ExecutionItemResult, ExecutionItemStatus, ExecutionReport,
    FixedClock, InodeTracker, InspectLimits, ItemChildrenReport, MeasureOptions, MountGuard,
    NoopSink, PathProvider, PlanItem, PlanManifest, PresetId, PresetSummary, RiskTier,
    RuleCandidate, SafetyDecision, SafetyReason, SafetyStageCheck, SafetyStatus, SavingsStats,
    ScanCoordinator, ScanEvent, ScanItem, ScanOptions, ScanReport, SizeBreakdown,
    StaticPathProvider, UndoReport, deduplicate_candidates, detect_default_scan_roots,
    evaluate_presets, file_identity, inspect_item_children, inspect_item_children_with_limits,
    is_cloud_placeholder, measure_path, parse_mountinfo, preset_by_id,
    recompute_report_aggregates_with_inodes, reconcile_item_sizes, shorten_display_path,
};
use tempfile::TempDir;

#[test]
fn serde_camelcase_contract_matches_ui_ipc() {
    // Enums
    assert_eq!(
        serde_json::to_string(&Category::AgentData).unwrap(),
        "\"agentData\""
    );
    assert_eq!(
        serde_json::to_string(&Category::ProjectBuilds).unwrap(),
        "\"projectBuilds\""
    );
    assert_eq!(
        serde_json::to_string(&Category::ToolCaches).unwrap(),
        "\"toolCaches\""
    );
    assert_eq!(
        serde_json::to_string(&Category::ModelsDocker).unwrap(),
        "\"modelsDocker\""
    );

    assert_eq!(
        serde_json::to_string(&RiskTier::SafeRebuildable).unwrap(),
        "\"safeRebuildable\""
    );
    assert_eq!(
        serde_json::to_string(&RiskTier::CautionHistory).unwrap(),
        "\"cautionHistory\""
    );
    assert_eq!(
        serde_json::to_string(&RiskTier::HighRiskExternal).unwrap(),
        "\"highRiskExternal\""
    );

    assert_eq!(
        serde_json::to_string(&SafetyStatus::Allow).unwrap(),
        "\"allow\""
    );
    assert_eq!(
        serde_json::to_string(&SafetyStatus::Warn).unwrap(),
        "\"warn\""
    );
    assert_eq!(
        serde_json::to_string(&SafetyStatus::Block).unwrap(),
        "\"block\""
    );

    assert_eq!(
        serde_json::to_string(&DeleteMode::Trash).unwrap(),
        "\"trash\""
    );
    assert_eq!(
        serde_json::to_string(&DeleteMode::Permanent).unwrap(),
        "\"permanent\""
    );

    // CleanStrategy internally tagged with camelCase tag AND camelCase fields
    let cli_strategy = CleanStrategy::DelegateCli {
        program: "docker".into(),
        args: vec!["builder".into(), "prune".into(), "-f".into()],
        preview_cmd: "docker builder prune -f".into(),
    };
    let cli_val = serde_json::to_value(&cli_strategy).unwrap();
    assert_eq!(cli_val["kind"], "delegateCli");
    assert_eq!(cli_val["previewCmd"], "docker builder prune -f");
    assert!(cli_val.get("preview_cmd").is_none());

    let vac_val = serde_json::to_value(CleanStrategy::VacuumOffline {
        guidance_key: "cursor.state_vscdb".into(),
    })
    .unwrap();
    assert_eq!(vac_val["kind"], "vacuumOffline");
    assert_eq!(vac_val["guidanceKey"], "cursor.state_vscdb");
    assert!(vac_val.get("guidance_key").is_none());

    let adv_val = serde_json::to_value(CleanStrategy::AdvisoryOnly {
        guidance_key: "docker.raw_compact".into(),
    })
    .unwrap();
    assert_eq!(adv_val["kind"], "advisoryOnly");
    assert_eq!(adv_val["guidanceKey"], "docker.raw_compact");

    // ScanEvent internally tagged with camelCase tag AND camelCase fields
    let ev_started = serde_json::to_value(ScanEvent::Started {
        scan_id: "scan-1".into(),
    })
    .unwrap();
    assert_eq!(ev_started["event"], "started");
    assert_eq!(ev_started["scanId"], "scan-1");

    let ev_progress = serde_json::to_value(ScanEvent::Progress {
        scanned_entries: 42,
        found_items: 3,
        current_path: "~/Projects/demo".into(),
        found_reclaimable_bytes: 1_024_000,
        found_physical_bytes: 2_048_000,
    })
    .unwrap();
    assert_eq!(ev_progress["event"], "progress");
    assert_eq!(ev_progress["scannedEntries"], 42);
    assert_eq!(ev_progress["foundItems"], 3);
    assert_eq!(ev_progress["currentPath"], "~/Projects/demo");
    assert_eq!(ev_progress["foundReclaimableBytes"], 1_024_000);
    assert_eq!(ev_progress["foundPhysicalBytes"], 2_048_000);

    // Backward-compatible Progress deserialization without the new byte counters.
    let legacy_progress: ScanEvent = serde_json::from_str(
        r#"{"event":"progress","scannedEntries":7,"foundItems":1,"currentPath":"~/a"}"#,
    )
    .unwrap();
    assert_eq!(
        legacy_progress,
        ScanEvent::Progress {
            scanned_entries: 7,
            found_items: 1,
            current_path: "~/a".into(),
            found_reclaimable_bytes: 0,
            found_physical_bytes: 0,
        }
    );

    let ev_cancelled = serde_json::to_value(ScanEvent::Cancelled).unwrap();
    assert_eq!(ev_cancelled["event"], "cancelled");

    // SizeBreakdown + ScanItem + PlanManifest SHA-256 verification
    let size = SizeBreakdown {
        physical_bytes: 4096,
        logical_bytes: 8192,
        reclaimable_now_bytes: 4096,
        shared_hardlink_bytes: 0,
        cow_estimated: true,
        file_count: 2,
    };
    let size_val = serde_json::to_value(size).unwrap();
    assert_eq!(size_val["physicalBytes"], 4096);
    assert_eq!(size_val["logicalBytes"], 8192);
    assert_eq!(size_val["reclaimableNowBytes"], 4096);
    assert_eq!(size_val["sharedHardlinkBytes"], 0);
    assert_eq!(size_val["cowEstimated"], true);
    assert_eq!(size_val["fileCount"], 2);

    let item = ScanItem {
        id: "item-1".into(),
        rule_id: "cache.npm.npx".into(),
        name: "npm _npx cache".into(),
        category: Category::ToolCaches,
        risk_tier: RiskTier::SafeRebuildable,
        path: PathBuf::from("/tmp/npx"),
        display_path: "~/.npm/_npx".into(),
        project_root: None,
        tags: vec!["mcp".into()],
        active_process_names: vec!["node".into()],
        size,
        last_modified_ms: 1_700_000_000_000,
        strategy: CleanStrategy::Trash,
        safety: SafetyDecision::warn(vec![SafetyReason::new("test", "warn msg")]),
        selected_by_default: false,
    };
    let item_val = serde_json::to_value(&item).unwrap();
    assert_eq!(item_val["ruleId"], "cache.npm.npx");
    assert_eq!(item_val["riskTier"], "safeRebuildable");
    assert_eq!(item_val["displayPath"], "~/.npm/_npx");
    assert_eq!(item_val["activeProcessNames"], serde_json::json!(["node"]));
    assert_eq!(item_val["lastModifiedMs"], 1_700_000_000_000i64);
    assert_eq!(item_val["selectedByDefault"], false);

    let mut manifest = PlanManifest {
        plan_id: "plan-1".into(),
        created_at: "2026-12-04T00:00:00Z".into(),
        app_version: "0.1.0".into(),
        config_hash: "abc123".into(),
        plan_sha256: String::new(),
        mode: DeleteMode::Trash,
        items: vec![PlanItem {
            item_id: "item-1".into(),
            canonical_path: PathBuf::from("/tmp/npx"),
            rule_id: "cache.npm.npx".into(),
            name: "npm _npx cache".into(),
            category: Category::ToolCaches,
            risk_tier: RiskTier::SafeRebuildable,
            project_root: Some(PathBuf::from("/tmp/proj")),
            active_process_names: vec!["node".into()],
            mode: DeleteMode::Trash,
            strategy: CleanStrategy::Trash,
            size,
            expected_file_id: Some((1, 2)),
            expected_mtime_ms: 1_700_000_000_000,
            safety: SafetyDecision::allow(),
        }],
        total_reclaimable_bytes: 4096,
        total_shared_bytes: 0,
        blocked_count: 0,
        warning_count: 0,
    };
    manifest.plan_sha256 = manifest.compute_sha256().unwrap();
    assert!(manifest.verify_sha256().unwrap());

    let manifest_val = serde_json::to_value(&manifest).unwrap();
    assert_eq!(manifest_val["planId"], "plan-1");
    assert_eq!(manifest_val["planSha256"], manifest.plan_sha256);
    assert_eq!(manifest_val["totalReclaimableBytes"], 4096);
    assert_eq!(
        manifest_val["items"][0]["expectedFileId"],
        serde_json::json!([1, 2])
    );

    // Tampering invalidates SHA-256
    manifest.total_reclaimable_bytes = 9999;
    assert!(!manifest.verify_sha256().unwrap());

    // Remaining DTO camelCase spot checks
    let exec_val = serde_json::to_value(ExecutionReport {
        run_id: "run-1".into(),
        plan_id: "plan-1".into(),
        completed_at: "2026-12-04T00:00:01Z".into(),
        freed_bytes: 4096,
        succeeded_count: 1,
        skipped_count: 0,
        failed_count: 0,
        results: vec![ExecutionItemResult {
            item_id: "item-1".into(),
            path: "/tmp/npx".into(),
            status: ExecutionItemStatus::Trashed,
            freed_bytes: 4096,
            error: None,
            cli_output: None,
        }],
    })
    .unwrap();
    assert_eq!(exec_val["runId"], "run-1");
    assert_eq!(exec_val["freedBytes"], 4096);
    assert_eq!(exec_val["results"][0]["status"], "trashed");

    let doc_val = serde_json::to_value(DoctorReport {
        os: "macos".into(),
        arch: "aarch64".into(),
        has_full_disk_access: Some(false),
        available_tools: vec![DoctorToolStatus {
            name: "git".into(),
            available: true,
            version: Some("2.47".into()),
        }],
        disk_volumes: vec![DiskVolumeInfo {
            name: "Macintosh HD".into(),
            mount_point: "/".into(),
            total_bytes: 1_000_000,
            available_bytes: 500_000,
        }],
        notices: vec![DoctorNotice {
            code: "macos_fda".into(),
            severity: "info".into(),
            title: "FDA".into(),
            detail: "Optional".into(),
        }],
    })
    .unwrap();
    assert_eq!(doc_val["hasFullDiskAccess"], false);
    assert_eq!(doc_val["diskVolumes"][0]["mountPoint"], "/");

    let audit_val = serde_json::to_value(AuditEntry {
        run_id: "run-1".into(),
        timestamp: "2026-12-04T00:00:01Z".into(),
        action: "trash".into(),
        path: "/tmp/npx".into(),
        rule_id: "cache.npm.npx".into(),
        category: Some(Category::ToolCaches),
        freed_bytes: 4096,
        status: "trashed".into(),
        trashed_location: Some("~/.Trash/npx".into()),
        error: None,
    })
    .unwrap();
    assert_eq!(audit_val["trashedLocation"], "~/.Trash/npx");
    assert_eq!(audit_val["category"], "toolCaches");

    // Legacy JSONL audit line without `category` deserializes cleanly.
    let legacy_audit: AuditEntry = serde_json::from_str(
        r#"{"runId":"r0","timestamp":"2026-12-01T00:00:00Z","action":"trash","path":"/tmp/x","ruleId":"cache.npm","freedBytes":10,"status":"trashed","trashedLocation":null,"error":null}"#,
    )
    .unwrap();
    assert_eq!(legacy_audit.category, None);

    // SafetyStageCheck + SafetyDecision.stages serialization and backward-compatible deserialization.
    let staged = SafetyDecision::warn(vec![SafetyReason::new("caution_history", "history")])
        .with_stages(vec![
            SafetyStageCheck::pass(1, "path_containment"),
            SafetyStageCheck::new(
                4,
                "activity_floor",
                SafetyStatus::Warn,
                vec!["caution_history".into()],
            ),
        ]);
    let staged_val = serde_json::to_value(&staged).unwrap();
    assert_eq!(staged_val["stages"][0]["stage"], 1);
    assert_eq!(staged_val["stages"][0]["key"], "path_containment");
    assert_eq!(staged_val["stages"][0]["status"], "allow");
    assert_eq!(staged_val["stages"][1]["reasonCodes"][0], "caution_history");

    let legacy_decision: SafetyDecision =
        serde_json::from_str(r#"{"status":"allow","reasons":[]}"#).unwrap();
    assert!(legacy_decision.stages.is_empty());

    // ChildEntryInfo + ItemChildrenReport camelCase contract.
    let children_val = serde_json::to_value(ItemChildrenReport {
        total_physical_bytes: 2048,
        total_children_count: 3,
        truncated: true,
        other_bytes: 512,
        other_count: 2,
        children: vec![ChildEntryInfo {
            name: "deps".into(),
            path: PathBuf::from("/tmp/target/deps"),
            is_dir: true,
            physical_bytes: 1536,
            file_count: 42,
        }],
    })
    .unwrap();
    assert_eq!(children_val["totalPhysicalBytes"], 2048);
    assert_eq!(children_val["totalChildrenCount"], 3);
    assert_eq!(children_val["truncated"], true);
    assert_eq!(children_val["otherBytes"], 512);
    assert_eq!(children_val["otherCount"], 2);
    assert_eq!(children_val["children"][0]["isDir"], true);
    assert_eq!(children_val["children"][0]["physicalBytes"], 1536);
    assert_eq!(children_val["children"][0]["fileCount"], 42);

    // SavingsStats JSON key format matches ui/js/ipc.js (`agentData`, `projectBuilds`, `toolCaches`, `modelsDocker`).
    let mut by_category = BTreeMap::new();
    by_category.insert(Category::AgentData, 100);
    by_category.insert(Category::ProjectBuilds, 200);
    by_category.insert(Category::ToolCaches, 300);
    by_category.insert(Category::ModelsDocker, 400);
    let stats = SavingsStats {
        total_freed_bytes: 1000,
        total_runs: 4,
        total_items_cleaned: 12,
        by_category,
        daily_series: vec![DailySavingsPoint {
            date: "2026-12-05".into(),
            freed_bytes: 1000,
            run_count: 4,
        }],
    };
    let stats_val = serde_json::to_value(&stats).unwrap();
    assert_eq!(stats_val["totalFreedBytes"], 1000);
    assert_eq!(stats_val["totalRuns"], 4);
    assert_eq!(stats_val["totalItemsCleaned"], 12);
    assert_eq!(stats_val["byCategory"]["agentData"], 100);
    assert_eq!(stats_val["byCategory"]["projectBuilds"], 200);
    assert_eq!(stats_val["byCategory"]["toolCaches"], 300);
    assert_eq!(stats_val["byCategory"]["modelsDocker"], 400);
    assert!(stats_val["byCategory"].get("agent_data").is_none());
    assert_eq!(stats_val["dailySeries"][0]["date"], "2026-12-05");
    assert_eq!(stats_val["dailySeries"][0]["freedBytes"], 1000);
    assert_eq!(stats_val["dailySeries"][0]["runCount"], 4);

    // PresetId + PresetSummary camelCase contract + FromStr slugs.
    assert_eq!(
        serde_json::to_string(&PresetId::SafeQuick).unwrap(),
        "\"safeQuick\""
    );
    assert_eq!(
        serde_json::to_string(&PresetId::AiMediaLogs).unwrap(),
        "\"aiMediaLogs\""
    );
    assert_eq!(
        serde_json::to_string(&PresetId::StaleBuilds).unwrap(),
        "\"staleBuilds\""
    );
    assert_eq!(
        serde_json::to_string(&PresetId::DeepCaches).unwrap(),
        "\"deepCaches\""
    );
    assert_eq!(
        PresetId::from_str("safe-quick").unwrap(),
        PresetId::SafeQuick
    );
    assert_eq!(
        PresetId::from_str("aiMediaLogs").unwrap(),
        PresetId::AiMediaLogs
    );
    assert_eq!(
        PresetId::from_str("stale-builds").unwrap(),
        PresetId::StaleBuilds
    );
    assert_eq!(
        PresetId::from_str("deep-caches").unwrap(),
        PresetId::DeepCaches
    );
    let preset_val = serde_json::to_value(PresetSummary {
        id: PresetId::SafeQuick,
        item_ids: vec!["item-1".into()],
        item_count: 1,
        reclaimable_bytes: 4096,
        physical_bytes: 8192,
        shared_hardlink_bytes: 4096,
    })
    .unwrap();
    assert_eq!(preset_val["id"], "safeQuick");
    assert_eq!(preset_val["itemIds"], serde_json::json!(["item-1"]));
    assert_eq!(preset_val["itemCount"], 1);
    assert_eq!(preset_val["reclaimableBytes"], 4096);
    assert_eq!(preset_val["physicalBytes"], 8192);
    assert_eq!(preset_val["sharedHardlinkBytes"], 4096);

    let undo_val = serde_json::to_value(UndoReport {
        restored_count: 1,
        failed_count: 0,
        messages: vec!["ok".into()],
    })
    .unwrap();
    assert_eq!(undo_val["restoredCount"], 1);
    assert_eq!(undo_val["failedCount"], 0);
}

#[cfg(windows)]
fn mark_windows_file_sparse(file: &File) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;

    // `FSCTL_SET_SPARSE` (CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 49, METHOD_BUFFERED, FILE_SPECIAL_ACCESS))
    const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;
    let mut bytes_returned: u32 = 0;
    // SAFETY: `file` is an open handle with write access and `bytes_returned` is valid.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(ok, 0, "DeviceIoControl(FSCTL_SET_SPARSE) failed");
}

#[test]
fn sparse_file_reports_physical_less_than_logical() {
    let dir = TempDir::new().unwrap();
    let sparse_path = dir.path().join("Docker.raw");

    {
        let mut f = File::create(&sparse_path).unwrap();
        // On Windows NTFS, sparse allocation requires opting in with `FSCTL_SET_SPARSE`
        // before seeking past EOF; otherwise NTFS physically allocates all 16 MiB of zeros.
        #[cfg(windows)]
        mark_windows_file_sparse(&f);
        // Create a 16 MiB hole and write 16 bytes at the end.
        f.seek(SeekFrom::Start(16 * 1024 * 1024)).unwrap();
        f.write_all(b"agentsweep-tail!").unwrap();
        f.sync_all().unwrap();
    }

    let tracker = InodeTracker::new();
    let measured = measure_path(&sparse_path, &tracker, &MeasureOptions::default()).unwrap();

    assert_eq!(measured.size.file_count, 1);
    assert_eq!(measured.size.logical_bytes, 16 * 1024 * 1024 + 16);
    assert!(
        measured.size.physical_bytes < measured.size.logical_bytes,
        "expected physical_bytes ({}) < logical_bytes ({})",
        measured.size.physical_bytes,
        measured.size.logical_bytes
    );
    assert_eq!(
        measured.size.reclaimable_now_bytes,
        measured.size.physical_bytes
    );
    assert_eq!(measured.size.shared_hardlink_bytes, 0);
    // Single-link fast path must not allocate a DashMap entry.
    assert_eq!(tracker.tracked_multi_link_count(), 0);
}

#[test]
fn hardlink_dedup_distinguishes_partial_vs_full_selection() {
    let dir = TempDir::new().unwrap();
    let store_dir = dir.path().join("pnpm-store");
    let proj_a = dir.path().join("proj-a").join("node_modules");
    let proj_b = dir.path().join("proj-b").join("node_modules");
    fs::create_dir_all(&store_dir).unwrap();
    fs::create_dir_all(&proj_a).unwrap();
    fs::create_dir_all(&proj_b).unwrap();

    // 64 KiB dense shared payload hardlinked across store + proj_a + proj_b (nlink == 3).
    let store_file = store_dir.join("shared.bin");
    fs::write(&store_file, vec![0xABu8; 64 * 1024]).unwrap();
    let link_a = proj_a.join("shared.bin");
    let link_b = proj_b.join("shared.bin");
    fs::hard_link(&store_file, &link_a).unwrap();
    fs::hard_link(&store_file, &link_b).unwrap();

    // Verify file_identity matches across hardlinks and differs for unique files.
    let unique_a = proj_a.join("unique.js");
    fs::write(&unique_a, vec![0xCDu8; 16 * 1024]).unwrap();
    assert_eq!(file_identity(&store_file), file_identity(&link_a));
    assert_ne!(file_identity(&store_file), file_identity(&unique_a));

    let opts = MeasureOptions {
        hardlink_heavy: true,
        ..MeasureOptions::default()
    };

    // Measure single-copy physical sizes individually via direct metadata helper.
    let shared_phys =
        cleaner_core::physical_file_size(&store_file, &fs::symlink_metadata(&store_file).unwrap());
    let unique_phys =
        cleaner_core::physical_file_size(&unique_a, &fs::symlink_metadata(&unique_a).unwrap());
    assert!(shared_phys >= 64 * 1024);
    assert!(unique_phys >= 16 * 1024);

    // 1. Partial selection: proj_a + proj_b ONLY (store still holds 3rd link -> 2 < 3).
    let partial_tracker = InodeTracker::new();
    let m_a = measure_path(&proj_a, &partial_tracker, &opts).unwrap();
    let m_b = measure_path(&proj_b, &partial_tracker, &opts).unwrap();

    // Per-item checks:
    assert_eq!(m_a.size.reclaimable_now_bytes, unique_phys);
    assert_eq!(m_a.size.shared_hardlink_bytes, shared_phys);
    assert_eq!(m_b.size.reclaimable_now_bytes, 0);
    assert_eq!(m_b.size.shared_hardlink_bytes, shared_phys);

    // Partial aggregate via InodeTracker:
    let partial_totals = partial_tracker.totals(false);
    assert_eq!(partial_totals.reclaimable_now_bytes, unique_phys);
    assert_eq!(partial_totals.shared_hardlink_bytes, shared_phys);
    assert_eq!(partial_totals.physical_bytes, unique_phys + shared_phys);

    // Partial aggregate via reconcile_item_sizes:
    let partial_reconciled = reconcile_item_sizes([
        (&m_a.size, m_a.multi_link_inodes.as_slice()),
        (&m_b.size, m_b.multi_link_inodes.as_slice()),
    ]);
    assert_eq!(partial_reconciled.reclaimable_now_bytes, unique_phys);
    assert_eq!(partial_reconciled.shared_hardlink_bytes, shared_phys);
    assert_eq!(partial_reconciled.physical_bytes, unique_phys + shared_phys);

    // 2. Full selection: store + proj_a + proj_b (all 3 of 3 links included -> counted ONCE!).
    let full_tracker = InodeTracker::new();
    let m_store = measure_path(&store_dir, &full_tracker, &opts).unwrap();
    let m_a2 = measure_path(&proj_a, &full_tracker, &opts).unwrap();
    let m_b2 = measure_path(&proj_b, &full_tracker, &opts).unwrap();

    let full_totals = full_tracker.totals(false);
    assert_eq!(full_totals.reclaimable_now_bytes, unique_phys + shared_phys);
    assert_eq!(full_totals.shared_hardlink_bytes, 0);
    assert_eq!(full_totals.physical_bytes, unique_phys + shared_phys);

    let full_reconciled = reconcile_item_sizes([
        (&m_store.size, m_store.multi_link_inodes.as_slice()),
        (&m_a2.size, m_a2.multi_link_inodes.as_slice()),
        (&m_b2.size, m_b2.multi_link_inodes.as_slice()),
    ]);
    assert_eq!(
        full_reconciled.reclaimable_now_bytes,
        unique_phys + shared_phys
    );
    assert_eq!(full_reconciled.shared_hardlink_bytes, 0);
    assert_eq!(full_reconciled.physical_bytes, unique_phys + shared_phys);

    // 3. Self-contained hardlink pair inside a single directory (2 of 2 links inside item).
    let self_dir = dir.path().join("self-contained");
    fs::create_dir_all(&self_dir).unwrap();
    let f1 = self_dir.join("one.bin");
    let f2 = self_dir.join("two.bin");
    fs::write(&f1, vec![0xEEu8; 32 * 1024]).unwrap();
    fs::hard_link(&f1, &f2).unwrap();
    let self_phys = cleaner_core::physical_file_size(&f1, &fs::symlink_metadata(&f1).unwrap());
    let self_tracker = InodeTracker::new();
    let m_self = measure_path(&self_dir, &self_tracker, &opts).unwrap();
    assert_eq!(m_self.size.reclaimable_now_bytes, self_phys);
    assert_eq!(m_self.size.shared_hardlink_bytes, 0);
    assert_eq!(m_self.size.physical_bytes, self_phys);
}

#[cfg(unix)]
#[test]
fn symlinks_are_never_traversed_or_counted() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let precious_dir = dir.path().join("precious");
    let target_dir = dir.path().join("fake_node_modules");
    fs::create_dir_all(&precious_dir).unwrap();
    fs::create_dir_all(&target_dir).unwrap();

    let secret_file = precious_dir.join("secret.bin");
    fs::write(&secret_file, vec![0x42u8; 256 * 1024]).unwrap();

    let regular_file = target_dir.join("index.js");
    fs::write(&regular_file, vec![0x11u8; 4096]).unwrap();

    // Symlink both a directory and a file pointing outside `fake_node_modules`.
    symlink(&precious_dir, target_dir.join("escape_dir")).unwrap();
    symlink(&secret_file, target_dir.join("escape_file")).unwrap();

    let tracker = InodeTracker::new();
    let measured = measure_path(&target_dir, &tracker, &MeasureOptions::default()).unwrap();

    assert_eq!(measured.size.file_count, 1);
    assert_eq!(measured.size.logical_bytes, 4096);

    // Measuring a top-level symlink directly must also not follow it.
    let top_link = dir.path().join("top_link");
    symlink(&precious_dir, &top_link).unwrap();
    let top_measured = measure_path(&top_link, &tracker, &MeasureOptions::default()).unwrap();
    assert_eq!(top_measured.size.file_count, 0);
    assert_eq!(top_measured.size.physical_bytes, 0);
    assert_eq!(top_measured.size.logical_bytes, 0);
}

#[test]
fn icloud_placeholder_reports_zero_physical_bytes() {
    let dir = TempDir::new().unwrap();
    let placeholder = dir.path().join(".recording.mp4.icloud");
    fs::write(&placeholder, vec![0x00u8; 2048]).unwrap();

    let meta = fs::symlink_metadata(&placeholder).unwrap();
    assert!(is_cloud_placeholder(&placeholder, &meta));

    let tracker = InodeTracker::new();
    let measured = measure_path(&placeholder, &tracker, &MeasureOptions::default()).unwrap();
    assert_eq!(measured.size.physical_bytes, 0);
    assert_eq!(measured.size.reclaimable_now_bytes, 0);
    assert_eq!(measured.size.logical_bytes, 2048);
    assert_eq!(measured.cloud_placeholders_skipped, 1);
}

#[test]
fn linux_mountinfo_parser_identifies_forbidden_mounts_and_unescapes_paths() {
    let fixture = r#"
22 29 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:2 - sysfs sysfs rw
23 29 0:22 / /proc rw,nosuid,nodev,noexec,relatime shared:25 - proc proc rw
24 29 0:5 / /dev rw,nosuid,relatime shared:22 - devtmpfs udev rw,size=8192000k
29 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
41 29 259:3 / /home rw,relatime shared:30 - btrfs /dev/nvme0n1p3 rw,subvol=/@home
52 41 0:48 / /mnt/nas\040share rw,relatime - nfs4 10.0.0.5:/export/data rw
53 41 0:49 / /mnt/smb rw,relatime - cifs //server/share rw
54 41 0:50 / /home/alice/remote rw,nosuid,nodev - fuse.sshfs alice@host:/data rw
55 29 0:51 / /var/lib/docker/overlay2/abc123/merged rw,relatime - overlay overlay rw
56 29 0:52 / /run/user/1000/gvfs rw,nosuid,nodev - fuse.gvfsd-fuse gvfsd-fuse rw
"#;

    let entries = parse_mountinfo(fixture);
    assert_eq!(entries.len(), 10);

    let nas = entries
        .iter()
        .find(|e| e.mount_id == 52)
        .expect("missing nfs4 entry");
    assert_eq!(nas.fs_type, "nfs4");
    assert_eq!(nas.mount_point, PathBuf::from("/mnt/nas share"));

    let guard = MountGuard::from_mountinfo(fixture);
    assert!(guard.is_forbidden_mount(Path::new("/proc")));
    assert!(guard.is_forbidden_mount(Path::new("/proc/1234/fd")));
    assert!(guard.is_forbidden_mount(Path::new("/sys/class/net")));
    assert!(guard.is_forbidden_mount(Path::new("/dev/shm")));
    assert!(guard.is_forbidden_mount(Path::new("/mnt/nas share")));
    assert!(guard.is_forbidden_mount(Path::new("/mnt/nas share/project/node_modules")));
    assert!(guard.is_forbidden_mount(Path::new("/mnt/smb/cache")));
    assert!(guard.is_forbidden_mount(Path::new("/home/alice/remote/repo")));
    assert!(guard.is_forbidden_mount(Path::new("/var/lib/docker/overlay2/abc123/merged/tmp")));
    assert!(guard.is_forbidden_mount(Path::new("/run/user/1000/gvfs/sftp")));

    // Local disks must remain allowed.
    assert!(!guard.is_forbidden_mount(Path::new("/")));
    assert!(!guard.is_forbidden_mount(Path::new("/home/alice/Projects")));
}

#[test]
fn config_toml_roundtrip_default_roots_and_hash_stability() {
    let dir = TempDir::new().unwrap();
    let provider = StaticPathProvider::from_root(dir.path())
        .with_env("XDG_CACHE_HOME", "")
        .with_env("XDG_DATA_HOME", "relative/not-allowed")
        .with_env(
            "XDG_CONFIG_HOME",
            dir.path().join("custom-xdg").to_string_lossy(),
        );

    // XDG fallback spec check: empty and relative values fall back to $HOME.
    assert_eq!(
        provider.xdg_dir("XDG_CACHE_HOME", ".cache"),
        Some(provider.home.join(".cache"))
    );
    assert_eq!(
        provider.xdg_dir("XDG_DATA_HOME", ".local/share"),
        Some(provider.home.join(".local/share"))
    );
    assert_eq!(
        provider.xdg_dir("XDG_CONFIG_HOME", ".config"),
        Some(dir.path().join("custom-xdg"))
    );

    // Create workspace dirs under synthetic $HOME, plus a regular file named `Developer` (should skip).
    fs::create_dir_all(provider.home.join("Projects")).unwrap();
    fs::create_dir_all(provider.home.join("Code")).unwrap();
    fs::write(provider.home.join("Developer"), b"not-a-dir").unwrap();

    let detected = detect_default_scan_roots(&provider);
    assert_eq!(detected.len(), 2);
    assert!(detected.iter().any(|p| p.ends_with("Projects")));
    assert!(detected.iter().any(|p| p.ends_with("Code")));
    assert!(!detected.iter().any(|p| p == &provider.home));

    // Missing file returns defaults without error.
    let cfg_path = dir.path().join("config").join("config.toml");
    let mut cfg = AppConfig::load_from_path_with_provider(&cfg_path, &provider).unwrap();
    assert_eq!(cfg.active_days_threshold, 7);
    assert_eq!(cfg.language, "auto");
    assert_eq!(cfg.theme, "system");
    assert_eq!(cfg.enabled_categories, Category::all());
    assert_eq!(cfg.scan_roots.len(), 2);

    let hash_before = cfg.config_hash();
    assert_eq!(hash_before.len(), 64);

    // Modify, inject a forbidden root `/`, save, and reload.
    cfg.active_days_threshold = 14;
    cfg.language = "zh-CN".into();
    cfg.theme = "dark".into();
    cfg.whitelist_globs.push("**/important/**".into());
    assert!(cfg.add_whitelist_path(provider.home.join("Projects")));
    assert!(!cfg.add_whitelist_path(provider.home.join("Projects"))); // deduped
    cfg.scan_roots.push(PathBuf::from("/"));

    cfg.save_to_path(&cfg_path).unwrap();
    assert!(cfg_path.exists());

    let reloaded = AppConfig::load_from_path_with_provider(&cfg_path, &provider).unwrap();
    assert_eq!(reloaded.active_days_threshold, 14);
    assert_eq!(reloaded.language, "zh-CN");
    assert_eq!(reloaded.theme, "dark");
    assert_eq!(
        reloaded.whitelist_globs,
        vec!["**/important/**".to_string()]
    );
    // Forbidden root `/` must be stripped on load.
    assert!(!reloaded.scan_roots.iter().any(|p| p == Path::new("/")));
    assert_ne!(reloaded.config_hash(), hash_before);
}

#[test]
fn canonical_candidate_dedup_merges_tags_and_respects_priority() {
    let dir = TempDir::new().unwrap();
    let npx_dir = dir.path().join(".npm").join("_npx");
    fs::create_dir_all(&npx_dir).unwrap();

    // Unnormalized alias path to the same directory.
    let alias_path = dir.path().join(".npm").join(".").join("_npx");

    let mcp_candidate = RuleCandidate::new(
        "cache.mcp.npx",
        "MCP Temp Server Cache (npx)",
        Category::ToolCaches,
        RiskTier::SafeRebuildable,
        alias_path,
        CleanStrategy::Trash,
    )
    .with_tags(["mcp", "temp"])
    .with_active_processes(["node"])
    .with_priority(50);

    let npm_candidate = RuleCandidate::new(
        "cache.npm.npx",
        "npm _npx Cache",
        Category::ToolCaches,
        RiskTier::SafeRebuildable,
        &npx_dir,
        CleanStrategy::Trash,
    )
    .with_tags(["npm"])
    .with_active_processes(["npm"])
    .with_priority(10);

    // Even when lower-priority MCP rule appears first, higher-priority npm rule becomes owner
    // and retains merged `"mcp"` tag so UI filtering works with zero byte double-counting.
    let deduped = deduplicate_candidates(vec![mcp_candidate, npm_candidate]);
    assert_eq!(deduped.len(), 1);
    let owner = &deduped[0];
    assert_eq!(owner.rule_id, "cache.npm.npx");
    assert!(owner.tags.contains(&"npm".to_string()));
    assert!(owner.tags.contains(&"mcp".to_string()));
    assert!(owner.tags.contains(&"temp".to_string()));
    assert!(owner.active_process_names.contains(&"npm".to_string()));
    assert!(owner.active_process_names.contains(&"node".to_string()));

    // Virtual candidates stay distinct unless deduplicate_key collides.
    let v1 = RuleCandidate::new(
        "docker.builder",
        "Docker Buildx Cache",
        Category::ModelsDocker,
        RiskTier::SafeRebuildable,
        PathBuf::from("docker://buildx"),
        CleanStrategy::DelegateCli {
            program: "docker".into(),
            args: vec!["builder".into(), "prune".into(), "-f".into()],
            preview_cmd: "docker builder prune -f".into(),
        },
    )
    .with_virtual(true);

    let v2 = RuleCandidate::new(
        "docker.images",
        "Docker Dangling Images",
        Category::ModelsDocker,
        RiskTier::SafeRebuildable,
        PathBuf::from("docker://images"),
        CleanStrategy::DelegateCli {
            program: "docker".into(),
            args: vec!["image".into(), "prune".into(), "-f".into()],
            preview_cmd: "docker image prune -f".into(),
        },
    )
    .with_virtual(true);

    assert_eq!(deduplicate_candidates(vec![v1, v2]).len(), 2);
}

#[test]
fn scan_coordinator_streams_events_reconciles_hardlinks_and_honors_cancel() {
    let dir = TempDir::new().unwrap();
    let provider = StaticPathProvider::from_root(dir.path());
    let store = provider.home.join("store");
    let proj_a = provider
        .home
        .join("Projects")
        .join("a")
        .join("node_modules");
    let proj_b = provider
        .home
        .join("Projects")
        .join("b")
        .join("node_modules");
    fs::create_dir_all(&store).unwrap();
    fs::create_dir_all(&proj_a).unwrap();
    fs::create_dir_all(&proj_b).unwrap();

    let blob = store.join("pkg.bin");
    fs::write(&blob, vec![0x55u8; 32 * 1024]).unwrap();
    fs::hard_link(&blob, proj_a.join("pkg.bin")).unwrap();
    fs::hard_link(&blob, proj_b.join("pkg.bin")).unwrap();

    let shared_phys =
        cleaner_core::physical_file_size(&blob, &fs::symlink_metadata(&blob).unwrap());

    let candidates = vec![
        RuleCandidate::new(
            "cache.pnpm.store",
            "pnpm store",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            &store,
            CleanStrategy::Trash,
        )
        .with_hardlink_heavy(true),
        RuleCandidate::new(
            "build.node_modules",
            "proj-a node_modules",
            Category::ProjectBuilds,
            RiskTier::SafeRebuildable,
            &proj_a,
            CleanStrategy::Trash,
        )
        .with_hardlink_heavy(true),
        RuleCandidate::new(
            "build.node_modules",
            "proj-b node_modules",
            Category::ProjectBuilds,
            RiskTier::SafeRebuildable,
            &proj_b,
            CleanStrategy::Trash,
        )
        .with_hardlink_heavy(true),
    ];

    let cfg = AppConfig::default_for_provider(&provider);
    let sink = CollectingSink::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let clock = FixedClock::from_ms(1_760_000_000_000);
    let guard = MountGuard::empty();

    let report: ScanReport = ScanCoordinator::run(
        candidates.clone(),
        &ScanOptions::default(),
        &cfg,
        &provider,
        &AllowAllEvaluator,
        &sink,
        &cancel,
        &clock,
        &guard,
    )
    .unwrap();

    assert_eq!(report.items.len(), 3);
    assert_eq!(report.categories.len(), 4);
    // Across all 3 items (store + a + b), all 3 links are covered -> reclaimed ONCE, shared == 0!
    assert_eq!(report.totals.physical_bytes, shared_phys);
    assert_eq!(report.totals.reclaimable_now_bytes, shared_phys);
    assert_eq!(report.totals.shared_hardlink_bytes, 0);

    // Within ProjectBuilds alone (only a + b = 2 of 3 links), space is still shared with store!
    let proj_cat = report
        .categories
        .iter()
        .find(|c| c.category == Category::ProjectBuilds)
        .unwrap();
    assert_eq!(proj_cat.item_count, 2);
    assert_eq!(proj_cat.reclaimable_now_bytes, 0);
    assert_eq!(proj_cat.shared_hardlink_bytes, shared_phys);

    // Display path contracts synthetic home to `~`.
    assert!(
        report
            .items
            .iter()
            .all(|it| it.display_path.starts_with('~'))
    );
    assert_eq!(
        shorten_display_path(&store, Some(&provider.home)),
        format!("~{}store", std::path::MAIN_SEPARATOR)
    );

    // Streaming event order check: starts with Started, ends with Completed.
    let events = sink.events();
    assert!(matches!(events.first(), Some(ScanEvent::Started { .. })));
    assert!(matches!(events.last(), Some(ScanEvent::Completed { .. })));

    // Pre-cancelled run emits Cancelled and returns CoreError::Cancelled.
    let cancelled_flag = Arc::new(AtomicBool::new(true));
    let cancel_sink = CollectingSink::new();
    let err = ScanCoordinator::run(
        candidates,
        &ScanOptions::default(),
        &cfg,
        &provider,
        &AllowAllEvaluator,
        &cancel_sink,
        &cancelled_flag,
        &clock,
        &guard,
    )
    .unwrap_err();
    assert!(matches!(err, CoreError::Cancelled));
    assert!(matches!(
        cancel_sink.events().last(),
        Some(ScanEvent::Cancelled)
    ));
    let _ = NoopSink;
    let _ = cancel.load(Ordering::Relaxed);
}

#[test]
fn blocked_and_advisory_items_report_zero_reclaimable_while_keeping_physical_honest() {
    struct BlockByRuleEvaluator;
    impl cleaner_core::SafetyEvaluator for BlockByRuleEvaluator {
        fn evaluate(
            &self,
            candidate: &RuleCandidate,
            _size: &SizeBreakdown,
            _last_modified_ms: i64,
        ) -> SafetyDecision {
            if candidate.rule_id == "blocked.cache" {
                SafetyDecision::block(vec![SafetyReason::new("active_project", "active")])
            } else {
                SafetyDecision::allow()
            }
        }
    }

    let dir = TempDir::new().unwrap();
    let provider = StaticPathProvider::from_root(dir.path());
    let allowed_dir = provider.cache.join("allowed");
    let blocked_dir = provider.cache.join("blocked");
    let advisory_dir = provider.home.join(".colima").join("default");
    let vacuum_file = provider.home.join("state.vscdb");
    fs::create_dir_all(&allowed_dir).unwrap();
    fs::create_dir_all(&blocked_dir).unwrap();
    fs::create_dir_all(&advisory_dir).unwrap();

    let allowed_file = allowed_dir.join("ok.bin");
    let blocked_file = blocked_dir.join("busy.bin");
    let advisory_file = advisory_dir.join("vm.img");
    fs::write(&allowed_file, vec![0x11u8; 16 * 1024]).unwrap();
    fs::write(&blocked_file, vec![0x22u8; 32 * 1024]).unwrap();
    fs::write(&advisory_file, vec![0x33u8; 24 * 1024]).unwrap();
    fs::write(&vacuum_file, vec![0x44u8; 8 * 1024]).unwrap();

    let allowed_phys = cleaner_core::physical_file_size(
        &allowed_file,
        &fs::symlink_metadata(&allowed_file).unwrap(),
    );
    let blocked_phys = cleaner_core::physical_file_size(
        &blocked_file,
        &fs::symlink_metadata(&blocked_file).unwrap(),
    );
    let advisory_phys = cleaner_core::physical_file_size(
        &advisory_file,
        &fs::symlink_metadata(&advisory_file).unwrap(),
    );
    let vacuum_phys = cleaner_core::physical_file_size(
        &vacuum_file,
        &fs::symlink_metadata(&vacuum_file).unwrap(),
    );

    let candidates = vec![
        RuleCandidate::new(
            "allowed.cache",
            "Allowed Cache",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            &allowed_dir,
            CleanStrategy::Trash,
        )
        .with_active_processes(["uv"]),
        RuleCandidate::new(
            "blocked.cache",
            "Blocked Cache",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            &blocked_dir,
            CleanStrategy::Trash,
        ),
        RuleCandidate::new(
            "docker.vm.colima_macos",
            "Colima Advisory",
            Category::ModelsDocker,
            RiskTier::HighRiskExternal,
            &advisory_dir,
            CleanStrategy::AdvisoryOnly {
                guidance_key: "colima_macos".to_string(),
            },
        ),
        RuleCandidate::new(
            "agent.cursor.vscdb",
            "SQLite Vacuum",
            Category::AgentData,
            RiskTier::HighRiskExternal,
            &vacuum_file,
            CleanStrategy::VacuumOffline {
                guidance_key: "cursor_vscdb".to_string(),
            },
        ),
    ];

    let cfg = AppConfig::default_for_provider(&provider);
    let report = ScanCoordinator::run(
        candidates,
        &ScanOptions::default(),
        &cfg,
        &provider,
        &BlockByRuleEvaluator,
        &NoopSink,
        &Arc::new(AtomicBool::new(false)),
        &FixedClock::from_ms(1_760_000_000_000),
        &MountGuard::empty(),
    )
    .unwrap();

    let allowed_item = report
        .items
        .iter()
        .find(|i| i.rule_id == "allowed.cache")
        .unwrap();
    assert_eq!(allowed_item.size.reclaimable_now_bytes, allowed_phys);
    assert_eq!(allowed_item.active_process_names, vec!["uv".to_string()]);

    for non_reclaimable_rule in [
        "blocked.cache",
        "docker.vm.colima_macos",
        "agent.cursor.vscdb",
    ] {
        let item = report
            .items
            .iter()
            .find(|i| i.rule_id == non_reclaimable_rule)
            .unwrap();
        assert_eq!(
            item.size.reclaimable_now_bytes, 0,
            "{non_reclaimable_rule} must report 0 reclaimable_now_bytes"
        );
        assert!(
            item.size.physical_bytes > 0 && item.size.logical_bytes > 0,
            "{non_reclaimable_rule} must preserve honest physical/logical bytes"
        );
    }

    // Global totals: physical sums all 4 items, reclaimable includes ONLY `allowed.cache`.
    assert_eq!(
        report.totals.physical_bytes,
        allowed_phys + blocked_phys + advisory_phys + vacuum_phys
    );
    assert_eq!(report.totals.reclaimable_now_bytes, allowed_phys);

    let tool_cat = report
        .categories
        .iter()
        .find(|c| c.category == Category::ToolCaches)
        .unwrap();
    assert_eq!(tool_cat.physical_bytes, allowed_phys + blocked_phys);
    assert_eq!(tool_cat.reclaimable_now_bytes, allowed_phys);

    let docker_cat = report
        .categories
        .iter()
        .find(|c| c.category == Category::ModelsDocker)
        .unwrap();
    assert_eq!(docker_cat.physical_bytes, advisory_phys);
    assert_eq!(docker_cat.reclaimable_now_bytes, 0);

    let agent_cat = report
        .categories
        .iter()
        .find(|c| c.category == Category::AgentData)
        .unwrap();
    assert_eq!(agent_cat.physical_bytes, vacuum_phys);
    assert_eq!(agent_cat.reclaimable_now_bytes, 0);
}

#[test]
fn inspect_item_children_sorts_truncates_clamps_and_handles_single_files() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("target");
    let big_dir = root.join("deps");
    let mid_dir = root.join("incremental");
    let small_dir = root.join("build");
    fs::create_dir_all(big_dir.join("nested")).unwrap();
    fs::create_dir_all(&mid_dir).unwrap();
    fs::create_dir_all(&small_dir).unwrap();

    // Distinct sizes so descending sort order is deterministic across 4K/8K block filesystems.
    fs::write(
        big_dir.join("nested").join("huge.rlib"),
        vec![0xAAu8; 256 * 1024],
    )
    .unwrap();
    fs::write(big_dir.join("extra.o"), vec![0xABu8; 64 * 1024]).unwrap();
    fs::write(mid_dir.join("state.bin"), vec![0xBBu8; 128 * 1024]).unwrap();
    let loose_file = root.join("artifact.bin");
    fs::write(&loose_file, vec![0xCCu8; 48 * 1024]).unwrap();
    fs::write(small_dir.join("tiny.txt"), vec![0xDDu8; 4 * 1024]).unwrap();

    // Full report (limit 12 > 4 children -> not truncated).
    let full = inspect_item_children(&root, 12).unwrap();
    assert!(!full.truncated);
    assert_eq!(full.total_children_count, 4);
    assert_eq!(full.other_count, 0);
    assert_eq!(full.other_bytes, 0);
    assert_eq!(full.children.len(), 4);
    assert_eq!(full.children[0].name, "deps");
    assert!(full.children[0].is_dir);
    assert_eq!(full.children[0].file_count, 2);
    assert_eq!(full.children[1].name, "incremental");
    assert_eq!(full.children[2].name, "artifact.bin");
    assert!(!full.children[2].is_dir);
    assert_eq!(full.children[2].file_count, 1);
    assert_eq!(full.children[3].name, "build");
    for pair in full.children.windows(2) {
        assert!(pair[0].physical_bytes >= pair[1].physical_bytes);
    }

    // Truncated report (limit 2 -> top 2 shown, remaining 2 rolled into other_bytes/other_count).
    let top2 = inspect_item_children(&root, 2).unwrap();
    assert!(top2.truncated);
    assert_eq!(top2.children.len(), 2);
    assert_eq!(top2.total_children_count, 4);
    assert_eq!(top2.other_count, 2);
    let shown_bytes: u64 = top2.children.iter().map(|c| c.physical_bytes).sum();
    assert_eq!(shown_bytes + top2.other_bytes, top2.total_physical_bytes);
    assert_eq!(top2.total_physical_bytes, full.total_physical_bytes);

    // Limit 0 clamps to 1.
    let clamped = inspect_item_children(&root, 0).unwrap();
    assert_eq!(clamped.children.len(), 1);
    assert!(clamped.truncated);
    assert_eq!(clamped.other_count, 3);

    // Single-file inspection returns 1 child with exact physical size.
    let single = inspect_item_children(&loose_file, 10).unwrap();
    assert!(!single.truncated);
    assert_eq!(single.total_children_count, 1);
    assert_eq!(single.children.len(), 1);
    assert_eq!(single.children[0].name, "artifact.bin");
    assert!(!single.children[0].is_dir);
    assert_eq!(
        single.children[0].physical_bytes,
        single.total_physical_bytes
    );
    assert!(single.total_physical_bytes >= 48 * 1024);

    // Bounded depth & entry caps set `truncated == true` deterministically without hanging.
    let deep = root.join("deep");
    let leaf = deep.join("l1").join("l2").join("l3").join("l4");
    fs::create_dir_all(&leaf).unwrap();
    fs::write(leaf.join("buried.bin"), vec![0xEEu8; 16 * 1024]).unwrap();

    let depth_capped = inspect_item_children_with_limits(
        &root,
        50,
        InspectLimits {
            max_depth: 2,
            max_entries: 25_000,
            timeout: Duration::from_secs(2),
        },
        None,
    )
    .unwrap();
    assert!(
        depth_capped.truncated,
        "depth-bounded inspection must report truncated=true when deeper entries exist"
    );

    let entry_capped = inspect_item_children_with_limits(
        &root,
        50,
        InspectLimits {
            max_depth: 6,
            max_entries: 2,
            timeout: Duration::from_secs(2),
        },
        None,
    )
    .unwrap();
    assert!(
        entry_capped.truncated,
        "entry-capped inspection must report truncated=true"
    );
}

#[test]
fn inspect_item_children_enforces_symlinks_cloud_placeholders_and_forbidden_roots() {
    let dir = TempDir::new().unwrap();
    let inspect_dir = dir.path().join("cache");
    let outside_dir = dir.path().join("outside_secret");
    fs::create_dir_all(&inspect_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    // Forbidden OS root & virtual URI must be rejected.
    #[cfg(unix)]
    assert!(matches!(
        inspect_item_children(Path::new("/"), 10),
        Err(CoreError::InvalidPath { .. })
    ));
    #[cfg(windows)]
    assert!(matches!(
        inspect_item_children(Path::new("C:\\"), 10),
        Err(CoreError::InvalidPath { .. })
    ));
    assert!(matches!(
        inspect_item_children(Path::new("docker://buildx-cache"), 10),
        Err(CoreError::InvalidPath { .. })
    ));
    assert!(matches!(
        inspect_item_children(Path::new(""), 10),
        Err(CoreError::InvalidPath { .. })
    ));

    // Forbidden mount guard must reject paths beneath virtual/network mounts.
    let guard = MountGuard::from_mountinfo(
        "52 41 0:48 / /mnt/nas rw,relatime - nfs4 10.0.0.5:/export rw\n",
    );
    assert!(matches!(
        inspect_item_children_with_limits(
            Path::new("/mnt/nas/cache"),
            10,
            InspectLimits::default(),
            Some(&guard),
        ),
        Err(CoreError::InvalidPath { .. })
    ));

    // Cloud placeholder reports 0 physical bytes without hydrating.
    let regular = inspect_dir.join("real.bin");
    let placeholder = inspect_dir.join(".evicted_video.webp.icloud");
    fs::write(&regular, vec![0x11u8; 32 * 1024]).unwrap();
    fs::write(&placeholder, vec![0x22u8; 64 * 1024]).unwrap();
    fs::write(
        outside_dir.join("huge_secret.bin"),
        vec![0x33u8; 512 * 1024],
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&outside_dir, inspect_dir.join("escape_dir")).unwrap();
        symlink(
            outside_dir.join("huge_secret.bin"),
            inspect_dir.join("escape_file"),
        )
        .unwrap();

        let top_symlink = dir.path().join("top_link");
        symlink(&inspect_dir, &top_symlink).unwrap();
        assert!(matches!(
            inspect_item_children(&top_symlink, 10),
            Err(CoreError::InvalidPath { .. })
        ));
    }

    let report = inspect_item_children(&inspect_dir, 20).unwrap();
    let real_entry = report
        .children
        .iter()
        .find(|c| c.name == "real.bin")
        .expect("missing regular file");
    assert!(real_entry.physical_bytes >= 32 * 1024);

    let icloud_entry = report
        .children
        .iter()
        .find(|c| c.name == ".evicted_video.webp.icloud")
        .expect("missing icloud entry");
    assert_eq!(
        icloud_entry.physical_bytes, 0,
        "cloud placeholder must report 0 physical bytes"
    );

    assert!(
        !report
            .children
            .iter()
            .any(|c| c.name == "escape_dir" || c.name == "escape_file"),
        "symlink children must never be traversed or reported"
    );
    assert_eq!(report.total_physical_bytes, real_entry.physical_bytes);
}

#[test]
fn evaluate_presets_matches_ui_semantics_and_excludes_blocked_or_advisory() {
    let make_item = |id: &str,
                     category: Category,
                     risk_tier: RiskTier,
                     strategy: CleanStrategy,
                     safety: SafetyDecision,
                     reclaimable: u64,
                     physical: u64,
                     shared: u64| ScanItem {
        id: id.into(),
        rule_id: format!("rule.{id}"),
        name: id.into(),
        category,
        risk_tier,
        path: PathBuf::from(format!("/tmp/{id}")),
        display_path: format!("~/{id}"),
        project_root: None,
        tags: Vec::new(),
        active_process_names: Vec::new(),
        size: SizeBreakdown {
            physical_bytes: physical,
            logical_bytes: physical,
            reclaimable_now_bytes: reclaimable,
            shared_hardlink_bytes: shared,
            cow_estimated: false,
            file_count: 10,
        },
        last_modified_ms: 1_700_000_000_000,
        strategy,
        safety,
        selected_by_default: false,
    };

    let report = ScanReport {
        scan_id: "scan-presets".into(),
        started_at: "2026-12-05T00:00:00Z".into(),
        completed_at: "2026-12-05T00:00:01Z".into(),
        duration_ms: 100,
        totals: SizeBreakdown::default(),
        categories: Vec::new(),
        items: vec![
            // T1 Allow AgentData -> SafeQuick + AiMediaLogs
            make_item(
                "ag-rec",
                Category::AgentData,
                RiskTier::SafeRebuildable,
                CleanStrategy::Trash,
                SafetyDecision::allow(),
                400,
                400,
                0,
            ),
            // T2 Warn AgentData -> AiMediaLogs ONLY (not SafeQuick!)
            make_item(
                "ag-hist",
                Category::AgentData,
                RiskTier::CautionHistory,
                CleanStrategy::Trash,
                SafetyDecision::warn(vec![SafetyReason::new("caution_history", "history")]),
                200,
                200,
                0,
            ),
            // VacuumOffline AgentData -> excluded from ALL presets
            make_item(
                "ag-vscdb",
                Category::AgentData,
                RiskTier::HighRiskExternal,
                CleanStrategy::VacuumOffline {
                    guidance_key: "cursor_state_vscdb_vacuum".into(),
                },
                SafetyDecision::warn(vec![SafetyReason::new("active_sqlite_wal", "wal")]),
                0,
                900,
                0,
            ),
            // Blocked AgentData -> excluded from ALL presets
            make_item(
                "ag-live",
                Category::AgentData,
                RiskTier::SafeRebuildable,
                CleanStrategy::Trash,
                SafetyDecision::block(vec![SafetyReason::new("live_agent_session", "live")]),
                0,
                500,
                0,
            ),
            // T1 Allow ProjectBuilds with hardlinks -> SafeQuick + StaleBuilds
            make_item(
                "build-nm",
                Category::ProjectBuilds,
                RiskTier::SafeRebuildable,
                CleanStrategy::Trash,
                SafetyDecision::allow(),
                300,
                500,
                200,
            ),
            // T2 Warn ProjectBuilds -> StaleBuilds ONLY
            make_item(
                "build-wt",
                Category::ProjectBuilds,
                RiskTier::CautionHistory,
                CleanStrategy::DelegateCli {
                    program: "git".into(),
                    args: vec!["worktree".into(), "remove".into(), "/tmp/wt".into()],
                    preview_cmd: "git worktree remove /tmp/wt".into(),
                },
                SafetyDecision::warn(vec![SafetyReason::new("worktree_clean_pushed", "clean")]),
                150,
                150,
                0,
            ),
            // T1 Allow ToolCaches -> SafeQuick ONLY
            make_item(
                "cache-pw",
                Category::ToolCaches,
                RiskTier::SafeRebuildable,
                CleanStrategy::Trash,
                SafetyDecision::allow(),
                600,
                600,
                0,
            ),
            // T1 Warn ToolCaches -> excluded from SafeQuick (requires Allow)
            make_item(
                "cache-warn",
                Category::ToolCaches,
                RiskTier::SafeRebuildable,
                CleanStrategy::Trash,
                SafetyDecision::warn(vec![SafetyReason::new("recent", "warn")]),
                100,
                100,
                0,
            ),
            // T1 Allow ModelsDocker (BuildKit) -> SafeQuick + DeepCaches
            make_item(
                "docker-buildx",
                Category::ModelsDocker,
                RiskTier::SafeRebuildable,
                CleanStrategy::DelegateCli {
                    program: "docker".into(),
                    args: vec!["builder".into(), "prune".into(), "-f".into()],
                    preview_cmd: "docker builder prune -f".into(),
                },
                SafetyDecision::allow(),
                700,
                700,
                0,
            ),
            // T3 Warn ModelsDocker (Ollama) -> DeepCaches ONLY
            make_item(
                "ollama-model",
                Category::ModelsDocker,
                RiskTier::HighRiskExternal,
                CleanStrategy::DelegateCli {
                    program: "ollama".into(),
                    args: vec!["rm".into(), "qwen".into()],
                    preview_cmd: "ollama rm qwen".into(),
                },
                SafetyDecision::warn(vec![SafetyReason::new("large_llm_weight", "large")]),
                1200,
                1200,
                0,
            ),
            // AdvisoryOnly ModelsDocker (Docker.raw) -> excluded from ALL presets
            make_item(
                "docker-raw",
                Category::ModelsDocker,
                RiskTier::HighRiskExternal,
                CleanStrategy::AdvisoryOnly {
                    guidance_key: "docker_raw_macos".into(),
                },
                SafetyDecision::warn(vec![SafetyReason::new("sparse_vm_disk", "sparse")]),
                0,
                5000,
                0,
            ),
        ],
        skipped_permissions: Vec::new(),
        warnings: Vec::new(),
    };

    let all = evaluate_presets(&report);
    assert_eq!(all.len(), 4);
    assert_eq!(all[0].id, PresetId::SafeQuick);
    assert_eq!(all[1].id, PresetId::AiMediaLogs);
    assert_eq!(all[2].id, PresetId::StaleBuilds);
    assert_eq!(all[3].id, PresetId::DeepCaches);

    let safe_quick = preset_by_id(&report, PresetId::SafeQuick);
    assert_eq!(safe_quick, all[0]);
    assert_eq!(
        safe_quick.item_ids,
        vec!["ag-rec", "build-nm", "cache-pw", "docker-buildx"]
    );
    assert_eq!(safe_quick.item_count, 4);
    assert_eq!(safe_quick.reclaimable_bytes, 400 + 300 + 600 + 700);
    assert_eq!(safe_quick.physical_bytes, 400 + 500 + 600 + 700);
    assert_eq!(safe_quick.shared_hardlink_bytes, 200);

    let ai = preset_by_id(&report, PresetId::AiMediaLogs);
    assert_eq!(ai.item_ids, vec!["ag-rec", "ag-hist"]);
    assert_eq!(ai.reclaimable_bytes, 600);

    let builds = preset_by_id(&report, PresetId::StaleBuilds);
    assert_eq!(builds.item_ids, vec!["build-nm", "build-wt"]);
    assert_eq!(builds.reclaimable_bytes, 450);
    assert_eq!(builds.shared_hardlink_bytes, 200);

    let deep = preset_by_id(&report, PresetId::DeepCaches);
    assert_eq!(deep.item_ids, vec!["docker-buildx", "ollama-model"]);
    assert_eq!(deep.reclaimable_bytes, 1900);
}

#[test]
fn streaming_scan_emits_monotonic_progress_mid_walk_and_preserves_inodes_after_pruning() {
    let dir = TempDir::new().unwrap();
    let provider = StaticPathProvider::from_root(dir.path());

    // Create a large flat directory (> 600 files) so `measure_path`'s 512-entry throttled
    // progress callback triggers during traversal.
    let many_dir = provider.cache.join("many-files");
    fs::create_dir_all(&many_dir).unwrap();
    for i in 0..600u32 {
        fs::write(many_dir.join(format!("f_{i:04}.txt")), b"abcd").unwrap();
    }

    // Verify `measure_path` invokes `progress_callback` directly.
    let cb_hits = AtomicU64::new(0);
    let cb = |entries: u64, _path: &Path| {
        if entries > 0 {
            cb_hits.fetch_add(1, Ordering::Relaxed);
        }
    };
    let direct_tracker = InodeTracker::new();
    let direct_opts = MeasureOptions {
        progress_callback: Some(&cb),
        ..MeasureOptions::default()
    };
    let direct_m = measure_path(&many_dir, &direct_tracker, &direct_opts).unwrap();
    assert_eq!(direct_m.size.file_count, 600);
    assert!(
        cb_hits.load(Ordering::Relaxed) >= 1,
        "expected throttled progress_callback to fire at least once for 600 files"
    );

    // Also add 3 hardlinked candidates (store + proj-a + proj-b) to verify `run_with_inodes`
    // and `recompute_report_aggregates_with_inodes` after pruning.
    let store = provider.home.join("pnpm-store");
    let proj_a = provider
        .home
        .join("Projects")
        .join("a")
        .join("node_modules");
    let proj_b = provider
        .home
        .join("Projects")
        .join("b")
        .join("node_modules");
    fs::create_dir_all(&store).unwrap();
    fs::create_dir_all(&proj_a).unwrap();
    fs::create_dir_all(&proj_b).unwrap();

    let blob = store.join("shared.bin");
    fs::write(&blob, vec![0x77u8; 32 * 1024]).unwrap();
    fs::hard_link(&blob, proj_a.join("shared.bin")).unwrap();
    fs::hard_link(&blob, proj_b.join("shared.bin")).unwrap();
    let shared_phys =
        cleaner_core::physical_file_size(&blob, &fs::symlink_metadata(&blob).unwrap());

    let candidates = vec![
        RuleCandidate::new(
            "cache.many",
            "Many Files Cache",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            &many_dir,
            CleanStrategy::Trash,
        ),
        RuleCandidate::new(
            "cache.pnpm.store",
            "pnpm store",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            &store,
            CleanStrategy::Trash,
        )
        .with_hardlink_heavy(true),
        RuleCandidate::new(
            "build.node_modules",
            "proj-a node_modules",
            Category::ProjectBuilds,
            RiskTier::SafeRebuildable,
            &proj_a,
            CleanStrategy::Trash,
        )
        .with_hardlink_heavy(true),
        RuleCandidate::new(
            "build.node_modules",
            "proj-b node_modules",
            Category::ProjectBuilds,
            RiskTier::SafeRebuildable,
            &proj_b,
            CleanStrategy::Trash,
        )
        .with_hardlink_heavy(true),
    ];

    let cfg = AppConfig::default_for_provider(&provider);
    let sink = CollectingSink::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let clock = FixedClock::from_ms(1_760_000_000_000);
    let guard = MountGuard::empty();

    let mut out = ScanCoordinator::run_with_inodes(
        candidates,
        &ScanOptions::default(),
        &cfg,
        &provider,
        &AllowAllEvaluator,
        &sink,
        &cancel,
        &clock,
        &guard,
    )
    .unwrap();

    let events = sink.events();
    assert!(matches!(events.first(), Some(ScanEvent::Started { .. })));
    assert!(matches!(events.last(), Some(ScanEvent::Completed { .. })));

    let mut item_found_count = 0u64;
    let mut item_found_reclaim = 0u64;
    let mut item_found_phys = 0u64;
    let mut progress_count = 0usize;
    let mut prev_entries = 0u64;
    let mut prev_items = 0u64;
    let mut prev_reclaim = 0u64;
    let mut prev_phys = 0u64;

    for ev in &events {
        match ev {
            ScanEvent::ItemFound { item } => {
                item_found_count += 1;
                item_found_reclaim =
                    item_found_reclaim.saturating_add(item.size.reclaimable_now_bytes);
                item_found_phys = item_found_phys.saturating_add(item.size.physical_bytes);
            }
            ScanEvent::Progress {
                scanned_entries,
                found_items,
                found_reclaimable_bytes,
                found_physical_bytes,
                ..
            } => {
                progress_count += 1;
                assert!(
                    *scanned_entries >= prev_entries,
                    "scanned_entries regressed: {scanned_entries} < {prev_entries}"
                );
                assert!(
                    *found_items >= prev_items,
                    "found_items regressed: {found_items} < {prev_items}"
                );
                assert!(
                    *found_reclaimable_bytes >= prev_reclaim,
                    "found_reclaimable_bytes regressed: {found_reclaimable_bytes} < {prev_reclaim}"
                );
                assert!(
                    *found_physical_bytes >= prev_phys,
                    "found_physical_bytes regressed: {found_physical_bytes} < {prev_phys}"
                );
                prev_entries = *scanned_entries;
                prev_items = *found_items;
                prev_reclaim = *found_reclaimable_bytes;
                prev_phys = *found_physical_bytes;
            }
            _ => {}
        }
    }

    assert_eq!(item_found_count, 4);
    assert!(
        progress_count >= 5,
        "expected >= 5 progress events (4 items + mid-walk throttled progress), got {progress_count}"
    );
    assert_eq!(prev_items, 4);
    assert_eq!(prev_reclaim, item_found_reclaim);
    assert_eq!(prev_phys, item_found_phys);
    assert!(prev_entries >= 600);

    // Before pruning: store + proj-a + proj-b cover all 3/3 links -> shared == 0!
    assert_eq!(out.report.totals.shared_hardlink_bytes, 0);
    assert_eq!(out.item_inode_refs.len(), 3);

    // Prune `cache.many` and `cache.pnpm.store`, leaving ONLY `proj-a` + `proj-b` (2 of 3 links).
    out.report
        .items
        .retain(|it| it.rule_id == "build.node_modules");
    recompute_report_aggregates_with_inodes(&mut out.report, &out.item_inode_refs);

    assert_eq!(out.report.items.len(), 2);
    assert_eq!(out.report.totals.physical_bytes, shared_phys);
    assert_eq!(out.report.totals.reclaimable_now_bytes, 0);
    assert_eq!(out.report.totals.shared_hardlink_bytes, shared_phys);

    let builds_cat = out
        .report
        .categories
        .iter()
        .find(|c| c.category == Category::ProjectBuilds)
        .unwrap();
    assert_eq!(builds_cat.item_count, 2);
    assert_eq!(builds_cat.physical_bytes, shared_phys);
    assert_eq!(builds_cat.reclaimable_now_bytes, 0);
    assert_eq!(builds_cat.shared_hardlink_bytes, shared_phys);
}
