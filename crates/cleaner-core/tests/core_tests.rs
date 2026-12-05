use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use cleaner_core::{
    AllowAllEvaluator, AppConfig, AuditEntry, Category, CleanStrategy, CollectingSink, CoreError,
    DeleteMode, DiskVolumeInfo, DoctorNotice, DoctorReport, DoctorToolStatus, ExecutionItemResult,
    ExecutionItemStatus, ExecutionReport, FixedClock, InodeTracker, MeasureOptions, MountGuard,
    NoopSink, PathProvider, PlanItem, PlanManifest, RiskTier, RuleCandidate, SafetyDecision,
    SafetyReason, SafetyStatus, ScanCoordinator, ScanEvent, ScanItem, ScanOptions, ScanReport,
    SizeBreakdown, StaticPathProvider, UndoReport, deduplicate_candidates,
    detect_default_scan_roots, file_identity, is_cloud_placeholder, measure_path, parse_mountinfo,
    reconcile_item_sizes, shorten_display_path,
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
    })
    .unwrap();
    assert_eq!(ev_progress["event"], "progress");
    assert_eq!(ev_progress["scannedEntries"], 42);
    assert_eq!(ev_progress["foundItems"], 3);
    assert_eq!(ev_progress["currentPath"], "~/Projects/demo");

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
        freed_bytes: 4096,
        status: "trashed".into(),
        trashed_location: Some("~/.Trash/npx".into()),
        error: None,
    })
    .unwrap();
    assert_eq!(audit_val["trashedLocation"], "~/.Trash/npx");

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
