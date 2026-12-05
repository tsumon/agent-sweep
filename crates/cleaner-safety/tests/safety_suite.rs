//! Deterministic, isolated integration & unit test suite for `cleaner-safety`.
//! Zero tests read or mutate the host user's real `$HOME` or real OS Trash.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime};

use cleaner_core::{
    AppConfig, AuditEntry, Category, CleanStrategy, Clock, DeleteMode, ExecutionItemStatus,
    FixedClock, MountGuard, NoopSink, PathProvider, RiskTier, RuleCandidate, SafetyDecision,
    SafetyEvaluator, SafetyStatus, ScanCoordinator, ScanItem, ScanOptions, ScanReport,
    SizeBreakdown, StaticPathProvider, sha256_hex,
};
use cleaner_safety::{
    AuditJournal, CliGitInspector, DefaultSafetyEvaluator, GitInspector, GitWorktreeStatus,
    MS_PER_DAY, MS_PER_MINUTE, MockProcessInspector, PlanBuilder, PlanExecutor, ProcessInspector,
    RecycleBinPreflight, RunningProcess, SAFETY_STAGE_KEYS, evaluate_recycle_bin_limits,
    infer_category_from_rule_id, is_protected_credential_name, run_doctor_with_provider,
    validate_delegated_cli,
};
#[allow(deprecated)]
use filetime::{FileTime, set_file_mtime};
use tempfile::TempDir;
use walkdir::WalkDir;

/// Fixed reference clock (`2026-06-15T12:00:00Z`) used across deterministic tests.
const FIXED_NOW_MS: i64 = 1_781_524_800_000;

fn fixed_clock() -> Arc<FixedClock> {
    Arc::new(FixedClock::from_ms(FIXED_NOW_MS))
}

#[allow(deprecated)]
fn set_mtime_ms(path: &Path, epoch_ms: i64) {
    let secs = epoch_ms.div_euclid(1_000);
    let nanos = (epoch_ms.rem_euclid(1_000) as u32) * 1_000_000;
    set_file_mtime(path, FileTime::from_unix_time(secs, nanos)).expect("set_file_mtime");
}

fn write_file_with_mtime(path: &Path, content: &[u8], mtime_ms: i64) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create_dir_all");
    }
    fs::write(path, content).expect("write file");
    set_mtime_ms(path, mtime_ms);
}

fn make_isolated_env() -> (TempDir, Arc<StaticPathProvider>, AppConfig) {
    let tmp = TempDir::new().expect("tempdir");
    let provider = Arc::new(StaticPathProvider::from_root(tmp.path()));
    fs::create_dir_all(&provider.home).expect("create synthetic home");
    fs::create_dir_all(provider.home.join("Projects")).expect("create synthetic Projects");
    let mut cfg = AppConfig::default_for_provider(provider.as_ref());
    cfg.active_days_threshold = 7;
    (tmp, provider, cfg)
}

fn make_evaluator(
    cfg: AppConfig,
    provider: Arc<StaticPathProvider>,
    procs: Arc<MockProcessInspector>,
) -> Arc<DefaultSafetyEvaluator> {
    Arc::new(DefaultSafetyEvaluator::with_dependencies(
        cfg,
        provider,
        fixed_clock(),
        procs,
        Arc::new(CliGitInspector),
    ))
}

fn has_reason_code(decision: &SafetyDecision, code: &str) -> bool {
    decision.reasons.iter().any(|r| r.code == code)
}

#[cfg(unix)]
fn create_dir_symlink(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).expect("unix symlink");
}

#[cfg(windows)]
fn create_dir_symlink(target: &Path, link: &Path) {
    std::os::windows::fs::symlink_dir(target, link).expect("windows symlink_dir");
}

// ============================================================================
// 1. Stage 1 & 2: Forbidden OS roots, sensitive $HOME dirs, flags, Recycle Bin
// ============================================================================

#[test]
fn stage2_blocks_all_forbidden_os_and_sensitive_home_roots() {
    let (_tmp, provider, cfg) = make_isolated_env();
    let eval = make_evaluator(
        cfg,
        Arc::clone(&provider),
        Arc::new(MockProcessInspector::empty()),
    );
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;
    let size = SizeBreakdown::default();

    let os_forbidden = [
        "/",
        "/System",
        "/System/Library/CoreServices",
        "/Applications",
        "/Applications/Safari.app",
        "/usr",
        "/usr/local/bin",
        "/bin",
        "/sbin",
        "/etc",
        "/etc/hosts",
        "/var",
        "/var/db",
        "/proc",
        "/sys",
        "/dev",
        r"C:\",
        r"C:\Windows",
        r"C:\Windows\System32",
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\ProgramData",
        r"C:\Users",
    ];

    for raw in os_forbidden {
        let cand = RuleCandidate::new(
            "test.forbidden",
            "Forbidden",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            PathBuf::from(raw),
            CleanStrategy::Trash,
        );
        let decision = eval.evaluate(&cand, &size, old_ms);
        assert_eq!(
            decision.status,
            SafetyStatus::Block,
            "expected forbidden path '{raw}' to be blocked, got: {decision:?}"
        );
    }

    // Synthetic `$HOME` itself and sensitive user subdirectories.
    let home = provider.home_dir().unwrap();
    let sensitive_home_paths = [
        home.clone(),
        home.join("Desktop"),
        home.join("Desktop").join("notes.txt"),
        home.join("Documents"),
        home.join("Downloads"),
        home.join(".ssh"),
        home.join(".ssh").join("known_hosts"),
        home.join(".gnupg"),
        home.join(".aws"),
        home.join(".kube"),
        home.join(".config").join("gh"),
    ];

    for p in sensitive_home_paths {
        let cand = RuleCandidate::new(
            "test.home",
            "Sensitive Home",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            p.clone(),
            CleanStrategy::Trash,
        );
        let decision = eval.evaluate(&cand, &size, old_ms);
        assert_eq!(
            decision.status,
            SafetyStatus::Block,
            "expected sensitive home path '{}' to be blocked, got: {decision:?}",
            p.display()
        );
    }

    // Legitimate aged build folder under `$HOME/Projects` must be allowed.
    let proj = home.join("Projects").join("aged-app");
    let nm = proj.join("node_modules");
    write_file_with_mtime(&proj.join("package.json"), b"{}", old_ms);
    write_file_with_mtime(
        &nm.join("pkg").join("index.js"),
        b"module.exports=1;",
        old_ms,
    );
    let ok_cand = RuleCandidate::new(
        "build.node_modules",
        "node_modules",
        Category::ProjectBuilds,
        RiskTier::SafeRebuildable,
        &nm,
        CleanStrategy::Trash,
    )
    .with_project_root(&proj)
    .with_scan_root(home.join("Projects"));
    let ok_decision = eval.evaluate(&ok_cand, &size, old_ms);
    assert_eq!(
        ok_decision.status,
        SafetyStatus::Allow,
        "expected aged node_modules to be allowed, got: {ok_decision:?}"
    );
}

#[test]
fn windows_recycle_bin_preflight_helper_blocks_nuke_and_oversized() {
    assert_eq!(
        evaluate_recycle_bin_limits("C:\\", true, Some(10_000_000), 0, 1024),
        RecycleBinPreflight::DisabledNukeOnDelete {
            volume: "C:\\".to_string()
        }
    );

    assert_eq!(
        evaluate_recycle_bin_limits("C:\\", false, Some(1_000_000), 200_000, 2_000_000),
        RecycleBinPreflight::ExceedsCapacity {
            volume: "C:\\".to_string(),
            target_bytes: 2_000_000,
            max_capacity_bytes: 1_000_000,
            used_bytes: 200_000,
        }
    );

    assert_eq!(
        evaluate_recycle_bin_limits("C:\\", false, Some(10_000_000), 200_000, 1_000_000),
        RecycleBinPreflight::Ok
    );
}

#[test]
fn stage1_blocks_icloud_placeholder_without_hydrating() {
    let (_tmp, provider, cfg) = make_isolated_env();
    let eval = make_evaluator(
        cfg,
        Arc::clone(&provider),
        Arc::new(MockProcessInspector::empty()),
    );
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;

    let placeholder = provider.cache.join(".huge-model.bin.icloud");
    write_file_with_mtime(&placeholder, b"", old_ms);

    let cand = RuleCandidate::new(
        "cache.test",
        "Placeholder",
        Category::ToolCaches,
        RiskTier::SafeRebuildable,
        &placeholder,
        CleanStrategy::Trash,
    );
    let decision = eval.evaluate(&cand, &SizeBreakdown::default(), old_ms);
    assert_eq!(decision.status, SafetyStatus::Block);
    assert!(has_reason_code(&decision, "cloud_placeholder"));
}

#[cfg(target_os = "macos")]
#[test]
fn stage1_blocks_macos_uf_immutable_file() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let (_tmp, provider, cfg) = make_isolated_env();
    let eval = make_evaluator(
        cfg,
        Arc::clone(&provider),
        Arc::new(MockProcessInspector::empty()),
    );
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;

    let locked_file = provider.cache.join("immutable.cache");
    write_file_with_mtime(&locked_file, b"protected", old_ms);

    let c_path = CString::new(locked_file.as_os_str().as_bytes()).unwrap();
    // Set UF_IMMUTABLE (0x2)
    let rc = unsafe { libc::chflags(c_path.as_ptr(), cleaner_core::MACOS_UF_IMMUTABLE) };
    assert_eq!(rc, 0, "chflags UF_IMMUTABLE failed");

    let cand = RuleCandidate::new(
        "cache.immutable",
        "Immutable",
        Category::ToolCaches,
        RiskTier::SafeRebuildable,
        &locked_file,
        CleanStrategy::Trash,
    );
    let decision = eval.evaluate(&cand, &SizeBreakdown::default(), old_ms);

    // Always clear flag before assertions so TempDir cleans up cleanly.
    let clear_rc = unsafe { libc::chflags(c_path.as_ptr(), 0) };
    assert_eq!(clear_rc, 0, "clearing UF_IMMUTABLE failed");

    assert_eq!(decision.status, SafetyStatus::Block);
    assert!(
        has_reason_code(&decision, "macos_sip_or_immutable"),
        "expected macos_sip_or_immutable, got: {decision:?}"
    );
}

// ============================================================================
// 2. Stage 2b: Credential / Config Denylist (target & embedded shallow scan)
// ============================================================================

#[test]
fn stage2b_blocks_credentials_and_embedded_secrets_without_false_blocking_node_modules() {
    let (_tmp, provider, cfg) = make_isolated_env();
    let eval = make_evaluator(
        cfg,
        Arc::clone(&provider),
        Arc::new(MockProcessInspector::empty()),
    );
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;

    let must_match = [
        "auth.json",
        "oauth_auth.json",
        "credentials.toml",
        "user_credential.json",
        "my_secret.txt",
        "api_token",
        "id_ed25519",
        "id_ed25519.pub",
        "id_rsa",
        ".env",
        ".env.local",
        ".env.production",
        "settings.json",
        "settings.local.json",
        "config.toml",
        "config.yaml",
        "mcp_config.json",
        "mcp.json",
        "CLAUDE.md",
        "AGENTS.md",
        "GEMINI.md",
        "hosts.json",
        "state.vscdb",
        ".npmrc",
        ".pypirc",
        ".netrc",
        "tls.pem",
        "private.key",
        "Cookies",
        "Login Data",
    ];
    for name in must_match {
        assert!(
            is_protected_credential_name(name),
            "expected '{name}' to match credential denylist"
        );
    }

    // Fake cache directory with embedded `.env` and `auth.json` must be BLOCKED.
    for secret_name in [".env", "auth.json", "nested/mcp_config.json"] {
        let dir = provider.cache.join(format!(
            "fake-cache-{}",
            secret_name.replace(['/', '.'], "_")
        ));
        write_file_with_mtime(&dir.join("normal.tmp"), b"ok", old_ms);
        write_file_with_mtime(&dir.join(secret_name), b"SECRET=1", old_ms);

        let cand = RuleCandidate::new(
            "cache.buggy",
            "Buggy Cache",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            &dir,
            CleanStrategy::Trash,
        );
        let decision = eval.evaluate(&cand, &SizeBreakdown::default(), old_ms);
        assert_eq!(
            decision.status,
            SafetyStatus::Block,
            "expected dir containing '{secret_name}' to be blocked"
        );
        assert!(has_reason_code(&decision, "embedded_protected_credential"));
    }

    // `node_modules/jsonwebtoken/token.js` should NOT false-block legitimate build cleanup.
    let proj = provider.home.join("Projects").join("jwt-app");
    let nm = proj.join("node_modules");
    write_file_with_mtime(&proj.join("package.json"), b"{}", old_ms);
    write_file_with_mtime(
        &nm.join("jsonwebtoken").join("token.js"),
        b"export const sign = () => {};",
        old_ms,
    );
    let cand = RuleCandidate::new(
        "build.node_modules",
        "node_modules",
        Category::ProjectBuilds,
        RiskTier::SafeRebuildable,
        &nm,
        CleanStrategy::Trash,
    )
    .with_project_root(&proj);
    let decision = eval.evaluate(&cand, &SizeBreakdown::default(), old_ms);
    assert_eq!(
        decision.status,
        SafetyStatus::Allow,
        "node_modules/jsonwebtoken/token.js should not false-block: {decision:?}"
    );
}

// ============================================================================
// 3. Stage 3: User Whitelist Paths, Globs, and `.agent-cleaner-ignore`
// ============================================================================

#[test]
fn stage3_blocks_whitelist_paths_globs_and_ignore_sentinel() {
    let (_tmp, provider, mut cfg) = make_isolated_env();
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;
    let projects = provider.home.join("Projects");

    let wl_proj = projects.join("pinned-proj");
    let wl_nm = wl_proj.join("node_modules");
    write_file_with_mtime(&wl_proj.join("package.json"), b"{}", old_ms);
    write_file_with_mtime(&wl_nm.join("a.js"), b"1", old_ms);

    let glob_proj = projects.join("corp-secret-app");
    let glob_nm = glob_proj.join("node_modules");
    write_file_with_mtime(&glob_proj.join("package.json"), b"{}", old_ms);
    write_file_with_mtime(&glob_nm.join("b.js"), b"2", old_ms);

    let sentinel_proj = projects.join("sentinel-app");
    let sentinel_nm = sentinel_proj.join("node_modules");
    write_file_with_mtime(&sentinel_proj.join("package.json"), b"{}", old_ms);
    write_file_with_mtime(&sentinel_proj.join(".agent-cleaner-ignore"), b"", old_ms);
    write_file_with_mtime(&sentinel_nm.join("c.js"), b"3", old_ms);

    cfg.whitelist_paths.push(wl_proj.clone());
    cfg.whitelist_globs.push("**/corp-secret-*/**".to_string());

    let eval = make_evaluator(
        cfg,
        Arc::clone(&provider),
        Arc::new(MockProcessInspector::empty()),
    );

    let d1 = eval.evaluate(
        &RuleCandidate::new(
            "build.nm",
            "nm",
            Category::ProjectBuilds,
            RiskTier::SafeRebuildable,
            &wl_nm,
            CleanStrategy::Trash,
        )
        .with_project_root(&wl_proj),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d1.status, SafetyStatus::Block);
    assert!(has_reason_code(&d1, "whitelisted_path"));

    let d2 = eval.evaluate(
        &RuleCandidate::new(
            "build.nm",
            "nm",
            Category::ProjectBuilds,
            RiskTier::SafeRebuildable,
            &glob_nm,
            CleanStrategy::Trash,
        )
        .with_project_root(&glob_proj),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d2.status, SafetyStatus::Block);
    assert!(has_reason_code(&d2, "whitelisted_glob"));

    let d3 = eval.evaluate(
        &RuleCandidate::new(
            "build.nm",
            "nm",
            Category::ProjectBuilds,
            RiskTier::SafeRebuildable,
            &sentinel_nm,
            CleanStrategy::Trash,
        )
        .with_project_root(&sentinel_proj),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d3.status, SafetyStatus::Block);
    assert!(has_reason_code(&d3, "ignore_sentinel"));
}

// ============================================================================
// 4. Stage 4: Active-Days Boundary (6d23h vs 7d1h) & 30-Min AI Live Floor
// ============================================================================

#[test]
fn stage4_enforces_active_days_boundary_and_30min_agent_floor() {
    let (_tmp, provider, cfg) = make_isolated_env();
    let eval = make_evaluator(
        cfg,
        Arc::clone(&provider),
        Arc::new(MockProcessInspector::empty()),
    );

    let six_d_23h = FIXED_NOW_MS - (7 * MS_PER_DAY - 60 * MS_PER_MINUTE);
    let seven_d_1h = FIXED_NOW_MS - (7 * MS_PER_DAY + 60 * MS_PER_MINUTE);

    // Project modified 6d23h ago -> BLOCKED.
    let active_proj = provider.home.join("Projects").join("active-proj");
    let active_target = active_proj.join("target");
    write_file_with_mtime(&active_proj.join("Cargo.toml"), b"[package]", seven_d_1h);
    write_file_with_mtime(
        &active_proj.join("src").join("main.rs"),
        b"fn main(){}",
        six_d_23h,
    );
    write_file_with_mtime(&active_target.join("app.o"), b"obj", seven_d_1h);

    let d_active = eval.evaluate(
        &RuleCandidate::new(
            "build.cargo",
            "target",
            Category::ProjectBuilds,
            RiskTier::SafeRebuildable,
            &active_target,
            CleanStrategy::Trash,
        )
        .with_project_root(&active_proj),
        &SizeBreakdown::default(),
        seven_d_1h,
    );
    assert_eq!(d_active.status, SafetyStatus::Block);
    assert!(has_reason_code(&d_active, "active_project"));

    // Project modified 7d1h ago -> ALLOWED.
    let cold_proj = provider.home.join("Projects").join("cold-proj");
    let cold_target = cold_proj.join("target");
    write_file_with_mtime(&cold_proj.join("Cargo.toml"), b"[package]", seven_d_1h);
    write_file_with_mtime(
        &cold_proj.join("src").join("main.rs"),
        b"fn main(){}",
        seven_d_1h,
    );
    write_file_with_mtime(&cold_target.join("app.o"), b"obj", seven_d_1h);

    let d_cold = eval.evaluate(
        &RuleCandidate::new(
            "build.cargo",
            "target",
            Category::ProjectBuilds,
            RiskTier::SafeRebuildable,
            &cold_target,
            CleanStrategy::Trash,
        )
        .with_project_root(&cold_proj),
        &SizeBreakdown::default(),
        seven_d_1h,
    );
    assert_eq!(
        d_cold.status,
        SafetyStatus::Allow,
        "7d1h project should be allowed, got: {d_cold:?}"
    );

    // Hard 30-minute floor on Category::AgentData even when active_days_threshold == 0!
    let mut zero_day_cfg = AppConfig::default_for_provider(provider.as_ref());
    zero_day_cfg.active_days_threshold = 0;
    let zero_eval = make_evaluator(
        zero_day_cfg,
        Arc::clone(&provider),
        Arc::new(MockProcessInspector::empty()),
    );

    let live_session = provider
        .home
        .join(".claude")
        .join("debug")
        .join("sess-live");
    let fifteen_min_ago = FIXED_NOW_MS - 15 * MS_PER_MINUTE;
    write_file_with_mtime(&live_session.join("trace.log"), b"live", fifteen_min_ago);

    let d_live = zero_eval.evaluate(
        &RuleCandidate::new(
            "agent.claude.debug",
            "Claude Debug",
            Category::AgentData,
            RiskTier::SafeRebuildable,
            &live_session,
            CleanStrategy::Trash,
        ),
        &SizeBreakdown::default(),
        fifteen_min_ago,
    );
    assert_eq!(d_live.status, SafetyStatus::Block);
    assert!(has_reason_code(&d_live, "live_agent_session"));

    let old_session = provider.home.join(".claude").join("debug").join("sess-35m");
    let thirty_five_min_ago = FIXED_NOW_MS - 35 * MS_PER_MINUTE;
    write_file_with_mtime(&old_session.join("trace.log"), b"done", thirty_five_min_ago);

    let d_old_sess = zero_eval.evaluate(
        &RuleCandidate::new(
            "agent.claude.debug",
            "Claude Debug",
            Category::AgentData,
            RiskTier::SafeRebuildable,
            &old_session,
            CleanStrategy::Trash,
        ),
        &SizeBreakdown::default(),
        thirty_five_min_ago,
    );
    assert_eq!(
        d_old_sess.status,
        SafetyStatus::Allow,
        "35m old session with active_days=0 should be allowed, got: {d_old_sess:?}"
    );
}

// ============================================================================
// 5. Stage 6: Mocked Running Agent / CWD Lock, SQLite WAL & Lockfiles
// ============================================================================

#[test]
fn stage6_blocks_running_agent_cwd_lock_sqlite_wal_and_lockfiles() {
    let (_tmp, provider, cfg) = make_isolated_env();
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;

    let proj = provider.home.join("Projects").join("rust-service");
    let target = proj.join("target");
    write_file_with_mtime(&proj.join("Cargo.toml"), b"[package]", old_ms);
    write_file_with_mtime(&target.join("bin.o"), b"bin", old_ms);

    let cursor_cache = provider.cache.join("cursor-cached-data");
    write_file_with_mtime(&cursor_cache.join("entry.bin"), b"data", old_ms);

    let procs = Arc::new(MockProcessInspector::new(vec![
        RunningProcess {
            pid: 4210,
            name: "Cursor".to_string(),
            cwd: None,
            cmdline: vec!["/Applications/Cursor.app/Contents/MacOS/Cursor".to_string()],
        },
        RunningProcess {
            pid: 9912,
            name: "cargo".to_string(),
            cwd: Some(proj.clone()),
            cmdline: vec!["cargo".to_string(), "test".to_string()],
        },
        RunningProcess {
            pid: 7777,
            name: "Google Chrome".to_string(),
            cwd: None,
            cmdline: vec!["Google Chrome".to_string()],
        },
    ]));

    let eval = make_evaluator(cfg, Arc::clone(&provider), Arc::clone(&procs));

    // (a) Active agent process match (`Cursor`).
    let d_cursor = eval.evaluate(
        &RuleCandidate::new(
            "agent.cursor.cache",
            "Cursor Cache",
            Category::AgentData,
            RiskTier::SafeRebuildable,
            &cursor_cache,
            CleanStrategy::Trash,
        )
        .with_active_processes(["Cursor"]),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_cursor.status, SafetyStatus::Block);
    assert!(has_reason_code(&d_cursor, "active_process"));

    // (b) Project CWD lock (`cargo` with cwd == proj).
    let d_cwd = eval.evaluate(
        &RuleCandidate::new(
            "build.cargo",
            "target",
            Category::ProjectBuilds,
            RiskTier::SafeRebuildable,
            &target,
            CleanStrategy::Trash,
        )
        .with_project_root(&proj),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_cwd.status, SafetyStatus::Block);
    assert!(has_reason_code(&d_cwd, "process_cwd_lock"));

    // (c) Short process name `"go"` must NOT false-match `"Google Chrome"`.
    let go_cache = provider.cache.join("go-build");
    write_file_with_mtime(&go_cache.join("a.a"), b"go", old_ms);
    let d_go = eval.evaluate(
        &RuleCandidate::new(
            "cache.go",
            "Go Cache",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            &go_cache,
            CleanStrategy::Trash,
        )
        .with_active_processes(["go"]),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_go.status, SafetyStatus::Allow);

    // (d) Synthetic `state.vscdb-wal` inside target dir AND sibling to `state.vscdb`.
    let wal_dir = provider.cache.join("sqlite-active");
    write_file_with_mtime(&wal_dir.join("data.sqlite"), b"db", old_ms);
    write_file_with_mtime(&wal_dir.join("data.sqlite-wal"), b"wal", old_ms);
    let d_wal = eval.evaluate(
        &RuleCandidate::new(
            "cache.db",
            "SQLite Cache",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            &wal_dir,
            CleanStrategy::Trash,
        ),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_wal.status, SafetyStatus::Block);
    assert!(has_reason_code(&d_wal, "active_sqlite_wal"));

    let vscdb_dir = provider.cache.join("cursor-global");
    let vscdb = vscdb_dir.join("state.vscdb");
    write_file_with_mtime(&vscdb, b"sqlite", old_ms);
    write_file_with_mtime(&vscdb_dir.join("state.vscdb-wal"), b"wal", old_ms);
    let d_vscdb_wal = eval.evaluate(
        &RuleCandidate::new(
            "agent.cursor.vscdb",
            "state.vscdb",
            Category::AgentData,
            RiskTier::HighRiskExternal,
            &vscdb,
            CleanStrategy::VacuumOffline {
                guidance_key: "cursor_vscdb".to_string(),
            },
        ),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_vscdb_wal.status, SafetyStatus::Block);
    assert!(has_reason_code(&d_vscdb_wal, "active_sqlite_wal"));

    // (e) `SingletonLock` and live `.pid` file.
    let singleton_dir = provider.cache.join("chromium-profile");
    write_file_with_mtime(&singleton_dir.join("SingletonLock"), b"lock", old_ms);
    let d_singleton = eval.evaluate(
        &RuleCandidate::new(
            "cache.browser",
            "Browser",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            &singleton_dir,
            CleanStrategy::Trash,
        ),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_singleton.status, SafetyStatus::Block);
    assert!(has_reason_code(&d_singleton, "lockfile_present"));

    let pid_dir = provider.cache.join("daemon-cache");
    write_file_with_mtime(&pid_dir.join("worker.pid"), b"4210\n", old_ms);
    let d_pid = eval.evaluate(
        &RuleCandidate::new(
            "cache.daemon",
            "Daemon",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            &pid_dir,
            CleanStrategy::Trash,
        ),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_pid.status, SafetyStatus::Block);
    assert!(has_reason_code(&d_pid, "live_pid_lock"));
}

// ============================================================================
// 6. Symlink Escape + TOCTOU Dir-to-Symlink Swap Between `plan` and `apply`
// ============================================================================

#[test]
fn stage1_blocks_symlink_escape_and_parent_traversal() {
    let (tmp, provider, cfg) = make_isolated_env();
    let eval = make_evaluator(
        cfg,
        Arc::clone(&provider),
        Arc::new(MockProcessInspector::empty()),
    );
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;

    let scan_root = provider.home.join("Projects");
    let precious = tmp.path().join("precious");
    write_file_with_mtime(&precious.join("secret.txt"), b"DO NOT DELETE", old_ms);

    // Parent symlink inside scan_root pointing outside to `precious`.
    let proj = scan_root.join("sneaky-proj");
    fs::create_dir_all(&proj).unwrap();
    let link_dir = proj.join("escape_link");
    create_dir_symlink(&precious, &link_dir);

    let escaped_cand = RuleCandidate::new(
        "build.escape",
        "Escaped Cache",
        Category::ProjectBuilds,
        RiskTier::SafeRebuildable,
        link_dir.join("secret.txt"),
        CleanStrategy::Trash,
    )
    .with_scan_root(&scan_root);
    let d_escape = eval.evaluate(&escaped_cand, &SizeBreakdown::default(), old_ms);
    assert_eq!(d_escape.status, SafetyStatus::Block);
    assert!(has_reason_code(&d_escape, "symlink_escape"));

    // Explicit `..` traversal escaping scan_root.
    let traversal_path = proj.join("..").join("..").join("..").join("precious");
    let d_trav = eval.evaluate(
        &RuleCandidate::new(
            "build.trav",
            "Traversal",
            Category::ProjectBuilds,
            RiskTier::SafeRebuildable,
            traversal_path,
            CleanStrategy::Trash,
        )
        .with_scan_root(&scan_root),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_trav.status, SafetyStatus::Block);
    assert!(has_reason_code(&d_trav, "path_traversal"));

    // Child symlink inside a real `node_modules` pointing to `precious`: permanent delete
    // removes `node_modules` WITHOUT touching `precious/secret.txt`.
    let safe_proj = scan_root.join("symlink-child-proj");
    let nm = safe_proj.join("node_modules");
    write_file_with_mtime(&safe_proj.join("package.json"), b"{}", old_ms);
    write_file_with_mtime(&nm.join("real.js"), b"ok", old_ms);
    create_dir_symlink(&precious, &nm.join("linked-dep"));
    set_mtime_ms(&nm, old_ms);

    let report = ScanCoordinator::run(
        vec![
            RuleCandidate::new(
                "build.nm",
                "node_modules",
                Category::ProjectBuilds,
                RiskTier::SafeRebuildable,
                &nm,
                CleanStrategy::Trash,
            )
            .with_project_root(&safe_proj)
            .with_scan_root(&scan_root),
        ],
        &ScanOptions::default(),
        eval.config(),
        provider.as_ref(),
        eval.as_ref(),
        &NoopSink,
        &Arc::new(AtomicBool::new(false)),
        fixed_clock().as_ref(),
        &MountGuard::empty(),
    )
    .expect("scan");

    assert_eq!(report.items.len(), 1);
    assert_eq!(
        report.items[0].safety.status,
        SafetyStatus::Allow,
        "expected node_modules with child symlink to be allowed, got: {:?}",
        report.items[0].safety
    );

    let plan = PlanBuilder::build_plan_with_clock(
        &report,
        &[report.items[0].id.clone()],
        DeleteMode::Permanent,
        eval.config(),
        eval.as_ref(),
        fixed_clock().as_ref(),
    )
    .expect("build_plan");

    let journal = AuditJournal::from_path(tmp.path().join("journal_symlink.jsonl"));
    let executor = PlanExecutor::new(eval, journal)
        .with_paths(provider)
        .with_clock(fixed_clock());

    let exec_report = executor.execute_plan(&plan, true).expect("execute_plan");
    assert_eq!(exec_report.succeeded_count, 1);
    assert!(!nm.exists(), "node_modules should be removed");
    assert_eq!(
        fs::read_to_string(precious.join("secret.txt")).unwrap(),
        "DO NOT DELETE",
        "precious/secret.txt MUST remain untouched!"
    );
}

#[test]
fn toctou_dir_swapped_for_symlink_between_plan_and_apply_aborts_and_protects_target() {
    let (tmp, provider, cfg) = make_isolated_env();
    let eval = make_evaluator(
        cfg.clone(),
        Arc::clone(&provider),
        Arc::new(MockProcessInspector::empty()),
    );
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;

    let precious = tmp.path().join("precious");
    write_file_with_mtime(&precious.join("secret.txt"), b"CROWN JEWELS", old_ms);

    let proj = provider.home.join("Projects").join("toctou-app");
    let nm = proj.join("node_modules");
    write_file_with_mtime(&proj.join("package.json"), b"{}", old_ms);
    write_file_with_mtime(&nm.join("bundle.js"), b"code", old_ms);
    set_mtime_ms(&nm, old_ms);

    let report = ScanCoordinator::run(
        vec![
            RuleCandidate::new(
                "build.nm",
                "node_modules",
                Category::ProjectBuilds,
                RiskTier::SafeRebuildable,
                &nm,
                CleanStrategy::Trash,
            )
            .with_project_root(&proj)
            .with_scan_root(provider.home.join("Projects")),
        ],
        &ScanOptions::default(),
        &cfg,
        provider.as_ref(),
        eval.as_ref(),
        &NoopSink,
        &Arc::new(AtomicBool::new(false)),
        fixed_clock().as_ref(),
        &MountGuard::empty(),
    )
    .expect("scan");

    assert_eq!(report.items[0].safety.status, SafetyStatus::Allow);

    let plan = PlanBuilder::build_plan_with_clock(
        &report,
        &[report.items[0].id.clone()],
        DeleteMode::Permanent,
        &cfg,
        eval.as_ref(),
        fixed_clock().as_ref(),
    )
    .expect("build_plan");
    assert!(plan.verify_sha256().unwrap());
    assert!(plan.items[0].expected_file_id.is_some());

    // ATTACK: Swap real directory `node_modules` with a symlink to `precious` before `apply`!
    fs::remove_dir_all(&nm).unwrap();
    create_dir_symlink(&precious, &nm);

    let journal = AuditJournal::from_path(tmp.path().join("toctou_journal.jsonl"));
    let executor = PlanExecutor::new(eval, journal.clone())
        .with_paths(provider)
        .with_clock(fixed_clock());

    let exec_report = executor.execute_plan(&plan, true).expect("execute_plan");
    assert_eq!(exec_report.succeeded_count, 0);
    assert_eq!(exec_report.failed_count, 1);
    assert_eq!(exec_report.results[0].status, ExecutionItemStatus::Failed);
    let err_text = exec_report.results[0].error.as_deref().unwrap_or("");
    assert!(
        err_text.contains("StaleTarget"),
        "expected StaleTarget abort, got: {err_text}"
    );

    // Crucial invariant: `precious/secret.txt` is 100% untouched!
    assert_eq!(
        fs::read_to_string(precious.join("secret.txt")).unwrap(),
        "CROWN JEWELS"
    );

    let history = journal.read_history(10).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].status, "failed");
}

// ============================================================================
// 7. Real `git` Dirty Worktree 7-Case Integration Suite + `.git/index` mtime
// ============================================================================

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed in {}:\nstdout: {}\nstderr: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn resolve_worktree_git_dir(worktree: &Path) -> PathBuf {
    let raw = fs::read_to_string(worktree.join(".git")).expect("read .git file");
    let target = raw
        .lines()
        .next()
        .unwrap()
        .trim()
        .strip_prefix("gitdir:")
        .unwrap()
        .trim();
    let p = PathBuf::from(target);
    if p.is_absolute() { p } else { worktree.join(p) }
}

fn backdate_tree(root: &Path, mtime_ms: i64) {
    for entry in WalkDir::new(root).follow_links(false).into_iter().flatten() {
        if entry.file_type().is_file() {
            set_mtime_ms(entry.path(), mtime_ms);
        }
    }
}

#[test]
fn real_git_dirty_worktree_7_cases_and_index_mtime_immutability() {
    let (tmp, provider, cfg) = make_isolated_env();
    let eval = make_evaluator(
        cfg,
        Arc::clone(&provider),
        Arc::new(MockProcessInspector::empty()),
    );
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;

    // Set up bare origin + main clone + linked worktree.
    let origin = tmp.path().join("origin.git");
    fs::create_dir_all(&origin).unwrap();
    run_git(&origin, &["init", "--bare", "-b", "main"]);

    let main_repo = provider.home.join("Projects").join("main-repo");
    fs::create_dir_all(&main_repo).unwrap();
    run_git(&main_repo, &["init", "-b", "main"]);
    run_git(&main_repo, &["config", "user.name", "Test Bot"]);
    run_git(&main_repo, &["config", "user.email", "test@example.com"]);
    run_git(&main_repo, &["config", "core.autocrlf", "false"]);
    fs::write(main_repo.join("README.md"), "# AgentSweep\n").unwrap();
    run_git(&main_repo, &["add", "README.md"]);
    run_git(&main_repo, &["commit", "-m", "initial commit"]);
    run_git(
        &main_repo,
        &["remote", "add", "origin", origin.to_str().unwrap()],
    );
    run_git(&main_repo, &["push", "-u", "origin", "main"]);

    // Create a linked worktree on branch `feat/wt`, pushed to origin.
    let wt_dir = provider.home.join("Projects").join("wt-clean");
    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/wt",
            wt_dir.to_str().unwrap(),
            "main",
        ],
    );
    run_git(&wt_dir, &["push", "-u", "origin", "feat/wt"]);

    // Backdate worktree & its git index so Stage 4 (7-day active window) passes cleanly.
    let wt_git_dir = resolve_worktree_git_dir(&wt_dir);
    backdate_tree(&wt_dir, old_ms);
    backdate_tree(&wt_git_dir, old_ms);

    let index_path = wt_git_dir.join("index");
    let index_mtime_before = fs::symlink_metadata(&index_path)
        .expect("wt index")
        .modified()
        .expect("index mtime");

    let wt_candidate = || {
        RuleCandidate::new(
            "git.worktree",
            "Git Worktree",
            Category::ProjectBuilds,
            RiskTier::HighRiskExternal,
            &wt_dir,
            CleanStrategy::DelegateCli {
                program: "git".to_string(),
                args: vec![
                    "worktree".to_string(),
                    "remove".to_string(),
                    wt_dir.to_string_lossy().into_owned(),
                ],
                preview_cmd: format!("git worktree remove {}", wt_dir.display()),
            },
        )
        .with_tags(["worktree"])
    };

    // Case 1: Clean pushed old worktree -> ALLOW!
    let d1 = eval.evaluate(&wt_candidate(), &SizeBreakdown::default(), old_ms);
    assert_eq!(
        d1.status,
        SafetyStatus::Allow,
        "Case 1 clean pushed worktree should be allowed, got: {d1:?}"
    );

    // Assert `.git/index` mtime is 100% unchanged after read-only inspection!
    let index_mtime_after = fs::symlink_metadata(&index_path)
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(
        index_mtime_before, index_mtime_after,
        "GIT_OPTIONAL_LOCKS=0 invariant violated: .git/index mtime changed!"
    );

    // Case 2: Unstaged edit -> BLOCK!
    write_file_with_mtime(&wt_dir.join("README.md"), b"# Dirty edit\n", old_ms);
    let d2 = eval.evaluate(&wt_candidate(), &SizeBreakdown::default(), old_ms);
    assert_eq!(d2.status, SafetyStatus::Block);
    assert!(has_reason_code(&d2, "git_dirty_worktree"));
    // Restore clean content (keep old mtime).
    write_file_with_mtime(&wt_dir.join("README.md"), b"# AgentSweep\n", old_ms);

    // Case 3: Untracked file -> BLOCK!
    let untracked = wt_dir.join("scratch_notes.txt");
    write_file_with_mtime(&untracked, b"untracked", old_ms);
    let d3 = eval.evaluate(&wt_candidate(), &SizeBreakdown::default(), old_ms);
    assert_eq!(d3.status, SafetyStatus::Block);
    assert!(has_reason_code(&d3, "git_dirty_worktree"));
    fs::remove_file(&untracked).unwrap();

    // Case 4: Unpushed commit ahead of upstream -> BLOCK!
    fs::write(wt_dir.join("local.txt"), "unpushed commit").unwrap();
    run_git(&wt_dir, &["add", "local.txt"]);
    run_git(&wt_dir, &["commit", "-m", "unpushed local work"]);
    backdate_tree(&wt_dir, old_ms);
    backdate_tree(&wt_git_dir, old_ms);
    let d4 = eval.evaluate(&wt_candidate(), &SizeBreakdown::default(), old_ms);
    assert_eq!(d4.status, SafetyStatus::Block);
    assert!(
        has_reason_code(&d4, "git_unpushed_commits"),
        "Case 4 expected git_unpushed_commits, got: {d4:?}"
    );
    // Reset back to origin/feat/wt.
    run_git(&wt_dir, &["reset", "--hard", "origin/feat/wt"]);
    backdate_tree(&wt_dir, old_ms);
    backdate_tree(&wt_git_dir, old_ms);

    // Case 5: Detached HEAD with unpushed commit (unreachable from any remote ref) -> BLOCK!
    run_git(&wt_dir, &["checkout", "--detach"]);
    fs::write(wt_dir.join("detached.txt"), "detached work").unwrap();
    run_git(&wt_dir, &["add", "detached.txt"]);
    run_git(&wt_dir, &["commit", "-m", "detached commit"]);
    backdate_tree(&wt_dir, old_ms);
    backdate_tree(&wt_git_dir, old_ms);
    let d5 = eval.evaluate(&wt_candidate(), &SizeBreakdown::default(), old_ms);
    assert_eq!(d5.status, SafetyStatus::Block);
    assert!(
        has_reason_code(&d5, "git_unreachable_head"),
        "Case 5 expected git_unreachable_head, got: {d5:?}"
    );
    run_git(&wt_dir, &["checkout", "feat/wt"]);
    backdate_tree(&wt_dir, old_ms);
    backdate_tree(&wt_git_dir, old_ms);

    // Case 6: In-progress merge (`MERGE_HEAD` present) -> BLOCK!
    let merge_head = wt_git_dir.join("MERGE_HEAD");
    write_file_with_mtime(
        &merge_head,
        b"0000000000000000000000000000000000000000\n",
        old_ms,
    );
    let d6 = eval.evaluate(&wt_candidate(), &SizeBreakdown::default(), old_ms);
    assert_eq!(d6.status, SafetyStatus::Block);
    assert!(
        has_reason_code(&d6, "git_in_progress_op"),
        "Case 6 expected git_in_progress_op, got: {d6:?}"
    );
    fs::remove_file(&merge_head).unwrap();

    // Case 7: Locked worktree (`git worktree lock`) -> BLOCK!
    run_git(
        &main_repo,
        &[
            "worktree",
            "lock",
            "--reason",
            "in use",
            wt_dir.to_str().unwrap(),
        ],
    );
    let d7 = eval.evaluate(&wt_candidate(), &SizeBreakdown::default(), old_ms);
    assert_eq!(d7.status, SafetyStatus::Block);
    assert!(
        has_reason_code(&d7, "git_worktree_locked"),
        "Case 7 expected git_worktree_locked, got: {d7:?}"
    );
    run_git(
        &main_repo,
        &["worktree", "unlock", wt_dir.to_str().unwrap()],
    );

    // Case 8 (bonus): Non-empty `refs/stash` -> BLOCK!
    fs::write(wt_dir.join("README.md"), "# stashed edit\n").unwrap();
    run_git(&wt_dir, &["stash", "push", "-m", "wip stash"]);
    backdate_tree(&wt_dir, old_ms);
    backdate_tree(&wt_git_dir, old_ms);
    let d8 = eval.evaluate(&wt_candidate(), &SizeBreakdown::default(), old_ms);
    assert_eq!(d8.status, SafetyStatus::Block);
    assert!(
        has_reason_code(&d8, "git_stash_present"),
        "Case 8 expected git_stash_present, got: {d8:?}"
    );
    run_git(&wt_dir, &["stash", "drop"]);

    // Verify CliGitInspector directly confirms clean again & `.git/index` untouched after final probe.
    backdate_tree(&wt_git_dir, old_ms);
    let final_index_before = fs::symlink_metadata(&index_path)
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(
        CliGitInspector.inspect_worktree(&wt_dir),
        GitWorktreeStatus::CleanPushed
    );
    let final_index_after = fs::symlink_metadata(&index_path)
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(final_index_before, final_index_after);
}

// ============================================================================
// 8. Dry-Run Immutability Snapshot Invariant
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
struct EntrySnapshot {
    is_dir: bool,
    len: u64,
    mtime: Option<SystemTime>,
    sha256: Option<String>,
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, EntrySnapshot> {
    let mut map = BTreeMap::new();
    for entry in WalkDir::new(root).follow_links(false).into_iter().flatten() {
        let rel = entry.path().strip_prefix(root).unwrap().to_path_buf();
        let meta = fs::symlink_metadata(entry.path()).expect("symlink_metadata");
        let sha256 = if meta.is_file() {
            let bytes = fs::read(entry.path()).expect("read file");
            Some(sha256_hex(&bytes))
        } else {
            None
        };
        map.insert(
            rel,
            EntrySnapshot {
                is_dir: meta.is_dir(),
                len: meta.len(),
                mtime: meta.modified().ok(),
                sha256,
            },
        );
    }
    map
}

#[test]
fn dry_run_scan_and_build_plan_never_mutates_filesystem() {
    let (tmp, provider, cfg) = make_isolated_env();
    let eval = make_evaluator(
        cfg.clone(),
        Arc::clone(&provider),
        Arc::new(MockProcessInspector::empty()),
    );
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;

    let proj = provider.home.join("Projects").join("immutable-fixture");
    let nm = proj.join("node_modules");
    write_file_with_mtime(
        &proj.join("package.json"),
        br#"{"name":"immutable"}"#,
        old_ms,
    );
    write_file_with_mtime(
        &proj.join("src").join("index.ts"),
        b"export const x = 42;",
        old_ms,
    );
    write_file_with_mtime(
        &nm.join("dep").join("index.js"),
        b"module.exports = 42;",
        old_ms,
    );

    let cache_dir = provider.cache.join("npm-cache");
    write_file_with_mtime(&cache_dir.join("entry.dat"), b"0123456789abcdef", old_ms);

    let before = snapshot_tree(tmp.path());

    let report = ScanCoordinator::run(
        vec![
            RuleCandidate::new(
                "build.nm",
                "node_modules",
                Category::ProjectBuilds,
                RiskTier::SafeRebuildable,
                &nm,
                CleanStrategy::Trash,
            )
            .with_project_root(&proj)
            .with_scan_root(provider.home.join("Projects")),
            RuleCandidate::new(
                "cache.npm",
                "npm cache",
                Category::ToolCaches,
                RiskTier::SafeRebuildable,
                &cache_dir,
                CleanStrategy::Trash,
            ),
        ],
        &ScanOptions::default(),
        &cfg,
        provider.as_ref(),
        eval.as_ref(),
        &NoopSink,
        &Arc::new(AtomicBool::new(false)),
        fixed_clock().as_ref(),
        &MountGuard::empty(),
    )
    .expect("scan");

    let ids: Vec<String> = report.items.iter().map(|i| i.id.clone()).collect();
    let plan_trash = PlanBuilder::build_plan_with_clock(
        &report,
        &ids,
        DeleteMode::Trash,
        &cfg,
        eval.as_ref(),
        fixed_clock().as_ref(),
    )
    .expect("build trash plan");
    assert!(plan_trash.verify_sha256().unwrap());

    let plan_perm = PlanBuilder::build_plan_with_clock(
        &report,
        &ids,
        DeleteMode::Permanent,
        &cfg,
        eval.as_ref(),
        fixed_clock().as_ref(),
    )
    .expect("build perm plan");
    assert!(plan_perm.verify_sha256().unwrap());

    let after = snapshot_tree(tmp.path());
    assert_eq!(
        before, after,
        "Dry-run scan + PlanBuilder mutated the fixture tree!"
    );
}

// ============================================================================
// 9. Executor Confirmation, Tamper Rejection, CLI Allowlist, Journal & Doctor
// ============================================================================

#[test]
fn executor_rejects_unconfirmed_permanent_delete_and_tampered_plan() {
    let (tmp, provider, cfg) = make_isolated_env();
    let eval = make_evaluator(
        cfg.clone(),
        Arc::clone(&provider),
        Arc::new(MockProcessInspector::empty()),
    );
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;

    let cache_dir = provider.cache.join("old-cache");
    write_file_with_mtime(&cache_dir.join("blob.bin"), b"payload", old_ms);

    let report = ScanCoordinator::run(
        vec![RuleCandidate::new(
            "cache.old",
            "Old Cache",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            &cache_dir,
            CleanStrategy::Trash,
        )],
        &ScanOptions::default(),
        &cfg,
        provider.as_ref(),
        eval.as_ref(),
        &NoopSink,
        &Arc::new(AtomicBool::new(false)),
        fixed_clock().as_ref(),
        &MountGuard::empty(),
    )
    .expect("scan");

    let plan = PlanBuilder::build_plan_with_clock(
        &report,
        &[report.items[0].id.clone()],
        DeleteMode::Permanent,
        &cfg,
        eval.as_ref(),
        fixed_clock().as_ref(),
    )
    .expect("build_plan");

    let journal = AuditJournal::from_path(tmp.path().join("exec_journal.jsonl"));
    let executor = PlanExecutor::new(
        Arc::clone(&eval) as Arc<dyn SafetyEvaluator>,
        journal.clone(),
    )
    .with_paths(Arc::clone(&provider) as Arc<dyn PathProvider>)
    .with_clock(fixed_clock());

    // 1. Permanent delete without confirm_permanent == true MUST fail before touching disk!
    let err = executor.execute_plan(&plan, false).unwrap_err();
    assert!(err.to_string().contains("confirm_permanent"));
    assert!(
        cache_dir.exists(),
        "target must remain untouched on rejected permanent delete"
    );

    // 2. Tampered plan SHA-256 MUST fail before touching disk!
    let mut tampered = plan.clone();
    tampered.items[0].name = "Tampered Name".to_string();
    let tamper_err = executor.execute_plan(&tampered, true).unwrap_err();
    assert!(tamper_err.to_string().contains("SHA-256"));
    assert!(cache_dir.exists());

    // 3. Confirmed valid permanent delete succeeds and journals `started` + `deleted`.
    let exec_report = executor.execute_plan(&plan, true).expect("execute_plan");
    assert_eq!(exec_report.succeeded_count, 1);
    assert!(!cache_dir.exists());

    let raw = journal.read_raw_entries().unwrap();
    assert_eq!(raw.len(), 2);
    assert_eq!(raw[0].status, "started");
    assert_eq!(raw[1].status, "deleted");

    let history = journal.read_history(10).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].status, "deleted");
}

#[test]
fn executor_enforces_delegate_cli_allowlist_and_skips_advisory_strategies() {
    let (tmp, provider, cfg) = make_isolated_env();
    let eval = make_evaluator(
        cfg.clone(),
        Arc::clone(&provider),
        Arc::new(MockProcessInspector::empty()),
    );

    assert!(validate_delegated_cli("docker", &["builder".into(), "prune".into()]).is_ok());
    assert!(validate_delegated_cli("rm", &["-rf".into(), "/".into()]).is_err());
    assert!(validate_delegated_cli("/bin/sh", &["-c".into(), "echo hi".into()]).is_err());
    assert!(
        validate_delegated_cli(
            "git",
            &[
                "worktree".into(),
                "remove".into(),
                "--force".into(),
                "/tmp/wt".into()
            ]
        )
        .is_err()
    );

    let vm_file = provider.home.join("Docker.raw");
    write_file_with_mtime(&vm_file, b"vm", FIXED_NOW_MS - 30 * MS_PER_DAY);

    let report = ScanReport {
        scan_id: "scan-1".to_string(),
        started_at: fixed_clock().now_rfc3339(),
        completed_at: fixed_clock().now_rfc3339(),
        duration_ms: 1,
        totals: SizeBreakdown::default(),
        categories: Vec::new(),
        items: vec![
            ScanItem {
                id: "item-git".to_string(),
                rule_id: "cli.git".to_string(),
                name: "Git Version Check".to_string(),
                category: Category::ToolCaches,
                risk_tier: RiskTier::SafeRebuildable,
                path: PathBuf::from("virtual://git-version"),
                display_path: "virtual://git-version".to_string(),
                project_root: None,
                tags: Vec::new(),
                active_process_names: Vec::new(),
                size: SizeBreakdown::default(),
                last_modified_ms: 0,
                strategy: CleanStrategy::DelegateCli {
                    program: "git".to_string(),
                    args: vec!["--version".to_string()],
                    preview_cmd: "git --version".to_string(),
                },
                safety: SafetyDecision::allow(),
                selected_by_default: false,
            },
            ScanItem {
                id: "item-blocked-cli".to_string(),
                rule_id: "cli.evil".to_string(),
                name: "Evil Shell".to_string(),
                category: Category::ToolCaches,
                risk_tier: RiskTier::SafeRebuildable,
                path: PathBuf::from("virtual://evil"),
                display_path: "virtual://evil".to_string(),
                project_root: None,
                tags: Vec::new(),
                active_process_names: Vec::new(),
                size: SizeBreakdown::default(),
                last_modified_ms: 0,
                strategy: CleanStrategy::DelegateCli {
                    program: "sh".to_string(),
                    args: vec!["-c".to_string(), "echo pwned".to_string()],
                    preview_cmd: "sh -c 'echo pwned'".to_string(),
                },
                safety: SafetyDecision::allow(),
                selected_by_default: false,
            },
            ScanItem {
                id: "item-advisory".to_string(),
                rule_id: "vm.docker_raw".to_string(),
                name: "Docker.raw".to_string(),
                category: Category::ModelsDocker,
                risk_tier: RiskTier::HighRiskExternal,
                path: vm_file.clone(),
                display_path: "~/Docker.raw".to_string(),
                project_root: None,
                tags: vec!["vm-disk".to_string()],
                active_process_names: Vec::new(),
                size: SizeBreakdown::default(),
                last_modified_ms: FIXED_NOW_MS - 30 * MS_PER_DAY,
                strategy: CleanStrategy::AdvisoryOnly {
                    guidance_key: "docker_raw_macos".to_string(),
                },
                safety: SafetyDecision::allow(),
                selected_by_default: false,
            },
        ],
        skipped_permissions: Vec::new(),
        warnings: Vec::new(),
    };

    let plan = PlanBuilder::build_plan_with_clock(
        &report,
        &[
            "item-git".to_string(),
            "item-blocked-cli".to_string(),
            "item-advisory".to_string(),
        ],
        DeleteMode::Trash,
        &cfg,
        eval.as_ref(),
        fixed_clock().as_ref(),
    )
    .expect("build_plan");

    let journal = AuditJournal::from_path(tmp.path().join("cli_journal.jsonl"));
    let executor = PlanExecutor::new(eval, journal)
        .with_paths(provider)
        .with_clock(fixed_clock())
        .with_cli_timeout(Duration::from_secs(10));

    let exec = executor.execute_plan(&plan, false).expect("execute_plan");
    assert_eq!(exec.succeeded_count, 1);
    assert_eq!(exec.failed_count, 1);
    assert_eq!(exec.skipped_count, 1);
    assert_eq!(exec.results[0].status, ExecutionItemStatus::Delegated);
    assert!(
        exec.results[0]
            .cli_output
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("git version")
    );
    assert_eq!(exec.results[1].status, ExecutionItemStatus::Failed);
    assert_eq!(exec.results[2].status, ExecutionItemStatus::Skipped);
    assert!(vm_file.exists(), "AdvisoryOnly file must never be deleted");
}

#[test]
fn audit_journal_append_read_rotation_and_undo_guidance() {
    let tmp = TempDir::new().unwrap();
    let jpath = tmp.path().join("journal.jsonl");
    let journal = AuditJournal::from_path(&jpath).with_rotation_limits(150, 90);

    let e1 = AuditEntry {
        run_id: "run-1".to_string(),
        timestamp: "2026-06-15T10:00:00Z".to_string(),
        action: "trash".to_string(),
        path: "/tmp/example/node_modules".to_string(),
        rule_id: "build.nm".to_string(),
        category: None,
        freed_bytes: 1024,
        status: "trashed".to_string(),
        trashed_location: None,
        error: None,
    };
    journal.append(&e1).unwrap();

    // Appending a second entry exceeds the 250-byte rotation limit -> rotates active journal!
    let e2 = AuditEntry {
        run_id: "run-2".to_string(),
        timestamp: "2026-06-15T11:00:00Z".to_string(),
        action: "trash".to_string(),
        path: "/tmp/example/target".to_string(),
        rule_id: "build.cargo".to_string(),
        category: None,
        freed_bytes: 2048,
        status: "trashed".to_string(),
        trashed_location: None,
        error: None,
    };
    journal.append(&e2).unwrap();

    // Verify rotated archive file exists alongside active journal.jsonl.
    let files: Vec<PathBuf> = fs::read_dir(tmp.path())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    assert!(
        files.len() >= 2,
        "expected size-based rotation archive file, got: {files:?}"
    );

    let history = journal.read_history(10).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].run_id, "run-2");

    // Test age-based rotation (> 90 days old).
    let age_jpath = tmp.path().join("age_journal.jsonl");
    let age_journal = AuditJournal::from_path(&age_jpath).with_rotation_limits(10_000_000, 90);
    age_journal
        .append(&AuditEntry {
            run_id: "ancient-run".to_string(),
            timestamp: "2025-01-01T00:00:00Z".to_string(),
            action: "trash".to_string(),
            path: "/tmp/ancient".to_string(),
            rule_id: "old".to_string(),
            category: None,
            freed_bytes: 100,
            status: "trashed".to_string(),
            trashed_location: None,
            error: None,
        })
        .unwrap();
    age_journal
        .append(&AuditEntry {
            run_id: "recent-run".to_string(),
            timestamp: "2026-06-15T12:00:00Z".to_string(),
            action: "trash".to_string(),
            path: "/tmp/recent".to_string(),
            rule_id: "new".to_string(),
            category: None,
            freed_bytes: 200,
            status: "trashed".to_string(),
            trashed_location: None,
            error: None,
        })
        .unwrap();
    let age_hist = age_journal.read_history(10).unwrap();
    assert_eq!(age_hist.len(), 1);
    assert_eq!(age_hist[0].run_id, "recent-run");

    // Undo on macOS returns actionable `~/.Trash` guidance with the journaled original path.
    let undo = age_journal.undo_run("recent-run").unwrap();
    assert!(!undo.messages.is_empty());
    #[cfg(target_os = "macos")]
    assert!(
        undo.messages
            .iter()
            .any(|m| m.contains("/tmp/recent") && m.contains("~/.Trash"))
    );
}

#[test]
fn doctor_reports_os_tools_volumes_and_vm_disk_notice_isolated() {
    let (_tmp, provider, cfg) = make_isolated_env();
    let docker_raw = provider
        .home
        .join("Library")
        .join("Containers")
        .join("com.docker.docker")
        .join("Data")
        .join("vms")
        .join("0")
        .join("data")
        .join("Docker.raw");
    write_file_with_mtime(&docker_raw, b"sparse-vm-placeholder", FIXED_NOW_MS);

    let report = run_doctor_with_provider(&cfg, provider.as_ref());
    assert_eq!(report.os, std::env::consts::OS);
    assert_eq!(report.arch, std::env::consts::ARCH);
    assert!(
        report
            .available_tools
            .iter()
            .any(|t| t.name == "git" && t.available),
        "expected git to be reported as available in DoctorReport"
    );
    assert!(
        report
            .notices
            .iter()
            .any(|n| n.code == "vm_disk_compaction"),
        "expected vm_disk_compaction notice for synthetic Docker.raw, got: {:?}",
        report.notices
    );
}

#[test]
fn executor_trash_mode_succeeds_without_confirm_permanent_and_journals_intent_and_outcome() {
    let (tmp, provider, cfg) = make_isolated_env();
    let eval = make_evaluator(
        cfg.clone(),
        Arc::clone(&provider),
        Arc::new(MockProcessInspector::empty()),
    );
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;

    let cache_dir = provider.cache.join("trashable-cache");
    write_file_with_mtime(&cache_dir.join("item.bin"), b"trash-me", old_ms);
    set_mtime_ms(&cache_dir, old_ms);

    let report = ScanCoordinator::run(
        vec![RuleCandidate::new(
            "cache.trashable",
            "Trashable Cache",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            &cache_dir,
            CleanStrategy::Trash,
        )],
        &ScanOptions::default(),
        &cfg,
        provider.as_ref(),
        eval.as_ref(),
        &NoopSink,
        &Arc::new(AtomicBool::new(false)),
        fixed_clock().as_ref(),
        &MountGuard::empty(),
    )
    .expect("scan");

    let plan = PlanBuilder::build_plan_with_clock(
        &report,
        &[report.items[0].id.clone()],
        DeleteMode::Trash,
        &cfg,
        eval.as_ref(),
        fixed_clock().as_ref(),
    )
    .expect("build_plan");

    let fake_trash_dir = tmp.path().join("fake_trash");
    fs::create_dir_all(&fake_trash_dir).unwrap();
    let trash_dir_clone = fake_trash_dir.clone();

    let journal = AuditJournal::from_path(tmp.path().join("trash_journal.jsonl"));
    let executor = PlanExecutor::with_default_evaluator(eval, journal.clone())
        .with_paths(provider)
        .with_clock(fixed_clock())
        .with_trash_handler(move |path| {
            let dest = trash_dir_clone.join(path.file_name().unwrap());
            fs::rename(path, &dest).map_err(|e| e.to_string())?;
            Ok(Some(dest.display().to_string()))
        });

    let exec = executor
        .execute_plan(&plan, false)
        .expect("trash execute_plan");
    assert_eq!(exec.succeeded_count, 1);
    assert_eq!(exec.failed_count, 0);
    assert_eq!(exec.results[0].status, ExecutionItemStatus::Trashed);
    assert!(!cache_dir.exists());
    assert!(
        fake_trash_dir
            .join("trashable-cache")
            .join("item.bin")
            .exists()
    );

    let raw = journal.read_raw_entries().unwrap();
    assert_eq!(raw.len(), 2);
    assert_eq!(raw[0].status, "started");
    assert_eq!(raw[0].category, Some(Category::ToolCaches));
    assert_eq!(raw[1].status, "trashed");
    assert_eq!(raw[1].category, Some(Category::ToolCaches));
    assert!(raw[1].trashed_location.is_some());
}

#[test]
fn stage6_scopes_project_build_active_processes_to_project_cwd_or_cmdline() {
    let (_tmp, provider, cfg) = make_isolated_env();
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;

    let cold_proj = provider.home.join("Projects").join("cold-web-app");
    let cold_nm = cold_proj.join("node_modules");
    write_file_with_mtime(&cold_proj.join("package.json"), b"{}", old_ms);
    write_file_with_mtime(&cold_nm.join("pkg").join("index.js"), b"1", old_ms);

    let other_proj = provider.home.join("Projects").join("unrelated-mcp-server");
    fs::create_dir_all(&other_proj).unwrap();

    // Unrelated host `node` process running in a different directory MUST NOT block `cold_nm`.
    let procs = Arc::new(MockProcessInspector::new(vec![RunningProcess {
        pid: 5510,
        name: "node".to_string(),
        cwd: Some(other_proj.clone()),
        cmdline: vec!["node".to_string(), "server.js".to_string()],
    }]));
    let eval = make_evaluator(cfg, Arc::clone(&provider), Arc::clone(&procs));

    let cand = RuleCandidate::new(
        "build.node_modules",
        "node_modules",
        Category::ProjectBuilds,
        RiskTier::SafeRebuildable,
        &cold_nm,
        CleanStrategy::Trash,
    )
    .with_project_root(&cold_proj)
    .with_active_processes(["node", "npm", "pnpm", "tsc"]);

    let d_unrelated = eval.evaluate(&cand, &SizeBreakdown::default(), old_ms);
    assert_eq!(
        d_unrelated.status,
        SafetyStatus::Allow,
        "unrelated host node process must not block cold project node_modules: {d_unrelated:?}"
    );

    // A rule-declared process (`tsc`) whose CWD IS inside `cold_proj` MUST block `cold_nm`.
    procs.add_process(RunningProcess {
        pid: 5599,
        name: "tsc".to_string(),
        cwd: Some(cold_proj.clone()),
        cmdline: vec!["tsc".to_string(), "--watch".to_string()],
    });
    let d_matching_cwd = eval.evaluate(&cand, &SizeBreakdown::default(), old_ms);
    assert_eq!(d_matching_cwd.status, SafetyStatus::Block);
    assert!(has_reason_code(&d_matching_cwd, "process_cwd_lock"));
}

#[test]
fn stage2b_allows_ml_tokenizers_and_nested_package_configs_while_blocking_real_secrets() {
    let (_tmp, provider, cfg) = make_isolated_env();
    let eval = make_evaluator(
        cfg,
        Arc::clone(&provider),
        Arc::new(MockProcessInspector::empty()),
    );
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;

    // ML tokenizer artifacts must NOT match the credential denylist, while `auth_token.json` MUST.
    for tokenizer_name in [
        "tokenizer.json",
        "tokenizer_config.json",
        "tokenizer.model",
        "special_tokens_map.json",
    ] {
        assert!(
            !is_protected_credential_name(tokenizer_name),
            "ML tokenizer artifact '{tokenizer_name}' must be exempt from *token*"
        );
    }
    assert!(is_protected_credential_name("auth_token.json"));
    assert!(is_protected_credential_name("tokenizer_auth.json"));
    assert!(is_protected_credential_name("tokenizer_secret.json"));

    // HuggingFace / LM Studio model directory containing tokenizer files -> ALLOWED.
    let hf_model = provider
        .cache
        .join("huggingface")
        .join("hub")
        .join("models--Qwen--Qwen2.5");
    write_file_with_mtime(
        &hf_model
            .join("snapshots")
            .join("rev1")
            .join("tokenizer.json"),
        b"{}",
        old_ms,
    );
    write_file_with_mtime(
        &hf_model
            .join("snapshots")
            .join("rev1")
            .join("tokenizer_config.json"),
        b"{}",
        old_ms,
    );
    write_file_with_mtime(
        &hf_model
            .join("snapshots")
            .join("rev1")
            .join("tokenizer.model"),
        b"spm",
        old_ms,
    );
    write_file_with_mtime(
        &hf_model
            .join("snapshots")
            .join("rev1")
            .join("special_tokens_map.json"),
        b"{}",
        old_ms,
    );

    let d_hf_ok = eval.evaluate(
        &RuleCandidate::new(
            "models.hf.hub",
            "Qwen2.5",
            Category::ModelsDocker,
            RiskTier::HighRiskExternal,
            &hf_model,
            CleanStrategy::Trash,
        ),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(
        d_hf_ok.status,
        SafetyStatus::Allow,
        "HF model with tokenizer artifacts should be allowed, got: {d_hf_ok:?}"
    );

    // Same model directory containing `auth_token.json` -> BLOCKED!
    write_file_with_mtime(
        &hf_model
            .join("snapshots")
            .join("rev1")
            .join("auth_token.json"),
        b"{\"token\":\"secret\"}",
        old_ms,
    );
    let d_hf_secret = eval.evaluate(
        &RuleCandidate::new(
            "models.hf.hub",
            "Qwen2.5",
            Category::ModelsDocker,
            RiskTier::HighRiskExternal,
            &hf_model,
            CleanStrategy::Trash,
        ),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_hf_secret.status, SafetyStatus::Block);
    assert!(has_reason_code(
        &d_hf_secret,
        "embedded_protected_credential"
    ));

    // Non-secret config filenames at depth >= 2 inside `node_modules/` -> ALLOWED.
    let proj = provider.home.join("Projects").join("pkg-configs");
    let nm = proj.join("node_modules");
    write_file_with_mtime(&proj.join("package.json"), b"{}", old_ms);
    write_file_with_mtime(&nm.join("some-pkg").join("AGENTS.md"), b"# pkg", old_ms);
    write_file_with_mtime(&nm.join("some-pkg").join("config.toml"), b"a = 1", old_ms);
    write_file_with_mtime(&nm.join("some-pkg").join("ca.pem"), b"cert", old_ms);
    let d_nm_ok = eval.evaluate(
        &RuleCandidate::new(
            "build.node_modules",
            "node_modules",
            Category::ProjectBuilds,
            RiskTier::SafeRebuildable,
            &nm,
            CleanStrategy::Trash,
        )
        .with_project_root(&proj),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(
        d_nm_ok.status,
        SafetyStatus::Allow,
        "depth-2 AGENTS.md/config.toml/ca.pem in node_modules should not false-block: {d_nm_ok:?}"
    );

    // Same non-secret config filenames inside `Category::AgentData` at depth 2 MUST STILL BLOCK!
    let agent_dir = provider.home.join(".claude").join("some-cache");
    write_file_with_mtime(
        &agent_dir.join("nested").join("CLAUDE.md"),
        b"# rules",
        old_ms,
    );
    let d_agent_block = eval.evaluate(
        &RuleCandidate::new(
            "agent.claude.cache",
            "Claude Cache",
            Category::AgentData,
            RiskTier::SafeRebuildable,
            &agent_dir,
            CleanStrategy::Trash,
        ),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_agent_block.status, SafetyStatus::Block);
    assert!(has_reason_code(
        &d_agent_block,
        "embedded_protected_credential"
    ));

    // Real private key (`*.key`) at depth 2 inside `node_modules/` MUST STILL BLOCK!
    write_file_with_mtime(&nm.join("some-pkg").join("private.key"), b"KEY", old_ms);
    let d_nm_key = eval.evaluate(
        &RuleCandidate::new(
            "build.node_modules",
            "node_modules",
            Category::ProjectBuilds,
            RiskTier::SafeRebuildable,
            &nm,
            CleanStrategy::Trash,
        )
        .with_project_root(&proj),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_nm_key.status, SafetyStatus::Block);
    assert!(has_reason_code(&d_nm_key, "embedded_protected_credential"));
}

#[test]
fn plan_persists_active_process_names_and_project_root_for_execution_time_stage6() {
    let (tmp, provider, cfg) = make_isolated_env();
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;

    let claude_debug = provider.home.join(".claude").join("debug").join("old-run");
    write_file_with_mtime(&claude_debug.join("trace.log"), b"log", old_ms);
    set_mtime_ms(&claude_debug, old_ms);

    let nested_proj = provider.home.join("Projects").join("web-e2e");
    let cypress_videos = nested_proj.join("cypress").join("videos");
    write_file_with_mtime(&nested_proj.join("package.json"), b"{}", old_ms);
    write_file_with_mtime(&cypress_videos.join("spec.mp4"), b"video", old_ms);
    set_mtime_ms(&cypress_videos, old_ms);

    let procs = Arc::new(MockProcessInspector::empty());
    let eval = make_evaluator(cfg.clone(), Arc::clone(&provider), Arc::clone(&procs));

    let report = ScanCoordinator::run(
        vec![
            RuleCandidate::new(
                "agent.claude.debug",
                "Claude Debug",
                Category::AgentData,
                RiskTier::SafeRebuildable,
                &claude_debug,
                CleanStrategy::Trash,
            )
            .with_active_processes(["claude"]),
            RuleCandidate::new(
                "build.cypress.videos",
                "Cypress Videos",
                Category::ProjectBuilds,
                RiskTier::SafeRebuildable,
                &cypress_videos,
                CleanStrategy::Trash,
            )
            .with_project_root(&nested_proj),
        ],
        &ScanOptions::default(),
        &cfg,
        provider.as_ref(),
        eval.as_ref(),
        &NoopSink,
        &Arc::new(AtomicBool::new(false)),
        fixed_clock().as_ref(),
        &MountGuard::empty(),
    )
    .expect("scan");

    assert_eq!(report.items.len(), 2);
    let ids: Vec<String> = report.items.iter().map(|i| i.id.clone()).collect();
    let plan = PlanBuilder::build_plan_with_clock(
        &report,
        &ids,
        DeleteMode::Permanent,
        &cfg,
        eval.as_ref(),
        fixed_clock().as_ref(),
    )
    .expect("build_plan");

    let claude_plan_item = plan
        .items
        .iter()
        .find(|i| i.rule_id == "agent.claude.debug")
        .unwrap();
    assert_eq!(
        claude_plan_item.active_process_names,
        vec!["claude".to_string()]
    );
    let cypress_plan_item = plan
        .items
        .iter()
        .find(|i| i.rule_id == "build.cypress.videos")
        .unwrap();
    assert_eq!(cypress_plan_item.project_root, Some(nested_proj.clone()));

    // Now `claude` starts running AND `node` opens inside `nested_proj` between plan and execute!
    procs.set_processes(vec![
        RunningProcess {
            pid: 8101,
            name: "claude".to_string(),
            cwd: None,
            cmdline: vec!["claude".to_string()],
        },
        RunningProcess {
            pid: 8102,
            name: "node".to_string(),
            cwd: Some(nested_proj.clone()),
            cmdline: vec!["node".to_string(), "run-e2e.js".to_string()],
        },
    ]);

    let journal = AuditJournal::from_path(tmp.path().join("stage6_persist_journal.jsonl"));
    let executor = PlanExecutor::with_default_evaluator(eval, journal)
        .with_paths(provider)
        .with_clock(fixed_clock());

    let exec = executor.execute_plan(&plan, true).expect("execute_plan");
    assert_eq!(exec.succeeded_count, 0);
    assert_eq!(exec.failed_count, 2);
    assert!(
        claude_debug.exists(),
        "claude debug dir must be protected at execution time via persisted active_process_names"
    );
    assert!(
        cypress_videos.exists(),
        "nested cypress/videos must be protected at execution time via persisted project_root"
    );
}

#[test]
fn stage6_shell_cwd_guard_blocks_only_when_inside_target() {
    let (_tmp, provider, cfg) = make_isolated_env();
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;

    let proj = provider.home.join("Projects").join("shell-proj");
    let nm = proj.join("node_modules");
    let wt = provider.home.join("Projects").join("wt-feature");
    write_file_with_mtime(&proj.join("package.json"), b"{}", old_ms);
    write_file_with_mtime(&nm.join("a.js"), b"1", old_ms);
    write_file_with_mtime(&wt.join("README.md"), b"hi", old_ms);

    let procs = Arc::new(MockProcessInspector::new(vec![
        RunningProcess {
            pid: 3001,
            name: "-zsh".to_string(),
            cwd: Some(proj.clone()),
            cmdline: vec!["-zsh".to_string()],
        },
        RunningProcess {
            pid: 3002,
            name: "bash".to_string(),
            cwd: Some(wt.join("src")),
            cmdline: vec!["/bin/bash".to_string()],
        },
    ]));
    let eval = make_evaluator(cfg, Arc::clone(&provider), Arc::clone(&procs));

    // Shell open in `proj` (parent) MUST NOT block `proj/node_modules`.
    let d_nm = eval.evaluate(
        &RuleCandidate::new(
            "build.node_modules",
            "node_modules",
            Category::ProjectBuilds,
            RiskTier::SafeRebuildable,
            &nm,
            CleanStrategy::Trash,
        )
        .with_project_root(&proj),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_nm.status, SafetyStatus::Allow);

    // Shell open inside `wt/src` (descendant of target `wt`) MUST block `wt`!
    let d_wt = eval.evaluate(
        &RuleCandidate::new(
            "build.git_worktree",
            "wt-feature",
            Category::ProjectBuilds,
            RiskTier::HighRiskExternal,
            &wt,
            CleanStrategy::Trash,
        ),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_wt.status, SafetyStatus::Block);
    assert!(has_reason_code(&d_wt, "process_cwd_lock"));
}

#[test]
fn doctor_detects_orbstack_group_container_and_colima_diffdisk() {
    let (_tmp, provider, cfg) = make_isolated_env();
    let orbstack = provider
        .home
        .join("Library")
        .join("Group Containers")
        .join("group.dev.orbstack")
        .join("data")
        .join("data.img");
    let colima_default = provider
        .home
        .join(".colima")
        .join("_lima")
        .join("colima")
        .join("diffdisk");
    let colima_work = provider
        .home
        .join(".colima")
        .join("_lima")
        .join("colima-work")
        .join("diffdisk");

    write_file_with_mtime(&orbstack, b"orbstack-img", FIXED_NOW_MS);
    write_file_with_mtime(&colima_default, b"colima-default", FIXED_NOW_MS);
    write_file_with_mtime(&colima_work, b"colima-work", FIXED_NOW_MS);

    let report = run_doctor_with_provider(&cfg, provider.as_ref());
    let titles: Vec<&str> = report.notices.iter().map(|n| n.title.as_str()).collect();
    assert!(
        titles.iter().any(|t| t.contains("OrbStack (data.img)")),
        "expected OrbStack notice at Group Containers path, got: {titles:?}"
    );
    assert!(
        titles
            .iter()
            .any(|t| t.contains("Colima (colima/diffdisk)")),
        "expected Colima default diffdisk notice, got: {titles:?}"
    );
    assert!(
        titles
            .iter()
            .any(|t| t.contains("Colima (colima-work/diffdisk)")),
        "expected Colima named profile diffdisk notice, got: {titles:?}"
    );
}

// ============================================================================
// 8. Iteration 3: 7-Stage SafetyStageCheck Breakdown & AuditJournal Savings
// ============================================================================

struct StaticGitInspector {
    status: GitWorktreeStatus,
}

impl GitInspector for StaticGitInspector {
    fn inspect_worktree(&self, _path: &Path) -> GitWorktreeStatus {
        self.status.clone()
    }
}

fn assert_canonical_7_stages(decision: &SafetyDecision) {
    assert_eq!(
        decision.stages.len(),
        7,
        "expected all 7 stages, got: {:?}",
        decision.stages
    );
    for (idx, &(expected_stage, expected_key)) in SAFETY_STAGE_KEYS.iter().enumerate() {
        assert_eq!(decision.stages[idx].stage, expected_stage);
        assert_eq!(decision.stages[idx].key, expected_key);
    }
}

#[test]
fn evaluator_returns_all_7_stages_in_order_with_exact_keys_and_multi_stage_verdicts() {
    let (_tmp, provider, mut cfg) = make_isolated_env();
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;
    let recent_ms = FIXED_NOW_MS - 10 * MS_PER_MINUTE;

    let wl_virtual = PathBuf::from("docker://buildx-cache");
    cfg.whitelist_paths.push(wl_virtual.clone());

    let procs = Arc::new(MockProcessInspector::new(vec![RunningProcess {
        pid: 6100,
        name: "Cursor".to_string(),
        cwd: None,
        cmdline: vec!["Cursor".to_string()],
    }]));

    let eval = DefaultSafetyEvaluator::with_dependencies(
        cfg.clone(),
        Arc::clone(&provider) as Arc<dyn PathProvider>,
        fixed_clock(),
        Arc::clone(&procs) as Arc<dyn ProcessInspector>,
        Arc::new(CliGitInspector),
    );

    // 1. Clean allowed target -> all 7 stages pass (`Allow`, empty reason_codes).
    let clean_dir = provider.cache.join("clean-stage-target");
    write_file_with_mtime(&clean_dir.join("blob.bin"), b"ok", old_ms);
    let d_clean = eval.evaluate(
        &RuleCandidate::new(
            "cache.clean",
            "Clean Cache",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            &clean_dir,
            CleanStrategy::Trash,
        ),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_clean.status, SafetyStatus::Allow);
    assert_canonical_7_stages(&d_clean);
    assert!(
        d_clean
            .stages
            .iter()
            .all(|s| s.status == SafetyStatus::Allow && s.reason_codes.is_empty()),
        "expected all 7 stages Allow with no reason codes, got: {:?}",
        d_clean.stages
    );

    // 2. Standalone AdvisoryOnly target -> overall Warn, Stages 1-6 Allow, Stage 7 Warn (`advisory_only`).
    let vm_img = provider.cache.join("Docker.raw");
    write_file_with_mtime(&vm_img, b"sparse", old_ms);
    let d_adv = eval.evaluate(
        &RuleCandidate::new(
            "docker.vm.docker_raw_macos",
            "Docker.raw",
            Category::ModelsDocker,
            RiskTier::HighRiskExternal,
            &vm_img,
            CleanStrategy::AdvisoryOnly {
                guidance_key: "docker_raw_macos".to_string(),
            },
        ),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_adv.status, SafetyStatus::Warn);
    assert_canonical_7_stages(&d_adv);
    for st in &d_adv.stages[..6] {
        assert_eq!(st.status, SafetyStatus::Allow);
        assert!(st.reason_codes.is_empty());
    }
    assert_eq!(d_adv.stages[6].status, SafetyStatus::Warn);
    assert_eq!(d_adv.stages[6].reason_codes, vec!["advisory_only"]);

    // 3. Early-return Stage 2a forbidden OS root -> still returns all 7 stages with Stage 2 Block.
    let d_forbidden = eval.evaluate(
        &RuleCandidate::new(
            "test.forbidden",
            "System",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            PathBuf::from("/System"),
            CleanStrategy::Trash,
        ),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_forbidden.status, SafetyStatus::Block);
    assert_canonical_7_stages(&d_forbidden);
    assert_eq!(d_forbidden.stages[0].status, SafetyStatus::Allow);
    assert_eq!(d_forbidden.stages[1].status, SafetyStatus::Block);
    assert_eq!(
        d_forbidden.stages[1].reason_codes,
        vec!["forbidden_system_root"]
    );
    assert!(
        d_forbidden.stages[2..]
            .iter()
            .all(|s| s.status == SafetyStatus::Allow)
    );

    // 4. Early-return Stage 1 path traversal (`..`) -> still returns all 7 stages with Stage 1 Block.
    let d_traversal = eval.evaluate(
        &RuleCandidate::new(
            "test.traversal",
            "Traversal",
            Category::ToolCaches,
            RiskTier::SafeRebuildable,
            provider.cache.join("..").join("escape"),
            CleanStrategy::Trash,
        ),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_traversal.status, SafetyStatus::Block);
    assert_canonical_7_stages(&d_traversal);
    assert_eq!(d_traversal.stages[0].status, SafetyStatus::Block);
    assert_eq!(d_traversal.stages[0].reason_codes, vec!["path_traversal"]);
    assert!(
        d_traversal.stages[1..]
            .iter()
            .all(|s| s.status == SafetyStatus::Allow)
    );

    // 5. Virtual target with whitelist + active process -> Stage 3 Block & Stage 6 Block.
    let d_virtual = eval.evaluate(
        &RuleCandidate::new(
            "docker.buildx_cache",
            "BuildKit",
            Category::ModelsDocker,
            RiskTier::SafeRebuildable,
            &wl_virtual,
            CleanStrategy::DelegateCli {
                program: "docker".to_string(),
                args: vec!["builder".to_string(), "prune".to_string()],
                preview_cmd: "docker builder prune".to_string(),
            },
        )
        .with_virtual(true)
        .with_active_processes(["Cursor"]),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_virtual.status, SafetyStatus::Block);
    assert_canonical_7_stages(&d_virtual);
    assert_eq!(d_virtual.stages[2].status, SafetyStatus::Block);
    assert_eq!(d_virtual.stages[2].reason_codes, vec!["whitelisted_path"]);
    assert_eq!(d_virtual.stages[5].status, SafetyStatus::Block);
    assert_eq!(d_virtual.stages[5].reason_codes, vec!["active_process"]);

    // 6. Simultaneous multi-stage evaluation (Stage 1 Allow; Stages 2..=6 Block; Stage 7 Warn).
    let multi_dir = provider.home.join(".cursor").join("worktree-session");
    write_file_with_mtime(&multi_dir.join(".env"), b"SECRET=1", recent_ms);
    write_file_with_mtime(&multi_dir.join(".agent-cleaner-ignore"), b"", recent_ms);
    write_file_with_mtime(&multi_dir.join("state.sqlite"), b"db", recent_ms);
    write_file_with_mtime(&multi_dir.join("state.sqlite-wal"), b"wal", recent_ms);

    let mock_git = Arc::new(StaticGitInspector {
        status: GitWorktreeStatus::Unsafe {
            reasons: vec![
                cleaner_core::SafetyReason::new("git_dirty_worktree", "Dirty worktree"),
                cleaner_core::SafetyReason::new("git_unpushed_commits", "Unpushed commits"),
            ],
        },
    });
    let multi_eval = DefaultSafetyEvaluator::with_dependencies(
        cfg,
        Arc::clone(&provider) as Arc<dyn PathProvider>,
        fixed_clock(),
        Arc::clone(&procs) as Arc<dyn ProcessInspector>,
        mock_git,
    );

    let d_multi = multi_eval.evaluate(
        &RuleCandidate::new(
            "agent.codex.worktree",
            "Multi-Stage Hazard",
            Category::AgentData,
            RiskTier::HighRiskExternal,
            &multi_dir,
            CleanStrategy::VacuumOffline {
                guidance_key: "cursor_vscdb".to_string(),
            },
        )
        .with_active_processes(["Cursor"]),
        &SizeBreakdown::default(),
        recent_ms,
    );
    assert_eq!(d_multi.status, SafetyStatus::Block);
    assert_canonical_7_stages(&d_multi);
    assert_eq!(d_multi.stages[0].status, SafetyStatus::Allow);
    assert_eq!(d_multi.stages[1].status, SafetyStatus::Block);
    assert_eq!(
        d_multi.stages[1].reason_codes,
        vec!["embedded_protected_credential"]
    );
    assert_eq!(d_multi.stages[2].status, SafetyStatus::Block);
    assert_eq!(d_multi.stages[2].reason_codes, vec!["ignore_sentinel"]);
    assert_eq!(d_multi.stages[3].status, SafetyStatus::Block);
    assert_eq!(d_multi.stages[3].reason_codes, vec!["live_agent_session"]);
    assert_eq!(d_multi.stages[4].status, SafetyStatus::Block);
    assert_eq!(
        d_multi.stages[4].reason_codes,
        vec!["git_dirty_worktree", "git_unpushed_commits"]
    );
    assert_eq!(d_multi.stages[5].status, SafetyStatus::Block);
    assert_eq!(
        d_multi.stages[5].reason_codes,
        vec!["active_process", "active_sqlite_wal"]
    );
    assert_eq!(d_multi.stages[6].status, SafetyStatus::Warn);
    assert_eq!(d_multi.stages[6].reason_codes, vec!["advisory_only"]);

    // 7. `.git/index.lock` on owning project root routes cleanly to Stage 5 (`git_integrity`).
    let proj_git = provider.home.join("Projects").join("locked-repo");
    let proj_nm = proj_git.join("node_modules");
    write_file_with_mtime(&proj_git.join(".git").join("index.lock"), b"lock", old_ms);
    write_file_with_mtime(&proj_nm.join("a.js"), b"1", old_ms);
    let d_idx_lock = eval.evaluate(
        &RuleCandidate::new(
            "build.js.node_modules",
            "node_modules",
            Category::ProjectBuilds,
            RiskTier::SafeRebuildable,
            &proj_nm,
            CleanStrategy::Trash,
        )
        .with_project_root(&proj_git),
        &SizeBreakdown::default(),
        old_ms,
    );
    assert_eq!(d_idx_lock.status, SafetyStatus::Block);
    assert_canonical_7_stages(&d_idx_lock);
    assert_eq!(d_idx_lock.stages[4].status, SafetyStatus::Block);
    assert_eq!(d_idx_lock.stages[4].reason_codes, vec!["git_index_lock"]);
    assert_eq!(d_idx_lock.stages[5].status, SafetyStatus::Allow);
}

#[test]
fn journal_compute_savings_stats_aggregates_archives_infers_categories_and_nets_restores() {
    let tmp = TempDir::new().unwrap();
    let jpath = tmp.path().join("journal.jsonl");
    let journal = AuditJournal::from_path(&jpath);

    // 1. Non-existent journal returns zeroed stats pre-seeded with all 4 categories.
    let empty = journal.compute_savings_stats().unwrap();
    assert_eq!(empty.total_freed_bytes, 0);
    assert_eq!(empty.total_runs, 0);
    assert_eq!(empty.total_items_cleaned, 0);
    assert_eq!(empty.by_category.len(), 4);
    assert_eq!(empty.by_category[&Category::AgentData], 0);
    assert_eq!(empty.by_category[&Category::ProjectBuilds], 0);
    assert_eq!(empty.by_category[&Category::ToolCaches], 0);
    assert_eq!(empty.by_category[&Category::ModelsDocker], 0);
    assert!(empty.daily_series.is_empty());

    // 2. Verify legacy `rule_id` category inference across all documented prefixes.
    for rule in [
        "agent.claude.debug",
        "antigravity.brain",
        "claude.projects",
        "cursor.cache",
        "windsurf.cascade",
        "codex.worktree",
        "opencode.db",
        "cline.tasks",
        "roo.history",
        "zed.logs",
        "aider.tags",
        "copilot.session",
        "goose.logs",
        "kiro.cache",
        "trae.cache",
        "vscode.cache",
        "jetbrains.logs",
        "gemini.tmp",
    ] {
        assert_eq!(
            infer_category_from_rule_id(rule),
            Category::AgentData,
            "rule '{rule}' should infer AgentData"
        );
    }
    for rule in [
        "project.node_modules",
        "build.rust.target",
        "xcode.derived_data",
        "gradle.cache",
        "maven.repository",
        "go.modcache",
        "git.worktree",
        "cocoapods.cache",
        "carthage.build",
        "android.avd",
        "rustup.toolchain",
    ] {
        assert_eq!(
            infer_category_from_rule_id(rule),
            Category::ProjectBuilds,
            "rule '{rule}' should infer ProjectBuilds"
        );
    }
    for rule in [
        "cache.npm.cacache",
        "browser.playwright",
        "pkg.pnpm.store",
        "mcp.claude_logs",
    ] {
        assert_eq!(
            infer_category_from_rule_id(rule),
            Category::ToolCaches,
            "rule '{rule}' should infer ToolCaches"
        );
    }
    for rule in [
        "model.llama",
        "models.huggingface.xet",
        "docker.buildx_cache",
        "ollama.model",
        "hf.hub",
        "lmstudio.model",
        "llama.cpp",
        "llamacpp.gguf",
        "vllm.cache",
        "vm.docker_raw",
        "torch.inductor",
        "pytorch.cache",
        "triton.cache",
    ] {
        assert_eq!(
            infer_category_from_rule_id(rule),
            Category::ModelsDocker,
            "rule '{rule}' should infer ModelsDocker"
        );
    }

    // 3. Write a sibling rotated archive (`journal.1780000000000.jsonl`) AND active `journal.jsonl`
    //    plus an unrelated sibling file (`other.jsonl`) that MUST be ignored.
    let archive_path = tmp.path().join("journal.1780000000000.jsonl");
    let archive_entries = vec![
        AuditEntry {
            run_id: "run-day1".to_string(),
            timestamp: "2026-06-10T09:00:00Z".to_string(),
            action: "trash".to_string(),
            path: "/tmp/claude-debug".to_string(),
            rule_id: "claude.debug".to_string(),
            category: None, // legacy -> AgentData
            freed_bytes: 0,
            status: "started".to_string(),
            trashed_location: None,
            error: None,
        },
        AuditEntry {
            run_id: "run-day1".to_string(),
            timestamp: "2026-06-10T09:00:01Z".to_string(),
            action: "trash".to_string(),
            path: "/tmp/claude-debug".to_string(),
            rule_id: "claude.debug".to_string(),
            category: None, // legacy -> AgentData
            freed_bytes: 1_000,
            status: "trashed".to_string(),
            trashed_location: None,
            error: None,
        },
        AuditEntry {
            run_id: "run-day1".to_string(),
            timestamp: "2026-06-10T09:01:00Z".to_string(),
            action: "permanent_delete".to_string(),
            path: "/tmp/xcode-dd".to_string(),
            rule_id: "xcode.derived_data".to_string(),
            category: None, // legacy -> ProjectBuilds
            freed_bytes: 2_000,
            status: "deleted".to_string(),
            trashed_location: None,
            error: None,
        },
        AuditEntry {
            run_id: "run-day1".to_string(),
            timestamp: "2026-06-10T09:02:00Z".to_string(),
            action: "trash".to_string(),
            path: "/tmp/failed-item".to_string(),
            rule_id: "cache.pip".to_string(),
            category: Some(Category::ToolCaches),
            freed_bytes: 9_999,
            status: "failed".to_string(),
            trashed_location: None,
            error: Some("locked".to_string()),
        },
        AuditEntry {
            run_id: "run-undone".to_string(),
            timestamp: "2026-06-11T10:00:00Z".to_string(),
            action: "trash".to_string(),
            path: "/tmp/pip-cache".to_string(),
            rule_id: "cache.pip".to_string(),
            category: Some(Category::ToolCaches),
            freed_bytes: 3_000,
            status: "trashed".to_string(),
            trashed_location: None,
            error: None,
        },
        AuditEntry {
            run_id: "run-partial".to_string(),
            timestamp: "2026-06-12T12:00:00Z".to_string(),
            action: "delegate_cli".to_string(),
            path: "docker://buildx".to_string(),
            rule_id: "docker.buildx_cache".to_string(),
            category: None, // legacy -> ModelsDocker
            freed_bytes: 4_000,
            status: "delegated".to_string(),
            trashed_location: None,
            error: None,
        },
        AuditEntry {
            run_id: "run-partial".to_string(),
            timestamp: "2026-06-12T12:00:05Z".to_string(),
            action: "trash".to_string(),
            path: "/tmp/playwright".to_string(),
            rule_id: "browser.playwright".to_string(),
            category: None, // legacy -> ToolCaches (will be restored below)
            freed_bytes: 5_000,
            status: "trashed".to_string(),
            trashed_location: None,
            error: None,
        },
    ];
    let mut archive_content = String::new();
    for entry in &archive_entries {
        archive_content.push_str(&serde_json::to_string(entry).unwrap());
        archive_content.push('\n');
    }
    archive_content.push_str("{corrupted truncated json line\n");
    fs::write(&archive_path, archive_content).unwrap();

    // Unrelated JSONL in same directory must not pollute savings.
    fs::write(
        tmp.path().join("other.jsonl"),
        format!(
            "{}\n",
            serde_json::to_string(&AuditEntry {
                run_id: "run-other".to_string(),
                timestamp: "2026-06-10T00:00:00Z".to_string(),
                action: "trash".to_string(),
                path: "/tmp/other".to_string(),
                rule_id: "cache.other".to_string(),
                category: Some(Category::ToolCaches),
                freed_bytes: 999_999,
                status: "trashed".to_string(),
                trashed_location: None,
                error: None,
            })
            .unwrap()
        ),
    )
    .unwrap();

    // Active journal entries: restores across archive boundary + dedup + explicit category override.
    let active_entries = vec![
        // Real `undo_via_os_limited` shape (`freed_bytes: 0`) cancels `run-undone` from archive!
        AuditEntry {
            run_id: "run-undone".to_string(),
            timestamp: "2026-06-11T11:00:00Z".to_string(),
            action: "undo".to_string(),
            path: "/tmp/pip-cache".to_string(),
            rule_id: "cache.pip".to_string(),
            category: Some(Category::ToolCaches),
            freed_bytes: 0,
            status: "restored".to_string(),
            trashed_location: None,
            error: None,
        },
        // Partial restore with non-zero `freed_bytes` cancels `/tmp/playwright` without double-subtracting.
        AuditEntry {
            run_id: "run-partial".to_string(),
            timestamp: "2026-06-12T13:00:00Z".to_string(),
            action: "undo".to_string(),
            path: "/tmp/playwright".to_string(),
            rule_id: "browser.playwright".to_string(),
            category: None,
            freed_bytes: 5_000,
            status: "restored".to_string(),
            trashed_location: None,
            error: None,
        },
        // Duplicate terminal entry for same `(run_id, path)` must deduplicate cleanly.
        AuditEntry {
            run_id: "run-partial".to_string(),
            timestamp: "2026-06-12T12:00:00Z".to_string(),
            action: "delegate_cli".to_string(),
            path: "docker://buildx".to_string(),
            rule_id: "docker.buildx_cache".to_string(),
            category: None,
            freed_bytes: 4_000,
            status: "delegated".to_string(),
            trashed_location: None,
            error: None,
        },
        // Explicit `category: Some(Category::AgentData)` takes precedence over `cache.*` rule prefix.
        AuditEntry {
            run_id: "run-day3".to_string(),
            timestamp: "2026-06-12T18:30:00Z".to_string(),
            action: "trash".to_string(),
            path: "/tmp/agent-override".to_string(),
            rule_id: "cache.custom".to_string(),
            category: Some(Category::AgentData),
            freed_bytes: 600,
            status: "trashed".to_string(),
            trashed_location: None,
            error: None,
        },
        AuditEntry {
            run_id: "run-day4".to_string(),
            timestamp: "2026-06-14T08:00:00Z".to_string(),
            action: "permanent_delete".to_string(),
            path: "/tmp/uv-cache".to_string(),
            rule_id: "cache.uv".to_string(),
            category: Some(Category::ToolCaches),
            freed_bytes: 700,
            status: "deleted".to_string(),
            trashed_location: None,
            error: None,
        },
    ];
    for entry in &active_entries {
        journal.append(entry).unwrap();
    }

    let stats = journal.compute_savings_stats().unwrap();
    assert_eq!(stats.total_freed_bytes, 8_300);
    assert_eq!(stats.total_items_cleaned, 5);
    assert_eq!(stats.total_runs, 4);
    assert_eq!(stats.by_category[&Category::AgentData], 1_600);
    assert_eq!(stats.by_category[&Category::ProjectBuilds], 2_000);
    assert_eq!(stats.by_category[&Category::ToolCaches], 700);
    assert_eq!(stats.by_category[&Category::ModelsDocker], 4_000);

    assert_eq!(stats.daily_series.len(), 3);
    assert_eq!(stats.daily_series[0].date, "2026-06-10");
    assert_eq!(stats.daily_series[0].freed_bytes, 3_000);
    assert_eq!(stats.daily_series[0].run_count, 1);

    assert_eq!(stats.daily_series[1].date, "2026-06-12");
    assert_eq!(stats.daily_series[1].freed_bytes, 4_600);
    assert_eq!(stats.daily_series[1].run_count, 2);

    assert_eq!(stats.daily_series[2].date, "2026-06-14");
    assert_eq!(stats.daily_series[2].freed_bytes, 700);
    assert_eq!(stats.daily_series[2].run_count, 1);

    // 4. Unmatched `"restored"` entry (e.g. original trashed record lived in a pruned archive)
    //    subtracts bytes and clamps cleanly at 0 without underflow.
    let clamp_journal = AuditJournal::from_path(tmp.path().join("clamp.jsonl"));
    clamp_journal
        .append(&AuditEntry {
            run_id: "run-keep".to_string(),
            timestamp: "2026-06-15T10:00:00Z".to_string(),
            action: "trash".to_string(),
            path: "/tmp/small".to_string(),
            rule_id: "cache.small".to_string(),
            category: Some(Category::ToolCaches),
            freed_bytes: 500,
            status: "trashed".to_string(),
            trashed_location: None,
            error: None,
        })
        .unwrap();
    clamp_journal
        .append(&AuditEntry {
            run_id: "run-pruned".to_string(),
            timestamp: "2026-06-15T12:00:00Z".to_string(),
            action: "undo".to_string(),
            path: "/tmp/pruned-old".to_string(),
            rule_id: "cache.pruned".to_string(),
            category: Some(Category::ToolCaches),
            freed_bytes: 2_000,
            status: "restored".to_string(),
            trashed_location: None,
            error: None,
        })
        .unwrap();
    let clamped = clamp_journal.compute_savings_stats().unwrap();
    assert_eq!(clamped.total_freed_bytes, 0);
    assert_eq!(clamped.by_category[&Category::ToolCaches], 0);
    assert_eq!(clamped.daily_series[0].freed_bytes, 0);
}

#[test]
fn executor_persists_category_to_journal_and_feeds_savings_stats() {
    let (tmp, provider, cfg) = make_isolated_env();
    let eval = make_evaluator(
        cfg.clone(),
        Arc::clone(&provider),
        Arc::new(MockProcessInspector::empty()),
    );
    let old_ms = FIXED_NOW_MS - 30 * MS_PER_DAY;

    let proj = provider.home.join("Projects").join("stats-proj");
    let target_dir = proj.join("target");
    write_file_with_mtime(&proj.join("Cargo.toml"), b"[package]", old_ms);
    write_file_with_mtime(&target_dir.join("artifact.bin"), &[0xAB; 8192], old_ms);
    set_mtime_ms(&target_dir, old_ms);

    let agent_logs = provider.home.join(".claude").join("debug").join("old-log");
    write_file_with_mtime(&agent_logs.join("run.log"), &[0xCD; 4096], old_ms);
    set_mtime_ms(&agent_logs, old_ms);

    let report = ScanCoordinator::run(
        vec![
            RuleCandidate::new(
                "build.rust.target",
                "target",
                Category::ProjectBuilds,
                RiskTier::SafeRebuildable,
                &target_dir,
                CleanStrategy::Trash,
            )
            .with_project_root(&proj),
            RuleCandidate::new(
                "agent.claude.debug",
                "Claude Debug",
                Category::AgentData,
                RiskTier::SafeRebuildable,
                &agent_logs,
                CleanStrategy::Trash,
            ),
        ],
        &ScanOptions::default(),
        &cfg,
        provider.as_ref(),
        eval.as_ref(),
        &NoopSink,
        &Arc::new(AtomicBool::new(false)),
        fixed_clock().as_ref(),
        &MountGuard::empty(),
    )
    .expect("scan");

    assert_eq!(report.items.len(), 2);
    for item in &report.items {
        assert_canonical_7_stages(&item.safety);
    }

    let ids: Vec<String> = report.items.iter().map(|i| i.id.clone()).collect();
    let plan = PlanBuilder::build_plan_with_clock(
        &report,
        &ids,
        DeleteMode::Permanent,
        &cfg,
        eval.as_ref(),
        fixed_clock().as_ref(),
    )
    .expect("build_plan");

    let journal = AuditJournal::from_path(tmp.path().join("exec_stats_journal.jsonl"));
    let executor = PlanExecutor::with_default_evaluator(eval, journal.clone())
        .with_paths(provider)
        .with_clock(fixed_clock());

    let exec = executor.execute_plan(&plan, true).expect("execute_plan");
    assert_eq!(exec.succeeded_count, 2);
    assert!(exec.freed_bytes > 0);

    let raw = journal.read_raw_entries().unwrap();
    assert_eq!(raw.len(), 4);
    assert!(raw.iter().all(|e| e.category.is_some()));

    let stats = journal.compute_savings_stats().unwrap();
    assert_eq!(stats.total_freed_bytes, exec.freed_bytes);
    assert_eq!(stats.total_runs, 1);
    assert_eq!(stats.total_items_cleaned, 2);
    assert!(stats.by_category[&Category::ProjectBuilds] > 0);
    assert!(stats.by_category[&Category::AgentData] > 0);
    assert_eq!(
        stats.by_category[&Category::ProjectBuilds] + stats.by_category[&Category::AgentData],
        exec.freed_bytes
    );
    assert_eq!(stats.daily_series.len(), 1);
    assert_eq!(stats.daily_series[0].date, "2026-06-15");
    assert_eq!(stats.daily_series[0].freed_bytes, exec.freed_bytes);
    assert_eq!(stats.daily_series[0].run_count, 1);
}
