//! End-to-end integration tests for the `agent-sweep` CLI binary.
//!
//! Every test runs in a completely isolated `TempDir` with overridden `--config`,
//! `--journal`, `--root`, and synthetic environment variables — never touching real `$HOME`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

use cleaner_core::{
    AuditEntry, Category, DoctorReport, ExecutionItemStatus, ExecutionReport, ItemChildrenReport,
    PlanManifest, SafetyStatus, SavingsStats, ScanReport, UndoReport,
};
use filetime::FileTime;
use tempfile::TempDir;

struct IsolatedEnv {
    tmp: TempDir,
    home: PathBuf,
    workspace: PathBuf,
    config_path: PathBuf,
    journal_path: PathBuf,
}

impl IsolatedEnv {
    fn new() -> Self {
        let tmp = TempDir::new().expect("create TempDir");
        let home = tmp.path().join("fake-home");
        let workspace = tmp.path().join("workspace");
        let config_path = tmp.path().join("config").join("config.toml");
        let journal_path = tmp.path().join("data").join("journal.jsonl");

        fs::create_dir_all(&home).expect("create fake-home");
        fs::create_dir_all(&workspace).expect("create workspace");
        fs::create_dir_all(tmp.path().join("tmp")).expect("create fake-tmp");

        Self {
            tmp,
            home,
            workspace,
            config_path,
            journal_path,
        }
    }

    fn cmd(&self) -> Command {
        let fake_config = self.home.join(".config");
        let fake_data = self.home.join(".local").join("share");
        let fake_cache = self.home.join(".cache");
        let fake_state = self.home.join(".local").join("state");
        let fake_tmp = self.tmp.path().join("tmp");

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_agent-sweep"));
        cmd.arg("--config")
            .arg(&self.config_path)
            .arg("--journal")
            .arg(&self.journal_path)
            .env("AGENTSWEEP_TEST_HOME", &self.home)
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("XDG_CONFIG_HOME", &fake_config)
            .env("XDG_DATA_HOME", &fake_data)
            .env("XDG_CACHE_HOME", &fake_cache)
            .env("XDG_STATE_HOME", &fake_state)
            .env("APPDATA", &fake_config)
            .env("LOCALAPPDATA", &fake_data)
            .env("TMPDIR", &fake_tmp)
            .env("TEMP", &fake_tmp)
            .env("TMP", &fake_tmp)
            .env("CLAUDE_CONFIG_DIR", self.home.join(".claude"))
            .env("CODEX_HOME", self.home.join(".codex"))
            .env("GOOSE_PATH_ROOT", self.home.join(".goose"))
            .env("HF_HOME", fake_cache.join("huggingface"))
            .env("OLLAMA_MODELS", self.home.join(".ollama").join("models"))
            .env("OLLAMA_HOST", "http://127.0.0.1:1")
            .env("DOCKER_HOST", "unix:///nonexistent-agentsweep-test.sock")
            .env("CARGO_HOME", self.home.join(".cargo"))
            .env_remove("CARGO_TARGET_DIR")
            .env("GOPATH", self.home.join("go"))
            .env("GOCACHE", fake_cache.join("go-build"))
            .env("GOMODCACHE", self.home.join("go").join("pkg").join("mod"))
            .env("NPM_CONFIG_CACHE", self.home.join(".npm"))
            .env("PNPM_STORE_DIR", fake_data.join("pnpm").join("store"))
            .env("UV_CACHE_DIR", fake_cache.join("uv"))
            .env("PIP_CACHE_DIR", fake_cache.join("pip"))
            .env("YARN_CACHE_FOLDER", fake_cache.join("yarn"))
            .env(
                "BUN_INSTALL_CACHE_DIR",
                self.home.join(".bun").join("install").join("cache"),
            )
            .env("PLAYWRIGHT_BROWSERS_PATH", fake_cache.join("ms-playwright"))
            .env("PUPPETEER_CACHE_DIR", fake_cache.join("puppeteer"))
            .env("SE_CACHE_PATH", fake_cache.join("selenium"))
            .env("HOMEBREW_CACHE", fake_cache.join("Homebrew"))
            .env_remove("VIRTUAL_ENV")
            .env_remove("NO_COLOR")
            .env_remove("CLICOLOR_FORCE");
        cmd
    }

    /// Creates a fake JS project fixture (`package.json`, `src/index.js`, `node_modules/dep/index.js`).
    /// When `age_days > 0`, backdates every file and directory bottom-up.
    fn create_js_project(&self, name: &str, age_days: u64) -> (PathBuf, PathBuf) {
        let project = self.workspace.join(name);
        let src_dir = project.join("src");
        let dep_dir = project.join("node_modules").join("sample-dep");
        let nm_dir = project.join("node_modules");

        fs::create_dir_all(&src_dir).expect("create src");
        fs::create_dir_all(&dep_dir).expect("create dep_dir");

        let pkg_json = project.join("package.json");
        let src_file = src_dir.join("index.js");
        let dep_file = dep_dir.join("index.js");

        fs::write(&pkg_json, format!("{{\"name\":\"{name}\"}}\n")).expect("write package.json");
        fs::write(&src_file, b"export const ok = true;\n").expect("write src/index.js");
        fs::write(&dep_file, vec![b'x'; 8192]).expect("write node_modules payload");

        if age_days > 0 {
            let old_time = SystemTime::now() - Duration::from_secs(age_days * 24 * 60 * 60);
            let ft = FileTime::from_system_time(old_time);
            // Backdate bottom-up so parent directory mtimes stay old.
            for p in [
                &dep_file, &dep_dir, &nm_dir, &src_file, &src_dir, &pkg_json, &project,
            ] {
                #[allow(deprecated)]
                filetime::set_file_mtime(p, ft).expect("set backdated mtime");
            }
        }

        (project, nm_dir)
    }
}

fn run_ok(mut cmd: Command) -> Output {
    let out = cmd.output().expect("spawn agent-sweep binary");
    assert!(
        out.status.success(),
        "expected success, got status {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn canonical_or_self(path: &Path) -> PathBuf {
    dunce::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

#[test]
fn doctor_json_outputs_valid_os_and_arch() {
    let env = IsolatedEnv::new();
    let mut cmd = env.cmd();
    cmd.args(["doctor", "--json"]);
    let out = run_ok(cmd);

    let report: DoctorReport =
        serde_json::from_slice(&out.stdout).expect("doctor --json must emit valid DoctorReport");
    assert_eq!(report.os, std::env::consts::OS);
    assert_eq!(report.arch, std::env::consts::ARCH);
    assert!(!report.available_tools.is_empty());

    // Also verify human-readable output exits cleanly.
    let mut human_cmd = env.cmd();
    human_cmd.arg("doctor");
    let human_out = run_ok(human_cmd);
    let human_text = String::from_utf8_lossy(&human_out.stdout);
    assert!(human_text.contains("AgentSweep System Doctor"));
    assert!(human_text.contains(std::env::consts::OS));
}

#[test]
fn scan_discovers_old_node_modules_and_skips_active_project_and_dry_run_is_untouched() {
    let env = IsolatedEnv::new();
    let (_old_proj, old_nm) = env.create_js_project("legacy-app", 30);
    let (_active_proj, active_nm) = env.create_js_project("active-app", 0);

    let plan_path = env.tmp.path().join("plans").join("trash-plan.json");

    let mut scan_cmd = env.cmd();
    scan_cmd
        .arg("scan")
        .arg("--root")
        .arg(&env.workspace)
        .arg("--category")
        .arg("project-builds")
        .arg("--json")
        .arg("--plan")
        .arg(&plan_path);
    let scan_out = run_ok(scan_cmd);

    let report: ScanReport =
        serde_json::from_slice(&scan_out.stdout).expect("scan --json must emit valid ScanReport");

    let old_nm_canon = canonical_or_self(&old_nm);
    let active_nm_canon = canonical_or_self(&active_nm);

    let old_item = report
        .items
        .iter()
        .find(|i| canonical_or_self(&i.path) == old_nm_canon)
        .expect("old legacy-app/node_modules must be discovered");
    assert_eq!(old_item.safety.status, SafetyStatus::Allow);
    assert!(old_item.selected_by_default);
    assert!(old_item.size.physical_bytes > 0);

    let active_item = report
        .items
        .iter()
        .find(|i| canonical_or_self(&i.path) == active_nm_canon)
        .expect("recent active-app/node_modules must be discovered and safety-evaluated");
    assert_eq!(
        active_item.safety.status,
        SafetyStatus::Block,
        "recent active project must be blocked by active-days guard"
    );
    assert!(!active_item.selected_by_default);

    // Verify generated PlanManifest only includes old_nm (skips active_nm) and has valid SHA-256.
    let plan_raw = fs::read_to_string(&plan_path).expect("read generated plan.json");
    let plan: PlanManifest = serde_json::from_str(&plan_raw).expect("parse PlanManifest");
    assert!(plan.verify_sha256().expect("verify plan sha256"));
    assert_eq!(plan.items.len(), 1);
    assert_eq!(
        canonical_or_self(&plan.items[0].canonical_path),
        old_nm_canon
    );

    // Run `clean --plan <plan.json> --dry-run` (human and JSON) -> fixture MUST remain 100% untouched.
    let mut dry_cmd = env.cmd();
    dry_cmd
        .arg("clean")
        .arg("--plan")
        .arg(&plan_path)
        .arg("--dry-run");
    let dry_out = run_ok(dry_cmd);
    let dry_text = String::from_utf8_lossy(&dry_out.stdout);
    assert!(dry_text.contains("AgentSweep Dry-Run Preview"));
    assert!(dry_text.contains("Trash (reversible)"));
    assert!(dry_text.contains("[T1]"));
    assert!(dry_text.contains("ALLOW"));

    // Also test default dry-run when neither `--dry-run` nor `--yes` is passed, with `--json`.
    let mut default_dry_cmd = env.cmd();
    default_dry_cmd
        .arg("clean")
        .arg("--plan")
        .arg(&plan_path)
        .arg("--json");
    let default_dry_out = run_ok(default_dry_cmd);
    let dry_json: serde_json::Value =
        serde_json::from_slice(&default_dry_out.stdout).expect("parse clean dry-run JSON");
    assert_eq!(dry_json["dryRun"], serde_json::Value::Bool(true));
    assert_eq!(dry_json["planId"], serde_json::Value::String(plan.plan_id));

    // Confirm both fixtures are 100% untouched on disk!
    assert!(old_nm.join("sample-dep").join("index.js").is_file());
    assert!(active_nm.join("sample-dep").join("index.js").is_file());
    assert!(!env.journal_path.exists(), "dry-run must not write journal");
}

#[test]
fn permanent_clean_requires_double_confirmation_and_executes_with_journal_history() {
    let env = IsolatedEnv::new();
    let (_old_proj, old_nm) = env.create_js_project("legacy-perm", 30);
    let (_active_proj, active_nm) = env.create_js_project("active-perm", 0);

    let perm_plan_path = env.tmp.path().join("perm-plan.json");

    let mut scan_cmd = env.cmd();
    scan_cmd
        .arg("scan")
        .arg("--root")
        .arg(&env.workspace)
        .arg("--category")
        .arg("project-builds")
        .arg("--mode")
        .arg("permanent")
        .arg("--json")
        .arg("--plan")
        .arg(&perm_plan_path);
    run_ok(scan_cmd);

    // 1. `clean --plan <perm_plan.json> --yes` WITHOUT `--i-understand-permanent` MUST fail!
    let mut fail_no_flags = env.cmd();
    fail_no_flags
        .arg("clean")
        .arg("--plan")
        .arg(&perm_plan_path)
        .arg("--yes");
    let res1 = fail_no_flags.output().expect("run clean --yes");
    assert!(
        !res1.status.success(),
        "permanent plan with --yes alone must fail with non-zero exit"
    );
    assert!(old_nm.join("sample-dep").join("index.js").is_file());

    // 2. `clean --plan <perm_plan.json> --yes --permanent` WITHOUT `--i-understand-permanent` MUST fail!
    let mut fail_missing_ack = env.cmd();
    fail_missing_ack
        .arg("clean")
        .arg("--plan")
        .arg(&perm_plan_path)
        .arg("--yes")
        .arg("--permanent");
    let res2 = fail_missing_ack
        .output()
        .expect("run clean --yes --permanent");
    assert!(
        !res2.status.success(),
        "permanent plan with --permanent but without --i-understand-permanent must fail"
    );
    let err2 = String::from_utf8_lossy(&res2.stderr);
    assert!(err2.contains("--i-understand-permanent"));
    assert!(old_nm.join("sample-dep").join("index.js").is_file());

    // 3. Tampered plan SHA-256 MUST fail even on dry-run!
    let tampered_path = env.tmp.path().join("tampered-plan.json");
    let mut tampered_plan: PlanManifest =
        serde_json::from_str(&fs::read_to_string(&perm_plan_path).unwrap()).unwrap();
    tampered_plan.total_reclaimable_bytes = tampered_plan.total_reclaimable_bytes.wrapping_add(1);
    fs::write(
        &tampered_path,
        serde_json::to_string_pretty(&tampered_plan).unwrap(),
    )
    .unwrap();
    let mut tampered_cmd = env.cmd();
    tampered_cmd
        .arg("clean")
        .arg("--plan")
        .arg(&tampered_path)
        .arg("--dry-run");
    let res_tampered = tampered_cmd.output().expect("run tampered dry-run");
    assert!(
        !res_tampered.status.success(),
        "tampered plan must fail SHA-256 verification"
    );

    // 4. Executing permanent plan WITH BOTH `--permanent` and `--i-understand-permanent` succeeds
    //    inside the isolated TempDir, deletes ONLY old_nm, leaves active_nm intact, and journals!
    let mut exec_cmd = env.cmd();
    exec_cmd
        .arg("clean")
        .arg("--plan")
        .arg(&perm_plan_path)
        .arg("--yes")
        .arg("--permanent")
        .arg("--i-understand-permanent")
        .arg("--json");
    let exec_out = run_ok(exec_cmd);
    let exec_report: ExecutionReport =
        serde_json::from_slice(&exec_out.stdout).expect("parse ExecutionReport JSON");
    assert_eq!(exec_report.succeeded_count, 1);
    assert_eq!(exec_report.failed_count, 0);
    assert_eq!(exec_report.results[0].status, ExecutionItemStatus::Deleted);

    assert!(!old_nm.exists(), "old node_modules should be removed");
    assert!(
        active_nm.join("sample-dep").join("index.js").is_file(),
        "active project must remain completely untouched"
    );

    // 5. `history --json` reads the recorded run from the isolated journal.
    let mut hist_cmd = env.cmd();
    hist_cmd.args(["history", "--limit", "10", "--json"]);
    let hist_out = run_ok(hist_cmd);
    let entries: Vec<AuditEntry> =
        serde_json::from_slice(&hist_out.stdout).expect("parse history JSON");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].run_id, exec_report.run_id);
    assert_eq!(entries[0].status, "deleted");

    // 6. `undo <run-id> --json` returns valid UndoReport JSON cleanly.
    let mut undo_cmd = env.cmd();
    undo_cmd.args(["undo", &exec_report.run_id, "--json"]);
    let undo_out = run_ok(undo_cmd);
    let undo_report: UndoReport =
        serde_json::from_slice(&undo_out.stdout).expect("parse undo JSON");
    assert_eq!(undo_report.restored_count, 0);
    assert_eq!(undo_report.failed_count, 0);
    assert!(!undo_report.messages.is_empty());
}

#[test]
fn trash_plan_rejects_permanent_flag() {
    let env = IsolatedEnv::new();
    let (_old_proj, _old_nm) = env.create_js_project("legacy-trash", 30);
    let plan_path = env.tmp.path().join("trash-plan.json");

    let mut scan_cmd = env.cmd();
    scan_cmd
        .arg("scan")
        .arg("--root")
        .arg(&env.workspace)
        .arg("--category")
        .arg("project-builds")
        .arg("--mode")
        .arg("trash")
        .arg("--json")
        .arg("--plan")
        .arg(&plan_path);
    run_ok(scan_cmd);

    let mut bad_cmd = env.cmd();
    bad_cmd
        .arg("clean")
        .arg("--plan")
        .arg(&plan_path)
        .arg("--permanent")
        .arg("--i-understand-permanent");
    let out = bad_cmd
        .output()
        .expect("run clean with mismatched --permanent");
    assert!(
        !out.status.success(),
        "--permanent on a trash plan must fail with non-zero exit"
    );
}

#[test]
fn whitelist_add_list_remove_round_trips_paths_and_globs() {
    let env = IsolatedEnv::new();
    let protected_dir = env.workspace.join("important-project");
    fs::create_dir_all(&protected_dir).expect("create protected dir");
    let protected_canon = canonical_or_self(&protected_dir);

    // Initially empty
    let mut list0 = env.cmd();
    list0.args(["whitelist", "list", "--json"]);
    let out0 = run_ok(list0);
    let val0: serde_json::Value = serde_json::from_slice(&out0.stdout).unwrap();
    assert_eq!(val0["paths"].as_array().unwrap().len(), 0);
    assert_eq!(val0["globs"].as_array().unwrap().len(), 0);

    // Add path
    let mut add_path = env.cmd();
    add_path.arg("whitelist").arg("add").arg(&protected_dir);
    run_ok(add_path);

    // Add glob
    let mut add_glob = env.cmd();
    add_glob.args(["whitelist", "add", "**/keep-me/**", "--glob"]);
    run_ok(add_glob);

    // Invalid glob fails cleanly
    let mut bad_glob = env.cmd();
    bad_glob.args(["whitelist", "add", "[unclosed", "--glob"]);
    let bad_out = bad_glob.output().expect("run bad glob");
    assert!(!bad_out.status.success());

    // List verifies both entries
    let mut list1 = env.cmd();
    list1.args(["whitelist", "list", "--json"]);
    let out1 = run_ok(list1);
    let val1: serde_json::Value = serde_json::from_slice(&out1.stdout).unwrap();
    let paths: Vec<PathBuf> = val1["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| PathBuf::from(v.as_str().unwrap()))
        .collect();
    let globs: Vec<String> = val1["globs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(paths, vec![protected_canon]);
    assert_eq!(globs, vec!["**/keep-me/**".to_string()]);

    // Remove path & glob
    let mut rm_path = env.cmd();
    rm_path.arg("whitelist").arg("remove").arg(&protected_dir);
    run_ok(rm_path);

    let mut rm_glob = env.cmd();
    rm_glob.args(["whitelist", "remove", "**/keep-me/**", "--glob"]);
    run_ok(rm_glob);

    // List confirms both removed
    let mut list2 = env.cmd();
    list2.args(["whitelist", "list", "--json"]);
    let out2 = run_ok(list2);
    let val2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(val2["paths"].as_array().unwrap().len(), 0);
    assert_eq!(val2["globs"].as_array().unwrap().len(), 0);
}

#[test]
fn scan_all_categories_without_category_flag_and_include_caution_and_whitelist_integration() {
    let env = IsolatedEnv::new();
    let (old_proj, old_nm) = env.create_js_project("legacy-full", 30);
    let (_active_proj, active_nm) = env.create_js_project("active-full", 0);

    // Create an old T2 Claude Code JSONL transcript inside isolated fake-home
    let claude_proj = env.home.join(".claude").join("projects").join("demo-proj");
    fs::create_dir_all(&claude_proj).expect("create claude project dir");
    let transcript = claude_proj.join("session-old.jsonl");
    fs::write(&transcript, vec![b'a'; 4096]).expect("write fake transcript");
    let old_time = SystemTime::now() - Duration::from_secs(30 * 24 * 60 * 60);
    let ft = FileTime::from_system_time(old_time);
    #[allow(deprecated)]
    filetime::set_file_mtime(&transcript, ft).expect("backdate transcript");
    #[allow(deprecated)]
    filetime::set_file_mtime(&claude_proj, ft).expect("backdate claude proj dir");

    let old_nm_canon = canonical_or_self(&old_nm);
    let active_nm_canon = canonical_or_self(&active_nm);
    let transcript_canon = canonical_or_self(&transcript);

    // 1. Default `scan --root <workspace> --json --plan <default_plan>` (NO --category flag):
    //    selects ONLY T1 allow items (old_nm), skipping active_nm AND skipping T2 transcript.
    let default_plan_path = env.tmp.path().join("default-plan.json");
    let mut scan_default = env.cmd();
    scan_default
        .arg("scan")
        .arg("--root")
        .arg(&env.workspace)
        .arg("--json")
        .arg("--plan")
        .arg(&default_plan_path);
    let scan_out = run_ok(scan_default);
    let report: ScanReport = serde_json::from_slice(&scan_out.stdout).unwrap();
    assert!(
        report
            .items
            .iter()
            .any(|i| canonical_or_self(&i.path) == old_nm_canon)
    );
    assert!(
        report
            .items
            .iter()
            .any(|i| canonical_or_self(&i.path) == active_nm_canon
                && i.safety.status == SafetyStatus::Block)
    );
    assert!(
        report
            .items
            .iter()
            .any(|i| canonical_or_self(&i.path) == transcript_canon)
    );

    let default_plan: PlanManifest =
        serde_json::from_str(&fs::read_to_string(&default_plan_path).unwrap()).unwrap();
    assert!(
        default_plan
            .items
            .iter()
            .any(|i| canonical_or_self(&i.canonical_path) == old_nm_canon),
        "default plan must select T1 old node_modules"
    );
    assert!(
        !default_plan
            .items
            .iter()
            .any(|i| canonical_or_self(&i.canonical_path) == transcript_canon),
        "default plan must NOT select T2 caution transcript without --include-caution"
    );

    // 2. With `--include-caution`, T2 transcript IS included in the plan.
    let caution_plan_path = env.tmp.path().join("caution-plan.json");
    let mut scan_caution = env.cmd();
    scan_caution
        .arg("scan")
        .arg("--root")
        .arg(&env.workspace)
        .arg("--include-caution")
        .arg("--json")
        .arg("--plan")
        .arg(&caution_plan_path);
    run_ok(scan_caution);
    let caution_plan: PlanManifest =
        serde_json::from_str(&fs::read_to_string(&caution_plan_path).unwrap()).unwrap();
    assert!(
        caution_plan
            .items
            .iter()
            .any(|i| canonical_or_self(&i.canonical_path) == transcript_canon),
        "--include-caution must include selectable T2 caution transcript"
    );

    // 3. Whitelisting `old_proj` causes subsequent scan to BLOCK `old_nm` and exclude it from plan.
    let mut wl_add = env.cmd();
    wl_add.arg("whitelist").arg("add").arg(&old_proj);
    run_ok(wl_add);

    let wl_plan_path = env.tmp.path().join("wl-plan.json");
    let mut scan_after_wl = env.cmd();
    scan_after_wl
        .arg("scan")
        .arg("--root")
        .arg(&env.workspace)
        .arg("--category")
        .arg("project-builds")
        .arg("--json")
        .arg("--plan")
        .arg(&wl_plan_path);
    let wl_scan_out = run_ok(scan_after_wl);
    let wl_report: ScanReport = serde_json::from_slice(&wl_scan_out.stdout).unwrap();
    let wl_item = wl_report
        .items
        .iter()
        .find(|i| canonical_or_self(&i.path) == old_nm_canon)
        .expect("whitelisted project node_modules still appears as blocked");
    assert_eq!(wl_item.safety.status, SafetyStatus::Block);

    let wl_plan: PlanManifest =
        serde_json::from_str(&fs::read_to_string(&wl_plan_path).unwrap()).unwrap();
    assert!(
        wl_plan.items.is_empty(),
        "whitelisted project must not be selected into plan"
    );
}

fn strip_ansi_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for seq_ch in chars.by_ref() {
                if ('@'..='~').contains(&seq_ch) {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn completions_generates_scripts_for_all_supported_shells() {
    let env = IsolatedEnv::new();

    let mut zsh_cmd = env.cmd();
    zsh_cmd.args(["completions", "zsh"]);
    let zsh_out = run_ok(zsh_cmd);
    let zsh_text = String::from_utf8_lossy(&zsh_out.stdout);
    assert!(
        zsh_text.contains("#compdef agent-sweep"),
        "zsh completion must start with #compdef agent-sweep"
    );
    assert!(zsh_text.contains("completions"));
    assert!(zsh_text.contains("inspect"));
    assert!(zsh_text.contains("stats"));

    for shell in ["bash", "fish", "powershell", "elvish"] {
        let mut cmd = env.cmd();
        cmd.args(["completions", shell]);
        let out = run_ok(cmd);
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            !text.trim().is_empty() && text.contains("agent-sweep"),
            "completions {shell} must emit a non-empty completion script for agent-sweep"
        );
    }
}

#[test]
fn scan_preset_filters_displayed_report_and_generated_plan() {
    let env = IsolatedEnv::new();
    let (_old_proj, old_nm) = env.create_js_project("legacy-preset", 30);
    let (_active_proj, active_nm) = env.create_js_project("active-preset", 0);

    // Create an old T2 Claude Code JSONL transcript inside isolated fake-home.
    let claude_proj = env
        .home
        .join(".claude")
        .join("projects")
        .join("demo-preset");
    fs::create_dir_all(&claude_proj).expect("create claude project dir");
    let transcript = claude_proj.join("session-old.jsonl");
    fs::write(&transcript, vec![b't'; 4096]).expect("write fake transcript");
    let old_time = SystemTime::now() - Duration::from_secs(30 * 24 * 60 * 60);
    let ft = FileTime::from_system_time(old_time);
    #[allow(deprecated)]
    filetime::set_file_mtime(&transcript, ft).expect("backdate transcript");
    #[allow(deprecated)]
    filetime::set_file_mtime(&claude_proj, ft).expect("backdate claude dir");

    let old_nm_canon = canonical_or_self(&old_nm);
    let active_nm_canon = canonical_or_self(&active_nm);
    let transcript_canon = canonical_or_self(&transcript);

    // 1. `--preset safe-quick` keeps ONLY T1 + Allow items (old_nm) in both JSON report & plan.
    let safe_plan_path = env.tmp.path().join("safe-quick-plan.json");
    let mut safe_cmd = env.cmd();
    safe_cmd
        .arg("scan")
        .arg("--root")
        .arg(&env.workspace)
        .arg("--preset")
        .arg("safe-quick")
        .arg("--json")
        .arg("--plan")
        .arg(&safe_plan_path);
    let safe_out = run_ok(safe_cmd);
    let safe_report: ScanReport =
        serde_json::from_slice(&safe_out.stdout).expect("parse safe-quick ScanReport");

    assert!(
        safe_report
            .items
            .iter()
            .any(|i| canonical_or_self(&i.path) == old_nm_canon),
        "safe-quick preset must include T1 allowed old node_modules"
    );
    assert!(
        !safe_report
            .items
            .iter()
            .any(|i| canonical_or_self(&i.path) == active_nm_canon),
        "safe-quick preset must exclude blocked active project"
    );
    assert!(
        !safe_report
            .items
            .iter()
            .any(|i| canonical_or_self(&i.path) == transcript_canon),
        "safe-quick preset must exclude T2 caution transcript"
    );
    assert!(safe_report.totals.reclaimable_now_bytes > 0);

    let safe_plan: PlanManifest =
        serde_json::from_str(&fs::read_to_string(&safe_plan_path).unwrap())
            .expect("parse safe-quick PlanManifest");
    assert!(safe_plan.verify_sha256().expect("verify plan sha256"));
    assert!(
        safe_plan
            .items
            .iter()
            .any(|i| canonical_or_self(&i.canonical_path) == old_nm_canon)
    );
    assert!(
        !safe_plan
            .items
            .iter()
            .any(|i| canonical_or_self(&i.canonical_path) == transcript_canon)
    );

    // 2. `--preset ai-media-logs` selects actionable AgentData items (transcript) and skips builds.
    let ai_plan_path = env.tmp.path().join("ai-media-plan.json");
    let mut ai_cmd = env.cmd();
    ai_cmd
        .arg("scan")
        .arg("--root")
        .arg(&env.workspace)
        .arg("--preset")
        .arg("ai-media-logs")
        .arg("--json")
        .arg("--plan")
        .arg(&ai_plan_path);
    let ai_out = run_ok(ai_cmd);
    let ai_report: ScanReport =
        serde_json::from_slice(&ai_out.stdout).expect("parse ai-media-logs ScanReport");
    assert!(
        ai_report
            .items
            .iter()
            .any(|i| canonical_or_self(&i.path) == transcript_canon),
        "ai-media-logs preset must include actionable AgentData transcript"
    );
    assert!(
        !ai_report
            .items
            .iter()
            .any(|i| canonical_or_self(&i.path) == old_nm_canon),
        "ai-media-logs preset must exclude ProjectBuilds items"
    );

    let ai_plan: PlanManifest = serde_json::from_str(&fs::read_to_string(&ai_plan_path).unwrap())
        .expect("parse ai-media-logs PlanManifest");
    assert!(ai_plan.verify_sha256().expect("verify ai plan sha256"));
    assert!(
        ai_plan
            .items
            .iter()
            .any(|i| canonical_or_self(&i.canonical_path) == transcript_canon)
    );
}

#[test]
fn inspect_subcommand_renders_camel_case_json_and_truncated_bars() {
    let env = IsolatedEnv::new();
    let target = env.workspace.join("inspect-fixture");
    let big_dir = target.join("big-dir");
    let mid_dir = target.join("mid-dir");
    fs::create_dir_all(&big_dir).expect("create big-dir");
    fs::create_dir_all(&mid_dir).expect("create mid-dir");

    fs::write(big_dir.join("chunk-a.bin"), vec![b'a'; 16_384]).expect("write chunk-a");
    fs::write(big_dir.join("chunk-b.bin"), vec![b'b'; 8_192]).expect("write chunk-b");
    fs::write(mid_dir.join("mid.bin"), vec![b'm'; 12_288]).expect("write mid");
    fs::write(target.join("small-1.txt"), vec![b'1'; 2_048]).expect("write small-1");
    fs::write(target.join("small-2.txt"), vec![b'2'; 1_024]).expect("write small-2");
    fs::write(target.join("small-3.txt"), vec![b'3'; 512]).expect("write small-3");

    // 1. JSON mode with `--limit 2`
    let mut json_cmd = env.cmd();
    json_cmd
        .arg("inspect")
        .arg(&target)
        .arg("--limit")
        .arg("2")
        .arg("--json");
    let json_out = run_ok(json_cmd);

    let raw_val: serde_json::Value =
        serde_json::from_slice(&json_out.stdout).expect("parse inspect JSON value");
    assert!(raw_val.get("totalPhysicalBytes").is_some());
    assert!(raw_val.get("totalChildrenCount").is_some());
    assert!(raw_val.get("otherBytes").is_some());
    assert!(raw_val.get("otherCount").is_some());
    assert!(raw_val["children"][0].get("isDir").is_some());
    assert!(raw_val["children"][0].get("physicalBytes").is_some());
    assert!(raw_val["children"][0].get("fileCount").is_some());

    let report: ItemChildrenReport =
        serde_json::from_slice(&json_out.stdout).expect("parse ItemChildrenReport");
    assert_eq!(report.total_children_count, 5);
    assert_eq!(report.children.len(), 2);
    assert!(report.truncated);
    assert_eq!(report.other_count, 3);
    assert!(report.other_bytes > 0);
    assert_eq!(report.children[0].name, "big-dir");
    assert!(report.children[0].is_dir);
    assert_eq!(report.children[0].file_count, 2);

    // 2. Human tabular output with bars and `Other 3 items` truncation line.
    let mut human_cmd = env.cmd();
    human_cmd
        .arg("inspect")
        .arg(&target)
        .arg("--limit")
        .arg("2");
    let human_out = run_ok(human_cmd);
    let human_text = String::from_utf8_lossy(&human_out.stdout);
    assert!(human_text.contains("AgentSweep Path Inspector"));
    assert!(human_text.contains("big-dir"));
    assert!(human_text.contains("Other 3 items"));
    assert!(human_text.contains('█'));
    assert!(human_text.contains('░'));
}

#[test]
fn stats_subcommand_reports_cumulative_savings_after_isolated_permanent_clean() {
    let env = IsolatedEnv::new();

    // 1. Fresh isolated journal -> zero stats with canonical camelCase category keys.
    let mut empty_cmd = env.cmd();
    empty_cmd.args(["stats", "--json"]);
    let empty_out = run_ok(empty_cmd);
    let empty_val: serde_json::Value =
        serde_json::from_slice(&empty_out.stdout).expect("parse empty stats JSON");
    assert_eq!(empty_val["totalFreedBytes"], 0);
    assert_eq!(empty_val["totalRuns"], 0);
    assert_eq!(empty_val["totalItemsCleaned"], 0);
    assert!(empty_val["byCategory"].get("agentData").is_some());
    assert!(empty_val["byCategory"].get("projectBuilds").is_some());
    assert!(empty_val["byCategory"].get("toolCaches").is_some());
    assert!(empty_val["byCategory"].get("modelsDocker").is_some());

    // 2. Execute an isolated permanent clean on an old JS project.
    let (_old_proj, old_nm) = env.create_js_project("legacy-stats", 30);
    let plan_path = env.tmp.path().join("stats-perm-plan.json");

    let mut scan_cmd = env.cmd();
    scan_cmd
        .arg("scan")
        .arg("--root")
        .arg(&env.workspace)
        .arg("--preset")
        .arg("safe-quick")
        .arg("--mode")
        .arg("permanent")
        .arg("--json")
        .arg("--plan")
        .arg(&plan_path);
    run_ok(scan_cmd);

    let mut exec_cmd = env.cmd();
    exec_cmd
        .arg("clean")
        .arg("--plan")
        .arg(&plan_path)
        .arg("--yes")
        .arg("--permanent")
        .arg("--i-understand-permanent")
        .arg("--json");
    let exec_out = run_ok(exec_cmd);
    let exec_report: ExecutionReport =
        serde_json::from_slice(&exec_out.stdout).expect("parse ExecutionReport");
    assert_eq!(exec_report.succeeded_count, 1);
    assert!(!old_nm.exists());

    // 3. `stats --json` reflects the cleaned projectBuilds item and daily bucket.
    let mut stats_json_cmd = env.cmd();
    stats_json_cmd.args(["stats", "--json"]);
    let stats_json_out = run_ok(stats_json_cmd);
    let stats: SavingsStats =
        serde_json::from_slice(&stats_json_out.stdout).expect("parse SavingsStats");
    assert!(stats.total_freed_bytes > 0);
    assert_eq!(stats.total_runs, 1);
    assert_eq!(stats.total_items_cleaned, 1);
    assert!(
        stats
            .by_category
            .get(&Category::ProjectBuilds)
            .copied()
            .unwrap_or(0)
            > 0
    );
    assert_eq!(stats.daily_series.len(), 1);
    assert_eq!(stats.daily_series[0].run_count, 1);

    // 4. Human `stats` renders category bars and daily trend cleanly.
    let mut stats_human_cmd = env.cmd();
    stats_human_cmd.arg("stats");
    let stats_human_out = run_ok(stats_human_cmd);
    let stats_text = String::from_utf8_lossy(&stats_human_out.stdout);
    assert!(stats_text.contains("AgentSweep Cumulative Savings"));
    assert!(stats_text.contains("Project Builds"));
    assert!(stats_text.contains(&stats.daily_series[0].date));
    assert!(stats_text.contains('█'));
}

#[test]
fn color_flags_and_env_vars_preserve_exact_table_alignment_and_respect_no_color() {
    let env = IsolatedEnv::new();
    let (_old_proj, _old_nm) = env.create_js_project("color-demo", 30);
    let plan_path = env.tmp.path().join("color-plan.json");

    let mut scan_cmd = env.cmd();
    scan_cmd
        .arg("scan")
        .arg("--root")
        .arg(&env.workspace)
        .arg("--category")
        .arg("project-builds")
        .arg("--json")
        .arg("--plan")
        .arg(&plan_path);
    run_ok(scan_cmd);

    // 1. `--color always` emits ANSI escapes; `--no-color` disables them; stripped output matches byte-for-byte!
    let mut colored_cmd = env.cmd();
    colored_cmd
        .arg("--color")
        .arg("always")
        .arg("clean")
        .arg("--plan")
        .arg(&plan_path)
        .arg("--dry-run");
    let colored_out = run_ok(colored_cmd);
    let colored_text = String::from_utf8_lossy(&colored_out.stdout);
    assert!(
        colored_text.contains("\x1b["),
        "--color always must emit ANSI escape sequences"
    );

    let mut plain_cmd = env.cmd();
    plain_cmd
        .arg("--color")
        .arg("always")
        .arg("--no-color")
        .arg("clean")
        .arg("--plan")
        .arg(&plan_path)
        .arg("--dry-run");
    let plain_out = run_ok(plain_cmd);
    let plain_text = String::from_utf8_lossy(&plain_out.stdout);
    assert!(
        !plain_text.contains("\x1b["),
        "--no-color must suppress all ANSI escape sequences"
    );
    assert_eq!(
        strip_ansi_escapes(&colored_text),
        plain_text,
        "ANSI-styled table columns must align byte-for-byte with plain output once escapes are stripped"
    );

    // 2. `CLICOLOR_FORCE=1` enables color in non-TTY pipes; `NO_COLOR=1` overrides it cleanly.
    let mut forced_cmd = env.cmd();
    forced_cmd
        .env("CLICOLOR_FORCE", "1")
        .arg("clean")
        .arg("--plan")
        .arg(&plan_path)
        .arg("--dry-run");
    let forced_out = run_ok(forced_cmd);
    assert!(
        String::from_utf8_lossy(&forced_out.stdout).contains("\x1b["),
        "CLICOLOR_FORCE=1 must enable ANSI colors under --color auto"
    );

    let mut no_color_env_cmd = env.cmd();
    no_color_env_cmd
        .env("CLICOLOR_FORCE", "1")
        .env("NO_COLOR", "1")
        .arg("clean")
        .arg("--plan")
        .arg(&plan_path)
        .arg("--dry-run");
    let no_color_env_out = run_ok(no_color_env_cmd);
    assert!(
        !String::from_utf8_lossy(&no_color_env_out.stdout).contains("\x1b["),
        "NO_COLOR=1 must disable ANSI colors under --color auto"
    );
}
