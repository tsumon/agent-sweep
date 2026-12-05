//! Managed application state and Tauri v2 IPC command handlers for AgentSweep.
//!
//! Every command name, camelCase parameter name, return DTO, and streaming `ScanEvent`
//! matches `ui/js/ipc.js` 1:1. Blocking filesystem scans, dry-run planning, execution,
//! history queries, undo restoration, OS dialogs, and System Doctor probes are offloaded
//! to `tokio::task::spawn_blocking` so the WebView UI remains 100% responsive.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cleaner_core::{
    AppConfig, AuditEntry, CallbackSink, Category, CategorySummary, DeleteMode, DiscoveryContext,
    DoctorReport, ExecutionItemStatus, ExecutionReport, MountGuard, PathProvider, PlanManifest,
    RealPathProvider, ScanCoordinator, ScanEvent, ScanOptions, ScanReport, SizeBreakdown,
    SystemClock, UndoReport,
};
use cleaner_rules::RuleRegistry;
use cleaner_safety::{AuditJournal, DefaultSafetyEvaluator, PlanBuilder, PlanExecutor};
use tauri::ipc::Channel;
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_notification::{NotificationExt, PermissionState};
use tauri_plugin_opener::OpenerExt;

/// Maximum number of dry-run `PlanManifest`s retained in memory at once.
const MAX_CACHED_PLANS: usize = 32;
/// Default number of audit journal entries returned when `limit` is omitted.
const DEFAULT_HISTORY_LIMIT: usize = 200;

/// Shared Tauri managed state holding live config, latest scan, cached dry-run plans,
/// active scan cancellation flag, and the append-only audit journal.
pub struct AppState {
    config_path: Option<PathBuf>,
    config: Mutex<AppConfig>,
    latest_scan: Mutex<Option<ScanReport>>,
    plans: Mutex<HashMap<String, PlanManifest>>,
    active_scan_cancel: Mutex<Option<Arc<AtomicBool>>>,
    journal: AuditJournal,
}

impl AppState {
    /// Initializes `AppState` from the OS-standard config and data directories, falling back
    /// gracefully to in-memory defaults if the OS directories are unavailable.
    pub fn load_default() -> Self {
        let config_path = AppConfig::default_config_path().ok();
        let config = match AppConfig::load() {
            Ok(cfg) => cfg,
            Err(err) => {
                tracing::warn!(error = %err, "Failed to load config.toml; falling back to defaults");
                AppConfig::default()
            }
        };

        let journal = match AuditJournal::open_default() {
            Ok(j) => j,
            Err(err) => {
                let fallback = std::env::temp_dir().join("agentsweep-journal.jsonl");
                tracing::warn!(
                    error = %err,
                    fallback = %fallback.display(),
                    "Failed to open default audit journal; falling back to temp path"
                );
                AuditJournal::from_path(fallback)
            }
        };

        Self {
            config_path,
            config: Mutex::new(config),
            latest_scan: Mutex::new(None),
            plans: Mutex::new(HashMap::new()),
            active_scan_cancel: Mutex::new(None),
            journal,
        }
    }

    /// Creates an isolated `AppState` backed by explicit config and journal file paths.
    #[cfg(test)]
    pub(crate) fn for_isolated(
        config_path: PathBuf,
        journal_path: PathBuf,
        config: AppConfig,
    ) -> Self {
        Self {
            config_path: Some(config_path),
            config: Mutex::new(config),
            latest_scan: Mutex::new(None),
            plans: Mutex::new(HashMap::new()),
            active_scan_cancel: Mutex::new(None),
            journal: AuditJournal::from_path(journal_path),
        }
    }

    /// Returns a cloned snapshot of the current `AppConfig`.
    pub fn snapshot_config(&self) -> Result<AppConfig, String> {
        self.config
            .lock()
            .map(|guard| guard.clone())
            .map_err(|_| lock_poisoned("config"))
    }

    /// Sanitizes, persists, and stores an updated `AppConfig`.
    pub fn update_and_save_config(
        &self,
        mut config: AppConfig,
        home_dir: Option<&Path>,
    ) -> Result<AppConfig, String> {
        config.sanitize_scan_roots(home_dir);
        self.persist_config(&config)?;
        let mut guard = self.config.lock().map_err(|_| lock_poisoned("config"))?;
        *guard = config.clone();
        Ok(config)
    }

    /// Appends a single path to the user whitelist, persists `config.toml`, and returns it.
    pub fn add_whitelist_entry(
        &self,
        raw_path: &str,
        home_dir: Option<&Path>,
    ) -> Result<AppConfig, String> {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return Err("Whitelist path cannot be empty.".to_string());
        }
        let expanded = expand_tilde_with_home(trimmed, home_dir);

        let updated = {
            let mut guard = self.config.lock().map_err(|_| lock_poisoned("config"))?;
            let mut candidate = guard.clone();
            candidate.add_whitelist_path(expanded);
            self.persist_config(&candidate)?;
            *guard = candidate.clone();
            candidate
        };
        Ok(updated)
    }

    /// Signals cancellation for the currently active scan, if one is running.
    pub fn request_cancel_scan(&self) -> Result<bool, String> {
        let guard = self
            .active_scan_cancel
            .lock()
            .map_err(|_| lock_poisoned("active_scan_cancel"))?;
        if let Some(flag) = guard.as_ref() {
            flag.store(true, Ordering::SeqCst);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Installs a new active scan cancel flag (cancelling any previously running scan).
    fn register_scan_cancel(&self) -> Result<Arc<AtomicBool>, String> {
        let cancel = Arc::new(AtomicBool::new(false));
        let mut guard = self
            .active_scan_cancel
            .lock()
            .map_err(|_| lock_poisoned("active_scan_cancel"))?;
        if let Some(prev) = guard.replace(Arc::clone(&cancel)) {
            prev.store(true, Ordering::SeqCst);
        }
        Ok(cancel)
    }

    /// Clears the active scan cancel slot only if it still points to `token`.
    fn clear_scan_cancel(&self, token: &Arc<AtomicBool>) {
        if let Ok(mut guard) = self.active_scan_cancel.lock()
            && guard.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, token))
        {
            *guard = None;
        }
    }

    /// Stores the most recent `ScanReport`.
    pub fn store_latest_scan(&self, report: ScanReport) -> Result<(), String> {
        let mut guard = self
            .latest_scan
            .lock()
            .map_err(|_| lock_poisoned("latest_scan"))?;
        *guard = Some(report);
        Ok(())
    }

    /// Clones the most recent `ScanReport`, if any.
    pub fn snapshot_latest_scan(&self) -> Result<Option<ScanReport>, String> {
        self.latest_scan
            .lock()
            .map(|guard| guard.clone())
            .map_err(|_| lock_poisoned("latest_scan"))
    }

    /// Caches a freshly built `PlanManifest` by `plan_id`, evicting the oldest if at capacity.
    pub fn cache_plan(&self, manifest: &PlanManifest) -> Result<(), String> {
        let mut guard = self.plans.lock().map_err(|_| lock_poisoned("plans"))?;
        if guard.len() >= MAX_CACHED_PLANS
            && !guard.contains_key(&manifest.plan_id)
            && let Some(oldest_key) = guard
                .iter()
                .min_by(|(_, a), (_, b)| a.created_at.cmp(&b.created_at))
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
        guard.insert(manifest.plan_id.clone(), manifest.clone());
        Ok(())
    }

    /// Retrieves a cached `PlanManifest` without consuming it yet.
    pub fn get_cached_plan(&self, plan_id: &str) -> Result<PlanManifest, String> {
        let guard = self.plans.lock().map_err(|_| lock_poisoned("plans"))?;
        guard.get(plan_id).cloned().ok_or_else(|| {
            format!("Cleanup plan '{plan_id}' was not found or has already been executed.")
        })
    }

    /// Removes a consumed `PlanManifest` after execution finishes.
    pub fn remove_cached_plan(&self, plan_id: &str) {
        if let Ok(mut guard) = self.plans.lock() {
            guard.remove(plan_id);
        }
    }

    /// Removes items that were successfully cleaned from the cached `latest_scan` report
    /// so subsequent dry-run plans never target already-deleted items.
    pub fn prune_succeeded_from_latest_scan(&self, report: &ExecutionReport) {
        let succeeded_ids: HashSet<&str> = report
            .results
            .iter()
            .filter(|r| {
                matches!(
                    r.status,
                    ExecutionItemStatus::Trashed
                        | ExecutionItemStatus::Deleted
                        | ExecutionItemStatus::Delegated
                )
            })
            .map(|r| r.item_id.as_str())
            .collect();

        if succeeded_ids.is_empty() {
            return;
        }

        if let Ok(mut guard) = self.latest_scan.lock()
            && let Some(ref mut scan) = *guard
        {
            scan.items
                .retain(|item| !succeeded_ids.contains(item.id.as_str()));
            recompute_report_aggregates(scan);
        }
    }

    /// Returns a cloned handle to the append-only audit journal.
    pub fn journal(&self) -> AuditJournal {
        self.journal.clone()
    }

    fn persist_config(&self, config: &AppConfig) -> Result<(), String> {
        if let Some(ref path) = self.config_path {
            config
                .save_to_path(path)
                .map_err(|e| format!("Failed to save config to '{}': {e}", path.display()))
        } else {
            config
                .save()
                .map(|_| ())
                .map_err(|e| format!("Failed to save config: {e}"))
        }
    }
}

// ============================================================================
// TAURI v2 IPC COMMANDS (13 Commands — 100% Parity with ui/js/ipc.js)
// ============================================================================

/// Runs a parallel read-only disk discovery & safety scan on a blocking worker thread,
/// streaming `ScanEvent`s over `on_event` (`onEvent` in JS) and storing the resulting
/// `ScanReport` in `AppState`.
#[tauri::command]
pub async fn start_scan(
    options: Option<ScanOptions>,
    on_event: Channel<ScanEvent>,
    state: State<'_, AppState>,
) -> Result<ScanReport, String> {
    let base_config = state.snapshot_config()?;
    let cancel = state.register_scan_cancel()?;
    let cancel_for_task = Arc::clone(&cancel);
    let opts = options.unwrap_or_default();

    let scan_result = tokio::task::spawn_blocking(move || {
        let mut effective_config = base_config;
        if let Some(days) = opts.active_days {
            effective_config.active_days_threshold = days;
        }

        let paths = RealPathProvider;
        let clock = SystemClock;
        let mount_guard = MountGuard::from_system();
        let registry = RuleRegistry::default_registry();
        let evaluator = DefaultSafetyEvaluator::new(effective_config.clone());

        let discovery_ctx = DiscoveryContext {
            paths: &paths,
            config: &effective_config,
            options: &opts,
            mount_guard: &mount_guard,
            cancel: &cancel_for_task,
        };
        let candidates = registry.discover_all(&discovery_ctx);

        let sink = CallbackSink::new(move |event| {
            if let Err(err) = on_event.send(event) {
                tracing::debug!(error = %err, "ScanEvent channel receiver dropped");
            }
        });

        ScanCoordinator::run(
            candidates,
            &opts,
            &effective_config,
            &paths,
            &evaluator,
            &sink,
            &cancel_for_task,
            &clock,
            &mount_guard,
        )
    })
    .await;

    state.clear_scan_cancel(&cancel);

    let report = scan_result
        .map_err(|e| format!("Scan task aborted unexpectedly: {e}"))?
        .map_err(|e| e.to_string())?;

    state.store_latest_scan(report.clone())?;
    Ok(report)
}

/// Requests cooperative cancellation of the currently active scan.
#[tauri::command]
pub fn cancel_scan(state: State<'_, AppState>) -> Result<bool, String> {
    state.request_cancel_scan()
}

/// Builds a tamper-evident, read-only `PlanManifest` from the latest `ScanReport` for the
/// selected `item_ids` (`itemIds` in JS) and caches it in `AppState` by `plan_id`.
#[tauri::command]
pub async fn build_plan(
    item_ids: Vec<String>,
    mode: DeleteMode,
    state: State<'_, AppState>,
) -> Result<PlanManifest, String> {
    if item_ids.is_empty() {
        return Err("Select at least one item before building a cleanup plan.".to_string());
    }

    let report = state
        .snapshot_latest_scan()?
        .ok_or_else(|| "No scan report available; run a scan first.".to_string())?;
    let config = state.snapshot_config()?;

    let manifest = tokio::task::spawn_blocking(move || {
        let evaluator = DefaultSafetyEvaluator::new(config.clone());
        PlanBuilder::build_plan(&report, &item_ids, mode, &config, &evaluator)
    })
    .await
    .map_err(|e| format!("Plan builder task failed: {e}"))?
    .map_err(|e| e.to_string())?;

    state.cache_plan(&manifest)?;
    Ok(manifest)
}

/// Executes a previously built and cached `PlanManifest` (`planId`, `confirmPermanent` in JS),
/// enforcing SHA-256 verification, permanent-delete confirmation, TOCTOU checks, and full
/// 7-stage safety re-evaluation. Sends a best-effort desktop notification on completion.
#[tauri::command]
pub async fn execute_plan(
    app: AppHandle,
    plan_id: String,
    confirm_permanent: bool,
    state: State<'_, AppState>,
) -> Result<ExecutionReport, String> {
    let plan = state.get_cached_plan(&plan_id)?;

    if plan.mode == DeleteMode::Permanent && !confirm_permanent {
        return Err(
            "Permanent deletion requires explicit confirmation (confirmPermanent = true)."
                .to_string(),
        );
    }

    let config = state.snapshot_config()?;
    let journal = state.journal();
    let plan_for_exec = plan.clone();

    let report = tokio::task::spawn_blocking(move || {
        let evaluator = Arc::new(DefaultSafetyEvaluator::new(config));
        let executor = PlanExecutor::with_default_evaluator(evaluator, journal);
        executor.execute_plan(&plan_for_exec, confirm_permanent)
    })
    .await
    .map_err(|e| format!("Cleanup execution task failed: {e}"))?
    .map_err(|e| e.to_string())?;

    state.remove_cached_plan(&plan_id);
    state.prune_succeeded_from_latest_scan(&report);
    notify_cleanup_complete(&app, &report);

    Ok(report)
}

/// Returns the active `AppConfig`.
#[tauri::command]
pub fn get_config(state: State<'_, AppState>) -> Result<AppConfig, String> {
    state.snapshot_config()
}

/// Sanitizes and atomically persists `AppConfig` to disk, returning the saved config.
#[tauri::command]
pub fn save_config(config: AppConfig, state: State<'_, AppState>) -> Result<AppConfig, String> {
    let home = RealPathProvider.home_dir();
    state.update_and_save_config(config, home.as_deref())
}

/// Adds a filesystem path to the user whitelist, persists `config.toml`, and returns it.
#[tauri::command]
pub fn add_whitelist_path(path: String, state: State<'_, AppState>) -> Result<AppConfig, String> {
    let home = RealPathProvider.home_dir();
    state.add_whitelist_entry(&path, home.as_deref())
}

/// Opens a native OS folder selection dialog and returns the selected path, or `None` if cancelled.
#[tauri::command]
pub async fn pick_directory(app: AppHandle) -> Result<Option<String>, String> {
    let picked = tokio::task::spawn_blocking(move || {
        app.dialog()
            .file()
            .set_title("Select Directory")
            .blocking_pick_folder()
    })
    .await
    .map_err(|e| format!("Folder picker task failed: {e}"))?;

    Ok(picked.and_then(|file_path| {
        file_path
            .into_path()
            .ok()
            .map(|p| dunce::simplified(&p).to_string_lossy().into_owned())
    }))
}

/// Reveals a local filesystem path in Finder (macOS), Explorer (Windows), or the default
/// Linux file manager.
#[tauri::command]
pub async fn reveal_in_os(app: AppHandle, path: String) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("Cannot reveal an empty path.".to_string());
    }
    if trimmed.contains("://") {
        return Err(format!(
            "Virtual resource '{trimmed}' cannot be revealed in the OS file manager."
        ));
    }

    let home = RealPathProvider.home_dir();
    let expanded = expand_tilde_with_home(trimmed, home.as_deref());
    let target = resolve_reveal_target(&expanded)?;

    tokio::task::spawn_blocking(move || {
        app.opener()
            .reveal_item_in_dir(&target)
            .map_err(|e| format!("Failed to reveal '{}': {e}", target.display()))
    })
    .await
    .map_err(|e| format!("Reveal task failed: {e}"))?
}

/// Reads recent append-only audit journal entries (most-recent-first).
#[tauri::command]
pub async fn get_history(
    limit: Option<usize>,
    state: State<'_, AppState>,
) -> Result<Vec<AuditEntry>, String> {
    let journal = state.journal();
    let effective_limit = limit.unwrap_or(DEFAULT_HISTORY_LIMIT);
    tokio::task::spawn_blocking(move || journal.read_history(effective_limit))
        .await
        .map_err(|e| format!("History lookup task failed: {e}"))?
        .map_err(|e| e.to_string())
}

/// Attempts to restore trashed items from a previous cleanup run (`runId` in JS).
#[tauri::command]
pub async fn undo_run(run_id: String, state: State<'_, AppState>) -> Result<UndoReport, String> {
    let trimmed = run_id.trim().to_string();
    if trimmed.is_empty() {
        return Err("Run ID cannot be empty.".to_string());
    }
    let journal = state.journal();
    tokio::task::spawn_blocking(move || journal.undo_run(&trimmed))
        .await
        .map_err(|e| format!("Undo task failed: {e}"))?
        .map_err(|e| e.to_string())
}

/// Runs cross-platform System Doctor diagnostics (OS/arch, macOS FDA probe, external CLI
/// tools, mounted disk volumes, and sparse VM advisories).
#[tauri::command]
pub async fn run_doctor(state: State<'_, AppState>) -> Result<DoctorReport, String> {
    let config = state.snapshot_config()?;
    tokio::task::spawn_blocking(move || cleaner_safety::run_doctor(&config))
        .await
        .map_err(|e| format!("System Doctor task failed: {e}"))
}

/// Opens macOS System Settings directly to Privacy & Security → Full Disk Access.
#[tauri::command]
pub async fn open_macos_fda_settings(app: AppHandle) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        const FDA_SETTINGS_URL: &str =
            "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";

        tokio::task::spawn_blocking(move || {
            if app.opener().open_url(FDA_SETTINGS_URL, None::<&str>).is_ok() {
                return Ok(());
            }
            let status = std::process::Command::new("open")
                .arg(FDA_SETTINGS_URL)
                .status()
                .map_err(|e| format!("Failed to open macOS Full Disk Access settings: {e}"))?;
            if status.success() {
                Ok(())
            } else {
                Err(format!(
                    "macOS 'open' exited with status {status} while opening Full Disk Access settings"
                ))
            }
        })
        .await
        .map_err(|e| format!("Failed to spawn Full Disk Access settings opener: {e}"))?
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = app;
        Err("Full Disk Access settings are only applicable on macOS.".to_string())
    }
}

// ============================================================================
// INTERNAL HELPERS
// ============================================================================

fn lock_poisoned(name: &str) -> String {
    format!("Internal state lock '{name}' was poisoned.")
}

fn expand_tilde_with_home(raw: &str, home: Option<&Path>) -> PathBuf {
    if let Some(home_dir) = home {
        if raw == "~" {
            return home_dir.to_path_buf();
        }
        if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
            return home_dir.join(rest);
        }
    }
    PathBuf::from(raw)
}

fn resolve_reveal_target(path: &Path) -> Result<PathBuf, String> {
    if fs::symlink_metadata(path).is_ok() {
        return Ok(path.to_path_buf());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && fs::symlink_metadata(parent).is_ok()
    {
        return Ok(parent.to_path_buf());
    }
    Err(format!("Path does not exist: '{}'", path.display()))
}

fn recompute_report_aggregates(report: &mut ScanReport) {
    let mut totals = SizeBreakdown::default();
    let mut cat_map: HashMap<Category, CategorySummary> = Category::all()
        .into_iter()
        .map(|category| {
            (
                category,
                CategorySummary {
                    category,
                    item_count: 0,
                    physical_bytes: 0,
                    reclaimable_now_bytes: 0,
                    shared_hardlink_bytes: 0,
                },
            )
        })
        .collect();

    for item in &report.items {
        totals.add_plain(&item.size);
        if let Some(summary) = cat_map.get_mut(&item.category) {
            summary.item_count += 1;
            summary.physical_bytes = summary
                .physical_bytes
                .saturating_add(item.size.physical_bytes);
            summary.reclaimable_now_bytes = summary
                .reclaimable_now_bytes
                .saturating_add(item.size.reclaimable_now_bytes);
            summary.shared_hardlink_bytes = summary
                .shared_hardlink_bytes
                .saturating_add(item.size.shared_hardlink_bytes);
        }
    }

    report.totals = totals;
    report.categories = Category::all()
        .into_iter()
        .filter_map(|c| cat_map.remove(&c))
        .collect();
}

fn notify_cleanup_complete(app: &AppHandle, report: &ExecutionReport) {
    if report.succeeded_count == 0 && report.failed_count == 0 {
        return;
    }

    let permitted = matches!(
        app.notification().permission_state(),
        Ok(PermissionState::Granted)
    );
    if !permitted {
        return;
    }

    let body = if report.failed_count > 0 {
        format!(
            "Reclaimed {} across {} item(s) ({} failed).",
            format_bytes_human(report.freed_bytes),
            report.succeeded_count,
            report.failed_count
        )
    } else {
        format!(
            "Reclaimed {} across {} item(s).",
            format_bytes_human(report.freed_bytes),
            report.succeeded_count
        )
    };

    if let Err(err) = app
        .notification()
        .builder()
        .title("AgentSweep Cleanup Complete")
        .body(body)
        .show()
    {
        tracing::debug!(error = %err, "Failed to dispatch cleanup completion notification");
    }
}

fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use cleaner_core::{
        AllowAllEvaluator, CleanStrategy, FixedClock, MountGuard, NoopSink, RiskTier,
        RuleCandidate, SafetyDecision, ScanItem, StaticPathProvider,
    };
    use cleaner_safety::{MockProcessInspector, PlanBuilder, PlanExecutor};
    #[allow(deprecated)]
    use filetime::{FileTime, set_file_mtime};
    use tempfile::TempDir;

    use super::*;

    fn sample_state_with_tmp() -> (TempDir, AppState, StaticPathProvider) {
        let tmp = TempDir::new().unwrap();
        let provider = StaticPathProvider::from_root(tmp.path());
        fs::create_dir_all(&provider.home).unwrap();
        let projects = provider.home.join("Projects");
        fs::create_dir_all(&projects).unwrap();

        let mut cfg = AppConfig::default_for_provider(&provider);
        cfg.scan_roots = vec![projects];
        let cfg_path = tmp.path().join("config.toml");
        let journal_path = tmp.path().join("journal.jsonl");
        let state = AppState::for_isolated(cfg_path, journal_path, cfg);
        (tmp, state, provider)
    }

    #[test]
    fn config_roundtrip_whitelist_and_forbidden_root_sanitization() {
        let (_tmp, state, provider) = sample_state_with_tmp();
        let mut cfg = state.snapshot_config().unwrap();
        cfg.active_days_threshold = 14;
        cfg.scan_roots.push(PathBuf::from("/"));
        cfg.scan_roots.push(provider.home.clone());

        let saved = state
            .update_and_save_config(cfg, Some(&provider.home))
            .unwrap();
        assert_eq!(saved.active_days_threshold, 14);
        assert!(!saved.scan_roots.contains(&PathBuf::from("/")));
        assert!(!saved.scan_roots.contains(&provider.home));

        let target = provider.home.join("Projects").join("keep-me");
        fs::create_dir_all(&target).unwrap();
        let updated = state
            .add_whitelist_entry("~/Projects/keep-me", Some(&provider.home))
            .unwrap();
        assert_eq!(updated.whitelist_paths.len(), 1);
        assert_eq!(
            updated.whitelist_paths[0],
            dunce::canonicalize(&target).unwrap()
        );

        // Reload from disk to confirm atomic persistence
        let reloaded =
            AppConfig::load_from_path_with_provider(state.config_path.as_ref().unwrap(), &provider)
                .unwrap();
        assert_eq!(reloaded.active_days_threshold, 14);
        assert_eq!(reloaded.whitelist_paths, updated.whitelist_paths);
    }

    #[test]
    fn cancel_scan_tracks_active_token_safely() {
        let (_tmp, state, _provider) = sample_state_with_tmp();
        assert!(!state.request_cancel_scan().unwrap());

        let token1 = state.register_scan_cancel().unwrap();
        assert!(!token1.load(Ordering::SeqCst));
        assert!(state.request_cancel_scan().unwrap());
        assert!(token1.load(Ordering::SeqCst));

        // Registering a new scan replaces token1 cleanly
        let token2 = state.register_scan_cancel().unwrap();
        // Clearing stale token1 must NOT wipe active token2
        state.clear_scan_cancel(&token1);
        assert!(state.request_cancel_scan().unwrap());
        assert!(token2.load(Ordering::SeqCst));

        state.clear_scan_cancel(&token2);
        assert!(!state.request_cancel_scan().unwrap());
    }

    #[test]
    #[allow(deprecated)]
    fn plan_cache_execution_and_scan_pruning_isolated() {
        let (_tmp, state, provider) = sample_state_with_tmp();
        let proj = provider.home.join("Projects").join("old-demo");
        let nm = proj.join("node_modules");
        fs::create_dir_all(&nm).unwrap();
        let payload = nm.join("bundle.js");
        fs::write(&payload, vec![b'x'; 8192]).unwrap();

        // Age both project and node_modules 30 days in the past
        let old_time = FileTime::from_unix_time(1_600_000_000, 0);
        set_file_mtime(&payload, old_time).unwrap();
        set_file_mtime(&nm, old_time).unwrap();
        set_file_mtime(&proj, old_time).unwrap();

        let clock = FixedClock::from_ms(1_700_000_000_000);
        let cfg = state.snapshot_config().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let candidate = RuleCandidate::new(
            "project.node_modules",
            "node_modules (old-demo)",
            Category::ProjectBuilds,
            RiskTier::SafeRebuildable,
            &nm,
            CleanStrategy::Trash,
        )
        .with_project_root(&proj)
        .with_scan_root(provider.home.join("Projects"));

        let scan_report = ScanCoordinator::run(
            vec![candidate],
            &ScanOptions::default(),
            &cfg,
            &provider,
            &AllowAllEvaluator,
            &NoopSink,
            &cancel,
            &clock,
            &MountGuard::empty(),
        )
        .unwrap();
        assert_eq!(scan_report.items.len(), 1);
        let item_id = scan_report.items[0].id.clone();
        state.store_latest_scan(scan_report).unwrap();

        // Build permanent plan and verify fail-closed when confirm_permanent = false
        let safety_eval = Arc::new(DefaultSafetyEvaluator::with_dependencies(
            cfg.clone(),
            Arc::new(provider.clone()),
            Arc::new(clock),
            Arc::new(MockProcessInspector::empty()),
            Arc::new(cleaner_safety::CliGitInspector),
        ));
        let latest = state.snapshot_latest_scan().unwrap().unwrap();
        let perm_plan = PlanBuilder::build_plan_with_clock(
            &latest,
            std::slice::from_ref(&item_id),
            DeleteMode::Permanent,
            &cfg,
            safety_eval.as_ref(),
            &clock,
        )
        .unwrap();
        state.cache_plan(&perm_plan).unwrap();

        let executor = PlanExecutor::new(safety_eval.clone(), state.journal())
            .with_paths(Arc::new(provider.clone()))
            .with_clock(Arc::new(clock));
        assert!(executor.execute_plan(&perm_plan, false).is_err());
        assert!(
            nm.exists(),
            "Unconfirmed permanent delete must not touch disk"
        );

        // Build Trash plan and execute with isolated trash handler
        let trash_plan = PlanBuilder::build_plan_with_clock(
            &latest,
            std::slice::from_ref(&item_id),
            DeleteMode::Trash,
            &cfg,
            safety_eval.as_ref(),
            &clock,
        )
        .unwrap();
        state.cache_plan(&trash_plan).unwrap();

        let trash_executor = PlanExecutor::new(safety_eval, state.journal())
            .with_paths(Arc::new(provider))
            .with_clock(Arc::new(clock))
            .with_trash_handler(|p| {
                fs::remove_dir_all(p).map_err(|e| e.to_string())?;
                Ok(Some("/mock/trash/node_modules".to_string()))
            });
        let exec_report = trash_executor.execute_plan(&trash_plan, false).unwrap();
        assert_eq!(exec_report.succeeded_count, 1);
        assert_eq!(exec_report.failed_count, 0);
        assert!(!nm.exists());

        state.remove_cached_plan(&trash_plan.plan_id);
        state.prune_succeeded_from_latest_scan(&exec_report);

        assert!(state.get_cached_plan(&trash_plan.plan_id).is_err());
        let after_scan = state.snapshot_latest_scan().unwrap().unwrap();
        assert!(after_scan.items.is_empty());
        assert_eq!(after_scan.totals.physical_bytes, 0);

        let history = state.journal().read_history(20).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].status, "trashed");
    }

    #[test]
    fn helpers_expand_tilde_and_format_bytes() {
        let home = PathBuf::from("/tmp/fake-home");
        assert_eq!(expand_tilde_with_home("~", Some(&home)), home);
        assert_eq!(
            expand_tilde_with_home("~/Projects/a", Some(&home)),
            home.join("Projects/a")
        );
        assert_eq!(
            expand_tilde_with_home("/abs/path", Some(&home)),
            PathBuf::from("/abs/path")
        );

        assert_eq!(format_bytes_human(512), "512 B");
        assert_eq!(format_bytes_human(2048), "2.0 KB");
        assert_eq!(format_bytes_human(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(format_bytes_human(3 * 1024 * 1024 * 1024), "3.00 GB");
    }

    #[test]
    fn recompute_aggregates_preserves_all_four_categories() {
        let mut report = ScanReport {
            scan_id: "s1".to_string(),
            started_at: "2026-01-01T00:00:00Z".to_string(),
            completed_at: "2026-01-01T00:00:01Z".to_string(),
            duration_ms: 1000,
            totals: SizeBreakdown::default(),
            categories: Vec::new(),
            items: vec![ScanItem {
                id: "i1".to_string(),
                rule_id: "cache.npm_npx".to_string(),
                name: "npx".to_string(),
                category: Category::ToolCaches,
                risk_tier: RiskTier::SafeRebuildable,
                path: PathBuf::from("/tmp/npx"),
                display_path: "/tmp/npx".to_string(),
                project_root: None,
                tags: vec!["mcp".to_string()],
                active_process_names: Vec::new(),
                size: SizeBreakdown {
                    physical_bytes: 1000,
                    logical_bytes: 1000,
                    reclaimable_now_bytes: 800,
                    shared_hardlink_bytes: 200,
                    cow_estimated: false,
                    file_count: 10,
                },
                last_modified_ms: 0,
                strategy: CleanStrategy::Trash,
                safety: SafetyDecision::allow(),
                selected_by_default: true,
            }],
            skipped_permissions: Vec::new(),
            warnings: Vec::new(),
        };

        recompute_report_aggregates(&mut report);
        assert_eq!(report.categories.len(), 4);
        assert_eq!(report.totals.physical_bytes, 1000);
        assert_eq!(report.totals.reclaimable_now_bytes, 800);
        let tc = report
            .categories
            .iter()
            .find(|c| c.category == Category::ToolCaches)
            .unwrap();
        assert_eq!(tc.item_count, 1);
        assert_eq!(tc.shared_hardlink_bytes, 200);
    }
}
