//! Managed application state and Tauri v2 IPC command handlers for AgentSweep.
//!
//! Every command name, camelCase parameter name, return DTO, and streaming `ScanEvent`
//! matches `ui/js/ipc.js` 1:1. Blocking filesystem scans, dry-run planning, execution,
//! children inspection, history/savings queries, undo restoration, OS dialogs, and
//! System Doctor probes are offloaded to `tokio::task::spawn_blocking` so the WebView
//! UI remains 100% responsive.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cleaner_core::{
    AppConfig, AuditEntry, CallbackSink, DeleteMode, DiscoveryContext, DoctorReport,
    ExecutionItemStatus, ExecutionReport, ItemChildrenReport, ItemInodeRef, MountGuard,
    PathProvider, PlanManifest, PresetId, PresetSummary, RealPathProvider, SavingsStats,
    ScanCoordinator, ScanEvent, ScanOptions, ScanReport, SystemClock, UndoReport, evaluate_presets,
    inspect_item_children as core_inspect_item_children, is_symlink_or_reparse_point,
    recompute_report_aggregates_with_inodes,
};
use cleaner_rules::RuleRegistry;
use cleaner_safety::{AuditJournal, DefaultSafetyEvaluator, PlanBuilder, PlanExecutor};
use tauri::ipc::Channel;
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_notification::{NotificationExt, PermissionState};
use tauri_plugin_opener::OpenerExt;

use crate::tray::TrayStatusHandles;

/// Maximum number of dry-run `PlanManifest`s retained in memory at once.
const MAX_CACHED_PLANS: usize = 32;
/// Default number of audit journal entries returned when `limit` is omitted.
const DEFAULT_HISTORY_LIMIT: usize = 200;
/// Default number of child entries returned by `inspect_item_children` when `limit` is omitted.
const DEFAULT_INSPECT_CHILDREN_LIMIT: usize = 12;

/// Shared Tauri managed state holding live config, latest scan & cross-item inode refs,
/// cached dry-run plans, active scan cancellation flag, dynamic tray handles, and the
/// append-only audit journal.
pub struct AppState {
    config_path: Option<PathBuf>,
    config: Mutex<AppConfig>,
    latest_scan: Mutex<Option<ScanReport>>,
    latest_item_inodes: Mutex<HashMap<String, Vec<ItemInodeRef>>>,
    plans: Mutex<HashMap<String, PlanManifest>>,
    active_scan_cancel: Mutex<Option<Arc<AtomicBool>>>,
    tray_status: Mutex<Option<TrayStatusHandles>>,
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
            latest_item_inodes: Mutex::new(HashMap::new()),
            plans: Mutex::new(HashMap::new()),
            active_scan_cancel: Mutex::new(None),
            tray_status: Mutex::new(None),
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
            latest_item_inodes: Mutex::new(HashMap::new()),
            plans: Mutex::new(HashMap::new()),
            active_scan_cancel: Mutex::new(None),
            tray_status: Mutex::new(None),
            journal: AuditJournal::from_path(journal_path),
        }
    }

    /// Registers the live system tray status handles created during app startup.
    pub fn set_tray_status_handles(&self, handles: TrayStatusHandles) {
        if let Ok(mut guard) = self.tray_status.lock() {
            *guard = Some(handles);
        }
    }

    /// Returns `true` if a live system tray handle is attached.
    pub fn has_tray_status(&self) -> bool {
        self.tray_status
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false)
    }

    /// Updates the dynamic system tray status header and hover tooltip, if initialized.
    pub fn update_tray_status(&self, reclaimable_bytes: Option<u64>, saved_bytes: Option<u64>) {
        let handles = self.tray_status.lock().ok().and_then(|guard| guard.clone());
        if let Some(handles) = handles {
            handles.update(reclaimable_bytes, saved_bytes);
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

    /// Stores the most recent `ScanReport` with empty per-item inode references.
    pub fn store_latest_scan(&self, report: ScanReport) -> Result<(), String> {
        self.store_latest_scan_with_inodes(report, HashMap::new())
    }

    /// Atomically stores both the latest `ScanReport` and its per-item multi-link inode
    /// references so post-cleanup pruning preserves exact cross-item hardlink reconciliation.
    pub fn store_latest_scan_with_inodes(
        &self,
        report: ScanReport,
        item_inodes: HashMap<String, Vec<ItemInodeRef>>,
    ) -> Result<(), String> {
        let mut scan_guard = self
            .latest_scan
            .lock()
            .map_err(|_| lock_poisoned("latest_scan"))?;
        let mut inodes_guard = self
            .latest_item_inodes
            .lock()
            .map_err(|_| lock_poisoned("latest_item_inodes"))?;
        *scan_guard = Some(report);
        *inodes_guard = item_inodes;
        Ok(())
    }

    /// Clones the most recent `ScanReport`, if any.
    pub fn snapshot_latest_scan(&self) -> Result<Option<ScanReport>, String> {
        self.latest_scan
            .lock()
            .map(|guard| guard.clone())
            .map_err(|_| lock_poisoned("latest_scan"))
    }

    /// Snapshots all item paths from the latest scan for containment checks without cloning
    /// the entire `ScanReport`.
    pub fn snapshot_latest_scan_paths(&self) -> Result<Option<Vec<PathBuf>>, String> {
        let guard = self
            .latest_scan
            .lock()
            .map_err(|_| lock_poisoned("latest_scan"))?;
        Ok(guard
            .as_ref()
            .map(|report| report.items.iter().map(|i| i.path.clone()).collect()))
    }

    /// Evaluates the 4 built-in Quick Cleanup Presets against the latest `ScanReport`,
    /// returning 4 empty canonical presets if no scan has completed yet.
    pub fn compute_presets(&self) -> Result<Vec<PresetSummary>, String> {
        let guard = self
            .latest_scan
            .lock()
            .map_err(|_| lock_poisoned("latest_scan"))?;
        match guard.as_ref() {
            Some(report) => Ok(evaluate_presets(report)),
            None => Ok(empty_preset_summaries()),
        }
    }

    /// Validates that `raw_path` is equal to or contained inside a scanned item from
    /// `latest_scan` and runs the read-only bounded children inspector.
    pub fn inspect_scanned_item_children(
        &self,
        raw_path: &str,
        limit: usize,
        home_dir: Option<&Path>,
    ) -> Result<ItemChildrenReport, String> {
        let scanned_paths = self
            .snapshot_latest_scan_paths()?
            .ok_or_else(|| "No scan report available; run a scan first.".to_string())?;
        let target = validate_inspect_target(raw_path, &scanned_paths, home_dir)?;
        core_inspect_item_children(&target, limit).map_err(|e| e.to_string())
    }

    /// Computes cumulative lifetime savings statistics from the active and rotated audit journals.
    pub fn compute_savings_stats(&self) -> Result<SavingsStats, String> {
        self.journal
            .compute_savings_stats()
            .map_err(|e| e.to_string())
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

    /// Removes items that were successfully cleaned from both `latest_scan` and
    /// `latest_item_inodes` and recomputes report aggregates via
    /// [`recompute_report_aggregates_with_inodes`] so exact cross-item hardlink
    /// reconciliation is preserved.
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

        if let Ok(mut scan_guard) = self.latest_scan.lock()
            && let Ok(mut inodes_guard) = self.latest_item_inodes.lock()
            && let Some(ref mut scan) = *scan_guard
        {
            scan.items
                .retain(|item| !succeeded_ids.contains(item.id.as_str()));
            inodes_guard.retain(|item_id, _| !succeeded_ids.contains(item_id.as_str()));
            recompute_report_aggregates_with_inodes(scan, &inodes_guard);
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
// TAURI v2 IPC COMMANDS (16 Commands — 100% Parity with ui/js/ipc.js)
// ============================================================================

/// Runs a parallel read-only disk discovery & safety scan on a blocking worker thread,
/// streaming `ScanEvent`s over `on_event` (`onEvent` in JS) starting before discovery,
/// caching both `latest_scan` and per-item inode references, and refreshing the tray.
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

        // Emit `Started` immediately before discovery so the UI Live Scan Radar responds
        // instantaneously while project workspaces and external runtimes are probed.
        if let Err(err) = on_event.send(ScanEvent::Started {
            scan_id: String::new(),
        }) {
            tracing::debug!(error = %err, "ScanEvent channel receiver dropped before discovery");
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

        ScanCoordinator::run_with_inodes(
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

    let output = scan_result
        .map_err(|e| format!("Scan task aborted unexpectedly: {e}"))?
        .map_err(|e| e.to_string())?;

    state.store_latest_scan_with_inodes(output.report.clone(), output.item_inode_refs)?;
    refresh_tray_status(&state).await;
    Ok(output.report)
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
/// 7-stage safety re-evaluation. Prunes removed items with exact inode reconciliation,
/// refreshes dynamic tray stats, and sends a best-effort desktop notification on completion.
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
    refresh_tray_status(&state).await;
    notify_cleanup_complete(&app, &report);

    Ok(report)
}

/// Strictly read-only, bounded breakdown of the largest immediate children inside a scanned
/// item (`path`, `limit` in JS). Enforces canonical containment inside `AppState.latest_scan`
/// to prevent arbitrary filesystem probing from the WebView.
#[tauri::command]
pub async fn inspect_item_children(
    path: String,
    limit: Option<usize>,
    state: State<'_, AppState>,
) -> Result<ItemChildrenReport, String> {
    let scanned_paths = state
        .snapshot_latest_scan_paths()?
        .ok_or_else(|| "No scan report available; run a scan first.".to_string())?;
    let effective_limit = limit.unwrap_or(DEFAULT_INSPECT_CHILDREN_LIMIT);

    tokio::task::spawn_blocking(move || {
        let home = RealPathProvider.home_dir();
        let target = validate_inspect_target(&path, &scanned_paths, home.as_deref())?;
        core_inspect_item_children(&target, effective_limit).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Inspect children task failed: {e}"))?
}

/// Evaluates the 4 built-in Quick Cleanup Presets against the cached `latest_scan`
/// (returning 4 empty canonical presets if no scan has completed yet).
#[tauri::command]
pub fn get_presets(state: State<'_, AppState>) -> Result<Vec<PresetSummary>, String> {
    state.compute_presets()
}

/// Computes cumulative lifetime savings statistics across the active and rotated audit journals.
#[tauri::command]
pub async fn get_savings_stats(state: State<'_, AppState>) -> Result<SavingsStats, String> {
    let journal = state.journal();
    tokio::task::spawn_blocking(move || journal.compute_savings_stats())
        .await
        .map_err(|e| format!("Savings stats task failed: {e}"))?
        .map_err(|e| e.to_string())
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
    let report = tokio::task::spawn_blocking(move || journal.undo_run(&trimmed))
        .await
        .map_err(|e| format!("Undo task failed: {e}"))?
        .map_err(|e| e.to_string())?;

    if report.restored_count > 0 {
        refresh_tray_status(&state).await;
    }
    Ok(report)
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

fn empty_preset_summaries() -> Vec<PresetSummary> {
    PresetId::all()
        .into_iter()
        .map(|id| PresetSummary {
            id,
            item_ids: Vec::new(),
            item_count: 0,
            reclaimable_bytes: 0,
            physical_bytes: 0,
            shared_hardlink_bytes: 0,
        })
        .collect()
}

fn validate_inspect_target(
    raw_path: &str,
    scanned_paths: &[PathBuf],
    home_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("Path cannot be empty.".to_string());
    }
    if trimmed.contains("://") {
        return Err(format!(
            "Virtual resource '{trimmed}' cannot be inspected on the filesystem."
        ));
    }

    let expanded = expand_tilde_with_home(trimmed, home_dir);
    let meta = fs::symlink_metadata(&expanded)
        .map_err(|e| format!("Path '{}' cannot be accessed: {e}", expanded.display()))?;
    if is_symlink_or_reparse_point(&meta) {
        return Err(format!(
            "Refusing to inspect symlink or reparse point '{}'.",
            expanded.display()
        ));
    }

    let canonical_target = dunce::canonicalize(&expanded)
        .map_err(|e| format!("Failed to resolve path '{}': {e}", expanded.display()))?;

    let is_contained = scanned_paths.iter().any(|scanned| {
        if scanned.to_string_lossy().contains("://") {
            return false;
        }
        let Ok(scanned_canon) = dunce::canonicalize(scanned) else {
            return false;
        };
        canonical_target == scanned_canon || canonical_target.starts_with(&scanned_canon)
    });

    if !is_contained {
        return Err(format!(
            "Refusing to inspect '{}': path is outside the latest scan results.",
            canonical_target.display()
        ));
    }

    Ok(canonical_target)
}

async fn refresh_tray_status(state: &AppState) {
    if !state.has_tray_status() {
        return;
    }

    let reclaimable = state
        .snapshot_latest_scan()
        .ok()
        .flatten()
        .map(|report| report.totals.reclaimable_now_bytes);

    let journal = state.journal();
    let saved = tokio::task::spawn_blocking(move || {
        journal
            .compute_savings_stats()
            .ok()
            .map(|stats| stats.total_freed_bytes)
    })
    .await
    .ok()
    .flatten();

    state.update_tray_status(reclaimable, saved);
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
        AllowAllEvaluator, Category, CleanStrategy, ExecutionItemResult, FixedClock, MountGuard,
        NoopSink, RiskTier, RuleCandidate, SafetyDecision, SafetyReason, ScanItem, SizeBreakdown,
        StaticPathProvider,
    };
    use cleaner_safety::{MockProcessInspector, PlanBuilder, PlanExecutor};
    #[allow(deprecated)]
    use filetime::{FileTime, set_file_mtime};
    use tempfile::TempDir;

    use super::*;
    use crate::tray::{
        DEFAULT_STATUS_TEXT, DEFAULT_TOOLTIP, format_tray_status_text, format_tray_tooltip,
    };
    use crate::window_state::{
        MonitorBounds, WindowState, load_window_state, save_window_state, validate_window_state,
    };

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

    fn make_scan_item(
        id: &str,
        category: Category,
        risk_tier: RiskTier,
        path: PathBuf,
        physical_bytes: u64,
        strategy: CleanStrategy,
        safety: SafetyDecision,
    ) -> ScanItem {
        let reclaimable_now_bytes = if safety.status == cleaner_core::SafetyStatus::Block
            || matches!(
                strategy,
                CleanStrategy::AdvisoryOnly { .. } | CleanStrategy::VacuumOffline { .. }
            ) {
            0
        } else {
            physical_bytes
        };
        ScanItem {
            id: id.to_string(),
            rule_id: format!("test.{id}"),
            name: id.to_string(),
            category,
            risk_tier,
            display_path: path.display().to_string(),
            path,
            project_root: None,
            tags: Vec::new(),
            active_process_names: Vec::new(),
            size: SizeBreakdown {
                physical_bytes,
                logical_bytes: physical_bytes,
                reclaimable_now_bytes,
                shared_hardlink_bytes: 0,
                cow_estimated: false,
                file_count: 1,
            },
            last_modified_ms: 0,
            strategy,
            safety,
            selected_by_default: true,
        }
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

        let output = ScanCoordinator::run_with_inodes(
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
        assert_eq!(output.report.items.len(), 1);
        let item_id = output.report.items[0].id.clone();
        state
            .store_latest_scan_with_inodes(output.report, output.item_inode_refs)
            .unwrap();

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
    fn prune_succeeded_preserves_cross_item_hardlink_reconciliation() {
        let (_tmp, state, provider) = sample_state_with_tmp();
        let shared_ref = ItemInodeRef {
            inode: (1, 9001),
            phys_bytes: 4096,
            total_nlink: 2,
            links_in_item: 1,
        };

        let item_a = ScanItem {
            id: "item-a".to_string(),
            rule_id: "cache.pnpm_store".to_string(),
            name: "pnpm store".to_string(),
            category: Category::ToolCaches,
            risk_tier: RiskTier::SafeRebuildable,
            path: provider.home.join("Projects/a"),
            display_path: "~/Projects/a".to_string(),
            project_root: None,
            tags: Vec::new(),
            active_process_names: Vec::new(),
            size: SizeBreakdown {
                physical_bytes: 6096,
                logical_bytes: 6096,
                reclaimable_now_bytes: 2000,
                shared_hardlink_bytes: 4096,
                cow_estimated: false,
                file_count: 2,
            },
            last_modified_ms: 0,
            strategy: CleanStrategy::Trash,
            safety: SafetyDecision::allow(),
            selected_by_default: true,
        };

        let item_b = ScanItem {
            id: "item-b".to_string(),
            rule_id: "project.node_modules".to_string(),
            name: "node_modules".to_string(),
            category: Category::ProjectBuilds,
            risk_tier: RiskTier::SafeRebuildable,
            path: provider.home.join("Projects/b"),
            display_path: "~/Projects/b".to_string(),
            project_root: None,
            tags: Vec::new(),
            active_process_names: Vec::new(),
            size: SizeBreakdown {
                physical_bytes: 5096,
                logical_bytes: 5096,
                reclaimable_now_bytes: 1000,
                shared_hardlink_bytes: 4096,
                cow_estimated: false,
                file_count: 2,
            },
            last_modified_ms: 0,
            strategy: CleanStrategy::Trash,
            safety: SafetyDecision::allow(),
            selected_by_default: true,
        };

        let mut report = ScanReport {
            scan_id: "s-inodes".to_string(),
            started_at: "2026-01-01T00:00:00Z".to_string(),
            completed_at: "2026-01-01T00:00:01Z".to_string(),
            duration_ms: 1000,
            totals: SizeBreakdown::default(),
            categories: Vec::new(),
            items: vec![item_a, item_b],
            skipped_permissions: Vec::new(),
            warnings: Vec::new(),
        };

        let mut inodes = HashMap::new();
        inodes.insert("item-a".to_string(), vec![shared_ref]);
        inodes.insert("item-b".to_string(), vec![shared_ref]);
        recompute_report_aggregates_with_inodes(&mut report, &inodes);

        // Selecting both items releases all 2 links to inode 9001: 2000 + 1000 + 4096 = 7096.
        assert_eq!(report.totals.reclaimable_now_bytes, 7096);
        assert_eq!(report.totals.shared_hardlink_bytes, 0);
        assert_eq!(report.categories.len(), 4);

        state.store_latest_scan_with_inodes(report, inodes).unwrap();

        // Prune item-a after cleanup; item-b still has nlink=2 with only 1 ref left in scan.
        let exec = ExecutionReport {
            run_id: "run-1".to_string(),
            plan_id: "plan-1".to_string(),
            completed_at: "2026-01-01T00:00:02Z".to_string(),
            freed_bytes: 2000,
            succeeded_count: 1,
            skipped_count: 0,
            failed_count: 0,
            results: vec![ExecutionItemResult {
                item_id: "item-a".to_string(),
                path: provider.home.join("Projects/a").display().to_string(),
                status: ExecutionItemStatus::Trashed,
                freed_bytes: 2000,
                error: None,
                cli_output: None,
            }],
        };
        state.prune_succeeded_from_latest_scan(&exec);

        let after = state.snapshot_latest_scan().unwrap().unwrap();
        assert_eq!(after.items.len(), 1);
        assert_eq!(after.items[0].id, "item-b");
        assert_eq!(after.categories.len(), 4);
        assert_eq!(after.totals.reclaimable_now_bytes, 1000);
        assert_eq!(after.totals.shared_hardlink_bytes, 4096);

        let remaining_inodes = state.latest_item_inodes.lock().unwrap();
        assert!(!remaining_inodes.contains_key("item-a"));
        assert!(remaining_inodes.contains_key("item-b"));
    }

    #[test]
    fn inspect_item_children_enforces_scanned_containment() {
        let (_tmp, state, provider) = sample_state_with_tmp();
        let scanned_dir = provider.home.join("Projects").join("app").join("target");
        let nested_dir = scanned_dir.join("debug");
        let sibling_prefix_dir = provider
            .home
            .join("Projects")
            .join("app")
            .join("target_other");
        let unscanned_dir = provider.home.join("Projects").join("secret");

        fs::create_dir_all(&nested_dir).unwrap();
        fs::create_dir_all(&sibling_prefix_dir).unwrap();
        fs::create_dir_all(&unscanned_dir).unwrap();
        fs::write(nested_dir.join("big.bin"), vec![b'a'; 16_384]).unwrap();
        fs::write(scanned_dir.join("small.txt"), b"hello").unwrap();
        fs::write(unscanned_dir.join("private.txt"), b"secret").unwrap();

        // Must fail closed before any scan has run.
        let before_scan = state.inspect_scanned_item_children(
            &scanned_dir.to_string_lossy(),
            12,
            Some(&provider.home),
        );
        assert!(before_scan.is_err());

        let report = ScanReport {
            scan_id: "s-inspect".to_string(),
            started_at: "2026-01-01T00:00:00Z".to_string(),
            completed_at: "2026-01-01T00:00:01Z".to_string(),
            duration_ms: 10,
            totals: SizeBreakdown::default(),
            categories: Vec::new(),
            items: vec![make_scan_item(
                "i-target",
                Category::ProjectBuilds,
                RiskTier::SafeRebuildable,
                scanned_dir.clone(),
                16_389,
                CleanStrategy::Trash,
                SafetyDecision::allow(),
            )],
            skipped_permissions: Vec::new(),
            warnings: Vec::new(),
        };
        state.store_latest_scan(report).unwrap();

        // Allowed: exact scanned item path.
        let inspected = state
            .inspect_scanned_item_children(&scanned_dir.to_string_lossy(), 12, Some(&provider.home))
            .unwrap();
        assert_eq!(inspected.total_children_count, 2);
        assert_eq!(inspected.children[0].name, "debug");
        assert!(inspected.children[0].is_dir);

        // Allowed: real subdirectory contained inside scanned item.
        let nested = state
            .inspect_scanned_item_children(&nested_dir.to_string_lossy(), 12, Some(&provider.home))
            .unwrap();
        assert_eq!(nested.total_children_count, 1);
        assert_eq!(nested.children[0].name, "big.bin");

        // Rejected: unscanned path, sibling with matching prefix, parent dir, empty, virtual URI.
        assert!(
            state
                .inspect_scanned_item_children(
                    &unscanned_dir.to_string_lossy(),
                    12,
                    Some(&provider.home)
                )
                .is_err()
        );
        assert!(
            state
                .inspect_scanned_item_children(
                    &sibling_prefix_dir.to_string_lossy(),
                    12,
                    Some(&provider.home)
                )
                .is_err()
        );
        assert!(
            state
                .inspect_scanned_item_children(
                    &scanned_dir.parent().unwrap().to_string_lossy(),
                    12,
                    Some(&provider.home)
                )
                .is_err()
        );
        assert!(
            state
                .inspect_scanned_item_children("docker://buildx-cache", 12, Some(&provider.home))
                .is_err()
        );
        assert!(
            state
                .inspect_scanned_item_children("   ", 12, Some(&provider.home))
                .is_err()
        );

        // Rejected: symlink inside scanned_dir pointing outside.
        #[cfg(unix)]
        {
            let escape_link = scanned_dir.join("escape");
            std::os::unix::fs::symlink(&unscanned_dir, &escape_link).unwrap();
            assert!(
                state
                    .inspect_scanned_item_children(
                        &escape_link.to_string_lossy(),
                        12,
                        Some(&provider.home)
                    )
                    .is_err()
            );
            assert!(
                state
                    .inspect_scanned_item_children(
                        &escape_link.join("private.txt").to_string_lossy(),
                        12,
                        Some(&provider.home)
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn get_presets_handles_empty_and_populated_scans() {
        let (_tmp, state, provider) = sample_state_with_tmp();

        // No scan yet -> 4 canonical empty presets.
        let empty = state.compute_presets().unwrap();
        assert_eq!(empty.len(), 4);
        assert_eq!(empty[0].id, PresetId::SafeQuick);
        assert_eq!(empty[1].id, PresetId::AiMediaLogs);
        assert_eq!(empty[2].id, PresetId::StaleBuilds);
        assert_eq!(empty[3].id, PresetId::DeepCaches);
        assert!(
            empty
                .iter()
                .all(|p| p.item_count == 0 && p.reclaimable_bytes == 0)
        );

        let mut blocked = SafetyDecision::allow();
        blocked.push_block(SafetyReason::new("active_project", "Recently active"));
        let mut warned = SafetyDecision::allow();
        warned.push_warn(SafetyReason::new("large_model", "Large local model"));

        let report = ScanReport {
            scan_id: "s-presets".to_string(),
            started_at: "2026-01-01T00:00:00Z".to_string(),
            completed_at: "2026-01-01T00:00:01Z".to_string(),
            duration_ms: 5,
            totals: SizeBreakdown::default(),
            categories: Vec::new(),
            items: vec![
                make_scan_item(
                    "ag-t1",
                    Category::AgentData,
                    RiskTier::SafeRebuildable,
                    provider.home.join("ag-t1"),
                    1000,
                    CleanStrategy::Trash,
                    SafetyDecision::allow(),
                ),
                make_scan_item(
                    "build-t1",
                    Category::ProjectBuilds,
                    RiskTier::SafeRebuildable,
                    provider.home.join("build-t1"),
                    2000,
                    CleanStrategy::Trash,
                    SafetyDecision::allow(),
                ),
                make_scan_item(
                    "build-blocked",
                    Category::ProjectBuilds,
                    RiskTier::SafeRebuildable,
                    provider.home.join("build-blocked"),
                    5000,
                    CleanStrategy::Trash,
                    blocked,
                ),
                make_scan_item(
                    "model-t3",
                    Category::ModelsDocker,
                    RiskTier::HighRiskExternal,
                    provider.home.join("model-t3"),
                    8000,
                    CleanStrategy::Trash,
                    warned,
                ),
                make_scan_item(
                    "docker-advisory",
                    Category::ModelsDocker,
                    RiskTier::HighRiskExternal,
                    provider.home.join("Docker.raw"),
                    9000,
                    CleanStrategy::AdvisoryOnly {
                        guidance_key: "docker_raw_macos".to_string(),
                    },
                    SafetyDecision::allow(),
                ),
            ],
            skipped_permissions: Vec::new(),
            warnings: Vec::new(),
        };
        state.store_latest_scan(report).unwrap();

        let presets = state.compute_presets().unwrap();
        assert_eq!(presets.len(), 4);

        let safe_quick = presets
            .iter()
            .find(|p| p.id == PresetId::SafeQuick)
            .unwrap();
        assert_eq!(safe_quick.item_count, 2);
        assert_eq!(safe_quick.reclaimable_bytes, 3000);

        let ai = presets
            .iter()
            .find(|p| p.id == PresetId::AiMediaLogs)
            .unwrap();
        assert_eq!(ai.item_ids, vec!["ag-t1".to_string()]);
        assert_eq!(ai.reclaimable_bytes, 1000);

        let builds = presets
            .iter()
            .find(|p| p.id == PresetId::StaleBuilds)
            .unwrap();
        assert_eq!(builds.item_ids, vec!["build-t1".to_string()]);
        assert_eq!(builds.reclaimable_bytes, 2000);

        let deep = presets
            .iter()
            .find(|p| p.id == PresetId::DeepCaches)
            .unwrap();
        assert_eq!(deep.item_ids, vec!["model-t3".to_string()]);
        assert_eq!(deep.reclaimable_bytes, 8000);
    }

    #[test]
    fn get_savings_stats_aggregates_isolated_journal() {
        let (_tmp, state, _provider) = sample_state_with_tmp();

        // Empty journal returns zeroed stats with all 4 categories present.
        let initial = state.compute_savings_stats().unwrap();
        assert_eq!(initial.total_freed_bytes, 0);
        assert_eq!(initial.total_runs, 0);
        assert_eq!(initial.total_items_cleaned, 0);
        assert_eq!(initial.by_category.len(), 4);

        let journal = state.journal();
        journal
            .append(&AuditEntry {
                run_id: "run-1".to_string(),
                timestamp: "2026-12-01T10:00:00Z".to_string(),
                action: "trash".to_string(),
                path: "/tmp/a".to_string(),
                rule_id: "antigravity.browser_recordings".to_string(),
                category: Some(Category::AgentData),
                freed_bytes: 5_000,
                status: "trashed".to_string(),
                trashed_location: Some("/Trash/a".to_string()),
                error: None,
            })
            .unwrap();
        journal
            .append(&AuditEntry {
                run_id: "run-1".to_string(),
                timestamp: "2026-12-01T10:00:01Z".to_string(),
                action: "trash".to_string(),
                path: "/tmp/b".to_string(),
                rule_id: "project.rust_target".to_string(),
                category: Some(Category::ProjectBuilds),
                freed_bytes: 7_000,
                status: "deleted".to_string(),
                trashed_location: None,
                error: None,
            })
            .unwrap();
        // Undo `/tmp/a` from run-1 -> must net out of lifetime savings.
        journal
            .append(&AuditEntry {
                run_id: "run-1".to_string(),
                timestamp: "2026-12-01T10:05:00Z".to_string(),
                action: "undo".to_string(),
                path: "/tmp/a".to_string(),
                rule_id: "antigravity.browser_recordings".to_string(),
                category: Some(Category::AgentData),
                freed_bytes: 0,
                status: "restored".to_string(),
                trashed_location: None,
                error: None,
            })
            .unwrap();

        let stats = state.compute_savings_stats().unwrap();
        assert_eq!(stats.total_freed_bytes, 7_000);
        assert_eq!(stats.total_runs, 1);
        assert_eq!(stats.total_items_cleaned, 1);
        assert_eq!(
            stats.by_category.get(&Category::AgentData).copied(),
            Some(0)
        );
        assert_eq!(
            stats.by_category.get(&Category::ProjectBuilds).copied(),
            Some(7_000)
        );
        assert_eq!(stats.daily_series.len(), 1);
        assert_eq!(stats.daily_series[0].date, "2026-12-01");
        assert_eq!(stats.daily_series[0].freed_bytes, 7_000);
    }

    #[test]
    fn window_state_bounds_validation_and_persistence() {
        let primary = MonitorBounds {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        };
        let left_secondary = MonitorBounds {
            x: -1920,
            y: 0,
            width: 1920,
            height: 1080,
        };

        // Valid state on primary monitor.
        let valid = WindowState {
            width: 1180,
            height: 780,
            x: 120,
            y: 80,
            maximized: false,
        };
        assert_eq!(validate_window_state(&valid, &[primary]), Some(valid));

        // Valid state on negative-X left monitor.
        let on_left = WindowState {
            width: 1280,
            height: 820,
            x: -1600,
            y: 100,
            maximized: true,
        };
        assert_eq!(
            validate_window_state(&on_left, &[primary, left_secondary]),
            Some(on_left)
        );

        // Off-screen (e.g. disconnected external monitor on right) -> rejected.
        let offscreen = WindowState {
            width: 1180,
            height: 780,
            x: 2400,
            y: 100,
            maximized: false,
        };
        assert_eq!(validate_window_state(&offscreen, &[primary]), None);

        // Undersized bounds (< 900x640) -> rejected.
        let too_narrow = WindowState {
            width: 899,
            height: 780,
            x: 100,
            y: 100,
            maximized: false,
        };
        assert_eq!(validate_window_state(&too_narrow, &[primary]), None);

        let too_short = WindowState {
            width: 1000,
            height: 639,
            x: 100,
            y: 100,
            maximized: false,
        };
        assert_eq!(validate_window_state(&too_short, &[primary]), None);

        // Barely grazing monitor edge (20px overlap < 100px minimum) -> rejected.
        let grazing = WindowState {
            width: 1180,
            height: 780,
            x: 1900,
            y: 100,
            maximized: false,
        };
        assert_eq!(validate_window_state(&grazing, &[primary]), None);

        // Top drag strip far above monitor top edge -> rejected.
        let lost_titlebar = WindowState {
            width: 1180,
            height: 780,
            x: 100,
            y: -200,
            maximized: false,
        };
        assert_eq!(validate_window_state(&lost_titlebar, &[primary]), None);

        // Empty monitor list -> rejected.
        assert_eq!(validate_window_state(&valid, &[]), None);

        // Oversized window (e.g. saved on 4K display, restored on 1080p) -> clamped cleanly.
        let oversized = WindowState {
            width: 2600,
            height: 1500,
            x: 0,
            y: 0,
            maximized: false,
        };
        assert_eq!(
            validate_window_state(&oversized, &[primary]),
            Some(WindowState {
                width: 1920,
                height: 1080,
                x: 0,
                y: 0,
                maximized: false,
            })
        );

        // Atomic JSON save/load roundtrip + malformed JSON fallback.
        let tmp = TempDir::new().unwrap();
        let state_file = tmp.path().join("nested").join("window-state.json");
        save_window_state(&state_file, &on_left).unwrap();
        assert_eq!(load_window_state(&state_file), Some(on_left));

        fs::write(&state_file, "{not-valid-json").unwrap();
        assert_eq!(load_window_state(&state_file), None);
    }

    #[test]
    fn tray_status_formatting_handles_all_states() {
        const GB: u64 = 1024 * 1024 * 1024;
        assert_eq!(format_tray_status_text(None, None), DEFAULT_STATUS_TEXT);
        assert_eq!(format_tray_tooltip(None, None), DEFAULT_TOOLTIP);
        assert_eq!(format_tray_status_text(None, Some(0)), DEFAULT_STATUS_TEXT);
        assert_eq!(
            format_tray_status_text(None, Some(10 * GB)),
            "AgentSweep · Saved: 10.0 GB"
        );
        assert_eq!(
            format_tray_tooltip(None, Some(10 * GB)),
            "AgentSweep — Saved: 10.0 GB"
        );
        assert_eq!(
            format_tray_status_text(Some(12 * GB), None),
            "Reclaimable: 12.0 GB"
        );
        assert_eq!(
            format_tray_status_text(Some(12 * GB), Some(36 * GB)),
            "Reclaimable: 12.0 GB · Saved: 36.0 GB"
        );
        assert_eq!(
            format_tray_tooltip(Some(12 * GB), Some(36 * GB)),
            "AgentSweep — Reclaimable: 12.0 GB · Saved: 36.0 GB"
        );
    }
}
