//! Thin Tauri v2 desktop shell for AgentSweep.
//!
//! All discovery, sizing, safety evaluation, dry-run planning, execution, and audit
//! logic lives in `cleaner-core`, `cleaner-rules`, and `cleaner-safety`. This crate
//! wires the zero-Node static `../ui` frontend to 16 typed IPC commands, native OS
//! dialogs/opener/notifications, a cross-platform dynamic system tray, macOS overlay
//! titlebar integration, and monitor-validated window-state persistence.

pub mod commands;
pub mod tray;

use tauri::Manager;
use tracing_subscriber::EnvFilter;

use crate::commands::AppState;

/// Lightweight, zero-dependency window geometry persistence (`<app_config_dir>/window-state.json`)
/// with monitor-intersection validation and debounced saves.
pub mod window_state {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use serde::{Deserialize, Serialize};
    use tauri::{
        App, Manager, PhysicalPosition, PhysicalSize, Position, Size, WebviewWindow, WindowEvent,
    };

    /// Filename stored inside `<app_config_dir>`.
    pub const WINDOW_STATE_FILE_NAME: &str = "window-state.json";
    /// Minimum restored window width (physical pixels) accepted from persisted state.
    pub const MIN_WINDOW_WIDTH: u32 = 900;
    /// Minimum restored window height (physical pixels) accepted from persisted state.
    pub const MIN_WINDOW_HEIGHT: u32 = 640;
    /// Minimum visible intersection along both axes required to accept a saved position.
    const MIN_VISIBLE_OVERLAP_PX: i64 = 100;
    /// Debounce interval for `Moved` / `Resized` persistence writes.
    const SAVE_DEBOUNCE: Duration = Duration::from_millis(350);

    static TMP_SEQ: AtomicUsize = AtomicUsize::new(1);

    /// Persisted window geometry serialized to `<app_config_dir>/window-state.json`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WindowState {
        pub width: u32,
        pub height: u32,
        pub x: i32,
        pub y: i32,
        #[serde(default)]
        pub maximized: bool,
    }

    /// Physical pixel bounding rectangle for a connected display monitor.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MonitorBounds {
        pub x: i32,
        pub y: i32,
        pub width: u32,
        pub height: u32,
    }

    /// Validates a persisted [`WindowState`] against the currently connected monitors.
    ///
    /// Rejects undersized (`< 900×640`), off-screen, or barely-grazing bounds so the user
    /// never launches into an unreachable window after disconnecting an external display.
    /// Clamps oversized windows cleanly to the best intersecting monitor's dimensions.
    pub fn validate_window_state(
        saved: &WindowState,
        monitors: &[MonitorBounds],
    ) -> Option<WindowState> {
        if saved.width < MIN_WINDOW_WIDTH || saved.height < MIN_WINDOW_HEIGHT {
            return None;
        }
        if monitors.is_empty() {
            return None;
        }

        let wx1 = i64::from(saved.x);
        let wy1 = i64::from(saved.y);
        let wx2 = wx1.saturating_add(i64::from(saved.width));
        let wy2 = wy1.saturating_add(i64::from(saved.height));

        let best_monitor = monitors
            .iter()
            .filter_map(|m| {
                if m.width == 0 || m.height == 0 {
                    return None;
                }
                let mx1 = i64::from(m.x);
                let my1 = i64::from(m.y);
                let mx2 = mx1.saturating_add(i64::from(m.width));
                let my2 = my1.saturating_add(i64::from(m.height));

                let overlap_w = wx2.min(mx2).saturating_sub(wx1.max(mx1));
                let overlap_h = wy2.min(my2).saturating_sub(wy1.max(my1));
                let min_w = MIN_VISIBLE_OVERLAP_PX.min(i64::from(m.width));
                let min_h = MIN_VISIBLE_OVERLAP_PX.min(i64::from(m.height));

                // Require meaningful on-screen overlap and keep the top drag strip accessible.
                if overlap_w >= min_w && overlap_h >= min_h && wy1 >= my1.saturating_sub(40) {
                    Some((overlap_w.saturating_mul(overlap_h), *m))
                } else {
                    None
                }
            })
            .max_by_key(|(area, _)| *area)
            .map(|(_, monitor)| monitor)?;

        let width = if best_monitor.width >= MIN_WINDOW_WIDTH {
            saved.width.min(best_monitor.width)
        } else {
            saved.width
        };
        let height = if best_monitor.height >= MIN_WINDOW_HEIGHT {
            saved.height.min(best_monitor.height)
        } else {
            saved.height
        };

        Some(WindowState {
            width,
            height,
            x: saved.x,
            y: saved.y,
            maximized: saved.maximized,
        })
    }

    /// Reads and parses a previously persisted [`WindowState`], returning `None` if absent
    /// or malformed.
    pub fn load_window_state(path: &Path) -> Option<WindowState> {
        let bytes = fs::read(path).ok()?;
        match serde_json::from_slice::<WindowState>(&bytes) {
            Ok(state) => Some(state),
            Err(err) => {
                tracing::debug!(
                    path = %path.display(),
                    error = %err,
                    "Ignoring malformed window-state.json"
                );
                None
            }
        }
    }

    /// Atomically persists a [`WindowState`] as pretty-printed JSON.
    pub fn save_window_state(path: &Path, state: &WindowState) -> std::io::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let encoded = serde_json::to_vec_pretty(state)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".{}.tmp.{}.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(WINDOW_STATE_FILE_NAME),
            std::process::id(),
            seq
        );
        let tmp_path = path.with_file_name(tmp_name);
        fs::write(&tmp_path, &encoded)?;

        if let Err(rename_err) = fs::rename(&tmp_path, path) {
            // Fallback on Windows when destination exists and atomic rename is rejected.
            let _ = fs::remove_file(path);
            if let Err(retry_err) = fs::rename(&tmp_path, path) {
                let _ = fs::remove_file(&tmp_path);
                let _ = rename_err;
                return Err(retry_err);
            }
        }
        Ok(())
    }

    #[derive(Default)]
    struct TrackerInner {
        last_normal: Option<WindowState>,
        pending_state: Option<WindowState>,
        last_saved: Option<WindowState>,
        generation: u64,
    }

    struct WindowStateTracker {
        path: PathBuf,
        inner: Mutex<TrackerInner>,
    }

    impl WindowStateTracker {
        fn new(path: PathBuf, initial: Option<WindowState>) -> Self {
            Self {
                path,
                inner: Mutex::new(TrackerInner {
                    last_normal: initial.map(|s| WindowState {
                        maximized: false,
                        ..s
                    }),
                    pending_state: initial,
                    last_saved: initial,
                    generation: 0,
                }),
            }
        }

        fn capture_and_schedule(self: &Arc<Self>, window: &WebviewWindow) {
            let previous_normal = self.inner.lock().ok().and_then(|g| g.last_normal);
            let Some(captured) = capture_window_state(window, previous_normal) else {
                return;
            };

            let generation = {
                let Ok(mut guard) = self.inner.lock() else {
                    return;
                };
                if !captured.maximized {
                    guard.last_normal = Some(captured);
                }
                if guard.pending_state == Some(captured) {
                    return;
                }
                guard.pending_state = Some(captured);
                guard.generation = guard.generation.wrapping_add(1);
                guard.generation
            };

            let tracker = Arc::clone(self);
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(SAVE_DEBOUNCE).await;
                let to_write = {
                    let Ok(guard) = tracker.inner.lock() else {
                        return;
                    };
                    if guard.generation != generation || guard.pending_state == guard.last_saved {
                        return;
                    }
                    guard.pending_state
                };

                if let Some(state) = to_write {
                    let path = tracker.path.clone();
                    let write_res =
                        tokio::task::spawn_blocking(move || save_window_state(&path, &state)).await;
                    match write_res {
                        Ok(Ok(())) => {
                            if let Ok(mut guard) = tracker.inner.lock() {
                                guard.last_saved = Some(state);
                            }
                        }
                        Ok(Err(err)) => {
                            tracing::debug!(error = %err, "Failed to persist window-state.json");
                        }
                        Err(err) => {
                            tracing::debug!(error = %err, "Window-state save task aborted");
                        }
                    }
                }
            });
        }

        fn flush_immediately(&self, window: &WebviewWindow) {
            let previous_normal = self.inner.lock().ok().and_then(|g| g.last_normal);
            let captured = capture_window_state(window, previous_normal);

            let to_write = {
                let Ok(mut guard) = self.inner.lock() else {
                    return;
                };
                if let Some(state) = captured {
                    if !state.maximized {
                        guard.last_normal = Some(state);
                    }
                    guard.pending_state = Some(state);
                }
                // Bump generation so any in-flight debounced save becomes a no-op.
                guard.generation = guard.generation.wrapping_add(1);
                if guard.pending_state != guard.last_saved {
                    guard.pending_state
                } else {
                    None
                }
            };

            if let Some(state) = to_write {
                if let Err(err) = save_window_state(&self.path, &state) {
                    tracing::debug!(error = %err, "Failed to flush window-state.json on close");
                } else if let Ok(mut guard) = self.inner.lock() {
                    guard.last_saved = Some(state);
                }
            }
        }
    }

    fn capture_window_state(
        window: &WebviewWindow,
        previous_normal: Option<WindowState>,
    ) -> Option<WindowState> {
        if window.is_minimized().unwrap_or(false) {
            return None;
        }
        let maximized = window.is_maximized().unwrap_or(false);
        if maximized && let Some(prev) = previous_normal {
            return Some(WindowState {
                maximized: true,
                ..prev
            });
        }

        let size = window.inner_size().or_else(|_| window.outer_size()).ok()?;
        let pos = window.outer_position().ok()?;
        if size.width < MIN_WINDOW_WIDTH || size.height < MIN_WINDOW_HEIGHT {
            return None;
        }

        Some(WindowState {
            width: size.width,
            height: size.height,
            x: pos.x,
            y: pos.y,
            maximized,
        })
    }

    fn resolve_state_path(app: &App) -> Option<PathBuf> {
        app.path()
            .app_config_dir()
            .ok()
            .map(|dir| dir.join(WINDOW_STATE_FILE_NAME))
            .or_else(|| {
                cleaner_core::AppConfig::project_dirs()
                    .map(|dirs| dirs.config_dir().join(WINDOW_STATE_FILE_NAME))
            })
    }

    /// Restores validated window geometry on startup and attaches debounced `Moved` /
    /// `Resized` and immediate `CloseRequested` persistence listeners on the `"main"` window.
    pub fn restore_and_track_main_window(app: &App) {
        let Some(window) = app.get_webview_window("main") else {
            return;
        };
        let Some(state_path) = resolve_state_path(app) else {
            return;
        };

        let mut restored_state = None;
        if let Some(saved) = load_window_state(&state_path) {
            let monitors: Vec<MonitorBounds> = window
                .available_monitors()
                .unwrap_or_default()
                .into_iter()
                .map(|m| MonitorBounds {
                    x: m.position().x,
                    y: m.position().y,
                    width: m.size().width,
                    height: m.size().height,
                })
                .collect();

            if let Some(valid) = validate_window_state(&saved, &monitors) {
                let _ =
                    window.set_size(Size::Physical(PhysicalSize::new(valid.width, valid.height)));
                let _ = window
                    .set_position(Position::Physical(PhysicalPosition::new(valid.x, valid.y)));
                if valid.maximized {
                    let _ = window.maximize();
                }
                restored_state = Some(valid);
            } else {
                tracing::debug!(
                    ?saved,
                    monitor_count = monitors.len(),
                    "Skipped persisted window-state.json outside available monitor bounds"
                );
            }
        }

        let tracker = Arc::new(WindowStateTracker::new(state_path, restored_state));
        let win_for_events = window.clone();
        window.on_window_event(move |event| match event {
            WindowEvent::Moved(_) | WindowEvent::Resized(_) => {
                tracker.capture_and_schedule(&win_for_events);
            }
            WindowEvent::CloseRequested { .. } => {
                tracker.flush_immediately(&win_for_events);
            }
            _ => {}
        });
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new(
            "info,cleaner_core=info,cleaner_rules=info,cleaner_safety=info,cleaner_app_lib=info",
        )
    });
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

/// Starts the AgentSweep Tauri v2 desktop application.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    init_tracing();

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_notification::init())
        .manage(AppState::load_default());

    #[cfg(target_os = "macos")]
    let builder = builder.on_page_load(|webview, payload| {
        if webview.label() == "main" && payload.event() == tauri::webview::PageLoadEvent::Finished {
            let _ = webview.eval(
                "document.documentElement.dataset.titlebar='overlay';document.documentElement.classList.add('platform-macos');",
            );
        }
    });

    builder
        .setup(|app| {
            window_state::restore_and_track_main_window(app);

            match tray::setup_tray(app) {
                Ok(handles) => {
                    let state = app.state::<AppState>();
                    state.set_tray_status_handles(handles);

                    let app_handle = app.handle().clone();
                    tauri::async_runtime::spawn_blocking(move || {
                        let state = app_handle.state::<AppState>();
                        if let Ok(stats) = state.journal().compute_savings_stats()
                            && stats.total_freed_bytes > 0
                        {
                            state.update_tray_status(None, Some(stats.total_freed_bytes));
                        }
                    });
                }
                Err(err) => {
                    tracing::warn!(error = %err, "System tray initialization skipped");
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::start_scan,
            commands::cancel_scan,
            commands::build_plan,
            commands::execute_plan,
            commands::inspect_item_children,
            commands::get_presets,
            commands::get_savings_stats,
            commands::get_config,
            commands::save_config,
            commands::add_whitelist_path,
            commands::pick_directory,
            commands::reveal_in_os,
            commands::get_history,
            commands::undo_run,
            commands::run_doctor,
            commands::open_macos_fda_settings,
        ])
        .run(tauri::generate_context!())
        .expect("error while running AgentSweep Tauri application");
}
