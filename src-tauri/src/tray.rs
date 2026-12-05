//! Cross-platform system tray integration for AgentSweep.
//!
//! Provides a native menu bar / notification area icon with:
//! - Left-click: show, unminimize, and focus the `"main"` window.
//! - Context menu:
//!   - Disabled top status header (e.g. `"AgentSweep · Ready"` → `"Reclaimable: 12.4 GB · Saved: 36.3 GB"`).
//!   - **Open AgentSweep** — restores and focuses the `"main"` window.
//!   - **Quick Scan** — restores the `"main"` window and emits `"tray-quick-scan"`.
//!   - **Quit AgentSweep** — cleanly exits the desktop application.
//! - Dynamic tray icon tooltip updated after every scan, cleanup, and undo run.

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{App, AppHandle, Emitter, Manager, Wry};

pub const TRAY_ID: &str = "agentsweep-tray";
pub const MENU_STATUS_ID: &str = "tray-status";
pub const MENU_OPEN_ID: &str = "tray-open";
pub const MENU_QUICK_SCAN_ID: &str = "tray-quick-scan";
pub const MENU_QUIT_ID: &str = "tray-quit";
pub const EVENT_TRAY_QUICK_SCAN: &str = "tray-quick-scan";

/// Initial disabled tray header text shown before any scan or savings data is loaded.
pub const DEFAULT_STATUS_TEXT: &str = "AgentSweep · Ready";
/// Initial tray tooltip shown before any scan or savings data is loaded.
pub const DEFAULT_TOOLTIP: &str = "AgentSweep — AI Disk Cleaner";

/// Live handles to the disabled tray status header item and tray icon so background
/// commands can update the status text and tooltip after scans and cleanups.
#[derive(Clone)]
pub struct TrayStatusHandles {
    status_item: MenuItem<Wry>,
    tray: TrayIcon<Wry>,
}

impl TrayStatusHandles {
    /// Updates the disabled top status header item and tray icon tooltip with the latest
    /// reclaimable and cumulative lifetime saved byte totals.
    pub fn update(&self, reclaimable_bytes: Option<u64>, saved_bytes: Option<u64>) {
        let status_text = format_tray_status_text(reclaimable_bytes, saved_bytes);
        let tooltip_text = format_tray_tooltip(reclaimable_bytes, saved_bytes);

        if let Err(err) = self.status_item.set_text(&status_text) {
            tracing::debug!(error = %err, "Failed to update tray status header text");
        }
        if let Err(err) = self.tray.set_tooltip(Some(&tooltip_text)) {
            tracing::debug!(error = %err, "Failed to update tray icon tooltip");
        }
    }
}

/// Builds and registers the cross-platform AgentSweep system tray icon and menu,
/// returning live status handles for dynamic updates.
pub fn setup_tray(app: &App) -> tauri::Result<TrayStatusHandles> {
    let status_item = MenuItem::with_id(
        app,
        MENU_STATUS_ID,
        DEFAULT_STATUS_TEXT,
        false,
        None::<&str>,
    )?;
    let status_separator = PredefinedMenuItem::separator(app)?;
    let open_item = MenuItem::with_id(app, MENU_OPEN_ID, "Open AgentSweep", true, None::<&str>)?;
    let quick_scan_item =
        MenuItem::with_id(app, MENU_QUICK_SCAN_ID, "Quick Scan", true, None::<&str>)?;
    let quit_separator = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, MENU_QUIT_ID, "Quit AgentSweep", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &status_item,
            &status_separator,
            &open_item,
            &quick_scan_item,
            &quit_separator,
            &quit_item,
        ],
    )?;

    let builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip(DEFAULT_TOOLTIP)
        .menu(&menu)
        .show_menu_on_left_click(false);

    #[cfg(target_os = "macos")]
    let builder = builder.icon_templated(tauri::include_image!("icons/tray-template.png"));

    #[cfg(not(target_os = "macos"))]
    let builder = builder.icon(tauri::include_image!("icons/32x32.png"));

    let tray = builder
        .on_menu_event(|app_handle, event| match event.id().as_ref() {
            MENU_OPEN_ID => {
                show_main_window(app_handle);
            }
            MENU_QUICK_SCAN_ID => {
                show_main_window(app_handle);
                emit_quick_scan(app_handle);
            }
            MENU_QUIT_ID => {
                app_handle.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    Ok(TrayStatusHandles { status_item, tray })
}

/// Formats the disabled tray header text from optional latest reclaimable and lifetime saved totals.
pub fn format_tray_status_text(reclaimable_bytes: Option<u64>, saved_bytes: Option<u64>) -> String {
    match (reclaimable_bytes, saved_bytes) {
        (Some(reclaim), Some(saved)) => format!(
            "Reclaimable: {} · Saved: {}",
            format_bytes_compact(reclaim),
            format_bytes_compact(saved)
        ),
        (Some(reclaim), None) => format!("Reclaimable: {}", format_bytes_compact(reclaim)),
        (None, Some(saved)) if saved > 0 => {
            format!("AgentSweep · Saved: {}", format_bytes_compact(saved))
        }
        (None, _) => DEFAULT_STATUS_TEXT.to_string(),
    }
}

/// Formats the tray hover tooltip from optional latest reclaimable and lifetime saved totals.
pub fn format_tray_tooltip(reclaimable_bytes: Option<u64>, saved_bytes: Option<u64>) -> String {
    match (reclaimable_bytes, saved_bytes) {
        (Some(reclaim), Some(saved)) => format!(
            "AgentSweep — Reclaimable: {} · Saved: {}",
            format_bytes_compact(reclaim),
            format_bytes_compact(saved)
        ),
        (Some(reclaim), None) => {
            format!(
                "AgentSweep — Reclaimable: {}",
                format_bytes_compact(reclaim)
            )
        }
        (None, Some(saved)) if saved > 0 => {
            format!("AgentSweep — Saved: {}", format_bytes_compact(saved))
        }
        (None, _) => DEFAULT_TOOLTIP.to_string(),
    }
}

/// Compact human-readable byte formatter (`12.4 GB`, `36.3 GB`, `512 B`) for tray surfaces.
pub fn format_bytes_compact(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if b >= TIB {
        format!("{:.1} TB", b / TIB)
    } else if b >= GIB {
        format!("{:.1} GB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Restores, unminimizes, shows, and focuses the primary `"main"` application window.
pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Emits `"tray-quick-scan"` to the main window (with global app fallback).
fn emit_quick_scan(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        if let Err(err) = window.emit(EVENT_TRAY_QUICK_SCAN, ()) {
            tracing::warn!(error = %err, "Failed to emit tray-quick-scan to main window");
        }
    } else if let Err(err) = app.emit(EVENT_TRAY_QUICK_SCAN, ()) {
        tracing::warn!(error = %err, "Failed to broadcast tray-quick-scan event");
    }
}
