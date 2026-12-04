//! Cross-platform system tray integration for AgentSweep.
//!
//! Provides a native menu bar / notification area icon with:
//! - Left-click: show, unminimize, and focus the `"main"` window.
//! - Context menu:
//!   - **Open AgentSweep** — restores and focuses the `"main"` window.
//!   - **Quick Scan** — restores the `"main"` window and emits `"tray-quick-scan"`.
//!   - **Quit AgentSweep** — cleanly exits the desktop application.

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{App, AppHandle, Emitter, Manager};

pub const TRAY_ID: &str = "agentsweep-tray";
pub const MENU_OPEN_ID: &str = "tray-open";
pub const MENU_QUICK_SCAN_ID: &str = "tray-quick-scan";
pub const MENU_QUIT_ID: &str = "tray-quit";
pub const EVENT_TRAY_QUICK_SCAN: &str = "tray-quick-scan";

/// Builds and registers the cross-platform AgentSweep system tray icon and menu.
pub fn setup_tray(app: &App) -> tauri::Result<()> {
    let open_item = MenuItem::with_id(app, MENU_OPEN_ID, "Open AgentSweep", true, None::<&str>)?;
    let quick_scan_item =
        MenuItem::with_id(app, MENU_QUICK_SCAN_ID, "Quick Scan", true, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, MENU_QUIT_ID, "Quit AgentSweep", true, None::<&str>)?;

    let menu = Menu::with_items(app, &[&open_item, &quick_scan_item, &separator, &quit_item])?;

    let builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("AgentSweep — AI Disk Cleaner")
        .menu(&menu)
        .show_menu_on_left_click(false);

    #[cfg(target_os = "macos")]
    let builder = builder.icon_templated(tauri::include_image!("icons/tray-template.png"));

    #[cfg(not(target_os = "macos"))]
    let builder = builder.icon(tauri::include_image!("icons/32x32.png"));

    builder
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

    Ok(())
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
