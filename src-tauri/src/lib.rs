//! Thin Tauri v2 desktop shell for AgentSweep.
//!
//! All discovery, sizing, safety evaluation, dry-run planning, execution, and audit
//! logic lives in `cleaner-core`, `cleaner-rules`, and `cleaner-safety`. This crate
//! wires the zero-Node static `../ui` frontend to 13 typed IPC commands, native OS
//! dialogs/opener/notifications, and a cross-platform system tray icon.

pub mod commands;
pub mod tray;

use tracing_subscriber::EnvFilter;

use crate::commands::AppState;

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

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_notification::init())
        .manage(AppState::load_default())
        .setup(|app| {
            if let Err(err) = tray::setup_tray(app) {
                tracing::warn!(error = %err, "System tray initialization skipped");
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::start_scan,
            commands::cancel_scan,
            commands::build_plan,
            commands::execute_plan,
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
