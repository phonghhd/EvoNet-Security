//! EvoNet Security Desktop — Tauri v2 Native Shell Bootstrap.
//!
//! Configures:
//! - Least-privilege plugins (`dialog`, `opener`, `clipboard-manager`, `notification`, `autostart`, `updater`)
//! - 24/7 Local Loopback AI/MCP Firewall auto-start (when `proxy_autostart == true`)
//! - 3-second background threat alert watcher emitting `"security:alert"` + throttled native OS notifications
//! - Persistent System Tray 24/7 (`Mở EvoNet Security`, `Bật/Tắt AI Firewall`, `Quét nhanh MCP`, `Thoát hoàn toàn`)
//!   with `CloseRequested` hiding main window to tray instead of terminating protection.

mod commands;
mod secret_store;
mod state;

use crate::commands::{emit_state_changed, execute_mcp_audit, SharedAppState};
use crate::state::AppState;
use chrono::Utc;
use serde::Serialize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, WindowEvent,
};
use tauri_plugin_autostart::MacosLauncher;
use tauri_plugin_notification::NotificationExt;

const ALERT_WATCHER_INTERVAL_SECS: u64 = 3;
const OS_NOTIFICATION_THROTTLE_SECS: u64 = 15;

#[derive(Debug, Clone, Serialize)]
struct SecurityAlertEvent {
    ts_utc: String,
    new_blocks: u64,
    new_dlp_redactions: u64,
    total_blocks: u64,
    total_dlp_redactions: u64,
    latest_category: Option<String>,
    latest_action: Option<String>,
    latest_path_pattern: Option<String>,
    latest_evidence_digest: Option<String>,
}

fn show_main_window(app_handle: &AppHandle) {
    if let Some(w) = app_handle.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

fn spawn_alert_watcher(app_handle: AppHandle, state: SharedAppState) {
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(ALERT_WATCHER_INTERVAL_SECS));
        let mut last_blocks: u64 = 0;
        let mut last_dlp_sanitized: u64 = 0;
        let mut last_notification_at: Option<Instant> = None;

        loop {
            interval.tick().await;
            if state.is_quitting.load(Ordering::Relaxed) {
                break;
            }

            let snapshot = {
                let guard = state.proxy_handle.lock().await;
                if let Some(running) = guard.as_ref() {
                    let st = running.handle.stats();
                    let latest = running.handle.recent_events().pop();
                    Some((st, latest))
                } else {
                    None
                }
            };

            let Some((stats, latest_event)) = snapshot else {
                last_blocks = 0;
                last_dlp_sanitized = 0;
                continue;
            };

            // Reset baselines cleanly if proxy restarted with zeroed counters
            if stats.blocks_total < last_blocks || stats.dlp_sanitized_total < last_dlp_sanitized {
                last_blocks = stats.blocks_total;
                last_dlp_sanitized = stats.dlp_sanitized_total;
                continue;
            }

            let new_blocks = stats.blocks_total.saturating_sub(last_blocks);
            let new_dlp_sanitized = stats.dlp_sanitized_total.saturating_sub(last_dlp_sanitized);

            if new_blocks == 0 && new_dlp_sanitized == 0 {
                continue;
            }

            last_blocks = stats.blocks_total;
            last_dlp_sanitized = stats.dlp_sanitized_total;

            let total_dlp_redactions = stats.dlp_sanitized_total + stats.dlp_blocked_total;
            let alert = SecurityAlertEvent {
                ts_utc: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                new_blocks,
                new_dlp_redactions: new_dlp_sanitized,
                total_blocks: stats.blocks_total,
                total_dlp_redactions,
                latest_category: latest_event.as_ref().map(|e| e.category.clone()),
                latest_action: latest_event.as_ref().map(|e| e.action.clone()),
                latest_path_pattern: latest_event.as_ref().map(|e| e.path_pattern.clone()),
                latest_evidence_digest: latest_event.as_ref().map(|e| e.evidence_digest.clone()),
            };

            let _ = app_handle.emit("security:alert", &alert);

            let should_notify = last_notification_at
                .map(|t| t.elapsed() >= Duration::from_secs(OS_NOTIFICATION_THROTTLE_SECS))
                .unwrap_or(true);
            if should_notify {
                last_notification_at = Some(Instant::now());
                let body = match (new_blocks > 0, new_dlp_sanitized > 0) {
                    (true, true) => format!(
                        "Đã chặn {} mối đe dọa và ẩn danh hóa {} dữ liệu nhạy cảm (Nghị định 13).",
                        new_blocks, new_dlp_sanitized
                    ),
                    (true, false) => format!(
                        "AI Firewall vừa chặn {} yêu cầu bất thường ({}).",
                        new_blocks,
                        alert.latest_category.as_deref().unwrap_or("security_block")
                    ),
                    (false, true) => format!(
                        "Decree 13 DLP vừa tự động ẩn danh hóa {} trường dữ liệu nhạy cảm.",
                        new_dlp_sanitized
                    ),
                    (false, false) => String::new(),
                };
                if !body.is_empty() {
                    let _ = app_handle
                        .notification()
                        .builder()
                        .title("EvoNet Security — Cảnh báo bảo vệ 24/7")
                        .body(body)
                        .show();
                }
            }
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ))
        .setup(|app| {
            // Register auto-updater plugin only when `plugins.updater` is configured in bundle
            // (unsigned builds omit `tauri.updater.conf.json` and must boot cleanly without failing).
            if app
                .config()
                .plugins
                .0
                .get("updater")
                .and_then(|v| v.as_object())
                .is_some()
            {
                if let Err(err) = app
                    .handle()
                    .plugin(tauri_plugin_updater::Builder::new().build())
                {
                    eprintln!(
                        "[EvoNet Security] Cảnh báo khởi tạo updater plugin (bỏ qua): {}",
                        err
                    );
                }
            }

            let state: SharedAppState = Arc::new(AppState::init());
            app.manage(Arc::clone(&state));

            // 1. Auto-start 24/7 Local AI/MCP Firewall if enabled in config
            let cfg = state.current_config();
            if cfg.proxy_autostart {
                let st_boot = Arc::clone(&state);
                let app_boot = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    match st_boot
                        .start_proxy(cfg.proxy_port, cfg.upstream_url, cfg.dlp_mode, false)
                        .await
                    {
                        Ok(_) => emit_state_changed(&app_boot, &st_boot).await,
                        Err(err) => {
                            eprintln!(
                                "[EvoNet Security] Không thể tự khởi động AI Firewall trên 127.0.0.1:{}: {}",
                                cfg.proxy_port, err
                            );
                        }
                    }
                });
            }

            // 2. Start 24/7 background alert watcher (every 3s while proxy is running)
            spawn_alert_watcher(app.handle().clone(), Arc::clone(&state));

            // 3. System Tray 24/7 Menu
            let open_item =
                MenuItem::with_id(app, "open_main", "Mở EvoNet Security", true, None::<&str>)?;
            let toggle_fw_item = MenuItem::with_id(
                app,
                "toggle_firewall",
                "Bật/Tắt AI Firewall",
                true,
                None::<&str>,
            )?;
            let quick_mcp_item = MenuItem::with_id(
                app,
                "quick_mcp_audit",
                "Quét nhanh MCP",
                true,
                None::<&str>,
            )?;
            let quit_item =
                MenuItem::with_id(app, "quit", "Thoát hoàn toàn", true, None::<&str>)?;

            let tray_menu = Menu::with_items(
                app,
                &[&open_item, &toggle_fw_item, &quick_mcp_item, &quit_item],
            )?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&tray_menu)
                .tooltip("EvoNet Security — Bảo vệ AI & MCP 24/7")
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
                .on_menu_event(|app_handle, event| match event.id.as_ref() {
                    "open_main" => show_main_window(app_handle),
                    "toggle_firewall" => {
                        if let Some(st) = app_handle.try_state::<SharedAppState>() {
                            let st_c = Arc::clone(st.inner());
                            let app_c = app_handle.clone();
                            tauri::async_runtime::spawn(async move {
                                let running = st_c.proxy_status().await.running;
                                if running {
                                    let _ = st_c.stop_proxy().await;
                                } else {
                                    let c = st_c.current_config();
                                    let _ = st_c
                                        .start_proxy(c.proxy_port, c.upstream_url, c.dlp_mode, false)
                                        .await;
                                }
                                emit_state_changed(&app_c, &st_c).await;
                            });
                        }
                    }
                    "quick_mcp_audit" => {
                        show_main_window(app_handle);
                        let app_c = app_handle.clone();
                        tauri::async_runtime::spawn(async move {
                            if let Ok(report) =
                                tokio::task::spawn_blocking(|| execute_mcp_audit(None)).await
                            {
                                let _ = app_c.emit("security:mcp_quick_audit", &report);
                                if report.critical_count > 0 || report.high_count > 0 {
                                    let _ = app_c
                                        .notification()
                                        .builder()
                                        .title("EvoNet Security — Kết quả quét nhanh MCP")
                                        .body(format!(
                                            "Phát hiện {} lỗi Nghiêm trọng và {} lỗi Cao trên {} cấu hình MCP.",
                                            report.critical_count,
                                            report.high_count,
                                            report.total_files_audited
                                        ))
                                        .show();
                                }
                            }
                        });
                    }
                    "quit" => {
                        if let Some(st) = app_handle.try_state::<SharedAppState>() {
                            st.is_quitting.store(true, Ordering::SeqCst);
                            let st_c = Arc::clone(st.inner());
                            let app_c = app_handle.clone();
                            tauri::async_runtime::spawn(async move {
                                let _ = st_c.stop_proxy().await;
                                app_c.exit(0);
                            });
                        } else {
                            app_handle.exit(0);
                        }
                    }
                    _ => {}
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            let _tray = tray_builder.build(app)?;

            // 4. Keep 24/7 protection resident in System Tray when user closes main window
            if let Some(main_win) = app.get_webview_window("main") {
                let win_clone = main_win.clone();
                let state_close = Arc::clone(&state);
                main_win.on_window_event(move |event| {
                    if let WindowEvent::CloseRequested { api, .. } = event {
                        if !state_close.is_quitting.load(Ordering::SeqCst) {
                            api.prevent_close();
                            let _ = win_clone.hide();
                        }
                    }
                });
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_dashboard_summary,
            commands::get_firewall_events,
            commands::start_local_firewall,
            commands::stop_local_firewall,
            commands::update_firewall_config,
            commands::get_client_setup_snippets,
            commands::run_mcp_audit,
            commands::scan_project_folder,
            commands::sync_threat_intel_portal,
            commands::import_offline_threat_intel,
            commands::get_threat_intel_status,
            commands::run_purple_team_audit,
            commands::export_report_file,
            commands::save_remote_edge_config,
            commands::clear_remote_edge_token,
            commands::check_remote_edge_health,
            commands::get_remote_edge_status,
            commands::update_remote_edge_policy,
            commands::reset_remote_edge_actor,
            commands::load_license_file,
            commands::clear_license,
            commands::get_entitlement,
            commands::set_autostart_enabled,
        ])
        .run(tauri::generate_context!());

    if let Err(err) = result {
        eprintln!("[EvoNet Security] Lỗi khởi chạy ứng dụng: {}", err);
        std::process::exit(1);
    }
}
