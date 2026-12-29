#[cfg(feature = "collector")]
pub mod collector;
pub mod commands;
mod constants;
#[cfg(feature = "dsregcmd")]
pub mod dsregcmd;
pub mod elevation;
#[cfg(any(feature = "collector", feature = "esp-diagnostics"))]
mod env_expand;
pub mod error;
pub use cmtraceopen_parser::error_db;
#[cfg(feature = "esp-diagnostics")]
pub mod esp;
#[cfg(feature = "event-log")]
pub mod event_log;
pub mod fs_identity;

pub mod graph_api;
pub mod intune;
#[cfg(debug_assertions)]
mod ipc_bridge;
#[cfg(feature = "macos-diag")]
pub mod jamf;
#[cfg(feature = "macos-diag")]
pub mod macos_diag;
mod menu;
pub use cmtraceopen_parser::models;
pub mod parser;
pub mod process_util;
#[cfg(feature = "sccm-diagnostics")]
pub mod sccm;
#[cfg(feature = "secureboot")]
pub mod secureboot;
#[cfg(desktop)]
mod single_instance;
mod state;
#[cfg(feature = "sysmon")]
pub mod sysmon;
pub mod timeline;
mod watcher;
#[cfg(any(feature = "esp-diagnostics", feature = "event-log"))]
mod zip_entry;

use state::app_state::AppState;

#[cfg(target_os = "windows")]
use graph_api::GraphAuthState;
#[cfg(target_os = "windows")]
use tauri::Manager;

const ESP_STARTUP_WORKSPACE: &str = "esp-diagnostics";

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct InitialLaunchArguments {
    pub(crate) file_paths: Vec<String>,
    pub(crate) workspace: Option<String>,
    pub(crate) elevation_restore: Option<String>,
}

/// Parses app-owned startup options separately from positional file paths.
///
/// Four kinds of argument are recognised and they never blend into each other:
/// positional paths from an OS file association, the legacy ESP workspace
/// option, the elevation restore ticket, and its closed
/// `--elevation-workspace` fallback.
///
/// An option that fails validation is dropped rather than demoted to a file
/// path, so a malformed `--elevation-restore=` can never be opened as evidence
/// and never suppresses a legitimate positional open.
pub(crate) fn parse_initial_launch_arguments(
    arguments: impl IntoIterator<Item = String>,
) -> InitialLaunchArguments {
    let mut launch = InitialLaunchArguments::default();
    let mut arguments = arguments.into_iter();
    let mut elevation_workspace = None;

    while let Some(argument) = arguments.next() {
        if argument.eq_ignore_ascii_case("--workspace") {
            if let Some(value) = arguments.next() {
                if cfg!(feature = "esp-diagnostics")
                    && value.eq_ignore_ascii_case(ESP_STARTUP_WORKSPACE)
                {
                    launch.workspace = Some(ESP_STARTUP_WORKSPACE.to_string());
                }
            }
            continue;
        }

        if argument.starts_with(elevation::relaunch::ELEVATION_RESTORE_FLAG) {
            // Keep only the first valid ticket; a second one is a tampering
            // signal, not a queue.
            if launch.elevation_restore.is_none() {
                launch.elevation_restore =
                    elevation::relaunch::parse_restore_argument(std::slice::from_ref(&argument));
            }
            continue;
        }

        if argument.starts_with(elevation::relaunch::ELEVATION_WORKSPACE_FLAG) {
            if elevation_workspace.is_none() {
                elevation_workspace =
                    elevation::relaunch::parse_workspace_argument(std::slice::from_ref(&argument))
                        .map(|workspace| workspace.as_id().to_string());
            }
            continue;
        }

        if cfg!(feature = "esp-diagnostics")
            && (argument.eq_ignore_ascii_case("--workspace=esp-diagnostics")
                || argument.eq_ignore_ascii_case("--esp-diagnostics"))
        {
            launch.workspace = Some(ESP_STARTUP_WORKSPACE.to_string());
        } else if !argument.starts_with('-') {
            launch.file_paths.push(argument);
        }
    }

    if launch.elevation_restore.is_some() && launch.workspace.is_none() {
        launch.workspace = elevation_workspace;
    }

    launch
}

// Keep the ESP Graph commands in one handler fragment so the production app
// and the registration-level test exercise the same generated Tauri routes.
macro_rules! app_invoke_handler {
    ($($command:tt)*) => {
        tauri::generate_handler![
            $($command)*
            #[cfg(feature = "esp-diagnostics")]
            $crate::commands::graph_api::graph_fetch_esp_diagnostics,
            #[cfg(feature = "esp-diagnostics")]
            $crate::commands::graph_api::graph_cancel_esp_diagnostics,
        ]
    };
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let initial_launch = parse_initial_launch_arguments(std::env::args().skip(1));

    // Route panics to the persistent log so a hard crash (e.g. the reported
    // out-of-memory failure) leaves a line users can attach to a report.
    // Chained after the default hook so the standard abort message is kept.
    let default_panic_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        log::error!("panic: {info}");
        default_panic_hook(info);
    }));

    let builder = tauri::Builder::default();

    // A second launch — a file-association double-click or a path on the command
    // line — opens in this window instead of starting a second one. It is
    // registered first so the duplicate is detected while the app is still being
    // built, before the window `tauri.conf.json` declares exists. An elevated
    // relaunch replaces this process rather than joining it, so it never
    // registers the plugin: see `single_instance::is_replacement_launch`.
    #[cfg(desktop)]
    let builder = if single_instance::is_replacement_launch(&initial_launch) {
        builder
    } else {
        builder.plugin(single_instance::plugin())
    };

    #[cfg(desktop)]
    let builder = builder.plugin(tauri_plugin_window_state::Builder::default().build());

    #[cfg(feature = "event-log")]
    let builder = {
        use tauri::Manager as _;

        builder
            .on_page_load(|webview, payload| {
                if matches!(payload.event(), tauri::webview::PageLoadEvent::Started) {
                    event_log::commands::retire_query_owner(
                        &webview.state::<AppState>(),
                        webview.window().label(),
                        Some(webview.label()),
                    );
                    event_log::analysis_session::retire_analysis_owner(
                        &webview.state::<AppState>(),
                        webview.window().label(),
                        Some(webview.label()),
                    );
                }
            })
            .on_window_event(|window, event| {
                if matches!(event, tauri::WindowEvent::Destroyed) {
                    event_log::commands::retire_query_owner(
                        &window.state::<AppState>(),
                        window.label(),
                        None,
                    );
                    event_log::analysis_session::retire_analysis_owner(
                        &window.state::<AppState>(),
                        window.label(),
                        None,
                    );
                }
            })
    };

    let app = builder
        // Persistent file logging (issue #193): the backend already uses the
        // `log` facade throughout, but no logger backend was ever registered so
        // those messages went nowhere. Write to the OS app-log dir with a size
        // cap + rotation, and keep stderr for `npm run app:dev`.
        .plugin(
            tauri_plugin_log::Builder::new()
                .targets([
                    tauri_plugin_log::Target::new(tauri_plugin_log::TargetKind::LogDir {
                        file_name: Some("cmtrace-open".into()),
                    }),
                    tauri_plugin_log::Target::new(tauri_plugin_log::TargetKind::Stderr),
                ])
                .level(log::LevelFilter::Info)
                .max_file_size(5_000_000)
                .rotation_strategy(tauri_plugin_log::RotationStrategy::KeepOne)
                .build(),
        )
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_os::init())
        .plugin(tauri_plugin_process::init())
        .manage(AppState::with_initial_launch(
            initial_launch.file_paths,
            initial_launch.workspace,
            initial_launch.elevation_restore,
        ))
        .setup(|app| {
            #[cfg(desktop)]
            app.handle()
                .plugin(tauri_plugin_updater::Builder::new().build())?;

            {
                use tauri::Manager as _;

                // Never fall back to the current directory: that would drop a
                // recent-entries.json into wherever the app happened to be
                // launched from, or fail noisily in a read-only install dir.
                // A temp subdirectory keeps the feature working for the
                // session without leaving strays behind.
                let config_dir = app.path().app_config_dir().unwrap_or_else(|error| {
                    log::warn!(
                        "[recent] no app config dir ({error}); storing recents under the \
                         temp directory instead, where the OS may clear them at any time"
                    );
                    std::env::temp_dir().join("cmtrace-open")
                });

                app.manage(commands::recent_entries::RecentEntriesState::load(
                    config_dir,
                    &commands::app_config::get_available_workspaces(),
                ));
            }
            #[cfg(feature = "event-log")]
            {
                use tauri::Manager as _;

                // Packaged provider coverage is optional: the manifest is allowed to explain that
                // no real Windows capture was available. Never replace the active empty store
                // unless a validated, real database directory loads successfully.
                match app
                    .path()
                    .resource_dir()
                    .map_err(|error| format!("cannot locate packaged resources: {error}"))
                    .and_then(|resource_dir| {
                        event_log::provider_db::packaged_provider_directory(&resource_dir)
                    }) {
                    Ok(directory) => {
                        let mut loaded = event_log::provider_db::ProviderStore::default();
                        match loaded.load_directory(&directory) {
                            Ok(outcome)
                                if event_log::provider_db::packaged_provider_load_is_complete(
                                    &outcome,
                                ) =>
                            {
                                let state = app.state::<AppState>();
                                let write_result = state.provider_store.write();
                                match write_result {
                                    Ok(mut store) => {
                                        *store = loaded;
                                        log::info!(
                                            "event=packaged_provider_databases_loaded count={}",
                                            outcome.loaded.len()
                                        );
                                    }
                                    Err(_) => {
                                        log::warn!(
                                            "event=packaged_provider_databases_unavailable \
                                             reason=\"provider store lock was poisoned during startup\""
                                        );
                                    }
                                }
                            }
                            Ok(outcome) => {
                                log::warn!(
                                    "event=packaged_provider_databases_unavailable \
                                     reason=\"packaged provider coverage was incomplete \
                                     ({} loaded, {} failures)\"",
                                    outcome.loaded.len(),
                                    outcome.failures.len()
                                );
                            }
                            Err(error) => {
                                log::warn!(
                                    "event=packaged_provider_databases_unavailable directory=\"{}\" error=\"{}\"",
                                    directory.display(),
                                    error
                                );
                            }
                        }
                    }
                    Err(error) => {
                        log::info!("event=packaged_provider_databases_skipped reason=\"{}\"", error);
                    }
                }
            }

            let native_menu = menu::build_app_menu(app.handle())?;
            app.set_menu(native_menu)?;

            app.on_menu_event(|app_handle, event| {
                menu::handle_menu_event(app_handle, event.id().as_ref());
            });

            #[cfg(target_os = "windows")]
            app.manage(GraphAuthState::new());

            {
                use tauri::Manager as _;
                app.manage(commands::timeline::TimelineRuntimeMap::new());
            }

            #[cfg(feature = "esp-diagnostics")]
            commands::esp_diagnostics::initialize_esp_session_manager(app.handle())?;

            // Auto-open DevTools in debug builds
            #[cfg(all(debug_assertions, desktop))]
            {
                use tauri::Manager as _;
                if let Some(window) = app.get_webview_window("main") {
                    window.open_devtools();
                }
            }

            // Start the Playwright IPC bridge in debug builds so a browser
            // loaded at the Vite dev server (:1420) can make real Rust IPC calls.
            #[cfg(debug_assertions)]
            tauri::async_runtime::spawn(ipc_bridge::start(1422));

            Ok(())
        })
        .invoke_handler(app_invoke_handler![
            commands::file_association::get_file_association_prompt_status,
            commands::file_association::register_log_file_handler,
            commands::file_association::open_windows_default_apps,
            commands::file_association::set_file_association_prompt_suppressed,
            commands::app_config::get_available_workspaces,
            commands::app_config::get_update_policy,
            #[cfg(feature = "sccm-diagnostics")]
            commands::sccm::discover_sccm_environment,
            #[cfg(feature = "sccm-diagnostics")]
            commands::sccm::capture_sccm_diagnostics,
            #[cfg(feature = "sccm-diagnostics")]
            commands::sccm::authorize_sccm_advanced_capture,
            #[cfg(feature = "sccm-diagnostics")]
            commands::sccm::capture_sccm_advanced_diagnostics,
            #[cfg(feature = "sccm-diagnostics")]
            commands::sccm::cancel_sccm_advanced_capture,
            commands::recent_entries::push_recent_entry,
            commands::recent_entries::clear_recent_entries,
            menu::sync_app_menu_state,
            #[cfg(feature = "esp-diagnostics")]
            commands::esp_diagnostics::get_esp_diagnostics_capability,
            #[cfg(feature = "esp-diagnostics")]
            commands::esp_diagnostics::get_esp_elevation_state,
            #[cfg(feature = "esp-diagnostics")]
            commands::esp_diagnostics::analyze_esp_evidence,
            #[cfg(feature = "esp-diagnostics")]
            commands::esp_diagnostics::export_esp_session,
            #[cfg(feature = "esp-diagnostics")]
            commands::esp_diagnostics::start_esp_diagnostics_session,
            #[cfg(feature = "esp-diagnostics")]
            commands::esp_diagnostics::get_esp_diagnostics_session,
            #[cfg(feature = "esp-diagnostics")]
            commands::esp_diagnostics::stop_esp_diagnostics_session,
            #[cfg(feature = "esp-diagnostics")]
            commands::esp_diagnostics::esp_flip_app_installed,
            #[cfg(feature = "esp-diagnostics")]
            commands::esp_diagnostics::esp_restore_app_state,
            commands::dns_dhcp::check_dns_logging_status,
            commands::dns_dhcp::enable_dns_debug_logging,
            commands::dns_dhcp::disable_dns_debug_logging,
            commands::dns_dhcp::collect_dns_dhcp_from_domain,
            commands::file_ops::open_log_file,
            commands::file_ops::parse_files_batch,
            commands::file_ops::open_log_folder_aggregate,
            commands::file_ops::list_log_folder,
            commands::file_ops::inspect_path_kind,
            commands::file_ops::write_text_output_file,
            commands::file_ops::read_session_file,
            commands::file_ops::get_initial_file_paths,
            commands::file_ops::take_second_launch_paths,
            commands::file_ops::get_initial_workspace,
            commands::elevation::get_app_elevation_state,
            commands::elevation::restart_as_administrator,
            commands::elevation::get_initial_elevation_restore,
            commands::file_ops::compute_file_hash,
            commands::bundle_ops::inspect_evidence_bundle,
            commands::bundle_ops::inspect_evidence_artifact,
            commands::known_sources::get_known_log_sources,
            commands::registry_ops::parse_registry_file,
            commands::system_preferences::get_system_date_time_preferences,
            commands::system_preferences::set_always_on_top,
            commands::parsing::allocate_tail_watch_epoch,
            commands::parsing::start_tail,
            commands::parsing::stop_tail,
            commands::parsing::pause_tail,
            commands::parsing::resume_tail,
            commands::filter::apply_filter,
            commands::error_lookup::lookup_error_code,
            commands::error_lookup::search_error_codes,
            commands::error_lookup::resolve_error_codes_in_text,
            #[cfg(feature = "intune-diagnostics")]
            commands::intune::analyze_intune_logs,
            #[cfg(feature = "deployment")]
            commands::deployment::analyze_deployment_folder,
            commands::fonts::list_system_fonts,
            commands::markers::load_markers,
            commands::markers::save_markers,
            commands::markers::delete_markers,
            commands::reveal::reveal_in_file_manager,
            commands::reveal::open_sponsor_page,
            #[cfg(feature = "dsregcmd")]
            commands::dsregcmd::analyze_dsregcmd,
            #[cfg(feature = "dsregcmd")]
            commands::dsregcmd::capture_dsregcmd,
            #[cfg(feature = "dsregcmd")]
            commands::dsregcmd::load_dsregcmd_source,
            #[cfg(feature = "dsregcmd")]
            commands::dsregcmd::redact_dsregcmd_status_text,
            #[cfg(feature = "dsregcmd")]
            commands::dsregcmd::export_dsregcmd_shareable_bundle,
            #[cfg(feature = "macos-diag")]
            commands::macos_diag::macos_scan_environment,
            #[cfg(feature = "macos-diag")]
            commands::macos_diag::macos_scan_intune_logs,
            #[cfg(feature = "macos-diag")]
            commands::macos_diag::macos_list_profiles,
            #[cfg(feature = "macos-diag")]
            commands::macos_diag::macos_inspect_defender,
            #[cfg(feature = "macos-diag")]
            commands::macos_diag::macos_list_packages,
            #[cfg(feature = "macos-diag")]
            commands::macos_diag::macos_get_package_info,
            #[cfg(feature = "macos-diag")]
            commands::macos_diag::macos_get_package_files,
            #[cfg(feature = "macos-diag")]
            commands::macos_diag::macos_query_unified_log,
            #[cfg(feature = "macos-diag")]
            commands::macos_diag::macos_open_system_settings,
            #[cfg(feature = "macos-diag")]
            commands::jamf::jamf_collect_environment,
            #[cfg(feature = "macos-diag")]
            commands::jamf::jamf_parse_policy_log,
            #[cfg(feature = "macos-diag")]
            commands::jamf::jamf_parse_self_service_log,
            #[cfg(feature = "macos-diag")]
            commands::jamf::jamf_parse_connect_log,
            #[cfg(feature = "macos-diag")]
            commands::jamf::jamf_scan_logs,
            #[cfg(feature = "macos-diag")]
            commands::jamf::jamf_filter_profiles,
            #[cfg(feature = "collector")]
            commands::collector::collect_diagnostics,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_parse_files,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_expand_sources,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_parse_manifest,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_enumerate_channels,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_enumerate_remote_channels,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_query_channels,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_query_remote_channels,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_cancel_channel_query,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_register_channel_query,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_release_channel_query,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_start_tail,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_stop_tail,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_clear_channel,
            #[cfg(feature = "event-log")]
            event_log::export_session::evtx_create_export_session,
            #[cfg(feature = "event-log")]
            event_log::export_session::evtx_append_export_chunk,
            #[cfg(feature = "event-log")]
            event_log::export_session::evtx_finalize_export_session,
            #[cfg(feature = "event-log")]
            event_log::export_session::evtx_close_export_session,
            #[cfg(feature = "event-log")]
            event_log::export_subset::evtx_export_subset,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_load_event_maps,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_loaded_map_count,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_load_provider_databases,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_provider_databases,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_capture_provider_databases,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_import_provider_database,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_export_provider_database,
            #[cfg(feature = "event-log")]
            event_log::commands::evtx_load_packaged_provider_databases,
            #[cfg(feature = "event-log")]
            event_log::analysis_session::evtx_create_analysis_session,
            #[cfg(feature = "event-log")]
            event_log::analysis_session::evtx_append_analysis_chunk,
            #[cfg(feature = "event-log")]
            event_log::analysis_session::evtx_finalize_analysis_session,
            #[cfg(feature = "event-log")]
            event_log::analysis_session::evtx_query_analysis_timeline,
            #[cfg(feature = "event-log")]
            event_log::analysis_session::evtx_query_analysis_timeline_window,
            #[cfg(feature = "event-log")]
            event_log::analysis_session::evtx_query_analysis_timeline_origins,
            #[cfg(feature = "event-log")]
            event_log::analysis_session::evtx_query_analysis_gap_sources,
            #[cfg(feature = "event-log")]
            event_log::analysis_session::evtx_query_analysis_edges,
            #[cfg(feature = "event-log")]
            event_log::analysis_session::evtx_diagnose_analysis_session,
            #[cfg(feature = "event-log")]
            event_log::analysis_session::evtx_close_analysis_session,
            #[cfg(feature = "event-log")]
            event_log::analysis_session::evtx_render_analysis_report,
            #[cfg(feature = "event-log")]
            event_log::writer::evtx_write_markdown_report,
            #[cfg(target_os = "windows")]
            commands::graph_api::graph_authenticate,
            #[cfg(target_os = "windows")]
            commands::graph_api::graph_authenticate_app_registration,
            #[cfg(target_os = "windows")]
            commands::graph_api::graph_reserve_interactive_operation,
            #[cfg(target_os = "windows")]
            commands::graph_api::graph_cancel_authentication,
            #[cfg(target_os = "windows")]
            commands::graph_api::graph_request_missing_permissions,
            #[cfg(target_os = "windows")]
            commands::graph_api::graph_get_auth_status,
            #[cfg(target_os = "windows")]
            commands::graph_api::graph_sign_out,
            #[cfg(target_os = "windows")]
            commands::graph_api::graph_resolve_guids,
            #[cfg(target_os = "windows")]
            commands::graph_api::graph_fetch_all_apps,
            #[cfg(feature = "secureboot")]
            commands::secureboot::analyze_secureboot,
            #[cfg(feature = "secureboot")]
            commands::secureboot::rescan_secureboot,
            #[cfg(feature = "secureboot")]
            commands::secureboot::run_secureboot_detection,
            #[cfg(feature = "secureboot")]
            commands::secureboot::run_secureboot_remediation,
            #[cfg(feature = "sysmon")]
            commands::sysmon::analyze_sysmon_logs,
            commands::timeline::build_timeline_cmd,
            commands::timeline::close_timeline_cmd,
            commands::timeline::query_incident_details_cmd,
            commands::timeline::query_lane_buckets_cmd,
            commands::timeline::query_timeline_entries_cmd,
            commands::timeline::update_timeline_tunables_cmd,
        ])
        .build(tauri::generate_context!())
        .expect("error while running tauri application");

    #[cfg(any(target_os = "macos", feature = "esp-diagnostics"))]
    app.run(|app_handle, event| {
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Opened { urls, .. } = &event {
            single_instance::handle_opened_urls(app_handle, urls);
        }

        #[cfg(feature = "esp-diagnostics")]
        if matches!(
            event,
            tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit
        ) {
            if let Err(error) = commands::esp_diagnostics::shutdown_esp_session_manager(app_handle)
            {
                log::error!("ESP diagnostics shutdown failed: {error}");
            }
        }
    });

    #[cfg(not(any(target_os = "macos", feature = "esp-diagnostics")))]
    app.run(|_, _| {});
}

#[cfg(test)]
mod tests {
    use super::parse_initial_launch_arguments;

    fn strings(arguments: &[&str]) -> Vec<String> {
        arguments
            .iter()
            .map(|argument| argument.to_string())
            .collect()
    }

    #[cfg(feature = "esp-diagnostics")]
    #[test]
    fn esp_workspace_equals_argument_routes_without_becoming_a_file_path() {
        let launch = parse_initial_launch_arguments(strings(&["--workspace=esp-diagnostics"]));

        assert_eq!(launch.workspace.as_deref(), Some("esp-diagnostics"));
        assert!(launch.file_paths.is_empty());
    }

    #[cfg(feature = "esp-diagnostics")]
    #[test]
    fn esp_workspace_split_argument_consumes_its_value_and_keeps_real_paths() {
        let launch = parse_initial_launch_arguments(strings(&[
            "--workspace",
            "esp-diagnostics",
            r"C:\Windows\Temp\ime.log",
        ]));

        assert_eq!(launch.workspace.as_deref(), Some("esp-diagnostics"));
        assert_eq!(launch.file_paths, [r"C:\Windows\Temp\ime.log"]);
    }

    #[test]
    fn unapproved_workspace_values_are_neither_routed_nor_opened_as_files() {
        let launch = parse_initial_launch_arguments(strings(&[
            "--workspace",
            "future-workspace",
            r"C:\Logs\real.log",
        ]));

        assert_eq!(launch.workspace, None);
        assert_eq!(launch.file_paths, [r"C:\Logs\real.log"]);
    }

    #[cfg(feature = "esp-diagnostics")]
    #[test]
    fn legacy_esp_alias_is_accepted_case_insensitively() {
        let launch = parse_initial_launch_arguments(strings(&["--ESP-DIAGNOSTICS"]));

        assert_eq!(launch.workspace.as_deref(), Some("esp-diagnostics"));
        assert!(launch.file_paths.is_empty());
    }

    #[cfg(not(feature = "esp-diagnostics"))]
    #[test]
    fn esp_workspace_argument_is_ignored_when_the_feature_is_not_built() {
        let launch = parse_initial_launch_arguments(strings(&[
            "--workspace=esp-diagnostics",
            r"C:\Logs\real.log",
        ]));

        assert_eq!(launch.workspace, None);
        assert_eq!(launch.file_paths, [r"C:\Logs\real.log"]);
    }

    #[test]
    fn a_valid_restore_ticket_is_parsed_and_never_opened_as_a_file() {
        let id = crate::elevation::restore_ticket::new_ticket_id();

        let launch =
            parse_initial_launch_arguments(strings(&[&format!("--elevation-restore={id}")]));

        assert_eq!(launch.elevation_restore.as_deref(), Some(id.as_str()));
        assert!(launch.file_paths.is_empty());
        assert_eq!(launch.workspace, None);
    }

    #[test]
    fn elevation_workspace_fallback_is_parsed_without_becoming_a_file_path() {
        let launch = parse_initial_launch_arguments(strings(&[
            "--elevation-restore=1487dc30-3bb0-46bf-98ee-76771bd9953e",
            "--elevation-workspace=intune",
            r"C:\Logs\real.log",
        ]));

        assert_eq!(launch.workspace.as_deref(), Some("intune"));
        assert_eq!(
            launch.elevation_restore.as_deref(),
            Some("1487dc30-3bb0-46bf-98ee-76771bd9953e"),
        );
        assert_eq!(launch.file_paths, [r"C:\Logs\real.log"]);
    }

    #[test]
    fn elevation_workspace_fallback_without_a_ticket_is_dropped() {
        let launch = parse_initial_launch_arguments(strings(&[
            "--elevation-workspace=intune",
            r"C:\Logs\real.log",
        ]));

        assert_eq!(launch.workspace, None);
        assert_eq!(launch.elevation_restore, None);
        assert_eq!(launch.file_paths, [r"C:\Logs\real.log"]);
    }

    #[test]
    fn unknown_elevation_workspace_is_dropped_without_becoming_a_file_path() {
        let launch = parse_initial_launch_arguments(strings(&[
            "--elevation-restore=1487dc30-3bb0-46bf-98ee-76771bd9953e",
            "--elevation-workspace=future-workspace",
            r"C:\Logs\real.log",
        ]));

        assert_eq!(launch.workspace, None);
        assert_eq!(launch.file_paths, [r"C:\Logs\real.log"]);
    }

    #[test]
    fn a_malformed_restore_option_is_dropped_without_becoming_a_file_path() {
        // The whole point of the option form: a tampered value must not be
        // demoted to evidence to open.
        let launch = parse_initial_launch_arguments(strings(&[
            "--elevation-restore=../../etc/passwd",
            r"C:\Logs\real.log",
        ]));

        assert_eq!(launch.elevation_restore, None);
        assert_eq!(launch.file_paths, [r"C:\Logs\real.log"]);
    }

    #[test]
    fn an_empty_restore_option_is_dropped() {
        let launch = parse_initial_launch_arguments(strings(&["--elevation-restore="]));

        assert_eq!(launch.elevation_restore, None);
        assert!(launch.file_paths.is_empty());
    }

    #[test]
    fn a_file_association_path_keeps_precedence_alongside_a_ticket() {
        let id = crate::elevation::restore_ticket::new_ticket_id();

        let launch = parse_initial_launch_arguments(strings(&[
            r"C:\Logs\opened-by-association.log",
            &format!("--elevation-restore={id}"),
        ]));

        // Both survive parsing; the frontend applies the documented precedence.
        assert_eq!(launch.file_paths, [r"C:\Logs\opened-by-association.log"]);
        assert_eq!(launch.elevation_restore.as_deref(), Some(id.as_str()));
    }

    #[test]
    fn only_the_first_restore_ticket_is_kept() {
        let first = crate::elevation::restore_ticket::new_ticket_id();
        let second = crate::elevation::restore_ticket::new_ticket_id();

        let launch = parse_initial_launch_arguments(strings(&[
            &format!("--elevation-restore={first}"),
            &format!("--elevation-restore={second}"),
        ]));

        assert_eq!(launch.elevation_restore.as_deref(), Some(first.as_str()));
    }

    #[test]
    fn a_path_that_merely_contains_the_option_text_stays_a_path() {
        let launch = parse_initial_launch_arguments(strings(&[
            r"C:\Logs\--elevation-restore=not-an-option.log",
        ]));

        assert_eq!(launch.elevation_restore, None);
        assert_eq!(
            launch.file_paths,
            [r"C:\Logs\--elevation-restore=not-an-option.log"]
        );
    }

    #[cfg(all(feature = "esp-diagnostics", not(target_os = "windows")))]
    use cmtraceopen_parser::intune::enrollment::windows::esp::EspIdentityEvidence;
    #[cfg(all(feature = "esp-diagnostics", not(target_os = "windows")))]
    use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, INVOKE_KEY};

    #[cfg(all(feature = "esp-diagnostics", not(target_os = "windows")))]
    use crate::graph_api::esp::EspGraphRequest;

    #[cfg(all(feature = "esp-diagnostics", not(target_os = "windows")))]
    fn invoke_request(command: &str, body: serde_json::Value) -> tauri::webview::InvokeRequest {
        tauri::webview::InvokeRequest {
            cmd: command.into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: "tauri://localhost".parse().expect("test origin"),
            body: tauri::ipc::InvokeBody::Json(body),
            headers: Default::default(),
            invoke_key: INVOKE_KEY.to_string(),
        }
    }

    #[cfg(all(feature = "esp-diagnostics", not(target_os = "windows")))]
    fn graph_request() -> EspGraphRequest {
        EspGraphRequest {
            request_id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            identity: EspIdentityEvidence {
                device_name: Some("DEVICE-01".to_string()),
                managed_device_id: None,
                entra_device_id: None,
                entdm_id: None,
                tenant_id: None,
                tenant_domain: None,
                user_principal_name: None,
                serial_number: None,
                evidence: Vec::new(),
            },
            workload_ids: Vec::new(),
            selected_managed_device_id: None,
            evidence_window_start_utc: None,
            evidence_window_end_utc: None,
            enrollment_configuration_ids: Vec::new(),
            app_ids: Vec::new(),
            policy_references: Vec::new(),
            script_references: Vec::new(),
        }
    }

    #[cfg(all(feature = "esp-diagnostics", not(target_os = "windows")))]
    #[test]
    fn esp_graph_tauri_commands_are_registered() {
        let app = mock_builder()
            .invoke_handler(app_invoke_handler![])
            .build(mock_context(noop_assets()))
            .expect("mock app");
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .expect("mock webview");

        let fetch_error = get_ipc_response(
            &webview,
            invoke_request(
                "graph_fetch_esp_diagnostics",
                serde_json::json!({ "request": graph_request() }),
            ),
        )
        .expect_err("Graph ESP is unavailable off Windows");
        let cancel_error = get_ipc_response(
            &webview,
            invoke_request(
                "graph_cancel_esp_diagnostics",
                serde_json::json!({ "requestId": "550e8400-e29b-41d4-a716-446655440000" }),
            ),
        )
        .expect_err("Graph ESP is unavailable off Windows");

        for error in [fetch_error, cancel_error] {
            let rendered = error.to_string();
            assert!(
                rendered.contains("GraphEspDiagnostics"),
                "registered command must return its typed platform error, got: {rendered}"
            );
            assert!(!rendered.to_ascii_lowercase().contains("not found"));
        }
    }
}
