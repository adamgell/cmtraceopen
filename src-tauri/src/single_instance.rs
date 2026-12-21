//! Opening a file in the window that is already running.
//!
//! A file association hands the launch to a new process, so double-clicking a
//! log while CMTrace Open is open produces a second window holding one tab while
//! the window the user works in drifts away (issue #565). The single-instance
//! plugin makes that second process hand its arguments to the first one and
//! exit, which decides *who* opens the file. This module decides *what* is
//! opened and how it reaches the window already on screen.

use std::path::Path;

use tauri::{plugin::TauriPlugin, AppHandle, Emitter, Manager, Runtime};

use crate::state::app_state::AppState;
use crate::{parse_initial_launch_arguments, InitialLaunchArguments};

/// Event that wakes the running window: a second launch handed paths over.
///
/// The event carries no payload. The paths are claimed from
/// [`AppState::take_second_launch_paths`], which takes and clears them, so a
/// handed-over path cannot be opened twice and one announced before the window
/// was listening is still waiting to be claimed.
const OPEN_EVENT: &str = "second-launch-open";

/// The file paths a second launch asks the running window to open.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ForwardedOpenRequest {
    paths: Vec<String>,
}

/// Parses the argv a second launch forwards to the running instance.
///
/// A forwarded vector is a whole argv, so element zero is the executable the
/// user launched rather than evidence. Everything after it goes through
/// [`parse_initial_launch_arguments`], so a positional file path keeps one
/// definition across both launches and an app-owned option can never arrive as
/// a file to open.
///
/// `working_directory` is the directory the second launch ran in, which is what
/// a relative path in its argv means. The running instance cannot answer that
/// for it: its own working directory is wherever it was started, so
/// `cmtraceopen relative.log` from another directory would open the wrong file
/// or none at all.
fn parse_forwarded_open_request(
    arguments: impl IntoIterator<Item = String>,
    working_directory: &str,
) -> ForwardedOpenRequest {
    let mut arguments = arguments.into_iter();
    arguments.next();

    ForwardedOpenRequest {
        paths: parse_initial_launch_arguments(arguments)
            .file_paths
            .into_iter()
            .filter_map(|path| resolve_forwarded_path(&path, working_directory))
            .collect(),
    }
}

/// Finder delivers document URLs independently of the process arguments.
#[cfg(any(target_os = "macos", test))]
fn parse_opened_urls(urls: &[tauri::Url]) -> ForwardedOpenRequest {
    let paths = urls
        .iter()
        .filter(|url| url.scheme() == "file" && url.host().is_none())
        .filter_map(|url| url.to_file_path().ok()?.into_os_string().into_string().ok())
        .collect();
    ForwardedOpenRequest { paths }
}

/// Finder's first selection belongs to the merged startup stream. Check and
/// append under the same lock that the frontend takes to claim that stream.
#[cfg(any(target_os = "macos", test))]
fn route_opened_urls(state: &AppState, urls: &[tauri::Url]) -> Option<ForwardedOpenRequest> {
    let request = parse_opened_urls(urls);
    if request.paths.is_empty() {
        return None;
    }
    let mut slot = match state.initial_file_paths.lock() {
        Ok(slot) => slot,
        Err(error) => {
            log::error!("failed to route Finder documents: {error}");
            return None;
        }
    };
    if let Some(paths) = slot.as_mut() {
        paths.extend(request.paths);
        None
    } else {
        Some(request)
    }
}

#[cfg(any(target_os = "macos", all(test, not(target_os = "windows"))))]
pub(crate) fn handle_opened_urls<R: Runtime>(app: &AppHandle<R>, urls: &[tauri::Url]) {
    if let Some(request) = route_opened_urls(&app.state::<AppState>(), urls) {
        handle(app, request);
    }
}

/// Resolves a forwarded path against the directory the second launch ran in.
///
/// An absolute path is already what the second launch meant and is handed on
/// exactly as it was typed — it is not normalized, so a `..` segment or a
/// symlinked prefix opens the file the user named rather than a rewritten path.
/// A launch that could not report its directory cannot identify relative paths.
/// Discard those arguments rather than opening a file relative to the primary.
fn resolve_forwarded_path(path: &str, working_directory: &str) -> Option<String> {
    if Path::new(path).is_absolute() {
        return Some(path.to_string());
    }
    if working_directory.is_empty() {
        log::warn!(
            "Ignoring relative second-launch path because its working directory is unavailable"
        );
        return None;
    }

    Path::new(working_directory)
        .join(path)
        .into_os_string()
        .into_string()
        .ok()
}

/// Whether this launch replaces a running instance rather than joining it.
///
/// An elevated relaunch is started while the process it replaces is still
/// shutting down, and only that process exiting releases the single-instance
/// lock. Routing the relaunch into the closing window would leave the user with
/// nothing on screen, so a launch carrying a restore ticket never registers the
/// handler.
pub(crate) fn is_replacement_launch(launch: &InitialLaunchArguments) -> bool {
    launch.elevation_restore.is_some()
}

/// The plugin that routes a second launch into the running instance.
///
/// It is registered before every other plugin: it detects the running instance
/// and exits while the app is still being built, which is what keeps a second
/// launch from showing the empty window `tauri.conf.json` declares before it
/// exits.
pub(crate) fn plugin<R: Runtime>() -> TauriPlugin<R> {
    tauri_plugin_single_instance::Builder::new()
        .callback(|app, arguments, working_directory| {
            handle(
                app,
                parse_forwarded_open_request(arguments, &working_directory),
            );
        })
        .build()
}

/// Opens the paths a second launch forwarded in the window that is running.
///
/// The window is raised for every forwarded launch, including one that carries
/// no paths at all: launching the app again is a request for the window that
/// already exists.
///
/// The paths are handed over before the window is told about them, so a launch
/// detected while the window is still loading is not announced into an empty
/// room: the window claims whatever is waiting when it mounts, and the
/// announcement only wakes a window that is already listening. The frontend then
/// opens what it claimed through the flow it uses for a file passed to the
/// running window, so a forwarded file lands in a tab and in Recent like any
/// other open.
fn handle<R: Runtime>(app: &AppHandle<R>, request: ForwardedOpenRequest) {
    if let Some(window) = app.get_webview_window("main") {
        // The window is where the file opens, so a window the user minimized or
        // hid is raised rather than left behind the app they just launched.
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }

    if request.paths.is_empty() {
        return;
    }

    match app.state::<AppState>().second_launch_paths.lock() {
        Ok(mut pending) => pending.extend(request.paths),
        Err(error) => {
            // Reporting the failure is all that is left: the paths have nowhere
            // else to wait, and opening them from here would bypass the window.
            log::error!("failed to hand forwarded file paths to the running window: {error}");
            return;
        }
    }

    if let Err(error) = app.emit(OPEN_EVENT, ()) {
        log::error!("failed to announce forwarded file paths to the running window: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    const EXECUTABLE: &str = r"C:\Program Files\CMTrace Open\CMTrace Open.exe";

    /// The plugin sends an empty directory when the second launch cannot
    /// report its cwd. Only absolute arguments remain usable in that case.
    const NO_WORKING_DIRECTORY: &str = "";

    fn absolute_fixture(path: &str) -> String {
        std::env::temp_dir()
            .join(path)
            .into_os_string()
            .into_string()
            .expect("absolute UTF-8 test fixture")
    }

    #[test]
    fn a_forwarded_launch_opens_the_path_that_follows_the_executable() {
        let path = absolute_fixture("ccmexec.log");
        let request = parse_forwarded_open_request(
            [EXECUTABLE.to_string(), path.clone()],
            NO_WORKING_DIRECTORY,
        );
        assert_eq!(request.paths, [path]);
    }

    #[test]
    fn a_forwarded_path_containing_spaces_survives_intact() {
        let path =
            absolute_fixture("Microsoft Intune Management Extension/IntuneManagementExtension.log");
        let request = parse_forwarded_open_request(
            [EXECUTABLE.to_string(), path.clone()],
            NO_WORKING_DIRECTORY,
        );
        assert_eq!(request.paths, [path]);
    }

    #[test]
    fn a_forwarded_launch_opens_every_path_it_carries() {
        let paths = ["ccmexec.log", "InventoryAgent.log", "PolicyAgent.log"].map(absolute_fixture);
        let request = parse_forwarded_open_request(
            std::iter::once(EXECUTABLE.to_string()).chain(paths.clone()),
            NO_WORKING_DIRECTORY,
        );
        assert_eq!(request.paths, paths);
    }

    #[test]
    fn a_relative_forwarded_path_resolves_against_the_launch_directory() {
        // `cmtraceopen relative.log` from another directory: the running window
        // has a working directory of its own, so the path has to be resolved
        // against the launch that carried it, not against the window.
        let launch_directory = std::env::temp_dir().join("second-launch-cwd");
        let relative = Path::new("Logs").join("ccmexec.log");

        let request = parse_forwarded_open_request(
            [
                EXECUTABLE.to_string(),
                relative.to_string_lossy().to_string(),
            ],
            launch_directory.to_string_lossy().as_ref(),
        );

        assert_eq!(request.paths.len(), 1);
        let resolved = PathBuf::from(&request.paths[0]);

        assert!(
            resolved.is_absolute(),
            "a forwarded relative path must be resolved before it is opened, got {resolved:?}",
        );
        assert!(resolved.starts_with(&launch_directory));
        assert!(resolved.ends_with(&relative));
        assert_ne!(resolved, relative);
    }

    #[test]
    fn an_absolute_forwarded_path_is_left_exactly_as_the_launch_typed_it() {
        let absolute = std::env::temp_dir()
            .join("second-launch-absolute")
            .join("ccmexec.log");

        let request = parse_forwarded_open_request(
            [
                EXECUTABLE.to_string(),
                absolute.to_string_lossy().to_string(),
            ],
            // A different directory: an absolute path never consults it.
            std::env::temp_dir()
                .join("unrelated-cwd")
                .to_string_lossy()
                .as_ref(),
        );

        assert_eq!(request.paths, [absolute.to_string_lossy()]);
    }

    #[test]
    fn a_forwarded_launch_without_paths_opens_nothing() {
        let bare_relaunch =
            parse_forwarded_open_request([EXECUTABLE].map(String::from), NO_WORKING_DIRECTORY);

        assert!(bare_relaunch.paths.is_empty());

        let no_arguments = parse_forwarded_open_request(Vec::<String>::new(), NO_WORKING_DIRECTORY);

        assert!(no_arguments.paths.is_empty());
    }

    #[test]
    fn a_forwarded_launch_never_opens_an_app_owned_option_as_a_path() {
        // A relaunch passes the app's own options. They are not evidence, and
        // forwarding one must never ask the running window to open a file.
        let id = crate::elevation::restore_ticket::new_ticket_id();
        let request = parse_forwarded_open_request(
            [
                EXECUTABLE.to_string(),
                format!("--elevation-restore={id}"),
                "--workspace=esp-diagnostics".to_string(),
            ],
            NO_WORKING_DIRECTORY,
        );

        assert!(request.paths.is_empty());
    }

    /// The mock runtime has no `main` window, which is the case this handoff
    /// exists for: the launch is detected while the window is still being
    /// created. Skipped on Windows, where a mock app statically anchors
    /// comctl32 v6 into the test binary, which has no v6 manifest.
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn a_forwarded_launch_hands_its_paths_over_once_before_any_window_exists() {
        let app = tauri::test::mock_builder()
            .manage(AppState::default())
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .expect("mock app");
        let app_handle = app.handle();

        let path = absolute_fixture("ime.log");
        handle(
            app_handle,
            parse_forwarded_open_request(
                [EXECUTABLE.to_string(), path.clone()],
                NO_WORKING_DIRECTORY,
            ),
        );

        let state = app.state::<AppState>();
        assert_eq!(state.take_second_launch_paths().expect("claim"), [path],);
        // The announcement wakes the window; a second claim finds nothing, so
        // the handoff itself cannot open the same file twice.
        assert!(state.take_second_launch_paths().expect("claim").is_empty());
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn a_forwarded_launch_without_paths_hands_nothing_over() {
        let app = tauri::test::mock_builder()
            .manage(AppState::default())
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .expect("mock app");

        handle(
            app.handle(),
            parse_forwarded_open_request([EXECUTABLE].map(String::from), NO_WORKING_DIRECTORY),
        );

        assert!(app
            .state::<AppState>()
            .take_second_launch_paths()
            .expect("claim")
            .is_empty());
    }

    #[test]
    fn an_elevated_relaunch_is_a_replacement_not_a_second_launch() {
        // The elevated process replaces the one that launched it while that
        // process is still shutting down, so suppressing it as a duplicate
        // would leave the user with no window at all.
        let id = crate::elevation::restore_ticket::new_ticket_id();
        let relaunch = crate::parse_initial_launch_arguments([
            format!("--elevation-restore={id}"),
            "--workspace=esp-diagnostics".to_string(),
        ]);

        assert!(is_replacement_launch(&relaunch));

        let association = crate::parse_initial_launch_arguments([r"C:\Logs\ime.log".to_string()]);

        assert!(!is_replacement_launch(&association));
    }
}

#[cfg(test)]
#[path = "single_instance.test.rs"]
mod unavailable_directory_tests;
