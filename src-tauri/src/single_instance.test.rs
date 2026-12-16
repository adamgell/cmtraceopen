use super::parse_forwarded_open_request;
use tauri::Url;

#[test]
fn unavailable_directory_keeps_only_absolute_arguments() {
    let absolute = std::env::temp_dir().join("second launch absolute.log");
    let absolute = absolute.to_str().expect("absolute UTF-8 test path");
    let request = parse_forwarded_open_request(
        ["cmtrace-open", "relative file.log", absolute, "other.log"].map(String::from),
        "",
    );
    assert_eq!(request.paths, [absolute]);
}

#[test]
fn unavailable_directory_rejects_all_relative_arguments() {
    let request = parse_forwarded_open_request(
        ["cmtrace-open", "relative file.log", "nested/other.log"].map(String::from),
        "",
    );
    assert!(request.paths.is_empty());
}

#[test]
fn known_directory_resolves_relative_arguments() {
    let directory = std::env::temp_dir().join("second launch directory");
    let request = parse_forwarded_open_request(
        ["cmtrace-open", "relative file.log"].map(String::from),
        directory.to_str().expect("absolute UTF-8 test directory"),
    );
    assert_eq!(
        request.paths,
        [directory
            .join("relative file.log")
            .to_str()
            .expect("absolute UTF-8 test path")]
    );
}

#[test]
fn macos_document_open_decodes_only_local_file_urls_in_order() {
    let directory = std::path::Path::new(if cfg!(windows) { r"C:\Logs" } else { "/tmp" });
    let first = directory.join("second launch #東京.log");
    let second = directory.join("ime.log");
    let urls = [
        Url::from_file_path(&first).expect("first local file URL"),
        Url::parse("cmtrace:///C:/Logs/other.log").expect("non-file URL"),
        Url::parse("file://server.invalid/share/other.log").expect("remote file URL"),
        Url::from_file_path(&second).expect("second local file URL"),
    ];

    let request = super::parse_opened_urls(&urls);
    assert_eq!(
        request.paths,
        [
            first.to_str().expect("first UTF-8 path"),
            second.to_str().expect("second UTF-8 path"),
        ]
    );
}

#[test]
fn macos_document_open_distinguishes_an_empty_startup_from_a_claimed_startup() {
    let state = super::AppState::default();
    let mut slot = state.initial_file_paths.lock().expect("startup slot");
    let unclaimed = std::mem::take(&mut *slot);
    assert_ne!(
        unclaimed, *slot,
        "an empty startup must still record that the frontend claimed it"
    );
}

#[test]
fn macos_document_open_forwards_only_the_selection_after_the_startup_claim() {
    let state = super::AppState::default();
    let directory = std::path::Path::new(if cfg!(windows) { r"C:\Logs" } else { "/tmp" });
    let url = |name: &str| Url::from_file_path(directory.join(name)).expect("file URL");
    let path = |name: &str| {
        directory
            .join(name)
            .to_str()
            .expect("UTF-8 path")
            .to_owned()
    };
    let cold = ["second launch #東京.log", "ime.log"];
    let warm = ["relative file.log", "other.log"];

    assert!(super::route_opened_urls(&state, &cold.map(url)).is_none());
    assert_eq!(
        state.take_initial_file_paths().expect("startup claim"),
        cold.map(path)
    );
    let forwarded = super::route_opened_urls(&state, &warm.map(url)).expect("warm selection");
    assert_eq!(forwarded.paths, warm.map(path));
    assert!(state.take_initial_file_paths().expect("reclaim").is_empty());
}

#[cfg(not(target_os = "windows"))]
#[test]
fn macos_document_open_routes_two_files_by_startup_claim_without_a_window() {
    use super::AppState;
    use crate::commands::file_ops::get_initial_file_paths;
    use tauri::Manager;

    let app = tauri::test::mock_builder()
        .manage(AppState::default())
        .build(tauri::test::mock_context(tauri::test::noop_assets()))
        .expect("mock app");
    let cold = ["/tmp/second launch #東京.log", "/tmp/ime.log"];
    let warm = ["/tmp/relative file.log", "/tmp/other.log"];
    let file_url = |path: &str| Url::from_file_path(path).expect("local file URL");
    let startup = || get_initial_file_paths(app.state::<AppState>()).expect("startup claim");
    let forwarded = || {
        app.state::<AppState>()
            .take_second_launch_paths()
            .expect("forwarded claim")
    };

    super::handle_opened_urls(app.handle(), &cold.map(file_url));
    assert_eq!(startup(), cold);
    assert!(forwarded().is_empty());

    super::handle_opened_urls(app.handle(), &warm.map(file_url));
    assert!(startup().is_empty());
    assert_eq!(forwarded(), warm);
    assert!(forwarded().is_empty());
}
