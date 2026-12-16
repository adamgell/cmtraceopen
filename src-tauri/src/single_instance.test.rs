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

#[cfg(not(target_os = "windows"))]
#[test]
fn macos_document_open_queues_the_decoded_path_once_before_a_window_exists() {
    use super::AppState;
    use tauri::Manager;

    let app = tauri::test::mock_builder()
        .manage(AppState::default())
        .build(tauri::test::mock_context(tauri::test::noop_assets()))
        .expect("mock app");
    let path = std::env::temp_dir().join("second launch #東京.log");
    let url = Url::from_file_path(&path).expect("local file URL");
    super::handle_opened_urls(app.handle(), &[url]);

    let state = app.state::<AppState>();
    assert_eq!(
        state.take_second_launch_paths().expect("claim"),
        [path.to_str().expect("absolute UTF-8 test path")]
    );
    assert!(state.take_second_launch_paths().expect("claim").is_empty());
}
