use app_lib::commands::file_ops::read_session_file;
use std::fs;

#[test]
fn read_session_file_consumes_exactly_one_leading_utf8_bom() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("saved.cmtrace");
    let read = || runtime.block_on(read_session_file(path.to_str().unwrap().to_owned()));
    let json = r#"{"version":1,"workspace":"log","tabs":[]}"#;
    let bom = "\u{feff}";
    for (prefix, retained) in [("", ""), (bom, ""), ("\u{feff}\u{feff}", bom)] {
        fs::write(&path, format!("{prefix}{json}")).unwrap();
        assert_eq!(read().unwrap(), format!("{retained}{json}"));
    }
    fs::write(&path, [0xef, 0xbb, 0xbf, 0xff]).unwrap();
    assert!(read().is_err());
    fs::write(&path, bom).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    assert!(read().is_err());
}
