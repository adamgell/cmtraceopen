#![cfg(feature = "dsregcmd")]

use app_lib::dsregcmd::registry::load_enrollment_evidence;

#[test]
fn enrollments_export_joined_headers_without_closing_bracket_are_inconclusive() {
    let root = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Enrollments";
    let guid = "{AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB}";
    let intact = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[{root}]\r\n\r\n[{root}\\Context]\r\n[{root}\\{guid}]\r\n"
    );
    let bundle = tempfile::tempdir().unwrap();
    let registry = bundle.path().join("evidence").join("registry");
    std::fs::create_dir_all(&registry).unwrap();
    let read = |text: &str| {
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        std::fs::write(registry.join("enrollments.reg"), bytes).unwrap();
        load_enrollment_evidence(bundle.path())
    };

    let evidence = read(&intact).expect("intact export");
    assert_eq!(evidence.enrollment_count, 1);
    assert_eq!(evidence.enrollments[0].guid.as_deref(), Some(guid));

    let damaged = intact.replacen("Context]\r\n[", "Context[", 1);
    assert_eq!(read(&damaged), None);

    let bare = "AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB";
    let joined = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[{root}]\r\n\r\n[{root}\\{bare}[HKEY_LOCAL_MACHINE\\Settings]\r\n"
    );
    assert_eq!(read(&joined), None);

    let metadata = format!("{intact}[{root}\\Context[HKEY_LOCAL_MACHINE\\Settings]\r\n");
    let evidence = read(&metadata).expect("literal bracket in metadata");
    assert_eq!(evidence.enrollment_count, 1);
    assert_eq!(evidence.enrollments[0].guid.as_deref(), Some(guid));
}
