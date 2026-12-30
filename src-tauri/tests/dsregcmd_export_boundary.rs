//! End-to-end guard for the dsregcmd IPC boundary (issue #556).
//!
//! The workspace copies what `analyze_dsregcmd` returns, so the command's
//! return value is the last place the guarantee can be observed before the
//! value reaches a clipboard. This test calls the command the way the frontend
//! does and asserts no planted identifier survives into the JSON it gets.
//!
//! The capture bundle's own disk writes are Windows-only, so they are not
//! exercised here; what they may contain is decided by the projection the
//! parser crate applies, which
//! `cmtraceopen-parser/tests/dsregcmd_export_boundary.rs` covers.

#![cfg(feature = "dsregcmd")]

use app_lib::commands::dsregcmd::analyze_dsregcmd;

// Synthetic values. Nothing here belongs to a real tenant, device or user.
const UPN: &str = "adele.vance@contoso.onmicrosoft.com";
const USER_SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";
const TENANT_ID: &str = "8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90";
const TENANT_DOMAIN: &str = "contoso.onmicrosoft.com";
const ON_PREM_DOMAIN: &str = "corp.contoso.com";
const DEVICE_ID: &str = "4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b";
const THUMBPRINT: &str = "8E1B0C4A5D6F70819A2B3C4D5E6F70819A2B3C4D";

const PLANTED_IDENTIFIERS: &[(&str, &str)] = &[
    ("user principal name", UPN),
    ("user SID", USER_SID),
    ("tenant id", TENANT_ID),
    ("tenant domain", TENANT_DOMAIN),
    ("on-premises domain", ON_PREM_DOMAIN),
    ("device id", DEVICE_ID),
    ("certificate thumbprint", THUMBPRINT),
];

const STATUS_CAPTURE: &str = r#"
 AzureAdJoined : YES
 DomainJoined : YES
 TenantId : 8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90
 TenantName : contoso.onmicrosoft.com
 DomainName : corp.contoso.com
 DeviceId : 4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b
 Thumbprint : 8E1B0C4A5D6F70819A2B3C4D5E6F70819A2B3C4D
 AzureAdPrt : YES
 AzureAdPrtAuthority : https://login.microsoftonline.com/8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90/
 User Identity : S-1-5-21-1111111111-2222222222-3333333333-1001
 DeviceAuthStatus : SUCCESS
 Server Message : AADSTS50126 Invalid username or password for adele.vance@contoso.onmicrosoft.com
"#;

fn ipc_json() -> String {
    // The command is async since the analysis moved to the blocking pool (issue
    // #627), so the way the frontend reaches it is through the runtime.
    let analysis =
        tauri::async_runtime::block_on(analyze_dsregcmd(STATUS_CAPTURE.to_string(), None))
            .expect("the dsregcmd capture analyzes as JSON");
    serde_json::to_string(&analysis).expect("a dsregcmd analysis serializes")
}

#[test]
fn the_ipc_analysis_carries_no_planted_identity() {
    let published = ipc_json();

    for (label, marker) in PLANTED_IDENTIFIERS {
        assert!(
            !published.contains(marker),
            "the analyzed value the workspace receives leaks the {label} ({marker})"
        );
    }
}

fn joined_status_with_mdm_urls() -> String {
    format!("{STATUS_CAPTURE} MdmUrl : https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc\n MdmComplianceUrl : https://portal.manage.microsoft.com/?portalAction=Compliance\n")
}

#[test]
fn imported_enterprise_mgmt_absence_requires_a_successful_query() {
    let bundle = tempfile::tempdir().unwrap();
    let evidence = bundle.path().join("evidence");
    let registry = evidence.join("registry");
    let tasks = evidence.join("scheduled-tasks");
    std::fs::create_dir_all(&registry).unwrap();
    std::fs::create_dir_all(&tasks).unwrap();
    let root = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Enrollments]\r\n";
    let export = registry.join("enrollments.reg");
    std::fs::write(&export, root).unwrap();
    let read = || {
        tauri::async_runtime::block_on(analyze_dsregcmd(
            joined_status_with_mdm_urls(),
            Some(bundle.path().to_str().unwrap().to_owned()),
        ))
        .unwrap()
    };
    let analyze = |artifact: &str| {
        std::fs::write(tasks.join("enterprise-mgmt-tasks.json"), artifact).unwrap();
        read()
    };
    for (artifact, expected) in [
        (None, None),
        (
            Some(r#"{"enterpriseMgmtGuids":[],"querySucceeded":true}"#),
            Some(false),
        ),
        (Some(r#"{"enterpriseMgmtGuids":[]}"#), None),
        (
            Some(r#"{"enterpriseMgmtGuids":[],"querySucceeded":true,"error":"Access denied"}"#),
            None,
        ),
        (
            Some(r#"{"enterpriseMgmtGuids":[],"querySucceeded":false}"#),
            None,
        ),
    ] {
        let result = artifact.map_or_else(read, analyze);
        let artifact = artifact.unwrap_or("absent");
        assert_eq!(result.derived.mdm_urls_present, Some(true), "{artifact}");
        assert_eq!(result.derived.mdm_enrolled, expected, "{artifact}");
        assert_eq!(
            result.derived.confirmed_enrollment_count,
            expected.map(|_| 0)
        );
        assert_eq!(
            result
                .diagnostics
                .iter()
                .any(|d| d.id == "enrollment-missing-on-joined"),
            expected == Some(false),
            "{artifact}"
        );
    }
    for (row, complete) in [
        (r#"@="""#, true),
        (r#""Value"="C:\\path with \"quotes\"""#, true),
        (r#"@="partial"#, false),
        (r#""Value"="partial"#, false),
        (r#""Value"="escaped\""#, false),
        (r#""Value"="#, false),
        (r#""UPN""#, false),
        (r#"@=hex:"#, true),
        (r#""Value"=dword:00000001"#, true),
        ("\"Value\"=hex(2):41,00,\\\r\n  00,00", true),
        (r#"@=hex:0"#, false),
        (r#""Value"=hex:01,"#, false),
        ("\"Value\"=hex:0,\\\r\n  01", false),
        (r#""Value"=dword:0000000"#, false),
        (r#""Value"=dword:0000000G"#, false),
    ] {
        std::fs::write(&export, format!("{root}{row}")).unwrap();
        let result = analyze(r#"{"enterpriseMgmtGuids":[],"querySucceeded":true}"#);
        assert_eq!(result.enrollment_evidence.is_some(), complete, "{row}");
        assert_eq!(
            result.derived.mdm_enrolled,
            complete.then_some(false),
            "{row}"
        );
        assert_eq!(
            result.derived.confirmed_enrollment_count,
            complete.then_some(0),
            "{row}"
        );
        let missing = result
            .diagnostics
            .iter()
            .any(|d| d.id == "enrollment-missing-on-joined");
        assert_eq!(missing, complete, "{row}");
    }
    std::fs::write(&export, root).unwrap();
    #[cfg(target_os = "windows")]
    {
        use app_lib::commands::dsregcmd::{load_dsregcmd_source, DsregcmdPathSourceKind};

        let output = evidence.join("command-output");
        let nested = bundle.path().join("other-device");
        std::fs::create_dir_all(&output).unwrap();
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(
            bundle.path().join("manifest.json"),
            r#"{"manifestPath":"manifest.json"}"#,
        )
        .unwrap();
        std::fs::write(
            tasks.join("enterprise-mgmt-tasks.json"),
            r#"{"enterpriseMgmtGuids":[],"querySucceeded":true}"#,
        )
        .unwrap();
        let status = output.join("dsregcmd-status.txt");
        let unrelated = output.join("other-device.txt");
        let nested_status = nested.join("dsregcmd-status.txt");
        let shadowed = bundle.path().join("dsregcmd-status.txt");
        let other = STATUS_CAPTURE.replace(DEVICE_ID, "11111111-2222-3333-4444-555555555555");
        assert_ne!(other, STATUS_CAPTURE);
        std::fs::write(&status, STATUS_CAPTURE).unwrap();
        for path in [&unrelated, &nested_status, &shadowed] {
            std::fs::write(path, &other).unwrap();
        }
        let forward_status = std::path::PathBuf::from(status.to_str().unwrap().replace('\\', "/"));
        use DsregcmdPathSourceKind::{File, Folder};
        for (kind, path, expected) in [
            (Folder, bundle.path(), Some(false)),
            (Folder, evidence.as_path(), Some(false)),
            (Folder, output.as_path(), Some(false)),
            (File, status.as_path(), Some(false)),
            (File, forward_status.as_path(), Some(false)),
            (File, unrelated.as_path(), None),
            (File, nested_status.as_path(), None),
            (File, shadowed.as_path(), None),
        ] {
            let source = load_dsregcmd_source(kind, path.to_str().unwrap().to_owned()).unwrap();
            let expected_input = if expected.is_some() {
                STATUS_CAPTURE
            } else {
                &other
            };
            assert_eq!(source.input, expected_input);
            let result = tauri::async_runtime::block_on(analyze_dsregcmd(
                source.input,
                source.bundle_path.clone(),
            ))
            .unwrap();
            assert_eq!(result.derived.mdm_enrolled, expected, "{path:?}");
            assert_eq!(
                result.derived.confirmed_enrollment_count,
                expected.map(|_| 0)
            );
            assert_eq!(
                source.bundle_path.as_deref().map(std::path::Path::new),
                expected.map(|_| bundle.path())
            );
            assert_eq!(
                result
                    .diagnostics
                    .iter()
                    .any(|d| d.id == "enrollment-missing-on-joined"),
                expected == Some(false)
            );
        }
        assert!(load_dsregcmd_source(Folder, nested.to_str().unwrap().to_owned()).is_err());
    }
    let entry = r#"[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Enrollments\{11111111-2222-3333-4444-555555555555}]
"EnrollmentState"=dword:00000001
"#;
    let matching_tasks = r#"{"enterpriseMgmtGuids":["{11111111-2222-3333-4444-555555555555}"]}"#;
    for (line, expected) in [
        (r#""EnrollmentState\""=dword:00000006"#, Some(true)),
        (r#""EnrollmentState\\"=dword:00000006"#, Some(true)),
        (r#""EnrollmentState\=dword:00000006"#, None),
        (r#""EnrollmentState\"=dword:00000006"#, None),
        (r#""EnrollmentState"=DwOrD:00000001"#, Some(true)),
        (r#""EnrollmentState=Backup"="6""#, Some(true)),
        (r#""EnrollmentState\""="6""#, Some(true)),
        (r#""EnrollmentState\"="6""#, None),
        (r#""EnrollmentState="6""#, None),
    ] {
        let other = entry.replace(r#""EnrollmentState"=dword:00000001"#, line);
        for body in [format!("{entry}{other}"), format!("{other}{entry}")] {
            std::fs::write(&export, format!("{root}\r\n{body}")).unwrap();
            let result = analyze(matching_tasks);
            let evidence = result.enrollment_evidence.unwrap();
            assert_eq!(evidence.enrollment_count, 1, "{body}");
            assert_eq!(
                evidence.enrollments[0].enrollment_state,
                expected.map(|_| 1),
                "{body}"
            );
            assert_eq!(result.derived.mdm_enrolled, expected, "{body}");
            assert_eq!(
                result.derived.confirmed_enrollment_count,
                Some(u32::from(expected.is_some())),
                "{body}"
            );
        }
    }
    let signed = entry.replace("00000001", "+0000001");
    let bare = signed.replace("dword:", "");
    let truncated = entry.replace("00000001", "0000001");
    for body in [
        truncated.clone(),
        format!("{entry}{truncated}"),
        format!("{truncated}{entry}"),
        signed.clone(),
        format!("{entry}{signed}"),
        format!("{signed}{entry}"),
        bare.clone(),
        format!("{entry}{bare}"),
        format!("{bare}{entry}"),
    ] {
        std::fs::write(&export, format!("{root}\r\n{body}")).unwrap();
        let result = analyze(matching_tasks);
        let evidence = result.enrollment_evidence.unwrap();
        assert_eq!(evidence.enrollment_count, 1, "{body}");
        assert_eq!(evidence.enrollments[0].enrollment_state, None, "{body}");
        assert_eq!(result.derived.mdm_enrolled, None, "{body}");
        assert_eq!(result.derived.confirmed_enrollment_count, Some(0), "{body}");
    }

    for (hive, expected) in [
        ("HKEY_CURRENT_USER", Some(false)),
        ("hkey_users", Some(false)),
        ("HKEY_CLASSES_ROOT", Some(false)),
        ("HKEY_CURRENT_CONFIG", Some(false)),
        ("HKEY_LOCAL_MACHIN", None),
        ("HKEY_LOCAL_MACHINEX", None),
    ] {
        let key = ENROLLMENTS.replacen("HKEY_LOCAL_MACHINE", hive, 1);
        let child = "00000000-aaaa-4444-bbbb-111111111111";
        std::fs::write(&export, format!("{root}\r\n[{key}\\{child}]\r\n")).unwrap();
        let result = analyze(r#"{"enterpriseMgmtGuids":[],"querySucceeded":true}"#);
        assert_eq!(result.derived.mdm_enrolled, expected, "{hive}");
        assert_eq!(
            result.derived.confirmed_enrollment_count,
            expected.map(|_| 0),
            "{hive}"
        );
        assert_eq!(
            result.enrollment_evidence.is_some(),
            expected.is_some(),
            "{hive}"
        );
        assert_eq!(
            result
                .diagnostics
                .iter()
                .any(|d| d.id == "enrollment-missing-on-joined"),
            expected == Some(false),
            "{hive}"
        );
    }

    for child in [
        r"\00000000-aaaa-4444-bbbb-111111111111",
        r"00000000-aaaa-4444-bbbb-111111111111\\FirstSync",
        r"Context\",
        "aAaAaAaG-1111-2222-3333-bBbBbBbBbBbB",
        "aAaAaAa\u{FF27}-1111-2222-3333-bBbBbBbBbBbB",
        "aAaAaAaA\u{FF0D}1111-2222-3333-bBbBbBbBbBbB",
        "aAaA\u{200b}aAaA-1111-2222-3333-bBbBbBbBbBbB",
        "\u{200b}aAaAaAaA-1111-2222-3333-bBbBbBbBbBbB",
        "aAaAaAaA-1111-2222-3333-bBbBbBbBbBbB\u{200b}",
        "\u{fffd}aAaAaAaA-1111-2222-3333-bBbBbBbBbBbB",
        "aAaAaAaA-1111-2222-3333-bBbBbBbBbBbB\u{fffd}",
        "aAaAaAaA-11G11-2222-3333-bBbBbBbBbBbB",
        "aAaA\u{200b}aAaA111122223333bBbBbBbBbBbB",
        "\u{200b}aAaAaAaA111122223333bBbBbBbBbBbB",
        "aAaAaAaA111122223333bBbBbBbBbBbB\u{200b}",
        "\u{fffd}aAaAaAaA111122223333bBbBbBbBbBbB",
        "aAaAaAaA111122223333bBbBbBbBbBbB\u{fffd}",
        "aAaAaAaA11G1122223333bBbBbBbBbBbB",
    ] {
        std::fs::write(&export, format!("{root}\r\n[{ENROLLMENTS}\\{child}]\r\n")).unwrap();
        let malformed = analyze(r#"{"enterpriseMgmtGuids":[],"querySucceeded":true}"#);
        assert!(malformed.enrollment_evidence.is_none(), "{child}");
        assert_eq!(malformed.derived.mdm_enrolled, None);
        assert_eq!(malformed.derived.confirmed_enrollment_count, None);
        assert!(!malformed
            .diagnostics
            .iter()
            .any(|d| d.id == "enrollment-missing-on-joined"));
    }

    let damaged = entry.replace(
        "{11111111-2222-3333-4444-555555555555}",
        "1111\u{200b}1111-2222-3333-4444-555555555555",
    );
    std::fs::write(&export, format!("{root}\r\n{damaged}")).unwrap();
    let unknown = analyze(matching_tasks);
    assert_eq!(unknown.derived.mdm_enrolled, None);
    assert_eq!(unknown.derived.confirmed_enrollment_count, None);
    assert!(unknown.enrollment_evidence.is_none());

    std::fs::write(export, format!("{root}\r\n{entry}")).unwrap();
    let matched = analyze(matching_tasks);
    assert_eq!(matched.derived.mdm_enrolled, Some(true));
    assert_eq!(matched.derived.confirmed_enrollment_count, Some(1));
    for artifact in [
        r#"{"enterpriseMgmtGuids":["{11111111-2222-3333-4444-555555555555}"],"querySucceeded":false}"#,
        r#"{"enterpriseMgmtGuids":["{11111111-2222-3333-4444-555555555555}"],"querySucceeded":null}"#,
        r#"{"enterpriseMgmtGuids":["{11111111-2222-3333-4444-555555555555}"],"error":"Access denied"}"#,
        r#"{"enterpriseMgmtGuids":["{11111111-2222-3333-4444-555555555555}"],"query_succeeded":false}"#,
    ] {
        let failed = analyze(artifact);
        assert!(failed.scheduled_task_evidence.is_none(), "{artifact}");
        assert_eq!(failed.derived.mdm_enrolled, None, "{artifact}");
        assert_eq!(
            failed.derived.confirmed_enrollment_count, None,
            "{artifact}"
        );
    }
}

fn assert_damaged_enrollment_header_is_unknown(previous: &str, artifact: &str) {
    let bundle = tempfile::tempdir().unwrap();
    let registry = bundle.path().join("evidence/registry");
    let tasks = bundle.path().join("evidence/scheduled-tasks");
    std::fs::create_dir_all(&registry).unwrap();
    std::fs::create_dir_all(&tasks).unwrap();
    let entry = format!("[{ENROLLMENTS}\\{DEVICE_ID}]\r\n\"EnrollmentState\"=dword:00000001\r\n");
    let damaged = entry.strip_prefix('[').unwrap();
    std::fs::write(
        registry.join("enrollments.reg"),
        format!("[{ENROLLMENTS}]\r\n{previous}{damaged}"),
    )
    .unwrap();
    std::fs::write(tasks.join("enterprise-mgmt-tasks.json"), artifact).unwrap();
    let result = tauri::async_runtime::block_on(analyze_dsregcmd(
        joined_status_with_mdm_urls(),
        Some(bundle.path().to_str().unwrap().to_owned()),
    ))
    .unwrap();
    assert_eq!(result.derived.mdm_urls_present, Some(true));
    assert_eq!(result.derived.mdm_enrolled, None);
    assert_eq!(result.derived.confirmed_enrollment_count, None);
    assert!(result.enrollment_evidence.is_none());
    assert!(!result
        .diagnostics
        .iter()
        .any(|d| d.id == "enrollment-missing-on-joined"));
}

#[test]
fn damaged_enrollment_header_cannot_establish_absence() {
    assert_damaged_enrollment_header_is_unknown(
        "",
        r#"{"enterpriseMgmtGuids":[],"querySucceeded":true}"#,
    );
}

#[test]
fn damaged_enrollment_header_cannot_assign_state_to_the_previous_key() {
    let previous = format!("[{ENROLLMENTS}\\{{11111111-2222-3333-4444-555555555555}}]\r\n");
    assert_damaged_enrollment_header_is_unknown(
        &previous,
        r#"{"enterpriseMgmtGuids":["{11111111-2222-3333-4444-555555555555}"]}"#,
    );
}

#[test]
fn joined_enrollment_header_cannot_establish_absence() {
    for previous in [
        r#""Note"="ok"["#,
        r#""Note"="ok""#,
        r#""EnrollmentState"=dword:00000001"#,
    ] {
        assert_damaged_enrollment_header_is_unknown(
            previous,
            r#"{"enterpriseMgmtGuids":[],"querySucceeded":true}"#,
        );
    }
}

#[test]
fn joined_enrollment_header_cannot_reassign_child_state() {
    let previous = format!("[{ENROLLMENTS}\\{{11111111-2222-3333-4444-555555555555}}]\r\n");
    assert_damaged_enrollment_header_is_unknown(
        &format!(r#"{previous}"Note"="ok"["#),
        r#"{"enterpriseMgmtGuids":["{11111111-2222-3333-4444-555555555555}"],"querySucceeded":true}"#,
    );
}

#[test]
fn joined_enrollment_header_after_metadata_cannot_establish_absence() {
    for metadata in [
        r"Status[Backup]",
        r"Status[HKEY_LOCAL_MACHINE]",
        r"Status[HKEY-LOCAL_MACHINE]",
        r"DeviceEnrollmentStatusBackupData",
        r"Status[Backup][HKEY_LOCAL_MACHINE]",
        r"TouchKey_Backup\Settings",
    ] {
        let body = format!(r"[{ENROLLMENTS}\{metadata}]");
        assert_eq!(enrollment_export(&body).unwrap().enrollment_count, 0);
    }
    for boundary in ["][", "] \t[", "]", "[", " \t[ ", " \t", ""] {
        assert_damaged_enrollment_header_is_unknown(
            &format!(r"[{ENROLLMENTS}\Status{boundary}"),
            r#"{"enterpriseMgmtGuids":[],"querySucceeded":true}"#,
        );
    }
}

#[test]
fn joined_enrollment_header_with_damaged_hive_prefix_cannot_establish_absence() {
    let suffix = ENROLLMENTS.strip_prefix("HKEY_LOCAL_MACHINE").unwrap();
    let metadata = format!(r"[{ENROLLMENTS}\Status[Backup]{suffix}]");
    assert_eq!(enrollment_export(&metadata).unwrap().enrollment_count, 0);

    let missing = format!(r"[{ENROLLMENTS}\Status][{suffix}\{DEVICE_ID}]");
    assert_eq!(enrollment_export(&missing), None, "{missing}");

    for hive in [
        "HKEYLOCAL_MACHINE",
        "KEY_LOCAL_MACHINE",
        "HKY_LOCAL_MACHINE",
    ] {
        let metadata = format!(r"[{ENROLLMENTS}\Status[Backup][{hive}]\Settings]");
        assert_eq!(enrollment_export(&metadata).unwrap().enrollment_count, 0);

        let root = ENROLLMENTS.replacen("HKEY_LOCAL_MACHINE", hive, 1);
        for boundary in ["][", "] \t[", "[", "]"] {
            let body = format!(r"[{ENROLLMENTS}\Status{boundary}{root}\{DEVICE_ID}]");
            assert_eq!(enrollment_export(&body), None, "{body}");
        }
    }
}

#[test]
fn joined_enrollment_header_with_truncated_hive_cannot_establish_absence() {
    let entry = format!(r"{ENROLLMENTS}\{DEVICE_ID}");
    for damaged in [
        entry.replacen("MACHINE", "MACHIN", 1),
        entry.replacen("HKEY_", "HKEY-", 1),
        entry.replacen("LOCAL_MACHINE", "", 1),
        "HKEY_".to_owned(),
        "HKEY_LOCAL_MACHINE".to_owned(),
    ] {
        let body = format!(r"[{ENROLLMENTS}\Status][{damaged}]");
        assert_eq!(enrollment_export(&body), None, "{body}");
    }
}

#[test]
fn joined_enrollment_header_after_unassigned_name_cannot_reassign_child_state() {
    let previous = format!("[{ENROLLMENTS}\\{{11111111-2222-3333-4444-555555555555}}]\r\n");
    for opener in ["[", ""] {
        assert_damaged_enrollment_header_is_unknown(
            &format!(r#"{previous}"UPN"{opener}"#),
            r#"{"enterpriseMgmtGuids":["{11111111-2222-3333-4444-555555555555}"],"querySucceeded":true}"#,
        );
    }
}

#[test]
fn joined_enrollment_header_inside_quoted_data_is_literal() {
    let header = format!(r"[{ENROLLMENTS}\{DEVICE_ID}]").replace('\\', r"\\");
    let body = format!(r#""Note"="ok]{header}""#);
    assert_eq!(enrollment_export(&body).unwrap().enrollment_count, 0);
    let metadata = format!(r"[{ENROLLMENTS}\Status[Backup]]");
    assert_eq!(enrollment_export(&metadata).unwrap().enrollment_count, 0);
}

fn enrollment_export(
    body: &str,
) -> Option<cmtraceopen_parser::dsregcmd::DsregcmdEnrollmentEvidence> {
    let bundle = tempfile::tempdir().unwrap();
    let registry = bundle.path().join("evidence").join("registry");
    std::fs::create_dir_all(&registry).unwrap();
    let export =
        format!("Windows Registry Editor Version 5.00\r\n\r\n[{ENROLLMENTS}]\r\n\r\n{body}");
    std::fs::write(registry.join("enrollments.reg"), export).unwrap();
    app_lib::dsregcmd::registry::load_enrollment_evidence(bundle.path())
}

const ENROLLMENTS: &str = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Enrollments";

#[test]
fn enrollment_export_rejects_malformed_guid_headers_without_losing_empty_root() {
    for child in ["", r"\Status", r"\Context", r"\Ownership", r"Backup\{1234}"] {
        let body = format!("[{ENROLLMENTS}{child}]");
        assert_eq!(enrollment_export(&body).unwrap().enrollment_count, 0);
    }
    for child in [
        format!("{{{DEVICE_ID}"),
        format!("{DEVICE_ID}}}"),
        DEVICE_ID[..DEVICE_ID.len() - 1].to_string(),
        DEVICE_ID.replace('-', ""),
        "aAaAaAaG-1111-2222-3333-bBbBbBbBbBbB".to_string(),
        "aAaAaAa\u{FF27}-1111-2222-3333-bBbBbBbBbBbB".to_string(),
        DEVICE_ID.replacen('-', "\u{FF0D}", 1),
        DEVICE_ID.replacen("4a1f", "4a\u{200b}1f", 1),
        DEVICE_ID.replacen("9b3d", "9bG3d", 1),
        DEVICE_ID
            .replace('-', "")
            .replacen("4a1f", "4a\u{200b}1f", 1),
        DEVICE_ID.replace('-', "").replacen("9b3d", "9bG3d", 1),
        DEVICE_ID.replace('-', "").replacen("9b3d", "9bGd", 1),
        "{1234}".to_string(),
    ] {
        let key = format!(r"[{ENROLLMENTS}\{child}]");
        assert_eq!(enrollment_export(&key), None, "{key}");
        let mixed = format!("[{ENROLLMENTS}\\{DEVICE_ID}]\r\n{key}");
        assert_eq!(enrollment_export(&mixed), None, "{mixed}");
    }
}

#[test]
fn missing_both_header_delimiters_cannot_reassign_enrollment_state() {
    let child = r"00000000-aaaa-4444-bbbb-111111111111";
    let previous = format!(r"[{ENROLLMENTS}\{DEVICE_ID}]");
    for prefix in ["", "!", "\u{fffd}", "]", "bad "] {
        for root in [
            ENROLLMENTS.to_owned(),
            ENROLLMENTS.to_ascii_lowercase(),
            ENROLLMENTS.replace('_', "-"),
            r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Enrollments".to_owned(),
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Other".to_owned(),
        ] {
            let damaged = format!("{prefix}{root}\\{child}\r\n\"EnrollmentState\"=dword:00000001");
            assert_eq!(enrollment_export(&format!("{previous}\r\n{damaged}")), None);
            assert_eq!(enrollment_export(&damaged), None);
        }
    }
    for valid in [
        format!(";!{ENROLLMENTS}\\{child}"),
        format!("#!{ENROLLMENTS}\\{child}"),
        format!("\"Note\"=\"!{ENROLLMENTS}\\{child}\""),
        format!("\"Note=Backup\"=\"!{ENROLLMENTS}\\{child}\""),
        format!("\"Note\\\"=Backup\" = \"!{ENROLLMENTS}\\{child}\""),
        format!("@=\"!{ENROLLMENTS}\\{child}\""),
    ] {
        let evidence = enrollment_export(&format!("{previous}\r\n{valid}")).unwrap();
        assert_eq!(evidence.enrollment_count, 1);
        assert_eq!(evidence.enrollments[0].enrollment_state, None);
    }
}

#[test]
fn quoted_backup_names_are_not_votes_for_the_active_enrollment() {
    let body = format!(
        r#"[{ENROLLMENTS}\{DEVICE_ID}]
"EnrollmentState"=dword:00000001
"EnrollmentState=Backup"="note"
"ProviderID"="expected"
"ProviderID=Old"="other"
"UPN"="sample@example.test"
"UPN=Old"="another@example.test"
"#
    );
    let evidence = enrollment_export(&body).unwrap();
    let record = &evidence.enrollments[0];
    assert_eq!(record.enrollment_state, Some(1));
    assert_eq!(record.provider_id.as_deref(), Some("expected"));
    assert_eq!(record.upn.as_deref(), Some("sample@example.test"));
}

#[test]
fn damaged_enrollment_opener_cannot_bind_a_child_state_to_a_prior_key() {
    let previous = format!(r"[{ENROLLMENTS}\{DEVICE_ID}]");
    let child = r"00000000-aaaa-4444-bbbb-111111111111";
    for opener in ["\0", "!", "\u{fffd}", "[[", "[ ", "[!"] {
        let damaged =
            format!("{opener}{ENROLLMENTS}\\{child}]\r\n\"EnrollmentState\"=dword:00000001");
        for prefix in ["", previous.as_str()] {
            assert_eq!(
                enrollment_export(&format!("{prefix}\r\n{damaged}")),
                None,
                "{opener:?}"
            );
        }
    }
}

#[test]
fn registry_snapshot_keeps_a_value_whose_name_ends_in_an_escaped_quote() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snapshot.reg");
    let body = r#"[HKEY_LOCAL_MACHINE\SOFTWARE\Test]
"TenantName\""="Contoso"
"#;
    std::fs::write(&path, body).unwrap();
    let summary = app_lib::dsregcmd::registry::inspect_registry_snapshot_file(&path).unwrap();
    assert_eq!(summary.value_count, 1);
    assert_eq!(summary.keys[0].values[0].value, "Contoso");
}

#[test]
fn enrollment_export_malformed_state_names_leave_the_state_unknown() {
    let bare = format!("[{ENROLLMENTS}\\{DEVICE_ID}]\r\n\"EnrollmentState\"=dword:00000001\r\n");
    let braced = bare.replace(DEVICE_ID, &format!("{{{DEVICE_ID}}}"));
    for (valid, other) in [(&bare, &braced), (&braced, &bare)] {
        let control = enrollment_export(valid).unwrap();
        assert_eq!(control.enrollments[0].enrollment_state, Some(1));
        for replacement in ["\"dword:00000000", " dword:00000000"] {
            let damaged = other.replace("\"=dword:00000001", replacement);
            for body in [format!("{valid}{damaged}"), format!("{damaged}{valid}")] {
                let evidence = enrollment_export(&body).unwrap();
                assert_eq!(evidence.enrollments[0].enrollment_state, None, "{body}");
            }
        }
        for name in [
            "\"EnrollmentState",
            "EnrollmentState\"",
            "\"\"EnrollmentState\"\"",
            "EnrollmentState",
            r#"\"EnrollmentState\""#,
            r#"\\EnrollmentState\\"#,
        ] {
            let malformed = other.replace("\"EnrollmentState\"", name);
            for body in [
                format!("{valid}{malformed}"),
                format!("{malformed}{valid}"),
                malformed,
            ] {
                let evidence = enrollment_export(&body).unwrap();
                assert_eq!(evidence.enrollment_count, 1, "{body}");
                assert_eq!(evidence.enrollments[0].enrollment_state, None, "{body}");
            }
        }
    }
}

#[test]
fn enrollment_export_unterminated_quoted_identifiers_are_unknown() {
    let key = format!(r"[{ENROLLMENTS}\{DEVICE_ID}]");
    for (name, value) in [("ProviderID", "MS DM Server"), ("UPN", UPN)] {
        let body = format!("{key}\r\n\"EnrollmentState\"=dword:00000001\r\n\"{name}\"=\"{value}");
        let evidence = enrollment_export(&body).unwrap();
        assert_eq!(evidence.enrollment_count, 1);
        let entry = &evidence.enrollments[0];
        assert_eq!(entry.enrollment_state, Some(1));
        assert_eq!(entry.provider_id, None, "{name}");
        assert_eq!(entry.upn, None, "{name}");
    }
}

#[test]
fn enrollment_export_malformed_duplicate_clears_only_the_affected_identifier() {
    let key = format!(r"[{ENROLLMENTS}\{DEVICE_ID}]");
    let known = format!(
        "{key}\r\n\"EnrollmentState\"=dword:00000001\r\n\"UPN\"=\"{UPN}\"\r\n\"ProviderID\"=\"MS DM Server\"\r\n"
    );
    for (name, upn, provider) in [
        ("UPN", None, Some("MS DM Server")),
        ("ProviderID", Some(UPN), None),
    ] {
        let cut = format!("{key}\r\n\"{name}\"\r\n");
        for body in [format!("{known}{cut}"), format!("{cut}{known}")] {
            let evidence = enrollment_export(&body).unwrap();
            assert_eq!(evidence.enrollment_count, 1);
            let entry = &evidence.enrollments[0];
            assert_eq!(entry.enrollment_state, Some(1));
            assert_eq!(entry.upn.as_deref(), upn, "{name}");
            assert_eq!(entry.provider_id.as_deref(), provider, "{name}");
        }
    }
}

#[cfg(any(unix, windows))]
#[test]
fn redirected_evidence_cannot_establish_a_negative_enrollment() {
    for directory in ["evidence", "evidence/registry", "evidence/scheduled-tasks"] {
        let bundle = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let root = bundle.path();
        let registry = root.join("evidence/registry");
        let tasks = root.join("evidence/scheduled-tasks");
        std::fs::create_dir_all(&registry).unwrap();
        std::fs::create_dir_all(&tasks).unwrap();
        std::fs::write(
            registry.join("enrollments.reg"),
            format!("[{ENROLLMENTS}]\r\n"),
        )
        .unwrap();
        std::fs::write(
            tasks.join("enterprise-mgmt-tasks.json"),
            r#"{"enterpriseMgmtGuids":[],"querySucceeded":true}"#,
        )
        .unwrap();
        let analyze = || {
            tauri::async_runtime::block_on(analyze_dsregcmd(
                STATUS_CAPTURE.to_owned(),
                Some(root.to_string_lossy().into_owned()),
            ))
            .unwrap()
        };
        assert_eq!(analyze().derived.mdm_enrolled, Some(false));
        let link: std::path::PathBuf = root.join(directory).components().collect();
        let target = other.path().join("foreign");
        std::fs::rename(&link, &target).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).unwrap();
        #[cfg(windows)]
        assert!(std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap()
            .status
            .success());
        let result = analyze();
        assert_eq!(result.derived.mdm_enrolled, None, "{directory}");
        assert_eq!(result.derived.confirmed_enrollment_count, None);
        assert!(!result
            .diagnostics
            .iter()
            .any(|d| d.id == "enrollment-missing-on-joined"));
    }
}

fn registry_with_invalid_utf16(file: &str, body: &str) -> tempfile::TempDir {
    let bundle = tempfile::tempdir().unwrap();
    let registry = bundle.path().join("evidence/registry");
    std::fs::create_dir_all(&registry).unwrap();
    let prefix = format!(
        "\u{feff}Windows Registry Editor Version 5.00\r\n\r\n{body}\r\n\"TenantName\"=\"Contoso"
    );
    let bytes = prefix
        .encode_utf16()
        .chain([0xd800])
        .chain("\"\r\n".encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    std::fs::write(registry.join(file), bytes).unwrap();
    bundle
}

const POLICY_FILE: &str = "hklm-microsoft-policies.reg";
const POLICY: &str = "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Policies\\PassportForWork]\r\n\"UsePassportForWork\"=dword:00000001";

#[test]
fn invalid_utf16_preserves_preview_of_unrelated_dword() {
    let bundle = registry_with_invalid_utf16(POLICY_FILE, POLICY);
    let path = bundle.path().join("evidence/registry").join(POLICY_FILE);
    let preview = app_lib::dsregcmd::registry::inspect_registry_snapshot_file(&path).unwrap();
    assert!(preview
        .keys
        .iter()
        .flat_map(|key| &key.values)
        .any(|value| value.name == "usepassportforwork" && value.value == "0x00000001 (1)"));
}

#[test]
fn invalid_utf16_preserves_unrelated_whfb_policy() {
    let bundle = registry_with_invalid_utf16(POLICY_FILE, POLICY);
    let policy = app_lib::dsregcmd::registry::load_whfb_policy_evidence(bundle.path());
    assert_eq!(policy.policy_enabled.display_value, Some(true));
}

#[test]
fn invalid_utf16_does_not_establish_empty_enrollment() {
    let bundle = registry_with_invalid_utf16("enrollments.reg", &format!("[{ENROLLMENTS}]"));
    assert_eq!(
        app_lib::dsregcmd::registry::load_enrollment_evidence(bundle.path()),
        None
    );
}

#[test]
fn the_ipc_analysis_still_carries_the_diagnosis() {
    let published = ipc_json();

    assert!(
        published.contains("AADSTS50126"),
        "over-masking: the diagnostic error code was lost from the IPC value"
    );
}
