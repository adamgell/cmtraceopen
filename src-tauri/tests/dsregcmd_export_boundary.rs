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
    let analyze = |artifact: &str| {
        std::fs::write(tasks.join("enterprise-mgmt-tasks.json"), artifact).unwrap();
        tauri::async_runtime::block_on(analyze_dsregcmd(
            STATUS_CAPTURE.to_owned(),
            Some(bundle.path().to_str().unwrap().to_owned()),
        ))
        .unwrap()
    };
    for (artifact, expected) in [
        (
            r#"{"enterpriseMgmtGuids":[],"querySucceeded":true}"#,
            Some(false),
        ),
        (r#"{"enterpriseMgmtGuids":[]}"#, None),
        (r#"{"enterpriseMgmtGuids":[],"querySucceeded":false}"#, None),
    ] {
        let result = analyze(artifact);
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
    std::fs::write(export, format!("{root}\r\n{entry}")).unwrap();
    let matched = analyze(r#"{"enterpriseMgmtGuids":["{11111111-2222-3333-4444-555555555555}"]}"#);
    assert_eq!(matched.derived.mdm_enrolled, Some(true));
    assert_eq!(matched.derived.confirmed_enrollment_count, Some(1));
    for artifact in [
        r#"{"enterpriseMgmtGuids":["{11111111-2222-3333-4444-555555555555}"],"querySucceeded":false}"#,
        r#"{"enterpriseMgmtGuids":["{11111111-2222-3333-4444-555555555555}"],"querySucceeded":null}"#,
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

#[test]
fn the_ipc_analysis_still_carries_the_diagnosis() {
    let published = ipc_json();

    assert!(
        published.contains("AADSTS50126"),
        "over-masking: the diagnostic error code was lost from the IPC value"
    );
}
