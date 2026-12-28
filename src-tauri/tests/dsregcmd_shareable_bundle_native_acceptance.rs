//! Acceptance for the DsRegCmd shareable bundle from issue #628.
//!
//! The ignored test captures, exports, and reopens a bundle through the
//! desktop commands on an identity-bearing Windows lab host. Run it with
//! cargo test --locked -p cmtrace-open --test dsregcmd_shareable_bundle_native_acceptance
//! and pass --ignored --nocapture to the test harness.
//! The report contains only fixed labels, counts, and booleans.

#[cfg(feature = "dsregcmd")]
use app_lib::commands::dsregcmd::DsregcmdExportExpectation;

#[cfg(feature = "dsregcmd")]
fn analyzed_expectation(
    root: &str,
    raw_input: String,
    evidence_file_path: String,
) -> DsregcmdExportExpectation {
    use app_lib::commands::dsregcmd::analyze_dsregcmd;

    let analysis =
        tauri::async_runtime::block_on(analyze_dsregcmd(raw_input.clone(), Some(root.to_owned())))
            .unwrap_or_else(|_| panic!("analyze the source before export"));
    DsregcmdExportExpectation {
        raw_input,
        evidence_file_path,
        result: serde_json::to_value(analysis)
            .unwrap_or_else(|_| panic!("serialize the displayed analysis")),
    }
}

#[cfg(feature = "dsregcmd")]
fn fixture_expectation(root: &std::path::Path) -> DsregcmdExportExpectation {
    let nested = root.join("evidence/command-output/dsregcmd-status.txt");
    let selected = if nested.try_exists().expect("check synthetic status") {
        nested
    } else {
        root.join("dsregcmd-status.txt")
    };
    analyzed_expectation(
        root.to_str().expect("synthetic bundle path"),
        std::fs::read_to_string(&selected).expect("read selected synthetic status"),
        selected
            .to_str()
            .expect("synthetic evidence path")
            .to_owned(),
    )
}

#[cfg(feature = "dsregcmd")]
#[test]
fn shareable_export_masks_a_tenant_guid_found_only_in_the_joininfo_key() {
    use app_lib::commands::dsregcmd::export_dsregcmd_shareable_bundle;
    use std::{fs, path::Path};

    const TENANT: &str = "8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90";
    const REGISTRY: &str = "evidence/registry/cdj-joininfo.reg";
    let bundle = tempfile::tempdir().expect("synthetic bundle");
    let destination = tempfile::tempdir().expect("synthetic destination");
    let root = bundle.path();
    fs::write(root.join("manifest.json"), "{}").expect("synthetic manifest");
    fs::write(
        root.join("dsregcmd-status.txt"),
        "\n AzureAdJoined : YES\n DomainJoined : YES\n",
    )
    .expect("status without tenant fields");
    fs::create_dir_all(root.join("evidence/registry")).expect("registry folder");
    let original = root.join(REGISTRY);
    let registry = format!(
        "Windows Registry Editor Version 5.00\n\n\
         [HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\CloudDomainJoin\\JoinInfo\\{TENANT}]\n"
    );
    fs::write(&original, registry).expect("synthetic JoinInfo export");
    let before = fs::read_to_string(&original).expect("read original JoinInfo");
    assert!(before.contains(TENANT));

    let exported = tauri::async_runtime::block_on(export_dsregcmd_shareable_bundle(
        root.to_string_lossy().into_owned(),
        destination.path().to_string_lossy().into_owned(),
        fixture_expectation(root),
    ))
    .expect("export synthetic bundle");
    assert_eq!(
        fs::read(&original).expect("reread original"),
        before.as_bytes()
    );
    let projected = fs::read_to_string(Path::new(&exported.bundle_path).join(REGISTRY))
        .expect("export must retain JoinInfo evidence");
    assert!(projected.contains(r"\CloudDomainJoin\JoinInfo\"));
    assert!(
        !projected.to_ascii_lowercase().contains(TENANT),
        "the shareable JoinInfo key exposes the registry-only tenant GUID"
    );
}

#[cfg(feature = "dsregcmd")]
mod joininfo_controls {
    use app_lib::commands::dsregcmd::export_dsregcmd_shareable_bundle;
    use std::{fs, path::Path};

    const ROOT: &str = r"hklm\system\CurrentControlSet\Control\CloudDomainJoin\JOININFO";
    const GUID: &str = "8F9B2B41-1C0D-4F3A-9A1B-7D2E5C6F8A90";
    const OTHER: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const THUMBPRINT: &str = "8E1B0C4A5D6F70819A2B3C4D5E6F70819A2B3C4D";
    const REGISTRY: &str = "evidence/registry/other.REG";

    fn project(headers: &str) -> Option<String> {
        project_registry(REGISTRY, headers.as_bytes())
    }

    fn project_registry(relative_path: &str, bytes: &[u8]) -> Option<String> {
        project_artifact("AzureAdJoined : NO\n", relative_path, bytes)
    }

    pub(super) fn project_artifact(
        status: &str,
        relative_path: &str,
        bytes: &[u8],
    ) -> Option<String> {
        let bundle = tempfile::tempdir().expect("synthetic bundle");
        let destination = tempfile::tempdir().expect("synthetic destination");
        let root = bundle.path();
        fs::write(root.join("manifest.json"), "{}").expect("manifest");
        fs::write(root.join("dsregcmd-status.txt"), status).expect("status");
        let artifact = root.join(relative_path);
        fs::create_dir_all(artifact.parent().expect("artifact parent")).expect("artifact folder");
        fs::write(artifact, bytes).expect("synthetic artifact");
        let result = tauri::async_runtime::block_on(export_dsregcmd_shareable_bundle(
            root.to_string_lossy().into_owned(),
            destination.path().to_string_lossy().into_owned(),
            super::fixture_expectation(root),
        ));
        let Ok(exported) = result else {
            assert!(fs::read_dir(destination.path())
                .expect("destination")
                .next()
                .is_none());
            return None;
        };
        Some(
            fs::read_to_string(Path::new(&exported.bundle_path).join(relative_path))
                .expect("registry evidence"),
        )
    }

    #[test]
    fn both_status_files_protect_unlabelled_tenant_ids_in_notes() {
        const PRIMARY: &str = "evidence/command-output/dsregcmd-status.txt";
        const NOTES: &str = "evidence/notes.txt";
        const UNRELATED: &str = "4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b";
        const FALLBACK: &str = "dsregcmd-status.txt";
        for fallback in [FALLBACK, "DSREGCMD-STATUS.TXT"] {
            let bundle = tempfile::tempdir().unwrap();
            let destination = tempfile::tempdir().unwrap();
            let root = bundle.path();
            fs::create_dir_all(root.join("evidence/command-output")).unwrap();
            fs::write(root.join("manifest.json"), "{}").unwrap();
            let raw = [
                (PRIMARY, format!("AzureAdJoined : YES\nTenantId : {GUID}\n")),
                (
                    fallback,
                    format!("AzureAdJoined : YES\nTenantId : {OTHER}\n"),
                ),
                (NOTES, format!("{GUID} {OTHER} {UNRELATED}\n")),
            ];
            for (path, text) in &raw {
                fs::write(root.join(path), text).unwrap();
            }
            let resolves = root.join(FALLBACK).try_exists().unwrap();
            let result = tauri::async_runtime::block_on(export_dsregcmd_shareable_bundle(
                root.to_string_lossy().into_owned(),
                destination.path().to_string_lossy().into_owned(),
                super::fixture_expectation(root),
            ));
            for (path, original) in &raw {
                assert_eq!(fs::read(root.join(path)).unwrap(), original.as_bytes());
            }
            if !resolves {
                assert!(matches!(
                    result,
                    Err(app_lib::error::AppError::InvalidInput(_))
                ));
                assert_eq!(fs::read_dir(destination.path()).unwrap().count(), 0);
                continue;
            }
            let exported = result.expect("export both status files");
            let published = Path::new(&exported.bundle_path);
            assert!(fs::read_dir(published)
                .unwrap()
                .any(|entry| entry.unwrap().file_name() == FALLBACK));
            for path in [PRIMARY, FALLBACK, NOTES] {
                let text = fs::read_to_string(published.join(path)).unwrap();
                assert!(!text.to_ascii_uppercase().contains(GUID), "{path}");
                assert!(!text.to_ascii_lowercase().contains(OTHER), "{path}");
                if path == NOTES {
                    assert_eq!(text.matches("[tenant:").count(), 2, "{fallback}");
                    assert!(text.contains(UNRELATED));
                } else {
                    assert!(text.contains("AzureAdJoined : YES"));
                }
            }
        }
    }

    #[test]
    fn shareable_status_masks_a_wrapped_short_domain() {
        const STATUS: &str = "evidence/command-output/dsregcmd-status.txt";
        for value in ["abc", "\r\n  abc"] {
            let status =
                format!("AzureAdJoined : YES\r\nDomainName : {value}\r\nDomainJoined : YES\r\n");
            let published = project_artifact("AzureAdJoined : YES\n", STATUS, status.as_bytes())
                .expect("export synthetic status");
            assert!(published.contains("AzureAdJoined : YES"));
            assert!(published.contains("DomainJoined : YES"));
            assert!(!published
                .lines()
                .any(|line| line.trim_end().ends_with("abc")));
            assert!(published.contains("[tenant:"));
        }
    }

    #[test]
    fn shareable_status_masks_wrapped_identities_like_inline_fields() {
        let mut failures = Vec::new();
        for path in [
            "dsregcmd-status.txt",
            "evidence/command-output/dsregcmd-status.txt",
        ] {
            for (label, value) in [
                ("TenantName", "Acme".to_owned()),
                ("UserIdentity", "abc".to_owned()),
                ("TenantId", format!("{{ {GUID} }}")),
                ("DeviceId", format!("{{ {OTHER} }}")),
            ] {
                let field = format!("{label} :");
                let status = format!(
                    "AzureAdJoined : YES\r\n{field} {value}\r\n{field}\r\n  {value}\r\nDomainJoined : YES\r\nServer Message : Acme abc\r\n"
                );
                let text = project_artifact("AzureAdJoined : YES\n", path, status.as_bytes())
                    .expect("export synthetic status");
                let body = text
                    .strip_prefix("AzureAdJoined : YES\r\n")
                    .and_then(|s| {
                        s.strip_suffix("DomainJoined : YES\r\nServer Message : Acme abc\r\n")
                    })
                    .expect("preserve adjacent join facts and ordinary short prose");
                let (inline, wrapped) = body
                    .strip_prefix(field.as_str())
                    .and_then(|s| s.split_once(field.as_str()))
                    .expect("retain both field labels");
                let inline = inline.trim();
                let masked =
                    inline.starts_with('[') && inline.ends_with(']') && inline.contains(':');
                if !masked || wrapped.trim() != inline {
                    failures.push((path, label, masked));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "path, field, inline masked: {failures:?}"
        );
    }

    fn project_scp(input: &serde_json::Value) -> serde_json::Value {
        let text = project_artifact(
            "AzureAdJoined : NO\n",
            "evidence/connectivity/scp-query.json",
            &serde_json::to_vec(input).unwrap(),
        )
        .expect("export synthetic SCP query");
        serde_json::from_str(&text).unwrap()
    }

    fn tenant_token(value: &str) -> bool {
        value
            .strip_prefix("[tenant:")
            .and_then(|s| s.strip_suffix(']'))
            .is_some_and(|s| s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    }

    #[test]
    fn shareable_scp_masks_short_typed_values_only() {
        let mut expected = serde_json::json!({
            "scpFound": true, "tenantDomain": "LAB", "azureadId": "abc",
            "keywords": ["LAB and abc remain ordinary prose"],
            "domainController": null, "error": null
        });
        let actual = project_scp(&expected);
        let masked = ["tenantDomain", "azureadId"].map(|key| {
            expected[key] = actual[key].clone();
            tenant_token(actual[key].as_str().unwrap())
        });
        assert_eq!(masked, [true, true]);
        assert_eq!(actual, expected);
    }

    #[test]
    fn shareable_scp_masks_superseded_keyword_values() {
        let mut expected = serde_json::json!({
            "scpFound": true, "tenantDomain": "contoso.com", "azureadId": OTHER,
            "keywords": ["azureADName:LAB", format!("azureADId:{GUID}"),
                "LAB remains available", "azureADName:contoso.com", format!("azureADId:{OTHER}")],
            "domainController": null, "error": null
        });
        let actual = project_scp(&expected);
        let masked = [(0, "azureADName:"), (1, "azureADId:")].map(|(index, prefix)| {
            let keyword = actual["keywords"][index].as_str().unwrap();
            expected["keywords"][index] = keyword.into();
            keyword.strip_prefix(prefix).is_some_and(tenant_token)
        });
        assert_eq!(masked, [true, true]);
        for (index, prefix, key) in [
            (3, "azureADName:", "tenantDomain"),
            (4, "azureADId:", "azureadId"),
        ] {
            let token = actual[key].as_str().unwrap();
            assert!(tenant_token(token));
            expected[key] = token.into();
            expected["keywords"][index] = format!("{prefix}{token}").into();
        }
        assert_eq!(actual, expected);
    }

    #[test]
    fn refuses_a_short_domain_as_the_exact_filename_stem() {
        let status = "AzureAdJoined : NO\nDomainName : ACME\n";
        assert_eq!(
            project_artifact(status, "evidence/ACMECORP.txt", b"ok").as_deref(),
            Some("ok")
        );
        assert!(
            project_artifact(status, "evidence/ACME.txt", b"ok").is_none(),
            "the exact domain was published as a filename stem"
        );
    }

    #[test]
    fn refuses_identity_bearing_artifact_paths_before_publication() {
        let registry = format!("Windows Registry Editor Version 5.00\n\n[{ROOT}\\{GUID}]\n");
        let ordinary = format!("evidence/registry/{OTHER}.reg");
        let projected =
            project_registry(&ordinary, registry.as_bytes()).expect("unrelated filename");
        assert!(!projected.to_ascii_uppercase().contains(GUID));
        assert_eq!(
            project_registry("evidence/review/notes.txt", b"ok").as_deref(),
            Some("ok")
        );
        let filename = format!("evidence/registry/{}.reg", GUID.to_ascii_lowercase());
        let refused = [
            project_registry("evidence/alice@example.test/notes.txt", b"ok").is_none(),
            project_registry(&filename, registry.as_bytes()).is_none(),
        ];
        assert_eq!(
            refused,
            [true, true],
            "directory UPN and registry-only GUID filename"
        );
    }

    #[test]
    fn refuses_identity_bearing_json_keys_before_publication() {
        let path = "evidence/review/notes.json";
        let ordinary = r#"{"items":[{"name":"ok"}]}"#;
        assert_eq!(
            project_registry(path, ordinary.as_bytes()).as_deref(),
            Some(ordinary)
        );
        let refused = [
            r#"{"alice@example.test":"ok"}"#,
            r#"{"items":[{"alice\u0040example.test":"ok"}]}"#,
        ]
        .map(|json| project_registry(path, json.as_bytes()).is_none());
        assert_eq!(
            refused,
            [true, true],
            "top-level and nested decoded UPN keys"
        );
    }

    fn assert_unrepresentable_name_refused(name: &std::ffi::OsStr) {
        let bundle = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        let root = bundle.path().join("private-source-645");
        let evidence = root.join("evidence");
        fs::create_dir_all(&evidence).unwrap();
        fs::write(root.join("manifest.json"), "{}").unwrap();
        fs::write(root.join("dsregcmd-status.txt"), "AzureAdJoined : NO\n").unwrap();
        fs::write(
            evidence.join(name),
            r#"{"enterpriseMgmtGuids":[],"querySucceeded":true}"#,
        )
        .unwrap();
        assert!(!evidence
            .join("scheduled-tasks/enterprise-mgmt-tasks.json")
            .exists());
        let result = tauri::async_runtime::block_on(export_dsregcmd_shareable_bundle(
            root.to_string_lossy().into_owned(),
            destination.path().to_string_lossy().into_owned(),
            super::fixture_expectation(&root),
        ));
        let Err(error) = result else {
            panic!("export published a rewritten artifact name");
        };
        assert!(fs::read_dir(destination.path()).unwrap().next().is_none());
        let display = error.to_string();
        let payload = tauri::ipc::InvokeError::from(error).0;
        for message in [display, payload.to_string()] {
            assert!(!message.contains("private-source-645"));
            assert!(!message.contains("scheduled-tasks"));
            assert!(!message.contains("private-name"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn share_io_refuses_rewritten_task_name() {
        assert_unrepresentable_name_refused(r"scheduled-tasks\enterprise-mgmt-tasks.json".as_ref());
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn share_io_refuses_rewritten_non_unicode_name() {
        #[cfg(unix)]
        let name = {
            use std::os::unix::ffi::OsStringExt;
            std::ffi::OsString::from_vec(b"private-name\xff.json".to_vec())
        };
        #[cfg(windows)]
        let name = {
            use std::os::windows::ffi::OsStringExt;
            let mut units: Vec<_> = "private-name".encode_utf16().collect();
            units.push(0xd800);
            units.extend(".json".encode_utf16());
            std::ffi::OsString::from_wide(&units)
        };
        assert_unrepresentable_name_refused(&name);
    }

    #[test]
    fn share_io_refuses_utf16_tasks_before_publication() {
        const TASKS: &str = "evidence/scheduled-tasks/enterprise-mgmt-tasks.json";
        let json = r#"{"enterpriseMgmtGuids":[],"querySucceeded":true}"#;
        assert!(project_registry(TASKS, json.as_bytes()).is_some());
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend(json.encode_utf16().flat_map(u16::to_le_bytes));
        assert!(
            project_registry(TASKS, &bytes).is_none(),
            "export made unreadable scheduled-task evidence available"
        );
    }

    #[test]
    fn share_io_decode_error_keeps_private_names_out() {
        let bundle = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        let root = bundle.path().join("private-source-645");
        fs::create_dir_all(root.join("evidence/registry")).unwrap();
        fs::write(root.join("manifest.json"), "{}").unwrap();
        fs::write(root.join("dsregcmd-status.txt"), "AzureAdJoined : NO\n").unwrap();
        fs::write(
            root.join("evidence/registry/alice@example.test.reg"),
            [0xff, 0xfe, b'['],
        )
        .unwrap();
        let error = tauri::async_runtime::block_on(export_dsregcmd_shareable_bundle(
            root.to_string_lossy().into_owned(),
            destination.path().to_string_lossy().into_owned(),
            super::fixture_expectation(&root),
        ))
        .expect_err("truncated UTF-16 must prevent export");
        assert!(fs::read_dir(destination.path()).unwrap().next().is_none());
        let display = error.to_string();
        let payload = tauri::ipc::InvokeError::from(error).0;
        for message in [display, payload.to_string()] {
            assert!(!message.contains("private-source-645"));
            assert!(!message.contains("alice@example.test"));
        }
    }

    #[test]
    fn share_io_publishes_one_manifest_across_case_variants() {
        let bundle = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        let root = bundle.path();
        let original = r#"{"source":"private-source-645"}"#;
        fs::write(root.join("MANIFEST.JSON"), original).unwrap();
        if !root.join("manifest.json").is_file() {
            fs::write(root.join("manifest.json"), "{}").unwrap();
        }
        fs::write(root.join("dsregcmd-status.txt"), "AzureAdJoined : NO\n").unwrap();
        let exported = tauri::async_runtime::block_on(export_dsregcmd_shareable_bundle(
            root.to_string_lossy().into_owned(),
            destination.path().to_string_lossy().into_owned(),
            super::fixture_expectation(root),
        ))
        .expect("export with a case-variant manifest");
        let published = Path::new(&exported.bundle_path);
        assert_eq!(exported.artifact_count, 2);
        assert_eq!(fs::read_dir(published).unwrap().count(), 2);
        assert!(published.join("dsregcmd-status.txt").is_file());
        let text = fs::read_to_string(published.join("manifest.json")).unwrap();
        assert!(!text.contains("private-source-645"));
        let manifest: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(manifest["projection"], "dsregcmd-redacted");
        assert_eq!(
            fs::read_to_string(root.join("MANIFEST.JSON")).unwrap(),
            original
        );
    }

    #[test]
    fn share_io_staging_conflict_leaves_no_completion_marker() {
        let bundle = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        let root = bundle.path();
        fs::write(root.join("manifest.json"), "{}").unwrap();
        fs::write(root.join("dsregcmd-status.txt"), "AzureAdJoined : NO\n").unwrap();
        fs::create_dir(root.join("manifest.pending")).unwrap();
        fs::write(root.join("manifest.pending/notes.txt"), "ok").unwrap();
        let result = tauri::async_runtime::block_on(export_dsregcmd_shareable_bundle(
            root.to_string_lossy().into_owned(),
            destination.path().to_string_lossy().into_owned(),
            super::fixture_expectation(root),
        ));
        for entry in fs::read_dir(destination.path()).unwrap() {
            assert!(!entry.unwrap().path().join("manifest.json").exists());
        }
        assert!(result.is_err(), "manifest staging path is a directory");
    }

    #[test]
    fn share_io_staging_file_conflict_removes_only_unfinished_export() {
        let bundle = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        let root = bundle.path();
        let raw = [
            ("manifest.json", "{}"),
            ("dsregcmd-status.txt", "AzureAdJoined : NO\n"),
            ("manifest.pending", "synthetic artifact\n"),
        ];
        for (path, text) in raw {
            fs::write(root.join(path), text).unwrap();
        }
        let staging_error = fs::File::create_new(root.join("manifest.pending"))
            .expect_err("creating the staging file must fail when it already exists");
        assert_eq!(staging_error.kind(), std::io::ErrorKind::AlreadyExists);

        let sibling = destination
            .path()
            .join("cmtraceopen-dsregcmd-shareable-existing");
        fs::create_dir(&sibling).unwrap();
        let sentinel = sibling.join("sentinel.txt");
        fs::write(&sentinel, "keep me\n").unwrap();

        let error = tauri::async_runtime::block_on(export_dsregcmd_shareable_bundle(
            root.to_string_lossy().into_owned(),
            destination.path().to_string_lossy().into_owned(),
            super::fixture_expectation(root),
        ))
        .expect_err("manifest staging must fail on the projected artifact");
        assert!(
            error.to_string().contains(&staging_error.to_string()),
            "expected the manifest staging collision, got {error}",
        );
        for (path, text) in raw {
            assert_eq!(fs::read_to_string(root.join(path)).unwrap(), text);
        }
        assert_eq!(fs::read_to_string(&sentinel).unwrap(), "keep me\n");
        assert_eq!(
            fs::read_dir(destination.path()).unwrap().count(),
            1,
            "only the existing sibling should remain in the destination",
        );
    }

    #[test]
    fn refuses_truncated_utf16_enrollments_before_publication() {
        const ENROLLMENTS: &str = "evidence/registry/enrollments.reg";
        let header = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Enrollments]\r\n";
        let mut complete = vec![0xff, 0xfe];
        complete.extend(header.encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(
            project_registry(ENROLLMENTS, &complete).as_deref(),
            Some(header)
        );

        let tails: [&[u8]; 2] = [b"[", &[b'[', 0, 0, 0xd8]];
        let refused = tails.map(|tail| {
            let truncated = [complete.as_slice(), tail].concat();
            project_registry(ENROLLMENTS, &truncated).is_none()
        });
        assert_eq!(refused, [true, true], "odd byte and unpaired surrogate");
    }

    #[test]
    fn masks_only_join_identifiers_and_preserves_the_projection() {
        let raw = format!(
            "Windows Registry Editor Version 5.00\r\n\r\n\
             [{ROOT}\\{{{GUID}}}\\{OTHER}]\r\n\
             [{ROOT}\\{{{GUID}}}\\{THUMBPRINT}]\r\n\
             [{ROOT}\\{THUMBPRINT}]\r\n\
             [HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Enrollments\\{{{OTHER}}}]\r\n"
        );
        let once = project(&raw).expect("project valid JoinInfo keys");
        assert!(!once.to_ascii_uppercase().contains(GUID));
        assert!(!once.to_ascii_uppercase().contains(THUMBPRINT));
        assert_eq!(once.matches(OTHER).count(), 2);
        assert_eq!(once.matches("[joininfo:").count(), 4);
        assert_eq!(project(&once).as_deref(), Some(once.as_str()));
    }

    #[test]
    fn shareable_joininfo_cannot_silently_break_confirmed_enrollment() {
        use app_lib::commands::dsregcmd::analyze_dsregcmd;

        const ENROLLMENTS: &str = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Enrollments";
        const REG: &str = "evidence/registry/enrollments.reg";
        const TASKS: &str = "evidence/scheduled-tasks/enterprise-mgmt-tasks.json";
        let check = |root: &Path, phase: &str, id: &str| {
            let status = fs::read_to_string(root.join("dsregcmd-status.txt")).unwrap();
            let result = tauri::async_runtime::block_on(analyze_dsregcmd(
                status,
                Some(root.to_string_lossy().into_owned()),
            ))
            .expect("analyze synthetic bundle");
            assert_eq!(
                result.derived.mdm_enrolled,
                Some(true),
                "{phase}, shared identity = {}",
                id == GUID
            );
            assert_eq!(result.derived.confirmed_enrollment_count, Some(1));
            assert_eq!(result.enrollment_evidence.unwrap().enrollment_count, 1);
            assert_eq!(
                result
                    .scheduled_task_evidence
                    .unwrap()
                    .enterprise_mgmt_guids
                    .len(),
                1
            );
        };
        let mut structural_collisions = Vec::new();
        for (id, tenant) in [
            (OTHER, None),
            (GUID, None),
            (OTHER, Some("Microsoft")),
            (OTHER, Some("EnrollmentState")),
        ] {
            let bundle = tempfile::tempdir().unwrap();
            let destination = tempfile::tempdir().unwrap();
            let root = bundle.path();
            fs::create_dir_all(root.join("evidence/registry")).unwrap();
            fs::create_dir_all(root.join("evidence/scheduled-tasks")).unwrap();
            fs::write(root.join("manifest.json"), "{}").unwrap();
            let mut status = String::from("AzureAdJoined : YES\nDomainJoined : YES\n");
            if let Some(name) = tenant {
                status.push_str(&format!("TenantName : {name}\n"));
            }
            fs::write(root.join("dsregcmd-status.txt"), status).unwrap();
            fs::write(
                root.join(REGISTRY),
                format!("Windows Registry Editor Version 5.00\n\n[{ROOT}\\{GUID}]\n"),
            )
            .unwrap();
            fs::write(root.join(REG), format!("Windows Registry Editor Version 5.00\n\n[{ENROLLMENTS}]\n[{ENROLLMENTS}\\{{{id}}}]\n\"EnrollmentState\"=dword:00000001\n")).unwrap();
            fs::write(
                root.join(TASKS),
                serde_json::json!({
                    "enterpriseMgmtGuids": [id.to_ascii_lowercase()], "querySucceeded": true
                })
                .to_string(),
            )
            .unwrap();
            check(root, "raw", id);
            let export = tauri::async_runtime::block_on(export_dsregcmd_shareable_bundle(
                root.to_string_lossy().into_owned(),
                destination.path().to_string_lossy().into_owned(),
                super::fixture_expectation(root),
            ));
            if let Some(name) = tenant {
                structural_collisions.push((
                    name,
                    export.is_err(),
                    fs::read_dir(destination.path()).unwrap().next().is_none(),
                ));
                check(root, "raw after export attempt", id);
                continue;
            }
            let Ok(exported) = export else {
                assert_eq!(id, GUID, "an unrelated enrollment must remain exportable");
                assert!(fs::read_dir(destination.path()).unwrap().next().is_none());
                continue;
            };
            let published = Path::new(&exported.bundle_path);
            for path in [REGISTRY, REG, TASKS] {
                let text = fs::read_to_string(published.join(path)).unwrap();
                assert!(!text.to_ascii_uppercase().contains(GUID));
            }
            check(published, "reopened", id);
        }
        assert_eq!(
            structural_collisions,
            [("Microsoft", true, true), ("EnrollmentState", true, true)],
            "a masked registry path or state name must stop export before publication"
        );
    }

    #[test]
    fn refuses_broken_joininfo_headers_before_publication() {
        for broken in [
            format!("[{ROOT}\\{GUID}"),
            format!("[{ROOT}\\{{{GUID}]"),
            format!("[{ROOT}\\{GUID}\\[unrecognized]]"),
        ] {
            let raw = format!("Windows Registry Editor Version 5.00\n\n{broken}\n");
            assert!(project(&raw).is_none(), "malformed JoinInfo was published");
        }
    }
}

#[cfg(not(all(feature = "dsregcmd", target_os = "windows")))]
#[test]
#[ignore = "requires Windows and the dsregcmd feature"]
fn dsregcmd_shareable_bundle_native_acceptance() {
    panic!("Native DsRegCmd acceptance requires Windows and the dsregcmd feature");
}

#[cfg(all(feature = "dsregcmd", target_os = "windows"))]
mod windows {
    use app_lib::commands::dsregcmd::{
        analyze_dsregcmd, capture_dsregcmd, export_dsregcmd_shareable_bundle, load_dsregcmd_source,
        DsregcmdPathSourceKind,
    };
    use cmtraceopen_parser::dsregcmd::DsregcmdAnalysisResult;
    use cmtraceopen_parser::intune::apps::windows::ime::models::EventLogAnalysis;
    use serde_json::Value;
    use std::fs;
    use std::path::Path;

    fn decode(bytes: &[u8]) -> String {
        if bytes.starts_with(&[0xff, 0xfe]) {
            return encoding_rs::UTF_16LE.decode(bytes).0.into_owned();
        }
        if bytes.starts_with(&[0xfe, 0xff]) {
            return encoding_rs::UTF_16BE.decode(bytes).0.into_owned();
        }
        match std::str::from_utf8(bytes) {
            Ok(value) => value.to_owned(),
            Err(_) => encoding_rs::WINDOWS_1252.decode(bytes).0.into_owned(),
        }
    }

    fn read_artifacts(root: &Path) -> Vec<(String, String)> {
        let mut files = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(directory) = stack.pop() {
            let entries =
                fs::read_dir(directory).unwrap_or_else(|_| panic!("read bundle directory"));
            for entry in entries {
                let entry = entry.unwrap_or_else(|_| panic!("read bundle entry"));
                let attributes = entry
                    .metadata()
                    .unwrap_or_else(|_| panic!("read bundle entry metadata"));
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
                assert_eq!(
                    attributes.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT,
                    0,
                    "bundle entry is a reparse point",
                );
                let path = entry.path();
                if attributes.is_dir() {
                    stack.push(path);
                } else {
                    assert!(attributes.is_file(), "bundle entry is not a regular file");
                    let relative = path
                        .strip_prefix(root)
                        .expect("bundle entry relative path")
                        .to_string_lossy()
                        .replace('\\', "/");
                    let bytes = fs::read(path).unwrap_or_else(|_| panic!("read bundle artifact"));
                    files.push((relative, decode(&bytes)));
                }
            }
        }
        files.sort();
        files
    }

    fn collect_json_strings(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::String(text) => out.push(text.clone()),
            Value::Array(items) => items
                .iter()
                .for_each(|item| collect_json_strings(item, out)),
            Value::Object(members) => members
                .values()
                .for_each(|member| collect_json_strings(member, out)),
            Value::Number(_) | Value::Bool(_) | Value::Null => {}
        }
    }

    fn decoded_values(path: &str, text: &str) -> Vec<String> {
        let is_json = path
            .rsplit_once('.')
            .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("json"));
        if !is_json {
            return vec![text.to_owned()];
        }
        let value = serde_json::from_str(text).unwrap_or_else(|_| panic!("bundle JSON is invalid"));
        let mut values = Vec::new();
        collect_json_strings(&value, &mut values);
        values
    }

    fn occurrences(haystack: &str, needle: &str) -> usize {
        fn continues_identifier(mut neighbors: impl Iterator<Item = char>) -> bool {
            let adjacent = match neighbors.next() {
                Some('.') => neighbors.next(),
                character => character,
            };
            adjacent.is_some_and(|ch| ch.is_alphanumeric() || matches!(ch, '-' | '_'))
        }

        if needle.is_empty() {
            return 0;
        }
        let bounded = needle.len() < 6
            && needle
                .chars()
                .all(|ch| ch.is_alphanumeric() || matches!(ch, '-' | '_' | '.'));
        let haystack = haystack.to_lowercase();
        let needle = needle.to_lowercase();
        if !bounded {
            return haystack.matches(needle.as_str()).count();
        }
        haystack
            .match_indices(needle.as_str())
            .filter(|&(start, matched)| {
                let end = start + matched.len();
                !continues_identifier(haystack[..start].chars().rev())
                    && !continues_identifier(haystack[end..].chars())
            })
            .count()
    }

    fn count_values(values: &[String], needle: &str) -> usize {
        values.iter().map(|value| occurrences(value, needle)).sum()
    }

    fn strip_token<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
        let body = text.strip_prefix(prefix)?;
        if !body.get(..16)?.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        body[16..].strip_prefix(']')
    }

    fn account_replacement_count(message: &str) -> usize {
        message
            .match_indices('[')
            .filter(|(start, _)| {
                let text = &message[*start..];
                strip_token(text, "[tenant:").is_some() || strip_token(text, "[account:").is_some()
            })
            .count()
    }

    fn account_separator(ch: char) -> bool {
        ch.is_whitespace() || "()[]{}:=,;\"'<>|".contains(ch)
    }

    fn qualified_account<'a>(word: &'a str, domains: &[&str]) -> Option<&'a str> {
        let (domain, account) = word.split_once('\\')?;
        (!account.is_empty()
            && !account.starts_with('\\')
            && domains
                .iter()
                .any(|known| domain.eq_ignore_ascii_case(known)))
        .then_some(account)
    }

    fn qualified_pairs(message: &str, domains: &[&str]) -> usize {
        message
            .split(account_separator)
            .filter_map(|word| qualified_account(word, domains))
            .count()
    }

    fn tokenized_pairs(raw: &str, mut projected: &str, domains: &[&str]) -> Option<usize> {
        let mut matched = 0;
        for part in raw.split_inclusive(account_separator) {
            let word = part
                .trim_end_matches(account_separator)
                .trim_end_matches('.');
            let separator = &part[word.len()..];
            if let Some(account) = qualified_account(word, domains) {
                projected = if let Some(rest) = strip_token(projected, "[account:") {
                    rest
                } else {
                    let tail = strip_token(projected, "[tenant:")?.strip_prefix('\\')?;
                    strip_token(tail, "[account:").or_else(|| tail.strip_prefix(account))?
                };
                matched += 1;
            } else if let Some(rest) = projected.strip_prefix(word) {
                projected = rest;
            } else if domains.iter().any(|known| word.eq_ignore_ascii_case(known)) {
                projected = strip_token(projected, "[tenant:")?;
            } else if word
                .split_once('@')
                .is_some_and(|(name, realm)| !name.is_empty() && !realm.is_empty())
            {
                projected = strip_token(projected, "[upn:")?;
            } else {
                return None;
            }
            projected = projected.strip_prefix(separator)?;
        }
        projected.is_empty().then_some(matched)
    }

    fn restricted_account_line(raw: &str, projected: &str) -> bool {
        let Some((label, _)) = raw.split_once(':') else {
            return false;
        };
        ["Account Name", "Network Account Name"]
            .iter()
            .any(|name| label.trim().eq_ignore_ascii_case(name))
            && projected
                .split_once(':')
                .is_some_and(|(field, replacement)| {
                    field == label && replacement.trim() == "restricted"
                })
    }

    fn matched_account_replacements(raw: &str, projected: &str, domains: &[&str]) -> usize {
        let before = raw.split(['\r', '\n']);
        let after = projected.split(['\r', '\n']);
        if before.clone().count() != after.clone().count() {
            return 0;
        }
        before
            .zip(after)
            .map(|(before, after)| {
                let pairs = qualified_pairs(before, domains);
                if pairs == 0 {
                    return 0;
                }
                if restricted_account_line(before, after) {
                    return pairs;
                }
                tokenized_pairs(before, after, domains).unwrap_or(0)
            })
            .sum()
    }

    fn event_log_artifact(artifacts: &[(String, String)]) -> EventLogAnalysis {
        let (_, text) = artifacts
            .iter()
            .find(|(path, _)| path == "evidence/event-logs/dsregcmd-events.json")
            .expect("the domain-joined bundle carries event logs");
        serde_json::from_str(text).unwrap_or_else(|_| panic!("event log evidence is invalid"))
    }

    /// Status labels that the projection classifies as identities.
    fn captured_identity_values(status: &str) -> Vec<(&'static str, String)> {
        let mut found: Vec<(&str, String)> = Vec::new();
        let mut lines = status.lines().peekable();
        while let Some(line) = lines.next() {
            let Some((label, value)) = line.split_once(':') else {
                continue;
            };
            let key: String = label
                .chars()
                .filter(|ch| ch.is_ascii_alphanumeric())
                .map(|ch| ch.to_ascii_lowercase())
                .collect();
            let label = match key.as_str() {
                "tenantid" => "TenantId",
                "tenantname" => "TenantName",
                "domainname" => "DomainName",
                "deviceid" => "DeviceId",
                "thumbprint" => "Thumbprint",
                "useridentity" => "User Identity",
                _ => continue,
            };
            let value = value.trim();
            let value = if label == "User Identity" && value.is_empty() {
                while lines.peek().is_some_and(|line| line.trim().is_empty()) {
                    let _ = lines.next();
                }
                let Some(wrapped) = lines.peek().copied().map(str::trim) else {
                    continue;
                };
                if wrapped.starts_with(['+', '|', '[', '{']) || wrapped.contains([':', '=']) {
                    continue;
                }
                let _ = lines.next();
                wrapped
            } else {
                value
            };
            if value.len() < 4 || matches!(value, "(missing)" | "(none)" | "(unknown)" | "(no UPN)")
            {
                continue;
            }
            if !found
                .iter()
                .any(|(seen_label, seen)| *seen_label == label && seen.eq_ignore_ascii_case(value))
            {
                found.push((label, value.to_owned()));
            }
        }
        found
    }

    /// Inspect the raw supporting files independently of the hand-off. A typed
    /// registry preview can be truncated, so check every direct JoinInfo child.
    fn bundle_identities(
        root: &Path,
        status: &str,
        raw: &[(String, String)],
    ) -> Vec<(&'static str, String)> {
        use app_lib::dsregcmd::registry::load_enrollment_evidence;
        use cmtraceopen_parser::dsregcmd::{
            extended::unbraced_guid, models::DsregcmdScpQueryResult,
        };
        let mut found = captured_identity_values(status);
        let mut add = |label: &'static str, value: &str| {
            let value = value.trim();
            if !value.is_empty()
                && !found.iter().any(|(class, seen)| {
                    *class == label && seen.to_lowercase() == value.to_lowercase()
                })
            {
                found.push((label, value.to_owned()));
            }
        };
        for (path, text) in raw {
            match path.to_ascii_lowercase().as_str() {
                "evidence/registry/cdj-joininfo.reg" => {
                    let mut child = false;
                    for line in text.trim_start_matches('\u{feff}').lines().map(str::trim) {
                        if line.starts_with('[') {
                            child = false;
                            let Some((parent, id)) = line.trim_end_matches(']').rsplit_once('\\')
                            else {
                                continue;
                            };
                            if !parent
                                .to_ascii_lowercase()
                                .ends_with(r"\clouddomainjoin\joininfo")
                            {
                                continue;
                            }
                            child = true;
                            if let Some(guid) = unbraced_guid(id) {
                                add("JoinInfo GUID", guid);
                            } else if matches!(id.len(), 40 | 64)
                                && id.bytes().all(|b| b.is_ascii_hexdigit())
                            {
                                add("Thumbprint", id);
                            }
                        } else if child {
                            if let Some((field, value)) = line.split_once('=') {
                                let name = field.trim().trim_matches('"');
                                let value = value.trim().trim_matches('"');
                                if name.eq_ignore_ascii_case("UserEmail") {
                                    add("User Identity", value);
                                } else if name.eq_ignore_ascii_case("IdpDomain") {
                                    add("TenantName", value);
                                }
                            }
                        }
                    }
                }
                "evidence/registry/enrollments.reg" => {
                    let evidence =
                        load_enrollment_evidence(root).expect("read captured enrollment evidence");
                    for entry in evidence.enrollments {
                        if let Some(upn) = entry.upn {
                            add("User Identity", &upn);
                        }
                    }
                }
                "evidence/connectivity/scp-query.json" => {
                    let scp: DsregcmdScpQueryResult = serde_json::from_str(text)
                        .unwrap_or_else(|_| panic!("invalid SCP evidence"));
                    for (class, value) in [
                        ("TenantId", scp.azuread_id),
                        ("TenantName", scp.tenant_domain),
                        ("DomainController", scp.domain_controller),
                    ] {
                        if let Some(value) = value {
                            add(class, &value);
                        }
                    }
                    for keyword in scp.keywords {
                        if let Some((key, value)) = keyword.trim().split_once(':') {
                            if key.eq_ignore_ascii_case("azureADName") {
                                add("TenantName", value);
                            }
                            if key.eq_ignore_ascii_case("azureADId") {
                                add("TenantId", value);
                            }
                        }
                    }
                }
                "evidence/event-logs/dsregcmd-events.json" => {
                    let log: EventLogAnalysis = serde_json::from_str(text)
                        .unwrap_or_else(|_| panic!("invalid event evidence"));
                    for entry in log.entries {
                        if let Some(computer) = entry.computer {
                            add("Computer", &computer);
                        }
                    }
                }
                _ => {}
            }
        }
        found
    }

    fn reopen_analysis(bundle_path: String) -> DsregcmdAnalysisResult {
        let source = load_dsregcmd_source(DsregcmdPathSourceKind::Folder, bundle_path)
            .unwrap_or_else(|_| panic!("reopen DsRegCmd bundle"));
        assert!(
            source.bundle_path.is_some(),
            "reopen must retain the evidence root"
        );
        tauri::async_runtime::block_on(analyze_dsregcmd(source.input, source.bundle_path))
            .unwrap_or_else(|_| panic!("analyze reopened DsRegCmd bundle"))
    }

    // Match the native export check's ordered findings, excluding generated display prose.
    fn finding_fields(analysis: &DsregcmdAnalysisResult) -> Vec<Value> {
        analysis
            .diagnostics
            .iter()
            .map(|issue| {
                serde_json::to_value((
                    &issue.id,
                    &issue.severity,
                    &issue.category,
                    &issue.evidence,
                    &issue.related_error_codes,
                ))
                .expect("serialize diagnostic fields")
            })
            .collect()
    }

    fn evidence_coverage(analysis: &DsregcmdAnalysisResult) -> ([bool; 6], [[Option<bool>; 3]; 6]) {
        let evidence = [
            analysis.os_version.is_some(),
            analysis.proxy_evidence.is_some(),
            analysis.enrollment_evidence.is_some(),
            analysis.active_evidence.is_some(),
            analysis.scheduled_task_evidence.is_some(),
            analysis.event_log_analysis.is_some(),
        ];
        let whfb = &analysis.policy_evidence;
        let policy_values = [
            &whfb.policy_enabled,
            &whfb.post_logon_enabled,
            &whfb.pin_recovery_enabled,
            &whfb.require_security_device,
            &whfb.use_certificate_for_on_prem_auth,
            &whfb.use_cloud_trust_for_on_prem_auth,
        ]
        .map(|value| {
            [
                value.display_value,
                value.current_value,
                value.provider_value,
            ]
        });
        (evidence, policy_values)
    }

    #[test]
    fn acceptance_parity_detects_lost_connectivity_detail() {
        let status = "AzureAdJoined : NO\nAD Connectivity Test : FAIL HELPDESK-LAPTOP01 [0x54b]\n";
        let original = tauri::async_runtime::block_on(analyze_dsregcmd(status.to_owned(), None))
            .expect("analyze the synthetic connectivity failure");
        let mut reopened = original.clone();
        assert!(finding_fields(&original) == finding_fields(&reopened));
        let finding = reopened
            .diagnostics
            .iter_mut()
            .find(|issue| issue.id == "ad-connectivity-failed")
            .expect("AD connectivity finding");
        let detail = finding
            .evidence
            .iter()
            .position(|line| line == "Detail: 0x54b")
            .expect("the original finding carries the failure detail");
        finding.evidence.remove(detail);
        assert!(
            finding_fields(&original) != finding_fields(&reopened),
            "unchanged diagnostic IDs must not hide a lost evidence line"
        );
    }

    #[test]
    fn acceptance_detects_pin_recovery_display_value_change() {
        let mut original = DsregcmdAnalysisResult::default();
        original.policy_evidence.pin_recovery_enabled.display_value = Some(true);
        let mut reopened = original.clone();
        reopened.policy_evidence.pin_recovery_enabled.display_value = Some(false);

        assert_ne!(
            evidence_coverage(&original),
            evidence_coverage(&reopened),
            "evidence parity must detect a changed PIN recovery display value",
        );
    }

    #[test]
    fn acceptance_counts_recognized_identities_case_insensitively() {
        assert_eq!(occurrences("Fixture, FIXTURE, fixture", "Fixture"), 3);
        assert_eq!(occurrences("Échantillon", "échantillon"), 1);
        assert_eq!(occurrences("Fixture", ""), 0);
    }

    #[test]
    fn acceptance_counts_short_domain_only_at_identity_boundaries() {
        let guid = "8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90";
        let compound = format!("receipt-{}-metadata", guid.to_ascii_uppercase());
        assert_eq!(occurrences(&compound, guid), 1);
        assert_eq!(
            occurrences(
                r"bundle=C:\Fixture\TEMP\export\manifest.json",
                r"c:\fixture\temp"
            ),
            1,
        );
        assert_eq!(occurrences(r"AcMe aCmE\fixture", "acME"), 2);
        assert_eq!(occurrences("ACMECORP myAcme ACME2 AcMe-Corp", "acME"), 0);
    }

    #[test]
    fn acceptance_decodes_the_supported_artifact_encodings() {
        assert_eq!(decode(&[0xfe, 0xff, 0, b'A', 0, b'B']), "AB");
        assert_eq!(decode(&[0xff, 0xfe, b'A', 0, b'B', 0]), "AB");
        assert_eq!(decode(b"fixture \x80"), "fixture €");
    }

    #[test]
    fn acceptance_does_not_classify_an_entire_service_endpoint() {
        let identities = captured_identity_values(concat!(
            "TenantId : fixture-tenant\n",
            "MdmUrl : https://fixture.invalid/service\n",
            "AzureAdPrtAuthority : https://fixture.invalid/fixture-tenant\n",
            "User Identity : user@fixture.invalid\n",
        ));
        assert_eq!(
            identities
                .iter()
                .map(|(label, _)| *label)
                .collect::<Vec<_>>(),
            ["TenantId", "User Identity"],
        );
    }

    #[test]
    fn acceptance_inventories_status_and_registry_only_identities() {
        let sid = "S-1-5-21-3623811015-3361044348-30300820-500";
        let tenant = "8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90";
        let upn = "bruno.diaz@contoso.onmicrosoft.com";
        let status = format!("AzureAdJoined : NO\nDomainJoined : YES\nUser Identity : {sid}\n");
        let registry = format!(
            "Windows Registry Editor Version 5.00\n\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\CloudDomainJoin\\JoinInfo\\{tenant}]\n\"UserEmail\"=\"{upn}\"\n"
        );
        let source = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        let root = source.path();
        fs::write(root.join("manifest.json"), "{}").unwrap();
        fs::write(root.join("dsregcmd-status.txt"), &status).unwrap();
        fs::create_dir_all(root.join("evidence/registry")).unwrap();
        fs::write(root.join("evidence/registry/cdj-joininfo.reg"), registry).unwrap();
        let export = || {
            tauri::async_runtime::block_on(export_dsregcmd_shareable_bundle(
                root.to_string_lossy().into_owned(),
                destination.path().to_string_lossy().into_owned(),
                super::fixture_expectation(root),
            ))
        };

        // Masking the unjoined user's SID would erase builtin-admin-cannot-join.
        let error = export().expect_err("preserve the built-in Administrator finding");
        assert!(error.to_string().contains("status diagnostics"));
        assert_eq!(fs::read_dir(destination.path()).unwrap().count(), 0);
        assert!(fs::read(root.join("dsregcmd-status.txt")).unwrap() == status.as_bytes());

        // Changing just the join flag lets the same identities be inventoried safely.
        let status = status.replacen("AzureAdJoined : NO", "AzureAdJoined : YES", 1);
        fs::write(root.join("dsregcmd-status.txt"), &status).unwrap();
        let raw = read_artifacts(root);
        let identities = bundle_identities(root, &status, &raw);
        let exported = export().expect("export synthetic identity bundle");
        let values = |artifacts: &[(String, String)]| {
            artifacts
                .iter()
                .flat_map(|(path, text)| decoded_values(path, text))
                .collect::<Vec<_>>()
        };
        let before = values(&raw);
        let after = values(&read_artifacts(Path::new(&exported.bundle_path)));
        for (class, expected) in [("SID", sid), ("UPN", upn), ("tenant", tenant)] {
            let needle = expected.to_ascii_lowercase();
            let needle = if needle == expected {
                expected.to_ascii_uppercase()
            } else {
                needle
            };
            assert_eq!(count_values(&before, &needle), 1, "missing raw {class}");
            assert_eq!(
                count_values(&after, &needle),
                0,
                "projected {class} survived"
            );
            assert!(
                identities
                    .iter()
                    .any(|(_, value)| value.eq_ignore_ascii_case(expected)),
                "acceptance omitted {class}"
            );
        }
    }

    #[test]
    fn acceptance_inventories_wrapped_user_identity() {
        let status = concat!(
            "TenantId : fixture-tenant\r\n",
            "uSeRiDeNtItY :\r\n",
            "    Fixture.User@example.test\r\n",
        );
        assert_eq!(
            captured_identity_values(status),
            vec![
                ("TenantId", "fixture-tenant".to_owned()),
                ("User Identity", "Fixture.User@example.test".to_owned()),
            ],
        );
    }

    #[test]
    fn acceptance_distinguishes_replacement_from_dropped_event_text() {
        assert_eq!(account_replacement_count(""), 0);
        assert_eq!(account_replacement_count("record [tenant:incomplete]"), 0);
        assert_eq!(account_replacement_count("[account:1234567890abcdef0]"), 0);
        assert_eq!(account_replacement_count("[tenant:1234567890abcde]"), 0);
        assert_eq!(
            account_replacement_count(
                "record [tenant:1234567890abcdef]\\[account:fedcba0987654321]"
            ),
            2,
        );
    }

    fn synthetic_event_log(message: &str) -> EventLogAnalysis {
        use cmtraceopen_parser::intune::apps::windows::ime::models::{
            EventLogAnalysisSource, EventLogChannel, EventLogEntry, EventLogSeverity,
        };
        EventLogAnalysis {
            source_kind: EventLogAnalysisSource::Live,
            entries: vec![EventLogEntry {
                id: 1,
                channel: EventLogChannel::AadOperational,
                channel_display: "AAD Operational".into(),
                provider: "Synthetic".into(),
                event_id: 1103,
                severity: EventLogSeverity::Information,
                timestamp: "2026-08-26T09:15:00Z".into(),
                computer: None,
                message: message.into(),
                correlation_activity_id: None,
                source_file: "synthetic.evtx".into(),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn acceptance_inventories_only_typed_supporting_identities() {
        let source = tempfile::tempdir().unwrap();
        let root = source.path();
        let mut log = synthetic_event_log("Registration failed at step 3.");
        log.entries[0].computer = Some("HELPDESK-LAPTOP01.corp.contoso.com".into());
        let mut raw = vec![
            (
                "evidence/connectivity/SCP-QUERY.JSON".into(),
                serde_json::json!({
                    "scpFound": true, "tenantDomain": "contoso.com",
                    "azureadId": "8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90",
                    "keywords": ["azureADName:CONTOSO.COM", "LAB remains available"],
                    "domainController": "dc1.contoso.com", "error": null
                })
                .to_string(),
            ),
            (
                "evidence/event-logs/dsregcmd-events.json".into(),
                serde_json::to_string(&log).unwrap(),
            ),
        ];
        let mut expected = vec![
            (
                "TenantId",
                "8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90".to_owned(),
            ),
            ("TenantName", "contoso.com".to_owned()),
            ("DomainController", "dc1.contoso.com".to_owned()),
            ("Computer", "HELPDESK-LAPTOP01.corp.contoso.com".to_owned()),
        ];
        let status = "AzureAdJoined : NO\n";
        assert_eq!(bundle_identities(root, status, &raw), expected);

        let path = "evidence/registry/enrollments.reg";
        let export = concat!(
            "Windows Registry Editor Version 5.00\r\n\r\n",
            "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Enrollments]\r\n\r\n",
            "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Enrollments\\{11111111-2222-3333-4444-555555555555}]\r\n",
            "\"UPN\"=\"user@contoso.com\"\r\n\"ProviderID\"=\"MS DM Server\"\r\n"
        );
        fs::create_dir_all(root.join("evidence/registry")).unwrap();
        fs::write(root.join(path), export).unwrap();
        raw.push((path.into(), export.into()));
        expected.push(("User Identity", "user@contoso.com".to_owned()));
        assert_eq!(bundle_identities(root, status, &raw), expected);
    }

    #[test]
    fn acceptance_parity_counts_only_the_short_host_in_event_values() {
        let path = "evidence/event-logs/dsregcmd-events.json";
        let mut log = synthetic_event_log("Registration failed at step 3 on PC100.");
        log.entries[0].computer = Some("PC1".into());
        let raw = serde_json::to_string(&log).expect("serialize synthetic event log");
        let projected = super::joininfo_controls::project_artifact(
            "AzureAdJoined : NO\n",
            path,
            raw.as_bytes(),
        )
        .expect("export synthetic event log");
        let count = |text: &str| count_values(&decoded_values(path, text), "pc1");
        assert_eq!(
            (count(&raw), count(&projected)),
            (1, 0),
            "PC100 must not count as the captured computer PC1"
        );
    }

    #[test]
    fn shareable_short_host_masks_event_computer() {
        let mut log = synthetic_event_log("Registration failed at step 3 on PC100.");
        log.entries[0].computer = Some("PC1".into());
        let mut expected = serde_json::to_value(&log).unwrap();
        let exported = super::joininfo_controls::project_artifact(
            "AzureAdJoined : NO\n",
            "evidence/event-logs/dsregcmd-events.json",
            &serde_json::to_vec(&log).unwrap(),
        )
        .expect("export synthetic event log");
        let actual: Value = serde_json::from_str(&exported).unwrap();
        let computer = actual["entries"][0]["computer"].as_str().unwrap();
        assert_eq!(strip_token(computer, "[host:"), Some(""));
        expected["entries"][0]["computer"] = Value::from(computer);
        assert_eq!(actual, expected);
    }

    #[test]
    fn shareable_short_host_refuses_positional_event_entries() {
        let mut log = synthetic_event_log("Registration failed at step 3.");
        log.entries[0].computer = Some("PC1".into());
        let entry = &log.entries[0];
        let mut envelope = serde_json::to_value(&log).unwrap();
        envelope["entries"][0] = serde_json::json!([
            entry.id,
            entry.channel,
            entry.channel_display,
            entry.provider,
            entry.event_id,
            entry.severity,
            entry.timestamp,
            entry.computer,
            entry.message,
            entry.correlation_activity_id,
            entry.source_file
        ]);
        let bytes = serde_json::to_vec(&envelope).unwrap();
        let decoded: EventLogAnalysis =
            serde_json::from_slice(&bytes).expect("valid positional entry");
        assert_eq!(
            serde_json::to_value(decoded).unwrap(),
            serde_json::to_value(log).unwrap()
        );
        assert!(
            super::joininfo_controls::project_artifact(
                "AzureAdJoined : NO\n",
                "evidence/event-logs/dsregcmd-events.json",
                &bytes,
            )
            .is_none(),
            "positional event entries must be refused before publication"
        );
    }

    #[test]
    fn shareable_short_host_masks_scp_domain_controller() {
        let mut expected = serde_json::json!({
            "scpFound": true, "tenantDomain": null, "azureadId": null,
            "keywords": ["DC100 remains available"], "domainController": "DC1", "error": null
        });
        let exported = super::joininfo_controls::project_artifact(
            "AzureAdJoined : NO\n",
            "evidence/connectivity/scp-query.json",
            &serde_json::to_vec(&expected).unwrap(),
        )
        .expect("export synthetic SCP query");
        let actual: Value = serde_json::from_str(&exported).unwrap();
        let controller = actual["domainController"].as_str().unwrap();
        assert_eq!(strip_token(controller, "[host:"), Some(""));
        expected["domainController"] = Value::from(controller);
        assert_eq!(actual, expected);
    }

    #[test]
    fn acceptance_counts_the_exported_restricted_account_field() {
        const EVENTS: &str = "evidence/event-logs/dsregcmd-events.json";
        let export_event = |domain: &str, raw: &str| {
            let status =
                format!("AzureAdJoined : YES\nDomainJoined : YES\nDomainName : {domain}\n");
            let log = synthetic_event_log(raw);
            let exported = super::joininfo_controls::project_artifact(
                &status,
                EVENTS,
                &serde_json::to_vec(&log).expect("serialize synthetic account event"),
            )
            .expect("export synthetic account event");
            let mut decoded = event_log_artifact(&[(EVENTS.into(), exported)]);
            assert_eq!(decoded.entries.len(), 1);
            decoded.entries.pop().unwrap().message
        };
        let export_account = |domain: &str, raw: &str| {
            let message = export_event(domain, raw);
            assert_eq!(message, "Account Name:\trestricted");
            message
        };
        let raw = "Account Name:\tACME\\operator";
        assert_eq!(qualified_pairs(raw, &["ACME"]), 1);
        let message = &export_account("ACME", raw);
        let count =
            |before: &str, after: &str| matched_account_replacements(before, after, &["ACME"]);
        assert_eq!(count(raw, message), 1);
        assert_eq!(count(raw, "Account Name:\t"), 0);
        assert_eq!(count(raw, "access restricted"), 0);
        assert_eq!(count(raw, "Other Field:\trestricted"), 0);
        assert_eq!(count("Account Name:\tMYACME\\operator", message), 0);
        assert_eq!(count("Account Name:\tACME\\", message), 0);
        assert_eq!(count(message, message), 0);
        assert_eq!(
            count(
                "Network Account Name:\tACME\\operator",
                "Network Account Name:\trestricted"
            ),
            1
        );
        for ending in ["\r\n", "\r", "\n"] {
            let two_lines = format!("{raw}{ending}{message}");
            assert_eq!(count(&two_lines, message), 0);
            assert_eq!(
                count(&two_lines, &format!("Account Name:\t{ending}{message}")),
                0
            );
            assert_eq!(count(&two_lines, &format!("{message}{ending}{message}")), 1);
        }
        assert_eq!(count(raw, "Account Name:\t[account:1234567890abcdef]"), 1);

        let original = "Account Name:\tjane.doe@example.invalid (aka CONTOSO\\jsmith.adm)";
        let projected = &export_account("CONTOSO", original);
        let aliases =
            |before: &str, after: &str| matched_account_replacements(before, after, &["CONTOSO"]);
        assert_eq!(qualified_pairs(original, &["CONTOSO"]), 1);
        assert_eq!(
            qualified_pairs(&original.replace("CONTOSO", "MYCONTOSO"), &["CONTOSO"]),
            0
        );
        assert_eq!(
            qualified_pairs(&original.replace("jsmith.adm", ""), &["CONTOSO"]),
            0
        );
        assert_eq!(
            aliases(&original.replace("CONTOSO", "MYCONTOSO"), projected),
            0
        );
        assert_eq!(aliases(&original.replace("jsmith.adm", ""), projected), 0);
        assert_eq!(aliases(original, "Other Field:\trestricted"), 0);
        assert_eq!(aliases(original, projected), 1);
        assert_eq!(
            aliases("Account Name:\tCONTOSO\\one (aka CONTOSO\\two)", projected),
            2
        );

        let prose = r"sign-in for ACME\one on ACME";
        let exported = export_event("ACME", prose);
        assert_eq!(qualified_pairs(prose, &["ACME"]), 1);
        let (first, last) = exported
            .strip_prefix("sign-in for ")
            .and_then(|text| text.split_once(r"\one on "))
            .expect("the exported prose preserves the qualified account and context");
        assert_eq!(first, last);
        assert!(first.starts_with("[tenant:"));
        assert_eq!(account_replacement_count(first), 1);
        assert_eq!(count(prose, &exported), 1);

        let dotted = format!("{prose}.");
        let dotted_export = export_event("ACME", &dotted);
        assert!(dotted_export.ends_with("]."));
        assert!(!dotted_export.contains("ACME"));
        let upn = "jane.doe@example.invalid";
        let alias = format!("{prose} (aka {upn})");
        let alias_export = export_event("ACME", &alias);
        assert!(alias_export.contains(" (aka ["));
        assert!(alias_export.ends_with("])"));
        assert!(!alias_export.contains(upn));

        assert_eq!(
            [
                count(&dotted, &dotted_export),
                count(&alias, &alias_export),
                count(
                    &dotted,
                    &dotted_export.replace("sign-in for", "Other Field:")
                ),
                count(
                    &alias,
                    &format!("{alias_export} [account:1234567890abcdef]")
                ),
            ],
            [1, 1, 0, 0],
        );
        assert_eq!(
            count(
                raw,
                "Account Name:\t[tenant:1234567890abcdef]\\[account:fedcba0987654321]"
            ),
            1
        );
        assert_eq!(
            [
                count(prose, "sign-in for  on [tenant:1234567890abcdef]"),
                count(raw, "Other Field:\t[account:1234567890abcdef]"),
            ],
            [0, 0],
            "a replacement must occupy the original account's position and field"
        );
    }

    #[test]
    fn acceptance_counts_the_original_event_message() {
        let log = synthetic_event_log("record FIXTURE\\account");
        let artifacts = vec![(
            "evidence/event-logs/dsregcmd-events.json".into(),
            serde_json::to_string(&log).expect("serialize synthetic event log"),
        )];
        let decoded = event_log_artifact(&artifacts);
        assert_eq!(occurrences(&decoded.entries[0].message, "fixture\\"), 1);
    }

    #[test]
    fn acceptance_reopens_status_and_scheduled_task_evidence() {
        let bundle =
            tempfile::tempdir().unwrap_or_else(|_| panic!("create synthetic bundle directory"));
        let root = bundle.path();
        fs::write(root.join("manifest.json"), "{}").expect("synthetic manifest");
        fs::write(
            root.join("dsregcmd-status.txt"),
            "\n AzureAdJoined : NO\n DomainJoined : NO\n",
        )
        .expect("synthetic status");
        let folder = root.join("evidence/scheduled-tasks");
        fs::create_dir_all(&folder).expect("synthetic scheduled task folder");
        fs::write(
            folder.join("enterprise-mgmt-tasks.json"),
            r#"{"enterpriseMgmtGuids":[],"querySucceeded":true}"#,
        )
        .expect("synthetic scheduled task evidence");

        let result = reopen_analysis(root.to_string_lossy().into_owned());
        assert_eq!(
            evidence_coverage(&result),
            ([false, false, false, false, true, false], [[None; 3]; 6])
        );
        assert!(!finding_fields(&result).is_empty());
    }

    #[test]
    #[ignore = "requires a live Windows dsregcmd capture"]
    fn dsregcmd_shareable_bundle_native_acceptance() {
        let capture = tauri::async_runtime::block_on(capture_dsregcmd())
            .unwrap_or_else(|_| panic!("the live DsRegCmd capture must succeed"));
        let bundle_path = capture
            .bundle_path
            .expect("a successful capture stages a bundle");
        let raw = read_artifacts(Path::new(&bundle_path));
        let raw_values: Vec<_> = raw
            .iter()
            .flat_map(|(path, text)| decoded_values(path, text))
            .collect();
        let identities = bundle_identities(Path::new(&bundle_path), &capture.input, &raw);
        assert!(
            !identities.is_empty(),
            "this lab capture carries no eligible identities"
        );

        let destination =
            tempfile::tempdir().unwrap_or_else(|_| panic!("create temporary export destination"));
        let expected = super::analyzed_expectation(
            &bundle_path,
            capture.input,
            capture.evidence_file_path.expect("captured evidence path"),
        );
        let projected = tauri::async_runtime::block_on(export_dsregcmd_shareable_bundle(
            bundle_path.clone(),
            destination.path().to_string_lossy().into_owned(),
            expected,
        ))
        .unwrap_or_else(|_| panic!("the shareable export must succeed"));
        let exported = read_artifacts(Path::new(&projected.bundle_path));
        let exported_values: Vec<_> = exported
            .iter()
            .flat_map(|(path, text)| decoded_values(path, text))
            .collect();

        println!("RAW_FILE_COUNT={}", raw.len());
        println!("PROJECTED_FILE_COUNT={}", exported.len());
        assert_eq!(
            exported.len(),
            projected.artifact_count,
            "export count differs from disk"
        );
        assert!(
            raw.iter()
                .map(|(path, _)| path)
                .eq(exported.iter().map(|(path, _)| path)),
            "the hand-off changed its artifact inventory",
        );
        assert!(exported
            .iter()
            .any(|(path, _)| path.starts_with("evidence/registry/")));

        for (label, value) in &identities {
            let raw_hits = count_values(&raw_values, value);
            let exported_hits = count_values(&exported_values, value);
            println!("IDENTITY_OCCURRENCES class={label} raw={raw_hits} projected={exported_hits}");
            assert!(
                raw_hits > 0,
                "the capture does not contain the {label} specimen"
            );
            assert_eq!(
                exported_hits, 0,
                "the captured {label} survived publication"
            );
        }
        assert!(
            exported_values
                .iter()
                .all(|value| !value.contains("oversized text omitted")),
            "a projected artifact was omitted by the size limit",
        );
        let working_root = std::env::temp_dir();
        assert_eq!(
            count_values(
                &exported_values,
                working_root.to_string_lossy().trim_end_matches(['\\', '/'])
            ),
            0,
            "the working directory survived publication",
        );

        let raw_analysis = reopen_analysis(bundle_path);
        let projected_analysis = reopen_analysis(projected.bundle_path);
        assert_eq!(
            evidence_coverage(&raw_analysis),
            evidence_coverage(&projected_analysis),
            "reopened analysis lost or gained an evidence class",
        );
        assert_eq!(
            raw_analysis
                .event_log_analysis
                .as_ref()
                .map(|logs| logs.entries.len()),
            projected_analysis
                .event_log_analysis
                .as_ref()
                .map(|logs| logs.entries.len()),
            "reopened analysis changed the number of event log entries",
        );
        let raw_findings = finding_fields(&raw_analysis);
        let projected_findings = finding_fields(&projected_analysis);
        println!("RAW_FINDING_COUNT={}", raw_findings.len());
        println!("PROJECTED_FINDING_COUNT={}", projected_findings.len());
        let fields_match = raw_findings == projected_findings;
        println!("FINDING_DECISIONS_EVIDENCE_AND_CODES_MATCH={fields_match}");
        assert!(
            fields_match,
            "the reopened bundle changed diagnostic decisions, evidence or codes",
        );

        if raw_analysis.facts.join_state.domain_joined == Some(true) {
            let domains: Vec<_> = identities
                .iter()
                .filter(|(label, _)| *label == "DomainName")
                .map(|(_, value)| value.as_str())
                .collect();
            assert!(
                !domains.is_empty(),
                "the domain-joined capture carries no eligible domain"
            );
            // The reopened analysis projects its own messages. Inspect the
            // decoded files to compare the original and exported occurrences.
            let raw_log = event_log_artifact(&raw);
            let projected_log = event_log_artifact(&exported);
            assert_eq!(
                raw_log.entries.len(),
                projected_log.entries.len(),
                "event log artifact entry count changed"
            );
            let count_pairs = |message: &str| qualified_pairs(message, &domains);
            let mut raw_pairs = 0;
            let mut projected_pairs = 0;
            for (raw_event, projected_event) in raw_log.entries.iter().zip(&projected_log.entries) {
                assert!(
                    raw_event.id == projected_event.id,
                    "the reopened event order changed"
                );
                let entry_pairs = count_pairs(&raw_event.message);
                raw_pairs += entry_pairs;
                projected_pairs += count_pairs(&projected_event.message);
                assert!(
                    matched_account_replacements(
                        &raw_event.message,
                        &projected_event.message,
                        &domains,
                    ) == entry_pairs,
                    "an event log lost qualified account text without a replacement",
                );
            }
            println!("RAW_EVENT_LOG_QUALIFIED_COUNT={raw_pairs}");
            println!("PROJECTED_EVENT_LOG_QUALIFIED_COUNT={projected_pairs}");
            assert!(
                raw_pairs > 0,
                "the lab event log carries no domain-qualified account"
            );
            assert_eq!(
                projected_pairs, 0,
                "a domain-qualified account survived publication"
            );
        }
    }
}
