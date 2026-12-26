use cmtraceopen_parser::dsregcmd::{redacted_bundle_artifacts, DsregcmdBundleArtifact};

const STATUS: &str = "evidence/command-output/dsregcmd-status.txt";

fn project_note_artifacts(paths: [&str; 2]) -> Result<Vec<DsregcmdBundleArtifact>, String> {
    let artifacts = paths
        .into_iter()
        .zip(["first note contents", "second note contents"])
        .map(|(relative_path, text)| DsregcmdBundleArtifact {
            relative_path: relative_path.into(),
            text: text.into(),
        })
        .collect();
    redacted_bundle_artifacts(
        "AzureAdJoined : YES\n",
        Default::default(),
        artifacts,
        "2026-03-10T10:30:00Z".parse().unwrap(),
    )
}

#[test]
fn bundle_projection_rejects_duplicate_artifact_paths() {
    let error = project_note_artifacts(["evidence/notes.txt", "evidence/notes.txt"])
        .expect_err("duplicate paths must stop projection");
    assert!(!error.contains("notes.txt"));
    assert!(!error.contains("note contents"));
}

#[test]
fn bundle_projection_rejects_artifact_paths_that_differ_only_by_separator() {
    let error = project_note_artifacts(["evidence/notes.txt", r"evidence\notes.txt"])
        .expect_err("slash and backslash paths name the same artifact");
    assert!(!error.contains("notes.txt"));
    assert!(!error.contains("note contents"));
}

#[test]
fn bundle_projection_retains_distinct_artifact_paths() {
    let artifacts = project_note_artifacts(["evidence/notes.txt", "evidence/other.txt"])
        .expect("distinct artifact paths should project");
    assert_eq!(
        artifacts
            .iter()
            .map(|artifact| (artifact.relative_path.as_str(), artifact.text.as_str()))
            .collect::<Vec<_>>(),
        [
            ("evidence/notes.txt", "first note contents"),
            ("evidence/other.txt", "second note contents"),
        ]
    );
}

#[test]
fn short_domain_in_export_paths() {
    let export = |domain: &str, path: &str| {
        redacted_bundle_artifacts(
            &format!("AzureAdJoined : YES\nDomainName : {domain}\n"),
            Default::default(),
            vec![DsregcmdBundleArtifact {
                relative_path: path.into(),
                text: "ok".into(),
            }],
            "2026-03-10T10:30:00Z".parse().unwrap(),
        )
    };

    for path in [
        "evidence/ACME.txt",
        "evidence/aCmE.backup.txt",
        "evidence/ACME.backup/notes.txt",
        r"evidence\aCmE.backup.txt",
        r"evidence\AcMe.backup\notes.txt",
    ] {
        let error = export("ACME", path)
            .err()
            .unwrap_or_else(|| panic!("accepted {path}"));
        assert!(!error.to_ascii_lowercase().contains("acme"));
    }

    assert!(export("ALPHA", "evidence/review.aLpHa.notes.txt").is_err());
    assert!(export("AC.ME", "evidence/ac.me.txt").is_err());
    assert!(export("AC.ME", "evidence/ac.me.backup.txt").is_err());
    assert!(export("AC.ME", "evidence/ac.me.backup/notes.txt").is_err());
    assert!(export("AC.ME", "evidence/mac.me.backup.txt").is_ok());

    for path in [
        "evidence/ACMECORP.backup.txt",
        "evidence/ACMECORP.backup/notes.txt",
    ] {
        let artifacts = export("ACME", path).unwrap();
        assert!(artifacts
            .iter()
            .any(|artifact| artifact.relative_path == path));
    }
}

#[test]
fn joininfo_registry_domain() {
    let registry = r#"[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo\8F9B2B41-1C0D-4F3A-9A1B-7D2E5C6F8A90]
"IdpDomain"="tenant.example.test"
"#;
    let artifact = |path: &str, text: &str| DsregcmdBundleArtifact {
        relative_path: path.into(),
        text: text.into(),
    };
    let export = |artifacts| {
        redacted_bundle_artifacts(
            "AzureAdJoined : NO\n",
            Default::default(),
            artifacts,
            "2026-03-10T10:30:00Z".parse().unwrap(),
        )
    };

    for notes_first in [false, true] {
        let mut inputs = vec![
            artifact("join.REG", registry),
            artifact("notes.txt", "TeNaNt.ExAmPlE.TeSt unrelated.example.test"),
        ];
        if notes_first {
            inputs.reverse();
        }
        let outputs = export(inputs).unwrap();
        for path in ["join.REG", "notes.txt"] {
            let output = outputs.iter().find(|a| a.relative_path == path).unwrap();
            assert!(!output
                .text
                .to_ascii_lowercase()
                .contains("tenant.example.test"));
            if path == "notes.txt" {
                assert!(output.text.contains("unrelated.example.test"));
            }
        }
    }

    assert!(export(vec![
        artifact("notes.TeNaNt.ExAmPlE.TeSt.txt", "unrelated control"),
        artifact("join.REG", registry),
    ])
    .is_err());
}

const JOININFO_REGISTRY_ROOT: &str =
    r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo";
const JOININFO_REGISTRY_CHILD_ID: &str = "8F9B2B41-1C0D-4F3A-9A1B-7D2E5C6F8A90";

#[test]
fn joininfo_registry_domain_stays_within_immediate_child_keys() {
    let child = format!(r"{JOININFO_REGISTRY_ROOT}\{JOININFO_REGISTRY_CHILD_ID}");
    for next_key in [
        JOININFO_REGISTRY_ROOT.to_owned(),
        format!(r"{child}\Nested"),
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Fixture".to_owned(),
    ] {
        let registry = format!(
            "[{child}]\n\"iDPdOMAIN\"=\"tenant.example.test\"\n[{next_key}]\n\"IdpDomain\"=\"public.example.test\"\n"
        );
        let projected = project_one_artifact("join.REG", &registry);
        assert!(projected.contains("\"iDPdOMAIN\"=\"[tenant:"), "{next_key}");
        assert!(!projected.contains("tenant.example.test"), "{next_key}");
        assert!(projected.contains("\"IdpDomain\"=\"public.example.test\""));
    }
}

#[test]
fn joininfo_registry_domain_rejects_invalid_values() {
    for value in [
        r#""tenant\q.example.test""#,
        "hex(2):74,00,00,00",
        r#""abc""#,
        r#""  abc  ""#,
        r#""IdpDomain""#,
        r#""iDPdOMAIN""#,
        r#""JoinInfo""#,
        r#""CurrentControl""#,
        r#""SYSTEM""#,
    ] {
        let result = redacted_bundle_artifacts(
            "AzureAdJoined : NO\n",
            Default::default(),
            vec![DsregcmdBundleArtifact {
                relative_path: "join.REG".into(),
                text: format!(
                    "[{JOININFO_REGISTRY_ROOT}\\{JOININFO_REGISTRY_CHILD_ID}]\n\"IdpDomain\"={value}\n"
                ),
            }],
            "2026-03-10T10:30:00Z".parse().unwrap(),
        );
        assert!(result.is_err(), "accepted IdpDomain={value}");
    }
}

#[test]
fn joininfo_registry_domain_reexports_masked_values_unchanged() {
    let registry = format!(
        "[{JOININFO_REGISTRY_ROOT}\\{JOININFO_REGISTRY_CHILD_ID}]\n\"IdpDomain\"=\"tenant.example.test\"\n"
    );
    let projected = project_one_artifact("join.REG", &registry);
    assert!(projected.contains("\"IdpDomain\"=\"[tenant:"));
    assert!(!projected.contains("tenant.example.test"));
    assert_eq!(project_one_artifact("join.REG", &projected), projected);
}

const OVERSIZED_FIXTURE_MARKER: &str = "synthetic-oversize-evidence";

fn oversized_evidence_text() -> String {
    let marker = OVERSIZED_FIXTURE_MARKER;
    format!("{marker}{}{marker}", "x".repeat(262_145 - 2 * marker.len()))
}

fn assert_oversized_artifact_rejected(path: &str, text: String) {
    let error = redacted_bundle_artifacts(
        "AzureAdJoined : YES\n",
        Default::default(),
        vec![DsregcmdBundleArtifact {
            relative_path: path.into(),
            text,
        }],
        "2026-03-10T10:30:00Z".parse().unwrap(),
    )
    .expect_err("oversized evidence must block export");
    assert!(!error.contains(OVERSIZED_FIXTURE_MARKER));
}

#[test]
fn oversized_plain_text_line_refuses_export() {
    assert_oversized_artifact_rejected("evidence/notes.txt", oversized_evidence_text());
}

#[test]
fn oversized_decoded_event_message_refuses_export() {
    let events = serde_json::json!({"entries": [{"id": 1, "message": oversized_evidence_text()}]});
    assert_oversized_artifact_rejected(
        "evidence/event-logs/dsregcmd-events.json",
        events.to_string(),
    );
}

#[test]
fn literal_omission_marker_in_short_note_refuses_export() {
    let export = |text: &str| {
        redacted_bundle_artifacts(
            "AzureAdJoined : YES\n",
            Default::default(),
            vec![DsregcmdBundleArtifact {
                relative_path: "evidence/notes.txt".into(),
                text: text.into(),
            }],
            "2026-03-10T10:30:00Z".parse().unwrap(),
        )
    };
    let name = "Fixture Avery";
    let ordinary = format!("{name} wrote an ordinary note.");
    assert_eq!(export(&ordinary).unwrap()[0].text, ordinary);

    let quoted = format!("{ordinary} Quoted: \"[redacted: oversized text omitted]\".");
    let error = export(&quoted).expect_err("the literal omission marker must block export");
    assert!(error.contains("omission marker"));
    assert!(!error.contains("oversiz") && !error.contains("redaction limit"));
    assert!(!error.contains(name));
}

fn project_one_artifact(path: &str, text: &str) -> String {
    redacted_bundle_artifacts(
        "AzureAdJoined : YES\n",
        Default::default(),
        vec![DsregcmdBundleArtifact {
            relative_path: path.into(),
            text: text.into(),
        }],
        "2026-03-10T10:30:00Z".parse().unwrap(),
    )
    .expect("the synthetic bundle projects")
    .pop()
    .expect("one projected artifact")
    .text
}

#[test]
fn scheduled_task_projection_rejects_duplicate_query_outcomes() {
    let path = "evidence/scheduled-tasks/enterprise-mgmt-tasks.json";
    let valid = r#"{"enterpriseMgmtGuids":[],"querySucceeded":true}"#;
    let projected = project_one_artifact(path, valid);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&projected).unwrap(),
        serde_json::from_str::<serde_json::Value>(valid).unwrap()
    );

    let source = r#"{"enterpriseMgmtGuids":[],"querySucceeded":false,"querySucceeded":true}"#;
    let Err(error) = redacted_bundle_artifacts(
        "AzureAdJoined : YES\n",
        Default::default(),
        vec![DsregcmdBundleArtifact {
            relative_path: path.into(),
            text: source.into(),
        }],
        "2026-03-10T10:30:00Z".parse().unwrap(),
    ) else {
        panic!("duplicate query outcomes must block export");
    };
    assert!(!error.contains(source));
}

#[test]
fn nested_review_notes_mask_identities_by_field_name() {
    let tenant = "99999999-8888-4777-8666-555555555555";
    let app = "4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b";
    let notes = serde_json::json!({"notes": [{
        "TenantId": tenant, "Account Name": "Administrator", "appId": app
    }]});
    let text = project_one_artifact("evidence/review/notes.json", &notes.to_string());
    let published: serde_json::Value = serde_json::from_str(&text).unwrap();
    let note = &published["notes"][0];
    assert_eq!(note["appId"], app);
    assert!(!published.to_string().contains(tenant));
    assert_eq!(note["Account Name"], "restricted");
}

#[test]
fn non_string_accounts_are_indistinguishable_in_review_notes() {
    use serde_json::json;

    let notes = json!({"notes": [
        {"Account Name": 123456, "id": 1, "codes": [401]},
        {"Account Name": ["Administrator", "operator"], "id": 1, "codes": [401]}
    ]});
    let text = project_one_artifact("evidence/review/notes.json", &notes.to_string());
    let published: serde_json::Value = serde_json::from_str(&text).unwrap();
    let safe = json!({"Account Name": "restricted", "id": 1, "codes": [401]});
    assert_eq!(published, json!({"notes": [safe, safe]}));
}

#[test]
fn typed_event_and_scp_members_keep_their_formats() {
    use serde_json::json;

    let project = |path, input: serde_json::Value| {
        serde_json::from_str::<serde_json::Value>(&project_one_artifact(path, &input.to_string()))
            .unwrap()
    };
    let events = project(
        "evidence/event-logs/dsregcmd-events.json",
        json!({"entries": [{"id": 1, "computer": "PC1", "message": "Registration failed at step 3."}]}),
    );
    let entry = &events["entries"][0];
    assert_eq!(entry["id"], 1);
    assert_eq!(entry["message"], "Registration failed at step 3.");
    assert!(entry["computer"].as_str().unwrap().starts_with("[host:"));

    let scp = project(
        "evidence/connectivity/scp-query.json",
        json!({"scpFound": true, "tenantDomain": "LAB", "keywords": ["azureADName:LAB"]}),
    );
    let domain = scp["tenantDomain"].as_str().unwrap();
    assert!(domain.starts_with("[tenant:"));
    assert_eq!(scp["scpFound"], true);
    assert_eq!(scp["keywords"], json!([format!("azureADName:{domain}")]));
}

#[test]
fn status_keeps_wrapped_messages_together_for_redaction() {
    let status = concat!(
        "AzureAdJoined : YES\r\n",
        "Server Message : jane.doe@\r\n  example.invalid\r\n",
        "Server Message : setup.exe -Password\r\n  hunter2\r\n",
        "Client ErrorCode : 0x801c03f2\r\n",
    );
    let text = project_one_artifact(STATUS, status);
    assert!(text.contains("Client ErrorCode : 0x801c03f2"));
    assert!(!text.contains("jane.doe"));
    assert!(!text.contains("example.invalid"));
    assert!(!text.contains("hunter2"));
}

#[test]
fn domain_identity_does_not_erase_join_state_labels() {
    let status = "AzureAdJoined : YES\r\nDomainName : JOINED\r\nDomainJoined : YES\r\n";
    let text = project_one_artifact(STATUS, status);
    assert!(text.contains("DomainName : [tenant:"));
    assert!(text.contains("AzureAdJoined : YES"));
    assert!(text.contains("DomainJoined : YES"));
}

#[test]
fn status_masks_both_parts_of_a_short_wrapped_user_identity() {
    let status = concat!(
        "AzureAdJoined : YES\r\n",
        "User Identity : jane@\r\n  example.invalid\r\n",
        "Client ErrorCode : 0x801c03f2\r\n",
    );
    let text = project_one_artifact(STATUS, status);
    assert!(text.contains("Client ErrorCode : 0x801c03f2"));
    assert!(!text.contains("jane"));
    assert!(!text.contains("example.invalid"));
}

#[test]
fn malformed_typed_json_identities_block_export_but_nulls_survive() {
    use serde_json::json;

    let project = |path: &str, input: &serde_json::Value| {
        redacted_bundle_artifacts(
            "AzureAdJoined : YES\n",
            Default::default(),
            vec![DsregcmdBundleArtifact {
                relative_path: path.into(),
                text: input.to_string(),
            }],
            "2026-03-10T10:30:00Z".parse().unwrap(),
        )
    };
    let mut accepted = Vec::new();
    for (events, scp) in [
        (
            "evidence/event-logs/dsregcmd-events.json",
            "evidence/connectivity/scp-query.json",
        ),
        (
            r"evidence\event-logs\dsregcmd-events.json",
            r"evidence\connectivity\scp-query.json",
        ),
    ] {
        for (path, input) in [
            (events, json!({"entries": [{"id": 1, "computer": null}]})),
            (
                scp,
                json!({"scpFound": true, "tenantDomain": null, "azureadId": null, "domainController": null}),
            ),
        ] {
            let artifacts = project(path, &input).expect("valid typed artifact projects");
            assert_eq!(artifacts.len(), 1);
            assert_eq!(artifacts[0].relative_path, path);
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&artifacts[0].text).unwrap(),
                input
            );
        }

        for (path, input) in [
            (events, json!([{"entries": [{"id": 1, "computer": "PC1"}]}])),
            (scp, json!([true, "LAB", null, [], null, null])),
            (events, json!({"entries": 42})),
            (scp, json!({"scpFound": true, "keywords": [42]})),
            (events, json!({"entries": [{"id": 1, "computer": ["PC1"]}]})),
            (events, json!({"entries": [{"id": 2, "computer": 123456}]})),
            (scp, json!({"scpFound": true, "tenantDomain": ["LAB"]})),
            (scp, json!({"scpFound": true, "azureadId": 123456})),
            (
                scp,
                json!({"scpFound": true, "domainController": {"name": "PC1"}}),
            ),
        ] {
            if project(path, &input).is_ok() {
                accepted.push((path, input));
            }
        }
    }
    assert!(accepted.is_empty(), "export accepted {accepted:?}");
}

#[test]
fn review_tenant_masks_status_mentions_in_either_artifact_order() {
    let tenant = "99999999-8888-4777-8666-555555555555";
    let app = "4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b";
    let capture =
        format!("AzureAdJoined : YES\r\nServer Message : discovery failed for {tenant}\r\n");
    let status = DsregcmdBundleArtifact {
        relative_path: STATUS.into(),
        text: capture.clone(),
    };
    let notes = DsregcmdBundleArtifact {
        relative_path: "evidence/review/notes.json".into(),
        text: serde_json::json!({"notes": [{"TenantId": tenant, "appId": app}]}).to_string(),
    };
    for artifacts in [vec![status.clone(), notes.clone()], vec![notes, status]] {
        let published = redacted_bundle_artifacts(
            &capture,
            Default::default(),
            artifacts,
            "2026-03-10T10:30:00Z".parse().unwrap(),
        )
        .unwrap();
        let status = published
            .iter()
            .find(|a| a.relative_path == STATUS)
            .unwrap();
        assert!(status
            .text
            .contains("Server Message : discovery failed for"));
        assert!(!status.text.contains(tenant));
        let notes = published
            .iter()
            .find(|a| a.relative_path != STATUS)
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&notes.text).unwrap();
        assert!(!value.to_string().contains(tenant));
        assert_eq!(value["notes"][0]["appId"], app);
    }
}

#[test]
fn domain_identity_does_not_erase_the_hyphenated_sync_join_label() {
    let status = concat!(
        "AzureAdJoined : YES\r\n",
        "DomainName : FALLBACK\r\n",
        "Fallback to Sync-Join : ENABLED\r\n",
    );
    let text = project_one_artifact(STATUS, status);
    assert!(text.contains("DomainName : [tenant:"));
    assert!(text.contains("Fallback to Sync-Join : ENABLED"));
}
