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
fn registry_encoded_safe_path_and_binary_stay_unchanged() {
    let path = "%SystemRoot%\\System32\\drivers\\HTTP.sys\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(",");
    let source = format!(
        "Windows Registry Editor Version 5.00\n\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Test]\n\"Path\"=hex(2):{path}\n\"Binary\"=hex:00,d8,ff\n"
    );
    assert_eq!(project_one_artifact("other.REG", &source), source);
}

#[test]
fn registry_encoded_invalid_strings_refuse_export_without_echoing_input() {
    for value in ["hex(2):73,00,00,d8,00,00", r"HeX(7):73,00,\"] {
        let error = redacted_bundle_artifacts(
            "AzureAdJoined : YES\n",
            Default::default(),
            vec![DsregcmdBundleArtifact {
                relative_path: "evidence/registry/hkcu-policies.reg".into(),
                text: format!("[HKEY_LOCAL_MACHINE\\SOFTWARE\\Test]\n\"Servers\"={value}\n"),
            }],
            "2026-03-10T10:30:00Z".parse().unwrap(),
        )
        .expect_err("damaged registry strings cannot be checked for identities");
        assert!(!error.contains("Servers"));
        assert!(!error.contains("73,00"));
    }
}

fn check_pair_order(source: [(&str, &str); 2], hidden: &str) -> Option<[String; 2]> {
    let project = |pair: [(&str, &str); 2]| {
        let artifacts = pair.map(|(path, text)| DsregcmdBundleArtifact {
            relative_path: path.into(),
            text: text.into(),
        });
        let files = match redacted_bundle_artifacts(
            "AzureAdJoined : YES\n",
            Default::default(),
            artifacts.into(),
            "2026-03-10T10:30:00Z".parse().unwrap(),
        ) {
            Ok(files) => files,
            Err(error) => {
                assert!(!error.to_ascii_lowercase().contains(hidden));
                return None;
            }
        };
        assert_eq!(files.len(), 2);
        Some(source.map(|(path, _)| {
            let file = files
                .iter()
                .find(|file| file.relative_path == path)
                .unwrap();
            assert!(!file.text.to_ascii_lowercase().contains(hidden));
            file.text.clone()
        }))
    };
    let forward = project(source);
    assert_eq!(forward, project([source[1], source[0]]));
    forward
}

#[test]
fn bundle_pair_masks_a_restricted_password_repeated_in_an_ordinary_note() {
    let path = "evidence/notes.txt";
    let note = "Review hunter2 unrelated.example.test";
    assert_eq!(project_one_artifact(path, note), note);
    let fields = r#"{"Password":"hunter2","note":"hunter2","codes":[401]}"#;
    let [masked, review] = check_pair_order(
        [("evidence/review/notes.json", fields), (path, note)],
        "hunter2",
    )
    .expect("a repeated password can be masked without losing the diagnostic");
    let value: serde_json::Value = serde_json::from_str(&masked).unwrap();
    assert_eq!(value["Password"], "restricted");
    assert_eq!(value["note"], "[redacted]");
    assert_eq!(value["codes"][0], 401);
    assert!(review.contains("unrelated.example.test"));
}

#[test]
fn bundle_pair_restricted_values_in_short_and_nested_fields_do_not_escape() {
    for (fields, hidden) in [
        (r#"{"Password":"q7!","note":"q7!"}"#, "q7!"),
        (
            r#"{"Credentials":[{"value":"purple412"}],"note":"purple412"}"#,
            "purple412",
        ),
    ] {
        let result = check_pair_order(
            [("evidence/notes.json", fields), ("more.txt", "code 401")],
            hidden,
        );
        if let Some([_, note]) = result {
            assert_eq!(note, "code 401");
        }
    }
}

fn check_restricted_overlap(key: &str, value: &str, repeat: &str, hidden: &[&str]) {
    let fields = serde_json::json!({(key): value, "codes": [401]}).to_string();
    check_restricted_fields(key, &fields, repeat, hidden);
}

fn check_restricted_fields(key: &str, fields: &str, repeat: &str, hidden: &[&str]) {
    let json = ("evidence/review/notes.json", fields);
    let path = "evidence/notes.txt";
    let [masked, control] = check_pair_order([json, (path, "code 401")], hidden[0])
        .expect("a restricted field alone should permit Masked export");
    let projected: serde_json::Value = serde_json::from_str(&masked).unwrap();
    assert_eq!(projected[key], "restricted");
    assert_eq!(projected["codes"][0], 401);
    assert_eq!(control, "code 401");

    let review = format!("Review {repeat}\ncode 401");
    check_restricted_refusal(json, (path, review.as_str()), hidden);
}

fn check_restricted_refusal(json: (&str, &str), note: (&str, &str), hidden: &[&str]) {
    for pair in [[json, note], [note, json]] {
        let artifacts = pair.map(|(path, text)| DsregcmdBundleArtifact {
            relative_path: path.into(),
            text: text.into(),
        });
        let Err(error) = redacted_bundle_artifacts(
            "AzureAdJoined : YES\n",
            Default::default(),
            artifacts.into(),
            "2026-03-10T10:30:00Z".parse().unwrap(),
        ) else {
            panic!("conflicting restricted spans must withhold Masked export");
        };
        let lower = error.to_ascii_lowercase();
        for fragment in hidden {
            assert!(!lower.contains(*fragment), "refusal echoed sensitive text");
        }
    }
}

#[test]
fn restricted_overlap_refuses_a_short_principal_inside_a_longer_address() {
    check_restricted_overlap(
        "UserPrincipalName",
        "a@LAB",
        "mary.a@LAB",
        &["a@lab", "mary", "lab"],
    );
}

#[test]
fn restricted_overlap_refuses_a_password_phrase_split_by_email_masking() {
    let phrase = "violet-private ann@example.test purple412";
    check_restricted_overlap(
        "Password",
        phrase,
        phrase,
        &["violet", "private", "ann", "example.test", "purple412"],
    );
}

#[test]
fn restricted_overlap_refuses_a_phrase_split_by_a_password_assignment() {
    let phrase = "violet-private Password=orbit purple412";
    check_restricted_overlap(
        "Password",
        phrase,
        phrase,
        &["violet", "private", "orbit", "purple412"],
    );
}

#[test]
fn restricted_phrase_refuses_an_assignment_covering_only_the_first_word() {
    let phrase = "violet-private purple412";
    check_restricted_overlap(
        "Password",
        phrase,
        &format!("Password={phrase}"),
        &["violet", "private", "purple412"],
    );
}

fn check_wrapped_password_phrase(eol: &str) {
    let phrase = format!("violet-private ann@{eol}  example.test purple412");
    check_restricted_overlap(
        "Password",
        &phrase,
        &phrase,
        &["violet", "private", "ann", "example.test", "purple412"],
    );
}

#[test]
fn restricted_phrase_refuses_a_wrapped_email_with_lf() {
    check_wrapped_password_phrase("\n");
}

#[test]
fn restricted_phrase_refuses_a_wrapped_email_with_crlf() {
    check_wrapped_password_phrase("\r\n");
}

#[test]
fn restricted_phrase_allows_a_fully_masked_sid_in_a_note() {
    let sid = "S-1-5-21-3623811015-3361044348-30300820-500";
    let fields = serde_json::json!({"UserId": sid, "codes": [401]}).to_string();
    let note = format!("Review {sid}\ncode 401");
    let [masked, review] = check_pair_order(
        [
            ("evidence/review/notes.json", &fields),
            ("evidence/notes.txt", &note),
        ],
        "3623811015",
    )
    .expect("a fully masked SID should permit Masked export");
    let projected: serde_json::Value = serde_json::from_str(&masked).unwrap();
    assert_eq!(projected["UserId"], "restricted");
    assert_eq!(projected["codes"][0], 401);
    assert!(review.starts_with("Review ["));
    assert!(review.ends_with("]\ncode 401"));
}

#[test]
fn restricted_outside_email_suffix_splits_the_repeat() {
    let phrase = "violet-private purple412";
    check_restricted_overlap(
        "Password",
        phrase,
        &format!("{phrase}@example.test"),
        &["violet", "private", "purple412", "example.test"],
    );
}

#[test]
fn restricted_outside_profile_prefix_splits_the_repeat() {
    let phrase = r"violet-private\purple412";
    check_restricted_overlap(
        "Password",
        phrase,
        &format!(r"C:\Users\{phrase}"),
        &["violet", "private", "purple412"],
    );
}

#[test]
fn restricted_outside_email_separate_from_the_repeat_allows_export() {
    let fields = r#"{"Password":"violet-private purple412","codes":[401]}"#;
    let note = "Review violet-private purple412 then contact leah@example.test\ncode 401";
    let [masked, review] = check_pair_order(
        [
            ("evidence/review/notes.json", fields),
            ("evidence/notes.txt", note),
        ],
        "violet",
    )
    .expect("a separate address and a repeated phrase can both be masked");
    let projected: serde_json::Value = serde_json::from_str(&masked).unwrap();
    assert_eq!(projected["Password"], "restricted");
    assert_eq!(projected["codes"][0], 401);
    assert!(review.starts_with("Review [redacted] then contact ["));
    assert!(review.ends_with("]\ncode 401"));
    for fragment in ["purple412", "leah", "example.test"] {
        assert!(!review.contains(fragment));
    }
}

fn check_principal_gap(repeat: &str) {
    let fields = serde_json::json!({
        "Password": "violet-private purple412",
        "UserPrincipalName": "purple412@LAB",
        "codes": [401],
    });
    check_restricted_fields(
        "Password",
        &fields.to_string(),
        repeat,
        &["violet", "private", "purple412", "lab"],
    );
}

#[test]
fn restricted_gap_refuses_a_repeat_split_by_a_classified_principal() {
    check_principal_gap("violet-private purple412@LAB");
}

#[test]
fn restricted_gap_refuses_one_split_among_two_repeats() {
    check_principal_gap("violet-private purple412 then violet-private purple412@LAB");
    check_principal_gap("violet-private purple412@LAB then violet-private purple412");
}

fn check_command_gap(eol: &str) {
    let phrase = format!("violet-private{eol}purple412");
    check_restricted_overlap(
        "Password",
        &phrase,
        &format!("-Password {phrase}"),
        &["violet", "private", "purple412"],
    );
}

#[test]
fn restricted_gap_refuses_a_repeat_split_by_a_command_with_lf() {
    check_command_gap("\n");
}

#[test]
fn restricted_gap_refuses_a_repeat_split_by_a_command_with_crlf() {
    check_command_gap("\r\n");
}

#[test]
fn restricted_coverage_refuses_a_repeat_across_registry_comment_lines() {
    let fields = r#"{"Password":"violet-private\r\n; purple412","codes":[401]}"#;
    let json = ("evidence/review/notes.json", fields);
    let path = "evidence/registry/hkcu-policies.reg";
    let header = format!("Windows Registry Editor Version 5.00\r\n\r\n[{OS_ROOT}]\r\n");
    let build = r#""CurrentBuild"="22631""#;
    let clean = format!("{header}; ordinary\r\n; code 401\r\n{build}\r\n");
    let [_, saved] = check_pair_order([json, (path, &clean)], "violet")
        .expect("unrelated registry comments should permit Masked export");
    assert_eq!(saved, clean);

    let repeated = format!("{header}; violet-private\r\n; purple412\r\n{build}\r\n");
    check_restricted_refusal(json, (path, &repeated), &["violet", "private", "purple412"]);
}

#[test]
fn restricted_coverage_allows_a_whole_quoted_assignment_in_a_note() {
    let fields = r#"{"Password":"violet-private purple412","codes":[401]}"#;
    let note = "Review Password=\"violet-private purple412\"\ncode 401";
    let [masked, review] = check_pair_order(
        [
            ("evidence/review/notes.json", fields),
            ("evidence/notes.txt", note),
        ],
        "violet",
    )
    .expect("the quoted assignment covers the whole repeated password");
    let projected: serde_json::Value = serde_json::from_str(&masked).unwrap();
    assert_eq!(projected["Password"], "restricted");
    assert_eq!(projected["codes"][0], 401);
    assert!(review.starts_with("Review Password=\"["));
    assert!(review.ends_with("]\"\ncode 401"));
    assert!(!review.contains("private"));
    assert!(!review.contains("purple412"));
}

#[test]
fn bundle_pair_secondary_status_kinds_are_order_independent() {
    let host = "AzureAdJoined : YES\nDevice Name : Orchid\n";
    let domain = "AzureAdJoined : YES\nDomainName : Orchid\n";
    if let Some(statuses) =
        check_pair_order([(STATUS, host), ("dsregcmd-status.txt", domain)], "orchid")
    {
        for status in statuses {
            assert!(status.contains("AzureAdJoined : YES"));
            assert!(status.contains(" : ["));
        }
    }
}

#[test]
fn bundle_pair_equal_priority_json_identities_are_order_independent() {
    // The projection treats sigma and final sigma as one identity.
    let first = r#"{"Account Name":"orchidσ","note":"Review orchidς"}"#;
    let second = r#"{"Account Name":"orchidς","note":"Review orchidσ"}"#;
    if let Some(files) = check_pair_order(
        [
            ("evidence/review/notes.json", first),
            ("evidence/review/other.json", second),
        ],
        "orchid",
    ) {
        let [left, right] = files.map(|text| {
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(value["Account Name"], "restricted");
            let note = value["note"].as_str().unwrap();
            assert!(note.starts_with("Review ["));
            note.to_owned()
        });
        assert_eq!(left, right);
    }
}

#[test]
fn shared_json_identity_masks_are_independent_of_artifact_order() {
    use serde_json::{json, Value};

    let notes = "evidence/review/notes.json";
    let events = "evidence/event-logs/dsregcmd-events.json";
    let scp = "evidence/connectivity/scp-query.json";
    let tenant = "99999999-8888-4777-8666-555555555555";
    let app = "4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b";
    let domain = "contoso.example";
    let artifact = |path: &str, value: Value| DsregcmdBundleArtifact {
        relative_path: path.into(),
        text: value.to_string(),
    };
    let mut source = vec![
        artifact(
            notes,
            json!({"notes": [{"TenantId": tenant, "appId": app}]}),
        ),
        artifact(events, json!({"entries": [{"id": 1, "computer": domain}]})),
        artifact(
            scp,
            json!({"scpFound": true, "azureadId": tenant, "tenantDomain": domain}),
        ),
    ];
    let project = |artifacts| {
        let published = redacted_bundle_artifacts(
            "AzureAdJoined : YES\n",
            Default::default(),
            artifacts,
            "2026-03-10T10:30:00Z".parse().unwrap(),
        )
        .unwrap();
        let mut by_path = std::collections::BTreeMap::new();
        for artifact in published {
            let value: Value = serde_json::from_str(&artifact.text).unwrap();
            let text = value.to_string().to_ascii_lowercase();
            assert!(!text.contains(tenant));
            assert!(!text.contains(domain));
            by_path.insert(artifact.relative_path, value);
        }
        assert_eq!(by_path[notes]["notes"][0]["TenantId"], "restricted");
        assert_eq!(by_path[notes]["notes"][0]["appId"], app);
        let id_mask = by_path[scp]["azureadId"].as_str().unwrap();
        let domain_mask = by_path[scp]["tenantDomain"].as_str().unwrap();
        assert!(!id_mask.is_empty() && !domain_mask.is_empty());
        assert_ne!(id_mask, domain_mask);
        assert_eq!(by_path[events]["entries"][0]["computer"], domain_mask);
        by_path
    };

    let forward = project(source.clone());
    source.reverse();
    assert_eq!(forward, project(source));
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

const JOININFO_PATH: &str = "evidence/registry/cdj-joininfo.reg";
const OS_PATH: &str = "evidence/registry/os-version.reg";
const OS_ROOT: &str = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion";

#[test]
fn registry_identity_masks_the_entire_joininfo_user_email() {
    let child = format!(r"{JOININFO_REGISTRY_ROOT}\{JOININFO_REGISTRY_CHILD_ID}");
    for email in ["pat@LAB", "mara'quinn@example.test"] {
        let registry = format!(
            "Windows Registry Editor Version 5.00\r\n\r\n[{child}]\r\n\"uSeReMaIl\"=\"{email}\"\r\n"
        );
        let projected = project_one_artifact(JOININFO_PATH, &registry).to_ascii_lowercase();
        assert!(projected.contains(r#""useremail"=""#));
        for part in email.split(['@', '\'']) {
            assert!(
                !projected.contains(&part.to_ascii_lowercase()),
                "leaked {part}"
            );
        }
    }
}

#[test]
fn registry_identity_masks_os_registration_and_keeps_build_facts() {
    let registry = format!(
        r#"Windows Registry Editor Version 5.00

[{OS_ROOT}]
"RegisteredOwner"="Marin Valdez"
"RegisteredOrganization"="Orchid Lantern"
"CurrentBuild"="22631"
"DisplayVersion"="23H2"
"UBR"=dword:00000fa0
"#
    );
    let projected = project_one_artifact(OS_PATH, &registry);
    for fact in [
        r#""CurrentBuild"="22631""#,
        r#""DisplayVersion"="23H2""#,
        r#""UBR"=dword:00000fa0"#,
    ] {
        assert!(projected.lines().any(|line| line == fact));
    }
    let lower = projected.to_ascii_lowercase();
    for part in ["marin", "valdez", "orchid", "lantern"] {
        assert!(!lower.contains(part), "leaked {part}");
    }
}

#[test]
fn registry_identity_refuses_alternate_value_types() {
    let child = format!(r"{JOININFO_REGISTRY_ROOT}\{JOININFO_REGISTRY_CHILD_ID}");
    for (path, key, field) in [
        (JOININFO_PATH, child.as_str(), "UserEmail"),
        (OS_PATH, OS_ROOT, "RegisteredOwner"),
        (OS_PATH, OS_ROOT, "RegisteredOrganization"),
    ] {
        for value in [
            "hex(2):70,00,61,00,74,00,40,00,4c,00,41,00,42,00,00,00",
            "dword:0000002a",
        ] {
            let error = redacted_bundle_artifacts(
                "AzureAdJoined : YES\n",
                Default::default(),
                vec![DsregcmdBundleArtifact {
                    relative_path: path.into(),
                    text: format!("[{key}]\n\"{field}\"={value}\n"),
                }],
                "2026-03-10T10:30:00Z".parse().unwrap(),
            )
            .expect_err("unsupported registry identity type");
            assert!(!error.contains(value));
        }
    }
}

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

#[test]
fn registry_identity_allows_complete_quoted_password_prompt() {
    let path = "evidence/registry/hkcu-policies.reg";
    let prompt = r#""DisplayPrompt"="Enter Password:""#;
    let build = r#""CurrentBuild"="22631""#;
    for eol in ["\n", "\r\n"] {
        let header = format!("Windows Registry Editor Version 5.00{eol}{eol}[{OS_ROOT}]{eol}");
        let adjacent = format!("{header}{prompt}{eol}{build}{eol}");
        assert!(project_one_artifact(path, &adjacent).contains(build));
    }
}

#[test]
fn registry_identity_protects_wrapped_plain_passwords() {
    let path = "evidence/registry/hkcu-policies.reg";
    for eol in ["\n", "\r\n"] {
        let header = format!("Windows Registry Editor Version 5.00{eol}{eol}[{OS_ROOT}]{eol}");
        let build = r#""CurrentBuild"="22631""#;
        let clean = format!("{header}{build}{eol}");
        assert_eq!(project_one_artifact(path, &clean), clean);
        let version = r#""DisplayVersion"="23H2""#;
        let directory = r#""InstallPath"="C:\\Tools\\access-token""#;
        let adjacent = format!("{header}{version}{eol}{directory}{eol}{build}{eol}");
        assert_eq!(project_one_artifact(path, &adjacent), adjacent);
        let blank_line = format!("Password:{eol}");
        for label in [
            "\"Password\"=",
            "\"Password\"=\"",
            "[PASSWORD:",
            "Password:",
            blank_line.as_str(),
            "setup.exe -Password",
        ] {
            for value in ["hunter2", "(hunter2)"] {
                let published = redacted_bundle_artifacts(
                    "AzureAdJoined : YES\n",
                    Default::default(),
                    vec![DsregcmdBundleArtifact {
                        relative_path: path.into(),
                        text: format!("{header}{label}{eol}  {value}{eol}{build}{eol}"),
                    }],
                    "2026-03-10T10:30:00Z".parse().unwrap(),
                );
                match published {
                    Ok(files) => {
                        assert!(
                            !files[0].text.contains("hunter2"),
                            "wrapped value survived {label}"
                        );
                        assert!(files[0].text.contains(build));
                    }
                    Err(error) => assert!(!error.contains("hunter2")),
                }
            }
        }
    }
}

#[test]
fn registry_identity_masks_are_independent_of_artifact_order() {
    let child = format!(r"{JOININFO_REGISTRY_ROOT}\{JOININFO_REGISTRY_CHILD_ID}");
    let mut source = vec![
        DsregcmdBundleArtifact {
            relative_path: OS_PATH.into(),
            text: format!("[{OS_ROOT}]\n\"RegisteredOwner\"=\"Orchid\"\n"),
        },
        DsregcmdBundleArtifact {
            relative_path: JOININFO_PATH.into(),
            text: format!("[{child}]\n\"IdpDomain\"=\"Orchid\"\n"),
        },
    ];
    let project = |artifacts| {
        let published = redacted_bundle_artifacts(
            "AzureAdJoined : YES\n",
            Default::default(),
            artifacts,
            "2026-03-10T10:30:00Z".parse().unwrap(),
        )
        .expect("both registry identities can be masked");
        let mut by_path = std::collections::BTreeMap::new();
        for artifact in published {
            assert!(!artifact.text.to_ascii_lowercase().contains("orchid"));
            by_path.insert(artifact.relative_path, artifact.text);
        }
        assert!(by_path[OS_PATH].contains("\"RegisteredOwner\"=\"["));
        assert!(by_path[JOININFO_PATH].contains("\"IdpDomain\"=\"["));
        by_path
    };
    let forward = project(source.clone());
    source.reverse();
    assert_eq!(forward, project(source));
}

#[test]
fn registry_identity_refuses_continued_encoded_password() {
    let path = "evidence/registry/hkcu-policies.reg";
    // The wrapped-note fixture's hunter2 value as a terminated REG_EXPAND_SZ.
    let source = concat!(
        "Windows Registry Editor Version 5.00\r\n\r\n",
        "[HKEY_CURRENT_USER\\Software\\Policies\\Fixture]\r\n",
        "\"Password\"=hex(2):68,00,75,00,\\\r\n",
        "  6e,00,74,00,65,00,\\\r\n",
        "  72,00,32,00,00,00\r\n"
    );
    let control = source.replace("Password", "Servers");
    assert_eq!(project_one_artifact(path, &control), control);
    let Err(error) = redacted_bundle_artifacts(
        "AzureAdJoined : YES\n",
        Default::default(),
        vec![DsregcmdBundleArtifact {
            relative_path: path.into(),
            text: source.into(),
        }],
        "2026-03-10T10:30:00Z".parse().unwrap(),
    ) else {
        panic!("encoded password must stop export");
    };
    for fragment in ["hunter2", "68,00", "6e,00", "72,00"] {
        assert!(!error.to_ascii_lowercase().contains(fragment));
    }
}

#[test]
fn registry_identity_hides_apostrophe_email_prefix_in_notes() {
    let email = "mara'quinn@example.test";
    let child = format!(r"{JOININFO_REGISTRY_ROOT}\{JOININFO_REGISTRY_CHILD_ID}");
    let code = "Client ErrorCode : 0x801c03f2";
    let notes = "evidence/notes.txt";
    let result = redacted_bundle_artifacts(
        "AzureAdJoined : YES\n",
        Default::default(),
        vec![
            DsregcmdBundleArtifact {
                relative_path: notes.into(),
                text: format!("Review {email}\n{code}\n"),
            },
            DsregcmdBundleArtifact {
                relative_path: JOININFO_PATH.into(),
                text: format!("[{child}]\n\"UserEmail\"=\"{email}\"\n"),
            },
        ],
        "2026-03-10T10:30:00Z".parse().unwrap(),
    );
    let output = match result {
        Ok(files) => {
            let note = files.iter().find(|a| a.relative_path == notes).unwrap();
            assert!(note.text.contains(code));
            note.text.to_ascii_lowercase()
        }
        Err(error) => error.to_ascii_lowercase(),
    };
    for fragment in ["mara", "quinn", "example.test"] {
        assert!(
            !output.contains(fragment),
            "partial JoinInfo address escaped"
        );
    }
}

const ADDRESS_CAPTURE: &str = "AzureAdJoined : YES\n";
const ADDRESS_CODE: &str = "Client ErrorCode : 0x801c03f2";
const ADDRESS_PARTS: &[&str] = &["mara", "quinn", "example.test"];

fn address_artifacts(
    capture: &str,
    email: Option<&str>,
    note: Option<&str>,
) -> Vec<DsregcmdBundleArtifact> {
    let (path, text) = match note {
        Some(text) => ("evidence/notes.txt", text),
        None => (STATUS, capture),
    };
    let mut artifacts = vec![DsregcmdBundleArtifact {
        relative_path: path.into(),
        text: text.into(),
    }];
    if let Some(email) = email {
        let child = format!(r"{JOININFO_REGISTRY_ROOT}\{JOININFO_REGISTRY_CHILD_ID}");
        artifacts.push(DsregcmdBundleArtifact {
            relative_path: JOININFO_PATH.into(),
            text: format!("[{child}]\n\"UserEmail\"=\"{email}\"\n"),
        });
    }
    artifacts
}

fn check_address_projection(
    capture: &str,
    email: Option<&str>,
    note: Option<&str>,
    diagnostic: &str,
    hidden: &[&str],
) {
    let artifacts = address_artifacts(capture, email, note);
    let path = artifacts[0].relative_path.clone();
    let Ok(files) = redacted_bundle_artifacts(
        capture,
        Default::default(),
        artifacts,
        "2026-03-10T10:30:00Z".parse().unwrap(),
    ) else {
        panic!("the synthetic bundle should project");
    };
    let projected = files
        .iter()
        .find(|file| file.relative_path == path)
        .expect("the narrative artifact should survive");
    assert!(
        projected.text.contains(diagnostic),
        "adjacent diagnostic lost"
    );
    let lower = projected.text.to_ascii_lowercase();
    for fragment in hidden {
        assert!(!lower.contains(*fragment), "sensitive fragment survived");
    }
}

#[test]
fn registry_identity_masks_email_before_a_diagnostic_filename_suffix() {
    // This typed literal exceeds the six-byte threshold for unbounded matching.
    check_address_projection(
        ADDRESS_CAPTURE,
        Some("mara#quinn@example.test"),
        Some("Trace file: Mara#Quinn@EXAMPLE.test_0x801c03f2.log\n"),
        "_0x801c03f2.log",
        ADDRESS_PARTS,
    );
}

#[test]
fn registry_identity_masks_email_wrapped_before_the_domain_in_notes() {
    check_address_projection(
        ADDRESS_CAPTURE,
        Some("mara#quinn@example.test"),
        Some(&format!(
            "Review Mara#Quinn@\r\n  EXAMPLE.test; {ADDRESS_CODE}\n"
        )),
        ADDRESS_CODE,
        ADDRESS_PARTS,
    );
}

#[test]
fn bundle_note_masks_the_password_suffix_after_a_classified_address() {
    check_address_projection(
        ADDRESS_CAPTURE,
        Some("mara#quinn@example.test"),
        Some(&format!(
            "setup.exe Password=mara#quinn@example.test:violet-private\n{ADDRESS_CODE}\n"
        )),
        ADDRESS_CODE,
        &["mara", "quinn", "example.test", "violet", "private"],
    );
}

#[test]
fn bundle_note_masks_a_kelvin_sign_spelling_of_an_ascii_address() {
    check_address_projection(
        ADDRESS_CAPTURE,
        Some("marakquinn@example.test"),
        Some(&format!(
            "Review mara\u{212a}quinn@example.test\n{ADDRESS_CODE}\n"
        )),
        ADDRESS_CODE,
        &["mara", "\u{212a}", "quinn", "example.test"],
    );
}

#[test]
fn bundle_note_masks_a_bare_address_from_a_quoted_user_identity_without_joininfo() {
    check_address_projection(
        "AzureAdJoined : YES\nUser Identity : \"mara#quinn@example.test\"\n",
        None,
        Some(&format!("Review mara#quinn@example.test\n{ADDRESS_CODE}\n")),
        ADDRESS_CODE,
        ADDRESS_PARTS,
    );
}

fn check_address_disagreement(
    capture: &str,
    email: Option<&str>,
    note: Option<&str>,
    hidden: &[&str],
) {
    let original = address_artifacts(capture, email, note);
    let Err(error) = redacted_bundle_artifacts(
        capture,
        Default::default(),
        original.clone(),
        "2026-03-10T10:30:00Z".parse().unwrap(),
    ) else {
        panic!("conflicting address rules must withhold Masked export");
    };
    assert!(original == address_artifacts(capture, email, note));
    let lower = error.to_ascii_lowercase();
    for fragment in hidden {
        assert!(!lower.contains(*fragment), "refusal echoed sensitive text");
    }
}

#[test]
fn address_guard_refuses_password_tail_after_closing_bracket() {
    check_address_disagreement(
        ADDRESS_CAPTURE,
        Some("pat@LAB"),
        Some(&format!(
            "Password=pat@LAB]violet-private\n{ADDRESS_CODE}\n"
        )),
        &["pat", "lab", "violet", "private"],
    );
}

#[test]
fn address_guard_refuses_authorization_tail_after_colon() {
    check_address_disagreement(
        ADDRESS_CAPTURE,
        Some("pat@LAB"),
        Some(&format!(
            "Authorization: pat@LAB:violet-private\n{ADDRESS_CODE}\n"
        )),
        &["pat", "lab", "violet", "private"],
    );
}

#[test]
fn address_guard_refuses_wrap_across_an_independent_password_label() {
    check_address_disagreement(
        ADDRESS_CAPTURE,
        Some("pat@auth.password"),
        Some(&format!(
            "Review pat@\r\n  Auth.Password: violet-private\r\n{ADDRESS_CODE}\r\n"
        )),
        &["pat", "auth.password", "violet", "private"],
    );
}

#[test]
fn address_guard_refuses_a_classified_suffix_of_a_longer_address() {
    check_address_disagreement(
        ADDRESS_CAPTURE,
        Some("ann@example.test"),
        Some(&format!("Review mary.ann@example.test\n{ADDRESS_CODE}\n")),
        &["mary", "ann", "example.test"],
    );
}

#[test]
fn address_guard_refuses_conflicting_wrapped_user_identity_without_joininfo() {
    let status = format!(
        "AzureAdJoined : YES\r\nUser Identity : mara#quinn@\r\n  example.test\r\n{ADDRESS_CODE}\r\n"
    );
    check_address_disagreement(&status, None, None, ADDRESS_PARTS);
}

#[test]
fn address_guard_refuses_a_wrapped_multiword_assignment() {
    check_address_disagreement(
        ADDRESS_CAPTURE,
        Some("pat@auth.tenant"),
        Some(&format!(
            "Review pat@\r\n  Auth.Tenant Id: \"violet-private\"\r\n{ADDRESS_CODE}\r\n"
        )),
        &["pat", "tenant", "violet", "private"],
    );
}

#[test]
fn address_guard_refuses_a_credential_after_a_scheme() {
    check_address_disagreement(
        ADDRESS_CAPTURE,
        Some("pat@LAB"),
        Some(&format!(
            "Authorization: Basic pat@LAB:violet-private\n{ADDRESS_CODE}\n"
        )),
        &["pat", "lab", "violet", "private"],
    );
}

#[test]
fn address_guard_accepts_a_matching_account_before_a_delimiter() {
    check_address_projection(
        ADDRESS_CAPTURE,
        Some("ann@example.test"),
        Some(&format!("UserName=ann@example.test; {ADDRESS_CODE}\n")),
        ADDRESS_CODE,
        &["ann", "example.test"],
    );
}

#[test]
fn address_guard_refuses_a_punctuated_longer_local_part() {
    check_address_disagreement(
        ADDRESS_CAPTURE,
        Some("ann@example.test"),
        Some(&format!("Review mary#ann@example.test\n{ADDRESS_CODE}\n")),
        &["mary", "ann", "example.test"],
    );
}

#[test]
fn address_guard_refuses_a_command_flag_inside_a_domain() {
    check_address_disagreement(
        ADDRESS_CAPTURE,
        Some("pat@LAB-Password"),
        Some(&format!(
            "Review pat@LAB-Password violet-private\n{ADDRESS_CODE}\n"
        )),
        &["pat", "lab", "violet", "private"],
    );
}

#[test]
fn address_guard_prefers_the_whole_known_account_over_its_suffix() {
    check_address_projection(
        "AzureAdJoined : YES\nUser Identity : mary.ann@example.test\n",
        Some("ann@example.test"),
        Some(&format!("UserName=mary.ann@example.test; {ADDRESS_CODE}\n")),
        ADDRESS_CODE,
        &["mary", "ann", "example.test"],
    );
}

#[test]
fn address_guard_accepts_a_switch_like_domain_with_no_argument() {
    for suffix in ["", "\n", "  \r\n"] {
        check_address_projection(
            ADDRESS_CAPTURE,
            Some("pat@LAB-Password"),
            Some(&format!("{ADDRESS_CODE}\nReview pat@LAB-Password{suffix}")),
            ADDRESS_CODE,
            &["pat", "lab-password"],
        );
    }
}

#[test]
fn address_guard_masks_an_exact_address_when_rules_agree() {
    check_address_projection(
        ADDRESS_CAPTURE,
        Some("ann@example.test"),
        Some(&format!("Review ann@example.test\n{ADDRESS_CODE}\n")),
        ADDRESS_CODE,
        &["ann", "example.test"],
    );
}

#[test]
fn registry_identity_masks_punctuated_email_in_notes() {
    check_address_projection(
        ADDRESS_CAPTURE,
        Some("mara#quinn@example.test"),
        Some(&format!("Review mara#quinn@example.test\n{ADDRESS_CODE}\n")),
        ADDRESS_CODE,
        ADDRESS_PARTS,
    );
}

#[test]
fn registry_identity_masks_punctuated_email_in_long_status() {
    let padding = "trace ".repeat(3_000);
    let status = format!(
        "{ADDRESS_CAPTURE}Server Message : {padding}Review mara#linden!quinn@example.test\n{ADDRESS_CODE}\n"
    );
    check_address_projection(
        &status,
        Some("mara#linden!quinn@example.test"),
        None,
        ADDRESS_CODE,
        &["mara", "linden", "quinn", "example.test"],
    );
}

#[test]
fn registry_identity_protects_encoded_policy_strings() {
    let project = |value: &str| {
        redacted_bundle_artifacts(
            "AzureAdJoined : YES\nDomainName : fabrikam.test\n",
            Default::default(),
            vec![DsregcmdBundleArtifact {
                relative_path: "evidence/registry/hkcu-policies.reg".into(),
                text: format!(
                    "Windows Registry Editor Version 5.00\r\n\r\n\
                     [HKEY_CURRENT_USER\\Software\\Policies\\Fixture]\r\n\"Servers\"={value}\r\n"
                ),
            }],
            "2026-03-10T10:30:00Z".parse().unwrap(),
        )
        .map(|out| {
            let (_, data) = out[0].text.split_once("\"Servers\"=").unwrap();
            data.trim().to_owned()
        })
    };
    let control = project(r#""FaBrIkAm.test""#).expect("quoted policy projects");
    let mask = control.trim_matches('"');
    assert!(mask.starts_with("[tenant:"));

    let hex = |s: &str| {
        s.encode_utf16()
            .flat_map(u16::to_le_bytes)
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut unsafe_types = Vec::new();
    for (tag, encoded, expected) in [
        ("hex(2)", hex("FaBrIkAm.test\0"), hex(&format!("{mask}\0"))),
        (
            "HeX(7)",
            format!("{},\\\r\n  {}", hex("public\0FaBr"), hex("IkAm.test\0\0")),
            hex(&format!("public\0{mask}\0\0")),
        ),
    ] {
        match project(&format!("{tag}:{encoded}")) {
            Err(error) => {
                let lower = error.to_ascii_lowercase();
                assert!(!lower.contains("fabrikam"));
                assert!(!lower.contains(&hex("FaBr").to_ascii_lowercase()));
            }
            Ok(value) => {
                let flat = value
                    .replace("\\\r\n", "")
                    .replace("\\\n", "")
                    .split(',')
                    .map(str::trim)
                    .collect::<Vec<_>>()
                    .join(",");
                if !flat.eq_ignore_ascii_case(&format!("{tag}:{expected}")) {
                    unsafe_types.push(tag);
                }
            }
        }
    }
    assert!(
        unsafe_types.is_empty(),
        "unsafe policy values {unsafe_types:?}"
    );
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

fn collision_events(alias: &str) -> serde_json::Value {
    serde_json::json!({
        "sourceKind": "Live",
        "entries": [{
            "id": 1, "channel": "AadOperational", "channelDisplay": "AAD Operational",
            "provider": "Microsoft-Windows-AAD", "eventId": 1103, "severity": "Error",
            "timestamp": "2026-08-26T09:15:00Z", "sourceFile": "AAD.evtx",
            "computer": format!("{alias}.corp.contoso.com"),
            "message": format!("registration failed on {alias}")
        }],
        "channelSummaries": [{
            "channel": "AadOperational", "channelDisplay": "AAD Operational",
            "entryCount": 1, "errorCount": 1, "warningCount": 0, "sourceFile": "AAD.evtx"
        }],
        "correlationLinks": [{
            "eventLogEntryId": 1, "linkedDiagnosticId": "entra-sync-pending",
            "correlationKind": "ErrorCodeMatch"
        }],
        "parsedFileCount": 1, "totalEntryCount": 1,
        "errorEntryCount": 1, "warningEntryCount": 0,
        "liveQuery": {
            "attemptedChannelCount": 1, "successfulChannelCount": 1,
            "channelsWithResultsCount": 1, "failedChannelCount": 0, "perChannelEntryLimit": 1,
            "channels": [{
                "channel": "AadOperational", "channelDisplay": "AAD Operational",
                "channelPath": "Microsoft-Windows-AAD/Operational", "sourceFile": "AAD.evtx",
                "status": "Success", "entryCount": 1
            }]
        }
    })
}

const COLLISION_STATUS: &str = "AzureAdJoined : NO\nDomainJoined : TRUE\n";

fn check_event_collision(
    status: &str,
    events: serde_json::Value,
    check: impl Fn(&cmtraceopen_parser::dsregcmd::DsregcmdAnalysisResult),
) {
    use cmtraceopen_parser::dsregcmd::{analyze_text_with_evidence, DsregcmdBundleEvidence};
    use cmtraceopen_parser::intune::apps::windows::ime::models::EventLogAnalysis;

    let at = "2026-03-10T10:30:00Z".parse().unwrap();
    let analyze = |capture: &str, events| {
        let evidence = DsregcmdBundleEvidence {
            event_log_analysis: Some(events),
            ..Default::default()
        };
        check(&analyze_text_with_evidence(capture, evidence, at).unwrap());
    };
    let source = events.to_string();
    let computer = events["entries"][0]["computer"].as_str().unwrap();
    analyze(
        status,
        serde_json::from_str(&source).expect("valid event fixture"),
    );
    let artifacts = vec![
        DsregcmdBundleArtifact {
            relative_path: STATUS.into(),
            text: status.into(),
        },
        DsregcmdBundleArtifact {
            relative_path: "evidence/event-logs/dsregcmd-events.json".into(),
            text: source,
        },
    ];
    match redacted_bundle_artifacts(status, Default::default(), artifacts, at) {
        Err(error) => assert!(!error.contains(computer)),
        Ok(published) => {
            let reopened: EventLogAnalysis =
                serde_json::from_str(&published[1].text).expect("event evidence must reopen");
            let mask = reopened.entries[0].computer.as_deref().unwrap();
            assert!(mask.starts_with("[host:"));
            analyze(&published[0].text, reopened);
        }
    }
}

#[test]
fn bundle_projection_collision_preserves_domain_joined_or_refuses() {
    check_event_collision(COLLISION_STATUS, collision_events("TRUE"), |result| {
        assert_eq!(result.facts.join_state.domain_joined, Some(true));
    });
}

#[test]
fn bundle_projection_collision_preserves_positional_channel_or_refuses() {
    use cmtraceopen_parser::intune::apps::windows::ime::models::EventLogLiveQueryStatus;

    let mut events = collision_events("EMPTY");
    events["liveQuery"]["channels"][0] = serde_json::json!([
        "SystemLog",
        "System",
        "System",
        "System.evtx",
        "Empty",
        0,
        null
    ]);
    check_event_collision(COLLISION_STATUS, events, |result| {
        let events = result.event_log_analysis.as_ref().unwrap();
        let query = events.live_query.as_ref().unwrap();
        assert_eq!(query.channels[0].status, EventLogLiveQueryStatus::Empty);
    });
}

#[test]
fn bundle_projection_collision_preserves_time_skew_diagnostic_or_refuses() {
    let mut events = collision_events("TIME");
    let entry = &mut events["entries"][0];
    entry["channel"] = "TimeServiceOperational".into();
    entry["channelDisplay"] = "Time Service".into();
    entry["message"] = "time skew".into();
    check_event_collision(COLLISION_STATUS, events, |result| {
        assert!(result
            .diagnostics
            .iter()
            .any(|d| d.id == "event-log-time-skew"));
    });
}

#[test]
fn bundle_projection_refuses_loss_of_builtin_admin_diagnosis() {
    use cmtraceopen_parser::dsregcmd::{analyze_text, redacted_status_text};

    // Keep the SID from redaction.rs's bundle_capture and change only the join flag.
    let sid = "S-1-5-21-3623811015-3361044348-30300820-500";
    let status = format!("AzureAdJoined : NO\nDomainJoined : YES\nUser Identity : {sid}\n");
    let at = "2026-03-10T10:30:00Z".parse().unwrap();
    let has_admin_finding = |text: &str| {
        analyze_text(text, at)
            .unwrap()
            .diagnostics
            .iter()
            .any(|d| d.id == "builtin-admin-cannot-join")
    };
    let export = |capture: &str, artifact: &str| {
        redacted_bundle_artifacts(
            capture,
            Default::default(),
            vec![DsregcmdBundleArtifact {
                relative_path: STATUS.into(),
                text: artifact.into(),
            }],
            at,
        )
    };

    let joined = status.replace("AzureAdJoined : NO", "AzureAdJoined : YES");
    assert!(!has_admin_finding(&joined));
    let projected = export(&joined, &joined).expect("a joined device can mask the same SID");
    assert_eq!(projected.len(), 1);
    let reopened = &projected[0].text;
    assert!(!reopened.contains(sid));
    assert!(!has_admin_finding(reopened));
    assert!(analyze_text(reopened, at)
        .unwrap()
        .facts
        .diagnostics
        .user_identity
        .is_some());

    assert!(has_admin_finding(&status));
    let masked = redacted_status_text(&status);
    assert!(!masked.contains(sid));
    assert!(!has_admin_finding(&masked));
    for capture in [status.as_str(), "AzureAdJoined : NO"] {
        let error = export(capture, &status).expect_err("masking loses the administrator finding");
        assert!(error.contains("status diagnostics"));
        assert!(!error.contains(sid));
    }
}

#[test]
fn bundle_projection_status_collision_preserves_ad_connectivity_failure_or_refuses() {
    let status = "AzureAdJoined : NO\nAD Connectivity Test : FAIL [0x54b]\n";
    check_event_collision(status, collision_events("FAIL"), |result| {
        assert!(result
            .diagnostics
            .iter()
            .any(|d| d.id == "ad-connectivity-failed"));
    });
}

#[test]
fn bundle_projection_status_collision_does_not_invent_device_auth_failure() {
    let status = "AzureAdJoined : YES\nDeviceAuthStatus : SUCCESS\n";
    check_event_collision(status, collision_events("SUCCESS"), |result| {
        assert!(result.facts.device_details.device_auth_status.is_some());
        assert!(!result
            .diagnostics
            .iter()
            .any(|d| d.id == "device-auth-failed"));
    });
}

#[test]
fn bundle_projection_collision_keeps_event_enums_readable() {
    use cmtraceopen_parser::intune::apps::windows::ime::models::EventLogAnalysis;
    use serde_json::{json, Value};

    for alias in [
        "LIVE",
        "ERROR",
        "AADOPERATIONAL",
        "ERRORCODEMATCH",
        "SUCCESS",
    ] {
        let mut events = collision_events(alias);
        let source = events.to_string();
        serde_json::from_str::<EventLogAnalysis>(&source).expect("valid event fixture");
        let projected = project_one_artifact("evidence/event-logs/dsregcmd-events.json", &source);
        let reopened: EventLogAnalysis =
            serde_json::from_str(&projected).expect("projected event evidence must reopen");
        let mask = reopened.entries[0].computer.as_deref().unwrap();
        assert!(mask.starts_with("[host:"));
        events["entries"][0]["computer"] = json!(mask);
        events["entries"][0]["message"] = json!(format!("registration failed on {mask}"));
        assert_eq!(serde_json::from_str::<Value>(&projected).unwrap(), events);
    }
}

#[test]
fn bundle_projection_collision_rejects_loss_of_unassembled_task_guids() {
    use serde_json::json;

    let tenant = "99999999-8888-4777-8666-555555555555";
    let other = "4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b";
    let export = |guids: &[&str]| {
        let tasks = json!({"enterpriseMgmtGuids": guids, "querySucceeded": true});
        let scp = json!({"scpFound": true, "azureadId": tenant});
        redacted_bundle_artifacts(
            "AzureAdJoined : YES\n",
            Default::default(),
            vec![
                DsregcmdBundleArtifact {
                    relative_path: "evidence/scheduled-tasks/enterprise-mgmt-tasks.json".into(),
                    text: tasks.to_string(),
                },
                DsregcmdBundleArtifact {
                    relative_path: "evidence/connectivity/scp-query.json".into(),
                    text: scp.to_string(),
                },
            ],
            "2026-03-10T10:30:00Z".parse().unwrap(),
        )
    };

    assert!(export(&[other]).unwrap()[0].text.contains(other));
    for guids in [vec![tenant], vec![tenant, other]] {
        let error = export(&guids).expect_err("masking any task GUID must block export");
        assert!(!error.contains(tenant));
    }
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
fn scp_bundle_masks_superseded_mixed_case_keywords() {
    let old_id = "8F9B2B41-1C0D-4F3A-9A1B-7D2E5C6F8A90";
    let current_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let scp = serde_json::json!({
        "scpFound": true, "tenantDomain": "contoso.com", "azureadId": current_id,
        "keywords": [format!("AzureADId:{old_id}"), "AzureADName:LAB",
            format!("azureADId:{current_id}"), "azureADName:contoso.com"],
        "domainController": null, "error": null
    });
    let text = project_one_artifact("evidence/connectivity/scp-query.json", &scp.to_string());
    let projected: serde_json::Value = serde_json::from_str(&text).unwrap();
    let keywords = &projected["keywords"];
    for (index, label, old, field) in [
        (0, "AzureADId:", old_id, "azureadId"),
        (1, "AzureADName:", "LAB", "tenantDomain"),
    ] {
        let token = keywords[index]
            .as_str()
            .unwrap()
            .strip_prefix(label)
            .unwrap();
        assert!(token.starts_with("[tenant:"));
        assert_ne!(token, projected[field].as_str().unwrap());
        assert!(!text
            .to_ascii_lowercase()
            .contains(&old.to_ascii_lowercase()));
    }
}

#[test]
fn scp_bundle_refuses_loss_of_keywordless_diagnosis() {
    use cmtraceopen_parser::dsregcmd::{
        analyze_text_with_evidence, DsregcmdActiveEvidence, DsregcmdBundleEvidence,
    };

    let at = "2026-03-10T10:30:00Z".parse().unwrap();
    let scp = serde_json::json!({
        "scpFound": false, "tenantDomain": null, "azureadId": null,
        "keywords": [], "domainController": null, "error": "no keywords"
    });
    let evidence = || DsregcmdBundleEvidence {
        active_evidence: Some(DsregcmdActiveEvidence {
            connectivity_tests: Vec::new(),
            scp_query: Some(serde_json::from_value(scp.clone()).unwrap()),
        }),
        ..Default::default()
    };
    let source = vec![DsregcmdBundleArtifact {
        relative_path: "evidence/connectivity/scp-query.json".into(),
        text: scp.to_string(),
    }];
    let capture = "AzureAdJoined : NO\nDomainJoined : YES\nTenantName : No Keywords\n";
    let original = analyze_text_with_evidence(capture, evidence(), at).unwrap();
    assert!(original.diagnostics.iter().any(|d| d.id == "scp-not-found"));
    let control = capture.replace("No Keywords", "Contoso");
    redacted_bundle_artifacts(&control, evidence(), source.clone(), at)
        .expect("unrelated tenant name leaves SCP evidence intact");
    assert!(
        redacted_bundle_artifacts(capture, evidence(), source.clone(), at).is_err(),
        "masking the no keywords sentinel would lose scp-not-found"
    );
    assert_eq!(source[0].text, scp.to_string());
}

#[test]
fn scp_domain_masks_bare_note_without_parallel_evidence() {
    let domain = "tenant.example.test";
    let scp = serde_json::json!({"scpFound": true, "tenantDomain": domain});
    let source = vec![
        DsregcmdBundleArtifact {
            relative_path: "evidence/notes.txt".into(),
            text: format!("{domain} unrelated.example.test"),
        },
        DsregcmdBundleArtifact {
            relative_path: "evidence/connectivity/scp-query.json".into(),
            text: scp.to_string(),
        },
    ];
    let published = redacted_bundle_artifacts(
        "AzureAdJoined : YES\n",
        Default::default(),
        source.clone(),
        "2026-03-10T10:30:00Z".parse().unwrap(),
    )
    .expect("valid SCP evidence should project");

    assert_eq!(source[0].text, "tenant.example.test unrelated.example.test");
    assert_eq!(source[1].text, scp.to_string());
    let projected = |path: &str| published.iter().find(|a| a.relative_path == path).unwrap();
    let value: serde_json::Value =
        serde_json::from_str(&projected(&source[1].relative_path).text).unwrap();
    assert_eq!(value["scpFound"], true);
    let masked = value["tenantDomain"].as_str().unwrap();
    assert!(!masked.is_empty() && !masked.eq_ignore_ascii_case(domain));
    assert!(projected(&source[0].relative_path)
        .text
        .contains("unrelated.example.test"));
    for artifact in &published {
        assert!(
            !artifact.text.to_ascii_lowercase().contains(domain),
            "SCP tenant domain leaked in {}",
            artifact.relative_path
        );
    }
}

fn project_unreachable_endpoint(
    capture: &str,
    endpoint: &str,
    statuses: Vec<DsregcmdBundleArtifact>,
) -> Result<Vec<DsregcmdBundleArtifact>, String> {
    use cmtraceopen_parser::dsregcmd::{
        DsregcmdActiveEvidence, DsregcmdBundleEvidence, DsregcmdConnectivityResult,
    };

    let tests = vec![DsregcmdConnectivityResult {
        endpoint: endpoint.into(),
        reachable: false,
        timestamp: "2026-03-10T10:30:00Z".into(),
        ..Default::default()
    }];
    let mut artifacts = vec![DsregcmdBundleArtifact {
        relative_path: "evidence/connectivity/endpoint-tests.json".into(),
        text: serde_json::to_string(&tests).unwrap(),
    }];
    artifacts.extend(statuses);
    let evidence = DsregcmdBundleEvidence {
        active_evidence: Some(DsregcmdActiveEvidence {
            connectivity_tests: tests,
            scp_query: None,
        }),
        ..Default::default()
    };
    redacted_bundle_artifacts(
        capture,
        evidence,
        artifacts,
        "2026-03-10T10:30:00Z".parse().unwrap(),
    )
}

#[test]
fn bundle_endpoint_second_status_fallback() {
    let capture = "AzureAdJoined : YES\nDomainJoined : NO\n";
    let endpoint = "https://autologon.microsoftazuread-sso.com";
    let project = |host: &str| {
        let second = format!("AzureAdJoined : YES\nDomainJoined : YES\nDevice Name : {host}\n");
        let statuses = vec![
            DsregcmdBundleArtifact {
                relative_path: STATUS.into(),
                text: capture.into(),
            },
            DsregcmdBundleArtifact {
                relative_path: "dsregcmd-status.txt".into(),
                text: second,
            },
        ];
        project_unreachable_endpoint(capture, endpoint, statuses)
    };

    let published = project("WORKSTATION").expect("a distinct status can preserve the endpoint");
    let tests: serde_json::Value = serde_json::from_str(&published[0].text).unwrap();
    assert_eq!(tests[0]["endpoint"], endpoint);
    assert_eq!(tests[0]["reachable"], false);
    assert!(published[2].text.contains("DomainJoined : YES"));
    assert!(!published[2].text.contains("WORKSTATION"));

    let error = project("AUTOLOGON")
        .expect_err("masking autologon loses seamless-sso-unreachable for the second status");
    assert!(error.contains("endpoint diagnostics"));
}

#[test]
fn bundle_endpoint_collision_device_login() {
    let endpoint = "https://device.login.microsoftonline.com";
    let project = |domain: &str| {
        let capture = format!("AzureAdJoined : YES\nDomainName : {domain}\n");
        project_unreachable_endpoint(&capture, endpoint, Vec::new())
    };

    let published = project("CONTOSO").expect("an unrelated domain preserves the endpoint");
    let tests: serde_json::Value = serde_json::from_str(&published[0].text).unwrap();
    assert_eq!(tests[0]["endpoint"], endpoint);
    assert_eq!(tests[0]["reachable"], false);
    assert!(
        project("DEVICE").is_err(),
        "masking device.login would change the unreachable endpoint diagnosis"
    );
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
fn quoted_ids_round_trip_wrapped_and_inline() {
    use cmtraceopen_parser::dsregcmd::analyze_text;

    let at = "2026-03-10T10:30:00Z".parse().unwrap();
    let ids = |text: &str| {
        let facts = analyze_text(text, at).unwrap().facts;
        (
            facts.tenant_details.tenant_id,
            facts.device_details.device_id,
        )
    };
    let tenant = "8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90";
    let device = "4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b";
    for q in ['\'', '"'] {
        let status = format!(
            "AzureAdJoined : YES\r\nTenantId : {q}{tenant}{q}\r\nDeviceId : {q}{device}{q}\r\n"
        );
        let wrap = |s: &str| s.replace("Id : ", "Id :\r\n  ");
        let inline = project_one_artifact(STATUS, &status);
        assert!(inline.contains(&format!("TenantId : {q}[tenant:")));
        assert!(inline.contains(&format!("DeviceId : {q}[device:")));
        assert_eq!(inline.matches(&format!("]{q}\r\n")).count(), 2);
        let expected = ids(&inline);
        assert!(expected.0.is_some() && expected.1.is_some());
        let wrapped = project_one_artifact(STATUS, &wrap(&status));
        let lower = wrapped.to_ascii_lowercase();
        assert!(!lower.contains(tenant) && !lower.contains(device));
        assert_eq!(wrapped, wrap(&inline));
        assert_eq!(ids(&wrapped), expected);
    }
}

#[test]
fn incomplete_or_mismatched_quoted_masks_are_not_wrapped_ids() {
    use cmtraceopen_parser::dsregcmd::analyze_text;

    let at = "2026-03-10T10:30:00Z".parse().unwrap();
    for row in [
        "'[tenant:0123456789abcdef]\"",
        "\"[tenant:0123456789abcdef]",
        "'[tenant:0123456789abcdef]tail'",
        "'[tenant:01234567]'",
    ] {
        let status = format!("AzureAdJoined : YES\nTenantId :\n  {row}\n");
        let facts = analyze_text(&status, at).unwrap().facts;
        assert!(facts.tenant_details.tenant_id.is_none());
    }
}

#[test]
fn bundle_raw_host_mask_spelling_cannot_expose_a_domain() {
    let capture = concat!(
        "AzureAdJoined : YES\n",
        "DomainName : deadbeef\n",
        "Device Name : [host:deadbeefdeadbeef]\n",
    );
    let published = redacted_bundle_artifacts(
        capture,
        Default::default(),
        vec![DsregcmdBundleArtifact {
            relative_path: STATUS.into(),
            text: capture.into(),
        }],
        "2026-03-10T10:30:00Z".parse().unwrap(),
    )
    .expect("a classified device name can be masked");
    let text = &published[0].text;
    assert!(text.contains("AzureAdJoined : YES"));
    assert!(text.contains("DomainName : [tenant:"));
    assert!(text.contains("Device Name : [host:"));
    assert!(!text.to_ascii_lowercase().contains("deadbeef"));
}

fn check_wrapped_note_password(eol: &str) {
    let path = "evidence/notes.txt";
    let code = "Client ErrorCode : 0x801c03f2";
    let clean = format!("setup.exe{eol}  /quiet{eol}{code}{eol}");
    assert_eq!(project_one_artifact(path, &clean), clean);
    for label in ["Password:", "setup.exe -Password"] {
        let published = redacted_bundle_artifacts(
            "AzureAdJoined : YES\n",
            Default::default(),
            vec![DsregcmdBundleArtifact {
                relative_path: path.into(),
                text: format!("{label}{eol}  hunter2{eol}{code}{eol}"),
            }],
            "2026-03-10T10:30:00Z".parse().unwrap(),
        );
        match published {
            Ok(files) => {
                let note = &files[0].text;
                assert!(!note.contains("hunter2"), "wrapped value survived {label}");
                assert!(note.contains(code));
                assert!(!note.contains("[redacted: oversized text omitted]"));
            }
            Err(error) => assert!(!error.contains("hunter2")),
        }
    }
}

#[test]
fn bundle_wrapped_note_password_lf() {
    check_wrapped_note_password("\n");
}

#[test]
fn bundle_wrapped_note_password_crlf() {
    check_wrapped_note_password("\r\n");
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
fn duplicate_typed_json_identities_block_export_even_when_last_is_null() {
    let mut accepted = Vec::new();
    for (path, source, identity) in [
        (
            "evidence/event-logs/dsregcmd-events.json",
            r#"{"entries":[{"id":1,"computer":"HELPDESK-LAPTOP01","computer":null}]}"#,
            "HELPDESK-LAPTOP01",
        ),
        (
            "evidence/connectivity/scp-query.json",
            r#"{"scpFound":true,"tenantDomain":"tenant.example.test","tenantDomain":null}"#,
            "tenant.example.test",
        ),
    ] {
        let result = redacted_bundle_artifacts(
            "AzureAdJoined : YES\n",
            Default::default(),
            vec![
                DsregcmdBundleArtifact {
                    relative_path: "evidence/notes.txt".into(),
                    text: identity.into(),
                },
                DsregcmdBundleArtifact {
                    relative_path: path.into(),
                    text: source.into(),
                },
            ],
            "2026-03-10T10:30:00Z".parse().unwrap(),
        );
        match result {
            Ok(_) => accepted.push(path),
            Err(error) => assert!(!error.contains(identity)),
        }
    }
    assert!(accepted.is_empty(), "accepted {accepted:?}");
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
fn bundle_host_status_device_name_is_masked() {
    for (host, notes, suffix) in [
        ("LAPTOP-ALPHA", "LAPTOP-ALPHA laptop-alpha", ""),
        ("NODE1", "NODE1 node1 NODE12", " NODE12"),
    ] {
        let capture = format!("AzureAdJoined : YES\r\n    Device Name : {host}\r\n");
        let export = |at: &str| {
            let published = redacted_bundle_artifacts(
                &capture,
                Default::default(),
                vec![
                    DsregcmdBundleArtifact {
                        relative_path: STATUS.into(),
                        text: capture.clone(),
                    },
                    DsregcmdBundleArtifact {
                        relative_path: "evidence/notes.txt".into(),
                        text: notes.into(),
                    },
                ],
                at.parse().unwrap(),
            )
            .unwrap();
            let mask = published[0]
                .text
                .lines()
                .find_map(|line| line.trim().strip_prefix("Device Name : "))
                .unwrap();
            assert!(mask.starts_with("[host:") && mask.ends_with(']'));
            assert!(!published[0].text.to_ascii_uppercase().contains(host));
            assert_eq!(published[1].text, format!("{mask} {mask}{suffix}"));
            mask.to_owned()
        };
        assert_eq!(
            export("2026-03-10T10:30:00Z"),
            export("2026-08-26T09:15:00Z")
        );
    }
}

#[test]
fn bundle_host_ambiguous_short_name_does_not_inherit_either_full_name() {
    let project = |first: &str, second: &str| {
        let events = serde_json::json!({"entries": [
            {"id": 1, "computer": first},
            {"id": 2, "computer": second},
            {"id": 3, "computer": "LAPTOP-ALPHA", "message": "laptop-alpha"}
        ]});
        let projected = project_one_artifact(
            "evidence/event-logs/dsregcmd-events.json",
            &events.to_string(),
        );
        assert!(!projected.to_ascii_uppercase().contains("LAPTOP-ALPHA"));
        let value: serde_json::Value = serde_json::from_str(&projected).unwrap();
        let entries = &value["entries"];
        let masks = [0_usize, 1, 2].map(|i| {
            let mask = entries[i]["computer"].as_str().unwrap();
            assert!(mask.starts_with("[host:") && mask.ends_with(']'));
            mask.to_owned()
        });
        assert_eq!(entries[2]["message"], masks[2]);
        masks
    };
    let east = "LAPTOP-ALPHA.east.example.test";
    let west = "LAPTOP-ALPHA.west.example.test";
    let [east_mask, west_mask, short_mask] = project(east, west);
    let reversed = project(west, east);
    assert_ne!(east_mask, west_mask);
    assert_ne!(short_mask, east_mask);
    assert_ne!(short_mask, west_mask);
    assert_eq!(reversed, [west_mask, east_mask, short_mask]);
}

#[test]
fn short_event_computer_aliases_are_masked_only_at_boundaries() {
    for short in ["ACME", "ALPHA"] {
        let computer = format!("{short}.corp.contoso.com");
        let events = serde_json::json!({"entries": [{"id": 1, "computer": computer}]});
        let published = redacted_bundle_artifacts(
            "AzureAdJoined : YES\n",
            Default::default(),
            vec![
                DsregcmdBundleArtifact {
                    relative_path: "evidence/notes.txt".into(),
                    text: format!("MY{short} {short} {short}1"),
                },
                DsregcmdBundleArtifact {
                    relative_path: "evidence/event-logs/dsregcmd-events.json".into(),
                    text: events.to_string(),
                },
            ],
            "2026-03-10T10:30:00Z".parse().unwrap(),
        )
        .unwrap();
        let events: serde_json::Value = serde_json::from_str(&published[1].text).unwrap();
        let mask = events["entries"][0]["computer"].as_str().unwrap();
        assert!(!mask.trim().is_empty() && !mask.to_ascii_uppercase().contains(short));
        assert_eq!(published[0].text, format!("MY{short} {mask} {short}1"));
    }
}

#[test]
fn event_computer_mask_is_stable_across_bundle_exports() {
    let computer = "HELPDESK-LAPTOP01.corp.contoso.com";
    let events = serde_json::json!({"entries": [{"id": 1, "computer": computer}]});
    let source = vec![
        DsregcmdBundleArtifact {
            relative_path: "evidence/notes.txt".into(),
            text: format!("{computer} HELPDESK-LAPTOP01 unrelated.example.test"),
        },
        DsregcmdBundleArtifact {
            relative_path: "evidence/event-logs/dsregcmd-events.json".into(),
            text: events.to_string(),
        },
    ];
    let export = |at: &str| {
        let published = redacted_bundle_artifacts(
            "AzureAdJoined : YES\n",
            Default::default(),
            source.clone(),
            at.parse().unwrap(),
        )
        .unwrap();
        let events: serde_json::Value = serde_json::from_str(&published[1].text).unwrap();
        let mask = events["entries"][0]["computer"].as_str().unwrap();
        assert!(!mask.trim().is_empty());
        for artifact in &published {
            assert!(!artifact
                .text
                .to_ascii_lowercase()
                .contains("helpdesk-laptop01"));
        }
        assert_eq!(
            published[0].text,
            format!("{mask} {mask} unrelated.example.test")
        );
        mask.to_owned()
    };
    assert_eq!(
        export("2026-03-10T10:30:00Z"),
        export("2026-08-26T09:15:00Z")
    );
}

#[test]
fn duplicate_json_keys_block_export_only_within_the_same_object() {
    let events = "evidence/event-logs/dsregcmd-events.json";
    let valid = r#"{"entries":[{"id":1},{"id":2}]}"#;
    let projected = project_one_artifact(events, valid);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&projected).unwrap(),
        serde_json::json!({"entries": [{"id": 1}, {"id": 2}]})
    );

    let tenant = "99999999-8888-4777-8666-555555555555";
    let capture =
        format!("AzureAdJoined : YES\r\nServer Message : discovery failed for {tenant}\r\n");
    let notes = format!(r#"{{"notes":[[{{"TenantId":"{tenant}","TenantId":null}}]]}}"#);
    let mut accepted = Vec::new();
    for (path, source) in [
        ("evidence/review/notes.json", notes.as_str()),
        (events, r#"{"entries":[{"id":1,"\u0069d":2}]}"#),
    ] {
        let result = redacted_bundle_artifacts(
            &capture,
            Default::default(),
            vec![
                DsregcmdBundleArtifact {
                    relative_path: STATUS.into(),
                    text: capture.clone(),
                },
                DsregcmdBundleArtifact {
                    relative_path: path.into(),
                    text: source.into(),
                },
            ],
            "2026-03-10T10:30:00Z".parse().unwrap(),
        );
        match result {
            Ok(_) => accepted.push(path),
            Err(error) => assert!(!error.contains(tenant)),
        }
    }
    assert!(accepted.is_empty(), "accepted {accepted:?}");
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
