use super::*;
use crate::models::log_entry::PathDiagnostic;

fn child(kind: &str, reason: &str) -> PathDiagnostic {
    serde_json::from_value(serde_json::json!({
        "path": "System.evtx", "kind": kind, "reason": reason
    }))
    .expect("deserialize folder diagnostic")
}

#[test]
fn localized_denials_remain_access_denied() {
    for reason in [
        "Accès refusé. (os error 5)",
        "Le client ne dispose pas d’un privilège nécessaire. (os error 1314)",
    ] {
        assert_eq!(
            folder_child_coverage(child("accessDenied", reason)),
            SourceCoverage::AccessDenied {
                path: "System.evtx".into(),
                reason: reason.into(),
            }
        );
    }
}

#[test]
fn unrelated_english_keywords_cannot_override_missing() {
    for reason in [
        "denied.evtx disappeared",
        "limit.evtx disappeared",
        "unsupported.evtx disappeared",
    ] {
        assert_eq!(
            folder_child_coverage(child("missing", reason)),
            SourceCoverage::Missing {
                path: "System.evtx".into(),
                reason: reason.into(),
            }
        );
    }
}

#[test]
fn invalid_metadata_does_not_establish_a_missing_file() {
    let path = "invalid\0name.evtx";
    let manifest = validate_source_manifest(&EventLogSourceManifest {
        entries: vec![EventLogSource {
            path: path.into(),
            source_id: path.into(),
            kind: EventLogSourceKind::File,
        }],
        coverage: Vec::new(),
    });
    assert!(manifest.entries.is_empty());
    assert!(
        matches!(manifest.coverage.as_slice(),
            [SourceCoverage::Unsupported { path: name, .. }] if name == path
        ),
        "{:?}",
        manifest.coverage
    );
}

#[test]
fn non_missing_failures_preserve_their_kind_and_reason() {
    for kind in ["other", "unsupported"] {
        let reason = "denied.evtx";
        assert_eq!(
            folder_child_coverage(child(kind, reason)),
            SourceCoverage::Unsupported {
                path: "System.evtx".into(),
                reason: reason.into()
            }
        );
    }
    let reason = "Zu viele Einträge";
    assert_eq!(
        folder_child_coverage(child("limitReached", reason)),
        SourceCoverage::LimitReached {
            path: "System.evtx".into(),
            reason: reason.into()
        }
    );
}

fn limit(path: &str, reason: &str) -> SourceCoverage {
    SourceCoverage::LimitReached {
        path: path.into(),
        reason: reason.into(),
    }
}

#[test]
fn same_root_keeps_distinct_limits_and_drops_exact_duplicates() {
    let listing = limit("logs", "folder listing reached the 4096-entry limit");
    let recursive = limit(
        "logs",
        "recursive listing truncated after inspecting 16384 entries",
    );
    let mut coverage = vec![
        listing.clone(),
        recursive.clone(),
        listing.clone(),
        recursive.clone(),
    ];
    deduplicate_coverage(&mut coverage);
    assert_eq!(coverage, [listing, recursive]);
}

#[test]
fn empty_and_invalid_pattern_remain_distinct_with_identical_text() {
    let empty = SourceCoverage::Empty {
        path: "logs[".into(),
        reason: "no sources".into(),
    };
    let invalid = SourceCoverage::InvalidPattern {
        path: "logs[".into(),
        reason: "no sources".into(),
    };
    let mut coverage = vec![empty.clone(), invalid.clone(), empty.clone()];
    deduplicate_coverage(&mut coverage);
    assert_eq!(coverage, [empty, invalid]);
}

#[test]
fn child_limit_does_not_hide_skipped_later_selection() {
    let child = limit("logs", "folder listing reached the 4096-entry limit");
    let mut manifest = EventLogSourceManifest {
        entries: Vec::new(),
        coverage: vec![child.clone()],
    };
    let mut inspected = MAX_SOURCE_MANIFEST_WORK;
    expand_path(
        Path::new("later.evtx"),
        EventLogSourceKind::File,
        0,
        &mut inspected,
        &mut HashMap::new(),
        &mut manifest,
    )
    .expect("report the exhausted work budget");
    assert!(manifest.entries.is_empty());
    assert_eq!(
        manifest.coverage,
        [
            child,
            limit("later.evtx", "source expansion work limit reached")
        ]
    );
}

#[test]
fn full_bundle_diagnostics_cannot_hide_a_skipped_selection() {
    let root = tempfile::tempdir().unwrap();
    let bundle = root.path().join("bundle");
    fs::create_dir(&bundle).unwrap();
    fs::write(bundle.join("manifest.json"), r#"{
        "bundle":{"bundleId":"synthetic"},
        "collection":{"results":{"artifactCounts":{"collected":4095,"missing":0,"failed":0,"skipped":0}}}
    }"#).unwrap();
    fs::File::create(bundle.join("zzz-large.log"))
        .unwrap()
        .set_len(51 * 1024 * 1024)
        .unwrap();
    for i in 0..MAX_SOURCE_MANIFEST_ENTRIES - 2 {
        fs::File::create(bundle.join(format!("binary-{i}.zip"))).unwrap();
    }
    let later = root.path().join("later.evtx");
    fs::write(&later, b"synthetic").unwrap();
    let manifest = build_source_manifest(&[
        bundle.to_string_lossy().into_owned(),
        later.to_string_lossy().into_owned(),
    ])
    .unwrap();
    assert!(
        manifest.entries.is_empty(),
        "entries {:?}, coverage {} {:?}",
        manifest.entries.first(),
        manifest.coverage.len(),
        manifest.coverage.first()
    );
    assert!(manifest.coverage.len() <= MAX_SOURCE_MANIFEST_ENTRIES);
    assert!(manifest.coverage.iter().any(|item| matches!(item,
        SourceCoverage::LimitReached { path, .. } if path.ends_with("zzz-large.log")
    )));
    assert_eq!(
        manifest
            .coverage
            .iter()
            .filter(|item| matches!(item,
                SourceCoverage::LimitReached { path, .. } if path == "<source coverage>"
            ))
            .count(),
        1
    );
}

#[test]
fn revalidation_preserves_the_selection_summary_at_the_cap() {
    let skipped = limit("<source coverage>", "later selections were skipped");
    let mut coverage = vec![
        SourceCoverage::Unsupported {
            path: "child".into(),
            reason: "binary".into()
        };
        MAX_SOURCE_MANIFEST_ENTRIES - 1
    ];
    coverage.push(skipped.clone());
    let validated = validate_source_manifest(&EventLogSourceManifest {
        entries: vec![EventLogSource {
            path: "invalid.txt".into(),
            source_id: "invalid.txt".into(),
            kind: EventLogSourceKind::File,
        }],
        coverage,
    });
    assert_eq!(validated.coverage.len(), MAX_SOURCE_MANIFEST_ENTRIES);
    assert!(validated.coverage.contains(&skipped));
    assert!(validated.coverage.iter().any(|item| matches!(item, SourceCoverage::LimitReached { path, .. } if path == "<manifest coverage>")));
}

#[cfg(windows)]
#[test]
fn wildcard_privilege_not_held_is_access_denied() {
    let mut coverage = Vec::new();
    let error = std::io::Error::from_raw_os_error(1314);
    let reason = error.to_string();
    push_wildcard_io_coverage(&mut coverage, Path::new("System.evtx"), error);
    assert_eq!(
        coverage,
        [SourceCoverage::AccessDenied {
            path: "System.evtx".into(),
            reason,
        }]
    );
}
