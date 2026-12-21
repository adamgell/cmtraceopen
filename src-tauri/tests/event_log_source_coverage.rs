#![cfg(feature = "event-log")]

use std::sync::RwLock;

use app_lib::event_log::models::{EvtxCoverageGapKind, EvtxParseResult};
use app_lib::event_log::parser::{build_source_manifest, parse_evtx_files};
use app_lib::event_log::provider_db::ProviderStore;
use cmtraceopen_parser::eventmap::MapRegistry;

fn parse(paths: &[String]) -> EvtxParseResult {
    parse_evtx_files(
        paths,
        &RwLock::new(MapRegistry::new()),
        &RwLock::new(ProviderStore::default()),
    )
    .expect("coverage is returned with the parse result")
}

#[test]
fn remote_enumeration_preserves_the_reason_and_classifies_only_native_codes() {
    use app_lib::event_log::query_failure::ChannelQueryError;

    for code in [5, 1314, 1326, 86, 1327, 1385, 53, 1722, 15007] {
        let (kind, reason) = match code {
            53 | 1722 | 15007 => ("record", "remote source access denied (unrelated detail)"),
            _ => ("accessDenied", "Accès refusé par le service distant."),
        };
        let failure =
            ChannelQueryError::win32(code, reason.to_owned()).into_remote_enumeration_failure();
        assert_eq!(
            serde_json::to_value(failure).unwrap(),
            serde_json::json!({ "kind": kind, "reason": reason }),
            "code {code}"
        );
    }
    let failure =
        ChannelQueryError::from("access denied".to_owned()).into_remote_enumeration_failure();
    assert_eq!(
        serde_json::to_value(failure).unwrap(),
        serde_json::json!({ "kind": "record", "reason": "access denied" })
    );
}

#[test]
fn unmatched_wildcard_is_distinct_from_a_missing_file_on_both_wires() {
    let root = tempfile::tempdir().unwrap();
    let pattern = root.path().join("*.evtx").to_string_lossy().into_owned();
    let missing = root
        .path()
        .join("absent.evtx")
        .to_string_lossy()
        .into_owned();
    let paths = [pattern.clone(), missing.clone()];
    let manifest = build_source_manifest(&paths).unwrap();
    let result = parse(&paths);
    assert_eq!(result.coverage_gaps.len(), 2);
    let coverage = serde_json::to_value(&manifest.coverage).unwrap();
    for (path, expected) in [(missing, "missing"), (pattern, "unmatchedWildcard")] {
        let gap = result
            .coverage_gaps
            .iter()
            .find(|g| g.source == path)
            .unwrap();
        assert_eq!(serde_json::to_value(gap.kind).unwrap(), expected);
        let item = coverage
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["path"] == path)
            .unwrap();
        assert_eq!(item["kind"], expected);
    }
}

#[test]
fn archive_gate_distinguishes_wildcard_from_existing_bracketed_file() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("Archive-[1].evtx");
    std::fs::File::create(&file).unwrap();
    let literal = file.to_string_lossy().into_owned();
    let pattern = root
        .path()
        .join("Archive-*.evtx")
        .to_string_lossy()
        .into_owned();
    let paths = [pattern.clone(), literal.clone()];
    let manifest = build_source_manifest(&paths).unwrap();

    #[cfg(target_os = "windows")]
    if app_lib::elevation::current_elevation_state().is_elevated {
        assert!(manifest.coverage.is_empty());
        assert_eq!(manifest.entries.len(), 1);
        assert_eq!(manifest.entries[0].path, literal);
        return;
    }

    #[cfg(target_os = "windows")]
    let expected = [(literal, "accessDenied"), (pattern, "wildcardAccessDenied")];
    #[cfg(not(target_os = "windows"))]
    let expected = [(literal, "unsupported"), (pattern, "wildcardUnsupported")];

    assert!(manifest.entries.is_empty());
    assert_eq!(manifest.coverage.len(), 2);
    let coverage = serde_json::to_value(&manifest.coverage).unwrap();
    let result = parse(&paths);
    assert_eq!(result.coverage_gaps.len(), 2);
    for (path, kind) in expected {
        let item = coverage
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["path"] == path)
            .unwrap();
        assert_eq!(item["kind"], kind);
        let gap = result
            .coverage_gaps
            .iter()
            .find(|gap| gap.source == path)
            .unwrap();
        assert_eq!(serde_json::to_value(gap.kind).unwrap(), kind);
    }
}

#[test]
fn exact_aggregate_boundary_reports_each_unread_source_only() {
    let root = tempfile::tempdir().unwrap();
    let paths = ["a.evtx", "b.evtx", "c.evtx"].map(|name| {
        let path = root.path().join(name);
        let file = std::fs::File::create(&path).unwrap();
        if name == "a.evtx" {
            file.set_len(512 * 1024 * 1024).unwrap();
        }
        path.to_string_lossy().into_owned()
    });
    let result = parse(&paths);
    let mut limited: Vec<_> = result
        .coverage_gaps
        .iter()
        .filter(|gap| gap.kind == EvtxCoverageGapKind::Limit)
        .map(|gap| gap.source.as_str())
        .collect();
    limited.sort_unstable();
    assert_eq!(limited, [paths[1].as_str(), paths[2].as_str()]);
    for path in &paths[1..] {
        assert!(result
            .error_messages
            .iter()
            .any(|message| message.starts_with(path) && message.contains("byte budget")));
    }
}
