use super::*;
use cmtraceopen_parser::unified_timeline::origin_id;

#[test]
fn coverage_gap_source_pages_recover_every_affected_origin() {
    let mut records = overfull_activity_group_records(12);
    let label = format!(r"C:\Collected\{}\Application.evtx", "Endpoint-".repeat(16));
    for event in &mut records {
        event.source_label.clone_from(&label);
    }
    records.push(record(3_085, 3_085, "ordinary informational event"));
    let session = finalized_session(records);
    let timeline = session.finalized_timeline().unwrap();
    let mut expected: Vec<_> = timeline.items[..3_084]
        .iter()
        .map(|item| origin_id(&item.origin))
        .collect();
    // Long source labels also trigger a single display projection marker.
    expected.push(TIMELINE_ITEM_PROJECTION_SOURCE.to_owned());
    expected.sort();
    expected.dedup();
    assert_eq!(expected.len(), 3_085);

    let page = session.page(0, 1).unwrap();
    let first = page.coverage_gap_sources.unwrap();
    assert_eq!(first.total_sources, usize_to_u64(expected.len()));
    assert!(serialized_len(&first.sources).unwrap() <= 512 * 1024);
    let mut actual: Vec<_> = first.sources.into_iter().map(|row| row.source).collect();
    assert!(!actual.is_empty() && actual.len() < expected.len());
    while actual.len() < expected.len() {
        let offset = usize_to_u64(actual.len());
        let next = session
            .coverage_gap_source_page(page.revision, offset)
            .unwrap();
        assert!(serialized_len(&next).unwrap() <= 512 * 1024);
        let wire = serde_json::to_value(&next).unwrap();
        assert_eq!(wire["sessionId"], page.session_id);
        assert_eq!(wire["revision"], page.revision);
        assert_eq!(wire["offset"], offset);
        assert_eq!(wire["totalSources"], first.total_sources);
        let rows = wire["sources"].as_array().unwrap();
        assert!(!rows.is_empty());
        actual.extend(
            rows.iter()
                .map(|row| row["source"].as_str().unwrap().to_owned()),
        );
    }
    assert_eq!(actual, expected);
    assert!(session
        .coverage_gap_source_page(page.revision, first.total_sources)
        .is_err());
}

#[test]
fn coverage_gap_source_pages_require_a_finalized_matching_revision() {
    let mut session = EventLogAnalysisSession::new("test-session".into());
    assert!(session
        .coverage_gap_source_page(0, 0)
        .unwrap_err()
        .contains("not finalized"));
    let status = session.finalize().unwrap();
    assert!(session
        .coverage_gap_source_page(status.revision - 1, 0)
        .unwrap_err()
        .contains("revision"));
}
