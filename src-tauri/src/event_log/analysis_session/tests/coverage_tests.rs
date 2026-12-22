use super::*;
use cmtraceopen_parser::unified_timeline::origin_id;

#[test]
fn coverage_gap_sources_retain_both_missing_machine_copies() {
    use cmtraceopen_parser::unified_timeline::TimelineOrigin;

    let mut event = correlated_records(2).pop().unwrap();
    event.computer.clear();
    event.event_record_id = 0;
    event.event_record_id_text = None;
    let control = record(3, 3, "ordinary informational event");
    let session = finalized_session(vec![event.clone(), event, control]);
    let page = session.page(0, 3).unwrap();
    assert_eq!(page.items.len(), 3);
    assert_eq!(page.total_edges, 0);
    let original = origin_id(&page.items[0].origin);
    let copy = origin_id(&page.items[1].origin);
    assert_ne!(original, copy);
    assert!(matches!(
        &page.items[1].origin,
        TimelineOrigin::Event {
            duplicate_of: Some(id),
            activity_id: Some(_),
            machine: None,
            ..
        } if id == &original
    ));
    assert!(page.coverage_gaps_preview.iter().any(|gap| {
        gap.source == original && gap.reason.starts_with("machine identity unavailable")
    }));
    let first = page.coverage_gap_sources.unwrap();
    let continuation = session.coverage_gap_source_page(page.revision, 0).unwrap();
    assert_eq!(first, continuation.coverage);
    let actual: Vec<_> = first.sources.into_iter().map(|row| row.source).collect();
    assert!(!actual.contains(&origin_id(&page.items[2].origin)));
    assert_eq!(actual, vec![original, copy]);
    assert_eq!(first.total_sources, 2);
}

#[test]
fn missing_machine_copy_gaps_include_unplaced_occurrences() {
    let mut event = correlated_records(2).pop().unwrap();
    event.computer.clear();
    event.event_record_id = 0;
    event.event_record_id_text = None;
    event.timestamp.clear();
    event.timestamp_epoch = None;
    let session = finalized_session(vec![event.clone(), event]);
    let page = session.page(0, 1).unwrap();
    assert_eq!(page.total_edges, 0);
    assert_eq!(page.unplaced_preview.len(), 2);
    let original = origin_id(&page.unplaced_preview[0].origin);
    let copy = origin_id(&page.unplaced_preview[1].origin);
    assert_ne!(original, copy);
    for id in [original, copy] {
        assert!(page.coverage_gaps_preview.iter().any(|gap| {
            gap.source == id && gap.reason.starts_with("machine identity unavailable")
        }));
    }
    assert_eq!(page.total_coverage_gaps, 2);
    assert_eq!(page.coverage_gap_sources.unwrap().total_sources, 2);
}

#[test]
fn missing_machine_copy_gaps_reserve_a_global_marker_only_on_overflow() {
    use cmtraceopen_parser::unified_timeline::MAX_CORRELATION_GAPS;

    let mut event = correlated_records(2).pop().unwrap();
    event.computer.clear();
    event.event_record_id = 0;
    event.event_record_id_text = None;
    for count in [MAX_CORRELATION_GAPS, MAX_CORRELATION_GAPS + 1] {
        let session = finalized_session(vec![event.clone(); count]);
        let page = session.page(0, 1).unwrap();
        assert_eq!(page.total_edges, 0);
        assert_eq!(page.total_coverage_gaps, usize_to_u64(MAX_CORRELATION_GAPS));
        let sources = page.coverage_gap_sources.unwrap();
        assert_eq!(sources.total_sources, page.total_coverage_gaps);
        assert_eq!(
            sources
                .sources
                .iter()
                .any(|row| row.source == "correlation"),
            count > MAX_CORRELATION_GAPS
        );
    }
}

#[test]
fn native_copy_gap_budget_excludes_display_projection() {
    use cmtraceopen_parser::unified_timeline::MAX_CORRELATION_GAPS;

    let mut event = correlated_records(2).pop().unwrap();
    event.computer.clear();
    event.event_record_id = 0;
    event.event_record_id_text = None;
    let mut records = vec![event; MAX_CORRELATION_GAPS];
    records.push(record(3, 3, &"x".repeat(MAX_TIMELINE_MESSAGE_BYTES + 1)));
    let session = finalized_session(records);
    let timeline = session.finalized_timeline().unwrap();
    let gaps = &timeline.coverage_gaps;
    assert_eq!(timeline.projection.compacted_items, 1);
    assert!(gaps
        .iter()
        .any(|gap| gap.source == TIMELINE_ITEM_PROJECTION_SOURCE));
    assert!(!gaps.iter().any(|gap| gap.source == "correlation"));
    let actual: BTreeSet<_> = gaps
        .iter()
        .filter(|gap| gap.reason.starts_with("machine identity unavailable"))
        .map(|gap| gap.source.clone())
        .collect();
    let expected: BTreeSet<_> = timeline.items[..MAX_CORRELATION_GAPS]
        .iter()
        .map(|item| origin_id(&item.origin))
        .collect();
    assert_eq!(actual.len(), MAX_CORRELATION_GAPS);
    assert_eq!(actual, expected);
    assert_eq!(gaps.len(), MAX_CORRELATION_GAPS + 1);
}

#[test]
fn native_copy_gap_budget_reports_copy_omission_alongside_reducer_omissions() {
    use cmtraceopen_parser::unified_timeline::{TimelineOrigin, MAX_CORRELATION_GAPS};

    let mut records = overfull_activity_group_records(16);
    records.push(records[0].clone());
    let session = finalized_session(records);
    let timeline = session.finalized_timeline().unwrap();
    let original = timeline
        .items
        .iter()
        .find_map(|item| match &item.origin {
            TimelineOrigin::Event {
                duplicate_of: Some(id),
                observation_digest: Some(_),
                ..
            } => Some(id),
            _ => None,
        })
        .expect("the first record has a confirmed native copy");
    let gaps = &timeline.coverage_gaps;
    assert_eq!(gaps.len(), MAX_CORRELATION_GAPS);
    assert!(gaps.iter().any(|gap| &gap.source == original));
    assert!(gaps.iter().any(|gap| {
        gap.source == "correlation" && gap.reason.contains("17 additional gaps omitted")
    }));
    assert!(gaps.iter().any(|gap| {
        gap.source == "correlation" && gap.reason.contains("event occurrence gaps omitted")
    }));
}

#[test]
fn native_copy_gap_budget_qualifies_unknown_copies_of_unretained_origins() {
    use cmtraceopen_parser::unified_timeline::TimelineOrigin;

    let mut records = overfull_activity_group_records(16);
    records.push(records[998].clone());
    let session = finalized_session(records);
    let timeline = session.finalized_timeline().unwrap();
    let (original, copy) = timeline
        .items
        .iter()
        .find_map(|item| match &item.origin {
            TimelineOrigin::Event {
                duplicate_of: Some(id),
                stable_id,
                ..
            } => Some((id, stable_id)),
            _ => None,
        })
        .expect("record 999 has a native copy");
    let gaps = &timeline.coverage_gaps;
    assert!(!gaps
        .iter()
        .any(|gap| &gap.source == original || &gap.source == copy));
    let warning = gaps
        .iter()
        .find(|gap| {
            gap.source == "correlation" && gap.reason.contains("17 additional gaps omitted")
        })
        .expect("the reducer omission count remains visible");
    assert!(!warning.reason.contains("event occurrence gaps omitted"));
    assert!(warning
        .reason
        .to_ascii_lowercase()
        .contains("coverage for additional event copies is unknown"));
}

#[test]
fn native_copy_gap_budget_excludes_correlation_input_projection() {
    use cmtraceopen_parser::unified_timeline::MAX_CORRELATION_GAPS;

    let mut event = correlated_records(2).pop().unwrap();
    event.computer.clear();
    event.event_record_id = 0;
    event.event_record_id_text = None;
    let mut builder = TimelineBuilder::default();
    for _ in 0..MAX_CORRELATION_GAPS {
        builder.push_event_record(&event);
    }
    let mut timeline = builder.finish();
    let notice = TimelineCoverageGap {
        source: "timeline-correlation-projection".into(),
        reason: "correlation input limit reached; 1 of 25001 meaningfully correlatable timeline origins were omitted after retaining 25000".into(),
    };
    timeline.coverage_gaps.push(notice.clone());
    include_native_copy_gaps(&mut timeline);
    let gaps = &timeline.coverage_gaps;
    assert!(gaps.contains(&notice));
    assert!(!gaps.iter().any(|gap| gap.source == "correlation"));
    assert_eq!(gaps.len(), MAX_CORRELATION_GAPS + 1);
}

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
