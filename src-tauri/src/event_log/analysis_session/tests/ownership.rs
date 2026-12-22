use super::*;

#[test]
fn evidence_omissions_belong_to_each_finding_and_its_event_copy() {
    let mut summary = finalized_session(vec![mdm_success_record(1)])
        .diagnosis_snapshot()
        .unwrap()
        .summarize(Vec::new());
    let findings: Vec<_> = [5_u64, 6, 4]
        .into_iter()
        .enumerate()
        .map(|(index, count)| {
            let mut finding = projection_fixture_finding(index);
            finding.evidence = (1..=count)
                .map(|id| projection_fixture_evidence(10 * index as u64 + id, None))
                .collect();
            finding
        })
        .collect();
    summary.findings = findings.clone();
    summary.events[0].findings = findings.clone();
    let bounded = bound_diagnosis_response(summary, &HashMap::new());
    let gap = bounded
        .coverage_gaps
        .iter()
        .find(|gap| gap.source == DIAGNOSIS_RESPONSE_PROJECTION_SOURCE)
        .expect("session projection coverage must remain visible");
    assert_eq!(gap.state, CoverageState::Capped);
    assert!(gap.detail.contains("omitted 6 nested detail rows"));
    for rows in [&bounded.findings, &bounded.events[0].findings] {
        for (original, omitted) in findings.iter().zip([1_u64, 2, 0]) {
            let retained = rows
                .iter()
                .find(|row| row.finding_id == original.finding_id)
                .expect("each finding must survive projection");
            assert_eq!(retained.evidence, original.evidence[..4]);
            let wire = serde_json::to_value(retained).unwrap();
            assert_eq!(wire["evidenceOmitted"].as_u64(), Some(omitted));
        }
    }
}

#[test]
fn neutral_timeline_correlations_do_not_disclose_the_machine() {
    let summary = finalized_session(correlated_records(3))
        .diagnosis_snapshot()
        .unwrap()
        .summarize(Vec::new());
    assert!(!summary.correlations.is_empty());
    assert!(!serde_json::to_string(&summary)
        .unwrap()
        .contains("TESTHOST"));
}

#[test]
fn neutral_timeline_coverage_does_not_disclose_the_machine() {
    let mut event = record(17, 17, "ordinary informational event");
    event.source_label = format!("Remote: {}", event.computer);
    event.process_start_time = Some(event.timestamp.clone());
    let summary = finalized_session(vec![event])
        .diagnosis_snapshot()
        .unwrap()
        .summarize(Vec::new());
    assert!(summary.coverage_gaps.iter().any(|gap| {
        gap.detail
            .contains("process start identity requires a nonzero process id")
    }));
    assert!(!serde_json::to_string(&summary)
        .unwrap()
        .contains("TESTHOST"));
}

#[test]
fn supplied_coverage_keeps_the_gap_without_disclosing_a_quoted_secret_or_timeline_source() {
    use crate::event_log::models::EvtxCoverageGapKind;

    let mut unrelated = mdm_success_record(9);
    unrelated.computer = "123".into();
    let upn = "jane.doe@example.invalid";
    for (label, records) in [("Live", vec![]), (upn, vec![unrelated])] {
        let source = format!(
            "timeline:source{}:{label}|machine8:WIN-TEST|channel11:Application|record1234",
            label.len()
        );
        let gap = EvtxCoverageGap::new(
            source.as_str(),
            EvtxCoverageGapKind::File,
            format!(r#"Password="prefix{source}PRIVATE_TAIL""#),
        );
        let summary = finalized_session(records)
            .diagnosis_snapshot()
            .unwrap()
            .summarize(vec![gap]);
        let retained = summary
            .coverage_gaps
            .iter()
            .find(|gap| gap.state == CoverageState::ParseFailed)
            .expect("the supplied file failure must remain visible");
        assert!(retained.source.ends_with("|record1234") && !retained.detail.is_empty());
        assert!(summary
            .findings
            .iter()
            .any(|finding| finding.title.contains(&retained.source)
                && finding
                    .coverage_gaps
                    .iter()
                    .any(|gap| gap.id == retained.id)));
        let serialized = serde_json::to_string(&summary).unwrap();
        for private in ["PRIVATE_TAIL", "WIN-TEST", source.as_str(), upn] {
            assert!(
                !serialized.contains(private),
                "coverage disclosed {private}"
            );
        }
    }
}

#[test]
fn neutral_timeline_labels_preserve_occurrences_candidates_and_gap_ownership() {
    use cmtraceopen_parser::diagnosis::CorrelationStatus;
    use std::collections::BTreeSet;

    let mut first = correlated_records(3).pop().unwrap();
    let mut peer = first.clone();
    peer.source_label = format!("Remote: {}{}", peer.computer, "山".repeat(300));
    peer.process_start_time = Some(peer.timestamp.clone());
    first.id = 1;
    first.event_record_id = 0;
    first.event_record_id_text = None;
    first.source_label = format!("Remote: {}|machine1:x|record17", first.computer);
    let mut second = first.clone();
    second.id = 2;
    second.thread_id = Some(4321);

    let session = finalized_session(vec![first, second, peer]);
    let raw = session.finalized_timeline().unwrap();
    let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
    assert_eq!(raw.edges.len(), 3);
    assert_eq!(summary.correlations.len(), raw.edges.len());
    let mut labels = BTreeMap::new();
    for (native, display) in raw.edges.iter().zip(&summary.correlations) {
        assert_eq!(display.status, CorrelationStatus::Ambiguous);
        assert_eq!(display.candidate_ids.len(), 2);
        assert_eq!(display.evidence.len(), 2);
        let endpoints = [
            (&native.from_id, &display.left),
            (
                native.to_id.as_ref().unwrap(),
                display.right.as_ref().unwrap(),
            ),
        ];
        let candidates = native.candidate_ids.iter().zip(&display.candidate_ids);
        let citations = native
            .evidence
            .iter()
            .zip(&display.evidence)
            .map(|(a, b)| (&a.origin_id, &b.origin_id));
        for (origin, label) in endpoints.into_iter().chain(candidates).chain(citations) {
            assert_eq!(*labels.entry(origin).or_insert(label), label);
        }
    }
    assert_eq!(labels.len(), 3);
    assert_eq!(labels.values().collect::<BTreeSet<_>>().len(), 3);
    assert!(labels.keys().any(|id| id.ends_with("-0")));
    assert!(labels.keys().any(|id| id.ends_with("-1")));
    let (compacted, label) = labels
        .iter()
        .find(|(id, _)| id.contains("digest="))
        .unwrap();
    assert!(!compacted.contains("|machine"));
    assert!(summary
        .coverage_gaps
        .iter()
        .any(|gap| gap.source == format!("timeline:{label}")));
    assert!(!serde_json::to_string(&summary)
        .unwrap()
        .contains("TESTHOST"));
}

#[test]
fn neutral_timeline_labels_survive_an_unrelated_numeric_machine() {
    let mut rows = correlated_records(3);
    rows[1].event_record_id = 1234;
    rows[1].event_record_id_text = Some("1234".into());
    let before = finalized_session(rows.clone())
        .diagnosis_snapshot()
        .unwrap()
        .summarize(Vec::new());
    assert_eq!(before.correlations.len(), 1);
    assert!(before
        .correlations
        .iter()
        .any(|edge| edge.left.ends_with("|record1234")
            || edge
                .right
                .as_deref()
                .is_some_and(|id| id.ends_with("|record1234"))));
    let mut unrelated = mdm_success_record(9);
    unrelated.computer = "123".into();
    rows.push(unrelated);
    let after = finalized_session(rows)
        .diagnosis_snapshot()
        .unwrap()
        .summarize(Vec::new());
    assert_eq!(after.events.len(), 1);
    assert_eq!(before.correlations, after.correlations);
}

#[test]
fn zero_record_warning_counts_its_source_only_once() {
    let mut event = mdm_success_record(0);
    event.level = EvtxLevel::Warning;
    let summary = finalized_session(vec![event])
        .diagnosis_snapshot()
        .unwrap()
        .event_projection
        .into_summary(Vec::new(), Vec::new());
    assert_eq!(summary.events.len(), 1);
    assert!(!summary.findings.is_empty());
    assert_eq!(summary.evidence.len(), 1);
    assert_eq!(summary.overview.evidence_count, 1);
    assert_eq!(summary.evidence, summary.events[0].evidence);
}

#[test]
fn zero_record_copies_keep_one_explicit_citation_in_either_order() {
    let mut explicit = mdm_success_record(0);
    explicit.level = EvtxLevel::Warning;
    let mut absent = explicit.clone();
    absent.event_record_id_text = None;
    for (records, exact) in [
        (vec![explicit.clone(), absent.clone()], 0),
        (vec![absent, explicit], 1),
    ] {
        let summary = finalized_session(records)
            .diagnosis_snapshot()
            .unwrap()
            .event_projection
            .into_summary(Vec::new(), Vec::new());
        assert_eq!(summary.events.len(), 2);
        assert_eq!(summary.evidence.len(), 1);
        assert_eq!(summary.overview.evidence_count, 1);
        assert_eq!(summary.evidence, summary.events[exact].evidence);
    }
}

#[test]
fn reused_record_number_keeps_both_activity_references_across_chunks() {
    let mut first = mdm_success_record(17);
    first.activity_id = Some("{00000001-0000-0000-0000-000000000000}".into());
    let first_epoch = 1_788_091_217_000;
    first.timestamp_epoch = Some(first_epoch);
    let mut second = mdm_success_record(17);
    second.id += 1;
    second.activity_id = Some("{00000002-0000-0000-0000-000000000000}".into());
    second.timestamp = mdm_success_record(18).timestamp;
    second.timestamp_epoch = Some(first_epoch + 1_000);

    let forward = finalized_session(vec![first.clone(), first.clone(), second.clone()]);
    let mut reversed = EventLogAnalysisSession::new("test-session".into());
    reversed.append(vec![second], Vec::new()).unwrap();
    reversed.append(vec![first.clone()], Vec::new()).unwrap();
    reversed.append(vec![first], Vec::new()).unwrap();
    reversed.finalize().unwrap();

    let [forward_refs, reversed_refs] = [forward, reversed].map(|session| {
        let summary = session
            .diagnosis_snapshot()
            .unwrap()
            .event_projection
            .into_summary(Vec::new(), Vec::new());
        assert_eq!(summary.events.len(), 3);
        assert_eq!(summary.evidence.len(), 2);
        assert_eq!(summary.overview.evidence_count, 2);
        assert_ne!(summary.evidence[0], summary.evidence[1]);
        for event in &summary.events {
            assert!(summary.evidence.contains(&event.evidence[0]));
        }
        summary.evidence
    });
    assert_eq!(forward_refs, reversed_refs);
}

#[test]
fn session_owner_blocks_foreign_lookup_and_close_without_refreshing_access() {
    let owner = ("main".to_owned(), "events".to_owned());
    let registry = Mutex::new(EventLogAnalysisSessionRegistry::new());
    let session = shared_session("owned");
    let inserted = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
    insert_analysis_session(
        &mut registry.lock().unwrap(),
        "owned".into(),
        session.clone(),
        owner.clone(),
        inserted,
    )
    .unwrap();
    for foreign in [
        ("other".to_owned(), "events".to_owned()),
        ("main".to_owned(), "sibling".to_owned()),
    ] {
        let denied = find_session_in(&registry, "owned", &foreign)
            .err()
            .expect("foreign lookup");
        let absent = find_session_in(&registry, "absent", &foreign)
            .err()
            .expect("missing lookup");
        assert_eq!(denied, absent);
        assert_eq!(
            close_session_in(&registry, "owned", &foreign),
            close_session_in(&registry, "absent", &foreign),
        );
        assert_eq!(registry.lock().unwrap()["owned"].last_access, inserted);
    }
    let found = find_session_in(&registry, "owned", &owner).unwrap();
    assert!(Arc::ptr_eq(&found, &session));
    assert!(registry.lock().unwrap()["owned"].last_access > inserted);
    close_session_in(&registry, "owned", &owner).unwrap();
    assert!(find_session_in(&registry, "owned", &owner).is_err());
}

#[test]
fn session_owner_retirement_respects_webview_and_window_boundaries() {
    let mut registry = EventLogAnalysisSessionRegistry::new();
    for (id, window, webview) in [
        ("first", "main", "events"),
        ("second", "main", "events"),
        ("sibling", "main", "other"),
        ("separate", "other", "events"),
    ] {
        insert_analysis_session(
            &mut registry,
            id.into(),
            shared_session(id),
            (window.into(), webview.into()),
            Instant::now(),
        )
        .unwrap();
    }
    retire_analysis_sessions(&mut registry, "main", Some("events"));
    assert_eq!(registry.len(), 2);
    assert!(registry.contains_key("sibling"));
    assert!(registry.contains_key("separate"));
    retire_analysis_sessions(&mut registry, "main", None);
    assert_eq!(registry.len(), 1);
    assert!(registry.contains_key("separate"));
    retire_analysis_sessions(&mut registry, "other", None);
    assert!(registry.is_empty());
}
