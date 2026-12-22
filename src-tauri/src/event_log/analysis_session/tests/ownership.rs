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
fn projected_enrollment_hint_only_weakens_the_matching_timeline_pair() {
    use cmtraceopen_parser::unified_timeline::TimelineCorrelationStrength::{Ambiguous, Exact};

    let guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let run = |complete: u64, hint: Option<(&str, &str)>| {
        let mut inputs = Vec::new();
        for id in 1..=complete {
            let mut row = mdm_success_record(id);
            row.event_data = vec![EvtxField {
                name: "EnrollmentId".into(),
                value: guid.into(),
            }];
            row.raw_xml = format!(
                r#"<Event><EventData><Data Name="EnrollmentId">{guid}</Data></EventData></Event>"#
            );
            inputs.push(EventLogAnalysisRecordInput::complete(row));
        }
        let mut projected = mdm_success_record(3);
        // An unnumbered diagnosis derives its fallback identity from the input fields.
        projected.event_record_id = 0;
        projected.event_record_id_text = None;
        projected.event_data = hint
            .into_iter()
            .map(|(name, value)| EvtxField {
                name: name.into(),
                value: value.into(),
            })
            .collect();
        inputs.push(EventLogAnalysisRecordInput {
            record: projected,
            original_serialized_bytes: Some(12 * 1024 * 1024),
        });
        let mut session = EventLogAnalysisSession::new("test-session".into());
        session.append_inputs(inputs, Vec::new()).unwrap();
        session.finalize().unwrap();
        session
    };

    let matching = Some(("EnrollmentId", guid));
    let affected = run(2, matching);
    let edges = &affected.timeline.as_ref().unwrap().edges;
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].strength, Ambiguous);
    assert!(edges[0]
        .coverage
        .gap
        .as_ref()
        .unwrap()
        .reason
        .contains("transport projection"));
    assert_eq!(
        affected.diagnosis_snapshot().unwrap().event_projection,
        run(2, None).diagnosis_snapshot().unwrap().event_projection
    );
    assert!(run(1, matching).timeline.unwrap().edges.is_empty());
    for hint in [
        ("Enrollment-Id", guid),
        ("EnrollmentId", "11111111-2222-3333-4444-555555555555"),
    ] {
        let timeline = run(2, Some(hint)).timeline.unwrap();
        assert_eq!(timeline.edges.len(), 1);
        assert_eq!(timeline.edges[0].strength, Exact);
        if hint.0 == "Enrollment-Id" {
            let origin = serde_json::to_value(&timeline.items[2].origin).unwrap();
            assert!(origin["enrollmentId"].is_null());
        }
    }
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
