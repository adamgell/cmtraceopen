use super::*;

#[test]
fn unplaced_service_preview_redacts_complete_addresses_and_marks_transport_omission() {
    let prefix = format!("Service stopped. {}", " ".repeat(8134));
    let address = "CaseyProbe@example.test";
    let full = format!("{prefix}{address}\nThe service wrote another diagnostic line.");
    let short = format!("Service stopped. {address}");
    // The transport keeps the digest but never a partial account.
    let clipped = "Message omitted by the analysis transport limit …[truncated:027f87c77529574b]";
    assert!(full.len() > 8_192);
    assert!(clipped.len() < 8_192);

    let untimed = |id, message: &str| {
        let mut event = record(id, 0, message);
        event.timestamp.clear();
        event.timestamp_epoch = None;
        event.channel = "System".into();
        event.provider = "Service Control Manager".into();
        event.event_id = 7036;
        event
    };
    let projected = |id, original: &str, sent: &str| {
        let mut event = untimed(id, original);
        let original_bytes =
            serde_json::to_vec(&event).unwrap().len() + 8 * 1024 * 1024 + "<Event></Event>".len();
        event.message = sent.to_owned();
        EventLogAnalysisRecordInput {
            projected_enrollment_id: None,
            record: event,
            original_serialized_bytes: Some(original_bytes as u64),
            message_omitted: sent != original,
        }
    };
    let wire = serde_json::to_value([
        EventLogAnalysisRecordInput::complete(untimed(7, &full)),
        projected(8, &short, &short),
        projected(9, &full, clipped),
    ])
    .unwrap();
    assert!(wire[0]["originalSerializedBytes"].is_null());
    for index in [1, 2] {
        assert!(wire[index]["originalSerializedBytes"].as_u64().unwrap() > 8 * 1024 * 1024);
    }
    assert_eq!(wire[2]["record"]["message"].as_str(), Some(clipped));

    assert!(wire[1].get("messageOmitted").is_none());
    assert_eq!(wire[2]["messageOmitted"], true);
    let mut invalid = wire.clone();
    invalid[2]["record"]["message"] = serde_json::json!("CaseyProbe");
    let mut session = EventLogAnalysisSession::new("test-session".into());
    assert!(session
        .append_inputs(serde_json::from_value(invalid).unwrap(), Vec::new())
        .is_err());
    session
        .append_inputs(serde_json::from_value(wire).unwrap(), Vec::new())
        .unwrap();
    session.finalize().unwrap();
    let page = serde_json::to_value(session.page(0, 1).unwrap()).unwrap();
    assert_eq!(page["totalUnplaced"].as_u64(), Some(3));
    let rows = page["unplacedPreview"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for id in [7_u64, 8, 9] {
        let row = rows
            .iter()
            .find(|row| row["origin"]["recordId"].as_u64() == Some(id))
            .expect("unplaced origin retained");
        let id_text = id.to_string();
        assert_eq!(
            row["origin"]["recordIdText"].as_str(),
            Some(id_text.as_str())
        );
        assert_eq!(row["reason"].as_str(), Some("missingTimestamp"));
        let message = row["message"].as_str().unwrap();
        assert!(!message.is_empty());
        assert!(
            !message.contains("CaseyProbe"),
            "account text survived for record {id}"
        );
        assert_eq!(row["messageProjected"].as_bool() == Some(true), id == 9);
        if id != 9 {
            assert!(message.starts_with("Service stopped."));
            assert!(message.contains("[upn:"));
        }
    }
}

#[test]
fn omitted_mdm_message_does_not_claim_the_source_lacked_status() {
    let mut omitted = mdm_success_record(17);
    let mut control = mdm_success_record(18);
    for event in [&mut omitted, &mut control] {
        event.timestamp.clear();
        event.timestamp_epoch = None;
        event.event_data.clear();
    }
    omitted.message =
        "Message omitted by the analysis transport limit …[truncated:027f87c77529574b]".into();
    control.message = "MDM enrollment event received".into();

    let mut session = EventLogAnalysisSession::new("test-session".into());
    session
        .append_inputs(
            vec![
                EventLogAnalysisRecordInput {
                    projected_enrollment_id: None,
                    record: omitted,
                    original_serialized_bytes: Some(12 * 1024 * 1024),
                    message_omitted: true,
                },
                EventLogAnalysisRecordInput::complete(control),
            ],
            Vec::new(),
        )
        .unwrap();
    assert_eq!(session.finalize().unwrap().total_unplaced, 2);
    let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
    assert!(summary.coverage_gaps.iter().any(|gap| {
        gap.source == DIAGNOSIS_INPUT_PROJECTION_SOURCE && gap.state == CoverageState::Capped
    }));

    let findings = summary
        .findings
        .iter()
        .chain(summary.events.iter().flat_map(|event| &event.findings));
    let absent_owners: BTreeSet<_> = summary
        .coverage_gaps
        .iter()
        .chain(findings.flat_map(|finding| &finding.coverage_gaps))
        .filter(|gap| gap.state == CoverageState::Absent)
        .map(|gap| match gap.evidence.as_slice() {
            [EvidenceRef::Event(event)] => (event.record_id, event.input_record_index),
            _ => panic!("expected one MDM event citation for {gap:?}"),
        })
        .collect();
    assert_eq!(absent_owners, BTreeSet::from([(18, Some(1))]));
}

#[test]
fn unplaced_log_inputs_keep_separate_ordinals_across_chunks() {
    let file = "C:/logs/example.log";
    let mut archive = record(7, 0, "archive text");
    archive.origin_kind = EvtxOriginKind::Log;
    archive.source_label = file.into();
    archive.provider.clear();
    archive.computer.clear();
    archive.timestamp.clear();
    archive.timestamp_epoch = None;
    let mut event = record(82, 0, "unplaced");
    event.timestamp.clear();
    event.timestamp_epoch = None;
    let line = |id: u32, timestamp| LogEntry {
        id: u64::from(id),
        line_number: id,
        file_path: file.into(),
        source_file: None,
        component: None,
        timestamp,
        message: "ordinary projected log entry".into(),
        ..LogEntry::default()
    };
    let mut session = EventLogAnalysisSession::new("ordinal-test".into());
    session
        .append(
            vec![record(42, 300, "same observation")],
            vec![line(1, Some(200))],
        )
        .unwrap();
    session
        .append(
            vec![archive, event],
            vec![line(2, Some(100)), line(7, None)],
        )
        .unwrap();
    session.finalize().unwrap();
    let page = serde_json::to_value(session.page(0, 10).unwrap()).unwrap();
    let rows = page["unplacedPreview"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    let find = |message: &str| rows.iter().find(|row| row["message"] == message).unwrap();
    let archive = find("archive text");
    let entry = find("ordinary projected log entry");
    assert_eq!(archive["origin"], entry["origin"]);
    assert_eq!(archive["origin"]["kind"], "log");
    assert_eq!(
        archive["logInput"],
        serde_json::json!({"kind": "record", "ordinal": 1})
    );
    assert_eq!(
        entry["logInput"],
        serde_json::json!({"kind": "entry", "ordinal": 2})
    );
    let event = find("unplaced");
    assert_eq!(event["origin"]["inputOrdinal"], 2);
    assert!(event["logInput"].is_null());
}

#[test]
fn projected_log_prose_stays_visible_without_diagnosing_omitted_result_code() {
    use cmtraceopen_parser::models::log_entry::Severity;

    let control = LogEntry {
        id: 8,
        line_number: 8,
        timestamp: Some(2_000),
        file_path: "C:/logs/example.log".into(),
        message: "Service stopped.".into(),
        severity: Severity::Warning,
        result_code: Some("ERROR_ACCESS_DENIED".into()),
        ..LogEntry::default()
    };
    // An oversized operation name forced projection, which also dropped the result code.
    let projected = LogEntry {
        id: 7,
        line_number: 7,
        timestamp: Some(1_000),
        result_code: None,
        ..control.clone()
    };
    let mut session = EventLogAnalysisSession::new("test-session".into());
    session
        .append_inputs(
            Vec::new(),
            vec![
                EventLogAnalysisLogEntryInput {
                    entry: projected,
                    original_serialized_bytes: Some(12 * 1024 * 1024),
                    message_omitted: false,
                },
                EventLogAnalysisLogEntryInput::complete(control),
            ],
        )
        .unwrap();
    assert_eq!(session.finalize().unwrap().total_items, 2);
    let page = session.page(0, 2).unwrap();
    assert_eq!(page.items[0].timestamp_ms, 1_000);
    assert_eq!(page.items[0].retained_message(), Some("Service stopped."));
    let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
    assert!(summary.coverage_gaps.iter().any(|gap| {
        gap.source == DIAGNOSIS_INPUT_PROJECTION_SOURCE && gap.state == CoverageState::Capped
    }));
    let findings: Vec<_> = summary
        .findings
        .iter()
        .filter(|finding| finding.class != FindingClass::CoverageGap)
        .collect();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].class, FindingClass::ConfirmedFailure);
    assert!(matches!(
        findings[0].evidence.as_slice(),
        [EvidenceRef::TextLog(log)] if log.entry_id == 8 && log.line_number == 8
    ));
}

#[test]
fn projected_mdm_prose_stays_visible_without_diagnosing_omitted_status() {
    let mut projected = mdm_success_record(17);
    projected.message = "Enrollment failed.".into();
    let mut control = mdm_success_record(18);
    control.message.clone_from(&projected.message);
    // Oversized XML forced projection, which also discarded Status=Success.
    let original_bytes = serde_json::to_vec(&projected).unwrap().len()
        + MAX_ANALYSIS_APPEND_BYTES
        + "<Event></Event>".len();
    projected.event_data.clear();
    projected.raw_xml.clear();
    let mut session = EventLogAnalysisSession::new("test-session".into());
    session
        .append_inputs(
            vec![
                EventLogAnalysisRecordInput {
                    projected_enrollment_id: None,
                    record: projected,
                    original_serialized_bytes: Some(original_bytes as u64),
                    message_omitted: false,
                },
                EventLogAnalysisRecordInput::complete(control),
            ],
            Vec::new(),
        )
        .unwrap();
    assert_eq!(session.finalize().unwrap().total_items, 2);
    let page = session.page(0, 2).unwrap();
    assert_eq!(page.items[0].retained_message(), Some("Enrollment failed."));
    let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
    assert!(summary.coverage_gaps.iter().any(|gap| {
        gap.source == DIAGNOSIS_INPUT_PROJECTION_SOURCE && gap.state == CoverageState::Capped
    }));
    assert!(summary
        .coverage_gaps
        .iter()
        .all(|gap| gap.state != CoverageState::Absent));
    for finding in summary
        .findings
        .iter()
        .chain(summary.events.iter().flat_map(|event| &event.findings))
    {
        assert_ne!(finding.class, FindingClass::ConfirmedFailure);
        assert!(finding
            .coverage_gaps
            .iter()
            .all(|gap| gap.state != CoverageState::Absent));
    }
    assert_eq!(summary.events.len(), 1);
    assert!(matches!(
        summary.events[0].evidence.as_slice(),
        [EvidenceRef::Event(event)] if event.record_id == 18 && event.input_record_index == Some(1)
    ));
    assert_eq!(
        summary.events[0].findings[0].class,
        FindingClass::ContradictoryEvidence
    );
}

#[test]
fn omitted_mdm_message_excludes_surviving_status_from_diagnosis() {
    let mut omitted = mdm_success_record(17);
    omitted.timestamp.clear();
    omitted.timestamp_epoch = None;
    omitted.message =
        "Message omitted by the analysis transport limit …[truncated:027f87c77529574b]".into();
    assert_eq!(omitted.event_data[0].value, "Success");
    let mut session = EventLogAnalysisSession::new("test-session".into());
    session
        .append_inputs(
            vec![
                EventLogAnalysisRecordInput {
                    projected_enrollment_id: None,
                    record: omitted,
                    original_serialized_bytes: Some(12 * 1024 * 1024),
                    message_omitted: true,
                },
                EventLogAnalysisRecordInput::complete(mdm_success_record(18)),
            ],
            Vec::new(),
        )
        .unwrap();
    session.finalize().unwrap();
    let page = serde_json::to_value(session.page(0, 1).unwrap()).unwrap();
    assert_eq!(page["unplacedPreview"][0]["messageProjected"], true);
    assert_eq!(page["unplacedPreview"][0]["origin"]["inputOrdinal"], 0);
    let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
    assert!(summary.coverage_gaps.iter().any(|gap| {
        gap.source == DIAGNOSIS_INPUT_PROJECTION_SOURCE && gap.state == CoverageState::Capped
    }));
    assert_eq!(summary.events.len(), 1);
    assert!(matches!(
        summary.events[0].evidence.as_slice(),
        [EvidenceRef::Event(event)] if event.record_id == 18 && event.input_record_index == Some(1)
    ));
}

#[test]
fn unplaced_preview_bounds_both_messages_without_losing_navigation() {
    let lead = "Enrollment failed for ";
    let upn = "jane.doe@long-identity.fixture.redaction-boundary.example.invalid";
    let text = format!("{lead}{} {upn}", "x".repeat(8192 - lead.len() - 55));
    let mut event = record(17, 0, &text);
    event.timestamp.clear();
    event.timestamp_epoch = None;
    let log = LogEntry {
        line_number: 7,
        message: format!("ordinary projected log entry {}", "山".repeat(3000)),
        timestamp: None,
        file_path: "C:/logs/example.log".to_string(),
        ..LogEntry::default()
    };
    let mut session = EventLogAnalysisSession::new("test-session".into());
    session.append(vec![event], vec![log]).unwrap();
    session.finalize().unwrap();
    let page = session.page(0, 1).unwrap();
    assert_eq!(page.total_unplaced, 2);
    assert_eq!(page.unplaced_preview.len(), 2);
    let rows = serde_json::to_value(&page.unplaced_preview).unwrap();
    for kind in ["event", "log"] {
        let row = rows
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["origin"]["kind"] == kind)
            .unwrap();
        let message = row["message"].as_str().expect("missing unplaced message");
        assert!(message.len() <= 8 * 1024);
        if kind == "event" {
            assert!(message.starts_with(lead));
            assert!(!message.contains("jane.doe"));
            assert_eq!(row["origin"]["recordId"], 17);
            assert!(!row["origin"]["stableId"].as_str().unwrap().is_empty());
        } else {
            assert!(message.starts_with("ordinary projected log entry 山"));
            assert!(!message.contains('\u{fffd}'));
            assert_eq!(row["origin"]["file"], "C:/logs/example.log");
            assert_eq!(row["origin"]["line"], 7);
        }
    }
}

#[test]
fn unplaced_preview_shares_the_byte_budget_and_counts_omitted_messages() {
    let mut records = correlated_records(200);
    let message = "ordinary\tinformational\tevent\t".repeat(320);
    for id in 201..=280 {
        let mut event = record(id, 0, &message);
        event.timestamp.clear();
        event.timestamp_epoch = None;
        records.push(event);
    }
    let session = finalized_session(records);
    let timeline = session.finalized_timeline().unwrap();
    let page = session.page(0, 1).unwrap();
    assert_eq!(page.total_unplaced, 80);
    assert_eq!(page.unplaced_preview.len(), 80);
    assert!(!page.edges_preview.is_empty());
    assert!(!page.coverage_gaps_preview.is_empty());
    assert_eq!(
        page.edges_preview,
        timeline.edges[..timeline
            .edges
            .len()
            .min(MAX_ANALYSIS_TIMELINE_PREVIEW_ITEMS)]
    );
    assert_eq!(
        page.coverage_gaps_preview,
        timeline.coverage_gaps[..timeline
            .coverage_gaps
            .len()
            .min(MAX_ANALYSIS_TIMELINE_PREVIEW_ITEMS)]
    );
    let mut omitted_messages = 0;
    for (row, original) in page.unplaced_preview.iter().zip(&timeline.unplaced) {
        assert_eq!(row.origin, original.origin);
        assert_eq!(row.reason, original.reason);
        assert!(!original.message_projected);
        if row.message_projected {
            omitted_messages += 1;
            assert!(row.message.contains("omitted"));
        } else {
            assert_eq!(row.message, original.message);
            assert!(row.message.contains('\t'));
        }
    }
    assert!((1..80).contains(&omitted_messages));
    let previews = (
        &page.unplaced_preview,
        &page.edges_preview,
        &page.coverage_gaps_preview,
    );
    assert!(serialized_len(&previews).unwrap() <= MAX_ANALYSIS_TIMELINE_PREVIEW_BYTES);
}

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
    let bounded = bound_diagnosis_response(summary, &HashMap::new(), OmittedEventMasks::default());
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

const ENROLLMENT_GUID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

fn enrollment_record(id: u64) -> EvtxRecord {
    let mut row = mdm_success_record(id);
    row.event_data = vec![EvtxField {
        name: "EnrollmentId".into(),
        value: ENROLLMENT_GUID.into(),
    }];
    row.raw_xml = format!(
        r#"<Event><EventData><Data Name="EnrollmentId">{ENROLLMENT_GUID}</Data></EventData></Event>"#
    );
    row
}

#[test]
fn enrollment_missing_computer_cannot_borrow_the_display_host() {
    use cmtraceopen_parser::unified_timeline::TimelineCorrelationStrength::Exact;

    let first = enrollment_record(1);
    let mut second = enrollment_record(2);
    assert_eq!(first.computer, "TESTHOST");
    assert_eq!(second.computer, first.computer);
    second.computer_missing = true;
    let timeline = finalized_session(vec![first, second]).timeline.unwrap();
    assert_eq!(timeline.items.len(), 2);
    assert!(timeline.edges.iter().all(|edge| edge.strength != Exact));
}

#[test]
fn enrollment_malformed_record_id_weakens_the_known_pair() {
    use cmtraceopen_parser::unified_timeline::TimelineCorrelationStrength::{Ambiguous, Exact};

    let mut rows = vec![enrollment_record(1), enrollment_record(2)];
    let control = finalized_session(rows.clone()).timeline.unwrap();
    assert_eq!(control.edges.len(), 1);
    let pair = &control.edges[0];
    assert_eq!(pair.strength, Exact);
    assert_eq!(pair.key.value, ENROLLMENT_GUID);

    let mut malformed = enrollment_record(3);
    malformed.event_record_id_text = Some("not-decimal".into());
    rows.push(malformed);
    let timeline = finalized_session(rows).timeline.unwrap();
    assert_eq!(timeline.items.len(), 3);
    assert_eq!(timeline.edges.len(), 1);
    let affected = &timeline.edges[0];
    assert_eq!(affected.from_id, pair.from_id);
    assert_eq!(affected.to_id, pair.to_id);
    assert_eq!(affected.key, pair.key);
    assert_eq!(affected.strength, Ambiguous);
}

#[test]
fn projected_enrollment_hint_only_weakens_the_matching_timeline_pair() {
    use cmtraceopen_parser::unified_timeline::TimelineCorrelationStrength::{Ambiguous, Exact};

    let guid = ENROLLMENT_GUID;
    let run = |complete: u64, hint: Option<&str>| {
        let mut inputs = Vec::new();
        for id in 1..=complete {
            inputs.push(EventLogAnalysisRecordInput::complete(enrollment_record(id)));
        }
        let mut projected = mdm_success_record(3);
        projected.event_record_id = 0;
        projected.event_record_id_text = None;
        // Fallback fields are independent of the XML-confirmed peer hint.
        projected.event_data.push(EvtxField {
            name: "EnrollmentId".into(),
            value: guid.into(),
        });
        inputs.push(EventLogAnalysisRecordInput {
            projected_enrollment_id: hint.map(str::to_owned),
            record: projected,
            original_serialized_bytes: Some(12 * 1024 * 1024),
            message_omitted: false,
        });
        let mut session = EventLogAnalysisSession::new("test-session".into());
        session.append_inputs(inputs, Vec::new()).unwrap();
        session.finalize().unwrap();
        session
    };

    let matching = Some(guid);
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
    for hint in [None, Some("11111111-2222-3333-4444-555555555555")] {
        let timeline = run(2, hint).timeline.unwrap();
        assert_eq!(timeline.edges.len(), 1);
        assert_eq!(timeline.edges[0].strength, Exact);
    }
}

#[test]
fn invalid_projected_enrollment_hints_are_rejected_before_append() {
    let mut input = EventLogAnalysisRecordInput::complete(enrollment_record(1));
    input.projected_enrollment_id = Some(ENROLLMENT_GUID.into());
    let reject = |input: &EventLogAnalysisRecordInput| {
        let err = validate_analysis_chunk(std::slice::from_ref(input), &[]).unwrap_err();
        assert_eq!(err, "invalid projected enrollment hint");
    };
    reject(&input);
    input.original_serialized_bytes = Some(12 * 1024 * 1024);
    input.record.origin_kind = EvtxOriginKind::Log;
    reject(&input);
    input.record.origin_kind = EvtxOriginKind::Event;
    for id in [
        "00000000-0000-0000-0000-000000000000",
        "invalid",
        "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
    ] {
        input.projected_enrollment_id = Some(id.into());
        reject(&input);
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

fn assert_and_clear_record_index(reference: &mut EvidenceRef, expected: Option<u32>) {
    let EvidenceRef::Event(event) = reference else {
        panic!("expected event evidence");
    };
    assert_eq!(event.input_record_index.take(), expected);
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
        let mut summary = finalized_session(records)
            .diagnosis_snapshot()
            .unwrap()
            .event_projection
            .into_summary(Vec::new(), Vec::new());
        assert_eq!(summary.events.len(), 2);
        assert_eq!(summary.evidence.len(), 1);
        assert_eq!(summary.overview.evidence_count, 1);
        assert_and_clear_record_index(&mut summary.evidence[0], None);
        for (index, event) in (0..).zip(&mut summary.events) {
            assert_eq!(event.evidence.len(), 1);
            assert_and_clear_record_index(&mut event.evidence[0], Some(index));
        }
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

    let [forward_refs, reversed_refs] = [(forward, 2), (reversed, 0)].map(|(session, unique)| {
        let mut summary = session
            .diagnosis_snapshot()
            .unwrap()
            .event_projection
            .into_summary(Vec::new(), Vec::new());
        assert_eq!(summary.events.len(), 3);
        assert_eq!(summary.evidence.len(), 2);
        assert_eq!(summary.overview.evidence_count, 2);
        assert_and_clear_record_index(&mut summary.evidence[0], None);
        assert_and_clear_record_index(&mut summary.evidence[1], Some(unique));
        assert_ne!(summary.evidence[0], summary.evidence[1]);
        for (index, event) in (0..).zip(&mut summary.events) {
            assert_eq!(event.evidence.len(), 1);
            assert_and_clear_record_index(&mut event.evidence[0], Some(index));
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
