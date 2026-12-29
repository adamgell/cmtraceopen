use super::*;
use cmtraceopen_parser::unified_timeline::origin_id;

#[test]
fn origin_lookup_accepts_10k_ids_and_counts_misses_toward_the_row_limit() {
    let session = finalized_session(vec![record(42, 300, "same observation"); 2]);
    let page = session.page(0, 1_000).unwrap();
    assert_eq!(page.items.len(), 2);
    assert!(session.page(0, 1_001).is_err());

    // Finalization assigns distinct occurrence IDs even to identical event records.
    let first_id = origin_id(&page.items[0].origin);
    let second_id = origin_id(&page.items[1].origin);
    assert_ne!(first_id, second_id);
    let mut ids = (0..9_998)
        .map(|n| format!("missing|{n}"))
        .collect::<Vec<_>>();
    ids.extend([first_id, second_id]);
    assert_eq!(ids.len(), 10_000);

    let reply = session
        .timeline_origins(page.revision, &ids, 0, 0)
        .expect("origin lookup must accept 10,000 compact IDs");
    assert!(reply.not_found_ids == ids[..9_998]);
    assert_eq!(reply.items, page.items);
    assert_eq!(reply.items.len() + reply.not_found_ids.len(), 10_000);
    assert_eq!(reply.omitted_by, None);
    assert_eq!(reply.next_offset, None);
    assert_eq!(reply.next_occurrence_offset, 0);

    ids.push(ids[0].clone());
    assert!(session
        .timeline_origins(page.revision, &ids, 0, 0)
        .is_err_and(|error| error.contains("at most")));
}

#[test]
fn origin_lookup_rejects_a_batch_that_cannot_fit_its_continuation() {
    let session = finalized_session(Vec::new());
    let status = session.status();
    let bytes = |ids: &[String], offset: u32, occurrence: u32| {
        serialized_len(&serde_json::json!({
            "sessionId": status.session_id, "revision": status.revision,
            "originIds": ids, "offset": offset, "occurrenceOffset": occurrence,
        }))
        .unwrap()
    };
    let prefix = "\u{1}".repeat(3_500);
    let mut ids = (0..399)
        .map(|n| format!("{prefix}{n:03}"))
        .collect::<Vec<_>>();
    ids.push(String::new());
    let limit = MAX_ANALYSIS_TIMELINE_PAGE_BYTES;
    let room = limit - bytes(&ids, u32::MAX, u32::MAX);
    // Each escaped control character occupies six JSON bytes.
    *ids.last_mut().unwrap() = "\u{1}".repeat(room / 6) + &"x".repeat(room % 6);
    assert_eq!(bytes(&ids, u32::MAX, u32::MAX), limit);

    let first = session
        .timeline_origins(status.revision, &ids, 0, 0)
        .unwrap();
    let offset = first.next_offset.unwrap();
    assert_eq!(offset as usize, ids.len() - 1);
    assert_eq!(first.not_found_ids.len(), offset as usize);
    let last = session
        .timeline_origins(status.revision, &ids, offset, first.next_occurrence_offset)
        .unwrap();
    assert_eq!(last.next_offset, None);
    assert!(last.not_found_ids == ids[offset as usize..]);

    let padding = limit - bytes(&ids, 0, 0);
    ids.last_mut().unwrap().push_str(&"x".repeat(padding));
    assert_eq!(bytes(&ids, 0, 0), limit);
    assert!(bytes(&ids, offset, 0) > limit);
    assert!(session
        .timeline_origins(status.revision, &ids, 0, 0)
        .is_err_and(|error| error.contains("serialized byte budget")));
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

fn assert_record_index(reference: &EvidenceRef, expected: Option<usize>) {
    let wire = serde_json::to_value(reference).unwrap();
    assert_eq!(wire["kind"], "event");
    assert_eq!(
        wire["value"].get("inputRecordIndex"),
        Some(&serde_json::json!(expected))
    );
}

#[test]
fn archive_text_diagnosis_keeps_session_ordinals_across_appends() {
    for collision in [true, false] {
        let mut session = EventLogAnalysisSession::new("archive-ordinal".into());
        let mut archive = record(73, 7, "Enrollment failed with error 0x80070005");
        archive.origin_kind = EvtxOriginKind::Log;
        archive.source_label = "App.log".into();
        let mut standalone = evtx_log_entry(archive.clone());
        standalone.message = "Standalone failed with error 0x80070005".into();
        let entries = if collision { vec![standalone] } else { vec![] };
        session
            .append(vec![record(42, 20, "ordinary")], entries)
            .unwrap();
        session.append(vec![archive], vec![]).unwrap();
        session.finalize().unwrap();
        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());

        let index = |reference: &EvidenceRef| {
            let wire = serde_json::to_value(reference).unwrap();
            assert_eq!(wire["kind"], "textLog");
            assert_eq!(wire["value"]["entryId"], 73);
            wire["value"]["archiveRecordIndex"].as_u64()
        };
        let direct = |prefix: &str| {
            let finding = summary
                .findings
                .iter()
                .find(|finding| finding.summary.starts_with(prefix))
                .unwrap();
            index(&finding.evidence[0])
        };
        if collision {
            assert_eq!(direct("Standalone"), None);
        }
        assert_eq!(direct("Enrollment"), Some(1));
        assert_eq!(summary.evidence.len(), 1);
        assert_eq!(index(&summary.evidence[0]), (!collision).then_some(1));
    }
}

#[test]
fn archive_text_diagnosis_withholds_ordinals_for_invalid_record_identity() {
    for (numeric, text) in [
        (73, "74"),
        (73, "not-decimal"),
        (9_007_199_254_740_992, "73"),
    ] {
        let mut archive = record(73, 7, "Enrollment failed with error 0x80070005");
        archive.origin_kind = EvtxOriginKind::Log;
        archive.source_label = "App.log".into();
        archive.event_record_id = numeric;
        archive.event_record_id_text = Some(text.into());
        let session = finalized_session(vec![archive]);
        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
        let finding = summary
            .findings
            .iter()
            .find(|finding| finding.summary.starts_with("Enrollment"))
            .expect("the archive diagnostic must survive an invalid identity");

        for evidence in [&finding.evidence, &summary.evidence] {
            let [EvidenceRef::TextLog(reference)] = evidence.as_slice() else {
                panic!("expected one text-log citation for {text}");
            };
            assert_eq!(
                reference.archive_record_index, None,
                "record ID text {text}"
            );
        }
    }
}

#[test]
fn diagnosis_input_record_index_counts_records_across_appends_and_skips() {
    let mut session = EventLogAnalysisSession::new("test-session".into());
    let mut malformed = mdm_success_record(2);
    malformed.event_record_id_text = Some("not-decimal".into());
    let mut archive = record(3, 3, "Enrollment failed with error 0x80070005");
    archive.origin_kind = EvtxOriginKind::Log;
    let mut oversized = mdm_success_record(4);
    oversized.raw_xml = "x".repeat(400_000);
    let ordinary = record(5, 5, "ordinary informational event");
    session
        .append(
            vec![
                mdm_success_record(42),
                malformed,
                archive,
                oversized,
                ordinary,
            ],
            Vec::new(),
        )
        .unwrap();
    session
        .append(
            Vec::new(),
            vec![LogEntry {
                line_number: 7,
                message: "ordinary projected log entry".into(),
                timestamp: Some(1_000),
                file_path: "C:/logs/example.log".into(),
                ..LogEntry::default()
            }],
        )
        .unwrap();
    let mut projected = mdm_success_record(8);
    projected.event_data.clear();
    session
        .append_inputs(
            vec![EventLogAnalysisRecordInput {
                projected_enrollment_id: None,
                record: projected,
                original_serialized_bytes: Some(12 * 1024 * 1024),
                message_omitted: false,
            }],
            Vec::new(),
        )
        .unwrap();
    let mut missing_status = mdm_success_record(9);
    missing_status.event_data.clear();
    session
        .append(vec![missing_status, mdm_success_record(10)], Vec::new())
        .unwrap();
    session.finalize().unwrap();
    let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
    assert_eq!(summary.events.len(), 3);
    for (event, index) in summary.events.iter().zip([0, 6, 7]) {
        assert_record_index(&event.evidence[0], Some(index));
    }
    let finding = &summary.events[1].findings[0];
    assert_record_index(&finding.evidence[0], Some(6));
    assert_record_index(&finding.coverage_gaps[0].evidence[0], Some(6));
    let gap = summary
        .coverage_gaps
        .iter()
        .find(|gap| !gap.evidence.is_empty())
        .unwrap();
    assert_record_index(&gap.evidence[0], Some(6));
    let text = summary
        .evidence
        .iter()
        .find(|item| matches!(item, EvidenceRef::TextLog(_)))
        .unwrap();
    assert!(serde_json::to_value(text).unwrap()["value"]
        .get("inputRecordIndex")
        .is_none());
}

#[test]
fn diagnosis_input_record_index_is_null_only_on_coalesced_citations() {
    let mut incomplete = mdm_success_record(42);
    incomplete.event_data.clear();
    let mut distinct = mdm_success_record(42);
    distinct.activity_id = Some("{first-activity}".into());
    let session = finalized_session(vec![incomplete.clone(), distinct, incomplete]);
    let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
    assert_eq!(summary.events.len(), 3);
    for (index, event) in summary.events.iter().enumerate() {
        assert_record_index(&event.evidence[0], Some(index));
    }
    let findings: Vec<_> = summary
        .findings
        .iter()
        .filter(|f| !f.evidence.is_empty())
        .collect();
    assert_eq!(findings.len(), 2);
    for (finding, index) in findings.iter().zip([0, 2]) {
        assert_record_index(&finding.evidence[0], Some(index));
        assert_record_index(&finding.coverage_gaps[0].evidence[0], Some(index));
    }
    let gaps: Vec<_> = summary
        .coverage_gaps
        .iter()
        .filter(|g| !g.evidence.is_empty())
        .collect();
    assert_eq!(gaps.len(), 1);
    assert_record_index(&gaps[0].evidence[0], None);
    assert_eq!(summary.evidence.len(), 2);
    for reference in &summary.evidence {
        let EvidenceRef::Event(event) = reference else {
            panic!("expected event evidence")
        };
        assert_record_index(reference, event.activity_id.is_some().then_some(1));
    }
}

#[test]
fn diagnosis_omitted_numeric_machine_preserves_projection_counts() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_field_value;

    let mut session = EventLogAnalysisSession::with_diagnosis_limit("test-session".into(), 2);
    let mut records: Vec<_> = (1..=4).map(mdm_success_record).collect();
    records[2].computer = "2".into();
    session.append(records, Vec::new()).unwrap();
    session.finalize().unwrap();
    let snapshot = session.diagnosis_snapshot().unwrap();
    let expected = snapshot.event_projection.coverage_findings[0]
        .summary
        .clone();
    assert!(expected.starts_with("2 of 4 diagnostic-family event records ("));
    assert!(expected.contains("were omitted after retaining 2 records ("));
    let summary = snapshot.summarize(vec![supplied_gap("2", "record unavailable")]);
    assert_eq!(summary.events.len(), 2);
    let supplied = summary
        .coverage_gaps
        .iter()
        .find(|gap| gap.input_indices == [0])
        .unwrap();
    assert_eq!(supplied.source, redact_field_value("host", "2"));
    let gap = summary
        .coverage_gaps
        .iter()
        .find(|gap| gap.source == "event-diagnosis-projection")
        .unwrap();
    assert_eq!(gap.state, CoverageState::Capped);
    assert_eq!(gap.detail, expected);
    let finding = summary
        .findings
        .iter()
        .find(|finding| {
            finding
                .coverage_gaps
                .iter()
                .any(|nested| nested.id == gap.id)
        })
        .unwrap();
    assert_eq!(finding.summary, expected);
    assert_eq!(finding.coverage_gaps[0].detail, expected);
}

#[test]
fn diagnosis_omitted_numeric_machine_preserves_native_totals() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_field_value;

    let mut session = EventLogAnalysisSession::with_diagnosis_limit("test-session".into(), 1);
    let mut rows: Vec<_> = (1..=6)
        .map(mdm_success_record)
        .map(EventLogAnalysisRecordInput::complete)
        .collect();
    rows[1].record.computer = "2".into();
    for row in &mut rows[2..4] {
        row.record.event_record_id_text = Some("not-decimal".into());
    }
    for row in &mut rows[4..] {
        row.record.raw_xml = "x".repeat(400_000);
        row.original_serialized_bytes = Some(12 * 1024 * 1024);
    }
    session.append_inputs(rows, Vec::new()).unwrap();
    session.finalize().unwrap();
    let mut snapshot = session.diagnosis_snapshot().unwrap();
    snapshot.omitted_archive_text_records = 2;
    snapshot.omitted_text_entries = 2;
    snapshot.timeline_edge_count = MAX_DIAGNOSIS_TIMELINE_EDGES + 2;
    snapshot.omitted_text_finding_count = 2;
    snapshot.omitted_text_finding_bytes = 222;
    let summary = snapshot.summarize(vec![supplied_gap(DIAGNOSIS_INPUT_PROJECTION_SOURCE, "2")]);
    assert_eq!(summary.events.len(), 1);
    let mask = redact_field_value("host", "2");
    let supplied = summary
        .coverage_gaps
        .iter()
        .find(|g| g.input_indices == [0])
        .unwrap();
    assert_eq!(supplied.detail, mask);
    for (source, prefix) in [
        ("event-record-identity", "2 event records were excluded"),
        (
            DIAGNOSIS_INPUT_PROJECTION_SOURCE,
            "2 diagnosis-relevant records",
        ),
        (DIAGNOSIS_INPUT_PROJECTION_SOURCE, "2 rows totaling"),
        ("archive-text-records", "2 archive text records omitted"),
        ("text-entries", "2 supplied text entries omitted"),
        (
            "timeline-correlation-edges",
            "2 timeline correlation edges omitted",
        ),
        (
            TEXT_DIAGNOSIS_PROJECTION_SOURCE,
            "2 text-log diagnosis findings (222 serialized bytes)",
        ),
        (
            "event-diagnosis-projection",
            "1 of 2 diagnostic-family event records",
        ),
    ] {
        let gap = summary
            .coverage_gaps
            .iter()
            .find(|gap| {
                gap.source == source
                    && gap.input_indices.is_empty()
                    && gap.detail.starts_with(prefix)
            })
            .unwrap_or_else(|| panic!("missing exact total for {source}: {prefix}"));
        assert!(!gap.detail.contains(&mask), "{}", gap.detail);
        assert!(
            summary.findings.iter().any(|finding| {
                finding.summary == gap.detail
                    && finding
                        .coverage_gaps
                        .iter()
                        .any(|nested| nested.id == gap.id && nested.detail == gap.detail)
            }),
            "missing matching finding for {}",
            gap.id
        );
    }
}

#[test]
fn diagnosis_byte_cap_preserves_omitted_peer_masking() {
    let mut first = mdm_success_record(1);
    first.provider.push_str(" server");
    let mut peer = mdm_success_record(2);
    peer.computer = "server".into();

    let full = finalized_session(vec![first.clone(), peer.clone()]);
    let limit = full.diagnosis_events.stats().retained_event_bytes - 1;
    let expected = full.diagnosis_snapshot().unwrap().summarize(Vec::new());
    assert_eq!(expected.events.len(), 2);
    assert!(!serde_json::to_string(&expected).unwrap().contains("server"));

    let mut session = EventLogAnalysisSession::new("test-session".into());
    session.diagnosis_events = EventDiagnosisAccumulator::new(2, limit);
    session.append(vec![first], Vec::new()).unwrap();
    session.append(vec![peer], Vec::new()).unwrap();
    session.finalize().unwrap();
    let stats = session.diagnosis_events.stats();
    assert_eq!(stats.omitted_relevant_event_count, 1);
    assert!(stats.retained_event_bytes <= limit);
    assert_eq!(
        stats.retained_event_bytes + stats.omitted_relevant_event_bytes,
        limit + 1
    );
    let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
    assert_eq!(summary.evidence.len(), 1);
    assert_eq!(summary.overview.evidence_count, 1);
    assert!(summary.coverage_gaps.iter().any(|gap| {
        gap.source == "event-diagnosis-projection" && gap.state == CoverageState::Capped
    }));
    assert!(!serde_json::to_string(&summary).unwrap().contains("server"));
    assert_eq!(summary.events, expected.events[..1]);
}

#[test]
fn diagnosis_omitted_masks_preserve_remote_route_and_machine() {
    let mut first = mdm_success_record(1);
    first.provider.push_str(" Remote: LAB-ALIAS LAB-REAL");
    let mut peer = mdm_success_record(2);
    peer.source_label = "Remote: LAB-ALIAS".into();
    peer.computer = "LAB-REAL".into();
    let mut session = EventLogAnalysisSession::with_diagnosis_limit("test-session".into(), 1);
    session.append(vec![first, peer], Vec::new()).unwrap();
    session.finalize().unwrap();
    let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
    assert_eq!(summary.events.len(), 1);
    assert_eq!(summary.evidence.len(), 1);
    let wire = serde_json::to_string(&summary).unwrap();
    assert!(!wire.contains("LAB-ALIAS"));
    assert!(!wire.contains("LAB-REAL"));
    assert!(wire.contains("Remote: [redacted]"));
}

#[test]
fn diagnosis_omitted_masks_count_unique_bytes_and_return_only_safe_coverage_on_overflow() {
    for (suffix, overflow) in [("A", false), ("B", true)] {
        let mut session = EventLogAnalysisSession::with_diagnosis_limit("test-session".into(), 1);
        let mut first = mdm_success_record(2);
        let mut second = mdm_success_record(3);
        let prefix = format!("Remote: LAB-ALIAS{}", "x".repeat(128 * 1024));
        first.source_label = format!("{prefix}A");
        second.source_label = format!("{prefix}{suffix}");
        session
            .append(vec![mdm_success_record(1), first], Vec::new())
            .unwrap();
        session.append(vec![second], Vec::new()).unwrap();
        session.append(correlated_records(3), Vec::new()).unwrap();
        session.finalize().unwrap();
        assert_eq!(
            session
                .diagnosis_events
                .stats()
                .omitted_relevant_event_count,
            2
        );
        let summary = session
            .diagnosis_snapshot()
            .unwrap()
            .summarize(vec![supplied_gap("LAB-ALIAS", "record unavailable")]);
        if overflow {
            assert_eq!(summary.overview.outcome, "insufficientEvidence");
            assert_eq!(summary.overview.actionable_finding_count, 0);
            assert_eq!(summary.findings.len(), 1);
            assert_eq!(summary.findings[0].class, FindingClass::CoverageGap);
            assert!(summary.findings[0].evidence.is_empty());
            assert_eq!(summary.findings[0].coverage_gaps, summary.coverage_gaps);
            assert_eq!(summary.coverage_gaps.len(), 1);
            let gap = &summary.coverage_gaps[0];
            assert_eq!(gap.state, CoverageState::Capped);
            assert_eq!(gap.source, "diagnosis-redaction");
            assert_eq!(
                gap.detail,
                "Diagnosis withheld because omitted events exceeded the redaction budget."
            );
            assert!(gap.evidence.is_empty() && gap.input_indices.is_empty());
            assert!(summary.evidence.is_empty());
            assert!(summary.events.is_empty());
            assert!(summary.correlations.is_empty());
            let wire = serde_json::to_string(&summary).unwrap();
            for private in [
                "LAB-ALIAS",
                "TESTHOST",
                "record unavailable",
                "inputRecordIndex",
            ] {
                assert!(!wire.contains(private));
            }
        } else {
            assert_eq!(summary.events.len(), 1);
            assert!(!summary.correlations.is_empty());
            assert!(summary
                .coverage_gaps
                .iter()
                .any(|gap| gap.input_indices == [0]));
        }
        assert_eq!(session.page(0, 6).unwrap().items.len(), 6);
    }
}

#[test]
fn diagnosis_input_record_index_survives_a_masked_preview_collision() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_field_value;

    let limit = MAX_DIAGNOSIS_RESPONSE_ROWS;
    let mut records: Vec<_> = (1..=limit as u64).map(mdm_success_record).collect();
    let mut failure = records[0].clone();
    failure.id = limit as u64 + 1;
    failure.message = "Enrollment failed with error 0x80070005".into();
    failure.event_data.clear();
    failure.provider = format!("{} server", "y".repeat(4_200));
    records[0].provider = failure
        .provider
        .replace("server", &redact_field_value("host", "server"));
    let mut peer = mdm_success_record(limit as u64 + 2);
    peer.computer = "server".into();
    records.extend([failure, peer]);
    let session = finalized_session(records);
    let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
    assert_eq!(summary.events.len(), limit);
    assert!(summary.events[0].findings.is_empty());
    let finding = summary
        .findings
        .iter()
        .find(|f| f.class == FindingClass::ConfirmedFailure)
        .unwrap();
    let visible = &summary.events[0].evidence[0];
    let cited = &finding.evidence[0];
    let display = |reference: &EvidenceRef| {
        let mut wire = serde_json::to_value(reference).unwrap();
        wire["value"]
            .as_object_mut()
            .unwrap()
            .remove("inputRecordIndex");
        wire
    };
    assert_eq!(display(visible), display(cited));
    assert!(!serde_json::to_string(&summary).unwrap().contains("server"));
    assert_record_index(visible, Some(0));
    assert_record_index(cited, Some(limit));
}
