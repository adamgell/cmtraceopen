use super::*;
use cmtraceopen_parser::unified_timeline::origin_id;

#[test]
fn provider_missing_survives_an_absent_event_id() {
    use super::super::super::{
        comparison_projection::{ComparisonProjection, QueryBatch},
        event_node::parse_event_xml,
        export::redact_record,
        rendered::parse_xml_to_record,
    };
    use cmtraceopen_parser::eventmap::MapRegistry;
    use serde_json::to_value;

    let projection = ComparisonProjection::default();
    for (provider, missing) in [
        ("<Provider Name='Unknown'/>", false),
        ("<Provider EventSourceName='Unknown'/>", false),
        ("", true),
    ] {
        let xml = format!("<Event><System>{provider}<Channel>System</Channel></System></Event>");
        let mut record = parse_xml_to_record(&xml, "System", &MapRegistry::new(), None).unwrap();
        assert_eq!(record.provider, "Unknown");
        assert!(record.event_descriptor_missing && record.event_id_missing);
        record.raw_xml.clear();
        let record: EvtxRecord = serde_json::from_value(to_value(record).unwrap()).unwrap();
        let mut batch = QueryBatch::default();
        batch.push_event(
            Some(&projection),
            &parse_event_xml(&xml).unwrap(),
            "System",
            |_, _| panic!("count-only query resolved a message"),
            |_, _, _| panic!("count-only query built a record"),
        );
        let flags = [
            to_value(&record).unwrap(),
            to_value(redact_record(&record)).unwrap(),
            to_value(projection.record(&record)).unwrap(),
            to_value(&batch.counts[0]).unwrap(),
        ]
        .map(|wire| {
            assert_eq!(wire["eventIdMissing"], true);
            wire["providerMissing"].as_bool().unwrap_or(false)
        });
        assert_eq!(flags, [missing; 4], "{xml}");
    }
}

#[test]
fn event_origin_distinguishes_missing_provider_from_literal_unknown() {
    use super::super::super::rendered::parse_xml_to_record;
    use cmtraceopen_parser::eventmap::MapRegistry;

    for (provider, missing) in [("<Provider Name='Unknown'/>", false), ("", true)] {
        let xml = format!(
            "<Event><System>{provider}<EventID>76</EventID><Channel>System</Channel></System></Event>"
        );
        let record = parse_xml_to_record(&xml, "System", &MapRegistry::new(), None).unwrap();
        let wire = serde_json::to_value(origin_of(&record, 0)).unwrap();
        assert_eq!(wire["provider"], "Unknown");
        assert_eq!(wire["eventId"], 76);
        assert_eq!(wire["recordId"], 0);
        assert!(wire["machine"].is_null());
        assert_eq!(
            wire["providerMissing"].as_bool().unwrap_or(false),
            missing,
            "{xml}"
        );
    }
}

#[test]
fn event_id_missing_survives_record_serialization() {
    use super::super::super::rendered::parse_xml_to_record;
    use cmtraceopen_parser::eventmap::MapRegistry;

    for (field, missing) in [
        ("<EventID Qualifiers='16384'>0</EventID>", false),
        ("", true),
        ("<EventID>broken</EventID>", true),
    ] {
        let xml = format!(
            "<Event><System>{field}</System><EventData><Data Name='EventID'>0</Data></EventData></Event>"
        );
        let record = parse_xml_to_record(&xml, "System", &MapRegistry::new(), None).unwrap();
        let wire = serde_json::to_value(record).unwrap();
        assert_eq!(wire["eventId"], 0);
        assert_eq!(
            wire["eventIdMissing"].as_bool().unwrap_or(false),
            missing,
            "{xml}"
        );
    }
}

#[test]
fn tabular_exports_distinguish_missing_event_id_from_zero() {
    use super::super::super::export::{export_records, ExportFormat};

    let mut known = record(1_000, "same", EvtxLevel::Information);
    known.event_id = 326;
    known.event_id_missing = false;
    let mut zero = known.clone();
    zero.event_id = 0;
    let mut missing = zero.clone();
    missing.event_id_missing = true;
    let records = [missing, zero, known];
    let ids = [
        (ExportFormat::Csv, ","),
        (ExportFormat::Tsv, "\t"),
        (ExportFormat::Html, "</td><td>"),
    ]
    .map(|(format, separator)| {
        export_records(&records, format)
            .unwrap()
            .lines()
            .skip(1)
            .filter_map(|row| row.split(separator).nth(2))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    });
    assert_eq!(ids, [["", "0", "326"]; 3]);
}

#[test]
fn restored_copy_keys_distinguish_missing_provider() {
    let restore = |row: &EvtxRecord| -> TimelineOrigin {
        let wire = serde_json::to_value(origin_of(row, 0)).unwrap();
        serde_json::from_value(wire).unwrap()
    };
    let mut row = record(1_000, "same", EvtxLevel::Information);
    let known = restore(&row);
    row.provider_missing = true;
    let missing = restore(&row);
    assert_eq!(origin_id(&known), origin_id(&missing));
    assert!(event_copy_key(&known).unwrap() != event_copy_key(&missing).unwrap());
}

#[test]
fn projected_missing_event_id_stays_distinct_from_zero() {
    let mut zero = record(1_000, "same", EvtxLevel::Information);
    zero.event_record_id = 0;
    zero.event_id = 0;
    let mut missing = zero.clone();
    missing.event_id_missing = true;
    let project = |row: &EvtxRecord| {
        let mut builder = TimelineBuilder::default();
        builder.push_analysis_record(row, true);
        builder.finish().items.remove(0).origin
    };
    let known = project(&zero);
    let unknown = project(&missing);
    assert_ne!(origin_id(&known), origin_id(&unknown));
    assert!(event_record_fields(&known) != event_record_fields(&unknown));
    assert!(serde_json::to_value(&known)
        .unwrap()
        .get("eventIdMissing")
        .is_none());
    assert_eq!(
        serde_json::to_value(&unknown).unwrap()["eventIdMissing"],
        true
    );
}

#[test]
fn projected_epoch_and_missing_clock_keep_navigation_ids_across_chunks() {
    let undated = record(None, "undated", EvtxLevel::Information);
    let mut epoch = undated.clone();
    epoch.timestamp_epoch = Some(0);
    epoch.timestamp = "1970-01-01T00:00:00.000Z".into();
    epoch.message.clear();

    let ids = |rows: [&EvtxRecord; 2], chunk_size| {
        let mut builder = TimelineBuilder::default();
        for chunk in rows.chunks(chunk_size) {
            for row in chunk {
                builder.push_analysis_record(row, true);
            }
        }
        let timeline = builder.finish();
        assert_eq!(timeline.items[0].timestamp_ms, 0);
        assert_eq!(
            timeline.unplaced[0].reason,
            UnplacedReason::MissingTimestamp
        );
        (
            origin_id(&timeline.items[0].origin),
            origin_id(&timeline.unplaced[0].origin),
        )
    };

    let expected = ids([&undated, &epoch], 2);
    assert_ne!(expected.0, expected.1);
    assert_eq!(ids([&epoch, &undated], 1), expected);
}

#[test]
fn missing_event_id_and_zero_are_distinct_observations() {
    let mut zero = record(1_000, "same", EvtxLevel::Information);
    zero.event_id = 0;
    let mut missing = zero.clone();
    missing.event_id_missing = true;
    let timeline = build(&[], &[zero, missing]);
    assert_eq!(timeline.items.len(), 2);
    assert!(timeline.items.iter().all(|item| matches!(
        &item.origin,
        TimelineOrigin::Event {
            observation_digest: Some(_),
            duplicate_of: None,
            ..
        }
    )));
}

#[test]
fn analysis_ipc_accepts_only_canonical_file_header_text_when_present() {
    use crate::event_log::analysis_session::EventLogAnalysisRecordInput;
    use serde_json::json;

    let mut wire = json!({
        "record": record(1_000, "same", EvtxLevel::Information),
        "originalSerializedBytes": null,
    });
    let decode = serde_json::from_value::<EventLogAnalysisRecordInput>;
    assert!(decode(wire.clone())
        .unwrap()
        .record
        .file_header_record_id_text
        .is_none());
    for valid in ["0", "18446744073709551615"] {
        wire["record"]["fileHeaderRecordIdText"] = json!(valid);
        let input = decode(wire.clone()).unwrap();
        assert_eq!(
            input.record.file_header_record_id_text.as_deref(),
            Some(valid)
        );
    }
    for invalid in [
        json!(null),
        json!(7),
        json!(""),
        json!("007"),
        json!("+7"),
        json!("-1"),
        json!(" 7"),
        json!("7x"),
        json!("18446744073709551616"),
        json!("9".repeat(1024)),
    ] {
        wire["record"]["fileHeaderRecordIdText"] = invalid.clone();
        assert!(decode(wire.clone()).is_err(), "accepted {invalid}");
    }
}

#[test]
fn file_headers_distinguish_observations_without_xml_record_ids() {
    let copies = |left: &EvtxRecord, right: &EvtxRecord| {
        use crate::event_log::analysis_session::EventLogAnalysisRecordInput;

        let records = [left, right].map(|source| {
            let wire = serde_json::json!({
                "record": source,
                "originalSerializedBytes": null,
            });
            let input: EventLogAnalysisRecordInput = serde_json::from_value(wire).unwrap();
            assert_eq!(input.record.event_record_id, source.event_record_id);
            assert_eq!(
                input.record.event_record_id_text,
                source.event_record_id_text
            );
            input.record
        });
        let timeline = build(&[], &records);
        assert_eq!(timeline.items.len(), 2);
        timeline
            .items
            .iter()
            .filter(|item| match &item.origin {
                TimelineOrigin::Event {
                    observation_digest: Some(_),
                    duplicate_of,
                    ..
                } => duplicate_of.is_some(),
                _ => panic!("expected a native event observation"),
            })
            .count()
    };
    let mut first = record(1_000, "same", EvtxLevel::Information);
    first.source_label = "Forwarded.evtx".into();
    first.event_record_id = 0;
    first.file_header_record_id_text = Some("7".into());
    let mut second = first.clone();
    second.file_header_record_id_text = Some("8".into());
    assert_eq!(copies(&first, &first), 1);
    assert_eq!(copies(&first, &second), 0, "distinct file positions");

    let mut zero = first.clone();
    zero.event_record_id_text = Some("0".into());
    assert_eq!(copies(&first, &zero), 0, "missing versus explicit zero");
    for row in [&mut first, &mut second] {
        row.event_record_id = 100;
        row.event_record_id_text = Some("100".into());
    }
    assert_eq!(copies(&first, &second), 1, "matching XML record IDs");

    let mut log = record(1_000, "same", EvtxLevel::Information);
    log.origin_kind = EvtxOriginKind::Log;
    log.event_record_id = 0;
    assert!(matches!(
        origin_of(&log, 0),
        TimelineOrigin::Log {
            line: 0,
            record_id: 0,
            ..
        }
    ));
}

#[test]
fn numbered_event_duplicates_preserve_insertion_slots() {
    let mut first = record(1_000, "first record", EvtxLevel::Information);
    let leading = Some(vec![String::new(), "value".into()]);
    let trailing = Some(vec!["value".into(), String::new()]);
    for (left, right, expected_copies) in [
        (leading.clone(), trailing, 0),
        (None, Some(Vec::new()), 0),
        (leading.clone(), leading, 1),
    ] {
        first.insertion_strings = left;
        let mut second = first.clone();
        second.insertion_strings = right;
        let timeline = build(&[], &[first.clone(), second]);
        assert_eq!(timeline.items.len(), 2);
        let copies = timeline
            .items
            .iter()
            .filter(|item| {
                matches!(
                    &item.origin,
                    TimelineOrigin::Event {
                        duplicate_of: Some(_),
                        ..
                    }
                )
            })
            .count();
        assert_eq!(copies, expected_copies);
    }
}

#[test]
fn refresh_copy_omissions_keeps_the_strongest_reason_in_both_orders() {
    let event = record(1_000, "first record", EvtxLevel::Information);
    let mut timeline = build(&[], &[event.clone(), event]);
    assert_eq!(timeline.items.len(), 2);
    let mut prior = Vec::new();
    for row in &timeline.items {
        let TimelineOrigin::Event { duplicate_of, .. } = &row.origin else {
            panic!("expected an event");
        };
        let reason = if duplicate_of.is_some() {
            TimelineOmission::MissingPeer
        } else {
            TimelineOmission::ProjectedPeer
        };
        prior.extend(retained_omissions(
            std::iter::once((&row.origin, Some(reason))),
            &[],
            &[],
        ));
    }
    assert_eq!(prior.len(), 2);
    let warnings: Vec<_> = prior.iter().collect();
    for _ in 0..2 {
        refresh_correlations_with_limit(&mut timeline, 2, &warnings);
        for row in &timeline.items {
            assert_eq!(row.omission, Some(TimelineOmission::MissingPeer));
        }
        timeline.items.reverse();
    }
}

#[test]
fn missing_record_identity_distinguishes_unknown_time_from_epoch_zero() {
    let mut undated = record(None, "undated", EvtxLevel::Information);
    undated.event_record_id = 0;
    let mut epoch = undated.clone();
    epoch.timestamp_epoch = Some(0);
    assert_ne!(stable_event_id(&undated), stable_event_id(&epoch));

    let mut timeline = build(&[], std::slice::from_ref(&undated));
    let retained = origin_id(&timeline.unplaced[0].origin);
    append(&mut timeline, &[], &[epoch]);
    assert_eq!(timeline.items.len(), 1);
    assert_eq!(timeline.items[0].timestamp_ms, 0);
    assert_eq!(timeline.unplaced.len(), 1);
    assert_eq!(origin_id(&timeline.unplaced[0].origin), retained);
    assert_ne!(origin_id(&timeline.items[0].origin), retained);
}

#[test]
fn restored_timeline_requires_input_record_count_before_append() {
    let first = record(1_000, "same event", EvtxLevel::Information);
    let next = record(2_000, "same event", EvtxLevel::Information);
    for rows in [&[][..], std::slice::from_ref(&first)] {
        let mut wire = serde_json::to_value(build(&[], rows)).unwrap();
        assert_eq!(wire["inputRecordCount"], rows.len());
        let mut restored: UnifiedTimeline = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(restored.input_record_count, rows.len());
        append(&mut restored, &[], std::slice::from_ref(&next));
        let TimelineOrigin::Event { input_ordinal, .. } = &restored.items.last().unwrap().origin
        else {
            panic!("expected appended event");
        };
        assert_eq!(*input_ordinal, Some(rows.len()));
        if !rows.is_empty() {
            wire.as_object_mut().unwrap().remove("inputRecordCount");
            assert!(serde_json::from_value::<UnifiedTimeline>(wire).is_err());
        }
    }
}

#[test]
fn restored_builder_returns_the_same_index_as_the_event_origin() {
    let mut builder = super::TimelineBuilder {
        input_record_count: 2,
        ..Default::default()
    };
    let event = super::record(1_000, "same event", super::EvtxLevel::Information);
    let index = builder.push_analysis_record(&event, false);
    let super::TimelineOrigin::Event { input_ordinal, .. } = builder.events[0].origin() else {
        panic!("expected an event origin");
    };
    assert_eq!(*input_ordinal, Some(2));
    assert_eq!(Some(index), *input_ordinal);
}
