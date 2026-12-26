use super::*;
use cmtraceopen_parser::unified_timeline::origin_id;

fn assert_unplaced_conflicts(count: usize, compacted: usize) {
    use super::super::super::models::EvtxField;

    let mut projected = record(None, "undated", EvtxLevel::Information);
    let fields = [
        "activityId",
        "relatedActivityId",
        "sessionId",
        "deviceId",
        "userId",
    ];
    for &name in &fields[..count] {
        for value in ["{system}", "{payload}"] {
            projected.event_data.push(EvtxField {
                name: name.into(),
                value: value.into(),
            });
        }
    }
    let mut builder = TimelineBuilder::default();
    builder.push_analysis_record(&projected, true, false);
    builder.push_event_record(&record(1_000, "Z", EvtxLevel::Information));
    builder.push_event_record(&record(1_000, "zz", EvtxLevel::Error));
    let timeline = builder.finish();
    assert_eq!(timeline.unplaced.len(), 1);
    let TimelineOrigin::Event {
        identity_conflicts, ..
    } = &timeline.unplaced[0].origin
    else {
        panic!("expected an event");
    };
    let mut expected = fields[..4].to_vec();
    expected.extend([TRANSPORT_PROJECTED_EVENT, REUSED_EVENT_RECORD_ID]);
    let mut actual: Vec<_> = identity_conflicts.iter().map(String::as_str).collect();
    actual.sort_unstable();
    expected.sort_unstable();
    assert_eq!(actual, expected);
    assert_eq!(timeline.projection.compacted_items, compacted);
}

#[test]
fn unplaced_conflicts_keep_four_source_fields_and_both_markers() {
    assert_unplaced_conflicts(4, 0);
}

#[test]
fn unplaced_conflicts_count_a_fifth_source_field_once() {
    assert_unplaced_conflicts(5, 1);
}

#[test]
fn unplaced_projection_survives_restore_and_append() {
    let mut builder = TimelineBuilder {
        message_preview_byte_limit: 1,
        ..TimelineBuilder::default()
    };
    builder.push_event_record(&record(None, "undated", EvtxLevel::Information));
    let timeline = builder.finish();
    assert!(timeline.unplaced[0].message_projected);

    let wire = serde_json::to_value(&timeline).unwrap();
    let mut restored: UnifiedTimeline = serde_json::from_value(wire).unwrap();
    assert!(restored.unplaced[0].message_projected);
    append(&mut restored, &[entry(Some(1_000), "Z")], &[]);
    assert!(restored.unplaced[0].message_projected);
    assert_eq!(restored.unplaced[0].message, timeline.unplaced[0].message);
    assert!(!restored.items[0].message_projected);
}

#[test]
fn unplaced_projection_keeps_numbered_ids_when_only_the_error_is_projected() {
    let info = record(None, "Z", EvtxLevel::Information);
    let error = record(None, "zz", EvtxLevel::Error);
    let ids = |project_error: bool| {
        let mut builder = TimelineBuilder::default();
        builder.push_analysis_record(&info, false, false);
        builder.push_analysis_record(&error, project_error, false);
        let mut ids = std::collections::BTreeMap::new();
        for row in builder.finish().unplaced {
            assert_eq!(
                is_transport_projected(&row.origin),
                project_error && row.message == "zz"
            );
            ids.insert(row.message, origin_id(&row.origin));
        }
        assert_eq!(ids.len(), 2);
        assert_ne!(ids["Z"], ids["zz"]);
        ids
    };
    assert_eq!(ids(false), ids(true));
}

#[test]
fn unplaced_preview_pressure_cannot_swap_numbered_observation_ids() {
    let first = record(1_000, "Z", EvtxLevel::Information);
    let second = record(1_000, "zz", EvtxLevel::Information);
    let mut unrelated = record(None, "abc", EvtxLevel::Information);
    unrelated.event_record_id += 1;
    for projected in [true, false] {
        let ids = |rows: [&EvtxRecord; 3]| {
            let mut builder = TimelineBuilder {
                message_preview_byte_limit: 4,
                ..TimelineBuilder::default()
            };
            for row in rows {
                builder.push_analysis_record(row, projected, false);
            }
            let timeline = builder.finish();
            assert_eq!(timeline.unplaced.len(), 1);
            let mut ids = std::collections::BTreeMap::new();
            for row in &timeline.items {
                let TimelineOrigin::Event {
                    observation_digest, ..
                } = &row.origin
                else {
                    panic!("expected an event");
                };
                assert_eq!(is_transport_projected(&row.origin), projected);
                assert_eq!(observation_digest.is_none(), projected);
                // Only Z fits in both orders. A transport projection has no native digest.
                ids.insert(
                    row.message == "Z",
                    (*observation_digest, origin_id(&row.origin)),
                );
            }
            assert_eq!(ids.len(), 2);
            assert_ne!(ids[&true].1, ids[&false].1);
            ids
        };
        assert_eq!(
            ids([&unrelated, &first, &second]),
            ids([&first, &second, &unrelated]),
        );
    }
}

#[test]
fn identical_native_copies_keep_the_visible_message_as_original() {
    let event = record(1_000, "Z", EvtxLevel::Information);
    let mut builder = TimelineBuilder {
        message_preview_byte_limit: 1,
        ..TimelineBuilder::default()
    };
    builder.push_event_record(&event);
    builder.push_event_record(&event);
    let timeline = builder.finish();
    assert_eq!(timeline.items.len(), 2);
    let visible = timeline
        .items
        .iter()
        .find(|row| !row.message_projected)
        .unwrap();
    let placeholder = timeline
        .items
        .iter()
        .find(|row| row.message_projected)
        .unwrap();
    assert_eq!(visible.message, "Z");
    let TimelineOrigin::Event {
        stable_id,
        duplicate_of: None,
        ..
    } = &visible.origin
    else {
        panic!("expected the visible native row to own the observation");
    };
    assert!(
        matches!(&placeholder.origin, TimelineOrigin::Event { duplicate_of: Some(id), .. } if id == stable_id)
    );
}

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
fn projected_missing_event_id_stays_distinct_from_zero() {
    let mut zero = record(1_000, "same", EvtxLevel::Information);
    zero.event_record_id = 0;
    zero.event_id = 0;
    let mut missing = zero.clone();
    missing.event_id_missing = true;
    let project = |row: &EvtxRecord| {
        let mut builder = TimelineBuilder::default();
        builder.push_analysis_record(row, true, false);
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
                builder.push_analysis_record(row, true, false);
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
