use super::*;
use cmtraceopen_parser::unified_timeline::origin_id;

fn assert_unplaced_conflicts(count: usize, compacted: usize, enrollment: bool) {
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
    if enrollment {
        use crate::event_log::event_node::{extract_event_data, parse_event_xml};
        projected.raw_xml = concat!(
            "<Event><EventData>",
            r#"<Data Name="EnrollmentId">aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</Data>"#,
            r#"<Data Name="EnrollmentId">11111111-2222-3333-4444-555555555555</Data>"#,
            "</EventData></Event>",
        )
        .into();
        let root = parse_event_xml(&projected.raw_xml).unwrap();
        projected
            .event_data
            .extend(extract_event_data(&root).fields);
    }
    let mut builder = TimelineBuilder::default();
    builder.push_analysis_record(&projected, true, false, None);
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
    if enrollment {
        expected.push("enrollmentId");
    }
    expected.extend([TRANSPORT_PROJECTED_EVENT, REUSED_EVENT_RECORD_ID]);
    let mut actual: Vec<_> = identity_conflicts.iter().map(String::as_str).collect();
    actual.sort_unstable();
    expected.sort_unstable();
    assert_eq!(actual, expected);
    assert_eq!(timeline.projection.compacted_items, compacted);
}

#[test]
fn unplaced_conflicts_keep_four_source_fields_and_both_markers() {
    assert_unplaced_conflicts(4, 0, false);
}

#[test]
fn unplaced_conflicts_count_a_fifth_source_field_once() {
    assert_unplaced_conflicts(5, 1, false);
}

#[test]
fn enrollment_conflict_survives_four_source_conflicts_and_both_markers() {
    assert_unplaced_conflicts(4, 0, true);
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
        builder.push_analysis_record(&info, false, false, None);
        builder.push_analysis_record(&error, project_error, false, None);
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
                builder.push_analysis_record(row, projected, false, None);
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

fn build_with_preview_limit(
    records: &[EvtxRecord],
    message_preview_byte_limit: usize,
    projected: usize,
) -> UnifiedTimeline {
    let mut builder = TimelineBuilder {
        message_preview_byte_limit,
        ..TimelineBuilder::default()
    };
    for record in records {
        builder.push_event_record(record);
    }
    let timeline = builder.finish();
    assert_eq!(timeline.input_record_count, records.len());
    assert_eq!(
        timeline.projection.retained_bytes,
        message_preview_byte_limit
    );
    assert_eq!(timeline.projection.projected_messages, projected);
    timeline
}

#[test]
fn preview_budget_preserves_placed_event_navigation_order() {
    let mut unrelated = record(None, "abc", EvtxLevel::Information);
    unrelated.event_record_id += 1;
    let records = [
        unrelated,
        record(1_000, "Z", EvtxLevel::Information),
        record(1_000, "zz", EvtxLevel::Information),
    ];
    let [full, pressured] = [(6, 0), (4, 1)].map(|(limit, projected)| {
        let timeline = build_with_preview_limit(&records, limit, projected);
        assert_eq!(timeline.unplaced.len(), 1);
        assert_eq!(timeline.unplaced[0].message, "abc");
        assert_eq!(timeline.items.len(), 2);
        let ids = [0, 1].map(|index| origin_id(&timeline.items[index].origin));
        assert_ne!(ids[0], ids[1]);
        ids
    });
    assert_eq!(pressured, full);
}

#[test]
fn restored_split_event_navigation_order_survives_both_append_paths() {
    let existing = record(5_000, "existing", EvtxLevel::Information);
    let appended = record(5_000, "appended", EvtxLevel::Information);
    let mut split = build(&[], &[existing]);
    append(&mut split, &[], &[appended]);
    let navigation = |timeline: &UnifiedTimeline| {
        timeline
            .items
            .iter()
            .filter(|row| row.timestamp_ms == 5_000)
            .map(|row| (origin_id(&row.origin), row.message.clone()))
            .collect::<Vec<_>>()
    };
    let expected = navigation(&split);
    assert_eq!(expected.len(), 2);
    assert_ne!(expected[0].0, expected[1].0);
    let wire = serde_json::to_string(&split).unwrap();
    let mut restored: UnifiedTimeline = serde_json::from_str(&wire).unwrap();
    assert_eq!(navigation(&restored), expected);

    let mut empty = restored.clone();
    append(&mut empty, &[], &[]);
    let mut extended = restored.clone();
    let mut earlier = record(1_000, "Z", EvtxLevel::Information);
    earlier.event_record_id += 1;
    append(&mut extended, &[], &[earlier]);
    assert_eq!(extended.items.len(), 3);
    assert_eq!(extended.items[0].timestamp_ms, 1_000);
    cmtraceopen_parser::unified_timeline::append(&mut restored, &[]);
    assert_eq!(
        [&empty, &extended, &restored].map(navigation),
        [expected.clone(), expected.clone(), expected]
    );
}

fn retained_z_position(timeline: &UnifiedTimeline, peer_projected: bool) -> usize {
    assert!(timeline.unplaced.is_empty());
    let rows = &timeline.items;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].timestamp_ms, rows[1].timestamp_ms);
    assert_eq!(rows[0].origin, rows[1].origin);
    assert_eq!(rows[0].severity, rows[1].severity);
    let position = rows
        .iter()
        .position(|row| row.retained_message() == Some("Z"))
        .expect("Z fits in both preview budgets");
    assert_eq!(rows[1 - position].message_projected, peer_projected);
    position
}

#[test]
fn placed_logs_keep_submitted_positions_through_sorting_and_omission() {
    let [later, earlier] = [(4_000, "Z"), (1_000, "zz")].map(|(time, message)| {
        let mut row = record(time, message, EvtxLevel::Information);
        row.origin_kind = EvtxOriginKind::Log;
        row
    });
    let mut builder = TimelineBuilder {
        message_preview_byte_limit: 1,
        ..TimelineBuilder::default()
    };
    builder.push_event_record(&later);
    builder.push_log_entry(&entry(None, "A"));
    builder.push_event_record(&record(2_000, "same event", EvtxLevel::Information));
    builder.push_log_entry(&entry(Some(3_000), "B"));
    builder.push_event_record(&earlier);

    let timeline = builder.finish();
    assert_eq!(timeline.projection.retained_bytes, 1);
    let wire = serde_json::to_value(timeline.items).unwrap();
    let rows = wire.as_array().unwrap();
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[1]["origin"]["kind"], "event");
    assert_eq!(rows[1]["origin"]["inputOrdinal"], 1);
    assert!(rows[1].get("logInput").is_none());
    assert_eq!(rows[0]["messageProjected"], true);
    assert_eq!(rows[2]["messageProjected"], true);
    assert_eq!(rows[3]["message"], "Z");
    for (index, time, kind, ordinal) in [
        (0, 1_000, "record", 2),
        (2, 3_000, "entry", 1),
        (3, 4_000, "record", 0),
    ] {
        assert_eq!(rows[index]["timestampMs"], time);
        assert_eq!(rows[index]["origin"]["kind"], "log");
        assert_eq!(
            rows[index]["logInput"],
            serde_json::json!({"kind": kind, "ordinal": ordinal})
        );
    }
}

#[test]
fn preview_budget_preserves_placed_log_order_for_archived_records() {
    let [full, pressured] = [(3, 0), (1, 1)].map(|(limit, projected)| {
        [["Z", "zz"], ["zz", "Z"]].map(|messages| {
            let records = messages.map(|message| {
                let mut row = record(1_000, message, EvtxLevel::Information);
                row.origin_kind = EvtxOriginKind::Log;
                row
            });
            let timeline = build_with_preview_limit(&records, limit, projected);
            retained_z_position(&timeline, projected == 1)
        })
    });
    assert_eq!(pressured, full);
}

#[test]
fn preview_budget_preserves_placed_log_order_for_entries() {
    let [full, pressured] = [(3, 0), (1, 1)].map(|(limit, projected)| {
        [["Z", "zz"], ["zz", "Z"]].map(|messages| {
            let mut builder = TimelineBuilder {
                message_preview_byte_limit: limit,
                ..TimelineBuilder::default()
            };
            for message in messages {
                builder.push_log_entry(&entry(Some(1_000), message));
            }
            let timeline = builder.finish();
            assert_eq!(timeline.projection.retained_bytes, limit);
            assert_eq!(timeline.projection.projected_messages, projected);
            retained_z_position(&timeline, projected == 1)
        })
    });
    assert_eq!(pressured, full);
}

#[test]
fn empty_native_append_preserves_restored_parser_log_order() {
    use cmtraceopen_parser::unified_timeline as parser;

    let positions = [false, true].map(|empty_native_append| {
        let mut timeline = parser::from_log_entries(&[entry(Some(1_000), "zz")]);
        if empty_native_append {
            append(&mut timeline, &[], &[]);
        }
        let wire = serde_json::to_string(&timeline).unwrap();
        let mut restored: UnifiedTimeline = serde_json::from_str(&wire).unwrap();
        parser::append(&mut restored, &[entry(Some(1_000), "Z")]);
        retained_z_position(&restored, false)
    });
    assert_eq!(positions, [0, 0]);
}

#[test]
fn restored_native_entries_keep_log_order_on_tied_parser_append() {
    use cmtraceopen_parser::unified_timeline as parser;

    let first = entry(Some(1_000), "zz");
    let appended = entry(Some(1_000), "Z");
    let position_after_restore = |timeline: UnifiedTimeline, projected: bool| {
        assert_eq!(timeline.input_record_count, 0);
        assert_eq!(timeline.input_entry_count, 1);
        let wire = serde_json::to_string(&timeline).unwrap();
        let mut restored: UnifiedTimeline = serde_json::from_str(&wire).unwrap();
        parser::append(&mut restored, std::slice::from_ref(&appended));
        retained_z_position(&restored, projected)
    };

    let raw = parser::from_log_entries(std::slice::from_ref(&first));
    assert_eq!(position_after_restore(raw, false), 0);
    let native = [2, 1].map(|limit| {
        let mut builder = TimelineBuilder {
            message_preview_byte_limit: limit,
            ..TimelineBuilder::default()
        };
        builder.push_log_entry(&first);
        position_after_restore(builder.finish(), limit == 1)
    });
    assert_eq!(native, [1, 1]);
}

#[test]
fn preview_budget_preserves_unplaced_archived_log_navigation_order() {
    let records = ["zz", "Z"].map(|message| {
        let mut row = record(None, message, EvtxLevel::Information);
        row.origin_kind = EvtxOriginKind::Log;
        row
    });
    let [full, pressured] = [(3, 0), (1, 1)].map(|(limit, projected)| {
        let timeline = build_with_preview_limit(&records, limit, projected);
        assert!(timeline.items.is_empty());
        let rows = &timeline.unplaced;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].origin, rows[1].origin);
        let inputs = [rows[0].log_input, rows[1].log_input];
        for ordinal in 0..2 {
            assert!(inputs.contains(&Some(LogInput::Record { ordinal })));
        }
        inputs
    });
    assert_eq!(pressured, full);
}

#[test]
fn preview_budget_preserves_mixed_restored_and_native_navigation_order() {
    let mut existing = record(1_000, "Z", EvtxLevel::Information);
    existing.source_label = "A".repeat(38);
    existing.computer = "TESTHOST".into();
    existing.channel = "Application".into();
    let mut incoming = existing.clone();
    incoming.message = "zz".into();
    let wire = serde_json::to_string(&build(&[], &[existing])).unwrap();
    let mut unrelated = record(None, "abc", EvtxLevel::Information);
    unrelated.event_record_id += 1;

    let [full, pressured] = [(6, 0), (4, 1)].map(|(limit, projected)| {
        let restored: UnifiedTimeline = serde_json::from_str(&wire).unwrap();
        let mut builder = TimelineBuilder {
            log_placed: restored.items,
            input_record_count: 1,
            retained_message_preview_bytes: 1,
            message_preview_byte_limit: limit,
            ..TimelineBuilder::default()
        };
        builder.push_event_record(&unrelated);
        builder.push_event_record(&incoming);
        let timeline = builder.finish();
        assert_eq!(timeline.projection.retained_bytes, limit);
        assert_eq!(timeline.projection.projected_messages, projected);
        assert_eq!(timeline.unplaced.len(), 1);
        assert_eq!(timeline.unplaced[0].message, "abc");
        assert_eq!(timeline.items.len(), 2);
        let ids = [0, 1].map(|index| origin_id(&timeline.items[index].origin));
        let mut lengths = ids.each_ref().map(String::len);
        lengths.sort_unstable();
        assert_eq!(lengths, [98, 100]);
        ids
    });
    assert_eq!(pressured, full);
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
        builder.push_analysis_record(row, true, false, None);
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
fn enrollment_id_requires_matching_direct_event_data() {
    use crate::event_log::event_node::{extract_event_data, parse_event_xml};
    use cmtraceopen_parser::unified_timeline::TimelineCorrelationStrength;

    let guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let event = |number: u64, body: String| {
        let mut row = record(1_000, guid, EvtxLevel::Information);
        row.event_record_id = number;
        row.raw_xml = format!("<Event>{body}</Event>");
        row.event_data = extract_event_data(&parse_event_xml(&row.raw_xml).unwrap()).fields;
        row
    };
    let data = format!(r#"<Data Name="EnrollmentId">{guid}</Data>"#);
    let first = event(1, format!("<EventData>{data}</EventData>"));
    let mut second = event(
        2,
        format!(
            r#"<EventData><Data Name="EnrollmentID">{{{}}}</Data></EventData>"#,
            guid.to_ascii_uppercase()
        ),
    );
    second.computer = "testhost-01.".into();
    let timeline = build(&[], &[first.clone(), second.clone()]);
    assert_eq!(timeline.edges.len(), 1);
    let edge = &timeline.edges[0];
    assert_eq!(
        serde_json::to_value(&edge.key.kind).unwrap(),
        "enrollmentId"
    );
    assert_eq!(edge.strength, TimelineCorrelationStrength::Exact);

    for body in [
        format!("<UserData><Wrapper><EnrollmentId>{guid}</EnrollmentId></Wrapper></UserData>"),
        format!("<UserData>{data}</UserData>"),
        format!("<EventData><EnrollmentId>{guid}</EnrollmentId></EventData>"),
        format!("<EventData><Wrapper>{data}</Wrapper></EventData>"),
        format!(r#"<EventData><Data Name="Enrollment-Id">{guid}</Data></EventData>"#),
        format!(
            r#"<EventData>{data}<Data Name="EnrollmentId">11111111-2222-3333-4444-555555555555</Data></EventData>"#
        ),
    ] {
        let other = event(2, body);
        assert!(build(&[], &[first.clone(), other]).edges.is_empty());
    }
    let invalid = event(
        2,
        r#"<EventData><Data Name="EnrollmentId">00000000-0000-0000-0000-000000000000</Data></EventData>"#.into(),
    );
    let incomplete = build(&[], &[first.clone(), invalid]);
    assert!(incomplete.edges.is_empty());
    assert!(incomplete
        .coverage_gaps
        .iter()
        .any(|gap| gap.reason.contains("enrollmentId")));
    for empty in [
        r#"<Data Name="EnrollmentId"/>"#,
        r#"<Data Name="enrollmentID"> </Data>"#,
        r#"<Data Name="Enrollment&#73;d"/>"#,
    ] {
        let missing = event(2, format!("<EventData>{empty}</EventData>"));
        assert!(missing.event_data.is_empty());
        let incomplete = build(&[], &[first.clone(), missing]);
        assert!(incomplete.edges.is_empty());
        assert!(incomplete
            .coverage_gaps
            .iter()
            .any(|gap| gap.reason.contains("enrollmentId")));
    }
    let with_payload = |value: &str| {
        event(
            2,
            format!(r#"<EventData>{data}<Data Name="Payload">{value}</Data></EventData>"#),
        )
    };
    let escaped = with_payload("A &amp;missing; B");
    let undeclared = with_payload("A &missing; B");
    assert_eq!(escaped.event_data[1].value, "A &missing; B");
    assert_eq!(undeclared.event_data[1].value, "A &missing; B");
    let valid = build(&[], &[first.clone(), escaped]);
    assert_eq!(valid.edges.len(), 1);
    assert_eq!(valid.edges[0].strength, TimelineCorrelationStrength::Exact);
    assert!(build(&[], &[first.clone(), undeclared.clone()])
        .edges
        .is_empty());
    assert!(matches!(
        origin_of(&undeclared, 0),
        TimelineOrigin::Event {
            enrollment_id: None,
            identity_conflicts,
            ..
        } if identity_conflicts.iter().any(|field| field == "enrollmentId")
    ));

    let mut declared = event(
        2,
        format!(
            r#"<EventData>{data}<Data Name="Payload"><![CDATA[<!DOCTYPE html>]]></Data></EventData>"#
        ),
    );
    assert_eq!(
        build(&[], &[first.clone(), declared.clone()]).edges.len(),
        1
    );
    declared.raw_xml.insert_str(0, "<!DOCTYPE Event>");
    assert!(build(&[], &[first.clone(), declared.clone()])
        .edges
        .is_empty());
    assert!(matches!(
        origin_of(&declared, 0),
        TimelineOrigin::Event {
            enrollment_id: None,
            ..
        }
    ));

    second.event_data[0].value = "11111111-2222-3333-4444-555555555555".into();
    assert!(build(&[], &[first, second]).edges.is_empty());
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
                builder.push_analysis_record(row, true, false, None);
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
fn unplaced_fallback_masks_identifiers_cut_mid_value() {
    use super::super::super::{models::EvtxField, rendered::build_event_data_summary};

    for (value, fragment) in [
        ("jane.doe@example.invalid", "jane.doe"),
        ("S-1-5-21-397955417-626881126-188441444-1010", "S-1-5-21"),
    ] {
        let mut event = record(None, "", EvtxLevel::Error);
        event.event_record_id_text = Some(event.event_record_id.to_string());
        event.event_data = vec![
            EvtxField {
                name: "Status".into(),
                value: "Failure".into(),
            },
            EvtxField {
                name: "Message".into(),
                value: format!("{} {value}", "x".repeat(68)),
            },
            EvtxField {
                name: "ErrorCode".into(),
                value: "0x80070005".into(),
            },
        ];
        event.message = build_event_data_summary(&event.event_data);
        assert!(event.message.contains(&format!("{fragment}...; ErrorCode")));

        let timeline = build(&[], std::slice::from_ref(&event));
        assert_eq!(timeline.unplaced.len(), 1);
        let row = &timeline.unplaced[0];
        assert_eq!(row.origin, origin_of(&event, 0));
        assert!(!row.message_projected);
        let wire = serde_json::to_value(row).unwrap();
        assert_eq!(wire["reason"], "missingTimestamp");
        assert_eq!(wire["origin"]["kind"], "event");
        assert_eq!(wire["origin"]["recordId"], event.event_record_id);
        assert_eq!(wire["origin"]["inputOrdinal"], 0);
        let message = wire["message"].as_str().unwrap();
        assert!(message.contains("Status: Failure"));
        assert!(message.contains("ErrorCode: 0x80070005"));
        assert!(!wire.to_string().contains(fragment), "leaked {fragment}");
    }
}

#[test]
fn unplaced_utf8_previews_distinguish_clipping_from_omission() {
    let seed = "ordinary informational event ".repeat(320);
    let prefix = format!("{}山", &seed[..8_184]);
    let exact = format!("{prefix}山zz");
    let over = format!("{prefix}山山");
    let clipped = format!("{prefix}…");
    assert_eq!((exact.len(), over.len()), (8_192, 8_193));

    for (event_text, log_text, event_preview, log_preview) in [
        (&exact, &over, &exact, &clipped),
        (&over, &exact, &clipped, &exact),
    ] {
        let event = record(None, event_text, EvtxLevel::Information);
        let log = entry(None, log_text);
        let mut omitted = record(None, "undated", EvtxLevel::Information);
        omitted.event_record_id += 1;
        let mut builder = TimelineBuilder {
            message_preview_byte_limit: exact.len() + clipped.len(),
            ..TimelineBuilder::default()
        };
        builder.push_event_record(&event);
        builder.push_log_entry(&log);
        builder.push_event_record(&omitted);
        let timeline = builder.finish();
        assert_eq!(timeline.input_record_count, 2);
        let wire = serde_json::to_value(&timeline.unplaced).unwrap();
        let rows = wire.as_array().unwrap();
        assert_eq!(rows.len(), 3);
        let find = |kind: &str, id: u64| {
            rows.iter()
                .find(|row| row["origin"]["kind"] == kind && row["origin"]["recordId"] == id)
                .unwrap()
        };
        let visible = find("event", event.event_record_id);
        let line = find("log", log.id);
        assert_eq!(visible["origin"]["inputOrdinal"], 0);
        assert_eq!(line["origin"]["line"], log.line_number);
        for (row, expected) in [(visible, event_preview), (line, log_preview)] {
            assert_eq!(row["reason"], "missingTimestamp");
            let message = row["message"].as_str().expect("missing unplaced preview");
            assert_eq!(message, expected.as_str());
            assert_ne!(row["messageProjected"], true);
        }
        let hidden = find("event", omitted.event_record_id);
        assert_eq!(hidden["origin"]["inputOrdinal"], 1);
        assert_eq!(hidden["messageProjected"], true);
        let placeholder = hidden["message"].as_str().unwrap();
        assert!(!placeholder.is_empty() && !placeholder.contains("undated"));
        assert_eq!(timeline.projection.compacted_items, 1);
        assert_eq!(timeline.projection.projected_messages, 1);
    }
}

#[test]
fn parser_preview_overflow_preserves_submitted_record_ordinals() {
    let message = "ordinary informational event ".repeat(320);
    let text = &message[..8 * 1024];
    let mut archived = record(None, text, EvtxLevel::Information);
    archived.origin_kind = EvtxOriginKind::Log;
    let untimed = record(None, text, EvtxLevel::Information);
    let mut timeline = build(&[], &[archived, untimed]);

    // Two submitted records and 62 standalone lines fill the 512 KiB preview.
    let logs: Vec<_> = (1..=63)
        .map(|line_number| LogEntry {
            line_number,
            ..entry(None, if line_number == 63 { "Z" } else { text })
        })
        .collect();
    cmtraceopen_parser::unified_timeline::append(&mut timeline, &logs);
    assert_eq!(timeline.input_record_count, 2);

    let mut next = record(1_000, "same event", EvtxLevel::Information);
    next.event_record_id += 1;
    append(&mut timeline, &[], &[next]);
    assert_eq!(timeline.input_record_count, 3);
    let wire = serde_json::to_value(&timeline).unwrap();
    assert_eq!(wire["items"][0]["origin"]["inputOrdinal"], 2);
    let rows = wire["unplaced"].as_array().unwrap();
    assert_eq!(rows.len(), 65);
    assert!(rows.iter().any(|row| row["origin"]["inputOrdinal"] == 1));
    let omitted: Vec<_> = rows
        .iter()
        .filter(|row| row["messageProjected"] == true)
        .collect();
    assert_eq!(omitted.len(), 1);
    assert_eq!(omitted[0]["origin"]["line"], 63);
}

#[test]
fn remerge_preserves_entry_ordinals_before_append() {
    use cmtraceopen_parser::unified_timeline as parser;

    for filtered in [false, true] {
        let mut prior = parser::from_log_entries(&[entry(None, "A"), entry(Some(1_000), "T")]);
        if filtered {
            prior.items.clear();
        }
        let mut timeline = parser::merge(
            prior.items,
            prior.unplaced,
            prior.input_record_count,
            prior.input_entry_count,
        );
        let before = timeline.input_entry_count;
        parser::append(&mut timeline, &[entry(None, "B")]);
        let inputs = ["A", "B"].map(|message| {
            timeline
                .unplaced
                .iter()
                .find(|row| row.message == message)
                .unwrap()
                .log_input
        });
        assert_eq!(
            (before, timeline.input_entry_count, inputs),
            (
                2,
                3,
                [0, 2].map(|ordinal| Some(LogInput::Entry { ordinal }))
            ),
            "filtered={filtered}"
        );
    }
}

#[test]
fn filtered_restore_preserves_entry_ordinals_for_both_append_paths() {
    let actual = [false, true].map(|native| {
        let event = record(1_000, "event", EvtxLevel::Information);
        let mut timeline = build(&[entry(None, "A")], &[event]);
        let mut restore_and_append = |logs: &[LogEntry]| {
            assert_eq!(timeline.items.len(), 1);
            timeline.items.clear();
            let wire = serde_json::to_value(&timeline).unwrap();
            timeline = serde_json::from_value(wire).unwrap();
            if native {
                append(&mut timeline, logs, &[]);
            } else {
                cmtraceopen_parser::unified_timeline::append(&mut timeline, logs);
            }
        };
        restore_and_append(&[entry(None, "B"), entry(Some(2_000), "placed")]);
        restore_and_append(&[entry(None, "C")]);
        ["A", "B", "C"].map(|message| {
            timeline
                .unplaced
                .iter()
                .find(|row| row.message == message)
                .unwrap()
                .log_input
        })
    });
    let expected = [0, 1, 3].map(|ordinal| Some(LogInput::Entry { ordinal }));
    assert_eq!(actual, [expected; 2]);
}

#[test]
fn restored_log_inputs_continue_after_parser_and_native_appends() {
    let mut archive = record(None, "archive text", EvtxLevel::Information);
    archive.origin_kind = EvtxOriginKind::Log;
    let event = record(1_000, "same event", EvtxLevel::Information);
    let mut timeline = build(&[entry(Some(1_500), "log")], &[event, archive]);
    cmtraceopen_parser::unified_timeline::append(&mut timeline, &[entry(None, "Z")]);
    let wire = serde_json::to_value(timeline).unwrap();
    let mut restored: UnifiedTimeline = serde_json::from_value(wire).unwrap();
    append(&mut restored, &[entry(None, "zz")], &[]);
    let rows = serde_json::to_value(restored.unplaced).unwrap();
    for (message, kind, ordinal) in [
        ("archive text", "record", 1),
        ("Z", "entry", 1),
        ("zz", "entry", 2),
    ] {
        let row = rows
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["message"] == message)
            .unwrap();
        assert_eq!(
            row["logInput"],
            serde_json::json!({"kind": kind, "ordinal": ordinal})
        );
    }
}

#[test]
fn restored_append_clears_stale_record_claims_before_reusing_their_positions() {
    let [first, second, next] =
        [1_000, 2_000, 3_000].map(|time| record(time, "same event", EvtxLevel::Information));
    let [a, b, c] = ["A", "B", "C"].map(|message| {
        let mut row = record(None, message, EvtxLevel::Information);
        row.origin_kind = EvtxOriginKind::Log;
        row
    });
    let mut wire = serde_json::to_value(build(&[], &[first, a, second, b])).unwrap();
    // Only positions 0 and 1 belong to the restored input.
    wire["inputRecordCount"] = serde_json::json!(2);
    let mut restored: UnifiedTimeline = serde_json::from_value(wire).unwrap();
    append(&mut restored, &[], &[next, c]);

    assert_eq!(restored.input_record_count, 4);
    let events: Vec<_> = restored
        .items
        .iter()
        .map(|row| match &row.origin {
            TimelineOrigin::Event { input_ordinal, .. } => *input_ordinal,
            _ => panic!("expected event"),
        })
        .collect();
    let archives = ["A", "B", "C"].map(|message| {
        restored
            .unplaced
            .iter()
            .find(|row| row.message == message)
            .unwrap()
            .log_input
    });
    assert_eq!(events, [Some(0), None, Some(2)]);
    assert_eq!(
        archives,
        [
            Some(LogInput::Record { ordinal: 1 }),
            None,
            Some(LogInput::Record { ordinal: 3 })
        ]
    );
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
    let index = builder.push_analysis_record(&event, false, false, None);
    let super::TimelineOrigin::Event { input_ordinal, .. } = builder.events[0].origin() else {
        panic!("expected an event origin");
    };
    assert_eq!(*input_ordinal, Some(2));
    assert_eq!(Some(index), *input_ordinal);
}

fn assert_parser_append_preserves_native_state(restore: bool, logs: &[LogEntry]) {
    use cmtraceopen_parser::unified_timeline::{
        append as append_logs, TimelineCorrelationCoverageState, TimelineCorrelationStrength,
    };

    let mut first = record(1_000, "first", EvtxLevel::Information);
    first.activity_id = Some("{activity}".into());
    let mut second = record(2_000, "second", EvtxLevel::Error);
    second.activity_id = first.activity_id.clone();
    second.event_record_id += 1;
    let text = "ordinary informational event ".repeat(320);
    let mut undated = record(None, &text, EvtxLevel::Information);
    undated.event_record_id += 2;
    undated.process_id = Some(123);
    undated.process_start_time = Some("not-a-timestamp".into());
    let native = build(&[], &[first, second, undated]);
    assert_eq!(native.projection.compacted_items, 1);
    assert_eq!(native.edges.len(), 1);
    assert_eq!(native.edges[0].strength, TimelineCorrelationStrength::Exact);
    assert_eq!(
        native.edges[0].coverage.state,
        TimelineCorrelationCoverageState::Covered
    );
    let id = origin_id(&native.unplaced[0].origin);
    assert!(native.coverage_gaps.iter().any(|gap| gap.source == id));
    assert!(native
        .coverage_gaps
        .iter()
        .any(|gap| gap.source == TIMELINE_ITEM_PROJECTION_SOURCE));

    let mut timeline = if restore {
        serde_json::from_value(serde_json::to_value(&native).unwrap()).unwrap()
    } else {
        native.clone()
    };
    let compacted = timeline.projection.compacted_items;
    append_logs(&mut timeline, logs);
    assert_eq!(timeline.input_record_count, 3);
    assert_eq!(timeline.unplaced.len(), 1 + logs.len());
    let retained = timeline
        .unplaced
        .iter()
        .find(|row| origin_id(&row.origin) == id)
        .unwrap();
    assert!(matches!(
        &retained.origin,
        TimelineOrigin::Event {
            input_ordinal: Some(2),
            ..
        }
    ));
    assert_eq!(retained.message, native.unplaced[0].message);
    assert_eq!(timeline.projection.compacted_items, compacted);
    assert_eq!(timeline.coverage_gaps, native.coverage_gaps);
    assert_eq!(timeline.edges, native.edges);
}

#[test]
fn parser_append_empty_preserves_native_projection() {
    assert_parser_append_preserves_native_state(false, &[]);
}

#[test]
fn parser_append_preserves_native_projection() {
    assert_parser_append_preserves_native_state(false, &[entry(None, "Z")]);
}

#[test]
fn parser_append_preserves_restored_native_projection() {
    assert_parser_append_preserves_native_state(true, &[entry(None, "Z")]);
}

#[test]
fn parser_projection_distinguishes_a_literal_oversize_marker() {
    use cmtraceopen_parser::intune::apps::windows::common::MAX_REDACTION_TEXT_BYTES;

    let marker = "[redacted: oversized text omitted]";
    let oversized = "x".repeat(MAX_REDACTION_TEXT_BYTES + 1);
    for (source, count) in [(oversized.as_str(), 1), (marker, 0)] {
        let event = record(None, source, EvtxLevel::Information);
        let timeline = build(&[], &[event]);
        assert_eq!(timeline.unplaced[0].message, marker);
        assert_eq!(timeline.projection.compacted_items, count);
        assert_eq!(
            timeline
                .coverage_gaps
                .iter()
                .filter(|gap| gap.source == TIMELINE_ITEM_PROJECTION_SOURCE)
                .count(),
            count
        );
    }
}
