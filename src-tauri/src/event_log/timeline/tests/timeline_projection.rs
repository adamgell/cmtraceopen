use super::*;
use cmtraceopen_parser::unified_timeline::origin_id;

#[test]
fn unplaced_preview_pressure_cannot_swap_numbered_observation_ids() {
    let first = record(1_000, "Z", EvtxLevel::Information);
    let second = record(1_000, "zz", EvtxLevel::Information);
    let mut unrelated = record(0, "abc", EvtxLevel::Information);
    unrelated.event_record_id += 1;
    for projected in [true, false] {
        let ids = |rows: [&EvtxRecord; 3]| {
            let mut builder = TimelineBuilder {
                message_preview_byte_limit: 4,
                ..TimelineBuilder::default()
            };
            for row in rows {
                builder.push_analysis_record(row, projected);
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
fn projected_epoch_and_missing_clock_keep_navigation_ids_across_chunks() {
    let undated = record(0, "undated", EvtxLevel::Information);
    let mut epoch = undated.clone();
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
