use super::*;
use cmtraceopen_parser::unified_timeline::{origin_id, UnplacedReason};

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
