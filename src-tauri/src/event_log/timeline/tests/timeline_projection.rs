use super::*;
use cmtraceopen_parser::unified_timeline::origin_id;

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
