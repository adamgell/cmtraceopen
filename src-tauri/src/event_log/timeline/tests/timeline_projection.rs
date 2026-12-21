use super::*;
use cmtraceopen_parser::unified_timeline::origin_id;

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
