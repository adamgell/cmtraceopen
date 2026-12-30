use cmtraceopen_parser::models::log_entry::LogEntry;
use cmtraceopen_parser::unified_timeline::{
    append, from_log_entries, from_log_entry, merge, merge_projected, LogInput, TimelineItem,
    UnifiedTimeline, UnplacedItem,
};
use serde_json::json;

fn event(ordinal: Option<usize>) -> TimelineItem {
    serde_json::from_value(json!({
        "timestampMs": 1000,
        "severity": "info",
        "message": "event",
        "origin": {
            "kind": "event",
            "stableId": "Live/System#1",
            "source": "Live",
            "channel": "System",
            "provider": "Test",
            "eventId": 76,
            "recordId": 1,
            "inputOrdinal": ordinal
        }
    }))
    .unwrap()
}

fn entry(message: &str) -> LogEntry {
    LogEntry {
        file_path: "C:/logs/example.log".into(),
        line_number: 7,
        timestamp: None,
        message: message.into(),
        ..LogEntry::default()
    }
}

fn timed(message: &str) -> LogEntry {
    LogEntry {
        timestamp: Some(1_000),
        ..entry(message)
    }
}

fn with_log_input(item: &TimelineItem, input: LogInput) -> TimelineItem {
    let mut wire = serde_json::to_value(item).unwrap();
    wire["logInput"] = json!(input);
    serde_json::from_value(wire).unwrap()
}

fn placed_input(item: &TimelineItem) -> Option<serde_json::Value> {
    serde_json::to_value(item).unwrap().get("logInput").cloned()
}

#[test]
fn placed_archive_and_entry_positions_survive_projected_ties_and_append() {
    let item = from_log_entry(&timed("same")).unwrap();
    assert_eq!(placed_input(&item), None);
    let mut projected = with_log_input(&item, LogInput::Record { ordinal: 1 });
    projected.message = "Message omitted by the preview limit".into();
    projected.message_projected = true;
    let retained = with_log_input(&item, LogInput::Record { ordinal: 0 });
    let prior = merge_projected(vec![projected, retained], vec![], 2, 0);
    let wire = serde_json::to_value(prior).unwrap();
    let mut restored: UnifiedTimeline = serde_json::from_value(wire).unwrap();
    append(&mut restored, &[timed("same"), timed("same")]);

    assert_eq!(restored.items.len(), 4);
    assert!(restored.items.iter().all(|row| row.origin == item.origin));
    assert_eq!(restored.items[0].retained_message(), None);
    assert_eq!(restored.items[1].retained_message(), Some("same"));
    let inputs: Vec<_> = restored.items.iter().map(placed_input).collect();
    assert_eq!(
        inputs,
        [
            Some(json!({"kind": "record", "ordinal": 1})),
            Some(json!({"kind": "record", "ordinal": 0})),
            Some(json!({"kind": "entry", "ordinal": 0})),
            Some(json!({"kind": "entry", "ordinal": 1})),
        ]
    );
}

#[test]
fn placed_entry_claim_is_cleared_before_append_reuses_it() {
    let prior = from_log_entries(&[timed("Z"), entry("untimed"), timed("A")]);
    let mut wire = serde_json::to_value(prior).unwrap();
    assert_eq!(wire["items"][0]["message"], "A");
    wire["items"][0]["logInput"] = json!({"kind": "entry", "ordinal": 2});
    wire["inputEntryCount"] = json!(2);
    let mut restored: UnifiedTimeline = serde_json::from_value(wire).unwrap();
    append(&mut restored, &[timed("B")]);

    assert_eq!(restored.input_entry_count, 3);
    let inputs = ["A", "B", "Z"].map(|message| {
        let row = restored
            .items
            .iter()
            .find(|row| row.message == message)
            .unwrap();
        placed_input(row)
    });
    assert_eq!(
        inputs,
        [
            None,
            Some(json!({"kind": "entry", "ordinal": 2})),
            Some(json!({"kind": "entry", "ordinal": 0})),
        ]
    );
}

#[test]
fn placed_and_unplaced_events_use_the_record_count() {
    for (records, entries, ordinal, expected) in [
        (2, 0, Some(1), Some(1)),
        (1, 2, Some(1), None),
        (0, 1, Some(0), None),
        (1, 0, None, None),
    ] {
        let placed = merge([event(ordinal)], [], records, entries);
        let row = UnplacedItem::missing_timestamp(event(ordinal).origin, "event");
        let unplaced = merge_projected(vec![], vec![row], records, entries);
        let expected = event(expected).origin;
        assert_eq!(placed.items[0].origin, expected);
        assert_eq!(unplaced.unplaced[0].origin, expected);
    }
}

#[test]
fn conflicting_event_and_text_claims_do_not_leave_a_position() {
    for input in [
        LogInput::Record { ordinal: 1 },
        LogInput::Entry { ordinal: 0 },
    ] {
        let mut row = UnplacedItem::missing_timestamp(event(Some(0)).origin, "event");
        row.log_input = Some(input);
        let expected = UnplacedItem::missing_timestamp(event(None).origin, "event");
        let raw = merge([], [row.clone()], 2, 1);
        let projected = merge_projected(vec![], vec![row], 2, 1);
        assert_eq!(raw.unplaced[0], expected);
        assert_eq!(projected.unplaced[0], expected);

        let item = with_log_input(&event(Some(0)), input);
        let raw = merge([item.clone()], [], 2, 1);
        let projected = merge_projected(vec![item], vec![], 2, 1);
        assert_eq!(raw.items[0], event(None));
        assert_eq!(projected.items[0], event(None));
    }
}

#[test]
fn placed_and_unplaced_text_use_their_own_input_counts() {
    let record = LogInput::Record { ordinal: 1 };
    let standalone = LogInput::Entry { ordinal: 1 };
    for (records, entries, input, expected) in [
        (2, 1, record, Some(record)),
        (1, 2, standalone, Some(standalone)),
        (1, 2, record, None),
        (2, 1, standalone, None),
    ] {
        let mut row = *from_log_entry(&entry("text")).unwrap_err();
        row.log_input = Some(input);
        let raw = merge([], [row.clone()], records, entries);
        let projected = merge_projected(vec![], vec![row], records, entries);
        assert_eq!(raw.unplaced[0].log_input, expected);
        assert_eq!(projected.unplaced[0].log_input, expected);

        let item = with_log_input(&from_log_entry(&timed("text")).unwrap(), input);
        let raw = merge([item.clone()], [], records, entries);
        let projected = merge_projected(vec![item], vec![], records, entries);
        let expected = expected.map(|claim| json!(claim));
        assert_eq!(placed_input(&raw.items[0]), expected);
        assert_eq!(placed_input(&projected.items[0]), expected);
    }
}

#[test]
fn invalid_event_position_is_cleared_before_sorting_text_ties() {
    let mut z = event(Some(1));
    z.message = "Z".into();
    let mut a = event(None);
    a.message = "A".into();
    let timeline = merge([z, a], [], 1, 0);
    assert_eq!(timeline.items[0].message, "A");
    assert_eq!(timeline.items[1].message, "Z");
    assert_eq!(timeline.items[1].origin, event(None).origin);
}

#[test]
fn restored_entry_claim_is_cleared_before_append_reuses_it() {
    let prior = from_log_entries(&[entry("old")]);
    let mut wire = serde_json::to_value(prior).unwrap();
    wire["inputEntryCount"] = json!(0);
    let mut restored: UnifiedTimeline = serde_json::from_value(wire).unwrap();
    append(&mut restored, &[entry("new")]);
    assert_eq!(restored.input_entry_count, 1);
    let inputs = ["old", "new"].map(|message| {
        restored
            .unplaced
            .iter()
            .find(|row| row.message == message)
            .unwrap()
            .log_input
    });
    assert_eq!(inputs, [None, Some(LogInput::Entry { ordinal: 0 })]);
}
