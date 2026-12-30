use cmtraceopen_parser::models::log_entry::{LogEntry, Severity};
use cmtraceopen_parser::unified_timeline::{
    append, from_log_entries, from_log_entry, merge, LogInput, UnifiedTimeline,
    MAX_TIMELINE_MESSAGE_BYTES,
};

fn check_budget(build: impl Fn(&[LogEntry]) -> UnifiedTimeline) {
    let mut entries: Vec<_> = (1..=65)
        .map(|line_number| LogEntry {
            line_number,
            message: format!(
                "{}{line_number:02}",
                "x".repeat(MAX_TIMELINE_MESSAGE_BYTES - 2)
            ),
            component: Some("IME".into()),
            timestamp: None,
            severity: Severity::Info,
            file_path: "C:/logs/IntuneManagementExtension.log".into(),
            ..LogEntry::default()
        })
        .collect();
    // Cross the 64-row budget boundary so sorting before allocation omits the wrong row.
    entries.swap(0, 64);
    let check = |entries: &[LogEntry]| {
        let timeline = build(entries);
        assert_eq!(timeline.input_record_count, 0);
        assert_eq!(timeline.input_entry_count, entries.len());
        assert_eq!(timeline.unplaced.len(), entries.len());
        let mut retained = 0;
        for (ordinal, entry) in entries.iter().enumerate() {
            let origin = from_log_entry(entry).unwrap_err().origin;
            let row = timeline
                .unplaced
                .iter()
                .find(|row| row.origin == origin)
                .expect("each submitted origin survives projection");
            assert_eq!(row.log_input, Some(LogInput::Entry { ordinal }));
            assert_eq!(row.message_projected, ordinal == 64);
            if row.message_projected {
                assert!(row.message.contains("omitted"));
            } else {
                assert_eq!(row.message, entry.message);
                retained += row.message.len();
            }
        }
        assert_eq!(retained, 512 * 1024);
    };
    check(&entries);

    let tail = "continuation line";
    entries[63]
        .message
        .truncate(MAX_TIMELINE_MESSAGE_BYTES - tail.len());
    entries.push(LogEntry {
        line_number: 66,
        message: tail.into(),
        ..entries[0].clone()
    });
    check(&entries);
}

#[test]
fn batch_retains_origins_within_budget() {
    check_budget(from_log_entries);
}

#[test]
fn repeated_append_shares_the_budget() {
    check_budget(|entries| {
        let mut timeline = UnifiedTimeline::default();
        for entry in entries {
            append(&mut timeline, std::slice::from_ref(entry));
        }
        timeline
    });
}

#[test]
fn direct_merge_retains_origins_within_budget() {
    check_budget(|entries| {
        let rows = entries.iter().enumerate().map(|(ordinal, entry)| {
            let mut row = *from_log_entry(entry).unwrap_err();
            row.log_input = Some(LogInput::Entry { ordinal });
            row
        });
        merge(Vec::new(), rows, 0, entries.len())
    });
}
