use cmtraceopen_parser::models::log_entry::{LogEntry, Severity};
use cmtraceopen_parser::unified_timeline::{
    append, from_log_entries, from_log_entry, merge, UnifiedTimeline, MAX_TIMELINE_MESSAGE_BYTES,
};

fn check_budget(build: impl Fn(&[LogEntry]) -> UnifiedTimeline) {
    let mut entries: Vec<_> = (1..=65)
        .map(|line_number| LogEntry {
            line_number,
            message: "x".repeat(MAX_TIMELINE_MESSAGE_BYTES),
            component: Some("IME".into()),
            timestamp: None,
            severity: Severity::Info,
            file_path: "C:/logs/IntuneManagementExtension.log".into(),
            ..LogEntry::default()
        })
        .collect();
    let check = |entries: &[LogEntry]| {
        let timeline = build(entries);
        assert_eq!(timeline.unplaced.len(), entries.len());
        let mut retained = 0;
        for (row, entry) in timeline.unplaced.iter().zip(entries) {
            assert_eq!(row.origin, from_log_entry(entry).unwrap_err().origin);
            assert_eq!(row.message_projected, entry.line_number == 65);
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
        merge(
            Vec::new(),
            entries
                .iter()
                .map(|entry| *from_log_entry(entry).unwrap_err()),
        )
    });
}
