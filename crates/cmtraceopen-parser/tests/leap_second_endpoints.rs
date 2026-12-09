use cmtraceopen_parser::intune::apps::windows::ime::{
    event_tracker::extract_events, guid_registry::GuidRegistry, models::IntuneStatus,
};
use cmtraceopen_parser::parser::{ccm::logical::ImeLine, psadt};

#[test]
fn ime_paired_event_duration_retains_recorded_leap_endpoints() {
    let messages = [
        "[Win32App] Processing app with id: a1b2c3d4-e5f6-7890-abcd-ef1234567890",
        "[Win32App] Completed successfully for app with id: a1b2c3d4-e5f6-7890-abcd-ef1234567890",
    ];
    for (start, end, duration) in [
        ("2016-12-31T23:59:59.900Z", "2016-12-31T23:59:60.100Z", 0.2),
        ("12-31-2016 23:59:59.900", "12-31-2016 23:59:60.100", 0.2),
        ("2016-12-31T23:59:60.100Z", "2017-01-01T00:00:00.200Z", 0.1),
        ("2016-12-31T23:59:59Z", "2017-01-01T00:00:00Z", 1.0),
    ] {
        let lines = messages
            .into_iter()
            .zip([start, end])
            .enumerate()
            .map(|(index, (message, timestamp))| ImeLine {
                line_number: index as u32 + 1,
                timestamp: Some(timestamp.to_string()),
                timestamp_utc: timestamp.ends_with('Z').then(|| timestamp.to_string()),
                message: message.to_string(),
                component: None,
                thread: None,
                timezone_offset: None,
            })
            .collect::<Vec<_>>();
        let events = extract_events(
            &lines,
            "C:/Logs/IntuneManagementExtension.log",
            &GuidRegistry::new(),
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, IntuneStatus::Success);
        assert_eq!(events[0].duration_secs, Some(duration), "{start} -> {end}");
    }
}

#[test]
fn psadt_preserves_the_leap_second_label_and_epoch() {
    let lines = [
        "[2016-12-31 23:59:59.123] [Finalization] [Close-ADTSession] [Info] :: Message text here",
        "[2016-12-31 23:59:60.123] [Finalization] [Close-ADTSession] [Info] :: Message text here",
    ];
    let (entries, errors) = psadt::parse_lines(&lines, "test.log");
    assert_eq!(errors, 0);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].timestamp, Some(1_483_228_799_123));
    assert_eq!(entries[1].timestamp, Some(1_483_228_800_123));
    assert_eq!(
        entries[0].timestamp_display.as_deref(),
        Some("12-31-2016 23:59:59.123")
    );
    assert_eq!(
        entries[1].timestamp_display.as_deref(),
        Some("12-31-2016 23:59:60.123")
    );
}
