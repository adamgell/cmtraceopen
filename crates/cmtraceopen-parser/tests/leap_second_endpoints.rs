use cmtraceopen_parser::intune::apps::windows::ime::{
    download_stats::extract_downloads,
    event_tracker::extract_events,
    guid_registry::GuidRegistry,
    models::{IntuneEvent, IntuneEventType, IntuneStatus},
    timeline::{build_timeline, calculate_time_span, calculate_timestamp_bounds},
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

fn timeline_event(line_number: u32, timestamp: &str) -> IntuneEvent {
    IntuneEvent {
        id: u64::from(line_number),
        event_type: IntuneEventType::Win32App,
        name: format!("App event {line_number}"),
        guid: None,
        status: IntuneStatus::InProgress,
        start_time: Some(timestamp.to_owned()),
        end_time: None,
        duration_secs: None,
        error_code: None,
        detail: String::new(),
        source_file: "IntuneManagementExtension.log".to_owned(),
        line_number,
        start_time_epoch: None,
        end_time_epoch: None,
        script_body: None,
        parent_app_guid: None,
        origin: Default::default(),
    }
}

#[test]
fn ime_timeline_orders_and_displays_recorded_leap_endpoints() {
    let regular = "2016-12-31T23:59:59.900Z";
    let leap = "2017-01-01T00:59:60.100+01:00";
    let midnight = "2017-01-01T00:00:00.200Z";
    let mut paired = timeline_event(3, regular);
    paired.end_time = Some(leap.to_owned());
    let events = vec![timeline_event(1, midnight), timeline_event(2, leap), paired];

    let bounds = calculate_timestamp_bounds(&events[1..]).expect("timestamp bounds");
    assert_eq!(bounds.first_timestamp.as_deref(), Some(regular));
    assert_eq!(bounds.last_timestamp.as_deref(), Some(leap));

    let timeline = build_timeline(events);
    let starts = timeline
        .iter()
        .map(|entry| (entry.start_time.as_deref(), entry.start_time_epoch))
        .collect::<Vec<_>>();
    assert_eq!(
        starts,
        [
            (Some(regular), Some(1_483_228_799_900)),
            (Some(leap), Some(1_483_228_800_100)),
            (Some(midnight), Some(1_483_228_800_200)),
        ]
    );
    assert_eq!(timeline[0].end_time.as_deref(), Some(leap));
    assert_eq!(timeline[0].end_time_epoch, Some(1_483_228_800_100));
}

#[test]
fn ime_timeline_span_retains_recorded_leap_endpoints() {
    for (start, end, expected) in [
        ("2016-12-31T23:59:59Z", "2016-12-31T23:59:60Z", "1s"),
        ("12-31-2016 23:59:59", "12-31-2016 23:59:60", "1s"),
        ("2016-12-31T23:59:60Z", "2017-01-01T00:00:00Z", "0s"),
        ("2016-12-31T23:59:59Z", "2017-01-01T00:00:00Z", "1s"),
    ] {
        let mut paired = timeline_event(1, start);
        paired.end_time = Some(end.to_owned());
        assert_eq!(
            calculate_time_span(&[paired]).as_deref(),
            Some(expected),
            "{start} -> {end}"
        );
    }
}

#[test]
fn ime_local_timeline_accepts_more_than_nine_fractional_digits() {
    let ordinary = "12-31-2016 23:59:59.1234567891";
    let leap = "12-31-2016 23:59:60.1234567891";
    let events = build_timeline(vec![timeline_event(1, leap), timeline_event(2, ordinary)]);
    assert_eq!(events[0].start_time.as_deref(), Some(ordinary));
    assert_eq!(events[0].start_time_epoch, Some(1_483_228_799_123));
    assert_eq!(events[1].start_time.as_deref(), Some(leap));
    assert_eq!(events[1].start_time_epoch, Some(1_483_228_800_123));
}

#[test]
fn ime_download_retains_the_recorded_leap_epoch() {
    let messages = [
        "Starting content download for app id: a1b2c3d4-e5f6-7890-abcd-ef1234567890",
        "Download completed successfully. Content size: 5242880 bytes, speed: 1048576 Bps, Delivery Optimization: 75.5%",
    ];
    for (completion, expected_epoch) in [
        ("2017-01-01T00:59:60.100+01:00", 1_483_228_800_100),
        ("2017-01-01T01:00:00.250+01:00", 1_483_228_800_250),
    ] {
        let lines = messages
            .into_iter()
            .zip(["2016-12-31T23:59:59.900Z", completion])
            .enumerate()
            .map(|(index, (message, timestamp))| ImeLine {
                line_number: index as u32 + 1,
                timestamp: Some(timestamp.to_owned()),
                timestamp_utc: None,
                message: message.to_owned(),
                component: None,
                thread: None,
                timezone_offset: None,
            })
            .collect::<Vec<_>>();
        let downloads = extract_downloads(&lines, "C:/Logs/AppWorkload.log", &GuidRegistry::new());
        assert_eq!(downloads.len(), 1);
        assert!(downloads[0].success);
        assert_eq!(downloads[0].timestamp.as_deref(), Some(completion));
        assert_eq!(downloads[0].timestamp_epoch, Some(expected_epoch));
    }
}
