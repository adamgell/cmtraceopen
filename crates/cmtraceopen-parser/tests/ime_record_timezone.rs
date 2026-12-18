//! Jiff honors TZ when resolving the system timezone. Use a fresh process for each zone so
//! neither the process environment nor the timezone cache races another test.
#![cfg(any(unix, windows))]

use cmtraceopen_parser::parser::ccm::logical::{parse_ime_content, parse_ime_entries};
use jiff::{
    civil::DateTime,
    tz::{AmbiguousOffset, Offset, TimeZone},
    Timestamp,
};
use std::process::Command;

fn in_timezone(test_name: &str, zone: &str, test: impl FnOnce()) {
    if let Ok(child_zone) = std::env::var("CMTRACE_IME_TEST_ZONE") {
        if child_zone == zone {
            test();
        }
        return;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            test_name,
            "--nocapture",
            "--test-threads=1",
            "--format=pretty",
            "--color=never",
        ])
        .env("TZ", zone)
        .env("CMTRACE_IME_TEST_ZONE", zone)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{test_name} in {zone}:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let expected_pass = format!("test {test_name} ... ok");
    assert!(
        stdout.lines().any(|line| line == expected_pass)
            && stdout
                .lines()
                .any(|line| line.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;")),
        "{test_name} did not run exactly one intended test in {zone}:\n{stdout}"
    );
}

#[test]
#[should_panic(expected = "did not run exactly one intended test")]
fn timezone_child_rejects_nonmatching_test_name() {
    in_timezone("stale_ime_timezone_test_name", "UTC", || {
        panic!("a nonexistent test cannot run");
    });
}

fn record(date: &str, time: &str) -> String {
    // Transform only the date/time attributes of a committed IME exemplar.
    let anchor = include_str!("fixtures/intune/apps/windows/win32/complete-success/evidence/ime-current/current/IntuneManagementExtension.log")
        .lines()
        .next()
        .unwrap();
    let mut record = anchor.to_owned();
    for (key, value) in [("date", date), ("time", time)] {
        let start = record.find(&format!("{key}=\"")).unwrap() + key.len() + 2;
        let end = start + record[start..].find('"').unwrap();
        record.replace_range(start..end, value);
    }
    record
}

#[test]
fn record_date_offsets_for_winter_and_summer() {
    for (zone, winter, summer) in [
        ("Europe/London", 0, 60),
        ("America/New_York", -300, -240),
        ("UTC", 0, 0),
    ] {
        in_timezone("record_date_offsets_for_winter_and_summer", zone, || {
            for (month, offset) in [(1, winter), (7, summer)] {
                let content = record(&format!("{month}-15-2026"), "12:34:56.789");
                let wall = DateTime::new(2026, month, 15, 12, 34, 56, 789_000_000).unwrap();
                let expected =
                    Offset::UTC.to_timestamp(wall).unwrap().as_millisecond() - offset * 60_000;
                let (entries, errors) =
                    parse_ime_entries(&content, "IntuneManagementExtension.log");
                assert_eq!(errors, 0);
                assert_eq!(entries.len(), 1);
                assert_eq!(
                    entries[0].timestamp,
                    Some(expected),
                    "{zone}, month {month}"
                );
                assert_eq!(entries[0].timezone_offset, None);
                let display = format!("{month:02}-15-2026 12:34:56.789");
                assert_eq!(
                    entries[0].timestamp_display.as_deref(),
                    Some(display.as_str())
                );
                let lines = parse_ime_content(&content);
                assert_eq!(lines[0].timezone_offset, None);
                let utc = format!("{:.3}", Timestamp::from_millisecond(expected).unwrap());
                assert_eq!(lines[0].timestamp_utc.as_deref(), Some(utc.as_str()));
            }
        });
    }
}

#[test]
fn gap_and_fold_follow_native_wall_clock() {
    in_timezone(
        "gap_and_fold_follow_native_wall_clock",
        "Europe/London",
        || {
            for (month, day, minute, gap) in
                [(3, 29, 30, true), (3, 29, 45, true), (10, 25, 30, false)]
            {
                let wall = DateTime::new(2026, month, day, 1, minute, 0, 0).unwrap();
                let mapping = TimeZone::system().to_ambiguous_timestamp(wall);
                let expected = if gap {
                    assert!(matches!(mapping.offset(), AmbiguousOffset::Gap { .. }));
                    Some("2026-03-29T01:00:00.000Z")
                } else {
                    assert!(matches!(mapping.offset(), AmbiguousOffset::Fold { .. }));
                    None
                };
                let date = format!("{month:02}-{day}-2026");
                let time = format!("01:{minute}:00.000");
                let display = format!("{date} {time}");
                let content = record(&date, &time);
                let (entries, errors) =
                    parse_ime_entries(&content, "IntuneManagementExtension.log");
                let lines = parse_ime_content(&content);
                assert_eq!(errors, 0);
                assert_eq!(entries.len(), 1);
                assert_eq!(lines.len(), 1);
                assert_eq!(entries[0].timezone_offset, None);
                assert_eq!(lines[0].timezone_offset, None);
                assert_eq!(
                    entries[0].timestamp_display.as_deref(),
                    Some(display.as_str())
                );
                assert_eq!(lines[0].timestamp.as_deref(), Some(display.as_str()));
                let epoch = expected.map(|utc| utc.parse::<Timestamp>().unwrap().as_millisecond());
                assert_eq!(
                    (entries[0].timestamp, lines[0].timestamp_utc.as_deref()),
                    (epoch, expected),
                    "{wall}"
                );
            }
        },
    );
}

#[test]
fn repeated_hour_still_starts_a_record_after_interrupted_attributes() {
    in_timezone(
        "repeated_hour_still_starts_a_record_after_interrupted_attributes",
        "Europe/London",
        || {
            let partial =
                r#"<![LOG[Interrupted]LOG]!><time="23:42:01.2534753" date="4-7-2026" component="#;
            let intact = record("10-25-2026", "01:30:00.000");
            let (entries, errors) = parse_ime_entries(
                &format!("{partial}{intact}\n"),
                "IntuneManagementExtension.log",
            );
            assert_eq!(errors, 1);
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0].message, partial);
            assert_eq!(
                entries[1].timestamp_display.as_deref(),
                Some("10-25-2026 01:30:00.000")
            );
            assert_eq!(entries[1].timestamp, None);
        },
    );
}

fn fold_record() -> String {
    include_str!("fixtures/intune/apps/windows/win32/complete-success/evidence/ime-current/current/IntuneManagementExtension.log")
        .lines().nth(1).unwrap()
        .replace("7-31-2026", "11-01-2026")
        .replace("10:00:00.000+000", "01:30:00.000")
}

#[test]
fn fold_events_cannot_regain_an_epoch_from_display_text() {
    use cmtraceopen_parser::intune::apps::windows::ime::{
        event_tracker::extract_events,
        guid_registry::GuidRegistry,
        timeline::{build_timeline, calculate_timestamp_bounds},
    };
    in_timezone(
        "fold_events_cannot_regain_an_epoch_from_display_text",
        "America/New_York",
        || {
            let lines = parse_ime_content(&fold_record());
            assert_eq!(
                lines[0].timestamp.as_deref(),
                Some("11-01-2026 01:30:00.000")
            );
            assert_eq!(lines[0].timestamp_utc, None);
            let events = build_timeline(extract_events(
                &lines,
                "IntuneManagementExtension.log",
                &GuidRegistry::new(),
            ));
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].start_time_epoch, None);
            assert_eq!(events[0].end_time_epoch, None);
            assert_eq!(events[0].duration_secs, None);
            assert!(calculate_timestamp_bounds(&events).is_none());
        },
    );
}

#[test]
fn fold_downloads_cannot_regain_an_epoch_from_display_text() {
    use cmtraceopen_parser::intune::apps::windows::ime::{
        download_stats::extract_downloads, guid_registry::GuidRegistry,
    };
    in_timezone(
        "fold_downloads_cannot_regain_an_epoch_from_display_text",
        "America/New_York",
        || {
            let record = fold_record();
            let (_, attrs) = record.split_once("]LOG]!>").unwrap();
            let complete = format!("<![LOG[Download completed successfully. Content size: 5242880 bytes, speed: 1048576 Bps, Delivery Optimization: 75.5%]LOG]!>{attrs}");
            let start = format!("<![LOG[Starting content download]LOG]!>{attrs}")
                .replace("01:30:00.000", "00:30:00.000-240");
            for content in [complete.clone(), format!("{start}\n{complete}")] {
                let lines = parse_ime_content(&content);
                assert_eq!(lines.last().unwrap().timestamp_utc, None);
                let downloads = extract_downloads(&lines, "AppWorkload.log", &GuidRegistry::new());
                assert_eq!(downloads.len(), 1);
                assert!(downloads[0].success);
                assert_eq!(downloads[0].timestamp_epoch, None);
            }
        },
    );
}

#[test]
fn malformed_clock_offset_cannot_overflow_with_or_without_a_date() {
    for date in ["", "not-a-date", "11-01-2026"] {
        let content = record(date, "01:30:00.000+35791395:00");
        let content = content.replace(" date=\"\"", "");
        let (entries, _) = parse_ime_entries(&content, "IntuneManagementExtension.log");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].timestamp, None);
    }
}

#[test]
fn explicit_source_offsets_remain_authoritative() {
    for zone in ["Europe/London", "America/New_York", "UTC"] {
        in_timezone("explicit_source_offsets_remain_authoritative", zone, || {
            for (month, day) in [(1, 15), (7, 15), (3, 29), (10, 25)] {
                for offset in [-240, 0, 330] {
                    let content = record(
                        &format!("{month}-{day}-2026"),
                        &format!("01:30:00.123{offset:+04}"),
                    );
                    let wall = DateTime::new(2026, month, day, 1, 30, 0, 123_000_000).unwrap();
                    let expected = Offset::UTC.to_timestamp(wall).unwrap().as_millisecond()
                        - i64::from(offset) * 60_000;
                    let (entries, errors) =
                        parse_ime_entries(&content, "IntuneManagementExtension.log");
                    assert_eq!(errors, 0);
                    assert_eq!(entries[0].timestamp, Some(expected));
                    assert_eq!(entries[0].timezone_offset, Some(offset));
                    let lines = parse_ime_content(&content);
                    assert_eq!(lines[0].timezone_offset, Some(offset));
                    let utc = format!("{:.3}", Timestamp::from_millisecond(expected).unwrap());
                    assert_eq!(lines[0].timestamp_utc.as_deref(), Some(utc.as_str()));
                }
            }
        });
    }
}

#[test]
fn audit_review_fallback_record_with_a_long_fraction_retains_utc_and_raw_time() {
    for (zone, utc) in [
        ("UTC", "2026-03-12T11:16:37.123Z"),
        ("America/New_York", "2026-03-12T15:16:37.123Z"),
    ] {
        in_timezone(
            "audit_review_fallback_record_with_a_long_fraction_retains_utc_and_raw_time",
            zone,
            || {
                let lines = parse_ime_content("2026-03-12 11:16:37.1234567891 plain line 1");
                assert_eq!(lines.len(), 1);
                assert_eq!(lines[0].message, "plain line 1");
                assert_eq!(
                    lines[0].timestamp.as_deref(),
                    Some("2026-03-12 11:16:37.1234567891")
                );
                assert_eq!(lines[0].timestamp_utc.as_deref(), Some(utc));
                assert_eq!(lines[0].timezone_offset, None);
            },
        );
    }
}

#[test]
fn invalid_or_missing_clocks_retain_records_without_epochs() {
    for zone in ["Europe/London", "UTC"] {
        in_timezone(
            "invalid_or_missing_clocks_retain_records_without_epochs",
            zone,
            || {
                for content in [
                    record("2-30-2026", "01:30:00.000"),
                    record("1-15-2026", "25:30:00.000"),
                    record("", "01:30:00.000"),
                    record("1-15-2026", ""),
                    record("1-15-2026", "01:30:00.000").replace("date=\"1-15-2026\"", ""),
                    record("1-15-2026", "01:30:00.000").replace("time=\"01:30:00.000\"", ""),
                ] {
                    let (entries, _) = parse_ime_entries(&content, "IntuneManagementExtension.log");
                    assert_eq!(entries.len(), 1);
                    assert_eq!(entries[0].timestamp, None);
                    assert_eq!(entries[0].timezone_offset, None);
                    let lines = parse_ime_content(&content);
                    assert_eq!(lines.len(), 1);
                    assert_eq!(lines[0].timestamp_utc, None);
                }
            },
        );
    }
}

#[cfg(windows)]
#[test]
fn windows_eastern_transition_endpoints() {
    use cmtraceopen_parser::parser::{cbs, dism};
    in_timezone(
        "windows_eastern_transition_endpoints",
        "America/New_York",
        || {
            for (date, ime_date, epoch) in [
                ("2026-03-08", "3-8-2026", Some(1772953200000)),
                ("2026-11-01", "11-1-2026", None),
            ] {
                let content = record(ime_date, "02:00:00.000");
                let (entries, errors) =
                    parse_ime_entries(&content, "IntuneManagementExtension.log");
                let lines = parse_ime_content(&content);
                let utc =
                    epoch.map(|ms| format!("{:.3}", Timestamp::from_millisecond(ms).unwrap()));
                assert_eq!(errors, 0);
                assert_eq!(entries[0].timestamp, epoch);
                assert_eq!(lines[0].timestamp_utc, utc);
                assert_eq!(entries[0].timezone_offset, None);
                assert_eq!(lines[0].timezone_offset, None);
                let cbs = format!(
                    "{date} 02:00:00, Info                  CBS    Exec: Processing package"
                );
                let dism = format!("{date} 02:00:00, Info                  DISM   DISM Package Manager: PID=1234 TID=5678 loaded provider");
                assert_eq!(cbs::parse_lines(&[&cbs], "CBS.log").0[0].timestamp, epoch);
                assert_eq!(
                    dism::parse_lines(&[&dism], "DISM.log").0[0].timestamp,
                    epoch
                );
            }
        },
    );
}
