use app_lib::timeline::builder::{build_timeline, SourceRequest, DEFAULT_ENTRY_LIMIT};
use app_lib::timeline::query::*;

fn fixture(rel: &str) -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/corpus/timeline/scenario_win32app_failure")
        .join(rel);
    p.to_string_lossy().into_owned()
}

fn fixture_logs_only(rel: &str) -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/corpus/timeline/scenario_logs_only")
        .join(rel);
    p.to_string_lossy().into_owned()
}

fn fixture_multi(rel: &str) -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/corpus/timeline/scenario_multiple_failures")
        .join(rel);
    p.to_string_lossy().into_owned()
}

#[cfg(feature = "event-log")]
#[test]
fn archived_mixed_syslog_keeps_yearless_time_separate_from_epoch_zero() {
    use app_lib::event_log::{
        models::EvtxRecord, parser::parse_evtx_files, provider_db::ProviderStore, timeline,
    };
    use cmtraceopen_parser::eventmap::MapRegistry;
    use std::{io::Write, sync::RwLock};

    let content = include_str!("corpus/timestamped/clean/mixed.log").replacen(
        "2026-07-29T09:15:30.125Z",
        "1970-01-01T01:00:00.000+01:00",
        1,
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("logs.zip");
    let mut writer = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
    writer
        .start_file("mixed.log", zip::write::SimpleFileOptions::default())
        .unwrap();
    writer.write_all(content.as_bytes()).unwrap();
    writer.finish().unwrap();

    let parsed = parse_evtx_files(
        &[path.to_string_lossy().into_owned()],
        &RwLock::new(MapRegistry::new()),
        &RwLock::new(ProviderStore::default()),
    )
    .unwrap();
    let wire = serde_json::to_value(parsed.records).unwrap();
    let rows = wire.as_array().unwrap();
    let yearless_wire = rows.iter().find(|r| r["eventRecordId"] == 3).unwrap();
    let epoch_wire = rows.iter().find(|r| r["eventRecordId"] == 1).unwrap();
    assert_eq!(
        yearless_wire.get("timestampEpoch"),
        Some(&serde_json::Value::Null)
    );
    assert_eq!(epoch_wire["timestampEpoch"], 0);
    let records: Vec<EvtxRecord> = serde_json::from_value(wire).unwrap();
    assert_eq!(records.len(), 4);
    let yearless = records.iter().find(|r| r.event_record_id == 3).unwrap();
    assert_eq!(yearless.timestamp, "Jul 29 09:15:32");
    assert!(timeline::from_event(yearless).is_err());
    let epoch = records.iter().find(|r| r.event_record_id == 1).unwrap();
    assert_eq!(timeline::from_event(epoch).unwrap().timestamp_ms, 0);
}

#[test]
fn timeline_indexes_only_absolute_times_from_mixed_syslog() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/corpus/timestamped/clean/mixed.log");
    let (timeline, _) = build_timeline(
        &[SourceRequest {
            path: path.to_string_lossy().into_owned(),
            display_name: None,
        }],
        DEFAULT_ENTRY_LIMIT,
        Vec::new(),
    )
    .unwrap();
    assert_eq!(timeline.bundle.total_entries, 2);
    assert_eq!(timeline.bundle.sources[0].timestamp_excluded, Some(2));
    assert!(timeline.bundle.time_range_ms.0 > 0);
    assert_eq!(
        timeline.indexes[&0]
            .iter()
            .map(|entry| entry.line_number)
            .collect::<Vec<_>>(),
        vec![1, 2],
    );
}

#[cfg(all(feature = "intune-diagnostics", any(unix, windows)))]
#[test]
fn ime_folder_excludes_fold_events_before_counting_and_limiting() {
    if std::env::var_os("CMTRACE_FOLDER_FOLD_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ime_folder_excludes_fold_events_before_counting_and_limiting",
                "--nocapture",
                "--format=pretty",
                "--color=never",
            ])
            .env("TZ", "America/New_York")
            .env("CMTRACE_FOLDER_FOLD_CHILD", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed;"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let fold = include_str!("../../crates/cmtraceopen-parser/tests/fixtures/intune/apps/windows/win32/complete-success/evidence/ime-current/current/IntuneManagementExtension.log")
        .lines().nth(1).unwrap()
        .replace("7-31-2026", "11-01-2026")
        .replace("10:00:00.000+000", "01:30:00.000");
    let valid = fold.replace("01:30:00.000", "00:30:00.000-240");
    let dir = tempfile::tempdir().unwrap();
    let requests = [SourceRequest {
        path: dir.path().to_string_lossy().into_owned(),
        display_name: None,
    }];
    for (content, expected) in [(fold.clone(), 0_u64), (format!("{fold}\n{valid}"), 1)] {
        std::fs::write(dir.path().join("IntuneManagementExtension.log"), content).unwrap();
        for limit in [DEFAULT_ENTRY_LIMIT, expected] {
            let (timeline, runtimes) = build_timeline(&requests, limit, Vec::new()).unwrap();
            let ctx = QueryContext {
                timeline: &timeline,
                runtimes: &runtimes,
            };
            let rows = query_timeline_entries(&ctx, None, None, 0, 100).unwrap();
            assert_eq!(rows.len() as u64, expected);
            let source = &timeline.bundle.sources[0];
            assert_eq!(source.timestamp_excluded, Some(1));
            assert_eq!(u64::from(source.entry_count), expected);
            assert_eq!(timeline.bundle.total_entries, expected);
            assert_eq!(timeline.total_entries(), expected);
            assert_eq!(timeline.ime_events[&0].len() as u64, expected);
            let range = timeline.bundle.time_range_ms;
            assert_eq!(range.0, range.1);
            assert_eq!(range.0 > 0, expected == 1);
        }
    }
}

#[test]
fn win32app_failure_yields_multi_source_incident() {
    let requests = vec![
        SourceRequest {
            path: fixture("AgentExecutor.log"),
            display_name: None,
        },
        SourceRequest {
            path: fixture("IntuneManagementExtension.log"),
            display_name: None,
        },
    ];
    let (timeline, runtimes) =
        build_timeline(&requests, DEFAULT_ENTRY_LIMIT, Vec::new()).expect("build ok");

    assert!(
        !timeline.bundle.incidents.is_empty(),
        "expected at least one incident"
    );
    let top = &timeline.bundle.incidents[0];
    assert!(
        top.source_count >= 2,
        "source_count was {}",
        top.source_count
    );
    assert!(top.confidence >= 0.5, "low confidence: {}", top.confidence);
    if let Some(g) = &top.anchor_guid {
        // Tenant GUID must not leak through as the anchor for an incident.
        assert!(!g.starts_with("ff000000"), "tenant GUID leaked as anchor");
    }

    let buckets = query_lane_buckets(&timeline, 50, None);
    assert!(!buckets.is_empty(), "expected at least one lane bucket");
    let ctx = QueryContext {
        timeline: &timeline,
        runtimes: &runtimes,
    };
    let entries = query_timeline_entries(&ctx, None, None, 0, 100).unwrap();
    assert!(!entries.is_empty(), "expected materialized entries");
}

#[test]
fn logs_only_scenario_detects_moderate_confidence_incident() {
    let requests = vec![
        SourceRequest {
            path: fixture_logs_only("agent.log"),
            display_name: None,
        },
        SourceRequest {
            path: fixture_logs_only("network.log"),
            display_name: None,
        },
    ];
    let (timeline, _) =
        build_timeline(&requests, DEFAULT_ENTRY_LIMIT, Vec::new()).expect("build ok");

    assert!(
        !timeline.bundle.incidents.is_empty(),
        "expected an incident"
    );
    let top = &timeline.bundle.incidents[0];
    assert_eq!(top.source_count, 2);
    assert!(
        top.confidence >= 0.4 && top.confidence < 0.75,
        "logs-only should be mid confidence, got {}",
        top.confidence
    );
    assert!(
        top.anchor_guid.is_none(),
        "no IME source should mean no anchor GUID"
    );
}

#[test]
fn multiple_failures_scenario_yields_two_distinct_incidents() {
    let requests = vec![
        SourceRequest {
            path: fixture_multi("AgentExecutor.log"),
            display_name: None,
        },
        SourceRequest {
            path: fixture_multi("IntuneManagementExtension.log"),
            display_name: None,
        },
    ];
    let (timeline, _) =
        build_timeline(&requests, DEFAULT_ENTRY_LIMIT, Vec::new()).expect("build ok");

    assert!(
        timeline.bundle.incidents.len() >= 2,
        "expected 2 incidents, got {}",
        timeline.bundle.incidents.len()
    );

    // Incidents are sorted by ts_start_ms. The 15-minute gap means they
    // cannot be clustered together regardless of window.
    let first = &timeline.bundle.incidents[0];
    let second = &timeline.bundle.incidents[1];
    assert!(
        second.ts_start_ms > first.ts_end_ms + 60_000,
        "incidents should be far apart in time"
    );
}
