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
    let mut merged = timeline::build(&[], std::slice::from_ref(yearless));
    assert_eq!(merged.unplaced.len(), 1);
    let epoch = records.iter().find(|r| r.event_record_id == 1).unwrap();
    timeline::append(&mut merged, &[], std::slice::from_ref(epoch));
    assert_eq!(merged.items.len(), 1);
    assert_eq!(merged.items[0].timestamp_ms, 0);
    assert_eq!(merged.unplaced.len(), 1);
    assert_eq!(merged.input_record_count, 2);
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

#[cfg(feature = "event-log")]
fn activity_event() -> app_lib::event_log::models::EvtxRecord {
    serde_json::from_value(serde_json::json!({
        "id": 0, "eventRecordId": 1234, "timestamp": "", "timestampEpoch": 1000,
        "provider": "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider",
        "channel": "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin",
        "eventId": 76, "level": "Information", "computer": "TESTHOST-01",
        "message": "first", "sourceLabel": "Live", "activityId": "{first-activity}"
    }))
    .expect("native event fixture")
}

#[cfg(feature = "event-log")]
#[test]
fn projected_long_session_disproves_an_exact_pair() {
    use app_lib::event_log::timeline::build;
    use cmtraceopen_parser::unified_timeline::{
        correlate_origins_with_omissions, TimelineCorrelationStrength, TimelineOrigin,
        TRANSPORT_PROJECTED_EVENT,
    };

    // Simulate the third row crossing the browser transport limit. These are
    // the prefixes and suffixes from boundUtf8WithDigest(value, 256).
    for (unit, count, digest) in [
        ("s", 225, "366cc5419687a304"),
        ("S", 225, "366cc5419687a304"),
        ("é", 112, "2748e2355fc020ac"),
    ] {
        let mut first = activity_event();
        first.activity_id = None;
        first.session_id = Some(unit.repeat(300));
        let mut second = first.clone();
        second.event_record_id += 1;
        let mut peer = second.clone();
        peer.event_record_id += 1;
        peer.session_id = Some(format!(
            "{}…[truncated:{digest}]",
            unit.to_ascii_lowercase().repeat(count)
        ));
        let literal = build(&[], &[first.clone(), peer.clone()]);
        let pair = build(&[], &[first, second]);
        assert_eq!(pair.edges.len(), 1);
        assert_eq!(pair.edges[0].strength, TimelineCorrelationStrength::Exact);
        let mut omitted = build(&[], &[peer]).items.remove(0).origin;
        let TimelineOrigin::Event {
            observation_digest,
            identity_conflicts,
            ..
        } = &mut omitted
        else {
            panic!("expected event");
        };
        *observation_digest = None;
        identity_conflicts.push(TRANSPORT_PROJECTED_EVENT.to_owned());
        let (edges, _) = correlate_origins_with_omissions(
            pair.items.iter().map(|item| &item.origin),
            [&omitted],
        );
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].strength, TimelineCorrelationStrength::Ambiguous);
        assert!(edges[0]
            .coverage
            .gap
            .as_ref()
            .unwrap()
            .reason
            .contains("transport projection"));
        assert_eq!(literal.items.len(), 2);
        assert!(literal.edges.is_empty(), "{unit}: {:?}", literal.edges);
    }
}

#[cfg(feature = "event-log")]
#[test]
fn projected_long_session_normalizes_omitted_peers_before_bounding() {
    use app_lib::event_log::timeline::build;
    use cmtraceopen_parser::unified_timeline::{
        correlate_origins_with_omissions, TimelineCorrelationStrength, TimelineOrigin,
        TRANSPORT_PROJECTED_EVENT,
    };

    let mut first = activity_event();
    first.activity_id = None;
    first.session_id = Some("s".repeat(300));
    let mut second = first.clone();
    second.event_record_id += 1;
    let mut peer = second.clone();
    peer.event_record_id += 1;
    let pair = build(&[], &[first, second]);
    assert_eq!(pair.edges[0].strength, TimelineCorrelationStrength::Exact);
    for suffix in [".", " "] {
        peer.session_id = Some(format!("{}{suffix}", "S".repeat(300)));
        let mut omitted = build(&[], std::slice::from_ref(&peer))
            .items
            .remove(0)
            .origin;
        let TimelineOrigin::Event {
            observation_digest,
            identity_conflicts,
            ..
        } = &mut omitted
        else {
            panic!("expected event");
        };
        *observation_digest = None;
        identity_conflicts.push(TRANSPORT_PROJECTED_EVENT.to_owned());
        let (edges, _) = correlate_origins_with_omissions(
            pair.items.iter().map(|item| &item.origin),
            [&omitted],
        );
        assert_eq!(edges.len(), 1);
        assert_eq!(
            edges[0].strength,
            TimelineCorrelationStrength::Ambiguous,
            "suffix {suffix:?}"
        );
    }
}

#[cfg(feature = "event-log")]
#[test]
fn bounded_identity_releases_the_oversized_allocation() {
    use app_lib::event_log::timeline::build;
    use cmtraceopen_parser::unified_timeline::TimelineOrigin;

    let mut row = activity_event();
    row.session_id = Some("x".repeat(256 * 1024));
    let timeline = build(&[], &[row]);
    let TimelineOrigin::Event {
        session_id: Some(session),
        ..
    } = &timeline.items[0].origin
    else {
        panic!("expected event with session");
    };
    assert!(session.len() <= 256);
    assert!(session.capacity() <= 512);
}

#[cfg(feature = "event-log")]
#[test]
fn tied_native_previews_keep_the_same_navigation_endpoints() {
    use app_lib::event_log::timeline::build;
    use cmtraceopen_parser::unified_timeline::TimelineOrigin;

    let first = activity_event();
    let mut other = first.clone();
    other.thread_id = Some(4321);
    let grouped = build(&[], &[first.clone(), first.clone(), other.clone()]);
    let interleaved = build(&[], &[first.clone(), other.clone(), first.clone()]);
    let reversed = build(&[], &[other, first.clone(), first]);
    assert_eq!(grouped.edges.len(), 1);
    for (permuted, positions) in [(interleaved, [0, 2, 1]), (reversed, [1, 2, 0])] {
        assert_eq!(grouped.edges, permuted.edges);
        let mut expected = grouped.items.clone();
        for item in &mut expected {
            let TimelineOrigin::Event { input_ordinal, .. } = &mut item.origin else {
                panic!("expected an event");
            };
            *input_ordinal = Some(positions[input_ordinal.unwrap()]);
        }
        assert_eq!(expected, permuted.items);
    }
}

#[cfg(feature = "event-log")]
#[test]
fn append_preserves_event_input_positions_after_build() {
    use app_lib::event_log::timeline::{append, build};
    use cmtraceopen_parser::unified_timeline::TimelineOrigin;

    for timestamp in [Some(2_000), None] {
        let mut first = activity_event();
        first.timestamp_epoch = timestamp;
        let mut second = activity_event();
        second.message.push_str(" (appended)");
        let mut timeline = build(&[], &[first]);
        append(&mut timeline, &[], &[second]);

        let ordinal = |origin: &TimelineOrigin| match origin {
            TimelineOrigin::Event { input_ordinal, .. } => *input_ordinal,
            _ => panic!("expected an event"),
        };
        let original = if timestamp.is_some() {
            &timeline.items[1].origin
        } else {
            &timeline.unplaced[0].origin
        };
        assert_eq!(ordinal(original), Some(0));
        assert_eq!(ordinal(&timeline.items[0].origin), Some(1));
        assert_eq!(timeline.input_record_count, 2);
    }
}

#[cfg(feature = "event-log")]
#[test]
fn standalone_timeline_events_have_no_input_ordinal_before_or_after_append() {
    use app_lib::event_log::timeline::{append, build};
    use cmtraceopen_parser::unified_timeline::{merge, TimelineOrigin};

    let ordinal = |origin: &TimelineOrigin| match origin {
        TimelineOrigin::Event { input_ordinal, .. } => *input_ordinal,
        _ => panic!("expected an event origin"),
    };
    let mut untimed = activity_event();
    untimed.event_record_id = 1235;
    untimed.timestamp_epoch = None;
    let converted = build(&[], &[activity_event(), untimed]);
    // These standalone rows have no submitted record or log entry array.
    let mut timeline = merge(converted.items, converted.unplaced, 0, 0);
    assert_eq!(ordinal(&timeline.items[0].origin), None);
    assert_eq!(ordinal(&timeline.unplaced[0].origin), None);

    let mut submitted = activity_event();
    submitted.event_record_id = 1236;
    submitted.timestamp_epoch = Some(2_000);
    append(&mut timeline, &[], &[submitted]);
    assert_eq!(timeline.input_record_count, 1);
    assert_eq!(ordinal(&timeline.items[0].origin), None);
    assert_eq!(ordinal(&timeline.unplaced[0].origin), None);
    assert_eq!(ordinal(&timeline.items[1].origin), Some(0));
}

#[cfg(feature = "event-log")]
#[test]
fn remerged_timeline_preserves_trailing_archive_slots_across_appends() {
    use app_lib::event_log::models::EvtxOriginKind;
    use app_lib::event_log::timeline::{append, build};
    use cmtraceopen_parser::unified_timeline::{self, TimelineOrigin};

    let mut archive = activity_event();
    archive.origin_kind = EvtxOriginKind::Log;
    let built = build(&[], &[activity_event(), archive]);
    let mut timeline = unified_timeline::merge(
        built.items,
        built.unplaced,
        built.input_record_count,
        built.input_entry_count,
    );
    unified_timeline::append(&mut timeline, &[]);
    assert_eq!(timeline.input_record_count, 2);

    let mut next = activity_event();
    next.event_record_id = 1235;
    next.timestamp_epoch = Some(2_000);
    append(&mut timeline, &[], &[next]);
    let ordinals: Vec<_> = timeline
        .items
        .iter()
        .filter_map(|item| match &item.origin {
            TimelineOrigin::Event { input_ordinal, .. } => *input_ordinal,
            _ => None,
        })
        .collect();
    assert_eq!(ordinals, [0, 2]);
    assert_eq!(timeline.input_record_count, 3);
}

#[cfg(feature = "event-log")]
#[test]
fn duplicate_event_rows_do_not_corroborate_themselves() {
    use app_lib::event_log::timeline::{append, build};
    use cmtraceopen_parser::unified_timeline::{origin_id, TimelineCorrelationKeyKind};

    let first = activity_event();
    let copies = [first.clone(), first.clone()];
    let built = build(&[], &copies);
    let mut appended = build(&[], &copies[..1]);
    append(&mut appended, &[], &copies[1..]);
    assert_eq!(appended, built);
    assert_eq!(built.items.len(), 2);
    let ids = built
        .items
        .iter()
        .map(|item| origin_id(&item.origin))
        .collect::<Vec<_>>();
    assert_ne!(ids[0], ids[1]);
    assert!(built.edges.is_empty(), "{:?}", built.edges);
    assert!(cmtraceopen_parser::unified_timeline::correlate_timeline(
        &built.items,
        &built.unplaced
    )
    .0
    .is_empty());

    let mut later = first.clone();
    later.timestamp_epoch = Some(2_000);
    let mut distinct = build(&[], &copies[..1]);
    append(&mut distinct, &[], std::slice::from_ref(&later));
    assert_eq!(distinct, build(&[], &[first.clone(), later]));
    assert_eq!(distinct.edges.len(), 1);
    assert_eq!(
        distinct.edges[0].key.kind,
        TimelineCorrelationKeyKind::ActivityId
    );

    let mut undated = first.clone();
    undated.timestamp_epoch = None;
    let mut unplaced = build(&[], std::slice::from_ref(&undated));
    append(&mut unplaced, &[], &[undated]);
    assert_eq!(unplaced.unplaced.len(), 2);
    assert!(unplaced.edges.is_empty());
    let rows = serde_json::to_value(&unplaced.unplaced).unwrap();
    let mut ordinals = [0, 1].map(|i| rows[i]["origin"]["inputOrdinal"].as_u64());
    ordinals.sort_unstable();
    assert_eq!(ordinals, [Some(0), Some(1)]);

    let mut peer = first.clone();
    peer.event_record_id += 1;
    peer.timestamp_epoch = Some(3_000);
    peer.message = "related to first".into();
    append(&mut appended, &[], std::slice::from_ref(&peer));
    assert_eq!(appended, build(&[], &[first.clone(), first, peer]));
    assert_eq!(appended.items.len(), 3);
    assert_eq!(appended.edges.len(), 1);
    let edge = &appended.edges[0];
    let peer_id = origin_id(&appended.items[2].origin);
    assert_eq!(edge.key.kind, TimelineCorrelationKeyKind::ActivityId);
    assert!(ids.contains(&edge.from_id));
    assert_eq!(edge.to_id.as_deref(), Some(peer_id.as_str()));

    for original in [&built, &appended, &distinct, &unplaced] {
        let wire = serde_json::to_string(original).unwrap();
        assert!(!wire.contains("observationDigest"));
        assert!(!wire.contains("observation_digest"));
        let restored: cmtraceopen_parser::unified_timeline::UnifiedTimeline =
            serde_json::from_str(&wire).unwrap();
        let (edges, _) = cmtraceopen_parser::unified_timeline::correlate_timeline(
            &restored.items,
            &restored.unplaced,
        );
        assert_eq!(edges, original.edges, "{} rows", original.items.len());
    }
}

#[cfg(feature = "event-log")]
#[test]
fn event_observation_is_independent_of_preview_budget() {
    use app_lib::event_log::timeline::{append, build};

    let first = activity_event();
    let mut filler = first.clone();
    filler.activity_id = None;
    filler.timestamp_epoch = Some(2_000);
    filler.message = "x".repeat(8 * 1024);
    let mut records = Vec::with_capacity(8194);
    for index in 0..8192 {
        filler.event_record_id = 2_000 + index;
        if index == 8191 {
            filler.message.truncate(8 * 1024 - first.message.len() - 1);
        }
        records.push(filler.clone());
    }
    records.extend([first.clone(), first]);
    let mut timeline = build(&[], &records);
    assert_eq!(timeline.items.len(), records.len());
    let pair = &timeline.items[..2];
    assert!(pair.iter().all(|row| row.timestamp_ms == 1_000));
    assert!(pair.iter().any(|row| row.message == "first"));
    assert!(pair.iter().any(|row| row.message.contains("digest=")));
    {
        use cmtraceopen_parser::unified_timeline::{
            correlate_timeline, event_record_reuse_gap, TimelineCorrelationStrength, TimelineItem,
        };

        let mut restored: Vec<TimelineItem> =
            serde_json::from_str(&serde_json::to_string(pair).unwrap()).unwrap();
        let mut peer = activity_event();
        peer.event_record_id += 1;
        restored.extend(build(&[], &[peer]).items);
        let (edges, gaps) = correlate_timeline(&restored, &[]);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].strength, TimelineCorrelationStrength::Exact);
        assert!(!gaps.contains(&event_record_reuse_gap()));
    }

    assert!(timeline.edges.is_empty(), "{:?}", timeline.edges);

    let mut selected = timeline.clone();
    selected
        .items
        .retain(|row| !row.message.contains("digest="));
    let mut two = filler.clone();
    two.event_record_id = 12_001;
    two.message = "yy".into();
    append(&mut selected, &[], &[two]);
    assert!(selected.items.iter().all(|row| row.message != "yy"));
    // A projected placeholder must not consume the final byte of preview budget.
    filler.message = "y".into();
    filler.event_record_id = 12_000;
    append(&mut timeline, &[], &[filler]);
    assert!(timeline.items.iter().any(|row| row.message == "y"));
    let mut gaps = timeline
        .coverage_gaps
        .iter()
        .filter(|gap| gap.source == "timeline-message-projection");
    assert!(gaps
        .next()
        .unwrap()
        .reason
        .contains("67108864 preview bytes"));
    assert!(gaps.next().is_none());

    let mut next = activity_event();
    next.activity_id = None;
    next.event_record_id = 12_002;
    next.message = "extra".into();
    append(&mut timeline, &[], std::slice::from_ref(&next));
    assert_eq!(timeline.projection.projected_messages, 2);
    assert!(timeline.items.iter().all(|row| row.message != "extra"));

    let count = timeline.items.len();
    timeline.items.retain(|row| row.message != "first");
    assert_eq!(timeline.items.len(), count - 1);
    next.event_record_id += 1;
    next.message = "again".into();
    append(&mut timeline, &[], &[next]);
    assert!(timeline.items.iter().any(|row| row.message == "again"));
    assert_eq!(timeline.projection.projected_messages, 2);
    assert_eq!(timeline.projection.retained_bytes, 64 * 1024 * 1024);
}

#[cfg(feature = "event-log")]
#[test]
fn event_observation_keeps_distinct_undated_competitors() {
    use app_lib::event_log::timeline::{append, build};
    use cmtraceopen_parser::unified_timeline::TimelineCorrelationStrength;

    let mut first = activity_event();
    first.timestamp_epoch = None;
    first.message = "first record".into();
    let mut second = first.clone();
    second.message = "second record".into();
    let mut peer = activity_event();
    peer.event_record_id += 1;
    let rows = [first, second, peer];
    let mut split = build(&[], &rows[..1]);
    append(&mut split, &[], &rows[1..]);
    for timeline in [build(&[], &rows), split] {
        assert_eq!(timeline.unplaced.len(), 2);
        assert_eq!(timeline.items.len(), 1);
        let mut serialized = serde_json::to_value(&timeline).unwrap();
        let mut previews = Vec::new();
        for row in serialized["unplaced"].as_array_mut().unwrap() {
            let message = row.as_object_mut().unwrap().remove("message").unwrap();
            previews.push(message.as_str().unwrap().to_owned());
        }
        previews.sort_unstable();
        assert_eq!(previews, ["first record", "second record"]);
        let wire = serialized.to_string();
        assert!(!wire.contains("first record"));
        assert!(!wire.contains("second record"));
        assert!(!wire.contains("observationDigest"));
        assert!(!wire.contains("observation_digest"));
        assert_eq!(timeline.edges.len(), 3, "{:?}", timeline.edges);
        assert!(timeline
            .edges
            .iter()
            .all(|edge| edge.strength == TimelineCorrelationStrength::Ambiguous));
    }
}

#[cfg(feature = "event-log")]
#[test]
fn event_observation_ignores_decimal_transport_spelling() {
    use app_lib::event_log::timeline::{append, build};
    use cmtraceopen_parser::unified_timeline::origin_id;

    let first = activity_event();
    let mut padded = first.clone();
    padded.event_record_id_text = Some("0001234".into());
    let rows = [first, padded];
    let mut split = build(&[], &rows[..1]);
    append(&mut split, &[], &rows[1..]);
    for timeline in [build(&[], &rows), split] {
        assert_eq!(timeline.items.len(), 2);
        assert_ne!(
            origin_id(&timeline.items[0].origin),
            origin_id(&timeline.items[1].origin)
        );
        assert!(timeline.edges.is_empty(), "{:?}", timeline.edges);
    }
}

#[cfg(feature = "event-log")]
mod native_observation_identity {
    use super::activity_event;
    use app_lib::event_log::maps::MappedColumn;
    use app_lib::event_log::models::{EvtxField, EvtxRecord};
    use app_lib::event_log::timeline::{append, build};
    use cmtraceopen_parser::unified_timeline::{
        event_record_reuse_gap, origin_id, TimelineCorrelationStrength, UnifiedTimeline,
    };

    #[test]
    fn restored_event_cannot_corroborate_an_identical_append() {
        let row = activity_event();
        let built = build(&[], std::slice::from_ref(&row));
        let mut restored: UnifiedTimeline =
            serde_json::from_str(&serde_json::to_string(&built).unwrap()).unwrap();
        append(&mut restored, &[], &[row]);
        assert_eq!(restored.items.len(), 2);
        assert!(restored
            .edges
            .iter()
            .all(|edge| edge.strength != TimelineCorrelationStrength::Exact));
    }

    #[test]
    fn restored_append_detects_reuse_across_event_ids() {
        let wire = serde_json::to_string(&build(&[], &[activity_event()])).unwrap();
        for (event_id, activity, reused) in [
            (76, "{first-activity}", false),
            (77, "{first-activity}", true),
            (77, "{second-activity}", true),
            (76, "{second-activity}", true),
        ] {
            let mut restored: UnifiedTimeline = serde_json::from_str(&wire).unwrap();
            let mut other = activity_event();
            other.event_id = event_id;
            other.activity_id = Some(activity.into());
            append(&mut restored, &[], &[other]);
            assert_eq!(restored.items.len(), 2);
            assert_eq!(
                restored.coverage_gaps.contains(&event_record_reuse_gap()),
                reused,
                "event {event_id}, activity {activity}"
            );
        }
    }

    #[test]
    fn restored_append_detects_reuse_across_known_timestamps() {
        let mut first = activity_event();
        first.activity_id = None;
        let wire = serde_json::to_string(&build(&[], std::slice::from_ref(&first))).unwrap();
        let gap = event_record_reuse_gap();
        for (timestamp, reused) in [(1_000, false), (2_000, true)] {
            let mut other = first.clone();
            other.timestamp_epoch = Some(timestamp);
            let together = build(&[], &[first.clone(), other.clone()]);
            assert_eq!(together.coverage_gaps.contains(&gap), reused);
            let mut restored: UnifiedTimeline = serde_json::from_str(&wire).unwrap();
            append(&mut restored, &[], &[other]);
            assert_eq!(restored.items.len(), 2);
            assert_eq!(restored.coverage_gaps.contains(&gap), reused, "{timestamp}");
        }
    }

    #[test]
    fn restored_record_reuse_survives_native_overlap() {
        use cmtraceopen_parser::unified_timeline::{
            has_reused_event_record_numbers, is_transport_projected,
        };

        let first = activity_event();
        let mut later = first.clone();
        later.timestamp_epoch = Some(2_000);
        let built = build(&[], &[first.clone(), later]);
        assert!(built.coverage_gaps.contains(&event_record_reuse_gap()));
        let mut restored: UnifiedTimeline =
            serde_json::from_str(&serde_json::to_string(&built).unwrap()).unwrap();
        append(&mut restored, &[], &[first]);
        let projected = restored
            .items
            .iter()
            .map(|item| &item.origin)
            .find(|origin| is_transport_projected(origin))
            .expect("restored row overlapping the native append");
        assert!(restored.coverage_gaps.contains(&event_record_reuse_gap()));
        assert!(has_reused_event_record_numbers([projected]));
    }

    #[test]
    fn restored_copy_cannot_corroborate_its_native_original() {
        use cmtraceopen_parser::unified_timeline::{correlate_origins, TimelineOrigin};

        let first = activity_event();
        let built = build(&[], &[first.clone(), first.clone(), first]);
        let restored: UnifiedTimeline =
            serde_json::from_str(&serde_json::to_string(&built).unwrap()).unwrap();
        let native = &built.items[0].origin;
        let native_copy = &built.items[1].origin;
        let copy = &restored.items[1].origin;
        assert!(matches!(
            copy,
            TimelineOrigin::Event { duplicate_of: Some(id), .. } if id == &origin_id(native)
        ));
        for (left, right) in [
            (native, copy),
            (native_copy, &restored.items[0].origin),
            (native_copy, &restored.items[2].origin),
        ] {
            for pair in [[left, right], [right, left]] {
                let (edges, gaps) = correlate_origins(pair);
                assert!(edges.is_empty(), "{edges:?}");
                assert!(!gaps.contains(&event_record_reuse_gap()));
            }
        }
        let mut competitor = copy.clone();
        if let TimelineOrigin::Event { event_id, .. } = &mut competitor {
            *event_id += 1;
        }
        let (edges, gaps) = correlate_origins([native, &competitor]);
        assert_eq!(edges.len(), 1);
        assert!(gaps.contains(&event_record_reuse_gap()));
    }

    #[test]
    fn restored_selection_keeps_the_only_selected_copy_as_a_competitor() {
        use cmtraceopen_parser::unified_timeline::correlate_origins;

        let a = activity_event();
        let mut b = a.clone();
        b.event_record_id += 1;
        b.timestamp_epoch = Some(2_000);
        let mut c = a.clone();
        c.event_record_id += 2;
        c.timestamp_epoch = Some(3_000);
        let built = build(&[], &[a.clone(), a, b, c]);
        let restored: UnifiedTimeline =
            serde_json::from_str(&serde_json::to_string(&built).unwrap()).unwrap();
        for timeline in [built, restored] {
            let selected = &timeline.items[1..];
            assert_eq!(selected[0].timestamp_ms, 1_000);
            let (edges, _) = correlate_origins(selected.iter().map(|item| &item.origin));
            assert_eq!(edges.len(), 3, "{edges:?}");
            assert!(edges
                .iter()
                .all(|edge| edge.strength == TimelineCorrelationStrength::Ambiguous));
        }
    }

    fn original_copy_and_peer() -> (UnifiedTimeline, UnifiedTimeline) {
        let a = activity_event();
        let mut b = a.clone();
        b.event_record_id += 1;
        b.timestamp_epoch = Some(2_000);
        let native = build(&[], &[a.clone(), a, b]);
        let restored = serde_json::from_str(&serde_json::to_string(&native).unwrap()).unwrap();
        (native, restored)
    }

    #[test]
    fn appending_a_copy_preserves_the_original_endpoint_across_id_length_boundaries() {
        use cmtraceopen_parser::unified_timeline::TimelineOrigin;

        for width in [37, 38] {
            let mut first = activity_event();
            first.source_label = "A".repeat(width);
            first.computer = "TESTHOST".into();
            first.channel = "Application".into();
            let mut peer = first.clone();
            peer.event_record_id += 1;
            peer.timestamp_epoch = Some(2_000);
            let mut timeline = build(&[], &[first.clone(), peer]);
            let original = origin_id(&timeline.items[0].origin);
            assert_eq!(original.len(), width + 60);
            assert_eq!(timeline.edges.len(), 1);
            let before = timeline.edges.clone();

            append(&mut timeline, &[], &[first]);
            assert_eq!(timeline.items.len(), 3);
            assert_eq!(timeline.edges, before, "source width {width}");
            assert!(timeline.items.iter().any(|item| matches!(
                &item.origin,
                TimelineOrigin::Event { duplicate_of: Some(id), .. } if id == &original
            )));
        }
    }

    #[test]
    fn merged_origin_keeps_compacted_session_competition_in_both_orders() {
        use cmtraceopen_parser::unified_timeline::{
            correlate_origins, TimelineCorrelationConfidence,
        };

        let mut a = activity_event();
        a.activity_id = None;
        let mut b = a.clone();
        b.device_id = Some("d".repeat(300));
        a.session_id = Some("s".repeat(300));
        let mut c = a.clone();
        c.event_record_id += 1;
        let mut d = a.clone();
        d.event_record_id += 2;
        let [a, b, c, d] = [a, b, c, d].map(|row| build(&[], &[row]).items.remove(0).origin);
        assert_eq!(origin_id(&a), origin_id(&b));
        let (pair, _) = correlate_origins([&c, &d]);
        assert_eq!(pair.len(), 1);
        assert_eq!(pair[0].strength, TimelineCorrelationStrength::Exact);
        for rows in [[&a, &b, &c, &d], [&b, &a, &c, &d]] {
            let (edges, _) = correlate_origins(rows);
            let edge = edges.iter().find(|e| e.id == pair[0].id).expect("C/D edge");
            assert_eq!(edge.strength, TimelineCorrelationStrength::Ambiguous);
            assert_eq!(edge.confidence, TimelineCorrelationConfidence::Unknown);
        }
    }

    #[test]
    fn compacted_related_activity_cites_only_the_matching_field() {
        use cmtraceopen_parser::unified_timeline::TimelineCorrelationKeyKind;

        let preview = format!("{}…[truncated:366cc5419687a304]", "s".repeat(225));
        let mut a = activity_event();
        a.related_activity_id = Some("s".repeat(300));
        a.activity_id = Some(preview.clone());
        let mut b = a.clone();
        b.event_record_id += 1;
        b.activity_id = None;
        let timeline = build(&[], &[a, b]);
        assert_eq!(timeline.edges.len(), 1);
        let edge = &timeline.edges[0];
        assert_eq!(edge.strength, TimelineCorrelationStrength::Exact);
        assert_eq!(edge.key.kind, TimelineCorrelationKeyKind::RelatedActivityId);
        assert_eq!(edge.key.value, preview);
        assert_eq!(edge.evidence.len(), 2);
        for item in &timeline.items {
            let id = origin_id(&item.origin);
            let evidence = edge.evidence.iter().find(|e| e.origin_id == id).unwrap();
            assert_eq!(evidence.field, "relatedActivityId");
            assert_eq!(evidence.value, preview);
        }
    }

    #[test]
    fn mixed_originals_with_one_digest_cannot_prove_a_unique_partner() {
        use cmtraceopen_parser::unified_timeline::{
            correlate_origins, correlate_origins_with_omissions, event_copy_key,
            TimelineCorrelationConfidence,
        };

        let (native, _) = original_copy_and_peer();
        let original = &native.items[0].origin;
        let copy = &native.items[1].origin;
        let peer = &native.items[2].origin;
        let mut changed = activity_event();
        changed.thread_id = Some(4321);
        let separate = build(&[], &[changed]);
        let restored: UnifiedTimeline =
            serde_json::from_str(&serde_json::to_string(&separate).unwrap()).unwrap();
        let competitor = &restored.items[0].origin;
        assert_eq!(origin_id(original), origin_id(competitor));
        assert!(event_copy_key(original) == event_copy_key(competitor));

        let (confirmed, _) = correlate_origins([original, copy, peer]);
        assert_eq!(confirmed.len(), 1);
        assert_eq!(confirmed[0].strength, TimelineCorrelationStrength::Exact);
        for (edges, _) in [
            correlate_origins_with_omissions([original, peer], [competitor]),
            correlate_origins([original, peer, competitor]),
            correlate_origins([competitor, peer, original]),
            correlate_origins([copy, original, peer, competitor]),
            correlate_origins_with_omissions([original, copy, peer], [competitor]),
        ] {
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].id, confirmed[0].id);
            assert_eq!(edges[0].strength, TimelineCorrelationStrength::Ambiguous);
            assert_eq!(edges[0].confidence, TimelineCorrelationConfidence::Unknown);
        }
    }

    #[test]
    fn copy_only_selection_preserves_the_same_endpoint_in_both_orders() {
        use cmtraceopen_parser::unified_timeline::correlate_origins;

        let (mut native, _) = original_copy_and_peer();
        append(&mut native, &[], &[activity_event()]);
        let restored: UnifiedTimeline =
            serde_json::from_str(&serde_json::to_string(&native).unwrap()).unwrap();
        for timeline in [native, restored] {
            let first = &timeline.items[1].origin;
            let second = &timeline.items[2].origin;
            let peer = &timeline.items[3].origin;
            assert_ne!(origin_id(first), origin_id(second));
            let expected = correlate_origins([first, peer]);
            assert_eq!(expected.0.len(), 1);
            assert_eq!(expected.0[0].strength, TimelineCorrelationStrength::Exact);
            for rows in [[first, second, peer], [second, first, peer]] {
                assert_eq!(correlate_origins(rows), expected);
            }
        }
    }

    #[test]
    fn copy_only_append_keeps_the_endpoint_across_id_length_boundaries() {
        use cmtraceopen_parser::unified_timeline::correlate_origins;

        let mut first = activity_event();
        first.source_label = "A".repeat(37);
        first.computer = "TESTHOST".into();
        first.channel = "Application".into();
        let mut rows = vec![first.clone(); 11];
        let mut peer = first.clone();
        peer.event_record_id += 1;
        peer.timestamp_epoch = Some(2_000);
        rows.push(peer);
        let mut native = build(&[], &rows);
        native.items.retain(|item| {
            let id = origin_id(&item.origin);
            item.timestamp_ms == 2_000 || id.ends_with("-1") || id.ends_with("-10")
        });
        assert_eq!(native.items.len(), 3);
        let (edges, gaps) = correlate_origins(native.items.iter().map(|item| &item.origin));
        assert_eq!(edges.len(), 1);
        assert_eq!(
            edges,
            correlate_origins(native.items.iter().filter_map(|item| {
                (!origin_id(&item.origin).ends_with("-10")).then_some(&item.origin)
            }))
            .0
        );
        native.edges = edges.clone();
        native.coverage_gaps = gaps;
        let restored: UnifiedTimeline =
            serde_json::from_str(&serde_json::to_string(&native).unwrap()).unwrap();
        let mut unrelated = first;
        unrelated.event_record_id += 2;
        unrelated.timestamp_epoch = Some(3_000);
        unrelated.activity_id = Some("{second-activity}".into());
        let after = [native, restored].map(|mut timeline| {
            append(&mut timeline, &[], std::slice::from_ref(&unrelated));
            timeline.edges
        });
        assert_eq!(after, [edges.clone(), edges]);
    }

    #[test]
    fn native_copy_order_preserves_the_selected_original_endpoint() {
        use cmtraceopen_parser::unified_timeline::correlate_origins;

        let (native, restored) = original_copy_and_peer();
        let copy = &native.items[1].origin;
        let peer = &native.items[2].origin;
        for original in [&native.items[0].origin, &restored.items[0].origin] {
            let expected = correlate_origins([original, peer]);
            assert_eq!(expected.0.len(), 1);
            for rows in [[original, copy, peer], [copy, original, peer]] {
                assert_eq!(correlate_origins(rows), expected);
            }
        }
    }

    #[test]
    fn mixed_copy_selection_preserves_the_restored_omission() {
        use cmtraceopen_parser::unified_timeline::{
            correlate_timeline, TimelineCorrelationConfidence, TimelineOmission,
        };

        let (mut native, restored) = original_copy_and_peer();
        append(&mut native, &[], &[activity_event()]);
        let rows = &mut native.items[1..];
        rows[0] = restored.items[1].clone();
        rows[0].omission = Some(TimelineOmission::MissingPeer);
        for _ in 0..2 {
            let (edges, gaps) = correlate_timeline(rows, &[]);
            assert_eq!(edges.len(), 1);
            let edge = &edges[0];
            assert_eq!(edge.strength, TimelineCorrelationStrength::Ambiguous);
            assert_eq!(edge.confidence, TimelineCorrelationConfidence::Unknown);
            let gap = edge.coverage.gap.as_ref().expect("omitted peer");
            assert_eq!(gap.source, edge.from_id);
            assert!(gaps.contains(gap));
            rows.swap(0, 1);
        }
    }

    #[test]
    fn native_copy_order_preserves_reuse_discovered_after_append() {
        use cmtraceopen_parser::unified_timeline::{
            correlate_origins, correlate_origins_with_omissions, has_reused_event_record_numbers,
        };

        let (before, restored_before) = original_copy_and_peer();
        let mut after = before.clone();
        let mut later = activity_event();
        later.timestamp_epoch = Some(3_000);
        append(&mut after, &[], &[later]);
        let restored: UnifiedTimeline =
            serde_json::from_str(&serde_json::to_string(&after).unwrap()).unwrap();

        let old_copy = &before.items[1].origin;
        let new_copy = &after.items[1].origin;
        let original = &restored.items[0].origin;
        let peer = &after.items[2].origin;
        assert_eq!(origin_id(old_copy), origin_id(new_copy));
        assert!(!has_reused_event_record_numbers([old_copy]));
        assert!(has_reused_event_record_numbers([new_copy]));
        let expected = correlate_origins([original, peer]);
        assert_eq!(expected.0.len(), 1);
        assert!(expected.1.contains(&event_record_reuse_gap()));
        for copies in [[new_copy, old_copy], [old_copy, new_copy]] {
            let result = correlate_origins(copies.into_iter().chain([original, peer]));
            assert_eq!(result, expected);
        }
        let old_restored = &restored_before.items[0].origin;
        for rows in [[old_restored, new_copy], [new_copy, old_restored]] {
            let (edges, gaps) = correlate_origins(rows);
            assert!(
                edges.is_empty(),
                "a restored event cannot corroborate its own native copy"
            );
            assert!(gaps.contains(&event_record_reuse_gap()));
        }
        let original_before_reuse = &before.items[0].origin;
        assert_eq!(
            correlate_origins_with_omissions([original_before_reuse, peer], [new_copy]),
            expected
        );
        for rows in [
            [original_before_reuse, new_copy, peer],
            [new_copy, original_before_reuse, peer],
        ] {
            assert_eq!(correlate_origins(rows), expected);
        }
    }

    #[test]
    fn appending_unrelated_events_preserves_an_omitted_peer_gap() {
        check_omitted_peer_after_append(false);
    }

    #[test]
    fn appending_with_process_gaps_preserves_an_omitted_peer_gap() {
        check_omitted_peer_after_append(true);
    }

    fn check_omitted_peer_after_append(with_process_gaps: bool) {
        use cmtraceopen_parser::unified_timeline::{
            correlate_origins_with_omissions, TimelineCorrelationConfidence,
        };

        let mut rows = vec![activity_event(); 5];
        for (index, row) in rows.iter_mut().enumerate() {
            row.event_record_id += index as u64;
            if index >= 3 {
                row.activity_id = Some("{second-activity}".into());
            }
        }
        if with_process_gaps {
            for row in &mut rows[..2] {
                row.process_start_time = Some("invalid".into());
            }
        }
        let mut partial = build(&[], &rows[..3]);
        let omitted = partial.items.pop().unwrap();
        (partial.edges, partial.coverage_gaps) = correlate_origins_with_omissions(
            partial.items.iter().map(|item| &item.origin),
            [&omitted.origin],
        );
        assert_eq!(partial.edges.len(), 1);
        let prior = partial.edges[0].clone();
        assert_eq!(prior.strength, TimelineCorrelationStrength::Ambiguous);
        let gap = prior.coverage.gap.as_ref().expect("omitted peer");
        assert!(partial.coverage_gaps.contains(gap));
        let prior_gaps = partial.coverage_gaps.clone();
        if with_process_gaps {
            assert_eq!(
                prior_gaps
                    .iter()
                    .filter(|g| g.reason.contains("process"))
                    .count(),
                2,
                "{prior_gaps:?}"
            );
        }

        let control = build(&[], &rows[3..]);
        assert_eq!(control.edges.len(), 1);
        assert_eq!(
            control.edges[0].strength,
            TimelineCorrelationStrength::Exact
        );
        assert!(control.edges[0].coverage.gap.is_none());
        let restored: UnifiedTimeline =
            serde_json::from_str(&serde_json::to_string(&partial).unwrap()).unwrap();
        for mut selected in [partial, restored] {
            append(&mut selected, &[], &rows[3..]);
            assert_eq!(selected.edges.len(), 2);
            assert!(selected.edges.contains(&control.edges[0]));
            let edge = selected.edges.iter().find(|e| e.id == prior.id).unwrap();
            assert_eq!(edge.strength, TimelineCorrelationStrength::Ambiguous);
            assert_eq!(edge.confidence, TimelineCorrelationConfidence::Unknown);
            assert_eq!(edge.coverage, prior.coverage);
            assert!(selected.coverage_gaps.contains(gap));
            for prior_gap in &prior_gaps {
                assert!(selected.coverage_gaps.contains(prior_gap), "{prior_gap:?}");
            }
        }
    }

    #[test]
    fn omitted_peer_survives_when_admitted_and_displaced_warnings_exceed_the_projection() {
        use cmtraceopen_parser::unified_timeline::{
            TimelineCorrelationConfidence, MAX_CORRELATION_GAPS, MAX_TIMELINE_CORRELATION_ORIGINS,
        };

        let batch = |count, start, time| {
            let mut rows = vec![activity_event(); count];
            for (index, row) in rows.iter_mut().enumerate() {
                row.event_record_id = start + index as u64;
                row.timestamp_epoch = Some(time);
            }
            rows
        };
        let limit = MAX_TIMELINE_CORRELATION_ORIGINS;
        let mut timeline = build(&[], &batch(limit + 1, 200_000, 1_000));
        let survivor = origin_id(&timeline.items[limit - 1].origin);
        assert!(timeline.edges.is_empty());
        append(
            &mut timeline,
            &[],
            &batch(MAX_CORRELATION_GAPS, 100_000, 500),
        );
        assert!(timeline.edges.is_empty());
        assert!(timeline.coverage_gaps.len() <= MAX_CORRELATION_GAPS + 1);
        timeline
            .items
            .retain(|item| origin_id(&item.origin) == survivor);
        assert_eq!(timeline.items.len(), 1);
        let mut restored: UnifiedTimeline =
            serde_json::from_str(&serde_json::to_string(&timeline).unwrap()).unwrap();
        append(&mut restored, &[], &batch(1, 300_000, 2_000));
        assert_eq!(restored.edges.len(), 1);
        let edge = &restored.edges[0];
        assert_eq!(edge.strength, TimelineCorrelationStrength::Ambiguous);
        assert_eq!(edge.confidence, TimelineCorrelationConfidence::Unknown);
        assert_eq!(edge.coverage.gap.as_ref().unwrap().source, survivor);
    }

    #[test]
    fn surviving_omission_outlives_temporary_projection_displacement() {
        use cmtraceopen_parser::unified_timeline::{
            correlate_origins_with_omissions, TimelineCorrelationConfidence,
            MAX_TIMELINE_CORRELATION_ORIGINS,
        };

        let mut rows = vec![activity_event(); 4];
        for (index, row) in rows.iter_mut().enumerate() {
            row.event_record_id += index as u64;
        }
        let mut timeline = build(&[], &rows[..3]);
        let omitted = timeline.items.pop().unwrap();
        (timeline.edges, timeline.coverage_gaps) = correlate_origins_with_omissions(
            timeline.items.iter().map(|item| &item.origin),
            [&omitted.origin],
        );
        let survivor = timeline.edges[0]
            .coverage
            .gap
            .as_ref()
            .unwrap()
            .source
            .clone();
        timeline
            .items
            .retain(|item| origin_id(&item.origin) == survivor);
        assert_eq!(timeline.items.len(), 1);

        // Earlier unrelated records displace the survivor without removing it.
        let mut noise = vec![activity_event(); MAX_TIMELINE_CORRELATION_ORIGINS];
        for (index, row) in noise.iter_mut().enumerate() {
            row.timestamp_epoch = Some(500);
            row.event_record_id = 100_000 + index as u64;
            row.activity_id = Some(format!("noise-{index}"));
        }
        append(&mut timeline, &[], &noise);
        assert!(timeline.edges.is_empty());
        assert_eq!(origin_id(&timeline.items.last().unwrap().origin), survivor);
        timeline
            .items
            .retain(|item| origin_id(&item.origin) == survivor);
        let mut restored: UnifiedTimeline =
            serde_json::from_str(&serde_json::to_string(&timeline).unwrap()).unwrap();
        append(&mut restored, &[], &rows[3..]);
        assert_eq!(restored.edges.len(), 1);
        let edge = &restored.edges[0];
        assert_eq!(edge.strength, TimelineCorrelationStrength::Ambiguous);
        assert_eq!(edge.confidence, TimelineCorrelationConfidence::Unknown);
        assert_eq!(edge.coverage.gap.as_ref().unwrap().source, survivor);
    }

    #[test]
    fn appending_at_the_gap_limit_preserves_an_omitted_peer_gap() {
        check_gap_limit_on_append(false);
    }

    #[test]
    fn appending_at_the_omission_limit_preserves_an_omitted_peer_gap() {
        check_gap_limit_on_append(true);
    }

    fn check_gap_limit_on_append(fill_with_omissions: bool) {
        use cmtraceopen_parser::unified_timeline::{
            correlate_origins_with_omissions, TimelineCorrelationConfidence, MAX_CORRELATION_GAPS,
        };

        let mut rows = vec![activity_event(); 5];
        for (index, row) in rows.iter_mut().enumerate() {
            row.event_record_id += index as u64;
            if index >= 3 {
                row.activity_id = Some("{second-activity}".into());
            }
        }
        if fill_with_omissions {
            rows[0].process_start_time = Some("invalid".into());
            rows[2].user_id = Some("shared".into());
        }
        let mut partial = build(&[], &rows[..3]);
        let omitted = partial.items.pop().unwrap();
        // AAAA sorts before Live. The oversized user group emits no edges.
        let mut noise = vec![activity_event(); MAX_CORRELATION_GAPS - 1];
        for (index, row) in noise.iter_mut().enumerate() {
            row.event_record_id += (rows.len() + index) as u64;
            row.source_label = "AAAA".into();
            row.activity_id = None;
            if fill_with_omissions {
                row.user_id = Some("shared".into());
            } else {
                row.process_start_time = Some("invalid".into());
            }
        }
        partial.items.extend(build(&[], &noise).items);
        (partial.edges, partial.coverage_gaps) = correlate_origins_with_omissions(
            partial.items.iter().map(|item| &item.origin),
            [&omitted.origin],
        );
        assert_eq!(partial.coverage_gaps.len(), MAX_CORRELATION_GAPS);
        assert_eq!(partial.edges.len(), 1);
        let prior = partial.edges[0].clone();
        assert_eq!(prior.strength, TimelineCorrelationStrength::Ambiguous);
        assert_eq!(prior.confidence, TimelineCorrelationConfidence::Unknown);
        assert!(prior.coverage.gap.is_some());

        let control = build(&[], &rows[3..]);
        assert_eq!(control.edges.len(), 1);
        assert_eq!(
            control.edges[0].strength,
            TimelineCorrelationStrength::Exact
        );
        let restored: UnifiedTimeline =
            serde_json::from_str(&serde_json::to_string(&partial).unwrap()).unwrap();
        if fill_with_omissions {
            let cited = &prior.coverage.gap.as_ref().unwrap().source;
            let survivor = if cited == &prior.from_id {
                prior.to_id.as_ref().unwrap()
            } else {
                &prior.from_id
            };
            let mut fresh = activity_event();
            fresh.event_record_id += 10_000;
            for (original, restore_between_appends) in [(&partial, false), (&restored, true)] {
                let mut selected = original.clone();
                selected
                    .items
                    .retain(|item| origin_id(&item.origin) == *survivor);
                assert_eq!(selected.items.len(), 1);
                append(&mut selected, &[], std::slice::from_ref(&fresh));
                assert_eq!(selected.edges.len(), 1);
                let edge = &selected.edges[0];
                assert_eq!(edge.strength, TimelineCorrelationStrength::Ambiguous);
                assert_eq!(edge.confidence, TimelineCorrelationConfidence::Unknown);
                assert_eq!(&edge.coverage.gap.as_ref().unwrap().source, survivor);
                assert!(selected.coverage_gaps.len() <= MAX_CORRELATION_GAPS);

                let mut staged = original.clone();
                staged
                    .items
                    .retain(|item| origin_id(&item.origin) != *cited);
                assert_eq!(staged.items.len(), MAX_CORRELATION_GAPS);
                append(&mut staged, &[], &rows[3..]);
                assert_eq!(staged.edges, control.edges);
                assert_eq!(staged.coverage_gaps.len(), MAX_CORRELATION_GAPS);
                if restore_between_appends {
                    staged =
                        serde_json::from_str(&serde_json::to_string(&staged).unwrap()).unwrap();
                }
                append(&mut staged, &[], std::slice::from_ref(&fresh));
                assert_eq!(staged.edges.len(), 2);
                assert!(staged.edges.contains(&control.edges[0]));
                let edge = staged
                    .edges
                    .iter()
                    .find(|edge| edge.id != control.edges[0].id)
                    .unwrap();
                assert_eq!(edge.strength, TimelineCorrelationStrength::Ambiguous);
                assert_eq!(edge.confidence, TimelineCorrelationConfidence::Unknown);
                assert_eq!(&edge.coverage.gap.as_ref().unwrap().source, survivor);
                assert!(staged.coverage_gaps.len() <= MAX_CORRELATION_GAPS);
            }
        }
        for mut selected in [partial, restored] {
            append(&mut selected, &[], &rows[3..]);
            assert_eq!(selected.edges.len(), 2);
            assert!(selected.edges.contains(&control.edges[0]));
            let edge = selected.edges.iter().find(|e| e.id == prior.id).unwrap();
            assert_eq!(edge.strength, TimelineCorrelationStrength::Ambiguous);
            assert_eq!(edge.confidence, TimelineCorrelationConfidence::Unknown);
            assert_eq!(edge.coverage, prior.coverage);
            assert!(selected.coverage_gaps.len() <= MAX_CORRELATION_GAPS);
        }
    }

    #[test]
    fn restored_omission_survives_successive_copy_selections() {
        use cmtraceopen_parser::unified_timeline::{
            correlate_origins_with_omissions, TimelineCorrelationConfidence, TimelineOrigin,
        };

        let mut timeline = build(&[], &vec![activity_event(); 3]);
        let mut peer = activity_event();
        peer.event_record_id += 1;
        let omitted = build(&[], std::slice::from_ref(&peer));
        (timeline.edges, timeline.coverage_gaps) = correlate_origins_with_omissions(
            timeline.items.iter().map(|item| &item.origin),
            [&omitted.items[0].origin],
        );
        assert_eq!(timeline.coverage_gaps.len(), 1);
        let mut unrelated = activity_event();
        unrelated.event_record_id += 2;
        unrelated.activity_id = Some("{other}".into());
        append(&mut timeline, &[], std::slice::from_ref(&unrelated));
        let mut restored: UnifiedTimeline =
            serde_json::from_str(&serde_json::to_string(&timeline).unwrap()).unwrap();
        restored.items.retain(|item| {
            matches!(
                &item.origin,
                TimelineOrigin::Event {
                    duplicate_of: Some(_),
                    ..
                }
            )
        });
        assert_eq!(restored.items.len(), 2);
        assert!(restored.items.iter().all(|item| item.omission.is_some()));
        unrelated.event_record_id += 1;
        append(&mut restored, &[], &[unrelated]);
        for copy in restored.items.iter().filter(|item| {
            matches!(
                &item.origin,
                TimelineOrigin::Event {
                    duplicate_of: Some(_),
                    ..
                }
            )
        }) {
            let mut selected = restored.clone();
            selected.items = vec![copy.clone()];
            peer.event_record_id += 10;
            append(&mut selected, &[], std::slice::from_ref(&peer));
            assert_eq!(selected.edges.len(), 1);
            assert_eq!(
                selected.edges[0].strength,
                TimelineCorrelationStrength::Ambiguous
            );
            assert_eq!(
                selected.edges[0].confidence,
                TimelineCorrelationConfidence::Unknown
            );
        }
    }

    fn restored_rows(rows: &[EvtxRecord]) -> UnifiedTimeline {
        serde_json::from_str(&serde_json::to_string(&build(&[], rows)).unwrap()).unwrap()
    }

    fn assert_no_exact_match(pair: &UnifiedTimeline) {
        use cmtraceopen_parser::unified_timeline::TimelineCorrelationConfidence;

        assert!(
            pair.edges
                .iter()
                .all(|edge| edge.strength != TimelineCorrelationStrength::Exact
                    && edge.confidence != TimelineCorrelationConfidence::High),
            "{:?}",
            pair.edges
        );
    }

    fn check_restored_competitor(
        competitor: cmtraceopen_parser::unified_timeline::TimelineItem,
    ) -> UnifiedTimeline {
        use cmtraceopen_parser::unified_timeline::correlate_timeline;

        let mut peer = activity_event();
        peer.event_record_id += 1;
        let mut pair = restored_rows(&[activity_event(), peer]);
        assert_eq!(pair.edges[0].strength, TimelineCorrelationStrength::Exact);
        pair.items.push(competitor);
        (pair.edges, pair.coverage_gaps) = correlate_timeline(&pair.items, &pair.unplaced);
        assert_no_exact_match(&pair);
        pair
    }

    #[test]
    fn direct_correlation_distinguishes_separately_restored_times() {
        let mut later = activity_event();
        later.timestamp_epoch = Some(2_000);
        check_restored_competitor(restored_rows(&[later]).items.remove(0));
    }

    #[test]
    fn unrelated_append_preserves_restored_time_conflict() {
        let mut later = activity_event();
        later.timestamp_epoch = Some(2_000);
        let mut pair = check_restored_competitor(restored_rows(&[later]).items.remove(0));
        let mut unrelated = activity_event();
        unrelated.event_record_id += 2;
        unrelated.timestamp_epoch = Some(3_000);
        unrelated.activity_id = Some("{second-activity}".into());
        append(&mut pair, &[], &[unrelated]);
        assert_no_exact_match(&pair);
    }

    #[test]
    fn restored_copy_link_cannot_hide_a_conflicting_time() {
        use cmtraceopen_parser::unified_timeline::TimelineOrigin;

        let mut later = activity_event();
        later.timestamp_epoch = Some(2_000);
        let mut snapshot = restored_rows(&[later.clone(), later]);
        let copy = snapshot.items.remove(1);
        assert!(matches!(
            &copy.origin,
            TimelineOrigin::Event { stable_id, duplicate_of: Some(id), .. }
                if id == &origin_id(&snapshot.items[0].origin) && stable_id != id
        ));
        check_restored_competitor(copy);
    }

    #[test]
    fn direct_correlation_distinguishes_restored_severity_at_same_time() {
        use app_lib::event_log::models::EvtxLevel;
        use cmtraceopen_parser::unified_timeline::TimelineSeverity;

        let mut other = activity_event();
        other.level = EvtxLevel::Error;
        let restored = restored_rows(&[other]).items.remove(0);
        assert_eq!(restored.severity, TimelineSeverity::Error);
        check_restored_competitor(restored);
    }

    #[test]
    fn restored_retained_messages_distinguish_same_time_originals() {
        let mut other = activity_event();
        other.message = "second record".into();
        let mut pair = check_restored_competitor(restored_rows(&[other]).items.remove(0));
        append(&mut pair, &[], &[]);
        assert_no_exact_match(&pair);
    }

    #[test]
    fn dropped_restored_copy_still_occupies_its_navigation_id() {
        use cmtraceopen_parser::unified_timeline::{correlate_origins, correlate_timeline};

        let mut later = activity_event();
        later.timestamp_epoch = Some(2_000);
        later.activity_id = Some("{second-activity}".into());
        let mut peer = later.clone();
        peer.event_record_id += 1;
        peer.timestamp_epoch = Some(3_000);
        let second = restored_rows(&[activity_event(), later, peer]);
        assert_eq!(second.edges[0].strength, TimelineCorrelationStrength::Exact);
        let endpoint = origin_id(&second.items[1].origin);
        for timestamp in [Some(1_000), None] {
            let mut first = activity_event();
            first.timestamp_epoch = timestamp;
            let mut combined = restored_rows(&[first.clone(), first]);
            let copy = if timestamp.is_some() {
                &combined.items[1].origin
            } else {
                &combined.unplaced[1].origin
            };
            assert_eq!(origin_id(copy), endpoint);
            combined.items.extend_from_slice(&second.items[1..]);
            (combined.edges, combined.coverage_gaps) =
                correlate_timeline(&combined.items, &combined.unplaced);
            assert_no_exact_match(&combined);
            let origins = combined
                .items
                .iter()
                .map(|item| &item.origin)
                .chain(combined.unplaced.iter().map(|item| &item.origin));
            (combined.edges, combined.coverage_gaps) = correlate_origins(origins);
            assert_no_exact_match(&combined);
            append(&mut combined, &[], &[]);
            assert_no_exact_match(&combined);
        }
    }

    #[test]
    fn restored_activity_pair_survives_distinct_record_reuse() {
        let mut peer = activity_event();
        peer.event_record_id += 1;
        let mut later = activity_event();
        later.timestamp_epoch = Some(2_000);
        later.activity_id = Some("{second-activity}".into());
        let rows = [activity_event(), peer, later];
        let together = build(&[], &rows);
        assert_eq!(together.edges.len(), 1);
        assert_eq!(
            together.edges[0].strength,
            TimelineCorrelationStrength::Exact
        );
        let mut restored = restored_rows(&rows[..2]);
        assert_eq!(restored.edges, together.edges);
        append(&mut restored, &[], &rows[2..]);
        assert!(restored.coverage_gaps.contains(&event_record_reuse_gap()));
        assert_eq!(restored.edges, together.edges);
    }

    #[test]
    fn restored_omission_survives_direct_row_correlation() {
        use cmtraceopen_parser::unified_timeline::{
            correlate_timeline, TimelineCorrelationConfidence, TimelineOmission,
        };

        let mut peer = activity_event();
        peer.event_record_id += 1;
        let mut timeline = build(&[], &[activity_event(), peer]);
        assert_eq!(
            timeline.edges[0].strength,
            TimelineCorrelationStrength::Exact
        );
        timeline.items[0].omission = Some(TimelineOmission::MissingPeer);
        let restored: UnifiedTimeline =
            serde_json::from_str(&serde_json::to_string(&timeline).unwrap()).unwrap();
        let (edges, _) = correlate_timeline(&restored.items, &restored.unplaced);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].strength, TimelineCorrelationStrength::Ambiguous);
        assert_eq!(edges[0].confidence, TimelineCorrelationConfidence::Unknown);
    }

    #[test]
    fn copy_only_append_preserves_omitted_peer_gaps_from_originals() {
        use cmtraceopen_parser::unified_timeline::{
            correlate_origins_with_omissions, TimelineCorrelationConfidence, TimelineOrigin,
        };

        let mut rows = vec![activity_event(); 4];
        for (index, row) in rows.iter_mut().enumerate() {
            row.event_record_id += index as u64;
        }
        rows[3].activity_id = Some("{second-activity}".into());
        let mut partial = build(
            &[],
            &[
                rows[0].clone(),
                rows[0].clone(),
                rows[1].clone(),
                rows[1].clone(),
            ],
        );
        let omitted = build(&[], &rows[2..3]);
        let correlate = |timeline: &UnifiedTimeline| {
            correlate_origins_with_omissions(
                timeline.items.iter().map(|item| &item.origin),
                [&omitted.items[0].origin],
            )
        };
        (partial.edges, partial.coverage_gaps) = correlate(&partial);
        assert_eq!(partial.coverage_gaps.len(), 2);
        partial.items.retain(|item| {
            matches!(
                &item.origin,
                TimelineOrigin::Event {
                    duplicate_of: Some(_),
                    ..
                }
            )
        });
        assert_eq!(partial.items.len(), 2);
        let expected = correlate(&partial);
        assert_eq!(expected.0.len(), 1);
        assert_eq!(
            expected.0[0].strength,
            TimelineCorrelationStrength::Ambiguous
        );
        assert_eq!(
            expected.0[0].confidence,
            TimelineCorrelationConfidence::Unknown
        );
        assert_eq!(expected.1.len(), 2);
        assert_ne!(expected.1, partial.coverage_gaps);

        let restored: UnifiedTimeline =
            serde_json::from_str(&serde_json::to_string(&partial).unwrap()).unwrap();
        let after = [partial, restored].map(|mut selected| {
            append(&mut selected, &[], &rows[3..]);
            (selected.edges, selected.coverage_gaps)
        });
        assert_eq!(after, [expected.clone(), expected]);
    }

    #[test]
    fn empty_append_refreshes_restored_copy_and_peer_endpoints() {
        let (_, mut selected) = original_copy_and_peer();
        let removed = origin_id(&selected.items.remove(0).origin);
        let mut retained = [0, 1].map(|index| origin_id(&selected.items[index].origin));
        assert!(!retained.contains(&removed));
        retained.sort_unstable();

        append(&mut selected, &[], &[]);

        assert_eq!(selected.edges.len(), 1);
        let edge = &selected.edges[0];
        assert_eq!(edge.strength, TimelineCorrelationStrength::Exact);
        let mut endpoints = [edge.from_id.as_str(), edge.to_id.as_deref().unwrap()];
        endpoints.sort_unstable();
        assert_eq!(endpoints, retained.each_ref().map(String::as_str));
        assert!(edge.candidate_ids.is_empty());
        assert_eq!(edge.evidence.len(), 2);
        for id in retained {
            assert!(edge.evidence.iter().any(|e| e.origin_id == id));
        }
    }

    #[test]
    fn restored_copy_remains_a_competitor_after_append() {
        let (_, mut selected) = original_copy_and_peer();
        selected.items.remove(0);
        let mut c = activity_event();
        c.event_record_id += 2;
        c.timestamp_epoch = Some(3_000);
        append(&mut selected, &[], &[c]);
        assert_eq!(selected.items.len(), 3);
        assert_eq!(selected.edges.len(), 3, "{:?}", selected.edges);
        assert!(selected
            .edges
            .iter()
            .all(|edge| edge.strength == TimelineCorrelationStrength::Ambiguous));
    }

    #[test]
    fn restored_copy_and_native_original_are_not_omitted_competitors() {
        use cmtraceopen_parser::unified_timeline::correlate_origins_with_omissions;

        let (native, restored) = original_copy_and_peer();
        let original = &native.items[0].origin;
        let copy = &restored.items[1].origin;
        let peer = &restored.items[2].origin;
        for (retained, omitted) in [(original, copy), (copy, original)] {
            let (edges, gaps) = correlate_origins_with_omissions([retained, peer], [omitted]);
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].strength, TimelineCorrelationStrength::Exact);
            assert!(edges[0].coverage.gap.is_none());
            assert!(gaps.is_empty(), "{gaps:?}");
        }
    }

    #[test]
    fn restored_copy_keeps_a_distinct_id_after_same_record_append() {
        let (native, restored) = original_copy_and_peer();
        for mut selected in [native, restored] {
            selected.items.remove(0);
            let copy_id = origin_id(&selected.items[0].origin);
            let mut later = activity_event();
            later.timestamp_epoch = Some(3_000);
            append(&mut selected, &[], &[later]);
            assert_eq!(selected.items.len(), 3);
            assert_eq!(origin_id(&selected.items[0].origin), copy_id);
            assert_ne!(origin_id(&selected.items[2].origin), copy_id);
            assert!(selected
                .edges
                .iter()
                .all(|edge| edge.strength != TimelineCorrelationStrength::Exact));
        }
    }

    #[test]
    fn restored_omission_stays_with_the_marked_activity_when_copy_links_conflict() {
        use cmtraceopen_parser::unified_timeline::{
            correlate_timeline, TimelineCorrelationConfidence, TimelineOmission, TimelineOrigin,
        };

        for marked in [1, 0] {
            let (_, mut selected) = original_copy_and_peer();
            if let TimelineOrigin::Event { activity_id, .. } = &mut selected.items[0].origin {
                *activity_id = Some("{second-activity}".into());
            }
            selected.items[marked].omission = Some(TimelineOmission::MissingPeer);
            let (direct, _) = correlate_timeline(&selected.items, &selected.unplaced);
            let mut unrelated = activity_event();
            unrelated.activity_id = Some("{unrelated}".into());
            unrelated.event_record_id += 100;
            unrelated.timestamp_epoch = Some(4_000);
            append(&mut selected, &[], &[unrelated]);
            for edges in [&direct, &selected.edges] {
                assert_eq!(edges.len(), 1);
                if marked == 1 {
                    assert_eq!(edges[0].strength, TimelineCorrelationStrength::Ambiguous);
                    assert_eq!(edges[0].confidence, TimelineCorrelationConfidence::Unknown);
                } else {
                    assert_eq!(edges[0].strength, TimelineCorrelationStrength::Exact);
                }
            }
            assert_eq!(
                selected.items[marked].omission,
                Some(TimelineOmission::MissingPeer)
            );
            assert_eq!(selected.items[1 - marked].omission, None);
        }
    }

    #[test]
    fn restored_copy_with_conflicting_activity_remains_a_competitor() {
        use cmtraceopen_parser::unified_timeline::TimelineOrigin;

        let (_, mut selected) = original_copy_and_peer();
        selected.items.truncate(2);
        if let TimelineOrigin::Event { activity_id, .. } = &mut selected.items[0].origin {
            *activity_id = Some("{second-activity}".into());
        }
        let mut b = activity_event();
        b.event_record_id += 1;
        b.timestamp_epoch = Some(2_000);
        let mut c = b.clone();
        c.event_record_id += 1;
        c.timestamp_epoch = Some(3_000);
        append(&mut selected, &[], &[b, c]);
        assert_eq!(selected.edges.len(), 3, "{:?}", selected.edges);
        assert!(selected
            .edges
            .iter()
            .all(|edge| edge.strength == TimelineCorrelationStrength::Ambiguous));
    }

    fn both(rows: &[EvtxRecord]) -> [UnifiedTimeline; 2] {
        let mut split = build(&[], &rows[..1]);
        append(&mut split, &[], &rows[1..]);
        [build(&[], rows), split]
    }

    fn competing(change: impl FnOnce(&mut EvtxRecord)) {
        let first = activity_event();
        let mut second = first.clone();
        change(&mut second);
        let mut peer = first.clone();
        peer.event_record_id += 1;
        for timeline in both(&[first, second, peer]) {
            assert_eq!(timeline.items.len(), 3);
            assert!(timeline.coverage_gaps.contains(&event_record_reuse_gap()));
            assert_eq!(timeline.edges.len(), 3, "{:?}", timeline.edges);
            assert!(timeline
                .edges
                .iter()
                .all(|edge| edge.strength == TimelineCorrelationStrength::Ambiguous));
        }
    }

    #[test]
    fn different_thread() {
        competing(|row| row.thread_id = Some(4321));
    }

    #[test]
    fn different_payload() {
        competing(|row| {
            row.event_data.push(EvtxField {
                name: "PayloadData1".into(),
                value: "other-secret".into(),
            });
        });
    }

    #[test]
    fn different_xml() {
        competing(|row| {
            row.raw_xml =
                "<Event><System><EventRecordID>1234</EventRecordID></System></Event>".into();
        });
    }

    #[test]
    fn different_timestamp_text_at_same_millisecond() {
        competing(|row| row.timestamp = "1970-01-01T00:00:01.000Z".into());
    }

    fn copies(first: EvtxRecord, second: EvtxRecord) {
        for timeline in both(&[first, second]) {
            assert_eq!(timeline.items.len(), 2);
            assert_ne!(
                origin_id(&timeline.items[0].origin),
                origin_id(&timeline.items[1].origin)
            );
            assert!(timeline.edges.is_empty());
            assert!(!timeline.coverage_gaps.contains(&event_record_reuse_gap()));
        }
    }

    #[test]
    fn relative_source_case_survives_a_separator_beyond_the_preview() {
        use cmtraceopen_parser::unified_timeline::TimelineOrigin;

        for (separator, reused) in [('/', false), ('\\', true)] {
            let mut first = activity_event();
            first.source_label = format!("{}{separator}long-recording.evtx", "A".repeat(240));
            let mut later = first.clone();
            later.source_label = first.source_label.to_ascii_lowercase();
            later.timestamp_epoch = Some(2_000);
            let rows = [first, later];
            let ids = rows
                .each_ref()
                .map(|row| origin_id(&build(&[], std::slice::from_ref(row)).items[0].origin));
            assert_ne!(ids[0], ids[1]);
            for timeline in both(&rows) {
                assert_eq!(timeline.items.len(), 2);
                for (index, item) in timeline.items.iter().enumerate() {
                    assert_eq!(origin_id(&item.origin), ids[index]);
                    let TimelineOrigin::Event { source, .. } = &item.origin else {
                        panic!("expected event origin");
                    };
                    assert!(source.starts_with(&rows[index].source_label[..220]));
                    assert!(source.len() <= 256);
                }
                assert_eq!(
                    timeline.coverage_gaps.contains(&event_record_reuse_gap()),
                    reused,
                    "separator {separator:?}"
                );
            }
        }
    }

    #[test]
    fn long_path_record_reuse_preserves_navigation_and_platform_case() {
        for (prefix, reused) in [
            (format!("/evidence/{}", "staging/".repeat(40)), false),
            (format!(r"C:\evidence\{}", "staging\\".repeat(40)), true),
        ] {
            let mut first = activity_event();
            first.source_label = format!("{prefix}Capture.evtx");
            let mut later = first.clone();
            later.source_label = format!("{prefix}capture.evtx");
            later.timestamp_epoch = Some(2_000);
            let rows = [first, later];
            let ids = rows
                .each_ref()
                .map(|row| origin_id(&build(&[], std::slice::from_ref(row)).items[0].origin));
            assert_ne!(ids[0], ids[1]);
            for timeline in both(&rows) {
                assert_eq!(timeline.items.len(), 2);
                assert_eq!(origin_id(&timeline.items[0].origin), ids[0]);
                assert_eq!(origin_id(&timeline.items[1].origin), ids[1]);
                assert_eq!(
                    timeline.coverage_gaps.contains(&event_record_reuse_gap()),
                    reused,
                    "{prefix}"
                );
            }
        }
    }

    #[test]
    fn restored_copies_with_a_long_source_do_not_corroborate_each_other() {
        use cmtraceopen_parser::unified_timeline::correlate_timeline;

        let mut row = activity_event();
        row.source_label = row.source_label.repeat(65);
        for timeline in both(&[row.clone(), row]) {
            assert_eq!(timeline.items.len(), 2);
            assert!(timeline.edges.is_empty());
            assert!(
                timeline.coverage_gaps.iter().any(|gap| {
                    gap.source == "timeline-item-projection"
                        && gap.reason.contains("2 timeline items")
                }),
                "{:?}",
                timeline.coverage_gaps
            );
            let restored: UnifiedTimeline =
                serde_json::from_str(&serde_json::to_string(&timeline).unwrap()).unwrap();
            let (edges, _) = correlate_timeline(&restored.items, &restored.unplaced);
            assert!(edges.is_empty(), "{edges:?}");
        }
    }

    #[test]
    fn numbered_copies_are_not_record_reuse() {
        let first = activity_event();
        copies(first.clone(), first);
    }

    #[test]
    fn numbered_copies_without_activity_are_not_record_reuse() {
        let mut first = activity_event();
        first.activity_id = None;
        copies(first.clone(), first);
    }

    #[test]
    fn mutable_grid_fields_and_decimal_spelling_are_not_evidence() {
        let first = activity_event();
        let mut second = first.clone();
        second.id = 99;
        second.event_record_id_text = Some("0001234".into());
        second.mapped.push(MappedColumn {
            property: "PayloadData1".into(),
            text: "first".into(),
            complete: true,
        });
        copies(first, second);
    }

    #[test]
    fn missing_record_copies_do_not_corroborate_each_other() {
        let mut first = activity_event();
        first.event_record_id = 0;
        copies(first.clone(), first);
    }
}
