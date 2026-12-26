use super::super::{
    ChannelEnabledState, EvtxCoverageGapKind, EvtxRecordStreamComplete, QueryAggregation,
};
use super::scan_with;
use crate::event_log::live::{append_query_status_gaps, QueryPathStatus, QueryStatusInspection};

#[cfg(target_os = "windows")]
#[test]
#[ignore = "disposable hosted Windows comparison check"]
fn hosted_comparison_cancel_precedes_query_compilation() {
    use super::super::{
        acquire_query_worker, cancel_registered_query, query_source_channel, register_owned_query,
        release_query_cancel, release_query_registration, ComparisonProjection,
    };
    use crate::event_log::provider_db::ProviderStore;
    use cmtraceopen_parser::{event_query::EventQueryFilter, eventmap::MapRegistry};
    use std::sync::RwLock;

    let mut registry = std::collections::HashMap::new();
    register_owned_query(&mut registry, "req", "main", "events");
    cancel_registered_query(&registry, "req", "main", "events").unwrap();
    let worker = acquire_query_worker(&mut registry, "req", Some(("main", "events"))).unwrap();
    let filter = EventQueryFilter {
        providers: vec!["'\"".into()],
        ..Default::default()
    };
    assert!(cmtraceopen_parser::event_query::build_query(&filter).is_err());
    let (scan, state) = query_source_channel(
        None,
        "System",
        &filter,
        &MapRegistry::new(),
        &RwLock::new(ProviderStore::default()),
        Some(1),
        &worker.flag,
        Some(&ComparisonProjection::default()),
        |_, _| panic!("cancelled worker reported progress"),
        |_| panic!("cancelled worker emitted a batch"),
    )
    .unwrap_or_else(|_| panic!("cancelled worker reached the query compiler"));
    assert!(scan.cancelled && scan.delivered == 0 && scan.records.is_empty());
    assert!(scan.gaps.is_empty() && scan.provider_gaps.is_empty());
    assert_eq!(state, ChannelEnabledState::Unknown);
    assert!(!release_query_cancel(&mut registry, "req"));
    release_query_registration(&mut registry, "req");
    assert!(registry.is_empty());
}

#[cfg(target_os = "windows")]
#[test]
#[ignore = "requires a disposable hosted Windows System channel"]
fn hosted_comparison_service_includes_the_final_millisecond() {
    use crate::event_log::{live::query_channel_filtered, provider_db::ProviderStore};
    use cmtraceopen_parser::{
        event_query::{EventQueryFilter, TimeWindow},
        eventmap::MapRegistry,
    };
    use std::sync::RwLock;

    let maps = MapRegistry::new();
    let providers = RwLock::new(ProviderStore::default());
    let id = std::env::var("PROBE_ID")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .expect("probe unavailable");
    let stamp = std::env::var("PROBE_UTC")
        .ok()
        .and_then(|s| s.parse::<jiff::Timestamp>().ok())
        .expect("probe unavailable");
    assert!(
        id != 0 && stamp.subsec_nanosecond() % 1_000_000 != 0,
        "probe aligned"
    );
    let ms = stamp.as_millisecond();
    let iso = |m| format!("{:.3}", jiff::Timestamp::from_millisecond(m).unwrap());
    let start = iso(ms);
    let next = iso(ms + 1);
    assert!(start.ends_with('Z') && start.len() == 24, "probe format");
    let contains = |from: &str, to: &str| {
        let filter = EventQueryFilter {
            time: Some(TimeWindow::Between {
                from: Some(from.into()),
                to: Some(to.into()),
            }),
            ..Default::default()
        };
        let scan = query_channel_filtered("System", &filter, &maps, &providers, Some(256))
            .unwrap_or_else(|_| panic!("probe query failed"));
        assert!(!scan.cancelled && scan.gaps.is_empty(), "probe query gap");
        assert!(scan.delivered < 256, "probe query capped");
        scan.records.iter().any(|row| {
            if row.event_record_id != id {
                return false;
            }
            assert!(
                row.timestamp.parse::<jiff::Timestamp>().ok() == Some(stamp),
                "probe identity mismatch"
            );
            true
        })
    };
    assert!(
        contains(&iso(ms - 1), &iso(ms + 2)),
        "probe identity mismatch"
    );
    let old = contains(&start, &start);
    println!("probe old={old}");
    let precise = contains(&start, &start.replace('Z', "9999Z"));
    println!("probe precise={precise}");
    let following = contains(&next, &next.replace('Z', "9999Z"));
    println!("probe following={following}");
    assert!(precise, "probe precise excluded");
    assert!(!following, "probe following included");
}

#[test]
fn retiring_a_query_owner_preserves_sibling_registrations_and_drains_workers() {
    use super::super::{
        acquire_query_cancel, register_owned_query, release_query_cancel, retire_registered_queries,
    };
    use std::sync::atomic::Ordering;

    let mut registry = std::collections::HashMap::new();
    register_owned_query(&mut registry, "idle", "main", "events");
    register_owned_query(&mut registry, "busy", "main", "events");
    register_owned_query(&mut registry, "sibling", "main", "other");
    register_owned_query(&mut registry, "separate", "second", "results");
    let worker = acquire_query_cancel(&mut registry, "busy");
    let _second_worker = acquire_query_cancel(&mut registry, "busy");
    let ordinary = acquire_query_cancel(&mut registry, "ordinary");

    retire_registered_queries(&mut registry, "main", Some("events"));
    assert!(!registry.contains_key("idle"));
    assert!(worker.flag.load(Ordering::Relaxed));
    assert!(!release_query_cancel(&mut registry, "busy"));
    assert!(release_query_cancel(&mut registry, "busy"));
    assert!(!registry.contains_key("busy"));
    assert!(!registry["sibling"].flag.load(Ordering::Relaxed));

    retire_registered_queries(&mut registry, "main", None);
    assert!(!registry.contains_key("sibling"));
    assert!(!registry["separate"].flag.load(Ordering::Relaxed));
    assert!(!ordinary.flag.load(Ordering::Relaxed));
    assert!(registry.contains_key("ordinary"));
}

#[test]
fn ordinary_workers_cannot_join_owned_queries_even_while_draining() {
    use super::super::{
        acquire_query_worker, register_owned_query, release_query_cancel,
        release_query_registration,
    };
    use std::sync::atomic::Ordering;

    let mut registry = std::collections::HashMap::new();
    register_owned_query(&mut registry, "group", "main", "events");
    let owner = Some(("main", "events"));
    let worker = acquire_query_worker(&mut registry, "group", owner).unwrap();
    let active = acquire_query_worker(&mut registry, "group", None);
    let active_count = worker.in_flight.load(Ordering::Relaxed);
    release_query_registration(&mut registry, "group");
    let draining = acquire_query_worker(&mut registry, "group", None);
    let draining_count = worker.in_flight.load(Ordering::Relaxed);
    assert_eq!(
        (
            active.is_err(),
            active_count,
            draining.is_err(),
            draining_count
        ),
        (true, 1, true, 1)
    );
    assert!(release_query_cancel(&mut registry, "group"));
    assert!(registry.is_empty());
}

#[test]
fn delayed_projected_reads_cannot_reopen_retired_queries() {
    use super::super::{
        acquire_query_worker, register_owned_query, release_query_cancel, retire_registered_queries,
    };
    use std::sync::atomic::Ordering;

    let mut registry = std::collections::HashMap::new();
    let owner = Some(("main", "events"));
    register_owned_query(&mut registry, "idle", "main", "events");
    register_owned_query(&mut registry, "busy", "main", "events");
    let worker = acquire_query_worker(&mut registry, "busy", owner).unwrap();
    retire_registered_queries(&mut registry, "main", Some("events"));

    assert!(acquire_query_worker(&mut registry, "idle", owner).is_err());
    assert!(!registry.contains_key("idle"));
    assert!(acquire_query_worker(&mut registry, "busy", owner).is_err());
    assert_eq!(worker.in_flight.load(Ordering::Relaxed), 1);
    assert!(release_query_cancel(&mut registry, "busy"));

    register_owned_query(&mut registry, "sibling", "main", "other");
    assert!(acquire_query_worker(&mut registry, "sibling", owner).is_err());
    assert_eq!(registry["sibling"].in_flight.load(Ordering::Relaxed), 0);
    let ordinary = acquire_query_worker(&mut registry, "ordinary", None).unwrap();
    assert!(!ordinary.flag.load(Ordering::Relaxed));
    assert!(release_query_cancel(&mut registry, "ordinary"));
}

#[test]
fn duplicate_registration_cannot_reopen_a_retired_query_while_workers_drain() {
    use super::super::{
        acquire_query_worker, register_owned_query, release_query_cancel, retire_registered_queries,
    };
    use std::sync::atomic::Ordering;

    let mut registry = std::collections::HashMap::new();
    let owner = Some(("main", "events"));
    register_owned_query(&mut registry, "group", "main", "events");
    let worker = acquire_query_worker(&mut registry, "group", owner).unwrap();
    retire_registered_queries(&mut registry, "main", Some("events"));

    register_owned_query(&mut registry, "group", "main", "events");
    assert!(acquire_query_worker(&mut registry, "group", owner).is_err());
    assert!(worker.flag.load(Ordering::Relaxed));
    assert_eq!(worker.in_flight.load(Ordering::Relaxed), 1);
    assert!(release_query_cancel(&mut registry, "group"));
    assert!(registry.is_empty());
}

#[test]
fn only_the_owning_window_and_webview_can_cancel_a_comparison() {
    use super::super::{acquire_query_worker, cancel_registered_query, register_owned_query};
    use std::sync::atomic::Ordering;

    let mut registry = std::collections::HashMap::new();
    cancel_registered_query(&registry, "missing", "main", "events").unwrap();
    assert!(registry.is_empty());
    register_owned_query(&mut registry, "group", "main", "events");
    for (window, view) in [("main", "other"), ("second", "events")] {
        assert!(cancel_registered_query(&registry, "group", window, view).is_err());
        assert!(!registry["group"].flag.load(Ordering::Relaxed));
    }
    cancel_registered_query(&registry, "group", "main", "events").unwrap();
    let worker = acquire_query_worker(&mut registry, "group", Some(("main", "events"))).unwrap();
    assert!(worker.flag.load(Ordering::Relaxed));

    let ordinary = acquire_query_worker(&mut registry, "ordinary", None).unwrap();
    cancel_registered_query(&registry, "ordinary", "main", "events").unwrap();
    assert!(ordinary.flag.load(Ordering::Relaxed));
}

#[test]
fn unavailable_query_status_does_not_hide_a_first_fetch_refusal() {
    use crate::event_log::live::ScanGap;
    use crate::event_log::query_failure::ChannelQueryError;

    let channel = "Security";
    for code in [5, 1314] {
        for delivered in [1, 0] {
            let refusal = ScanGap::read_stopped(
                ChannelQueryError::win32(code, "Security: lecture refusée".to_string()),
                channel,
                false,
            );
            let mut scan = scan_with(delivered, vec![refusal]);
            append_query_status_gaps(
                false,
                &mut scan,
                &QueryStatusInspection::Unavailable {
                    path: channel.to_string(),
                    detail: "EvtGetQueryInfo returned no query paths or statuses".to_string(),
                },
            );
            let mut aggregation = QueryAggregation::default();
            aggregation.absorb_scan(channel, channel, scan);
            let [denied, inspection] = aggregation.coverage_gaps.as_slice() else {
                panic!("expected separate read and inspection gaps for code {code}");
            };
            assert_eq!(inspection.kind, EvtxCoverageGapKind::Record);
            assert_eq!(inspection.unread_channel, None);
            assert_eq!(denied.source, channel);
            assert_eq!(denied.kind, EvtxCoverageGapKind::AccessDenied);
            assert_eq!(
                denied.unread_channel.as_deref(),
                (delivered == 0).then_some(channel),
                "code {code}, delivered {delivered}"
            );
        }
    }
}

#[test]
fn unavailable_query_status_does_not_create_or_overstate_a_refusal() {
    use crate::event_log::live::ScanGap;
    use crate::event_log::query_failure::ChannelQueryError;

    let channel = "Security";
    let refusal = ScanGap::read_stopped(
        ChannelQueryError::win32(5, "Security: lecture refusée".to_string()),
        channel,
        false,
    );
    let conversion = ScanGap::record("Security: event could not be rendered".to_string());
    for (gaps, cancelled, expected_denials) in [
        (vec![], false, 0),
        (vec![refusal.clone(), conversion], false, 1),
        (vec![refusal], true, 1),
    ] {
        let mut scan = scan_with(0, gaps);
        scan.cancelled = cancelled;
        append_query_status_gaps(
            false,
            &mut scan,
            &QueryStatusInspection::Unavailable {
                path: channel.to_string(),
                detail: "EvtGetQueryInfo: Windows error 5".to_string(),
            },
        );
        let mut aggregation = QueryAggregation::default();
        aggregation.absorb_scan(channel, channel, scan);
        let gaps = &aggregation.coverage_gaps;
        assert!(gaps.iter().all(|gap| gap.unread_channel.is_none()));
        assert!(gaps
            .iter()
            .any(|gap| gap.kind == EvtxCoverageGapKind::Record
                && gap.reason.contains("EvtGetQueryInfo")));
        assert_eq!(
            gaps.iter()
                .filter(|gap| gap.kind == EvtxCoverageGapKind::AccessDenied)
                .count(),
            expected_denials
        );
    }
}

#[test]
fn sibling_refusal_has_one_consistent_diagnostic_and_a_redacted_finding() {
    for path in ["HOST-A/ForwardedEvents", "host-a/ForwardedEvents"] {
        assert_sibling_refusal_is_redacted(path);
    }
}

fn assert_sibling_refusal_is_redacted(path: &str) {
    let statuses = crate::event_log::live::decode_query_path_status_list(
        vec![path.into()],
        vec![1314],
        "HOST-A/Application",
        Some("HOST-A"),
    )
    .unwrap();
    let mut scan = scan_with(0, Vec::new());
    append_query_status_gaps(true, &mut scan, &QueryStatusInspection::Available(statuses));
    let mut aggregation = QueryAggregation::default();
    aggregation.absorb_scan("Application", "HOST-A/Application", scan);
    assert_eq!(aggregation.coverage_gaps.len(), 1);
    let mut gap = aggregation.coverage_gaps.pop().unwrap();
    assert_eq!(gap.kind, EvtxCoverageGapKind::AccessDenied);
    assert_eq!(gap.source, "HOST-A/ForwardedEvents");
    assert_eq!(gap.unread_channel, None);
    assert!(gap.reason.contains("1314"));
    assert!(!gap.reason.to_ascii_lowercase().contains("host-a"));
    assert_eq!(
        aggregation.error_messages,
        [format!("{}: {}", gap.source, gap.reason)]
    );

    gap.remote_machine = Some("HOST-A".into());
    super::super::validate_diagnosis_coverage_gaps(std::slice::from_ref(&gap)).unwrap();
    let finding = super::super::diagnosis_finding_for_gap(gap);
    assert_eq!(
        finding.coverage_gaps[0].source,
        "[redacted]/ForwardedEvents"
    );
    assert!(!serde_json::to_string(&finding)
        .unwrap()
        .to_ascii_lowercase()
        .contains("host-a"));
}

fn failed_terminal(
    sequence_count: usize,
    total_records: usize,
) -> (EvtxRecordStreamComplete, String) {
    (
        EvtxRecordStreamComplete {
            request_id: "query-1".into(),
            channel: "Security".into(),
            sequence_count,
            total_records,
        },
        "evtx_stream_complete_emit_failed".into(),
    )
}

#[test]
fn terminal_emit_failure_preserves_the_unread_security_channel() {
    let mut scan = scan_with(0, Vec::new());
    append_query_status_gaps(
        true,
        &mut scan,
        &QueryStatusInspection::Available(vec![QueryPathStatus {
            path: "HOST-A/Security".to_string(),
            status: 5,
        }]),
    );
    let mut aggregation = QueryAggregation::default();
    let (delivered, enabled) = aggregation.absorb_channel(
        "Security",
        "HOST-A/Security",
        Ok((scan, ChannelEnabledState::Unknown)),
        Err(failed_terminal(0, 0)),
    );
    assert_eq!(delivered, 0);
    assert_eq!(enabled, ChannelEnabledState::Unknown);
    assert!(aggregation.coverage_gaps.iter().any(|gap| {
        gap.source == "HOST-A/Security"
            && gap.kind == EvtxCoverageGapKind::AccessDenied
            && gap.unread_channel.as_deref() == Some("Security")
    }));
    assert!(aggregation.coverage_gaps.iter().any(|gap| {
        gap.source == "HOST-A/Security"
            && gap.reason.contains("evtx_stream_complete_emit_failed")
            && gap.unread_channel.is_none()
    }));
    let wire = serde_json::to_value(aggregation.finish(vec![], 0)).unwrap();
    assert_eq!(
        wire["undeliveredTerminals"],
        serde_json::json!([{
            "requestId": "query-1", "channel": "Security", "sequenceCount": 0, "totalRecords": 0
        }])
    );
    assert_eq!(wire["coverageGaps"][0]["unreadChannel"], "Security");
}

#[test]
fn terminal_emit_failure_preserves_the_delivered_count_and_cancellation() {
    let mut scan = scan_with(42, Vec::new());
    scan.cancelled = true;
    let mut aggregation = QueryAggregation::default();
    let (delivered, enabled) = aggregation.absorb_channel(
        "Security",
        "Security",
        Ok((scan, ChannelEnabledState::Unknown)),
        Err(failed_terminal(3, 42)),
    );
    assert_eq!(delivered, 42);
    assert_eq!(enabled, ChannelEnabledState::Unknown);
    assert!(aggregation.coverage_gaps.iter().any(|gap| {
        gap.kind == EvtxCoverageGapKind::Cancelled && gap.reason.contains("42 events")
    }));
    assert!(aggregation.coverage_gaps.iter().any(|gap| {
        gap.reason.contains("evtx_stream_complete_emit_failed") && gap.unread_channel.is_none()
    }));
    let wire = serde_json::to_value(aggregation.finish(vec![], delivered as u64)).unwrap();
    assert_eq!(wire["totalRecords"], 42);
    assert_eq!(wire["coverageGaps"][0]["kind"], "cancelled");
    assert_eq!(
        wire["undeliveredTerminals"],
        serde_json::json!([{
            "requestId": "query-1", "channel": "Security", "sequenceCount": 3, "totalRecords": 42
        }])
    );
}

#[test]
fn delivered_terminal_keeps_the_flat_query_reply() {
    let mut aggregation = QueryAggregation::default();
    aggregation.absorb_channel(
        "Security",
        "Security",
        Ok((scan_with(0, vec![]), ChannelEnabledState::Unknown)),
        Ok(()),
    );
    let wire = serde_json::to_value(aggregation.finish(vec![], 0)).unwrap();
    assert_eq!(
        wire,
        serde_json::json!({
            "records": [], "channels": [], "totalRecords": 0, "parseErrors": 0,
            "errorMessages": [], "coverageGaps": [], "coverage": [], "archiveMembers": []
        })
    );
}

#[test]
fn reading_events_without_configuration_evidence_keeps_the_state_unknown() {
    for count in [3, 0] {
        let mut aggregation = QueryAggregation::default();
        let (delivered, state) = aggregation.absorb_channel(
            "Security",
            "HOST-A/Security",
            Ok((scan_with(count, Vec::new()), ChannelEnabledState::Unknown)),
            Ok(()),
        );
        assert_eq!(delivered, count);
        assert!(aggregation.coverage_gaps.is_empty());
        assert_eq!(state, ChannelEnabledState::Unknown, "delivered {count}");
    }
}
