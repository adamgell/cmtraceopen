use super::super::{
    ChannelEnabledState, EvtxCoverageGapKind, EvtxRecordStreamComplete, QueryAggregation,
};
use super::scan_with;
use crate::event_log::live::{append_query_status_gaps, QueryPathStatus, QueryStatusInspection};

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
