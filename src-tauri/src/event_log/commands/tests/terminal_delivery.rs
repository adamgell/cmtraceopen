use super::super::{ChannelEnabledState, EvtxCoverageGapKind, QueryAggregation};
use super::scan_with;
use crate::event_log::live::{append_query_status_gaps, QueryPathStatus, QueryStatusInspection};

#[test]
fn terminal_emit_failure_preserves_the_unread_security_channel() {
    let mut scan = scan_with(0, Vec::new());
    append_query_status_gaps(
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
        Ok(scan),
        Err("evtx_stream_complete_emit_failed".to_string()),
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
}

#[test]
fn terminal_emit_failure_preserves_the_delivered_count_and_cancellation() {
    let mut scan = scan_with(42, Vec::new());
    scan.cancelled = true;
    let mut aggregation = QueryAggregation::default();
    let (delivered, enabled) = aggregation.absorb_channel(
        "Security",
        "Security",
        Ok(scan),
        Err("evtx_stream_complete_emit_failed".to_string()),
    );
    assert_eq!(delivered, 42);
    assert_eq!(enabled, ChannelEnabledState::Enabled);
    assert!(aggregation.coverage_gaps.iter().any(|gap| {
        gap.kind == EvtxCoverageGapKind::Cancelled && gap.reason.contains("42 events")
    }));
    assert!(aggregation.coverage_gaps.iter().any(|gap| {
        gap.reason.contains("evtx_stream_complete_emit_failed") && gap.unread_channel.is_none()
    }));
}
