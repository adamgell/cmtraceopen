//! Public API regression for caller-supplied capture-freshness evaluation.

use cmtraceopen_parser::dsregcmd::{
    analyze_text, analyze_text_with_evidence, models::DsregcmdCaptureConfidence,
    DsregcmdBundleEvidence,
};
use jiff::{SignedDuration, Timestamp};

// The fixed recent-interactive sample from
// dsregcmd/rules.rs::derives_high_capture_confidence_for_recent_interactive_capture.
const INTERACTIVE_CAPTURE: &str = "\n AzureAdJoined : YES\n DomainJoined : YES\n AzureAdPrt : YES\n AzureAdPrtUpdateTime : 2026-03-10 10:30:00.000 UTC\n Client Time : 2026-03-10 10:30:00.000 UTC\n User Context : UN-ELEVATED User\n SessionIsNotRemote : YES\n";

fn captured_at() -> Timestamp {
    "2026-03-10T10:30:00Z"
        .parse()
        .expect("fixed fixture instant")
}

#[test]
fn public_analysis_uses_the_supplied_instant_at_existing_freshness_boundaries() {
    use DsregcmdCaptureConfidence::{High, Low, Medium};

    // Preserve the existing whole-minute and absolute-age semantics.
    for (elapsed_seconds, expected) in [
        (0, High),
        (15 * 60 + 59, High),
        (16 * 60, Medium),
        (24 * 60 * 60 + 59, Medium),
        (24 * 60 * 60 + 60, Low),
        (-16 * 60, Medium),
    ] {
        let evaluated_at = captured_at() + SignedDuration::from_secs(elapsed_seconds);
        let plain = analyze_text(INTERACTIVE_CAPTURE, evaluated_at).expect("capture parses");
        let with_evidence = analyze_text_with_evidence(
            INTERACTIVE_CAPTURE,
            DsregcmdBundleEvidence::default(),
            evaluated_at,
        )
        .expect("capture with evidence parses");
        assert_eq!(plain.derived.capture_confidence, expected);
        assert_eq!(with_evidence.derived.capture_confidence, expected);

        let published = serde_json::to_value(&plain).expect("analysis serializes");
        assert_eq!(
            published,
            serde_json::to_value(&with_evidence).expect("evidence analysis serializes")
        );
        assert_eq!(
            published,
            serde_json::to_value(
                analyze_text(INTERACTIVE_CAPTURE, evaluated_at).expect("repeat capture parses")
            )
            .expect("repeat analysis serializes")
        );
    }
}

#[test]
fn historical_time_sync_evidence_does_not_claim_proximity_to_join_failures() {
    use cmtraceopen_parser::intune::apps::windows::ime::models::{
        EventLogAnalysis, EventLogAnalysisSource, EventLogChannel, EventLogEntry, EventLogSeverity,
    };

    let capture =
        "\n AzureAdJoined : NO\n DomainJoined : YES\n Client Time : 2026-03-10 10:30:00.000 UTC\n";
    let evidence = DsregcmdBundleEvidence {
        event_log_analysis: Some(EventLogAnalysis {
            source_kind: EventLogAnalysisSource::Bundle,
            entries: vec![EventLogEntry {
                id: 1,
                channel: EventLogChannel::SystemLog,
                channel_display: "System".to_string(),
                provider: "Microsoft-Windows-Time-Service".to_string(),
                event_id: 36,
                severity: EventLogSeverity::Warning,
                timestamp: "2025-03-10T10:30:00Z".to_string(),
                computer: None,
                message: "Time synchronization failed".to_string(),
                correlation_activity_id: None,
                source_file: "System.evtx".to_string(),
            }],
            parsed_file_count: 1,
            total_entry_count: 1,
            warning_entry_count: 1,
            ..EventLogAnalysis::default()
        }),
        ..DsregcmdBundleEvidence::default()
    };
    let result =
        analyze_text_with_evidence(capture, evidence, captured_at()).expect("capture parses");
    assert!(result.diagnostics.iter().any(|d| d.id == "not-aadj"));
    let events = result
        .event_log_analysis
        .as_ref()
        .expect("event evidence retained");
    assert_eq!(events.entries.len(), 1);
    assert!(events.correlation_links.is_empty());
    let finding = result
        .diagnostics
        .iter()
        .find(|d| d.id == "event-log-time-skew")
        .expect("time synchronization evidence retained");
    assert_eq!(finding.title, "Event logs mention time synchronization");
    assert_eq!(
        finding.summary,
        "An event log message mentions time synchronization. Its timing relative to the join was not established."
    );
}

#[test]
fn explicit_time_preserves_parse_errors_at_both_public_entry_points() {
    assert!(analyze_text("", captured_at()).is_err());
    assert!(
        analyze_text_with_evidence("", DsregcmdBundleEvidence::default(), captured_at()).is_err()
    );
}

#[test]
fn dpapi_finding_requires_failure_evidence_alongside_the_tpm_diagnostic() {
    use cmtraceopen_parser::intune::apps::windows::ime::models::{
        EventLogAnalysis, EventLogAnalysisSource, EventLogChannel, EventLogCorrelationKind,
        EventLogEntry, EventLogSeverity,
    };

    let capture = "\n AzureAdJoined : NO\n DomainJoined : YES\n Server ErrorCode : 0x80090016\n";
    for (severity, message, expected, linked) in [
        (
            EventLogSeverity::Error,
            "Key protection failed",
            true,
            false,
        ),
        (
            EventLogSeverity::Information,
            "Operation completed without error",
            false,
            false,
        ),
        (
            EventLogSeverity::Error,
            "Key protection failed: 0x80090016",
            true,
            true,
        ),
    ] {
        let channel = EventLogChannel::CryptoDpapiOperational;
        let evidence = DsregcmdBundleEvidence {
            event_log_analysis: Some(EventLogAnalysis {
                source_kind: EventLogAnalysisSource::Bundle,
                entries: vec![EventLogEntry {
                    id: 1,
                    channel_display: channel.display_name().to_string(),
                    channel,
                    provider: "Microsoft-Windows-Crypto-DPAPI".to_string(),
                    event_id: 36,
                    severity,
                    timestamp: "2025-03-10T10:30:00Z".to_string(),
                    computer: None,
                    message: message.to_string(),
                    correlation_activity_id: None,
                    source_file: "Microsoft-Windows-Crypto-DPAPI-Operational.evtx".to_string(),
                }],
                parsed_file_count: 1,
                total_entry_count: 1,
                error_entry_count: u32::from(severity == EventLogSeverity::Error),
                ..EventLogAnalysis::default()
            }),
            ..DsregcmdBundleEvidence::default()
        };
        let result = analyze_text_with_evidence(capture, evidence, captured_at()).unwrap();
        assert!(result.diagnostics.iter().any(|d| d.id == "tpm-bad-keyset"));
        let events = result.event_log_analysis.as_ref().unwrap();
        assert_eq!(events.entries.len(), 1);
        let finding = result
            .diagnostics
            .iter()
            .find(|d| d.id == "event-log-dpapi-failure");
        assert_eq!(finding.is_some(), expected, "{severity:?}: {message}");
        if linked {
            assert_eq!(events.correlation_links.len(), 1);
            let link = &events.correlation_links[0];
            assert_eq!(link.event_log_entry_id, events.entries[0].id);
            assert_eq!(link.linked_diagnostic_id.as_deref(), Some("tpm-bad-keyset"));
            assert_eq!(
                link.correlation_kind,
                EventLogCorrelationKind::ErrorCodeMatch
            );
            assert_eq!(link.time_delta_secs, None);
            assert_eq!(
                finding.unwrap().summary,
                "The capture also contains a TPM diagnostic. These observations do not establish what caused the DPAPI error."
            );
        } else {
            assert!(events.correlation_links.is_empty());
        }
    }
}

#[test]
fn published_derived_timestamps_preserve_utc_precision_and_nulls() {
    let capture = INTERACTIVE_CAPTURE.replace("10:30:00.000 UTC", "10:30:00.120 UTC");
    let analysis = analyze_text(&capture, captured_at()).expect("fixture parses");
    let derived = serde_json::to_value(analysis.derived).expect("derived facts serialize");
    assert_eq!(derived["prtLastUpdate"], "2026-03-10T10:30:00.120Z");
    assert_eq!(derived["prtReferenceTime"], "2026-03-10T10:30:00.120Z");
    for field in ["certificateValidFrom", "certificateValidTo"] {
        assert_eq!(derived.get(field), Some(&serde_json::Value::Null));
    }
}

#[test]
fn leap_seconds_survive_public_capture_analysis_and_json_round_trip() {
    let capture = INTERACTIVE_CAPTURE.replace("10:30:00.000 UTC", "10:29:60.120 UTC");
    let analysis = analyze_text(&capture, captured_at()).expect("fixture parses");
    let json = serde_json::to_value(&analysis.derived).unwrap();
    for key in ["prtLastUpdate", "prtReferenceTime"] {
        assert_eq!(json[key], "2026-03-10T10:29:60.120Z");
    }
    let restored: cmtraceopen_parser::dsregcmd::models::DsregcmdDerived =
        serde_json::from_value(json.clone()).unwrap();
    assert_eq!(serde_json::to_value(restored).unwrap(), json);
}

#[test]
fn evidence_rejects_a_leap_marker_on_the_wrong_utc_second() {
    use cmtraceopen_parser::timestamp::EvidenceTimestamp;

    let midnight: Timestamp = "2017-01-01T00:00:00Z".parse().unwrap();
    assert!(EvidenceTimestamp::new(midnight, true).is_none());
    let second_59: Timestamp = "1969-12-31T23:59:59.120Z".parse().unwrap();
    let leap = EvidenceTimestamp::new(second_59, true).unwrap();
    let json = serde_json::to_string(&leap).unwrap();
    assert_eq!(json, r#""1969-12-31T23:59:60.120Z""#);
    assert_eq!(
        serde_json::from_str::<EvidenceTimestamp>(&json).unwrap(),
        leap
    );
}

#[test]
fn future_prt_update_leaves_age_and_freshness_unknown() {
    let future = INTERACTIVE_CAPTURE.replacen("10:30:00.000 UTC", "10:30:01.000 UTC", 1);
    let observed = [INTERACTIVE_CAPTURE, future.as_str()].map(|input| {
        let derived = analyze_text(input, captured_at()).unwrap().derived;
        assert_eq!(derived.azure_ad_prt_present, Some(true));
        assert!(derived.prt_last_update.is_some() && derived.prt_reference_time.is_some());
        (derived.prt_age_hours, derived.stale_prt)
    });
    assert_eq!(observed, [(Some(0.0), Some(false)), (None, None)]);
}

#[test]
fn stale_prt_diagnostic_requires_a_reported_present_token() {
    let old = INTERACTIVE_CAPTURE.replacen("10:30:00.000 UTC", "04:30:00.000 UTC", 1);
    let observed = ["AzureAdPrt : YES", "AzureAdPrt : NO", ""].map(|line| {
        let input = old.replace("AzureAdPrt : YES", line);
        let result = analyze_text(&input, captured_at()).unwrap();
        assert_eq!(result.derived.prt_age_hours, Some(6.0));
        let has = |id: &str| result.diagnostics.iter().any(|item| item.id == id);
        (
            result.derived.azure_ad_prt_present,
            result.derived.stale_prt,
            has("stale-prt"),
            has("no-azure-prt"),
        )
    });
    assert_eq!(
        observed,
        [
            (Some(true), Some(true), true, false),
            (Some(false), None, false, true),
            (None, None, false, false)
        ]
    );
}
