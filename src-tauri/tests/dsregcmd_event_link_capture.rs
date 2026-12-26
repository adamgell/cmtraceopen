#![cfg(feature = "dsregcmd")]

use app_lib::dsregcmd::{
    analyze_text_with_evidence, DsregcmdAnalysisResult, DsregcmdBundleEvidence,
};
use app_lib::intune::apps::windows::ime::models::{
    EventLogAnalysis, EventLogAnalysisSource, EventLogChannel, EventLogEntry, EventLogSeverity,
};
use app_lib::intune::evtx_parser::parse_evtx_file;
use std::path::Path;

fn analyze(status: &str, entries: Vec<EventLogEntry>) -> DsregcmdAnalysisResult {
    let evidence = DsregcmdBundleEvidence {
        event_log_analysis: Some(EventLogAnalysis {
            source_kind: EventLogAnalysisSource::Bundle,
            parsed_file_count: 1,
            total_entry_count: entries.len() as u32,
            error_entry_count: entries
                .iter()
                .filter(|entry| {
                    matches!(
                        entry.severity,
                        EventLogSeverity::Error | EventLogSeverity::Critical
                    )
                })
                .count() as u32,
            warning_entry_count: entries
                .iter()
                .filter(|entry| entry.severity == EventLogSeverity::Warning)
                .count() as u32,
            entries,
            ..Default::default()
        }),
        ..Default::default()
    };
    analyze_text_with_evidence(status, evidence, jiff::Timestamp::UNIX_EPOCH)
        .unwrap_or_else(|_| panic!("DSRegCmd analysis failed"))
}

fn capture_report(result: &DsregcmdAnalysisResult) -> Vec<String> {
    use cmtraceopen_parser::diagnosis::enrich_error_tokens;
    use std::collections::HashSet;

    let events = result
        .event_log_analysis
        .as_ref()
        .expect("Missing event evidence");
    let mut lines = Vec::new();
    for diagnostic in &result.diagnostics {
        if diagnostic.related_error_codes.is_empty() {
            continue;
        }
        let count = events
            .correlation_links
            .iter()
            .filter(|link| link.linked_diagnostic_id.as_deref() == Some(diagnostic.id.as_str()))
            .count();
        lines.push(format!("{} linked={count}", diagnostic.id));
    }

    let linked: HashSet<_> = events
        .correlation_links
        .iter()
        .map(|link| link.event_log_entry_id)
        .collect();
    for entry in &events.entries {
        if !matches!(
            entry.severity,
            EventLogSeverity::Error | EventLogSeverity::Warning
        ) || linked.contains(&entry.id)
        {
            continue;
        }
        for token in enrich_error_tokens(&entry.message) {
            let raw = token.raw.as_str();
            let hex = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X"));
            let is_hresult = if let Some(hex) = hex {
                hex.len() == 8 && u32::from_str_radix(hex, 16).is_ok_and(|n| n > i32::MAX as u32)
            } else if raw.starts_with('-') {
                raw.parse::<i32>()
                    .is_ok_and(|n| n < 0 && n.to_string() == raw)
            } else {
                raw.parse::<u32>()
                    .is_ok_and(|n| n > i32::MAX as u32 && n.to_string() == raw)
            };
            if is_hresult {
                lines.push(format!("unlinked {raw}"));
            }
        }
    }
    lines
}

#[test]
fn dsregcmd_event_link_capture() {
    let Some(status_path) = std::env::var_os("CMTRACE_DSREGCMD_FIXTURE") else {
        eprintln!(
            "SKIP: CMTRACE_DSREGCMD_FIXTURE is not set. No event links were measured, \
             even if CMTRACE_EVTX_FIXTURE is set."
        );
        return;
    };
    let evtx_path = std::env::var_os("CMTRACE_EVTX_FIXTURE")
        .expect("An EVTX fixture is required with the DSRegCmd fixture");
    let status = std::fs::read_to_string(Path::new(&status_path))
        .unwrap_or_else(|_| panic!("Cannot read DSRegCmd fixture"));
    let entries = parse_evtx_file(Path::new(&evtx_path), 0)
        .unwrap_or_else(|_| panic!("Cannot parse EVTX fixture"));
    assert!(
        !entries.is_empty(),
        "EVTX fixture contains no usable entries"
    );
    let result = analyze(&status, entries);
    for line in capture_report(&result) {
        println!("{line}");
    }
}

#[test]
fn capture_report_exposes_only_counts_and_unlinked_hresult_forms() {
    use EventLogSeverity::{Error, Information, Warning};

    let status = "\n AzureAdJoined : NO\n DomainJoined : YES\n AzureAdPrt : NO\n DRS Discovery Test : FAIL [0x801c0021]\n Client ErrorCode : 0x801c0021\n";
    let entries = [
        (Error, "HRESULT 0x801C0021 HRESULT 0x801c0021"),
        (Warning, "PRIVATE_HOST HRESULT 0x80070005 PRIVATE_TENANT"),
        (Error, "HRESULT -2147024891"),
        (Warning, "HRESULT 2147942405"),
        (Error, "HRESULT 0x8007AbCd"),
        (Warning, "HRESULT 0X8007000D"),
        (Information, "HRESULT 0x8007000d"),
        (Error, "Event 75 port 443 year 2026 count 1234567890"),
        (
            Warning,
            "HRESULT 0x800700051 HRESULT -21470248911 HRESULT 21479424051",
        ),
        (Error, "Session ID=0x8007000d"),
    ]
    .into_iter()
    .enumerate()
    .map(|(id, (severity, message))| EventLogEntry {
        id: id as u64,
        channel: EventLogChannel::SystemLog,
        channel_display: "System".into(),
        provider: "PRIVATE_PROVIDER".into(),
        event_id: 75,
        severity,
        timestamp: "2026-01-01T00:00:00Z".into(),
        computer: Some("PRIVATE_HOST".into()),
        message: message.into(),
        correlation_activity_id: Some("PRIVATE_ACTIVITY".into()),
        source_file: "PRIVATE_PATH.evtx".into(),
    })
    .collect();
    let result = analyze(status, entries);
    assert_eq!(
        capture_report(&result),
        [
            "drs-discovery-code linked=1",
            "unlinked 0x80070005",
            "unlinked -2147024891",
            "unlinked 2147942405",
            "unlinked 0x8007AbCd",
            "unlinked 0X8007000D",
        ]
    );
}
