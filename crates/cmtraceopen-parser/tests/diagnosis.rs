use cmtraceopen_parser::diagnosis::{
    redacted_display_projection, DiagnosisSummary, EventEvidenceRef, EvidenceRef,
};

#[test]
fn public_display_masks_peer_omitted_by_event_byte_limit() {
    let (display, _) = display_with_omitted_peer("FIXTURE-B");
    let serialized = serde_json::to_string(&display).expect("diagnosis serializes");
    assert!(!serialized.contains("FIXTURE-B"), "{serialized}");
}

#[test]
fn public_display_keeps_generated_counts_when_omitted_peer_is_numeric() {
    let (display, expected) = display_with_omitted_peer("2");
    assert!(expected.starts_with("1 of 2 diagnostic-family event records ("));
    assert_eq!(display.coverage_gaps[0].detail, expected);
    let finding = display
        .findings
        .iter()
        .find(|finding| {
            finding
                .coverage_gaps
                .iter()
                .any(|gap| gap.id == display.coverage_gaps[0].id)
        })
        .expect("projection coverage finding");
    assert_eq!(finding.summary, expected);
    assert_eq!(finding.coverage_gaps[0].detail, expected);
}

fn display_with_omitted_peer(peer: &str) -> (DiagnosisSummary, String) {
    use cmtraceopen_parser::diagnosis::{
        CoverageState, EventDiagnosisAccumulator, EventDiagnosisDisposition,
    };
    use cmtraceopen_parser::intune::apps::windows::ime::models::{
        EventLogChannel, EventLogEntry, EventLogSeverity,
    };

    let event = |id| EventLogEntry {
        id,
        channel: EventLogChannel::DeviceManagementAdmin,
        channel_display: "DeviceManagement-Enterprise-Diagnostics-Provider/Admin".into(),
        provider: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider".into(),
        event_id: 75,
        severity: EventLogSeverity::Information,
        timestamp: "2025-01-01T00:00:00Z".into(),
        computer: Some("machine.example.invalid".into()),
        message: "Enrollment completed.".into(),
        correlation_activity_id: None,
        source_file: "DeviceManagement.evtx".into(),
    };
    let push_first = |accumulator: &mut EventDiagnosisAccumulator| {
        let mut first = event(1);
        first.provider = format!("{} on {peer}", first.provider);
        accumulator.push_with_record_identity(first, &[], "", None, Some(0))
    };
    let mut measured = EventDiagnosisAccumulator::new(2, usize::MAX);
    push_first(&mut measured);
    let mut accumulator = EventDiagnosisAccumulator::new(2, measured.stats().retained_event_bytes);
    assert_eq!(
        push_first(&mut accumulator),
        EventDiagnosisDisposition::Retained
    );
    let mut second = event(2);
    second.computer = Some(peer.into());
    assert_eq!(
        accumulator.push_with_record_identity(second, &[], "", None, Some(1)),
        EventDiagnosisDisposition::OmittedRelevant
    );

    let projection = accumulator.finish();
    let expected = projection.coverage_findings[0].coverage_gaps[0]
        .detail
        .clone();
    let display = projection.into_summary(Vec::new(), Vec::new());
    assert_eq!(display.events.len(), 1);
    assert_eq!(display.coverage_gaps[0].state, CoverageState::Capped);
    let EvidenceRef::Event(first) = &display.events[0].evidence[0] else {
        panic!("expected event evidence");
    };
    assert!(first.provider.contains("Diagnostics-Provider on "));
    assert!(!first.provider.ends_with(&format!(" on {peer}")));
    (display, expected)
}

#[test]
fn remote_credential_codes_survive_numeric_machine_redaction() {
    use cmtraceopen_parser::diagnosis::{
        finding_for_coverage, CoverageState, REDACTED_REMOTE_HOST,
    };

    for code in [86, 1326, 1327, 1385] {
        let machine = code.to_string();
        for (context, detail, preserve) in [
            ("credentials rejected", "Logon failure, error ", true),
            ("credentials rejected", "error ", true),
            ("remote source query failed", "error ", false),
            ("access denied", "error ", false),
        ] {
            let reason =
                format!("cannot open remote session to {machine}: {context} ({detail}{code})");
            let finding =
                finding_for_coverage(REDACTED_REMOTE_HOST, CoverageState::AccessDenied, reason);
            let mut summary = DiagnosisSummary::default();
            summary.evidence.push(EvidenceRef::Event(EventEvidenceRef {
                source: format!("Remote: {machine}"),
                provider: "Provider".into(),
                event_id: 404,
                record_id: 1,
                record_id_text: None,
                fallback_identity: None,
                machine: Some(machine.clone()),
                channel: None,
                activity_id: None,
                input_record_index: None,
            }));
            summary.coverage_gaps.push(finding.coverage_gaps[0].clone());
            summary.findings.push(finding);
            let published = redacted_display_projection(summary);
            let text = &published.coverage_gaps[0].detail;
            assert!(!text.contains(&format!("session to {machine}:")), "{text}");
            assert_eq!(
                text.ends_with(&format!("error {code})")),
                preserve,
                "{text}"
            );
            assert_eq!(&published.findings[0].summary, text);
            assert_eq!(&published.findings[0].coverage_gaps[0].detail, text);
        }
    }
}

#[test]
fn machine_redaction_scrubs_raw_lookalikes_but_preserves_generated_tokens() {
    let mut summary = DiagnosisSummary::default();
    // The numeric machine also occurs inside the generated UPN digest.
    for (record_id, machine) in [(1, "labnode"), (2, "1")] {
        summary.evidence.push(EvidenceRef::Event(EventEvidenceRef {
            source: "Remote: [host:0123456789abcdef]".into(),
            provider: "Provider".into(),
            event_id: 404,
            record_id,
            record_id_text: None,
            fallback_identity: None,
            machine: Some(machine.into()),
            channel: None,
            activity_id: None,
            input_record_index: None,
        }));
    }
    summary.overview.headline =
        "[labnode:0123456789abcdef] 0x80070005 alice@contoso.example".into();

    let once = redacted_display_projection(summary);
    let headline = &once.overview.headline;
    assert!(!headline.contains("labnode"), "{headline}");
    assert!(
        headline.ends_with(" 0x80070005 [upn:71502daf0141f764]"),
        "{headline}"
    );
    for evidence in &once.evidence {
        let EvidenceRef::Event(event) = evidence else {
            panic!("expected event evidence");
        };
        assert_eq!(event.source, "Remote: [redacted]");
    }
    assert_eq!(redacted_display_projection(once.clone()), once);
}

#[test]
fn tailwatch_ids_survive_omitted_numeric_machine_redaction() {
    use cmtraceopen_parser::diagnosis::{
        finding_for_coverage, redacted_display_projection_with, CoverageState,
    };

    let prefix = "[tailwatch:0123456789abcdef]/";
    let source = "1/Application";
    let mut evidence = EvidenceRef::from_event(source, "Test.Provider", 100, 3);
    let EvidenceRef::Event(event) = &mut evidence else {
        panic!("expected event evidence");
    };
    event.machine = Some("1".into());
    let mut finding = finding_for_coverage(source, CoverageState::Skipped, "could not read".into());
    finding.finding_id.insert_str(0, prefix);
    finding.coverage_gaps[0].id.insert_str(0, prefix);
    let summary = DiagnosisSummary {
        evidence: vec![evidence],
        coverage_gaps: finding.coverage_gaps.clone(),
        findings: vec![finding],
        ..Default::default()
    };

    let published = redacted_display_projection_with(summary, |rows| rows.evidence.clear());
    assert!(published.evidence.is_empty());
    let finding = &published.findings[0];
    assert_eq!(published.coverage_gaps[0].id, finding.coverage_gaps[0].id);
    for id in [&published.coverage_gaps[0].id, &finding.finding_id] {
        assert!(id.starts_with(prefix), "{id}");
        assert!(!id.contains(source), "{id}");
    }
}
