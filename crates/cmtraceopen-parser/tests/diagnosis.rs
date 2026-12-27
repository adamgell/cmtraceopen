use cmtraceopen_parser::diagnosis::{
    redacted_display_projection, DiagnosisSummary, EventEvidenceRef, EvidenceRef,
};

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
