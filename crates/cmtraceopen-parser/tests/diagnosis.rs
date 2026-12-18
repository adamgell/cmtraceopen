use cmtraceopen_parser::diagnosis::{
    redacted_display_projection, DiagnosisSummary, EventEvidenceRef, EvidenceRef,
};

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
