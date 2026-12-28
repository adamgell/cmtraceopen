use cmtraceopen_parser::diagnosis::{
    adapt_esp_finding, adapt_event_entry, adapt_event_entry_with_data,
    adapt_event_entry_with_data_and_raw_xml, adapt_intune_finding, adapt_log_entry,
    enrich_error_tokens, finding_for_coverage, redacted_display_projection, summarize_cross_source,
    CorrelationBasis, CorrelationEdge, CorrelationStatus, CoverageState, EventEvidenceRef,
    EvidenceRef, FindingClass, TextLogEvidenceRef,
};
use cmtraceopen_parser::intune::apps::windows::ime::models::{
    EventLogChannel, EventLogEntry, EventLogSeverity,
};
use cmtraceopen_parser::intune::enrollment::windows::esp::{
    EspDiagnosticFinding, EspEvidenceRef, EspFindingConfidence, EspFindingSeverity,
};
use cmtraceopen_parser::intune::evidence::IntuneEvidenceRef;
use cmtraceopen_parser::intune::evidence::{
    IntuneFinding, IntuneFindingConfidence, IntuneFindingSeverity,
};
use cmtraceopen_parser::models::log_entry::{LogEntry, Severity};
use cmtraceopen_parser::sccm::SccmEvidenceRef;

fn event_entry(message: &str) -> EventLogEntry {
    EventLogEntry {
        id: 12,
        channel: EventLogChannel::DeviceManagementOperational,
        channel_display: "Microsoft-Windows-DeviceManagement/Operational".into(),
        provider: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider".into(),
        event_id: 75,
        severity: EventLogSeverity::Error,
        timestamp: "2026-08-18T12:00:00Z".into(),
        computer: Some("WIN-TEST".into()),
        message: message.into(),
        correlation_activity_id: Some("activity-1".into()),
        source_file: "MDM.evtx".into(),
    }
}

#[test]
fn timeline_coverage_source_inside_a_password_does_not_expose_its_tail() {
    let source = "timeline:source4:Live|machine8:WIN-TEST|channel11:Application|record12";
    let detail = format!("Password=\"prefix{source}PRIVATE_TAIL\"; ErrorCode=0x80070005");
    let finding = finding_for_coverage(source, CoverageState::Unknown, detail);
    let projected = redacted_display_projection(summarize_cross_source(
        Vec::new(),
        vec![finding],
        Vec::new(),
    ));
    let label = &projected.coverage_gaps[0].source;
    assert!(label.starts_with("timeline:event:"));
    assert!(label.ends_with("|record12"));
    assert_eq!(
        projected.findings[0].title,
        format!("{label} evidence coverage is incomplete")
    );
    let wire = serde_json::to_string(&projected).expect("serialize projected coverage");
    assert!(!wire.contains("PRIVATE_TAIL"));
    assert!(projected.findings[0].summary.contains("0x80070005"));
    assert!(!wire.contains("WIN-TEST"));
}

#[test]
fn timeline_coverage_source_in_a_detail_is_projected_everywhere() {
    let source =
        "timeline:source16:user@example.org|machine8:WIN-TEST|channel11:Application|record12";
    let finding = finding_for_coverage(source, CoverageState::Unknown, format!("Inspect {source}"));
    let projected = redacted_display_projection(summarize_cross_source(
        Vec::new(),
        vec![finding],
        Vec::new(),
    ));
    let gap = &projected.coverage_gaps[0];
    assert_eq!(gap.detail, format!("Inspect {}", gap.source));
    assert_eq!(&projected.findings[0].coverage_gaps[0], gap);
    let wire = serde_json::to_string(&projected).expect("serialize projected coverage");
    assert!(!wire.contains("WIN-TEST"));
}

#[test]
fn dsregcmd_links_hresult_once_and_ignores_session_id_before_bare_cr() {
    use cmtraceopen_parser::dsregcmd::{analyze_text_with_evidence, DsregcmdBundleEvidence};
    use cmtraceopen_parser::intune::apps::windows::ime::models::EventLogAnalysis;

    let unrelated = event_entry("Session ID=0x801c0021\rHRESULT 0x80070005");
    let mut matching = event_entry("Session ID=0x801c0021\rHRESULT 0x801c0021\rHRESULT 0x801c0021");
    matching.id = 13;
    let evidence = DsregcmdBundleEvidence {
        event_log_analysis: Some(EventLogAnalysis {
            entries: vec![unrelated, matching],
            total_entry_count: 2,
            error_entry_count: 2,
            ..Default::default()
        }),
        ..Default::default()
    };
    let status = "\n AzureAdJoined : NO\n DomainJoined : YES\n AzureAdPrt : NO\n DRS Discovery Test : FAIL [0x801c0021]\n Client ErrorCode : 0x801c0021\n";
    let result = analyze_text_with_evidence(status, evidence, jiff::Timestamp::UNIX_EPOCH)
        .expect("capture parses");
    let events = result.event_log_analysis.expect("event evidence");
    let linked: Vec<_> = events
        .correlation_links
        .iter()
        .filter(|link| link.linked_diagnostic_id.as_deref() == Some("drs-discovery-code"))
        .map(|link| link.event_log_entry_id)
        .collect();
    assert_eq!(linked, [13]);
}

#[test]
fn evidence_identity_round_trips_without_flattening_native_refs() {
    let intune = IntuneEvidenceRef {
        evidence_id: "ime-line-1".into(),
        source_artifact_id: "IntuneManagementExtension.log".into(),
    };
    let esp = EspEvidenceRef {
        evidence_id: "esp-event-1".into(),
        source_artifact_id: "esp.evtx".into(),
    };
    let sccm = SccmEvidenceRef {
        artifact_id: "PolicyAgent.log".into(),
        entry_id: "entry-1".into(),
        line_start: Some(10),
        line_end: Some(12),
    };
    let refs = vec![
        EvidenceRef::from_intune(intune.clone()),
        EvidenceRef::from_esp(esp.clone()),
        EvidenceRef::from_sccm(sccm.clone()),
        EvidenceRef::from_dsreg_raw("Client ErrorCode: 0x80070005"),
        EvidenceRef::from_text_log(TextLogEvidenceRef {
            source: "PolicyAgent.log".into(),
            file_path: "C:/evidence/PolicyAgent.log".into(),
            line_number: 42,
            entry_id: 7,
            archive_record_index: None,
        }),
        EvidenceRef::from_event("MDM.evtx", "Microsoft-Windows-DeviceManagement", 75, 12),
    ];
    let wire = serde_json::to_string(&refs).expect("serialize refs");
    let decoded: Vec<EvidenceRef> = serde_json::from_str(&wire).expect("deserialize refs");
    assert_eq!(refs, decoded);
    assert!(refs
        .iter()
        .all(|reference| !reference.stable_id().is_empty()));
    assert!(refs
        .iter()
        .any(|reference| reference.source_reference().contains("PolicyAgent.log")));
    assert_eq!(
        refs.last().expect("event reference").source_reference(),
        "MDM.evtx#Microsoft-Windows-DeviceManagement:75:12"
    );
}

#[test]
fn event_identity_uses_channel_and_lossless_record_text() {
    let reference = EvidenceRef::Event(EventEvidenceRef {
        source: "Application.evtx".into(),
        provider: "Provider".into(),
        event_id: 100,
        record_id: 9_007_199_254_740_992,
        record_id_text: Some("9007199254740993".into()),
        fallback_identity: None,
        machine: Some("WIN-TEST".into()),
        channel: Some("Application".into()),
        activity_id: None,
        input_record_index: None,
    });
    let stable_id = reference.stable_id();
    assert!(stable_id.contains("Application"));
    assert!(stable_id.contains("9007199254740993"));
    assert!(!stable_id.contains("9007199254740992"));
    assert_eq!(
        reference.source_reference(),
        "Application.evtx/WIN-TEST/Application#Provider:100:9007199254740993"
    );
}

#[test]
fn event_identity_is_unambiguous_when_fields_contain_delimiters() {
    let with_delimiter_in_source = EventEvidenceRef {
        source: "alpha:beta".into(),
        provider: "Provider".into(),
        event_id: 100,
        record_id: 42,
        record_id_text: None,
        fallback_identity: None,
        machine: Some("gamma".into()),
        channel: Some("Application".into()),
        activity_id: None,
        input_record_index: None,
    };
    let with_delimiter_in_machine = EventEvidenceRef {
        source: "alpha".into(),
        machine: Some("beta:gamma".into()),
        ..with_delimiter_in_source.clone()
    };

    assert_ne!(
        with_delimiter_in_source.stable_id(),
        with_delimiter_in_machine.stable_id(),
        "field boundaries must remain part of the evidence identity"
    );
}

#[test]
fn timeline_coverage_preserves_sccm_artifact_and_custom_finding() {
    let artifact = "timeline:source1:x";
    let mut finding = finding_for_coverage(
        artifact,
        CoverageState::Absent,
        "SCCM source coverage is incomplete.".into(),
    );
    // The SCCM adapter uses the artifact ID for both the gap ID and its source.
    finding.coverage_gaps[0].id = artifact.into();
    finding.finding_id = "sccm-policy-coverage".into();
    finding.title = "Policy evidence is incomplete".into();
    finding.summary = "PolicyAgent.log was absent.".into();
    finding.recommended_checks = vec!["Collect PolicyAgent.log.".into()];
    let summary = summarize_cross_source(Vec::new(), vec![finding], Vec::new());
    let projected = redacted_display_projection(summary.clone());
    assert_eq!(projected.coverage_gaps, summary.coverage_gaps);
    assert_eq!(projected.findings, summary.findings);
}

#[test]
fn timeline_coverage_preserves_independent_parent_fields() {
    let mut finding = finding_for_coverage(
        "timeline:source4:Live|machine8:WIN-TEST|channel11:Application|record12",
        CoverageState::Unknown,
        "process start identity requires a nonzero process id".into(),
    );
    finding.finding_id = "policy-inspection".into();
    finding.summary = "Inspect the process evidence.".into();
    let summary = redacted_display_projection(summarize_cross_source(
        Vec::new(),
        vec![finding],
        Vec::new(),
    ));
    let parent = &summary.findings[0];
    assert_eq!(parent.finding_id, "policy-inspection");
    assert_eq!(parent.summary, "Inspect the process evidence.");
    assert_eq!(parent.coverage_gaps, summary.coverage_gaps);
    assert!(!serde_json::to_string(&summary)
        .unwrap()
        .contains("WIN-TEST"));
}

#[test]
fn coverage_states_are_non_assertive_findings() {
    for state in [
        CoverageState::Unknown,
        CoverageState::Absent,
        CoverageState::AccessDenied,
        CoverageState::Capped,
        CoverageState::Skipped,
        CoverageState::Unsupported,
        CoverageState::Malformed,
        CoverageState::ProviderDescriptionUnavailable,
    ] {
        let finding = finding_for_coverage(
            "autopilot",
            state,
            "required event source unavailable".into(),
        );
        assert_eq!(finding.class, FindingClass::CoverageGap);
        assert!(finding.evidence.is_empty());
        assert!(!finding.coverage_gaps.is_empty());
        assert!(!matches!(finding.class, FindingClass::ConfirmedFailure));
    }
}

#[test]
fn source_adapters_preserve_unknown_coverage_without_claiming_failure() {
    let intune = adapt_intune_finding(&IntuneFinding {
        finding_id: "intune-finding".into(),
        severity: IntuneFindingSeverity::Error,
        confidence: IntuneFindingConfidence::High,
        title: "IME failure".into(),
        summary: "The source is incomplete.".into(),
        recommended_checks: vec!["Collect IME".into()],
        evidence: Vec::new(),
        coverage_gap_ids: vec!["ime-gap".into()],
    });
    let esp = adapt_esp_finding(&EspDiagnosticFinding {
        finding_id: "esp-finding".into(),
        severity: EspFindingSeverity::Warning,
        confidence: EspFindingConfidence::Medium,
        title: "ESP warning".into(),
        summary: "The source is incomplete.".into(),
        recommended_checks: vec!["Collect ESP".into()],
        evidence: Vec::new(),
        coverage_gap_ids: vec!["esp-gap".into()],
    });
    for finding in [intune, esp] {
        assert_eq!(finding.class, FindingClass::LikelyContributor);
        assert_eq!(finding.coverage_gaps[0].state, CoverageState::Unknown);
    }
}

#[test]
fn event_adapter_keeps_evidence_and_classifies_explicit_failure() {
    let event = adapt_event_entry(event_entry("Enrollment failed with 0x80070005"));
    assert!(!event.evidence.is_empty());
    assert!(!event.findings.is_empty());
    assert!(event
        .findings
        .iter()
        .all(|finding| { !finding.evidence.is_empty() || !finding.coverage_gaps.is_empty() }));
    assert!(event
        .findings
        .iter()
        .any(|finding| finding.class == FindingClass::ConfirmedFailure));
}

#[test]
fn success_status_and_zero_error_code_are_not_failures() {
    let mut entry = event_entry("Enrollment completed");
    entry.severity = EventLogSeverity::Information;
    let diagnosis = adapt_event_entry_with_data(
        entry,
        &[
            "Status=Completed".into(),
            "ErrorCode=0".into(),
            "ErrorDescription=No error".into(),
        ],
    );
    assert!(diagnosis.findings.is_empty());
}

#[test]
fn missing_record_ids_include_raw_xml_in_content_identity() {
    let mut first = event_entry("same event");
    first.id = 0;
    let second = first.clone();
    let first_id = adapt_event_entry_with_data_and_raw_xml(
        first,
        &[],
        r#"<Event><Provider Name="first"/></Event>"#,
    )
    .evidence[0]
        .stable_id();
    let second_id = adapt_event_entry_with_data_and_raw_xml(
        second,
        &[],
        r#"<Event><Provider Name="second"/></Event>"#,
    )
    .evidence[0]
        .stable_id();
    assert_ne!(first_id, second_id);
}

#[test]
fn text_log_adapter_preserves_source_line_identity() {
    let entry = LogEntry {
        id: 7,
        line_number: 12,
        message: "Install failed with 0x80070005".into(),
        severity: Severity::Error,
        source_file: Some("IntuneManagementExtension.log".into()),
        file_path: "IntuneManagementExtension.log".into(),
        ..LogEntry::default()
    };
    let finding = adapt_log_entry(entry).expect("error log should produce a finding");
    assert_eq!(finding.class, FindingClass::ConfirmedFailure);
    assert!(finding.evidence[0]
        .source_reference()
        .contains("IntuneManagementExtension.log:12"));
}

#[test]
fn event_family_rules_cover_autopilot_esp_mdm_and_configmgr() {
    let families = [
        (
            EventLogChannel::Autopilot,
            "Autopilot",
            "Autopilot deployment failed",
        ),
        (
            EventLogChannel::ProvisioningDiagnosticsAdmin,
            "ESP",
            "ESP workload failed",
        ),
        (
            EventLogChannel::DeviceManagementOperational,
            "MDM",
            "MDM enrollment failed",
        ),
        (
            EventLogChannel::Other("ConfigMgr".into()),
            "ConfigMgr",
            "ConfigMgr client failed",
        ),
    ];
    for (channel, family, message) in families {
        let mut entry = event_entry(message);

        entry.channel = channel;
        entry.channel_display = family.into();
        entry.provider = family.into();
        let diagnosis = adapt_event_entry(entry);
        assert!(format!("{:?}", diagnosis.family)
            .to_ascii_lowercase()
            .contains(&family.to_ascii_lowercase()));
        assert!(diagnosis
            .findings
            .iter()
            .all(|finding| { !finding.evidence.is_empty() || !finding.coverage_gaps.is_empty() }));
    }
}
#[test]
fn response_text_does_not_misclassify_mdm_as_esp() {
    let mut entry = event_entry("Enrollment response received");
    entry.severity = EventLogSeverity::Information;
    let diagnosis = adapt_event_entry(entry);
    assert_eq!(
        diagnosis.family,
        cmtraceopen_parser::diagnosis::EventFamily::MdmEnrollment
    );
}
#[test]
fn contradictory_event_is_not_reduced_to_success_or_failure() {
    let event = adapt_event_entry(event_entry("Enrollment succeeded but final status failed"));
    assert!(event
        .findings
        .iter()
        .any(|finding| finding.class == FindingClass::ContradictoryEvidence));
}

#[test]
fn error_tokens_are_lossless_for_known_unknown_malformed_signed_and_hex_inputs() {
    let tokens = enrich_error_tokens(
        "known 0x80070005 unknown 0xDEADBEEF malformed 0xZZZZ signed -2147024891",
    );
    assert!(tokens
        .iter()
        .any(|token| token.raw == "0x80070005" && token.hex.is_some()));
    assert!(tokens
        .iter()
        .any(|token| token.raw == "0xDEADBEEF" && token.hex.is_some()));
    assert!(tokens
        .iter()
        .any(|token| token.raw == "0xZZZZ" && token.malformed));
    assert!(tokens
        .iter()
        .any(|token| token.raw == "-2147024891" && token.decimal == Some(-2147024891)));
}

#[test]
fn empty_correlation_assignment_does_not_consume_the_next_line() {
    let tokens = enrich_error_tokens("ActivityID=\nSession ID=-2147024891; ErrorCode=0x80070005");
    assert_eq!(
        tokens
            .iter()
            .map(|token| token.raw.as_str())
            .collect::<Vec<_>>(),
        ["0x80070005"]
    );
}

#[test]
fn colon_delimited_event_data_keeps_correlation_ids_out_of_error_tokens() {
    let event = adapt_event_entry_with_data(
        event_entry("Enrollment completed"),
        &[
            "Session ID: -2147024891".into(),
            "Parent Activity ID: flag=0x80070490".into(),
            "ErrorCode: 0x80070005".into(),
        ],
    );
    assert_eq!(
        event
            .error_tokens
            .iter()
            .map(|token| token.raw.as_str())
            .collect::<Vec<_>>(),
        ["0x80070005"]
    );
}

#[test]
fn event_data_fallback_summary_keeps_correlation_ids_out_of_error_tokens() {
    for value in [
        "flag=0x80070490",
        "flag=0x80070490; note",
        "\u{a0}flag=0x80070490",
        "flag=0x80070490\u{a0}",
    ] {
        let event = adapt_event_entry_with_data(
            event_entry(&format!(
                "Parent Activity ID: {value}; ErrorCode: 0x80070005"
            )),
            &[
                format!("Parent Activity ID={value}"),
                "ErrorCode=0x80070005".into(),
            ],
        );
        assert_eq!(
            event
                .error_tokens
                .iter()
                .map(|token| token.raw.as_str())
                .collect::<Vec<_>>(),
            ["0x80070005"]
        );
    }

    let event = adapt_event_entry_with_data(
        event_entry("Session: HRESULT=0x80070005"),
        &["Session=12345678".into()],
    );
    assert_eq!(
        event
            .error_tokens
            .iter()
            .map(|token| token.raw.as_str())
            .collect::<Vec<_>>(),
        ["0x80070005"]
    );
}

#[test]
fn fallback_details_exclude_a_dotted_activity_id_from_error_tokens() {
    let details = "ActivityId=build.2147942405 ErrorCode=0x80070005";
    let message = format!("Details: {details}");
    let fields = [format!("Details={details}")];
    let xml = format!(
        r#"<Event><EventData><Data Name="Details"><![CDATA[{details}]]></Data></EventData></Event>"#
    );
    for (case, event) in [
        (
            "no XML",
            adapt_event_entry_with_data(event_entry(&message), &fields),
        ),
        (
            "native fallback with XML",
            adapt_event_entry_with_data_and_raw_xml(event_entry(&message), &fields, &xml),
        ),
        (
            "XML alone",
            adapt_event_entry_with_data_and_raw_xml(event_entry("Enrollment completed"), &[], &xml),
        ),
    ] {
        let codes: Vec<_> = event
            .error_tokens
            .iter()
            .map(|token| token.raw.as_str())
            .collect();
        assert_eq!(codes, ["0x80070005"], "{case}");
    }
}

#[test]
fn diagnosis_boundary_structured_source_port_is_not_an_error_code() {
    let fields = [
        "Status=Success".into(),
        "Source Port=1355".into(),
        "ErrorCode=0x80070005".into(),
    ];
    let event = adapt_event_entry_with_data(event_entry("MDM enrollment event received"), &fields);
    let codes: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
    assert_eq!(codes, ["0x80070005"]);
}

#[test]
fn diagnosis_boundary_success_ignores_ports_and_record_ids() {
    let cases = [
        ("Url=https://mdm.example:1355/", ""),
        (
            "SourcePort=1355",
            r#"<Event><EventData><Data Name="SourcePort">1355</Data></EventData></Event>"#,
        ),
        (
            "EventRecordID=4242",
            "<Event><System><EventRecordID>4242</EventRecordID></System></Event>",
        ),
        (
            "SystemTime=2026-10-06T18:40:00.000Z",
            r#"<Event><System><TimeCreated SystemTime="2026-10-06T18:40:00.000Z"/></System></Event>"#,
        ),
        (
            "",
            r#"<Event><EventData><Data Name="Source Port">1355</Data></EventData></Event>"#,
        ),
        (
            "",
            "<Event><System><EventRecordID>4242</EventRecordID></System></Event>",
        ),
    ];
    let results = cases.map(|(field, xml)| {
        let mut fields = Vec::new();
        if !field.is_empty() {
            fields.push(field.into());
        }
        fields.push("Status=Success".into());
        let mut entry = event_entry("MDM enrollment event received");
        entry.severity = EventLogSeverity::Information;
        let event = adapt_event_entry_with_data_and_raw_xml(entry, &fields, xml);
        let codes: Vec<_> = event
            .error_tokens
            .into_iter()
            .map(|token| token.raw)
            .collect();
        let contradiction = event
            .findings
            .iter()
            .any(|finding| finding.class == FindingClass::ContradictoryEvidence);
        (codes, contradiction)
    });
    assert_eq!(
        results,
        std::array::from_fn(|_| (Vec::<String>::new(), false))
    );
}

#[test]
fn event_record_ids_do_not_create_error_links() {
    use cmtraceopen_parser::diagnosis::error_code_search_text;
    for metadata in [
        r#"{"eventRecordId":1355,"eventRecordIdText":"1355"}"#,
        "{\"eventRecordId\":\n  1355,\"eventRecordIdText\":\n  \"1355\"}",
        "EventRecordID:\u{a0}1355",
        "Event Record ID:\u{a0}1355",
        "Event Record ID\u{a0}:\u{a0}1355",
        "Event\u{a0}Record ID:1355",
        "Event_Record_ID:\u{a0}1355",
    ] {
        assert!(
            !error_code_search_text(metadata).contains("1355"),
            "{metadata:?}"
        );
        let visible = error_code_search_text(&format!("{metadata}; error:1355"));
        assert_eq!(visible.matches("1355").count(), 1, "{metadata:?}");
        assert!(visible.contains("error:1355"), "{metadata:?}");
    }
}

#[test]
fn timestamp_digits_do_not_create_error_links() {
    use cmtraceopen_parser::diagnosis::error_code_search_text;
    for timestamp in [
        "TimeCreated=2026-03-12T16:00:54Z",
        "SystemTime: 2026-03-12T16:00:54.1234567+02:00",
        r#""TimeCreated":"2026-03-12T16:00:54Z""#,
    ] {
        let original = format!("{timestamp} ErrorCode=2026");
        assert!(!error_code_search_text(timestamp).contains("2026"));
        assert_eq!(error_code_search_text(&original).matches("2026").count(), 1);
        assert!(error_code_search_text(&original).contains("errorcode=2026"));
    }
    assert!(error_code_search_text("TimeCreated= ErrorCode=2026").contains("errorcode=2026"));
}

#[test]
fn diagnosis_boundary_time_created_year_is_not_an_error_code() {
    // Reduced from event-log-engine-input.json, record 89641.
    let xml =
        r#"<Event><System><TimeCreated SystemTime="2026-10-06T18:40:00.000Z"/></System></Event>"#;
    let mut entry = event_entry("Auto MDM Enroll: Failed");
    entry.id = 89641;
    entry.event_id = 76;
    let fields = ["Data=Auto MDM Enroll: Failed".into()];
    let event = adapt_event_entry_with_data_and_raw_xml(entry, &fields, xml);
    assert!(event
        .findings
        .iter()
        .any(|finding| { finding.class == FindingClass::ConfirmedFailure }));
    assert!(event.error_tokens.is_empty(), "{:?}", event.error_tokens);

    let tokens = enrich_error_tokens(&format!("{xml} ErrorCode=2026"));
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].raw, "2026");
}

#[test]
fn diagnosis_boundary_ignores_activity_id_fragments_around_an_xml_comment() {
    for message in [
        "MDM enrollment event received",
        "Enrollment failed & needs attention",
        "Threshold < 10",
        "Incomplete <Message",
    ] {
        let mut entry = event_entry(message);
        entry.severity = EventLogSeverity::Information;
        let xml = "<Event><Message>ActivityID={80070490<!--0x80004005-->-abcd-4fab-8fed-abcdefabcdef} ErrorCode=0x80070005</Message></Event>";
        let event = adapt_event_entry_with_data_and_raw_xml(entry, &[], xml);
        let actual: Vec<_> = event
            .error_tokens
            .iter()
            .map(|token| token.raw.as_str())
            .collect();
        assert_eq!(actual, ["0x80070005"], "{message}");
    }
}

#[test]
fn diagnosis_boundary_ignores_error_literals_in_xml_comments() {
    let mut entry = event_entry("MDM enrollment event received");
    entry.severity = EventLogSeverity::Information;
    let xml = r#"<Event><!--<Data Name="Status">0x80070005</Data>--><Data Name="Status">Success</Data></Event>"#;
    let event = adapt_event_entry_with_data_and_raw_xml(entry, &[], xml);
    assert!(event.error_tokens.is_empty(), "{:?}", event.error_tokens);
    assert!(event.findings.is_empty());
}

#[test]
fn diagnosis_boundary_structured_security_values_carry_no_equality() {
    for label in [
        "Account Name",
        "Account Domain",
        "Workstation Name",
        "Source Network Address",
    ] {
        for name in ["fixture-a", "fixture-b"] {
            let mut entry = event_entry("MDM enrollment event received");
            entry.severity = EventLogSeverity::Information;
            let fields = ["Status=Failed".into(), format!("{label}={name}")];
            let event = adapt_event_entry_with_data(entry, &fields);
            let summary = redacted_display_projection(summarize_cross_source(
                vec![event],
                Vec::new(),
                Vec::new(),
            ));
            assert!(
                summary
                    .findings
                    .iter()
                    .any(|f| f.summary.contains(&format!("{label}=restricted"))),
                "{label}"
            );
            assert!(!serde_json::to_string(&summary).unwrap().contains(name));
        }
    }
}

#[test]
fn diagnosis_boundary_equal_end_overlaps_do_not_identify_the_credential() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_text;
    let scrub = |secret| {
        redact_text(&format!(
            "Password=\"{secret}; Account Name: fixture-a\"\nErrorCode=0x80070005"
        ))
    };
    assert_eq!(scrub("first"), scrub("second"));
    assert!(scrub("first").ends_with("ErrorCode=0x80070005"));
}

#[test]
fn diagnosis_boundary_xml_status_requires_a_complete_visible_field() {
    let classes = [
        r#"<Event><EventData><Data Name="Status">Failed</Data></EventData></Event>"#,
        r#"<Event><EventData><!--<Data Name="Status">Failed</Data>--><Data Name="Status">Success</Data></EventData></Event>"#,
        r#"<Event><EventData><Data Name="Status">Failed"#,
    ]
    .map(|xml| {
        let mut entry = event_entry("MDM enrollment event received");
        entry.severity = EventLogSeverity::Information;
        adapt_event_entry_with_data_and_raw_xml(entry, &[], xml)
            .findings
            .into_iter()
            .map(|finding| finding.class)
            .collect::<Vec<_>>()
    });
    assert_eq!(
        classes,
        [
            vec![FindingClass::ConfirmedFailure],
            vec![],
            vec![FindingClass::CoverageGap],
        ]
    );
}

#[test]
fn diagnosis_boundary_context_free_rendered_values_carry_no_equality() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_text;

    for label in ["Account Name", "Workstation Name", "Source Network Address"] {
        let scrub = |name| redact_text(&format!("{label}: {name}\nErrorCode=0x80070005"));
        assert_eq!(scrub("fixture-a"), scrub("fixture-b"));
        assert!(scrub("fixture-a").ends_with("ErrorCode=0x80070005"));
    }
    let crossing = |secret| {
        redact_text(&format!(
            "Password=\"{secret}; Account Name: fixture-a\" tail\nErrorCode=0x80070005"
        ))
    };
    assert_eq!(crossing("first"), crossing("second"));
    assert!(crossing("first").ends_with("ErrorCode=0x80070005"));
}

#[test]
fn diagnosis_boundary_nested_credential_masks_payload_but_keeps_independent_status() {
    let message = "MDM enrollment event received";
    let password = "Password=CredentialData:";
    let anonymous = "Data1=Enrollment completed 0xDEADBEEF";
    let payload = "Payload=Enrollment completed 0xDEADBEEF";
    let anonymous_xml =
        "<Event><EventData><Data>Enrollment completed 0xDEADBEEF</Data></EventData></Event>";
    let payload_xml = r#"<Event><EventData><Data Name="Payload">Enrollment completed 0xDEADBEEF</Data></EventData></Event>"#;
    for (text, fields, xml, confirmed) in [
        (
            message,
            vec!["CredentialData="],
            r#"<Event><EventData><Data Name="Status">Failed</Data></EventData></Event>"#,
            false,
        ),
        ("CredentialData:", vec![anonymous], anonymous_xml, true),
        ("CredentialData:", vec![payload], payload_xml, true),
        (message, vec![password], "", true),
        (
            message,
            vec!["Password=Enrollment completed 0xDEADBEEF CredentialData:"],
            "",
            true,
        ),
        (message, vec![password, anonymous], "", true),
        (message, vec![password, anonymous], anonymous_xml, true),
        (message, vec![password, payload], "", true),
        (message, vec![password, payload], payload_xml, true),
        (message, vec![password, "Status=", anonymous], "", true),
        (
            message,
            vec![password, "Status=", anonymous],
            anonymous_xml,
            true,
        ),
        (
            message,
            vec![password, "Status=Payload:", payload],
            payload_xml,
            true,
        ),
    ] {
        let mut entry = event_entry(text);
        entry.severity = EventLogSeverity::Information;
        let first = format!("{fields:?}, XML present {}", !xml.is_empty());
        let mut data: Vec<String> = fields.into_iter().map(str::to_owned).collect();
        data.push("Status=Failed".into());
        let event = adapt_event_entry_with_data_and_raw_xml(entry, &data, xml);
        assert!(event.error_tokens.is_empty(), "{first}");
        assert!(
            event
                .findings
                .iter()
                .all(|finding| finding.class != FindingClass::ContradictoryEvidence),
            "{first}"
        );
        assert_eq!(
            event
                .findings
                .iter()
                .any(|finding| finding.class == FindingClass::ConfirmedFailure),
            confirmed,
            "{first}"
        );
        let summary = redacted_display_projection(summarize_cross_source(
            vec![event],
            Vec::new(),
            Vec::new(),
        ));
        let wire = serde_json::to_string(&summary).unwrap();
        assert_eq!(wire.contains("Status=Failed"), confirmed, "{first}");
        assert!(!wire.contains("Enrollment completed"), "{first}");
        assert!(!wire.contains("0xDEADBEEF"), "{first}");
    }
}

#[test]
fn diagnosis_boundary_hidden_status_cannot_confirm_failure() {
    for (message, fields, xml) in [
        ("CredentialData:", vec!["Status=Failed".into()], ""),
        (
            "CredentialData:",
            vec!["Status=Failed".into()],
            r#"<Event><EventData><Data Name="Status">Failed</Data></EventData></Event>"#,
        ),
        (
            "MDM enrollment event received",
            vec![],
            r#"<Event><CredentialData><Data Name="Status">Failed</Data></CredentialData></Event>"#,
        ),
    ] {
        let mut entry = event_entry(message);
        entry.severity = EventLogSeverity::Information;
        let diagnosis = adapt_event_entry_with_data_and_raw_xml(entry, &fields, xml);
        assert!(
            !diagnosis
                .findings
                .iter()
                .any(|finding| { finding.class == FindingClass::ConfirmedFailure }),
            "{message}"
        );
    }
}

#[test]
fn diagnosis_boundary_credential_xml_does_not_restore_a_hidden_value() {
    let xml = r#"<Event><EventData><Data Name="Payload">0xDEADBEEF</Data><Data Name="ErrorCode">0x80070005</Data></EventData></Event>"#;
    let event = adapt_event_entry_with_data_and_raw_xml(
        event_entry("CredentialData:"),
        &["Payload=0xDEADBEEF".into()],
        xml,
    );
    let tokens: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
    assert_eq!(tokens, ["0x80070005"]);
}

#[test]
fn diagnosis_boundary_credential_split_across_cdata_does_not_leak() {
    let event = adapt_event_entry_with_data_and_raw_xml(
        event_entry("CredentialData:"),
        &["Payload=fixture & 0xDEADBEEF".into()],
        r#"<Event><EventData><Data Name="Payload">fixture &amp; <![CDATA[0xDEADBEEF]]></Data><Data Name="Payload"><![CDATA[0x80070005]]></Data></EventData></Event>"#,
    );
    let tokens: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
    assert_eq!(tokens, ["0x80070005"]);
}

#[test]
fn diagnosis_boundary_unnamed_credential_counts_empty_positions() {
    for (field, prefix) in [
        ("Data1", ""),
        ("Data2", "<Data/><Data Name=\"Label\">x</Data>"),
    ] {
        let event = adapt_event_entry_with_data_and_raw_xml(
            event_entry("CredentialData:"),
            &[format!("{field}=0xDEADBEEF")],
            &format!("<Event><EventData>{prefix}<Data>0xDEADBEEF</Data><Data>0x80070005</Data></EventData></Event>"),
        );
        let tokens: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
        assert_eq!(tokens, ["0x80070005"], "{field}");
    }
}

#[test]
fn diagnosis_boundary_signed_and_hex_codes_need_whole_tokens() {
    for input in ["code_0x80070005", "code_-2147024891"] {
        assert!(enrich_error_tokens(input).is_empty(), "{input}");
    }
    for input in ["0x80070005", "-2147024891", "0xZZZZ"] {
        assert_eq!(enrich_error_tokens(input)[0].raw, input);
    }
}

#[test]
fn diagnosis_boundary_semicolon_account_is_not_searchable() {
    let filtered = cmtraceopen_parser::diagnosis::error_code_search_text(
        "Status: Success; Account Name: 0x80070005; Status: untrusted-tail\nErrorCode: 0x80070490",
    );
    assert!(!filtered.contains("0x80070005"));
    assert!(!filtered.contains("untrusted-tail"));
    assert!(filtered.contains("0x80070490"));
}

#[test]
fn diagnosis_boundary_session_id_comments_keep_only_the_sibling_error() {
    use cmtraceopen_parser::diagnosis::error_code_search_text;

    for identity in [
        "<SessionId><!--provider-->0x80070490</SessionId>",
        "<SessionId><?trace?>0x80070490</SessionId>",
        r#"<Data Name="SessionId">fixture<!--provider-->0x80070490</Data>"#,
    ] {
        let xml = format!("<Event>{identity}<ErrorCode>0x80070005</ErrorCode></Event>");
        let visible = error_code_search_text(&xml);
        assert!(!visible.contains("0x80070490"), "{visible}");
        assert!(visible.contains("0x80070005"), "{visible}");
        let tokens = enrich_error_tokens(&xml);
        let codes: Vec<_> = tokens.iter().map(|token| token.raw.as_str()).collect();
        assert_eq!(codes, ["0x80070005"], "{xml}");
    }
}

#[test]
fn diagnosis_boundary_xml_session_id_preserves_physical_line_breaks() {
    for end in ["\r", "\n", "\r\n"] {
        let xml = format!(
            "<Event><ErrorCode>0x80070005</ErrorCode><SessionId>8765{end}4321</SessionId>Policy version DEADBEEF</Event>"
        );
        let event = adapt_event_entry_with_data_and_raw_xml(
            event_entry("MDM enrollment event received"),
            &[],
            &xml,
        );
        for tokens in [enrich_error_tokens(&xml), event.error_tokens] {
            let codes: Vec<_> = tokens.iter().map(|t| t.raw.as_str()).collect();
            assert_eq!(codes, ["0x80070005"], "{xml:?}");
        }
    }
}

#[test]
fn repeated_url_ports_do_not_mask_a_final_exit_code() {
    use cmtraceopen_parser::error_db::lookup::contains_code_token;

    let mut text = "https://mdm.example:1355/,".repeat(4096);
    assert!(!contains_code_token(&text, "1355"));
    text.push_str(" exit code:1355");
    assert!(contains_code_token(&text, "1355"));
}

#[test]
fn repeated_literal_host_parentheses_preserve_an_outer_error_wrapper() {
    use cmtraceopen_parser::error_db::lookup::contains_code_token;

    let ports = "https://mdm)edge.example:1355/ ".repeat(2048);
    for (opening, closing) in [(r#"(see "docs)" "#, ""), (r#"details="(see "#, "\"")] {
        let mut text = format!("{ports}{opening}(https://mdm)edge.example:1355/) ");
        assert!(!contains_code_token(&text, "1355"));
        text.push_str("https://mdm.example)error:1355");
        text.push_str(closing);
        assert!(contains_code_token(&text, "1355"), "{opening}");
        let tokens = enrich_error_tokens(&text);
        assert_eq!(tokens.len(), 1, "{opening}");
        assert_eq!(tokens[0].raw, "1355");
    }
}

#[test]
fn rendered_failure_context_stops_at_the_source_port_line_boundary() {
    for end in ["\r", "\n", "\r\n"] {
        for message in [
            format!("Failure Reason:\t-{end}Source Port:\t12345"),
            format!("Source Port:\t12345{end}Failure Reason:\t-"),
        ] {
            assert!(enrich_error_tokens(&message).is_empty(), "{message:?}");
            let event = adapt_event_entry(event_entry(&message));
            assert!(event.error_tokens.is_empty(), "{message:?}");
        }
    }
}

#[test]
fn session_identity_cannot_supply_a_standalone_event_error() {
    let identity = "SessionId=0x80070005";
    assert!(enrich_error_tokens(identity).is_empty());
    let event = adapt_event_entry(event_entry(identity));
    assert!(event.error_tokens.is_empty());

    let message = format!("{identity}\rHRESULT 0x80070490");
    let event = adapt_event_entry(event_entry(&message));
    let raw: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
    assert_eq!(raw, ["0x80070490"]);
}

#[test]
fn bare_numeric_tokens_require_local_error_context() {
    let tokens =
        enrich_error_tokens("No error was reported. Policy version 20260818 applied deadbeef");
    assert!(!tokens.iter().any(|token| token.raw == "20260818"));
    assert!(!tokens.iter().any(|token| token.raw == "deadbeef"));
    let contextual = enrich_error_tokens("Error status 20260818");
    assert!(contextual.iter().any(|token| token.raw == "20260818"));
}

#[test]
fn cross_source_summary_preserves_refs_gaps_and_timestamp_ambiguity() {
    let event = adapt_event_entry(event_entry("Enrollment failed with 0x80070005"));
    let text_finding = adapt_log_entry(LogEntry {
        id: 7,
        line_number: 42,
        message: "Install failed".into(),
        severity: Severity::Error,
        source_file: Some("IntuneManagementExtension.log".into()),
        file_path: "IntuneManagementExtension.log".into(),
        ..LogEntry::default()
    })
    .expect("text finding");
    let summary = summarize_cross_source(
        vec![event],
        vec![
            text_finding,
            finding_for_coverage(
                "intune",
                CoverageState::Absent,
                "IME log was not captured".into(),
            ),
        ],
        vec![CorrelationEdge {
            left: "event:1".into(),
            right: Some("ime:2".into()),
            basis: CorrelationBasis::TimestampOnly,
            status: CorrelationStatus::Ambiguous,
            candidate_ids: Vec::new(),
            evidence: Vec::new(),
        }],
    );
    assert!(!summary.findings.is_empty());
    assert!(summary
        .coverage_gaps
        .iter()
        .any(|item| item.source == "intune" && item.state == CoverageState::Absent));
    assert!(summary
        .correlations
        .iter()
        .all(|edge| edge.basis != CorrelationBasis::TimestampOnly
            || edge.status != CorrelationStatus::Exact));
    assert!(!summary.evidence.is_empty());
}

#[test]
fn autopilot_failure_rule_requires_explicit_profile_status() {
    let mut entry = event_entry("Autopilot profile operation failed");
    entry.channel = EventLogChannel::Autopilot;
    entry.channel_display =
        "Microsoft-Windows-ModernDeployment-Diagnostics-Provider/Autopilot".into();
    entry.provider = "Microsoft-Windows-ModernDeployment-Diagnostics-Provider".into();
    entry.event_id = 153;
    entry.severity = EventLogSeverity::Error;
    let diagnosis = adapt_event_entry_with_data(
        entry,
        &[
            "ProfileName=Windows 11".into(),
            "ProfileStatus=Failed".into(),
            "ErrorCode=0x80070005".into(),
        ],
    );
    let finding = diagnosis
        .findings
        .iter()
        .find(|finding| finding.finding_id.contains("autopilot-profile"))
        .expect("autopilot profile rule finding");
    assert_eq!(finding.class, FindingClass::ConfirmedFailure);
    assert_eq!(
        finding.confidence,
        cmtraceopen_parser::diagnosis::FindingConfidence::High
    );
    assert!(finding.summary.contains("ProfileStatus=Failed"));
}

#[test]
fn autopilot_without_terminal_status_reports_a_coverage_gap() {
    let mut entry = event_entry("Autopilot profile operation started");
    entry.channel = EventLogChannel::Autopilot;
    entry.channel_display =
        "Microsoft-Windows-ModernDeployment-Diagnostics-Provider/Autopilot".into();
    entry.provider = "Microsoft-Windows-ModernDeployment-Diagnostics-Provider".into();
    entry.event_id = 153;
    entry.severity = EventLogSeverity::Information;
    let diagnosis = adapt_event_entry_with_data(entry, &["ProfileName=Windows 11".into()]);
    assert!(diagnosis.findings.iter().any(|finding| {
        finding.finding_id.contains("autopilot-profile")
            && finding.class == FindingClass::CoverageGap
    }));
    assert!(diagnosis
        .findings
        .iter()
        .all(|finding| { finding.class != FindingClass::ConfirmedFailure }));
}

#[test]
fn esp_malformed_status_is_visible_without_a_failure_claim() {
    let mut entry = event_entry("ESP phase status received");
    entry.channel = EventLogChannel::ProvisioningDiagnosticsAdmin;
    entry.channel_display = "Microsoft-Windows-Provisioning-Diagnostics-Provider/Admin".into();
    entry.provider = "Microsoft-Windows-Provisioning-Diagnostics-Provider".into();
    entry.event_id = 300;
    entry.severity = EventLogSeverity::Information;
    let diagnosis = adapt_event_entry_with_data(entry, &["Status=maybe".into()]);
    let finding = diagnosis
        .findings
        .iter()
        .find(|finding| finding.finding_id.contains("esp-status"))
        .expect("ESP status coverage finding");
    assert_eq!(finding.class, FindingClass::CoverageGap);
    assert!(finding
        .coverage_gaps
        .iter()
        .any(|gap| gap.state == CoverageState::Malformed));
    assert!(diagnosis
        .findings
        .iter()
        .all(|finding| finding.class != FindingClass::ConfirmedFailure));
}

#[test]
fn mdm_success_with_nonzero_error_code_is_contradictory() {
    let mut entry = event_entry("MDM enrollment completed");
    entry.channel = EventLogChannel::DeviceManagementOperational;
    entry.channel_display =
        "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Operational".into();
    entry.provider = "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider".into();
    entry.event_id = 75;
    entry.severity = EventLogSeverity::Information;
    let results = [
        vec!["Status=Completed".into(), "ErrorCode=0x80070005".into()],
        vec![
            "Status=Completed".into(),
            "UserName=fixture".into(),
            "ErrorCode=0x80070005".into(),
        ],
        vec![
            "Status=Completed".into(),
            "ErrorCode=0x80070005".into(),
            format!("Payload={}", "x".repeat(256 * 1024)),
        ],
        vec![
            "Status=Completed".into(),
            format!("Payload={}", "x".repeat(256 * 1024 - 60)),
            "ErrorCode=0x80070005".into(),
        ],
        vec![
            "Status=Completed".into(),
            "ErrorCode=0x80070005".into(),
            format!("Payload={}", "x".repeat(256 * 1024 - 60)),
        ],
    ]
    .map(|fields| {
        let diagnosis = adapt_event_entry_with_data(entry.clone(), &fields);
        let retained =
            matches!(diagnosis.error_tokens.as_slice(), [code] if code.raw == "0x80070005");
        let contradictory = diagnosis
            .findings
            .iter()
            .any(|finding| finding.class == FindingClass::ContradictoryEvidence);
        (retained, contradictory)
    });
    assert_eq!(
        results,
        [(true, true); 5],
        "(code retained, contradiction) for baseline, UserName, oversized payload, near-limit payload before and after the code"
    );
}

#[test]
fn mdm_multiple_status_observations_are_order_independent() {
    use FindingClass::{ConfirmedFailure, ContradictoryEvidence};
    let mut entry = event_entry("MDM enrollment event received");
    entry.severity = EventLogSeverity::Information;
    let classes = |fields: &[String], xml: &str| {
        adapt_event_entry_with_data_and_raw_xml(entry.clone(), fields, xml)
            .findings
            .into_iter()
            .map(|finding| finding.class)
            .collect::<Vec<_>>()
    };
    let xml = |first: &str, second: &str| {
        format!(
            r#"<Event><EventData><Data Name="Status">{first}</Data><Data Name="Status">{second}</Data></EventData></Event>"#
        )
    };
    let failed = "Status=Failed".to_string();
    let success = "Status=Success".to_string();
    let pending = "EnrollmentStatus=Pending".to_string();
    assert_eq!(
        [
            classes(&[failed.clone(), success.clone()], ""),
            classes(&[success.clone(), failed.clone()], ""),
            classes(&[pending, failed.clone(), "Result=Success".into()], ""),
            classes(&[], &xml("Failed", "Success")),
            classes(&[], &xml("Success", "Failed")),
            classes(&[failed.clone(), failed.clone()], ""),
            classes(&[], &xml("Failed", "Failed")),
            classes(&[failed], &xml("Success", "Success")),
            classes(&[success], &xml("Failed", "Failed")),
        ],
        [
            vec![ContradictoryEvidence],
            vec![ContradictoryEvidence],
            vec![ContradictoryEvidence],
            vec![ContradictoryEvidence],
            vec![ContradictoryEvidence],
            vec![ConfirmedFailure],
            vec![ConfirmedFailure],
            vec![ConfirmedFailure],
            vec![],
        ]
    );
}

#[test]
fn mdm_missing_status_is_visible_as_a_coverage_gap() {
    let mut entry = event_entry("MDM enrollment event received");
    entry.severity = EventLogSeverity::Information;
    let diagnosis = adapt_event_entry_with_data(entry, &["EnrollmentId=abc".into()]);
    assert!(diagnosis.findings.iter().any(|finding| {
        finding.finding_id.contains("mdm-enrollment-status")
            && finding.class == FindingClass::CoverageGap
    }));
    assert!(diagnosis
        .findings
        .iter()
        .all(|finding| finding.class != FindingClass::ConfirmedFailure));
}

#[test]
fn configmgr_missing_component_result_is_visible_as_a_coverage_gap() {
    let mut entry = event_entry("Configuration Manager component operation started");
    entry.channel = EventLogChannel::Other("Application".into());
    entry.channel_display = "Application".into();
    entry.provider = "Microsoft.ConfigurationManagement".into();
    entry.severity = EventLogSeverity::Information;
    let diagnosis = adapt_event_entry_with_data(entry, &["Component=LocationServices".into()]);
    assert!(diagnosis.findings.iter().any(|finding| {
        finding.finding_id.contains("configmgr-component-status")
            && finding.class == FindingClass::CoverageGap
    }));
    assert!(diagnosis
        .findings
        .iter()
        .all(|finding| finding.class != FindingClass::ConfirmedFailure));
}

#[test]
fn configmgr_component_failure_has_operational_rule_identity() {
    let mut entry = event_entry("Configuration Manager component reported failure");
    entry.channel = EventLogChannel::Other("Application".into());
    entry.channel_display = "Application".into();
    entry.provider = "Microsoft.ConfigurationManagement".into();
    entry.event_id = 1001;
    entry.severity = EventLogSeverity::Error;
    let diagnosis = adapt_event_entry_with_data(
        entry,
        &[
            "Component=LocationServices".into(),
            "Result=Failed".into(),
            "ErrorCode=0x80072EE7".into(),
        ],
    );
    assert!(diagnosis
        .findings
        .iter()
        .any(|finding| finding.finding_id.contains("configmgr-component")));
}

fn check_projected_machine_digest(input: &str, separator: &str) {
    let mut entry = event_entry("ordinary");
    entry.computer = Some("71502daf".into());
    let event = adapt_event_entry(entry);
    let mut summary = summarize_cross_source(vec![event], Vec::new(), Vec::new());
    summary.overview.headline = input.into();
    let headline = redacted_display_projection(summary).overview.headline;
    let (copied, actual) = headline.split_once(separator).expect("distinct fields");
    assert!(!copied.contains("71502daf"), "{headline}");
    assert!(actual.contains("HRESULT=0x80070005"), "{headline}");
    assert!(!actual.contains("alice@"), "{headline}");
    assert!(!actual.contains("contoso.example"), "{headline}");
    assert!(actual.contains("[upn:71502daf0141f764]"), "{headline}");
}

#[test]
fn projected_machine_digest_preserves_rendered_account_token() {
    check_projected_machine_digest(
        "Account Name: [upn:71502daf0141f764]\nAccount Name: alice@contoso.example\nHRESULT=0x80070005",
        "\nAccount Name: ",
    );
}

#[test]
fn projected_machine_digest_preserves_joined_xml_token() {
    check_projected_machine_digest(
        concat!(
            "<Event><Message>[upn:71502daf0141f764]</Message>",
            "<Message>alice@<![CDATA[contoso.example]]></Message>",
            "<Status>HRESULT=0x80070005</Status></Event>"
        ),
        "</Message><Message>",
    );
}

#[test]
fn projected_machine_names_cannot_hide_in_raw_digest_lookalikes() {
    for (machine, raw) in [
        ("labnode", "[labnode:0123456789abcdef]"),
        ("01234567", "[upn:0123456789abcdef]"),
    ] {
        let mut entry = event_entry("ordinary");
        entry.computer = Some(machine.into());
        let event = adapt_event_entry(entry);
        let mut summary = summarize_cross_source(vec![event], Vec::new(), Vec::new());
        summary.overview.headline = format!("{raw} 0x80070005 alice@contoso.example");
        let projected = redacted_display_projection(summary);
        let headline = &projected.overview.headline;
        assert!(!headline.contains(machine), "{headline}");
        assert!(
            headline.ends_with(" 0x80070005 [upn:71502daf0141f764]"),
            "{headline}"
        );
        assert_eq!(redacted_display_projection(projected.clone()), projected);
    }
}

#[test]
fn wrapped_account_before_a_compound_secret_keeps_only_the_real_hresult() {
    use cmtraceopen_parser::diagnosis::{error_code_search_text, redact_event_message};

    let message = "qa@\nAuth.RefreshToken=0xDEADBEEF HRESULT=0x80070005";
    for projected in [
        redact_event_message(message),
        error_code_search_text(message),
    ] {
        assert!(
            !projected.to_ascii_lowercase().contains("0xdeadbeef"),
            "{projected}"
        );
        assert!(!projected.contains("qa@"), "{projected}");
        assert!(projected.contains("0x80070005"), "{projected}");
    }
}

#[test]
fn cross_source_summary_exposes_non_causal_overview() {
    let event = adapt_event_entry(event_entry("Enrollment failed with 0x80070005"));
    let summary = summarize_cross_source(vec![event], Vec::new(), Vec::new());
    assert_eq!(summary.overview.outcome, "confirmedFailure");
    assert_eq!(summary.overview.finding_count, 1);
    assert_eq!(summary.overview.coverage_gap_count, 0);
    assert!(summary.overview.headline.contains("confirmed"));
}

#[test]
fn typed_mdm_channel_wins_over_misleading_autopilot_message() {
    let diagnosis = adapt_event_entry(event_entry("Autopilot profile operation failed"));
    assert_eq!(
        diagnosis.family,
        cmtraceopen_parser::diagnosis::EventFamily::MdmEnrollment
    );
}

#[test]
fn negated_success_language_does_not_create_a_contradiction() {
    let diagnosis = adapt_event_entry_with_data(
        event_entry("Enrollment was unsuccessful"),
        &["Status=Failed".into()],
    );
    assert!(diagnosis
        .findings
        .iter()
        .any(|finding| finding.class == FindingClass::ConfirmedFailure));
    assert!(diagnosis
        .findings
        .iter()
        .all(|finding| finding.class != FindingClass::ContradictoryEvidence));
}

#[test]
fn failed_status_and_success_language_are_contradictory() {
    for fields in [
        vec!["Status=Failed".into()],
        vec![
            "Status=Failed".into(),
            format!("Payload={}", "x".repeat(256 * 1024)),
        ],
    ] {
        let diagnosis = adapt_event_entry_with_data(
            event_entry("Enrollment completed but the status failed"),
            &fields,
        );
        assert!(
            diagnosis
                .findings
                .iter()
                .any(|finding| finding.class == FindingClass::ContradictoryEvidence),
            "field count {}",
            fields.len()
        );
        assert!(diagnosis
            .findings
            .iter()
            .all(|finding| finding.class != FindingClass::ConfirmedFailure));
    }
}

#[test]
fn failed_status_and_success_language_are_contradictory_in_either_field_order() {
    for message in [
        "MDM enrollment event received",
        "<Message>MDM enrollment event received</Message>",
    ] {
        for [first, second] in [
            ["Message=Enrollment completed", "UserName=fixture"],
            ["UserName=fixture", "Message=Enrollment completed"],
        ] {
            let diagnosis = adapt_event_entry_with_data(
                event_entry(message),
                &["Status=Failed".into(), first.into(), second.into()],
            );
            assert!(
                diagnosis
                    .findings
                    .iter()
                    .any(|finding| finding.class == FindingClass::ContradictoryEvidence),
                "message {message}, first field after Status {first}"
            );
            assert!(diagnosis
                .findings
                .iter()
                .all(|finding| finding.class != FindingClass::ConfirmedFailure));
        }
    }
}

#[test]
fn failed_status_ignores_success_language_and_codes_inside_sensitive_values() {
    for field in ["UserName", "CredentialData"] {
        let diagnosis = adapt_event_entry_with_data(
            event_entry("MDM enrollment event received"),
            &[
                "Status=Failed".into(),
                format!("{field}=Enrollment completed 0xDEADBEEF"),
            ],
        );
        assert!(diagnosis.error_tokens.is_empty(), "{field}");
        assert!(diagnosis
            .findings
            .iter()
            .any(|finding| finding.class == FindingClass::ConfirmedFailure));
        assert!(diagnosis
            .findings
            .iter()
            .all(|finding| finding.class != FindingClass::ContradictoryEvidence));
    }
}

#[test]
fn successful_message_without_mdm_status_remains_a_coverage_gap() {
    let mut entry = event_entry("Enrollment completed");
    entry.severity = EventLogSeverity::Information;
    let diagnosis = adapt_event_entry_with_data(entry, &["ErrorCode=0".into()]);
    assert!(diagnosis.findings.iter().any(|finding| {
        finding.finding_id.contains("mdm-enrollment-status")
            && finding.class == FindingClass::CoverageGap
    }));
}

#[test]
fn unsupported_event_family_is_neutral() {
    let mut entry = event_entry("Unknown provider operation failed with 0x80070005");
    entry.channel = EventLogChannel::Other("Application".into());
    entry.channel_display = "Application".into();
    entry.provider = "Unknown provider".into();
    let diagnosis = adapt_event_entry(entry);
    assert_eq!(
        diagnosis.family,
        cmtraceopen_parser::diagnosis::EventFamily::Other
    );
    assert!(diagnosis.findings.is_empty());
    assert_eq!(diagnosis.evidence.len(), 1);
    assert!(!diagnosis.error_tokens.is_empty());
}

#[test]
fn unsupported_event_family_with_failure_and_success_language_is_neutral() {
    let mut entry =
        event_entry("Unknown provider operation failed and then completed with 0x80070005");
    entry.channel = EventLogChannel::Other("Application".into());
    entry.channel_display = "Application".into();
    entry.provider = "Unknown provider".into();
    let diagnosis = adapt_event_entry(entry);

    assert_eq!(
        diagnosis.family,
        cmtraceopen_parser::diagnosis::EventFamily::Other
    );
    assert!(diagnosis.findings.is_empty());
    assert_eq!(diagnosis.evidence.len(), 1);
    assert!(!diagnosis.error_tokens.is_empty());
}

#[test]
fn unsupported_event_family_with_failed_status_and_success_language_is_neutral() {
    let mut entry = event_entry("Unknown provider operation completed with 0x80070005");
    entry.channel = EventLogChannel::Other("System".into());
    entry.channel_display = "System".into();
    entry.provider = "Unknown provider".into();
    let diagnosis = adapt_event_entry_with_data(entry, &["Status=Failed".into()]);

    assert_eq!(
        diagnosis.family,
        cmtraceopen_parser::diagnosis::EventFamily::Other
    );
    assert!(diagnosis.findings.is_empty());
    assert_eq!(diagnosis.evidence.len(), 1);
    assert!(!diagnosis.error_tokens.is_empty());
}

#[test]
fn security_message_preserves_status_from_separate_event_data() {
    // Account and status from Microsoft's rendered event and XML example.
    // https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625
    let mut entry = event_entry("Account Name:\tAuditor");
    entry.channel = EventLogChannel::Other("Security".into());
    entry.channel_display = "Security".into();
    entry.provider = "Microsoft-Windows-Security-Auditing".into();
    entry.event_id = 4625;
    let diagnosis = adapt_event_entry_with_data(entry, &["Status=0xc0000234".into()]);

    let tokens: Vec<_> = diagnosis
        .error_tokens
        .iter()
        .map(|token| token.raw.as_str())
        .collect();
    assert_eq!(tokens, ["0xc0000234"]);
}

#[test]
fn error_token_enrichment_skips_only_complete_redaction_tokens() {
    let tokens = enrich_error_tokens(concat!(
        "Status 🧪 [[account:f8f6c6187b559895]] known [error:0x80070005] ",
        "unknown 0xDEADBEEF malformed 0xZZZZ signed -2147024891"
    ));
    let raw: Vec<_> = tokens.iter().map(|token| token.raw.as_str()).collect();
    assert_eq!(raw, ["0x80070005", "0xDEADBEEF", "0xZZZZ", "-2147024891"]);
}

#[test]
fn event_data_keeps_the_message_context_for_bare_error_codes() {
    let diagnosis = adapt_event_entry_with_data(event_entry("Error status"), &["20260818".into()]);

    assert!(diagnosis
        .error_tokens
        .iter()
        .any(|token| token.raw == "20260818"));
}

#[test]
fn event_data_keeps_sensitive_field_masking_across_the_message_boundary() {
    let diagnosis = adapt_event_entry_with_data(
        event_entry("CredentialData:"),
        &["Payload=0xDEADBEEF".into()],
    );

    assert!(diagnosis
        .error_tokens
        .iter()
        .all(|token| token.raw != "0xDEADBEEF"));
}

#[test]
fn empty_credential_label_masks_the_following_language_and_code() {
    let value = "Payload=Enrollment completed 0xDEADBEEF";
    for (message, fields) in [
        (
            "CredentialData:",
            vec![value.into(), "Status=Failed".into()],
        ),
        (
            "MDM enrollment event received",
            vec![
                "Status=Failed".into(),
                "CredentialData=".into(),
                value.into(),
            ],
        ),
    ] {
        let diagnosis = adapt_event_entry_with_data(event_entry(message), &fields);
        assert!(diagnosis.error_tokens.is_empty());
        assert!(diagnosis
            .findings
            .iter()
            .any(|finding| finding.class == FindingClass::ConfirmedFailure));
        assert!(diagnosis
            .findings
            .iter()
            .all(|finding| finding.class != FindingClass::ContradictoryEvidence));
        let summary = redacted_display_projection(summarize_cross_source(
            vec![diagnosis],
            Vec::new(),
            Vec::new(),
        ));
        let wire = serde_json::to_string(&summary).unwrap();
        assert!(wire.contains("Status=Failed"), "{message}");
        assert!(!wire.contains("Enrollment completed"), "{message}");
        assert!(!wire.contains("0xDEADBEEF"), "{message}");
    }
}

#[test]
fn diagnosis_boundary_oversized_group_reports_coverage_and_keeps_the_sibling_error() {
    use cmtraceopen_parser::intune::apps::windows::common::MAX_REDACTION_TEXT_BYTES;

    let prefix = "Payload=fixture-private 0x80070490 ";
    let payload = format!(
        "{prefix}{}",
        "x".repeat(MAX_REDACTION_TEXT_BYTES - prefix.len())
    );
    let event = adapt_event_entry_with_data(
        event_entry("Message:"),
        &[
            payload,
            "Status=Failed".into(),
            "ErrorCode=0x80070005".into(),
        ],
    );
    let codes: Vec<_> = event
        .error_tokens
        .iter()
        .map(|token| token.raw.as_str())
        .collect();
    assert_eq!(codes, ["0x80070005"]);
    let gaps: Vec<_> = event
        .findings
        .iter()
        .filter(|finding| finding.class == FindingClass::CoverageGap)
        .flat_map(|finding| &finding.coverage_gaps)
        .collect();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].state, CoverageState::Capped);
    assert_eq!(gaps[0].evidence, event.evidence);
    assert!(!serde_json::to_string(&event)
        .unwrap()
        .contains("fixture-private"));
    let summary =
        redacted_display_projection(summarize_cross_source(vec![event], Vec::new(), Vec::new()));
    assert_eq!(summary.overview.coverage_gap_count, 1);
    let wire = serde_json::to_string(&summary).unwrap();
    assert!(wire.contains("0x80070005"));
    assert!(!wire.contains("0x80070490"));
    assert!(!wire.contains("fixture-private"));
}

#[test]
fn diagnosis_boundary_oversized_xml_is_capped_before_masking_can_shrink_it() {
    use cmtraceopen_parser::diagnosis::error_code_search_text;
    use cmtraceopen_parser::intune::apps::windows::common::MAX_REDACTION_TEXT_BYTES;

    let xml = format!(
        "<Event><Password>{}</Password><ErrorCode>0x80070490</ErrorCode></Event>",
        "x".repeat(MAX_REDACTION_TEXT_BYTES)
    );
    assert!(!error_code_search_text(&xml).contains("0x80070490"));
}

#[test]
fn oversized_neighbor_does_not_expose_completed_credential_xml() {
    use cmtraceopen_parser::intune::apps::windows::common::MAX_REDACTION_TEXT_BYTES;

    let event = adapt_event_entry_with_data(
        event_entry("MDM enrollment event received"),
        &[
            "Status=Success".into(),
            "Message=<CredentialData><Value>fixture</Value>0x80070490</CredentialData>".into(),
            format!("Payload={}", "x".repeat(MAX_REDACTION_TEXT_BYTES)),
        ],
    );
    assert!(event.error_tokens.is_empty(), "{:?}", event.error_tokens);
}

#[test]
fn credential_xml_keeps_only_the_verified_sibling_code() {
    let sibling = r#"<Data Name="ErrorCode">0x80070005</Data>"#;
    for xml in [
        format!("<Event><CredentialData><CredentialData>fixture</CredentialData>0x80070490</CredentialData>{sibling}</Event>"),
        format!(r#"<Event><Data nAmE="cReDeNtIaLdAtA"><Data>fixture</Data>0x80070490</Data>{sibling}</Event>"#),
        format!("\u{feff}<Event xmlns:p=\"urn:fixture\">🧪<p:CredentialData>0x80070490</p:CredentialData>{sibling}</Event>"),
        format!("<Event>{sibling}<CredentialData><Value>fixture</Value>0x80070490</Credential"),
    ] {
        let event = adapt_event_entry_with_data_and_raw_xml(
            event_entry("MDM enrollment event received"),
            &[],
            &xml,
        );
        let codes: Vec<_> = event.error_tokens.iter().map(|code| code.raw.as_str()).collect();
        assert_eq!(codes, ["0x80070005"], "{xml}");
    }
}

#[test]
fn diagnosis_boundary_wrapped_device_identifiers_remain_private() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_text;

    for end in ["\r\n", "\n", "\r"] {
        for (key, value) in [
            ("DeviceId", "11111111-2222-3333-4444-555555555555"),
            ("HardwareHash", "fixture-private"),
            ("SerialNumber", "0x80070490"),
        ] {
            let message = format!("{key}:{end}  {value}{end}ErrorCode=0x80070005");
            let masked = redact_text(&message);
            assert!(!masked.contains(value), "{masked:?}");
            assert!(masked.ends_with("ErrorCode=0x80070005"));
            let event = adapt_event_entry(event_entry(&message));
            let codes: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
            assert_eq!(codes, ["0x80070005"]);
        }
    }
}

#[test]
fn diagnosis_boundary_comment_inside_account_field_keeps_the_sibling_error() {
    use cmtraceopen_parser::diagnosis::error_code_search_text;
    for field in [
        "Account Name: <!--provider-->0x80070490",
        "Account<!--provider--> Name: 0x80070490",
        "Account Name: 0x80<!--provider-->070490",
    ] {
        let xml =
            format!("<Event><Message>{field}</Message><ErrorCode>0x80070005</ErrorCode></Event>");
        let visible = error_code_search_text(&xml);
        assert!(!visible.contains("0x80070490"), "{visible}");
        let event = adapt_event_entry(event_entry(&xml));
        let codes: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
        assert_eq!(codes, ["0x80070005"], "{field}");
    }
}

#[test]
fn repeated_credential_handling_keeps_oversized_xml_continuations_hidden() {
    use cmtraceopen_parser::intune::apps::windows::common::MAX_REDACTION_TEXT_BYTES;
    let message = format!("<CredentialData>{}", "x".repeat(MAX_REDACTION_TEXT_BYTES));
    let event = adapt_event_entry_with_data(
        event_entry(&message),
        &[
            "FooPwd=fixture".into(),
            "Payload=0xDEADBEEF".into(),
            "Status=Failed".into(),
        ],
    );
    assert!(event.error_tokens.is_empty(), "{:?}", event.error_tokens);
}

#[test]
fn repeated_credential_handling_masks_embedded_markup_before_reencoding() {
    let xml = r#"<Event><Message><![CDATA[Pass]]><!--provider--><![CDATA[word="fixture-a" <Password>0xDEADBEEF</Password>]]></Message><ErrorCode>0x80070005</ErrorCode></Event>"#;
    let event = adapt_event_entry_with_data(event_entry(xml), &["FooPwd=fixture".into()]);
    let codes: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
    assert_eq!(codes, ["0x80070005"]);
}

#[test]
fn normalized_split_assignment_preserves_embedded_element_masking() {
    let xml = r#"<Event><Message><![CDATA[Pass]]><!--provider--><![CDATA[word="fixture-a" <Password>0xDEADBEEF</Password>]]></Message><ErrorCode>0x80070005</ErrorCode></Event>"#;
    let event = adapt_event_entry(event_entry(xml));
    assert!(event
        .error_tokens
        .iter()
        .map(|t| t.raw.as_str())
        .eq(["0x80070005"]));
}

#[test]
fn normalized_cdata_masks_embedded_markup_before_projecting_assignments() {
    let xml = r#"<Event><Message><![CDATA[Password="fixture-a" <Password>0xDEADBEEF</Password>]]></Message><ErrorCode>0x80070005</ErrorCode></Event>"#;
    let event = adapt_event_entry(event_entry(xml));
    assert!(event
        .error_tokens
        .iter()
        .map(|t| t.raw.as_str())
        .eq(["0x80070005"]));
}

#[test]
fn quoted_password_does_not_hide_following_prose_codes() {
    use cmtraceopen_parser::diagnosis::error_code_search_text;
    for prefix in ["UserName=", ""] {
        for tail in ["", "; Status=Failed"] {
            let text = format!(
                r#"Password="{prefix}fixture-a\" fixture-b 0xDEADBEEF\\" /qn Error 0x80070005{tail}"#
            );
            let visible = error_code_search_text(&text);
            assert!(!visible.contains("fixture-b"));
            assert!(!visible.contains("0xdeadbeef"));
            assert!(visible.contains("0x80070005"));
            assert!(visible.contains("/qn"));
        }
    }
}

#[test]
fn quoted_credentials_survive_nested_labels_and_xml_reencoding_privately() {
    use cmtraceopen_parser::diagnosis::error_code_search_text;
    for prefix in ["UserName=", ""] {
        let credential = format!(r#"Password="{prefix}fixture-a\" fixture-b 0xDEADBEEF\\" /qn"#);
        let message = format!("{credential}\nErrorCode=0x80070005");
        let xml = format!("<Event><Message>Account&#000000000032;Name: fixture-account\n{message}</Message></Event>");
        for input in [&message, &xml] {
            let projected = error_code_search_text(input);
            assert!(!projected.contains("fixture-b"), "credential suffix leaked");
            assert!(!projected.contains("0xdeadbeef"));
            assert!(projected.contains("0x80070005"));
            assert!(projected.contains("/qn"));
        }
    }
}

#[test]
fn timestamp_matching_accepts_pretty_printed_json_and_preserves_real_codes() {
    use cmtraceopen_parser::diagnosis::error_code_search_text;
    let year_only = "{\"TimeCreated\":\n \"2026-03-12T16:00:54Z\"}";
    assert!(!error_code_search_text(year_only).contains("2026"));
    assert!(error_code_search_text("TimeCreated:\nErrorCode=2026").contains("errorcode=2026"));
}

#[test]
fn commented_cdata_never_consumes_sibling_code() {
    let xml = "<Event><Message><![CDATA[Prefix ]]><!--provider--><![CDATA[Password=0x80070490]]></Message><ErrorCode>0x80070005</ErrorCode></Event>";
    let event = adapt_event_entry_with_data_and_raw_xml(
        event_entry("MDM enrollment event received"),
        &[],
        xml,
    );
    assert!(event
        .error_tokens
        .iter()
        .map(|t| t.raw.as_str())
        .eq(["0x80070005"]));
}

#[test]
fn diagnosis_boundary_escaped_password_keeps_only_the_sibling_error() {
    use cmtraceopen_parser::intune::apps::windows::common::{redact_text, split_leading_token};
    let password = r#"Password="fixture-a\" fixture-b 0xDEADBEEF\\""#;
    let tail = " /qn\r\nErrorCode=0x80070005";
    let input = format!("{password}{tail}");
    let masked = redact_text(&input);
    let rest = masked
        .strip_prefix("Password=\"")
        .and_then(split_leading_token);
    assert!(
        rest.is_some_and(|(_, rest)| rest.strip_prefix('"') == Some(tail)),
        "quoted password boundary"
    );
    let event = adapt_event_entry(event_entry(&input));
    assert!(event
        .error_tokens
        .iter()
        .map(|t| t.raw.as_str())
        .eq(["0x80070005"]));
}

#[test]
fn diagnosis_boundary_rendered_credential_overlap_and_empty_device_id() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_text;
    for end in ["\n", "\r\n", "\r"] {
        for prefix in [
            r#"Password="A error: 0x80070490; Account Name: 0xDEADBEEF""#.to_owned(),
            format!("CredentialData:{end}  hunter2"),
            format!("Password:{end}  hunter2"),
            "DeviceId:".to_owned(),
            "DeviceId=".to_owned(),
        ] {
            let input = format!("{prefix}{end}ErrorCode=0x80070005");
            let masked = redact_text(&input);
            assert!(!masked.contains("0x80070490"), "{masked:?}");
            assert!(!masked.contains("0xDEADBEEF"), "{masked:?}");
            assert!(!masked.contains("hunter2"), "{masked:?}");
            assert!(
                masked.ends_with(&format!("{end}ErrorCode=0x80070005")),
                "{masked:?}"
            );
            assert_eq!(redact_text(&masked), masked);
            let event = adapt_event_entry(event_entry(&input));
            let codes: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
            assert_eq!(codes, ["0x80070005"], "{input:?}");
        }
    }
}

#[test]
fn diagnosis_boundary_padded_xml_space_masks_only_the_account() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_split_xml_security_fields;
    let sibling = "<ErrorCode>0x80070005</ErrorCode>";
    for space in ["&#000000000032;", "&#x000000000020;"] {
        for account in ["0x80070490", "<![CDATA[0x80070490]]>"] {
            let xml =
                format!("<Event><Message>Account{space}Name: {account}</Message>{sibling}</Event>");
            let masked = redact_split_xml_security_fields(&xml).expect("small XML");
            assert!(!masked.contains("0x80070490"), "XML space {space}");
            assert!(masked.contains(sibling), "XML space {space}");
            let event = adapt_event_entry(event_entry(&xml));
            let codes: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
            assert!(
                codes == ["0x80070005"],
                "unexpected codes for XML space {space}"
            );
        }
    }
}

#[test]
fn diagnosis_boundary_symbolic_comparison_preserves_adjacent_evidence() {
    use cmtraceopen_parser::diagnosis::error_code_search_text;

    for gap in ["", " ", "\t", " \t ", "\r\n"] {
        let message = format!("RetryCount<MaxRetries{gap}; ErrorCode=0x80070005");
        assert!(
            error_code_search_text(&message).contains("0x80070005"),
            "{message:?}"
        );
        let event = adapt_event_entry_with_data(event_entry(&message), &["Status=Success".into()]);
        let codes: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
        assert_eq!(codes, ["0x80070005"], "{message:?}");
        assert!(event
            .findings
            .iter()
            .any(|f| f.class == FindingClass::ContradictoryEvidence));
    }
    for xml in [
        "<CredentialData>fixture 0x80070490",
        "<CredentialData fixture 0x80070490",
        "<CredentialData ; ErrorCode=0x80070490",
        r#"<Data Name="CredentialData">fixture 0x80070490</Data>"#,
    ] {
        assert!(!error_code_search_text(xml).contains("0x80070490"), "{xml}");
        assert!(
            adapt_event_entry(event_entry(xml)).error_tokens.is_empty(),
            "{xml}"
        );
    }
}

#[test]
fn diagnosis_boundary_url_wrapper_does_not_cross_physical_lines() {
    use cmtraceopen_parser::error_db::lookup::contains_code_token;
    for end in ["\n", "\r\n", "\r"] {
        for open in ["Retry (", "details=\"("] {
            let text = format!("{open}{end}https://mdm)edge.example:1355/");
            assert!(!contains_code_token(&text, "1355"), "{text:?}");
            assert!(contains_code_token(
                &format!("{text} exit code:1355"),
                "1355"
            ));
        }
    }
}

#[test]
fn diagnosis_plain_comparison_keeps_the_code_and_incomplete_xml_hides_it() {
    let message = "Free space < 5 GB; ErrorCode=0x80070005";
    let event = adapt_event_entry_with_data(event_entry(message), &["Status=Success".into()]);
    let codes: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
    assert_eq!(codes, ["0x80070005"]);
    let summary =
        redacted_display_projection(summarize_cross_source(vec![event], Vec::new(), Vec::new()));
    assert!(summary.findings.iter().any(|f| {
        f.class == FindingClass::ContradictoryEvidence && f.summary.contains(message)
    }));

    let hidden = adapt_event_entry_with_data(
        event_entry("<CredentialData>fixture 0x80070490"),
        &["Status=Success".into()],
    );
    assert!(hidden.error_tokens.is_empty());
    assert!(hidden
        .findings
        .iter()
        .all(|f| f.class != FindingClass::ContradictoryEvidence));
}

#[test]
fn diagnosis_identity_pipe_does_not_turn_a_session_value_into_failure() {
    for fields in [Vec::new(), vec!["Status=Success".into()]] {
        let mut entry = event_entry("Enrollment for SessionId=failed|RequestId=42");
        entry.severity = EventLogSeverity::Information;
        let event = adapt_event_entry_with_data(entry, &fields);
        assert!(
            event.findings.iter().all(|f| !matches!(
                f.class,
                FindingClass::ConfirmedFailure | FindingClass::ContradictoryEvidence
            )),
            "{fields:?} {:?}",
            event.findings
        );
        assert_eq!(
            event
                .findings
                .iter()
                .any(|f| f.class == FindingClass::CoverageGap),
            fields.is_empty(),
            "{fields:?}"
        );
    }
}

#[test]
fn diagnosis_identity_xml_name_references_preserve_the_sibling_error() {
    for name in ["SessionId", "Session&#x49;d", "Session&#73;d"] {
        for sibling in ["", r#"<Data Name="ErrorCode">0x80070005</Data>"#] {
            let xml = format!(
                r#"<Event><EventData><Data Name="{name}">0x80070490</Data>{sibling}</EventData></Event>"#
            );
            let mut entry = event_entry("MDM enrollment event received");
            entry.severity = EventLogSeverity::Information;
            let event =
                adapt_event_entry_with_data_and_raw_xml(entry, &["Status=Success".into()], &xml);
            let codes: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
            let expected: &[&str] = if sibling.is_empty() {
                &[]
            } else {
                &["0x80070005"]
            };
            assert_eq!(codes, expected, "{xml}");
            assert_eq!(
                event
                    .findings
                    .iter()
                    .any(|f| f.class == FindingClass::ContradictoryEvidence),
                !sibling.is_empty(),
                "{xml}"
            );
        }
    }
}

#[test]
fn diagnosis_session_id_words_are_not_outcome_language() {
    for (status, message, contradiction) in [
        ("Success", "Enrollment for SessionId=failed", false),
        ("Failed", "Enrollment for SessionId=completed", false),
        ("Success", "Enrollment failed for SessionId=completed", true),
        ("Failed", "Enrollment completed for SessionId=failed", true),
    ] {
        let mut entry = event_entry(message);
        entry.severity = EventLogSeverity::Information;
        let event = adapt_event_entry_with_data(entry, &[format!("Status={status}")]);
        assert_eq!(
            event
                .findings
                .iter()
                .any(|f| f.class == FindingClass::ContradictoryEvidence),
            contradiction,
            "{status} {message}"
        );
        assert_eq!(
            event
                .findings
                .iter()
                .any(|f| f.class == FindingClass::ConfirmedFailure),
            status == "Failed" && !contradiction,
            "{status} {message}"
        );
    }
}

#[test]
fn diagnosis_boundary_machine_collision_preserves_only_verified_raw_hex() {
    use cmtraceopen_parser::diagnosis::ErrorToken;

    let machine = "0x80070005";
    let mut entry = event_entry("Enrollment failed with 0x80070005");
    entry.computer = Some(machine.into());
    let mut event = adapt_event_entry(entry);
    let verified = ErrorToken::from_raw(machine);
    assert_eq!(verified.hex.as_deref(), Some(machine));
    let mut inconsistent = ErrorToken::from_raw("2");
    inconsistent.raw = machine.into();
    inconsistent.hex = Some(machine.into());
    let mut prose = verified.clone();
    prose.raw = format!("from {machine}");
    event.error_tokens = vec![verified, inconsistent, prose];
    let summary =
        redacted_display_projection(summarize_cross_source(vec![event], Vec::new(), Vec::new()));
    let tokens = &summary.events[0].error_tokens;
    assert_eq!(tokens[0].raw, machine);
    assert_eq!(tokens[0].hex.as_deref(), Some(machine));
    assert!(tokens[1].raw.starts_with("[host:"));
    assert_eq!(tokens[1].hex.as_deref(), Some(tokens[1].raw.as_str()));
    assert_eq!(tokens[2].raw, format!("from {}", tokens[1].raw));
}

#[test]
fn diagnosis_machine_replacement_preserves_xml_redaction_marker() {
    let mut entry = event_entry("From redacted <Password>fixture</Password>");
    entry.computer = Some("redacted".into());
    let event = adapt_event_entry_with_data(entry, &["Status=Failed".into()]);
    let summary =
        redacted_display_projection(summarize_cross_source(vec![event], Vec::new(), Vec::new()));
    let text = &summary
        .findings
        .iter()
        .find(|f| f.class == FindingClass::ConfirmedFailure)
        .expect("failed MDM status")
        .summary;
    assert!(text.starts_with("From [host:"), "{text}");
    assert!(text.contains("<Password>[redacted]</Password>"), "{text}");
    assert!(!text.contains("fixture"), "{text}");
}

#[test]
fn nested_secret_does_not_contradict_mdm_success() {
    let mut entry = event_entry("MDM enrollment event received");
    entry.severity = EventLogSeverity::Information;
    let event = adapt_event_entry_with_data(
        entry,
        &[
            "Status=Success".into(),
            "Message=<Message><Password>failed</Password></Message>".into(),
        ],
    );
    assert!(event.findings.iter().all(|finding| !matches!(
        finding.class,
        FindingClass::ContradictoryEvidence | FindingClass::ConfirmedFailure
    )));
}

#[test]
fn rendered_security_labels_split_by_markup_stay_private() {
    for markup in [r#"<?trace source="unit"?>"#, "<!--trace-->"] {
        let text = format!(
            "Enrollment failed\r\nWorkstation{markup} Name: 0x80070490\r\nErrorCode: 0x80070005"
        );
        let event = adapt_event_entry(event_entry(&text));
        let summary = redacted_display_projection(summarize_cross_source(
            vec![event],
            Vec::new(),
            Vec::new(),
        ));
        let wire = serde_json::to_string(&summary).unwrap();
        assert!(!wire.contains("0x80070490"), "{markup}");
        assert!(wire.contains("0x80070005"));
    }
}

#[test]
fn processing_instruction_in_guid_retains_only_adjacent_error() {
    let xml = "<Event><Message>80070490<?trace?>-abcd-4fab-8fed-abcdefabcdef</Message><ErrorCode>0x80070005</ErrorCode></Event>";
    let tokens = enrich_error_tokens(xml);
    let codes: Vec<_> = tokens.iter().map(|token| token.raw.as_str()).collect();
    assert_eq!(codes, ["0x80070005"]);
}

#[test]
fn fallback_diagnosis_masks_identifiers_cut_mid_value() {
    use cmtraceopen_parser::diagnosis::event_data_summary_value;
    for label in ["Message", "Provider:Message", "Provider=Message"] {
        for (value, fragment) in [
            ("jane.doe@example.invalid", "jane.doe"),
            ("S-1-5-21-397955417-626881126-188441444-1010", "S-1-5-21"),
        ] {
            let full = format!("{} {value}", "x".repeat(68));
            let short = event_data_summary_value(&full);
            assert!(short.ends_with(&format!("{fragment}...")));
            let message = format!("Status: Failure; {label}: {short}; ErrorCode: 0x80070005");
            let event = adapt_event_entry_with_data(
                event_entry(&message),
                &[
                    "Status=Failure".into(),
                    format!("{label}={full}"),
                    "ErrorCode=0x80070005".into(),
                ],
            );
            let summary = redacted_display_projection(summarize_cross_source(
                vec![event],
                Vec::new(),
                Vec::new(),
            ));
            assert!(summary
                .findings
                .iter()
                .any(|finding| finding.class == FindingClass::ConfirmedFailure));
            let serialized = serde_json::to_string(&summary).unwrap();
            assert!(
                !serialized.contains(fragment),
                "{label} fallback leaked {fragment}"
            );
            assert!(serialized.contains("0x80070005"));
        }
    }
}

#[test]
fn structured_account_name_does_not_contradict_mdm_success() {
    let mut entry = event_entry("MDM enrollment event received");
    entry.severity = EventLogSeverity::Information;
    let event = adapt_event_entry_with_data(
        entry,
        &["Status=Success".into(), "Account Name=0x80070490".into()],
    );
    assert!(event.error_tokens.is_empty(), "{:?}", event.error_tokens);
    assert!(event.findings.iter().all(|finding| !matches!(
        finding.class,
        FindingClass::ContradictoryEvidence | FindingClass::ConfirmedFailure
    )));
}

#[test]
fn structured_account_name_in_json_preserves_only_the_adjacent_error() {
    let diagnose = |message: &str| {
        let mut entry = event_entry(message);
        entry.severity = EventLogSeverity::Information;
        adapt_event_entry_with_data(
            entry,
            &["Status=Success".into(), "Account Name=0x80070490".into()],
        )
    };
    let success = diagnose(r#"{"Account Name":"0x80070490"}"#);
    assert!(
        success.error_tokens.is_empty(),
        "{:?}",
        success.error_tokens
    );
    assert!(success.findings.iter().all(|finding| !matches!(
        finding.class,
        FindingClass::ContradictoryEvidence | FindingClass::ConfirmedFailure
    )));

    let json = r#"{"Account Name":"0x80070490","ErrorCode":"0x80070005"}"#;
    let xml = format!("<Event><Message>{json}</Message></Event>");
    let mut entry = event_entry(json);
    entry.severity = EventLogSeverity::Information;
    let fields = [
        "Status=Success".into(),
        "Account Name=0x80070490".into(),
        format!("Message={json}"),
    ];
    for event in [
        diagnose(json),
        adapt_event_entry_with_data(entry.clone(), &fields),
        adapt_event_entry_with_data_and_raw_xml(entry, &fields[..2], &xml),
        diagnose(r#"{"account name":"0x80070490","ErrorCode":"0x80070005"}"#),
    ] {
        let codes: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
        assert_eq!(codes, ["0x80070005"]);
        assert!(event
            .findings
            .iter()
            .any(|finding| finding.class == FindingClass::ContradictoryEvidence));
        let summary = redacted_display_projection(summarize_cross_source(
            vec![event],
            Vec::new(),
            Vec::new(),
        ));
        let wire = serde_json::to_string(&summary).unwrap();
        assert!(!wire.contains("0x80070490"), "{wire}");
        assert!(wire.contains("0x80070005"));
    }
}

#[test]
fn structured_account_name_is_masked_without_hiding_the_adjacent_error() {
    let mut entry = event_entry("MDM enrollment event received");
    entry.severity = EventLogSeverity::Information;
    let event = adapt_event_entry_with_data(
        entry,
        &[
            "Status=Success".into(),
            "Account Name=0x80070490".into(),
            "ErrorCode=0x80070005".into(),
        ],
    );
    let codes: Vec<_> = event
        .error_tokens
        .iter()
        .map(|token| token.raw.clone())
        .collect();
    let summary =
        redacted_display_projection(summarize_cross_source(vec![event], Vec::new(), Vec::new()));
    let finding = summary
        .findings
        .iter()
        .find(|finding| finding.class == FindingClass::ContradictoryEvidence)
        .expect("a genuine nonzero error contradicts successful enrollment");
    assert!(
        !finding.summary.contains("0x80070490"),
        "{}",
        finding.summary
    );
    assert!(finding.summary.contains("ErrorCode=0x80070005"));
    assert_eq!(codes, ["0x80070005"]);
    let wire = serde_json::to_string(&summary).unwrap();
    assert!(!wire.contains("0x80070490"), "{wire}");
}

#[test]
fn multiline_message_masks_the_account_in_tokens_and_projected_findings() {
    let message = "Account Name: 0xDEADBEEF\r\nWorkstation Name: fixture-workstation";
    let fields = [
        format!("Message={message}"),
        "Status=Failed".into(),
        "ErrorCode=0x80070005".into(),
    ];
    let xml = |value: &str| {
        format!(
            r#"<Event><EventData><Data Name="Message">{value}</Data><Data Name="ErrorCode">0x80070490</Data></EventData></Event>"#
        )
    };
    for (case, raw) in [
        ("no XML", String::new()),
        ("plain XML", xml(message)),
        ("CDATA", xml(&format!("<![CDATA[{message}]]>"))),
    ] {
        let event = adapt_event_entry_with_data_and_raw_xml(
            event_entry("Enrollment failed"),
            &fields,
            &raw,
        );
        let codes: Vec<_> = event
            .error_tokens
            .iter()
            .map(|token| token.raw.as_str())
            .collect();
        let mut expected = vec!["0x80070005"];
        if !raw.is_empty() {
            expected.push("0x80070490");
        }
        assert_eq!(codes, expected, "{case}");
        let summary = redacted_display_projection(summarize_cross_source(
            vec![event],
            Vec::new(),
            Vec::new(),
        ));
        assert!(!summary.findings.is_empty());
        let wire = serde_json::to_string(&summary).unwrap();
        assert!(!wire.contains("0xDEADBEEF"), "{case} {wire}");
        for code in expected {
            assert!(wire.contains(code), "{case} {wire}");
        }
    }
}

#[test]
fn xml_account_boundaries_keep_only_the_adjacent_error_code() {
    for field in [
        r#"<Message>Account&#x20;Name: 0x80070490</Message>"#,
        r#"<Data Name="Message">Account Name: <?trace source="unit"?>0x80070490</Data>"#,
        r#"<Data Name="Message">Workstation<?trace source="unit"?> Name: 0x80070490</Data>"#,
        r#"<Data Name="Message">Account Name: <![CDATA[0x80070490]]></Data>"#,
        r#"<Data Name="Message"><![CDATA[Account Name: ]]>0x80070490</Data>"#,
        r#"<Data Name="Account Name">0x80070490</Data>"#,
        r#"<Data Name="Account Name"><![CDATA[0x80070490]]></Data>"#,
        r#"<Data Name="SubjectDomainName">0xBDF</Data>"#,
        r#"<Data Name="Message"><![CDATA[<Data Name="TargetUserName">0x80070490</Data>]]></Data>"#,
        r#"<Data Name="TargetUserName">0x80070490</Data>"#,
        r#"<Data Name="SubjectUserName">0x80070490</Data>"#,
    ] {
        let xml = format!(
            r#"<Event><EventData>{field}<Data Name="ErrorCode">0x80070005</Data></EventData></Event>"#
        );
        let event = adapt_event_entry_with_data_and_raw_xml(
            event_entry("MDM enrollment event received"),
            &[],
            &xml,
        );
        let codes: Vec<_> = event
            .error_tokens
            .iter()
            .map(|token| token.raw.as_str())
            .collect();
        assert_eq!(codes, ["0x80070005"], "{field}");
        let summary = redacted_display_projection(summarize_cross_source(
            vec![event],
            Vec::new(),
            Vec::new(),
        ));
        let wire = serde_json::to_string(&summary).unwrap();
        assert!(!wire.contains("0x80070490"), "{field} {wire}");
        assert!(!wire.contains("0xBDF"), "{field} {wire}");
        assert!(wire.contains("0x80070005"), "{field} {wire}");
    }
}

#[test]
fn diagnosis_ignores_a_guid_split_across_cdata_and_keeps_the_following_error() {
    for trace in [
        "80070005<![CDATA[-abcd-efab-abcd-abcdefabcdef]]>",
        "<![CDATA[80070005]]>-abcd-efab-abcd-abcdefabcdef",
        "<![CDATA[80070005]]><![CDATA[-abcd-efab-abcd-abcdefabcdef]]>",
        "80070005<![CDATA[]]>-abcd-efab-<![CDATA[abcd-]]>abcdefabcdef",
    ] {
        let xml = format!(
            "<Event><Message>é Error status trace {trace} then ErrorCode=0x80070490</Message></Event>"
        );
        let event = adapt_event_entry_with_data_and_raw_xml(
            event_entry("MDM enrollment event received"),
            &[],
            &xml,
        );
        let codes: Vec<_> = event
            .error_tokens
            .iter()
            .map(|token| token.raw.as_str())
            .collect();
        assert_eq!(codes, ["0x80070490"], "{trace}");
    }
    // A sibling element is a new value, even when its text resembles a GUID suffix.
    let separate = enrich_error_tokens(
        "<Event><ErrorCode>80070005</ErrorCode><Message><![CDATA[-abcd-efab-abcd-abcdefabcdef]]></Message></Event>",
    );
    assert_eq!(separate.len(), 1);
    assert_eq!(separate[0].raw, "80070005");
}

#[test]
fn diagnosis_joins_numeric_xml_references_in_guids_without_consuming_sibling_codes() {
    for trace in [
        "80070005<![CDATA[-abcd-efab-]]>abcd&#x2D;abcdefabcdef",
        "80070005&#45;abcd-efab-abcd-abcdefabcdef",
        "80070005-abcd-efab-abcd-abcdefabcde&#102;",
    ] {
        let xml = format!("<Event><Message>Error status {trace}&#x20;0x80070490</Message></Event>");
        let event = adapt_event_entry_with_data_and_raw_xml(
            event_entry("MDM enrollment event received"),
            &[],
            &xml,
        );
        let codes: Vec<_> = event
            .error_tokens
            .iter()
            .map(|token| token.raw.as_str())
            .collect();
        assert_eq!(codes, ["0x80070490"], "{trace}");
    }
}

#[test]
fn diagnosis_joins_numeric_xml_references_only_for_same_clause_decimal_context() {
    for (separator, expected) in [
        (" ", true),
        ("&#x20;", true),
        ("&#9;", true),
        ("&#xA;", false),
        ("&#13;", false),
        ("&#46;", false),
        ("&#x3B;", false),
        (";", false),
    ] {
        let xml = format!("<Event><Message>Error status 80070005<![CDATA[-abcd-efab-abcd-abcdefabcdef]]>{separator}2147943568</Message></Event>");
        let codes = enrich_error_tokens(&xml);
        let raw: Vec<_> = codes.iter().map(|token| token.raw.as_str()).collect();
        assert_eq!(
            raw,
            if expected { vec!["2147943568"] } else { vec![] },
            "{separator}"
        );
    }
}

#[test]
fn truncated_credential_in_cdata_preserves_only_the_sibling_code() {
    for body in [
        r#"<Password value="0x80070490"/>"#,
        r#"<Pass]]><![CDATA[word value="0x80070490"/>"#,
        "<Pass]]><!--provider--><![CDATA[word>0x80070490</Password>",
        "<Pass]]><!--one--><!--two--><![CDATA[word>0x80070490</Password>",
        "CredentialData=0x80070490",
        "Creden]]><![CDATA[tialData=0x80070490",
        "Pass]]><![CDATA[word=0x80070490; Account Name: 0xDEADBEEF",
        r#"Pass]]><![CDATA[word="A error: 0x80070490; Account Name: 0xDEADBEEF" tail"#,
        r#"<Password value="0x80070490""#,
        r#"<Password]]><![CDATA[ value="0x80070490""#,
        r#"<Pass]]><![CDATA[word value="0x80070490""#,
        r#"<Pass]]><![CDATA[]]><![CDATA[word ]]><![CDATA[value="0x80070490""#,
        "<Pass]]><![CDATA[word>0x80070490</Password><Pass]]><![CDATA[word>0xDEADBEEF</Password>",
    ] {
        let xml = format!(
            "<Event><Message><![CDATA[{body}]]></Message><ErrorCode>0x80070005</ErrorCode></Event>"
        );
        let event = adapt_event_entry_with_data_and_raw_xml(
            event_entry("MDM enrollment event received"),
            &[],
            &xml,
        );
        assert!(event
            .error_tokens
            .iter()
            .map(|t| t.raw.as_str())
            .eq(["0x80070005"]));
    }
}

#[test]
fn cdata_keeps_visible_error_codes_without_scanning_hidden_values() {
    for body in [
        "Status < 10, ErrorCode=0x80070005",
        "Account Name: Auditor\nErrorCode=0x80070005]]><![CDATA[A",
        "Status <]]><![CDATA[ 10, ErrorCode=0x80070005",
        "<Password>0x80070490</Password> ErrorCode=0x80070005]]><![CDATA[A",
        "<Password>0x80070490</Password><ErrorCode>0x80070005</ErrorCode>",
        "<?fixture 0x80070490?><ErrorCode>0x80070005</ErrorCode>",
    ] {
        let xml = format!("<Event><Message><![CDATA[{body}]]></Message></Event>");
        let event = adapt_event_entry_with_data_and_raw_xml(
            event_entry("MDM enrollment event received"),
            &[],
            &xml,
        );
        let codes: Vec<_> = event
            .error_tokens
            .iter()
            .map(|code| code.raw.as_str())
            .collect();
        assert_eq!(codes, ["0x80070005"], "{body}");
    }
}

#[test]
fn xml_account_boundaries_mask_a_normalized_message() {
    for body in [
        "Account Domain: 0xBDF",
        "<![CDATA[Account Domain: 0xBDF]]>",
        r#"<Data Name="TargetUserName">0x80070490</Data>"#,
        "<Password>0xDEADBEEF</Password>",
    ] {
        let event = adapt_event_entry_with_data(
            event_entry("Enrollment failed"),
            &[
                "Status=Failed".into(),
                format!("Message=<Message>{body}</Message>"),
                "ErrorCode=0x80070005".into(),
            ],
        );
        let codes: Vec<_> = event
            .error_tokens
            .iter()
            .map(|token| token.raw.as_str())
            .collect();
        assert_eq!(codes, ["0x80070005"], "{body}");
        let summary = redacted_display_projection(summarize_cross_source(
            vec![event],
            Vec::new(),
            Vec::new(),
        ));
        assert!(!summary.findings.is_empty());
        let wire = serde_json::to_string(&summary).unwrap();
        for hidden in ["0xBDF", "0x80070490", "0xDEADBEEF"] {
            assert!(!wire.contains(hidden), "{body} {wire}");
        }
        assert!(wire.contains("0x80070005"), "{body} {wire}");
    }
}

#[test]
fn diagnosis_credential_attributes_preserve_message_and_sibling_error() {
    use cmtraceopen_parser::diagnosis::redact_event_message;

    for attribute in [
        r#"Password="fixture-private-227""#,
        r#"Password="fixture-private-227\""#,
        r#"rEfReShToKeN='fixture-private&#45;227'"#,
        r#"p:PrivateKey="0xDEADBEEF""#,
    ] {
        let xml = format!(
            r#"<Event xmlns:p="urn:fixture"><Message {attribute}>safe</Message><ErrorCode>0x80070005</ErrorCode></Event>"#
        );
        let event = adapt_event_entry_with_data(event_entry(&xml), &["Status=Failed".into()]);
        let raw =
            adapt_event_entry_with_data_and_raw_xml(event_entry("Enrollment failed"), &[], &xml);
        for source in [&event, &raw] {
            let codes: Vec<_> = source.error_tokens.iter().map(|t| t.raw.as_str()).collect();
            assert_eq!(codes, ["0x80070005"], "{attribute}");
        }
        let summary = redacted_display_projection(summarize_cross_source(
            vec![event],
            Vec::new(),
            Vec::new(),
        ));
        for output in [
            redact_event_message(&xml),
            serde_json::to_string(&summary).unwrap(),
        ] {
            assert!(!output.contains("fixture-private"), "{attribute}");
            assert!(!output.contains("0xDEADBEEF"), "{attribute}");
            assert!(output.contains(">safe</Message>"), "{attribute}");
            assert!(output.contains("0x80070005"), "{attribute}");
        }
    }
}

#[test]
fn diagnosis_masks_compound_passphrase_attribute_and_preserves_public_fields() {
    use cmtraceopen_parser::diagnosis::redact_event_message;

    let xml = r#"<Event><Message CustomPassPhrase="fixture-private-227" KeyboardLayout="en-US">safe</Message><ErrorCode>0x80070005</ErrorCode></Event>"#;
    let output = redact_event_message(xml);
    assert!(!output.contains("fixture-private-227"));
    assert!(output.contains(r#"KeyboardLayout="en-US""#));
    assert!(output.contains(">safe</Message>"));
    assert!(output.contains("<ErrorCode>0x80070005</ErrorCode>"));
}

#[test]
fn diagnosis_credential_attributes_mask_custom_credentials() {
    let xml = r#"<Event><Message CredentialCustom="0xDEADBEEF">safe</Message><ErrorCode>0x80070005</ErrorCode></Event>"#;
    let event = adapt_event_entry_with_data(event_entry(xml), &["Status=Failed".into()]);
    let codes: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
    assert_eq!(codes, ["0x80070005"]);
    let summary =
        redacted_display_projection(summarize_cross_source(vec![event], Vec::new(), Vec::new()));
    let wire = serde_json::to_string(&summary).unwrap();
    assert!(!wire.contains("0xDEADBEEF"));
    assert!(wire.contains(">safe</Message>"));
    assert!(wire.contains("0x80070005"));
}

#[test]
fn diagnosis_masks_compound_credentials_in_xml_labels_and_elements() {
    use cmtraceopen_parser::diagnosis::redact_event_message;

    for body in [
        "<ProviderPassword>0xDEADBEEF</ProviderPassword>",
        r#"<Data Name="CustomPassPhrase">0xDEADBEEF</Data>"#,
        r#"<Data Name="FooPwd">0xDEADBEEF</Data>"#,
        r#"<Data Key="MyTokenBlob">0xDEADBEEF</Data>"#,
        r#"<Data Id="CredentialCustom">0xDEADBEEF</Data>"#,
    ] {
        let xml = format!(
            r#"<Event>{body}<Monkey KeyboardLayout="en-US">safe</Monkey><ErrorCode>0x80070005</ErrorCode></Event>"#
        );
        let event = adapt_event_entry_with_data_and_raw_xml(
            event_entry("Enrollment failed"),
            &["Status=Failed".into()],
            &xml,
        );
        let codes: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
        assert_eq!(codes, ["0x80070005"], "{body}");
        let output = redact_event_message(&xml);
        assert!(!output.contains("0xDEADBEEF"), "{body}");
        assert!(output.contains(r#"<Monkey KeyboardLayout="en-US">safe</Monkey>"#));
        assert!(output.contains("<ErrorCode>0x80070005</ErrorCode>"));
    }
}

#[test]
fn diagnosis_masks_compound_credentials_in_normalized_event_data() {
    for field in ["CustomPassPhrase", "FooPassword", "CredentialCustom"] {
        let rendered = format!("Enrollment failed; {field}=0xDEADBEEF; {field}: 0xDEADBEEF");
        let event = adapt_event_entry_with_data(
            event_entry(&rendered),
            &[
                "Status=Failed".into(),
                format!("{field}=0xDEADBEEF"),
                "ErrorCode=0x80070005".into(),
            ],
        );
        let codes: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
        assert_eq!(codes, ["0x80070005"], "{field}");
        let summary = redacted_display_projection(summarize_cross_source(
            vec![event],
            Vec::new(),
            Vec::new(),
        ));
        let wire = serde_json::to_string(&summary).unwrap();
        assert!(!wire.contains("0xDEADBEEF"), "{field}");
        assert!(wire.contains("0x80070005"), "{field}");
    }
}

#[test]
fn malformed_secret_in_quoted_credential_preserves_json_status() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_text;

    let input = r#"{"Auth.API_KEY":"[secret:fixture","Status":"0x80070005"}"#;
    let redacted = redact_text(input);
    assert!(!redacted.contains("fixture"), "{redacted}");
    assert!(redacted.contains(r#""Status":"0x80070005""#), "{redacted}");
    assert_eq!(redact_text(&redacted), redacted);

    let unquoted = redact_text(r#"[secret:fixture" trailing-secret"#);
    assert!(!unquoted.contains("fixture"));
    assert!(!unquoted.contains("trailing-secret"));
}

#[test]
fn diagnosis_masks_rendered_compound_credential_repeats() {
    for (message, xml) in [
        ("FooPassword:0xDEADBEEF FooPwd:pwdsecret", ""),
        ("foopassword:0xDEADBEEF FOOPWD:pwdsecret", ""),
        ("FooPassword = 0xDEADBEEF FooPwd:pwdsecret", ""),
        ("FooPassword:'0xDEADBEEF' FooPwd='pwdsecret' ErrorCode=0x80070005", ""),
        (r#"FooPassword="0xDEADBEEF" FooPwd:"pwdsecret" ErrorCode=0x80070005"#, ""),
        ("FooPassword:0xDEADBEEF,FooPwd:pwdsecret,ErrorCode=0x80070005", ""),
        (r#"{"FooPassword":"0xDEADBEEF","ErrorCode":"0x80070005"}"#, ""),
        ("{\"FooPassword\":\n\"0xDEADBEEF\",\"ErrorCode\":\"0x80070005\"}", ""),
        (r#"  { "ErrorCode" : "0x80070005", "FooPwd" : "pwdsecret","FooPassword" : "0xDEADBEEF"}"#, ""),
        (
            "Enrollment failed",
            r#"<Event><Message>{"FooPassword":"0xDEADBEEF","FooPwd":"pwdsecret","ErrorCode":"0x80070005"}</Message></Event>"#,
        ),
        (
            "Enrollment failed",
            r#"<Event><Message>"ErrorCode":"0x80070005","FooPassword":"0xDEADBEEF"</Message></Event>"#,
        ),
        (
            "Enrollment failed",
            r#"<Event><Message>FooPassword:'0xDEADBEEF',FooPwd="pwdsecret",ErrorCode=0x80070005</Message></Event>"#,
        ),
        (
            "Enrollment failed",
            "<Event><Message>FooPassword:0xDEADBEEF,FooPwd:pwdsecret,ErrorCode=0x80070005</Message></Event>",
        ),
        (
            "Enrollment failed",
            "<Event><Message>FooPassword:0xDEADBEEF</Message></Event>",
        ),
        (
            "Enrollment failed",
            "<Event><Message><![CDATA[FooPassword:0xDEAD]]><![CDATA[BEEF]]></Message></Event>",
        ),
        (
            "Enrollment failed",
            "<Event><Message>FooPass&#119;ord:0xDEADBEEF</Message></Event>",
        ),
        (
            "Enrollment failed",
            "<Event><Message>FooPass<!--segment-->word:0xDEADBEEF</Message></Event>",
        ),
        (
            "Enrollment failed",
            "<Event><Message>FooPassword:0xDEADBEEF <![CDATA[ErrorCode=0x80070005]]></Message></Event>",
        ),
        (
            "Enrollment failed",
            "<Event><Message>FooPassword:<![CDATA[0xDEADBEEF]]></Message></Event>",
        ),
        (
            "Enrollment failed",
            "<Event><Message><![CDATA[FooPassword:]]>0xDEADBEEF</Message></Event>",
        ),
        (
            "Enrollment failed",
            "<Event><Message>FooPass<![CDATA[word:0xDEAD]]>BEEF</Message></Event>",
        ),
        (
            "Enrollment failed",
            "<Event><Message>FooPassword:0xDEAD<![CDATA[BEEF]]></Message></Event>",
        ),
    ].into_iter().flat_map(|(message, xml)| {
        std::iter::once((message, xml)).chain((!xml.is_empty()).then_some((xml, "")))
    }) {
        let mut fields = vec![
            "Status=Failed".into(),
            "FooPassword=0xDEADBEEF".into(),
            "FooPwd=pwdsecret".into(),
        ];
        if message.starts_with('{') {
            fields.push(format!("Message={message}"));
        }
        if !message.contains("0x80070005") && !xml.contains("0x80070005") {
            fields.push("ErrorCode=0x80070005".into());
        }
        let event = adapt_event_entry_with_data_and_raw_xml(event_entry(message), &fields, xml);
        let codes: Vec<_> = event.error_tokens.iter().map(|t| t.raw.as_str()).collect();
        assert_eq!(codes, ["0x80070005"], "{message} {xml}");
        let summary = redacted_display_projection(summarize_cross_source(
            vec![event],
            Vec::new(),
            Vec::new(),
        ));
        let wire = serde_json::to_string(&summary).unwrap();
        assert!(!wire.contains("0xDEADBEEF"), "{message} {xml}");
        assert!(!wire.contains("pwdsecret"), "{message}");
        assert!(wire.contains("0x80070005"));
    }
}

#[test]
fn diagnosis_projection_masks_code_shaped_secrets_from_event_data_and_xml() {
    let mut entry = event_entry("Enrollment completed");
    entry.severity = EventLogSeverity::Information;
    let event = adapt_event_entry_with_data_and_raw_xml(
        entry,
        &[
            "Status=Completed".into(),
            "Password=0xDEADBEEF".into(),
            "ErrorCode=0x80070005".into(),
        ],
        r#"<Event><Password>0xCAFEBABE</Password><Password value="0xBADC0DE"/><Data Name="Token">0xBADCAFE1</Data></Event>"#,
    );
    let summary =
        redacted_display_projection(summarize_cross_source(vec![event], Vec::new(), Vec::new()));
    let serialized = serde_json::to_string(&summary).expect("diagnosis serializes");
    assert!(!serialized.contains("0xDEADBEEF"), "{serialized}");
    assert!(!serialized.contains("0xCAFEBABE"), "{serialized}");
    assert!(!serialized.contains("0xBADC0DE"), "{serialized}");
    assert!(!serialized.contains("0xBADCAFE1"), "{serialized}");
    assert!(serialized.contains("0x80070005"), "{serialized}");
}

#[test]
fn diagnosis_does_not_enrich_digit_runs_in_guid_values() {
    let event = adapt_event_entry_with_data_and_raw_xml(
        event_entry("Operation failed with trace 80070005-1234-4000-8000-123456789012"),
        &[],
        r#"<Event><System><Correlation ActivityID="{95d13546-0001-4000-8000-000000000001}" /></System></Event>"#,
    );

    assert!(event.error_tokens.is_empty(), "{:?}", event.error_tokens);
    let diagnosis = summarize_cross_source(vec![event], Vec::new(), Vec::new());
    assert_eq!(diagnosis.overview.error_token_event_count, 0);
}

#[test]
fn diagnosis_keeps_error_codes_beside_code_shaped_identifier_fields() {
    let event = adapt_event_entry_with_data_and_raw_xml(
        event_entry("Operation failed for ActivityId=666666; SessionId= ErrorCode=0x80070005; SessionId=\nstatus -2147024891; HRESULT DEADBEEF"),
        &["SessionId=87654321".into()],
        concat!(
            r#"<Event><System><Correlation RelatedActivityID="0x80070002" /></System>"#,
            r#"<EventData><Data Name="SessionID">98765432</Data>"#,
            r#"<Data Name="ErrorCode">0xZZZZ</Data></EventData></Event>"#,
        ),
    );
    let codes: Vec<_> = event
        .error_tokens
        .iter()
        .map(|token| token.raw.as_str())
        .collect();
    assert_eq!(codes, ["0x80070005", "-2147024891", "DEADBEEF", "0xZZZZ"]);
}

#[test]
fn colon_terminated_session_id_is_excluded_from_error_tokens() {
    let tokens =
        enrich_error_tokens("Operation failed for SessionId=0x80070002: ErrorCode=0x80070005");
    let codes: Vec<_> = tokens.iter().map(|token| token.raw.as_str()).collect();
    assert_eq!(codes, ["0x80070005"]);
}

#[test]
fn colon_terminated_decimal_session_id_is_excluded_from_error_tokens() {
    let tokens =
        enrich_error_tokens("Operation failed for SessionId=87654321: ErrorCode=0x80070005");
    let codes: Vec<_> = tokens.iter().map(|token| token.raw.as_str()).collect();
    assert_eq!(codes, ["0x80070005"]);
}

#[test]
fn colon_terminated_quoted_session_id_is_excluded_from_error_tokens() {
    let tokens =
        enrich_error_tokens(r#"Operation failed for SessionId="0x80070002": ErrorCode=0x80070005"#);
    let codes: Vec<_> = tokens.iter().map(|token| token.raw.as_str()).collect();
    assert_eq!(codes, ["0x80070005"]);
}

#[test]
fn error_code_label_after_empty_session_id_still_provides_context() {
    let tokens = enrich_error_tokens("SessionId= ErrorCode: DEADBEEF");
    let codes: Vec<_> = tokens.iter().map(|token| token.raw.as_str()).collect();
    assert_eq!(codes, ["DEADBEEF"]);
}

#[test]
fn hresult_label_after_empty_session_id_still_provides_context() {
    for message in [
        "SessionId= HRESULT DEADBEEF",
        "SessionId= HRESULT DEADBEEF; done",
    ] {
        let tokens = enrich_error_tokens(message);
        let codes: Vec<_> = tokens.iter().map(|token| token.raw.as_str()).collect();
        assert_eq!(codes, ["DEADBEEF"], "{message}");
    }
}

#[test]
fn incomplete_xml_identity_preserves_an_error_introducer() {
    for (message, expected) in [
        ("<SessionId>-2147024891 ErrorCode=0x80070005", "0x80070005"),
        ("<SessionId>HRESULT DEADBEEF", "DEADBEEF"),
    ] {
        let tokens = enrich_error_tokens(message);
        let codes: Vec<_> = tokens.iter().map(|token| token.raw.as_str()).collect();
        assert_eq!(codes, [expected], "{message}");
    }
}

#[test]
fn wrapped_authority_preserves_literal_host_parentheses() {
    use cmtraceopen_parser::error_db::lookup::contains_code_token;

    assert!(contains_code_token(
        "(https://mdm.example)error:1355",
        "1355"
    ));
    for message in [
        "(https://mdm)edge.example:1355/)",
        "(see https://mdm)edge.example:1355)",
        "(https://mdm)edge.example:1355?key=value)",
    ] {
        assert!(!contains_code_token(message, "1355"), "{message}");
    }
}

#[test]
fn quoted_field_cannot_open_a_wrapper_for_another_fields_url() {
    use cmtraceopen_parser::error_db::lookup::contains_code_token;

    assert!(contains_code_token(
        "(see https://mdm.example)error:1355",
        "1355"
    ));
    assert!(contains_code_token(
        r#"(see "docs)" https://mdm.example)error:1355"#,
        "1355"
    ));
    for message in [
        r#"note="x" endpoint="https://mdm)edge.example:1355/""#,
        r#"note="(" endpoint="https://mdm)edge.example:1355/""#,
    ] {
        assert!(!contains_code_token(message, "1355"), "{message}");
    }
}

#[test]
fn period_after_empty_session_id_ends_error_context() {
    let tokens = enrich_error_tokens("Operation failed for SessionId= . 12345");
    assert!(tokens.is_empty(), "{tokens:?}");
}

#[test]
fn period_after_session_id_ends_error_context() {
    let tokens = enrich_error_tokens(
        "Operation failed with ErrorCode=0x80070005 for SessionId=87654321. Policy version DEADBEEF",
    );
    let codes: Vec<_> = tokens.iter().map(|token| token.raw.as_str()).collect();
    assert_eq!(codes, ["0x80070005"]);
}

#[test]
fn request_and_correlation_activity_ids_are_not_error_tokens() {
    let tokens = enrich_error_tokens(
        "RequestId=0x80070490; CorrelationActivityId=-2147024891; ErrorCode=0x80070005",
    );
    let codes: Vec<_> = tokens.iter().map(|token| token.raw.as_str()).collect();
    assert_eq!(codes, ["0x80070005"]);
}

#[test]
fn quoted_identity_text_cannot_qualify_a_neighboring_number() {
    let tokens = enrich_error_tokens(r#"SessionId="error" 12345"#);
    assert!(tokens.is_empty(), "{tokens:?}");
}

#[test]
fn a_period_inside_a_quoted_identifier_keeps_the_outer_error_context() {
    let tokens = enrich_error_tokens(r#"Error status SessionId="part.1" DEADBEEF"#);
    let codes: Vec<_> = tokens.iter().map(|token| token.raw.as_str()).collect();
    assert_eq!(codes, ["DEADBEEF"]);
}
