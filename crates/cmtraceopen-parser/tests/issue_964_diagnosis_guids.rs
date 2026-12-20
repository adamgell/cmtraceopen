use cmtraceopen_parser::diagnosis::{
    adapt_event_entry_with_data_and_raw_xml, enrich_error_tokens, ErrorToken,
};
use cmtraceopen_parser::intune::apps::windows::ime::models::{
    EventLogChannel, EventLogEntry, EventLogSeverity,
};
use cmtraceopen_parser::parser::parse_content;

fn assert_access_denied_only(tokens: &[ErrorToken]) {
    let actual: Vec<_> = tokens
        .iter()
        .map(|token| (token.raw.as_str(), token.found))
        .collect();
    assert_eq!(actual, [("0x80070005", true)]);
}

#[test]
fn inline_comment_inside_activity_id_keeps_the_neighboring_error_only() {
    for message in [
        "<Message>ActivityID={80070490<!--x-->-abcd-efab-abcd-abcdefabcdef} ErrorCode=0x80070005</Message>",
        "<Message>⚠ ActivityID={8007<![CDATA[0490]]><!--x-->-abcd-efab-abcd-abcdefabcdef} ErrorCode=0x80070005</Message>",
    ] {
        assert_access_denied_only(&enrich_error_tokens(message));
    }
}

#[test]
fn guid_in_log_message_does_not_supply_error_tokens() {
    let fixture = include_str!(
        "fixtures/intune/apps/windows/win32/enforcement-command-failed/evidence/app-workload-current/current/AppWorkload.log"
    );
    let (parsed, _) = parse_content(fixture, "AppWorkload.log", fixture.len() as u64);
    let entry = parsed
        .entries
        .iter()
        .find(|entry| entry.message.contains("Failed to create process"))
        .expect("checked corpus contains an enforcement failure");

    assert_access_denied_only(&enrich_error_tokens(&entry.message));
    assert_access_denied_only(&enrich_error_tokens(
        "request-12345678-1234-1234-1234-123456789abc; HRESULT 0x80070005",
    ));
}

#[test]
fn numeric_correlation_fields_do_not_supply_error_tokens() {
    let message = r#"SessionId=0x80070005; RelatedActivityID="-2147024891"; HRESULT 0x80070005"#;
    let tokens = enrich_error_tokens(message);
    assert_access_denied_only(&tokens);
    assert!(enrich_error_tokens("SessionId=0x80070005; ActivityID=-2147024891").is_empty());
    assert_access_denied_only(&enrich_error_tokens(
        "🛠 SessionId=0x80070490; HRESULT 0x80070005",
    ));
}

#[test]
fn producer_identity_aliases_exclude_punctuated_field_values() {
    for message in [
        "Session_ID=-2147024891; HRESULT 0x80070005",
        "Error: Parent-Activity_ID=-2147024891; HRESULT 0x80070005",
        r#"<Session-ID Label="session">-2147024891</Session-ID><ErrorCode>0x80070005</ErrorCode>"#,
        r#"<Event xmlns:p="urn:provider"><p:Data p:Name="Related.Activity_ID">-2147024891</p:Data><Data Name="ErrorCode">0x80070005</Data></Event>"#,
    ] {
        assert_access_denied_only(&enrich_error_tokens(message));
    }
}

#[test]
fn native_fallback_summary_excludes_spaced_identity_names() {
    for message in [
        "Session ID: -2147024891; ErrorCode: 0x80070005",
        "Status: Failed; Related Activity ID: -2147024891; ErrorCode: 0x80070005",
    ] {
        assert_access_denied_only(&enrich_error_tokens(message));
    }
    let tokens = enrich_error_tokens("Previous-Session ID: -2147024891; ErrorCode: 0x80070005");
    assert_eq!(
        tokens
            .iter()
            .map(|token| token.raw.as_str())
            .collect::<Vec<_>>(),
        ["-2147024891", "0x80070005"]
    );
    assert_access_denied_only(&enrich_error_tokens("Error Session ID: 0x80070005"));
    assert_access_denied_only(&enrich_error_tokens(
        "Status: Failed; Error Session ID: 0x80070005",
    ));
}

#[test]
fn complete_spaced_assignment_names_exclude_only_identity_values() {
    assert_access_denied_only(&enrich_error_tokens(
        "Session ID=-2147024891; ErrorCode=0x80070005",
    ));
    assert_access_denied_only(&enrich_error_tokens("Error Session ID=0x80070005"));
}

#[test]
fn leading_prose_preserves_an_inline_identity_assignment() {
    assert_access_denied_only(&enrich_error_tokens(
        "Operation failed for ActivityId: 0x80070002; ErrorCode=0x80070005",
    ));
}

#[test]
fn incomplete_identity_element_excludes_only_its_value() {
    assert!(enrich_error_tokens("<SessionId>-2147024891").is_empty());
    assert_access_denied_only(&enrich_error_tokens(
        "<SessionId>-2147024891 ErrorCode=0x80070005",
    ));
}

#[test]
fn prefixed_xml_field_names_and_other_attributes_can_report_errors() {
    for message in [
        "<Session-ErrorCode>0x80070005</Session-ErrorCode>",
        r#"<Event xmlns:Session="urn:session"><Session:ErrorCode>0x80070005</Session:ErrorCode></Event>"#,
        r#"<Data Alternate-Name="SessionId">0x80070005</Data>"#,
        r#"<Data Note="Name='SessionId' > text" Name="ErrorCode">0x80070005</Data>"#,
        r#"<SessionId Result="0x80070005">-2147024891</SessionId>"#,
    ] {
        assert_access_denied_only(&enrich_error_tokens(message));
    }
}

#[test]
fn identity_values_from_quoted_keys_do_not_supply_error_tokens() {
    assert_access_denied_only(&enrich_error_tokens(
        r#"{"Session_ID":"0x80070490","ErrorCode":"0x80070005"}"#,
    ));
}

#[test]
fn multiline_json_identity_values_leave_the_neighboring_error_only() {
    for message in [
        "{\"Session_ID\":\n  \"0x80070490\",\"ErrorCode\":\"0x80070005\"}",
        "{\"Session_ID\"\n  : \"0x80070490\",\"ErrorCode\":\"0x80070005\"}",
        "{\"Session_ID\"\r\n  :\r\n  -2147024891,\r\n  \"ErrorCode\": \"0x80070005\"}",
    ] {
        assert_access_denied_only(&enrich_error_tokens(message));
    }
}

#[test]
fn multiline_json_identity_requires_a_member_start() {
    let tokens = enrich_error_tokens("Previous field \"Session_ID\":\n-2147024891, retry failed");
    assert_eq!(
        tokens
            .iter()
            .map(|token| token.raw.as_str())
            .collect::<Vec<_>>(),
        ["-2147024891"]
    );
}

#[test]
fn multiline_json_second_member_accepts_an_escaped_quote() {
    let message = r#"{"Message":"attempt",
        "Session_ID":
            "trace\" 0x80070490", "ErrorCode":"0x80070005"}"#;
    let record: serde_json::Value = serde_json::from_str(message).expect("valid JSON event");
    assert_eq!(record["Session_ID"], "trace\" 0x80070490");
    assert_access_denied_only(&enrich_error_tokens(message));
}

#[test]
fn multiline_json_incomplete_identity_preserves_the_following_error() {
    for message in [
        "{\"Session_ID\":\n  \"\",\"ErrorCode\":\"0x80070005\"}",
        "{\"Session_ID\":\n  ,\"ErrorCode\":\"0x80070005\"}",
        "{\"Session_ID\":\n  \"ErrorCode\":\"0x80070005\"}",
        "{\"Session_ID\":\r\n  ErrorCode=0x80070005",
        "{\"Session_ID\":\n  0x80070005",
        "{\"Session_ID\":\n  \"0x80070005\"",
    ] {
        assert_access_denied_only(&enrich_error_tokens(message));
    }
}

#[test]
fn identity_values_in_cdata_do_not_supply_error_tokens() {
    assert_access_denied_only(&enrich_error_tokens(
        r#"<Event><EventData><Data Name="SessionId"><![CDATA[-2147024891]]></Data><Data Name="ErrorCode">0x80070005</Data></EventData></Event>"#,
    ));
}

#[test]
fn cdata_boundaries_keep_nested_error_fields_searchable() {
    assert_access_denied_only(&enrich_error_tokens(
        r#"<SessionId><![CDATA[-2147024891]]><ErrorCode>0x80070005</ErrorCode><![CDATA[note]]></SessionId>"#,
    ));
}

#[test]
fn incomplete_cdata_excludes_only_the_identity_value() {
    assert_access_denied_only(&enrich_error_tokens(
        "<SessionId><![CDATA[-2147024891 ErrorCode=0x80070005",
    ));
}

#[test]
fn explicit_provider_field_name_takes_precedence_over_element_name() {
    assert_access_denied_only(&enrich_error_tokens(
        r#"<Event><UserData><Provider><Property Name="Session_Id">-2147024891</Property><SessionId Name="ErrorCode">0x80070005</SessionId></Provider></UserData></Event>"#,
    ));
}

#[test]
fn correlation_fields_leave_adjacent_fields_and_sentence_boundaries() {
    for message in [
        "ErrorCode=0x80070005 SessionId=1234. 2026 records scanned",
        "Enrollment failed for SessionId=-2147024891; ErrorCode=0x80070005",
        "SessionId=42|ErrorCode=0x80070005",
        "TransactionId=-2147024891; Session=-2147024891; HRESULT 0x80070005",
        "ParentActivityId={-2147024891}; HRESULT 0x80070005",
    ] {
        assert_access_denied_only(&enrich_error_tokens(message));
    }
}

#[test]
fn session_label_does_not_swallow_error_context() {
    for message in [
        "Session: error 2147942405",
        "SessionId= OperationStatus: 2147942405",
    ] {
        let tokens = enrich_error_tokens(message);
        assert_eq!(tokens.len(), 1, "{message}");
        assert_eq!(tokens[0].raw, "2147942405", "{message}");
        assert!(tokens[0].found, "{message}");
    }
}

#[test]
fn guid_in_event_xml_does_not_supply_error_tokens() {
    // ActivityID from the EvtRender exemplar in src-tauri/src/event_log/event_node.rs.
    let xml = r#"<Event><System><Correlation ActivityID="{2f8b0c1e-0000-0000-0000-000000000000}" /></System><EventData><Data Name="ParentActivityId">-2147024891</Data><Data Name="SessionId">-2147024891</Data><Data Name="ErrorCode">0x80070005</Data></EventData></Event>"#;
    let entry = EventLogEntry {
        id: 12,
        channel: EventLogChannel::DeviceManagementOperational,
        channel_display:
            "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Operational".into(),
        provider: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider".into(),
        event_id: 813,
        severity: EventLogSeverity::Error,
        timestamp: "2026-03-12T16:01:23.456Z".into(),
        computer: None,
        message: "Enrollment failed & needs attention".into(),
        correlation_activity_id: Some("2f8b0c1e-0000-0000-0000-000000000000".into()),
        source_file: "MDM.evtx".into(),
    };

    let truncated_message = EventLogEntry {
        message: "Enrollment failed <SessionId>123".into(),
        ..entry.clone()
    };
    let diagnosis = adapt_event_entry_with_data_and_raw_xml(
        truncated_message,
        &["ErrorCode=0x80070005".into()],
        "",
    );
    assert_access_denied_only(&diagnosis.error_tokens);

    let diagnosis =
        adapt_event_entry_with_data_and_raw_xml(entry, &["Session ID=-2147024891".into()], xml);
    assert_access_denied_only(&diagnosis.error_tokens);
}
