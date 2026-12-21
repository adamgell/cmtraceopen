#![cfg(feature = "event-log")]

use app_lib::event_log::{
    export::{export_records, ExportFormat},
    models::EvtxRecord,
    rendered::build_event_data_summary,
};
use serde_json::json;

fn record(message: &str) -> EvtxRecord {
    serde_json::from_value(json!({
        "id": 1,
        "eventRecordId": 42,
        "timestamp": "2026-08-09T12:00:00Z",
        "timestampEpoch": 0,
        "provider": "Provider",
        "channel": "Application",
        "eventId": 326,
        "level": "Error",
        "computer": "TESTHOST-01",
        "message": message,
        "sourceLabel": "events.evtx"
    }))
    .unwrap()
}

#[test]
fn structured_account_name_in_native_fallback_does_not_contradict_mdm_success() {
    for account in ["0x80070490", "failed"] {
        check_native_fallback_identity("Success", "Account Name", account);
    }
}

#[test]
fn native_fallback_parent_activity_with_nonbreaking_space_is_not_an_error() {
    check_native_fallback_identity("Success", "ParentActivityId", "\u{a0}flag=0x80070490");
}

#[test]
fn native_fallback_workstation_does_not_contradict_mdm_success() {
    check_native_fallback_identity("Success", "Workstation Name", "0x80070490");
}

#[test]
fn native_fallback_network_address_is_hidden_on_mdm_failure() {
    check_native_fallback_identity("Failed", "Source Network Address", "192.0.2.15");
}

fn check_native_fallback_identity(status: &str, name: &str, value: &str) {
    use app_lib::event_log::models::EvtxField;
    use cmtraceopen_parser::diagnosis::{adapt_event_entry_with_data, FindingClass};
    use cmtraceopen_parser::intune::apps::windows::ime::models::{
        EventLogChannel, EventLogEntry, EventLogSeverity,
    };

    use cmtraceopen_parser::diagnosis::{redacted_display_projection, summarize_cross_source};
    let mut fields = [
        EvtxField {
            name: "Status".into(),
            value: status.into(),
        },
        EvtxField {
            name: name.into(),
            value: value.into(),
        },
    ];
    for _ in 0..2 {
        let message = build_event_data_summary(&fields);
        let entry = EventLogEntry {
            id: 12,
            channel: EventLogChannel::DeviceManagementOperational,
            channel_display: "Microsoft-Windows-DeviceManagement/Operational".into(),
            provider: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider".into(),
            event_id: 75,
            severity: EventLogSeverity::Information,
            timestamp: "2026-08-18T12:00:00Z".into(),
            computer: Some("WIN-TEST".into()),
            message: message.clone(),
            correlation_activity_id: None,
            source_file: "MDM.evtx".into(),
        };
        let data = fields.each_ref().map(|f| format!("{}={}", f.name, f.value));
        let event = adapt_event_entry_with_data(entry, &data);
        assert!(
            event.error_tokens.is_empty(),
            "{message} {:?}",
            event.error_tokens
        );
        if status == "Failed" {
            assert!(event
                .findings
                .iter()
                .any(|finding| finding.class == FindingClass::ConfirmedFailure));
            let summary = redacted_display_projection(summarize_cross_source(
                vec![event],
                Vec::new(),
                Vec::new(),
            ));
            let wire = serde_json::to_string(&summary).unwrap();
            assert!(!wire.contains(value), "{message} {wire}");
        } else {
            assert!(
                event.findings.iter().all(|finding| !matches!(
                    finding.class,
                    FindingClass::ContradictoryEvidence | FindingClass::ConfirmedFailure
                )),
                "{message}"
            );
        }
        fields.reverse();
    }
}

#[test]
fn native_fallback_keeps_status_when_identity_conflicts_are_appended() {
    use app_lib::event_log::rendered::parse_xml_to_record;
    use cmtraceopen_parser::eventmap::MapRegistry;

    let xml = r#"<Event>
  <System><Provider Name='Provider'/><EventID>7</EventID></System>
  <EventData>
    <Data Name='Account Name'>fixture-account</Data>
    <Data Name='Status'>0x80070005</Data>
    <Data Name='ActivityId'>activity-a</Data>
    <Data Name='CorrelationID'>activity-b</Data>
  </EventData>
</Event>"#;
    let event = parse_xml_to_record(xml, "Application", &MapRegistry::new(), None).unwrap();
    assert_eq!(event.event_data[4].name, "IdentityConflict");
    assert_eq!(
        event.message,
        build_event_data_summary(&event.event_data[..4])
    );

    let json = export_records(&[event], ExportFormat::Json).unwrap();
    let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
    let row = &rows[0];
    assert!(!json.contains("fixture-account"));
    assert!(
        row.message.contains("; Status: 0x80070005;"),
        "{}",
        row.message
    );
    assert!(!row.message.contains("IdentityConflict"));
    assert_eq!(row.event_data[4].name, "IdentityConflict");
    assert_eq!(export_records(&rows, ExportFormat::Json).unwrap(), json);
}

#[test]
fn wrapped_upn_never_splits_a_complete_address_on_the_next_line() {
    use cmtraceopen_parser::diagnosis::redact_event_message;

    let projected = redact_event_message("incomplete@\nqa.user@lab.invalid HRESULT=0x80070005");
    assert!(!projected.contains("qa.user"));
    assert!(!projected.contains("lab.invalid"));
    assert!(projected.ends_with("HRESULT=0x80070005"), "{projected}");
}

#[test]
fn native_fallback_masks_a_wrapped_address_and_keeps_the_hresult() {
    use app_lib::event_log::event_node::{extract_event_data, parse_event_xml};

    let mut event = record("");
    event.raw_xml = format!(
        "<Event><EventData><Data Name='Exception'>{} qa@\r\nlab.invalid HRESULT=0x80070005</Data></EventData></Event>",
        "x".repeat(73)
    );
    let root = parse_event_xml(&event.raw_xml).unwrap();
    event.event_data = extract_event_data(&root).fields;
    event.message = build_event_data_summary(&event.event_data);
    assert!(event.event_data[0].value.contains("qa@\nlab.invalid"));
    assert!(event.message.ends_with("qa@..."));

    let json = export_records(&[event], ExportFormat::Json).unwrap();
    let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
    assert!(rows[0].event_data[0].value.contains("HRESULT=0x80070005"));
    assert!(!json.contains("qa@"), "address prefix survived export");
    assert!(!json.contains("lab.invalid"), "domain survived export");
}

#[test]
fn wrapped_upn_does_not_consume_a_dotted_credential_assignment() {
    for separator in ["=", " = ", ": ", " : ", "\u{00a0}="] {
        let mut event = record("");
        let value = format!("qa@\nAuth.Password{separator}fixture-987 HRESULT=0x80070005");
        event.event_data = serde_json::from_value(json!([
            {"name": "Exception", "value": value}
        ]))
        .unwrap();
        event.message = build_event_data_summary(&event.event_data);
        let json = export_records(&[event], ExportFormat::Json).unwrap();
        let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
        assert!(!json.contains("fixture-987"), "separator {separator:?}");
        assert!(rows[0].event_data[0].value.contains("HRESULT=0x80070005"));
    }
}

#[test]
fn wrapped_upn_preserves_native_export_credential_labels() {
    for (label, secret) in [
        ("Password", "(fixture-987)"),
        ("RefreshToken", "fixture-987"),
        ("PrivateKey", "fixture-987"),
        ("SecretKey", "fixture-987"),
        ("BearerToken", "fixture-987"),
        ("Password.Value", "fixture-987"),
    ] {
        let mut event = record("");
        let value = format!("qa@\nAuth.{label}={secret} HRESULT=0x80070005");
        event.event_data = serde_json::from_value(json!([
            {"name": "Exception", "value": value}
        ]))
        .unwrap();
        event.message = build_event_data_summary(&event.event_data);
        let json = export_records(&[event], ExportFormat::Json).unwrap();
        let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
        assert!(
            !json.contains("fixture-987"),
            "credential leaked for {label}"
        );
        assert!(
            rows[0].event_data[0].value.ends_with("HRESULT=0x80070005"),
            "{label}"
        );
    }
}

#[test]
fn wrapped_upn_does_not_consume_the_prefix_of_an_api_key_label() {
    use cmtraceopen_parser::diagnosis::redact_event_message;

    let projected = redact_event_message("qa@\nAuth.API_KEY=fixture-987 HRESULT=0x80070005");
    assert!(!projected.contains("fixture-987"));
    assert!(projected.ends_with("HRESULT=0x80070005"), "{projected}");
}

#[test]
fn wrapped_upn_does_not_consume_a_spaced_tenant_assignment() {
    use cmtraceopen_parser::diagnosis::redact_event_message;

    let projected = redact_event_message("qa@\nAuth.Tenant Id=fixture-987 HRESULT=0x80070005");
    assert!(!projected.contains("fixture-987"));
    assert!(projected.ends_with("HRESULT=0x80070005"), "{projected}");
}

#[test]
fn wrapped_upn_does_not_consume_a_dotted_upn_assignment() {
    use cmtraceopen_parser::diagnosis::redact_event_message;

    let projected = redact_event_message("qa@\nAuth.UPN=fixture-987\nHRESULT=0x80070005");
    assert!(!projected.contains("fixture-987"));
    assert!(projected.ends_with("HRESULT=0x80070005"), "{projected}");
}

#[test]
fn wrapped_upn_keeps_the_next_line_outside_the_account_field() {
    use cmtraceopen_parser::diagnosis::redact_event_message;

    let projected = redact_event_message("UserName: qa@\nlab.invalid HRESULT=0x80070005");
    assert!(!projected.contains("qa@"));
    assert!(!projected.contains("lab.invalid"));
    assert!(projected.ends_with("HRESULT=0x80070005"), "{projected}");
}

#[test]
fn wrapped_upn_tokens_respect_blank_lines_and_the_next_status_field() {
    let project = |value: &str| {
        let mut event = record("");
        event.event_data = serde_json::from_value(json!([
            {"name": "Exception", "value": value},
            {"name": "Status", "value": "0x80070005"}
        ]))
        .unwrap();
        event.message = build_event_data_summary(&event.event_data);
        let json = export_records(&[event], ExportFormat::Json).unwrap();
        let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
        assert!(rows[0].message.ends_with("; Status: 0x80070005"));
        assert_eq!(rows[0].event_data[1].value, "0x80070005");
        rows[0].event_data[0].value.clone()
    };
    let token = project("qa@lab.invalid");
    assert!(token.starts_with("[upn:") && token.ends_with(']'));
    assert_eq!(project("qa@\n  lab.invalid"), token);
    assert_eq!(project("qa@\r\n\tlab.invalid"), token);
    assert_eq!(project("qa@\r\tlab.invalid"), token);
    assert_eq!(project("qa@\r\rlab.invalid"), "qa@\r\rlab.invalid");
    let separate = "qa@\n\nlab.invalid";
    assert_eq!(project(separate), separate);
}

#[test]
fn split_upn_does_not_join_distinct_xml_fields() {
    let mut event = record("MDM enrollment event received");
    event.raw_xml = concat!(
        "<Event><EventData><Data Name=\"Left\">qa@</Data>",
        "<Data Name=\"Right\"><![CDATA[lab.invalid]]> HRESULT=0x80070005</Data>",
        "</EventData></Event>"
    )
    .into();
    let xml = export_records(&[event], ExportFormat::RawXml).unwrap();
    assert!(xml.contains("qa@"), "{xml}");
    assert!(xml.contains("lab.invalid"), "{xml}");
    assert!(xml.contains("HRESULT=0x80070005"), "{xml}");
}

#[test]
fn split_xml_upn_preserves_adjacent_status() {
    for address in [
        "qa@<![CDATA[lab.invalid]]>",
        "qa@<!--provider-->lab.invalid",
    ] {
        let mut event = record("");
        event.raw_xml = format!("<Event><Message>{address} HRESULT=0x80070005</Message></Event>");
        let json = export_records(&[event], ExportFormat::Json).unwrap();
        let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
        let xml = &rows[0].raw_xml;
        assert!(!xml.contains("qa@"), "{xml}");
        assert!(!xml.contains("lab.invalid"), "{xml}");
        assert!(xml.contains("HRESULT=0x80070005"), "{xml}");
        assert_eq!(export_records(&rows, ExportFormat::Json).unwrap(), json);
    }
}

#[test]
fn native_fallback_keeps_the_complete_upn_token_before_status() {
    let prefix = "x".repeat(70);
    let upn = "fixture-user@example.invalid";
    let mut event = record("");
    event.event_data = serde_json::from_value(json!([
        {"name": "Message", "value": format!("{prefix} {upn}")},
        {"name": "Status", "value": "0x80070005"}
    ]))
    .unwrap();
    event.message = build_event_data_summary(&event.event_data);
    let json = export_records(&[event], ExportFormat::Json).unwrap();
    let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
    let row = &rows[0];
    let token = row.event_data[0].value.rsplit_once(' ').unwrap().1;
    assert!(token.starts_with("[upn:") && token.ends_with(']'));
    assert!(!json.contains(upn));
    assert!(row.message.ends_with("; Status: 0x80070005"));
    assert!(row.message.contains(token), "{}", row.message);
    assert_eq!(export_records(&rows, ExportFormat::Json).unwrap(), json);
}

#[test]
fn structured_security_identity_protects_the_whole_value_in_native_exports() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_text;
    let upn = "fixture-user@example.invalid";
    let shared = redact_text(&format!("UserName: {upn}"));
    let token = shared.strip_prefix("UserName: ").unwrap();
    assert!(token.starts_with("[upn:") && token.ends_with(']'));
    for (name, value, expected) in [
        (
            "Account Name",
            "fixture-account\r\n0x80070490",
            "restricted",
        ),
        (
            "Workstation Name",
            "fixture-workstation\nFIXTUREDOMAIN",
            "restricted",
        ),
        ("Source Network Address", "(none)", "(none)"),
        ("Network Account Name", upn, token),
    ] {
        let mut event = record("");
        event.event_data = serde_json::from_value(json!([
            {"name": name, "value": value},
            {"name": "ErrorCode", "value": "0x80070005"}
        ]))
        .unwrap();
        event.mapped = serde_json::from_value(json!([
            {"property": name, "text": value, "complete": true}
        ]))
        .unwrap();
        event.message = build_event_data_summary(&event.event_data);
        let json = export_records(&[event], ExportFormat::Json).unwrap();
        let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
        let row = &rows[0];
        assert!(row.event_data[0].value == expected, "{name} EventData mask");
        assert!(row.mapped[0].text == expected, "{name} mapped mask");
        assert!(
            row.event_data[1].value == "0x80070005",
            "lost sibling error"
        );
        assert!(
            row.message == build_event_data_summary(&row.event_data)
                && row.message.ends_with("; ErrorCode: 0x80070005"),
            "{name} fallback projection"
        );
        assert!(
            export_records(&rows, ExportFormat::Json).unwrap() == json,
            "{name} changed on re-export"
        );
    }
}

#[test]
fn nested_security_labels_are_masked_in_fields_and_fallback_descriptions() {
    let text = "Account Name: fixture-account\r\nWorkstation Name: fixture-workstation";
    let mut provider = record(text);
    provider.event_data = serde_json::from_value(json!([
        {"name": "Message", "value": text},
        {"name": "Status", "value": "0x80070005"}
    ]))
    .unwrap();
    provider.mapped = serde_json::from_value(json!([
        {"property": "PayloadData1", "text": text, "complete": true}
    ]))
    .unwrap();
    provider.raw_xml = format!(r#"<Event><Data Name="Message"><![CDATA[{text}]]></Data></Event>"#);
    let mut fallback = provider.clone();
    fallback.message = build_event_data_summary(&fallback.event_data);
    let json = export_records(&[provider, fallback], ExportFormat::Json).unwrap();
    let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
    let expected = &rows[0].message;
    assert_eq!(
        expected,
        "Account Name: restricted\r\nWorkstation Name: restricted"
    );
    for row in &rows {
        assert_eq!(&row.event_data[0].value, expected);
        assert_eq!(&row.mapped[0].text, expected);
    }
    assert!(rows[1].message.contains("Account Name: restricted"));
    assert!(rows[1].message.ends_with("; Status: 0x80070005"));
    assert!(!json.contains("fixture-account"));
    assert!(!json.contains("fixture-workstation"));
    assert_eq!(export_records(&rows, ExportFormat::Json).unwrap(), json);
}

#[test]
fn numeric_provider_members_do_not_split_free_text_credentials() {
    use cmtraceopen_parser::diagnosis::redact_event_message;

    for message in [
        "\"CredentialData\": 1234 fixture-tail\nErrorCode=0x80070005",
        "\"UserName\": 1234 Fixture Person\nErrorCode=0x80070005",
        r#""Password": 123,fixture-tail ErrorCode=0x80070005"#,
        r#"{"CredentialData":1234,"UserName": 1234 , "EventID":326,"ErrorCode":"0x80070005","Password":123 }"#,
    ] {
        let projected = redact_event_message(message);
        let json = export_records(&[record(message)], ExportFormat::Json).unwrap();
        let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
        for text in [&projected, &rows[0].message] {
            for private in ["fixture-tail", "Fixture", "Person", ": 123", ":123"] {
                assert!(!text.contains(private), "{message} -> {text}");
            }
            assert!(text.contains("0x80070005"), "{message} -> {text}");
            if message.starts_with('{') {
                let fields: serde_json::Value = serde_json::from_str(text).unwrap();
                assert_eq!(fields["EventID"], 326);
                assert_eq!(fields["ErrorCode"], "0x80070005");
                for key in ["CredentialData", "UserName", "Password"] {
                    assert!(fields[key].is_string(), "{text}");
                }
            }
        }
        assert_eq!(export_records(&rows, ExportFormat::Json).unwrap(), json);
    }
}

#[test]
fn numeric_password_prefix_never_exposes_the_remaining_value() {
    use cmtraceopen_parser::diagnosis::redact_event_message;

    for (message, private) in [
        (
            r#""Password": 123fixture-tail ErrorCode=0x80070005"#,
            "fixture-tail",
        ),
        (r#""Password": 123e+ ErrorCode=0x80070005"#, "e+"),
        (
            r#""Password": 0xDEADBEEF ErrorCode=0x80070005"#,
            "xDEADBEEF",
        ),
        (r#"{"Password":-1.722e+3,"ErrorCode":"0x80070005"}"#, "e+3"),
    ] {
        let projected = redact_event_message(message);
        let json = export_records(&[record(message)], ExportFormat::Json).unwrap();
        let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
        for text in [&projected, &rows[0].message] {
            assert!(!text.contains(private), "{message} -> {text}");
            assert!(text.contains("0x80070005"), "{message} -> {text}");
        }
        assert_eq!(export_records(&rows, ExportFormat::Json).unwrap(), json);
    }
}

#[test]
fn split_numeric_xml_password_keeps_the_adjacent_error_code() {
    use cmtraceopen_parser::diagnosis::redact_event_message;

    let xml = r#"<Event><Message><![CDATA[{"Password":17]]><![CDATA[22,"ErrorCode":"0x80070005"}]]></Message></Event>"#;
    let mut event = record("");
    event.raw_xml = xml.into();
    let projected = redact_event_message(xml);
    let exported = export_records(&[event], ExportFormat::RawXml).unwrap();
    for text in [projected, exported] {
        let visible = text.replace("<![CDATA[", "").replace("]]>", "");
        assert!(!visible.contains("1722"), "{text}");
        assert!(visible.contains("0x80070005"), "{text}");
    }
}

#[test]
fn private_json_values_never_supply_evtx_error_codes() {
    use cmtraceopen_parser::diagnosis::error_code_search_text;
    use cmtraceopen_parser::error_db::lookup::contains_code_token;

    let numeric = r#"{"Account Name":1722,"ErrorCode":"0x80070005"}"#;
    let mut messages = vec![
        numeric.to_owned(),
        r#"{"ErrorCode":"0x80070005","Account Name":"1722 fixture-account"#.to_owned(),
        r#"{"ErrorCode":"0x80070005","FooPassword":"hunter2 1722"#.to_owned(),
    ];
    for key in [
        "@timestamp",
        "",
        "Event\"ID",
        "C:\\",
        "end\\\\",
        "Event\":ID",
        "Event\\\":ID",
        "Event\"},tail",
        "line\n\t\r\u{0008}\u{000c}\u{0001}",
    ] {
        let key = serde_json::to_string(key).unwrap();
        let raw = format!(r#"{{"Account Name":1722,{key}:326,"ErrorCode":"0x80070005"}}"#);
        let escaped = serde_json::to_string(&raw).unwrap();
        messages.extend([
            raw.replace('"', "&quot;"),
            escaped[1..escaped.len() - 1].to_owned(),
            raw,
        ]);
    }
    for boundary in [r#""Account Name""#, ",", r#""ErrorCode""#] {
        let split = numeric.replacen(boundary, &format!("]]><![CDATA[{boundary}"), 1);
        messages.push(format!("<Message><![CDATA[{split}]]></Message>"));
    }
    for message in &messages {
        let raw = message.to_ascii_lowercase();
        let search = error_code_search_text(message);
        let matches =
            |code: &str| contains_code_token(&raw, code) && contains_code_token(&search, code);
        let json = export_records(&[record(message)], ExportFormat::Json).unwrap();
        let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
        assert!(!matches("1722"), "{search} {json}");
        assert!(matches("0x80070005"), "{search}");
        for private in ["1722", "fixture-account", "hunter2"] {
            assert!(!json.contains(private), "{json}");
        }
        assert!(rows[0].message.contains("0x80070005"));
        if message.contains(":326,") {
            assert!(rows[0].message.contains(":326,"), "{message} -> {json}");
        }
        assert_eq!(export_records(&rows, ExportFormat::Json).unwrap(), json);
    }
}

#[test]
fn quoted_provider_json_masks_private_fields_and_keeps_error_on_reexport() {
    let message =
        r#"{"Account Name":"fixture-account","FooPassword":"hunter2","ErrorCode":"0x80070005"}"#;
    for message in [
        message.to_owned(),
        message.replace('"', r#"\""#),
        message.replace('"', "&quot;"),
    ] {
        let mut event = record(&message);
        event.event_data = serde_json::from_value(json!([
            {"name": "Account Name", "value": "fixture-account"},
            {"name": "FooPassword", "value": "hunter2"},
            {"name": "Message", "value": message},
            {"name": "ErrorCode", "value": "0x80070005"}
        ]))
        .unwrap();
        event.mapped = serde_json::from_value(json!([
            {"property": "PayloadData1", "text": message, "complete": true}
        ]))
        .unwrap();
        for body in [
            message.clone(),
            message
                .replace("Account Name", "Account]]><![CDATA[ Name")
                .replace("FooPassword", "FooPass]]><!--p--><![CDATA[word"),
            message.replacen(':', ":]]><![CDATA[", 2),
            message.replacen(':', ":]]><!--p--><![CDATA[", 2),
        ] {
            event.raw_xml =
                format!(r#"<Event><Data Name="Message"><![CDATA[{body}]]></Data></Event>"#);
            let json = export_records(std::slice::from_ref(&event), ExportFormat::Json).unwrap();
            let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
            let row = &rows[0];
            assert!(
                !json.contains("fixture-account") && !json.contains("hunter2"),
                "{body} {json}"
            );
            assert_eq!(row.event_data[3].value, "0x80070005");
            for text in [
                &row.message,
                &row.event_data[2].value,
                &row.mapped[0].text,
                &row.raw_xml,
            ] {
                assert!(text.contains("0x80070005"), "{body} {text}");
            }
            assert_eq!(export_records(&rows, ExportFormat::Json).unwrap(), json);
        }
    }
}

#[test]
fn entity_quoted_account_does_not_hide_the_next_password_from_redaction() {
    use cmtraceopen_parser::diagnosis::redact_event_message;

    let message =
        r#"{"Account Name":"fixture-account\\","Password":"hunter2","ErrorCode":"0x80070005"}"#
            .replace('"', "&quot;");
    for message in [
        message.clone(),
        message.replace(r"\\&quot;", r"\\\&quot;fixture-tail\\\\&quot;"),
        message.replace(r"\\&quot;", "&QUOT;"),
    ] {
        let projected = redact_event_message(&message);
        let json = export_records(&[record(&message)], ExportFormat::Json).unwrap();
        let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
        for text in [&projected, &rows[0].message, &json] {
            assert!(
                !text.contains("fixture-") && !text.contains("hunter2"),
                "{text}"
            );
            assert!(text.contains("&quot;Password&quot;"), "{text}");
            assert!(text.contains("0x80070005"), "{text}");
        }
        assert_eq!(export_records(&rows, ExportFormat::Json).unwrap(), json);
    }
}

#[test]
fn provider_xml_message_hides_split_accounts_in_exported_json() {
    for split in ["<!--provider-->", "<![CDATA[]]>"] {
        let message = format!("<Message>Account{split} Name: fixture-account</Message><ErrorCode>0x80070005</ErrorCode>");
        let event = record(&message);
        let json = export_records(&[event], ExportFormat::Json).unwrap();
        let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
        assert!(!json.contains("fixture-account"));
        assert!(rows[0].message.contains("0x80070005"));
        assert_eq!(export_records(&rows, ExportFormat::Json).unwrap(), json);
    }
}

#[test]
fn provider_messages_hide_embedded_credentials_and_preserve_siblings() {
    let mut failures = Vec::new();
    for message in [
        "<Message><Password>0x80070490</Password></Message><ErrorCode>0x80070005</ErrorCode>",
        "<Message><RefreshToken>0x80070490</RefreshToken></Message><ErrorCode>0x80070005</ErrorCode>",
        r#"<Message>Password="0x80070490"</Message><ErrorCode>0x80070005</ErrorCode>"#,
        "<Message>PASSWORD&#x3D;0x80070490</Message><ErrorCode>0x80070005</ErrorCode>",
        r#"<Event><Message><![CDATA[<Pass]]><!--provider--><![CDATA[word>0x80070490</Password>]]></Message><Data Name="ErrorCode">0x80070005</Data></Event>"#,
        "<Event><Message>Account&#000000000032;Name: fixture-account\nPassword=\"fixture-a\\\" fixture-b 0x80070490\\\\\" /qn\nErrorCode=0x80070005</Message></Event>",
    ] {
        let event = record(message);
        let json = export_records(&[event], ExportFormat::Json).unwrap();
        let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
        if json.contains("0x80070490") || json.contains("fixture-b") || !json.contains("0x80070005")
            || export_records(&rows, ExportFormat::Json).unwrap() != json
        {
            failures.push((message, rows[0].message.clone()));
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn repeated_exports_keep_prose_after_a_quoted_credential() {
    for tail in [
        " /qn Error 0x80070005",
        " /qn Error 0x80070005; Status=Failed",
    ] {
        let event = record(&format!(
            r#"Password="fixture-a\" fixture-b 0xDEADBEEF\\"{tail}"#
        ));
        let json = export_records(&[event], ExportFormat::Json).unwrap();
        let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
        assert!(!rows[0].message.contains("0xDEADBEEF"));
        assert!(rows[0].message.ends_with(tail));
        assert!(export_records(&rows, ExportFormat::Json).unwrap() == json);
    }
}

#[test]
fn provider_message_masks_escaped_password_and_keeps_the_sibling_error() {
    use cmtraceopen_parser::intune::apps::windows::common::split_leading_token;
    let password = r#"Password="fixture-a\" fixture-b 0xDEADBEEF\\""#;
    let tail = " /qn\r\nErrorCode=0x80070005";
    let event = record(&format!("{password}{tail}"));
    let json = export_records(&[event], ExportFormat::Json).unwrap();
    let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
    let rest = rows[0]
        .message
        .strip_prefix("Password=\"")
        .and_then(split_leading_token);
    assert!(
        rest.is_some_and(|(_, rest)| rest.strip_prefix('"') == Some(tail)),
        "exported credential boundary"
    );
}

#[test]
fn provider_message_preserves_error_after_blank_device_id() {
    for line in ["\r\n", "\n"] {
        let event = record(&format!("DeviceId:{line}ErrorCode=0x80070005"));
        let json = export_records(&[event], ExportFormat::Json).unwrap();
        let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
        assert!(
            rows[0].message.ends_with("ErrorCode=0x80070005"),
            "{}",
            rows[0].message
        );
        assert_eq!(export_records(&rows, ExportFormat::Json).unwrap(), json);
    }
}

#[test]
fn xml_account_boundaries_hide_the_account_and_keep_the_adjacent_error_code() {
    let error = r#"<Data Name="ErrorCode">0x80070005</Data>"#;
    for field in [
        r#"<Data Name="Message">Account Name: <![CDATA[0x80070490]]></Data>"#,
        r#"<Data Name="Message">Account Name: <?trace source="unit"?>0x80070490</Data>"#,
        r#"<Data Name="Message">Workstation<?trace source="unit"?> Name: 0x80070490</Data>"#,
        r#"<Data Name="Message"><![CDATA[Account Name: ]]>0x80070490</Data>"#,
        r#"<Data Name="Account Name">0x80070490</Data>"#,
        r#"<Data Name="Account Name"><![CDATA[0x80070490]]></Data>"#,
        r#"<Data Name="Account Name"><!--provider-->0x80070490</Data>"#,
        r#"<Data Name="Account Name">fixture-<![CDATA[private]]></Data>"#,
    ] {
        let mut event = record("MDM enrollment event received");
        event.raw_xml = format!("<Event><EventData>{field}{error}</EventData></Event>");
        let xml = export_records(&[event], ExportFormat::RawXml).unwrap();
        assert!(!xml.contains("0x80070490"), "{field} {xml}");
        assert!(!xml.contains("fixture-"), "{field} {xml}");
        assert!(!xml.contains("private"), "{field} {xml}");
        assert!(xml.contains(error), "{field} {xml}");
    }
}

#[test]
fn xml_data_redaction_uses_actual_label_attributes() {
    let mut event = record("MDM enrollment event received");
    event.raw_xml = concat!(
        "<Event><EventData>",
        r#"<Data Alternate-Name="Message" Name="Account Name"><!--provider-->fixture-private</Data>"#,
        r#"<Data Note="Name='Message'" Name="Password"><!--provider-->fixture-private</Data>"#,
        r#"<Data Key="MyTokenBlob">0xDEADBEEF</Data>"#,
        r#"<Data Id="CredentialCustom">0xDEADBEEF</Data>"#,
        r#"<Data Alternate-Name="Password" Name="ErrorCode">0x80070490</Data>"#,
        r#"<Data Name="ErrorCode" Note="Name='Password'"><![CDATA[0x80070490]]></Data>"#,
        r#"<Data Name="ErrorCode">0x80070005</Data>"#,
        "</EventData></Event>",
    )
    .into();
    let xml = export_records(&[event], ExportFormat::RawXml).unwrap();
    assert!(!xml.contains("fixture-private"), "{xml}");
    assert!(!xml.contains("0xDEADBEEF"), "{xml}");
    assert_eq!(xml.matches("0x80070490").count(), 2, "{xml}");
    assert!(
        xml.contains(r#"<Data Name="ErrorCode">0x80070005</Data>"#),
        "{xml}"
    );
}

#[test]
fn xml_security_identity_masks_nested_attributes() {
    let mut event = record("MDM enrollment event received");
    event.raw_xml = concat!(
        "<Event><EventData>",
        r#"<Data Name="Account Name" Value="fixture-private"/>"#,
        r#"<Data Value="fixture&#45;private" Name="Account Name"/>"#,
        r#"<Data Name="Account Name"><Message Value="fixture-private"/></Data>"#,
        r#"<Data Key="Workstation Name"><Message Name="fixture-private"/></Data>"#,
        r#"<Data Id="Source Network Address"><Message Note="fixture&#45;private"/></Data>"#,
        r#"<Data Name="Account Name">fixture&#45;private</Data>"#,
        r#"<Data Name="Message">hello &amp; provider</Data>"#,
        r#"<Data Name="ErrorCode">0x80070005</Data>"#,
        "</EventData></Event>",
    )
    .into();
    let xml = export_records(&[event], ExportFormat::RawXml).unwrap();
    assert!(
        !xml.contains("fixture") && !xml.contains("private"),
        "{xml}"
    );
    assert!(xml.contains("hello &amp; provider"), "{xml}");
    assert!(
        xml.contains(r#"<Data Name="ErrorCode">0x80070005</Data>"#),
        "{xml}"
    );
}

#[test]
fn nested_xml_identity_masks_survive_json_reexport() {
    let mut event = record("MDM enrollment event received");
    event.raw_xml = concat!(
        "<Event><EventData><Password>",
        r#"<Data Key="Workstation Name" Value="fixture-key"/>"#,
        r#"<Data Id="Source Network Address" Value="fixture-id"/>"#,
        r#"</Password><Data Name="ErrorCode">0x80070005</Data>"#,
        "</EventData></Event>",
    )
    .into();
    let json = export_records(&[event], ExportFormat::Json).unwrap();
    let first: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
    let xml = &first[0].raw_xml;
    assert!(
        !xml.contains("fixture-key") && !xml.contains("fixture-id"),
        "{xml}"
    );
    assert!(
        xml.contains(r#"<Data Name="ErrorCode">0x80070005</Data>"#),
        "{xml}"
    );
    let json = export_records(&first, ExportFormat::Json).unwrap();
    let second: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
    assert_eq!(first[0].raw_xml, second[0].raw_xml);
}

#[test]
fn cdata_credentials_stay_private_in_all_xml_exports() {
    let error = r#"<Data Name="ErrorCode">0x80070005</Data>"#;
    let mut leaks = Vec::new();
    for (case, body) in [
        r#"<Password value="0x80070490"/>"#,
        r#"<Pass]]><![CDATA[word value="0x80070490"/>"#,
        "<Pass]]><!--provider--><![CDATA[word>0x80070490</Password>",
        "<Pass]]><!--one--><!--two--><![CDATA[word>0x80070490</Password>",
        r#"<Pass]]><![CDATA[word value="0x80070490""#,
        "CredentialData=0x80070490",
        "Creden]]><![CDATA[tialData=0x80070490",
        "Pass]]><![CDATA[word=0x80070490; Account Name: 0xDEADBEEF",
        r#"Pass]]><![CDATA[word="A error: 0x80070490; Account Name: 0xDEADBEEF" tail"#,
    ]
    .into_iter()
    .enumerate()
    {
        let mut event = record("MDM enrollment event received");
        event.raw_xml = format!(
            "<Event><Message><![CDATA[{body}]]></Message><EventData>{error}</EventData></Event>"
        );
        for format in [ExportFormat::Json, ExportFormat::Xml, ExportFormat::RawXml] {
            let output = export_records(std::slice::from_ref(&event), format).unwrap();
            let xml = if format == ExportFormat::Json {
                let mut rows: Vec<EvtxRecord> = serde_json::from_str(&output).unwrap();
                rows.remove(0).raw_xml
            } else {
                output
            };
            assert!(
                xml.contains(error),
                "{format:?} lost sibling for case {case}"
            );
            if xml.contains("0x80070490") || xml.contains("0xDEADBEEF") {
                leaks.push((case, format));
            }
        }
    }
    assert!(leaks.is_empty(), "credential exposure in {leaks:?}");
}

#[test]
fn rendered_account_after_status_stays_private() {
    let message = "Status: Success; Account Name: fixture-account; Status: untrusted-tail\nErrorCode: 0x80070490";
    let json = export_records(&[record(message)], ExportFormat::Json).unwrap();
    assert!(!json.contains("fixture-account"));
    assert!(!json.contains("untrusted-tail"));
    assert!(json.contains("0x80070490"));
}

#[test]
fn decoded_literal_export_marker_cannot_alias_a_native_marker() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_field_value;

    let native = "SerialNumber=[sensitive:SerialNumber]";
    let encoded = "&#91;&#x65;xportmarker&#58;0000000000000000&#93;";
    let raw = format!("{native}\n&quot;Password&quot;:&quot;{encoded}fixture-value&quot;");
    let mut event = record(&raw);
    event.raw_xml = format!(
        "<Event><Message>{}</Message></Event>",
        raw.replace('&', "&#38;")
    );

    let json = export_records(&[event], ExportFormat::Json).unwrap();
    assert!(!json.contains("fixture-value"));
    let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
    let masked = redact_field_value("sensitive", "fixture-value");
    let expected = format!(
        "{native}\n&quot;Password&quot;:&quot;[exportmarker:0000000000000000]{masked}&quot;"
    );
    assert_eq!(rows[0].message, expected);
    assert_eq!(
        rows[0].raw_xml,
        format!(
            "<Event><Message>{}</Message></Event>",
            expected.replace('&', "&amp;")
        )
    );
    assert_eq!(export_records(&rows, ExportFormat::Json).unwrap(), json);
}

#[test]
fn repeated_exports_keep_identity_tokens_stable_before_prose() {
    for field in ["ComputerName", "DeviceId", "TenantId"] {
        let raw = format!("{field}=FIXTURE-C");
        let first = export_records(&[record(&raw)], ExportFormat::Json).unwrap();
        let masked: Vec<EvtxRecord> = serde_json::from_str(&first).unwrap();
        let glued = format!("{}.fragment", masked[0].message);
        let events = [record(&format!("{raw} event failed")), record(&glued)];
        let json = export_records(&events, ExportFormat::Json).unwrap();
        assert!(!json.contains("FIXTURE-C"));
        assert!(!json.contains(".fragment"));
        let rows: Vec<EvtxRecord> = serde_json::from_str(&json).unwrap();
        for (index, row) in rows.iter().enumerate() {
            assert!(
                row.message.starts_with(&masked[0].message),
                "{field} row {index} lost the baseline identity token"
            );
        }
        assert_eq!(
            export_records(&rows, ExportFormat::Json).unwrap(),
            json,
            "{field}"
        );
    }
}
