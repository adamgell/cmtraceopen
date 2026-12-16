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
    assert!(expected.contains("[account:") && expected.contains("[host:"));
    for row in &rows {
        assert_eq!(&row.event_data[0].value, expected);
        assert_eq!(&row.mapped[0].text, expected);
    }
    assert!(rows[1].message.contains("[account:"));
    assert!(rows[1].message.ends_with("; Status: 0x80070005"));
    assert!(!json.contains("fixture-account"));
    assert!(!json.contains("fixture-workstation"));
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
        assert!(rows[1].message.starts_with(&masked[0].message));
        assert_eq!(
            export_records(&rows, ExportFormat::Json).unwrap(),
            json,
            "{field}"
        );
    }
}
