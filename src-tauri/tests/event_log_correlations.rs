#![cfg(feature = "intune-diagnostics")]

use app_lib::intune::evtx_parser::build_event_log_correlations;
use serde_json::{from_value, json};

#[test]
fn ime_and_diagnostic_links_exclude_identity_and_port_values() {
    let wide = format!("0x80070005 {}é", "x".repeat(68));
    for (code, label, unrelated, genuine) in [
        (
            "1355",
            "1355 (Domain unavailable)",
            "EventRecordID: 1355",
            "EventRecordID: 42\rExit code:1355",
        ),
        (
            "0x80070005",
            "0x80070005 (Access is denied)",
            "SessionId=0x80070005",
            wide.as_str(),
        ),
        (
            "0x80070005",
            "0x80070005 (Access is denied)",
            "SessionId=0x80070005",
            r#"Password="fixture-a"; ErrorCode=0x80070005"#,
        ),
        (
            "0x80070005",
            "0x80070005 (Access is denied)",
            "Authorization: Bearer 0x80070005",
            "Authorization: Bearer fixture-a; ErrorCode: 0x80070005",
        ),
        (
            "1355",
            "1355 (Domain unavailable)",
            "Failure Reason:\t-\rSource Port:\t1355",
            "Source Port:\t12345\rExit code:1355",
        ),
        (
            "1355",
            "1355 (Domain unavailable)",
            "SourcePort: 1355",
            "SourcePort: 12345\rExit code:1355",
        ),
    ] {
        let ime = from_value(json!({
            "id": 1, "eventType": "Other", "name": "", "status": "Failed",
            "errorCode": code, "detail": "", "sourceFile": "", "lineNumber": 0
        }))
        .unwrap();
        let diagnostic = from_value(json!({
            "id": "a", "severity": "Error", "category": "State",
            "remediationPriority": "High", "title": "", "summary": "",
            "evidence": [], "nextChecks": [], "relatedErrorCodes": [label]
        }))
        .unwrap();
        let account = format!("TargetUserName: {code}");
        let oversized = format!(
            "<Event><Password>{}</Password><ErrorCode>{code}</ErrorCode></Event>",
            "x".repeat(256 * 1024)
        );
        let entries = [
            (10, unrelated),
            (11, genuine),
            (12, &account),
            (13, &oversized),
        ]
        .map(|(id, message)| {
            from_value(json!({
                "id": id, "channel": "DeviceManagementAdmin", "channelDisplay": "",
                "provider": "", "eventId": 0, "severity": "Error", "timestamp": "",
                "message": message, "sourceFile": ""
            }))
            .unwrap()
        });
        let links = build_event_log_correlations(&[ime], &entries, &[diagnostic]);
        let evidence =
            app_lib::intune::evtx_parser::build_corroboration_evidence(&entries, &links, "a");
        assert_eq!(evidence.len(), 1);
        assert!(evidence[0].contains(code));
        assert!(!evidence[0].contains("fixture-a"));
        let mut actual: Vec<_> = links
            .iter()
            .map(|link| {
                (
                    link.event_log_entry_id,
                    link.linked_intune_event_id,
                    link.linked_diagnostic_id.as_deref(),
                )
            })
            .collect();
        actual.sort_unstable();
        assert_eq!(
            actual,
            [(11, None, Some("a")), (11, Some(1), None)],
            "{code}"
        );
    }
}
