use cmtraceopen_parser::dsregcmd::{
    analyze_text_with_evidence, DsregcmdBundleEvidence, DsregcmdEnrollmentEvidence,
    DsregcmdScheduledTaskEvidence,
};
use cmtraceopen_parser::intune::apps::windows::ime::models::IntuneDiagnosticSeverity::{
    Error, Info, Warning,
};
use jiff::Timestamp;
use serde_json::{json, Value};

const EVALUATED_AT: &str = "2026-07-13T06:02:11Z";

// Synthetic cloud join with the interactive context from dsregcmd_evaluation_clock.rs.
const HEALTHY: &str = " AzureAdJoined : YES
 DomainJoined : NO
 WorkplaceJoined : NO
 EnterpriseJoined : NO
 Device Name : WORKSTATION
 DeviceId : abcdefab-1111-2222-3333-abcdefabcdef
 DeviceAuthStatus : SUCCESS
 TenantId : 11111111-2222-3333-4444-555555555555
 TenantName : Contoso
 MdmUrl : https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc
 MdmComplianceUrl : https://portal.manage.microsoft.com/Compliance
 AzureAdPrt : YES
 AzureAdPrtUpdateTime : 2026-07-13 06:02:11.000 UTC
 Client Time : 2026-07-13 06:02:11.000 UTC
 User Context : UN-ELEVATED User
 SessionIsNotRemote : YES
";

fn engine_fixture() -> Value {
    let evaluated_at: Timestamp = EVALUATED_AT.parse().unwrap();
    let failed = HEALTHY.replace(
        "DeviceAuthStatus : SUCCESS",
        "DeviceAuthStatus : FAILED. Device is either disabled or deleted",
    );
    let empty_queries = DsregcmdBundleEvidence {
        enrollment_evidence: Some(DsregcmdEnrollmentEvidence::default()),
        scheduled_task_evidence: Some(DsregcmdScheduledTaskEvidence::default()),
        ..Default::default()
    };
    let mut cases = json!({});
    for (name, raw, evidence, id, severity) in [
        (
            "healthy",
            HEALTHY,
            DsregcmdBundleEvidence::default(),
            "join-type-entraid",
            Info,
        ),
        (
            "warning",
            HEALTHY,
            empty_queries,
            "enrollment-missing-on-joined",
            Warning,
        ),
        (
            "error",
            failed.as_str(),
            DsregcmdBundleEvidence::default(),
            "device-auth-failed",
            Error,
        ),
    ] {
        let result = analyze_text_with_evidence(raw, evidence, evaluated_at).unwrap();
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.id == id && d.severity == severity),
            "{name} must contain {id} at {severity:?}"
        );
        assert!(
            result.diagnostics.iter().all(|d| match severity {
                Info => d.severity == Info,
                Warning => d.severity != Error,
                Error => true,
            }),
            "{name} exceeds {severity:?}"
        );
        if name == "warning" {
            assert_eq!(result.derived.mdm_enrolled, Some(false));
        } else {
            assert_eq!(result.derived.mdm_enrolled, None);
        }
        cases[name] = json!({"rawInput": raw, "result": result});
    }
    assert_eq!(
        cases["warning"]["result"]["scheduledTaskEvidence"]["querySucceeded"],
        true
    );
    json!({
        "provenance": {
            "schemaVersion": 1,
            "engine": "cmtraceopen_parser::dsregcmd::analyze_text_with_evidence",
            "evaluatedAt": EVALUATED_AT,
            "synthetic": true
        },
        "cases": cases
    })
}

#[test]
fn screenshot_captures_replay_through_the_public_engine() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../e2e/fixtures/dsregcmd-engine.json"
    );
    let mut recorded: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let provenance = recorded["provenance"].as_object_mut().unwrap();
    for key in ["inputSha256", "engineSourceSha256", "casesSha256"] {
        assert_eq!(provenance.remove(key).unwrap().as_str().unwrap().len(), 64);
    }
    let actual = engine_fixture();
    for name in ["healthy", "warning", "error"] {
        for field in ["derived", "diagnostics"] {
            assert_eq!(
                recorded["cases"][name]["result"][field], actual["cases"][name]["result"][field],
                "{name}.{field}"
            );
        }
    }
    assert_eq!(
        recorded, actual,
        "regenerate the DSRegCmd screenshot fixture"
    );
}

#[test]
#[ignore = "set CMTRACE_DSREGCMD_OUTPUT to record synthetic engine output"]
fn capture_dsregcmd_replies() {
    let path = std::env::var_os("CMTRACE_DSREGCMD_OUTPUT").expect("capture output path");
    let cases = serde_json::to_vec_pretty(&engine_fixture()["cases"]).unwrap();
    std::fs::write(path, cases).unwrap();
}
