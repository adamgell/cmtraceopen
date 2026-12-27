//! End-to-end guard for the dsregcmd export boundary (issue #556).
//!
//! These tests do not call the projection directly to check it. They serialize
//! what a caller of [`analyze_text`] receives and assert that no identifier
//! planted in the capture survives into the bytes a workspace copies to the
//! clipboard or the application writes to disk.
//!
//! Two independent guards run against the same serialized text, mirroring
//! `esp_export_boundary.rs`:
//!
//! 1. Named markers. Every identity value planted in the capture is asserted
//!    absent, and a canary asserts the capture really plants it, so the test
//!    cannot pass because the fixture stopped carrying the value.
//! 2. Shape scan. Every string in the published JSON is matched against
//!    identifier shapes (mail address, SID). A field that starts carrying an
//!    identifier fails here even if no named marker was updated.
//!
//! The stronger canary — that each planted value reaches the analysis as that
//! identifier, not merely that the capture text contains it — needs the
//! unprojected analysis, which is crate-internal by design (Ruling 1). It lives
//! in `src/dsregcmd/redaction.rs`'s own tests, which also pin that projecting
//! does not drop or rename a diagnostic.
//!
//! A bare tenant domain, device id and thumbprint have no distinctive shape, so
//! the projection scrubs the literal values it masks as typed fields out of
//! every free-text field too; the fixture plants them in fields *and* in
//! narrative so guard 1 proves both paths.

use cmtraceopen_parser::dsregcmd::{
    analyze_text, analyze_text_with_evidence, redacted_status_text, DsregcmdActiveEvidence,
    DsregcmdBundleEvidence, DsregcmdConnectivityResult, DsregcmdScpQueryResult,
};
use cmtraceopen_parser::intune::apps::windows::common::redact_field_value;
use cmtraceopen_parser::intune::apps::windows::ime::models::{
    EventLogAnalysis, EventLogAnalysisSource, EventLogChannel, EventLogEntry, EventLogSeverity,
};
use jiff::Timestamp;
use regex::Regex;
use serde_json::Value;

// Synthetic values. Nothing here belongs to a real tenant, device or user.
const UPN: &str = "adele.vance@contoso.onmicrosoft.com";
const USER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-500";
const TENANT_ID: &str = "8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90";
const TENANT_DOMAIN: &str = "contoso.onmicrosoft.com";
const ON_PREM_DOMAIN: &str = "corp.contoso.com";
const DEVICE_ID: &str = "4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b";
const THUMBPRINT: &str = "8E1B0C4A5D6F70819A2B3C4D5E6F70819A2B3C4D";
const COMPUTER_NAME: &str = "FIN-LAPTOP-0117";

/// Every planted value that must not reach a caller of the published crate
/// from [`STATUS_CAPTURE`]. The SID has its own capture below, because one
/// capture has one user identity.
const PLANTED_IDENTIFIERS: &[(&str, &str)] = &[
    ("user principal name", UPN),
    ("tenant id", TENANT_ID),
    ("tenant domain", TENANT_DOMAIN),
    ("on-premises domain", ON_PREM_DOMAIN),
    ("device id", DEVICE_ID),
    ("certificate thumbprint", THUMBPRINT),
];

/// A `dsregcmd /status` capture carrying a planted identifier in every field
/// family the analysis can publish one in.
///
/// Field labels and value shapes follow the samples the analyzer is already
/// tested against (`crates/cmtraceopen-parser/src/dsregcmd/rules.rs`).
const STATUS_CAPTURE: &str = r#"
 AzureAdJoined : YES
 DomainJoined : YES
 WorkplaceJoined : NO
 EnterpriseJoined : YES
 NgcSet : NO
 TenantId : 8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90
 TenantName : contoso.onmicrosoft.com
 DomainName : corp.contoso.com
 DeviceId : 4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b
 Thumbprint : 8E1B0C4A5D6F70819A2B3C4D5E6F70819A2B3C4D
 DeviceCertificateValidity : [ 2025-03-01 00:00:00.000 UTC -- 2025-03-20 00:00:00.000 UTC ]
 DeviceAuthStatus : SUCCESS
 MdmUrl : https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc
 MdmComplianceUrl : https://portal.manage.microsoft.com/Compliance
 AzureAdPrt : YES
 AzureAdPrtAuthority : https://login.microsoftonline.com/8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90/
 AzureAdPrtUpdateTime : 2025-03-10 05:00:00.000 UTC
 KerbTopLevelNames : .corp.contoso.com
 Previous Prt Attempt : 2025-03-10 08:30:00.000 UTC
 Attempt Status : 0xc000006d
 User Identity : adele.vance@contoso.onmicrosoft.com
 Credential Type : Password
 User Context : SYSTEM
 SessionIsNotRemote : NO
 Client Time : 2025-03-10 10:30:00.000 UTC
 DRS Discovery Test : FAIL [0x801c0021]
 AD Connectivity Test : FAIL [0x54b]
 DRS Connectivity Test : FAIL [0x54b]
 Token Acquisition Test : FAIL [0xcaa90017]
 Fallback to Sync-Join : ENABLED
 Endpoint URI : https://login.microsoftonline.com/8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90/oauth2/token/
 Server Message : AADSTS50126 Invalid username or password for adele.vance@contoso.onmicrosoft.com
 Server Error Description : AADSTS50126: Invalid username or password.
 CertEnrollment : enrollment authority
 LogonCertTemplateReady : Pending
 PreReqResult : WillProvision
 KeySignTest : FAILED
 AadRecoveryEnabled : YES
"#;

/// A capture whose user identity is a SID rather than a principal name, which
/// is the shape the built-in-Administrator rule reads.
const SID_CAPTURE: &str = r#"
 AzureAdJoined : NO
 DomainJoined : YES
 TenantId : 8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90
 DeviceId : 4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b
 User Identity : S-1-5-21-3623811015-3361044348-30300820-500
"#;

/// The JSON a caller of the published crate receives.
fn published_analysis_json(capture: &str) -> String {
    let analysis = analyze_text(capture, Timestamp::now()).expect("the dsregcmd capture parses");
    serde_json::to_string(&analysis).expect("a dsregcmd analysis serializes")
}

#[test]
fn wrapped_upn_protects_only_the_generated_token_from_typed_literal_scrubbing() {
    let capture = concat!(
        " TenantName : 71502daf0141f764\r\n",
        " Server Message : [upn:71502daf0141f764] alice@\r\n",
        "contoso.example HRESULT=0x80070005\r\n",
    );
    let projected = redacted_status_text(capture);
    assert!(!projected.contains("alice@"));
    assert!(!projected.contains("contoso.example"));
    assert_eq!(projected.matches("71502daf0141f764").count(), 1);
    assert!(projected.contains(" [upn:71502daf0141f764]\r\n HRESULT=0x80070005"));
}

#[test]
fn the_published_analysis_carries_no_planted_identity() {
    let published = published_analysis_json(STATUS_CAPTURE);

    for (label, marker) in PLANTED_IDENTIFIERS {
        // Canary: the capture really plants this value, so a passing assertion
        // below means the projection removed it rather than the fixture never
        // carrying it. Whether it reaches the analysis as that identifier is
        // asserted from inside the crate, where the unprojected view lives.
        assert!(
            STATUS_CAPTURE.contains(marker),
            "test fixture no longer plants the {label}; the export assertion below would be vacuous"
        );
        assert!(
            !published.contains(marker),
            "the published analysis leaks the {label} ({marker})"
        );
    }
}

/// The rule that reads a SID's shape runs before the value is masked, and the
/// diagnosis it produced survives into the published analysis. That diagnostic
/// is itself the canary: if the analyzer stopped reading the raw identity, the
/// rule would not fire and this would fail.
#[test]
fn a_sid_user_identity_is_masked_without_losing_the_diagnosis_it_produced() {
    let published = published_analysis_json(SID_CAPTURE);

    assert!(
        published.contains("builtin-admin-cannot-join"),
        "the built-in-Administrator rule did not fire; the assertions below are vacuous"
    );
    assert!(
        !published.contains(USER_SID),
        "the published analysis leaks the user SID ({USER_SID})"
    );
}

#[test]
fn directory_sync_does_not_join_words_across_server_fields() {
    let capture = format!(
        "{SID_CAPTURE} Server Message : directory sync\n Server Error Description : pending\n"
    );
    let analysis = analyze_text(&capture, Timestamp::UNIX_EPOCH).expect("capture parses");
    let registration = &analysis.facts.registration;
    assert_eq!(
        registration.server_message.as_deref(),
        Some("directory sync")
    );
    assert_eq!(
        registration.server_error_description.as_deref(),
        Some("pending")
    );
    assert!(!analysis
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.id == "entra-sync-pending"));
}

#[test]
fn directory_sync_cites_the_field_containing_the_complete_phrase() {
    let capture = format!(
        "{SID_CAPTURE} Server Message : A retry\n Server Error Description : Directory sync pending\n"
    );
    let analysis = analyze_text(&capture, Timestamp::UNIX_EPOCH).expect("capture parses");
    let diagnostic = analysis
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.id == "entra-sync-pending")
        .expect("the description reports pending synchronization");
    assert!(diagnostic
        .evidence
        .iter()
        .any(|line| line == "Server Error Description: Directory sync pending"));
    assert!(diagnostic.related_error_codes.is_empty());
}

#[test]
fn directory_sync_export_masks_password_in_description_and_citation() {
    let capture = format!(
        "{SID_CAPTURE} Server Error Description : Directory sync pending <Password>fixture-private</Password> HRESULT=0x80070005 on {COMPUTER_NAME}\n"
    );
    let evidence = DsregcmdBundleEvidence {
        event_log_analysis: Some(attached_events("PRT acquisition failed".into())),
        ..Default::default()
    };
    let result = analyze_text_with_evidence(&capture, evidence, Timestamp::UNIX_EPOCH).unwrap();
    let published = serde_json::to_value(result).unwrap();
    let host = redact_field_value("host", &COMPUTER_NAME.to_ascii_lowercase());
    assert_eq!(
        published["eventLogAnalysis"]["entries"][0]["computer"],
        host
    );
    let description = published["facts"]["registration"]["serverErrorDescription"]
        .as_str()
        .expect("exported server description");
    assert!(description.starts_with("Directory sync pending"));
    assert!(description.ends_with(&format!("HRESULT=0x80070005 on {host}")));
    let diagnostic = published["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "entra-sync-pending")
        .expect("the visible phrase diagnoses pending synchronization");
    let citation = format!("Server Error Description: {description}");
    assert!(diagnostic["evidence"]
        .as_array()
        .unwrap()
        .contains(&Value::String(citation)));
    let json = published.to_string();
    assert!(!json.contains(COMPUTER_NAME));
    assert!(
        !json.contains("fixture-private"),
        "server description or citation leaked the password"
    );
}

#[test]
fn tenant_lookup_does_not_join_words_across_server_fields() {
    let capture = format!(
        "{SID_CAPTURE} Server Message : tenant uuid\n Server Error Description : not found\n"
    );
    let analysis = analyze_text(&capture, Timestamp::UNIX_EPOCH).expect("capture parses");
    let registration = &analysis.facts.registration;
    assert_eq!(registration.server_message.as_deref(), Some("tenant uuid"));
    assert_eq!(
        registration.server_error_description.as_deref(),
        Some("not found")
    );
    assert!(!analysis
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.id == "tenant-uuid-not-found"));
}

#[test]
fn tenant_lookup_cites_the_field_containing_the_complete_phrase() {
    let capture = format!(
        "{SID_CAPTURE} Server Message : A retry\n Server Error Description : Tenant UUID not found\n"
    );
    let analysis = analyze_text(&capture, Timestamp::UNIX_EPOCH).expect("capture parses");
    let diagnostic = analysis
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.id == "tenant-uuid-not-found")
        .expect("the description reports a tenant lookup failure");
    assert!(diagnostic
        .evidence
        .iter()
        .any(|line| line == "Server Error Description: Tenant UUID not found"));
    assert!(!diagnostic
        .evidence
        .iter()
        .any(|line| line.starts_with("Server Message:")));
}

#[test]
fn registration_ignores_password_only_error_phrases() {
    let mut spurious = Vec::new();
    for (field, phrase, rule) in [
        (
            "Server Error Description",
            "Directory sync pending",
            "entra-sync-pending",
        ),
        (
            "Server Error Description",
            "Tenant UUID not found",
            "tenant-uuid-not-found",
        ),
        ("Server ErrorCode", "DirectoryError", "entra-sync-pending"),
    ] {
        let analyze = |suffix: &str| {
            let capture =
                format!("{SID_CAPTURE} {field} : <Password>{phrase}</Password>{suffix}\n");
            analyze_text(&capture, Timestamp::UNIX_EPOCH).expect("capture parses")
        };
        let visible = analyze(&format!(" {phrase}"));
        let diagnostic = visible
            .diagnostics
            .iter()
            .find(|item| item.id == rule)
            .expect("the adjacent visible phrase supports a finding");
        assert!(
            diagnostic
                .evidence
                .iter()
                .any(|line| line.starts_with(field) && line.ends_with(phrase)),
            "missing visible citation for {phrase}"
        );
        if analyze("").diagnostics.iter().any(|item| item.id == rule) {
            spurious.push(phrase);
        }
    }
    assert!(
        spurious.is_empty(),
        "password-only phrases triggered findings: {spurious:?}"
    );
}

#[test]
fn registration_does_not_diagnose_identity_values_as_error_codes() {
    for (field, code, rule) in [
        ("Server Error Description", "AADSTS50155", "aadsts50155"),
        ("Client ErrorCode", "0x801c0021", "drs-discovery-code"),
    ] {
        for (suffix, expected) in [("", false), (" ErrorCode=", true)] {
            let extra = if expected { code } else { "" };
            let capture = format!("{SID_CAPTURE} {field} : SessionId={code}{suffix}{extra}\n");
            let analysis = analyze_text(&capture, Timestamp::UNIX_EPOCH).expect("capture parses");
            assert_eq!(
                analysis
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.id == rule),
                expected,
                "{rule}"
            );
        }
    }
}

#[test]
fn ad_replication_does_not_pair_parentheses_across_server_fields() {
    for (description, expected) in [
        ("error:1355", true),
        ("SessionId=1355", false),
        ("EventRecordID=1355", false),
        ("EventRecordID=42; error:1355", true),
        ("https://mdm)edge.example:1355/", false),
    ] {
        let capture = format!(
            "{SID_CAPTURE} Server Message : A retry (\n Server Error Description : {description}\n"
        );
        let analysis = analyze_text(&capture, Timestamp::UNIX_EPOCH).expect("capture parses");
        assert_eq!(
            analysis
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.id == "ad-replication-issue"),
            expected,
            "{description}"
        );
    }
}

#[test]
fn the_published_analysis_carries_no_identifier_shaped_string() {
    let published: Value =
        serde_json::from_str(&published_analysis_json(STATUS_CAPTURE)).expect("export is JSON");

    let shapes = [
        (
            "mail address",
            Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}").unwrap(),
        ),
        (
            "security identifier",
            Regex::new(r"(?i)\bS-1-\d+(?:-\d+){2,}\b").unwrap(),
        ),
    ];

    let mut strings = Vec::new();
    collect_strings(&published, String::from("$"), &mut strings);
    assert!(
        strings.len() > 20,
        "the walker found only {} strings, so it is not reaching the whole export",
        strings.len()
    );

    for (path, value) in &strings {
        for (label, shape) in &shapes {
            assert!(
                !shape.is_match(value),
                "the published analysis leaks a {label} at {path}: {value}"
            );
        }
    }
}

/// A narrative mention is scrubbed even when the identity is not the whole
/// value of the field carrying it, and the diagnosis around it survives.
#[test]
fn a_narrative_mention_of_a_planted_identity_is_scrubbed() {
    let published = published_analysis_json(STATUS_CAPTURE);

    assert!(
        published.contains("AADSTS50126"),
        "over-masking: the diagnostic error code was lost: {published}"
    );
    assert!(
        published.contains("login.microsoftonline.com"),
        "over-masking: the endpoint host was lost: {published}"
    );
    assert!(
        !published.contains(UPN) && !published.contains(TENANT_ID),
        "a narrative mention of a planted identity survived: {published}"
    );
}

/// The user's own screen is not a boundary, so the identity classification is
/// the same one the projection applies; this pins the rule that the export is
/// never less protective than the screen.
#[test]
fn the_raw_capture_text_projects_the_same_identifiers() {
    let projected = redacted_status_text(STATUS_CAPTURE);

    for (label, marker) in PLANTED_IDENTIFIERS {
        assert!(
            !projected.contains(marker),
            "the projected status text leaks the {label} ({marker})"
        );
    }
    assert!(
        projected.contains("AADSTS50126"),
        "over-masking: the error code was lost from the status text"
    );
}

#[test]
fn status_text_masks_server_description_password() {
    let capture = format!(
        "{SID_CAPTURE} Server Error Description : Directory sync pending <Password>fixture-private</Password> HRESULT=0x80070005 on {DEVICE_ID}\r\n"
    );
    let status = redacted_status_text(&capture);
    assert!(status.contains("Server Error Description : Directory sync pending"));
    assert!(status.contains("HRESULT=0x80070005 on "));
    assert!(!status.contains(DEVICE_ID));
    assert!(
        !status.contains("fixture-private"),
        "status leaked password"
    );
}

#[test]
fn status_text_masks_server_message_account_name() {
    let capture = format!(
        "{SID_CAPTURE} Server Message : A retry\r\nAccount Name: fixture-private\r\nErrorCode=0x801c03f2\r\n"
    );
    let status = redacted_status_text(&capture);
    assert!(status.contains("Server Message : A retry\r\nAccount Name:"));
    assert!(status.ends_with("\r\nErrorCode=0x801c03f2\r\n"));
    assert!(!status.contains("fixture-private"), "status leaked account");
}

/// Text the parser cannot read still gets the shared grammar, so a pasted
/// snippet that is not a full capture is not published verbatim.
#[test]
fn status_text_that_does_not_parse_still_gets_the_shaped_rules() {
    let snippet = format!("User Identity : {UPN}\n");
    let projected = redacted_status_text(&snippet);

    assert!(!projected.contains(UPN), "got {projected:?}");
}

/// A value too short to be told apart from prose is not scrubbed out of it.
#[test]
fn a_short_value_does_not_scrub_unrelated_narrative() {
    let capture = concat!(
        " TenantId : ad\n TenantName : ad\n DeviceId : ad\n",
        " Server Message : discovery failed for ad\n",
    );
    let tenant = redact_field_value("tenant", "ad");
    let device = redact_field_value("sensitive", "ad");
    assert_eq!(
        redacted_status_text(capture),
        format!(
            " TenantId : {tenant}\n TenantName : {tenant}\n DeviceId : {device}\n Server Message : discovery failed for ad\n"
        )
    );
}

#[test]
fn short_typed_domains_scrub_only_bounded_status_mentions() {
    for (domain, ordinary_word) in [("PORT", "support"), ("CACHE", "cacheable")] {
        let variant = domain.to_ascii_lowercase();
        let token = redact_field_value("tenant", &variant);
        let continuations = format!(
            "{ordinary_word}, {domain}2, {domain}-02, {domain}_02, {domain}.local and peer.{domain}"
        );
        let capture = format!(
            " DomainName : {domain}\r\n Server Message : {continuations} ({variant}), {variant}\\fixture-account for {variant}. Next: {variant}.\r\n"
        );
        let expected = format!(
            " DomainName : {token}\r\n Server Message : {continuations} ({token}), {token}\\fixture-account for {token}. Next: {token}.\r\n"
        );
        assert_eq!(redacted_status_text(&capture), expected);
    }
}

#[test]
fn below_floor_domains_are_redacted_only_in_the_explicit_status_field() {
    for domain in ["ZX", "QZX"] {
        let token = redact_field_value("tenant", &domain.to_ascii_lowercase());
        let capture =
            format!(" DomainName : {domain}\n Server Message : discovery failed for {domain}\n");
        let expected =
            format!(" DomainName : {token}\n Server Message : discovery failed for {domain}\n");
        assert_eq!(redacted_status_text(&capture), expected);
    }
}

#[test]
fn short_domain_boundaries_survive_case_folding_and_deduplication() {
    let token = redact_field_value("tenant", "i\u{307}abc");
    let input = " TenantName : i\u{307}abc\n DomainName : İABC\n \
                 Server Message : éİABCx then (İABC)\n";
    let expected = format!(
        " TenantName : {token}\n DomainName : {token}\n Server Message : éİABCx then ({token})\n"
    );
    assert_eq!(redacted_status_text(input), expected);
}

#[test]
fn domain_history_keeps_first_token_and_strictest_boundary() {
    // Equal under the scrub's case folding, but only the shorter spelling needs boundaries.
    let short = "İaς";
    let long = "i\u{307}aσ";
    assert_eq!((short.len(), long.len()), (5, 6));
    for (first, second) in [(short, long), (long, short)] {
        let token = redact_field_value("tenant", &first.to_lowercase());
        let input = format!(
            " DomainName : {first}\n DomainName : {second}\n DomainName : n/a\n Server Message : x{short} {long}x ({short}) ({long})\n"
        );
        let expected = format!("x{short} {long}x ({token}) ({token})");
        let at = "2025-01-01T00:00:00Z".parse().unwrap();
        let facts = analyze_text(&input, at).unwrap().facts;
        assert!(facts.tenant_details.domain_name.is_none());
        assert_eq!(
            facts.registration.server_message.as_deref(),
            Some(expected.as_str())
        );
        assert_eq!(
            redacted_status_text(&input),
            format!(" DomainName : {token}\n DomainName : {token}\n DomainName : n/a\n Server Message : {expected}\n")
        );
    }
}

#[test]
fn short_domain_fields_preserve_physical_lines_and_missing_values() {
    let display_name = redact_field_value("tenant", "domainname");
    let domain = redact_field_value("tenant", "zx");
    let input = concat!(
        " TenantName : DomainName\r\n DomainName = ZX  \r\n",
        " Server Message : discovery failed for DomainName\r\n",
    );
    assert_eq!(
        redacted_status_text(input),
        format!(
            " TenantName : {display_name}\r\n DomainName = {domain}  \r\n Server Message : discovery failed for {display_name}\r\n"
        )
    );

    let missing = " DomainName :\r\n Server Message : proof row\r\n DomainName : n/a\r\n";
    assert_eq!(redacted_status_text(missing), missing);

    let after_blank_tenant = redacted_status_text(" TenantId :\r\n DomainName : ZX\r\n");
    assert!(after_blank_tenant.contains(&domain));
    assert!(!after_blank_tenant.contains("ZX"));

    let earlier = redact_field_value("tenant", "port");
    let later = redact_field_value("tenant", "cache");
    for ending in ["", " DomainName : n/a\n"] {
        let repeated = format!(
            " DomainName : PORT\n DomainName : CACHE\n{ending} Server Message : discovery failed for (port), CACHE. Next: support, cacheable, PORT.local and peer.CACHE\n"
        );
        let expected = format!(
            "discovery failed for ({earlier}), {later}. Next: support, cacheable, PORT.local and peer.CACHE"
        );
        let evaluated_at = "2025-01-01T00:00:00Z".parse().expect("valid fixture time");
        let analysis = analyze_text(&repeated, evaluated_at).expect("capture parses");
        assert_eq!(
            analysis.facts.registration.server_message.as_deref(),
            Some(expected.as_str())
        );
        assert_eq!(
            analysis.facts.tenant_details.domain_name.as_deref(),
            ending.is_empty().then_some(later.as_str())
        );
        assert_eq!(
            redacted_status_text(&repeated),
            format!(" DomainName : {earlier}\n DomainName : {later}\n{ending} Server Message : {expected}\n")
        );
    }
}

fn published_scp(controller: &str, error: &str) -> Value {
    let evidence = DsregcmdBundleEvidence {
        active_evidence: Some(DsregcmdActiveEvidence {
            scp_query: Some(DsregcmdScpQueryResult {
                domain_controller: Some(controller.into()),
                error: Some(error.into()),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let result = analyze_text_with_evidence(STATUS_CAPTURE, evidence, Timestamp::now()).unwrap();
    serde_json::to_value(result).unwrap()["activeEvidence"]["scpQuery"].take()
}

#[test]
fn scp_controller_uses_one_host_token_for_field_and_bounded_mentions() {
    let scp = published_scp("DC01", "RPC failed at (dC01), Dc01. Next DC010");
    let token = redact_field_value("host", "dc01");
    assert_eq!(scp["domainController"], token);
    assert_eq!(
        scp["error"],
        format!("RPC failed at ({token}), {token}. Next DC010")
    );
}

#[test]
fn scp_controller_below_the_floor_is_still_masked_in_its_typed_field() {
    let scp = published_scp("DC1", "RPC unavailable");
    assert_eq!(scp["domainController"], redact_field_value("host", "dc1"));
    assert_eq!(scp["error"], "RPC unavailable");
}

fn attached_events(message: String) -> EventLogAnalysis {
    EventLogAnalysis {
        source_kind: EventLogAnalysisSource::Live,
        entries: vec![EventLogEntry {
            id: 1,
            channel: EventLogChannel::AadOperational,
            channel_display: "AAD Operational".to_string(),
            provider: "Microsoft-Windows-AAD".to_string(),
            event_id: 1103,
            severity: EventLogSeverity::Error,
            timestamp: "2026-08-11T09:15:00Z".to_string(),
            computer: Some(COMPUTER_NAME.to_string()),
            message,
            correlation_activity_id: None,
            source_file: r"C:\Users\adele.vance\AppData\Local\AAD\AAD.evtx".to_string(),
        }],
        ..EventLogAnalysis::default()
    }
}

fn assert_private_event_export(message: &str, status: &str) {
    let evidence = DsregcmdBundleEvidence {
        event_log_analysis: Some(attached_events(format!("{message}\r\n{COMPUTER_NAME}"))),
        ..Default::default()
    };
    let result =
        analyze_text_with_evidence(STATUS_CAPTURE, evidence, Timestamp::UNIX_EPOCH).unwrap();
    let published = serde_json::to_value(result).unwrap();
    let entry = &published["eventLogAnalysis"]["entries"][0];
    let text = entry["message"].as_str().expect("exported event message");
    assert!(text.contains(status), "event status was lost");
    let host = redact_field_value("host", &COMPUTER_NAME.to_ascii_lowercase());
    assert_eq!(entry["computer"], host);
    assert!(text.contains(&host), "typed host token was lost");
    let json = published.to_string();
    assert!(!json.contains(COMPUTER_NAME));
    assert!(!json.contains("fixture-private"), "event value leaked");
}

#[test]
fn event_export_masks_rendered_account_name() {
    assert_private_event_export(
        "Account Name: fixture-private\r\nErrorCode=0x801c03f2",
        "ErrorCode=0x801c03f2",
    );
}

#[test]
fn event_export_masks_tagged_password() {
    assert_private_event_export(
        "<Message><Password>fixture-private</Password></Message><ErrorCode>0x801c03f2</ErrorCode>",
        "<ErrorCode>0x801c03f2</ErrorCode>",
    );
}

#[test]
fn event_export_masks_only_the_raw_token_lookalike() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_text;

    let generated = redact_text("ComputerName=fixture-device");
    let token = generated.strip_prefix("ComputerName=").unwrap();
    let domain = redact_field_value("tenant", "host");
    let raw = token.replacen("host", &domain, 1);
    let capture = STATUS_CAPTURE.replace(ON_PREM_DOMAIN, "host");
    for (open, close) in [("", ""), ("<Message>", "</Message>")] {
        let message = format!("{open}é {token}; ComputerName=fixture-device; host τέλος{close}");
        let evidence = DsregcmdBundleEvidence {
            event_log_analysis: Some(attached_events(message)),
            ..Default::default()
        };
        let result = analyze_text_with_evidence(&capture, evidence, Timestamp::UNIX_EPOCH).unwrap();
        let published = serde_json::to_value(result).unwrap();
        assert_eq!(
            published["eventLogAnalysis"]["entries"][0]["message"],
            format!("{open}é {raw}; {generated}; {domain} τέλος{close}")
        );
    }
}

/// Evidence a native collector attaches to the analysis carries the same
/// identifiers, and it is attached inside the crate so the published value is
/// projected either way. This is the path the desktop command takes.
#[test]
fn evidence_attached_from_a_bundle_is_projected_too() {
    let active = DsregcmdActiveEvidence {
        connectivity_tests: vec![DsregcmdConnectivityResult {
            endpoint: format!("https://login.microsoftonline.com/{TENANT_ID}/oauth2/token"),
            reachable: false,
            status_code: Some(0),
            latency_ms: None,
            error_message: Some(format!(
                "TLS failure contacting dc01.{ON_PREM_DOMAIN} authority for {TENANT_DOMAIN}"
            )),
            timestamp: "2026-08-11T09:15:00Z".to_string(),
        }],
        scp_query: Some(DsregcmdScpQueryResult {
            scp_found: true,
            tenant_domain: Some(TENANT_DOMAIN.to_string()),
            azuread_id: Some(TENANT_ID.to_string()),
            keywords: vec!["aADDomainName".to_string()],
            domain_controller: Some(format!("dc01.{ON_PREM_DOMAIN}")),
            error: None,
        }),
    };
    let events = attached_events(format!(
        "PRT acquisition failed for {UPN} ({USER_SID}) on {COMPUTER_NAME}.{ON_PREM_DOMAIN}"
    ));

    // Canary: the evidence really is attached, so the assertions below mean it
    // was projected rather than never carried.
    let raw = format!(
        "{}{}",
        serde_json::to_string(&active).expect("evidence serializes"),
        serde_json::to_string(&events).expect("evidence serializes")
    );
    let published = {
        let evidence = DsregcmdBundleEvidence {
            active_evidence: Some(active),
            event_log_analysis: Some(events),
            ..DsregcmdBundleEvidence::default()
        };
        let analysis = analyze_text_with_evidence(STATUS_CAPTURE, evidence, Timestamp::now())
            .expect("the dsregcmd capture analyzes");
        serde_json::to_string(&analysis).expect("a dsregcmd analysis serializes")
    };

    for (label, marker) in [
        ("user principal name", UPN),
        ("user SID", USER_SID),
        ("tenant id", TENANT_ID),
        ("tenant domain", TENANT_DOMAIN),
        ("on-premises domain", ON_PREM_DOMAIN),
        ("computer name", COMPUTER_NAME),
        ("profile name", "adele.vance"),
    ] {
        assert!(
            raw.contains(marker),
            "test fixture no longer attaches the {label}; the assertion below would be vacuous"
        );
        assert!(
            !published.contains(marker),
            "the published analysis leaks the {label} ({marker}) from attached evidence"
        );
    }
    assert!(
        published.contains("PRT acquisition failed"),
        "over-masking: the event message itself was lost"
    );
}

/// The workspace never sees the same analysis twice from one capture, but a
/// projected status text can be pasted back in, and the shared grammar
/// documents masking as idempotent, so a second pass must be a no-op rather
/// than reaching a second token.
#[test]
fn projecting_an_already_projected_analysis_changes_nothing() {
    let once = analyze_text(STATUS_CAPTURE, Timestamp::now()).expect("capture parses");
    let twice = cmtraceopen_parser::dsregcmd::redacted_analysis(&once);

    assert_eq!(
        serde_json::to_string(&once).expect("analysis serializes"),
        serde_json::to_string(&twice).expect("analysis serializes")
    );
}

#[test]
fn published_tasks_cannot_turn_a_failed_query_into_a_verdict() {
    use cmtraceopen_parser::dsregcmd::{
        DsregcmdEnrollmentEntry, DsregcmdEnrollmentEvidence, DsregcmdScheduledTaskEvidence,
    };
    use serde_json::json;

    const GUID: &str = "44444444-2222-3333-4444-555555555555";
    let observed_empty = serde_json::to_value(DsregcmdScheduledTaskEvidence::default()).unwrap();
    for (input, matched, expected) in [
        (Value::Null, false, None),
        (json!([[], true]), false, None),
        (json!([[GUID]]), true, None),
        (observed_empty, false, Some(false)),
        (
            json!({"enterpriseMgmtGuids": [], "querySucceeded": true, "error": "Access denied"}),
            false,
            None,
        ),
        (
            json!({"enterpriseMgmtGuids": [GUID], "query_succeeded": false}),
            true,
            None,
        ),
        (json!({"enterpriseMgmtGuids": []}), false, None),
        (
            json!({"querySucceeded": null, "enterpriseMgmtGuids": [GUID]}),
            true,
            None,
        ),
        (
            json!({"querySucceeded": true, "enterpriseMgmtGuids": []}),
            false,
            Some(false),
        ),
        (
            json!({"querySucceeded": false, "enterpriseMgmtGuids": []}),
            false,
            None,
        ),
        (
            json!({"querySucceeded": false, "enterpriseMgmtGuids": [GUID]}),
            true,
            None,
        ),
        (
            json!({"querySucceeded": null, "enterpriseMgmtGuids": []}),
            false,
            None,
        ),
    ] {
        let mut registry = DsregcmdEnrollmentEvidence::default();
        if matched {
            registry.enrollment_count = 1;
            registry.enrollments.push(DsregcmdEnrollmentEntry {
                guid: Some(GUID.into()),
                enrollment_state: Some(1),
                ..Default::default()
            });
        }
        let evidence = DsregcmdBundleEvidence {
            enrollment_evidence: Some(registry),
            scheduled_task_evidence: serde_json::from_value(input.clone()).ok(),
            ..Default::default()
        };
        let result = analyze_text_with_evidence(STATUS_CAPTURE, evidence, Timestamp::UNIX_EPOCH)
            .expect("capture parses");
        assert_eq!(result.derived.mdm_enrolled, expected, "{input}");
        assert_eq!(
            result.derived.confirmed_enrollment_count,
            expected.map(|_| 0),
            "{input}"
        );
        assert_eq!(
            result.scheduled_task_evidence.is_some(),
            expected.is_some(),
            "{input}"
        );
    }
}

#[test]
fn published_tasks_reject_unrecognized_fields_without_echoing_private_names() {
    use cmtraceopen_parser::dsregcmd::DsregcmdScheduledTaskEvidence;

    let artifact =
        serde_json::json!({"enterpriseMgmtGuids": [], "querySucceeded": true, (UPN): false});
    let message = serde_json::from_str::<DsregcmdScheduledTaskEvidence>(&artifact.to_string())
        .expect_err("unsupported task artifacts cannot prove success")
        .to_string();
    assert!(!message.contains(UPN));
}

#[test]
fn published_tasks_reject_a_string_query_status_without_echoing_it() {
    use cmtraceopen_parser::dsregcmd::DsregcmdScheduledTaskEvidence;

    let artifact = serde_json::json!({"enterpriseMgmtGuids": [], "querySucceeded": UPN});
    let error = serde_json::from_str::<DsregcmdScheduledTaskEvidence>(&artifact.to_string())
        .expect_err("querySucceeded must be boolean");
    assert!(
        !error.to_string().contains(UPN),
        "query status leaked into the error"
    );
}

#[test]
fn direct_enrollment_reduction_distinguishes_unassessable_tasks_from_observed_empty() {
    use cmtraceopen_parser::dsregcmd::{
        extended::apply_enrollment_cross_reference, DsregcmdAnalysisResult,
        DsregcmdScheduledTaskEvidence,
    };

    let invalid = DsregcmdScheduledTaskEvidence {
        enterprise_mgmt_guids: vec!["Schedule #1".into()],
    };
    for (tasks, enrolled, count) in [
        (None, None, None),
        (Some(Default::default()), Some(false), Some(0)),
        (Some(invalid), None, None),
    ] {
        let mut result = DsregcmdAnalysisResult::default();
        result.enrollment_evidence = Some(Default::default());
        result.scheduled_task_evidence = tasks;
        apply_enrollment_cross_reference(&mut result);
        assert_eq!(result.derived.mdm_enrolled, enrolled);
        assert_eq!(result.derived.confirmed_enrollment_count, count);
    }
}

#[test]
fn published_tasks_distinguish_invalid_input_from_an_empty_query() {
    use cmtraceopen_parser::dsregcmd::{DsregcmdEnrollmentEvidence, DsregcmdScheduledTaskEvidence};

    for (guids, expected) in [(vec![], Some(false)), (vec!["Schedule #1".into()], None)] {
        let evidence = DsregcmdBundleEvidence {
            enrollment_evidence: Some(DsregcmdEnrollmentEvidence::default()),
            scheduled_task_evidence: Some(DsregcmdScheduledTaskEvidence {
                enterprise_mgmt_guids: guids,
            }),
            ..Default::default()
        };
        let mut result =
            analyze_text_with_evidence(STATUS_CAPTURE, evidence, Timestamp::UNIX_EPOCH)
                .expect("capture parses");
        assert_eq!(result.derived.mdm_enrolled, expected);
        assert!(!serde_json::to_string(&result)
            .unwrap()
            .contains("Schedule #1"));
        cmtraceopen_parser::dsregcmd::extended::apply_enrollment_cross_reference(&mut result);
        assert_eq!(result.derived.mdm_enrolled, expected);
    }
}

#[test]
fn published_tasks_keep_a_valid_match_without_leaking_invalid_entries() {
    use cmtraceopen_parser::dsregcmd::{
        DsregcmdEnrollmentEntry, DsregcmdEnrollmentEvidence, DsregcmdScheduledTaskEvidence,
    };

    const GUID: &str = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
    const FIRST: &str = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}";
    let evidence = DsregcmdBundleEvidence {
        enrollment_evidence: Some(DsregcmdEnrollmentEvidence {
            enrollment_count: 1,
            enrollments: vec![DsregcmdEnrollmentEntry {
                guid: Some(GUID.into()),
                enrollment_state: Some(1),
                ..Default::default()
            }],
        }),
        scheduled_task_evidence: Some(DsregcmdScheduledTaskEvidence {
            enterprise_mgmt_guids: vec!["Schedule #1".into(), FIRST.into(), GUID.into()],
        }),
        ..Default::default()
    };
    let result = analyze_text_with_evidence(SID_CAPTURE, evidence, Timestamp::UNIX_EPOCH)
        .expect("capture parses");
    assert_eq!(result.derived.mdm_enrolled, Some(true));
    assert!(result
        .diagnostics
        .iter()
        .any(|item| item.id == "mdm-confirmed-via-registry"));
    assert!(!serde_json::to_string(&result)
        .unwrap()
        .contains("Schedule #1"));
    assert_eq!(result.derived.confirmed_enrollment_count, Some(1));
    assert_eq!(
        result
            .scheduled_task_evidence
            .unwrap()
            .enterprise_mgmt_guids,
        [FIRST]
    );
}

#[test]
fn published_tasks_mask_capture_identities_without_changing_enrollment_matches() {
    use cmtraceopen_parser::dsregcmd::{
        DsregcmdEnrollmentEntry, DsregcmdEnrollmentEvidence, DsregcmdScheduledTaskEvidence,
    };

    const PLAIN: &str = "44444444-2222-3333-4444-555555555555";
    let tenant_task = format!("{{{}}}", TENANT_ID.to_ascii_uppercase());
    for (registry, task, enrolled, count) in [
        (DEVICE_ID, PLAIN, None, 0),
        (PLAIN, PLAIN, Some(true), 1),
        (DEVICE_ID, DEVICE_ID, Some(true), 1),
        (TENANT_ID, tenant_task.as_str(), Some(true), 1),
    ] {
        let evidence = DsregcmdBundleEvidence {
            enrollment_evidence: Some(DsregcmdEnrollmentEvidence {
                enrollment_count: 1,
                enrollments: vec![DsregcmdEnrollmentEntry {
                    guid: Some(registry.into()),
                    enrollment_state: Some(1),
                    ..Default::default()
                }],
            }),
            scheduled_task_evidence: Some(DsregcmdScheduledTaskEvidence {
                enterprise_mgmt_guids: vec![task.into()],
            }),
            ..Default::default()
        };
        let result = analyze_text_with_evidence(STATUS_CAPTURE, evidence, Timestamp::UNIX_EPOCH)
            .expect("capture parses");
        assert_eq!(result.derived.mdm_enrolled, enrolled);
        assert_eq!(result.derived.confirmed_enrollment_count, Some(count));
        let published = serde_json::to_string(&result).unwrap().to_ascii_lowercase();
        for id in [DEVICE_ID, TENANT_ID] {
            assert!(STATUS_CAPTURE.contains(id));
            assert!(!published.contains(id), "published analysis leaks {id}");
        }
        if task == PLAIN {
            assert_eq!(
                result
                    .scheduled_task_evidence
                    .unwrap()
                    .enterprise_mgmt_guids,
                [PLAIN]
            );
        }
    }
}

#[test]
fn published_tasks_keep_masked_matches_distinct_from_empty_queries() {
    use cmtraceopen_parser::dsregcmd::{
        extended::apply_enrollment_cross_reference, redacted_analysis, DsregcmdAnalysisResult,
        DsregcmdEnrollmentEntry, DsregcmdEnrollmentEvidence, DsregcmdScheduledTaskEvidence,
    };
    use serde_json::json;

    const PLAIN: &str = "44444444-2222-3333-4444-555555555555";
    let duplicate = format!("{{{}}}", TENANT_ID.to_ascii_uppercase());
    for (registry, tasks, masked, visible, enrolled, count) in [
        (vec![], vec![], None, Some(json!([])), Some(false), 0),
        (vec![], vec![DEVICE_ID], Some(json!([[]])), None, None, 0),
        (
            vec![DEVICE_ID],
            vec![DEVICE_ID],
            Some(json!([[0]])),
            None,
            Some(true),
            1,
        ),
        (
            vec![PLAIN, TENANT_ID],
            vec![TENANT_ID, duplicate.as_str(), PLAIN, DEVICE_ID],
            Some(json!([[1], []])),
            Some(json!([PLAIN])),
            Some(true),
            2,
        ),
    ] {
        let evidence = DsregcmdBundleEvidence {
            enrollment_evidence: Some(DsregcmdEnrollmentEvidence {
                enrollment_count: u32::try_from(registry.len()).unwrap(),
                enrollments: registry
                    .into_iter()
                    .map(|guid| DsregcmdEnrollmentEntry {
                        guid: Some(guid.into()),
                        enrollment_state: Some(1),
                        ..Default::default()
                    })
                    .collect(),
            }),
            scheduled_task_evidence: Some(DsregcmdScheduledTaskEvidence {
                enterprise_mgmt_guids: tasks.into_iter().map(String::from).collect(),
            }),
            ..Default::default()
        };
        let mut result =
            analyze_text_with_evidence(STATUS_CAPTURE, evidence, Timestamp::UNIX_EPOCH)
                .expect("capture parses");
        let published = serde_json::to_value(&result).unwrap();
        assert_eq!(published.get("maskedTaskMatches"), masked.as_ref());
        assert_eq!(
            published.pointer("/scheduledTaskEvidence/enterpriseMgmtGuids"),
            visible.as_ref()
        );
        assert_eq!(result.scheduled_task_evidence.is_some(), visible.is_some());
        assert_eq!(result.derived.mdm_enrolled, enrolled);
        assert_eq!(result.derived.confirmed_enrollment_count, Some(count));
        let text = published.to_string().to_ascii_lowercase();
        assert!(!text.contains(DEVICE_ID) && !text.contains(TENANT_ID));
        assert_eq!(
            serde_json::to_value(redacted_analysis(&result)).unwrap(),
            published
        );

        apply_enrollment_cross_reference(&mut result);
        assert_eq!(result.derived.mdm_enrolled, enrolled);
        assert_eq!(result.derived.confirmed_enrollment_count, Some(count));

        let imported: DsregcmdAnalysisResult = serde_json::from_value(published).unwrap();
        assert!(serde_json::to_value(imported)
            .unwrap()
            .get("maskedTaskMatches")
            .is_none());
    }
}

#[test]
fn published_tasks_mask_embedded_identity_literals() {
    use cmtraceopen_parser::dsregcmd::{
        extended::apply_enrollment_cross_reference, DsregcmdEnrollmentEntry,
        DsregcmdEnrollmentEvidence, DsregcmdScheduledTaskEvidence,
    };

    const HIDDEN: &str = "deadbeef-2222-3333-4444-555555555555";
    const PLAIN: &str = "44444444-2222-3333-4444-555555555555";
    let braced = format!("{{{HIDDEN}}}");
    for (tenant, registry) in [("deadbeef", HIDDEN), ("{deadbeef", braced.as_str())] {
        let label = format!("TenantName : {tenant}");
        let capture = STATUS_CAPTURE.replace("TenantName : contoso.onmicrosoft.com", &label);
        assert!(capture.contains(&label));
        let evidence = DsregcmdBundleEvidence {
            enrollment_evidence: Some(DsregcmdEnrollmentEvidence {
                enrollment_count: 1,
                enrollments: vec![DsregcmdEnrollmentEntry {
                    guid: Some(registry.into()),
                    enrollment_state: Some(1),
                    ..Default::default()
                }],
            }),
            scheduled_task_evidence: Some(DsregcmdScheduledTaskEvidence {
                enterprise_mgmt_guids: vec![HIDDEN.into(), PLAIN.into()],
            }),
            ..Default::default()
        };
        let mut result = analyze_text_with_evidence(&capture, evidence, Timestamp::UNIX_EPOCH)
            .expect("capture parses");
        assert_eq!(result.derived.mdm_enrolled, Some(true));
        assert_eq!(result.derived.confirmed_enrollment_count, Some(1));
        let published = serde_json::to_string(&result).unwrap().to_ascii_lowercase();
        assert!(
            !published.contains("deadbeef"),
            "export leaks the tenant name"
        );
        assert_eq!(result.masked_task_matches(), &[vec![0]]);
        assert_eq!(
            result
                .scheduled_task_evidence
                .as_ref()
                .unwrap()
                .enterprise_mgmt_guids,
            [PLAIN]
        );
        apply_enrollment_cross_reference(&mut result);
        assert_eq!(result.derived.mdm_enrolled, Some(true));
        assert_eq!(result.derived.confirmed_enrollment_count, Some(1));
    }
}

const EMBEDDED_GUID: &str = "deadbeef-2222-3333-4444-555555555555";

#[test]
fn braced_device_guid_outranks_a_tenant_prefix_without_enrollment_evidence() {
    let braced = format!("{{{EMBEDDED_GUID}}}");
    let capture = format!(
        " AzureAdJoined : YES\n TenantName : {{deadbeef\n DeviceId : {braced}\n Server Message : discovery failed for {braced} then {EMBEDDED_GUID} and {{deadbeef\n"
    );
    let result = analyze_text(&capture, Timestamp::UNIX_EPOCH).expect("capture parses");
    let device = redact_field_value("device", EMBEDDED_GUID);
    let tenant = redact_field_value("tenant", "{deadbeef");
    assert_eq!(
        result.facts.device_details.device_id.as_deref(),
        Some(device.as_str())
    );
    let expected = format!("discovery failed for {device} then {device} and {tenant}");
    assert_eq!(
        result.facts.registration.server_message.as_deref(),
        Some(expected.as_str())
    );
    assert!(redacted_status_text(&capture).ends_with(&format!(" Server Message : {expected}\n")));
}

#[test]
fn published_tasks_mask_overwritten_capture_identities() {
    use cmtraceopen_parser::dsregcmd::DsregcmdScheduledTaskEvidence;

    let capture = STATUS_CAPTURE
        .replace(
            "DomainName : corp.contoso.com",
            "DomainName : CORP\n DomainName : {deadbeef\n DomainName : corp.contoso.com",
        )
        .replace("AADSTS50126 Invalid", "AADSTS50126 CORP Invalid");
    assert!(capture.contains("DomainName : CORP\n DomainName : {deadbeef"));
    assert!(capture.contains("AADSTS50126 CORP Invalid"));
    let evidence = DsregcmdBundleEvidence {
        scheduled_task_evidence: Some(DsregcmdScheduledTaskEvidence {
            enterprise_mgmt_guids: vec![EMBEDDED_GUID.into()],
        }),
        ..Default::default()
    };
    let result = analyze_text_with_evidence(&capture, evidence, Timestamp::UNIX_EPOCH)
        .expect("capture parses");
    let message = result.facts.registration.server_message.as_deref().unwrap();
    assert!(message.contains("AADSTS50126"));
    assert!(!message.to_ascii_lowercase().contains("corp"));
    assert!(result.scheduled_task_evidence.is_none());
    assert_eq!(result.masked_task_matches(), &[Vec::<usize>::new()]);
    assert!(!serde_json::to_string(&result)
        .unwrap()
        .to_ascii_lowercase()
        .contains("deadbeef"));
}

fn embedded_guid_without_mdm_urls(
    registry: &str,
    task: &str,
) -> cmtraceopen_parser::dsregcmd::DsregcmdAnalysisResult {
    use cmtraceopen_parser::dsregcmd::{
        DsregcmdEnrollmentEntry, DsregcmdEnrollmentEvidence, DsregcmdScheduledTaskEvidence,
    };

    let capture = STATUS_CAPTURE
        .lines()
        .filter(|line| !line.trim_start().starts_with("Mdm"))
        .collect::<Vec<_>>()
        .join("\n")
        .replace(
            "TenantName : contoso.onmicrosoft.com",
            "TenantName : {deadbeef",
        );
    assert!(capture.contains("TenantName : {deadbeef"));
    let evidence = DsregcmdBundleEvidence {
        enrollment_evidence: Some(DsregcmdEnrollmentEvidence {
            enrollment_count: 1,
            enrollments: vec![DsregcmdEnrollmentEntry {
                guid: Some(registry.into()),
                enrollment_state: Some(1),
                ..Default::default()
            }],
        }),
        scheduled_task_evidence: Some(DsregcmdScheduledTaskEvidence {
            enterprise_mgmt_guids: vec![task.into()],
        }),
        ..Default::default()
    };
    let result = analyze_text_with_evidence(&capture, evidence, Timestamp::UNIX_EPOCH)
        .expect("capture parses");
    assert_eq!(result.derived.mdm_enrolled, Some(true));
    assert_eq!(result.derived.confirmed_enrollment_count, Some(1));
    assert_eq!(result.masked_task_matches(), &[vec![0]]);
    result
}

#[test]
fn published_tasks_mask_bare_guid_in_confirmation_evidence() {
    let result = embedded_guid_without_mdm_urls(&format!("{{{EMBEDDED_GUID}}}"), EMBEDDED_GUID);
    let diagnostic = result
        .diagnostics
        .iter()
        .find(|item| item.id == "mdm-confirmed-via-registry")
        .expect("the URL-free capture must produce the confirmation diagnostic");
    let evidence = diagnostic.evidence.join("\n");
    assert!(evidence.contains("EnterpriseMgmt scheduled task GUIDs"));
    assert!(
        !evidence.to_ascii_lowercase().contains("deadbeef"),
        "diagnostic leaks the task GUID"
    );
    assert!(!serde_json::to_string(&result)
        .unwrap()
        .to_ascii_lowercase()
        .contains("deadbeef"));
}

#[test]
fn published_tasks_mask_bare_guid_in_registry_evidence() {
    let result = embedded_guid_without_mdm_urls(EMBEDDED_GUID, &format!("{{{EMBEDDED_GUID}}}"));
    let entry = &result.enrollment_evidence.as_ref().unwrap().enrollments[0];
    assert!(
        !entry
            .guid
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .contains("deadbeef"),
        "registry entry leaks the enrollment GUID"
    );
    assert!(!serde_json::to_string(&result)
        .unwrap()
        .to_ascii_lowercase()
        .contains("deadbeef"));
}

fn collect_strings(value: &Value, path: String, out: &mut Vec<(String, String)>) {
    match value {
        Value::String(text) => out.push((path, text.clone())),
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                collect_strings(item, format!("{path}[{index}]"), out);
            }
        }
        Value::Object(fields) => {
            for (key, field) in fields {
                collect_strings(field, format!("{path}.{key}"), out);
            }
        }
        _ => {}
    }
}

/// Raw token syntax cannot exempt an occurrence of a classified identity.
#[test]
fn raw_token_lookalikes_are_scrubbed_through_every_public_export() {
    let raw_message = "seen at [host:deadbeefdeadbeef] here";
    let capture = STATUS_CAPTURE.replace(ON_PREM_DOMAIN, "deadbeef").replace(
        "AADSTS50126 Invalid username or password for adele.vance@contoso.onmicrosoft.com",
        raw_message,
    );
    assert!(capture.contains("DomainName : deadbeef"));
    assert!(capture.contains(&format!("Server Message : {raw_message}")));
    let evaluated_at = "2025-01-01T00:00:00Z".parse().expect("valid fixture time");
    let analyses = [
        analyze_text(&capture, evaluated_at).expect("capture parses"),
        analyze_text_with_evidence(&capture, DsregcmdBundleEvidence::default(), evaluated_at)
            .expect("capture with evidence parses"),
    ];
    for analysis in analyses {
        let domain = analysis
            .facts
            .tenant_details
            .domain_name
            .as_deref()
            .unwrap();
        assert!(
            domain.starts_with("[tenant:"),
            "classified domain: {domain}"
        );
        let expected = format!("seen at [host:{domain}{domain}] here");
        assert_eq!(
            analysis.facts.registration.server_message.as_deref(),
            Some(expected.as_str())
        );
        let published = serde_json::to_string(&analysis).expect("export serializes");
        assert!(
            !published.contains("deadbeef"),
            "raw lookalike survived: {published}"
        );
        let status = redacted_status_text(&capture);
        assert!(
            status.contains(&format!("Server Message : {expected}")),
            "{status}"
        );
        assert!(
            !status.contains("deadbeef"),
            "raw lookalike survived: {status}"
        );
    }
}

#[test]
fn a_token_shaped_tenant_name_cannot_shield_raw_narrative_text() {
    let shaped = cmtraceopen_parser::intune::apps::windows::common::redact_text(
        "ComputerName=fixture-device",
    );
    let token = shaped.strip_prefix("ComputerName=").unwrap();
    assert!(token.starts_with("[host:"));
    let capture = STATUS_CAPTURE
        .replace(
            "TenantName : contoso.onmicrosoft.com",
            &format!("TenantName : {token}"),
        )
        .replace(ON_PREM_DOMAIN, "host")
        .replace(
            "AADSTS50126 Invalid username or password for adele.vance@contoso.onmicrosoft.com",
            &format!("é {token}; ComputerName=fixture-device; host τέλος"),
        );
    let domain = redact_field_value("tenant", "host");
    let raw = token.replacen("host", &domain, 1);
    let expected = format!("é {raw}; ComputerName={token}; {domain} τέλος");
    let evaluated_at = "2025-01-01T00:00:00Z".parse().expect("valid fixture time");
    let analysis = analyze_text(&capture, evaluated_at).expect("capture parses");
    assert_eq!(
        analysis.facts.registration.server_message.as_deref(),
        Some(expected.as_str())
    );
    assert!(redacted_status_text(&capture).contains(&format!("Server Message : {expected}")));
}

/// Equal token bytes can have different origins in one exported message.
#[test]
fn generated_tokens_survive_beside_identical_raw_lookalikes() {
    let shaped = cmtraceopen_parser::intune::apps::windows::common::redact_text(
        "ComputerName=fixture-device",
    );
    let token = shaped.strip_prefix("ComputerName=").unwrap();
    assert!(token.starts_with("[host:"));
    let message = format!("é {token}; ComputerName=fixture-device; host τέλος");
    let capture = STATUS_CAPTURE.replace(ON_PREM_DOMAIN, "host").replace(
        "AADSTS50126 Invalid username or password for adele.vance@contoso.onmicrosoft.com",
        &message,
    );
    let evaluated_at = "2025-01-01T00:00:00Z".parse().expect("valid fixture time");
    for analysis in [
        analyze_text(&capture, evaluated_at).expect("capture parses"),
        analyze_text_with_evidence(&capture, DsregcmdBundleEvidence::default(), evaluated_at)
            .expect("capture with evidence parses"),
    ] {
        let domain = analysis
            .facts
            .tenant_details
            .domain_name
            .as_deref()
            .unwrap();
        let raw = token.replacen("host", domain, 1);
        let expected = format!("é {raw}; ComputerName={token}; {domain} τέλος");
        assert_eq!(
            analysis.facts.registration.server_message.as_deref(),
            Some(expected.as_str())
        );
        let published = serde_json::to_string(&analysis).expect("export serializes");
        assert!(!published.contains("fixture-device"));
        assert!(redacted_status_text(&capture).contains(&format!("Server Message : {expected}")));
    }
}

#[test]
fn raw_tenant_token_cannot_publish_a_classified_domain_in_its_payload() {
    let raw = "[host:deadbeefdeadbeef]";
    let capture = STATUS_CAPTURE
        .replace(
            "TenantName : contoso.onmicrosoft.com",
            &format!("TenantName : {raw}"),
        )
        .replace(DEVICE_ID, raw)
        .replace(ON_PREM_DOMAIN, "deadbeef")
        .replace(
            "AADSTS50126 Invalid username or password for adele.vance@contoso.onmicrosoft.com",
            raw,
        );
    let evaluated_at = "2025-01-01T00:00:00Z".parse().unwrap();
    for analysis in [
        analyze_text(&capture, evaluated_at).unwrap(),
        analyze_text_with_evidence(&capture, DsregcmdBundleEvidence::default(), evaluated_at)
            .unwrap(),
    ] {
        let name = analysis
            .facts
            .tenant_details
            .tenant_name
            .as_deref()
            .unwrap();
        assert!(!name.contains("deadbeef"), "identity leaked in {name}");
        assert!(name.starts_with("[tenant:"));
        assert_eq!(
            analysis.facts.device_details.device_id.as_deref(),
            Some(name)
        );
        let published = serde_json::to_string(&analysis).unwrap();
        assert!(!published.contains("deadbeef"));
        let again = cmtraceopen_parser::dsregcmd::redacted_analysis(&analysis);
        assert_eq!(serde_json::to_string(&again).unwrap(), published);
    }
    assert!(!redacted_status_text(&capture).contains("deadbeef"));
}

#[test]
fn a_partially_shaped_tenant_name_is_masked_as_one_identity() {
    let capture = STATUS_CAPTURE
        .replace(
            "TenantName : contoso.onmicrosoft.com",
            "TenantName : PORT alice@contoso.example",
        )
        .replace(ON_PREM_DOMAIN, "PORT");
    let at = "2025-01-01T00:00:00Z".parse().unwrap();
    for analysis in [
        analyze_text(&capture, at).unwrap(),
        analyze_text_with_evidence(&capture, DsregcmdBundleEvidence::default(), at).unwrap(),
    ] {
        let name = analysis
            .facts
            .tenant_details
            .tenant_name
            .as_deref()
            .unwrap();
        assert!(
            name.starts_with("[tenant:"),
            "partial identity leaked in {name}"
        );
        assert!(!name.to_lowercase().contains("port"));
        let again = cmtraceopen_parser::dsregcmd::redacted_analysis(&analysis);
        assert_eq!(
            serde_json::to_string(&again).unwrap(),
            serde_json::to_string(&analysis).unwrap()
        );
    }
}

#[test]
fn displaced_domain_matches_resume_at_the_winners_end() {
    let input = concat!(
        " DomainName : abcdef\n",
        " DomainName : abcdefgh\n",
        " DomainName : ghghgh\n",
        " Server Message : abcdefghghghgh abcdef\n",
    );
    let short = redact_field_value("tenant", "abcdef");
    let long = redact_field_value("tenant", "abcdefgh");
    let displaced = redact_field_value("tenant", "ghghgh");
    assert_eq!(
        redacted_status_text(input),
        format!(
            " DomainName : {short}\n DomainName : {long}\n DomainName : {displaced}\n Server Message : {long}{displaced} {short}\n"
        )
    );
}

#[test]
fn domain_gap_omits_only_the_exhausted_source_gap() {
    let mut input = String::new();
    for len in 6..=69 {
        input.push_str(&format!(" DomainName : {}\n", "a".repeat(len)));
    }
    // The SID tokens delimit the exhausted gap. Even its readable ends must disappear.
    let repeated = "a".repeat(32 * 1024);
    input.push_str(&format!(
        " DomainName : n/a\n TenantId : {TENANT_ID}\n Server Message : AADSTS50126 {USER_SID} proof row {repeated} discovery failed {USER_SID} Next: aaaaaa.\n"
    ));
    assert!(input.len() < 256 * 1024);
    let sid = redact_field_value("sid", USER_SID);
    let domain = redact_field_value("tenant", "aaaaaa");
    let expected =
        format!("AADSTS50126 {sid}[redacted: oversized text omitted]{sid} Next: {domain}.");
    let at = "2025-01-01T00:00:00Z".parse().unwrap();
    let facts = analyze_text(&input, at).unwrap().facts;
    assert!(facts.tenant_details.domain_name.is_none());
    assert!(facts.registration.server_message.as_deref() == Some(expected.as_str()));
    assert!(redacted_status_text(&input).ends_with(&format!(" Server Message : {expected}\n")));
}

#[test]
fn domain_gap_keeps_the_original_neighbor_across_a_masked_sid() {
    let sid = "S-1-5-21-1-2-3";
    let input = format!(" DomainName : PORT\n Server Message : PORT.{sid} Next: PORT.\n");
    let domain = redact_field_value("tenant", "port");
    let masked_sid = redact_field_value("sid", sid);
    let expected = format!("PORT.{masked_sid} Next: {domain}.");
    let at = "2025-01-01T00:00:00Z".parse().unwrap();
    let facts = analyze_text(&input, at).unwrap().facts;
    assert_eq!(
        facts.registration.server_message.as_deref(),
        Some(expected.as_str())
    );
    assert_eq!(
        redacted_status_text(&input),
        format!(" DomainName : {domain}\n Server Message : {expected}\n")
    );
}

#[test]
fn domain_gap_wrapped_domain_masks_the_value_and_narrative() {
    let domain = redact_field_value("tenant", ON_PREM_DOMAIN);
    let at = "2025-01-01T00:00:00Z".parse().unwrap();
    for eol in ["\n", "\r\n"] {
        let input = format!(
            " DomainName :{eol} DomainJoined : YES{eol} DomainName :{eol}  {ON_PREM_DOMAIN}{eol} Server Message : discovery failed for {ON_PREM_DOMAIN}{eol}"
        );
        let expected = format!("discovery failed for {domain}");
        assert_eq!(
            redacted_status_text(&input),
            format!(
                " DomainName :{eol} DomainJoined : YES{eol} DomainName :{eol}  {domain}{eol} Server Message : {expected}{eol}"
            )
        );
        let facts = analyze_text(&input, at).unwrap().facts;
        assert_eq!(
            facts.tenant_details.domain_name.as_deref(),
            Some(domain.as_str())
        );
        assert_eq!(facts.join_state.domain_joined, Some(true));
        assert_eq!(
            facts.registration.server_message.as_deref(),
            Some(expected.as_str())
        );
    }
}

#[test]
fn domain_gap_wrapped_identities_reach_typed_facts_and_mask_narrative() {
    for (label, marker, path) in [
        ("Thumbprint", THUMBPRINT, "/deviceDetails/thumbprint"),
        ("TenantName", TENANT_DOMAIN, "/tenantDetails/tenantName"),
        ("TenantName", "[Lab North]", "/tenantDetails/tenantName"),
        ("TenantName", "[Lab: North]", "/tenantDetails/tenantName"),
        ("TenantName", "[Lab=North]", "/tenantDetails/tenantName"),
        (
            "TenantName",
            "[Lab: North] Contoso",
            "/tenantDetails/tenantName",
        ),
        ("TenantName", "[42] Lab North", "/tenantDetails/tenantName"),
        (
            "TenantName",
            "Contoso [Lab: North]",
            "/tenantDetails/tenantName",
        ),
        (
            "TenantName",
            "[42] [Lab: North]",
            "/tenantDetails/tenantName",
        ),
        (
            "TenantName",
            "Contoso [Lab=North] Team",
            "/tenantDetails/tenantName",
        ),
        ("TenantId", TENANT_ID, "/tenantDetails/tenantId"),
        (
            "TenantId",
            &format!("\" {TENANT_ID} \""),
            "/tenantDetails/tenantId",
        ),
        ("DeviceId", DEVICE_ID, "/deviceDetails/deviceId"),
        (
            "DeviceId",
            &format!("{{ {DEVICE_ID} }}"),
            "/deviceDetails/deviceId",
        ),
        ("User Identity", UPN, "/diagnostics/userIdentity"),
    ] {
        for eol in ["\n", "\r\n"] {
            let prefix = format!(" {label} :{eol} DomainJoined : YES{eol} {label} :{eol}  ");
            let input = format!(
                "{prefix}{marker}{eol} Server Message : discovery failed for {marker}{eol}"
            );
            let status = redacted_status_text(&input);
            let published = published_analysis_json(&input);
            for raw in [marker, TENANT_ID, DEVICE_ID] {
                assert!(!status.contains(raw), "{label} in {status:?}");
                assert!(!published.contains(raw), "{label} in published analysis");
            }
            let analysis: Value = serde_json::from_str(&published).unwrap();
            let facts = &analysis["facts"];
            let token = facts.pointer(path).and_then(Value::as_str).expect(label);
            assert!(token.starts_with('[') && token.ends_with(']'), "{label}");
            let message = format!("discovery failed for {token}");
            assert_eq!(facts["joinState"]["domainJoined"], true);
            assert_eq!(facts["registration"]["serverMessage"], message);
            assert!(status.starts_with(&prefix), "{status:?}");
            assert!(status.ends_with(&format!(" Server Message : {message}{eol}")));
        }
    }
}

#[test]
fn superseded_padded_tenant_ids_stay_private_in_narrative() {
    let first = format!("\" {TENANT_ID} \"");
    let last = format!("{{ {DEVICE_ID} }}");
    let earlier = redact_field_value("tenant", &first);
    let current = redact_field_value("tenant", &last);
    let message = format!("discovery failed for {earlier} then {current}");
    for eol in ["\n", "\r\n"] {
        let input = format!(
            " TenantId :{eol}  {first}{eol} TenantId :{eol}  {last}{eol} Server Message : discovery failed for {first} then {last}{eol}"
        );
        let status = redacted_status_text(&input);
        let published = published_analysis_json(&input);
        for raw in [TENANT_ID, DEVICE_ID] {
            assert!(!status.contains(raw), "ID in {status:?}");
            assert!(!published.contains(raw), "ID in published analysis");
        }
        let analysis: Value = serde_json::from_str(&published).unwrap();
        assert_eq!(analysis["facts"]["tenantDetails"]["tenantId"], current);
        assert_eq!(analysis["facts"]["registration"]["serverMessage"], message);
        assert_eq!(
            status,
            format!(" TenantId :{eol}  {earlier}{eol} TenantId :{eol}  {current}{eol} Server Message : {message}{eol}")
        );
    }
}

#[test]
fn wrapped_names_are_not_reparsed_as_status_fields() {
    for eol in ["\n", "\r\n"] {
        for name in ["[DomainJoined: North]", "[DomainName: North]"] {
            let prefix = format!(" DomainJoined : YES{eol} DomainName : {TENANT_DOMAIN}{eol}");
            let capture = format!("{prefix} TenantName :{eol}  {name}{eol}");
            let facts = analyze_text(&capture, Timestamp::UNIX_EPOCH).unwrap().facts;
            let original = analyze_text(&prefix, Timestamp::UNIX_EPOCH).unwrap().facts;
            assert_eq!(facts.join_state.domain_joined, Some(true));
            assert!(facts.tenant_details.domain_name == original.tenant_details.domain_name);
            assert!(!redacted_status_text(&capture).contains(name));
        }
    }
}

#[test]
fn blank_rows_before_a_wrapped_identity_do_not_disclose_it() {
    for eol in ["\n", "\r\n"] {
        let prefix = format!(" Thumbprint :{eol}{eol} \t{eol}  ");
        let capture =
            format!("{prefix}{THUMBPRINT}{eol} Server Message : certificate {THUMBPRINT}{eol}");
        let status = redacted_status_text(&capture);
        assert!(status.starts_with(&prefix));
        assert!(!status.contains(THUMBPRINT));
        assert!(!published_analysis_json(&capture).contains(THUMBPRINT));
        let following = format!(" TenantName :{eol}{eol} DomainJoined : YES{eol}");
        let facts = analyze_text(&following, Timestamp::UNIX_EPOCH)
            .unwrap()
            .facts;
        assert_eq!(facts.join_state.domain_joined, Some(true));
        assert!(facts.tenant_details.tenant_name.is_none());
    }
}

#[test]
fn domain_gap_wrapped_tenant_name_excludes_headings_and_switches() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_text;

    let at = "2025-01-01T00:00:00Z".parse().unwrap();
    for row in [
        "+----------------------------------------------------------------------+",
        "| Device State                                                         |",
        "-Password fixture-private",
        "/Password fixture-private",
        r#"["North","South"]"#,
        "[42]",
        "[0x801c0021]",
        "[0x801c0021/0x80072ee2]",
        "[0x801c0021: DRS discovery failed]",
        "[0x801c0021] No domain controller was available.",
    ] {
        let input = format!(" TenantName :\n  {row}\n DomainJoined : YES\n");
        let facts = analyze_text(&input, at).unwrap().facts;
        assert_eq!(facts.tenant_details.tenant_name, None, "{row}");
        assert_eq!(facts.join_state.domain_joined, Some(true));
        let status = redacted_status_text(&input);
        assert!(!status.contains("fixture-private"));
        if row.starts_with('[') {
            assert_eq!(status, input, "{row}");
        }
        assert_eq!(
            status,
            format!(
                " TenantName :\n  {}\n DomainJoined : YES\n",
                redact_text(row)
            )
        );
    }
}

#[test]
fn wrapped_domain_does_not_claim_diagnostic_prose() {
    let input = "DomainName :\n No domain controller was available.\n Server Message : No domain controller was available.\n";
    let at = "2025-01-01T00:00:00Z".parse().unwrap();
    let facts = analyze_text(input, at).unwrap().facts;
    assert_eq!(facts.tenant_details.domain_name, None);
    assert_eq!(redacted_status_text(input), input);
}

#[test]
fn blank_ids_do_not_claim_diagnostic_prose() {
    let prose = "No domain controller was available.";
    for eol in ["\n", "\r\n"] {
        let input = format!(
            " AzureAdJoined : YES{eol} TenantId :{eol} {prose}{eol} DeviceId :{eol} {prose}{eol} Server Message : {prose}{eol}"
        );
        let analysis = analyze_text(&input, Timestamp::UNIX_EPOCH).unwrap();
        let facts = &analysis.facts;
        assert_eq!(facts.join_state.azure_ad_joined, Some(true));
        assert_eq!(facts.tenant_details.tenant_id, None);
        assert_eq!(facts.device_details.device_id, None);
        for id in ["missing-tenant", "missing-deviceid"] {
            assert!(analysis.diagnostics.iter().any(|d| d.id == id), "{id}");
        }
        assert_eq!(facts.registration.server_message.as_deref(), Some(prose));
        assert_eq!(redacted_status_text(&input), input);
    }
}

#[test]
fn domain_gap_overlapping_domains_leave_no_fragment() {
    let input = format!(
        " DomainName : corp.contoso\n DomainName : {TENANT_DOMAIN}\n Server Message : discovery failed for corp.{TENANT_DOMAIN}. Next: corp.contoso{TENANT_DOMAIN}\n"
    );
    let first = redact_field_value("tenant", "corp.contoso");
    let second = redact_field_value("tenant", TENANT_DOMAIN);
    let at = "2025-01-01T00:00:00Z".parse().unwrap();
    let facts = analyze_text(&input, at).unwrap().facts;
    let message = facts.registration.server_message.unwrap();
    let adjacent = format!(". Next: {first}{second}");
    let overlap = message
        .strip_suffix(&adjacent)
        .expect("two adjacent tokens");
    let masked = Regex::new(r"^discovery failed for (?:\[tenant:[[:xdigit:]]+\])+$").unwrap();
    assert!(masked.is_match(overlap), "partial identity in {message}");
    assert!(redacted_status_text(&input).ends_with(&format!(" Server Message : {message}\n")));
}

#[test]
fn domain_gap_blank_ids_preserve_switches_and_quoted_keys() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_text;

    for (label, value) in [
        ("-EncodedCommand:", "ZgBpAHgAdAB1AHIAZQA="),
        ("-Password", "fixture-private"),
        ("\"RunAsUser\":", "fixture-user"),
        ("\"ComputerName\":", COMPUTER_NAME),
        ("\"Password\":", "fixture-private"),
    ] {
        let field = format!("{label} {value}");
        let masked = redact_text(&field);
        assert!(!masked.contains(value), "standalone {field:?}");
        for eol in ["\n", "\r\n"] {
            for id in ["TenantId", "DeviceId"] {
                let prefix = format!(" {id} :{eol} ");
                assert_eq!(
                    redacted_status_text(&format!("{prefix}{field}")),
                    format!("{prefix}{masked}")
                );
            }
        }
    }
}

#[test]
fn domain_gap_multiline_json_and_wrapped_guids_remain_private() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_text;

    for eol in ["\n", "\r\n"] {
        for input in [
            format!("{{\"TenantId\":{eol} \"{TENANT_ID}\"}}"),
            format!("TenantId :{eol} {TENANT_ID}"),
        ] {
            for masked in [redact_text(&input), redacted_status_text(&input)] {
                assert!(!masked.contains(TENANT_ID));
                assert!(masked.contains("[tenant:"));
            }
        }
    }
}

#[test]
fn domain_gap_empty_device_field_preserves_next_label() {
    let domain = redact_field_value("tenant", "zx");
    for eol in ["\n", "\r\n"] {
        let input = format!(" DeviceId :{eol} DomainName : ZX{eol}");
        assert_eq!(
            redacted_status_text(&input),
            format!(" DeviceId :{eol} DomainName : {domain}{eol}")
        );
    }
}

#[test]
fn status_endpoint_token_suffix_keeps_the_following_service_version() {
    for eol in ["\n", "\r\n"] {
        for url in [
            "https://login.example.test/t/oauth2/token",
            "HTTPS://login.example.test/client-token",
            "https://login.example.test/auth;v=1/token",
            "https://login.example.test/auth?x=1&redirect=/token",
        ] {
            let capture = format!(
                " AzureAdJoined : YES{eol} AccessTokenUrl : {url}{eol} JoinSrvVersion : 2.0{eol} DomainJoined : NO{eol}"
            );
            let analysis = analyze_text(&capture, Timestamp::UNIX_EPOCH).unwrap();
            assert_eq!(
                analysis.facts.service_endpoints.join_srv_version.as_deref(),
                Some("2.0"),
                "{url}"
            );
            assert_eq!(analysis.facts.join_state.domain_joined, Some(false));
        }
    }
}

#[test]
fn status_text_keeps_service_version_after_an_endpoint() {
    for eol in ["\n", "\r\n"] {
        for prefix in ["installer.exe -Command", "AccessTokenUrl :"] {
            let capture = format!(
                " {prefix} https://login.example.test/oauth2/token{eol} JoinSrvVersion : 2.0{eol} DomainJoined : NO{eol}"
            );
            let status = redacted_status_text(&capture);
            assert!(status.contains("JoinSrvVersion : 2.0"), "{prefix}");
            assert!(status.contains("DomainJoined : NO"));
        }
    }
}

#[test]
fn wrapped_status_secrets_do_not_become_typed_facts() {
    for eol in ["\n", "\r\n"] {
        for (label, continuation) in [
            ("Password :", "user_context=fixture-private"),
            ("CredentialData =", "server-message=fixture-private"),
            ("-Authorization:", "user_context=fixture-private"),
            ("-Authorization", "user_context=fixture-private"),
            ("ADFS Refresh Token :", "server-message=fixture-private"),
            ("[PASSWORD:", "user_context=fixture-private]"),
            ("[[PASSWORD=", "user_context=fixture-private]]"),
            (
                &format!("installer.exe -Command https://login.example.test/oauth2/token{eol}installer.exe /Token"),
                "user_context=fixture-private",
            ),
            (
                &format!("installer.exe -Command{eol}installer.exe /Token"),
                "user_context=fixture-private",
            ),
            (
                "installer.exe https://login.example.test/oauth2/token /Token",
                "user_context=fixture-private",
            ),
            (
                "installer.exe https://login.example.test/ /Token",
                "user_context=fixture-private",
            ),
            (
                r"installer.exe -Command RunAsUser=CONTOSO\fixture /Token",
                "user_context=fixture-private",
            ),
            (
                "installer.exe -Command CredentialData=fixture /Token",
                "user_context=fixture-private",
            ),
            (
                "installer.exe -Command Password :",
                "user_context=fixture-private",
            ),
            (
                "installer.exe https://login.example.test/auth/token=",
                "user_context=fixture-private",
            ),
            ("installer.exe --token", "user_context=fixture-private"),
            (
                "installer.exe -Authorization",
                "user_context=fixture-private",
            ),
        ] {
            let capture = format!(" AzureAdJoined : YES{eol} TenantId :{eol} DeviceId :{eol} {label}{eol} {continuation}{eol} DomainJoined : NO{eol}");
            assert!(
                !redacted_status_text(&capture).contains("fixture-private"),
                "{label}"
            );
            for analysis in [
                analyze_text(&capture, Timestamp::UNIX_EPOCH).unwrap(),
                analyze_text_with_evidence(
                    &capture,
                    DsregcmdBundleEvidence::default(),
                    Timestamp::UNIX_EPOCH,
                )
                .unwrap(),
            ] {
                assert!(
                    !serde_json::to_string(&analysis)
                        .unwrap()
                        .contains("fixture-private"),
                    "{label}"
                );
                assert_eq!(analysis.facts.join_state.domain_joined, Some(false));
            }
        }
    }
}

#[test]
fn wrapped_status_diagnostics_keep_their_typed_values() {
    let at = "2025-03-10T10:30:00Z".parse::<Timestamp>().unwrap();
    for eol in ["\n", "\r\n"] {
        let capture = format!(" AzureAdJoined :{eol} YES{eol} DomainJoined : YES{eol} AzureAdPrt : YES{eol} AzureAdPrtUpdateTime : 2025-03-10 05:00:00.000 UTC{eol} Client Time : 2025-03-10 10:30:00.000 UTC{eol} User Context :{eol} SYSTEM{eol} SessionIsNotRemote : NO{eol}");
        let result = analyze_text(&capture, at).unwrap();
        assert_eq!(result.facts.join_state.azure_ad_joined, Some(true));
        assert_eq!(result.derived.remote_session_system, Some(true));
        assert!(result
            .diagnostics
            .iter()
            .any(|d| d.id == "remote-session-system"));
    }
}

#[test]
fn wrapped_status_booleans_cannot_imply_enrollment_or_user_context() {
    for eol in ["\n", "\r\n"] {
        let capture = format!(" AzureAdJoined : YES{eol} MdmUrl :{eol} NO{eol} User Context :{eol} YES{eol} ADFS Refresh Token :{eol} YES{eol}");
        let result = analyze_text(&capture, Timestamp::UNIX_EPOCH).unwrap();
        assert_eq!(result.derived.mdm_enrolled, None);
        assert_eq!(result.facts.management_details.mdm_url, None);
        assert_eq!(result.facts.diagnostics.user_context, None);
        assert_eq!(result.facts.sso_state.adfs_refresh_token, Some(true));
    }
}

#[test]
fn wrapped_status_credentials_do_not_hide_sibling_domains() {
    for label in ["ADFS Refresh Token :", "Password :"] {
        for domain in ["corp.contoso.com", "PORT"] {
            for eol in ["\n", "\r\n"] {
                let capture = format!(" TenantId :{eol} {label}{eol} DomainName : {domain}{eol} Server Message : discovery failed for {domain}{eol}");
                let analysis = analyze_text(&capture, Timestamp::UNIX_EPOCH).unwrap();
                assert!(
                    analysis.facts.tenant_details.domain_name.is_some(),
                    "{label}"
                );
                assert!(!redacted_status_text(&capture).contains(domain), "{label}");
                assert!(
                    !published_analysis_json(&capture).contains(domain),
                    "{label}"
                );
            }
        }
    }
}

#[test]
fn wrapped_status_credentials_cannot_disable_identity_masking() {
    for label in ["Password :", "-Authorization"] {
        let capture = format!(" AzureAdJoined : YES\n {label}\n DomainName=corp.contoso.com\n Server Message : failed for corp.contoso.com\n");
        let analysis = analyze_text(&capture, Timestamp::UNIX_EPOCH).unwrap();
        assert!(analysis.facts.tenant_details.domain_name.is_none());
        assert!(!redacted_status_text(&capture).contains("corp.contoso.com"));
        assert!(!published_analysis_json(&capture).contains("corp.contoso.com"));
    }
}

#[test]
fn wrapped_status_management_endpoints_keep_url_evidence() {
    for eol in ["\n", "\r\n"] {
        let capture = format!(" AzureAdJoined : YES{eol} MdmUrl :{eol} https://enrollment.example.test/discovery.svc{eol} dmComplianceUrl :{eol} https://portal.example.test/{eol}");
        let analysis = analyze_text(&capture, Timestamp::UNIX_EPOCH).unwrap();
        assert!(analysis.facts.management_details.mdm_url.is_some());
        assert!(analysis
            .facts
            .management_details
            .mdm_compliance_url
            .is_some());
        assert_eq!(analysis.derived.missing_mdm, Some(false));
        assert_eq!(analysis.derived.compliance_url_present, Some(true));
    }
}

#[test]
fn wrapped_status_error_code_keeps_its_diagnostic() {
    for eol in ["\n", "\r\n"] {
        let capture = format!(" AzureAdJoined : YES{eol} Client ErrorCode :{eol} 0x801c03f2{eol} DomainJoined : NO{eol}");
        let analysis = analyze_text(&capture, Timestamp::UNIX_EPOCH).unwrap();
        assert!(analysis
            .diagnostics
            .iter()
            .any(|d| d.id == "entra-sync-pending"));
        assert_eq!(analysis.facts.join_state.domain_joined, Some(false));
    }
}

#[test]
fn wrapped_status_sample_values_preserve_the_same_evidence() {
    let sample = " AzureAdJoined : YES
 DomainJoined : NO
 TenantId : 11111111-2222-3333-4444-555555555555
 DeviceId : abcdefab-1111-2222-3333-abcdefabcdef
 MdmUrl : https://enrollment.example.test/discovery.svc
 dmComplianceUrl : https://portal.example.test/Compliance
 AzureAdPrt : YES
 AzureAdPrtUpdateTime : 2025-03-10 10:00:00.000 UTC
 Previous Prt Attempt : 2025-03-10 09:55:00.000 UTC
 Attempt Status : 0xc000006d
 HTTP status : 401
 User Context : SYSTEM
 SessionIsNotRemote : NO
 AD Connectivity Test : PASS
 DRS Discovery Test : FAIL [0x801c0021]
 Client ErrorCode : 0x801c03f2
 KeySignTest : PASSED
 AadRecoveryEnabled : NO
 DeviceCertificateValidity : [ 2025-03-01 00:00:00.000 UTC -- 2025-03-20 00:00:00.000 UTC ]
";
    let facts = |capture: &str| {
        let analysis = analyze_text(capture, Timestamp::UNIX_EPOCH).unwrap();
        serde_json::to_value(analysis.facts).unwrap()
    };
    for original in [sample, STATUS_CAPTURE, SID_CAPTURE] {
        let expected = facts(original);
        for line in original.lines().filter(|row| row.contains(" : ")) {
            let (key, value) = line.split_once(" : ").unwrap();
            let wrapped = original.replacen(line, &format!("{key} :\n   {value}"), 1);
            assert_eq!(facts(&wrapped), expected, "wrapped {key}");
        }
    }
}

#[test]
fn wrapped_status_compound_diagnostics_match_the_inline_analysis() {
    for (key, value) in [
        ("Server ErrorCode", "0x801c0021/1312"),
        ("Server ErrorCode", "[1312]"),
        ("Server Message", "AADSTS50126 Invalid username or password"),
        (
            "DeviceAuthStatus",
            "FAILED. Device is either disabled or deleted",
        ),
    ] {
        let evidence = |separator: &str| {
            let text =
                format!(" AzureAdJoined : YES\n {key} :{separator}{value}\n DomainJoined : YES\n");
            let result = analyze_text(&text, Timestamp::UNIX_EPOCH).unwrap();
            serde_json::to_value((result.facts, result.diagnostics)).unwrap()
        };
        assert_eq!(evidence(" "), evidence("\r\n  "), "{key}");
    }
}

#[test]
fn wrapped_status_credential_payloads_are_masked_in_snippets_and_analysis() {
    for (key, value) in [
        ("Thumbprint", THUMBPRINT),
        ("UserIdentity", "synthetic-principal"),
        ("TenantName", "SyntheticTenant"),
        ("DomainName", "corp.contoso.com"),
    ] {
        let snippet = format!(" -Authorization\n {key}={value}\n discovery failed for {value}\n");
        assert!(!redacted_status_text(&snippet).contains(value), "{key}");
        let capture = format!(" AzureAdJoined : YES\n -Authorization\n {key}={value}\n Server Message : failed for {value}\n");
        assert!(!redacted_status_text(&capture).contains(value), "{key}");
        assert!(!published_analysis_json(&capture).contains(value), "{key}");
    }
}

#[test]
fn wrapped_status_diagnostic_codes_after_blank_ids_stay_visible() {
    for key in ["TenantId", "DeviceId"] {
        for eol in ["\n", "\r\n"] {
            let capture =
                format!(" {key} :{eol} [0x801c0021] No domain controller was available.{eol}");
            assert_eq!(redacted_status_text(&capture), capture);
        }
    }
}

#[test]
fn wrapped_status_superseded_padded_ids_cover_bare_repeats() {
    for key in ["TenantId", "DeviceId"] {
        for padded in [
            format!("\" {TENANT_ID} \""),
            format!("{{ {TENANT_ID} }}"),
            format!("' {TENANT_ID} '"),
        ] {
            let capture = format!(" {key} : {padded}\r\n {key} : {DEVICE_ID}\r\n Server Message : discovery failed for {TENANT_ID}\r\n");
            assert!(
                !redacted_status_text(&capture).contains(TENANT_ID),
                "{key} {padded}"
            );
            assert!(
                !published_analysis_json(&capture).contains(TENANT_ID),
                "{key} {padded}"
            );
        }
    }
}

#[test]
fn blank_ids_cannot_swallow_plain_credential_labels() {
    let secret = redact_field_value("secret", "fixture-private");
    let wrapped = redact_field_value("secret", "user_context=fixture-private");
    for eol in ["\n", "\r\n"] {
        for prefix in [
            format!("TenantId :{eol} DeviceId :{eol}"),
            format!("TenantId :{eol}"),
            format!("DeviceId :{eol}"),
        ] {
            for label in [
                "Password :",
                "PWD =",
                "ClientSecret :",
                "AccessToken =",
                "-Password:",
                "--Password:",
                "-Token=",
                "/Password:",
            ] {
                let input = format!("{prefix} {label} fixture-private");
                let output = redacted_status_text(&input);
                assert!(!output.contains("fixture-private"), "{prefix:?} {label}");
                assert_eq!(output, format!("{prefix} {label} {secret}"));
            }
            let input = format!("{prefix} Password :{eol} user_context=fixture-private");
            let output = redacted_status_text(&input);
            assert!(!output.contains("fixture-private"));
            assert_eq!(output, format!("{prefix} Password :{eol} {wrapped}"));
        }
    }
}

#[test]
fn blank_ids_cannot_swallow_shared_fields() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_text;

    for eol in ["\n", "\r\n"] {
        let prefix = format!("TenantId :{eol} DeviceId :{eol}");
        for (field, value) in [
            ("-Password fixture-private", "fixture-private"),
            ("/Password fixture-private", "fixture-private"),
            ("-Authorization: fixture-private", "fixture-private"),
            ("-Api-Key= fixture-private", "fixture-private"),
            ("ComputerName : DC01", "DC01"),
            (r#"{"ComputerName": "DC01"}"#, "DC01"),
            (r#"{"Password": "fixture-private"}"#, "fixture-private"),
            (r#"[{"Password": "fixture-private"}]"#, "fixture-private"),
            (r#"[{"ComputerName": "DC01"}]"#, "DC01"),
            (r#"{\"Password\": \"fixture-private\"}"#, "fixture-private"),
            ("RunAsUser = fixture-user", "fixture-user"),
            (
                &format!("-Authorization:{eol} user_context=fixture-private"),
                "fixture-private",
            ),
        ] {
            let masked = redact_text(field);
            assert!(!masked.contains(value), "standalone {field:?}");
            let output = redacted_status_text(&format!("{prefix} {field}"));
            assert!(!output.contains(value), "{field:?}");
            assert_eq!(output, format!("{prefix} {masked}"));
        }
    }
}

#[test]
fn wrapped_credentials_keep_shared_masking() {
    use cmtraceopen_parser::intune::apps::windows::common::redact_text;

    for eol in ["\n", "\r\n"] {
        for input in [
            format!("CredentialData :{eol} server-message=fixture-private"),
            format!("ADFS Refresh Token :{eol} server-message=fixture-private"),
            format!("Password :{eol} user_context=fixture-private"),
        ] {
            let masked = redact_text(&input);
            assert!(!masked.contains("fixture-private"));
            assert_eq!(redacted_status_text(&input), masked);
        }
    }
}

#[test]
fn blank_tenant_preserves_sync_join_status() {
    for eol in ["\n", "\r\n"] {
        for separator in [":", "="] {
            let input = format!(" TenantId :{eol} Fallback to Sync-Join {separator} ENABLED{eol}");
            assert_eq!(redacted_status_text(&input), input);
        }
    }
}

#[test]
fn blank_tenant_preserves_punctuated_domain_label() {
    let token = redact_field_value("tenant", "port");
    for label in ["dOmAiN-NaMe", "Domain_Name", "Domain\tName"] {
        for eol in ["\n", "\r\n"] {
            let input = format!(" TenantId :{eol} {label} : PORT{eol} Server Message : PORT\\fixture-account PORT.local{eol}");
            assert_eq!(
                redacted_status_text(&input),
                format!(" TenantId :{eol} {label} : {token}{eol} Server Message : {token}\\fixture-account PORT.local{eol}"),
            );
        }
    }
}

#[test]
fn domain_gap_blank_tenant_keeps_the_next_label_and_masks_a_same_line_value() {
    let domain = redact_field_value("tenant", "zx");
    let tenant = redact_field_value("tenant", TENANT_ID);
    for eol in ["\n", "\r\n"] {
        let input = format!(" TenantId :{eol} DomainName : ZX{eol} TenantId : {TENANT_ID}{eol}");
        assert_eq!(
            redacted_status_text(&input),
            format!(" TenantId :{eol} DomainName : {domain}{eol} TenantId : {tenant}{eol}")
        );
    }
}

#[test]
fn live_capture_reuses_typed_guid_tokens_in_status_and_event_artifacts() {
    assert_live_capture_guid_tokens("", "");
}

#[test]
fn live_capture_preserves_single_quoted_guid_tokens() {
    assert_live_capture_guid_tokens("'", "");
}

#[test]
fn live_capture_preserves_double_quoted_guid_tokens() {
    assert_live_capture_guid_tokens("\"", "");
}

#[test]
fn live_capture_reuses_the_device_token_in_a_labeled_event() {
    assert_live_capture_guid_tokens("", "DeviceId=");
}

#[test]
fn live_capture_guid_fields_keep_adjacent_secrets_private_and_error_codes_visible() {
    let device = redact_field_value("device", DEVICE_ID);
    let unknown = redact_field_value("sensitive", EMBEDDED_GUID);
    for (message, expected, code) in [
        (
            format!("registration failed for \"DeviceId\":\"{DEVICE_ID}\"; DeviceId={EMBEDDED_GUID}\r\nAccount Name: fixture-private\r\nErrorCode=0x801c03f2"),
            format!("\"DeviceId\":\"{device}\"; DeviceId={unknown}"),
            "ErrorCode=0x801c03f2",
        ),
        (
            format!("<Message>registration failed for DeviceId={DEVICE_ID}; DeviceId={EMBEDDED_GUID}; <Password>fixture-private</Password></Message><ErrorCode>0x801c03f2</ErrorCode>"),
            format!("DeviceId={device}; DeviceId={unknown}"),
            "<ErrorCode>0x801c03f2</ErrorCode>",
        ),
    ] {
        let evidence = DsregcmdBundleEvidence {
            event_log_analysis: Some(attached_events(message)),
            ..Default::default()
        };
        let result = analyze_text_with_evidence(STATUS_CAPTURE, evidence, Timestamp::UNIX_EPOCH).unwrap();
        let text = &result.event_log_analysis.as_ref().unwrap().entries[0].message;
        assert!(!text.contains("fixture-private"));
        assert!(!text.to_ascii_lowercase().contains(DEVICE_ID));
        assert!(!text.to_ascii_lowercase().contains(EMBEDDED_GUID));
        assert!(text.contains(code), "lost error code: {text}");
        assert!(text.contains(&expected), "wrong field projection: {text}");
    }
}

fn projected_event_message(message: String) -> String {
    use cmtraceopen_parser::dsregcmd::{redacted_bundle_artifacts, DsregcmdBundleArtifact};

    let events = attached_events(message);
    let artifact = DsregcmdBundleArtifact {
        relative_path: "evidence/event-logs/dsregcmd-events.json".into(),
        text: serde_json::to_string(&events).unwrap(),
    };
    let evidence = DsregcmdBundleEvidence {
        event_log_analysis: Some(events),
        ..Default::default()
    };
    let at = Timestamp::UNIX_EPOCH;
    let result = analyze_text_with_evidence(STATUS_CAPTURE, evidence.clone(), at).unwrap();
    let text = &result.event_log_analysis.as_ref().unwrap().entries[0].message;
    let exported = redacted_bundle_artifacts(STATUS_CAPTURE, evidence, vec![artifact], at).unwrap();
    let log: Value = serde_json::from_str(&exported[0].text).unwrap();
    assert_eq!(log["entries"][0]["message"], text.as_str());
    assert!(!text.contains("fixture-private"));
    assert!(!text.to_ascii_lowercase().contains(DEVICE_ID));
    text.clone()
}

#[test]
fn live_capture_event_comparisons_do_not_hide_account_labels() {
    let text = projected_event_message(format!(
        "DeviceId={DEVICE_ID};\r\nThreshold < 10\r\nAccount Name: fixture-private\r\nResult > 0"
    ));
    let device = redact_field_value("device", DEVICE_ID);
    assert!(text.starts_with(&format!(
        "DeviceId={device};\r\nThreshold < 10\r\nAccount Name:"
    )));
    assert!(text.ends_with("\r\nResult > 0"));
}

#[test]
fn live_capture_event_preserves_diagnostics_after_device_id() {
    let text = projected_event_message(format!("DeviceId={DEVICE_ID} failed 0x801c03f2"));
    let device = redact_field_value("device", DEVICE_ID);
    assert_eq!(text, format!("DeviceId={device} failed 0x801c03f2"));
}

#[test]
fn live_capture_event_recognizes_device_id_between_xml_tags() {
    let text = projected_event_message(format!("<Message>DeviceId={DEVICE_ID}</Message>"));
    let device = redact_field_value("device", DEVICE_ID);
    assert_eq!(text, format!("<Message>DeviceId={device}</Message>"));
}

fn assert_padded_event_guid(label: &str, kind: &str) {
    use cmtraceopen_parser::intune::apps::windows::common::redact_text;

    for padding in [" ", "\t"] {
        let value = format!("{{{padding}{EMBEDDED_GUID}{padding}}}");
        let message = format!("{label}={value} failed 0x801c03f2");
        let token = redact_field_value(kind, &value);
        let expected = format!("{label}={token} failed 0x801c03f2");
        let rendered = redact_text(&message);
        let projected = projected_event_message(message);
        for text in [rendered, projected] {
            assert!(
                !text.to_ascii_lowercase().contains(EMBEDDED_GUID),
                "{label} leaked"
            );
            assert_eq!(text, expected);
        }
    }
}

#[test]
fn live_capture_event_masks_padded_unclassified_device_guid() {
    assert_padded_event_guid("DeviceId", "sensitive");
}

#[test]
fn live_capture_event_masks_padded_unclassified_tenant_guid() {
    assert_padded_event_guid("TenantId", "tenant");
}

fn assert_live_capture_guid_tokens(quote: &str, label: &str) {
    use cmtraceopen_parser::dsregcmd::{redacted_bundle_artifacts, DsregcmdBundleArtifact};

    let capture = STATUS_CAPTURE
        .replace(TENANT_ID, &TENANT_ID.to_ascii_uppercase())
        .replace(
            &format!("TenantId : {}", TENANT_ID.to_ascii_uppercase()),
            &format!(
                "TenantId : {quote}{}{quote}",
                TENANT_ID.to_ascii_uppercase()
            ),
        )
        .replace(
            &format!("DeviceId : {DEVICE_ID}"),
            &format!("DeviceId : {quote}{DEVICE_ID}{quote}"),
        );
    let events = attached_events(format!("registration failed for {label}{DEVICE_ID}"));
    let artifacts = vec![
        DsregcmdBundleArtifact {
            relative_path: "evidence/command-output/dsregcmd-status.txt".into(),
            text: capture.clone(),
        },
        DsregcmdBundleArtifact {
            relative_path: "evidence/event-logs/dsregcmd-events.json".into(),
            text: serde_json::to_string(&events).unwrap(),
        },
    ];
    let evidence = DsregcmdBundleEvidence {
        event_log_analysis: Some(events),
        ..Default::default()
    };
    let at = Timestamp::UNIX_EPOCH;
    let result = analyze_text_with_evidence(&capture, evidence.clone(), at).unwrap();
    let device = result.facts.device_details.device_id.as_deref().unwrap();
    let tenant = result.facts.tenant_details.tenant_id.as_deref().unwrap();
    assert!(device.starts_with("[device:") && tenant.starts_with("[tenant:"));
    let entry = &result.event_log_analysis.as_ref().unwrap().entries[0];
    let expected_device = format!("{quote}{device}{quote}");
    let expected_tenant = format!("{quote}{tenant}{quote}");
    assert_eq!(entry.timestamp, "2026-08-11T09:15:00Z");
    let exported = redacted_bundle_artifacts(&capture, evidence, artifacts, at).unwrap();
    let log: Value = serde_json::from_str(&exported[1].text).unwrap();
    assert_eq!(log["entries"][0]["message"], entry.message);
    assert_eq!(log["entries"][0]["timestamp"], entry.timestamp);
    let copied = redacted_status_text(&capture);
    for status in [&copied, &exported[0].text] {
        assert!(status.contains("Previous Prt Attempt : 2025-03-10 08:30:00.000 UTC"));
        assert!(!status.to_ascii_lowercase().contains(DEVICE_ID));
        assert!(!status.to_ascii_lowercase().contains(TENANT_ID));
        let field = |label: &str| {
            status
                .lines()
                .find_map(|line| line.trim().strip_prefix(label))
        };
        assert_eq!(
            (field("DeviceId : "), field("TenantId : ")),
            (
                Some(expected_device.as_str()),
                Some(expected_tenant.as_str())
            )
        );
    }
    assert_eq!(
        entry.message,
        format!("registration failed for {label}{device}")
    );
}
