use crate::timestamp::{earlier_local_offset, EvidenceTimestamp};
use jiff::{civil::DateTime, tz::TimeZone, Timestamp};
use regex::Regex;

use crate::dsregcmd::models::{
    DsregcmdCaptureConfidence, DsregcmdDerived, DsregcmdDiagnosticInsight, DsregcmdDiagnosticPhase,
    DsregcmdFacts, DsregcmdJoinType,
};
use crate::error_db::lookup::{code_token_matcher, contains_code_token};
use crate::intune::apps::windows::ime::models::IntuneDiagnosticSeverity;
use std::sync::OnceLock;

pub(super) const NETWORK_ERROR_MARKERS: &[&str] = &[
    "ERROR_WINHTTP_TIMEOUT",
    "ERROR_WINHTTP_NAME_NOT_RESOLVED",
    "ERROR_WINHTTP_CANNOT_CONNECT",
    "ERROR_WINHTTP_CONNECTION_ERROR",
];

fn certificate_timestamp_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?(?: UTC|Z)?|\d{1,2}/\d{1,2}/\d{4} \d{2}:\d{2}:\d{2}(?:\.\d+)?(?: UTC|Z)?",
    )
    .expect("valid certificate timestamp regex")
})
}

pub(super) fn derive_facts(
    facts: &DsregcmdFacts,
    raw_input: &str,
    evaluated_at: Timestamp,
) -> DsregcmdDerived {
    let join_type = derive_join_type(facts);
    let join_type_label = join_type_label(join_type).to_string();
    // URL presence only. Microsoft Learn: the URLs do not prove the device is
    // managed, so `mdm_enrolled` is left unknown here and is set only by
    // `apply_enrollment_cross_reference` from the enrollments registry.
    let mdm_urls_present = if facts.management_details.mdm_url.is_some()
        || facts.management_details.mdm_compliance_url.is_some()
    {
        Some(true)
    } else {
        None
    };
    let missing_mdm = match (
        facts.management_details.mdm_url.is_some(),
        facts.management_details.mdm_compliance_url.is_some(),
    ) {
        (false, true) => Some(true),
        (true, _) => Some(false),
        (false, false) => None,
    };
    let compliance_url_present = if facts.management_details.mdm_compliance_url.is_some() {
        Some(true)
    } else if facts.management_details.mdm_url.is_some() {
        Some(false)
    } else {
        None
    };
    let missing_compliance_url = match (
        facts.management_details.mdm_url.is_some(),
        facts.management_details.mdm_compliance_url.is_some(),
    ) {
        (true, false) => Some(true),
        (true, true) => Some(false),
        (false, _) => None,
    };
    let azure_ad_prt_present = facts.sso_state.azure_ad_prt;
    let prt_reference_time = facts
        .diagnostics
        .client_time
        .as_deref()
        .and_then(parse_dsregcmd_timestamp);
    let prt_last_update = facts
        .sso_state
        .azure_ad_prt_update_time
        .as_deref()
        .and_then(parse_dsregcmd_timestamp);
    let prt_age_hours = match (prt_reference_time, prt_last_update) {
        (Some(reference_time), Some(last_update)) => {
            let age_hours = reference_time.duration_since(last_update).as_mins() as f64 / 60.0;
            Some(age_hours.max(0.0))
        }
        _ => None,
    };
    let stale_prt = match (azure_ad_prt_present, prt_age_hours) {
        (Some(true), Some(hours)) => Some(hours > 4.0),
        _ => None,
    };
    let tpm_protected = facts.device_details.tpm_protected;
    let (certificate_valid_from, certificate_valid_to) = facts
        .device_details
        .device_certificate_validity
        .as_deref()
        .map(parse_certificate_validity)
        .unwrap_or((None, None));
    let certificate_days_remaining = match (prt_reference_time, certificate_valid_to) {
        (Some(reference_time), Some(valid_to)) => {
            Some(valid_to.duration_since(reference_time).as_hours() / 24)
        }
        _ => None,
    };
    let certificate_expiring_soon = certificate_days_remaining.map(|days| days < 30);
    let network_error_code = detect_network_error(raw_input);
    let has_network_error = network_error_code.is_some();
    let remote_session_system = match (
        facts.diagnostics.user_context.as_deref(),
        facts.user_state.session_is_not_remote,
    ) {
        (Some(user_context), Some(false)) if user_context.eq_ignore_ascii_case("SYSTEM") => {
            Some(true)
        }
        (Some(_), Some(_)) => Some(false),
        _ => None,
    };
    let dominant_phase = derive_dominant_phase(facts);
    let phase_summary = phase_summary(dominant_phase).to_string();
    let (capture_confidence, capture_confidence_reason) = derive_capture_confidence(
        facts,
        prt_reference_time,
        remote_session_system,
        evaluated_at,
    );

    DsregcmdDerived {
        join_type,
        join_type_label,
        dominant_phase,
        phase_summary,
        capture_confidence,
        capture_confidence_reason,
        mdm_enrolled: None,
        confirmed_enrollment_count: None,
        mdm_urls_present,
        missing_mdm,
        compliance_url_present,
        missing_compliance_url,
        azure_ad_prt_present,
        stale_prt,
        prt_last_update,
        prt_reference_time,
        prt_age_hours,
        tpm_protected,
        certificate_valid_from,
        certificate_valid_to,
        certificate_expiring_soon,
        certificate_days_remaining,
        network_error_code,
        has_network_error,
        remote_session_system,
    }
}

pub(super) fn derive_join_type(facts: &DsregcmdFacts) -> DsregcmdJoinType {
    match (
        facts.join_state.azure_ad_joined,
        facts.join_state.domain_joined,
    ) {
        (Some(true), Some(true)) => DsregcmdJoinType::HybridEntraIdJoined,
        (Some(true), Some(false)) => DsregcmdJoinType::EntraIdJoined,
        (Some(false), _) => DsregcmdJoinType::NotJoined,
        _ => DsregcmdJoinType::Unknown,
    }
}

fn join_type_label(join_type: DsregcmdJoinType) -> &'static str {
    match join_type {
        DsregcmdJoinType::HybridEntraIdJoined => "Hybrid Entra ID Joined",
        DsregcmdJoinType::EntraIdJoined => "Entra ID Joined",
        DsregcmdJoinType::NotJoined => "Not Joined",
        DsregcmdJoinType::Unknown => "Unknown",
    }
}

fn derive_dominant_phase(facts: &DsregcmdFacts) -> DsregcmdDiagnosticPhase {
    if let Some(phase) = facts
        .registration
        .error_phase
        .as_deref()
        .and_then(parse_phase)
    {
        return phase;
    }

    // PRT attempt fields are post-join evidence. On a joined device they are
    // the freshest signal; on a not-joined device pre-join failures dominate
    // because the join flow cannot reach post-join while they are failing.
    if facts.join_state.azure_ad_joined == Some(true)
        && (facts.diagnostics.attempt_status.is_some()
            || facts.diagnostics.previous_prt_attempt.is_some()
            || facts.sso_state.acquire_prt_diagnostics.is_some())
    {
        return DsregcmdDiagnosticPhase::PostJoin;
    }

    if is_failure(&facts.pre_join_tests.ad_connectivity_test) {
        return DsregcmdDiagnosticPhase::Precheck;
    }

    if is_failure(&facts.pre_join_tests.ad_configuration_test)
        || is_failure(&facts.pre_join_tests.drs_discovery_test)
        || is_failure(&facts.pre_join_tests.drs_connectivity_test)
    {
        return DsregcmdDiagnosticPhase::Discover;
    }

    if is_failure(&facts.pre_join_tests.token_acquisition_test)
        || has_any_code(
            facts,
            &[
                "0xcaa90017",
                "0xcaa9002c",
                "0xcaa90023",
                "0xcaa82ee2",
                "0xcaa82efe",
                "0xcaa82f8f",
                "0xcaa82efd",
                "0xcaa20003",
                "0xcaa90014",
                "0xcaa90006",
                "0xcaa1002d",
            ],
        )
    {
        return DsregcmdDiagnosticPhase::Auth;
    }

    if facts.registration.client_error_code.is_some()
        || facts.registration.server_error_code.is_some()
        || facts.registration.server_message.is_some()
    {
        return DsregcmdDiagnosticPhase::Join;
    }

    if facts.sso_state.azure_ad_prt == Some(false)
        || facts.sso_state.azure_ad_prt_update_time.is_some()
    {
        return DsregcmdDiagnosticPhase::PostJoin;
    }

    DsregcmdDiagnosticPhase::Unknown
}

fn phase_summary(phase: DsregcmdDiagnosticPhase) -> &'static str {
    match phase {
        DsregcmdDiagnosticPhase::Precheck => {
            "Current evidence points to a precheck failure before discovery could complete."
        }
        DsregcmdDiagnosticPhase::Discover => {
            "Current evidence points to a discover-phase failure while locating or reaching registration services."
        }
        DsregcmdDiagnosticPhase::Auth => {
            "Current evidence points to an authentication-phase failure during federation or token acquisition."
        }
        DsregcmdDiagnosticPhase::Join => {
            "Current evidence points to a join-phase failure while registering the device with Entra."
        }
        DsregcmdDiagnosticPhase::PostJoin => {
            "Current evidence points to a post-join token, session, or refresh problem."
        }
        DsregcmdDiagnosticPhase::Unknown => {
            "Current evidence does not isolate a single failure phase from this capture."
        }
    }
}

fn derive_capture_confidence(
    facts: &DsregcmdFacts,
    reference_time: Option<EvidenceTimestamp>,
    remote_session_system: Option<bool>,
    evaluated_at: Timestamp,
) -> (DsregcmdCaptureConfidence, String) {
    if remote_session_system == Some(true) {
        return (
            DsregcmdCaptureConfidence::Low,
            "Capture was taken as SYSTEM in a remote session, so user-scoped token and session evidence may be distorted.".to_string(),
        );
    }

    if let Some(client_time) = facts
        .diagnostics
        .client_time
        .as_deref()
        .and_then(parse_dsregcmd_timestamp)
    {
        let age_minutes = EvidenceTimestamp::from(evaluated_at)
            .duration_since(client_time)
            .as_mins()
            .abs();
        if age_minutes <= 15
            && facts.user_state.session_is_not_remote == Some(true)
            && !matches!(facts.diagnostics.user_context.as_deref(), Some(context) if context.eq_ignore_ascii_case("SYSTEM"))
        {
            return (
                DsregcmdCaptureConfidence::High,
                "Capture looks recent and interactive, so user-scoped evidence should be trustworthy.".to_string(),
            );
        }

        if age_minutes <= 24 * 60 {
            return (
                DsregcmdCaptureConfidence::Medium,
                "Capture looks reasonably recent, but it may not exactly match the current device state.".to_string(),
            );
        }

        return (
            DsregcmdCaptureConfidence::Low,
            "Capture looks old relative to the device clock, so conclusions may no longer match the current state.".to_string(),
        );
    }

    if reference_time.is_some() {
        return (
            DsregcmdCaptureConfidence::Medium,
            "Capture included enough timing context to analyze, but it did not provide a clearly recent interactive client timestamp.".to_string(),
        );
    }

    (
        DsregcmdCaptureConfidence::Medium,
        "Capture confidence is moderate because the source lacked enough timing and session context to judge freshness precisely.".to_string(),
    )
}

fn parse_phase(value: &str) -> Option<DsregcmdDiagnosticPhase> {
    match value.trim().to_ascii_lowercase().as_str() {
        "pre-check" | "precheck" => Some(DsregcmdDiagnosticPhase::Precheck),
        "discover" => Some(DsregcmdDiagnosticPhase::Discover),
        "auth" | "authentication" => Some(DsregcmdDiagnosticPhase::Auth),
        "join" => Some(DsregcmdDiagnosticPhase::Join),
        "post_join" | "post-join" | "postjoin" => Some(DsregcmdDiagnosticPhase::PostJoin),
        _ => None,
    }
}

pub(super) fn parse_dsregcmd_timestamp(value: &str) -> Option<EvidenceTimestamp> {
    let trimmed = value.trim();
    if let Ok((instant, leap)) = crate::timestamp::parse_rfc3339_with_leap(trimmed) {
        return EvidenceTimestamp::new(instant, leap);
    }

    let utc_value = trimmed.strip_suffix(" UTC");
    let text = utc_value.unwrap_or(trimmed);
    // Windows captures can carry more fractional digits than an instant stores.
    let text = match text.split_once('.') {
        Some((seconds, fraction))
            if fraction.len() > 9 && fraction.bytes().all(|c| c.is_ascii_digit()) =>
        {
            &text[..seconds.len() + 10]
        }
        _ => text,
    };
    let (whole, _) = text.split_once('.').unwrap_or((text, ""));
    let leap = whole.ends_with(":60");
    let mut civil_text = std::borrow::Cow::Borrowed(text);
    if leap {
        civil_text
            .to_mut()
            .replace_range(whole.len() - 2..whole.len(), "59");
    }
    let civil = ["%Y-%m-%d %H:%M:%S%.f", "%m/%d/%Y %H:%M:%S%.f"]
        .iter()
        .find_map(|format| DateTime::strptime(*format, civil_text.as_bytes()).ok())?;
    let zone = if utc_value.is_some() {
        TimeZone::UTC
    } else {
        TimeZone::system()
    };
    EvidenceTimestamp::new(local_timestamp(civil, &zone)?, leap)
}

fn local_timestamp(civil: DateTime, zone: &TimeZone) -> Option<Timestamp> {
    earlier_local_offset(zone, civil)?.to_timestamp(civil).ok()
}

fn parse_certificate_validity(
    value: &str,
) -> (Option<EvidenceTimestamp>, Option<EvidenceTimestamp>) {
    let timestamps: Vec<EvidenceTimestamp> = certificate_timestamp_re()
        .find_iter(value)
        .filter_map(|capture| parse_dsregcmd_timestamp(capture.as_str()))
        .collect();

    match timestamps.as_slice() {
        [valid_from, valid_to, ..] => (Some(*valid_from), Some(*valid_to)),
        _ => (None, None),
    }
}

fn detect_network_error(raw_input: &str) -> Option<String> {
    let uppercase = raw_input.to_ascii_uppercase();
    NETWORK_ERROR_MARKERS
        .iter()
        .find(|marker| uppercase.contains(**marker))
        .map(|marker| (*marker).to_string())
}

// ── Utility helpers shared across rule modules ──────────────────────────────

pub(super) fn error_fields(facts: &DsregcmdFacts) -> [(&'static str, Option<&str>); 6] {
    [
        (
            "Client ErrorCode",
            facts.registration.client_error_code.as_deref(),
        ),
        (
            "Server ErrorCode",
            facts.registration.server_error_code.as_deref(),
        ),
        (
            "Server Message",
            facts.registration.server_message.as_deref(),
        ),
        (
            "Server Error Description",
            facts.registration.server_error_description.as_deref(),
        ),
        (
            "Attempt Status",
            facts.diagnostics.attempt_status.as_deref(),
        ),
        ("HTTP Error", facts.diagnostics.http_error.as_deref()),
    ]
}

pub(super) fn cites_visible_phrase(value: &str, phrase_lower: &str) -> bool {
    value.to_ascii_lowercase().contains(phrase_lower)
        && crate::diagnosis::redact_event_message(value)
            .to_ascii_lowercase()
            .contains(phrase_lower)
}

pub(super) fn add_error_phrase_evidence(
    facts: &DsregcmdFacts,
    phrase_lower: &str,
    evidence: &mut Vec<String>,
) {
    for (label, value) in error_fields(facts) {
        let Some(value) = value else { continue };
        if cites_visible_phrase(value, phrase_lower) {
            let citation = format!("{label}: {value}");
            if !evidence.contains(&citation) {
                evidence.push(citation);
            }
        }
    }
}

fn cites_visible_code(value: &str, code_lower: &str) -> bool {
    contains_code_token(&value.to_ascii_lowercase(), code_lower)
        && contains_code_token(&crate::diagnosis::error_code_search_text(value), code_lower)
}

pub(super) fn error_code_evidence(facts: &DsregcmdFacts, code_lower: &str) -> Vec<String> {
    error_fields(facts)
        .into_iter()
        .filter_map(|(label, value)| {
            let value = value?;
            cites_visible_code(value, code_lower).then(|| format!("{label}: {value}"))
        })
        .collect()
}

pub(super) fn has_code(facts: &DsregcmdFacts, code: &str) -> bool {
    has_code_fields(facts)
        .iter()
        .any(|field| field_cites_code(field, code))
}

/// The one list of fields [`has_code`] and [`matched_has_code`] both read.
fn has_code_fields(facts: &DsregcmdFacts) -> [&Option<String>; 11] {
    [
        &facts.registration.client_error_code,
        &facts.registration.server_error_code,
        &facts.registration.server_message,
        &facts.registration.server_error_description,
        &facts.diagnostics.attempt_status,
        &facts.diagnostics.http_error,
        &facts.pre_join_tests.token_acquisition_test,
        &facts.pre_join_tests.drs_discovery_test,
        &facts.pre_join_tests.ad_configuration_test,
        &facts.pre_join_tests.drs_connectivity_test,
        &facts.pre_join_tests.ad_connectivity_test,
    ]
}

/// True when `field` holds `code` on token boundaries (case-insensitive).
pub(super) fn field_cites_code(field: &Option<String>, code: &str) -> bool {
    field
        .as_deref()
        .is_some_and(|value| cites_visible_code(value, &code.to_ascii_lowercase()))
}

fn push_unique(list: &mut Vec<String>, code: &str) {
    if !list.iter().any(|existing| existing == code) {
        list.push(code.to_string());
    }
}

/// Match `codes` against the fields [`has_code`] reads.
pub(super) fn matched_has_code(facts: &DsregcmdFacts, codes: &[&str]) -> Vec<String> {
    let fields = has_code_fields(facts);
    let mut matched = Vec::new();
    for code in codes {
        if fields.iter().any(|field| field_cites_code(field, code)) {
            push_unique(&mut matched, code);
        }
    }
    matched
}

/// Match `(field, code)` pairs, for rules that read specific fields only.
pub(super) fn matched_in(pairs: &[(&Option<String>, &str)]) -> Vec<String> {
    let mut matched = Vec::new();
    for (field, code) in pairs {
        if field_cites_code(field, code) {
            push_unique(&mut matched, code);
        }
    }
    matched
}

/// Attach the token-bounded codes a rule matched to the diagnostic it built.
pub(super) fn coded(
    mut insight: DsregcmdDiagnosticInsight,
    codes: Vec<String>,
) -> DsregcmdDiagnosticInsight {
    insight.related_error_codes = codes;
    insight
}

pub(super) fn has_any_code(facts: &DsregcmdFacts, codes: &[&str]) -> bool {
    codes.iter().any(|code| has_code(facts, code))
}
/// Match a standalone decimal or lowercase hex Win32 code, including padded hex.
pub(super) fn contains_win32_code(aggregated: &str, decimal: u32) -> bool {
    let mut matches_code = code_token_matcher(aggregated);
    contains_code_token(aggregated, &decimal.to_string())
        || aggregated.match_indices("0x").any(|(start, prefix)| {
            let digits_start = start + prefix.len();
            let remaining = &aggregated[digits_start..];
            let length = remaining.bytes().take_while(u8::is_ascii_hexdigit).count();
            u32::from_str_radix(&remaining[..length], 16) == Ok(decimal)
                && matches_code(start, digits_start + length, true)
        })
}

pub(super) fn is_failure(field: &Option<String>) -> bool {
    field
        .as_deref()
        .map(|value| value.to_ascii_uppercase().contains("FAIL"))
        .unwrap_or(false)
}

pub(super) fn is_failure_text(field: &Option<String>) -> bool {
    field
        .as_deref()
        .map(|value| {
            let normalized = value.to_ascii_uppercase();
            normalized.contains("FAIL") || normalized.contains("ERROR")
        })
        .unwrap_or(false)
}

pub(super) fn render_phase_code_evidence(facts: &DsregcmdFacts, code: &str) -> String {
    let sources = [
        (
            "Token Acquisition Test",
            facts.pre_join_tests.token_acquisition_test.as_deref(),
        ),
        (
            "DRS Discovery Test",
            facts.pre_join_tests.drs_discovery_test.as_deref(),
        ),
        (
            "AD Configuration Test",
            facts.pre_join_tests.ad_configuration_test.as_deref(),
        ),
        (
            "DRS Connectivity Test",
            facts.pre_join_tests.drs_connectivity_test.as_deref(),
        ),
        (
            "AD Connectivity Test",
            facts.pre_join_tests.ad_connectivity_test.as_deref(),
        ),
    ];

    let code_lower = code.to_ascii_lowercase();
    for (label, value) in error_fields(facts).into_iter().chain(sources) {
        if let Some(value) = value {
            if cites_visible_code(value, &code_lower) {
                return format!("{label}: {value}");
            }
        }
    }

    format!("Code: {code}")
}

pub(super) fn push_test_failure(
    diagnostics: &mut Vec<DsregcmdDiagnosticInsight>,
    id: &str,
    category: &str,
    title: &str,
    field: &Option<String>,
    next_checks: Vec<String>,
    suggested_fixes: Vec<String>,
) {
    let Some(value) = field.as_deref() else {
        return;
    };

    if !value.to_ascii_uppercase().contains("FAIL") {
        return;
    }

    let mut evidence = vec![format!("Result: {value}")];
    if let Some(detail) = extract_bracket_detail(value) {
        evidence.push(format!("Detail: {detail}"));
    }

    diagnostics.push(issue(
        id,
        IntuneDiagnosticSeverity::Error,
        category,
        title,
        &format!("{title}."),
        evidence,
        next_checks,
        suggested_fixes,
    ));
}

fn extract_bracket_detail(value: &str) -> Option<String> {
    let start = value.find('[')?;
    let end = value[start + 1..].find(']')?;
    let detail = &value[start + 1..start + 1 + end];
    (!detail.trim().is_empty()).then(|| detail.trim().to_string())
}

// Diagnostic construction keeps explicit backend contract fields together.
#[allow(clippy::too_many_arguments)]
pub(super) fn issue(
    id: &str,
    severity: IntuneDiagnosticSeverity,
    category: &str,
    title: &str,
    summary: &str,
    evidence: Vec<String>,
    next_checks: Vec<String>,
    suggested_fixes: Vec<String>,
) -> DsregcmdDiagnosticInsight {
    DsregcmdDiagnosticInsight {
        id: id.to_string(),
        severity,
        category: category.to_string(),
        title: title.to_string(),
        summary: summary.to_string(),
        evidence,
        next_checks,
        suggested_fixes,
        related_error_codes: Vec::new(),
    }
}

pub(super) fn render_optional(label: &str, value: &Option<String>) -> String {
    match value {
        Some(value) => format!("{label}: {value}"),
        None => format!("{label}: (missing)"),
    }
}

pub(super) fn render_bool(label: &str, value: Option<bool>) -> String {
    match value {
        Some(true) => format!("{label}: YES"),
        Some(false) => format!("{label}: NO"),
        None => format!("{label}: (unknown)"),
    }
}

pub(super) fn contains_text(field: &Option<String>, needle: &str) -> bool {
    field
        .as_deref()
        .map(|value| {
            value
                .to_ascii_lowercase()
                .contains(&needle.to_ascii_lowercase())
        })
        .unwrap_or(false)
}

pub(super) fn equals_text(field: &Option<String>, expected: &str) -> bool {
    field
        .as_deref()
        .map(|value| value.eq_ignore_ascii_case(expected))
        .unwrap_or(false)
}

pub(super) fn is_missing(field: &Option<String>) -> bool {
    field.is_none()
}

#[cfg(test)]
mod timestamp_tests {
    use super::*;

    #[test]
    fn parses_windows_utc_and_rfc3339_inputs_as_the_same_instant() {
        let instant: Timestamp = "2025-03-09T12:00:00.123Z".parse().unwrap();
        for value in [
            "3/9/2025 12:00:00.123 UTC",
            "3/9/2025 12:00:00.12300000087 UTC",
            "2025-03-09 12:00:00.123 UTC",
            "2025-03-09T07:00:00.123-05:00",
        ] {
            assert_eq!(
                parse_dsregcmd_timestamp(value),
                Some(instant.into()),
                "{value}"
            );
        }
    }
    #[test]
    fn local_capture_time_selects_earlier_fold_and_rejects_gap() {
        let zone = TimeZone::get("America/New_York").expect("fixture zone");
        let fold = "2025-11-02T01:30:00".parse().unwrap();
        assert_eq!(
            local_timestamp(fold, &zone),
            Some("2025-11-02T05:30:00Z".parse().unwrap())
        );
        let gap = "2025-03-09T02:30:00".parse().unwrap();
        assert_eq!(local_timestamp(gap, &zone), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_local_timestamp_retains_transition_endpoints() {
        let zone = TimeZone::get("America/New_York").unwrap();
        for (wall, utc) in [
            ("2026-03-08T02:00:00", "2026-03-08T07:00:00Z"),
            ("2026-11-01T02:00:00", "2026-11-01T06:00:00Z"),
        ] {
            assert_eq!(
                local_timestamp(wall.parse().unwrap(), &zone),
                Some(utc.parse().unwrap())
            );
        }
    }
}
