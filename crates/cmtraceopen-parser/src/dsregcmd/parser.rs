use regex::Regex;

use crate::dsregcmd::models::DsregcmdFacts;
use crate::intune::apps::windows::common::{
    is_redaction_token, starts_redacted_field, wrapped_credential_value,
};
use std::sync::OnceLock;

fn field_line_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r"(?m)^[^\S\r\n]*([^\r\n:=][^\r\n:=]*?)[^\S\r\n]*[:=][^\S\r\n]*([^\r\n]*)\r?$")
            .expect("valid dsregcmd field regex")
    })
}

/// A named field or command after a blank ID starts a new redaction section.
/// Keep wrapped values and JSON together for the shared rules.
pub(super) fn blank_field_boundaries(input: &str) -> impl Iterator<Item = usize> + '_ {
    let mut offset = 0;
    let mut blank_id = false;
    input.split_inclusive('\n').filter_map(move |line| {
        let start = offset;
        offset += line.len();
        let row = line.trim();
        if row.is_empty() {
            return None;
        }
        let follows_blank = std::mem::take(&mut blank_id);
        if let Some(fields) = field_line_re().captures(row) {
            let blank = fields[2].trim().is_empty();
            let key = fields[1].trim();
            if (blank || follows_blank)
                && key.chars().all(|ch| {
                    ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '\t' | '-' | '_' | '.')
                })
            {
                let key = normalize_key(key);
                blank_id = blank && matches!(key.as_str(), "tenantid" | "deviceid");
                if follows_blank && apply_field(&mut DsregcmdFacts::default(), &key, "") {
                    return Some(start);
                }
            }
        }
        if !follows_blank {
            return None;
        }
        // Keep the shared field rules from masking the first word of prose.
        // Quoted values and GUIDs still need the preceding label for masking.
        let prose = row
            .split_once(char::is_whitespace)
            .is_some_and(|(word, _)| word.chars().all(char::is_alphabetic));
        (prose || bracketed_diagnostic(row) || starts_redacted_field(row)).then_some(start)
    })
}

fn bracketed_diagnostic(row: &str) -> bool {
    static DIAGNOSTIC: OnceLock<Regex> = OnceLock::new();
    let diagnostic = DIAGNOSTIC.get_or_init(|| {
        Regex::new(r"(?i)^\[\s*0x[0-9a-f]+(?:\s*/\s*0x[0-9a-f]+)*(?:\s*:[^\]]*)?\s*\](?:\s|$)")
            .expect("valid bracketed diagnostic regex")
    });
    diagnostic.is_match(row)
}

pub(super) fn id_token(row: &str) -> &str {
    [('"', '"'), ('\'', '\''), ('{', '}')]
        .into_iter()
        .find_map(|(open, close)| row.strip_prefix(open)?.strip_suffix(close))
        .unwrap_or(row)
        .trim()
}

fn single_id_token(row: &str) -> bool {
    let token = id_token(row);
    !token.is_empty() && !token.contains(char::is_whitespace)
}

fn wrapped_diagnostic(key: &str, row: &str) -> bool {
    match key {
        "usercontext" => row.eq_ignore_ascii_case("SYSTEM"),
        "httpstatus" => parse_u16(row).is_some_and(|status| (100..=599).contains(&status)),
        "devicecertificatevalidity" => row
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|s| s.split_once("--"))
            .is_some_and(|(from, to)| {
                super::derive::parse_dsregcmd_timestamp(from).is_some()
                    && super::derive::parse_dsregcmd_timestamp(to).is_some()
            }),
        "clienttime"
        | "azureadprtupdatetime"
        | "enterpriseprtupdatetime"
        | "enterpriseprtexpirytime"
        | "previousprtattempt"
        | "previousregistration" => super::derive::parse_dsregcmd_timestamp(row).is_some(),
        _ if key.ends_with("url") || key.ends_with("authority") || key == "endpointuri" => {
            static ENDPOINT: OnceLock<Regex> = OnceLock::new();
            ENDPOINT
                .get_or_init(|| {
                    Regex::new(r"(?i)^https?://[\w-]+(?:\.[\w-]+)*(?::[0-9]+)?(?:[/?#]\S*)?$")
                        .expect("valid service endpoint")
                })
                .is_match(row)
        }
        _ if boolean_field(&mut DsregcmdFacts::default(), key).is_some() => {
            parse_bool(row).is_some()
        }
        _ => {
            // For ordinary text fields keep the whole continuation, including
            // compound error codes. Never consume a sibling assignment or heading.
            if row.starts_with(['+', '|', '{']) || starts_redacted_field(row) {
                return false;
            }
            if let Some((label, _)) = row.split_once([':', '=']) {
                return matches!(
                    key,
                    "servermessage" | "servererrordescription" | "servererrorcode"
                ) && label
                    .get(..6)
                    .is_some_and(|s| s.eq_ignore_ascii_case("aadsts"))
                    && label[6..].parse::<u32>().is_ok();
            }
            true
        }
    }
}

fn is_identity_field(key: &str) -> bool {
    matches!(
        key,
        "domainname"
            | "devicename"
            | "tenantname"
            | "tenantid"
            | "deviceid"
            | "thumbprint"
            | "useridentity"
    )
}

fn wrapped_value(input: &str, start: usize, key: &str) -> Option<std::ops::Range<usize>> {
    let mut start = start;
    let mut lines = input.get(start..)?.split_inclusive('\n');
    let line = loop {
        let candidate = lines.next()?;
        if !candidate.trim().is_empty() {
            break candidate.trim_end_matches(['\r', '\n']);
        }
        start += candidate.len();
    };
    if !is_identity_field(key) {
        return wrapped_diagnostic(key, line.trim()).then_some(start..start + line.len());
    }
    let row = line.trim();
    let id = matches!(key, "tenantid" | "deviceid");
    if id && !single_id_token(row) {
        return None;
    }
    // Only GUID masks retain quotes. Exclude padding before id_token trims it.
    let mask = if id && row.starts_with(['\'', '"']) && !row.contains(char::is_whitespace) {
        id_token(row)
    } else {
        row
    };
    // Check both brackets because is_redaction_token trims arbitrary quotes.
    if mask.starts_with('[') && mask.ends_with(']') && is_redaction_token(mask) {
        return Some(start..start + line.len());
    }
    let braced_id = id && row.ends_with('}');
    if row.starts_with('[')
        && (key != "tenantname"
            || !line.starts_with([' ', '\t'])
            || !row.contains(']')
            || bracketed_diagnostic(row)
            || serde_json::from_str::<serde::de::IgnoredAny>(row).is_ok())
    {
        return None;
    }
    // A delimiter inside a tenant display name such as [Lab: North] is
    // part of the value. Outside the brackets it can introduce a new field.
    let mut depth = 0usize;
    for ch in row.chars() {
        match ch {
            '[' if key == "tenantname" => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            ':' | '=' if depth == 0 => return None,
            _ => {}
        }
    }
    if row.is_empty()
        || row.starts_with(['+', '|'])
        || (row.starts_with('{') && !braced_id)
        || starts_redacted_field(row)
    {
        return None;
    }
    if matches!(key, "domainname" | "devicename") {
        static DOMAIN: OnceLock<Regex> = OnceLock::new();
        let domain = DOMAIN.get_or_init(|| {
            Regex::new(r"^[\w-]+(?:\.[\w-]+)*\.?$").expect("valid wrapped domain regex")
        });
        if !domain.is_match(row) || !row.chars().any(char::is_alphanumeric) {
            return None;
        }
    }
    Some(start..start + line.len())
}

/// Preserve known field labels and the boolean values read by the parser.
/// Other text, including unrecognized values, still needs literal masking.
pub(super) fn status_structure_ranges(
    input: &str,
) -> impl Iterator<Item = std::ops::Range<usize>> + '_ {
    let labels = field_line_re().captures_iter(input).filter_map(|fields| {
        let label = fields.get(1)?;
        let name = label.as_str();
        if !name
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b' ' | b'\t' | b'-'))
        {
            return None;
        }
        let key = normalize_key(name);
        (key == "devicename" || apply_field(&mut DsregcmdFacts::default(), &key, ""))
            .then(|| label.range())
    });
    let booleans = status_fields(input, FieldUse::Facts).filter_map(move |(key, range)| {
        boolean_field(&mut DsregcmdFacts::default(), &key)?;
        parse_bool(&input[range.clone()]).map(|_| range)
    });
    labels.chain(booleans)
}

/// A credential payload is never promoted to a diagnostic. Identity-shaped
/// values still participate in masking repeated literals in free text.
enum FieldUse {
    Facts,
    Masking,
}

fn status_fields(
    input: &str,
    usage: FieldUse,
) -> impl Iterator<Item = (String, std::ops::Range<usize>)> + '_ {
    let mut consumed_until = 0;
    field_line_re()
        .captures_iter(input)
        .filter_map(move |fields| {
            let line = fields.get(0)?;
            if line.start() < consumed_until {
                return None;
            }
            let key = normalize_key(fields.get(1)?.as_str());
            let mut range = fields.get(2)?.range();
            if matches!(usage, FieldUse::Facts) {
                let previous = input[..line.start()]
                    .trim_end()
                    .rsplit('\n')
                    .next()
                    .unwrap_or_default()
                    .trim();
                if wrapped_credential_value(previous, line.as_str(), range.start - line.start()) {
                    return None;
                }
            }
            if range.is_empty() {
                if let Some(wrapped) = wrapped_value(input, line.end() + 1, &key) {
                    consumed_until = wrapped.end;
                    range = wrapped;
                }
            }
            let raw = &input[range.clone()];
            let start = range.start + (raw.len() - raw.trim_start().len());
            Some((key, start..start + raw.trim().len()))
        })
}

/// Keep source order for explicit field masking, including superseded values.
pub(super) fn status_identity_ranges(
    input: &str,
) -> impl Iterator<Item = (String, std::ops::Range<usize>)> + '_ {
    status_fields(input, FieldUse::Masking).filter(move |(key, range)| {
        let value = &input[range.clone()];
        match key.as_str() {
            "domainname" | "devicename" | "thumbprint" | "useridentity" | "tenantname" => {
                normalize_absent(value).is_some()
            }
            "tenantid" | "deviceid" => normalize_absent(value).is_some() && single_id_token(value),
            _ => false,
        }
    })
}

/// Parse `dsregcmd /status` text into its typed facts.
///
/// **Preserving, crate-internal.** The facts carry the tenant id, domains,
/// device id, thumbprint, user principal name and user SID exactly as the
/// capture printed them, so this is one of the two ways to get an unprojected
/// view out of a capture. It is not `pub`: the published way to read a capture
/// is [`analyze_text`](super::analyze_text) or
/// [`analyze_text_with_evidence`](super::analyze_text_with_evidence), which
/// project before returning (ADR-004 revision 1, Ruling 1).
pub(crate) fn parse_dsregcmd(input: &str) -> Result<DsregcmdFacts, String> {
    if input.trim().is_empty() {
        return Err("dsregcmd input was empty".to_string());
    }

    let mut facts = DsregcmdFacts::default();
    let mut recognized_fields = 0usize;

    for (key, range) in status_fields(input, FieldUse::Facts) {
        if apply_field(&mut facts, &key, &input[range]) {
            recognized_fields += 1;
        }
    }

    if recognized_fields == 0 {
        return Err("Input did not contain recognizable dsregcmd /status fields".to_string());
    }

    Ok(facts)
}

fn boolean_field<'a>(facts: &'a mut DsregcmdFacts, key: &str) -> Option<&'a mut Option<bool>> {
    Some(match key {
        "azureadjoined" => &mut facts.join_state.azure_ad_joined,
        "domainjoined" => &mut facts.join_state.domain_joined,
        "workplacejoined" => &mut facts.join_state.workplace_joined,
        "enterprisejoined" => &mut facts.join_state.enterprise_joined,
        "tpmprotected" => &mut facts.device_details.tpm_protected,
        "ngcset" => &mut facts.user_state.ngc_set,
        "wamdefaultset" => &mut facts.user_state.wam_default_set,
        "isdevicejoined" => &mut facts.user_state.is_device_joined,
        "isuserazuread" => &mut facts.user_state.is_user_azure_ad,
        "policyenabled" => &mut facts.user_state.policy_enabled,
        "postlogonenabled" => &mut facts.user_state.post_logon_enabled,
        "deviceeligible" => &mut facts.user_state.device_eligible,
        "sessionisnotremote" => &mut facts.user_state.session_is_not_remote,
        "azureadprt" => &mut facts.sso_state.azure_ad_prt,
        "enterpriseprt" => &mut facts.sso_state.enterprise_prt,
        "onpremtgt" => &mut facts.sso_state.on_prem_tgt,
        "cloudtgt" => &mut facts.sso_state.cloud_tgt,
        "adfsrefreshtoken" => &mut facts.sso_state.adfs_refresh_token,
        "adfsraisready" => &mut facts.sso_state.adfs_ra_is_ready,
        "aadrecoveryenabled" => &mut facts.post_join_diagnostics.aad_recovery_enabled,
        _ => return None,
    })
}

fn apply_field(facts: &mut DsregcmdFacts, key: &str, value: &str) -> bool {
    if let Some(slot) = boolean_field(facts, key) {
        *slot = parse_bool(value);
        return true;
    }
    match key {
        "tenantid" => set_string(&mut facts.tenant_details.tenant_id, value),
        "tenantname" => set_string(&mut facts.tenant_details.tenant_name, value),
        "domainname" => set_string(&mut facts.tenant_details.domain_name, value),
        "deviceid" => set_string(&mut facts.device_details.device_id, value),
        "thumbprint" => set_string(&mut facts.device_details.thumbprint, value),
        "devicecertificatevalidity" => {
            set_string(&mut facts.device_details.device_certificate_validity, value)
        }
        "keycontainerid" => set_string(&mut facts.device_details.key_container_id, value),
        "keyprovider" => set_string(&mut facts.device_details.key_provider, value),
        "deviceauthstatus" => set_string(&mut facts.device_details.device_auth_status, value),
        "mdmurl" => set_string(&mut facts.management_details.mdm_url, value),
        "mdmcomplianceurl" | "dmcomplianceurl" => {
            set_string(&mut facts.management_details.mdm_compliance_url, value)
        }
        "mdmtouurl" => set_string(&mut facts.management_details.mdm_tou_url, value),
        "settingsurl" => set_string(&mut facts.management_details.settings_url, value),
        "devicemanagementsrvver" => set_string(
            &mut facts.management_details.device_management_srv_ver,
            value,
        ),
        "devicemanagementsrvurl" => set_string(
            &mut facts.management_details.device_management_srv_url,
            value,
        ),
        "devicemanagementsrvid" => set_string(
            &mut facts.management_details.device_management_srv_id,
            value,
        ),
        "idp" => set_string(&mut facts.tenant_details.idp, value),
        "authcodeurl" => set_string(&mut facts.service_endpoints.auth_code_url, value),
        "accesstokenurl" => set_string(&mut facts.service_endpoints.access_token_url, value),
        "joinsrvversion" => set_string(&mut facts.service_endpoints.join_srv_version, value),
        "joinsrvurl" => set_string(&mut facts.service_endpoints.join_srv_url, value),
        "joinsrvid" => set_string(&mut facts.service_endpoints.join_srv_id, value),
        "keysrvversion" => set_string(&mut facts.service_endpoints.key_srv_version, value),
        "keysrvurl" => set_string(&mut facts.service_endpoints.key_srv_url, value),
        "keysrvid" => set_string(&mut facts.service_endpoints.key_srv_id, value),
        "webauthnsrvversion" => {
            set_string(&mut facts.service_endpoints.web_authn_srv_version, value)
        }
        "webauthnsrvurl" => set_string(&mut facts.service_endpoints.web_authn_srv_url, value),
        "webauthnsrvid" => set_string(&mut facts.service_endpoints.web_authn_srv_id, value),
        "ngckeyid" => set_string(&mut facts.user_state.ngc_key_id, value),
        "canreset" => set_string(&mut facts.user_state.can_reset, value),
        "wamdefaultauthority" => set_string(&mut facts.user_state.wam_default_authority, value),
        "wamdefaultid" => set_string(&mut facts.user_state.wam_default_id, value),
        "wamdefaultguid" => set_string(&mut facts.user_state.wam_default_guid, value),
        "azureadprtauthority" => set_string(&mut facts.sso_state.azure_ad_prt_authority, value),
        "azureadprtupdatetime" => set_string(&mut facts.sso_state.azure_ad_prt_update_time, value),
        "acquireprtdiagnostics" => set_string(&mut facts.sso_state.acquire_prt_diagnostics, value),
        "enterpriseprtupdatetime" => {
            set_string(&mut facts.sso_state.enterprise_prt_update_time, value)
        }
        "enterpriseprtexpirytime" => {
            set_string(&mut facts.sso_state.enterprise_prt_expiry_time, value)
        }
        "enterpriseprtauthority" => {
            set_string(&mut facts.sso_state.enterprise_prt_authority, value)
        }
        "kerbtoplevelnames" => set_string(&mut facts.sso_state.kerb_top_level_names, value),
        "previousprtattempt" => set_string(&mut facts.diagnostics.previous_prt_attempt, value),
        "attemptstatus" => set_string(&mut facts.diagnostics.attempt_status, value),
        "useridentity" => set_string(&mut facts.diagnostics.user_identity, value),
        "credentialtype" => set_string(&mut facts.diagnostics.credential_type, value),
        "correlationid" => set_string(&mut facts.diagnostics.correlation_id, value),
        "endpointuri" => set_string(&mut facts.diagnostics.endpoint_uri, value),
        "httpmethod" => set_string(&mut facts.diagnostics.http_method, value),
        "httperror" => set_string(&mut facts.diagnostics.http_error, value),
        "httpstatus" => {
            facts.diagnostics.http_status = parse_u16(value);
            true
        }
        "requestid" => set_string(&mut facts.diagnostics.request_id, value),
        "diagnosticsreference" => set_string(&mut facts.diagnostics.diagnostics_reference, value),
        "usercontext" => set_string(&mut facts.diagnostics.user_context, value),
        "clienttime" => set_string(&mut facts.diagnostics.client_time, value),
        "adconnectivitytest" => set_string(&mut facts.pre_join_tests.ad_connectivity_test, value),
        "adconfigurationtest" => set_string(&mut facts.pre_join_tests.ad_configuration_test, value),
        "drsdiscoverytest" => set_string(&mut facts.pre_join_tests.drs_discovery_test, value),
        "drsconnectivitytest" => set_string(&mut facts.pre_join_tests.drs_connectivity_test, value),
        "tokenacquisitiontest" => {
            set_string(&mut facts.pre_join_tests.token_acquisition_test, value)
        }
        "fallbacktosyncjoin" => set_string(&mut facts.pre_join_tests.fallback_to_sync_join, value),
        "previousregistration" => set_string(&mut facts.registration.previous_registration, value),
        "errorphase" => set_string(&mut facts.registration.error_phase, value),
        "certenrollment" => set_string(&mut facts.registration.cert_enrollment, value),
        "logoncerttemplateready" => {
            set_string(&mut facts.registration.logon_cert_template_ready, value)
        }
        "prereqresult" => set_string(&mut facts.registration.pre_req_result, value),
        "clienterrorcode" => set_string(&mut facts.registration.client_error_code, value),
        "servererrorcode" => set_string(&mut facts.registration.server_error_code, value),
        "servermessage" => set_string(&mut facts.registration.server_message, value),
        "servererrordescription" => {
            set_string(&mut facts.registration.server_error_description, value)
        }
        "keysigntest" => set_string(&mut facts.post_join_diagnostics.key_sign_test, value),
        _ => false,
    }
}

fn normalize_key(key: &str) -> String {
    key.chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

fn normalize_absent(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed == "-" || trimmed.eq_ignore_ascii_case("n/a") {
        return None;
    }

    Some(trimmed)
}

fn set_string(slot: &mut Option<String>, value: &str) -> bool {
    *slot = normalize_absent(value).map(str::to_owned);
    true
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn parse_u16(value: &str) -> Option<u16> {
    value.trim().parse::<u16>().ok()
}

#[cfg(test)]
mod tests {
    use super::parse_dsregcmd;

    const SAMPLE: &str = r#"
+----------------------------------------------------------------------+
| Device State                                                         |
+----------------------------------------------------------------------+
 AzureAdJoined : YES
 DomainJoined = NO
 WorkplaceJoined : NO
 EnterpriseJoined : NO
 TenantId : 11111111-2222-3333-4444-555555555555
 DeviceId : abcdefab-1111-2222-3333-abcdefabcdef
 MdmUrl : https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc
 dmComplianceUrl : https://portal.manage.microsoft.com/Compliance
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
"#;

    #[test]
    fn parses_high_value_fields_and_fallback_names() {
        let facts = parse_dsregcmd(SAMPLE).expect("parse sample dsregcmd");

        assert_eq!(facts.join_state.azure_ad_joined, Some(true));
        assert_eq!(facts.join_state.domain_joined, Some(false));
        assert_eq!(
            facts.management_details.mdm_compliance_url.as_deref(),
            Some("https://portal.manage.microsoft.com/Compliance")
        );
        assert_eq!(facts.diagnostics.http_status, Some(401));
        assert_eq!(facts.diagnostics.user_context.as_deref(), Some("SYSTEM"));
        assert_eq!(facts.user_state.session_is_not_remote, Some(false));
        assert_eq!(
            facts.pre_join_tests.drs_discovery_test.as_deref(),
            Some("FAIL [0x801c0021]")
        );
        assert_eq!(
            facts.registration.client_error_code.as_deref(),
            Some("0x801c03f2")
        );
        assert_eq!(
            facts.post_join_diagnostics.key_sign_test.as_deref(),
            Some("PASSED")
        );
        assert_eq!(
            facts.post_join_diagnostics.aad_recovery_enabled,
            Some(false)
        );
    }

    #[test]
    fn rejects_non_dsregcmd_input() {
        let error = parse_dsregcmd("totally unrelated text").expect_err("expected parse error");
        assert!(error.to_string().contains("recognizable dsregcmd"));
    }

    #[test]
    fn treats_placeholder_values_as_absent() {
        let facts = parse_dsregcmd("MdmUrl : -\nTenantName : n/a\nAzureAdJoined : YES")
            .expect("parse placeholder sample");

        assert_eq!(facts.management_details.mdm_url, None);
        assert_eq!(facts.tenant_details.tenant_name, None);
        assert_eq!(facts.join_state.azure_ad_joined, Some(true));
    }
}
