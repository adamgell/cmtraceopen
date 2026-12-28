use std::collections::{HashMap, HashSet};

use crate::dsregcmd::models::{
    DsregcmdAnalysisResult, DsregcmdConnectivityResult, DsregcmdDiagnosticInsight, DsregcmdJoinType,
};
use crate::intune::apps::windows::ime::models::{
    EventLogChannel, EventLogSeverity, IntuneDiagnosticSeverity,
};

use super::derive::issue;

/// The bare `8-4-4-4-12` hex form of an enrollment GUID, accepting at most one
/// pair of surrounding braces; `None` when the value is not GUID-shaped.
///
/// Windows names the Enrollments subkeys and the EnterpriseMgmt task folders
/// with the unbraced GUID (the ESP corpus,
/// `tests/fixtures/esp/edge-cases.json`, has the same shape), while older
/// fixtures and hand-made bundles use braces, so both forms have to meet.
pub fn unbraced_guid(value: &str) -> Option<&str> {
    let bare = match value.strip_prefix('{') {
        Some(inner) => inner.strip_suffix('}')?,
        None => value,
    };
    let mut groups = bare.split('-');
    let shaped = [8, 4, 4, 4, 12].iter().all(|&len| {
        groups.next().is_some_and(|group| {
            group.len() == len && group.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    }) && groups.next().is_none();
    shaped.then_some(bare)
}

/// The case-folded identity of a valid enrollment GUID for matching.
pub(super) fn enrollment_guid_key(value: &str) -> Option<String> {
    unbraced_guid(value).map(str::to_ascii_lowercase)
}

/// GUIDs confirmed by an exact task match and a reconciled state of 1.
fn confirmed_enrollment_guids(result: &DsregcmdAnalysisResult) -> Option<HashSet<String>> {
    let enrollment = result.enrollment_evidence.as_ref()?;
    let tasks = result.scheduled_task_evidence.as_ref()?;
    let task_guids: HashSet<_> = tasks
        .enterprise_mgmt_guids
        .iter()
        .filter_map(|guid| enrollment_guid_key(guid))
        .collect();
    if task_guids.is_empty() && !tasks.enterprise_mgmt_guids.is_empty() {
        return None;
    }
    let mut states = HashMap::<String, bool>::new();
    for entry in &enrollment.enrollments {
        let (Some(guid), Some(state)) = (
            entry.guid.as_deref().and_then(enrollment_guid_key),
            entry.enrollment_state,
        ) else {
            continue;
        };
        if task_guids.contains(&guid) {
            let active = state == 1;
            states
                .entry(guid)
                .and_modify(|consistent| *consistent &= active)
                .or_insert(active);
        }
    }
    Some(
        states
            .into_iter()
            .filter_map(|(guid, active)| active.then_some(guid))
            .collect(),
    )
}

/// Derive the positive count and the MDM verdict from the captured evidence.
pub fn apply_enrollment_cross_reference(result: &mut DsregcmdAnalysisResult) {
    // A projected list no longer contains all task keys. Keep the verdict
    // derived from the complete set before masking.
    if !result.masked_task_matches.is_empty() {
        return;
    }
    let confirmed_count = confirmed_enrollment_guids(result)
        .map(|guids| u32::try_from(guids.len()).unwrap_or(u32::MAX));
    let registry_empty = result
        .enrollment_evidence
        .as_ref()
        .is_some_and(|enrollment| {
            enrollment.enrollment_count == 0 && enrollment.enrollments.is_empty()
        });
    let task_list_empty = result
        .scheduled_task_evidence
        .as_ref()
        .is_some_and(|tasks| tasks.enterprise_mgmt_guids.is_empty());

    result.derived.confirmed_enrollment_count = confirmed_count;
    result.derived.mdm_enrolled = if confirmed_count.is_some_and(|count| count > 0) {
        Some(true)
    } else {
        (registry_empty && task_list_empty).then_some(false)
    };
}

/// Extended diagnostics based on registry evidence collected in Phase 2.
pub fn build_extended_diagnostics(
    result: &DsregcmdAnalysisResult,
) -> Vec<DsregcmdDiagnosticInsight> {
    let mut diagnostics = Vec::new();

    if let Some(os) = result.os_version.as_ref() {
        let build_num = os
            .current_build
            .as_deref()
            .and_then(|b| b.parse::<u32>().ok());

        let cloud_trust_configured = result
            .policy_evidence
            .use_cloud_trust_for_on_prem_auth
            .display_value
            == Some(true);

        if let Some(build) = build_num {
            if build < 22000 && cloud_trust_configured {
                diagnostics.push(issue(
                    "os-build-below-cloud-trust",
                    IntuneDiagnosticSeverity::Warning,
                    "configuration",
                    "OS build is below the minimum required for cloud trust",
                    "Cloud trust for on-premises authentication requires Windows 11 (build 22000+), but this device is running an older build.",
                    vec![
                        format!("CurrentBuild: {build}"),
                        "UseCloudTrustForOnPremAuth: YES".to_string(),
                    ],
                    vec!["Upgrade the OS to Windows 11 or later to use cloud trust.".to_string()],
                    vec!["Upgrade the device OS or switch to certificate-based on-premises authentication.".to_string()],
                ));
            }

            if build < 19041 {
                diagnostics.push(issue(
                    "os-build-outdated",
                    IntuneDiagnosticSeverity::Info,
                    "configuration",
                    "OS build is older than Windows 10 version 2004",
                    "This device is running a build prior to 19041 (Windows 10 2004). Some modern device registration features may not be available.",
                    vec![format!("CurrentBuild: {build}")],
                    vec!["Confirm the OS version is still in support and meets tenant requirements.".to_string()],
                    Vec::new(),
                ));
            }
        }
    }

    if let Some(proxy) = result.proxy_evidence.as_ref() {
        let proxy_detected = proxy.proxy_enabled == Some(true)
            || proxy.proxy_server.is_some()
            || proxy.auto_config_url.is_some();

        if proxy_detected {
            diagnostics.push(issue(
                "proxy-configured",
                IntuneDiagnosticSeverity::Info,
                "network",
                "Proxy configuration detected",
                "The device has proxy settings configured, which can affect connectivity to Entra ID endpoints.",
                vec![
                    format!("ProxyEnabled: {}", proxy.proxy_enabled.map(|v| if v { "YES" } else { "NO" }).unwrap_or("(not set)")),
                    format!("ProxyServer: {}", proxy.proxy_server.as_deref().unwrap_or("(not set)")),
                    format!("AutoConfigURL: {}", proxy.auto_config_url.as_deref().unwrap_or("(not set)")),
                ],
                vec!["Confirm the proxy allows traffic to required Microsoft Entra endpoints.".to_string()],
                Vec::new(),
            ));
        }

        let has_join_failures = result
            .diagnostics
            .iter()
            .any(|d| d.severity == IntuneDiagnosticSeverity::Error);

        if proxy.wpad_detected && has_join_failures {
            diagnostics.push(issue(
                "proxy-wpad-with-join-failure",
                IntuneDiagnosticSeverity::Warning,
                "network",
                "WPAD proxy detected alongside join failures",
                "The device is using WPAD proxy auto-discovery, which can cause intermittent connectivity failures during device registration if the SYSTEM context cannot resolve the WPAD endpoint.",
                vec![
                    format!("AutoConfigURL: {}", proxy.auto_config_url.as_deref().unwrap_or("(wpad)")),
                ],
                vec![
                    "Verify the SYSTEM context can resolve the WPAD endpoint.".to_string(),
                    "Consider configuring explicit WinHTTP proxy for the machine context.".to_string(),
                ],
                vec!["Configure an explicit proxy or ensure WPAD resolves from the machine context.".to_string()],
            ));
        }
    }

    if let Some(enrollment) = result.enrollment_evidence.as_ref() {
        let is_joined = result.facts.join_state.azure_ad_joined == Some(true);

        // The warning is exactly the negative `mdm_enrolled` on a joined device:
        // no other input (URL presence, the count alone) enables or suppresses
        // it. Join state gates the warning only, never the negative itself.
        if result.derived.mdm_enrolled == Some(false) && is_joined {
            diagnostics.push(issue(
                "enrollment-missing-on-joined",
                IntuneDiagnosticSeverity::Warning,
                "configuration",
                "No MDM enrollment found on a joined device",
                "The device is Entra ID joined but has no enrollment entries in the registry, which may indicate MDM enrollment has not completed or was removed.",
                vec![format!("EnrollmentCount: {}", enrollment.enrollment_count)],
                vec![
                    "Check whether automatic MDM enrollment is configured for this tenant and user scope.".to_string(),
                    "Verify enrollment status in the Intune portal for this device.".to_string(),
                ],
                vec!["Trigger MDM enrollment or re-register the device.".to_string()],
            ));
        }

        if let Some(confirmed) = result
            .derived
            .confirmed_enrollment_count
            .filter(|count| *count > 1)
        {
            diagnostics.push(issue(
                "multiple-enrollments",
                IntuneDiagnosticSeverity::Info,
                "configuration",
                "Multiple MDM enrollments confirmed in the capture",
                "The capture corroborates more than one MDM enrollment through matching registry and EnterpriseMgmt task GUIDs.",
                vec![
                    format!("Confirmed enrollments in this capture: {confirmed}"),
                    format!("Distinct enrollment registry GUIDs: {}", enrollment.enrollment_count),
                ],
                vec!["Review the matching registry and task evidence to confirm that the enrollments are expected.".to_string()],
                Vec::new(),
            ));
        }
    }

    // MDM confirmed via registry cross-reference (no dsregcmd MDM URLs)
    let mdm_urls_absent = result.facts.management_details.mdm_url.is_none()
        && result.facts.management_details.mdm_compliance_url.is_none();
    if result.derived.mdm_enrolled == Some(true) && mdm_urls_absent {
        let mut evidence_lines = Vec::new();
        if let (Some(enrollment), Some(tasks), Some(mut confirmed)) = (
            &result.enrollment_evidence,
            &result.scheduled_task_evidence,
            confirmed_enrollment_guids(result),
        ) {
            for entry in &enrollment.enrollments {
                let matches = entry.enrollment_state == Some(1)
                    && entry
                        .guid
                        .as_deref()
                        .and_then(enrollment_guid_key)
                        .is_some_and(|guid| confirmed.remove(&guid));
                if matches {
                    let guid_display = entry.guid.as_deref().unwrap_or("(unknown)");
                    let upn_display = entry.upn.as_deref().unwrap_or("(no UPN)");
                    evidence_lines.push(format!(
                        "GUID: {} — UPN: {} — EnrollmentState: 1 — matched scheduled task",
                        guid_display, upn_display
                    ));
                }
            }
            evidence_lines.push(format!(
                "EnterpriseMgmt scheduled task GUIDs: {}",
                if tasks.enterprise_mgmt_guids.is_empty() {
                    "(none)".to_string()
                } else {
                    tasks.enterprise_mgmt_guids.join(", ")
                }
            ));
        }
        diagnostics.push(issue(
            "mdm-confirmed-via-registry",
            IntuneDiagnosticSeverity::Info,
            "configuration",
            "MDM enrollment confirmed via scheduled tasks and registry",
            "The dsregcmd output does not contain MDM URLs, but the device has active enrollment entries in the registry whose GUIDs match scheduled tasks under \\Microsoft\\Windows\\EnterpriseMgmt. This confirms the device is MDM-enrolled.",
            evidence_lines,
            vec![
                "The dsregcmd MDM URL fields are tenant-dependent and often absent on enrolled devices.".to_string(),
                "The registry cross-reference with scheduled tasks provides a definitive enrollment signal.".to_string(),
            ],
            Vec::new(),
        ));
    }

    diagnostics
}

pub(super) fn build_endpoint_diagnostics(
    result: &DsregcmdAnalysisResult,
    tests: &[DsregcmdConnectivityResult],
) -> Vec<DsregcmdDiagnosticInsight> {
    let mut diagnostics = Vec::new();

    let has_join_failures = result
        .diagnostics
        .iter()
        .any(|d| d.severity == IntuneDiagnosticSeverity::Error);

    for test in tests {
        if !test.reachable {
            let endpoint_lower = test.endpoint.to_ascii_lowercase();

            if endpoint_lower.contains("enterpriseregistration") && has_join_failures {
                diagnostics.push(issue(
                    "endpoint-unreachable-drs",
                    IntuneDiagnosticSeverity::Error,
                    "connectivity",
                    "DRS endpoint is unreachable and join is failing",
                    "The device cannot reach enterpriseregistration.windows.net, which is required for device registration.",
                    vec![
                        format!("Endpoint: {}", test.endpoint),
                        format!("Error: {}", test.error_message.as_deref().unwrap_or("(unknown)")),
                    ],
                    vec!["Restore network access to the DRS endpoint before retrying join.".to_string()],
                    vec!["Fix firewall, proxy, or DNS rules blocking the DRS endpoint.".to_string()],
                ));
            }

            if endpoint_lower.contains("login.microsoftonline.com")
                && !endpoint_lower.contains("device.login")
            {
                diagnostics.push(issue(
                    "endpoint-unreachable-login",
                    IntuneDiagnosticSeverity::Error,
                    "connectivity",
                    "Microsoft Entra login endpoint is unreachable",
                    "The device cannot reach login.microsoftonline.com, which is required for authentication.",
                    vec![
                        format!("Endpoint: {}", test.endpoint),
                        format!("Error: {}", test.error_message.as_deref().unwrap_or("(unknown)")),
                    ],
                    vec!["Restore connectivity to login.microsoftonline.com.".to_string()],
                    vec!["Fix network path to the Microsoft Entra login endpoint.".to_string()],
                ));
            }

            if endpoint_lower.contains("device.login") {
                diagnostics.push(issue(
                    "endpoint-unreachable-device-login",
                    IntuneDiagnosticSeverity::Error,
                    "connectivity",
                    "Device login endpoint is unreachable",
                    "The device cannot reach device.login.microsoftonline.com, which is needed for device code flows and conditional access.",
                    vec![
                        format!("Endpoint: {}", test.endpoint),
                        format!("Error: {}", test.error_message.as_deref().unwrap_or("(unknown)")),
                    ],
                    vec!["Restore connectivity to device.login.microsoftonline.com.".to_string()],
                    vec!["Fix network path to the device login endpoint.".to_string()],
                ));
            }

            let is_hybrid = result.derived.join_type == DsregcmdJoinType::HybridEntraIdJoined
                || result.facts.join_state.domain_joined == Some(true);

            if endpoint_lower.contains("autologon") && is_hybrid {
                diagnostics.push(issue(
                    "seamless-sso-unreachable",
                    IntuneDiagnosticSeverity::Warning,
                    "connectivity",
                    "Seamless SSO endpoint is unreachable on a hybrid device",
                    "The device cannot reach autologon.microsoftazuread-sso.com, which is used for seamless SSO on hybrid-joined devices.",
                    vec![
                        format!("Endpoint: {}", test.endpoint),
                        format!("Error: {}", test.error_message.as_deref().unwrap_or("(unknown)")),
                    ],
                    vec!["Check whether seamless SSO is configured and the endpoint is reachable.".to_string()],
                    Vec::new(),
                ));
            }
        }

        if let Some(latency) = test.latency_ms {
            if latency > 2000 {
                diagnostics.push(issue(
                    "endpoint-high-latency",
                    IntuneDiagnosticSeverity::Warning,
                    "connectivity",
                    "High latency detected to an authentication endpoint",
                    &format!(
                        "The connectivity test to {} completed but took {}ms, which exceeds the 2000ms threshold and may cause timeouts during registration.",
                        test.endpoint, latency
                    ),
                    vec![
                        format!("Endpoint: {}", test.endpoint),
                        format!("Latency: {}ms", latency),
                    ],
                    vec!["Investigate network path quality and proxy overhead for this endpoint.".to_string()],
                    Vec::new(),
                ));
            }
        }
    }

    diagnostics
}

/// Phase 3: Rules for active diagnostics (connectivity + SCP).
pub fn build_active_diagnostics_rules(
    result: &DsregcmdAnalysisResult,
) -> Vec<DsregcmdDiagnosticInsight> {
    let Some(active) = result.active_evidence.as_ref() else {
        return Vec::new();
    };
    let mut diagnostics = build_endpoint_diagnostics(result, &active.connectivity_tests);

    if let Some(scp) = active.scp_query.as_ref() {
        let is_domain_joined = result.facts.join_state.domain_joined == Some(true);

        // A query that found the SCP object but no keywords is a real
        // configuration signal, not a tooling failure: report it. Other query
        // errors (missing AD module, nltest/PowerShell failures) are coverage
        // gaps and must not be reported as SCP absence. The sentinel text is
        // produced by the single keywordless path in connectivity::query_scp.
        let scp_query_failed = scp
            .error
            .as_deref()
            .is_some_and(|error| !error.contains("no keywords"));
        if !scp.scp_found && is_domain_joined && !scp_query_failed {
            diagnostics.push(issue(
                "scp-not-found",
                IntuneDiagnosticSeverity::Error,
                "configuration",
                "Service Connection Point not found in Active Directory",
                "The device is domain-joined but no SCP was found for hybrid join configuration. This prevents automatic tenant discovery.",
                vec![
                    "SCP found: NO".to_string(),
                    format!("Error: {}", scp.error.as_deref().unwrap_or("(none)")),
                ],
                vec![
                    "Verify the SCP is configured in Active Directory for this forest.".to_string(),
                    "Check Azure AD Connect SCP configuration.".to_string(),
                ],
                vec!["Configure the SCP in Active Directory using Azure AD Connect or manually.".to_string()],
            ));
        }

        if scp.scp_found {
            let dsregcmd_tenant = result.facts.tenant_details.domain_name.as_deref();
            let scp_tenant = scp.tenant_domain.as_deref();

            if let (Some(dsregcmd_domain), Some(scp_domain)) = (dsregcmd_tenant, scp_tenant) {
                if !dsregcmd_domain.eq_ignore_ascii_case(scp_domain) {
                    diagnostics.push(issue(
                        "scp-tenant-mismatch-active",
                        IntuneDiagnosticSeverity::Error,
                        "configuration",
                        "SCP tenant domain does not match dsregcmd tenant",
                        "The SCP in Active Directory points to a different tenant than what dsregcmd reports. This can cause hybrid join to target the wrong tenant.",
                        vec![
                            format!("SCP tenant: {scp_domain}"),
                            format!("dsregcmd tenant: {dsregcmd_domain}"),
                        ],
                        vec!["Update the SCP to point to the correct verified tenant domain.".to_string()],
                        vec!["Correct the SCP tenant targeting in Active Directory.".to_string()],
                    ));
                }
            }
        }
    }

    diagnostics
}

/// Event conditions that depend on text subject to bundle redaction.
#[derive(PartialEq, Eq)]
pub(super) struct EventMatches {
    mentions_time_sync: bool,
    aad_error: bool,
}

pub(super) fn event_matches(
    channel_display: &str,
    message: &str,
    severity: Option<EventLogSeverity>,
) -> EventMatches {
    let channel = channel_display.to_ascii_lowercase();
    let mentions_time_sync = (channel.contains("time service") || channel.contains("system")) && {
        let message = message.to_ascii_lowercase();
        message.contains("time skew") || message.contains("time synchronization")
    };
    let aad_error = channel.contains("aad")
        && severity.is_some_and(|level| {
            level.is_error_or_warning() && !matches!(level, EventLogSeverity::Warning)
        });
    EventMatches {
        mentions_time_sync,
        aad_error,
    }
}

/// Phase 4: Rules based on event log evidence.
pub fn build_event_log_diagnostics(
    result: &DsregcmdAnalysisResult,
) -> Vec<DsregcmdDiagnosticInsight> {
    let mut diagnostics = Vec::new();

    let event_log = match result.event_log_analysis.as_ref() {
        Some(a) => a,
        None => return diagnostics,
    };

    let has_join_failures = result.diagnostics.iter().any(|d| {
        d.severity == IntuneDiagnosticSeverity::Error
            && (d.category == "authentication"
                || d.category == "join"
                || d.category == "configuration")
    });

    let has_tpm_errors = result.diagnostics.iter().any(|d| d.id.starts_with("tpm-"));

    // A time synchronization message alone establishes neither failure nor timing.
    let mut mentions_time_sync = false;
    let mut aad_errors = 0usize;
    for entry in &event_log.entries {
        let matches = event_matches(&entry.channel_display, &entry.message, Some(entry.severity));
        mentions_time_sync |= matches.mentions_time_sync;
        aad_errors += usize::from(matches.aad_error);
    }

    if mentions_time_sync && has_join_failures {
        diagnostics.push(issue(
            "event-log-time-skew",
            IntuneDiagnosticSeverity::Warning,
            "configuration",
            "Event logs mention time synchronization",
            "An event log message mentions time synchronization. Its timing relative to the join was not established.",
            vec!["A System or Time Service log message mentions time synchronization or time skew.".to_string()],
            vec![
                "Check device clock accuracy and NTP configuration.".to_string(),
                "Compare the event timestamp with any recorded join attempt.".to_string(),
            ],
            vec!["Correct the device clock if you confirm it is inaccurate.".to_string()],
        ));
    }

    if has_tpm_errors {
        if let Some(entry) = event_log.entries.iter().find(|entry| {
            entry.channel == EventLogChannel::CryptoDpapiOperational
                && matches!(
                    entry.severity,
                    EventLogSeverity::Error | EventLogSeverity::Critical
                )
        }) {
            diagnostics.push(issue(
                "event-log-dpapi-failure",
                IntuneDiagnosticSeverity::Warning,
                "configuration",
                "DPAPI operational log contains an error",
                "The capture also contains a TPM diagnostic. These observations do not establish what caused the DPAPI error.",
                vec![format!(
                    "Crypto DPAPI Operational event {} ({:?})",
                    entry.event_id, entry.severity
                )],
                vec!["Review the DPAPI event details to identify the affected operation.".to_string()],
                Vec::new(),
            ));
        }
    }

    if aad_errors > 0 {
        diagnostics.push(issue(
            "event-log-aad-errors",
            IntuneDiagnosticSeverity::Info,
            "authentication",
            "AAD operational event log errors present",
            &format!(
                "The AAD Operational event log contains {} error(s) that may provide additional context for authentication or join issues.",
                aad_errors
            ),
            vec![format!("AAD Operational error count: {aad_errors}")],
            vec!["Review the AAD Operational event log entries for additional diagnostic detail.".to_string()],
            Vec::new(),
        ));
    }

    diagnostics
}

#[cfg(test)]
mod tests {
    use super::{enrollment_guid_key, unbraced_guid};

    #[test]
    fn unbraced_guid_accepts_both_forms_and_rejects_other_shapes() {
        let bare = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
        assert_eq!(unbraced_guid(bare), Some(bare));
        assert_eq!(unbraced_guid(&format!("{{{bare}}}")), Some(bare));
        assert_eq!(
            unbraced_guid("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
            Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        );

        for not_a_guid in [
            "",
            "Context",
            "Status",
            "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
            "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
            "{{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}}",
            "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEE",
            "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEEE",
            "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE-0000",
            "GAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
            "AAAAAAAABBBBCCCCDDDDEEEEEEEEEEEE",
        ] {
            assert_eq!(unbraced_guid(not_a_guid), None, "{not_a_guid:?}");
        }
    }

    #[test]
    fn enrollment_guid_key_ignores_braces_and_case_only() {
        let key = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        for guid in [
            "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
            "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
        ] {
            assert_eq!(enrollment_guid_key(guid).as_deref(), Some(key));
        }
        assert_ne!(
            enrollment_guid_key("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEF").as_deref(),
            Some(key)
        );
        assert_eq!(enrollment_guid_key("Context"), None);
        assert_eq!(
            enrollment_guid_key("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"),
            None
        );
    }
}
