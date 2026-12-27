/**
 * Focused builder functions for each FactGroup produced by getFactGroups.
 * Extracted from dsregcmd-formatters.ts to keep that module under 1,000 lines.
 */

import type {
  DsregcmdAnalysisResult,
  DsregcmdSourceContext,
} from "./types";
import {
  type DisplayConfidenceAssessment,
  type DisplayPhaseAssessment,
  type FactGroup,
  type FactRow,
  type RawFactRow,
  enrollmentGuidKey,
  formatCertificateValidityRange,
  formatConfidenceLabel,
  formatDateTimeValue,
  formatHourDuration,
  formatPolicyEvidenceValue,
  formatRegistryArtifacts,
  formatValue,
  getMdmVisibilityLabel,
  getPolicyDisplayValue,
  getPolicyEvidenceSummary,
  getPolicyValueTone,
  hasEnrollmentMissingOnJoined,
  toneForBool,
  toneForCaptureConfidence,
  toneForDomainJoined,
  toneForEnterpriseJoined,
  toneForEnterprisePrt,
  toneForJoinType,
  toneForMdmVisibility,
  toneForNgcReadiness,
  toneForWorkplaceJoined,
  withNotReportedMetadata,
} from "./dsregcmd-formatters";

// ---------------------------------------------------------------------------
// NGC rows (returned as FactRow[] because the caller wraps them in a group)
// ---------------------------------------------------------------------------

export function buildNgcRows(
  result: DsregcmdAnalysisResult,
): FactRow[] {
  const { facts } = result;
  const policyEnabledDisplay = getPolicyDisplayValue(
    facts.userState.policyEnabled,
    result.policyEvidence.policyEnabled,
  );
  const postLogonEnabledDisplay = getPolicyDisplayValue(
    facts.userState.postLogonEnabled,
    result.policyEvidence.postLogonEnabled,
  );

  const ngcRows: RawFactRow[] = [
    {
      label: "NGC Set",
      evidenceKey: "NgcSet",
      value: facts.userState.ngcSet,
      tone: facts.userState.ngcSet ? "good" : "neutral",
    },
    {
      label: "Device Joined for NGC",
      value: facts.userState.isDeviceJoined,
      tone: facts.userState.isDeviceJoined ? "good" : "neutral",
    },
    {
      label: "User Azure AD",
      value: facts.userState.isUserAzureAd,
      tone: facts.userState.isUserAzureAd ? "good" : "neutral",
    },
    {
      label: "Policy Enabled",
      value: policyEnabledDisplay,
      tone: getPolicyValueTone(
        facts.userState.policyEnabled,
        result.policyEvidence.policyEnabled,
      ),
    },
    {
      label: "Post-Logon Enabled",
      value: postLogonEnabledDisplay,
      tone: getPolicyValueTone(
        facts.userState.postLogonEnabled,
        result.policyEvidence.postLogonEnabled,
      ),
    },
    {
      label: "Device Eligible",
      value: facts.userState.deviceEligible,
      tone: facts.userState.deviceEligible ? "good" : "neutral",
    },
    {
      label: "Session Is Not Remote",
      evidenceKey: "SessionIsNotRemote",
      value: facts.userState.sessionIsNotRemote,
      tone: facts.userState.sessionIsNotRemote ? "good" : "neutral",
    },
    {
      label: "PreReq Result",
      evidenceKey: "PreReqResult",
      value: facts.registration.preReqResult,
      tone: toneForNgcReadiness(result),
    },
  ];

  if (
    facts.registration.certEnrollment &&
    facts.registration.certEnrollment.toLowerCase() !== "none"
  ) {
    ngcRows.push({
      label: "Cert Enrollment",
      value: facts.registration.certEnrollment,
      tone: "neutral",
    });
  }

  if (facts.ssoState.adfsRefreshToken != null) {
    ngcRows.push({
      label: "ADFS Refresh Token",
      value: facts.ssoState.adfsRefreshToken,
      tone: facts.ssoState.adfsRefreshToken ? "good" : "neutral",
    });
  }

  if (facts.ssoState.adfsRaIsReady != null) {
    ngcRows.push({
      label: "ADFS RA Ready",
      value: facts.ssoState.adfsRaIsReady,
      tone: facts.ssoState.adfsRaIsReady ? "good" : "neutral",
    });
  }

  if (facts.registration.logonCertTemplateReady) {
    ngcRows.push({
      label: "Logon Cert Template",
      evidenceKey: "LogonCertTemplateReady",
      value: facts.registration.logonCertTemplateReady,
      tone: facts.registration.logonCertTemplateReady.includes("StateReady")
        ? "good"
        : "neutral",
    });
  }

  if (facts.postJoinDiagnostics.keySignTest != null) {
    ngcRows.push({
      label: "Key Sign Test",
      evidenceKey: "KeySignTest",
      value: facts.postJoinDiagnostics.keySignTest,
      tone: facts.postJoinDiagnostics.keySignTest === ""
        ? "neutral"
        : facts.postJoinDiagnostics.keySignTest.toLowerCase().includes("pass")
          ? "good"
          : "warn",
    });
  }

  if (facts.postJoinDiagnostics.aadRecoveryEnabled != null) {
    ngcRows.push({
      label: "AAD Recovery Enabled",
      evidenceKey: "AadRecoveryEnabled",
      value: facts.postJoinDiagnostics.aadRecoveryEnabled,
      tone: facts.postJoinDiagnostics.aadRecoveryEnabled ? "warn" : "good",
    });
  }

  return withNotReportedMetadata(ngcRows);
}

// ---------------------------------------------------------------------------
// Phase & Confidence evidence
// ---------------------------------------------------------------------------

export function buildPhaseEvidenceGroup(
  result: DsregcmdAnalysisResult,
  displayPhase: DisplayPhaseAssessment,
  displayConfidence: DisplayConfidenceAssessment,
): FactGroup {
  const { facts } = result;
  return {
    id: "phase-evidence",
    title: "Capture",
    caption:
      "Derived stage and evidence used to explain where the current problem appears to sit.",
    rows: withNotReportedMetadata([
      {
        label: "Dominant Phase",
        value: displayPhase.label,
        tone: displayPhase.tone,
      },
      {
        label: "Phase Summary",
        value: displayPhase.summary,
        tone: "neutral",
      },
      {
        label: "Capture Confidence",
        value: formatConfidenceLabel(displayConfidence.confidence),
        tone: toneForCaptureConfidence(displayConfidence.confidence),
      },
      {
        label: "Confidence Reason",
        value: displayConfidence.reason,
        tone: "neutral",
      },
      {
        label: "Error Phase",
        value: facts.registration.errorPhase,
      },
      {
        label: "Client Error",
        evidenceKey: "Client ErrorCode",
        value: facts.registration.clientErrorCode,
      },
      {
        label: "DRS Discovery",
        evidenceKey: "DRS Discovery Test",
        value: facts.preJoinTests.drsDiscoveryTest,
      },
      {
        label: "Token Acquisition",
        evidenceKey: "Token Acquisition Test",
        value: facts.preJoinTests.tokenAcquisitionTest,
      },
      {
        label: "Attempt Status",
        evidenceKey: "Attempt Status",
        value: facts.diagnostics.attemptStatus,
      },
      {
        label: "HTTP Status",
        evidenceKey: "HTTP Status",
        value: facts.diagnostics.httpStatus,
      },
      {
        label: "Endpoint URI",
        evidenceKey: "Endpoint URI",
        value: facts.diagnostics.endpointUri,
      },
      {
        label: "User Context",
        evidenceKey: "User Context",
        value: facts.diagnostics.userContext,
      },
    ]),
  };
}

// ---------------------------------------------------------------------------
// Join State
// ---------------------------------------------------------------------------

export function buildJoinStateGroup(
  result: DsregcmdAnalysisResult,
): FactGroup {
  const { facts, derived } = result;
  return {
    id: "join-state",
    title: "Join posture",
    caption: "Identity, join posture, and major derived signals.",
    rows: withNotReportedMetadata([
      {
        label: "Join Type",
        evidenceKey: "JoinType",
        value: derived.joinTypeLabel,
        tone: toneForJoinType(derived.joinType),
      },
      {
        label: "Azure AD Joined",
        evidenceKey: "AzureAdJoined",
        value: facts.joinState.azureAdJoined,
        tone: toneForBool(facts.joinState.azureAdJoined),
      },
      {
        label: "Domain Joined",
        evidenceKey: "DomainJoined",
        value: facts.joinState.domainJoined,
        tone: toneForDomainJoined(facts.joinState.domainJoined),
      },
      {
        label: "Workplace Joined",
        evidenceKey: "WorkplaceJoined",
        value: facts.joinState.workplaceJoined,
        tone: toneForWorkplaceJoined(facts.joinState.workplaceJoined),
      },
      {
        label: "Enterprise Joined",
        value: facts.joinState.enterpriseJoined,
        tone: toneForEnterpriseJoined(facts.joinState.enterpriseJoined),
      },
      {
        label: "Device Auth Status",
        evidenceKey: "DeviceAuthStatus",
        value: facts.deviceDetails.deviceAuthStatus,
        tone:
          facts.deviceDetails.deviceAuthStatus?.toUpperCase() === "SUCCESS"
            ? "good"
            : facts.deviceDetails.deviceAuthStatus
              ? "bad"
              : "neutral",
      },
    ]),
  };
}

// ---------------------------------------------------------------------------
// Tenant and Device
// ---------------------------------------------------------------------------

export function buildTenantDeviceGroup(
  result: DsregcmdAnalysisResult,
): FactGroup {
  const { facts, derived } = result;
  return {
    id: "tenant-device",
    title: "Device authentication",
    caption: "Core identifiers and certificate-related device details.",
    rows: withNotReportedMetadata([
      {
        label: "Tenant Id",
        evidenceKey: "TenantId",
        value: facts.tenantDetails.tenantId,
      },
      {
        label: "Tenant Name",
        value: facts.tenantDetails.tenantName,
      },
      {
        label: "Domain Name",
        value: facts.tenantDetails.domainName,
      },
      {
        label: "Device Id",
        evidenceKey: "DeviceId",
        value: facts.deviceDetails.deviceId,
      },
      {
        label: "Thumbprint",
        value: facts.deviceDetails.thumbprint,
      },
      {
        label: "TPM Protected",
        evidenceKey: "TpmProtected",
        value: facts.deviceDetails.tpmProtected,
        tone: toneForBool(facts.deviceDetails.tpmProtected),
      },
      {
        label: "Certificate Validity",
        evidenceKey: "DeviceCertificateValidity",
        value: formatCertificateValidityRange(
          facts.deviceDetails.deviceCertificateValidity,
          derived.certificateValidFrom,
          derived.certificateValidTo,
        ),
        tone: derived.certificateExpiringSoon ? "warn" : "neutral",
      },
    ]),
  };
}

// ---------------------------------------------------------------------------
// Management and MDM
// ---------------------------------------------------------------------------

export function buildManagementGroup(
  result: DsregcmdAnalysisResult,
): FactGroup {
  const { facts, derived } = result;
  return {
    id: "management",
    title: "Management",
    caption:
      "Management visibility and tenant-advertised endpoints. Missing values can be out of scope, unconfigured, or simply absent from this capture.",
    rows: withNotReportedMetadata([
      {
        label: "MDM Visibility",
        value: getMdmVisibilityLabel(derived),
        tone: toneForMdmVisibility(result),
      },
      {
        label: "MDM URL",
        evidenceKey: "MdmUrl",
        value: facts.managementDetails.mdmUrl,
        tone: derived.missingMdm ? "neutral" : "neutral",
      },
      {
        label: "Compliance URL",
        evidenceKey: "MdmComplianceUrl",
        value: facts.managementDetails.mdmComplianceUrl,
        tone: derived.missingComplianceUrl ? "neutral" : "neutral",
      },
      {
        label: "Settings URL",
        value: facts.managementDetails.settingsUrl,
      },
      {
        label: "DM Service URL",
        value: facts.managementDetails.deviceManagementSrvUrl,
      },
      {
        label: "DM Service ID",
        value: facts.managementDetails.deviceManagementSrvId,
      },
    ]),
  };
}

// ---------------------------------------------------------------------------
// SSO and PRT
// ---------------------------------------------------------------------------

export function buildSsoGroup(result: DsregcmdAnalysisResult): FactGroup {
  const { facts, derived } = result;
  return {
    id: "sso-prt",
    title: "PRT & session",
    caption: "Token presence, freshness, and user session indicators.",
    rows: withNotReportedMetadata([
      {
        label: "Azure AD PRT",
        evidenceKey: "AzureAdPrt",
        value: facts.ssoState.azureAdPrt,
        tone: toneForBool(facts.ssoState.azureAdPrt),
      },
      {
        label: "PRT Update Time",
        evidenceKey: "AzureAdPrtUpdateTime",
        value: formatDateTimeValue(facts.ssoState.azureAdPrtUpdateTime),
        tone: derived.stalePrt ? "warn" : "neutral",
      },
      {
        label: "PRT Age Hours",
        value: formatHourDuration(derived.prtAgeHours),
        tone: derived.stalePrt ? "warn" : "neutral",
      },
      {
        label: "Enterprise PRT",
        value: facts.ssoState.enterprisePrt,
        tone: toneForEnterprisePrt(facts.ssoState.enterprisePrt),
      },
      {
        label: "WAM Default Set",
        evidenceKey: "WamDefaultSet",
        value: facts.userState.wamDefaultSet,
        tone: toneForBool(facts.userState.wamDefaultSet),
      },
      {
        label: "User Context",
        evidenceKey: "User Context",
        value: facts.diagnostics.userContext,
        tone: derived.remoteSessionSystem ? "warn" : "neutral",
      },
    ]),
  };
}

// ---------------------------------------------------------------------------
// Diagnostics and Errors
// ---------------------------------------------------------------------------

export function buildDiagnosticsGroup(
  result: DsregcmdAnalysisResult,
): FactGroup {
  const { facts } = result;
  return {
    id: "diagnostics",
    title: "Diagnostics and Errors",
    caption: "Correlation, transport, and registration error fields.",
    rows: withNotReportedMetadata([
      {
        label: "Attempt Status",
        evidenceKey: "Attempt Status",
        value: facts.diagnostics.attemptStatus,
      },
      {
        label: "HTTP Error",
        evidenceKey: "HTTP Error",
        value: facts.diagnostics.httpError,
      },
      {
        label: "HTTP Status",
        evidenceKey: "HTTP Status",
        value: facts.diagnostics.httpStatus,
      },
      {
        label: "Endpoint URI",
        evidenceKey: "Endpoint URI",
        value: facts.diagnostics.endpointUri,
      },
      {
        label: "Correlation ID",
        value: facts.diagnostics.correlationId,
      },
      {
        label: "Request ID",
        value: facts.diagnostics.requestId,
      },
      {
        label: "Client Error",
        evidenceKey: "Client ErrorCode",
        value: facts.registration.clientErrorCode,
      },
      {
        label: "Server Error",
        evidenceKey: "Server ErrorCode",
        value: facts.registration.serverErrorCode,
      },
      {
        label: "Server Message",
        evidenceKey: "Server Message",
        value: facts.registration.serverMessage,
      },
    ]),
  };
}

// ---------------------------------------------------------------------------
// Pre-Join and Registration
// ---------------------------------------------------------------------------

export function buildPreJoinGroup(
  result: DsregcmdAnalysisResult,
): FactGroup {
  const { facts } = result;
  return {
    id: "prejoin-registration",
    title: "Pre-Join and Registration",
    caption: "Hybrid join readiness and registration workflow checks.",
    rows: withNotReportedMetadata([
      {
        label: "AD Connectivity",
        evidenceKey: "AD Connectivity Test",
        value: facts.preJoinTests.adConnectivityTest,
      },
      {
        label: "AD Configuration",
        evidenceKey: "AD Configuration Test",
        value: facts.preJoinTests.adConfigurationTest,
      },
      {
        label: "DRS Discovery",
        evidenceKey: "DRS Discovery Test",
        value: facts.preJoinTests.drsDiscoveryTest,
      },
      {
        label: "DRS Connectivity",
        evidenceKey: "DRS Connectivity Test",
        value: facts.preJoinTests.drsConnectivityTest,
      },
      {
        label: "Token Acquisition",
        evidenceKey: "Token Acquisition Test",
        value: facts.preJoinTests.tokenAcquisitionTest,
      },
      {
        label: "Fallback to Sync-Join",
        evidenceKey: "Fallback to Sync-Join",
        value: facts.preJoinTests.fallbackToSyncJoin,
      },
      {
        label: "Error Phase",
        value: facts.registration.errorPhase,
      },
      {
        label: "Logon Cert Template",
        evidenceKey: "LogonCertTemplateReady",
        value: facts.registration.logonCertTemplateReady,
      },
    ]),
  };
}

// ---------------------------------------------------------------------------
// Policy Evidence
// ---------------------------------------------------------------------------

export function buildPolicyEvidenceGroup(
  result: DsregcmdAnalysisResult,
): FactGroup {
  return {
    id: "policy-evidence",
    title: "NGC / WHfB",
    caption:
      "Registry-backed WHfB policy state used only when dsregcmd leaves policy fields unreported.",
    rows: withNotReportedMetadata([
      {
        label: "Policy Enabled Evidence",
        value: formatPolicyEvidenceValue(result.policyEvidence.policyEnabled),
        tone: toneForBool(result.policyEvidence.policyEnabled.displayValue),
      },
      {
        label: "Post-Logon Evidence",
        value: formatPolicyEvidenceValue(
          result.policyEvidence.postLogonEnabled,
        ),
        tone: toneForBool(
          result.policyEvidence.postLogonEnabled.displayValue,
        ),
      },
      {
        label: "PIN Recovery Policy",
        value: formatPolicyEvidenceValue(
          result.policyEvidence.pinRecoveryEnabled,
        ),
        tone: toneForBool(
          result.policyEvidence.pinRecoveryEnabled.displayValue,
        ),
      },
      {
        label: "Require Security Device",
        value: formatPolicyEvidenceValue(
          result.policyEvidence.requireSecurityDevice,
        ),
        tone: toneForBool(
          result.policyEvidence.requireSecurityDevice.displayValue,
        ),
      },
      {
        label: "Use Certificate Trust",
        value: formatPolicyEvidenceValue(
          result.policyEvidence.useCertificateForOnPremAuth,
        ),
        tone: toneForBool(
          result.policyEvidence.useCertificateForOnPremAuth.displayValue,
        ),
      },
      {
        label: "Use Cloud Trust",
        evidenceKey: "UseCloudTrustForOnPremAuth",
        value: formatPolicyEvidenceValue(
          result.policyEvidence.useCloudTrustForOnPremAuth,
        ),
        tone: toneForBool(
          result.policyEvidence.useCloudTrustForOnPremAuth.displayValue,
        ),
      },
      {
        label: "Evidence Status",
        value: getPolicyEvidenceSummary(result),
      },
      {
        label: "Registry Artifacts",
        value: formatRegistryArtifacts(result.policyEvidence.artifactPaths),
      },
    ]),
  };
}

// ---------------------------------------------------------------------------
// Service Endpoints
// ---------------------------------------------------------------------------

export function buildServiceEndpointsGroup(
  result: DsregcmdAnalysisResult,
): FactGroup {
  const { facts } = result;
  return {
    id: "service-endpoints",
    title: "Service Endpoints",
    caption: "Relevant identity and registration service URLs.",
    rows: withNotReportedMetadata([
      {
        label: "Join Server URL",
        value: facts.serviceEndpoints.joinSrvUrl,
      },
      {
        label: "Join Server ID",
        value: facts.serviceEndpoints.joinSrvId,
      },
      {
        label: "Key Server URL",
        value: facts.serviceEndpoints.keySrvUrl,
      },
      {
        label: "Auth Code URL",
        value: facts.serviceEndpoints.authCodeUrl,
      },
      {
        label: "Access Token URL",
        value: facts.serviceEndpoints.accessTokenUrl,
      },
      {
        label: "WebAuthn Service URL",
        value: facts.serviceEndpoints.webAuthnSrvUrl,
      },
    ]),
  };
}

// ---------------------------------------------------------------------------
// OS Version (conditional)
// ---------------------------------------------------------------------------

export function buildOsVersionGroup(
  result: DsregcmdAnalysisResult,
): FactGroup[] {
  if (!result.osVersion) {
    return [];
  }
  return [
    {
      id: "os-version",
      title: "Operating System",
      caption: "OS version details from the registry evidence.",
      rows: withNotReportedMetadata([
        {
          label: "Product Name",
          value: result.osVersion.productName,
        },
        {
          label: "Display Version",
          value: result.osVersion.displayVersion,
        },
        {
          label: "Current Build",
          evidenceKey: "CurrentBuild",
          value: result.osVersion.currentBuild,
        },
        {
          label: "UBR",
          value: result.osVersion.ubr,
        },
        {
          label: "Edition",
          value: result.osVersion.editionId,
        },
      ]),
    },
  ];
}

// ---------------------------------------------------------------------------
// Proxy Configuration (conditional)
// ---------------------------------------------------------------------------

export function buildProxyConfigGroup(
  result: DsregcmdAnalysisResult,
): FactGroup[] {
  if (!result.proxyEvidence) {
    return [];
  }
  return [
    {
      id: "proxy-config",
      title: "Proxy Configuration",
      caption: "Proxy settings that may affect connectivity to Entra ID endpoints.",
      rows: withNotReportedMetadata([
        {
          label: "Proxy Enabled",
          evidenceKey: "ProxyEnabled",
          value: result.proxyEvidence.proxyEnabled,
          tone: result.proxyEvidence.proxyEnabled === true
            ? ("warn" as const)
            : ("neutral" as const),
        },
        {
          label: "Proxy Server",
          evidenceKey: "ProxyServer",
          value: result.proxyEvidence.proxyServer,
        },
        {
          label: "Proxy Override",
          value: result.proxyEvidence.proxyOverride,
        },
        {
          label: "Auto Config URL",
          evidenceKey: "AutoConfigURL",
          value: result.proxyEvidence.autoConfigUrl,
        },
        {
          label: "WPAD Detected",
          value: result.proxyEvidence.wpadDetected ? "Yes" : "No",
          tone: result.proxyEvidence.wpadDetected
            ? ("warn" as const)
            : ("neutral" as const),
        },
      ]),
    },
  ];
}

// ---------------------------------------------------------------------------
// Enrollment Status (conditional)
// ---------------------------------------------------------------------------

export function buildEnrollmentStatusGroup(
  result: DsregcmdAnalysisResult,
): FactGroup[] {
  if (!result.enrollmentEvidence) {
    return [];
  }
  const confirmedCount = result.derived.confirmedEnrollmentCount;
  return [
    {
      id: "enrollment-status",
      title: "Enrollment Status",
      caption:
        "Distinct registry GUIDs and enrollments corroborated by matching EnterpriseMgmt tasks.",
      rows: withNotReportedMetadata([
        {
          // Use the same missing-enrollment warning as the MDM chip.
          label: "Distinct enrollment registry GUIDs",
          value: String(result.enrollmentEvidence.enrollmentCount),
          tone: hasEnrollmentMissingOnJoined(result)
            ? ("warn" as const)
            : ("neutral" as const),
        },
        {
          label: "Confirmed enrollments in this capture",
          value: confirmedCount,
          tone: (confirmedCount ?? 0) > 1 ? ("warn" as const) : ("neutral" as const),
        },
        ...(() => {
          // GUID identity ignores braces and case, as the parser compares it.
          const taskGuidSet = new Set(
            (result.scheduledTaskEvidence?.enterpriseMgmtGuids ?? []).map(
              enrollmentGuidKey,
            ),
          );
          const maskedEntryIndices = new Set(result.maskedTaskMatches?.flat());
          return result.enrollmentEvidence!.enrollments.map((e, i) => {
            const guidKey = enrollmentGuidKey(e.guid);
            const hasTaskMatch =
              maskedEntryIndices.has(i) ||
              (guidKey !== null && taskGuidSet.has(guidKey));
            return {
              label: `Registry entry ${i + 1}`,
              value: [
                e.guid ?? "(no GUID)",
                e.upn ?? "(no UPN)",
                e.providerId ?? "(no provider)",
                e.enrollmentState != null
                  ? `state=${e.enrollmentState}`
                  : "",
                hasTaskMatch ? "task-matched" : "",
              ]
                .filter(Boolean)
                .join(" — "),
            };
          });
        })(),
      ]),
    },
  ];
}

// ---------------------------------------------------------------------------
// Enterprise Management Tasks (conditional)
// ---------------------------------------------------------------------------

export function buildEnterpriseMgmtTasksGroup(
  result: DsregcmdAnalysisResult,
): FactGroup[] {
  const visibleGuids = result.scheduledTaskEvidence?.enterpriseMgmtGuids ?? [];
  const maskedMatches = result.maskedTaskMatches ?? [];
  const taskCount = visibleGuids.length + maskedMatches.length;
  if (taskCount === 0) {
    return [];
  }
  const unmatchedValue = result.enrollmentEvidence
    ? "No matching enrollment registry entry"
    : "Registry evidence unavailable";
  const enrollments = result.enrollmentEvidence?.enrollments ?? [];
  const enrollmentByGuid = new Map<
    string,
    (typeof enrollments)[number]
  >();
  for (const enrollment of enrollments) {
    const key = enrollmentGuidKey(enrollment.guid);
    if (key !== null && !enrollmentByGuid.has(key)) {
      enrollmentByGuid.set(key, enrollment);
    }
  }
  return [
    {
      id: "enterprise-mgmt-tasks",
      title: "Enterprise Management Tasks",
      caption:
        "Scheduled task GUIDs under \\Microsoft\\Windows\\EnterpriseMgmt and their registry matches when enrollment evidence is available.",
      rows: withNotReportedMetadata([
        {
          label: "Task GUID Count",
          value: String(taskCount),
        },
        ...visibleGuids.map((guid) => {
          const guidKey = enrollmentGuidKey(guid);
          const matchingEnrollment =
            guidKey === null ? undefined : enrollmentByGuid.get(guidKey);
          return {
            label: guid,
            value: matchingEnrollment
              ? `Registry match — ${matchingEnrollment.upn ?? "(no UPN)"} — state=${formatValue(matchingEnrollment.enrollmentState)}`
              : unmatchedValue,
            tone: "neutral" as const,
          };
        }),
        ...maskedMatches.map((matches, i) => {
          const entries = matches
            .filter((index) => Number.isInteger(index) && enrollments[index] != null)
            .map((index) => `entry ${index + 1}`);
          return {
            label: `Task ${visibleGuids.length + i + 1} (GUID hidden)`,
            value: entries.length
              ? `Registry match — ${entries.join(", ")}`
              : matches.length ? "Registry evidence unavailable" : unmatchedValue,
            tone: "neutral" as const,
          };
        }),
      ]),
    },
  ];
}

// ---------------------------------------------------------------------------
// Endpoint Connectivity (conditional)
// ---------------------------------------------------------------------------
function endpointHostname(endpoint: string): string {
  try {
    const hostname = new URL(endpoint).hostname;
    return hostname || endpoint;
  } catch {
    return endpoint;
  }
}


export function buildEndpointConnectivityGroup(
  result: DsregcmdAnalysisResult,
): FactGroup[] {
  if (!result.activeEvidence?.connectivityTests?.length) {
    return [];
  }
  return [
    {
      id: "endpoint-connectivity",
      title: "Endpoint Connectivity",
      caption: "Live reachability tests to required Microsoft Entra endpoints.",
      rows: result.activeEvidence.connectivityTests.map((test) => ({
        label: endpointHostname(test.endpoint),
        value: test.reachable
          ? `Reachable${test.statusCode ? ` (${test.statusCode})` : ""}${test.latencyMs != null ? ` — ${test.latencyMs}ms` : ""}`
          : `Unreachable${test.errorMessage ? ` — ${test.errorMessage}` : ""}`,
        tone: test.reachable
          ? test.latencyMs != null && test.latencyMs > 2000
            ? ("warn" as const)
            : ("good" as const)
          : ("bad" as const),
      })),
    },
  ];
}

// ---------------------------------------------------------------------------
// SCP Configuration (conditional)
// ---------------------------------------------------------------------------

export function buildScpConfigGroup(
  result: DsregcmdAnalysisResult,
): FactGroup[] {
  if (!result.activeEvidence?.scpQuery) {
    return [];
  }
  const { scpFound, error } = result.activeEvidence.scpQuery;
  const domainJoined = result.facts.joinState.domainJoined === true;
  // The parser diagnoses a keywordless SCP even when the query includes an error.
  const hasResult = scpFound || error == null ||
    (domainJoined && result.diagnostics.some((item) => item.id === "scp-not-found"));
  return [
    {
      id: "scp-config",
      title: "SCP Configuration",
      caption: "Service Connection Point query results from Active Directory.",
      rows: withNotReportedMetadata([
        {
          label: "SCP Found",
          value: hasResult ? scpFound : null,
          tone: scpFound ? "good" : hasResult && domainJoined ? "bad" : "neutral",
        },
        {
          label: "Tenant Domain",
          value: result.activeEvidence.scpQuery.tenantDomain,
        },
        {
          label: "Azure AD ID",
          value: result.activeEvidence.scpQuery.azureadId,
        },
        {
          label: "Domain Controller",
          value: result.activeEvidence.scpQuery.domainController,
        },
        ...(result.activeEvidence.scpQuery.error
          ? [
              {
                label: "Error",
                value: result.activeEvidence.scpQuery.error,
                tone: "warn" as const,
              },
            ]
          : []),
      ]),
    },
  ];
}

// ---------------------------------------------------------------------------
// Source Details
// ---------------------------------------------------------------------------

export function buildSourceDetailsGroup(
  sourceContext: DsregcmdSourceContext,
): FactGroup {
  return {
    id: "source-details",
    title: "Source Details",
    caption:
      "Where this dsregcmd analysis came from and how much text was processed.",
    rows: withNotReportedMetadata([
      { label: "Source", value: sourceContext.displayLabel },
      {
        label: "Resolved Path",
        value: sourceContext.resolvedPath,
      },
      {
        label: "Evidence File",
        value: sourceContext.evidenceFilePath,
      },
      { label: "Lines", value: String(sourceContext.rawLineCount) },
      { label: "Characters", value: String(sourceContext.rawCharCount) },
    ]),
  };
}
