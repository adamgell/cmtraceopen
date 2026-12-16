import type {
  DsregcmdAnalysisResult,
  DsregcmdFacts,
  DsregcmdPolicyEvidenceValue,
  DsregcmdSourceContext,
  DsregcmdWhfbPolicyEvidence,
} from "./types";
import type { EventLogAnalysis, EventLogEntry, EventLogLiveQueryChannelResult } from "../../types/event-log";
import { buildPolicyEvidence } from "./dsregcmd-test-builders";

/** Synthetic dsregcmd fixtures shared by the workspace and sidebar tests. */
const MDM_URL = "https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc";
const MDM_COMPLIANCE_URL = "https://portal.manage.microsoft.com/?portalAction=Compliance";
const ENROLLMENT_GUID = "11111111-1111-1111-1111-111111111111";
const TENANT_ID = "[tenant:fc846d1f1b86a9a3]";
const TENANT_DOMAIN = "[tenant:eeee7ceef56f88f3]";
const CLIENT_TIME = "2026-01-15T12:00:00Z";
const CAPTURED_AT = "2026-01-15T12:00:05.000Z";
const PRT_UPDATED_AT = "2026-01-15T06:00:00Z";
const JOIN_TYPE_LABEL = "Hybrid Entra ID Joined";
const BUNDLE_PATH = "C:\\temp\\cmtraceopen-dsregcmd-capture-11111111-2222-4333-8444-555555555555";

function machinePolicyValue(displayValue: boolean): DsregcmdPolicyEvidenceValue {
  return {
    displayValue,
    currentValue: null,
    providerValue: null,
    source: "windows_policy_machine",
    note: "Derived from the exported Windows machine policy hive.",
  };
}

function fixtureFacts(): DsregcmdFacts {
  return {
    joinState: {
      azureAdJoined: true,
      domainJoined: true,
      workplaceJoined: null,
      enterpriseJoined: null,
    },
    deviceDetails: {
      deviceId: "[device:eb2c6693f4bc2eb9]",
      thumbprint: null,
      deviceCertificateValidity: "[ 2025-04-15 12:00:00.000 UTC -- 2026-04-15 12:00:00.000 UTC ]",
      keyContainerId: null,
      keyProvider: null,
      tpmProtected: null,
      deviceAuthStatus: "SUCCESS",
    },
    tenantDetails: {
      tenantId: TENANT_ID,
      tenantName: null,
      domainName: null,
      idp: null,
    },
    managementDetails: {
      mdmUrl: MDM_URL,
      mdmComplianceUrl: MDM_COMPLIANCE_URL,
      mdmTouUrl: null,
      settingsUrl: null,
      deviceManagementSrvVer: null,
      deviceManagementSrvUrl: null,
      deviceManagementSrvId: null,
    },
    serviceEndpoints: {
      authCodeUrl: null,
      accessTokenUrl: null,
      joinSrvVersion: null,
      joinSrvUrl: null,
      joinSrvId: null,
      keySrvVersion: null,
      keySrvUrl: null,
      keySrvId: null,
      webAuthnSrvVersion: null,
      webAuthnSrvUrl: null,
      webAuthnSrvId: null,
    },
    userState: {
      ngcSet: true,
      ngcKeyId: null,
      canReset: null,
      wamDefaultSet: null,
      wamDefaultAuthority: null,
      wamDefaultId: null,
      wamDefaultGuid: null,
      isDeviceJoined: null,
      isUserAzureAd: null,
      policyEnabled: null,
      postLogonEnabled: null,
      deviceEligible: null,
      sessionIsNotRemote: true,
    },
    ssoState: {
      azureAdPrt: true,
      azureAdPrtAuthority: null,
      azureAdPrtUpdateTime: PRT_UPDATED_AT,
      acquirePrtDiagnostics: null,
      enterprisePrt: null,
      enterprisePrtUpdateTime: null,
      enterprisePrtExpiryTime: null,
      enterprisePrtAuthority: null,
      onPremTgt: null,
      cloudTgt: null,
      adfsRefreshToken: null,
      adfsRaIsReady: null,
      kerbTopLevelNames: null,
    },
    diagnostics: {
      previousPrtAttempt: null,
      attemptStatus: null,
      userIdentity: null,
      credentialType: null,
      correlationId: null,
      endpointUri: null,
      httpMethod: null,
      httpError: null,
      httpStatus: null,
      requestId: null,
      diagnosticsReference: null,
      userContext: "UN-ELEVATED User",
      clientTime: CLIENT_TIME,
    },
    preJoinTests: {
      adConnectivityTest: null,
      adConfigurationTest: null,
      drsDiscoveryTest: null,
      drsConnectivityTest: null,
      tokenAcquisitionTest: null,
      fallbackToSyncJoin: null,
    },
    registration: {
      previousRegistration: null,
      errorPhase: null,
      certEnrollment: null,
      logonCertTemplateReady: null,
      preReqResult: null,
      clientErrorCode: null,
      serverErrorCode: null,
      serverMessage: null,
      serverErrorDescription: null,
    },
    postJoinDiagnostics: {
      aadRecoveryEnabled: null,
      keySignTest: null,
    },
  };
}

function policyEvidence(): DsregcmdWhfbPolicyEvidence {
  return {
    policyEnabled: machinePolicyValue(true),
    postLogonEnabled: machinePolicyValue(true),
    pinRecoveryEnabled: machinePolicyValue(false),
    requireSecurityDevice: machinePolicyValue(true),
    useCertificateForOnPremAuth: machinePolicyValue(false),
    useCloudTrustForOnPremAuth: machinePolicyValue(true),
    artifactPaths: [`${BUNDLE_PATH}\\evidence\\registry\\hklm-policies.reg`],
  };
}

export function eventLogAnalysis(): EventLogAnalysis {
  const entry: EventLogEntry = {
    id: 0,
    channel: "AadOperational",
    channelDisplay: "AAD Operational",
    provider: "Microsoft-Windows-AAD",
    eventId: 1098,
    severity: "Error",
    timestamp: "2026-01-15T12:00:00.000Z",
    computer: "[host:f264980de1fb7097]",
    message: "PRT refresh failed",
    correlationActivityId: null,
    sourceFile: "live-event-log/Microsoft-Windows-AAD-Operational.evtx",
  };
  const channels: EventLogLiveQueryChannelResult[] = [
    {
      channel: entry.channel,
      channelDisplay: entry.channelDisplay,
      channelPath: "Microsoft-Windows-AAD/Operational",
      sourceFile: entry.sourceFile,
      status: "Success",
      entryCount: 1,
      errorMessage: null,
    },
    {
      channel: "UserDeviceRegistrationAdmin",
      channelDisplay: "User Device Reg",
      channelPath: "Microsoft-Windows-User Device Registration/Admin",
      sourceFile: "",
      status: "Failed",
      entryCount: 0,
      errorMessage: "Access denied",
    },
    ...([
      ["CryptoDpapiOperational", "Crypto DPAPI", "Microsoft-Windows-Crypto-DPAPI/Operational"],
      ["KerberosOperational", "Kerberos", "Microsoft-Windows-Kerberos/Operational"],
      ["SystemLog", "System", "System"],
    ] as const).map(([channel, channelDisplay, channelPath]) => ({
      channel,
      channelDisplay,
      channelPath,
      sourceFile: `live-event-log/${channelPath.replace("/", "-")}.evtx`,
      status: "Empty" as const,
      entryCount: 0,
      errorMessage: null,
    })),
  ];
  const timestampBounds = { firstTimestamp: entry.timestamp, lastTimestamp: entry.timestamp };
  return {
    sourceKind: "Live",
    entries: [entry],
    channelSummaries: [
      {
        channel: "AadOperational",
        channelDisplay: "AAD Operational",
        entryCount: 1,
        errorCount: 1,
        warningCount: 0,
        timestampBounds,
        sourceFile: entry.sourceFile,
      },
    ],
    correlationLinks: [],
    parsedFileCount: channels.length,
    totalEntryCount: 1,
    errorEntryCount: 1,
    warningEntryCount: 0,
    timestampBounds,
    liveQuery: {
      attemptedChannelCount: channels.length,
      successfulChannelCount: 4,
      channelsWithResultsCount: 1,
      failedChannelCount: 1,
      perChannelEntryLimit: 200,
      channels,
    },
  };
}

export function analysisResult(withBundleEvidence = true): DsregcmdAnalysisResult {
  const result: DsregcmdAnalysisResult = {
    facts: fixtureFacts(),
    derived: {
      joinType: "HybridEntraIdJoined",
      joinTypeLabel: JOIN_TYPE_LABEL,
      dominantPhase: "post_join",
      phaseSummary: "Current evidence points to a post-join token, session, or refresh problem.",
      captureConfidence: "high",
      captureConfidenceReason: "Capture looks recent and interactive, so user-scoped evidence should be trustworthy.",
      mdmEnrolled: true,
      confirmedEnrollmentCount: 1,
      mdmUrlsPresent: true,
      missingMdm: false,
      complianceUrlPresent: true,
      missingComplianceUrl: false,
      azureAdPrtPresent: true,
      stalePrt: true,
      prtLastUpdate: PRT_UPDATED_AT,
      prtReferenceTime: CLIENT_TIME,
      prtAgeHours: 6,
      tpmProtected: null,
      certificateValidFrom: "2025-04-15T12:00:00Z",
      certificateValidTo: "2026-04-15T12:00:00Z",
      certificateExpiringSoon: false,
      certificateDaysRemaining: 90,
      networkErrorCode: null,
      hasNetworkError: false,
      remoteSessionSystem: false,
    },
    diagnostics: [
      {
        id: "stale-prt",
        severity: "Warning",
        category: "dynamic",
        title: "Azure AD PRT appears stale",
        summary: "AzureAdPrtUpdateTime is older than the 4-hour threshold (6.0 hours).",
        evidence: [`AzureAdPrtUpdateTime: ${PRT_UPDATED_AT}`, `Client Time: ${CLIENT_TIME}`],
        nextChecks: [
          "Check whether token renewal is being blocked by sign-in, network, or device auth issues.",
          "Review the last PRT acquisition attempt and any AADSTS codes.",
        ],
        suggestedFixes: ["Refresh the user sign-in session after fixing the root cause."],
        relatedErrorCodes: [],
      },
      {
        id: "onprem-domain-joined",
        severity: "Info",
        category: "configuration",
        title: "Device is joined to on-premises Active Directory",
        summary: "DomainJoined is YES.",
        evidence: ["DomainJoined: YES"],
        nextChecks: ["Use this together with AzureAdJoined to understand whether the device is hybrid joined."],
        suggestedFixes: [],
        relatedErrorCodes: [],
      },
      {
        id: "join-type-hybrid",
        severity: "Info",
        category: "configuration",
        title: "Join type is " + JOIN_TYPE_LABEL,
        summary: "AzureAdJoined is YES and DomainJoined is YES.",
        evidence: ["JoinType: " + JOIN_TYPE_LABEL],
        nextChecks: ["Hybrid join scenarios depend on both AD connectivity and Entra registration health."],
        suggestedFixes: [],
        relatedErrorCodes: [],
      },
    ],
    policyEvidence: policyEvidence(),
    osVersion: {
      currentBuild: "26100",
      displayVersion: "24H2",
      productName: "Windows 11",
      ubr: 1,
      editionId: "Enterprise",
    },
    proxyEvidence: {
      proxyEnabled: false,
      proxyServer: null,
      proxyOverride: null,
      autoConfigUrl: null,
      wpadDetected: false,
    },
    enrollmentEvidence: {
      enrollmentCount: 1,
      enrollments: [
        {
          guid: ENROLLMENT_GUID,
          upn: "[upn:ecb5521e7522bf06]",
          providerId: "MS DM Server",
          enrollmentState: 1,
        },
      ],
    },
    activeEvidence: {
      connectivityTests: [
        "https://enterpriseregistration.windows.net",
        "https://login.microsoftonline.com",
        "https://device.login.microsoftonline.com",
        "https://autologon.microsoftazuread-sso.com",
      ].map((endpoint, index) => ({
        endpoint,
        reachable: true,
        statusCode: 200,
        latencyMs: 40,
        errorMessage: null,
        timestamp: `2026-01-15T12:00:0${index + 1}+00:00`,
      })),
      scpQuery: {
        scpFound: true,
        tenantDomain: TENANT_DOMAIN,
        azureadId: TENANT_ID,
        keywords: [`azureADName:${TENANT_DOMAIN}`, `azureADId:${TENANT_ID}`],
        domainController: `dc01.${TENANT_DOMAIN}`,
        error: null,
      },
    },
    scheduledTaskEvidence: { enterpriseMgmtGuids: [ENROLLMENT_GUID] },
    eventLogAnalysis: eventLogAnalysis(),
  };
  if (withBundleEvidence) {
    result.diagnostics.push({
      id: "event-log-aad-errors",
      severity: "Info",
      category: "authentication",
      title: "AAD operational event log errors present",
      summary: "The AAD Operational event log contains 1 error(s) that may provide additional context for authentication or join issues.",
      evidence: ["AAD Operational error count: 1"],
      nextChecks: ["Review the AAD Operational event log entries for additional diagnostic detail."],
      suggestedFixes: [],
      relatedErrorCodes: [],
    });
  } else {
    result.derived.mdmEnrolled = null;
    result.derived.confirmedEnrollmentCount = null;
    result.policyEvidence = buildPolicyEvidence();
    result.osVersion = null;
    result.proxyEvidence = null;
    result.enrollmentEvidence = null;
    result.activeEvidence = null;
    result.scheduledTaskEvidence = null;
    result.eventLogAnalysis = null;
  }
  return result;
}

export function sourceContext(kind: "capture" | "file" = "capture"): DsregcmdSourceContext {
  if (kind === "file") {
    const path = "C:\\temp\\dsregcmd.txt";
    return {
      source: { kind: "file", path },
      requestedPath: path,
      resolvedPath: path,
      bundlePath: null,
      displayLabel: "dsregcmd.txt",
      evidenceFilePath: path,
      rawLineCount: 40,
      rawCharCount: 800,
      capturedAt: null,
    };
  }
  const bundlePath = BUNDLE_PATH;
  const evidenceFilePath = `${bundlePath}\\evidence\\command-output\\dsregcmd-status.txt`;
  return {
    source: { kind: "capture" },
    requestedPath: null,
    resolvedPath: evidenceFilePath,
    bundlePath,
    displayLabel: "Live capture",
    evidenceFilePath,
    rawLineCount: 40,
    rawCharCount: 800,
    capturedAt: CAPTURED_AT,
  };
}
