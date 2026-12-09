import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { invoke } from "@tauri-apps/api/core";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DsregcmdSidebar } from "./DsregcmdSidebar";
import { DsregcmdWorkspace } from "./DsregcmdWorkspace";
import { useDsregcmdStore } from "./dsregcmd-store";
import type {
  DsregcmdAnalysisResult,
  DsregcmdFacts,
  DsregcmdPolicyEvidenceValue,
  DsregcmdSourceContext,
  DsregcmdWhfbPolicyEvidence,
} from "./types";
import type { EventLogAnalysis, EventLogEntry } from "../../types/event-log";
import { useUiStore } from "../../stores/ui-store";

vi.mock("../../hooks/use-app-actions", () => ({
  useAppActions: () => ({
    openSourceFileDialog: vi.fn(),
    openSourceFolderDialog: vi.fn(),
    pasteDsregcmdSource: vi.fn(),
    captureDsregcmdSource: vi.fn(),
    commandState: { canRefresh: false },
    refreshActiveSource: vi.fn(),
  }),
}));

vi.mock("@tanstack/react-virtual", () => ({
  useVirtualizer: ({ count }: { count: number }) => ({
    getVirtualItems: () =>
      Array.from({ length: count }, (_, index) => ({
        index,
        key: index,
        start: index * 28,
        size: 28,
      })),
    getTotalSize: () => count * 28,
    measureElement: vi.fn(),
    scrollToIndex: vi.fn(),
  }),
}));

function policyValue(
  overrides: Partial<DsregcmdPolicyEvidenceValue> = {},
): DsregcmdPolicyEvidenceValue {
  return {
    displayValue: true,
    currentValue: true,
    providerValue: true,
    source: "windows_policy_machine",
    note: null,
    ...overrides,
  };
}

/** Synthetic values. The enrollment GUID is unbraced as Windows writes the
 * Enrollments subkey; the task GUID is braced, which the parser still matches. */
const MDM_URL = "https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc";
const MDM_COMPLIANCE_URL = "https://portal.manage.microsoft.com/?portalAction=Compliance";
const ENROLLMENT_GUID = "11111111-1111-1111-1111-111111111111";
const TASK_GUID = "{11111111-1111-1111-1111-111111111111}";

function fixtureFacts(): DsregcmdFacts {
  return {
    joinState: {
      azureAdJoined: true,
      domainJoined: true,
      workplaceJoined: null,
      enterpriseJoined: null,
    },
    deviceDetails: {
      deviceId: null,
      thumbprint: null,
      deviceCertificateValidity: null,
      keyContainerId: null,
      keyProvider: null,
      tpmProtected: null,
      deviceAuthStatus: "SUCCESS",
    },
    tenantDetails: {
      tenantId: null,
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
      sessionIsNotRemote: null,
    },
    ssoState: {
      azureAdPrt: true,
      azureAdPrtAuthority: null,
      azureAdPrtUpdateTime: null,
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
      userContext: null,
      clientTime: null,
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
    policyEnabled: policyValue(),
    postLogonEnabled: policyValue(),
    pinRecoveryEnabled: policyValue({ displayValue: false }),
    requireSecurityDevice: policyValue(),
    useCertificateForOnPremAuth: policyValue({ displayValue: false }),
    useCloudTrustForOnPremAuth: policyValue(),
    artifactPaths: ["HKLM\\SOFTWARE\\Policies\\Microsoft\\PassportForWork"],
  };
}

function eventLogAnalysis(): EventLogAnalysis {
  const entry: EventLogEntry = {
    id: 1,
    channel: "AadOperational",
    channelDisplay: "AAD Operational",
    provider: "Microsoft-Windows-AAD",
    eventId: 1098,
    severity: "Error",
    timestamp: "2026-01-15T12:00:00.000Z",
    computer: "PC01",
    message: "PRT refresh failed",
    correlationActivityId: null,
    sourceFile: "AAD.evtx",
  };
  return {
    sourceKind: "Bundle",
    entries: [entry],
    channelSummaries: [
      {
        channel: "AadOperational",
        channelDisplay: "AAD Operational",
        entryCount: 1,
        errorCount: 1,
        warningCount: 0,
        timestampBounds: null,
        sourceFile: "AAD.evtx",
      },
    ],
    correlationLinks: [],
    parsedFileCount: 1,
    totalEntryCount: 1,
    errorEntryCount: 1,
    warningEntryCount: 0,
    timestampBounds: null,
    liveQuery: {
      attemptedChannelCount: 2,
      successfulChannelCount: 1,
      channelsWithResultsCount: 1,
      failedChannelCount: 1,
      perChannelEntryLimit: 500,
      channels: [],
    },
  };
}

function analysisResult(): DsregcmdAnalysisResult {
  return {
    facts: fixtureFacts(),
    derived: {
      joinType: "HybridEntraIdJoined",
      joinTypeLabel: "Hybrid Entra ID joined",
      dominantPhase: "auth",
      phaseSummary: "Authentication is the current problem phase.",
      captureConfidence: "high",
      captureConfidenceReason: "Live capture includes dsregcmd and registry evidence.",
      mdmEnrolled: true,
      confirmedEnrollmentCount: 1,
      mdmUrlsPresent: true,
      missingMdm: false,
      complianceUrlPresent: true,
      missingComplianceUrl: false,
      azureAdPrtPresent: true,
      stalePrt: false,
      prtLastUpdate: null,
      prtReferenceTime: null,
      prtAgeHours: 1,
      tpmProtected: null,
      certificateValidFrom: null,
      certificateValidTo: null,
      certificateExpiringSoon: false,
      certificateDaysRemaining: 90,
      networkErrorCode: null,
      hasNetworkError: false,
      remoteSessionSystem: false,
    },
    diagnostics: [
      {
        id: "prt-stale",
        severity: "Warning",
        category: "SSO",
        title: "PRT may need a refresh",
        summary: "Primary Refresh Token age is approaching the stale threshold.",
        evidence: ["azureAdPrt=YES"],
        nextChecks: ["dsregcmd /status"],
        suggestedFixes: ["Sign out and sign in again"],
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
          upn: "user@contoso.com",
          providerId: "MS DM Server",
          enrollmentState: 1,
        },
      ],
    },
    activeEvidence: {
      connectivityTests: [
        {
          endpoint: "https://login.microsoftonline.com",
          reachable: true,
          statusCode: 200,
          latencyMs: 40,
          errorMessage: null,
          timestamp: "2026-01-15T12:00:00.000Z",
        },
      ],
      scpQuery: {
        scpFound: true,
        tenantDomain: "contoso.com",
        azureadId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        keywords: ["aADDomainName"],
        domainController: "dc01.contoso.com",
        error: null,
      },
    },
    // The task GUID confirms the enrollment, which is what makes
    // `mdmEnrolled: true` a value the parser can produce.
    scheduledTaskEvidence: { enterpriseMgmtGuids: [TASK_GUID] },
    eventLogAnalysis: eventLogAnalysis(),
  };
}

function sourceContext(): DsregcmdSourceContext {
  return {
    source: { kind: "file", path: "C:\\temp\\dsregcmd.txt" },
    requestedPath: "C:\\temp\\dsregcmd.txt",
    resolvedPath: "C:\\temp\\dsregcmd.txt",
    bundlePath: null,
    displayLabel: "dsregcmd.txt",
    evidenceFilePath: "C:\\temp\\dsregcmd.txt",
    rawLineCount: 40,
    rawCharCount: 800,
  };
}

/**
 * Seed an analysis in a state the parser can produce for the given MDM values:
 * URL presence follows the reported URLs, a registry-confirmed enrollment
 * carries its matching task GUID, and the registry negative on this joined
 * device carries its warning.
 */
function seedReady(
  mdmEnrolled: boolean | null = true,
  mdmUrlsPresent: boolean | null = true,
) {
  const result = analysisResult();
  const urls = mdmUrlsPresent === true;
  result.facts.managementDetails.mdmUrl = urls ? MDM_URL : null;
  result.facts.managementDetails.mdmComplianceUrl = urls ? MDM_COMPLIANCE_URL : null;
  result.derived.mdmUrlsPresent = urls ? true : null;
  result.derived.missingMdm = urls ? false : null;
  result.derived.complianceUrlPresent = urls ? true : null;
  result.derived.missingComplianceUrl = urls ? false : null;
  result.derived.mdmEnrolled = mdmEnrolled;
  result.derived.confirmedEnrollmentCount = mdmEnrolled === true ? 1 : null;
  if (mdmEnrolled === null) {
    result.enrollmentEvidence = null;
    result.scheduledTaskEvidence = null;
  } else if (mdmEnrolled === false) {
    result.enrollmentEvidence = { enrollmentCount: 0, enrollments: [] };
    result.scheduledTaskEvidence = null;
    result.diagnostics.push({
      id: "enrollment-missing-on-joined",
      severity: "Warning",
      category: "configuration",
      title: "No MDM enrollment found on a joined device",
      summary: "The device is Entra ID joined but has no enrollment entries in the registry.",
      evidence: ["EnrollmentCount: 0"],
      nextChecks: [],
      suggestedFixes: [],
      relatedErrorCodes: [],
    });
  } else if (!urls) {
    result.diagnostics.push({
      id: "mdm-confirmed-via-registry",
      severity: "Info",
      category: "configuration",
      title: "MDM enrollment confirmed via scheduled tasks and registry",
      summary: "The registry enrollment matches an EnterpriseMgmt scheduled task.",
      evidence: [],
      nextChecks: [],
      suggestedFixes: [],
      relatedErrorCodes: [],
    });
  }
  useDsregcmdStore
    .getState()
    .setResults("AzureAdJoined : YES", result, sourceContext());
}

afterEach(() => {
  cleanup();
  useDsregcmdStore.getState().clear();
});

beforeEach(() => {
  useUiStore.setState({ currentPlatform: "windows" });
  useDsregcmdStore.getState().clear();
});

/** Matches any button the removed header row used to carry, including the old "Capture" label and the toolbar's "Capture now". */
const NO_HEADER_BUTTONS = /^(Capture|Paste|Open (Text File|Evidence Folder))/;

describe("DsregcmdWorkspace fixtures", () => {
  it.each([
    { mdmEnrolled: false, mdmUrlsPresent: true, label: "Not enrolled" },
    { mdmEnrolled: null, mdmUrlsPresent: true, label: "Present" },
    { mdmEnrolled: true, mdmUrlsPresent: null, label: "Registry only" },
    { mdmEnrolled: null, mdmUrlsPresent: null, label: "Unknown" },
  ])(
    "shows $label on sidebar and MDM Signals card when mdmEnrolled is $mdmEnrolled and mdmUrlsPresent is $mdmUrlsPresent",
    ({ mdmEnrolled, mdmUrlsPresent, label }) => {
      seedReady(mdmEnrolled, mdmUrlsPresent);
      render(
        <>
          <DsregcmdSidebar />
          <DsregcmdWorkspace />
        </>,
      );

      const sidebarRow = screen.getByText("MDM visibility:").parentElement;
      expect(sidebarRow).toHaveTextContent(`MDM visibility: ${label}`);
      const factsCard = screen.getByText("MDM Signals").parentElement;
      expect(factsCard).toHaveTextContent(label);
    },
  );

  it("DSREG-003 shows health cards, issues overview, and sidebar findings", () => {
    seedReady();
    render(
      <>
        <DsregcmdSidebar />
        <DsregcmdWorkspace />
      </>,
    );

    expect(screen.getAllByText("Join Type").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Current Stage").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Capture Confidence").length).toBeGreaterThan(0);
    expect(screen.getByText("PRT State")).toBeInTheDocument();
    expect(screen.getByText("MDM Signals")).toBeInTheDocument();
    // Sidebar and facts panel must render the same MDM visibility label.
    const sidebarRow = screen.getByText("MDM visibility:").parentElement;
    expect(sidebarRow).toHaveTextContent("MDM visibility: Present");
    const factsCard = screen.getByText("MDM Signals").parentElement;
    expect(factsCard).toHaveTextContent("Present");
    expect(screen.getByText("NGC")).toBeInTheDocument();
    expect(screen.getAllByText("Certificate").length).toBeGreaterThan(0);
    expect(screen.getByText("90 days")).toBeInTheDocument();
    expect(screen.getByText("Issues Overview")).toBeInTheDocument();
    expect(screen.getByText("Evidence")).toBeInTheDocument();
    expect(screen.getByText("Next checks")).toBeInTheDocument();
    expect(screen.getByText("Suggested fixes")).toBeInTheDocument();
    expect(screen.getByText("Top Findings")).toBeInTheDocument();
    expect(screen.getAllByText("PRT may need a refresh").length).toBeGreaterThan(0);
  });

  it("DSREG-004 shows fact groups including Policy Evidence, timeline, and flows", () => {
    seedReady();
    render(<DsregcmdWorkspace />);

    expect(screen.getByText("Facts by Group")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Show not reported fields" }),
    ).toBeInTheDocument();
    expect(screen.getByText("Policy Evidence")).toBeInTheDocument();
    expect(screen.getByText("Join State")).toBeInTheDocument();
    expect(screen.getByText("Operating System")).toBeInTheDocument();
    expect(screen.getByText("Proxy Configuration")).toBeInTheDocument();
    expect(screen.getByText("Enrollment Status")).toBeInTheDocument();
    expect(screen.getByText("SCP Configuration")).toBeInTheDocument();
    expect(screen.getByText("Endpoint Connectivity")).toBeInTheDocument();
    expect(screen.getByText("Timeline")).toBeInTheDocument();
    expect(screen.getByText("Flows")).toBeInTheDocument();
  });

  it("DSREG-005 shows the Event Logs surface with channel and severity filters", () => {
    seedReady();
    render(<DsregcmdWorkspace />);

    fireEvent.click(screen.getByRole("button", { name: /Event Logs/ }));

    expect(screen.getByText("Channel:")).toBeInTheDocument();
    expect(screen.getByText("Severity:")).toBeInTheDocument();
    expect(screen.getByText("1 of 1 entries")).toBeInTheDocument();
    expect(screen.getAllByText("AAD Operational").length).toBeGreaterThan(0);
    expect(screen.getByText("PRT refresh failed")).toBeInTheDocument();
  });

  it("renders no workspace header row when results are loaded", () => {
    seedReady();
    render(<DsregcmdWorkspace />);

    expect(screen.queryByText("dsregcmd Workspace")).toBeNull();
    expect(screen.queryByRole("button", { name: NO_HEADER_BUTTONS })).toBeNull();
  });

  it("renders no workspace header row in the empty state", () => {
    useDsregcmdStore.getState().clear();
    render(<DsregcmdWorkspace />);

    expect(screen.queryByText("dsregcmd Workspace")).toBeNull();
    expect(screen.queryByRole("button", { name: NO_HEADER_BUTTONS })).toBeNull();
    expect(screen.getByText("No dsregcmd source loaded")).toBeInTheDocument();
  });

  it("DSREG-006 shows export controls for JSON, status, summary, and raw input", () => {
    seedReady();
    render(<DsregcmdWorkspace />);

    expect(screen.getByText("Export")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy JSON" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy status text" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy summary" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save JSON..." })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save summary..." })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Show raw input" })).toBeInTheDocument();
  });
  it("DSREG-007 sidebar top findings are severity-sorted", () => {
    const result = analysisResult();
    result.diagnostics = [
      {
        id: "info-finding",
        severity: "Info",
        category: "test",
        title: "Info finding",
        summary: "info summary",
        evidence: [],
        nextChecks: [],
        suggestedFixes: [],
        relatedErrorCodes: [],
      },
      {
        id: "error-finding",
        severity: "Error",
        category: "test",
        title: "Error finding",
        summary: "error summary",
        evidence: [],
        nextChecks: [],
        suggestedFixes: [],
        relatedErrorCodes: [],
      },
    ];
    useDsregcmdStore
      .getState()
      .setResults("AzureAdJoined : YES", result, sourceContext());
    render(<DsregcmdSidebar />);

    const titles = screen
      .getAllByText(/finding/)
      .map((element) => element.textContent ?? "");
    expect(titles.indexOf("Error finding")).toBeLessThan(
      titles.indexOf("Info finding"),
    );
  });
});

// ---------------------------------------------------------------------------
// Export boundary (issue #556)
// ---------------------------------------------------------------------------

/// The clipboard is one of the three egress points issue #556 names. The raw
/// `dsregcmd /status` text has no projected form upstream of the workspace, so
/// the copy path must ask the backend to project it; everything else the
/// workspace copies is already projected by the crate before it arrives.
const CLEARTEXT_STATUS = ` TenantId : 8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90
 DeviceId : 4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b
 Thumbprint : 8E1B0C4A5D6F70819A2B3C4D5E6F70819A2B3C4D
 User Identity : adele.vance@contoso.onmicrosoft.com
`;
const CLEARTEXT_STATUS_UPN = "adele.vance@contoso.onmicrosoft.com";
const PROJECTED_STATUS = ` TenantId : [tenant:2f1b8a6d5c4e3f20]
 DeviceId : [device:9c0f4b2a7e6d5c31]
 Thumbprint : [thumbprint:4d7a1e9b2c8f6035]
 User Identity : [upn:7b3e5a1c9f2d4806]
`;

describe("DsregcmdWorkspace export boundary", () => {
  it("DSREG-007 projects the raw status text before it reaches the clipboard", async () => {
    useDsregcmdStore
      .getState()
      .setResults(CLEARTEXT_STATUS, analysisResult(), sourceContext());
    vi.mocked(invoke).mockResolvedValue(PROJECTED_STATUS);
    render(<DsregcmdWorkspace />);

    fireEvent.click(screen.getByRole("button", { name: "Copy status text" }));

    await waitFor(() => expect(writeText).toHaveBeenCalled());
    const calls = vi.mocked(writeText).mock.calls;
    const copied = calls[calls.length - 1]?.[0] ?? "";
    expect(copied).not.toContain(CLEARTEXT_STATUS_UPN);
    expect(vi.mocked(invoke)).toHaveBeenCalledWith("redact_dsregcmd_status_text", {
      input: CLEARTEXT_STATUS,
    });
  });
});
