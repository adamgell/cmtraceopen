import { act, cleanup, fireEvent, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import { invoke } from "@tauri-apps/api/core";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DsregcmdSidebar } from "./DsregcmdSidebar";
import { DsregcmdWorkspace } from "./DsregcmdWorkspace";
import { useDsregcmdStore } from "./dsregcmd-store";
import { useDsregcmdDerived } from "./use-dsregcmd-derived";
import { tokens } from "@fluentui/react-components";
import { getThemeById } from "../../lib/themes";
import { buildDiagnostic } from "./dsregcmd-test-builders";
import { analysisResult, sourceContext } from "./dsregcmd-test-fixtures";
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
  if (!urls) {
    result.facts.managementDetails.mdmUrl = null;
    result.facts.managementDetails.mdmComplianceUrl = null;
  }
  result.derived.mdmUrlsPresent = urls ? true : null;
  result.derived.missingMdm = urls ? false : null;
  result.derived.complianceUrlPresent = urls ? true : null;
  result.derived.missingComplianceUrl = urls ? false : null;
  result.derived.mdmEnrolled = mdmEnrolled;
  result.derived.confirmedEnrollmentCount = mdmEnrolled === null ? null : Number(mdmEnrolled);
  if (mdmEnrolled === null) {
    result.enrollmentEvidence = null;
    result.scheduledTaskEvidence = null;
  } else if (mdmEnrolled === false) {
    result.enrollmentEvidence = { enrollmentCount: 0, enrollments: [] };
    result.scheduledTaskEvidence = { enterpriseMgmtGuids: [] };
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
    "shows $label on the MDM Signals card for enrollment $mdmEnrolled and URL presence $mdmUrlsPresent",
    ({ mdmEnrolled, mdmUrlsPresent, label }) => {
      seedReady(mdmEnrolled, mdmUrlsPresent);
      render(<DsregcmdWorkspace />);

      const factsCard = screen.getByText("MDM Signals").parentElement;
      expect(factsCard).toHaveTextContent(label);
    },
  );

  it("DSREG-003 shows health cards and the issues overview", () => {
    seedReady();
    render(<DsregcmdWorkspace />);

    expect(screen.getAllByText("Join Type").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Current Stage").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Capture Confidence").length).toBeGreaterThan(0);
    expect(screen.getByText("PRT State")).toBeInTheDocument();
    expect(screen.getByText("MDM Signals")).toBeInTheDocument();
    const factsCard = screen.getByText("MDM Signals").parentElement;
    expect(factsCard).toHaveTextContent("Present");
    expect(screen.getByText("NGC")).toBeInTheDocument();
    expect(screen.getAllByText("Certificate").length).toBeGreaterThan(0);
    expect(screen.getByText("90 days")).toBeInTheDocument();
    expect(screen.getByText("Issues Overview")).toBeInTheDocument();
    const stalePrtCard = screen.getAllByRole("article").find(
      (card) => within(card).queryByText("Azure AD PRT appears stale") !== null,
    );
    if (!stalePrtCard) {
      throw new Error("Expected an article for the stale Azure AD PRT finding");
    }
    const stalePrtContent = within(stalePrtCard);
    expect(stalePrtContent.getByText("Evidence")).toBeInTheDocument();
    expect(stalePrtContent.getByText("Next checks")).toBeInTheDocument();
    expect(stalePrtContent.getByText("Suggested fixes")).toBeInTheDocument();
  });

  it.each(["capture", "file"] as const)(
    "keeps the complete ordered Facts list for a %s",
    (kind) => {
      if (kind === "capture") {
        seedReady();
      } else {
        useDsregcmdStore.getState().setResults(
          "AzureAdJoined : YES",
          analysisResult(false),
          sourceContext("file"),
        );
      }

      const { factGroups } = renderHook(() => useDsregcmdDerived()).result.current;
      const bundleGroups = kind === "capture" ? [
        ["os-version", "Operating System"],
        ["proxy-config", "Proxy Configuration"],
        ["enrollment-status", "Enrollment Status"],
        ["enterprise-mgmt-tasks", "Enterprise Management Tasks"],
        ["endpoint-connectivity", "Endpoint Connectivity"],
        ["scp-config", "SCP Configuration"],
      ] : [];
      expect(factGroups.map(({ id, title }) => [id, title])).toEqual([
        ["join-state", "Join posture"],
        ["sso-prt", "PRT & session"],
        ["tenant-device", "Device authentication"],
        ["management", "Management"],
        ["policy-evidence", "NGC / WHfB"],
        ["phase-evidence", "Capture"],
        ["diagnostics", "Diagnostics and Errors"],
        ["prejoin-registration", "Pre-Join and Registration"],
        ["ngc-readiness", "Windows Hello and NGC"],
        ["service-endpoints", "Service Endpoints"],
        ...bundleGroups,
        ["source-details", "Source Details"],
      ]);
    },
  );

  it("DSREG-004 keeps all fact groups in reference order alongside timeline and flows", () => {
    seedReady();
    const { container } = render(<DsregcmdWorkspace />);
    const facts = within(container.querySelector<HTMLElement>('[data-dsregcmd-section="facts"]')!);
    expect(facts.getByRole("heading", { level: 2, name: "Facts" })).toBeVisible();
    expect(facts.getByText("raw dsregcmd values, grouped · reference only")).toBeVisible();
    expect(facts.getAllByRole("heading", { level: 3 }).map((h) => h.textContent)).toEqual([
      "Join posture", "PRT & session", "Device authentication", "Management", "NGC / WHfB",
      "Capture", "Diagnostics and Errors", "Pre-Join and Registration", "Windows Hello and NGC",
      "Service Endpoints", "Operating System", "Proxy Configuration", "Enrollment Status",
      "Enterprise Management Tasks", "Endpoint Connectivity", "SCP Configuration", "Source Details",
    ]);
    expect(facts.getByRole("button", { name: "Show not reported fields" })).toBeVisible();
    expect(facts.getByText("Operating System")).toBeInTheDocument();
    expect(facts.getByText("Proxy Configuration")).toBeInTheDocument();
    expect(facts.getByText("Enrollment Status")).toBeInTheDocument();
    expect(facts.getByText("SCP Configuration")).toBeInTheDocument();
    expect(facts.getByText("Endpoint Connectivity")).toBeInTheDocument();
    expect(screen.getByText("Timeline")).toBeInTheDocument();
    expect(screen.getByText("Flows")).toBeInTheDocument();
  });

  it.each(["high-contrast", "solarized-dark"] as const)(
    "highlights only cited missing identifiers in Facts under %s",
    (themeId) => {
      const previousTheme = useUiStore.getState().themeId;
      useUiStore.setState({ themeId });
      try {
        const result = analysisResult(false);
        result.facts.tenantDetails.tenantId = null;
        result.facts.deviceDetails.deviceId = null;
        result.diagnostics.push(
          buildDiagnostic({ id: "missing-tenant", severity: "Error", evidence: ["TenantId: (missing)"] }),
          buildDiagnostic({ id: "missing-deviceid", severity: "Error", evidence: ["DeviceId: (missing)"] }),
        );
        useDsregcmdStore.getState().setResults("AzureAdJoined : YES", result, sourceContext("file"));
        const { container } = render(<DsregcmdWorkspace />);
        const facts = within(container.querySelector<HTMLElement>('[data-dsregcmd-section="facts"]')!);
        expect(facts.queryByText("Tenant Id")).not.toBeInTheDocument();
        expect(facts.queryByText("Device Id")).not.toBeInTheDocument();
        fireEvent.click(facts.getByRole("button", { name: "Show not reported fields" }));
        const missing = (label: string) =>
          within(facts.getByText(label).parentElement!).getByText("Not reported");
        const warning = getThemeById(themeId).severityPalette.warning;
        for (const label of ["Tenant Id", "Device Id"]) {
          const value = missing(label);
          expect(value).toBeVisible();
          expect(value).toHaveAccessibleDescription("Cited as evidence (Error)");
          expect(value).toHaveStyle({ color: warning.text, backgroundColor: warning.background });
        }
        expect(missing("Thumbprint")).not.toHaveAccessibleDescription();
        expect(missing("Thumbprint").style.color).toBe(tokens.colorNeutralForeground3);
      } finally {
        act(() => useUiStore.setState({ themeId: previousTheme }));
      }
    },
  );

  it("filters missing OS facts across source changes while keeping reported zero and false visible", () => {
    const missing = analysisResult();
    missing.osVersion = {
      productName: null,
      displayVersion: null,
      currentBuild: null,
      ubr: null,
      editionId: null,
    };
    useDsregcmdStore.getState().setResults("first capture", missing, sourceContext());
    render(<DsregcmdWorkspace />);

    const osGroup = () => within(screen.getByText("Operating System").parentElement!.parentElement!);
    expect(osGroup().queryByText("UBR")).not.toBeInTheDocument();
    expect(osGroup().getByText(/All fields in this group were not reported/)).toBeInTheDocument();
    expect(osGroup().getByText("5 not reported fields hidden.")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Show not reported fields" }));
    expect(osGroup().getByText("UBR")).toBeInTheDocument();
    expect(osGroup().getAllByText(/^Not reported$/i)).toHaveLength(5);
    expect(osGroup().queryByText(/fields hidden/)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Hide not reported fields" }));
    expect(osGroup().queryByText("UBR")).not.toBeInTheDocument();

    const reported = analysisResult();
    reported.osVersion = { ...missing.osVersion, ubr: 0 };
    act(() => {
      useDsregcmdStore.getState().setResults("second capture", reported, sourceContext("file"));
    });

    expect(osGroup().getByText("UBR")).toBeInTheDocument();
    expect(osGroup().getByText("0")).toBeInTheDocument();
    expect(osGroup().getByText("4 not reported fields hidden.")).toBeInTheDocument();
    expect(osGroup().queryByText(/All fields in this group/)).not.toBeInTheDocument();
    expect(osGroup().queryByText("Product Name")).not.toBeInTheDocument();
    expect(screen.getByText("Proxy Enabled").parentElement).toHaveTextContent("No");
  });

  it("DSREG-005 shows the Event Logs surface with channel and severity filters", () => {
    seedReady();
    render(
      <>
        <DsregcmdSidebar />
        <DsregcmdWorkspace />
      </>,
    );

    fireEvent.click(screen.getByRole("link", { name: /Event logs/ }));

    expect(screen.getByText("Channel:")).toBeInTheDocument();
    expect(screen.getByText("Severity:")).toBeInTheDocument();
    expect(screen.getByText("1 of 1 entries")).toBeInTheDocument();
    expect(screen.getAllByText("AAD Operational").length).toBeGreaterThan(0);
    expect(screen.getByText("PRT refresh failed")).toBeInTheDocument();
  });

  it("renders no Analysis | Event Logs tab strip", () => {
    seedReady();
    render(<DsregcmdWorkspace />);

    expect(screen.queryByRole("button", { name: /^Analysis/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Event Logs/ })).toBeNull();
    expect(document.getElementById("dsregcmd-section-overview")).not.toBeNull();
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
