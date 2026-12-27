import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { save } from "@tauri-apps/plugin-dialog";
import { invoke } from "@tauri-apps/api/core";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DsregcmdSidebar } from "./DsregcmdSidebar";
import { DsregcmdWorkspace } from "./DsregcmdWorkspace";
import { useDsregcmdStore } from "./dsregcmd-store";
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
    render(
      <>
        <DsregcmdSidebar />
        <DsregcmdWorkspace />
      </>,
    );

    fireEvent.click(screen.getByRole("link", { name: /Event logs/ }));

    expect(screen.getByRole("combobox", { name: "Channel:" })).toHaveValue("All");
    expect(screen.getByText("Severity:")).toBeInTheDocument();
    expect(screen.getByText("1 of 1 entries")).toBeInTheDocument();
    expect(screen.getAllByText("AAD Operational").length).toBeGreaterThan(0);
    expect(screen.getByText("PRT refresh failed")).toBeInTheDocument();
  });

  it.each([true, false])("restores focus on Back with sidebar visible=%s", (sidebarVisible) => {
    seedReady();
    useDsregcmdStore.getState().setActiveTab("event-logs");
    render(
      <>
        {sidebarVisible && <DsregcmdSidebar />}
        <DsregcmdWorkspace />
      </>,
    );

    const back = screen.getByRole("button", { name: "Back to analysis" });
    back.focus();
    expect(back).toHaveFocus();
    const focus = vi.spyOn(HTMLElement.prototype, "focus");
    try {
      fireEvent.click(back, { detail: 0 });

      const target = sidebarVisible
        ? screen.getByRole("link", { name: /Event logs/ })
        : screen.getByRole("region", { name: /DSRegCmd analysis/i });
      expect(target).toHaveFocus();
      expect(target).toBeVisible();
      const call = focus.mock.contexts.lastIndexOf(target);
      expect(call).toBeGreaterThanOrEqual(0);
      expect(focus.mock.calls[call][0]?.preventScroll ?? false).toBe(!sidebarVisible);
    } finally {
      focus.mockRestore();
    }
  });

  it("exposes filtered positions and set size on the measured event list items", () => {
    const result = analysisResult();
    const events = result.eventLogAnalysis;
    if (!events?.liveQuery) {
      throw new Error("Expected the dsregcmd fixture to include a live event log query");
    }
    events.entries.push({ ...events.entries[0], id: 1, severity: "Warning", message: "PRT refresh delayed" });
    events.totalEntryCount = 2;
    events.warningEntryCount = 1;
    events.channelSummaries[0].entryCount = 2;
    events.channelSummaries[0].warningCount = 1;
    events.liveQuery.channels[0].entryCount = 2;
    useDsregcmdStore.getState().setResults("AzureAdJoined : YES", result, sourceContext());
    useDsregcmdStore.getState().setActiveTab("event-logs");
    render(<DsregcmdWorkspace />);

    const list = screen.getByRole("list", { name: "Event log entries" });
    const rows = within(list).getAllByRole("listitem");
    expect(rows).toHaveLength(2);
    rows.forEach((row, index) => {
      expect(row).toHaveAttribute("data-index", String(index));
      expect(row).toHaveAttribute("aria-posinset", String(index + 1));
      expect(row).toHaveAttribute("aria-setsize", "2");
      expect(within(row).getByRole("button", { name: /AAD Operational.*1098.*PRT refresh/i })).toBeVisible();
    });

    const severity = screen.getByRole("combobox", { name: "Severity:" });
    fireEvent.change(severity, { target: { value: "Warning" } });
    const remaining = within(list).getByRole("listitem");
    expect(remaining).toHaveTextContent("PRT refresh delayed");
    expect(remaining).toHaveAttribute("data-index", "0");
    expect(remaining).toHaveAttribute("aria-posinset", "1");
    expect(remaining).toHaveAttribute("aria-setsize", "1");
  });

  it("opens and closes a named event disclosure from the keyboard", () => {
    seedReady();
    useDsregcmdStore.getState().setActiveTab("event-logs");
    render(<DsregcmdWorkspace />);

    const toggle = screen.getByRole("button", { name: /AAD Operational.*1098.*PRT refresh failed/i });
    expect(toggle).toBeInstanceOf(HTMLButtonElement);
    expect(toggle.tabIndex).toBe(0);
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByText("Microsoft-Windows-AAD")).toBeNull();
    toggle.focus();
    expect(toggle).toHaveFocus();

    // JSDOM needs the native button's keyboard activation click supplied explicitly.
    expect(fireEvent.keyDown(toggle, { key: "Enter" })).toBe(true);
    fireEvent.click(toggle, { detail: 0 });
    fireEvent.keyUp(toggle, { key: "Enter" });
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByText("Microsoft-Windows-AAD")).toBeVisible();
    expect(toggle).toHaveFocus();

    expect(fireEvent.keyDown(toggle, { key: " " })).toBe(true);
    expect(fireEvent.keyUp(toggle, { key: " " })).toBe(true);
    fireEvent.click(toggle, { detail: 0 });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByText("Microsoft-Windows-AAD")).toBeNull();
    expect(toggle).toHaveFocus();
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
    vi.mocked(invoke).mockResolvedValueOnce(PROJECTED_STATUS);
    render(<DsregcmdWorkspace />);

    fireEvent.click(screen.getByRole("button", { name: "Copy status text" }));

    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    const copied = vi.mocked(writeText).mock.calls[0][0];
    expect(copied).not.toContain(CLEARTEXT_STATUS_UPN);
    expect(copied).toBe(PROJECTED_STATUS);
    expect(invoke).toHaveBeenCalledWith("redact_dsregcmd_status_text", {
      input: CLEARTEXT_STATUS,
    });
  });

  const identifier = "case865@example.invalid";
  const filename = `${identifier}.txt`;
  const path = `C:\\temp\\${filename}`;

  beforeEach(() => {
    vi.mocked(writeText).mockClear();
    vi.mocked(invoke).mockClear();
  });

  function seedFileAnalysis() {
    useDsregcmdStore.getState().setResults(
      ` User Identity : ${identifier}`,
      analysisResult(false),
      {
        ...sourceContext("file"),
        source: { kind: "file", path },
        requestedPath: path,
        resolvedPath: path,
        evidenceFilePath: path,
        displayLabel: filename,
      },
    );
  }

  it("DSREG-008 keeps the source filename on the source card and out of summaries", async () => {
    seedFileAnalysis();
    render(
      <>
        <DsregcmdSidebar />
        <DsregcmdWorkspace />
      </>,
    );

    const source = within(screen.getByRole("navigation", { name: "Source and sections" }));
    expect(source.getByText(filename)).toBeVisible();
    const exportSection = document.getElementById("dsregcmd-section-export");
    if (!exportSection) throw new Error("Expected the dsregcmd Export section");
    fireEvent.click(within(exportSection).getByRole("button", { name: "Copy summary" }));

    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    const copied = vi.mocked(writeText).mock.calls[0][0];
    expect(copied).toMatch(/^Source: file\n/);
    expect(copied).toContain("Join type:");
    expect(copied).not.toContain(identifier);
    expect(screen.queryByText(`Source: ${filename}`, { exact: false })).not.toBeInTheDocument();
    for (const summary of screen.queryAllByText(/^Source: .*Join type:/)) {
      expect(summary.textContent).toBe(copied);
    }
  });

  it.each([
    { kind: "summary", defaultPath: "dsregcmd-summary.txt" },
    { kind: "JSON", defaultPath: "dsregcmd-analysis.json" },
  ])("DSREG-009 cancels Save $kind when the analysis changes", async ({ kind, defaultPath }) => {
    seedFileAnalysis();
    let finishSave!: (destination: string) => void;
    vi.mocked(save).mockReturnValueOnce(new Promise<string>((resolve) => {
      finishSave = resolve;
    }));
    render(<DsregcmdWorkspace />);

    fireEvent.click(screen.getByRole("button", { name: `Save ${kind}...` }));
    expect(save).toHaveBeenLastCalledWith(expect.objectContaining({ defaultPath }));
    act(() => seedReady());
    await act(async () => {
      finishSave(`C:\\temp\\${defaultPath}`);
    });

    const writes = vi.mocked(invoke).mock.calls.filter(([command]) => command === "write_text_output_file");
    expect(writes).toHaveLength(0);
  });

  it.each([
    { switched: true, expected: "hides" },
    { switched: false, expected: "shows" },
  ])("DSREG-010 $expected a save dialog error when switched=$switched", async ({ switched }) => {
    seedFileAnalysis();
    const message = "Could not open the save dialog for case865@example.invalid.";
    let rejectSave!: (error: Error) => void;
    vi.mocked(save).mockClear().mockReturnValueOnce(new Promise<string>((_, reject) => {
      rejectSave = reject;
    }));
    render(<DsregcmdWorkspace />);

    fireEvent.click(screen.getByRole("button", { name: "Save summary..." }));
    expect(save).toHaveBeenCalledTimes(1);
    if (switched) act(() => seedReady());
    await act(async () => {
      rejectSave(new Error(message));
    });

    const writes = vi.mocked(invoke).mock.calls.filter(([command]) => command === "write_text_output_file");
    expect(writes).toHaveLength(0);
    if (switched) {
      expect(screen.queryByText(message)).not.toBeInTheDocument();
    } else {
      expect(screen.getByText(message)).toBeInTheDocument();
    }
  });

  it("DSREG-011 discards a pending status copy when the source changes", async () => {
    useDsregcmdStore
      .getState()
      .setResults(CLEARTEXT_STATUS, analysisResult(), sourceContext());
    let finishProjection!: (text: string) => void;
    vi.mocked(invoke).mockReturnValueOnce(new Promise<string>((resolve) => {
      finishProjection = resolve;
    }));
    render(<DsregcmdWorkspace />);

    fireEvent.click(screen.getByRole("button", { name: "Copy status text" }));
    expect(invoke).toHaveBeenCalledWith("redact_dsregcmd_status_text", {
      input: CLEARTEXT_STATUS,
    });
    act(() => seedFileAnalysis());
    await act(async () => {
      finishProjection(PROJECTED_STATUS);
    });

    expect(writeText).not.toHaveBeenCalled();
    expect(screen.queryByText(/dsregcmd status text to the clipboard/i)).not.toBeInTheDocument();
  });
});
