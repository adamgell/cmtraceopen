import { save } from "@tauri-apps/plugin-dialog";
import { deferred } from "../../test-utils/deferred";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { invoke } from "@tauri-apps/api/core";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DsregcmdSidebar } from "./DsregcmdSidebar";
import { DsregcmdWorkspace } from "./DsregcmdWorkspace";
import { useDsregcmdStore } from "./dsregcmd-store";
import { buildAnalysisResult } from "./dsregcmd-test-builders";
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
    expect(screen.getByRole("heading", { name: "Findings" })).toBeInTheDocument();
    expect(screen.getByText("4 · ranked by severity")).toBeInTheDocument();
    const stalePrtCard = screen.getAllByRole("article").find(
      (card) => within(card).queryByText("Azure AD PRT appears stale") !== null,
    );
    if (!stalePrtCard) {
      throw new Error("Expected an article for the stale Azure AD PRT finding");
    }
    const stalePrtContent = within(stalePrtCard);
    expect(stalePrtContent.getByText("Evidence")).toBeInTheDocument();
    const [prt, domain] = analysisResult().diagnostics;
    expect(stalePrtContent.getByText("rule: stale-prt")).toBeInTheDocument();
    for (const item of prt.evidence) expect(stalePrtCard).toHaveTextContent(item);
    expect(stalePrtCard).toHaveTextContent(`Next: ${prt.nextChecks[0]}`);
    const checks = stalePrtContent.getByRole("button", { name: "+1 more check" });
    expect(checks).toHaveAttribute("aria-expanded", "false");
    expect(stalePrtContent.queryByText(prt.nextChecks[1])).toBeNull();
    fireEvent.click(checks);
    expect(stalePrtContent.getByText(prt.nextChecks[1])).toBeVisible();
    const fixes = stalePrtContent.getByRole("button", { name: "Suggested fixes (1)" });
    expect(fixes).toHaveAttribute("aria-expanded", "false");
    expect(stalePrtContent.queryByText(prt.suggestedFixes[0])).toBeNull();
    fireEvent.click(fixes);
    expect(stalePrtContent.getByText(prt.suggestedFixes[0])).toBeVisible();
    fireEvent.click(fixes);
    expect(stalePrtContent.queryByText(prt.suggestedFixes[0])).toBeNull();
    const single = screen.getByText("rule: onprem-domain-joined").closest("article")!;
    expect(single).toHaveTextContent(domain.evidence[0]);
    expect(single).toHaveTextContent(domain.nextChecks[0]);
    expect(within(single).queryByText(/more checks?|Suggested fixes/)).toBeNull();
  });

  it("keeps focus at the evidence when the full strip fits after a resize", () => {
    const observers = new Set<() => void>();
    vi.stubGlobal("ResizeObserver", class {
      constructor(private readonly callback: () => void) {}
      observe() { observers.add(this.callback); }
      disconnect() { observers.delete(this.callback); }
    });
    try {
      seedReady();
      render(<DsregcmdWorkspace />);
      const card = within(screen.getByText("rule: stale-prt").closest("article")!);
      const item = card.getByText(/Client Time:/);
      const bounds = vi.spyOn(item, "getBoundingClientRect");
      const resize = () => act(() => { observers.forEach((callback) => callback()); });
      bounds.mockReturnValue(new DOMRect(0, 30, 100, 18));
      resize();
      const more = card.getByRole("button", { name: "+1 more" });
      more.focus();
      fireEvent.click(more);
      expect(more).toHaveAttribute("aria-expanded", "true");
      const strip = document.getElementById(more.getAttribute("aria-controls")!);
      bounds.mockReturnValue(new DOMRect(0, 18, 100, 18));
      resize();
      expect(more).not.toBeInTheDocument();
      expect(strip).toHaveFocus();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("ranks findings by severity without changing tied or source order", () => {
    seedReady(false, true);
    const source = useDsregcmdStore.getState().result!.diagnostics;
    const order = source.map((row) => row.id);
    render(<DsregcmdWorkspace />);
    expect(screen.getByText("5 · ranked by severity")).toBeInTheDocument();
    expect(screen.getAllByRole("article").map((card) =>
      within(card).getByText(/^rule: /).textContent,
    )).toEqual([order[0], order[4], ...order.slice(1, 4)].map((id) => `rule: ${id}`));
    expect(source.map((row) => row.id)).toEqual(order);
  });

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
    expect(screen.getByText("Operating System")).toBeInTheDocument();
    expect(screen.getByText("Proxy Configuration")).toBeInTheDocument();
    expect(screen.getByText("Enrollment Status")).toBeInTheDocument();
    expect(screen.getByText("SCP Configuration")).toBeInTheDocument();
    expect(screen.getByText("Endpoint Connectivity")).toBeInTheDocument();
    expect(screen.getByText("Timeline")).toBeInTheDocument();
    expect(screen.getByText("Flows")).toBeInTheDocument();
  });

  it("shows an empty timeline for a partial capture and neutral flows for unreported data", () => {
    useDsregcmdStore.getState().setResults("", buildAnalysisResult(), sourceContext());
    render(<DsregcmdWorkspace />);
    expect(screen.getByText(/No timeline-friendly timestamps/)).toBeVisible();
    for (const title of ["Join posture", "Device authentication"]) {
      const flows = within(document.querySelector<HTMLElement>('[data-dsregcmd-section="flows"]')!);
      expect(flows.getByText(title).parentElement).toHaveAttribute("data-tone", "neutral");
    }
  });

  it.each([
    ["SUCCESS", "good"], ["FAILED", "bad"],
  ])("keeps the device authentication flow accurate for %s", (status, tone) => {
    const result = analysisResult();
    result.facts.deviceDetails.deviceAuthStatus = status;
    useDsregcmdStore.getState().setResults("", result, sourceContext());
    render(<DsregcmdWorkspace />);
    const flows = within(document.querySelector<HTMLElement>('[data-dsregcmd-section="flows"]')!);
    expect(flows.getByText("Device authentication").parentElement).toHaveAttribute("data-tone", tone);
  });

  it("follows sidebar order and keeps help collapsed after the export actions", () => {
    seedReady();
    render(<DsregcmdWorkspace />);
    const help = screen.getByText("How to read this page").closest("details")!;
    expect(help.open).toBe(false);
    const order = ["Flows", "Timeline", "Export"].map((name) =>
      screen.getByRole("heading", { name }),
    );
    order.push(help);
    for (const [index, node] of order.slice(1).entries()) {
      expect(order[index].compareDocumentPosition(node) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    }
    fireEvent.click(screen.getByText("How to read this page"));
    expect(help.open).toBe(true);
    expect(within(help).getByText("When the capture may mislead")).toBeVisible();
    expect(within(help).getByText("What the health cards mean")).toBeVisible();
    expect(within(help).getByText("Suggested next step")).toBeVisible();
    expect(screen.getByText(/Missing fields are not proof/)).toBeVisible();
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
  beforeEach(() => {
    vi.mocked(invoke).mockReset();
    vi.mocked(writeText).mockReset();
    vi.mocked(save).mockReset();
  });

  it("requires a fresh opt-in to reveal each capture, even on a direct reload", () => {
    seedReady();
    render(<DsregcmdWorkspace />);
    const reveal = () => fireEvent.click(screen.getByRole("button", { name: "Show raw input" }));
    reveal();
    const raw = () => screen.getByRole("region", { name: "Raw input" });
    expect(raw()).toHaveTextContent("AzureAdJoined : YES");
    act(() => useDsregcmdStore.getState().setResults(CLEARTEXT_STATUS, analysisResult(), sourceContext()));
    expect(screen.queryByRole("region", { name: "Raw input" })).toBeNull();
    expect(screen.queryByText(/adele\.vance@contoso/)).toBeNull();
    reveal();
    for (const line of CLEARTEXT_STATUS.trim().split("\n")) {
      expect(raw()).toHaveTextContent(line.trim());
    }
    expect(writeText).not.toHaveBeenCalled();
    expect(save).not.toHaveBeenCalled();
    expect(invoke).not.toHaveBeenCalled();
  });

  it("reveals exact raw keys, including repeats, and focuses the first matching line", () => {
    const result = analysisResult();
    const [prt, domain] = result.diagnostics;
    const [update, time] = prt.evidence;
    const [domainLine] = domain.evidence;
    const raw = [
      `AzureAdJoined : ${domainLine}`,
      `  ${update.replace(":", " :")}`,
      "",
      `AzureAd${domainLine}`,
      time,
      update,
    ].join("\r\n");
    const load = () => useDsregcmdStore.getState().setResults(raw, result, sourceContext());
    load();
    render(<DsregcmdWorkspace />);
    const card = (title: string) => {
      const article = screen.getAllByRole("article").find((node) => within(node).queryByText(title));
      if (!article) throw new Error(`Missing finding ${title}`);
      return within(article);
    };
    const action = { name: "View raw lines" };
    expect(card(domain.title).queryByRole("button", action)).toBeNull();
    expect(screen.queryByRole("region", { name: "Raw input" })).toBeNull();
    const open = () => fireEvent.click(card(prt.title).getByRole("button", action));
    open();
    const panel = () => screen.getByRole("region", { name: "Raw input" });
    const rows = within(panel()).getAllByRole("listitem");
    expect(rows).toHaveLength(6);
    rows.forEach((row, index) => expect(row.firstElementChild?.textContent).toBe(String(index + 1)));
    expect(rows.filter((row) => row.querySelector("mark"))).toEqual([rows[1], rows[4], rows[5]]);
    expect(rows[1]).toHaveFocus();
    card(prt.title).getByRole("button", action).focus();
    open();
    expect(rows[1]).toHaveFocus();
    act(load);
    expect(screen.queryByRole("region", { name: "Raw input" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Show raw input" }));
    expect(panel().querySelector("mark")).toBeNull();
    expect(writeText).not.toHaveBeenCalled();
    expect(save).not.toHaveBeenCalled();
    expect(invoke).not.toHaveBeenCalled();
  });

  it("ignores a late projection after a newer capture has been copied", async () => {
    const old = deferred<string>();
    vi.mocked(invoke).mockReturnValueOnce(old.promise).mockResolvedValueOnce("AzureAdJoined : YES");
    useDsregcmdStore.getState().setResults(CLEARTEXT_STATUS, analysisResult(), sourceContext());
    render(<DsregcmdWorkspace />);
    const copy = () => fireEvent.click(screen.getByRole("button", { name: "Copy status text" }));
    copy();
    act(() => seedReady());
    copy();
    await waitFor(() => expect(writeText).toHaveBeenCalledWith("AzureAdJoined : YES"));
    await act(async () => old.resolve(PROJECTED_STATUS));
    expect(writeText).toHaveBeenCalledTimes(1);
  });

  it("does not copy a pending projection after Clear", async () => {
    const old = deferred<string>();
    vi.mocked(invoke).mockReturnValueOnce(old.promise);
    seedReady();
    render(<DsregcmdWorkspace />);
    fireEvent.click(screen.getByRole("button", { name: "Copy status text" }));
    act(() => useDsregcmdStore.getState().clear());
    await act(async () => old.resolve(PROJECTED_STATUS));
    expect(writeText).not.toHaveBeenCalled();
  });

  it.each(["Save JSON...", "Save summary..."])("drops a stale %s dialog but saves the current result", async (name) => {
    const dialog = deferred<string>();
    vi.mocked(save).mockReturnValueOnce(dialog.promise).mockResolvedValueOnce("current.txt");
    vi.mocked(invoke).mockResolvedValue(undefined);
    seedReady();
    render(<DsregcmdWorkspace />);
    const request = () => fireEvent.click(screen.getByRole("button", { name }));
    request();
    act(() => seedReady(false, false));
    await act(async () => dialog.resolve("old.txt"));
    expect(invoke).not.toHaveBeenCalled();
    request();
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      "write_text_output_file", { path: "current.txt", contents: expect.any(String) },
    ));
    expect(invoke).toHaveBeenCalledTimes(1);
  });

  it("keeps the local source label out of copied and saved summaries", async () => {
    const source = sourceContext("file");
    source.displayLabel = "private-owner-123.txt";
    useDsregcmdStore.getState().setResults("", analysisResult(), source);
    vi.mocked(save).mockResolvedValueOnce("summary.txt");
    vi.mocked(invoke).mockResolvedValue(undefined);
    render(<DsregcmdWorkspace />);
    fireEvent.click(screen.getByRole("button", { name: "Copy summary" }));
    fireEvent.click(screen.getByRole("button", { name: "Save summary..." }));
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      "write_text_output_file", { path: "summary.txt", contents: expect.any(String) },
    ));
    const summary = vi.mocked(writeText).mock.calls[0][0];
    expect(summary).not.toContain(source.displayLabel);
    expect(summary).toContain("Source: file");
    expect(invoke).toHaveBeenCalledWith(
      "write_text_output_file", { path: "summary.txt", contents: summary },
    );
  });

  it("removes the last capture's export confirmation on replacement", async () => {
    seedReady();
    render(<DsregcmdWorkspace />);
    fireEvent.click(screen.getByRole("button", { name: "Copy summary" }));
    const message = await screen.findByText(/Copied dsregcmd summary/);
    act(() => seedReady());
    expect(message).not.toBeInTheDocument();
  });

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
