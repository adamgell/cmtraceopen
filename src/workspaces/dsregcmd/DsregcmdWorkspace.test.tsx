import { act, cleanup, fireEvent, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import { save } from "@tauri-apps/plugin-dialog";
import { invoke } from "@tauri-apps/api/core";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { tokens } from "@fluentui/react-components";
import { afterEach, assert, beforeEach, describe, expect, it, vi } from "vitest";
import { DsregcmdSidebar } from "./DsregcmdSidebar";
import { DsregcmdWorkspace } from "./DsregcmdWorkspace";
import { useDsregcmdStore } from "./dsregcmd-store";
import { useDsregcmdDerived } from "./use-dsregcmd-derived";
import { buildDiagnostic } from "./dsregcmd-test-builders";
import { analysisResult, sourceContext } from "./dsregcmd-test-fixtures";
import { contrastRatio, readableOn } from "../../lib/color-contrast";
import { getThemeById } from "../../lib/themes";
import { useUiStore } from "../../stores/ui-store";

const commandState = vi.hoisted(() => ({ canRefresh: false, canOpenSources: true }));
const sourceActions = vi.hoisted(() => ({
  openSourceFileDialog: vi.fn().mockResolvedValue(undefined),
  openSourceFolderDialog: vi.fn().mockResolvedValue(undefined),
  pasteDsregcmdSource: vi.fn().mockResolvedValue(undefined),
  captureDsregcmdSource: vi.fn().mockResolvedValue(undefined),
}));

vi.mock("../../hooks/use-app-actions", () => ({
  useAppActions: () => ({
    ...sourceActions,
    commandState,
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

function withinFacts(container: HTMLElement) {
  const section = container.querySelector<HTMLElement>('[data-dsregcmd-section="facts"]');
  assert.isNotNull(section, "Expected the dsregcmd Facts section");
  return within(section);
}

afterEach(() => {
  cleanup();
  useDsregcmdStore.getState().clear();
});

beforeEach(() => {
  vi.clearAllMocks();
  useUiStore.setState({ currentPlatform: "windows" });
  useDsregcmdStore.getState().clear();
});

/** Matches any button the removed header row used to carry, including the old "Capture" label and the toolbar's "Capture now". */
const NO_HEADER_BUTTONS = /^(Capture|Paste|Open (Text File|Evidence Folder))/;

describe("DsregcmdWorkspace fixtures", () => {
  it.each([
    { mdmEnrolled: false, mdmUrlsPresent: true, label: "No enrollment (registry)", visibility: "Not enrolled" },
    { mdmEnrolled: null, mdmUrlsPresent: true, label: "URLs present", visibility: "Present" },
    { mdmEnrolled: true, mdmUrlsPresent: null, label: "Enrolled (registry)", visibility: "Registry only" },
    { mdmEnrolled: null, mdmUrlsPresent: null, label: "No URLs", visibility: "Unknown" },
  ])(
    "shows $label in the verdict and $visibility in the management flow",
    ({ mdmEnrolled, mdmUrlsPresent, label, visibility }) => {
      seedReady(mdmEnrolled, mdmUrlsPresent);
      render(<DsregcmdWorkspace />);

      const status = within(screen.getByRole("list", { name: "Status" }));
      expect(status.getByText("MDM").parentElement).toHaveTextContent(label);
      expect(screen.getByText(new RegExp(`MDM visibility is ${visibility} and`, "i"))).toBeVisible();
    },
  );

  it.each([
    { present: false, label: "Missing", icon: "Bad" },
    { present: null, label: "Not reported", icon: "Neutral" },
    { present: true, label: "Present · stale 6 h", icon: "Warn" },
  ])("keeps the PRT verdict tooltip consistent with $label despite an old update time", ({ present, label, icon }) => {
    const result = analysisResult();
    result.facts.ssoState.azureAdPrt = present;
    result.derived.azureAdPrtPresent = present;
    expect(result.derived.stalePrt).toBe(true);
    expect(result.derived.prtAgeHours).toBe(6);
    useDsregcmdStore.getState().setResults("Synthetic PRT capture", result, sourceContext());
    render(<DsregcmdWorkspace />);

    const status = within(screen.getByRole("list", { name: "Status" }));
    const chip = status.getByText("PRT").closest<HTMLElement>('[role="listitem"]');
    if (!chip) {
      throw new Error("Expected PRT to appear in a status list item");
    }
    expect(chip).toHaveTextContent(label);
    expect(within(chip).getByRole("img", { name: icon })).toBeVisible();
    const flow = screen.getByText("PRT and session").parentElement;
    assert.isNotNull(flow);
    expect(flow.style.borderLeftColor).toBe(chip.style.borderColor);
    const caption = chip.getAttribute("aria-description");
    expect(caption).toBeTruthy();
    if (present) {
      expect(chip.style.backgroundColor).toBe(tokens.colorPaletteYellowBackground1);
      expect(caption).toMatch(/stale.*6 hr/i);
    } else {
      expect(caption).not.toMatch(/stale|6 hr/i);
    }
  });

  it.each([
    { reference: true, age: "6 hr", verdict: /Present . stale 6 h$/ },
    { reference: false, age: "(unknown)", verdict: /Present$/ },
  ])("shows live PRT age $age from capture evidence at a later display time", ({ reference, age, verdict }) => {
    const result = analysisResult();
    if (!reference) {
      result.facts.diagnostics.clientTime = null;
      result.derived.prtReferenceTime = null;
      result.derived.prtAgeHours = null;
      result.derived.stalePrt = null;
      result.diagnostics = result.diagnostics.filter((item) => item.id !== "stale-prt");
    }
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(new Date("2026-01-15T14:00:00Z"));
      useDsregcmdStore.getState().setResults("Synthetic PRT capture", result, sourceContext("capture"));
      render(<DsregcmdWorkspace />);
      const status = within(screen.getByRole("list", { name: "Status" }));
      expect(status.getByText("PRT").parentElement).toHaveTextContent(verdict);
      expect(screen.getByText("PRT Age Hours").nextElementSibling?.textContent).toBe(age);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each(["solarized-dark", "light"] as const)("keeps the warning verdict subline readable in %s", (themeId) => {
    const previousTheme = useUiStore.getState().themeId;
    try {
      useUiStore.setState({ themeId });
      seedReady();
      render(<DsregcmdWorkspace />);

      const banner = screen.getByRole("region", { name: "Verdict" });
      expect(banner.style.backgroundColor).toBe(tokens.colorPaletteYellowBackground1);
      const subline = within(banner).getByText(/Capture confidence: High/);
      expect(subline).toHaveTextContent("0 errors · 1 warning · 3 info");
      const { fluentTheme } = getThemeById(themeId);
      const fill = fluentTheme.colorPaletteYellowBackground1;
      const preferred = fluentTheme.colorNeutralForeground2;
      const foreground = readableOn(fill, preferred, 4.5);
      expect(contrastRatio(foreground, fill)).toBeGreaterThanOrEqual(4.5);
      expect(subline).toHaveStyle({ color: foreground });
    } finally {
      cleanup();
      useUiStore.setState({ themeId: previousTheme });
    }
  });

  it("#862 preserves the PRT acronym in a qualified verdict tooltip", () => {
    const result = analysisResult();
    result.derived.captureConfidence = "medium";
    useDsregcmdStore.getState().setResults("Synthetic PRT capture", result, sourceContext("file"));
    render(<DsregcmdWorkspace />);

    const status = within(screen.getByRole("list", { name: "Status" }));
    expect(status.getByText("PRT").parentElement).toHaveAttribute(
      "aria-description", expect.stringMatching(/^Based on this capture, PRT looks stale/),
    );
  });

  it("#863 ranks Findings by severity and preserves engine order within ties", () => {
    seedReady(false);
    const store = useDsregcmdStore.getState();
    const result = structuredClone(store.result);
    assert.isNotNull(result, "Expected the seeded analysis");
    const [stale, domain, hybrid, events, enrollment] = result.diagnostics;
    result.facts.tenantDetails.tenantId = null;
    const error = buildDiagnostic({ id: "missing-tenant", severity: "Error", evidence: ["TenantId: (missing)"] });
    const engineOrder = [domain, enrollment, hybrid, stale, events, error];
    result.diagnostics = [...engineOrder];
    store.setResults(store.rawInput, result, store.sourceContext);
    render(<DsregcmdWorkspace />);

    const banner = screen.getByRole("region", { name: "Verdict" });
    expect(banner).toHaveTextContent(`Top issue: ${error.title}`);
    expect(banner).toHaveTextContent("1 error · 2 warnings · 3 info");
    const cards = screen.getAllByRole("article");
    const ranked = [error, enrollment, stale, domain, hybrid, events];
    expect(cards).toHaveLength(ranked.length);
    ranked.forEach((issue, index) => expect(cards[index]).toHaveTextContent(issue.title));
    expect(result.diagnostics).toEqual(engineOrder);
    expect(screen.getByText("6 · ranked by severity")).toBeVisible();
  });

  it("DSREG-003 shows the verdict and Findings", () => {
    seedReady();
    render(<DsregcmdWorkspace />);

    const banner = screen.getByRole("region", { name: "Verdict" });
    const verdict = within(banner);
    expect(verdict.getByRole("heading", { level: 1 })).toHaveTextContent(
      "Hybrid Entra joined · MDM enrollment confirmed in registry",
    );
    expect(verdict.getByRole("img", { name: "Warning" })).toBeVisible();
    expect(banner).toHaveTextContent("0 errors · 1 warning · 3 info · Capture confidence: High");
    expect(verdict.queryByText(/Top issue:/)).toBeNull();
    const status = within(verdict.getByRole("list", { name: "Status" }));
    expect(status.getAllByRole("listitem")).toHaveLength(7);
    for (const [key, value] of [
      ["Join", "Hybrid Entra ID Joined"],
      ["Device auth", "SUCCESS"],
      ["PRT", "Present · stale 6 h"],
      ["MDM", "Enrolled (registry)"],
      ["WHfB", "Configured"],
      ["Certificate", "90 days left"],
      ["Stage", "Post-Join"],
    ]) {
      expect(status.getByText(key).parentElement).toHaveTextContent(value);
    }
    expect(screen.queryByText("Health Summary")).toBeNull();
    expect(screen.queryByText("MDM Signals")).toBeNull();
    expect(screen.getByRole("heading", { level: 2, name: "Findings" })).toBeVisible();
    expect(screen.getByText("4 · ranked by severity")).toBeVisible();
    const guide = screen.getByRole("button", { name: "How to read this page" });
    const exports = screen.getByRole("region", { name: "Export" });
    expect(exports.compareDocumentPosition(guide) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.queryByText("Explainer")).toBeNull();
    expect(guide).toHaveAttribute("aria-expanded", "false");
    const notes = ["How to read the verdict", "When the capture may mislead", "Suggested next step"];
    for (const note of notes) expect(screen.queryByText(note)).toBeNull();
    fireEvent.click(guide);
    expect(guide).toHaveAttribute("aria-expanded", "true");
    for (const note of notes) expect(screen.getByText(note)).toBeVisible();
    fireEvent.click(guide);
    expect(guide).toHaveAttribute("aria-expanded", "false");
    for (const note of notes) expect(screen.queryByText(note)).toBeNull();
    expect(screen.queryByText("What the health cards mean")).not.toBeInTheDocument();
    const stalePrtCard = screen.getAllByRole("article").find(
      (card) => within(card).queryByText("Azure AD PRT appears stale") !== null,
    );
    if (!stalePrtCard) {
      throw new Error("Expected an article for the stale Azure AD PRT finding");
    }
    const stalePrtContent = within(stalePrtCard);
    expect(stalePrtContent.getByText("Evidence")).toBeInTheDocument();
    const store = useDsregcmdStore.getState();
    const result = store.result;
    assert.isNotNull(result);
    const [prt] = result.diagnostics;
    expect(stalePrtCard).toHaveTextContent(`Next: ${prt.nextChecks[0]}`);
    const name = `Suggested fixes (${prt.suggestedFixes.length})`;
    fireEvent.click(stalePrtContent.getByRole("button", { name, expanded: false }));
    for (const fix of prt.suggestedFixes) expect(stalePrtContent.getByText(fix)).toBeVisible();
    act(() => { store.setResults(store.rawInput, result, store.sourceContext); });
    const refreshed = screen.getAllByRole("article").find((card) => within(card).queryByText(prt.title));
    assert.isDefined(refreshed);
    expect(within(refreshed).getByRole("button", { name, expanded: false })).toBeVisible();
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

  it("#865 gives all seven flow cards a neutral frame and a tone accent", () => {
    seedReady();
    const { container } = render(<DsregcmdWorkspace />);
    const flows = container.querySelector<HTMLElement>('[data-dsregcmd-section="flows"]');
    assert.isNotNull(flows);
    for (const title of [
      "Current phase", "Join posture", "Device authentication", "Management",
      "PRT and session", "NGC readiness", "Capture trust",
    ]) {
      const card: HTMLElement | null = within(flows).getByText(title).parentElement;
      assert.isNotNull(card);
      expect(card.style.padding).toBe("12px 14px");
      expect(card.style.borderRadius).toBe("6px");
      expect(card.style.borderTop).toBe(`1px solid ${tokens.colorNeutralStroke2}`);
      expect(card.style.borderLeftWidth).toBe("3px");
    }
  });

  it.each([true, false])("#865 shares timeline and verdict tones when stalePrt is %s", (stale) => {
    const result = analysisResult();
    if (!stale) {
      result.facts.ssoState.azureAdPrtUpdateTime = result.facts.diagnostics.clientTime;
      result.derived.prtAgeHours = 0;
      result.derived.stalePrt = false;
      result.diagnostics = result.diagnostics.filter((item) => item.id !== "stale-prt");
    }
    useDsregcmdStore.getState().setResults("Synthetic PRT capture", result, sourceContext());
    const { container } = render(<DsregcmdWorkspace />);
    const timeline = container.querySelector<HTMLElement>('[data-dsregcmd-section="timeline"]');
    assert.isNotNull(timeline);
    const status = within(screen.getByRole("list", { name: "Status" }));
    const chip = status.getByText("PRT").parentElement;
    assert.isNotNull(chip);
    const update = within(timeline).getByText("Azure AD PRT update").parentElement;
    const reference = within(timeline).getByText("Client reference time").parentElement;
    assert.isNotNull(update);
    assert.isNotNull(reference);
    expect(update.style.backgroundColor).toBe(chip.style.backgroundColor);
    expect(update.style.borderColor).toBe(chip.style.borderColor);
    expect(reference.style.backgroundColor).toBe(tokens.colorNeutralBackground3);
    expect(reference.style.borderColor).toBe(tokens.colorNeutralStroke1);
    for (const card of [update, reference]) {
      const dot = card.previousElementSibling?.firstElementChild;
      assert.instanceOf(dot, HTMLElement);
      expect(dot.style.width).toBe("8px");
      expect(dot.style.height).toBe("8px");
      expect(dot.style.backgroundColor).toBe(card === update ? chip.style.color : tokens.colorNeutralForeground2);
    }
    const rail = update.previousElementSibling?.children[1];
    assert.instanceOf(rail, HTMLElement);
    expect(rail.style.backgroundColor).toBe(tokens.colorNeutralStroke1);
    expect(reference.previousElementSibling?.children).toHaveLength(1);
  });

  it("#865 keeps Timeline, Flows and neutral flow headings readable on their Solarized Dark fill", () => {
    const previousTheme = useUiStore.getState().themeId;
    try {
      useUiStore.setState({ themeId: "solarized-dark" });
      const result = analysisResult(false);
      result.facts.deviceDetails.deviceAuthStatus = null;
      useDsregcmdStore.getState().setResults("AzureAdJoined : YES", result, sourceContext("file"));
      const { container } = render(<DsregcmdWorkspace />);
      const flows = container.querySelector<HTMLElement>('[data-dsregcmd-section="flows"]');
      assert.isNotNull(flows);
      const { fluentTheme } = getThemeById("solarized-dark");
      const fill = fluentTheme.colorNeutralBackground3;
      const foreground = readableOn(fill, fluentTheme.colorNeutralForeground1, 4.5);
      expect(contrastRatio(foreground, fill)).toBeGreaterThanOrEqual(4.5);
      for (const heading of [
        within(flows).getByText("Device authentication"),
        within(flows).getByText("Flows"),
        screen.getByText("Timeline"),
      ]) {
        expect(heading.parentElement?.style.backgroundColor).toBe(tokens.colorNeutralBackground3);
        expect(heading).toHaveStyle({ color: foreground });
      }
    } finally {
      cleanup();
      useUiStore.setState({ themeId: previousTheme });
    }
  });

  it("keeps the device authentication flow neutral when status is unreported", () => {
    const result = analysisResult(false);
    result.facts.deviceDetails.deviceAuthStatus = null;
    useDsregcmdStore.getState().setResults("AzureAdJoined : YES", result, sourceContext("file"));
    const { container } = render(<DsregcmdWorkspace />);
    const flows = container.querySelector<HTMLElement>('[data-dsregcmd-section="flows"]');
    assert.isNotNull(flows);
    expect(within(flows).getByText("Device authentication").style.color).toBe(tokens.colorNeutralForeground1);
  });

  it("DSREG-004 keeps all fact groups in reference order alongside timeline and flows", () => {
    seedReady();
    const { container } = render(<DsregcmdWorkspace />);
    const facts = withinFacts(container);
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
        const facts = withinFacts(container);
        expect(facts.queryByText("Tenant Id")).not.toBeInTheDocument();
        expect(facts.queryByText("Device Id")).not.toBeInTheDocument();
        fireEvent.click(facts.getByRole("button", { name: "Show not reported fields" }));
        const missing = (label: string) => {
          const row = facts.getByText(label).parentElement;
          assert.isNotNull(row, `Expected a Facts row for ${label}`);
          return within(row).getByText("Not reported");
        };
        const { fluentTheme, severityPalette: { warning } } = getThemeById(themeId);
        for (const label of ["Tenant Id", "Device Id"]) {
          const value = missing(label);
          expect(value).toBeVisible();
          expect(value).toHaveAccessibleDescription("Cited as evidence (Error)");
          expect(value).toHaveStyle({ color: warning.text, backgroundColor: warning.background });
        }
        const thumbprint = missing("Thumbprint");
        expect(thumbprint).not.toHaveAccessibleDescription();
        const card = fluentTheme.colorNeutralCardBackground;
        const fill = card === "transparent" ? fluentTheme.colorNeutralBackground1 : card;
        const preferred = fluentTheme.colorNeutralForeground3;
        const foreground = readableOn(fill, preferred, 4.5);
        expect(contrastRatio(foreground, fill)).toBeGreaterThanOrEqual(4.5);
        if (foreground === preferred) {
          expect(thumbprint.style.color).toBe(tokens.colorNeutralForeground3);
        } else {
          expect(thumbprint).toHaveStyle({ color: foreground });
        }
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

    const osGroup = () => {
      const group = screen.getByRole("heading", { name: "Operating System" }).closest("section");
      assert.isNotNull(group, "Expected the Operating System group section");
      return within(group);
    };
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

  it.each([
    [0, "Open event logs", false],
    [1, "View 1 linked event", false],
    [2, "View 2 linked events", false],
    [1, "View 1 linked event", true],
  ] as const)("#863 counts %i distinct available analyzer links (%s, duplicate entry=%s)", (count, label, duplicate) => {
    const result = analysisResult();
    const events = result.eventLogAnalysis;
    assert.isNotNull(events);
    const issue = {
      ...buildDiagnostic({ id: "drs-discovery-code", severity: "Error", evidence: ["Client ErrorCode : 0x801c0021"] }),
      title: "Discovery failed", relatedErrorCodes: ["0x801c0021"],
    };
    const [prt] = result.diagnostics;
    result.diagnostics = [issue, prt];
    const first = events.entries[0];
    first.message = "Discovery failed: 0x801C0021";
    events.entries.push({ ...first, id: 17, severity: "Warning", message: "Discovery retry: 0x801C0021" });
    events.totalEntryCount = 2;
    events.warningEntryCount = 1;
    events.channelSummaries[0].entryCount = 2;
    events.channelSummaries[0].warningCount = 1;
    if (events.liveQuery) events.liveQuery.channels[0].entryCount = 2;
    const link = {
      eventLogEntryId: first.id, linkedDiagnosticId: issue.id, linkedIntuneEventId: null,
      correlationKind: "ErrorCodeMatch", timeDeltaSecs: null,
    } as const;
    const second = { ...link, eventLogEntryId: 17 };
    events.correlationLinks = [
      { ...link, eventLogEntryId: first.eventId },
      { ...second, linkedDiagnosticId: "other-rule" },
      { ...second, correlationKind: "TimeWindowChannelMatch" },
      { ...second, linkedDiagnosticId: null, linkedIntuneEventId: 7 },
    ];
    if (count > 0) events.correlationLinks.push(link, { ...link });
    if (count === 2 || duplicate) events.correlationLinks.push(second);
    if (duplicate) {
      events.entries.push({ ...first, severity: "Information", message: "Unrelated information" });
      events.totalEntryCount++;
      events.channelSummaries[0].entryCount++;
      if (events.liveQuery) events.liveQuery.channels[0].entryCount++;
    }
    useDsregcmdStore.getState().setResults(issue.evidence[0], result, sourceContext());
    render(<DsregcmdWorkspace />);

    const finding = (title: string) => {
      const card = screen.getAllByRole("article").find((node) => within(node).queryByText(title));
      assert.isDefined(card);
      return within(card);
    };
    const card = finding(issue.title);
    expect(card.getByRole("button", { name: "View raw lines" })).toBeVisible();
    expect(finding(prt.title).getByRole("button", { name: "Open event logs" })).toBeVisible();
    expect(finding(prt.title).queryByRole("button", { name: /linked events?/i })).toBeNull();
    const open = card.getByRole("button", { name: label });
    expect(card.getAllByRole("button", { name: /open event logs|linked events?/i })).toHaveLength(1);
    open.focus();
    fireEvent.keyDown(open, { key: "Enter" });
    fireEvent.click(open, { detail: 0 });
    expect(screen.getByRole("button", { name: "Back to analysis" })).toHaveFocus();
    if (duplicate) {
      const entries = within(screen.getByRole("list", { name: "Event log entries" }));
      expect(entries.getByRole("listitem")).toHaveTextContent(events.entries[1].message);
    } else {
      expect(screen.getByText(first.message)).toBeVisible();
    }
  });

  it.each(["Back or a new result", "one sidebar click"] as const)("#863 isolates linked entries from existing filters and clears the scope on %s", (exit) => {
    const result = analysisResult();
    const events = result.eventLogAnalysis;
    assert.isNotNull(events);
    const issue = {
      ...buildDiagnostic({ id: "drs-discovery-code", severity: "Error", evidence: ["Client ErrorCode : 0x801c0021"] }),
      relatedErrorCodes: ["0x801c0021"],
    };
    result.diagnostics = [issue, result.diagnostics[0]];
    const [unrelated] = events.entries;
    const system = events.liveQuery?.channels.find((channel) => channel.channel === "SystemLog");
    assert.isDefined(system);
    const { channel, channelDisplay, sourceFile } = system;
    events.entries.push(
      { ...unrelated, id: 17, channel, channelDisplay, sourceFile, message: "Discovery failed: 0x801C0021" },
      { ...unrelated, id: 23, severity: "Warning", message: "Discovery retry: 0x801C0021" },
    );
    events.totalEntryCount = 3;
    events.errorEntryCount = 2;
    events.warningEntryCount = 1;
    events.channelSummaries[0].entryCount = 2;
    events.channelSummaries[0].warningCount = 1;
    events.channelSummaries.push({
      channel, channelDisplay, sourceFile, entryCount: 1, errorCount: 1, warningCount: 0, timestampBounds: events.timestampBounds,
    });
    if (events.liveQuery) {
      events.liveQuery.channels[0].entryCount = 2;
      events.liveQuery.channelsWithResultsCount = 2;
      system.status = "Success";
      system.entryCount = 1;
    }
    events.correlationLinks = [17, 23].map((eventLogEntryId) => ({
      eventLogEntryId, linkedDiagnosticId: issue.id, linkedIntuneEventId: null,
      correlationKind: "ErrorCodeMatch", timeDeltaSecs: null,
    }));
    const store = useDsregcmdStore.getState();
    store.setResults(issue.evidence[0], result, sourceContext());
    store.setEventLogFilterChannel("AadOperational");
    store.setEventLogFilterSeverity("Error");
    render(
      <>
        {exit === "one sidebar click" && <DsregcmdSidebar />}
        <DsregcmdWorkspace />
      </>,
    );

    const click = (name: string) => fireEvent.click(screen.getByRole("button", { name }));
    const entries = () => within(screen.getByRole("list", { name: "Event log entries" }));
    click("View 2 linked events");
    expect(entries().getByText(events.entries[1].message)).toBeVisible();
    expect(entries().getByText(events.entries[2].message)).toBeVisible();
    expect(entries().queryByText(unrelated.message)).toBeNull();

    if (exit === "one sidebar click") {
      const nav = within(screen.getByRole("navigation", { name: "Source and sections" }));
      fireEvent.click(nav.getByRole("link", { name: /^Event logs/ }));
    } else {
      click("Back to analysis");
      click("Open event logs");
    }
    expect(screen.getByRole("combobox", { name: "Channel:" })).toHaveValue("AadOperational");
    expect(screen.getByRole("combobox", { name: "Severity:" })).toHaveValue("Error");
    expect(screen.getByText("1 of 3 entries")).toBeVisible();
    expect(entries().getByRole("listitem")).toHaveTextContent(unrelated.message);
    if (exit === "one sidebar click") return;

    click("Back to analysis");
    click("View 2 linked events");
    const next = analysisResult();
    assert.isNotNull(next.eventLogAnalysis);
    next.eventLogAnalysis.entries[0].message = "Replacement capture entry";
    act(() => store.setResults("replacement", next, sourceContext()));
    expect(entries().getByRole("listitem")).toHaveTextContent("Replacement capture entry");
  });

  it("#863 opens Event Logs from a finding while retaining its verified raw action", () => {
    const result = analysisResult();
    const [prt] = result.diagnostics;
    useDsregcmdStore.getState().setResults(prt.evidence[0], result, sourceContext());
    render(<DsregcmdWorkspace />);

    const cards = screen.getAllByRole("article");
    const finding = cards.find((card) => within(card).queryByText(prt.title));
    assert.isDefined(finding);
    expect(within(finding).getByRole("button", { name: "View raw lines" })).toBeVisible();
    for (const card of cards) {
      expect(within(card).getByRole("button", { name: "Open event logs" })).toBeVisible();
      expect(within(card).queryByRole("button", { name: /(?:related|linked) events?/i })).toBeNull();
    }

    const open = within(finding).getByRole("button", { name: "Open event logs" });
    open.focus();
    expect(open).toHaveFocus();
    // JSDOM needs the native button's keyboard activation click supplied explicitly.
    fireEvent.keyDown(open, { key: "Enter" });
    fireEvent.click(open, { detail: 0 });
    const back = screen.getByRole("button", { name: "Back to analysis" });
    expect(back).toBeVisible();
    expect(back).toHaveFocus();
    expect(screen.getByRole("combobox", { name: "Channel:" })).toHaveValue("All");
    expect(screen.getByText("PRT refresh failed")).toBeVisible();
    expect(screen.queryByRole("region", { name: "Raw input" })).toBeNull();
  });

  it("#863 omits finding event actions without event-log analysis and keeps matched raw lines", () => {
    const result = analysisResult();
    const [prt] = result.diagnostics;
    useDsregcmdStore.getState().setResults(
      prt.evidence[0], { ...result, eventLogAnalysis: null }, sourceContext(),
    );
    render(<DsregcmdWorkspace />);

    const cards = screen.getAllByRole("article");
    const finding = cards.find((card) => within(card).queryByText(prt.title));
    assert.isDefined(finding);
    expect(within(finding).getByRole("button", { name: "View raw lines" })).toBeVisible();
    for (const card of cards) {
      expect(within(card).queryByRole("button", { name: /open event logs|(?:related|linked) events?/i })).toBeNull();
    }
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

  const emptyActions = [
    { name: "Capture now", action: sourceActions.captureDsregcmdSource },
    { name: "Paste", action: sourceActions.pasteDsregcmdSource },
    { name: "Open file", action: sourceActions.openSourceFileDialog },
    { name: "Open folder", action: sourceActions.openSourceFolderDialog },
  ];

  it.each(emptyActions)("empty-state $name runs only its source action", ({ name, action }) => {
    render(<DsregcmdWorkspace />);

    expect(screen.queryByText("dsregcmd Workspace")).toBeNull();
    expect(screen.getByText("No dsregcmd source loaded")).toBeVisible();
    const button = screen.getByRole("button", { name });
    expect(button).toBeVisible();
    expect(button).toBeEnabled();
    fireEvent.click(button);
    for (const handler of Object.values(sourceActions)) {
      expect(handler).toHaveBeenCalledTimes(handler === action ? 1 : 0);
    }
  });

  it("disables empty-state load buttons when sources cannot be opened", () => {
    commandState.canOpenSources = false;
    try {
      render(<DsregcmdWorkspace />);
      for (const { name } of emptyActions) {
        const button = screen.getByRole("button", { name });
        expect(button).toBeDisabled();
        fireEvent.click(button);
      }
      for (const handler of Object.values(sourceActions)) {
        expect(handler).not.toHaveBeenCalled();
      }
    } finally {
      commandState.canOpenSources = true;
    }
  });

  it.each(["replacement", "identical capture", "beginAnalysis", "Event Logs"])(
    "requires a fresh raw input reveal after %s", (transition) => {
      const result = analysisResult();
      const context = sourceContext("capture");
      const store = useDsregcmdStore.getState();
      const first = "Synthetic raw capture A";
      store.setResults(first, result, context);
      const revision = useDsregcmdStore.getState().resultRevision;
      render(<DsregcmdWorkspace />);
      const reveal = () => fireEvent.click(screen.getByRole("button", { name: "Show raw input" }));
      const current = transition === "replacement" || transition === "beginAnalysis"
        ? "Synthetic raw capture B" : first;
      const panel = () => screen.getByRole("region", { name: "Raw input" });
      const expectHidden = () => {
        expect(screen.queryByRole("region", { name: "Raw input" })).toBeNull();
        expect(document.body).not.toHaveTextContent(first);
        expect(document.body).not.toHaveTextContent(current);
      };
      expectHidden();
      reveal();
      expect(within(panel()).getByText(first)).toBeVisible();

      if (transition === "Event Logs") {
        act(() => store.setActiveTab("event-logs"));
        expectHidden();
        fireEvent.click(screen.getByRole("button", { name: "Back to analysis" }));
      } else {
        if (transition === "beginAnalysis") {
          const source = context.source;
          assert.isNotNull(source);
          act(() => store.beginAnalysis(source));
          expectHidden();
        }
        act(() => store.setResults(current, result, context));
        expect(useDsregcmdStore.getState().resultRevision).toBeGreaterThan(revision);
      }

      expectHidden();
      reveal();
      expect(within(panel()).getByText(current)).toBeVisible();
      expect(panel().querySelector("mark")).toBeNull();
      fireEvent.click(screen.getByRole("button", { name: "Hide raw input" }));
      expectHidden();
      expect(screen.getByRole("button", { name: "Show raw input" })).toBeVisible();
    },
  );

  it("DSREG-006 shows export controls for JSON, status, summary, and raw input", () => {
    seedReady();
    render(<DsregcmdWorkspace />);

    const controls = within(screen.getByRole("region", { name: "Export" }));
    expect(controls.getByText("Export")).toBeVisible();
    for (const name of [
      "Copy JSON", "Copy status text", "Copy summary", "Save JSON...",
      "Save status text...", "Save summary...", "Show raw input",
    ]) {
      expect(controls.getByRole("button", { name })).toBeVisible();
    }
  });
});

// ---------------------------------------------------------------------------
// Export boundary (issue #556)
// ---------------------------------------------------------------------------

// Only status text retains the original input. Copy and Save require confirmation.
// The analysis JSON and summary already contain projected data.
const CLEARTEXT_STATUS = ` TenantId : 8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90
 DeviceId : 4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b
 Thumbprint : 8E1B0C4A5D6F70819A2B3C4D5E6F70819A2B3C4D
 User Identity : adele.vance@contoso.onmicrosoft.com
`;
const CLEARTEXT_STATUS_UPN = "adele.vance@contoso.onmicrosoft.com";

describe("DsregcmdWorkspace export boundary", () => {
  function expectNoExport() {
    expect(invoke).not.toHaveBeenCalled();
    expect(save).not.toHaveBeenCalled();
    expect(writeText).not.toHaveBeenCalled();
  }

  it("#865 jumps to exact raw lines in input order without exporting", () => {
    const result = analysisResult();
    const [prt, domain] = result.diagnostics;
    const [update, time] = prt.evidence;
    const [domainLine] = domain.evidence;
    const lines = [
      `AzureAdJoined : ${domainLine}`, `  ${time.replace(":", "  :")}`, "",
      `AzureAd${domainLine}`, `User Identity : ${CLEARTEXT_STATUS_UPN} : ${update}`,
      update, `  ${update.replace(":", "\t:")}`, update.toLowerCase(), update.split(":")[0],
    ];
    const raw = lines.slice(0, 3).join("\r\n") + "\n" + lines.slice(3).join("\r");
    const store = useDsregcmdStore.getState();
    store.setResults(raw, result, sourceContext());
    render(<DsregcmdWorkspace />);
    const finding = (title: string) => {
      const card = screen.getAllByRole("article").find((node) => within(node).queryByText(title));
      assert.isDefined(card);
      return within(card);
    };
    const action = { name: "View raw lines" };
    expect(finding(domain.title).queryByRole("button", action)).toBeNull();
    expect(screen.queryByRole("region", { name: "Raw input" })).toBeNull();
    expect(document.body).not.toHaveTextContent(CLEARTEXT_STATUS_UPN);
    const jump = finding(prt.title).getByRole("button", action);
    const scroll = vi.fn();
    const previous = Object.getOwnPropertyDescriptor(HTMLElement.prototype, "scrollIntoView");
    Object.defineProperty(HTMLElement.prototype, "scrollIntoView", { configurable: true, value: scroll });
    try {
      fireEvent.click(jump);
    } finally {
      if (previous) Object.defineProperty(HTMLElement.prototype, "scrollIntoView", previous);
      else Reflect.deleteProperty(HTMLElement.prototype, "scrollIntoView");
    }
    const panel = () => screen.getByRole("region", { name: "Raw input" });
    const rows = within(panel()).getAllByRole("listitem");
    expect(rows.map((row) => row.firstElementChild?.textContent)).toEqual(lines.map((_, i) => String(i + 1)));
    expect(rows.map((row) => row.lastElementChild?.textContent)).toEqual(lines);
    expect(Array.from(panel().querySelectorAll("mark"), (mark) => mark.textContent))
      .toEqual([lines[1], lines[5], lines[6]]);
    expect(rows[1]).toHaveFocus();
    expect(scroll.mock.contexts).toContain(rows[1]);

    fireEvent.click(screen.getByRole("button", { name: "Hide raw input" }));
    fireEvent.click(screen.getByRole("button", { name: "Show raw input" }));
    expect(panel().querySelector("mark")).toBeNull();
    fireEvent.click(jump);
    expect(panel().querySelectorAll("mark")).toHaveLength(3);
    act(() => store.setResults("AzureAdJoined : YES", result, sourceContext()));
    expect(screen.queryByRole("region", { name: "Raw input" })).toBeNull();
    expect(document.body).not.toHaveTextContent(CLEARTEXT_STATUS_UPN);
    expect(screen.queryByRole("button", action)).toBeNull();
    expect(screen.queryByRole("dialog")).toBeNull();
    expectNoExport();
  });

  async function openStatusChoice(trigger: HTMLElement) {
    fireEvent.click(trigger);
    const dialog = await screen.findByRole("dialog", { name: /status text/i });
    const warning = /Full .*unmasked identifiers/i;
    expect(dialog).toHaveAccessibleDescription(warning);
    expect(within(dialog).getByText(warning)).toBeVisible();
    const button = (name: string) => within(dialog).getByRole("button", { name });
    expect(within(dialog).queryByRole("button", { name: "Masked" })).toBeNull();
    expect(button("Full")).toBeVisible();
    await waitFor(() => expect(button("Cancel")).toHaveFocus());
    expectNoExport();
    return button;
  }

  describe("status text choices", () => {
    const original = CLEARTEXT_STATUS.replace(/\n/g, "\r\n");
    const destination = "C:\\temp\\status.txt";

    beforeEach(() => {
      useDsregcmdStore.getState().setResults(original, analysisResult(), sourceContext());
      render(<DsregcmdWorkspace />);
    });

    afterEach(() => {
      vi.mocked(save).mockReset();
    });

    it.each(["Copy status text", "Save status text..."])(
      "#865 requires Full for %s and preserves a long original exactly",
      async (name) => {
        const input = original + "x".repeat(256 * 1024) + "\r\n  end of capture  \r\n";
        act(() => useDsregcmdStore.getState().setResults(input, analysisResult(), sourceContext()));
        fireEvent.click(screen.getByRole("button", { name }));
        const dialog = await screen.findByRole("dialog", { name: /status text/i });
        const choices = within(dialog);
        expect(dialog).toHaveAccessibleDescription(/Full .*unmasked identifiers.*secrets/i);
        await waitFor(() => expect(choices.getByRole("button", { name: "Cancel" })).toHaveFocus());
        expectNoExport();
        expect.soft(choices.queryByRole("button", { name: "Masked" })).toBeNull();
        expect.soft(dialog).not.toHaveTextContent(/\bMasked\b/i);

        if (name === "Save status text...") vi.mocked(save).mockResolvedValueOnce(destination);
        await act(async () => { fireEvent.click(choices.getByRole("button", { name: "Full" })); });
        if (name === "Copy status text") {
          expect(vi.mocked(writeText).mock.calls).toEqual([[input]]);
          expect(save).not.toHaveBeenCalled();
          expect(invoke).not.toHaveBeenCalled();
        } else {
          expect(save).toHaveBeenCalledTimes(1);
          expect(vi.mocked(invoke).mock.calls).toEqual([
            ["write_text_output_file", { path: destination, contents: input }],
          ]);
          expect(writeText).not.toHaveBeenCalled();
        }
      },
    );

    it.each(["Copy status text", "Save status text..."])("cancels %s without exporting", async (name) => {
      const button = await openStatusChoice(screen.getByRole("button", { name }));
      fireEvent.click(button("Cancel"));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
      expectNoExport();
    });

    it("copies the original status text exactly only after choosing Full", async () => {
      const button = await openStatusChoice(screen.getByRole("button", { name: "Copy status text" }));
      fireEvent.click(button("Full"));
      await waitFor(() => expect(vi.mocked(writeText).mock.calls).toEqual([[original]]));
      expect(invoke).not.toHaveBeenCalled();
      expect(save).not.toHaveBeenCalled();
    });

    it("saves the full status text from the verdict menu", async () => {
      const verdict = within(screen.getByRole("region", { name: "Verdict" }));
      fireEvent.click(verdict.getByRole("button", { name: "Export" }));
      const menu = within(await screen.findByRole("menu"));
      const button = await openStatusChoice(menu.getByRole("menuitem", { name: "Save status text..." }));
      vi.mocked(save).mockResolvedValueOnce(destination);
      fireEvent.click(button("Full"));
      await waitFor(() => expect(vi.mocked(invoke).mock.calls).toEqual([
        ["write_text_output_file", { path: destination, contents: original }],
      ]));
      expect(save).toHaveBeenCalledTimes(1);
      expect(writeText).not.toHaveBeenCalled();
    });

    it("dismisses an open status choice when the same result gets a new revision", async () => {
      await openStatusChoice(screen.getByRole("button", { name: "Copy status text" }));
      const { result, setResults } = useDsregcmdStore.getState();
      assert.isNotNull(result);
      act(() => setResults(original, result, sourceContext()));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
      expectNoExport();
    });

    it("discards confirmation when the analysis changes during Save status text", async () => {
      const button = await openStatusChoice(screen.getByRole("button", { name: "Save status text..." }));
      let finishSave!: (path: string) => void;
      vi.mocked(save).mockReturnValueOnce(new Promise<string>((resolve) => { finishSave = resolve; }));
      fireEvent.click(button("Full"));
      await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
      act(() => useDsregcmdStore.getState().clear());
      await act(async () => { finishSave(destination); });
      expect(vi.mocked(invoke).mock.calls.filter(([command]) => command === "write_text_output_file")).toHaveLength(0);
      expect(writeText).not.toHaveBeenCalled();
    });
  });

  it("#862 renders the Entra verdict, seven status chips and the Export menu", async () => {
    seedReady(null, null);
    const storedResult = useDsregcmdStore.getState().result;
    if (!storedResult) {
      throw new Error("Expected the dsregcmd store to contain a fixture result");
    }
    const result = structuredClone(storedResult);
    result.facts.joinState.domainJoined = false;
    result.derived.joinType = "EntraIdJoined";
    result.derived.joinTypeLabel = "Entra ID Joined";
    result.diagnostics = [];
    const input = "AzureAdJoined : YES\nDomainJoined : NO";
    useDsregcmdStore.getState().setResults(input, result, sourceContext());
    render(<DsregcmdWorkspace />);

    const verdict = within(screen.getByRole("region", { name: "Verdict" }));
    expect(screen.getAllByRole("heading", { level: 1 })).toHaveLength(1);
    expect(verdict.getByRole("heading", { level: 1, name: "Entra joined · No MDM URLs reported" }).tagName).toBe("H1");
    for (const key of ["Join", "Device auth", "PRT", "MDM", "WHfB", "Certificate", "Stage"]) {
      expect(verdict.getByText(key)).toBeVisible();
    }
    const mdm = verdict.getByText("MDM").closest<HTMLElement>('[role="listitem"]');
    if (!mdm) {
      throw new Error("Expected MDM to appear in a verdict list item");
    }
    expect(mdm).toHaveTextContent("No URLs");
    expect(mdm).toHaveAttribute(
      "aria-description",
      "Empty MDM URLs mean MDM isn't configured or this user isn't in MDM scope. They don't show whether the device is managed.",
    );
    expect(within(mdm).getByRole("img", { name: "Neutral" })).toBeVisible();
    expect(verdict.getByRole("button", { name: "Copy summary" })).toBeVisible();

    fireEvent.click(verdict.getByRole("button", { name: "Export" }));
    const menu = within(await screen.findByRole("menu"));
    for (const name of ["Copy JSON", "Save JSON...", "Save summary...", "Show raw input"]) {
      expect(menu.getByRole("menuitem", { name })).toBeVisible();
    }
    const button = await openStatusChoice(menu.getByRole("menuitem", { name: "Copy status text" }));
    fireEvent.click(button("Full"));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(input));
    expect(invoke).not.toHaveBeenCalled();
  });

  it("copies the full original status including its identifiers after confirmation", async () => {
    useDsregcmdStore
      .getState()
      .setResults(CLEARTEXT_STATUS, analysisResult(), sourceContext());
    render(<DsregcmdWorkspace />);

    const button = await openStatusChoice(screen.getByRole("button", { name: "Copy status text" }));
    fireEvent.click(button("Full"));

    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    const copied = vi.mocked(writeText).mock.calls[0][0];
    expect(copied).toContain(CLEARTEXT_STATUS_UPN);
    expect(copied).toBe(CLEARTEXT_STATUS);
    expect(invoke).not.toHaveBeenCalled();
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
    render(<DsregcmdWorkspace />);
    const button = await openStatusChoice(screen.getByRole("button", { name: "Copy status text" }));
    const confirm = button("Full");
    act(() => seedFileAnalysis());
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    fireEvent.click(confirm);
    expectNoExport();
    expect(screen.queryByText(/dsregcmd status text to the clipboard/i)).not.toBeInTheDocument();
  });
});
