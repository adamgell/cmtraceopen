import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { useDsregcmdStore } from "../../workspaces/dsregcmd/dsregcmd-store";
import { buildDiagnostic } from "../../workspaces/dsregcmd/dsregcmd-test-builders";
import {
  analysisResult,
  sourceContext,
} from "../../workspaces/dsregcmd/dsregcmd-test-fixtures";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
  isTauri: vi.fn(),
}));

// evtx-store subscribes at module load; the log view's listener is not under
// test here.
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));

import { tokens } from "@fluentui/react-components";
import { StatusBar } from "./StatusBar";
import { useUiStore } from "../../stores/ui-store";
import { useFilterStore } from "../../stores/filter-store";
import { getAllThemes } from "../../lib/themes";
import { getWorkspace } from "../../workspaces/registry";
import { EspStatusBarContent } from "../../workspaces/esp-diagnostics/EspStatusBarContent";
import { useEspDiagnosticsStore } from "../../workspaces/esp-diagnostics/esp-diagnostics-store";
import { useEvtxStore } from "../../workspaces/event-log/evtx-store";
import { contrastRatio, readableOn } from "../../lib/color-contrast";
import * as statusBarForeground from "./status-bar-foreground";
import { pickStatusBarForeground } from "./status-bar-foreground";

describe("StatusBar dsregcmd", () => {
  beforeEach(() => {
    useUiStore.setState(useUiStore.getInitialState(), true);
    useUiStore.setState({
      currentPlatform: "windows",
      activeWorkspace: "dsregcmd",
      activeView: "dsregcmd",
    });
    useDsregcmdStore.setState(useDsregcmdStore.getInitialState(), true);
    useDsregcmdStore.getState().setResults(
      "sample",
      analysisResult(false),
      sourceContext("file"),
    );
  });

  afterEach(() => {
    cleanup();
    useDsregcmdStore.setState(useDsregcmdStore.getInitialState(), true);
  });

  it("shows the source, join type, evidence-based MDM label and severity counts", () => {
    render(<StatusBar />);

    expect(screen.getByTestId("status-bar-left")).toHaveTextContent(
      "dsregcmd · dsregcmd.txt · Hybrid Entra ID Joined · MDM URLs present",
    );
    const right = screen.getByTestId("status-bar-right");
    const counts = "0 errors | 1 warning | 2 info";
    expect(right.textContent).toBe(counts);
    expect(right).toHaveAttribute("title", counts);
    const spans = Array.from(right.querySelectorAll("span"));
    expect(spans.map((span) => span.textContent)).toEqual(["0", "1", "2"]);
    for (const span of spans) {
      expect(span.style.fontFamily).toBe(tokens.fontFamilyNumeric);
      expect(span.style.fontVariantNumeric).toBe("tabular-nums");
    }
  });

  it.each([
    { severities: ["Error"], counts: "1 error | 0 warnings | 0 info" },
    { severities: ["Error", "Error", "Warning", "Warning"], counts: "2 errors | 2 warnings | 0 info" },
  ] as const)("shows $counts in the status bar and tooltip", ({ severities, counts }) => {
    const result = analysisResult(false);
    result.diagnostics = severities.map((severity, index) =>
      buildDiagnostic({ id: `finding-${index}`, severity }),
    );
    useDsregcmdStore.getState().setResults("sample", result, sourceContext("file"));
    render(<StatusBar />);

    const right = screen.getByTestId("status-bar-right");
    expect(right.textContent).toBe(counts);
    expect(right).toHaveAttribute("title", counts);
  });

  it("drops the previous verdict and counts during capture, failure and clear", () => {
    render(<StatusBar />);
    const left = screen.getByTestId("status-bar-left");
    const right = screen.getByTestId("status-bar-right");
    const store = useDsregcmdStore.getState();
    expect(left).toHaveTextContent("dsregcmd.txt");

    act(() => store.beginAnalysis({ kind: "capture" }));
    expect(left).toHaveTextContent("Live capture");
    expect(left).not.toHaveTextContent(/dsregcmd\.txt|Hybrid Entra|MDM/);
    expect(right.textContent).toBe("Capturing dsregcmd /status...");
    expect(screen.getByRole("img", { name: "In progress" })).toBeInTheDocument();

    act(() => store.failAnalysis(new Error("Capture unavailable")));
    expect(left).toHaveTextContent("Live capture");
    expect(left).not.toHaveTextContent(/dsregcmd\.txt|Hybrid Entra|MDM|Analyzing/);
    expect(right.textContent).toBe("dsregcmd analysis failed. | Capture unavailable");
    expect(screen.getByRole("img", { name: "Error" })).toBeInTheDocument();

    act(() => store.clear());
    expect(left).not.toHaveTextContent(/Live capture|dsregcmd\.txt|Hybrid Entra|MDM/);
    expect(right.textContent).toBe("Choose a dsregcmd source to analyze.");
    expect(screen.queryByRole("img", { name: "Error" })).not.toBeInTheDocument();
  });
});

describe("StatusBar workspace label", () => {
  beforeEach(() => {
    useUiStore.setState(useUiStore.getInitialState(), true);
  });

  afterEach(() => {
    cleanup();
  });

  it("labels the macOS JAMF workspace instead of showing its id", () => {
    useUiStore.setState({
      currentPlatform: "macos",
      activeWorkspace: "macos-jamf",
      activeView: "macos-jamf",
    });

    render(<StatusBar />);

    expect(screen.getByText("macOS JAMF")).toBeInTheDocument();
    expect(screen.queryByText("macos-jamf")).not.toBeInTheDocument();
  });

  // Workspaces without a status branch of their own used to fall into the
  // dsregcmd branch and report "dsregcmd • No analysis".
  it.each([
    ["macos-diag", "macos"],
    ["macos-jamf", "macos"],
    ["sccm", "windows"],
    ["timeline", "windows"],
    ["dns-dhcp", "windows"],
  ] as const)(
    "gives the %s workspace its own status instead of dsregcmd's",
    (workspaceId, platform) => {
      useUiStore.setState({
        currentPlatform: platform,
        activeWorkspace: workspaceId,
        activeView: workspaceId,
      });
      const workspace = getWorkspace(workspaceId);

      render(<StatusBar />);

      const bar = screen.getByTestId("global-status-bar");
      expect(bar).not.toHaveTextContent(/dsregcmd/i);
      expect(screen.queryByText(workspaceId)).not.toBeInTheDocument();
      expect(screen.getAllByText(workspace.label).length).toBeGreaterThan(0);
      expect(
        screen.getAllByText(
          workspace.statusLabel ?? `${workspace.label} workspace`,
        ).length,
      ).toBeGreaterThan(0);
    },
  );
});

/// The status bar sits on `colorBrandBackground`. Some themes ship an on-brand
/// foreground that does not reach WCAG AA against their own brand color
/// (some even set both to the same yellow), so the bar picks a readable
/// foreground per theme instead of trusting the token.
describe("status bar foreground", () => {
  it("measures black on white as 21:1", () => {
    expect(contrastRatio("#000000", "#ffffff")).toBeCloseTo(21, 5);
  });

  it.each(["red", "rgb(0, 0, 0)", "#ffffff80", "#ggg", "", "ffffff"])(
    "rejects %j instead of producing NaN",
    (color) => {
      expect(() => contrastRatio(color, "#ffffff")).toThrow(
        /#rgb or #rrggbb/,
      );
    },
  );

  it("rejects a non-hex brand background through pickStatusBarForeground", () => {
    expect(() => pickStatusBarForeground("red", "#ffffff")).toThrow(
      /#rgb or #rrggbb/,
    );
  });

  it("exports no contrast helpers of its own", () => {
    // Single source of truth: contrast math lives in lib/color-contrast.
    const exported = Object.keys(statusBarForeground);
    expect(exported).not.toContain("contrastRatio");
    expect(exported).not.toContain("WCAG_AA_NORMAL_TEXT");
  });

  it("keeps the on-brand foreground when it already meets 4.5:1", () => {
    expect(pickStatusBarForeground("#007768", "#ffffff")).toBe("#ffffff");
  });

  it("falls back to the higher-contrast of black and white below 4.5:1", () => {
    expect(pickStatusBarForeground("#2AA198", "#ffffff")).toBe("#000000");
    expect(pickStatusBarForeground("#FFFF00", "#FFFF00")).toBe("#000000");
  });

  it.each(getAllThemes().map((theme) => [theme.id, theme] as const))(
    "meets WCAG AA against the brand background in the %s theme",
    (_id, theme) => {
      const fluent = theme.fluentTheme as unknown as Record<string, string>;
      const foreground = pickStatusBarForeground(
        fluent.colorBrandBackground,
        fluent.colorNeutralForegroundOnBrand,
      );
      expect(
        contrastRatio(foreground, fluent.colorBrandBackground),
      ).toBeGreaterThanOrEqual(4.5);
    },
  );

  it.each(getAllThemes().map((theme) => [theme.id, theme] as const))(
    "agrees with readableOn at 4.5:1 in the %s theme",
    (_id, theme) => {
      const fluent = theme.fluentTheme as unknown as Record<string, string>;
      const background = fluent.colorBrandBackground;
      const preferred = fluent.colorNeutralForegroundOnBrand;
      expect(pickStatusBarForeground(background, preferred)).toBe(
        readableOn(background, preferred, 4.5),
      );
    },
  );

  // [label, background, on-brand foreground]
  it.each([
    ["equal colors", "#FFFF00", "#FFFF00"],
    ["just above 4.5:1 (#767676 on white is about 4.54)", "#ffffff", "#767676"],
    ["just below 4.5:1 (#777777 on white is about 4.48)", "#ffffff", "#777777"],
    ["mid-grey below the black/white crossover", "#757575", "#ffffff"],
    ["mid-grey at the black/white crossover", "#777777", "#ffffff"],
    ["mid-grey above the black/white crossover", "#7a7a7a", "#000000"],
    ["3-digit hex, preferred kept", "#036", "#fff"],
    ["3-digit hex, fallback", "#fc0", "#fff"],
  ] as const)(
    "agrees with readableOn at 4.5:1 for %s",
    (_label, background, preferred) => {
      expect(pickStatusBarForeground(background, preferred)).toBe(
        readableOn(background, preferred, 4.5),
      );
    },
  );
});

/// Independent oracle: the foreground each theme must render, written out by
/// hand so the test does not recompute it with the code under test.
const EXPECTED_FOREGROUND = [
  ["light", "#ffffff"],
  ["dark", "#ffffff"],
  ["high-contrast", "#000000"],
  ["solarized-dark", "#000000"],
  ["classic-cmtrace", "#000000"],
  ["nord", "#000000"],
  ["dracula", "#ffffff"],
] as const;

/// Phase 0b (#826): the global bar is 24px on the brand background in every
/// workspace, with one readable foreground for all text and icons.
describe("status bar chrome", () => {
  beforeEach(() => {
    useUiStore.setState(useUiStore.getInitialState(), true);
    useFilterStore.setState(useFilterStore.getInitialState(), true);
    useEspDiagnosticsStore.setState(
      useEspDiagnosticsStore.getInitialState(),
      true,
    );
    useEvtxStore.setState(useEvtxStore.getInitialState(), true);
  });

  afterEach(() => {
    cleanup();
  });

  it("links to GitHub Sponsors with a native browser anchor", () => {
    vi.mocked(isTauri).mockReturnValue(false);
    render(<StatusBar />);

    const link = screen.getByRole("link", { name: "Sponsor on GitHub" });
    expect(link).toBeInstanceOf(HTMLAnchorElement);
    expect(screen.getByTestId("global-status-bar")).toContainElement(link);
    expect(link).toHaveAttribute("href", "https://github.com/sponsors/adamgell");
    expect(link.tabIndex).toBe(0);
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    expect(link.querySelector('svg:not([aria-hidden="true"])')).toBeNull();
  });

  it("exposes a focusable desktop link without a navigable anchor", () => {
    vi.mocked(isTauri).mockReturnValue(true);
    render(<StatusBar />);
    const link = screen.getByRole("link", { name: "Sponsor on GitHub" });
    expect(link).toBeInstanceOf(HTMLButtonElement);
    expect(link.closest("a")).toBeNull();
    expect(link).not.toHaveAttribute("href");
    expect(link).not.toHaveAttribute("target");
    expect(link.tabIndex).toBe(0);
    link.focus();
    expect(link).toHaveFocus();
  });

  it("opens once on middle-click and never on right-click", async () => {
    vi.mocked(isTauri).mockReturnValue(true);
    const ipc = vi.mocked(invoke).mockReset().mockResolvedValue(undefined);
    render(<StatusBar />);
    const link = screen.getByRole("link", { name: "Sponsor on GitHub" });
    const auxiliary = (button: number) => new MouseEvent("auxclick", { bubbles: true, cancelable: true, button });
    fireEvent.contextMenu(link, { button: 2 });
    fireEvent(link, auxiliary(2));
    expect(ipc).not.toHaveBeenCalled();
    await act(async () => { expect(fireEvent(link, auxiliary(1))).toBe(false); });
    expect(ipc.mock.calls).toEqual([["open_sponsor_page", undefined]]);
  });

  it.each(["allowed", "denied"])("prevents webview navigation when sponsor opening is %s", async (outcome) => {
    vi.mocked(isTauri).mockReturnValue(true);
    const ipc = vi.mocked(invoke).mockReset();
    if (outcome === "denied") ipc.mockRejectedValueOnce(new Error("Opening denied"));
    else ipc.mockResolvedValueOnce(undefined);
    render(<StatusBar />);
    const link = screen.getByRole("link", { name: "Sponsor on GitHub" });
    expect(ipc).not.toHaveBeenCalled();
    await act(async () => {
      expect(fireEvent.click(link)).toBe(false);
    });
    expect(ipc.mock.calls).toEqual([["open_sponsor_page", undefined]]);
    expect(screen.getByRole("link", { name: "Sponsor on GitHub" })).toBe(link);
    const failure = "Could not open GitHub Sponsors.";
    if (outcome === "denied") {
      expect(screen.getByRole("alert")).toHaveTextContent(failure);
      expect(document.body.innerHTML).not.toMatch(/Opening denied|open_sponsor_page/);
      ipc.mockResolvedValueOnce(undefined);
      await act(async () => { expect(fireEvent.click(link)).toBe(false); });
      expect(ipc.mock.calls).toEqual([["open_sponsor_page", undefined], ["open_sponsor_page", undefined]]);
    }
    expect(screen.queryByText(failure)).toBeNull();
  });

  it("expires sponsor feedback after six seconds and clears its timer on retry or disable", async () => {
    vi.mocked(isTauri).mockReturnValue(true);
    const ipc = vi.mocked(invoke).mockReset().mockResolvedValue(undefined);
    render(<StatusBar />);
    const link = screen.getByRole("link", { name: "Sponsor on GitHub" });
    const deny = async () => {
      ipc.mockRejectedValueOnce(new Error("Opening denied"));
      await act(async () => { fireEvent.click(link); });
      expect(screen.getByRole("alert")).toHaveTextContent("Could not open GitHub Sponsors.");
    };

    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      await deny();
      act(() => { vi.advanceTimersByTime(5999); });
      expect(screen.getByRole("alert")).toBeVisible();
      act(() => { vi.advanceTimersByTime(1); });
      expect(screen.queryByRole("alert")).toBeNull();

      await deny();
      await act(async () => { fireEvent.click(link); });
      expect(screen.queryByRole("alert")).toBeNull();
      expect(vi.getTimerCount()).toBe(0);

      await deny();
      act(() => useUiStore.getState().setShowSponsorLink(false));
      expect(screen.queryByRole("alert")).toBeNull();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([false, true])("removes the sponsor link immediately when disabled (desktop=%s)", (desktop) => {
    vi.mocked(isTauri).mockReturnValue(desktop);
    render(<StatusBar />);
    expect(screen.getByRole("link", { name: "Sponsor on GitHub" })).toBeVisible();
    act(() => useUiStore.getState().setShowSponsorLink(false));
    expect(screen.queryByRole("link", { name: "Sponsor on GitHub" })).toBeNull();
  });

  it("renders 24px tall on the brand background with no top border", () => {
    render(<StatusBar />);

    const bar = screen.getByTestId("global-status-bar");
    expect(bar.style.height).toBe("24px");
    expect(bar.style.minHeight).toBe("");
    expect(bar.style.padding).toBe("0px 10px");
    expect(bar.style.borderTop).toBe("");
    expect(bar.style.backgroundColor).toBe(tokens.colorBrandBackground);
  });

  it.each(EXPECTED_FOREGROUND)(
    "uses the readable foreground for the %s theme",
    (themeId, color) => {
      useUiStore.setState({ themeId });
      render(<StatusBar />);

      expect(screen.getByTestId("global-status-bar")).toHaveStyle({ color });
    },
  );

  it("conveys an error with an icon and label instead of colored text", () => {
    useFilterStore.setState({ filterError: "bad clause" });
    render(<StatusBar />);

    expect(screen.getByRole("img", { name: "Error" })).toBeInTheDocument();
    const status = screen.getByText(/Filter error: bad clause/);
    expect(status.style.color).toBe("");
  });

  it("keeps the ESP contribution on the bar foreground", () => {
    useUiStore.setState({ themeId: "solarized-dark" });
    useEspDiagnosticsStore.setState({ graphPhase: "error" });
    render(<EspStatusBarContent />);

    expect(screen.getByText("Graph error").style.color).toBe("");
    expect(screen.getByRole("img", { name: "Error" })).toBeInTheDocument();
    expect(screen.getByText("ESP")).toHaveStyle({
      color: "#000000",
    });
  });

  it("never renders a success check for a ready Graph phase", () => {
    useEspDiagnosticsStore.setState({ graphPhase: "ready" });
    const { container } = render(<EspStatusBarContent />);

    // An unlabelled Fluent icon is aria-hidden and has no img role, so check
    // the DOM for any icon instead of querying by role.
    expect(container.querySelector("svg")).toBeNull();
    expect(container.querySelector("[data-fui-icon]")).toBeNull();
    expect(screen.queryAllByRole("img")).toHaveLength(0);
  });

  it("marks a partial Graph phase with a warning icon", () => {
    useEspDiagnosticsStore.setState({ graphPhase: "partial" });
    render(<EspStatusBarContent />);

    expect(screen.getByRole("img", { name: "Warning" })).toBeInTheDocument();
  });

  it("marks a loading Graph phase with the progress icon", () => {
    useEspDiagnosticsStore.setState({ graphPhase: "loading" });
    render(<EspStatusBarContent />);

    expect(screen.getByRole("img", { name: "In progress" })).toBeInTheDocument();
  });

  function getLiveDot(container: HTMLElement): HTMLElement {
    const dot = Array.from(
      container.querySelectorAll<HTMLElement>('span[aria-hidden="true"]'),
    ).find((el) => el.style.width === "7px");
    if (!dot) throw new Error("live dot not found");
    return dot;
  }

  it("fills the live dot with the bar foreground when the session is live", () => {
    useEspDiagnosticsStore.setState({ phase: "live" });
    const { container } = render(<EspStatusBarContent />);

    const dot = getLiveDot(container);
    const root = container.querySelector<HTMLElement>(
      "[data-status-content]",
    ) as HTMLElement;
    expect(dot.style.backgroundColor).not.toBe("transparent");
    expect(dot.style.backgroundColor).toBe(root.style.color);
  });

  it("renders the live dot hollow when the session is not live", () => {
    useEspDiagnosticsStore.setState({ phase: "idle" });
    const { container } = render(<EspStatusBarContent />);

    expect(getLiveDot(container).style.backgroundColor).toBe("transparent");
  });

  it("shows the progress icon, not a spinner, while the event log loads", () => {
    useEvtxStore.setState({ isLoading: true });
    useUiStore.setState({
      activeWorkspace: "event-log",
      activeView: "event-log",
    });
    const { container } = render(<StatusBar />);

    expect(screen.getByRole("img", { name: "In progress" })).toBeInTheDocument();
    expect(container.querySelector(".fui-Spinner")).toBeNull();
  });
});
