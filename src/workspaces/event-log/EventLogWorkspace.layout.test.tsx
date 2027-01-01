import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { lazy } from "react";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));
vi.mock("../../lib/commands", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../lib/commands")>()),
  closeEventLogAnalysisSession: vi.fn().mockResolvedValue(undefined),
  queryEventLogAnalysisTimeline: vi.fn(),
}));
vi.mock("./event-analysis-session", () => ({
  buildEventLogAnalysisSession: vi.fn(() => new Promise(() => undefined)),
  EventLogAnalysisCancelled: class EventLogAnalysisCancelled extends Error {},
}));
vi.mock("./useEvtxChartComparison", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./useEvtxChartComparison")>();
  return { ...actual, useEvtxChartComparison: vi.fn(actual.useEvtxChartComparison) };
});
vi.mock("./SourcePicker", () => ({ SourcePicker: () => null }));
vi.mock("./ChannelPicker", () => ({
  ChannelPicker: () => <input aria-label="Filter channels" data-testid="channel-picker" />,
}));
vi.mock("./EvtxFilterBar", () => ({ EvtxFilterBar: () => null }));
vi.mock("./EvtxCoverageBanner", () => ({ EvtxCoverageBanner: () => null }));
vi.mock("./EvtxTimeline", () => ({
  EvtxTimeline: () => <div data-testid="records-table">records</div>,
}));
vi.mock("@tauri-apps/api/core", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tauri-apps/api/core")>()),
  invoke: vi.fn().mockResolvedValue([]),
}));
vi.mock("./EventDiagnosisPanel", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./EventDiagnosisPanel")>()),
  EventDiagnosisPanel: () => <section aria-label="Operational diagnosis" />,
}));
vi.mock("./EvtxSwimlaneView", () => ({
  EvtxSwimlaneView: () => <div data-testid="timeline-swimlanes" />,
}));
vi.mock("./UnifiedTimelineView", () => ({
  UnifiedTimelineView: () => <div data-testid="unified-timeline" />,
}));

import { useLogStore } from "../../stores/log-store";
import { EventLogWorkspace, EvtxViewHost, type EvtxViewEntry } from "./EventLogWorkspace";
import { CHART_DATA_THROTTLE_MS } from "./EvtxChartsView";
import { EvtxViewBar } from "./EvtxViewBar";
import { requireElement, stubGroupedViewport, stubLayout } from "./evtx-test-dom";
import {
  EVTX_LAYOUT_STORAGE_KEY,
  EVTX_LAYOUT_VERSION,
  EVTX_VIEW_PANEL_ID,
  sanitizeLayout,
  useEvtxLayoutStore,
} from "./evtx-layout-store";
import { selectRecordAndShowDetails } from "./evtx-select-record";
import { useEvtxStore } from "./evtx-store";
import { useEvtxChartComparison } from "./useEvtxChartComparison";
import type { EvtxRecord } from "./types";
import type { LogEntry } from "../../types/log";

const RECORD: EvtxRecord = {
  id: 1,
  eventRecordId: 101,
  timestamp: "2026-08-18T12:00:00Z",
  timestampEpoch: 1,
  provider: "Example Provider",
  channel: "Application",
  eventId: 42,
  level: "Information",
  computer: "TEST-PC",
  message: "Example event message",
  eventData: [],
  rawXml: "<Event />",
  sourceLabel: "sample.evtx",
};

const region = (name: string) =>
  document.querySelector<HTMLElement>(`[data-evtx-region="${name}"]`);
const requireRegion = (name: string) => requireElement(region(name), `the ${name} region`);

function stubMissingResizeObserver() {
  vi.stubGlobal("ResizeObserver", undefined);
  onTestFinished(() => { vi.unstubAllGlobals(); });
}

describe("EventLogWorkspace three-column shell", () => {
  beforeEach(() => {
    localStorage.clear();
    useEvtxLayoutStore.setState(sanitizeLayout(undefined));
    useEvtxStore.getState().reset();
    useEvtxStore.setState({
      records: [RECORD],
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
      selectedChannels: new Set(["Application"]),
      loadedChannels: new Set(["Application"]),
      isLoading: false,
      sourceMode: "files",
      timeWindow: "all",
    });
    useLogStore.setState({ entries: [], activeSource: null, sourceOpenMode: "merged" });
  });

  afterEach(cleanup);

  it("renders the view bar, channel pane, main view and the Insights rail, with the dock hidden", () => {
    render(<EventLogWorkspace />);
    expect(screen.getByRole("tablist", { name: "Layout" })).toBeInTheDocument();
    expect(screen.getByTestId("channel-picker")).toBeVisible();
    expect(screen.getByRole("tabpanel", { name: "Table" })).toContainElement(
      screen.getByTestId("records-table"),
    );
    expect(region("rail")).toBeVisible();
    expect(region("rail")).toHaveStyle({ width: "340px" });
    expect(region("dock")).not.toBeNull();
    expect(region("dock")).not.toBeVisible();
    expect(screen.getByRole("button", { name: "Correlation dock" })).toHaveAttribute("aria-pressed", "false");
  });

  it("marks the dock busy while the selected event's analysis is pending", async () => {
    useEvtxStore.setState({ selectedRecordId: RECORD.id });
    useEvtxLayoutStore.getState().setPanel("dock", true);
    render(<EventLogWorkspace />);
    const dock = await screen.findByRole("region", { name: "Correlation dock" }, { timeout: 3_000 });
    expect.soft(dock).toHaveAttribute("aria-busy", "true");
    expect.soft(within(dock).getByRole("status")).toHaveTextContent(/preparing|building|waiting for|loading|updating/i);
    expect(dock).not.toHaveTextContent(/No current analysis|Reading the correlation window/);
    expect(within(dock).queryByRole("button", { name: "Retry window" })).toBeNull();
  });

  it("opens the correlation dock, changes its window, collapses, expands and closes it", async () => {
    render(<EventLogWorkspace />);
    const toggle = screen.getByRole("button", { name: "Correlation dock" });
    expect(toggle).toBeEnabled();
    expect(toggle).not.toHaveAttribute("aria-disabled", "true");
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-pressed", "true");
    const slot = requireRegion("dock");
    expect(slot).toBeVisible();
    const dock = within(slot);
    const windowName = { name: "Correlation window" };
    const dropdown = await dock.findByRole("combobox", windowName, { timeout: 3_000 });
    expect(dropdown).toHaveTextContent("±75 s");
    const collapse = dock.getByRole("button", { name: "Collapse correlation", expanded: true });
    fireEvent.click(dropdown);
    for (const name of ["±30 s", "±75 s", "±2 min", "±5 min"]) {
      expect(await screen.findByRole("option", { name })).toBeVisible();
    }
    fireEvent.click(screen.getByRole("option", { name: "±2 min" }));
    expect(dropdown).toHaveTextContent("±2 min");
    fireEvent.click(collapse);
    expect(slot).toBeVisible();
    expect(dock.queryByRole("separator", { name: "Resize correlation dock" })).toBeNull();
    fireEvent.click(dock.getByRole("button", { name: "Expand correlation", expanded: false }));
    expect(dock.getByRole("separator", { name: "Resize correlation dock" })).toBeVisible();
    expect(dock.getByRole("combobox", windowName)).toHaveTextContent("±2 min");
    fireEvent.click(dock.getByRole("button", { name: "Close correlation dock" }));
    expect(slot).not.toBeVisible();
    expect(toggle).toHaveAttribute("aria-pressed", "false");
    expect(toggle).toHaveFocus();
  });

  it("caps the channel region and the rail on the body row's own children, not on a sized wrapper", () => {
    render(<EventLogWorkspace />);
    const row = requireElement(requireRegion("main").parentElement, "the body row");
    // Both regions are direct children of the row, whose width is definite, so 40% is 40% of it.
    for (const name of ["channels", "rail"]) {
      const el = requireRegion(name);
      expect(el.parentElement).toBe(row);
      expect(el).toHaveStyle({ maxWidth: "40%", minWidth: "0px" });
    }
    // The pane inside the channel region carries no percentage cap of its own.
    const pane = requireElement(
      requireRegion("channels").firstElementChild,
      "the channel pane inside its region",
    ) as HTMLElement;
    expect(pane.style.maxWidth).toBe("");
  });

  it("reports the rail's rendered width and caps its maximum when the row is narrow", () => {
    stubMissingResizeObserver();
    // A 600 px row caps the rail at 240 px, below the 280 px minimum and the 340 px stored width.
    const restore = stubLayout({ "evtx-insights-rail": 240 }, 600);
    try {
      render(<EventLogWorkspace />);
      act(() => {
        window.dispatchEvent(new Event("resize"));
      });
      const handle = screen.getByRole("separator", { name: "Resize insights rail", hidden: true });
      expect(handle).toHaveAttribute("aria-valuenow", "240");
      expect(handle).toHaveAttribute("aria-valuemax", "240");
      expect(handle).toHaveAttribute("aria-valuemin", "240");
      // Neither a key step nor End changes the visible rail, so the requested 340 px survives.
      fireEvent.keyDown(handle, { key: "ArrowLeft" });
      fireEvent.keyDown(handle, { key: "End" });
      expect(useEvtxLayoutStore.getState().railWidth).toBe(340);
      expect(handle).toHaveAttribute("aria-valuenow", "240");
      // The row widens: the rail returns to the requested width.
      restore.set({ "evtx-insights-rail": 340 }, 1440);
      act(() => {
        window.dispatchEvent(new Event("resize"));
      });
      expect(handle).toHaveAttribute("aria-valuenow", "340");
      expect(handle).toHaveAttribute("aria-valuemax", "480");
    } finally {
      restore();
    }
  });

  it("keeps the rail value in range on a fractional cap and never overwrites the stored width", () => {
    useEvtxLayoutStore.getState().setRailWidth(480);
    const restore = stubLayout({ "evtx-insights-rail": 401.6 }, 1004);
    try {
      render(<EventLogWorkspace />);
      act(() => {
        window.dispatchEvent(new Event("resize"));
      });
      const handle = screen.getByRole("separator", { name: "Resize insights rail", hidden: true });
      expect(Number(handle.getAttribute("aria-valuemax"))).toBe(401);
      expect(Number(handle.getAttribute("aria-valuenow"))).toBeLessThanOrEqual(401);
      fireEvent.keyDown(handle, { key: "ArrowLeft" });
      fireEvent.keyDown(handle, { key: "End" });
      // A leftward drag grows the rail; it cannot pass the cap either.
      fireEvent.pointerDown(handle, { clientX: 700, button: 0, isPrimary: true, pointerId: 1 });
      fireEvent.pointerMove(handle, { clientX: 500, buttons: 1, pointerId: 1 });
      fireEvent.pointerUp(handle, { pointerId: 1 });
      expect(useEvtxLayoutStore.getState().railWidth).toBe(480);
    } finally {
      restore();
    }
  });

  it("measures the rail after the first-open path (source picker, then load)", () => {
    // The rail ships unavailable; show it through the store, as Phase 4 will.
    useEvtxLayoutStore.setState({ panels: { channels: true, insights: true, dock: false } });
    useEvtxStore.setState({ records: [], channels: [], sourceMode: null, loadedChannels: new Set() });
    const restore = stubLayout({ "evtx-insights-rail": 240 }, 600);
    try {
      render(<EventLogWorkspace />);
      // Nothing loaded: the source picker renders and the rail does not exist yet.
      expect(region("rail")).toBeNull();
      act(() => {
        useEvtxStore.setState({
          records: [RECORD],
          channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
          selectedChannels: new Set(["Application"]),
          loadedChannels: new Set(["Application"]),
          sourceMode: "files",
        });
      });
      const handle = screen.getByRole("separator", { name: "Resize insights rail" });
      expect(handle).toHaveAttribute("aria-valuenow", "240");
      expect(handle).toHaveAttribute("aria-valuemax", "240");
    } finally {
      restore();
    }
  });

  it("keeps stepping the rail with ArrowLeft when ResizeObserver is unavailable and a width is measured", () => {
    stubMissingResizeObserver();
    expect(typeof ResizeObserver).toBe("undefined");
    const restore = stubLayout({ "evtx-insights-rail": "style" }, 1440);
    try {
      render(<EventLogWorkspace />);
      const handle = screen.getByRole("separator", { name: "Resize insights rail", hidden: true });
      expect(handle).toHaveAttribute("aria-valuenow", "340");
      fireEvent.keyDown(handle, { key: "ArrowLeft" });
      expect(useEvtxLayoutStore.getState().railWidth).toBe(356);
      expect(handle).toHaveAttribute("aria-valuenow", "356");
      fireEvent.keyDown(handle, { key: "ArrowLeft" });
      expect(useEvtxLayoutStore.getState().railWidth).toBe(372);
      expect(handle).toHaveAttribute("aria-valuenow", "372");
    } finally {
      restore();
    }
  });

  it("hides and shows the channel pane without discarding its state", () => {
    render(<EventLogWorkspace />);
    const search = screen.getByTestId("channel-picker");
    fireEvent.change(search, { target: { value: "kept" } });

    fireEvent.click(screen.getByRole("button", { name: "Channels" }));
    expect(region("channels")).not.toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Channels" }));
    expect(region("channels")).toBeVisible();
    // The same node, not a remount: the typed text survives.
    expect(screen.getByTestId("channel-picker")).toBe(search);
    expect(search).toHaveValue("kept");
  });

  it("keeps the dock mounted and sizes it from the store, clamped to half the viewport", () => {
    Object.defineProperty(window, "innerHeight", { configurable: true, value: 900 });
    render(<EventLogWorkspace />);
    const dock = requireRegion("dock");
    expect(dock).toHaveStyle({ height: "210px" });
    act(() => useEvtxLayoutStore.getState().setDockHeight(5000));
    expect(region("dock")).toBe(dock);
    expect(dock).toHaveStyle({ height: "450px" });
  });

  it("bounds End by the short main body and restores the requested dock height when space returns", () => {
    stubMissingResizeObserver();
    vi.stubGlobal("innerHeight", 600);
    useEvtxLayoutStore.getState().setDockHeight(250);
    useEvtxLayoutStore.getState().setPanel("dock", true);
    render(<EventLogWorkspace />);
    const main = requireRegion("main");
    const dock = requireRegion("dock");
    const panel = screen.getByRole("tabpanel", { name: "Table" });
    const handle = within(dock).getByRole("separator", { name: "Resize correlation dock" });
    // jsdom supplies no layout. Only 200px remain below the bars.
    const resizeBody = (height: number) => {
      Object.defineProperty(main, "clientHeight", { configurable: true, value: height });
      act(() => { window.dispatchEvent(new Event("resize")); });
    };
    resizeBody(200);
    fireEvent.keyDown(handle, { key: "End" });
    const max = Number(handle.getAttribute("aria-valuemax"));
    expect.soft(max).toBeLessThan(main.clientHeight);
    expect(handle).toHaveAttribute("aria-valuenow", String(max));
    const room = main.clientHeight - parseFloat(dock.style.height);
    const floor = parseFloat(panel.style.minHeight) || 0;
    const scrolls = ["auto", "scroll"].includes(main.style.overflowY || main.style.overflow);
    expect.soft((room > 0 && room >= floor) || (scrolls && floor > 0)).toBe(true);
    expect.soft(useEvtxLayoutStore.getState().dockHeight).toBe(250);

    vi.stubGlobal("innerHeight", 1300);
    resizeBody(900);
    expect(dock).toHaveStyle({ height: "250px" });
    expect(handle).toHaveAttribute("aria-valuenow", "250");
  });

  it("restores the requested dock height on rerender without ResizeObserver or a viewport change", () => {
    stubMissingResizeObserver();
    vi.stubGlobal("innerHeight", 800);
    useEvtxLayoutStore.getState().setDockHeight(250);
    useEvtxLayoutStore.getState().setPanel("dock", true);
    const { rerender } = render(<EventLogWorkspace />);
    const main = requireRegion("main");
    const dock = requireRegion("dock");
    const handle = within(dock).getByRole("separator", { name: "Resize correlation dock" });
    Object.defineProperty(main, "clientHeight", { configurable: true, value: 200 });
    act(() => { window.dispatchEvent(new Event("resize")); });
    expect(parseFloat(dock.style.height)).toBeLessThan(200);
    expect(useEvtxLayoutStore.getState().dockHeight).toBe(250);

    Object.defineProperty(main, "clientHeight", { configurable: true, value: 900 });
    rerender(<EventLogWorkspace />);
    expect(dock).toHaveStyle({ height: "250px" });
    expect(handle).toHaveAttribute("aria-valuenow", "250");
  });

  it("keeps the stored dock height when the viewport caps it and a resize changes nothing", () => {
    Object.defineProperty(window, "innerHeight", { configurable: true, value: 400 });
    try {
      render(<EventLogWorkspace />);
      // 50vh of 400 px is 200 px: the stored 210 px renders as 200 px.
      expect(requireRegion("dock")).toHaveStyle({ height: "200px" });
      const handle = screen.getByRole("separator", { name: "Resize correlation dock", hidden: true });
      fireEvent.keyDown(handle, { key: "ArrowUp" });
      fireEvent.keyDown(handle, { key: "End" });
      expect(useEvtxLayoutStore.getState().dockHeight).toBe(210);
      Object.defineProperty(window, "innerHeight", { configurable: true, value: 900 });
      act(() => {
        window.dispatchEvent(new Event("resize"));
      });
      expect(requireRegion("dock")).toHaveStyle({ height: "210px" });
    } finally {
      Object.defineProperty(window, "innerHeight", { configurable: true, value: 768 });
    }
  });

  it("resizes the hidden rail from its separator, clamped to 280 through 480", () => {
    render(<EventLogWorkspace />);
    const handle = screen.getByRole("separator", { name: "Resize insights rail", hidden: true });
    fireEvent.keyDown(handle, { key: "ArrowLeft" });
    expect(useEvtxLayoutStore.getState().railWidth).toBe(356);
    fireEvent.keyDown(handle, { key: "End" });
    expect(useEvtxLayoutStore.getState().railWidth).toBe(480);
    fireEvent.keyDown(handle, { key: "Home" });
    expect(useEvtxLayoutStore.getState().railWidth).toBe(280);
  });

  it("honors a rehydrated layout on mount", async () => {
    localStorage.setItem(
      EVTX_LAYOUT_STORAGE_KEY,
      JSON.stringify({
        version: EVTX_LAYOUT_VERSION,
        state: {
          activeView: "charts",
          panels: { channels: false, insights: true, dock: true },
          railTab: "details",
          railWidth: 400,
          dockHeight: 250,
        },
      }),
    );
    await useEvtxLayoutStore.persist.rehydrate();
    render(<EventLogWorkspace />);
    expect(screen.getByRole("tab", { name: "Charts" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByTestId("evtx-charts-view", {}, { timeout: 10_000 })).toBeVisible();
    expect(region("channels")).not.toBeVisible();
    expect(region("rail")).toHaveStyle({ width: "400px" });
    expect(region("dock")).toHaveStyle({ height: "250px" });
    expect(region("rail")).toBeVisible();
    expect(region("dock")).toBeVisible();
    expect(screen.getByRole("button", { name: "Correlation dock" })).toHaveAttribute("aria-pressed", "true");
  });

  it("links the layout tabs and the tabpanel in both directions", () => {
    render(<EventLogWorkspace />);
    const panel = document.getElementById(EVTX_VIEW_PANEL_ID) as HTMLElement;
    for (const name of ["Table", "Charts"]) {
      fireEvent.click(screen.getByRole("tab", { name }));
      const tab = screen.getByRole("tab", { name });
      expect(tab).toHaveAttribute("aria-controls", panel.id);
      expect(panel).toHaveAttribute("aria-labelledby", tab.id);
    }
  });

  it.each(["click", "Enter", " "])("opens Details on grouped event activation with %j, including reactivation", (key) => {
    onTestFinished(stubGroupedViewport(400));
    const hidden = { panels: { channels: true, insights: false, dock: false }, railTab: "insights" as const };
    useEvtxLayoutStore.setState(hidden);
    render(<EventLogWorkspace />);
    fireEvent.click(screen.getByRole("tab", { name: "Grouped" }));
    fireEvent.click(screen.getByRole("button", { name: /^Event ID 42,/ }));

    const activate = () => {
      expect(region("rail")).not.toBeVisible();
      const row = requireElement(
        document.querySelector<HTMLElement>('[data-evtx-grouped-row="item"]'),
        "the expanded event row",
      );
      if (key === "click") fireEvent.click(row);
      else fireEvent.keyDown(row, { key });
      expect(useEvtxStore.getState().selectedRecordId).toBe(RECORD.id);
      expect(region("rail")).toBeVisible();
      expect(screen.getByRole("tab", { name: "Event 42" })).toHaveAttribute("aria-selected", "true");
    };
    activate();
    act(() => useEvtxLayoutStore.setState(hidden));
    activate();
  });

  it("navigates Details through expanded Grouped events in display order", () => {
    onTestFinished(stubGroupedViewport(1000));
    // Event 1 is older than the eight expanded items. Group 99 is opened first but sorts last.
    const records = [42, 42, 42, 42, 42, 42, 42, 42, 42, 99, 99].map((eventId, index) => {
      const id = index + 1;
      const timestampEpoch = Date.parse(RECORD.timestamp) + id * 1000;
      return {
        ...RECORD, id, eventRecordId: 100 + id, eventId, timestampEpoch,
        timestamp: new Date(timestampEpoch).toISOString(), message: `Example event ${id}`,
      };
    });
    useEvtxStore.setState({ records, sortField: "time", sortDirection: "asc" });
    render(<EventLogWorkspace />);
    fireEvent.click(screen.getByRole("tab", { name: "Grouped" }));
    const grid = within(screen.getByRole("grid", { name: /^Grouped events/ }));
    const toggle = (id: number) =>
      fireEvent.click(grid.getByRole("button", { name: new RegExp(`^Event ID ${id},`) }));
    toggle(99);
    toggle(42);
    const order = () => grid.getAllByTestId("evtx-grouped-item-message").map((row) => row.textContent);
    const expected = [9, 8, 7, 6, 5, 4, 3, 2, 11, 10];
    expect(order()).toEqual(expected.map((id) => `Example event ${id}`));
    const nav = (name: string) =>
      within(screen.getByRole("region", { name: "Event log details" })).getByRole("button", { name });
    fireEvent.click(grid.getAllByTestId("evtx-grouped-item-message")[0]);
    expect(nav("Previous event")).toHaveAttribute("aria-disabled", "true");
    for (const id of expected.slice(1)) {
      fireEvent.click(nav("Next event"));
      expect(useEvtxStore.getState().selectedRecordId).toBe(id);
    }
    expect(nav("Next event")).toHaveAttribute("aria-disabled", "true");
    for (const id of expected.slice(0, -1).reverse()) {
      fireEvent.click(nav("Previous event"));
      expect(useEvtxStore.getState().selectedRecordId).toBe(id);
    }
    fireEvent.click(grid.getAllByTestId("evtx-grouped-item-message")[7]);
    toggle(99);
    expect(order()).toEqual(expected.slice(0, 8).map((id) => `Example event ${id}`));
    expect(nav("Next event")).toHaveAttribute("aria-disabled", "true");
    fireEvent.click(nav("Previous event"));
    expect(useEvtxStore.getState().selectedRecordId).toBe(3);
    toggle(42);
    expect(useEvtxStore.getState().selectedRecordId).toBe(3);
    expect(nav("Previous event")).toHaveAttribute("aria-disabled", "true");
    expect(nav("Next event")).toHaveAttribute("aria-disabled", "true");
  });

  it("renders the Grouped view, selects an expanded event, and Show all returns to the table filtered", () => {
    // jsdom does no layout; the virtualized list needs a viewport height to render rows.
    onTestFinished(stubGroupedViewport(400));
    render(<EventLogWorkspace />);
    fireEvent.click(screen.getByRole("tab", { name: "Grouped" }));
    const panel = screen.getByRole("tabpanel", { name: "Grouped" });
    const grouped = within(panel).getByRole("grid", { name: /^Grouped events, 1 group by Event ID$/ });
    expect(grouped).toBeVisible();
    expect(screen.getByTestId("records-table")).not.toBeVisible();
    expect(screen.queryByText("Grouped view")).toBeNull();

    fireEvent.click(within(grouped).getByRole("button", { name: /^Event ID 42,/ }));
    // Selecting an expanded event selects the record for every view (spec 9).
    const event = requireElement(
      grouped.querySelector<HTMLElement>('[data-evtx-grouped-row="item"]'),
      "the expanded event row",
    );
    fireEvent.click(event);
    expect(useEvtxStore.getState().selectedRecordId).toBe(RECORD.id);
    expect(event).toHaveAttribute("aria-selected", "true");
    fireEvent.click(within(grouped).getByRole("button", { name: "Show all 1 in table" }));
    expect(useEvtxStore.getState().filterEventIds).toBe("42");
    expect(screen.getByRole("tab", { name: "Table" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByTestId("records-table")).toBeVisible();
    // The selection made in the Grouped view is still the selection in the table.
    expect(useEvtxStore.getState().selectedRecordId).toBe(RECORD.id);
  });

  it.each([RECORD.sourceLabel, "replacement.evtx"])("drops expanded Grouped rows immediately when a new load replaces the source (%s)", (sourceLabel) => {
    useEvtxStore.setState({ sourcePaths: [RECORD.sourceLabel] });
    onTestFinished(stubGroupedViewport(400));
    vi.useFakeTimers();
    try {
      render(<EventLogWorkspace />);
      fireEvent.click(screen.getByRole("tab", { name: "Grouped" }));
      fireEvent.click(screen.getByRole("button", { name: /^Event ID 42,/ }));
      const previous = screen.getByTestId("evtx-grouped-item-message");
      expect(previous).toBeVisible();
      expect(screen.getByRole("button", { name: "Show all 1 in table" })).toBeVisible();

      // A new capture can reuse the old numeric row ID before the debounce fires.
      const replacement = { ...RECORD, eventId: 1000, eventRecordId: 102, sourceLabel };
      act(() => useEvtxStore.setState((state) => ({
        loadGeneration: state.loadGeneration + 1,
        sourcePaths: [replacement.sourceLabel],
        records: [replacement],
      })));

      expect.soft(previous).not.toBeInTheDocument();
      expect.soft(screen.queryByRole("button", { name: /^Show all / })).toBeNull();
      expect.soft(screen.queryByRole("button", { name: /^Event ID 42,/ })).toBeNull();
      expect(screen.getByRole("button", { name: /^Event ID 1000,/ })).toBeVisible();
    } finally {
      vi.useRealTimers();
    }
  });

  it("loads the Timeline swimlanes behind the same tablist", async () => {
    render(<EventLogWorkspace />);
    fireEvent.click(screen.getByRole("tab", { name: "Timeline" }));
    const panel = screen.getByRole("tabpanel", { name: "Timeline" });
    expect(await within(panel).findByTestId("timeline-swimlanes")).toBeVisible();
    expect(screen.getByTestId("records-table")).not.toBeVisible();
  });

  it("shows the pending Correlation view behind the same tablist", async () => {
    render(<EventLogWorkspace />);
    const name = "Correlation";
    fireEvent.click(screen.getByRole("tab", { name }));
    expect(screen.getByRole("tablist", { name: "Layout" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name })).toHaveAttribute("aria-selected", "true");
    const panel = screen.getByRole("tabpanel", { name });
    const view = await within(panel).findByTestId("correlation-view");
    expect(view).toBeVisible();
    expect(view).toHaveTextContent("Reading correlation edges");
    expect(screen.getByTestId("records-table")).not.toBeVisible();
  });

  it("loads the Charts view lazily behind the same tablist", async () => {
    render(<EventLogWorkspace />);
    fireEvent.click(screen.getByRole("tab", { name: "Charts" }));
    expect(screen.getByRole("tab", { name: "Charts" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByTestId("evtx-charts-view", {}, { timeout: 10_000 })).toBeVisible();
    const charts = screen.getByRole("tabpanel", { name: "Charts" });
    expect(within(charts).getAllByRole("figure")).toHaveLength(4);
    expect(screen.getAllByRole("figure")).toHaveLength(5);
    expect(screen.getByTestId("records-table")).not.toBeVisible();
  });

  it("keeps selection and filters when switching views and returning to the table", () => {
    useEvtxStore.setState({ selectedRecordId: RECORD.id, filterSearch: "kept" });
    render(<EventLogWorkspace />);
    const table = screen.getByTestId("records-table");
    fireEvent.click(screen.getByRole("tab", { name: "Charts" }));
    fireEvent.click(screen.getByRole("tab", { name: "Table" }));
    expect(useEvtxStore.getState().selectedRecordId).toBe(RECORD.id);
    expect(useEvtxStore.getState().filterSearch).toBe("kept");
    expect(screen.getByTestId("records-table")).toBe(table);
    expect(table).toBeVisible();
  });

  it("mounts the Insights rail in the rail region and no longer renders the old card or bottom pane", () => {
    render(<EventLogWorkspace />);

    const rail = region("rail");
    expect(rail).not.toBeNull();
    expect(within(rail as HTMLElement).getByRole("tablist", { name: "Rail tabs" })).toBeInTheDocument();
    // The diagnosis lives in the rail only: once, and not above the body.
    const diagnosis = screen.getAllByLabelText("Operational diagnosis");
    expect(diagnosis).toHaveLength(1);
    expect(rail).toContainElement(diagnosis[0]);
    // No selection, no details pane; with one, the pane is in the rail and not under the grid.
    expect(screen.queryByRole("region", { name: "Event log details" })).toBeNull();
    act(() => selectRecordAndShowDetails(RECORD.id));
    const detail = screen.getByRole("region", { name: "Event log details" });
    expect(rail).toContainElement(detail);
    expect(region("main")).not.toContainElement(detail);
  });

  it("selecting a record switches the rail to Details and shows a hidden rail", () => {
    useEvtxLayoutStore.setState({ panels: { channels: true, insights: false, dock: false } });
    render(<EventLogWorkspace />);
    expect(region("rail")).not.toBeVisible();

    act(() => selectRecordAndShowDetails(RECORD.id));

    expect(region("rail")).toBeVisible();
    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
    expect(screen.getByRole("tab", { name: "Event 42" })).toHaveAttribute("aria-selected", "true");
  });

  it("shows the Loading view fallback inside the tabpanel while a lazy view loads, with the tablist mounted", async () => {
    let resolveView!: (module: { default: () => React.ReactElement }) => void;
    const Lazy = lazy(
      () =>
        new Promise<{ default: () => React.ReactElement }>((resolve) => {
          resolveView = resolve;
        }),
    );
    const placeholder: EvtxViewEntry = { keepAlive: false, render: () => <div>stub</div> };
    const views: Record<string, EvtxViewEntry> = {
      table: placeholder,
      grouped: placeholder,
      timeline: placeholder,
      charts: { keepAlive: false, render: () => <Lazy /> },
      correlation: placeholder,
    };
    useEvtxLayoutStore.setState({ activeView: "charts" });
    render(
      <>
        <EvtxViewBar nowEpoch={0} />
        <EvtxViewHost views={views as never} activeView="charts" />
      </>,
    );
    const panel = screen.getByRole("tabpanel");
    expect(screen.getByRole("tablist", { name: "Layout" })).toBeInTheDocument();
    expect(panel).toHaveTextContent("Loading view");

    await act(async () => {
      resolveView({ default: () => <div>Charts loaded</div> });
    });
    expect(panel).toHaveTextContent("Charts loaded");
    expect(panel).not.toHaveTextContent("Loading view");
    expect(screen.getByRole("tablist", { name: "Layout" })).toBeInTheDocument();
  });
});

describe("EventLogWorkspace Charts view wiring", () => {
  const fresh = { ...RECORD, timestampEpoch: Date.now(), timestamp: new Date().toISOString() };

  beforeEach(() => {
    localStorage.clear();
    useEvtxLayoutStore.setState({ ...sanitizeLayout(undefined), activeView: "charts" });
    useEvtxStore.getState().reset();
    useEvtxStore.setState({
      records: [fresh],
      channels: [
        { name: "Application", eventCount: 1, sourceType: "live" },
        { name: "System", eventCount: 0, sourceType: "live" },
        { name: "Setup", eventCount: 0, sourceType: "live" },
      ],
      selectedChannels: new Set(["Application"]),
      loadedChannels: new Set(["Application"]),
      isLoading: false,
      sourceMode: "files",
      timeWindow: "all",
    });
    useLogStore.setState({ entries: [], activeSource: null, sourceOpenMode: "merged" });
  });

  afterEach(cleanup);

  const eventsTile = async () => {
    render(<EventLogWorkspace />);
    await screen.findByTestId("evtx-charts-view", {}, { timeout: 10_000 });
    return requireElement(document.querySelector<HTMLElement>('[data-kpi="events"]'), "the Events KPI");
  };

  const logLine = (filePath: string) => ({ filePath }) as unknown as LogEntry;

  it("counts distinct event-record channels in files mode, and the window as all loaded", async () => {
    const system = (id: number, sourceLabel: string): EvtxRecord => ({
      ...fresh,
      id,
      eventRecordId: 100 + id,
      channel: "System",
      sourceLabel,
    });
    const archivedLog: EvtxRecord = {
      ...fresh,
      id: 9,
      originKind: "log",
      channel: "bundle.zip::logs/agent.log",
      sourceLabel: "bundle.zip::logs/agent.log",
    };
    useEvtxStore.setState({
      // Two files share the channel name "System"; an archived text log's channel is its label;
      // the parse result also lists channels of files that contributed no records.
      records: [fresh, system(2, "System.evtx"), system(3, "Archive-System-2026.evtx"), archivedLog],
    });
    const tile = await eventsTile();
    expect(tile).toHaveTextContent("Events (all loaded)");
    expect(tile).toHaveTextContent("2 channels · 1 text log");
  });

  it("counts completed loads (not enumerated channels) in live mode", async () => {
    useEvtxStore.setState({ sourceMode: "live", timeWindow: "7d" });
    const tile = await eventsTile();
    expect(tile).toHaveTextContent("Events (7 d)");
    expect(tile).toHaveTextContent("1 channel · 0 text logs");
  });

  it("counts text-log sources, not lines", async () => {
    useLogStore.setState({
      entries: [logLine("C:/logs/a.log"), logLine("C:/logs/a.log"), logLine("C:/logs/a.log")],
    });
    expect(await eventsTile()).toHaveTextContent("1 channel · 1 text log");
  });

  it("counts two text-log sources as text logs", async () => {
    useLogStore.setState({ entries: [logLine("C:/logs/a.log"), logLine("C:/logs/b.log")] });
    expect(await eventsTile()).toHaveTextContent("1 channel · 2 text logs");
  });

  it("shows a loading state, not 'no events', while a load runs with records present", async () => {
    useEvtxStore.setState({ isLoading: true });
    render(<EventLogWorkspace />);
    const charts = within(screen.getByRole("tabpanel", { name: "Charts" }));
    await charts.findByText("Loading events...", {}, { timeout: 10_000 });
    expect(screen.queryByText(/No events to chart/)).toBeNull();
  });

  it("does not say 'No events' between a load ending and its records being drawn", async () => {
    useEvtxStore.setState({ isLoading: true });
    render(<EventLogWorkspace />);
    // Real timers until the lazy chunk has loaded; fake timers only for the flip.
    const charts = within(screen.getByRole("tabpanel", { name: "Charts" }));
    await charts.findByText("Loading events...", {}, { timeout: 10_000 });
    vi.useFakeTimers();
    try {
      // The visible rows come back in the same store update that ends the load.
      act(() => {
        useEvtxStore.setState({ isLoading: false });
      });
      expect(screen.queryByText(/No events to chart/)).toBeNull();
      expect(charts.getByText("Loading events...")).toBeInTheDocument();
      act(() => {
        vi.advanceTimersByTime(CHART_DATA_THROTTLE_MS - 1);
      });
      expect(screen.queryByText(/No events to chart/)).toBeNull();
      expect(charts.getByText("Loading events...")).toBeInTheDocument();
      act(() => {
        vi.advanceTimersByTime(1);
      });
      expect(screen.queryByText(/No events to chart/)).toBeNull();
      expect(charts.queryByText("Loading events...")).toBeNull();
      expect(screen.getByTestId("kpi-value-events")).toHaveTextContent("1");
    } finally {
      vi.useRealTimers();
    }
  });

  it("shows n/a for the chains tile until a timeline page exists", async () => {
    await eventsTile();
    expect(screen.getByTestId("kpi-value-chains").textContent).toBe("n/a");
  });

  // Files are measured from the capture's end (owner ruling b), so "Last 24 h" of an old export is
  // the last 24 hours it holds. A live source is measured from the clock.
  describe("the window of a saved capture", () => {
    const HOUR = 60 * 60 * 1000;
    const END = Date.parse("2026-08-10T12:00:00.000Z");
    const at = (id: number, epoch: number, channel = "Application"): EvtxRecord => ({
      ...RECORD,
      id,
      eventRecordId: 100 + id,
      channel,
      timestampEpoch: epoch,
      timestamp: new Date(epoch).toISOString(),
    });
    const events = () => screen.getByTestId("kpi-value-events").textContent;
    const setUp = (records: EvtxRecord[], overrides: Record<string, unknown>) =>
      useEvtxStore.setState({
        records,
        selectedChannels: new Set(["Application", "System"]),
        sourceMode: "files",
        timeWindow: "24h",
        ...overrides,
      });
    const show = async (records: EvtxRecord[], overrides: Record<string, unknown> = {}) => {
      setUp(records, overrides);
      await eventsTile();
    };
    /** The view replaces itself with its empty state when nothing is in the window. */
    const showEmpty = async (records: EvtxRecord[], overrides: Record<string, unknown> = {}) => {
      setUp(records, overrides);
      render(<EventLogWorkspace />);
      await screen.findByText("No events to chart. Load events or relax the filters.", {}, { timeout: 10_000 });
    };
    const capture = [at(1, END - 48 * HOUR), at(2, END - 10 * HOUR), at(3, END)];

    it("means the last 24 hours the capture holds, however old the capture is", async () => {
      await show(capture);
      expect(events()).toBe("2");
    });

    it("leaves a fresh load alone: All time shows every record, old or not", async () => {
      await show(capture, { timeWindow: "all" });
      expect(events()).toBe("3");
    });

    it("is moved, for every window, by one record stamped far in the future", async () => {
      // The ruled behaviour: the capture's end is the latest usable timestamp, so a single
      // far-future record becomes the end and the other records fall out of the window.
      await show([...capture, at(4, END + 400 * 24 * HOUR)]);
      expect(events()).toBe("1");
    });

    it("does not move when channels are selected or deselected", async () => {
      // System holds the latest record, so the window ends there even while only Application is
      // selected, and Application's records, which are older than that window, are out of it.
      await showEmpty([...capture, at(5, END + 30 * HOUR, "System")], {
        selectedChannels: new Set(["Application"]),
      });
    });

    it("follows the source: the window is the clock's as soon as the source is live", async () => {
      await show(capture);
      expect(events()).toBe("2");
      act(() => useEvtxStore.setState({ sourceMode: "live" }));
      await screen.findByText("No events to chart. Load events or relax the filters.");
    });

    it("measures a live source from the clock, not from its newest record", async () => {
      await showEmpty(capture, { sourceMode: "live" });
    });
  });

  describe("the previous-period comparison", () => {
    const compare = () => screen.getByRole("button", { name: "Compare with previous period" });
    const hook = vi.mocked(useEvtxChartComparison);

    it("is built only while Charts is the active view, from the grid's own instant", async () => {
      hook.mockClear();
      useEvtxLayoutStore.setState({ activeView: "table" });
      render(<EventLogWorkspace />);
      await screen.findByTestId("records-table");
      expect(hook).toHaveBeenCalled();
      expect(hook.mock.calls.every(([active]) => active === false)).toBe(true);
      cleanup();

      hook.mockClear();
      useEvtxLayoutStore.setState({ activeView: "charts" });
      vi.useFakeTimers({ toFake: ["Date"] });
      try {
        vi.setSystemTime(Date.parse("2026-08-10T12:00:00.000Z"));
        await eventsTile();
        // The clock moves, and a change that is not one of the grid's inputs renders it again.
        vi.setSystemTime(Date.parse("2026-08-10T15:00:00.000Z"));
        act(() => useEvtxStore.setState({ selectedRecordId: 1 }));
      } finally {
        vi.useRealTimers();
      }
      expect(hook.mock.calls.length).toBeGreaterThan(1);
      expect(hook.mock.calls.every(([active]) => active === true)).toBe(true);
      // The grid's instant, not the clock: one finite number that did not move with the clock.
      const instants = new Set(hook.mock.calls.map(([, nowEpoch]) => nowEpoch));
      expect(instants.size).toBe(1);
      expect(Number.isFinite([...instants][0])).toBe(true);
    });

    it("offers Compare, disabled with the reason, for All time (the default for opened files)", async () => {
      await eventsTile();
      expect(compare()).toHaveAttribute("aria-disabled", "true");
      expect(screen.getByTestId("comparison-disabled-reason").textContent).toBe(
        "All time has no previous period.",
      );
    });

    it("names the capture that cannot speak for the previous period, in the comparison's words", async () => {
      useEvtxStore.setState({ timeWindow: "24h" });
      await eventsTile();
      expect(compare()).toHaveAttribute("aria-disabled", "true");
      expect(screen.getByTestId("comparison-disabled-reason").textContent).toBe(
        "The loaded files do not cover the previous period. sample.evtx (Application) does not span it. No selected channel has entries that can be compared.",
      );
    });

    it("offers Compare in live mode for a window with a previous period, and states a refusal in the comparison's words", async () => {
      useEvtxStore.setState({ sourceMode: "live", timeWindow: "24h" });
      await eventsTile();
      expect(compare()).not.toHaveAttribute("aria-disabled", "true");
      fireEvent.click(compare());
      // Nothing was read under this test's store, so the comparison cannot fix its current period.
      await vi.waitFor(() =>
        expect(screen.getByTestId("comparison-status").textContent).toBe(
          "Comparison unavailable: When Application was read is not recorded, so the current period cannot be compared.",
        ),
      );
    });
  });
});
