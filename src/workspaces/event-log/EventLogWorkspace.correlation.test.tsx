/**
 * The workspace's wiring of the shared correlation model and the Correlation view. The analysis
 * session is faked (as in the other workspace integration tests) with a first page that holds a
 * real engine-shaped exact pair, so the REAL hook builds a real model with no further IPC, and the
 * REAL lazy view, view bar and Escape handler are exercised end to end.
 */
import { requireFixture } from "../../test-utils/require-fixture";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const listeners = vi.hoisted(() => new Map<string, (event: { payload: unknown }) => void>());
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn((name: string, handler: (event: { payload: unknown }) => void) => {
    listeners.set(name, handler);
    return Promise.resolve(() => undefined);
  }),
}));

const mocks = vi.hoisted(() => ({
  buildAnalysis: vi.fn(),
  closeAnalysis: vi.fn(),
  queryTimeline: vi.fn(),
  queryOrigins: vi.fn(),
  queryGapSources: vi.fn(),
  queryEdges: vi.fn(),
  queryWindow: vi.fn(),
  hook: vi.fn(),
  rail: vi.fn(),
  viewLoaded: vi.fn(),
  dockLoaded: vi.fn(),
}));

vi.mock("../../lib/commands", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../lib/commands")>()),
  closeEventLogAnalysisSession: mocks.closeAnalysis,
  startEventLogTail: async ({ requestId, channel }: { requestId: string; channel: string }) => ({
    requestId, channel, mode: "subscription", active: true, nextSequence: 0, coverageGaps: [],
  }),
  stopEventLogTail: async (requestId: string, channel: string) => ({
    requestId, channel, mode: "subscription", active: false, nextSequence: 1, coverageGaps: [],
  }),
  queryEventLogAnalysisTimeline: mocks.queryTimeline,
  queryEventLogAnalysisTimelineOrigins: mocks.queryOrigins,
  queryEventLogAnalysisGapSources: mocks.queryGapSources,
  queryEventLogAnalysisEdges: mocks.queryEdges,
  queryEventLogAnalysisTimelineWindow: mocks.queryWindow,
}));
vi.mock("./event-analysis-session", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./event-analysis-session")>()),
  buildEventLogAnalysisSession: mocks.buildAnalysis,
  EventLogAnalysisCancelled: class EventLogAnalysisCancelled extends Error {},
}));
vi.mock("./SourcePicker", () => ({ SourcePicker: () => null }));
vi.mock("./ChannelPicker", () => ({ ChannelPicker: () => null }));
vi.mock("./EvtxFilterBar", () => ({ EvtxFilterBar: () => null }));
vi.mock("./EvtxCoverageBanner", () => ({ EvtxCoverageBanner: () => null }));
vi.mock("./EvtxTimeline", () => ({ EvtxTimeline: () => null }));
vi.mock("./EvtxInsightsRail", () => ({
  EvtxInsightsRail: (props: unknown) => {
    mocks.rail(props);
    return null;
  },
}));
vi.mock("./UnifiedTimelineView", () => ({ UnifiedTimelineView: () => null }));
vi.mock("./EvtxGroupedView", () => ({
  EvtxGroupedView: ({ linkedRecordIds }: { linkedRecordIds?: ReadonlySet<number> }) => (
    <span data-testid="grouped-link-ids">{linkedRecordIds && [...linkedRecordIds].sort().join(",")}</span>
  ),
}));
// Counts how often the lazy view's module is evaluated: once it is first needed, not before.
vi.mock("./EvtxCorrelationView", async (importOriginal) => {
  mocks.viewLoaded();
  return importOriginal<typeof import("./EvtxCorrelationView")>();
});
// The same for the dock: its module is evaluated when the dock is first shown.
vi.mock("./EvtxCorrelationDock", async (importOriginal) => {
  mocks.dockLoaded();
  return importOriginal<typeof import("./EvtxCorrelationDock")>();
});
// The real hook, with its options recorded.
vi.mock("./useEvtxCorrelation", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./useEvtxCorrelation")>();
  return {
    ...actual,
    useEvtxCorrelation: (options: Parameters<typeof actual.useEvtxCorrelation>[0]) => {
      mocks.hook(options);
      return actual.useEvtxCorrelation(options);
    },
  };
});

import { EventLogWorkspace } from "./EventLogWorkspace";
import workspaceSource from "./EventLogWorkspace.tsx?raw";
import {
  T0,
  eventItem,
  fixtureEdges,
  recordFor,
  rid,
} from "./evtx-correlation-test-fixtures";
import { ANALYSIS_BUILDING_TEXT } from "./evtx-correlation-copy";
import { evtxViewTabId, sanitizeLayout, useEvtxLayoutStore } from "./evtx-layout-store";
import { useEvtxCorrelationStore } from "./evtx-correlation-store";
import { useEvtxStore } from "./evtx-store";
import { deferred } from "../../test-utils/deferred";
import { useLogStore } from "../../stores/log-store";
import type { UseEvtxCorrelationOptions } from "./useEvtxCorrelation";
import type { LogEntry } from "../../types/log";

const EDGES = fixtureEdges("exactPair");

const analysisItems = () => [
  eventItem(1, recordFor(1).timestampEpoch, "error", "first failed"),
  eventItem(2, recordFor(2).timestampEpoch, "info", "second ok"),
];

function analysisResult(sessionId: string, eventItems = 2, pageable = false) {
  const items = analysisItems();
  const status = {
    sessionId,
    revision: 1,
    totalItems: items.length,
    eventItems,
    logItems: 0,
    totalUnplaced: 0,
    totalEdges: EDGES.length,
    totalCoverageGaps: 0,
    finalized: true,
  };
  return {
    status,
    initialPage: {
      sessionId,
      revision: status.revision,
      offset: 0,
      // An incomplete first page requires a lookup for the chain endpoints.
      nextOffset: pageable ? 1_000 : null,
      serializedBytes: 1_024,
      totalItems: status.totalItems,
      eventItems: status.eventItems,
      logItems: status.logItems,
      totalUnplaced: status.totalUnplaced,
      totalEdges: status.totalEdges,
      totalCoverageGaps: status.totalCoverageGaps,
      items,
      unplacedPreview: [],
      edgesPreview: EDGES,
      coverageGapsPreview: [],
      coverageGapSources: { sources: [], totalSources: 0 },
    },
    diagnosis: {},
  };
}

function seed(): void {
  const records = [
    recordFor(1),
    recordFor(2),
    { ...recordFor(3), level: "Warning" as const },
  ];
  useEvtxStore.getState().reset();
  useEvtxStore.setState({
    records,
    channels: [{ name: "System", eventCount: records.length, sourceType: { file: { path: "sample.evtx" } } }],
    selectedChannels: new Set(["System"]),
    loadedChannels: new Set(["System"]),
    sourceMode: "files",
    timeWindow: "all",
    timeZoneMode: "utc",
    isLoading: false,
  });
}

const hookCalls = () => mocks.hook.mock.calls.map((call) => call[0] as UseEvtxCorrelationOptions);
const lastHookCall = () => {
  const calls = hookCalls();
  return requireFixture(calls[calls.length - 1]);
};
const tab = (name: string) => screen.getByRole("tab", { name });
type RailScope = { visibleCount: number; loadedCount: number; textLogCount: number } | null;
const lastRailScope = (): RailScope => {
  const calls = mocks.rail.mock.calls;
  return (calls[calls.length - 1]?.[0] as { scope?: RailScope } | undefined)?.scope ?? null;
};

beforeEach(() => {
  vi.clearAllMocks();
  mocks.queryOrigins.mockReset();
  mocks.buildAnalysis.mockReset();
  localStorage.clear();
  mocks.closeAnalysis.mockResolvedValue(undefined);
  let built = 0;
  mocks.buildAnalysis.mockImplementation(async () => analysisResult(`session-${(built += 1)}`));
  mocks.queryWindow.mockImplementation(async (sessionId: string, startMs: number, endMs: number) => {
    const items = analysisItems().filter(
      (item) => item.timestampMs >= startMs && item.timestampMs <= endMs,
    );
    return {
      sessionId,
      revision: 1,
      startMs,
      endMs,
      offset: 0,
      nextOffset: null,
      totalItems: 2,
      windowItems: items.length,
      windowItemsBeforeCenter: items.filter((item) => item.timestampMs - startMs < endMs - item.timestampMs).length,
      omittedItems: 0,
      items,
      serializedBytes: 1_024,
    };
  });
  useEvtxLayoutStore.setState({
    activeView: "table",
    railTab: "insights",
    panels: { channels: true, insights: true, dock: false },
  });
  useEvtxCorrelationStore.setState({ selectedChainId: null });
  useLogStore.setState({ entries: [], activeSource: null, sourceOpenMode: "merged" });
  seed();
});
afterEach(cleanup);

describe("what the workspace gives the shared hook", () => {
  it("has not loaded the view's module before the Correlation view is chosen", () => {
    render(<EventLogWorkspace />);
    expect(mocks.viewLoaded).not.toHaveBeenCalled();
    expect(workspaceSource).toMatch(/lazy\(\(\) => import\("\.\/EvtxCorrelationView"\)\)/);
    // The hook and the provider are not lazy: the Insights card reads them without the view.
    expect(workspaceSource).not.toMatch(/lazy\(\(\) => import\("\.\/useEvtxCorrelation"\)\)/);
    expect(hookCalls().length).toBeGreaterThan(0);
  });

  it("passes the session's status and its first page as one stable object, and pending while it is built", async () => {
    render(<EventLogWorkspace />);
    await waitFor(() => expect(lastHookCall().status).not.toBeNull());
    const calls = hookCalls();
    // While the session is being built the hook is told so, with no status and no page.
    expect(calls.some((call) => call.pending && call.status === null && call.initialPage === null)).toBe(true);
    const published = calls.filter((call) => call.initialPage !== null);
    expect(published.length).toBeGreaterThan(0);
    // One object for the life of the session: a fresh one per render would restart the hook each time.
    expect(new Set(published.map((call) => call.initialPage)).size).toBe(1);
    const built = await requireFixture(mocks.buildAnalysis.mock.results[0]).value;
    expect(requireFixture(published[0]).initialPage).toBe(built.initialPage);
    expect(requireFixture(published[0]).status).toBe(built.status);
    expect(lastHookCall().pending).toBe(false);
  });

  it("asks for items only while the Correlation view is the one shown", async () => {
    render(<EventLogWorkspace />);
    await waitFor(() => expect(lastHookCall().status).not.toBeNull());
    expect(hookCalls().every((call) => call.needItems === false)).toBe(true);
    fireEvent.click(tab("Correlation"));
    await waitFor(() => expect(lastHookCall().needItems).toBe(true));
    // The module was evaluated when the view was first chosen, not before (the first test checked).
    await screen.findByTestId("correlation-view");
    expect(mocks.viewLoaded).toHaveBeenCalledTimes(1);
    fireEvent.click(tab("Table"));
    await waitFor(() => expect(lastHookCall().needItems).toBe(false));
    fireEvent.click(tab("Charts"));
    expect(lastHookCall().needItems).toBe(false);
  });

  it("also asks for them while the Chains tab is the one the visible rail shows (#841)", async () => {
    render(<EventLogWorkspace />);
    await waitFor(() => expect(lastHookCall().status).not.toBeNull());
    expect(lastHookCall().needItems).toBe(false);
    // The Chains tab lists titles, spans and steps, which only the entries give.
    act(() => useEvtxLayoutStore.getState().setRailTab("chains"));
    await waitFor(() => expect(lastHookCall().needItems).toBe(true));
    // On any main view, not only the Table.
    fireEvent.click(tab("Charts"));
    expect(lastHookCall().needItems).toBe(true);
    // A rail that is hidden shows no tab, so it asks for nothing.
    act(() => useEvtxLayoutStore.getState().setPanel("insights", false));
    await waitFor(() => expect(lastHookCall().needItems).toBe(false));
    act(() => useEvtxLayoutStore.getState().setPanel("insights", true));
    await waitFor(() => expect(lastHookCall().needItems).toBe(true));
    // Another rail tab asks for nothing.
    act(() => useEvtxLayoutStore.getState().setRailTab("details"));
    await waitFor(() => expect(lastHookCall().needItems).toBe(false));
    act(() => useEvtxLayoutStore.getState().setRailTab("insights"));
    await waitFor(() => expect(lastHookCall().needItems).toBe(false));
  });

  it("asks for them for the Correlation view whatever the rail shows", async () => {
    render(<EventLogWorkspace />);
    await waitFor(() => expect(lastHookCall().status).not.toBeNull());
    act(() => useEvtxLayoutStore.getState().setPanel("insights", false));
    fireEvent.click(tab("Correlation"));
    await waitFor(() => expect(lastHookCall().needItems).toBe(true));
  });

  it("decides it with the layout store's one rule, not a rule of its own", () => {
    expect(workspaceSource).toMatch(/\bcorrelationItemsNeeded\b/);
    expect(workspaceSource).not.toMatch(/activeView === "correlation"[^\n]*needItems|needItems:\s*activeView/);
  });

  it("rebuilds the session from Correlation after a failed first build and repeated failure", async () => {
    mocks.buildAnalysis.mockRejectedValueOnce(new Error("first failure")).mockRejectedValueOnce(new Error("second failure"));
    render(<EventLogWorkspace />);
    fireEvent.click(tab("Correlation"));
    const view = await screen.findByTestId("correlation-view");
    await screen.findByText(/Unified timeline could not be built: first failure/);
    const retry = within(view).getByRole("button", { name: "Retry" });
    retry.focus();
    fireEvent.click(retry);
    const next = await screen.findByText(/Correlation could not be built: second failure/);
    expect(next).toBeVisible();
    const again = within(screen.getByTestId("correlation-view")).getByRole("button", { name: "Retry" });
    expect(again).toHaveFocus();
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2);
    for (const read of [mocks.queryTimeline, mocks.queryOrigins, mocks.queryEdges]) expect(read).not.toHaveBeenCalled();

    fireEvent.click(again);
    const list = await screen.findByRole("listbox", { name: /Correlation chains/ });
    expect(list).toHaveFocus();
    expect(await within(list).findByRole("option", { name: /Exact/ })).toBeVisible();
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(3);
    const first = mocks.buildAnalysis.mock.calls[0]?.[0];
    const retried = mocks.buildAnalysis.mock.calls[2]?.[0];
    // The archive adapter allocates a new array per build. Verify every input and the original Windows event identities.
    expect(retried.records).toStrictEqual(first.records);
    expect(retried.entries).toStrictEqual(first.entries);
    expect(retried.coverageGaps).toStrictEqual(first.coverageGaps);
    for (const [index, record] of first.records.entries()) expect(retried.records[index]).toBe(record);
    expect(screen.queryByText(/could not be built/i)).toBeNull();
  });

  it("keeps Retry focused after a replacement session fails twice", async () => {
    render(<EventLogWorkspace />);
    fireEvent.click(tab("Correlation"));
    await screen.findByRole("option", { name: /Exact/ });
    mocks.buildAnalysis.mockRejectedValueOnce(new Error("replacement failed")).mockRejectedValueOnce(new Error("failed again"));
    act(() => useEvtxStore.setState({ filterLevels: new Set(["Information"]) }));
    await screen.findByText("Correlation could not be built: replacement failed");
    const retry = within(screen.getByTestId("correlation-view")).getByRole("button", { name: "Retry" });
    retry.focus();
    fireEvent.click(retry);
    await screen.findByText("Correlation could not be built: failed again");
    expect(within(screen.getByTestId("correlation-view")).getByRole("button", { name: "Retry" })).toHaveFocus();
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(3);
  });
});

/**
 * V1: one scope per session, read at one moment, for the Correlation view and the Insights rail.
 * `visible` and the text logs are what the session was BUILT from; `loaded` is what the store holds
 * at the PUBLISH. An event the filter hides that arrives while the build is pending is loaded, and
 * the session was not built from it, so the session is narrowed on both surfaces.
 */
describe("the scope of a session published after a hidden event arrived during its build (V1)", () => {
  const SESSION_SCOPE = { visibleCount: 3, loadedCount: 4, textLogCount: 3 };
  const logEntry = (n: number) => ({ id: n, lineNumber: n, message: `log ${n}` }) as unknown as LogEntry;
  const hiddenRecord = (n: number) => ({ ...recordFor(n), level: "Verbose" as const });

  /** Three visible events, a filter that hides Verbose, three text logs, and a build left pending. */
  async function buildPendingWithAHiddenAppend() {
    const records = [recordFor(1), recordFor(2), { ...recordFor(3), level: "Warning" as const }];
    act(() => {
      useEvtxStore.setState({ records, filterLevels: new Set(["Information", "Warning"]) });
      useLogStore.setState({ entries: [logEntry(1), logEntry(2), logEntry(3)], sourceOpenMode: "merged" });
    });
    const build = deferred<ReturnType<typeof analysisResult>>();
    mocks.buildAnalysis.mockImplementationOnce(() => build.promise);
    render(<EventLogWorkspace />);
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
    // The snapshot holds three visible events and three loaded. Now a fourth arrives and the
    // filter hides it: the visible set is the same, so the build is neither restarted nor cancelled.
    act(() => useEvtxStore.setState({ records: [...useEvtxStore.getState().records, hiddenRecord(4)] }));
    await new Promise((resolve) => setTimeout(resolve, 150));
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1);
    await act(async () => {
      build.resolve(analysisResult("hidden-append"));
    });
    await waitFor(() => expect(lastHookCall().scope).not.toBeNull());
    // The session that was published is the one whose build was left pending, built exactly once.
    expect(lastHookCall().status?.sessionId).toBe("hidden-append");
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1);
  }

  it("keeps the narrowing disclosure without calling source-filtered text logs unscoped", async () => {
    const entry = { ...logEntry(1), filePath: "C:/logs/AppIntent.log", timestamp: 1_000 };
    useLogStore.setState({ entries: [entry], sourceOpenMode: "merged" });
    useEvtxStore.setState({ filterLevels: new Set(["Information"]) });
    const { quickFilter, setQuickFilter } = useEvtxStore.getState();
    setQuickFilter({ ...quickFilter, mode: "fieldQuery", action: "hide", query: "source:Other.log" });
    render(<EventLogWorkspace />);
    await waitFor(() => expect(lastHookCall().status).not.toBeNull());
    expect(lastHookCall().scope).toMatchObject({ visibleCount: 2, loadedCount: 3, textLogCount: 1, textLogsScoped: true });
    expect(lastRailScope()).toBe(lastHookCall().scope);
    fireEvent.click(tab("Correlation"));
    await screen.findAllByRole("option");
    const notice = await screen.findByTestId("correlation-notices");
    expect(notice).toHaveTextContent("Links and strengths are computed over the 2 events visible.");
    expect(notice).toHaveTextContent("Events outside the view can make an Exact link ambiguous.");
    expect(notice).not.toHaveTextContent("Text logs are not scoped.");
  });

  async function expectTextOnlyClippingDisclosure() {
    const { writeText } = await import("@tauri-apps/plugin-clipboard-manager");
    const clipboard = vi.mocked(writeText).mockClear().mockResolvedValueOnce(undefined);
    fireEvent.click(tab("Correlation"));
    await within(await screen.findByTestId("correlation-view")).findByRole("figure", { name: /^Lane plot for / }, { timeout: 3_000 });
    fireEvent.click(screen.getByRole("button", { name: "Copy as text" }));
    await waitFor(() => expect(clipboard).toHaveBeenCalledOnce());
    const copied = requireFixture(clipboard.mock.calls[0])[0];
    for (const text of [screen.queryByTestId("correlation-notices")?.textContent ?? "", copied]) {
      expect.soft(text).toContain("Text log entries were limited to the active time range.");
      expect.soft(text).not.toContain("Text logs are not scoped.");
      expect.soft(text).not.toContain("Events outside the view");
      expect.soft(text).not.toContain("Exact link ambiguous");
    }
  }

  it.each([0, 1])("discloses text-only time clipping with %i retained log lines", async (count) => {
    useEvtxStore.setState({ records: [recordFor(1), recordFor(2)] });
    const entries = [{ ...logEntry(1), timestamp: T0 + 4_000 }, { ...logEntry(2), timestamp: T0 + 500 }];
    useLogStore.setState({ entries, sourceOpenMode: "merged" });
    useEvtxStore.getState().setTimeRange({ startMs: T0 + (count ? 0 : 1_000), endMs: T0 + 4_000 });
    render(<EventLogWorkspace />);
    await expectTextOnlyClippingDisclosure();
    expect(lastHookCall().scope).toMatchObject({ visibleCount: 2, loadedCount: 2, textLogCount: count });
  });

  it("discloses an archived log clipped at the exclusive brush end while all Windows events remain visible", async () => {
    const channel = "bundle.zip::logs/app.log";
    const archived = { ...recordFor(3), channel, sourceLabel: channel, originKind: "log" as const };
    const events = [recordFor(1), recordFor(2)];
    useEvtxStore.setState({
      records: [...events, archived],
      selectedChannels: new Set(["System", channel]),
      loadedChannels: new Set(["System", channel]),
    });
    render(<EventLogWorkspace />);
    await waitFor(() => expect(lastHookCall().scope).toMatchObject({
      visibleCount: 2, loadedCount: 2, visibleTextCount: 1, textLogCount: 0,
    }));
    expect(lastHookCall().scope?.textLogsTimeClipped).toBeUndefined();
    const firstSession = lastHookCall().status?.sessionId;
    act(() => { useEvtxStore.getState().setTimeRange({ startMs: T0, endMs: T0 + 3_000 }); });
    await waitFor(() => {
      expect(lastHookCall().status).not.toBeNull();
      expect(lastHookCall().status?.sessionId).not.toBe(firstSession);
    });
    const calls = mocks.buildAnalysis.mock.calls;
    expect(requireFixture(calls[calls.length - 1])[0].records).toEqual(events);
    expect(lastRailScope()).toBe(lastHookCall().scope);
    expect(lastHookCall().scope).toMatchObject({
      visibleCount: 2, loadedCount: 2, textLogCount: 0, textLogsTimeClipped: true,
    });
    await expectTextOnlyClippingDisclosure();
  });

  it("keeps all three histogram events while correlation uses the two brushed events", async () => {
    useEvtxStore.getState().setTimeRange({ startMs: T0, endMs: T0 + 3_000 });
    render(<EventLogWorkspace />);
    fireEvent.click(tab("Correlation"));
    await waitFor(() => expect(lastHookCall().scope).toMatchObject({ visibleCount: 2, loadedCount: 3 }));
    expect(lastHookCall().scope?.textLogsTimeClipped).toBeUndefined();
    expect(lastRailScope()).toBe(lastHookCall().scope);
    const histogram = screen.getByRole("figure", { name: /^Events per / });
    const rows = within(histogram).getAllByRole("row").slice(1);
    const total = rows.reduce((sum, row) => sum + Number(requireFixture(within(row).getAllByRole("cell").pop()).textContent), 0);
    expect(total).toBe(3);
  });

  it.each([false, true])("keeps grouped links after a hidden earlier insertion (paging=%s)", async (paging) => {
    useEvtxStore.setState({
      sourceMode: "live", records: [{ ...recordFor(1), id: 0 }, { ...recordFor(2), id: 1 }],
      channels: [{ name: "System", eventCount: 2, sourceType: "live" }],
    });
    const fixture = analysisResult("grouped-session");
    fixture.initialPage.items = [eventItem(1, T0 + 1_000, "error", "first failed"), eventItem(2, T0 + 2_000, "info", "second ok")];
    const page = fixture.initialPage;
    const pending = deferred<typeof page>();
    const second = { ...page, items: page.items.slice(1), offset: 1 };
    if (paging) {
      page.items = page.items.slice(0, 1);
      page.nextOffset = 1;
      mocks.queryTimeline.mockReturnValueOnce(pending.promise);
    }
    mocks.buildAnalysis.mockResolvedValueOnce(fixture);
    useEvtxLayoutStore.setState({ activeView: "grouped" });
    useEvtxStore.getState().setTimeRange({ startMs: T0 + 500, endMs: T0 + 3_000 });
    const watch = requireFixture((await useEvtxStore.getState().startLiveTail())[0]);
    const emit = requireFixture(listeners.get("evtx-tail-batch"));
    const view = render(<EventLogWorkspace />);
    try {
      const current = () => screen.getByTestId("grouped-link-ids").textContent;
      if (paging) await waitFor(() => expect(mocks.queryTimeline).toHaveBeenCalledOnce());
      else await waitFor(() => expect(current()).toBe("0,1"));
      const { status } = lastHookCall();
      act(() => emit({ payload: {
        requestId: watch.requestId, channel: "System", mode: "subscription", sequence: 0,
        records: [{ ...recordFor(3), timestampEpoch: T0 }], coverageGaps: [],
      } }));
      expect(useEvtxStore.getState().records.map((row) => row.eventRecordId)).toEqual([3, 1, 2]);
      expect(lastHookCall().status).toBe(status);
      if (paging) await act(async () => pending.resolve(second));
      expect(current()).toBe("1,2");
    } finally {
      view.unmount();
      await useEvtxStore.getState().stopLiveTail();
    }
  });

  it("keeps the published session for a live batch at the exclusive brush end", async () => {
    const visible = [{ ...recordFor(1), id: 0 }, { ...recordFor(2), id: 1 }];
    useEvtxStore.setState({
      sourceMode: "live", records: visible,
      channels: [{ name: "System", eventCount: 2, sourceType: "live" }],
    });
    useEvtxStore.getState().setTimeRange({ startMs: T0, endMs: T0 + 3_000 });
    const watch = requireFixture((await useEvtxStore.getState().startLiveTail())[0]);
    const emit = requireFixture(listeners.get("evtx-tail-batch"));
    const view = render(<EventLogWorkspace />);
    try {
      await waitFor(() => expect(lastHookCall().status).not.toBeNull());
      const { status, initialPage } = lastHookCall();
      expect(lastHookCall().scope).toMatchObject({ visibleCount: 2, loadedCount: 2 });
      act(() => emit({ payload: {
        requestId: watch.requestId, channel: "System", mode: "subscription", sequence: 0,
        records: [recordFor(3)], coverageGaps: [],
      } }));
      const state = useEvtxStore.getState();
      expect(state.records.map((row) => row.eventRecordId)).toEqual([1, 2, 3]);
      expect(state.records[0]).toBe(visible[0]);
      expect(state.records[1]).toBe(visible[1]);
      expect(state.tailCoverageGaps).toEqual([]);
      expect.soft(mocks.closeAnalysis).not.toHaveBeenCalled();
      expect.soft(lastHookCall().status).toBe(status);
      expect.soft(lastHookCall().initialPage).toBe(initialPage);
      expect.soft(lastHookCall().scope).toMatchObject({ visibleCount: 2, loadedCount: 3 });
      expect(lastRailScope()).toBe(lastHookCall().scope);
      act(() => useEvtxStore.getState().setTimeRange(null));
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));
      expect(requireFixture(mocks.buildAnalysis.mock.calls[1])[0].records).toHaveLength(3);
    } finally {
      view.unmount();
      await useEvtxStore.getState().stopLiveTail();
    }
  });

  it("updates correlation scope without rebuilding when a hidden live event arrives", async () => {
    useEvtxStore.setState({
      records: [recordFor(1), recordFor(2)],
      sourceMode: "live",
      filterLevels: new Set(["Information"]),
    });
    render(<EventLogWorkspace />);
    await waitFor(() => expect(lastHookCall().status).not.toBeNull());
    fireEvent.click(tab("Correlation"));
    await within(await screen.findByTestId("correlation-view")).findByRole("figure", { name: /^Lane plot for / });
    expect(screen.queryByTestId("correlation-notices")).not.toBeInTheDocument();
    const { status, initialPage } = lastHookCall();
    const builds = mocks.buildAnalysis.mock.calls.length;

    act(() => useEvtxStore.setState({ records: [...useEvtxStore.getState().records, hiddenRecord(3)] }));

    expect(await screen.findByTestId("correlation-notices")).toHaveTextContent(
      "Links and strengths are computed over the 2 events visible.",
    );
    expect(lastHookCall().scope).toMatchObject({ visibleCount: 2, loadedCount: 3 });
    expect(lastRailScope()).toBe(lastHookCall().scope);
    expect(lastHookCall().status).toBe(status);
    expect(lastHookCall().initialPage).toBe(initialPage);
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(builds);

    mocks.buildAnalysis.mockReturnValueOnce(new Promise(() => undefined));
    act(() => useEvtxStore.setState({ filterLevels: new Set(["Information", "Verbose"]) }));
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(builds + 1));
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent(
      "Links and strengths are computed over the 2 events visible.",
    );
  });

  it("counts the hidden event as loaded, so the session is narrowed (visible < loaded)", async () => {
    await buildPendingWithAHiddenAppend();
    expect(lastHookCall().scope).toEqual(SESSION_SCOPE);
  });

  it("gives the rail and the view the SAME scope object, read once", async () => {
    await buildPendingWithAHiddenAppend();
    await waitFor(() => expect(lastRailScope()).not.toBeNull());
    expect(lastRailScope()).toEqual(SESSION_SCOPE);
    expect(lastRailScope()).toBe(lastHookCall().scope);
  });

  it("shows the narrowed-set disclosure and the text-log line in the view for that session", async () => {
    await buildPendingWithAHiddenAppend();
    fireEvent.click(tab("Correlation"));
    await screen.findAllByRole("option");
    await waitFor(() =>
      expect(screen.getByTestId("correlation-notices")).toHaveTextContent(
        "Links and strengths are computed over the 3 events visible.",
      ),
    );
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent("Text logs are not scoped.");
  });

  it("keeps that scope while later hidden events arrive and the view is opened (it is the session's, not the store's now)", async () => {
    await buildPendingWithAHiddenAppend();
    const published = lastHookCall().scope;
    act(() => useEvtxStore.setState({ records: [...useEvtxStore.getState().records, hiddenRecord(5), hiddenRecord(6)] }));
    // Opening the view re-runs the hook for the same session; it must be given the same scope.
    fireEvent.click(tab("Correlation"));
    await screen.findAllByRole("option");
    expect(lastHookCall().scope).toBe(published);
    expect(lastHookCall().scope).toEqual(SESSION_SCOPE);
    expect(lastRailScope()).toBe(published);
  });
});

describe("the Correlation view in the workspace", () => {
  async function openView() {
    render(<EventLogWorkspace />);
    await waitFor(() => expect(lastHookCall().status).not.toBeNull());
    fireEvent.click(tab("Correlation"));
    return screen.findAllByRole("option");
  }

  async function findLanePlot() {
    const panel = await screen.findByRole("tabpanel", { name: "Correlation" });
    return within(panel).findByRole("figure", { name: /^Lane plot for / });
  }

  it("shows the chain the real model built, in the tabpanel the layout tablist controls", async () => {
    const options = await openView();
    expect(options).toHaveLength(1);
    expect(within(requireFixture(options[0])).getByText("Exact")).toBeInTheDocument();
    // The counts arrive first, untitled; the title comes with the entries the scan read.
    await waitFor(() => expect(within(requireFixture(screen.getAllByRole("option")[0])).getByText("101 · first failed")).toBeInTheDocument());
    expect(screen.getByRole("tabpanel", { name: "Correlation" })).toContainElement(
      screen.getByTestId("correlation-view"),
    );
    await waitFor(() => expect(document.querySelectorAll("line[data-connector]")).toHaveLength(1));
  });

  it("states no narrowing while every loaded event is visible, and the scope of the session that was narrowed", async () => {
    await openView();
    await findLanePlot();
    expect(screen.queryByTestId("correlation-notices")).toBeNull();
    // A level filter hides one of the three loaded events: the next session is built from two.
    act(() => useEvtxStore.setState({ filterLevels: new Set(["Information"]) }));
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));
    await waitFor(() =>
      expect(screen.getByTestId("correlation-notices")).toHaveTextContent(
        "Links and strengths are computed over the 2 events visible.",
      ),
    );
    const snapshot = requireFixture(mocks.buildAnalysis.mock.calls[1])[0] as { records: unknown[] };
    expect(snapshot.records).toHaveLength(2);
  });

  it("keeps the scope of the model on show after five newer sessions are published, none scanned (P5)", async () => {
    // The first session is narrowed to the two Information events of three loaded, and was given
    // three text-log entries that the narrowing does not touch.
    const logEntry = (n: number) => ({ id: n, lineNumber: n, message: `log ${n}` }) as unknown as LogEntry;
    act(() => {
      useLogStore.setState({ entries: [logEntry(1), logEntry(2), logEntry(3)], sourceOpenMode: "merged" });
      useEvtxStore.setState({ filterLevels: new Set(["Information"]) });
    });
    await openView();
    await findLanePlot();
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent(
      "Links and strengths are computed over the 2 events visible.",
    );
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent("Text logs are not scoped.");
    // The hook was given the session's own counts together with its status and page.
    const withScope = hookCalls().filter((call) => call.initialPage !== null && call.scope !== null);
    expect(requireFixture(withScope[withScope.length - 1]).scope).toEqual({ visibleCount: 2, loadedCount: 3, textLogCount: 3 });
    // Every later session says more pages follow, and the page never arrives: its scan cannot
    // finish, so the first session's full model stays on show, marked updating.
    mocks.queryOrigins.mockReturnValue(new Promise(() => undefined));
    let built = 1;
    mocks.buildAnalysis.mockImplementation(async () => analysisResult(`late-${(built += 1)}`, 2, true));
    const levels = [["Warning"], ["Information", "Warning"], ["Information"], ["Warning"], ["Information", "Warning"]] as const;
    for (const next of levels) {
      const before = mocks.buildAnalysis.mock.calls.length;
      act(() => useEvtxStore.setState({ filterLevels: new Set(next) }));
      await waitFor(() => expect(mocks.buildAnalysis.mock.calls.length).toBe(before + 1));
    }
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(6);
    // The newest session is built from all three events: its own scope narrows nothing.
    const snapshots = mocks.buildAnalysis.mock.calls.map((call) => (call[0] as { records: unknown[] }).records.length);
    expect(snapshots[snapshots.length - 1]).toBe(3);
    // The view is still marked updating, and the scope notice beside it is still the first
    // session's. The scope is stored with the model it was built with, so this is the evidence that
    // the model on show is the first session's; the model itself is not read back here.
    expect(screen.getByTestId("correlation-updating")).toHaveTextContent("Updating correlation");
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent(
      "Links and strengths are computed over the 2 events visible.",
    );
  });

  it("keeps a hidden twin out of the chain using the session input order", async () => {
    const first = recordFor(1);
    const second = recordFor(2);
    const hidden = { ...first, id: 8, level: "Warning" as const };
    useEvtxStore.setState({
      records: [hidden, second, first],
      filterLevels: new Set(["Information"]),
    });
    const result = analysisResult("filtered-twins");
    Object.assign(result.initialPage.items[0]!.origin, { inputOrdinal: 1 });
    Object.assign(result.initialPage.items[1]!.origin, { inputOrdinal: 0 });
    mocks.buildAnalysis.mockResolvedValueOnce(result);
    await openView();
    await screen.findByRole("figure");
    const input = mocks.buildAnalysis.mock.calls[0]![0] as { records: unknown[] };
    expect(input.records).toEqual([second, first]);
    const button = screen.getByRole("button", { name: "Filter table to chain" });
    await waitFor(() => expect(button).not.toHaveAttribute("aria-disabled", "true"));
    fireEvent.click(document.querySelector(`[data-marker="${rid(1)}"]`)!);
    expect(useEvtxStore.getState().selectedRecordId).toBe(first.id);
    fireEvent.click(button);
    const scope = useEvtxStore.getState().recordScope;
    expect(scope?.records.has(hidden)).toBe(false);
    expect(scope?.records.has(first)).toBe(true);
    expect(scope?.records.has(second)).toBe(true);
  });

  it("filters the table to the chain, switches to Table and moves focus to the Table tab", async () => {
    await openView();
    await findLanePlot();
    await waitFor(() => expect(screen.getByRole("button", { name: "Filter table to chain" })).not.toHaveAttribute("aria-disabled", "true"));
    fireEvent.click(screen.getByRole("button", { name: "Filter table to chain" }));
    const scope = useEvtxStore.getState().recordScope;
    expect(scope?.kind).toBe("chain");
    expect([...(scope?.records ?? [])].map((record) => record.eventRecordId).sort()).toEqual([1, 2]);
    expect(useEvtxLayoutStore.getState().activeView).toBe("table");
    const tableTab = document.getElementById(evtxViewTabId("table"));
    expect(tableTab).not.toBeNull();
    expect(tableTab).toHaveFocus();
    expect(tab("Table")).toHaveAttribute("aria-selected", "true");
    // The chip says whose scope it is, and its tooltip speaks of the chain, not of a finding.
    const chip = await screen.findByText(/^Chain: 101/);
    expect(mocks.queryGapSources).not.toHaveBeenCalled();
    expect(chip).toBeInTheDocument();
  });

  it("keeps an active time range when Escape is pressed on a plot marker, and still clears it elsewhere", async () => {
    await openView();
    const plot = await findLanePlot();
    act(() => useEvtxStore.getState().setTimeRange({ startMs: T0, endMs: T0 + 60_000 }));
    const marker = within(plot).getByRole("button", { name: /first failed/ });
    marker.focus();
    fireEvent.keyDown(marker, { key: "Escape" });
    expect(useEvtxStore.getState().timeRange).not.toBeNull();
    const chainList = within(screen.getByRole("tabpanel", { name: "Correlation" })).getByRole("listbox");
    expect(chainList).toHaveFocus();
    fireEvent.keyDown(chainList, { key: "Escape" });
    expect(useEvtxStore.getState().timeRange).not.toBeNull();
    // Anywhere else in the workspace Escape is still the time range's.
    fireEvent.keyDown(document.body, { key: "Escape" });
    expect(useEvtxStore.getState().timeRange).toBeNull();
  });

  it("keeps an active time range when Escape is pressed on the overview band, which never writes it", async () => {
    await openView();
    await findLanePlot();
    const range = { startMs: T0, endMs: T0 + 60_000 };
    act(() => useEvtxStore.getState().setTimeRange(range));
    const band = screen.getByRole("slider", { name: "Zoom window of the lane plot" });
    band.focus();
    // The REAL workspace handler: the band spends Escape with preventDefault, so it steps aside.
    expect(fireEvent.keyDown(band, { key: "Escape" })).toBe(false);
    expect(useEvtxStore.getState().timeRange).toEqual(range);
    // Moving the band changes the lane window and nothing the table, histogram or diagnosis read.
    fireEvent.keyDown(band, { key: "ArrowRight" });
    fireEvent.keyDown(band, { key: "Home" });
    expect(useEvtxStore.getState().timeRange).toEqual(range);
    // Anywhere else in the workspace Escape is still the time range's.
    fireEvent.keyDown(document.body, { key: "Escape" });
    expect(useEvtxStore.getState().timeRange).toBeNull();
  });
});

/**
 * The correlation dock in the workspace (spec 8.12, #842): mounted only while it is shown, given the
 * workspace's own session, reading nothing while hidden or collapsed, and sized by its slot.
 */
describe("the correlation dock in the workspace", () => {
  const showDock = (on: boolean) =>
    act(() => useEvtxLayoutStore.setState({ panels: { channels: true, insights: true, dock: on } }));
  const region = () => document.querySelector<HTMLElement>('[data-evtx-region="dock"]')!;
  const dockSection = () => screen.queryByRole("region", { name: "Correlation dock" });
  /** The dock's lane plot: the histogram above the views is a figure too. */
  const dockPlot = () =>
    waitFor(() => expect(region().querySelector('[data-testid="lane-plot"]')).not.toBeNull(), { timeout: 4_000 });
  const selectRecord = (id: number | null) => act(() => useEvtxStore.getState().setSelectedRecordId(id));

  beforeEach(() => {
    useEvtxLayoutStore.setState({ ...sanitizeLayout(undefined), activeView: "table", dockCollapsed: false });
    useEvtxStore.setState({ selectedRecordId: 1 });
  });
  afterEach(() => {
    useEvtxLayoutStore.setState({ ...sanitizeLayout(undefined), dockCollapsed: false });
  });

  it("is not mounted, nor is its module loaded, until the dock is shown, and is gone when it is hidden", async () => {
    render(<EventLogWorkspace />);
    await waitFor(() => expect(lastHookCall().status).not.toBeNull());
    expect(dockSection()).toBeNull();
    expect(mocks.dockLoaded).not.toHaveBeenCalled();
    expect(workspaceSource).toMatch(/lazy\(\(\) => import\("\.\/EvtxCorrelationDock"\)\)/);
    showDock(true);
    expect(await screen.findByRole("region", { name: "Correlation dock" })).toBeInTheDocument();
    expect(region()).toContainElement(dockSection());
    expect(mocks.dockLoaded).toHaveBeenCalledTimes(1);
    showDock(false);
    expect(dockSection()).toBeNull();
    expect(region()).not.toBeVisible();
    showDock(true);
    expect(await screen.findByRole("region", { name: "Correlation dock" })).toBeInTheDocument();
    expect(mocks.dockLoaded).toHaveBeenCalledTimes(1);
  });

  it("reads the window of the workspace's session around the selected event, and draws it", async () => {
    showDock(true);
    render(<EventLogWorkspace />);
    await dockPlot();
    const center = recordFor(1).timestampEpoch;
    expect(mocks.queryWindow).toHaveBeenCalledTimes(1);
    expect(mocks.queryWindow.mock.calls[0]).toEqual(["session-1", center - 75_000, center + 75_000, 1000]);
    expect(screen.getByTestId("correlation-dock-subtitle")).toHaveTextContent("around Event 101");
  });

  it("says the analysis is being built while the session is, then draws once it is published (not 'no analysis')", async () => {
    showDock(true);
    const build = deferred<ReturnType<typeof analysisResult>>();
    mocks.buildAnalysis.mockImplementationOnce(() => build.promise);
    render(<EventLogWorkspace />);
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
    const message = await screen.findByTestId("correlation-dock-message");
    expect(message).toHaveTextContent(ANALYSIS_BUILDING_TEXT);
    expect(message.textContent).not.toMatch(/Load events/);
    expect(screen.getByRole("region", { name: "Correlation dock" })).toHaveAttribute("aria-busy", "true");
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(mocks.queryWindow).not.toHaveBeenCalled();
    await act(async () => {
      build.resolve(analysisResult("built-late"));
    });
    await dockPlot();
    expect(screen.queryByTestId("correlation-dock-message")).toBeNull();
    expect(mocks.queryWindow.mock.calls[0]![0]).toBe("built-late");
  });

  it("reads nothing while the dock is hidden or collapsed, and recenters when it is shown again", async () => {
    render(<EventLogWorkspace />);
    await waitFor(() => expect(lastHookCall().status).not.toBeNull());
    selectRecord(2);
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(mocks.queryWindow).not.toHaveBeenCalled();
    showDock(true);
    await dockPlot();
    expect(mocks.queryWindow).toHaveBeenCalledTimes(1);
    expect(mocks.queryWindow.mock.calls[0]![1]).toBe(recordFor(2).timestampEpoch - 75_000);
    act(() => useEvtxLayoutStore.getState().setDockCollapsed(true));
    selectRecord(3);
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(mocks.queryWindow).toHaveBeenCalledTimes(1);
    act(() => useEvtxLayoutStore.getState().setDockCollapsed(false));
    await waitFor(() => expect(mocks.queryWindow).toHaveBeenCalledTimes(2), { timeout: 4_000 });
    expect(mocks.queryWindow.mock.calls[1]![1]).toBe(recordFor(3).timestampEpoch - 75_000);
  });

  it("keeps the marker track inside the scrollable dock when the slot is narrow", async () => {
    showDock(true);
    render(<EventLogWorkspace />);
    await dockPlot();
    const dock = screen.getByRole("region", { name: "Correlation dock" });
    const scroller = requireFixture(dock.closest<HTMLElement>("[data-evtx-dock-scroll]"));
    expect(scroller.style.overflow).toBe("auto");
    expect(within(dock).getByTestId("lane-plot")).toBeInTheDocument();
    // Body padding, figure frame, source column and marker gutters consume 240 px.
    const fixedWidth = 24 + 22 + 170 + 24;
    expect(parseFloat(dock.style.minWidth) - fixedWidth).toBeGreaterThanOrEqual(80);
  });

  it("sizes its slot from the store with a resize handle, and collapses it to the header with none", async () => {
    showDock(true);
    render(<EventLogWorkspace />);
    await screen.findByRole("region", { name: "Correlation dock" });
    expect(region()).toHaveStyle({ height: "210px" });
    expect(screen.getByRole("separator", { name: "Resize correlation dock" })).toBeInTheDocument();
    const scroller = region().querySelector<HTMLElement>("[data-evtx-dock-scroll]")!;
    expect(scroller.style.overflow).toBe("auto");
    expect(scroller.style.height).toBe("100%");
    act(() => useEvtxLayoutStore.getState().setDockCollapsed(true));
    expect(region().style.height).toBe("auto");
    expect(scroller.style.height).toBe("auto");
    expect(screen.queryByRole("separator", { name: "Resize correlation dock" })).toBeNull();
    // The dock itself stays: it is its header row.
    expect(dockSection()).not.toBeNull();
    act(() => useEvtxLayoutStore.getState().setDockCollapsed(false));
    expect(region()).toHaveStyle({ height: "210px" });
    expect(screen.getByRole("separator", { name: "Resize correlation dock" })).toBeInTheDocument();
  });

  it("keeps an active time range when Escape is pressed on a dock marker, and still clears it elsewhere", async () => {
    showDock(true);
    render(<EventLogWorkspace />);
    await dockPlot();
    act(() => useEvtxStore.getState().setTimeRange({ startMs: T0, endMs: T0 + 60_000 }));
    const marker = document.querySelector<HTMLElement>('[data-evtx-region="dock"] button[data-marker]')!;
    marker.focus();
    expect(fireEvent.keyDown(marker, { key: "Escape" })).toBe(false);
    expect(useEvtxStore.getState().timeRange).not.toBeNull();
    expect(screen.getByRole("combobox", { name: "Correlation window" })).toHaveFocus();
    fireEvent.keyDown(document.body, { key: "Escape" });
    expect(useEvtxStore.getState().timeRange).toBeNull();
  });

  it("builds the timeline strip's key from sessionKeyOf, as the dock and the hook do, not from its own string", () => {
    expect(workspaceSource).toMatch(/sessionKeyOf\(analysisStatus\)/);
    expect(workspaceSource).not.toMatch(/\$\{analysisStatus\.sessionId\}:\$\{analysisStatus\.revision\}/);
  });

  describe("Open in Correlation view (a2_notes 4)", () => {
    const NO_LONGER = "no longer present";
    const openButton = () => screen.getByRole("button", { name: "Open in Correlation view" });

    async function viewWithDock() {
      showDock(true);
      useEvtxLayoutStore.setState({ activeView: "correlation" });
      render(<EventLogWorkspace />);
      await screen.findAllByRole("option");
      await dockPlot();
      await waitFor(() => expect(openButton()).not.toHaveAttribute("aria-disabled", "true"), { timeout: 4_000 });
    }

    it("opens the row the dock found, in the view, and moves focus to the Correlation tab", async () => {
      useEvtxLayoutStore.setState({ activeView: "table" });
      showDock(true);
      render(<EventLogWorkspace />);
      await dockPlot();
      await waitFor(() => expect(openButton()).not.toHaveAttribute("aria-disabled", "true"), { timeout: 4_000 });
      fireEvent.click(openButton());
      expect(useEvtxLayoutStore.getState().activeView).toBe("correlation");
      expect(document.getElementById(evtxViewTabId("correlation"))).toHaveFocus();
      const options = await screen.findAllByRole("option");
      expect(options.filter((option) => option.getAttribute("aria-selected") === "true")).toHaveLength(1);
      expect(options[0]!.getAttribute("data-chain-id")).toBe(useEvtxCorrelationStore.getState().selectedChainId);
    });

    it("drops a loss notice from before the Open, and never speaks it", async () => {
      await viewWithDock();
      // The selected chain is gone: the view records the loss and shows its notice, unspoken yet.
      act(() => useEvtxCorrelationStore.getState().selectChain("a-chain-that-is-gone"));
      await waitFor(() => expect(screen.getByTestId("correlation-notices")).toHaveTextContent(NO_LONGER));
      fireEvent.click(openButton());
      await waitFor(() => expect(screen.queryByTestId("correlation-notices")?.textContent ?? "").not.toContain(NO_LONGER));
      // Not on any later publication of the polite region either.
      const { CORRELATION_ANNOUNCE_MS } = await import("./EvtxCorrelationView");
      await new Promise((resolve) => setTimeout(resolve, CORRELATION_ANNOUNCE_MS + 500));
      expect(screen.getByTestId("correlation-announcer").textContent).not.toContain(NO_LONGER);
      expect(document.body.textContent).not.toContain(NO_LONGER);
    }, 20_000);
  });
});
