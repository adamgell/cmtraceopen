/**
 * The workspace's wiring of the shared correlation model and the Correlation view. The analysis
 * session is faked (as in the other workspace integration tests) with a first page that holds a
 * real engine-shaped exact pair, so the REAL hook builds a real model with no further IPC, and the
 * REAL lazy view, view bar and Escape handler are exercised end to end.
 */
import { Profiler } from "react";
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
  hook: vi.fn(),
  rail: vi.fn(),
  viewLoaded: vi.fn(),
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
vi.mock("./EvtxTimeline", () => ({ EvtxTimeline: vi.fn(() => null) }));
vi.mock("./EvtxInsightsRail", () => ({
  EvtxInsightsRail: (props: unknown) => mocks.rail(props) ?? null,
}));
vi.mock("./UnifiedTimelineView", () => ({ UnifiedTimelineView: () => null }));
vi.mock("./EvtxGroupedView", () => ({
  EvtxGroupedView: ({ records, linkedRecords }: EvtxGroupedViewProps) => (
    <span data-testid="grouped-link-ids">
      {records.filter((row) => linkedRecords?.has(row)).map((row) => row.id).sort((a, b) => a - b).join(",")}
    </span>
  ),
}));
// Counts how often the lazy view's module is evaluated: once it is first needed, not before.
vi.mock("./EvtxCorrelationView", async (importOriginal) => {
  mocks.viewLoaded();
  const actual = await importOriginal<typeof import("./EvtxCorrelationView")>();
  return { ...actual, default: vi.fn(actual.default) };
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
  scopedPage,
  rid,
  synthetic,
} from "./evtx-correlation-test-fixtures";
import { timelineOriginId, type TimelineItem } from "./unified-timeline";
import { evtxViewTabId, useEvtxLayoutStore } from "./evtx-layout-store";
import { useEvtxCorrelationStore } from "./evtx-correlation-store";
import { useEvtxStore } from "./evtx-store";
import { deferred } from "../../test-utils/deferred";
import { useLogStore } from "../../stores/log-store";
import type { EvtxGroupedViewProps } from "./EvtxGroupedView";
import type { UseEvtxCorrelationOptions } from "./useEvtxCorrelation";
import type { LogEntry } from "../../types/log";

const EDGES = fixtureEdges("exactPair");

function analysisResult(sessionId: string, eventItems = 2) {
  const items = [eventItem(1, T0, "error", "first failed"), eventItem(2, T0 + 6_000, "info", "second ok")];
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
      nextOffset: null as number | null,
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

// Scope tests need a first page that accounts for every submitted input.
function scopedResult(sessionId: string, input: Parameters<typeof scopedPage>[0]) {
  const result = analysisResult(sessionId);
  const { totals, items, unplacedPreview } = scopedPage(input);
  return {
    ...result,
    status: { ...result.status, ...totals },
    initialPage: { ...result.initialPage, ...totals, items, unplacedPreview },
  };
}

function seed(): void {
  const records = [
    { ...recordFor(1), message: "first failed" },
    { ...recordFor(2), message: "second ok" },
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
  mocks.buildAnalysis.mockImplementation(async (input) => scopedResult(`session-${(built += 1)}`, input));
  useEvtxLayoutStore.setState({ activeView: "table" });
  useEvtxCorrelationStore.getState().selectChain(null);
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

  it("marks only direct Exact and Candidate peers in the selected event's Details context", async () => {
    const { EvtxInsightsRail } = await vi.importActual<typeof import("./EvtxInsightsRail")>("./EvtxInsightsRail");
    const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
    const core = await import("@tauri-apps/api/core");
    const layout = useEvtxLayoutStore.getState();
    const previous = useEvtxStore.getState();
    const records = [
      ...Array.from({ length: 12 }, (_, i) => recordFor(i + 1)),
      { ...recordFor(8), id: 13, timestampEpoch: T0 + 400_000 },
      { ...recordFor(9), id: 14, timestampEpoch: null },
      recordFor(15),
      { ...recordFor(16), timestampEpoch: T0 + 450_000 },
    ];
    const { status, initialPage } = scopedResult("00000000-0000-4000-8000-000000000843", { records, entries: [] });
    // Equivalent joins collapse in the ordinary lookup. Neither extra occurrence appears in Details.
    requireFixture(initialPage.items[13]).origin = { ...requireFixture(initialPage.items[7]).origin };
    requireFixture(initialPage.unplacedPreview[0]).origin = { ...requireFixture(initialPage.items[8]).origin };
    // An unlinked event outside the window claims peer 12's submitted position on the first page.
    const outside = requireFixture(initialPage.items.find(({ origin }) => timelineOriginId(origin) === rid(16))).origin;
    if (outside.kind !== "event") throw new Error("Expected an event fixture");
    outside.inputOrdinal = 11;
    // A separate center tie has one direct peer and twelve distinct submissions of event 18.
    const tieMs = T0 + 1_000_000;
    for (let i = 0; i < 13; i++) {
      const event = i === 0 ? 17 : 18;
      const message = `tied occurrence ${i + 1}`;
      const item = eventItem(event, tieMs, "info", message);
      Object.assign(item.origin, { inputOrdinal: records.length });
      records.push({ ...recordFor(event), id: 17 + i, timestampEpoch: tieMs, message });
      initialPage.items.push(item);
    }
    status.totalItems = initialPage.totalItems = initialPage.items.length;
    status.eventItems = initialPage.eventItems = initialPage.items.length;
    const left = synthetic("left-only", rid(2), rid(7));
    const right = synthetic("right-only", rid(7), rid(2));
    initialPage.edgesPreview = [
      ...EDGES,
      synthetic("direct", rid(2), rid(3), "candidate"),
      synthetic("transitive", rid(3), rid(4)),
      synthetic("ambiguous", rid(2), rid(5), "ambiguous"),
      { ...left, evidence: left.evidence.slice(0, 1) },
      { ...right, evidence: right.evidence.slice(0, 1) },
      synthetic("outside-window-copy", rid(2), rid(8)),
      synthetic("unplaced-copy", rid(2), rid(9)),
      synthetic("stale-origin", rid(2), rid(10)),
      synthetic("window-claim", rid(2), rid(11)),
      synthetic("preview-claim", rid(2), rid(12)),
      synthetic("repeated-selected", rid(17), rid(18)),
    ];
    status.totalEdges = initialPage.totalEdges = initialPage.edgesPreview.length;
    mocks.buildAnalysis.mockResolvedValueOnce({ status, initialPage, diagnosis: {
      findings: [], evidence: [], coverageGaps: [], correlations: [], events: [],
      overview: { outcome: "noFindings", headline: "No findings", findingCount: 0, actionableFindingCount: 0,
        coverageGapCount: 0, evidenceCount: 0, correlationCount: 0, errorTokenEventCount: 0 },
    } });
    mocks.rail.mockImplementation((props: Parameters<typeof EvtxInsightsRail>[0]) => <EvtxInsightsRail {...props} />);
    const invoke = vi.spyOn(core, "invoke").mockImplementation(async (command) => command === "load_markers" ? null : []);
    const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockImplementation(
      async (sessionId, startMs, endMs) => {
        const centerMs = (startMs + endMs) / 2;
        const items = initialPage.items
          .filter(({ timestampMs }) => startMs <= timestampMs && timestampMs <= endMs)
          .map((item) => {
            const origin = { ...item.origin };
            if (timelineOriginId(origin) === rid(10)) origin.bundle = "other-bundle";
            // The thirteenth window item claims peer 11's position before the display cap.
            if (origin.kind === "event" && origin.stableId === rid(15)) origin.inputOrdinal = 10;
            return { ...item, origin };
          });
        return {
          sessionId, revision: status.revision, startMs, endMs, items, nextOffset: null,
          offset: initialPage.items.filter(({ timestampMs }) => timestampMs < startMs).length,
          totalItems: status.totalItems, windowItems: items.length,
          windowItemsBeforeCenter: items.filter(({ timestampMs }) => timestampMs < centerMs).length,
          omittedItems: 0, serializedBytes: 4_096,
        };
      },
    );
    try {
      useEvtxStore.setState({
        records, selectedRecordId: 2,
        columnConfig: { ...previous.columnConfig, order: previous.columnConfig.order.filter((column) => column !== "links") },
      });
      layout.setPanel("insights", true);
      layout.setRailTab("details");
      render(<EventLogWorkspace />);
      const context = within(await screen.findByRole("region", { name: "Context ±5 min" }));
      const selected = await context.findByRole("listitem", { current: true });
      expect(selected).toHaveTextContent("message 2");
      const rows = context.getAllByRole("listitem");
      expect(rows).toHaveLength(12);
      expect(selected).toBe(rows[1]);
      expect(lastHookCall().needItems).toBe(true);
      expect(await within(requireFixture(rows[0])).findByRole("img", { name: "Exact link to selected event" })).toBeVisible();
      expect(within(requireFixture(rows[2])).getByRole("img", { name: "Candidate link to selected event" })).toBeVisible();
      // Check exclusions only after the positive icons prove that the shared scan has landed.
      for (const index of [1, 3, 4, 5, 6, 7, 8, 9, 10, 11]) {
        const row = within(requireFixture(rows[index]));
        expect(row.getByText(`message ${index + 1}`)).toBeVisible();
        expect(row.getAllByRole("img")).toEqual([row.getByRole("img", { name: "Windows event" })]);
      }
      expect(useEvtxStore.getState().selectedRecordId).toBe(2);
      expect(useEvtxLayoutStore.getState().activeView).toBe("table");
      expect(within(selected).getByText("Selected")).toBeVisible();

      // Event 16 disputes event 12's submitted position outside this window.
      act(() => useEvtxStore.getState().setSelectedRecordId(12));
      const disputed = await waitFor(() => {
        const next = within(screen.getByRole("region", { name: "Context ±5 min" }));
        const row = next.getAllByRole("listitem").find((item) => within(item).queryByText("message 12"));
        expect(within(requireFixture(row)).getByText("0 ms")).toBeVisible();
        return next;
      });
      expect(useEvtxStore.getState().selectedRecordId).toBe(12);
      expect(disputed.queryByText("message 16")).toBeNull();
      expect.soft(disputed.queryByRole("listitem", { current: true })).toBeNull();
      expect(disputed.queryByText("Selected")).toBeNull();

      act(() => useEvtxStore.getState().setSelectedRecordId(29));
      const tied = await waitFor(() => {
        const next = within(screen.getByRole("region", { name: "Context ±5 min" }));
        expect(next.getByText("tied occurrence 1")).toBeVisible();
        return next;
      });
      const tiedRows = tied.getAllByRole("listitem");
      expect(tiedRows).toHaveLength(12);
      expect(tied.queryByRole("img", { name: /link to selected event/i })).toBeNull();
      expect.soft(tied.queryByText("tied occurrence 12")).toBeNull();
      expect.soft(tied.queryByRole("listitem", { current: true })).toBe(tiedRows[11]);
      expect(requireFixture(tiedRows[11])).toHaveTextContent("tied occurrence 13");
      act(() => layout.setPanel("insights", false));
      await waitFor(() => expect(lastHookCall().needItems).toBe(false));
    } finally {
      cleanup();
      query.mockRestore();
      invoke.mockRestore();
      mocks.rail.mockReset();
      useEvtxStore.setState(previous);
      useEvtxLayoutStore.setState(layout);
    }
  });

  it("asks for items only in Correlation when the table Links column is hidden", async () => {
    const { columnConfig } = useEvtxStore.getState();
    useEvtxStore.setState({ columnConfig: {
      ...columnConfig, order: columnConfig.order.filter((column) => column !== "links"),
    } });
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
    expect(mocks.buildAnalysis.mock.calls[2]?.[0].records).toBe(mocks.buildAnalysis.mock.calls[0]?.[0].records);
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
  const logEntry = (n: number) => ({ id: n, lineNumber: n, message: `log ${n}`, timestamp: T0 + n * 1000, filePath: "C:/logs/Agent.log" }) as unknown as LogEntry;
  const hiddenRecord = (n: number) => ({ ...recordFor(n), level: "Verbose" as const });

  /** Three visible events, a filter that hides Verbose, three text logs, and a build left pending. */
  async function buildPendingWithAHiddenAppend() {
    const records = [recordFor(1), recordFor(2), { ...recordFor(3), level: "Warning" as const }];
    act(() => {
      useEvtxStore.setState({ records, filterLevels: new Set(["Information", "Warning"]) });
      useLogStore.setState({ entries: [logEntry(1), logEntry(2), logEntry(3)], sourceOpenMode: "merged" });
    });
    const build = deferred<ReturnType<typeof scopedResult>>();
    mocks.buildAnalysis.mockImplementationOnce(() => build.promise);
    render(<EventLogWorkspace />);
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
    // The snapshot holds three visible events and three loaded. Now a fourth arrives and the
    // filter hides it: the visible set is the same, so the build is neither restarted nor cancelled.
    vi.useFakeTimers();
    try {
      act(() => useEvtxStore.setState({ records: [...useEvtxStore.getState().records, hiddenRecord(4)] }));
      await act(async () => { await vi.advanceTimersByTimeAsync(150); });
    } finally {
      vi.useRealTimers();
    }
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1);
    await act(async () => {
      build.resolve(scopedResult("hidden-append", requireFixture(mocks.buildAnalysis.mock.calls[0])[0]));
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
    expect(notice).not.toHaveTextContent("Text logs are not scoped.");
  });

  it("withholds the full-message source when the reply drops one submitted entry", async () => {
    const file = "C:/logs/AppIntent.log";
    const entries = [7, 8].map((n) => ({
      ...logEntry(n), timestamp: null, filePath: file, component: null, sourceFile: "writer.cpp",
    }));
    useLogStore.setState({ entries });
    useEvtxStore.setState({ filterLevels: new Set(["Information"]) });
    const reply = analysisResult("missing-log-entry");
    Object.assign(reply.status, { totalUnplaced: 1 });
    Object.assign(reply.initialPage, { totalUnplaced: 1, unplacedPreview: [{
      reason: "missingTimestamp", messageProjected: true, message: "Message omitted by the preview limit",
      logInput: { kind: "entry", ordinal: 0 },
      origin: { kind: "log", file, line: 7, recordId: 7, source: "writer.cpp", component: null, machine: null, bundle: null },
    }] });
    mocks.buildAnalysis.mockResolvedValueOnce(reply);
    render(<EventLogWorkspace />);
    fireEvent.click(tab("Correlation"));
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalled());
    const submitted = requireFixture(mocks.buildAnalysis.mock.calls[0])[0];
    expect(submitted.records).toHaveLength(2);
    expect(submitted.entries).toHaveLength(2);
    const view = vi.mocked((await import("./EvtxCorrelationView")).default);
    await waitFor(() => expect(view).toHaveBeenCalled());
    await waitFor(() => expect(lastHookCall().pending).toBe(false));
    expect.soft(lastHookCall().status).toBeNull();
    expect.soft(lastHookCall().initialPage).toBeNull();
    expect.soft(lastHookCall().inputRecords).toBeUndefined();
    expect.soft(lastHookCall().scope).toBeNull();
    expect.soft(view.mock.lastCall?.[0]?.messageSource).toBeUndefined();
    expect.soft(lastRailScope()).toBeNull();
  });

  async function openUnplacedMessage() {
    const file = "C:/logs/AppIntent.log";
    const entry = { ...logEntry(7), timestamp: null, filePath: file, component: null, sourceFile: "writer.cpp" };
    useLogStore.setState({ entries: [entry] });
    useEvtxStore.setState({ filterLevels: new Set(["Information"]) });
    const result = (revision: number) => {
      const reply = analysisResult("messages");
      Object.assign(reply.status, { revision, totalUnplaced: 1 });
      Object.assign(reply.initialPage, { revision, totalUnplaced: 1, unplacedPreview: [{
        reason: "missingTimestamp", messageProjected: true, message: "Message omitted by the preview limit",
        logInput: { kind: "entry", ordinal: 0 },
        origin: { kind: "log", file, line: 7, recordId: 7, source: entry.sourceFile, component: null, machine: null, bundle: null },
      }] });
      return reply;
    };
    const initial = result(7);
    mocks.buildAnalysis.mockResolvedValueOnce(initial);
    render(<EventLogWorkspace />);
    fireEvent.click(tab("Correlation"));
    await screen.findByRole("option", { name: /Exact/ });
    fireEvent.click(screen.getByRole("option", { name: /^Not placed/ }));
    const show = await screen.findByRole("button", { name: "Show full message" });
    const view = vi.mocked((await import("./EvtxCorrelationView")).default);
    const submitted = requireFixture(mocks.buildAnalysis.mock.calls[0])[0];
    const source = view.mock.lastCall?.[0]?.messageSource;
    expect(source?.key).toBe("messages:7");
    expect(source?.records).toBe(submitted.records);
    expect(source?.entries).toBe(submitted.entries);
    return { entry, result, initial, view, show };
  }

  describe("timed log replacement with unchanged Windows events", () => {
    const first = { ...logEntry(7), filePath: "C:/logs/a.log", sourceFile: "writer.cpp", component: null, timestamp: T0 + 3_000 };
    const next = { ...first, filePath: "C:/logs/b.log", message: logEntry(8).message };
    const actions = ["Filter table to chain", "Copy as text"];

    function openLog(entry: typeof first) {
      useLogStore.setState({
        activeSource: { kind: "file", path: entry.filePath }, sourceOpenMode: "single-file", entries: [entry],
      });
    }

    function enabledActions() {
      const sequence = screen.queryByRole("region", { name: "Sequence" });
      if (!sequence) return [];
      return actions.filter((name) => {
        const button = within(sequence).queryByRole("button", { name });
        return button && !button.hasAttribute("disabled") && button.getAttribute("aria-disabled") !== "true";
      });
    }

    async function openMixedView(onRender: () => void = () => {}) {
      const records = [recordFor(1), recordFor(2)];
      useEvtxStore.setState({ records });
      openLog(first);
      mocks.buildAnalysis.mockImplementation(async ({ entries }: { entries: (typeof first)[] }) => {
        const entry = requireFixture(entries[0]);
        const result = analysisResult(`mixed-${mocks.buildAnalysis.mock.calls.length}`);
        const log: TimelineItem = {
          timestampMs: entry.timestamp, severity: "info", message: entry.message,
          origin: { kind: "log", file: entry.filePath, source: entry.sourceFile, line: entry.lineNumber,
            recordId: entry.id, component: entry.component, machine: null, bundle: null },
        };
        const events = records.map((row, inputOrdinal) => {
          const item = eventItem(row.eventRecordId, row.timestampEpoch);
          Object.assign(item.origin, { inputOrdinal });
          return item;
        });
        const items = [...events, log];
        const edgesPreview = [...EDGES, synthetic("mixed", rid(2), timelineOriginId(log.origin))];
        const totals = { totalItems: items.length, eventItems: events.length, logItems: 1, totalEdges: edgesPreview.length };
        return {
          ...result, status: { ...result.status, ...totals },
          initialPage: { ...result.initialPage, ...totals, items, edgesPreview },
        };
      });
      render(<Profiler id="mixed-workspace" onRender={onRender}><EventLogWorkspace /></Profiler>);
      fireEvent.click(tab("Correlation"));
      await waitFor(() => expect(enabledActions()).toEqual(actions), { timeout: 3_000 });
      expect(screen.getByRole("region", { name: "Sequence" })).toHaveTextContent(first.message);
    }

    it("withdraws stale actions on the first commit and every commit before publication", async () => {
      const commits: string[][] = [];
      await openMixedView(() => {
        if (useLogStore.getState().entries[0] === next) commits.push(enabledActions());
      });
      mocks.buildAnalysis.mockReturnValueOnce(new Promise(() => undefined));
      act(() => openLog(next));
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));
      expect(commits.length).toBeGreaterThan(0);
      commits.forEach((enabled, i) => expect(enabled, `replacement commit ${i + 1}`).toEqual([]));
    });

    it.each(["omits a submitted log", "substitutes an event for the log"])(
      "keeps actions unavailable when the replacement reply %s", async (problem) => {
        await openMixedView();
        const records = [recordFor(1), recordFor(2)];
        if (problem === "substitutes an event for the log") records.push(recordFor(3));
        const reply = scopedResult("missing-replacement-log", { records, entries: [] });
        mocks.buildAnalysis.mockResolvedValueOnce(reply);
        act(() => openLog(next));
        await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));
        await waitFor(() => expect(lastHookCall().pending).toBe(false));
        expect.soft(lastHookCall().status).toBeNull();
        expect.soft(lastHookCall().initialPage).toBeNull();
        expect.soft(lastHookCall().inputRecords).toBeUndefined();
        expect.soft(lastHookCall().scope).toBeNull();
        expect(enabledActions()).toEqual([]);
      },
    );

    it("shows the replacement timed log in Sequence after successful publication", async () => {
      await openMixedView();
      act(() => openLog(next));
      await waitFor(() => {
        const sequence = screen.getByRole("region", { name: "Sequence" });
        expect(within(sequence).getByText(next.message)).toBeVisible();
        expect(sequence).not.toHaveTextContent(first.message);
        expect(enabledActions()).toEqual(actions);
      }, { timeout: 3_000 });
      const initial = requireFixture(mocks.buildAnalysis.mock.calls[0])[0];
      const replacement = requireFixture(mocks.buildAnalysis.mock.calls[1])[0];
      expect(replacement.records).toBe(initial.records);
      expect(replacement.entries).toEqual([next]);
    });
  });

  it("expands the exact projected archived log by submitted ordinal when its grid ID differs from its line", async () => {
    const file = "C:/logs/Agent.log";
    const message = `Archive started\n${"界".repeat(3 * 1024 * 1024)}\nArchive completed`;
    const target = {
      ...recordFor(7), id: 42, eventRecordIdText: "0007", originKind: "log" as const,
      timestampEpoch: null, channel: file, sourceLabel: file, provider: "", computer: "", eventId: 0, message,
    };
    const hidden = { ...target, id: 7, level: "Warning" as const, message: "Archive started\nHidden archive" };
    const events = [recordFor(1), recordFor(2)];
    useEvtxStore.setState({
      records: [...events, hidden, target], filterLevels: new Set(["Information"]),
      selectedChannels: new Set(["System", file]), loadedChannels: new Set(["System", file]),
    });
    const reply = scopedResult("projected-archive", { records: [...events, target], entries: [] });
    reply.initialPage.unplacedPreview = [{
      reason: "missingTimestamp", messageProjected: true, message: "Message omitted by the analysis transport limit",
      logInput: { kind: "record", ordinal: 2 },
      origin: { kind: "log", file, source: file, line: 7, recordId: 7, component: null, machine: null, bundle: null },
    }];
    mocks.buildAnalysis.mockResolvedValueOnce(reply);
    render(<EventLogWorkspace />);
    fireEvent.click(tab("Correlation"));
    fireEvent.click(await screen.findByRole("option", { name: /^Not placed/ }));
    const submitted = requireFixture(mocks.buildAnalysis.mock.calls[0])[0] as Parameters<typeof scopedPage>[0];
    expect(submitted.records.map((row) => row.id)).toEqual([1, 2, 42]);
    expect(submitted.records[2] === target).toBe(true);
    expect(lastHookCall().inputRecords === submitted.records).toBe(true);
    const list = await screen.findByRole("list", { name: "Unplaced entries" });
    const row = within(list).getByRole("listitem");
    expect(row).toHaveTextContent("line 7");
    expect(row).not.toHaveTextContent("Archive completed");
    fireEvent.click(within(row).getByRole("button", { name: "Show full message" }));
    const full = within(row).getByRole("region", { name: "Full message" }).textContent;
    expect(full === target.message).toBe(true);
    expect(full?.endsWith("Archive completed")).toBe(true);
    expect(full?.includes("Hidden archive")).toBe(false);

    const show = { name: /^Show in table: .+, line 7$/ };
    const viewer = within(row).getByRole("button", { name: "Open in Log Viewer: Agent.log, line 7" });
    expect(viewer.getAttribute("aria-disabled")).toBe("true");
    const layout = useEvtxLayoutStore.getState();
    const before = useEvtxStore.getState();
    const reveal = (button: HTMLElement, sequence: number) => {
      expect(button.getAttribute("aria-disabled")).not.toBe("true");
      act(() => button.focus());
      fireEvent.click(button);
      const state = useEvtxStore.getState();
      expect(state.selectedRecordId).toBe(42);
      expect(state.records.find((record) => record.id === state.selectedRecordId) === target).toBe(true);
      expect(state.revealSequence).toBe(sequence);
      expect(useEvtxLayoutStore.getState()).toMatchObject({
        activeView: "table", railTab: "details", panels: { insights: true },
      });
      const table = tab("Table");
      expect(table).toHaveAttribute("aria-selected", "true");
      expect(table).toHaveFocus();
    };
    try {
      reveal(within(row).getByRole("button", show), before.revealSequence + 1);
      fireEvent.click(tab("Correlation"));
      act(() => {
        layout.setRailTab("insights");
        layout.setPanel("insights", false);
      });
      reveal(await screen.findByRole("button", show), before.revealSequence + 2);

      fireEvent.click(tab("Correlation"));
      const stale = await screen.findByRole("button", show);
      act(() => useEvtxStore.getState().setSelectedRecordId(1));
      // Change the real table filter after the control rendered and before its click handler runs.
      stale.addEventListener("click", () => useEvtxStore.setState({ filterLevels: new Set(["Warning"]) }),
        { capture: true, once: true });
      fireEvent.click(stale);
      expect([...useEvtxStore.getState().filterLevels]).toEqual(["Warning"]);
      expect(useEvtxStore.getState().selectedRecordId).toBe(1);
      expect(useEvtxStore.getState().revealSequence).toBe(before.revealSequence + 2);
      expect(useEvtxLayoutStore.getState().activeView).toBe("correlation");
    } finally {
      cleanup();
      useEvtxStore.setState(before);
      useEvtxLayoutStore.setState(layout);
    }
  });

  it.each(["record", "entry"] as const)("checks chain scope when an untimed %s log claims event one's position", async (kind) => {
    const { EvtxTimeline } = await import("./EvtxTimeline");
    const { recordLinkStatus } = await import("./evtx-origin-links");
    const first = { ...recordFor(1), timestampEpoch: null };
    const second = recordFor(2);
    const entry = { ...logEntry(7), timestamp: null, component: null };
    const archive = {
      ...recordFor(7), originKind: "log" as const, timestampEpoch: null, message: entry.message,
      channel: entry.filePath, sourceLabel: entry.filePath, provider: "", computer: "", eventId: 0,
    };
    const disputed = kind === "record";
    const records = disputed ? [first, second, archive] : [first, second];
    const entries = disputed ? [] : [entry];
    const { columnConfig } = useEvtxStore.getState();
    useEvtxStore.setState({
      records, selectedChannels: new Set(["System", entry.filePath]), loadedChannels: new Set(["System", entry.filePath]),
      columnConfig: { ...columnConfig, order: ["links", ...columnConfig.order.filter((id) => id !== "links")] },
    });
    useLogStore.setState({ entries });
    const reply = scopedResult(`mixed-${kind}`, { records, entries });
    requireFixture(reply.initialPage.unplacedPreview[1]).logInput = { kind, ordinal: 0 };
    mocks.buildAnalysis.mockResolvedValueOnce(reply);
    render(<EventLogWorkspace />);
    const links = () => vi.mocked(EvtxTimeline).mock.lastCall?.[0]?.linkCounts;
    await waitFor(() => expect(links()?.counts.get(second)).toBe(1));
    const result = requireFixture(links());
    const linked = { kind: "linked", count: 1, atLeast: false };
    expect.soft(recordLinkStatus(result, first)).toEqual(disputed ? { kind: "unknown" } : linked);
    expect(recordLinkStatus(result, second)).toEqual(linked);

    fireEvent.click(tab("Correlation"));
    const filter = await screen.findByRole("button", { name: "Filter table to chain" });
    await waitFor(() => expect(filter).not.toHaveAttribute("aria-disabled", "true"));
    fireEvent.click(filter);
    const scope = requireFixture(useEvtxStore.getState().recordScope);
    expect.soft(scope.records).toEqual(new Set(disputed ? [second] : [first, second]));
    expect(scope.counts.unresolved ?? 0).toBe(disputed ? 1 : 0);
  });

  it.each([4, 1])("withholds the untimed message when placed event %i also claims its position", async (n) => {
    const first = { ...recordFor(1), timestampEpoch: null };
    const independent = { ...recordFor(3), timestampEpoch: null };
    const records = [first, recordFor(2), independent, { ...recordFor(n), id: 4 }];
    useEvtxStore.setState({ records });
    const reply = scopedResult(`placed-claim-${n}`, { records, entries: [] });
    const claimant = requireFixture(reply.initialPage.items.find(({ origin }) => timelineOriginId(origin) === rid(n)));
    Object.assign(claimant.origin, { inputOrdinal: 0 });
    for (const row of reply.initialPage.unplacedPreview) {
      row.messageProjected = true;
      row.message = "Message omitted by the analysis transport limit";
    }
    mocks.buildAnalysis.mockResolvedValueOnce(reply);
    render(<EventLogWorkspace />);
    fireEvent.click(tab("Correlation"));
    if (n === 1) {
      await screen.findByRole("figure", { name: /^Lane plot for / });
      fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(2)}"]`)));
      expect(useEvtxStore.getState().selectedRecordId).toBe(2);
      fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(1)}"]`)));
      expect.soft(useEvtxStore.getState().selectedRecordId).toBe(2);
    }
    fireEvent.click(await screen.findByRole("option", { name: /^Not placed/ }));
    const list = await screen.findByRole("list", { name: "Unplaced entries" });
    const [contested, other] = within(list).getAllByRole("listitem");
    const show = { name: "Show full message" };
    const row = within(requireFixture(other));
    fireEvent.click(await row.findByRole("button", show));
    expect(row.getByRole("region", { name: "Full message" })).toHaveTextContent(independent.message);
    expect(within(requireFixture(contested)).queryByRole("button", show)).toBeNull();
  });

  it("leaves an untimed event unresolved when two copies claim the same submitted position", async () => {
    const first = { ...recordFor(1), timestampEpoch: null, message: "Enrollment failed" };
    const twin = { ...first, id: 3, message: "Enrollment succeeded" };
    const second = recordFor(2);
    const records = [first, second, twin];
    useEvtxStore.setState({ records });
    const reply = scopedResult("duplicate-untimed-position", { records, entries: [] });
    for (const row of reply.initialPage.unplacedPreview) {
      Object.assign(row.origin, { inputOrdinal: 0 });
      row.messageProjected = true;
      row.message = "Message omitted by the analysis transport limit";
    }
    mocks.buildAnalysis.mockResolvedValueOnce(reply);
    render(<EventLogWorkspace />);
    fireEvent.click(tab("Correlation"));
    fireEvent.click(await screen.findByRole("option", { name: /^Not placed/ }));
    const list = await screen.findByRole("list", { name: "Unplaced entries" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(2);
    expect(within(list).queryAllByRole("button", { name: "Show full message" })).toHaveLength(0);
    fireEvent.click(screen.getByRole("option", { name: /Exact/ }));
    const filter = await screen.findByRole("button", { name: "Filter table to chain" });
    await waitFor(() => expect(filter).not.toHaveAttribute("aria-disabled", "true"));
    fireEvent.click(filter);
    const scope = requireFixture(useEvtxStore.getState().recordScope);
    expect.soft(scope.records).toEqual(new Set([second]));
    expect(scope.counts.unresolved).toBe(1);
  });

  it("expands reversed unplaced Windows twins by submitted ordinal through the workspace", async () => {
    const first = { ...recordFor(1), timestampEpoch: null, message: "Enrollment failed" };
    const message = `${first.message}\n${"界".repeat(3 * 1024 * 1024)}\nEnrollment succeeded`;
    const second = { ...first, id: 2, message };
    const hidden = { ...first, id: 3, level: "Warning" as const, message: "Hidden twin" };
    useEvtxStore.setState({ records: [hidden, first, second], filterLevels: new Set(["Information"]) });
    const { origin } = eventItem(1, T0);
    const unplacedPreview = [1, 0].map((inputOrdinal) => ({
      reason: "missingTimestamp", messageProjected: true, message: "Message omitted by the analysis transport limit",
      origin: { ...origin, inputOrdinal },
    }));
    const reply = analysisResult("reversed-events", 0);
    const totals = { totalItems: 0, totalEdges: 0, totalUnplaced: 2 };
    Object.assign(reply.status, totals);
    Object.assign(reply.initialPage, totals, { items: [], edgesPreview: [], unplacedPreview });
    mocks.buildAnalysis.mockResolvedValueOnce(reply);
    render(<EventLogWorkspace />);
    fireEvent.click(tab("Correlation"));
    fireEvent.click(await screen.findByRole("option", { name: /^Not placed/ }));
    const submitted = requireFixture(mocks.buildAnalysis.mock.calls[0])[0] as { records: readonly { id: number }[] };
    expect(submitted.records.map((row) => row.id)).toEqual([1, 2]);
    expect(lastHookCall().inputRecords === submitted.records).toBe(true);
    const list = await screen.findByRole("list", { name: "Unplaced entries" });
    const rows = within(list).getAllByRole("listitem");
    const ordinal1 = within(requireFixture(rows[0]));
    const ordinal0 = within(requireFixture(rows[1]));
    const show = { name: "Show full message" };
    const full = { name: "Full message" };
    fireEvent.click(ordinal0.getByRole("button", show));
    fireEvent.click(ordinal1.getByRole("button", show));
    expect(ordinal0.queryByRole("region", full)?.textContent === first.message).toBe(true);
    expect(ordinal1.queryByRole("region", full)?.textContent === second.message).toBe(true);
  });

  it("keeps full message expansion after a refused source open and withdraws it during loading", async () => {
    const { entry, initial } = await openUnplacedMessage();
    vi.useFakeTimers();
    try {
      act(() => { useEvtxStore.getState().beginSourceOpen().finish(); });
      await act(async () => { await vi.advanceTimersByTimeAsync(150); });
    } finally {
      vi.useRealTimers();
    }
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1);
    expect(lastHookCall().status).toBe(initial.status);
    expect(lastHookCall().initialPage).toBe(initial.initialPage);
    fireEvent.click(screen.getByRole("button", { name: "Show full message" }));
    expect(screen.getByRole("region", { name: "Full message" })).toHaveTextContent(entry.message);

    act(() => useEvtxStore.setState({ isLoading: true }));
    expect(screen.queryByRole("region", { name: "Full message" })).toBeNull();
    expect(screen.queryByRole("button", { name: /full message/i })).toBeNull();
  });

  it.each(["unfinished", "wrong session", "wrong revision"])("withdraws full messages during refresh and after a %s reply", async (problem) => {
    const { entry, result, view, show } = await openUnplacedMessage();
    const next = deferred<ReturnType<typeof result>>();
    mocks.buildAnalysis.mockReturnValueOnce(next.promise);
    fireEvent.click(show);
    expect(screen.getByRole("region", { name: "Full message" })).toHaveTextContent(entry.message);

    view.mockClear();
    act(() => useLogStore.setState({ entries: [{ ...entry, message: logEntry(8).message }] }));
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));
    expect(screen.getByTestId("correlation-updating")).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Full message" })).toBeNull();
    const reply = result(8);
    if (problem === "unfinished") reply.status.finalized = false;
    if (problem === "wrong session") reply.initialPage.sessionId = "other";
    if (problem === "wrong revision") reply.initialPage.revision = 7;
    await act(async () => next.resolve(reply));
    expect(lastHookCall().pending).toBe(false);
    expect(lastHookCall().status).toBeNull();
    expect(lastHookCall().initialPage).toBeNull();
    expect(lastHookCall().inputRecords).toBeUndefined();
    expect(lastHookCall().scope).toBeNull();
    expect(view).toHaveBeenCalled();
    for (const [props] of view.mock.calls) expect(props?.messageSource).toBeUndefined();
    expect(screen.queryByRole("button", { name: /full message/i })).toBeNull();
  });

  async function expectTextOnlyClippingDisclosure() {
    const { writeText } = await import("@tauri-apps/plugin-clipboard-manager");
    const clipboard = vi.mocked(writeText).mockClear().mockResolvedValueOnce(undefined);
    fireEvent.click(tab("Correlation"));
    await within(await screen.findByTestId("correlation-view")).findByRole("figure", { name: /^Lane plot for / }, { timeout: 3_000 });
    fireEvent.click(screen.getByRole("button", { name: "Copy as text" }));
    expect(clipboard).not.toHaveBeenCalled();
    const dialog = await screen.findByRole("dialog", { name: /copy/i });
    expect(clipboard).not.toHaveBeenCalled();
    await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Full" })); });
    await waitFor(() => expect(clipboard).toHaveBeenCalledOnce());
    const copied = requireFixture(clipboard.mock.calls[0])[0];
    for (const text of [screen.queryByTestId("correlation-notices")?.textContent ?? "", copied]) {
      expect.soft(text).toContain("Text log entries were limited to the active time range.");
      expect.soft(text).not.toContain("Text logs are not scoped.");
      expect.soft(text).not.toContain("Events outside the view");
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
    const calls = mocks.buildAnalysis.mock.calls;
    const submitted = requireFixture(calls[0])[0].records;
    expect(submitted).toEqual([...events, archived]);
    expect(lastHookCall().inputRecords).toBe(submitted);
    act(() => { useEvtxStore.getState().setTimeRange({ startMs: T0, endMs: T0 + 3_000 }); });
    await waitFor(() => {
      expect(lastHookCall().status).not.toBeNull();
      expect(lastHookCall().status?.sessionId).not.toBe(firstSession);
    });
    const replacement = requireFixture(calls[calls.length - 1])[0].records;
    expect(replacement).toEqual(events);
    expect(lastHookCall().inputRecords).toBe(replacement);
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

  it.each([false, true])("keeps the published session for a live batch at the exclusive brush end or before the start (prepend=%s)", async (prepend) => {
    const visible = [{ ...recordFor(1), id: 0 }, { ...recordFor(2), id: 1 }];
    useEvtxStore.setState({
      sourceMode: "live", records: visible,
      channels: [{ name: "System", eventCount: 2, sourceType: "live" }],
    });
    useEvtxStore.getState().setTimeRange({ startMs: T0, endMs: T0 + 3_000 });
    const watch = requireFixture((await useEvtxStore.getState().startLiveTail())[0]);
    const emit = requireFixture(listeners.get("evtx-tail-batch"));
    const gaps = prepend ? [{ source: "Security", kind: "accessDenied" as const, reason: "Access is denied (5)" }] : [];
    if (prepend) useEvtxStore.setState({ tailCoverageGaps: gaps });
    const view = render(<EventLogWorkspace />);
    try {
      await waitFor(() => expect(lastHookCall().status).not.toBeNull());
      expect(requireFixture(mocks.buildAnalysis.mock.calls[0])[0].coverageGaps).toEqual(gaps);
      const { status, initialPage } = lastHookCall();
      expect(lastHookCall().scope).toMatchObject({ visibleCount: 2, loadedCount: 2 });
      act(() => emit({ payload: {
        requestId: watch.requestId, channel: "System", mode: "subscription", sequence: 0,
        records: [prepend ? { ...recordFor(3), timestampEpoch: T0 - 1_000 } : recordFor(3)], coverageGaps: [],
      } }));
      const state = useEvtxStore.getState();
      expect(state.records.map((row) => row.eventRecordId)).toEqual(prepend ? [3, 1, 2] : [1, 2, 3]);
      const offset = prepend ? 1 : 0;
      expect(state.records[offset]).toBe(visible[0]);
      expect(state.records[offset + 1]).toBe(visible[1]);
      expect(state.tailCoverageGaps).toEqual(gaps);
      expect.soft(mocks.closeAnalysis).not.toHaveBeenCalled();
      expect.soft(lastHookCall().status).toBe(status);
      expect.soft(lastHookCall().initialPage).toBe(initialPage);
      expect.soft(lastHookCall().scope).toMatchObject({ visibleCount: 2, loadedCount: 3 });
      expect(lastRailScope()).toBe(lastHookCall().scope);
      if (prepend) {
        // This hidden batch skips sequence 1, changing coverage with the same visible rows.
        act(() => emit({ payload: {
          requestId: watch.requestId, channel: "System", mode: "subscription", sequence: 2,
          records: [recordFor(4)], coverageGaps: [],
        } }));
        await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));
        expect(mocks.closeAnalysis).toHaveBeenCalledWith(requireFixture(status).sessionId);
        expect(requireFixture(mocks.buildAnalysis.mock.calls[1])[0]).toMatchObject({
          records: visible,
          coverageGaps: [...gaps, expect.objectContaining({ kind: "tailReceiptMissing", tailSequence: 1 })],
        });
        return;
      }
      act(() => useEvtxStore.getState().setTimeRange(null));
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));
      expect(requireFixture(mocks.buildAnalysis.mock.calls[1])[0].records).toHaveLength(3);
    } finally {
      view.unmount();
      await useEvtxStore.getState().stopLiveTail();
    }
  });

  it("retains the zero visible events notice throughout a live refresh", async () => {
    const { records, loadedChannels } = useEvtxStore.getState();
    useEvtxStore.setState({
      sourceMode: "live", isLoading: true, filterLevels: new Set(["Error"]),
      channels: [{ name: "System", eventCount: records.length, sourceType: "live" }],
    });
    // Complete the first load so the refresh keeps the workspace mounted.
    useEvtxStore.setState({ isLoading: false });
    const entry = { ...logEntry(1), timestamp: T0, filePath: "C:/logs/AppIntent.log", sourceFile: "writer.cpp" };
    useLogStore.setState({ entries: [entry] });
    mocks.buildAnalysis.mockImplementation(async () => {
      const result = analysisResult(`logs-${mocks.buildAnalysis.mock.calls.length}`, 0);
      const totals = { totalItems: 1, logItems: 1, totalEdges: 0 };
      const origin = { kind: "log", file: entry.filePath, source: entry.sourceFile, line: 1, recordId: 1, component: null, machine: null, bundle: null };
      return {
        ...result, status: { ...result.status, ...totals },
        initialPage: { ...result.initialPage, ...totals, edgesPreview: [], items: [{ timestampMs: T0, severity: "info", message: entry.message, origin }] },
      };
    });
    const notice = "Links and strengths are computed over the 0 events visible.";
    const loadingNotices: string[] = [];
    const captureNotice = () => {
      if (useEvtxStore.getState().isLoading) {
        loadingNotices.push(screen.queryByTestId("correlation-notices")?.textContent ?? "");
      }
    };
    render(<Profiler id="workspace" onRender={captureNotice}><EventLogWorkspace /></Profiler>);
    fireEvent.click(tab("Correlation"));
    expect(await screen.findByTestId("correlation-notices")).toHaveTextContent(notice);
    await waitFor(() => expect(screen.queryByTestId("correlation-updating")).toBeNull());
    expect(lastHookCall().scope).toMatchObject({ visibleCount: 0, loadedCount: 3, textLogCount: 1 });

    act(() => useEvtxStore.setState({ records: [], loadedChannels: new Set<string>(), isLoading: true }));
    expect(screen.getByTestId("correlation-updating")).toHaveTextContent("Updating correlation");
    expect(loadingNotices.length).toBeGreaterThan(0);
    for (const text of loadingNotices) expect(text).toContain(notice);
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent(notice);

    act(() => useEvtxStore.setState({ records, loadedChannels, isLoading: false }));
    await waitFor(() => expect(lastHookCall().scope).toMatchObject({ visibleCount: 0, loadedCount: 3 }));
    act(() => useEvtxStore.setState({ records: [...records, hiddenRecord(4)] }));
    expect(lastHookCall().scope).toMatchObject({ visibleCount: 0, loadedCount: 4 });
  });

  it("counts only Windows events when publishing a filtered file session with an archived log", async () => {
    const channel = "bundle.zip::logs/app.log";
    const visible = [recordFor(1), recordFor(2)];
    const archived = { ...hiddenRecord(3), channel, sourceLabel: channel, originKind: "log" as const };
    useEvtxStore.setState({
      sourceMode: "files", records: [...visible, archived, hiddenRecord(4)],
      filterLevels: new Set(["Information"]),
      selectedChannels: new Set(["System", channel]),
      loadedChannels: new Set(["System", channel]),
    });
    render(<EventLogWorkspace />);
    await waitFor(() => expect(lastHookCall().status).not.toBeNull());
    const { scope, inputRecords } = lastHookCall();
    expect(inputRecords).toEqual(visible);
    expect(scope).toEqual({ visibleCount: 2, loadedCount: 3, textLogCount: 0 });
    expect(lastRailScope()).toBe(scope);
    fireEvent.click(tab("Correlation"));
    await screen.findAllByRole("option");
    const notice = await screen.findByTestId("correlation-notices");
    expect(notice).toHaveTextContent("Links and strengths are computed over the 2 events visible.");
    expect(notice).not.toHaveTextContent("Text logs are not scoped.");
    expect(lastHookCall().scope).toBe(scope);
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1);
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

  it("copies the visible enrollment ID despite an unplaced ActivityId peer without placing that peer", async () => {
    const { writeText } = await import("@tauri-apps/plugin-clipboard-manager");
    const clipboard = vi.mocked(writeText).mockClear().mockResolvedValueOnce(undefined).mockResolvedValueOnce(undefined);
    const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const job = "11111111-2222-3333-4444-555555555555";
    const activityId = requireFixture(EDGES[0]).key.value;
    const message = `Result 0x80070005 for ${guid} job ${job}`;
    const records = [
      { ...recordFor(1), activityId, message },
      { ...recordFor(2), activityId, timestampEpoch: null, message: "Untimed peer",
        rawXml: `<Event><EventData><Data Name="EnrollmentID">${guid}</Data></EventData></Event>` },
    ];
    useEvtxStore.setState({ records });
    const reply = scopedResult("unplaced-enrollment", { records, entries: [] });
    const placed = requireFixture(reply.initialPage.items[0]).origin;
    const peer = requireFixture(reply.initialPage.unplacedPreview[0]).origin;
    if (placed.kind !== "event" || peer.kind !== "event") throw new Error("Expected two Windows events");
    placed.activityId = activityId;
    peer.activityId = activityId;
    peer.enrollmentId = guid;
    expect(reply.initialPage.edgesPreview.map((edge) => edge.key.kind)).toEqual(["activityId"]);
    mocks.buildAnalysis.mockResolvedValueOnce(reply);
    await openView();
    const sequence = await screen.findByRole("region", { name: "Sequence" });
    expect(await within(sequence).findByText(message)).toBeVisible();
    expect(within(sequence).getAllByRole("listitem")).toHaveLength(1);
    expect(sequence).not.toHaveTextContent("Untimed peer");
    expect(screen.getByRole("option", { name: /^Not placed/ })).toBeVisible();

    fireEvent.click(screen.getByRole("button", { name: "Copy as text" }));
    const dialog = await screen.findByRole("dialog", { name: "Copy chain as text" });
    expect(within(dialog).queryByRole("button", { name: "Masked" })).toBeNull();
    expect(clipboard).not.toHaveBeenCalled();
    await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Full" })); });
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    expect(clipboard).toHaveBeenCalledTimes(1);
    const text = requireFixture(clipboard.mock.calls[0])[0];
    expect(text).toContain(message);
    expect(text).toContain(`Key: activityId ${activityId}`);
    expect(text).toContain("Entries: 2 (1 placed, 1 not placed)");
    expect(within(sequence).getByText(message)).toBeVisible();
  });

  it("states no narrowing while every loaded event is visible, and the scope of the session that was narrowed", async () => {
    await openView();
    await within(screen.getByTestId("correlation-view")).findByRole("figure", { name: /^Lane plot for / });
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
    const logEntry = (n: number) => ({ id: n, lineNumber: n, message: `log ${n}`, timestamp: T0 + n * 1000, filePath: "C:/logs/Agent.log" }) as unknown as LogEntry;
    act(() => {
      useLogStore.setState({ entries: [logEntry(1), logEntry(2), logEntry(3)], sourceOpenMode: "merged" });
      useEvtxStore.setState({ filterLevels: new Set(["Information"]) });
    });
    await openView();
    await within(screen.getByTestId("correlation-view")).findByRole("figure", { name: /^Lane plot for / });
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
    mocks.buildAnalysis.mockImplementation(async (input) => {
      const reply = scopedResult(`late-${(built += 1)}`, input);
      const { items } = reply.initialPage;
      const targets = items.filter(({ origin }) => origin.kind === "event");
      const first = requireFixture(targets[0]);
      const second = targets[1] ?? requireFixture(items.find(({ origin }) => origin.kind === "log"));
      const edges = [synthetic("later", timelineOriginId(first.origin), timelineOriginId(second.origin))];
      reply.initialPage.edgesPreview = edges;
      reply.status.totalEdges = reply.initialPage.totalEdges = edges.length;
      reply.initialPage.items = items.slice(0, 1);
      reply.initialPage.nextOffset = 1;
      return reply;
    });
    const levels = [["Warning"], ["Information", "Warning"], ["Information"], ["Warning"], ["Information", "Warning"]] as const;
    for (const next of levels) {
      const before = mocks.buildAnalysis.mock.calls.length;
      act(() => useEvtxStore.setState({ filterLevels: new Set(next) }));
      await waitFor(() => expect(mocks.buildAnalysis.mock.calls.length).toBe(before + 1));
    }
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(6);
    await waitFor(() => expect(mocks.queryOrigins.mock.lastCall?.[0]).toBe("late-6"));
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

  it("withholds a linked record when an unlinked first-page event claims its submitted position", async () => {
    const { EvtxTimeline } = await import("./EvtxTimeline");
    const first = recordFor(1);
    const second = recordFor(2);
    const other = recordFor(3);
    const unrelated = { ...recordFor(4), provider: "Independent Provider" };
    const hidden = { ...first, id: 8, level: "Warning" as const };
    const records = [second, first, other, unrelated];
    const { columnConfig } = useEvtxStore.getState();
    useEvtxStore.setState({
      records: [hidden, ...records], filterLevels: new Set(["Information"]),
      columnConfig: { ...columnConfig, order: ["links", ...columnConfig.order.filter((id) => id !== "links")] },
    });
    const reply = scopedResult("contested-position", { records, entries: [] });
    const claimant = requireFixture(reply.initialPage.items.find(({ origin }) => timelineOriginId(origin) === rid(3)));
    Object.assign(claimant.origin, { inputOrdinal: 1 });
    mocks.buildAnalysis.mockResolvedValueOnce(reply);
    render(<EventLogWorkspace />);
    const { recordLinkStatus } = await import("./evtx-origin-links");
    const links = () => vi.mocked(EvtxTimeline).mock.lastCall?.[0]?.linkCounts;
    await waitFor(() => expect(links()?.counts.get(second)).toBe(1));
    const result = requireFixture(links());
    expect(mocks.buildAnalysis.mock.calls[0]![0].records).toEqual(records);
    expect.soft(recordLinkStatus(result, first)).toEqual({ kind: "unknown" });
    expect.soft(recordLinkStatus(result, second)).toEqual({ kind: "linked", count: 1, atLeast: false });
    expect.soft(recordLinkStatus(result, unrelated)).toEqual({ kind: "none" });
    expect(result.counts.has(hidden)).toBe(false);

    fireEvent.click(tab("Correlation"));
    await screen.findByRole("figure", { name: /^Lane plot for / });
    const filter = screen.getByRole("button", { name: "Filter table to chain" });
    await waitFor(() => expect(filter).not.toHaveAttribute("aria-disabled", "true"));
    fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(2)}"]`)));
    expect(useEvtxStore.getState().selectedRecordId).toBe(second.id);
    fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(1)}"]`)));
    expect.soft(useEvtxStore.getState().selectedRecordId).toBe(second.id);
    fireEvent.click(filter);
    const scope = useEvtxStore.getState().recordScope;
    expect(scope?.kind).toBe("chain");
    expect(scope?.records.has(second)).toBe(true);
    expect(scope?.records.has(hidden)).toBe(false);
    expect(scope?.records.has(other)).toBe(false);
    expect(scope?.records.has(first)).toBe(false);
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
    await within(screen.getByTestId("correlation-view")).findByRole("figure", { name: /^Lane plot for / });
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
    await within(screen.getByTestId("correlation-view")).findByRole("figure", { name: /^Lane plot for / });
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
    await within(screen.getByTestId("correlation-view")).findByRole("figure", { name: /^Lane plot for / });
    act(() => useEvtxStore.getState().setTimeRange({ startMs: T0, endMs: T0 + 60_000 }));
    const marker = requireFixture(document.querySelector<HTMLElement>("button[data-marker]"));
    act(() => marker.focus());
    fireEvent.keyDown(marker, { key: "Escape" });
    expect(useEvtxStore.getState().timeRange).not.toBeNull();
    expect(screen.getByRole("listbox")).toHaveFocus();
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "Escape" });
    expect(useEvtxStore.getState().timeRange).not.toBeNull();
    // Anywhere else in the workspace Escape is still the time range's.
    fireEvent.keyDown(document.body, { key: "Escape" });
    expect(useEvtxStore.getState().timeRange).toBeNull();
  });
});
