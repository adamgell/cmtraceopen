import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import fixture from "./__fixtures__/correlation-edges.json";
import { useEvtxLayoutStore } from "./evtx-layout-store";
import { stubGroupedViewport } from "./evtx-test-dom";

import { deferred } from "../../test-utils/deferred";

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));

const mocks = vi.hoisted(() => ({
  buildAnalysis: vi.fn(),
  closeAnalysis: vi.fn(),
  queryTimeline: vi.fn(),
  queryEdges: vi.fn(),
  rail: vi.fn(),
}));

vi.mock("../../lib/commands", () => ({
  closeEventLogAnalysisSession: mocks.closeAnalysis,
  queryEventLogAnalysisTimeline: mocks.queryTimeline,
  queryEventLogAnalysisEdges: mocks.queryEdges,
}));
vi.mock("./event-analysis-session", () => ({
  buildEventLogAnalysisSession: mocks.buildAnalysis,
  EVENT_LOG_ANALYSIS_PAGE_SIZE: 1_000,
  EventLogAnalysisCancelled: class EventLogAnalysisCancelled extends Error {},
}));

vi.mock("./SourcePicker", () => ({ SourcePicker: () => null }));
vi.mock("./ChannelPicker", () => ({ ChannelPicker: () => null }));
vi.mock("./EvtxFilterBar", () => ({ EvtxFilterBar: () => null }));
vi.mock("./EvtxViewBar", () => ({ EvtxViewBar: () => null }));
vi.mock("./EvtxCoverageBanner", () => ({ EvtxCoverageBanner: () => null }));
vi.mock("./EvtxTimeline", () => ({ EvtxTimeline: () => null }));
vi.mock("./EvtxInsightsRail", () => ({
  EvtxInsightsRail: (props: unknown) => {
    mocks.rail(props);
    return null;
  },
}));
vi.mock("./UnifiedTimelineView", () => ({ UnifiedTimelineView: () => null }));

import { loadSelectedLogFile } from "../../lib/log-source";
import { setCachedTabSnapshot, useLogStore } from "../../stores/log-store";
import { useUiStore } from "../../stores/ui-store";
import type { LogEntry } from "../../types/log";
import { useEvtxStore } from "./evtx-store";
import { EventLogWorkspace } from "./EventLogWorkspace";
import type { EvtxRecord } from "./types";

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

function analysisResult(sessionId = "session-1", eventItems = 1) {
  const status = {
    sessionId,
    revision: 1,
    totalItems: eventItems,
    eventItems,
    logItems: 0,
    totalUnplaced: 0,
    totalEdges: 0,
    totalCoverageGaps: 0,
    finalized: true,
  };
  return {
    status,
    initialPage: {
      sessionId,
      revision: status.revision,
      offset: 0,
      nextOffset: null,
      serializedBytes: 1_024,
      totalItems: status.totalItems,
      eventItems: status.eventItems,
      logItems: status.logItems,
      totalUnplaced: status.totalUnplaced,
      totalEdges: status.totalEdges,
      totalCoverageGaps: status.totalCoverageGaps,
      items: [],
      unplacedPreview: [],
      edgesPreview: [],
      coverageGapsPreview: [],
    },
    diagnosis: {},
  };
}

function seed(records: EvtxRecord[], isLoading = false): void {
  useEvtxStore.setState({
    records,
    channels: [
      {
        name: "Application",
        eventCount: records.length,
        sourceType: { file: { path: "sample.evtx" } },
      },
      {
        name: "Security",
        eventCount: records.length,
        sourceType: { file: { path: "sample.evtx" } },
      },
    ],
    selectedChannels: new Set(["Application"]),
    loadedChannels: new Set(["Application", "Security"]),
    sourceMode: "files",
    timeWindow: "all",
    isLoading,
  });
}

describe("EventLogWorkspace backend-owned analysis wiring", () => {
  beforeEach(() => {
    useEvtxStore.getState().reset();
    useLogStore.setState({
      entries: [],
      activeSource: null,
      sourceOpenMode: "merged",
    });
    mocks.buildAnalysis.mockReset().mockResolvedValue(analysisResult());
    mocks.closeAnalysis.mockReset().mockResolvedValue(undefined);
    mocks.queryTimeline.mockReset();
    mocks.queryEdges.mockReset().mockRejectedValue(new Error("Edge page unavailable"));
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
  });

  it.each([
    ["exactPair", "source filtered", 2],
    ["exactPair", "complete", 2],
    ["secondaryPair", "complete", 2],
    ["gappedPair", "complete", 0],
    ["exactPair", "partial", 0],
    ["exactPair", "stale", 0],
    ["exactPair", "collision", 0],
    ["exactPair", "unplaced log", 2],
    ["exactPair", "unplaced event", 2],
    ["exactPair", "missing machine", 2],
    ["exactPair", "101 unplaced logs", 2],
    ["exactPair", "all unplaced", 2],
    ["exactPair", "omitted endpoint", 0],
    ["exactPair", "101 unplaced events", 2],
    ["exactPair", "impossible event count", 0],
  ] as const)("marks Linked only for current resolved grouped members (%s, %s)", async (name, mode, expected) => {
    vi.useFakeTimers();
    onTestFinished(stubGroupedViewport(400));
    const previous = useEvtxLayoutStore.getState().activeView;
    onTestFinished(() => { useEvtxLayoutStore.setState({ activeView: previous }); });
    useEvtxLayoutStore.setState({ activeView: "grouped" });
    const records: EvtxRecord[] = [1, 2, 1].map((eventRecordId, i) => ({
      ...RECORD, id: 41 + i, eventRecordId, channel: "System", sourceLabel: "Live",
      computer: i === 2 && mode !== "collision" ? "DESKTOP-02" : "DESKTOP-01",
      timestampEpoch: Date.parse(RECORD.timestamp),
    }));
    if (mode === "missing machine") records[2].computer = "";
    if (mode === "unplaced event") {
      records[2].timestamp = "";
      records[2].timestampEpoch = null;
    }
    if (mode === "all unplaced") {
      for (const record of records) {
        record.timestamp = "";
        record.timestampEpoch = null;
      }
    }
    const extraEvents = mode === "101 unplaced events" || mode === "impossible event count";
    if (extraEvents) records.pop();
    if (mode === "omitted endpoint") {
      records[1].timestamp = "";
      records[1].timestampEpoch = null;
    }
    if (mode === "omitted endpoint" || extraEvents) {
      records.unshift(...Array.from({ length: extraEvents ? 101 : 100 }, (_, i) => ({
        ...records[1], id: 100 + i, eventRecordId: 100 + i, computer: "DESKTOP-00", eventId: 43,
        timestamp: "", timestampEpoch: null,
      })));
    }
    const logCount = mode === "101 unplaced logs" ? 101 : mode === "unplaced log" ? 1 : 0;
    const logs = Array.from({ length: logCount }, (_, i) => ({ ...textLog(LOG_A, i + 1), timestamp: null }));
    if (logs.length) useLogStore.setState({ entries: logs });
    seed(records);
    useEvtxStore.setState({
      selectedChannels: new Set(["System"]), loadedChannels: new Set(["System"]),
      channels: [{ name: "System", eventCount: records.length, sourceType: "live" }], sourceMode: "live",
    });
    if (mode === "source filtered") {
      useLogStore.setState({ entries: [textLog(LOG_A, 1)] });
      useEvtxStore.getState().setFilterSearch("source:Live");
    }
    const { edges, coverageGaps } = fixture.scenarios[name];
    const placed = records.filter(r => r.timestampEpoch !== null).length;
    const result = analysisResult("grouped", placed);
    const status = { ...result.status, totalEdges: mode === "partial" ? 2 : 1,
      totalCoverageGaps: coverageGaps.length,
      totalUnplaced: mode === "impossible event count" ? 100 : records.length - placed + logs.length };
    const items = records.map(r => ({
      timestampMs: r.timestampEpoch, severity: "info", message: r.message,
      origin: {
        kind: "event", source: r.sourceLabel, machine: r.computer || null, channel: r.channel,
        stableId: `source4:Live|machine${r.computer.length}:${r.computer}|channel6:System|record${r.eventRecordId}`,
        recordId: r.eventRecordId, eventId: r.eventId, provider: r.provider, processId: null, bundle: null,
      },
    }));
    const unplacedPreview = [
      ...items.filter(item => item.timestampMs === null).map(({ origin }) => ({ reason: "missingTimestamp", origin })),
      ...logs.map(log => ({ reason: "missingTimestamp", origin: { kind: "log", file: LOG_A, source: LOG_A,
        line: log.lineNumber, recordId: log.id, component: null, machine: null, bundle: null } })),
    ].slice(0, 100);
    mocks.buildAnalysis.mockResolvedValueOnce({
      ...result, status,
      initialPage: { ...result.initialPage, ...status, revision: mode === "stale" ? 2 : 1,
        items: items.filter(item => item.timestampMs !== null), unplacedPreview, edgesPreview: edges, coverageGapsPreview: coverageGaps },
    });
    render(<EventLogWorkspace />);
    fireEvent.click(screen.getByRole("button", { name: /^Event ID 42,/ }));
    await act(async () => { await vi.advanceTimersByTimeAsync(150); });
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1);
    expect(screen.getAllByTestId("evtx-grouped-item-message")).toHaveLength(extraEvents ? 2 : 3);
    if (mode === "source filtered") {
      expect(mocks.buildAnalysis).toHaveBeenCalledWith(expect.objectContaining({ entries: [], records }));
    }
    expect(screen.queryAllByText("Linked")).toHaveLength(expected);
    if (name === "exactPair" && mode === "complete") {
      act(() => { useEvtxStore.getState().beginSourceOpen().finish(); });
      await act(async () => { await vi.advanceTimersByTimeAsync(150); });
      expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1);
      expect(screen.queryAllByText("Linked")).toHaveLength(2);
    }
    act(() => useEvtxStore.setState({ records: records.map(r => ({ ...r, computer: "TEST-PC" })) }));
    expect(screen.queryAllByText("Linked")).toHaveLength(0);
  });

  it.each([
    ["complete", 8], ["veto", 6], ["wrong revision", 0], ["superseded", 0],
    ["endpoint conflict", 6],
  ] as const)("marks Linked after all grouped pages settle (%s)", async (mode, expected) => {
    vi.useFakeTimers();
    onTestFinished(stubGroupedViewport(500));
    const previous = useEvtxLayoutStore.getState().activeView;
    onTestFinished(() => { useEvtxLayoutStore.setState({ activeView: previous }); });
    useEvtxLayoutStore.setState({ activeView: "grouped" });
    const stable = (n: number) => `source4:Live|machine10:DESKTOP-01|channel6:System|record${n}`;
    const records = Array.from({ length: 1_002 }, (_, i) => ({
      ...RECORD, id: 2_000 + i, eventRecordId: i + 1, channel: "System", sourceLabel: "Live",
      computer: "DESKTOP-01", timestampEpoch: Date.parse(RECORD.timestamp) + i,
      activityId: i < 800 ? null : `x${Math.floor((i - 800) / 2)}`,
    }));
    seed(records);
    useEvtxStore.setState({
      selectedChannels: new Set(["System"]), loadedChannels: new Set(["System"]),
      channels: [{ name: "System", eventCount: records.length, sourceType: "live" }], sourceMode: "live",
    });
    const items = records.map(r => ({
      timestampMs: r.timestampEpoch, severity: "info", message: r.message,
      origin: {
        kind: "event", source: r.sourceLabel, machine: r.computer, channel: r.channel,
        stableId: stable(r.eventRecordId), recordId: r.eventRecordId, activityId: r.activityId,
        identityConflicts: mode === "endpoint conflict" && r.eventRecordId === 1_001 ? ["activityId"] : [],
        eventId: r.eventId, provider: r.provider, processId: null, bundle: null,
      },
    }));
    // The newest pair falls beyond both the first item page and the chain render cap.
    const pair = (i: number, blocked = false) => {
      const base = (blocked ? fixture.scenarios.gappedPair : fixture.scenarios.exactPair).edges[0];
      const fromId = stable(801 + 2 * i);
      const toId = stable(802 + 2 * i);
      const value = `x${i}`;
      return { ...base, id: `${base.id}-${i}-${blocked}`, fromId, toId,
        key: { ...base.key, value },
        evidence: base.evidence.map((e, j) => ({ ...e, originId: j === 0 ? fromId : toId, value })),
      };
    };
    const edges = Array.from({ length: 101 }, (_, i) => pair(i));
    if (mode === "veto") edges.push(pair(99, true));
    const result = analysisResult("paged", records.length);
    const status = { ...result.status, totalEdges: edges.length };
    const page = { ...result.initialPage, ...status };
    mocks.buildAnalysis.mockResolvedValueOnce({ ...result, status, initialPage: {
      ...page, items: items.slice(0, 1_000), nextOffset: 1_000, edgesPreview: edges.slice(0, 100),
    } });
    mocks.queryTimeline.mockImplementation(async (_session: string, offset: number) => ({
      ...page, offset, items: items.slice(offset, offset + 1),
      nextOffset: offset + 1 < items.length ? offset + 1 : null,
    }));
    const release = deferred<void>();
    mocks.queryEdges.mockImplementation(async (_session: string, offset: number, limit: number) => {
      await release.promise;
      const end = Math.min(offset + limit, edges.length, offset === 0 ? 100 : offset + 1);
      return { sessionId: status.sessionId, revision: mode === "wrong revision" ? 2 : 1,
        offset, nextOffset: end < edges.length ? end : null, totalEdges: edges.length,
        edges: edges.slice(offset, end), serializedBytes: 1_024 };
    });
    render(<EventLogWorkspace />);
    fireEvent.click(screen.getByRole("button", { name: /^Event ID 42,/ }));
    await act(async () => { await vi.advanceTimersByTimeAsync(150); });
    expect(screen.getAllByTestId("evtx-grouped-item-message")).toHaveLength(8);
    expect(screen.queryByText("Linked")).toBeNull();
    if (mode === "superseded") {
      act(() => { useEvtxStore.setState({ records: records.map(r => ({ ...r, computer: "TEST-PC" })) }); });
    }
    await act(async () => { release.resolve(undefined); await vi.advanceTimersByTimeAsync(1); });
    expect(screen.queryAllByText("Linked")).toHaveLength(expected);
    expect(mocks.queryEdges).toHaveBeenCalled();
    if (mode === "endpoint conflict") {
      const rows = screen.getAllByTestId("evtx-grouped-item-message");
      expect(rows.map(row => row.closest('[role="row"]')?.textContent?.includes("Linked")))
        .toEqual([false, false, true, true, true, true, true, true]);
    }
  });

  it("passes the currently visible snapshot to one analysis session", async () => {
    seed([RECORD]);
    render(<EventLogWorkspace />);

    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
    expect(mocks.buildAnalysis).toHaveBeenCalledWith({
      records: [RECORD],
      entries: [],
      coverageGaps: [],
      cancelled: expect.any(Function),
    });
  });

  it("sends only filtered records to timeline and diagnosis analysis", async () => {
    const hiddenRecord: EvtxRecord = {
      ...RECORD,
      id: 2,
      eventRecordId: 102,
      channel: "Security",
      message: "Hidden event",
    };
    seed([RECORD, hiddenRecord]);
    render(<EventLogWorkspace />);

    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
    expect(mocks.buildAnalysis).toHaveBeenCalledWith(
      expect.objectContaining({ records: [RECORD] }),
    );
  });

  it("coalesces a burst of record changes into one session build", async () => {
    const newer = { ...RECORD, id: 2, eventRecordId: 102 };
    const newest = { ...RECORD, id: 3, eventRecordId: 103 };
    seed([RECORD]);
    render(<EventLogWorkspace />);
    act(() => useEvtxStore.setState({ records: [RECORD, newer] }));
    act(() => useEvtxStore.setState({ records: [RECORD, newer, newest] }));

    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
    expect(mocks.buildAnalysis).toHaveBeenCalledWith(
      expect.objectContaining({ records: [RECORD, newer, newest] }),
    );
  });

  it("defers analysis until a streamed load settles", async () => {
    const newer = { ...RECORD, id: 2, eventRecordId: 102 };
    seed([RECORD], true);
    render(<EventLogWorkspace />);
    act(() => useEvtxStore.setState({ records: [RECORD, newer] }));
    await act(async () => {
      await new Promise((resolve) => window.setTimeout(resolve, 150));
    });
    expect(mocks.buildAnalysis).not.toHaveBeenCalled();

    act(() => useEvtxStore.setState({ isLoading: false }));
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
    expect(mocks.buildAnalysis).toHaveBeenCalledWith(
      expect.objectContaining({ records: [RECORD, newer] }),
    );
  });

  it("keeps a rolling-window snapshot stable until records change", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-08-30T12:00:00Z"));
    const boundaryRecord = {
      ...RECORD,
      timestampEpoch: Date.now() - 24 * 60 * 60 * 1_000 + 60_000,
    };
    seed([boundaryRecord]);
    useEvtxStore.setState({ timeWindow: "24h" });
    render(<EventLogWorkspace />);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(100);
    });
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(5 * 60_000);
    });
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1);

    const newRecord = {
      ...RECORD,
      id: 2,
      eventRecordId: 102,
      timestampEpoch: Date.now(),
    };
    act(() =>
      useEvtxStore.setState({ records: [boundaryRecord, newRecord] }),
    );
    await act(async () => {
      await vi.advanceTimersByTimeAsync(100);
    });
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2);
    expect(mocks.buildAnalysis).toHaveBeenLastCalledWith(
      expect.objectContaining({ records: [newRecord] }),
    );
  });

  it("serializes more than eight rapid supersessions and builds only the newest snapshot", async () => {
    const firstBuild = deferred<ReturnType<typeof analysisResult>>();
    mocks.buildAnalysis
      .mockReset()
      .mockReturnValueOnce(firstBuild.promise)
      .mockResolvedValueOnce(analysisResult("session-latest", 11));
    seed([RECORD]);
    render(<EventLogWorkspace />);
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));

    const firstOptions = mocks.buildAnalysis.mock.calls[0][0];
    let latestRecords = [RECORD];
    for (let index = 2; index <= 11; index += 1) {
      latestRecords = [
        ...latestRecords,
        { ...RECORD, id: index, eventRecordId: 100 + index },
      ];
      const records = latestRecords;
      act(() => useEvtxStore.setState({ records }));
    }
    await act(async () => {
      await new Promise((resolve) => window.setTimeout(resolve, 150));
    });

    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1);
    expect(firstOptions.cancelled()).toBe(true);

    await act(async () => {
      firstBuild.resolve(analysisResult("session-1"));
      await firstBuild.promise;
    });
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));
    expect(mocks.buildAnalysis).toHaveBeenLastCalledWith(
      expect.objectContaining({ records: latestRecords }),
    );
    await waitFor(() =>
      expect(mocks.closeAnalysis).toHaveBeenCalledWith("session-1"),
    );
    await act(async () => {
      await new Promise((resolve) => window.setTimeout(resolve, 150));
    });
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2);
  });
});

function textLog(filePath: string, line: number): LogEntry {
  return {
    id: line,
    lineNumber: line,
    message: `line ${line}`,
    component: null,
    timestamp: 1_000 + line,
    timestampDisplay: null,
    severity: "Info",
    thread: null,
    threadDisplay: null,
    sourceFile: null,
    format: "Ccm",
    filePath,
    timezoneOffset: null,
  };
}

const LOG_A = "C:\\logs\\a.log";
const LOG_B = "C:\\logs\\b.log";

/**
 * The log store as a text-log open leaves it, in the modes that replace (the other workspace
 * tests all seed "merged", which never narrows the entries, so none of them can tell a replacing
 * open from an additive one).
 */
function openTextLog(filePath: string, lines: number): void {
  useLogStore.setState({
    activeSource: { kind: "file", path: filePath },
    sourceOpenMode: "single-file",
    entries: Array.from({ length: lines }, (_, index) => textLog(filePath, index + 1)),
  });
}

describe("EventLogWorkspace text-log wiring", () => {
  beforeEach(() => {
    useEvtxStore.getState().reset();
    useUiStore.setState({ currentPlatform: "windows" });
    useLogStore.setState({
      entries: [],
      activeSource: null,
      sourceOpenMode: null,
      isLoading: false,
    });
    mocks.buildAnalysis.mockReset().mockResolvedValue(analysisResult());
    mocks.closeAnalysis.mockReset().mockResolvedValue(undefined);
    mocks.queryTimeline.mockReset();
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
  });

  it("updates analysis source membership with unchanged events and preserves acquisition gaps", async () => {
    vi.useFakeTimers();
    seed([RECORD]);
    const app = textLog("C:/logs/AppIntent.log", 1);
    const other = textLog("C:/logs/Other.log", 2);
    const gap = { source: "Security", kind: "accessDenied" as const, reason: "Access is denied (5)" };
    useLogStore.setState({ entries: [app, other], sourceOpenMode: "merged" });
    useEvtxStore.setState({ coverageDetails: [gap] });
    const { setFilterSearch, setQuickFilter, quickFilter } = useEvtxStore.getState();
    const check = async (entries: LogEntry[], records: EvtxRecord[] = [RECORD]) => {
      await act(async () => { await vi.advanceTimersByTimeAsync(100); });
      expect.soft(mocks.buildAnalysis).toHaveBeenLastCalledWith(
        expect.objectContaining({ entries, records, coverageGaps: [gap] }),
      );
      expect.soft(mocks.rail).toHaveBeenLastCalledWith(
        expect.objectContaining({ scopeLogCount: entries.length }),
      );
    };
    setFilterSearch("id:42");
    const view = render(<EventLogWorkspace />);
    await check([app, other]);
    const applied = "id:42 OR source:APPINTENT.log";
    act(() => setFilterSearch(applied));
    await check([app]);
    act(() => setFilterSearch("source:Other.log level:"));
    await check([app]);
    fireEvent.click(view.getByRole("button", { name: `Remove Search: ${applied}` }));
    await check([app, other]);
    act(() => setQuickFilter({ ...quickFilter, mode: "fieldQuery", action: "hide", query: "source:AppIntent.log" }));
    await check([other]);
    act(() => setQuickFilter({ ...quickFilter, mode: "fieldQuery", query: "source:" }));
    await check([other]);
    act(() => {
      setQuickFilter(quickFilter);
      setFilterSearch("source:AppIntent.log");
    });
    await check([app], []);
    act(() => setFilterSearch("source:no-such-log"));
    await check([], []);
    act(() => setFilterSearch('source:no-such-log OR "line 2"'));
    await check([other], []);
    act(() => setFilterSearch("source:AppIntent.log id:42"));
    await check([], []);
    act(() => setFilterSearch("source:.log -source:Other.log"));
    await check([app], []);
  });

  it.each(["single-file", "aggregate-folder"] as const)("applies analysis source labels after %s scope", async (mode) => {
    seed([RECORD]);
    const retired = { ...textLog(LOG_A, 1), retiredSource: { path: "C:/logs/AppIntent.log", identity: "old" } };
    useLogStore.setState({
      sourceOpenMode: mode,
      activeSource: mode === "single-file" ? { kind: "file", path: LOG_A } : { kind: "folder", path: "C:/logs" },
      entries: [retired, textLog(LOG_A, 2), textLog("C:/other/AppIntent.log", 3)],
    });
    useEvtxStore.getState().setFilterSearch("source:AppIntent.log");
    render(<EventLogWorkspace />);
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
    expect(mocks.buildAnalysis.mock.calls[0][0].entries).toEqual([retired]);
  });

  it("builds a new session with the entries of a text log opened after mount", async () => {
    seed([RECORD]);
    openTextLog(LOG_A, 2);
    render(<EventLogWorkspace />);
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
    expect(mocks.buildAnalysis.mock.calls[0][0].entries.map((e: LogEntry) => e.filePath)).toEqual([
      LOG_A,
      LOG_A,
    ]);

    // The next open replaces the first in the store; the session follows the store.
    act(() => openTextLog(LOG_B, 3));

    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));
    const entries: LogEntry[] = mocks.buildAnalysis.mock.calls[1][0].entries;
    expect(entries).toHaveLength(3);
    expect(entries.every((entry) => entry.filePath === LOG_B)).toBe(true);
  });

  it("rebuilds with a cached file's entries when it takes over from a load that held the flag", async () => {
    seed([RECORD]);
    openTextLog(LOG_A, 2);
    render(<EventLogWorkspace />);
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));

    // A folder load is in flight: the flag is up, and nothing is built from its half state.
    act(() => useLogStore.setState({ isLoading: true, activeSource: { kind: "folder", path: "C:\\logs" } }));
    await act(async () => {
      await new Promise((resolve) => window.setTimeout(resolve, 150));
    });
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1);

    // The sidebar's click on a file it already parsed supersedes that load. The load's own finally
    // can no longer clear the flag, so the cache hit does, and the workspace builds again.
    setCachedTabSnapshot(LOG_B, {
      entries: Array.from({ length: 3 }, (_, index) => textLog(LOG_B, index + 1)),
      formatDetected: "Ccm",
      parserSelection: null,
      totalLines: 3,
      byteOffset: 0,
      selectedSourceFilePath: LOG_B,
      sourceOpenMode: "single-file",
      activeColumns: [],
    });
    await act(async () => {
      await loadSelectedLogFile(LOG_B, { kind: "folder", path: "C:\\logs" });
    });

    expect(useLogStore.getState().isLoading).toBe(false);
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));
    const entries: LogEntry[] = mocks.buildAnalysis.mock.calls[1][0].entries;
    expect(entries).toHaveLength(3);
    expect(entries.every((entry) => entry.filePath === LOG_B)).toBe(true);
  });

  it("holds and then rebuilds when nothing but the log store's loading flag changes", async () => {
    // Neither the entries nor the source move in this test, so the flag is the only input that can
    // make the workspace hold and build again. It is the one a dropped dependency would miss.
    seed([RECORD]);
    openTextLog(LOG_A, 2);
    render(<EventLogWorkspace />);
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
    const entriesBefore = useLogStore.getState().entries;

    act(() => useLogStore.setState({ isLoading: true }));
    await act(async () => {
      await new Promise((resolve) => window.setTimeout(resolve, 150));
    });
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1);
    // The published session is closed for the length of the load.
    expect(mocks.closeAnalysis).toHaveBeenCalledWith("session-1");

    act(() => useLogStore.setState({ isLoading: false }));
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));
    expect(useLogStore.getState().entries).toBe(entriesBefore);
  });

  it("builds no session while the log store is loading, even after the source has moved", async () => {
    seed([RECORD]);
    openTextLog(LOG_A, 2);
    render(<EventLogWorkspace />);
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));

    // A folder load moves the source first and keeps the previous entries until the parse ends.
    // Scoped to the new folder, those entries no longer belong to it.
    act(() => useLogStore.setState({ isLoading: true }));
    act(() => useLogStore.setState({ activeSource: { kind: "folder", path: "C:\\other" } }));
    await act(async () => {
      await new Promise((resolve) => window.setTimeout(resolve, 150));
    });
    expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1);

    act(() =>
      useLogStore.setState({
        sourceOpenMode: "aggregate-folder",
        entries: [textLog("C:\\other\\c.log", 1)],
        isLoading: false,
      }),
    );
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));
    expect(
      mocks.buildAnalysis.mock.calls[1][0].entries.map((e: LogEntry) => e.filePath),
    ).toEqual(["C:\\other\\c.log"]);
  });
});
