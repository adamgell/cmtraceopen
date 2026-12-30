import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import fixture from "./__fixtures__/correlation-edges.json";
import { useEvtxLayoutStore } from "./evtx-layout-store";
import { stubGroupedViewport } from "./evtx-test-dom";

import { deferred } from "../../test-utils/deferred";

import { useEvtxCorrelationStatusStore } from "./evtx-status-summary";
import { recordFor, scopedPage } from "./evtx-correlation-test-fixtures";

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
  queryEdges: vi.fn(),
  report: vi.fn(),
  viewBar: vi.fn(),
  rail: vi.fn(),
}));

vi.mock("../../lib/commands", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../lib/commands")>()),
  startEventLogTail: async ({ channel, requestId }: { channel: string; requestId: string }) => ({
    channel, requestId, mode: "subscription", active: true, nextSequence: 0, coverageGaps: [],
  }),
  stopEventLogTail: async (requestId: string, channel: string) => ({
    channel, requestId, mode: "subscription", active: false, nextSequence: 3, coverageGaps: [],
  }),
  closeEventLogAnalysisSession: mocks.closeAnalysis,
  queryEventLogAnalysisTimeline: mocks.queryTimeline,
  renderEventLogAnalysisReport: mocks.report,
  queryEventLogAnalysisTimelineOrigins: vi.fn(),
  queryEventLogAnalysisGapSources: vi.fn(),
  queryEventLogAnalysisEdges: mocks.queryEdges,
}));
vi.mock("./event-analysis-session", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./event-analysis-session")>()),
  buildEventLogAnalysisSession: mocks.buildAnalysis,
}));

vi.mock("./SourcePicker", () => ({ SourcePicker: () => null }));
vi.mock("./ChannelPicker", () => ({ ChannelPicker: () => null }));
vi.mock("./EvtxFilterBar", () => ({ EvtxFilterBar: () => null }));
vi.mock("./EvtxViewBar", () => ({ EvtxViewBar: (props: unknown) => mocks.viewBar(props) ?? null }));
vi.mock("./EvtxCoverageBanner", () => ({ EvtxCoverageBanner: () => null }));
vi.mock("./EvtxTimeline", () => ({ EvtxTimeline: () => null }));
vi.mock("./EvtxInsightsRail", () => ({
  EvtxInsightsRail: (props: unknown) => mocks.rail(props) ?? null,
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
      coverageGapSources: { sources: [], totalSources: 0 },
    },
    diagnosis: {},
  };
}

function scopedAnalysisResult(input: Parameters<typeof scopedPage>[0]) {
  const result = analysisResult(`logs-${mocks.buildAnalysis.mock.calls.length}`);
  const { totals, items, unplacedPreview } = scopedPage(input);
  return {
    ...result,
    status: { ...result.status, ...totals },
    initialPage: { ...result.initialPage, ...totals, items, unplacedPreview },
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
    mocks.rail.mockReset();
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
  });

  it.each([
    ["exactPair", "source filtered", 2],
    ["exactPair", "complete", 2],
    ["exactPair", "matching input", 2],
    ["exactPair", "wrong input", 0],
    ["exactPair", "missing input", 0],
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
    const items = records.map((r, position) => ({
      timestampMs: r.timestampEpoch, severity: "info", message: r.message,
      origin: {
        kind: "event", source: r.sourceLabel, machine: r.computer || null, channel: r.channel,
        ...(mode === "matching input" ? { inputOrdinal: position } : {}),
        ...(position === 0 && mode === "wrong input" ? { inputOrdinal: 1 } : {}),
        ...(position === 0 && mode === "missing input" ? { inputOrdinal: records.length } : {}),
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
    ["hidden prepend", 8], ["filtered prepend", 6],
  ] as const)("marks Linked after all grouped pages settle (%s)", async (mode, expected) => {
    vi.useFakeTimers();
    onTestFinished(stubGroupedViewport(500));
    const previous = useEvtxLayoutStore.getState().activeView;
    onTestFinished(() => { useEvtxLayoutStore.setState({ activeView: previous }); });
    useEvtxLayoutStore.setState({ activeView: "grouped" });
    const stable = (n: number) => `source4:Live|machine10:DESKTOP-01|channel6:System|record${n}`;
    const records = Array.from({ length: 1_002 }, (_, i) => ({
      ...RECORD, id: mode === "filtered prepend" ? i : 2_000 + i, eventRecordId: i + 1,
      channel: "System", sourceLabel: "Live",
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
    if (mode === "veto" || mode === "filtered prepend") edges.push(pair(99, true));
    if (mode === "filtered prepend") useEvtxStore.getState().showLoadedEventId(42);
    if (mode === "hidden prepend") {
      const startMs = Date.parse(RECORD.timestamp);
      useEvtxStore.getState().setTimeRange({ startMs, endMs: startMs + records.length });
    }
    if (mode === "hidden prepend" || mode === "filtered prepend") {
      await useEvtxStore.getState().startLiveTail();
      onTestFinished(() => useEvtxStore.getState().stopLiveTail());
    }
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
    if (mode === "hidden prepend") {
      const { tailRequestId, tailCoverageGaps } = useEvtxStore.getState();
      const emit = listeners.get("evtx-tail-batch");
      if (!tailRequestId || !emit) throw new Error("Expected a live System watch");
      const calls = mocks.queryEdges.mock.calls.length;
      expect(calls).toBeGreaterThan(0);
      act(() => emit({ payload: {
        requestId: tailRequestId, channel: "System", mode: "subscription", sequence: 0,
        records: [{ ...recordFor(1_003), timestampEpoch: Date.parse(RECORD.timestamp) - 1 }], coverageGaps: [],
      } }));
      const state = useEvtxStore.getState();
      expect(state.records[0].eventRecordId).toBe(1_003);
      expect(state.records[1]).toBe(records[0]);
      expect(records[0].id).toBe(1);
      expect.soft(state.tailCoverageGaps).toBe(tailCoverageGaps);
      expect.soft(mocks.closeAnalysis).not.toHaveBeenCalled();
      expect.soft(mocks.queryEdges).toHaveBeenCalledTimes(calls);
    }
    if (mode === "superseded") {
      act(() => { useEvtxStore.setState({ records: records.map(r => ({ ...r, computer: "TEST-PC" })) }); });
    }
    await act(async () => { release.resolve(undefined); await vi.advanceTimersByTimeAsync(1); });
    expect(screen.queryAllByText("Linked")).toHaveLength(expected);
    expect(mocks.queryEdges).toHaveBeenCalled();
    if (mode === "filtered prepend") {
      const badges = () => screen.getAllByTestId("evtx-grouped-item-message")
        .map(row => row.closest('[role="row"]')?.textContent?.includes("Linked"));
      const expectedRows = [true, true, false, false, true, true, true, true];
      expect(badges()).toEqual(expectedRows);
      mocks.queryTimeline.mockClear();
      mocks.queryEdges.mockClear();
      const { tailRequestId } = useEvtxStore.getState();
      const emit = listeners.get("evtx-tail-batch");
      if (!tailRequestId || !emit) throw new Error("Expected a live System watch");
      const oldLinkedId = records[1_000].id;
      const at = records[0].timestampEpoch - 1;
      const hidden = { ...records[0], eventId: 43, eventRecordId: records.length + 1,
        timestampEpoch: at, timestamp: new Date(at).toISOString() };
      act(() => emit({ payload: {
        requestId: tailRequestId, channel: "System", mode: "subscription", sequence: 0,
        records: [hidden], coverageGaps: [],
      } }));
      const state = useEvtxStore.getState();
      expect(state.records[0].eventRecordId).toBe(1_003);
      expect(state.records[1_000]).toBe(records[999]);
      expect(state.records[1_000].id).toBe(oldLinkedId);
      await act(async () => { await vi.advanceTimersByTimeAsync(150); });
      expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1);
      expect(mocks.closeAnalysis).not.toHaveBeenCalled();
      expect(mocks.queryTimeline).not.toHaveBeenCalled();
      expect(mocks.queryEdges).not.toHaveBeenCalled();
      expect(badges()).toEqual(expectedRows);
    }
    if (mode === "endpoint conflict") {
      const rows = screen.getAllByTestId("evtx-grouped-item-message");
      expect(rows.map(row => row.closest('[role="row"]')?.textContent?.includes("Linked")))
        .toEqual([false, false, true, true, true, true, true, true]);
    }
  });

  it.each(["replacement", "reload", "wrong revision", "file channels", "refused open", "extra Windows event", "extra text log"] as const)("offers Markdown only for the current published analysis (%s)", async (mode) => {
    vi.useFakeTimers();
    mocks.viewBar.mockReset();
    mocks.report.mockReset().mockResolvedValue("# Event Logs report");
    const report = () => mocks.viewBar.mock.lastCall?.[0]?.renderReport as ((signal?: AbortSignal) => Promise<string>) | undefined;
    const signal = new AbortController().signal;
    const gap = { source: "Security", kind: "accessDenied" as const, reason: "Access is denied (5)" };
    const visible: EvtxRecord[] = [
      { ...RECORD, id: 45 },
      { ...RECORD, id: 46, originKind: "log" },
      { ...RECORD, id: 47, eventRecordId: 102 },
    ];
    seed([{ ...RECORD, id: 44, channel: "Security" }, ...visible]);
    // File opens clear the live read set. Security is still present in the file and filtered out.
    if (mode === "file channels") useEvtxStore.setState({ loadedChannels: new Set<string>() });
    useEvtxStore.setState({ filterSearch: "Example event", coverageDetails: [gap] });
    useEvtxStore.getState().setTimeRange({ startMs: 0, endMs: 2 });
    const result = analysisResult("report-session", 2);
    const eventItems = mode === "extra Windows event" ? 3 : mode === "extra text log" ? 1 : 2;
    const status = { ...result.status, revision: 7, eventItems, logItems: 3 - eventItems, totalItems: 3, totalEdges: 1 };
    mocks.buildAnalysis.mockResolvedValueOnce({
      ...result, status,
      initialPage: {
        ...result.initialPage, ...status, revision: mode === "wrong revision" ? 6 : 7, nextOffset: 1,
        items: [{ timestampMs: 1, severity: "info", message: RECORD.message,
          origin: { kind: "event", inputOrdinal: 2, recordId: 102, source: RECORD.sourceLabel,
            machine: RECORD.computer, channel: RECORD.channel, provider: RECORD.provider, eventId: RECORD.eventId } }],
      },
    });
    render(<EventLogWorkspace />);
    expect(report()).toBeUndefined();
    await act(async () => { await vi.advanceTimersByTimeAsync(150); });
    expect(mocks.buildAnalysis).toHaveBeenCalledWith(expect.objectContaining({ records: visible, coverageGaps: [gap] }));
    expect(mocks.report).not.toHaveBeenCalled();
    if (mode === "wrong revision" || mode === "extra Windows event" || mode === "extra text log") {
      expect.soft(report()).toBeUndefined();
      expect(mocks.rail.mock.lastCall?.[0]?.contextStatus).toBeNull();
      return;
    }
    expect(mocks.rail.mock.lastCall?.[0]?.contextStatus).toBe(status);
    const renderReport = report();
    expect(renderReport).toBeTypeOf("function");
    await expect(renderReport?.(signal)).resolves.toBe("# Event Logs report");
    expect(mocks.report.mock.calls[0][1]).toBe(signal);
    expect(mocks.report.mock.calls).toEqual([[{
      sessionId: status.sessionId, revision: 7, totalEdges: 1, inputOrdinals: [0, 2],
      scope: { sourceMode: "files", window: [0, 1], filters: ["channel", "search"] },
      coverageGaps: [gap],
    }, signal]]);
    if (mode === "refused open") {
      // A failed preflight advances the generation without replacing the source or session.
      act(() => { useEvtxStore.getState().beginSourceOpen().finish(); });
      await act(async () => { await vi.advanceTimersByTimeAsync(150); });
      expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1);
      expect(mocks.closeAnalysis).not.toHaveBeenCalled();
      await expect(renderReport?.()).rejects.toThrow(/analysis changed/i);
      expect(mocks.report).toHaveBeenCalledTimes(1);
      const renewed = report();
      expect(renewed).toBeTypeOf("function");
      expect(renewed).not.toBe(renderReport);
      await expect(renewed?.(signal)).resolves.toBe("# Event Logs report");
      expect(mocks.report).toHaveBeenCalledTimes(2);
      expect(mocks.report.mock.calls[1]).toEqual(mocks.report.mock.calls[0]);
      return;
    }
    mocks.viewBar.mockClear();
    act(() => {
      if (mode === "reload") {
        useEvtxStore.setState((state) => ({ isLoading: true, loadGeneration: state.loadGeneration + 1 }));
      } else {
        useEvtxStore.setState({ records: visible.map((row) => ({ ...row })) });
      }
    });
    expect(mocks.viewBar).toHaveBeenCalled();
    expect(mocks.viewBar.mock.calls.every(([props]) => props.renderReport === undefined)).toBe(true);
  });

  it("keeps a log-only report eligible when the unplaced preview omits a line", async () => {
    vi.useFakeTimers();
    mocks.viewBar.mockReset();
    mocks.report.mockReset().mockResolvedValue("# Event Logs report");
    seed([{ ...RECORD, channel: "Security" }]); // Only Application is selected.
    const entries = Array.from({ length: 101 }, (_, i) => ({ ...textLog(LOG_A, i + 1), timestamp: null }));
    useLogStore.setState({ entries });
    const result = analysisResult("unplaced-logs", 0);
    const status = { ...result.status, totalUnplaced: entries.length };
    const unplacedPreview = entries.slice(0, 100).map((entry, ordinal) => ({
      reason: "missingTimestamp", message: entry.message, logInput: { kind: "entry", ordinal },
      origin: { kind: "log", file: LOG_A, source: LOG_A, line: entry.lineNumber,
        recordId: entry.id, component: null, machine: null, bundle: null },
    }));
    mocks.buildAnalysis.mockResolvedValueOnce({
      ...result, status, initialPage: { ...result.initialPage, totalUnplaced: entries.length, unplacedPreview },
    });
    render(<EventLogWorkspace />);
    await act(async () => { await vi.advanceTimersByTimeAsync(150); });
    expect(mocks.buildAnalysis).toHaveBeenCalledWith(expect.objectContaining({ records: [], entries }));
    expect(mocks.rail.mock.lastCall?.[0]?.contextStatus).toBe(status);
    const report = mocks.viewBar.mock.lastCall?.[0]?.renderReport as (() => Promise<string>) | undefined;
    await expect(report?.()).resolves.toBe("# Event Logs report");
    expect(mocks.report.mock.lastCall?.[0]).toMatchObject({ sessionId: status.sessionId, inputOrdinals: [] });
    expect(mocks.queryTimeline).not.toHaveBeenCalled();
  });

  it.each([["live", true], ["remote", true], ["live", false]] as const)(
    "reports a deselected partial channel only when it retained events (%s, retained %s)",
    async (sourceMode, retained) => {
      vi.useFakeTimers();
      mocks.viewBar.mockReset();
      mocks.report.mockReset().mockResolvedValue("# Event Logs report");
      const shown = { ...RECORD, sourceLabel: "Live" };
      const partial = { ...shown, id: 2, eventRecordId: 102, channel: "Security" };
      // A stopped channel may retain records without ever joining the completed read set.
      useEvtxStore.setState({
        sourceMode: "live", remoteMachine: sourceMode === "remote" ? RECORD.computer : null,
        records: retained ? [partial, shown] : [shown], timeWindow: "all",
        channels: ["Application", "Security"].map((name) => ({ name, eventCount: 1, sourceType: "live" as const })),
        selectedChannels: new Set(["Application"]), loadedChannels: new Set(["Application"]),
      });
      const result = analysisResult();
      mocks.buildAnalysis.mockResolvedValueOnce({
        ...result, initialPage: { ...result.initialPage, items: [{
          timestampMs: 1, severity: "info", message: shown.message,
          origin: { kind: "event", inputOrdinal: 0, recordId: shown.eventRecordId, source: shown.sourceLabel,
            machine: shown.computer, channel: shown.channel, provider: shown.provider, eventId: shown.eventId },
        }] },
      });
      render(<EventLogWorkspace />);
      await act(async () => { await vi.advanceTimersByTimeAsync(150); });
      expect(mocks.buildAnalysis).toHaveBeenCalledWith(expect.objectContaining({ records: [shown] }));
      const renderReport = mocks.viewBar.mock.lastCall?.[0]?.renderReport as (() => Promise<string>) | undefined;
      await expect(renderReport?.()).resolves.toBe("# Event Logs report");
      expect(mocks.report.mock.lastCall?.[0]).toMatchObject({
        inputOrdinals: [0], scope: { sourceMode, filters: retained ? ["channel"] : [] },
      });
    },
  );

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

  it.each(["current", "wrong revision", "wrong count"] as const)(
    "offers Details context only for the validated analysis in submitted order (%s)",
    async (mode) => {
      const later = { ...RECORD, id: 2, eventRecordId: 102, timestampEpoch: 2 };
      seed([{ ...RECORD, id: 3, channel: "Security" }, later, RECORD]);
      const result = analysisResult("details", mode === "wrong count" ? 3 : 2);
      mocks.buildAnalysis.mockResolvedValueOnce({
        ...result, initialPage: { ...result.initialPage, nextOffset: 1,
          revision: mode === "wrong revision" ? 2 : result.status.revision,
          items: [{ timestampMs: 1, severity: "info", message: RECORD.message,
            origin: { kind: "event", inputOrdinal: 1, recordId: RECORD.eventRecordId, source: RECORD.sourceLabel,
              machine: RECORD.computer, channel: RECORD.channel, provider: RECORD.provider, eventId: RECORD.eventId } }],
        },
      });
      const rail = () => mocks.rail.mock.lastCall?.[0];
      render(<EventLogWorkspace />);
      expect(rail()?.contextStatus ?? null).toBeNull();
      await waitFor(() => expect(rail()?.summary).toBe(result.diagnosis));
      const submitted = mocks.buildAnalysis.mock.calls[0][0].records;
      expect(submitted).toEqual([later, RECORD]);
      expect(rail().records).toBe(submitted);
      expect(rail().contextStatus ?? null).toBe(mode === "current" ? result.status : null);
      mocks.rail.mockClear();
      act(() => useEvtxStore.setState({ records: [{ ...later }, { ...RECORD }] }));
      expect(mocks.rail).toHaveBeenCalled();
      expect(mocks.rail.mock.calls.every(([props]) => props.contextStatus == null)).toBe(true);
    },
  );

  it("retires a diagnosis on the first render with an identical replacement row", async () => {
    const first = analysisResult("first");
    mocks.buildAnalysis.mockResolvedValueOnce(first);
    seed([RECORD]);
    render(<EventLogWorkspace />);
    const rail = () => mocks.rail.mock.calls[mocks.rail.mock.calls.length - 1]?.[0];
    await waitFor(() => expect(rail()?.summary).toBe(first.diagnosis));
    expect(rail().records).toBe(mocks.buildAnalysis.mock.calls[0][0].records);
    mocks.rail.mockClear();
    const twin = { ...RECORD };
    act(() => useEvtxStore.setState({ records: [twin] }));
    expect(mocks.rail.mock.calls[0]?.[0]).toMatchObject({ summary: null, pending: true });
    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));
    expect(mocks.buildAnalysis.mock.calls[1][0].records[0]).toBe(twin);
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

  describe("the text logs the session is given", () => {
    beforeEach(() => {
      mocks.buildAnalysis.mockImplementation(async (input) => scopedAnalysisResult(input));
    });

    const logEntry = (n: number) => textLog(LOG_A, n);
    const lastRailProps = () =>
      mocks.rail.mock.calls[mocks.rail.mock.calls.length - 1]?.[0] as { scope: { textLogCount: number } | null };
    const expectLogCount = (count: number) => waitFor(() => expect(lastRailProps().scope?.textLogCount).toBe(count));

    it("reports only the active file's analysis entries to the rail", async () => {
      seed([RECORD]);
      const active = [logEntry(1), logEntry(2)];
      useLogStore.setState({
        entries: [...active, textLog(LOG_B, 3)],
        activeSource: { kind: "file", path: LOG_A },
        sourceOpenMode: "single-file",
      });
      render(<EventLogWorkspace />);
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
      expect(mocks.buildAnalysis.mock.calls[0][0].entries).toEqual(active);
      await expectLogCount(active.length);
    });

    it("tells it none when the session holds no text log", async () => {
      seed([RECORD]);
      render(<EventLogWorkspace />);
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
      await expectLogCount(0);
    });

    it("keeps merged logs, including untimed lines, through event-only criteria", async () => {
      seed([RECORD, { ...RECORD, id: 2, eventRecordId: 102, channel: "Security" }]);
      const entries = [logEntry(1), { ...textLog(LOG_B, 2), timestamp: null }];
      useLogStore.setState({ entries, sourceOpenMode: "merged" });
      useEvtxStore.setState({ filterEventIds: "42", filterSearch: "Example event" });
      render(<EventLogWorkspace />);
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
      expect(mocks.buildAnalysis.mock.calls[0][0]).toMatchObject({ records: [RECORD], entries });
      await expectLogCount(2);
    });

    it("clips only the active file to [start, end) using real timestamps and restores it on clear", async () => {
      seed([RECORD]);
      const before = { ...logEntry(1), timestamp: -2 };
      const start = { ...logEntry(2), timestamp: -1 };
      const epoch = { ...logEntry(3), timestamp: 0 };
      const end = { ...logEntry(4), timestamp: 2 };
      const untimed = { ...logEntry(5), timestamp: null, mergeTimestamp: 0 };
      const active = [before, start, epoch, end, untimed];
      useLogStore.setState({
        activeSource: { kind: "file", path: LOG_A },
        sourceOpenMode: "single-file",
        entries: [...active, { ...textLog(LOG_B, 6), timestamp: 0 }, { ...textLog(LOG_B, 7), timestamp: null }],
      });
      useEvtxStore.getState().setTimeRange({ startMs: -1, endMs: 2 });
      render(<EventLogWorkspace />);
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
      expect(mocks.buildAnalysis.mock.calls[0][0].records).toEqual([RECORD]);
      expect(mocks.buildAnalysis.mock.calls[0][0].entries).toEqual([start, epoch]);
      await expectLogCount(2);

      act(() => { useEvtxStore.getState().setTimeRange(null); });
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));
      expect(mocks.buildAnalysis.mock.calls[1][0].entries).toEqual(active);
      await expectLogCount(active.length);
    });

    it("keeps the source query scoped when clearing the transient time range", async () => {
      const { EvtxInsightsRail } = await vi.importActual<typeof import("./EvtxInsightsRail")>("./EvtxInsightsRail");
      mocks.rail.mockImplementation((props) => <EvtxInsightsRail {...props} />);
      mocks.buildAnalysis.mockImplementation(async (input) => {
        return {
          ...scopedAnalysisResult(input),
          diagnosis: {
            findings: [], evidence: [], coverageGaps: [], correlations: [], events: [],
            overview: {
              outcome: "noFindings", headline: "No findings", findingCount: 0, actionableFindingCount: 0,
              coverageGapCount: 0, evidenceCount: 0, correlationCount: 0, errorTokenEventCount: 0,
            },
          },
        };
      });
      seed([RECORD]);
      const retiredSource = { path: "C:/logs/AppIntent.log", identity: "old" };
      const start = { ...logEntry(1), retiredSource, timestamp: 1000 };
      const end = { ...logEntry(2), retiredSource, timestamp: 2000 };
      const untimed = { ...logEntry(3), retiredSource, timestamp: null, mergeTimestamp: 1500 };
      useLogStore.setState({
        activeSource: { kind: "file", path: LOG_A },
        sourceOpenMode: "single-file",
        entries: [
          start, end, untimed, logEntry(4), { ...logEntry(5), timestamp: null },
          { ...textLog(LOG_B, 6), retiredSource, timestamp: 1500 },
          { ...textLog(LOG_B, 7), retiredSource, timestamp: null },
        ],
      });
      useEvtxStore.getState().setFilterSearch("source:AppIntent.log");
      useEvtxStore.getState().setTimeRange({ startMs: 1000, endMs: 2000 });
      const view = render(<EventLogWorkspace />);
      const panel = () => view.getByLabelText("Operational diagnosis");
      await waitFor(() => expect(panel()).toHaveTextContent("Scoped to 0 visible events, 1 open log entry"));
      expect(mocks.buildAnalysis).toHaveBeenLastCalledWith(expect.objectContaining({ records: [], entries: [start] }));
      expect(view.getByText("1 open log entry without a timestamp is hidden by this range.")).toBeVisible();
      expect(panel()).not.toHaveTextContent("Text logs are not scoped.");

      fireEvent.click(view.getByRole("button", { name: /^Remove Time: brushed/ }));
      expect(useEvtxStore.getState().filterSearch).toBe("source:AppIntent.log");
      expect(view.queryByText(/open log entr.*without a timestamp/)).toBeNull();
      await waitFor(() => expect(panel()).toHaveTextContent("Scoped to 0 visible events, 3 open log entries"));
      expect(mocks.buildAnalysis).toHaveBeenLastCalledWith(expect.objectContaining({ records: [], entries: [start, end, untimed] }));
      expect(panel()).not.toHaveTextContent("Text logs are not scoped.");

      const { setFilterSearch, setQuickFilter, quickFilter } = useEvtxStore.getState();
      act(() => { setFilterSearch("id:777"); });
      await waitFor(() => expect(panel()).toHaveTextContent("Scoped to 0 visible events, 5 open log entries"));
      expect(panel()).toHaveTextContent("Text logs are not scoped.");
      // All entries match, but the source restriction still applies to the diagnosis.
      act(() => { setQuickFilter({ ...quickFilter, mode: "fieldQuery", action: "hide", query: "source:Other.log" }); });
      await waitFor(() => expect(panel()).not.toHaveTextContent("Text logs are not scoped."));
      expect(panel()).toHaveTextContent("Scoped to 0 visible events, 5 open log entries");
      const builds = mocks.buildAnalysis.mock.calls.length;
      act(() => { setQuickFilter({ ...quickFilter, mode: "fieldQuery", action: "show", query: "source:.log" }); });
      act(() => { setQuickFilter({ ...quickFilter, mode: "fieldQuery", query: "source:" }); });
      expect(useEvtxStore.getState().quickFilter.query).toBe("source:.log");
      expect(panel()).not.toHaveTextContent("Text logs are not scoped.");
      expect(mocks.buildAnalysis).toHaveBeenCalledTimes(builds);
      act(() => { setQuickFilter(quickFilter); });
      await waitFor(() => expect(panel()).toHaveTextContent("Text logs are not scoped."));
    });

    it("keeps the Time chip usable when a log-only source has no matching lines", async () => {
      const entries = [logEntry(1), { ...logEntry(2), timestamp: null, mergeTimestamp: 5_000 }];
      useLogStore.setState({ entries, sourceOpenMode: "merged" });
      useEvtxStore.getState().setTimeRange({ startMs: 4_000, endMs: 6_000 });
      const view = render(<EventLogWorkspace />);
      const remove = view.getByRole("button", { name: /^Remove Time: brushed/ });
      expect(remove).toBeEnabled();
      expect(lastRailProps().scope).toBeNull();
      expect(mocks.buildAnalysis).not.toHaveBeenCalled();
      fireEvent.click(remove);
      expect(useEvtxStore.getState().timeRange).toBeNull();
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
      expect(mocks.buildAnalysis.mock.calls[0][0].entries).toEqual(entries);
      await expectLogCount(entries.length);
    });
  });

  describe("with a transient time range or record scope", () => {
    const timed = (n: number): EvtxRecord => ({
      ...RECORD,
      id: n,
      eventRecordId: 100 + n,
      timestampEpoch: n * 1_000,
      message: `event ${n}`,
    });
    const scopeOf = (...records: EvtxRecord[]) => ({
      kind: "finding" as const,
      title: "A finding",
      records: new Set(records),
      counts: { notLoaded: 0, noUsableIdentity: 0, ambiguous: 0, bounded: false },
    });

    it.each([false, true])("keeps the brushed session for contiguous hidden live records (prepend=%s)", async (prepend) => {
      vi.useFakeTimers();
      const settle = () => act(async () => { await vi.advanceTimersByTimeAsync(150); });
      const live = (n: number, id = 0) => ({
        ...timed(n), id, sourceLabel: "Live", timestamp: new Date(n * 1_000).toISOString(),
      });
      const visible = [live(2), live(3, 1)];
      const hidden = live(prepend ? 1 : 4);
      const later = live(5);
      const gaps = prepend ? [{ source: "Security", kind: "accessDenied" as const, reason: "Access is denied (5)" }] : [];
      seed(visible);
      useEvtxStore.setState({
        sourceMode: "live", loadedChannels: new Set(["Application"]),
        channels: [{ name: "Application", eventCount: 2, sourceType: "live" }],
      });
      useEvtxStore.getState().setTimeRange({ startMs: 2_000, endMs: 4_000 });
      const [watch] = await useEvtxStore.getState().startLiveTail();
      useEvtxStore.setState({ tailCoverageGaps: gaps });
      mocks.buildAnalysis.mockResolvedValueOnce(analysisResult("brushed", 2))
        .mockResolvedValueOnce(analysisResult("missing-receipt", 2))
        .mockResolvedValueOnce(analysisResult("cleared", 4));
      const view = render(<EventLogWorkspace />);
      try {
        const emit = listeners.get("evtx-tail-batch");
        if (!watch?.active || !emit) throw new Error("Missing active tail or batch listener");
        const deliver = (sequence: number, record: EvtxRecord) => act(() => emit({ payload: {
          requestId: watch.requestId, channel: watch.channel, mode: watch.mode, sequence,
          records: [record], coverageGaps: [],
        } }));
        await settle();
        const published = useEvtxCorrelationStatusStore.getState().analysis;
        expect(published).toMatchObject({ sessionId: "brushed" });
        expect(mocks.buildAnalysis.mock.calls[0][0]).toMatchObject({ records: visible, coverageGaps: gaps });

        deliver(0, hidden);
        const merged = prepend ? [hidden, ...visible] : [...visible, hidden];
        const state = useEvtxStore.getState();
        expect(state.records).toEqual(merged);
        expect(state.records[prepend ? 1 : 0]).toBe(visible[0]);
        expect(state.records[prepend ? 2 : 1]).toBe(visible[1]);
        expect(state.tailCoverageGaps).toEqual(gaps);
        expect.soft(useEvtxCorrelationStatusStore.getState().analysis).toBe(published);
        await settle();
        expect.soft(mocks.closeAnalysis).not.toHaveBeenCalled();
        expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1);

        deliver(2, later);
        await settle();
        expect(mocks.closeAnalysis).toHaveBeenCalledWith("brushed");
        expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2);
        const coverageGaps = [...gaps, expect.objectContaining({ kind: "tailReceiptMissing", tailSequence: 1 })];
        expect(mocks.buildAnalysis.mock.calls[1][0]).toMatchObject({ records: visible, coverageGaps });

        act(() => useEvtxStore.getState().setTimeRange(null));
        await settle();
        expect(mocks.buildAnalysis).toHaveBeenCalledTimes(3);
        expect(mocks.buildAnalysis.mock.calls[2][0]).toMatchObject({ records: [...merged, later], coverageGaps });
      } finally {
        view.unmount();
        await useEvtxStore.getState().stopLiveTail();
      }
    });

    it("builds the first session from only the events in the time range", async () => {
      const events = [1, 2, 3, 4].map(timed);
      seed(events);
      useEvtxStore.getState().setTimeRange({ startMs: 2_000, endMs: 4_000 });
      render(<EventLogWorkspace />);

      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
      expect(mocks.buildAnalysis).toHaveBeenCalledWith(
        expect.objectContaining({ records: [events[1], events[2]] }),
      );
    });

    it("builds the first session from only the scoped events", async () => {
      const events = [1, 2, 3, 4].map(timed);
      seed(events);
      useEvtxStore.getState().setRecordScope(scopeOf(events[0], events[3]));
      render(<EventLogWorkspace />);

      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
      expect(mocks.buildAnalysis).toHaveBeenCalledWith(
        expect.objectContaining({ records: [events[0], events[3]] }),
      );
    });

    it("rebuilds the session when a range or a scope is set or cleared afterwards", async () => {
      const events = [1, 2, 3, 4].map(timed);
      seed(events);
      render(<EventLogWorkspace />);
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
      expect(mocks.buildAnalysis).toHaveBeenLastCalledWith(expect.objectContaining({ records: events }));

      act(() => {
        useEvtxStore.getState().setTimeRange({ startMs: 1_000, endMs: 3_000 });
      });
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));
      expect(mocks.buildAnalysis).toHaveBeenLastCalledWith(
        expect.objectContaining({ records: [events[0], events[1]] }),
      );

      act(() => {
        useEvtxStore.getState().setRecordScope(scopeOf(events[1], events[3]));
      });
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(3));
      expect(mocks.buildAnalysis).toHaveBeenLastCalledWith(
        expect.objectContaining({ records: [events[1]] }),
      );

      act(() => {
        useEvtxStore.getState().setTimeRange(null);
        useEvtxStore.getState().setRecordScope(null);
      });
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(4));
      expect(mocks.buildAnalysis).toHaveBeenLastCalledWith(expect.objectContaining({ records: events }));
    });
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
    mocks.buildAnalysis.mockImplementation(async (input) => scopedAnalysisResult(input));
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
        expect.objectContaining({ scope: expect.objectContaining({ textLogCount: entries.length }) }),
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
