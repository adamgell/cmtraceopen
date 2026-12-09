import { act, cleanup, render, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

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
  // The shared correlation model reads edge pages through the same module.
  queryEventLogAnalysisEdges: mocks.queryEdges,
}));
vi.mock("./event-analysis-session", () => ({
  buildEventLogAnalysisSession: mocks.buildAnalysis,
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

import { useLogStore } from "../../stores/log-store";
import { useEvtxStore } from "./evtx-store";
import { EventLogWorkspace } from "./EventLogWorkspace";
import type { LogEntry } from "../../types/log";
import type { ScopeDisclosureInput } from "./evtx-correlation-copy";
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
    mocks.rail.mockReset();
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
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

  it("pairs diagnosis with the archive IDs sent before live grid IDs change", async () => {
    const archive: EvtxRecord = {
      ...RECORD, id: 42, originKind: "log", sourceLabel: "sample.zip::Client.log",
    };
    const build = deferred<ReturnType<typeof analysisResult>>();
    mocks.buildAnalysis.mockReturnValueOnce(build.promise);
    seed([archive]);
    render(<EventLogWorkspace />);

    await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
    archive.id = 43;
    const options = mocks.buildAnalysis.mock.calls[0]?.[0] as { records: EvtxRecord[] };
    expect(options.records[0]?.id).toBe(42);

    await act(async () => build.resolve(analysisResult()));
    expect(mocks.rail.mock.lastCall?.[0].archiveEvidenceRecords.get(42)).toBe(archive);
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
    const logEntry = (n: number, timestamp: number | null = null) => ({
      id: n, lineNumber: n, message: `log ${n}`, timestamp,
    }) as LogEntry;
    const lastRailProps = () =>
      mocks.rail.mock.calls[mocks.rail.mock.calls.length - 1]?.[0] as {
        scope?: ScopeDisclosureInput | null;
      };
    /** The scope reaches the rail with the session that was published, a moment after the build. */
    const publishedScope = async () => {
      await waitFor(() => expect(lastRailProps().scope).toBeTruthy());
      return lastRailProps().scope!;
    };

    it("tells the rail how many, so its scope line can say they are not scoped", async () => {
      seed([RECORD]);
      useLogStore.setState({ entries: [logEntry(1), logEntry(2), logEntry(3)], sourceOpenMode: "merged" });
      render(<EventLogWorkspace />);
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
      expect(mocks.buildAnalysis).toHaveBeenCalledWith(
        expect.objectContaining({ entries: expect.arrayContaining([expect.objectContaining({ id: 1 })]) }),
      );
      expect((await publishedScope()).textLogCount).toBe(3);
    });

    it("tells it none when the session holds no text log", async () => {
      seed([RECORD]);
      render(<EventLogWorkspace />);
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
      expect(await publishedScope()).toEqual({ visibleCount: 1, loadedCount: 1, textLogCount: 0 });
    });

    it("does not apply event-only criteria to text log lines", async () => {
      const matching = { ...RECORD, id: 2, eventRecordId: 102, message: "selected event" };
      seed([RECORD, matching]);
      const entries = [logEntry(1), logEntry(2, 5_000)];
      useLogStore.setState({ entries, sourceOpenMode: "merged" });
      useEvtxStore.getState().setFilterSearch("selected event");

      render(<EventLogWorkspace />);
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
      expect(mocks.buildAnalysis).toHaveBeenLastCalledWith(
        expect.objectContaining({ records: [matching], entries }),
      );
    });

    it("scopes text logs to the same half-open range and discloses missing timestamps", async () => {
      const event = { ...RECORD, id: 2, eventRecordId: 102, timestampEpoch: 5_000 };
      seed([RECORD, event]);
      const before = logEntry(1, 3_999);
      const start = logEntry(2, 4_000);
      const within = logEntry(3, 5_999);
      const end = logEntry(4, 6_000);
      const missing = logEntry(5);
      const entries = [before, start, within, end, missing];
      useLogStore.setState({ entries, sourceOpenMode: "merged" });
      useEvtxStore.getState().setTimeRange({ startMs: 4_000, endMs: 6_000 });

      const { container } = render(<EventLogWorkspace />);
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));
      expect(mocks.buildAnalysis).toHaveBeenLastCalledWith(
        expect.objectContaining({ records: [event], entries: [start, within] }),
      );
      expect(await publishedScope()).toEqual({ visibleCount: 1, loadedCount: 2, textLogCount: 2, textLogsTimeScoped: true });
      expect(container.querySelector('[data-evtx-chip="timeRange"] [title]')).toHaveAttribute(
        "title",
        expect.stringContaining("1 text log line without a timestamp is excluded"),
      );

      act(() => useEvtxStore.getState().setTimeRange(null));
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));
      expect(mocks.buildAnalysis).toHaveBeenLastCalledWith(
        expect.objectContaining({ entries }),
      );
    });

    it("publishes the text scope that belongs to the completed build", async () => {
      const current = deferred<ReturnType<typeof analysisResult>>();
      mocks.buildAnalysis.mockImplementationOnce(() => current.promise);
      seed([RECORD]);
      const entries = [logEntry(1, 4_000)];
      useLogStore.setState({ entries, sourceOpenMode: "merged" });
      render(<EventLogWorkspace />);
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(1));

      act(() => useEvtxStore.getState().setTimeRange({ startMs: 0, endMs: 10_000 }));
      expect(mocks.buildAnalysis.mock.calls[0][0].cancelled()).toBe(true);
      await act(async () => current.resolve(analysisResult("unscoped")));
      await waitFor(() => expect(mocks.buildAnalysis).toHaveBeenCalledTimes(2));

      expect(await publishedScope()).toEqual({
        visibleCount: 1, loadedCount: 1, textLogCount: 1, textLogsTimeScoped: true,
      });
      expect(mocks.buildAnalysis).toHaveBeenLastCalledWith(
        expect.objectContaining({ records: [RECORD], entries }),
      );
    });

    it("shows the missing timestamp count even when no text line enters the session", () => {
      useLogStore.setState({ entries: [logEntry(1), logEntry(2)], sourceOpenMode: "merged" });
      useEvtxStore.getState().setTimeRange({ startMs: 4_000, endMs: 6_000 });
      const { container } = render(<EventLogWorkspace />);

      expect(container.querySelector('[data-evtx-chip="timeRange"] [title]')).toHaveAttribute(
        "title",
        expect.stringContaining("2 text log lines without a timestamp are excluded"),
      );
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
