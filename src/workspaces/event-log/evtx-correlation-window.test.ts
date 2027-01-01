/**
 * Reading the items around one instant from an analysis session.
 *
 * `FakeEngine` answers the window and page queries from one sorted array, with the replies the
 * real engine gives (analysis_session.rs `window` and `page`, and the invariants the decoders in
 * lib/commands.ts enforce): a closed interval, a limit, a per-reply cap that stands for the byte
 * budget, `windowItems`, `omittedItems` and `nextOffset`. It records every call, so a test can say
 * what was NOT asked as well as what was.
 */
import { describe, expect, it, vi } from "vitest";
import { invoke } from "@tauri-apps/api/core";
import type {
  EventLogAnalysisTimelinePage,
  EventLogAnalysisTimelineWindow,
} from "../../lib/commands";
import {
  EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT,
  InvalidCommandResponseError,
  queryEventLogAnalysisTimeline,
  queryEventLogAnalysisTimelineWindow,
} from "../../lib/commands";
import { CorrelationLoadCancelled } from "./evtx-correlation-load";
import {
  DEFAULT_CORRELATION_WINDOW_DEPS,
  loadCorrelationWindow,
  type CorrelationWindowDeps,
} from "./evtx-correlation-window";
import { eventItem, recordFor } from "./evtx-correlation-test-fixtures";
import {
  DETAIL_CONTEXT_HALF_WIDTH_MS,
  bindDetailContext,
  detailContextWidening,
  rankDetailContext,
} from "./evtx-detail-context-model";
import { EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT } from "./evtx-timeline-paging";
import type { TimelineItem } from "./unified-timeline";

// Message and component from the parser fixture
// tests/fixtures/intune/windows/remediations/execution-completes-report-fails/AgentExecutor.log.
const LOG_FILE = "C:\\Logs\\AgentExecutor.log";

function logItem(line: number, timestampMs: number): TimelineItem {
  return {
    timestampMs,
    severity: "info",
    message: "Starting Powershell Execution",
    origin: {
      kind: "log",
      file: LOG_FILE,
      component: "AgentExecutor",
      line,
      source: LOG_FILE,
      machine: null,
      bundle: null,
      recordId: line,
    },
  };
}

const SESSION = "00000000-0000-4000-8000-000000000842";
const STATUS = { sessionId: SESSION, revision: 2 };
const CENTER = 1_000_000;

function itemAt(id: number, timestampMs: number): TimelineItem {
  return {
    timestampMs,
    severity: "info",
    message: `message ${id}`,
    origin: {
      kind: "event",
      stableId: `item-${id}`,
      source: "Live",
      machine: "HOST",
      bundle: null,
      channel: "System",
      provider: "P",
      processId: null,
      eventId: 100,
      recordId: id + 1,
    },
  };
}
const idOf = (item: TimelineItem) =>
  item.origin.kind === "event" ? item.origin.stableId : "log";

interface EngineOptions {
  /** Timestamps in ascending order; item `i` is `itemAt(i, timestamps[i])`. */
  timestamps: number[];
  /** Most rows any one reply carries: the byte budget, in rows. */
  replyCap?: number;
  revision?: number;
}

class FakeEngine {
  readonly items: TimelineItem[];
  readonly windowCalls: { startMs: number; endMs: number; limit: number }[] = [];
  readonly pageCalls: { offset: number; limit: number }[] = [];
  readonly sleeps: number[] = [];
  readonly revision: number;
  private readonly cap: number;
  /** Tampers with the reply to a window call, by 0-based call index. */
  tamperWindow = new Map<
    number,
    Error | ((reply: EventLogAnalysisTimelineWindow) => EventLogAnalysisTimelineWindow)
  >();
  /** Tampers with the reply to a page call, by 0-based call index. */
  tamperPage = new Map<
    number,
    Error | ((reply: EventLogAnalysisTimelinePage) => EventLogAnalysisTimelinePage)
  >();
  /** Bytes each reply reports. */
  bytesPerReply = 1_000;

  constructor(options: EngineOptions) {
    this.items = options.timestamps.map((timestamp, i) => itemAt(i, timestamp));
    this.cap = options.replyCap ?? Number.MAX_SAFE_INTEGER;
    this.revision = options.revision ?? STATUS.revision;
  }

  window(startMs: number, endMs: number, limit: number): EventLogAnalysisTimelineWindow {
    const first = this.items.findIndex((item) => item.timestampMs >= startMs);
    const afterLast = this.items.filter((item) => item.timestampMs <= endMs).length;
    const begin = first < 0 ? this.items.length : first;
    const inWindow = Math.max(0, afterLast - begin);
    const taken = Math.min(limit, inWindow, this.cap);
    const end = begin + taken;
    return {
      sessionId: SESSION,
      revision: this.revision,
      startMs,
      endMs,
      offset: begin,
      nextOffset: taken < inWindow ? end : null,
      totalItems: this.items.length,
      windowItems: inWindow,
      windowItemsBeforeCenter: this.items
        .slice(begin, afterLast)
        .filter((item) => item.timestampMs - startMs < endMs - item.timestampMs).length,
      omittedItems: inWindow - taken,
      items: this.items.slice(begin, end),
      serializedBytes: this.bytesPerReply,
    };
  }

  page(offset: number, limit: number): EventLogAnalysisTimelinePage {
    const taken = Math.min(limit, this.cap);
    const slice = this.items.slice(offset, offset + taken);
    const end = offset + slice.length;
    return {
      sessionId: SESSION,
      revision: this.revision,
      offset,
      nextOffset: end < this.items.length ? end : null,
      totalItems: this.items.length,
      eventItems: this.items.length,
      logItems: 0,
      totalUnplaced: 0,
      totalEdges: 0,
      totalCoverageGaps: 0,
      items: slice,
      unplacedPreview: [],
      edgesPreview: [],
      coverageGapsPreview: [],
      coverageGapSources: offset === 0 ? { sources: [], totalSources: 0 } : null,
      serializedBytes: this.bytesPerReply,
    };
  }

  deps(): CorrelationWindowDeps {
    return {
      sleep: async (ms) => {
        this.sleeps.push(ms);
      },
      queryWindow: async (_sessionId, startMs, endMs, limit) => {
        const index = this.windowCalls.length;
        this.windowCalls.push({ startMs, endMs, limit });
        const tamper = this.tamperWindow.get(index);
        if (tamper instanceof Error) throw tamper;
        const reply = this.window(startMs, endMs, limit);
        return tamper === undefined ? reply : tamper(reply);
      },
      queryTimelinePage: async (_sessionId, offset, limit) => {
        const index = this.pageCalls.length;
        this.pageCalls.push({ offset, limit });
        const tamper = this.tamperPage.get(index);
        if (tamper instanceof Error) throw tamper;
        const reply = this.page(offset, limit);
        return tamper === undefined ? reply : tamper(reply);
      },
    };
  }

  load(overrides: Partial<Parameters<typeof loadCorrelationWindow>[0]> = {}) {
    return loadCorrelationWindow({
      status: STATUS,
      centerMs: CENTER,
      halfWidthMs: 75_000,
      isCancelled: () => false,
      deps: this.deps(),
      ...overrides,
    });
  }
}

/** `count` timestamps, one per second, starting `before` seconds before the center. */
function everySecond(count: number, before = 0): number[] {
  return Array.from({ length: count }, (_, i) => CENTER - before * 1_000 + i * 1_000);
}

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

describe("what it asks for", () => {
  it("reads the closed window and its remaining row through the default Tauri commands", async () => {
    const startMs = CENTER - 5_000;
    const endMs = CENTER + 5_000;
    const engine = new FakeEngine({
      timestamps: [startMs - 1, startMs, CENTER, endMs, endMs + 1],
      replyCap: 2,
    });
    const ipc = vi.mocked(invoke).mockReset()
      .mockResolvedValueOnce(engine.window(startMs, endMs, 1_000))
      .mockResolvedValueOnce(engine.page(3, 1));
    try {
      const loaded = await loadCorrelationWindow({
        status: STATUS, centerMs: CENTER, halfWidthMs: 5_000, isCancelled: () => false,
      });
      expect(ipc.mock.calls).toEqual([
        ["evtx_query_analysis_timeline_window", { sessionId: SESSION, startMs, endMs, limit: 1_000 }],
        ["evtx_query_analysis_timeline", { sessionId: SESSION, offset: 3, limit: 1 }],
      ]);
      expect(loaded.items).toEqual(engine.items.slice(1, 4));
      expect(loaded).toMatchObject({
        startMs, endMs, windowItems: 3, omittedItems: 0, complete: true,
        calls: 2, retainedBytes: 2_000, stoppedBy: null, error: null,
      });
    } finally {
      ipc.mockReset();
    }
  });

  it.each(["nextOffset", "previews", "item"] as const)("drops the prefix without retrying a malformed Tauri continuation (%s)", async (field) => {
    const startMs = CENTER - 5_000;
    const endMs = CENTER + 5_000;
    const engine = new FakeEngine({
      timestamps: [startMs - 1, startMs, CENTER, endMs, endMs + 1],
      replyCap: 1,
    });
    engine.bytesPerReply = EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT;
    const page = engine.page(3, 1);
    const invalid = {
      nextOffset: { nextOffset: null },
      previews: { edgesPreview: null },
      item: { items: page.items.map((item) => ({ ...item, origin: null })) },
    }[field];
    const ipc = vi.mocked(invoke).mockReset()
      .mockResolvedValueOnce(engine.window(startMs, endMs, 1_000))
      .mockResolvedValueOnce(engine.page(2, 2))
      .mockResolvedValueOnce({ ...page, ...invalid })
      .mockResolvedValueOnce(page);
    try {
      const loaded = await loadCorrelationWindow({
        status: STATUS, centerMs: CENTER, halfWidthMs: 5_000, isCancelled: () => false,
      });
      expect(ipc.mock.calls).toEqual([
        ["evtx_query_analysis_timeline_window", { sessionId: SESSION, startMs, endMs, limit: 1_000 }],
        ["evtx_query_analysis_timeline", { sessionId: SESSION, offset: 2, limit: 2 }],
        ["evtx_query_analysis_timeline", { sessionId: SESSION, offset: 3, limit: 1 }],
      ]);
      expect(loaded).toMatchObject({
        items: [], windowItems: null, omittedItems: null, complete: false,
        calls: 3, retainedBytes: 0, stoppedBy: "error",
      });
      expect(loaded.error).toMatch(/invalid/i);
    } finally {
      ipc.mockReset();
    }
  });

  it("charges early retries to the six widening attempts across windows and pages", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(5, -6), replyCap: 1 });
    engine.tamperWindow.set(0, new Error("transient window"));
    engine.tamperPage.set(0, new Error("transient page"));
    const loaded = await engine.load({
      halfWidthMs: 300_000,
      widening: { narrowHalfWidthsMs: [5_000, 30_000], hasEnough: () => false },
    });
    expect(engine.sleeps).toEqual([100, 100]);
    expect(engine.windowCalls.map(({ startMs }) => CENTER - startMs)).toEqual([5_000, 5_000, 30_000]);
    expect(engine.pageCalls.map(({ offset }) => offset)).toEqual([1, 1, 2]);
    expect(engine.windowCalls.length + engine.pageCalls.length).toBe(6);
    expect(loaded.items).toEqual(engine.items.slice(0, 3));
    expect(loaded).toMatchObject({
      halfWidthMs: 30_000, windowItems: 5, omittedItems: 2, complete: false,
      calls: 6, retainedBytes: 4_000, stoppedBy: "callLimit", error: null,
    });
  });

  it("keeps the prefix when the sixth widening attempt fails on a continuation", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(7), replyCap: 1 });
    engine.tamperPage.set(4, new Error("last page down"));
    const loaded = await engine.load({
      widening: { narrowHalfWidthsMs: [30_000], hasEnough: () => false },
    });
    expect(engine.windowCalls).toHaveLength(1);
    expect(engine.pageCalls.map(({ offset }) => offset)).toEqual([1, 2, 3, 4, 5]);
    expect(engine.sleeps).toEqual([]);
    expect(loaded.items).toEqual(engine.items.slice(0, 5));
    expect(loaded).toMatchObject({
      halfWidthMs: 30_000, windowItems: 7, omittedItems: 2, complete: false,
      calls: 6, retainedBytes: 5_000, stoppedBy: "error", error: "last page down",
    });
  });

  it("accepts a successful retry on the sixth widening attempt", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(5), replyCap: 1 });
    engine.tamperPage.set(3, new Error("retry last page"));
    const loaded = await engine.load({
      widening: { narrowHalfWidthsMs: [30_000], hasEnough: () => true },
    });
    expect(engine.windowCalls).toHaveLength(1);
    expect(engine.pageCalls.map(({ offset }) => offset)).toEqual([1, 2, 3, 4, 4]);
    expect(engine.sleeps).toEqual([100]);
    expect(loaded).toMatchObject({
      items: engine.items, calls: 6, retainedBytes: 5_000, complete: true,
      omittedItems: 0, stoppedBy: null, error: null,
    });
  });

  it("honors cancellation during backoff before the sixth widening attempt", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(5), replyCap: 1 });
    engine.tamperPage.set(3, new Error("retry last page"));
    let cancelled = false;
    await expect(engine.load({
      widening: { narrowHalfWidthsMs: [30_000], hasEnough: () => true },
      isCancelled: () => cancelled,
      deps: { ...engine.deps(), sleep: async () => { cancelled = true; } },
    })).rejects.toBeInstanceOf(CorrelationLoadCancelled);
    expect(engine.windowCalls).toHaveLength(1);
    expect(engine.pageCalls.map(({ offset }) => offset)).toEqual([1, 2, 3, 4]);
  });

  it("keeps the ordinary prefix when the last allowed attempt fails without another retry", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(2), replyCap: 1 });
    engine.tamperPage.set(0, new Error("last page down"));
    const loaded = await engine.load({ maxCalls: 2 });
    expect(engine.windowCalls).toHaveLength(1);
    expect(engine.pageCalls.map(({ offset }) => offset)).toEqual([1]);
    expect(engine.sleeps).toEqual([]);
    expect(loaded).toMatchObject({
      items: engine.items.slice(0, 1), windowItems: 2, omittedItems: 1, complete: false,
      calls: 2, retainedBytes: 1_000, stoppedBy: "error", error: "last page down",
    });
  });

  it.each([{}, { maxCalls: 12 }])("charges an ordinary retry to the six transport attempts (%o)", async (limits) => {
    const engine = new FakeEngine({ timestamps: everySecond(6), replyCap: 1 });
    engine.tamperPage.set(0, new Error("transient page"));
    const loaded = await engine.load(limits);
    expect(engine.windowCalls).toHaveLength(1);
    expect(engine.pageCalls.map(({ offset }) => offset)).toEqual([1, 1, 2, 3, 4]);
    expect(engine.sleeps).toEqual([100]);
    expect(loaded).toMatchObject({
      items: engine.items.slice(0, 5), windowItems: 6, omittedItems: 1, complete: false,
      calls: 6, retainedBytes: 5_000, stoppedBy: "callLimit", error: null,
    });
  });

  it.each([
    { boundary: "adjacent", timestamps: [CENTER - 2, CENTER - 1, CENTER, CENTER + 1], next: 1, gap: undefined },
    { boundary: "skipped tie", timestamps: [CENTER - 2, CENTER - 2, CENTER - 1, CENTER, CENTER + 1], next: 2, gap: true },
  ])("reports a gap only when a partial centered probe skips a row ($boundary)", async ({ timestamps, next, gap }) => {
    const engine = new FakeEngine({ timestamps });
    const loaded = await engine.load({
      limit: 1, maxCalls: 2,
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: () => false },
    });
    expect(loaded.items).toEqual([engine.items[0], engine.items[next]]);
    expect(loaded).toMatchObject({
      halfWidthMs: 5_000, windowItems: timestamps.length, omittedItems: timestamps.length - 2, complete: false,
      calls: 2, retainedBytes: 2_000, stoppedBy: "callLimit", error: null,
    });
    expect(loaded.hasUnreadGap).toBe(gap);
  });

  it("retains the prefix and original counts when the final centered probe is empty", async () => {
    const engine = new FakeEngine({ timestamps: [CENTER - 6_000, CENTER - 1, CENTER - 1, CENTER + 2] });
    const loaded = await engine.load({
      limit: 1, maxCalls: 2,
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: () => false },
    });
    expect(engine.windowCalls).toHaveLength(2);
    expect(engine.windowCalls[1]).toEqual({ startMs: CENTER, endMs: CENTER, limit: 1 });
    expect(engine.pageCalls).toHaveLength(0);
    expect(loaded.items).toEqual(engine.items.slice(1, 2));
    expect(loaded).toMatchObject({
      halfWidthMs: 5_000, windowItems: 3, omittedItems: 2, complete: false,
      calls: 2, retainedBytes: 2_000, stoppedBy: "callLimit", error: null,
    });
  });

  it.each(["transport", "revision", "invalid"] as const)("handles a failed wider first reply on attempt six (%s)", async (failure) => {
    const engine = new FakeEngine({ timestamps: everySecond(5), replyCap: 1 });
    if (failure === "transport") engine.tamperWindow.set(1, new Error("wider read down"));
    if (failure === "invalid") engine.tamperWindow.set(1, new InvalidCommandResponseError("invalid wider reply"));
    if (failure === "revision") engine.tamperWindow.set(1, (reply) => ({ ...reply, revision: STATUS.revision + 1 }));
    const loaded = await engine.load({
      halfWidthMs: 300_000,
      widening: { narrowHalfWidthsMs: [5_000, 30_000], hasEnough: () => false },
    });
    expect(engine.windowCalls.map(({ startMs }) => CENTER - startMs)).toEqual([5_000, 30_000]);
    expect(engine.pageCalls.map(({ offset }) => offset)).toEqual([1, 2, 3, 4]);
    expect(engine.sleeps).toEqual([]);
    expect(loaded).toMatchObject({ calls: 6, retainedBytes: 5_000, stoppedBy: "error" });
    if (failure === "transport") {
      expect(loaded.items).toEqual(engine.items);
      expect(loaded).toMatchObject({
        halfWidthMs: 5_000, startMs: CENTER - 5_000, endMs: CENTER + 5_000,
        complete: true, windowItems: 5, omittedItems: 0, error: "wider read down",
      });
    } else {
      expect(loaded).toMatchObject({
        items: [], complete: false, windowItems: null, omittedItems: null,
        error: failure === "invalid" ? "invalid wider reply" : "The event-log analysis session changed while paging.",
      });
    }
  });

  it.each([
    { probe: "narrow window", limit: 13, before: Array<number>(26).fill(CENTER - 1), after: [], claimant: 0 },
    { probe: "skipped page", limit: 26, before: Array.from({ length: 51 }, (_, i) => CENTER - 51 + i),
      after: [CENTER + 1], claimant: 64 },
  ])("honors off-center ordinal claims when a $probe proves the nearest rows", async ({ limit, before, after, claimant }) => {
    const timestamps = [...before, ...Array<number>(13).fill(CENTER), ...after];
    const submitted = timestamps.map((timestampEpoch, i) => ({ ...recordFor(i + 1), timestampEpoch }));
    const target = before.length + 12;
    const visible = () => true;
    for (const conflict of [false, true]) {
      const engine = new FakeEngine({ timestamps });
      timestamps.forEach((time, i) => {
        const item = eventItem(i + 1, time);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        const inputOrdinal = conflict && i === claimant ? target : i;
        engine.items[i] = { ...item, origin: { ...item.origin, inputOrdinal } };
      });
      const window = await engine.load({
        halfWidthMs: DETAIL_CONTEXT_HALF_WIDTH_MS, widening: detailContextWidening(visible), maxCalls: 2, limit,
      });
      expect(engine.pageCalls).toEqual(limit === 13 ? [] : [{ offset: 39, limit }]);
      const ties = engine.items.slice(before.length, target + 1);
      expect(window).toMatchObject({ calls: 2, halfWidthMs: 0, complete: true, error: null, items: ties });
      expect(bindDetailContext(window, window.sessionKey, submitted, submitted, submitted[target] ?? null, visible)).toEqual({
        rows: conflict ? ties.slice(0, 12) : [...ties.slice(0, 11), ties[12]],
        nearestProven: true, selected: conflict ? null : ties[12],
      });
    }
  });

  it.each([12, 11])("checks the sixth center-only window with %i displayable rows", async (count) => {
    const engine = new FakeEngine({
      timestamps: [...Array<number>(6_000).fill(CENTER - 1), ...Array<number>(12).fill(CENTER)],
    });
    let pointAttempt = 0;
    engine.tamperWindow.set(1, (reply) => {
      pointAttempt = engine.windowCalls.length + engine.pageCalls.length;
      return reply;
    });
    const displayable = (item: TimelineItem) =>
      item.timestampMs === CENTER && (count === 12 || item !== engine.items[6_000]);
    const widening = detailContextWidening(displayable);
    const loaded = await engine.load({ halfWidthMs: DETAIL_CONTEXT_HALF_WIDTH_MS, widening });

    expect(pointAttempt).toBe(6);
    expect(engine.windowCalls[1]).toEqual({ startMs: CENTER, endMs: CENTER, limit: 1_000 });
    expect(engine.windowCalls.length + engine.pageCalls.length).toBe(6);
    expect(loaded).toMatchObject({ calls: 6, retainedBytes: 6 * engine.bytesPerReply, error: null });
    if (count === 12) {
      expect(loaded).toMatchObject({
        halfWidthMs: 0, startMs: CENTER, endMs: CENTER, centerComplete: true,
        complete: true, windowItems: 12, omittedItems: 0, stoppedBy: null,
      });
      expect(loaded.hasUnreadGap).toBeUndefined();
      expect(loaded.items).toEqual(engine.items.slice(6_000));
    }
    expect(widening.hasEnough(loaded)).toBe(count === 12);
    expect(rankDetailContext(loaded, displayable, null)).toEqual({
      rows: engine.items.slice(-count), nearestProven: count === 12,
    });
  });

  it.each([12, 1])("keeps %i center rows and enough adjacent ties for Details within six attempts", async (atCenter) => {
    const engine = new FakeEngine({
      timestamps: [
        ...Array.from({ length: 4_999 }, (_, i) => CENTER - 5_000 + i),
        ...Array<number>(1_000).fill(CENTER - 1),
        ...Array<number>(atCenter).fill(CENTER),
        ...Array<number>(12 - atCenter).fill(CENTER + 2),
      ],
    });
    const visible = () => true;
    const widening = detailContextWidening(visible);
    const loaded = await engine.load({ halfWidthMs: DETAIL_CONTEXT_HALF_WIDTH_MS, widening });

    expect(engine.windowCalls.length + engine.pageCalls.length).toBeLessThanOrEqual(6);
    expect(loaded.calls).toBe(6);
    expect(loaded.retainedBytes).toBe(6 * engine.bytesPerReply);
    if (atCenter === 12) {
      expect(loaded).toMatchObject({
        halfWidthMs: 0, startMs: CENTER, endMs: CENTER, centerComplete: true,
        complete: true, windowItems: 12, omittedItems: 0, stoppedBy: null, error: null,
      });
      expect(loaded.hasUnreadGap).toBeUndefined();
      expect(loaded.items).toEqual(engine.items.slice(5_999));
      expect(widening.hasEnough(loaded)).toBe(true);
      expect(rankDetailContext(loaded, visible, null)).toEqual({ rows: loaded.items, nearestProven: true });
      const eleven = (item: TimelineItem) => item !== loaded.items[0];
      expect(detailContextWidening(eleven).hasEnough(loaded)).toBe(false);
      expect(rankDetailContext(loaded, eleven, null).nearestProven).toBe(false);
    } else {
      expect(loaded).toMatchObject({ complete: false, centerComplete: true, hasUnreadGap: true });
      expect(widening.hasEnough(loaded)).toBe(false);
      expect(rankDetailContext(loaded, visible, null).nearestProven).toBe(false);
    }
    expect(loaded.error).toBeNull();
    const centeredIds = (items: TimelineItem[]) => items.filter((item) => item.timestampMs === CENTER).map(idOf);
    expect(centeredIds(loaded.items)).toEqual(centeredIds(engine.items));
    // Details can identify the selected event only once its entire timestamp tie is covered.
    expect(loaded.complete || loaded.centerComplete || loaded.items.some((item) => item.timestampMs > CENTER)).toBe(true);
    expect(new Set(loaded.items.map(idOf)).size).toBe(loaded.items.length);
    const earlier = loaded.items.filter((item) => item.timestampMs === CENTER - 1);
    expect(earlier.length).toBeGreaterThanOrEqual(12 - atCenter);
  });

  it.each([
    { frontier: 7, proven: true },
    { frontier: 6, proven: false },
  ])("proves the nearest twelve only strictly inside a contiguous prefix ending at +$frontier ms", async ({ frontier, proven }) => {
    const offsets = [-9, -5, -4, -3, -2, -1, 0, 1, 2, 3, 4, 5, 6, frontier, frontier];
    const engine = new FakeEngine({ timestamps: offsets.map((offset) => CENTER + offset) });
    // The last observed row bounds the unread tail even when it is hidden from Details.
    const displayable = (item: TimelineItem) => item !== engine.items[13];
    const widening = detailContextWidening(displayable);
    const loaded = await engine.load({
      halfWidthMs: DETAIL_CONTEXT_HALF_WIDTH_MS, widening, limit: 14, maxCalls: 1,
    });
    expect(loaded).toMatchObject({
      complete: false, calls: 1, stoppedBy: "callLimit", error: null,
      windowItems: 15, omittedItems: 1, items: engine.items.slice(0, 14),
    });
    expect(loaded.hasUnreadGap).toBeUndefined();
    expect(rankDetailContext(loaded, displayable, null)).toEqual({
      rows: engine.items.slice(1, 13), nearestProven: proven,
    });
    expect(widening.hasEnough(loaded)).toBe(proven);
    const failed = { ...loaded, stoppedBy: "error" as const, error: "continuation failed" };
    expect(widening.hasEnough(failed)).toBe(false);
    expect(rankDetailContext(failed, displayable, null).nearestProven).toBe(false);
  });

  it("joins 5,000 preceding rows to the center without a seventh read", async () => {
    const engine = new FakeEngine({
      timestamps: [...Array.from({ length: 5_000 }, (_, i) => CENTER - 11_000 + i), CENTER],
    });
    const window = await engine.load({
      halfWidthMs: 30_000,
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: (w) => w.items.length >= 12 },
    });
    expect(engine.windowCalls.length + engine.pageCalls.length).toBe(6);
    expect(window.items).toHaveLength(5_001);
    expect(window.items.map(idOf)).toEqual(engine.items.map(idOf));
    expect(window).toMatchObject({
      halfWidthMs: 30_000, windowItems: 5_001, omittedItems: 0, complete: true,
      calls: 6, retainedBytes: 6_000, stoppedBy: null, error: null,
    });
  });

  it("counts only the unread tail after joining an adjacent centered probe", async () => {
    const engine = new FakeEngine({ timestamps: [CENTER - 10_000, CENTER, CENTER + 10_000], replyCap: 1 });
    const window = await engine.load({
      maxCalls: 2,
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: () => false },
    });
    expect(window.items).toEqual(engine.items.slice(0, 2));
    expect(window).toMatchObject({
      halfWidthMs: 75_000, complete: false, windowItems: 3, omittedItems: 1,
      stoppedBy: "callLimit", calls: 2, retainedBytes: 2_000, error: null,
    });
  });

  it.each([
    { gap: 0, tail: 0 },
    { gap: 0, tail: 1 },
    { gap: 1, tail: 0 },
  ])("keeps contiguous Details rows after a failed final page (gap $gap, tail $tail)", async ({ gap, tail }) => {
    const engine = new FakeEngine({
      timestamps: [
        ...Array.from({ length: 2_000 + gap }, (_, i) => CENTER - 122_000 - gap + i),
        CENTER, ...Array<number>(tail).fill(CENTER + 120_001),
      ],
    });
    engine.tamperPage.set(1, new Error("last page down"));
    const visible = () => true;
    const widening = detailContextWidening(visible);
    const loaded = await engine.load({ halfWidthMs: DETAIL_CONTEXT_HALF_WIDTH_MS, widening });

    expect(engine.windowCalls.map(({ endMs }) => endMs - CENTER)).toEqual([5_000, 30_000, 120_000, 300_000]);
    expect(engine.pageCalls).toEqual([
      { offset: 1_000, limit: 1_000 }, { offset: 2_000, limit: 1 + gap + tail },
    ]);
    expect(engine.sleeps).toEqual([]);
    expect(loaded).toMatchObject({
      calls: 6, retainedBytes: 5 * engine.bytesPerReply, stoppedBy: "error", error: "last page down",
      halfWidthMs: gap ? 120_000 : DETAIL_CONTEXT_HALF_WIDTH_MS, complete: gap === 1,
      windowItems: gap ? 1 : 2_001 + tail, omittedItems: tail,
    });
    const kept = gap ? engine.items.slice(-1) : engine.items.slice(0, 2_001);
    expect(loaded.items.map(idOf)).toEqual(kept.map(idOf));
    expect(loaded.hasUnreadGap).toBeUndefined();
    expect(rankDetailContext(loaded, visible, null)).toEqual({
      rows: kept.slice(-12), nearestProven: false,
    });
  });

  it("joins a wider prefix ending immediately before the complete centered probe", async () => {
    const engine = new FakeEngine({ timestamps: [CENTER - 10_000, CENTER, CENTER + 1_000], replyCap: 1 });
    const window = await engine.load({
      maxCalls: 3,
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: () => false },
    });
    expect(engine.windowCalls).toHaveLength(2);
    expect(window.items).toEqual(engine.items);
    expect(window).toMatchObject({
      halfWidthMs: 75_000, complete: true, windowItems: 3, omittedItems: 0,
      stoppedBy: null, calls: 3, retainedBytes: 3_000, error: null,
    });
  });

  it("keeps the last complete probe when a much larger budget-limited prefix misses it", async () => {
    const engine = new FakeEngine({
      timestamps: [...Array<number>(300).fill(CENTER - 200_000), CENTER, CENTER + 10_000],
      replyCap: 100,
    });
    engine.bytesPerReply = EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT;
    const window = await engine.load({
      halfWidthMs: 300_000,
      byteBudget: 3 * EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT,
      widening: { narrowHalfWidthsMs: [5_000, 30_000], hasEnough: () => false },
    });
    expect(engine.windowCalls).toHaveLength(3);
    expect(window.items).toEqual(engine.items.slice(300));
    expect(window).toMatchObject({
      halfWidthMs: 30_000, complete: true, windowItems: 2, omittedItems: 0,
      stoppedBy: "budget", calls: 3, retainedBytes: 3 * EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT,
    });
  });

  it("keeps both center rows when widening cuts through a timestamp tie", async () => {
    const engine = new FakeEngine({ timestamps: [CENTER - 20_000, CENTER, CENTER], replyCap: 2 });
    const window = await engine.load({
      maxCalls: 2,
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: () => false },
    });
    expect(engine.windowCalls).toHaveLength(2);
    expect(window.items).toEqual(engine.items);
    expect(window).toMatchObject({
      halfWidthMs: 75_000, complete: true, windowItems: 3, omittedItems: 0,
      stoppedBy: null, calls: 2, retainedBytes: 2_000, error: null,
    });
  });

  it("reports a call limit after a complete narrow probe", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(4) });
    const window = await engine.load({
      maxCalls: 1,
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: (w) => w.items.length >= 12 },
    });
    expect(window).toMatchObject({ complete: true, stoppedBy: "callLimit", halfWidthMs: 5_000, calls: 1 });
  });

  it("reserves the widest window's continuation budget across all narrower probes", async () => {
    const engine = new FakeEngine({
      timestamps: [...Array<number>(100).fill(CENTER - 200_000), ...everySecond(100, 50), ...Array<number>(300).fill(CENTER + 200_000)],
      replyCap: 100,
    });
    engine.bytesPerReply = EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT;
    for (const index of [0, 1, 2]) {
      engine.tamperWindow.set(index, (reply) => ({ ...reply, serializedBytes: 1_000_000 }));
    }
    const window = await engine.load({
      halfWidthMs: 300_000,
      widening: { narrowHalfWidthsMs: [5_000, 30_000, 120_000], hasEnough: () => false },
    });

    expect(engine.windowCalls.map(({ endMs }) => endMs - CENTER)).toEqual([5_000, 30_000, 120_000, 300_000]);
    expect(engine.pageCalls).toEqual([{ offset: 100, limit: 400 }]);
    expect(window).toMatchObject({ halfWidthMs: 300_000, complete: false, stoppedBy: "budget", omittedItems: 300 });
  });

  it.each([
    { read: "center probe", limit: 1, timestamps: [CENTER - 1, CENTER - 1, CENTER] },
    {
      read: "skip-ahead page", limit: 14,
      // One slot reaches the center at offset 27. Starting at 15 skips offset 14.
      timestamps: [...Array.from({ length: 27 }, (_, i) => CENTER - 27 + i), CENTER, CENTER],
    },
  ])("finishes widening when a small $read leaves room for more pages", async ({ limit, timestamps }) => {
    const engine = new FakeEngine({ timestamps });
    const byteBudget = 12 * 1024 * 1024;
    const loaded = await engine.load({
      limit, byteBudget, maxCalls: 6,
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: () => false },
    });
    const calls = engine.windowCalls.length + engine.pageCalls.length;
    expect(calls).toBeLessThanOrEqual(6);
    expect(loaded.retainedBytes).toBeLessThanOrEqual(byteBudget);
    expect(loaded).toMatchObject({
      halfWidthMs: 75_000, windowItems: timestamps.length, omittedItems: 0,
      complete: true, stoppedBy: null, error: null, calls, retainedBytes: calls * engine.bytesPerReply,
    });
    expect(loaded.hasUnreadGap).toBeUndefined();
    expect(loaded.items).toEqual(engine.items);
    expect(new Set(loaded.items.map(idOf)).size).toBe(timestamps.length);
  });

  it("reaches all 12 center rows on the last affordable page while attempts remain", async () => {
    const engine = new FakeEngine({
      timestamps: [
        ...Array<number>(1_999).fill(CENTER - 2), ...Array<number>(1_000).fill(CENTER - 1),
        ...Array<number>(12).fill(CENTER),
      ],
    });
    engine.bytesPerReply = EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT;
    const byteBudget = 3 * EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT;
    const loaded = await engine.load({
      byteBudget,
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: () => false },
    });
    expect(engine.windowCalls).toHaveLength(1);
    expect(engine.pageCalls.map(({ offset }) => offset)).toEqual([1_000, 2_987]);
    expect(loaded.items.filter((item) => item.timestampMs === CENTER)).toEqual(engine.items.slice(2_999));
    expect(loaded).toMatchObject({
      calls: 3, retainedBytes: byteBudget, complete: false, stoppedBy: "budget", error: null,
    });
  });

  it("stops widening when the next reply could exceed the shared byte budget", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(500, 200), replyCap: 1 });
    engine.bytesPerReply = EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT;
    const window = await engine.load({
      halfWidthMs: 300_000,
      widening: { narrowHalfWidthsMs: [5_000, 30_000, 120_000], hasEnough: () => true },
    });

    expect(engine.windowCalls.map(({ endMs }) => endMs - CENTER)).toEqual([5_000]);
    expect(engine.pageCalls).toEqual([{ offset: 196, limit: 10 }, { offset: 197, limit: 9 }]);
    expect(window).toMatchObject({ halfWidthMs: 5_000, complete: false, stoppedBy: "budget", calls: 3, omittedItems: 8 });
  });

  it("asks the closed interval around the center, with the most rows one call can return", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(10) });
    await engine.load({ halfWidthMs: 30_000 });
    expect(engine.windowCalls).toEqual([
      { startMs: CENTER - 30_000, endMs: CENTER + 30_000, limit: 1_000 },
    ]);
  });

  it("passes a smaller limit through, for a reader that wants only the nearest few", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(10) });
    await engine.load({ limit: 4 });
    expect(engine.windowCalls[0]?.limit).toBe(4);
  });

  it("uses the commands' own queries by default", () => {
    expect(DEFAULT_CORRELATION_WINDOW_DEPS.queryWindow).toBe(queryEventLogAnalysisTimelineWindow);
    expect(DEFAULT_CORRELATION_WINDOW_DEPS.queryTimelinePage).toBe(queryEventLogAnalysisTimeline);
  });

  it("is keyed by the session and revision it read, with the window it answered", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(3) });
    const loaded = await engine.load({ halfWidthMs: 120_000 });
    expect(loaded).toMatchObject({
      sessionKey: `${SESSION}:2`,
      centerMs: CENTER,
      halfWidthMs: 120_000,
      startMs: CENTER - 120_000,
      endMs: CENTER + 120_000,
    });
  });
});

describe("a window the first reply holds whole", () => {
  it("returns every item with one call, complete, and its exact count", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(10, 5) });
    const loaded = await engine.load();
    expect(loaded.items.map(idOf)).toEqual(engine.items.map(idOf));
    expect(loaded).toMatchObject({
      windowItems: 10,
      omittedItems: 0,
      complete: true,
      stoppedBy: null,
      error: null,
      calls: 1,
    });
    expect(engine.pageCalls).toEqual([]);
  });

  it("includes an item exactly on either bound, and none just outside", async () => {
    const engine = new FakeEngine({
      timestamps: [CENTER - 75_001, CENTER - 75_000, CENTER, CENTER + 75_000, CENTER + 75_001],
    });
    const loaded = await engine.load();
    expect(loaded.items.map(idOf)).toEqual(["item-1", "item-2", "item-3"]);
    expect(loaded.windowItems).toBe(3);
  });

  it("says an empty window is empty, with a count of 0 the engine gave, and complete", async () => {
    const engine = new FakeEngine({ timestamps: [CENTER - 900_000, CENTER + 900_000] });
    const loaded = await engine.load();
    expect(loaded).toMatchObject({ items: [], windowItems: 0, omittedItems: 0, complete: true, calls: 1 });
  });
});

describe("a window the first reply cut short", () => {
  it("continues from nextOffset with the rows still remaining, until none is", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(2_500) });
    const loaded = await engine.load({ halfWidthMs: 5_000_000 });
    expect(loaded.items.map(idOf)).toEqual(engine.items.map(idOf));
    expect(engine.pageCalls).toEqual([
      { offset: 1_000, limit: 1_000 },
      { offset: 2_000, limit: 500 },
    ]);
    expect(loaded).toMatchObject({ windowItems: 2_500, omittedItems: 0, complete: true, calls: 3 });
  });

  it("clips the last page to the rows remaining, so nothing past the window is read", async () => {
    // 1,300 in-window rows, then 600 after the window ends. A page asked for 1,000 would reach them.
    const inWindow = everySecond(1_300);
    const after = Array.from({ length: 600 }, (_, i) => CENTER + 5_000_000 + i);
    const engine = new FakeEngine({ timestamps: [...inWindow, ...after] });
    const loaded = await engine.load({ halfWidthMs: 2_000_000 });
    expect(engine.pageCalls).toEqual([{ offset: 1_000, limit: 300 }]);
    expect(loaded.items).toHaveLength(1_300);
    expect(loaded.complete).toBe(true);
    expect(loaded.items.every((item) => item.timestampMs <= CENTER + 2_000_000)).toBe(true);
  });

  it("reads rows tied on the cut timestamp exactly once each, never by windowing again", async () => {
    // Twelve rows share one timestamp and the first reply cuts through them.
    const tied = Array.from({ length: 12 }, () => CENTER);
    const engine = new FakeEngine({
      timestamps: [...everySecond(5, 10).map((t) => t - 20_000), ...tied, CENTER + 1_000, CENTER + 2_000],
      replyCap: 9,
    });
    const loaded = await engine.load();
    expect(loaded.items.map(idOf)).toEqual(engine.items.map(idOf));
    expect(new Set(loaded.items.map(idOf)).size).toBe(loaded.items.length);
    expect(engine.windowCalls).toHaveLength(1);
  });

  it("keeps going when a byte-cut page is shorter than the rows asked for", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(700, 300), replyCap: 250 });
    const loaded = await engine.load({ halfWidthMs: 5_000_000 });
    expect(loaded.items.map(idOf)).toEqual(engine.items.map(idOf));
    expect(loaded).toMatchObject({ complete: true, windowItems: 700, calls: 3 });
    expect(engine.pageCalls.map((call) => call.offset)).toEqual([250, 500]);
    expect(engine.pageCalls.map((call) => call.limit)).toEqual([450, 200]);
  });
});

describe("a read that stops before it has the window", () => {
  it.each([
    { tie: 1, calls: 6, stoppedBy: "callLimit", limits: {} },
    { tie: 1_001, calls: 6, stoppedBy: "callLimit", limits: {} },
    { tie: 1, calls: 2, stoppedBy: "callLimit", limits: { maxCalls: 2 } },
    { tie: 1, calls: 2, stoppedBy: "budget", limits: { byteBudget: 2 * EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT } },
  ])("reaches the center on the last ordinary page ($tie tied rows, $calls calls, $stoppedBy)", async ({ tie, calls, stoppedBy, limits }) => {
    const earlier = Array.from({ length: 6_000 }, (_, i) => CENTER - 6_000 + i);
    const engine = new FakeEngine({
      timestamps: [CENTER - 75_001, ...earlier, ...Array<number>(tie).fill(CENTER), CENTER + 1, CENTER + 75_001],
    });
    if (stoppedBy === "budget") engine.bytesPerReply = EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT;
    const loaded = await engine.load(limits);

    expect(engine.windowCalls).toEqual([{ startMs: CENTER - 75_000, endMs: CENTER + 75_000, limit: 1_000 }]);
    expect(engine.pageCalls).toHaveLength(calls - 1);
    const last = engine.pageCalls[calls - 2];
    if (!last) throw new Error("Missing final timeline page");
    const page = engine.page(last.offset, last.limit).items;
    // The first row is outside the window, so the center has an absolute offset of 6,001.
    expect(page.find((item) => item.timestampMs === CENTER)).toEqual(engine.items[1 + earlier.length]);
    expect(last.limit).toBeLessThanOrEqual(1_000);
    expect(last.offset + last.limit).toBeLessThanOrEqual(engine.items.length - 1);
    const prefix = engine.items.slice(1, 1 + (calls - 1) * 1_000);
    expect(loaded.items.map(idOf)).toEqual([...prefix, ...page].map(idOf));
    const windowItems = earlier.length + tie + 1;
    expect(loaded).toMatchObject({
      halfWidthMs: 75_000, startMs: CENTER - 75_000, endMs: CENTER + 75_000,
      windowItems, omittedItems: windowItems - prefix.length - page.length, hasUnreadGap: true,
      complete: false, calls, retainedBytes: calls * engine.bytesPerReply, stoppedBy, error: null,
    });
    if (tie === 1) {
      expect(loaded.items[loaded.items.length - 1]).toEqual(engine.items[engine.items.length - 2]);
      expect(loaded.centerComplete).toBe(true);
    } else {
      expect(loaded.centerComplete).not.toBe(true);
    }
  });

  it.each([
    { failedPage: 3, offsets: [1_000, 2_000, 3_000, 4_000, 6_000] },
    { failedPage: 2, offsets: [1_000, 2_000, 3_000, 3_000, 6_000] },
  ])("reserves the sixth ordinary attempt for the center after page index $failedPage fails", async ({ failedPage, offsets }) => {
    const engine = new FakeEngine({ timestamps: [...Array<number>(6_000).fill(CENTER - 1), CENTER] });
    engine.tamperPage.set(failedPage, new Error("transient page"));
    const loaded = await engine.load();

    expect(engine.sleeps).toEqual([100]);
    expect(engine.windowCalls).toHaveLength(1);
    expect(engine.pageCalls.map(({ offset }) => offset)).toEqual(offsets);
    expect(engine.pageCalls[4]?.limit).toBe(1);
    expect(loaded.items.map(idOf)).toEqual([...engine.items.slice(0, 4_000), ...engine.items.slice(6_000)].map(idOf));
    expect(loaded).toMatchObject({
      halfWidthMs: 75_000, windowItems: 6_001, omittedItems: 2_000, hasUnreadGap: true,
      centerComplete: true, complete: false, calls: 6, retainedBytes: 5 * engine.bytesPerReply,
      stoppedBy: "callLimit", error: null,
    });
  });

  it.each([
    { earlier: 1_500, finalOffset: 1_500, finalLimit: 1, omitted: 500 },
    { earlier: 1_499, finalOffset: 1_000, finalLimit: 500, omitted: 0 },
  ])("reaches the center after two byte-cut replies with $earlier earlier rows", async ({ earlier, finalOffset, finalLimit, omitted }) => {
    const engine = new FakeEngine({
      timestamps: [...Array<number>(earlier).fill(CENTER - 1), CENTER], replyCap: 500,
    });
    engine.bytesPerReply = EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT;
    const loaded = await engine.load();

    expect(engine.windowCalls).toEqual([{ startMs: CENTER - 75_000, endMs: CENTER + 75_000, limit: 1_000 }]);
    expect(engine.pageCalls.map(({ offset }) => offset)).toEqual([500, finalOffset]);
    expect(engine.pageCalls[1]?.limit).toBe(finalLimit);
    expect(loaded.items[loaded.items.length - 1]).toEqual(engine.items[earlier]);
    expect(loaded.items.map(idOf)).toEqual([...engine.items.slice(0, 1_000), ...engine.items.slice(finalOffset)].map(idOf));
    expect(loaded).toMatchObject({
      halfWidthMs: 75_000, windowItems: earlier + 1, omittedItems: omitted, complete: omitted === 0,
      calls: 3, retainedBytes: 3 * EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT,
      stoppedBy: omitted === 0 ? null : "budget", error: null,
    });
    if (omitted === 0) expect(loaded.hasUnreadGap).toBeUndefined();
    else expect(loaded).toMatchObject({ hasUnreadGap: true, centerComplete: true });
  });

  it("keeps the ordinary prefix contiguous when every row precedes the center", async () => {
    const engine = new FakeEngine({ timestamps: Array<number>(6_001).fill(CENTER - 1) });
    const loaded = await engine.load();
    expect(engine.windowCalls).toHaveLength(1);
    expect(engine.pageCalls.map(({ offset }) => offset)).toEqual([1_000, 2_000, 3_000, 4_000, 5_000]);
    expect(loaded.items.map(idOf)).toEqual(engine.items.slice(0, 6_000).map(idOf));
    expect(loaded.hasUnreadGap).toBeUndefined();
    expect(loaded).toMatchObject({
      windowItems: 6_001, omittedItems: 1, complete: false, calls: 6,
      retainedBytes: 6 * engine.bytesPerReply, stoppedBy: "callLimit", error: null,
    });
  });

  it("stops at the call limit and says exactly how many in-window items it did not read", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(2_500), replyCap: 100 });
    const loaded = await engine.load({ halfWidthMs: 5_000_000 });
    expect(engine.windowCalls).toHaveLength(1);
    expect(engine.pageCalls).toHaveLength(5);
    expect(loaded).toMatchObject({
      complete: false,
      stoppedBy: "callLimit",
      error: null,
      windowItems: 2_500,
      omittedItems: 1_900,
      calls: 6,
    });
    expect(loaded.items).toHaveLength(600);
    expect(loaded.items.map(idOf)).toEqual(engine.items.slice(0, 600).map(idOf));
  });

  it("is complete, not stopped, when the last allowed call finishes the window", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(600), replyCap: 100 });
    const loaded = await engine.load({ halfWidthMs: 5_000_000 });
    expect(loaded).toMatchObject({ complete: true, stoppedBy: null, calls: 6, omittedItems: 0 });
  });

  it.each([{}, { byteBudget: 4 * EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT }])(
    "stops an ordinary read before a fourth 7 MiB reply would exceed 24 MiB (%o)",
    async (limits) => {
      const engine = new FakeEngine({ timestamps: everySecond(4), replyCap: 1 });
      engine.bytesPerReply = 7 * 1024 * 1024;
      const loaded = await engine.load(limits);
      expect(engine.windowCalls).toHaveLength(1);
      expect(engine.pageCalls.map(({ offset }) => offset)).toEqual([1, 2]);
      expect(loaded).toMatchObject({
        items: engine.items.slice(0, 3), windowItems: 4, omittedItems: 1, complete: false,
        calls: 3, retainedBytes: 21 * 1024 * 1024, stoppedBy: "budget", error: null,
      });
    },
  );

  it.each([0, EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT - 1])(
    "makes no ordinary request when %i bytes cannot reserve the first reply",
    async (byteBudget) => {
      const engine = new FakeEngine({ timestamps: everySecond(1) });
      const loaded = await engine.load({ byteBudget });
      expect(engine.windowCalls).toEqual([]);
      expect(engine.pageCalls).toEqual([]);
      expect(loaded).toMatchObject({
        items: [], windowItems: null, omittedItems: null, complete: false,
        calls: 0, retainedBytes: 0, stoppedBy: "budget",
      });
    },
  );

  it("reserves a full reply before continuing an ordinary read under a smaller budget", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(2), replyCap: 1 });
    engine.bytesPerReply = EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT;
    const loaded = await engine.load({ byteBudget: 2 * EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT - 1 });
    expect(engine.windowCalls).toHaveLength(1);
    expect(engine.pageCalls).toEqual([]);
    expect(loaded).toMatchObject({
      items: engine.items.slice(0, 1), windowItems: 2, omittedItems: 1, complete: false,
      calls: 1, retainedBytes: EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT, stoppedBy: "budget", error: null,
    });
  });

  it.each([1, 3])("completes an ordinary read that exactly fits %i full replies", async (replies) => {
    const engine = new FakeEngine({ timestamps: everySecond(replies), replyCap: 1 });
    engine.bytesPerReply = EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT;
    const byteBudget = replies * EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT;
    const loaded = await engine.load({ byteBudget });
    expect(engine.windowCalls).toHaveLength(1);
    expect(engine.pageCalls).toHaveLength(replies - 1);
    expect(loaded).toMatchObject({
      items: engine.items, windowItems: replies, omittedItems: 0, complete: true,
      calls: replies, retainedBytes: byteBudget, stoppedBy: null, error: null,
    });
  });

  it("stops on a failed page after the retries, keeps the items it read, and keeps the count", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(300), replyCap: 100 });
    engine.tamperPage.set(0, new Error("timeline down"));
    engine.tamperPage.set(1, new Error("timeline down"));
    engine.tamperPage.set(2, new Error("timeline down"));
    const loaded = await engine.load({ halfWidthMs: 5_000_000 });
    expect(loaded).toMatchObject({
      complete: false,
      stoppedBy: "error",
      error: "timeline down",
      windowItems: 300,
      omittedItems: 200,
      calls: EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT + 2,
      retainedBytes: 1_000,
    });
    expect(engine.sleeps).toEqual([100, 200]);
    expect(loaded.items).toHaveLength(100);
    expect(engine.pageCalls).toHaveLength(EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT + 1);
  });

  it("retries a transient failure with the unified timeline's backoff, and then completes", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(400), replyCap: 100 });
    engine.tamperWindow.set(0, new Error("one"));
    engine.tamperPage.set(0, new Error("two"));
    const loaded = await engine.load({ halfWidthMs: 5_000_000 });
    expect(engine.windowCalls).toHaveLength(2);
    expect(engine.pageCalls.map(({ offset }) => offset)).toEqual([100, 100, 200, 300]);
    expect(loaded).toMatchObject({
      complete: true, windowItems: 400, omittedItems: 0, calls: 6,
      retainedBytes: 4_000, stoppedBy: null, error: null,
    });
    expect(engine.sleeps).toEqual([100, 100]);
  });

  it("refuses a page that makes no progress instead of asking for it again", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(300), replyCap: 100 });
    engine.tamperPage.set(0, (reply) => ({ ...reply, items: [], nextOffset: reply.offset }));
    const loaded = await engine.load({ halfWidthMs: 5_000_000 });
    expect(loaded.complete).toBe(false);
    expect(loaded.stoppedBy).toBe("error");
    expect(loaded.error).toMatch(/no progress/);
    expect(engine.pageCalls).toHaveLength(1);
    expect(loaded.items).toHaveLength(100);
  });

  it("refuses a page whose nextOffset does not follow its rows", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(300), replyCap: 100 });
    engine.tamperPage.set(0, (reply) => ({ ...reply, nextOffset: reply.offset }));
    const loaded = await engine.load({ halfWidthMs: 5_000_000 });
    expect(loaded.stoppedBy).toBe("error");
    expect(loaded.error).toMatch(/no progress/);
    expect(engine.pageCalls).toHaveLength(1);
  });
});

describe("a reply for a session that is not the one asked about", () => {
  const dropped = (loaded: Awaited<ReturnType<FakeEngine["load"]>>) => {
    expect(loaded.items).toEqual([]);
    expect(loaded.windowItems).toBeNull();
    expect(loaded.omittedItems).toBeNull();
    expect(loaded.complete).toBe(false);
    expect(loaded.stoppedBy).toBe("error");
  };

  it.each([
    ["premature null before the timeline ends", 30, null],
    ["spurious next offset at the timeline end", 29, 30],
  ] as const)("drops the entire window without retrying a final page with a %s", async (_, count, nextOffset) => {
    // The 29 in-window rows occupy absolute offsets 1 through 29.
    const engine = new FakeEngine({ timestamps: [CENTER - 28_001, ...everySecond(count)], replyCap: 15 });
    engine.tamperPage.set(0, (reply) => ({ ...reply, nextOffset }));
    const loaded = await engine.load({ halfWidthMs: 28_000 });
    expect(engine.windowCalls).toHaveLength(1);
    expect(engine.pageCalls).toEqual([{ offset: 16, limit: 14 }]);
    expect(engine.sleeps).toEqual([]);
    dropped(loaded);
    expect(loaded).toMatchObject({ calls: 2, retainedBytes: 0 });
  });

  it("drops a prefix that proves the nearest 12 when the continuation is malformed", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(14), replyCap: 13 });
    engine.tamperPage.set(0, new InvalidCommandResponseError("invalid continuation"));
    const loaded = await engine.load({
      widening: { narrowHalfWidthsMs: [30_000], hasEnough: (w) => w.items.length >= 12 },
    });
    expect(engine.pageCalls).toEqual([{ offset: 13, limit: 1 }]);
    expect(engine.sleeps).toEqual([]);
    dropped(loaded);
    expect(loaded).toMatchObject({ calls: 2, error: "invalid continuation" });
  });

  it("drops a final probe whose absolute center offset changes at the same revision and total", async () => {
    const engine = new FakeEngine({ timestamps: [CENTER - 6_000, CENTER - 1, CENTER - 1, CENTER, CENTER + 2] });
    // Offset 4 still fits the outer interval but disagrees with its center offset of 3.
    engine.tamperWindow.set(1, (reply) => ({ ...reply, offset: reply.offset + 1 }));
    const loaded = await engine.load({
      limit: 1, maxCalls: 2,
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: () => false },
    });
    expect(engine.windowCalls).toHaveLength(2);
    expect(engine.pageCalls).toHaveLength(0);
    expect(loaded.calls).toBe(2);
    dropped(loaded);
  });

  it.each([
    ["entry", 0], ["record", 1], ["record", 0],
  ] as const)("checks the widened log position after %s at %i", async (kind, ordinal) => {
    const engine = new FakeEngine({ timestamps: [CENTER] });
    engine.items[0] = { ...logItem(7, CENTER), logInput: { kind, ordinal } };
    const replay: TimelineItem = { ...logItem(7, CENTER), logInput: { kind: "record", ordinal: 0 } };
    engine.tamperWindow.set(1, (reply) => ({ ...reply, items: [replay] }));
    const loaded = await engine.load({
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: () => false },
    });
    expect(engine.windowCalls).toHaveLength(2);
    if (kind === "record" && ordinal === 0) {
      expect(loaded).toMatchObject({ complete: true, items: [replay], error: null });
    } else {
      dropped(loaded);
      expect(loaded.error).toMatch(/session changed/i);
    }
  });

  const tied = itemAt(1, CENTER);
  it.each([
    ["window", 14, itemAt(1, CENTER + 6_000)],
    ["continuation", 1, itemAt(999, CENTER)],
    ["window with a changed provider", 14, { ...tied, origin: { ...tied.origin, provider: "Q" } }],
    ["continuation with a changed event ID", 1, { ...tied, origin: { ...tied.origin, eventId: 101 } }],
  ] as const)("drops a conflicting center tie in the wider %s", async (_, limit, replacement) => {
    const engine = new FakeEngine({ timestamps: [CENTER, CENTER, ...everySecond(12, -7)] });
    engine.tamperWindow.set(1, ({ startMs, endMs }) => {
      engine.items[1] = replacement;
      return engine.window(startMs, endMs, limit);
    });
    const loaded = await engine.load({
      halfWidthMs: 30_000,
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: () => false },
    });
    expect(engine.windowCalls.map(({ endMs }) => endMs - CENTER)).toEqual([5_000, 30_000]);
    expect(engine.pageCalls.map(({ offset }) => offset)).toEqual(limit === 1 ? [1] : []);
    dropped(loaded);
    expect(loaded.error).toMatch(/session changed/i);
  });

  it.each([
    ["fills the endpoint of an empty probe", CENTER + 6_000, CENTER + 5_000],
    ["excludes the last known row", CENTER + 5_000, CENTER + 31_000],
  ] as const)("drops a wider interval that %s", async (_, original, changed) => {
    const engine = new FakeEngine({ timestamps: [CENTER - 10_000, original] });
    engine.tamperWindow.set(1, ({ startMs, endMs }) => {
      engine.items[1] = itemAt(1, changed);
      return engine.window(startMs, endMs, 2);
    });
    const loaded = await engine.load({
      halfWidthMs: 30_000,
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: () => false },
    });
    expect(engine.windowCalls).toHaveLength(2);
    expect(engine.pageCalls).toHaveLength(0);
    dropped(loaded);
    expect(loaded.error).toMatch(/session changed/i);
  });

  it.each([
    ["within one window", 1, 1],
    ["across widening", 6_000, 2],
  ] as const)("drops contradictory event and log counts %s", async (_, delta, changedPage) => {
    const engine = new FakeEngine({ timestamps: [CENTER - 1, CENTER, CENTER + delta], replyCap: 1 });
    if (changedPage === 2) {
      engine.tamperPage.set(1, (reply) => ({ ...reply, eventItems: 2, logItems: 1 }));
    }
    engine.tamperPage.set(changedPage, (reply) => ({
      ...reply, eventItems: 2, logItems: 1, items: [logItem(7, CENTER + delta)],
    }));
    const loaded = await engine.load({
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: (window) => window.items.length === 3 },
    });
    dropped(loaded);
    expect(engine.pageCalls.map(({ offset }) => offset)).toEqual(delta === 1 ? [1, 2] : [1, 1]);
    expect(loaded.calls).toBe(delta === 1 ? 3 : 4);
  });

  it("drops a first continuation reporting fewer events than the window prefix", async () => {
    const engine = new FakeEngine({ timestamps: [CENTER - 1, CENTER, CENTER + 1], replyCap: 2 });
    engine.tamperPage.set(0, (reply) => ({
      ...reply, eventItems: 1, logItems: 2, items: [logItem(7, CENTER + 1)],
    }));
    const loaded = await engine.load();
    expect(engine.pageCalls).toEqual([{ offset: 2, limit: 1 }]);
    expect(loaded.calls).toBe(2);
    dropped(loaded);
  });

  it("drops widening probes whose session totals disagree at the same revision", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(2) });
    engine.tamperWindow.set(1, (reply) => ({ ...reply, totalItems: reply.totalItems + 1 }));
    const loaded = await engine.load({
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: () => false },
    });
    expect(engine.windowCalls).toHaveLength(2);
    dropped(loaded);
  });

  it("drops the read when the window reply is for another revision, and asks for nothing more", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(300), replyCap: 100 });
    engine.tamperWindow.set(0, (reply) => ({ ...reply, revision: 3 }));
    const loaded = await engine.load({ halfWidthMs: 5_000_000 });
    dropped(loaded);
    expect(loaded.error).toBe("The event-log analysis session changed while paging.");
    expect(engine.pageCalls).toEqual([]);
  });

  it("drops the read when the window reply is for another session", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(5) });
    engine.tamperWindow.set(0, (reply) => ({ ...reply, sessionId: "00000000-0000-4000-8000-0000000000ff" }));
    dropped(await engine.load());
  });

  it("drops the read when the window reply answers another window", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(5) });
    engine.tamperWindow.set(0, (reply) => ({ ...reply, endMs: reply.endMs + 1 }));
    const loaded = await engine.load();
    dropped(loaded);
    expect(loaded.error).toBe("The event-log analysis returned another window.");
  });

  it("drops everything read, including the first reply's items, when a later page is for another revision", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(300), replyCap: 100 });
    engine.tamperPage.set(0, (reply) => ({ ...reply, revision: 9 }));
    const loaded = await engine.load({ halfWidthMs: 5_000_000 });
    dropped(loaded);
    expect(loaded.error).toBe("The event-log analysis session changed while paging.");
  });

  it("drops everything read when a later page is for another offset", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(300), replyCap: 100 });
    engine.tamperPage.set(0, (reply) => ({ ...reply, offset: reply.offset + 1 }));
    const loaded = await engine.load({ halfWidthMs: 5_000_000 });
    dropped(loaded);
    expect(loaded.error).toBe("The event-log analysis returned the wrong page.");
  });

  it("drops everything read when a page returns an entry past the end of the window", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(300), replyCap: 100 });
    engine.tamperPage.set(0, (reply) => ({
      ...reply,
      items: [...reply.items.slice(0, -1), itemAt(999, CENTER + 99_000_000)],
    }));
    const loaded = await engine.load({ halfWidthMs: 5_000_000 });
    dropped(loaded);
    expect(loaded.error).toMatch(/outside the window or out of order/);
  });

  it("drops everything read when a page goes back in time", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(300), replyCap: 100 });
    engine.tamperPage.set(0, (reply) => ({
      ...reply,
      items: [itemAt(998, CENTER - 4_000_000), ...reply.items.slice(1)],
    }));
    dropped(await engine.load({ halfWidthMs: 5_000_000 }));
  });

  it("drops an initial window that exceeds the requested row limit", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(3) });
    engine.tamperWindow.set(0, ({ startMs, endMs }) => engine.window(startMs, endMs, 3));
    dropped(await engine.load({ limit: 2 }));
    expect(engine.pageCalls).toEqual([]);
  });

  it.each([
    [1, -1], // The first at-or-after slot is too early.
    [0, 0],  // A center tie is not strictly before center.
    [0, 1],  // The last before-center slot is too late.
  ] as const)("drops a sorted continuation contradicting the center count (slot %i, delta %i)", async (slot, delta) => {
    const engine = new FakeEngine({
      timestamps: [-90_000, -30_000, -10_000, -2, 2, 10_000, 30_000, 90_000].map((d) => CENTER + d),
      replyCap: 2,
    });
    engine.tamperPage.set(0, (reply) => ({
      ...reply,
      items: reply.items.map((item, i) => i === slot ? { ...item, timestampMs: CENTER + delta } : item),
    }));
    const loaded = await engine.load();
    dropped(loaded);
    expect(engine.pageCalls.map(({ offset }) => offset)).toEqual([3]);
    expect(engine.sleeps).toEqual([]);
  });

  function denseCenterEngine() {
    // The window starts at offset 1. Its 5,999 preceding rows put the center at offset 6,000.
    return new FakeEngine({
      timestamps: [
        CENTER - 90_000, ...Array<number>(4_999).fill(CENTER - 2),
        ...Array<number>(1_000).fill(CENTER - 1), ...Array<number>(13).fill(CENTER),
      ],
    });
  }

  it("drops a sorted final page that puts a preceding timestamp at the absolute center split", async () => {
    const engine = denseCenterEngine();
    engine.tamperPage.set(4, (reply) => ({
      ...reply,
      items: reply.items.map((item, i) => i === 12 ? { ...item, timestampMs: CENTER - 1 } : item),
    }));
    const loaded = await engine.load({
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: () => false },
    });
    expect(engine.pageCalls[4]?.offset).toBe(5_988);
    dropped(loaded);
    expect(loaded.error).toMatch(/session changed/i);
  });

  it("leaves the center tie incomplete when the last byte-cut page holds only 12 of its 13 rows", async () => {
    const engine = denseCenterEngine();
    engine.tamperPage.set(4, ({ offset }) => engine.page(offset, 24));
    const visible = () => true;
    const widening = detailContextWidening(visible);
    const loaded = await engine.load({ halfWidthMs: DETAIL_CONTEXT_HALF_WIDTH_MS, widening });
    expect(widening.hasEnough(loaded)).toBe(false);
    expect(rankDetailContext(loaded, visible, null).nearestProven).toBe(false);
    expect(engine.pageCalls[4]?.offset).toBe(5_988);
    expect(loaded.items.filter((item) => item.timestampMs === CENTER)).toEqual(engine.items.slice(6_000, 6_012));
    expect(loaded).toMatchObject({ calls: 6, complete: false, stoppedBy: "callLimit", error: null });
    expect(loaded.centerComplete).not.toBe(true);
  });

  it("accepts a center tie split across continuation pages at a nonzero window offset", async () => {
    const engine = new FakeEngine({
      timestamps: [-90_000, -30_000, -10_000, -2, 0, 0, 30_000, 90_000].map((d) => CENTER + d),
      replyCap: 2,
    });
    const loaded = await engine.load();
    expect(engine.pageCalls.map(({ offset }) => offset)).toEqual([3, 5]);
    expect(loaded.items).toEqual(engine.items.slice(1, 7));
    expect(loaded).toMatchObject({ complete: true, windowItems: 6, omittedItems: 0, calls: 3, error: null });
  });

  it("drops both probes if widening moves the absolute center offset", async () => {
    const engine = new FakeEngine({
      timestamps: [CENTER - 6_000, CENTER - 5_999, CENTER, CENTER + 6_000],
      replyCap: 1,
    });
    engine.tamperWindow.set(1, (reply) => ({ ...reply, windowItemsBeforeCenter: 3 }));
    const loaded = await engine.load({
      maxCalls: 2,
      widening: { narrowHalfWidthsMs: [5_000], hasEnough: () => false },
    });
    dropped(loaded);
    expect(loaded.calls).toBe(2);
  });

  it("drops a continuation whose session total contradicts the initial window", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(3), replyCap: 2 });
    const changed = new FakeEngine({ timestamps: everySecond(4) });
    engine.tamperPage.set(0, ({ offset }) => changed.page(offset, 1));
    dropped(await engine.load());
  });

  it("drops everything read when a page carries more rows than were asked for", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(1_200), replyCap: 1_000 });
    engine.tamperPage.set(0, (reply) => ({ ...reply, items: [...reply.items, ...engine.items.slice(0, 5)] }));
    const loaded = await engine.load({ halfWidthMs: 5_000_000 });
    dropped(loaded);
  });
});

describe("a read that cannot start, or that fails at once", () => {
  it("reports a failed first call as an error with an UNKNOWN count, never a count of 0", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(5) });
    for (let i = 0; i <= EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT; i += 1) {
      engine.tamperWindow.set(i, new Error("session was not found"));
    }
    const loaded = await engine.load();
    expect(loaded).toMatchObject({
      items: [],
      windowItems: null,
      omittedItems: null,
      complete: false,
      stoppedBy: "error",
      error: "session was not found",
      calls: EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT + 1,
      retainedBytes: 0,
    });
    expect(engine.sleeps).toEqual([100, 200]);
  });

  it.each([
    ["a center that is not a whole number", { centerMs: CENTER + 0.5 }],
    ["a center that is not finite", { centerMs: Number.NaN }],
    ["a center and half width that are not whole numbers but give whole bounds", { centerMs: 1_000.5, halfWidthMs: 0.5 }],
    ["a negative half width", { halfWidthMs: -1 }],
    ["a half width that is not a whole number", { halfWidthMs: 1.5 }],
    ["a window whose end is not a safe integer", { centerMs: Number.MAX_SAFE_INTEGER, halfWidthMs: 5 }],
    ["a limit of 0", { limit: 0 }],
    ["a limit past what a call can return", { limit: 1_001 }],
    ["a limit that is not a whole number", { limit: 2.5 }],
    ["no call allowed", { maxCalls: 0 }],
  ])("returns an error and makes no call for %s", async (_why, overrides) => {
    const engine = new FakeEngine({ timestamps: everySecond(5) });
    const loaded = await engine.load(overrides);
    expect(loaded.error).not.toBeNull();
    expect(loaded.windowItems).toBeNull();
    expect(loaded.complete).toBe(false);
    expect(engine.windowCalls).toEqual([]);
    expect(engine.pageCalls).toEqual([]);
  });
});

describe("a read the caller has moved on from", () => {
  it("throws as cancelled, with no call, when already cancelled", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(5) });
    await expect(engine.load({ isCancelled: () => true })).rejects.toBeInstanceOf(CorrelationLoadCancelled);
    expect(engine.windowCalls).toEqual([]);
  });

  it("makes no further call once cancelled between pages", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(500), replyCap: 100 });
    let cancelled = false;
    const deps = engine.deps();
    const pageQuery = deps.queryTimelinePage;
    deps.queryTimelinePage = async (...args) => {
      const reply = await pageQuery(...args);
      cancelled = true;
      return reply;
    };
    await expect(
      engine.load({ halfWidthMs: 5_000_000, isCancelled: () => cancelled, deps }),
    ).rejects.toBeInstanceOf(CorrelationLoadCancelled);
    expect(engine.pageCalls).toHaveLength(1);
  });

  it("never returns a window whose last reply arrived after the caller moved on", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(5) });
    let cancelled = false;
    const deps = engine.deps();
    const windowQuery = deps.queryWindow;
    deps.queryWindow = async (...args) => {
      const reply = await windowQuery(...args);
      cancelled = true;
      return reply;
    };
    await expect(engine.load({ isCancelled: () => cancelled, deps })).rejects.toBeInstanceOf(
      CorrelationLoadCancelled,
    );
  });

  it("throws as cancelled, and does not report it, when the session was closed by the caller's own supersession", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(300), replyCap: 100 });
    let cancelled = false;
    const deps = engine.deps();
    deps.queryTimelinePage = async () => {
      cancelled = true;
      throw new Error("event-log analysis session was not found");
    };
    await expect(
      engine.load({ halfWidthMs: 5_000_000, isCancelled: () => cancelled, deps }),
    ).rejects.toBeInstanceOf(CorrelationLoadCancelled);
  });

  it("throws as cancelled rather than returning a result that finished after the caller moved on", async () => {
    const engine = new FakeEngine({ timestamps: everySecond(300), replyCap: 100 });
    let cancelled = false;
    const deps = engine.deps();
    const pageQuery = deps.queryTimelinePage;
    let pages = 0;
    deps.queryTimelinePage = async (...args) => {
      pages += 1;
      if (pages === 2) cancelled = true;
      return pageQuery(...args);
    };
    await expect(
      engine.load({ halfWidthMs: 5_000_000, isCancelled: () => cancelled, deps }),
    ).rejects.toBeInstanceOf(CorrelationLoadCancelled);
  });
});
