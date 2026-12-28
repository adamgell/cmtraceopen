/**
 * Routing a previous-period comparison through the Event Logs store.
 *
 * The comparison streams events over the same Tauri events as an ordinary load, so the store must
 * tell them apart by request ID. These tests pin the contract the spec demands: no comparison event
 * reaches `records`, and through it the grid, the diagnosis and the analysis session, which are all
 * derived from `records`.
 *
 * What each assertion proves differs. The assertions on `records` guard that a comparison never
 * shares a request ID with a load: the load's own gates already drop a foreign ID, so they cannot
 * fail from a change to the routing branch alone. The settling assertions, where the comparison
 * reaches `complete` with the counts it was streamed, are what prove the branch routes. Leakage is
 * made possible on purpose, with a real load reading the same channel while comparison batches
 * arrive.
 *
 * The live anchor is the earliest instant a compared channel's current read was issued, so the
 * tests that assert an exact window freeze `Date` and take that instant from a real load. The
 * store's own settling grace is measured on `Date`, and a frozen clock would never let it elapse,
 * so a load on a frozen clock is run with `withClockRunning`, which moves the clock along only
 * after the work (and with it every stamp taken on its first step) has started.
 *
 * The Tauri bridge is mocked because the store imports it at module scope.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  beginLiveComparison,
  cancelComparison,
  comparisonProjection,
  compareLoadedFiles,
  countCurrentPeriod,
  getComparisonState,
  isComparisonRequestId,
  useComparisonStore,
  type ComparisonOutcome,
} from "./evtx-comparison";
import { buildComparisonPresentation } from "./evtx-chart-comparison";
import { DEFAULT_QUICK_FILTER, selectVisibleRecords } from "./evtx-filter";
import { buildGroupSummaries, classifyChannelReads } from "./evtx-group-summaries";
import type { EvtxChannelInfo, EvtxLevel, EvtxRecord } from "./types";

/** The test types carry no Node globals; this is the one Node API the file touches. */
declare const process: {
  on(event: "unhandledRejection", listener: (reason: unknown) => void): void;
  off(event: "unhandledRejection", listener: (reason: unknown) => void): void;
};

const invoke = vi.hoisted(() => vi.fn());

const listeners = vi.hoisted(() => new Map<string, (event: { payload: unknown }) => void>());
vi.mock("@tauri-apps/api/core", () => ({ invoke }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn((name: string, handler: (event: { payload: unknown }) => void) => {
    listeners.set(name, handler);
    return Promise.resolve(() => {});
  }),
}));

const { cancelActiveLoad, comparePreviousPeriod, comparisonVisibility, groupedLoadReads, useEvtxStore } =
  await import("./evtx-store");

const ALL_LEVELS: EvtxLevel[] = ["Critical", "Error", "Warning", "Information", "Verbose"];
const ANCHOR = Date.parse("2026-08-10T12:00:00.000Z");
const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;
/** The previous 24 h is [2026-08-08T12:00:00.000Z, 2026-08-09T11:59:59.999Z]. */
const PRIOR_FROM = ANCHOR - 2 * DAY;
const PRIOR_TO = ANCHOR - DAY - 1;
const PRIOR_WINDOW_JSON =
  '{"kind":"between","from":"2026-08-08T12:00:00.000Z","to":"2026-08-09T11:59:59.9999999Z"}';

interface QueryArgs {
  channels: string[];
  maxEvents: number | null;
  filter: Record<string, unknown>;
  requestId: string;
  machine?: string;
}

interface PendingQuery {
  name: string;
  args: QueryArgs;
  resolve(value: unknown): void;
  reject(reason: unknown): void;
}

let queries: PendingQuery[] = [];

function installBridge(): void {
  queries = [];
  invoke.mockReset();
  invoke.mockImplementation((name: string, rawArgs: unknown) => {
    if (name === "evtx_query_channels" || name === "evtx_query_remote_channels") {
      return new Promise((resolve, reject) =>
        queries.push({ name, args: rawArgs as QueryArgs, resolve, reject })
      );
    }
    return Promise.resolve(undefined);
  });
}

/** Lets a test Clear a channel through the real store action. */
function answerClear(): void {
  const base = invoke.getMockImplementation();
  invoke.mockImplementation((name: string, rawArgs: unknown) =>
    name === "evtx_clear_channel"
      ? Promise.resolve({
          channel: (rawArgs as { channel: string }).channel,
          result: { status: "cleared" },
        })
      : base
        ? base(name, rawArgs)
        : Promise.resolve(undefined)
  );
}

function comparisonQueries(): PendingQuery[] {
  return queries.filter((query) => isComparisonRequestId(query.args.requestId));
}

/** Lets the callbacks of replies that were just resolved, or rejected, run. */
function nextTick(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

/**
 * Fails when `run` is still waiting after a moment, instead of leaving a test to its timeout. A
 * cancelled comparison hands the call back without its reads having replied.
 */
async function expectReturned(run: Promise<void>): Promise<void> {
  const outcome = await Promise.race([
    run.then(() => "returned"),
    new Promise<string>((resolve) => setTimeout(() => resolve("still waiting"), 200)),
  ]);
  expect(outcome).toBe("returned");
}

function cancelCalls(): string[] {
  return invoke.mock.calls
    .filter((call) => call[0] === "evtx_cancel_channel_query")
    .map((call) => (call[1] as { requestId: string }).requestId);
}

function queryCommandCalls(): number {
  return invoke.mock.calls.filter(
    (call) => call[0] === "evtx_query_channels" || call[0] === "evtx_query_remote_channels"
  ).length;
}

function reply(totalRecords: number, overrides: Record<string, unknown> = {}) {
  return {
    records: [],
    channels: [],
    totalRecords,
    parseErrors: 0,
    errorMessages: [],
    coverageGaps: [],
    ...overrides,
  };
}

let nextRecord = 1;
function record(channel: string, overrides: Partial<EvtxRecord> = {}): EvtxRecord {
  const id = nextRecord++;
  return {
    id,
    eventRecordId: id,
    timestamp: "2026-08-10T11:00:00.000Z",
    timestampEpoch: ANCHOR - HOUR,
    provider: "Main-Provider",
    channel,
    eventId: 1,
    level: "Information",
    computer: "HOST",
    message: "m",
    eventData: [],
    rawXml: "<Event/>",
    sourceLabel: "Live",
    mapped: [],
    ...overrides,
  };
}

/** An event of the previous period, distinguishable from every event of the main load. */
function priorEvent(channel: string, overrides: Partial<EvtxRecord> = {}): EvtxRecord {
  return record(channel, {
    timestampEpoch: PRIOR_FROM + HOUR,
    provider: "Compare-Provider",
    eventId: 4000,
    level: "Error",
    ...overrides,
  });
}

function deliver(channel: string, sequence: number, records: EvtxRecord[], requestId: string) {
  const name = isComparisonRequestId(requestId) ? "evtx-comparison-record-batch" : "evtx-record-batch";
  listeners.get(name)?.({ payload: { requestId, channel, sequence, records } });
}

function complete(channel: string, sequenceCount: number, totalRecords: number, requestId: string) {
  listeners.get("evtx-record-stream-complete")?.({
    payload: { requestId, channel, sequenceCount, totalRecords },
  });
}

function progress(channel: string, fetched: number, requestId: string) {
  listeners.get("evtx-query-progress")?.({ payload: { requestId, channel, fetched } });
}

/** Ends the load that `loadAndCompareSystem` started: its end-of-stream marker, then its reply. */
function finishMainLoad(mainQuery: PendingQuery, total = 0): void {
  complete("System", total > 0 ? 1 : 0, total, mainQuery.args.requestId);
  mainQuery.resolve(reply(total, { channels: [liveInfo("System")] }));
}

function liveInfo(name: string): EvtxChannelInfo {
  return { name, eventCount: 0, sourceType: "live", enabledState: "enabled" };
}

const LIVE_CHANNELS = ["System", "Application", "Security"];

/**
 * Moves a frozen `Date` forward. The store measures its own settling grace on `Date`, so a load
 * run on a frozen clock would wait for ever unless the clock is moved past it. A no-op on the
 * real clock.
 */
function advanceFrozenClock(ms: number): void {
  if (vi.isFakeTimers()) vi.setSystemTime(Date.now() + ms);
}

/**
 * Awaits `work` while a frozen clock is moved along. The work has already started when this is
 * called, so anything it stamped on its first step was stamped before the clock moved.
 */
async function withClockRunning<T>(work: Promise<T>): Promise<T> {
  const timer = setInterval(() => advanceFrozenClock(50), 10);
  try {
    return await work;
  } finally {
    clearInterval(timer);
  }
}

/** A reply whose records travelled as batches, with its end-of-stream marker delivered first. */
function streamedReply(args: QueryArgs, rows: EvtxRecord[], coverageGaps: unknown[] = []) {
  const channelName = args.channels[0];
  if (rows.length > 0) deliver(channelName, 0, rows, args.requestId);
  complete(channelName, rows.length > 0 ? 1 : 0, rows.length, args.requestId);
  return reply(rows.length, {
    channels: [{ name: channelName, eventCount: rows.length, sourceType: "live" as const }],
    coverageGaps,
  });
}

/**
 * Runs a real load of `names` against empty replies, the way an operator's Load does. This is the
 * only way a channel gets its read time, so every test that needs a loaded channel goes through it.
 */
async function loadLive(names: string[], replyAt?: number): Promise<void> {
  const previous = invoke.getMockImplementation();
  if (!previous) throw new Error("Expected the Tauri mock bridge before loading channels");
  invoke.mockImplementation(async (name, args) => {
    if (name !== "evtx_query_channels" && name !== "evtx_query_remote_channels") return previous(name, args);
    if (replyAt !== undefined) vi.setSystemTime(replyAt);
    return streamedReply(args, []);
  });
  try {
    await withClockRunning(useEvtxStore.getState().queryChannels(names));
  } finally {
    invoke.mockImplementation(previous);
  }
}

/** Runs a real load with `Date` frozen at `epoch`, which is therefore when each channel was read. */
async function loadLiveAt(names: string[], epoch: number): Promise<void> {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(epoch);
  await loadLive(names);
  vi.setSystemTime(epoch);
}

/**
 * A live view as a load leaves it: a real load of System, Application and Security, then the
 * criteria and selection a test starts from, with `overrides` on top.
 */
async function resetStore(overrides: Record<string, unknown> = {}) {
  cancelComparison();
  useEvtxStore.getState().reset();
  useEvtxStore.setState({
    sourceMode: "live",
    channels: LIVE_CHANNELS.map(liveInfo),
    selectedChannels: new Set(LIVE_CHANNELS),
    remoteMachine: null,
    timeWindow: "24h",
  });
  // Tests that use the real clock still need all fixture channels issued at one instant.
  const frozen = vi.isFakeTimers();
  if (!frozen) vi.useFakeTimers({ toFake: ["Date"] });
  try {
    await loadLive(LIVE_CHANNELS);
  } finally {
    if (!frozen) vi.useRealTimers();
  }
  useEvtxStore.setState({
    records: [],
    channels: [liveInfo("System"), liveInfo("Application")],
    coverageGaps: [],
    coverageDetails: [],
    tailCoverageGaps: [],
    sourceManifest: null,
    sourcePaths: [],
    loadedChannels: new Set(["System", "Application"]),
    selectedChannels: new Set(["System", "Application"]),
    remoteMachine: null,
    sourceMode: "live",
    isLoading: false,
    loadingChannel: null,
    loadingProgress: null,
    loadError: null,
    timeWindow: "24h",
    filterLevels: new Set<EvtxLevel>(ALL_LEVELS),
    filterEventIds: "",
    filterSearch: "",
    quickFilter: DEFAULT_QUICK_FILTER,
    selectedRecordId: null,
    ...overrides,
  });
  // The load that set the view up is not part of what a test observes of the bridge.
  invoke.mockClear();
}

function settled(): ComparisonOutcome {
  const state = getComparisonState();
  if (state.phase !== "settled") throw new Error(`expected a settled comparison, got ${state.phase}`);
  return state.outcome;
}

/** Freezes `Date` at the anchor and loads, so each channel was read exactly at the anchor. */
async function freezeClockAtAnchor(): Promise<void> {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(ANCHOR);
  await resetStore();
  vi.setSystemTime(ANCHOR);
}

beforeEach(async () => {
  installBridge();
  await resetStore();
});

// A test that leaves a comparison running must not have the next test's setup stop it.
afterEach(() => {
  cancelComparison();
  vi.useRealTimers();
});

function startComparison(): Promise<void> {
  return comparePreviousPeriod(ANCHOR);
}

describe("routing comparison batches", () => {
  const sharedVisibility = {
    timeRange: null,
    scopeRecords: null,
    selectedChannels: new Set(["System"]),
    filterLevels: new Set<EvtxLevel>(ALL_LEVELS),
    filterEventIds: "",
    filterSearch: "",
    quickFilter: DEFAULT_QUICK_FILTER,
  };

  it.each(["search", "quick"] as const)("projects named fields outside visible columns for %s", (mode) => {
    const query = "source:Live computer:HOST -data.User:blocked";
    const projection = comparisonProjection({
      ...sharedVisibility,
      filterSearch: mode === "search" ? query : "",
      quickFilter: { ...DEFAULT_QUICK_FILTER, mode: "fieldQuery", scope: "visibleColumns", query: mode === "quick" ? query : "" },
      visibleColumns: ["provider"],
    });
    expect([...projection.fields].sort()).toEqual(["computer", "sourceLabel"]);
    expect(projection).toMatchObject({ eventDataNames: ["user"], eventData: false, allMapped: false });
  });

  it("keeps sparse rows missing a negated field and excludes matching named values", () => {
    const core = { timestampEpoch: ANCHOR, provider: "P", channel: "System", level: "Error" as const, eventId: 42 };
    const blocked = { ...core, eventData: [{ name: "User", value: "blocked" }] };
    const other = { ...core, eventData: [{ name: "Other", value: "blocked" }] };
    expect(selectVisibleRecords({ ...sharedVisibility, filterSearch: "-data.user:blocked", records: [core, blocked, other] }))
      .toEqual([core, other]);
  });

  it("matches mixed all-column and named data without treating unnamed values as named", () => {
    const visibility = {
      ...sharedVisibility,
      quickFilter: { ...DEFAULT_QUICK_FILTER, mode: "fieldQuery" as const, scope: "allColumns" as const, query: "-data.User:blocked needle" },
    };
    const core = { timestampEpoch: ANCHOR, provider: "P", channel: "System", level: "Error" as const, eventId: 42 };
    const unnamed = { value: "blocked needle" };
    const allowed = { ...core, eventData: [unnamed, { name: "User", value: "allowed" }] };
    const blocked = { ...core, eventData: [unnamed, { name: "User", value: "blocked" }] };
    expect(selectVisibleRecords({ ...visibility, records: [allowed, blocked] })).toEqual([allowed]);
    expect(comparisonProjection(visibility)).toMatchObject({ eventData: true, eventDataNames: ["user"], allMapped: true });
  });

  it("keeps a negated header-only OR query on the count projection", () => {
    expect(comparisonProjection({
      ...sharedVisibility,
      filterSearch: "-provider:Noise OR id:42",
      quickFilter: { ...DEFAULT_QUICK_FILTER, mode: "fieldQuery", query: "channel:System OR level:error" },
    })).toStrictEqual({ fields: [], mappedProperties: [], allMapped: false, eventData: false });
  });

  it("projects only valid visible insertion positions once alongside fixed and mapped fields", () => {
    expect(comparisonProjection({
      ...sharedVisibility,
      quickFilter: { ...DEFAULT_QUICK_FILTER, query: "target", scope: "visibleColumns" },
      visibleColumns: ["computer", "string:3", "mapped:RemoteHost", "string:3", "string:10", "string:0", "string:11"],
    })).toStrictEqual({
      fields: ["computer"],
      mappedProperties: ["RemoteHost"],
      insertionPositions: [3, 10],
      allMapped: false,
      eventData: false,
    });
  });

  it("projects all insertion positions when visible columns are unspecified", () => {
    expect(comparisonProjection({
      ...sharedVisibility,
      quickFilter: { ...DEFAULT_QUICK_FILTER, query: "target", scope: "visibleColumns" },
    })).toMatchObject({
      insertionPositions: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
      allMapped: true,
      eventData: false,
    });
  });

  it("omits insertion positions for blank and event ID quick filters", () => {
    for (const quickFilter of [
      { ...DEFAULT_QUICK_FILTER, query: "  " },
      { ...DEFAULT_QUICK_FILTER, query: "42", mode: "eventIds" as const },
    ]) {
      expect(comparisonProjection({ ...sharedVisibility, quickFilter, visibleColumns: ["string:3"] }))
        .toStrictEqual({ fields: [], mappedProperties: [], allMapped: false, eventData: false });
    }
  });

  it("rejects a remote comparison batch from before a webview reload", async () => {
    const originalListeners = new Map(listeners);
    const input = {
      window: "24h" as const,
      anchorEpoch: ANCHOR,
      channels: ["System"],
      visibility: sharedVisibility,
      notes: [],
      hasTailForComparedChannels: false,
      currentPeriodGaps: [],
      currentPeriodHoleChannels: [],
      cancelQuery: vi.fn(),
    };
    vi.resetModules();
    const previous = await import("./evtx-comparison");
    const remote = previous.beginLiveComparison({ ...input, remote: true });
    vi.resetModules();
    const current = await import("./evtx-comparison");
    try {
      await import("./evtx-store");
      const local = current.beginLiveComparison({ ...input, remote: false });
      if (!remote || !local) throw new Error("expected both comparisons to start");
      expect.soft(local.requestId).not.toBe(remote.requestId);
      deliver("System", 0, [priorEvent("System", { computer: "REMOTE" })], remote.requestId);
      deliver("System", 0, [priorEvent("System", { level: "Information" })], local.requestId);
      complete("System", 1, 1, local.requestId);
      local.replied("System", reply(1));
      const state = current.getComparisonState();
      if (state.phase !== "settled" || state.outcome.status !== "complete") {
        throw new Error("expected a complete local comparison");
      }
      expect(state.outcome.result.counts.levels).toMatchObject({ Error: 0, Information: 1 });
    } finally {
      previous.cancelComparison();
      current.cancelComparison();
      listeners.clear();
      for (const [name, handler] of originalListeners) listeners.set(name, handler);
    }
  });

  /** A load reading System, and a comparison reading the same channel at the same time. */
  async function loadAndCompareSystem() {
    await resetStore({ selectedChannels: new Set(["System"]), loadedChannels: new Set<string>() });
    const load = useEvtxStore.getState().queryChannels(["System"], 100);
    await vi.waitFor(() => expect(queries).toHaveLength(1));
    const mainQuery = queries[0];

    const session = beginLiveComparison({
      window: "24h",
      anchorEpoch: ANCHOR,
      remote: false,
      notes: [],
      hasTailForComparedChannels: false,
      currentPeriodGaps: [],
      currentPeriodHoleChannels: [],
      channels: ["System"],
      visibility: sharedVisibility,
      cancelQuery: vi.fn(),
    });
    if (!session) throw new Error("expected the comparison to start");
    return { load, mainQuery, session };
  }

  it("aggregates a comparison's events and keeps them out of the load reading the same channel", async () => {
    const { load, mainQuery, session } = await loadAndCompareSystem();
    const mainRequestId = mainQuery.args.requestId;
    expect(session.requestId).not.toBe(mainRequestId);

    const mainRows = [record("System"), record("System")];

    // Interleaved the way the backend interleaves two concurrent requests on one channel.
    deliver("System", 0, mainRows, mainRequestId);
    deliver("System", 0, [priorEvent("System"), priorEvent("System", { level: "Warning" })], session.requestId);
    progress("System", 3, session.requestId);
    deliver("System", 1, [priorEvent("System", { eventId: 4001 })], session.requestId);
    complete("System", 1, 2, mainRequestId);
    complete("System", 2, 3, session.requestId);
    session.replied("System", reply(3));

    // The comparison counted exactly what was streamed to it.
    const outcome = settled();
    expect(outcome.status).toBe("complete");
    if (outcome.status !== "complete") return;
    expect(outcome.result.counts.total).toBe(3);
    expect(outcome.result.counts.levels).toMatchObject({ Error: 2, Warning: 1 });
    expect(outcome.result.counts.distinctEvents.size).toBe(2);

    // The load neither merged those events nor took their progress as its own.
    expect(useEvtxStore.getState().loadingProgress).not.toBe(3);
    mainQuery.resolve(reply(2, { channels: [liveInfo("System")] }));
    await load;

    const state = useEvtxStore.getState();
    expect(state.records.map((r) => r.eventRecordId)).toEqual(
      mainRows.map((r) => r.eventRecordId)
    );
    expect(state.records.every((r) => r.provider === "Main-Provider")).toBe(true);
    expect(state.coverageGaps).toEqual([]);
    expect(state.loadError).toBeNull();
    expect(state.loadedChannels.has("System")).toBe(true);

    // The grid, the diagnosis and the analysis session are all built from these records.
    const visible = selectVisibleRecords({
      records: state.records,
      timeRange: state.timeRange,
      scopeRecords: state.recordScope?.records ?? null,
      selectedChannels: state.selectedChannels,
      filterLevels: state.filterLevels,
      filterEventIds: "",
      filterSearch: "",
    });
    expect(visible.map((r) => r.provider)).toEqual(["Main-Provider", "Main-Provider"]);
  });

  it("never touches the store, so nothing derived from it can change, while a comparison streams", async () => {
    const { load, mainQuery, session } = await loadAndCompareSystem();
    const notifications = vi.fn();
    const unsubscribe = useEvtxStore.subscribe(notifications);

    deliver("System", 0, [priorEvent("System")], session.requestId);
    progress("System", 1, session.requestId);
    complete("System", 1, 1, session.requestId);
    session.replied("System", reply(1));
    expect(settled().status).toBe("complete");

    // Let any publication the store queued for a microtask run before looking.
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(notifications).not.toHaveBeenCalled();
    unsubscribe();

    // Nor does anything wait in the load's own stream to be merged when the load finishes.
    finishMainLoad(mainQuery);
    await load;
    expect(useEvtxStore.getState().records).toEqual([]);
  });

  it("drops the late batches of a cancelled comparison without touching a load on the same channel", async () => {
    const { load, mainQuery, session } = await loadAndCompareSystem();
    cancelComparison();

    deliver("System", 0, [priorEvent("System"), priorEvent("System")], session.requestId);
    complete("System", 1, 2, session.requestId);
    session.replied("System", reply(2));
    finishMainLoad(mainQuery);
    await load;

    expect(useEvtxStore.getState().records).toEqual([]);
    expect(getComparisonState()).toEqual({ phase: "idle" });
  });

  it("leaves a load's own progress alone when it is the comparison that reports progress", async () => {
    const { load, mainQuery, session } = await loadAndCompareSystem();
    progress("System", 7, mainQuery.args.requestId);
    expect(useEvtxStore.getState().loadingProgress).toBe(7);

    progress("System", 9_999, session.requestId);

    expect(useEvtxStore.getState().loadingProgress).toBe(7);
    finishMainLoad(mainQuery);
    await load;
  });
});

describe("comparing a live source with its previous period", () => {
  beforeEach(freezeClockAtAnchor);

  it("queries every loaded selected channel under one comparison request ID, bounded to the previous period", async () => {
    void startComparison();
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));

    const sent = comparisonQueries();
    expect(sent.map((query) => query.name)).toEqual(["evtx_query_channels", "evtx_query_channels"]);
    expect(sent.map((query) => query.args.channels).sort()).toEqual([["Application"], ["System"]]);
    expect(new Set(sent.map((query) => query.args.requestId)).size).toBe(1);
    expect(isComparisonRequestId(sent[0].args.requestId)).toBe(true);
    for (const query of sent) {
      expect(query.args.maxEvents).toBeNull();
      expect(query.args).toHaveProperty("comparisonProjection", {
        fields: [],
        mappedProperties: [],
        allMapped: false,
        eventData: false,
      });
      // The exact wire shape Rust's TimeWindow::Between reads, both bounds present and inclusive.
      expect(JSON.stringify(query.args.filter.time)).toBe(PRIOR_WINDOW_JSON);
    }
  });

  it("keeps the ordinary load's window in the shape it always had", async () => {
    await resetStore({ loadedChannels: new Set<string>() });
    void useEvtxStore.getState().queryChannels(["System"]);
    await vi.waitFor(() => expect(queries).toHaveLength(1));
    expect(queries[0].args).not.toHaveProperty("comparisonProjection");
    expect(JSON.stringify(queries[0].args.filter.time)).toBe(
      '{"kind":"last","milliseconds":86400000}'
    );
  });

  it("projects only the visible quick-filter fields and reads their separate batches", async () => {
    await resetStore({
      selectedChannels: new Set(["System"]),
      quickFilter: { ...DEFAULT_QUICK_FILTER, query: "lab target", scope: "visibleColumns" },
      columnConfig: { order: ["computer", "mapped:RemoteHost", "links"], widths: {} },
    });
    const before = useEvtxStore.getState().records;
    const run = startComparison();
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(1));
    const query = comparisonQueries()[0];
    const { requestId } = query.args;
    expect(query.args).toHaveProperty("comparisonProjection", {
      fields: ["computer"],
      mappedProperties: ["RemoteHost"],
      allMapped: false,
      eventData: false,
    });

    const onBatch = listeners.get("evtx-comparison-record-batch");
    if (!onBatch) throw new Error("Expected the comparison batch listener");
    const core = {
      timestampEpoch: PRIOR_FROM,
      level: "Error",
      eventId: 42,
      provider: "Test Provider",
      channel: "System",
      computer: "fixture-computer",
    };
    onBatch({
      payload: {
        requestId,
        channel: "System",
        sequence: 0,
        records: [
          { ...core, mapped: [{ property: "RemoteHost", text: "lab target", complete: true }] },
          { ...core, mapped: [{ property: "RemoteHost", text: "lab target", complete: false }] },
        ],
      },
    });
    complete("System", 1, 2, requestId);
    query.resolve(reply(2));
    await run;
    expect(settled()).toMatchObject({ status: "complete", result: { counts: { total: 1 } } });
    expect(useEvtxStore.getState().records).toBe(before);
  });

  it("requests the description for a message search", async () => {
    await resetStore({ filterSearch: "timeout" });
    void startComparison();
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
    expect(comparisonQueries()[0].args).toHaveProperty("comparisonProjection", {
      fields: ["message"],
      mappedProperties: [],
      allMapped: false,
      eventData: false,
    });

  });

  it("requests event values for all-column quick search", async () => {
    await resetStore({
      quickFilter: { ...DEFAULT_QUICK_FILTER, query: "timeout", scope: "allColumns" },
    });
    void startComparison();
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
    expect(comparisonQueries()[0].args).toHaveProperty("comparisonProjection", {
      fields: expect.arrayContaining(["timestamp", "recordId", "computer", "message"]),
      mappedProperties: [],
      insertionPositions: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
      allMapped: true,
      eventData: true,
    });
    expect(comparisonQueries()[0].args).not.toHaveProperty(
      "comparisonProjection.fields", expect.arrayContaining(["links"]),
    );
  });

  it("completes from the streamed batches and publishes once, with no store updates and no retained records", async () => {
    const before = useEvtxStore.getState().records;
    const notifications = vi.fn();
    const unsubscribe = useEvtxStore.subscribe(notifications);
    const published = vi.fn();

    const run = startComparison();
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
    const [first, second] = comparisonQueries();
    const requestId = first.args.requestId;
    const systemQuery = first.args.channels[0] === "System" ? first : second;
    const applicationQuery = systemQuery === first ? second : first;
    expect(getComparisonState()).toMatchObject({ phase: "running", requestId });

    const stopWatching = useComparisonStore.subscribe(published);

    deliver("System", 0, [priorEvent("System"), priorEvent("System")], requestId);
    deliver("Application", 0, [priorEvent("Application", { level: "Warning", eventId: 4001 })], requestId);
    complete("System", 1, 2, requestId);
    complete("Application", 1, 1, requestId);
    systemQuery.resolve(reply(2));
    applicationQuery.resolve(reply(1));
    await run;
    stopWatching();
    unsubscribe();

    expect(published).toHaveBeenCalledTimes(1);
    const outcome = settled();
    expect(outcome.status).toBe("complete");
    if (outcome.status !== "complete") return;
    expect(outcome.result.mode).toBe("live");
    expect(outcome.result.counts.total).toBe(3);
    expect(Object.fromEntries(outcome.result.counts.channels)).toEqual({ System: 2, Application: 1 });
    expect(outcome.result.prior.from).toBe("2026-08-08T12:00:00.000Z");

    expect(notifications).not.toHaveBeenCalled();
    expect(useEvtxStore.getState().records).toBe(before);
    expect(cancelCalls()).toEqual([]);
  });

  it("pushes the view's own criteria into the query and replaces only the window", async () => {
    await resetStore({
      filterLevels: new Set<EvtxLevel>(["Critical", "Error"]),
      filterEventIds: "4624, 100-200",
    });
    void startComparison();
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));

    const filter = comparisonQueries()[0].args.filter;
    expect(filter.levels).toEqual([1, 2]);
    expect(filter.eventIdMode).toBe("include");
    expect(filter.eventIds).toEqual([
      { kind: "single", id: 4624 },
      { kind: "range", low: 100, high: 200 },
    ]);
    expect(JSON.stringify(filter.time)).toBe(PRIOR_WINDOW_JSON);
  });

  it("uses the remote command, with the machine, for a remote source", async () => {
    await resetStore({ remoteMachine: "SRV01" });
    void startComparison();
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));

    for (const query of comparisonQueries()) {
      expect(query.name).toBe("evtx_query_remote_channels");
      expect(query.args.machine).toBe("SRV01");
      expect(JSON.stringify(query.args.filter.time)).toBe(PRIOR_WINDOW_JSON);
    }
  });

  it("reads only the channels that are both selected and loaded", async () => {
    await resetStore({
      selectedChannels: new Set(["System", "Security"]),
      loadedChannels: new Set(["System", "Application"]),
    });
    void startComparison();
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(1));
    expect(comparisonQueries().map((query) => query.args.channels)).toEqual([["System"]]);
  });

  it("returns only once the comparison has settled, which waits out a straggling batch", async () => {
    const run = startComparison();
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
    let returned = false;
    void run.then(() => {
      returned = true;
    });

    // Every query has replied, each reporting an event that no batch has delivered: the channels
    // wait for it, and the call waits for them.
    comparisonQueries().forEach((query) => query.resolve(reply(1)));
    await nextTick();
    expect(returned).toBe(false);
    expect(getComparisonState().phase).toBe("running");

    await run;
    expect(returned).toBe(true);
    expect(getComparisonState().phase).toBe("settled");
  });

  it("lists a channel whose query was rejected as unread instead of counting it as 0", async () => {
    const run = startComparison();
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
    const [first, second] = comparisonQueries();
    const requestId = first.args.requestId;
    const [systemQuery, applicationQuery] =
      first.args.channels[0] === "System" ? [first, second] : [second, first];

    deliver("System", 0, [priorEvent("System")], requestId);
    complete("System", 1, 1, requestId);
    systemQuery.resolve(reply(1));
    applicationQuery.reject(new Error("Access is denied."));
    await run;

    const outcome = settled();
    expect(outcome.status).toBe("partial");
    if (outcome.status !== "partial") return;
    expect(outcome.result.unreadChannels).toEqual(["Application"]);
    expect(outcome.result.counts.channels.has("Application")).toBe(false);
    expect(outcome.result.gaps).toEqual(["Application: Access is denied."]);
  });
});

const transientChanges: Array<[string, () => void]> = [
  ["the transient time range", () => {
    expect(useEvtxStore.getState().setTimeRange({ startMs: ANCHOR - HOUR, endMs: ANCHOR })).toBe(true);
  }],
  ["the transient record scope", () => {
    const selected = record("System");
    useEvtxStore.setState({ records: [selected, record("Application")] });
    expect(useEvtxStore.getState().setRecordScope({
      kind: "finding", title: "A finding", records: new Set([selected]),
      counts: { notLoaded: 0, noUsableIdentity: 0, ambiguous: 0, bounded: false },
    })).toBe(true);
  }],
];

describe("when a comparison cannot be made", () => {
  function expectUnavailable(reason: string) {
    expect(getComparisonState()).toMatchObject({
      phase: "settled",
      outcome: { status: "unavailable", reason },
    });
    expect(queryCommandCalls()).toBe(0);
  }

  it.each(transientChanges)("does not compare the full window under %s", async (_name, apply) => {
    apply();
    const run = startComparison();
    expectUnavailable("notReady");
    expect(invoke).not.toHaveBeenCalledWith("evtx_register_channel_query", expect.anything());
    await run;
    useEvtxStore.getState().clearTransientCriteria();
    expect(getComparisonState()).toEqual({ phase: "idle" });
  });

  it("says so while the source is loading", async () => {
    await resetStore({ isLoading: true });
    await comparePreviousPeriod(ANCHOR);
    expectUnavailable("notReady");
    expect(settled()).toMatchObject({ detail: "Events are still loading." });
  });

  it("says so when no source is open", async () => {
    await resetStore({ sourceMode: null });
    await comparePreviousPeriod(ANCHOR);
    expectUnavailable("notReady");
    expect(settled()).toMatchObject({ detail: "No source is open." });
  });

  it("says so when the event ID filter is not valid, as the load itself reads nothing then", async () => {
    await resetStore({ filterEventIds: "not-an-id" });
    await comparePreviousPeriod(ANCHOR);
    expectUnavailable("notReady");
    expect(settled()).toMatchObject({ detail: "The event ID filter is not valid." });
  });

  it("says All time has no previous period, in either mode", async () => {
    await resetStore({ timeWindow: "all" });
    await comparePreviousPeriod(ANCHOR);
    expectUnavailable("allTime");

    await resetStore({ timeWindow: "all", sourceMode: "files", records: [] });
    await comparePreviousPeriod(ANCHOR);
    expectUnavailable("allTime");
  });

  it("says so when none of the selected channels is loaded", async () => {
    await resetStore({ loadedChannels: new Set<string>() });
    await comparePreviousPeriod(ANCHOR);
    expectUnavailable("noChannels");
  });
});

const AUTO_LOAD_MAX_EVENTS = 2_000;
const CAP_DETAIL_TAIL = "so the current period is only partly loaded.";

/** The way a stopped load leaves a channel: its rows on screen, the channel not loaded. */
const STOPPED_GAP = {
  source: "Security",
  kind: "cancelled" as const,
  reason: "operator stopped the load after 3 events were fetched (the channel may hold more)",
};

/** Reads each named core channel with the automatic load, which stops at its per-channel bound. */
async function autoLoad(counts: Record<string, number>): Promise<void> {
  await resetStore({
    sourceMode: null,
    selectedChannels: new Set<string>(),
    loadedChannels: new Set<string>(),
    channels: [],
  });
  invoke.mockImplementation(async (name: string, rawArgs: unknown) => {
    if (name === "evtx_enumerate_channels") return Object.keys(counts).map(liveInfo);
    const args = rawArgs as QueryArgs;
    const channel = args.channels[0];
    return streamedReply(
      args,
      Array.from({ length: counts[channel] }, () => record(channel))
    );
  });
  await withClockRunning(useEvtxStore.getState().enumerateChannels());
  installBridge();
}

/** Resolves every comparison query the way an empty previous period would, as each one appears. */
async function settleComparisonQueries(total: number): Promise<void> {
  const handled = new Set<PendingQuery>();
  await vi.waitFor(() => {
    for (const query of comparisonQueries()) {
      if (handled.has(query)) continue;
      handled.add(query);
      complete(query.args.channels[0], 0, 0, query.args.requestId);
      query.resolve(reply(0));
    }
    expect(handled.size).toBe(total);
  }, { timeout: 5000 });
}

/**
 * Waits, on real time, until `count` queries are pending. Unlike `vi.waitFor` it leaves a frozen
 * clock where the test put it, which matters when the next step stamps a read.
 */
async function untilQueries(count: number): Promise<void> {
  const deadline = performance.now() + 5000;
  while (queries.length < count) {
    if (performance.now() > deadline) throw new Error(`only ${queries.length} of ${count} queries`);
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
}

/** A Load of Security that the operator stopped, after System and Application were loaded. */
async function stoppedLoadOfSecurity(): Promise<void> {
  invoke.mockImplementation(async (_name: string, rawArgs: unknown) =>
    streamedReply(
      rawArgs as QueryArgs,
      [record("Security"), record("Security"), record("Security")],
      [STOPPED_GAP]
    )
  );
  await withClockRunning(useEvtxStore.getState().queryChannels(["Security"]));
  installBridge();
  expect(useEvtxStore.getState().loadedChannels.has("Security")).toBe(false);
}

it("keeps a grouped zero scoped to the Event IDs actually read when Stop discards a clear", async () => {
  await resetStore({
    channels: LIVE_CHANNELS.map(liveInfo), selectedChannels: new Set(["System", "Security"]),
    loadedChannels: new Set<string>(), filterEventIds: "1000",
  });
  const now = Date.now();
  const system = useEvtxStore.getState().queryChannels(["System"]);
  await untilQueries(1);
  expect(queries[0].args.filter.eventIds).toEqual([{ kind: "single", id: 1000 }]);
  queries[0].resolve(streamedReply(queries[0].args, [3, 1].map((hours) =>
    record("System", { provider: "P", eventId: 1000, timestampEpoch: now - hours * HOUR })
  )));
  await system;
  const security = useEvtxStore.getState().loadSelectedChannels();
  await untilQueries(2);
  expect(queries[1].args.channels).toEqual(["Security"]);
  useEvtxStore.getState().setFilterEventIds("");
  await cancelActiveLoad();
  queries[1].resolve(streamedReply(queries[1].args, [], [STOPPED_GAP]));
  await security;
  useEvtxStore.getState().toggleChannel("Security");
  const state = useEvtxStore.getState();
  expect(queries).toHaveLength(2);
  expect(state.channelReadThrough.get("System")).toMatchObject({ serverFiltered: true, returnedCount: 2 });
  const trendFor = (filterEventIds: string) => buildGroupSummaries({
    records: selectVisibleRecords({
      ...state, filterEventIds, scopeRecords: state.recordScope?.records ?? null, nowEpoch: now,
    }),
    loadedRecords: state.records,
    field: "provider", timeZoneMode: state.timeZoneMode, timeWindow: state.timeWindow, nowMs: now,
    sourceMode: state.sourceMode, scopeChannels: [...state.selectedChannels],
    loadReads: groupedLoadReads(state.channelReadThrough, filterEventIds, state.filterLevels),
    channelReads: classifyChannelReads({
      remoteMachine: state.remoteMachine, channels: state.channels, coverageDetails: state.coverageDetails,
      manifestCoverage: [], legacyCoverage: state.coverageGaps, tailCoverage: state.tailCoverageGaps,
      providerGapsMatter: false,
    }),
  }).summaries[0].trend.slice(-3);
  expect(trendFor("1000")).toEqual([1, 0, 1]);
  expect(trendFor("")).toEqual([1, null, 1]);
});

describe("when the current period is not fully loaded", () => {
  it("preserves the automatic cap on a bounded replay until the filter changes", async () => {
    await resetStore({ channels: [liveInfo("Security")], selectedChannels: new Set(["Security"]), loadedChannels: new Set<string>() });
    const load = useEvtxStore.getState().queryChannels(["Security"], undefined, new Set(["Security"]));
    await untilQueries(1);
    const query = queries[0];
    expect(query.args.maxEvents).toBe(AUTO_LOAD_MAX_EVENTS);
    query.resolve(streamedReply(query.args, Array.from({ length: AUTO_LOAD_MAX_EVENTS }, () => record("Security"))));
    await load;
    await startComparison();
    expect(settled()).toMatchObject({
      status: "unavailable",
      reason: "currentPeriodIncomplete",
      detail: expect.stringContaining("Security reached the automatic load's cap") as string,
    });
    expect(comparisonQueries()).toHaveLength(0);
    useEvtxStore.getState().setFilterSearch("changed");
    expect(getComparisonState().phase).toBe("idle");
  });

  const edits: Array<[string, () => void]> = [
    ["event IDs", () => useEvtxStore.getState().setFilterEventIds("1001")],
    ["levels", () => useEvtxStore.getState().setFilterLevels(new Set<EvtxLevel>(["Warning"]))],
    ["time window", () => useEvtxStore.getState().setTimeWindow("7d")],
  ];

  it.each(edits)("restores criteria on Stop and refuses a stale System read if %s change without a refetch", async (_name, edit) => {
    useEvtxStore.setState({
      channels: LIVE_CHANNELS.map(liveInfo),
      selectedChannels: new Set(["System", "Security"]),
      loadedChannels: new Set<string>(),
      filterEventIds: "1000",
      filterLevels: new Set<EvtxLevel>(["Error"]),
    });
    await loadLive(["System"]);
    const load = useEvtxStore.getState().loadSelectedChannels();
    await untilQueries(1);
    const security = queries[0];
    expect(security.args.channels).toEqual(["Security"]);
    edit();
    const { filterEventIds, filterLevels, timeWindow } = useEvtxStore.getState();
    await cancelActiveLoad();
    const rows = Array.from({ length: 3 }, () => record("Security", { eventId: 1000, level: "Error" }));
    security.resolve(streamedReply(security.args, rows, [STOPPED_GAP]));
    await load;
    useEvtxStore.getState().toggleChannel("Security");
    expect(useEvtxStore.getState().loadedChannels).toEqual(new Set(["System"]));
    expect(useEvtxStore.getState().isLoading).toBe(false);
    expect(useEvtxStore.getState()).toMatchObject({
      filterEventIds: "1000",
      filterLevels: new Set(["Error"]),
      timeWindow: "24h",
    });
    // Recreate a genuinely stale view without issuing a new read of System.
    useEvtxStore.setState({ filterEventIds, filterLevels, timeWindow });

    const run = startComparison();
    await nextTick();
    expect(comparisonQueries()).toHaveLength(0);
    expect(getComparisonState()).toMatchObject({
      phase: "settled",
      outcome: { status: "unavailable", detail: expect.stringContaining("System") },
    });
    await run;
  });

  it("is unavailable for a channel a stopped load left partly on screen, and names Load", async () => {
    await resetStore({
      channels: [liveInfo("Security")],
      selectedChannels: new Set(["Security"]),
      loadedChannels: new Set<string>(),
    });
    await stoppedLoadOfSecurity();
    expect(useEvtxStore.getState().records).toHaveLength(3);

    await comparePreviousPeriod(ANCHOR);

    expect(settled()).toEqual({
      status: "unavailable",
      reason: "currentPeriodIncomplete",
      detail: `Security was not read in full, ${CAP_DETAIL_TAIL} Load Security to read it in full.`,
    });
    expect(queryCommandCalls()).toBe(0);
  });

  it("does not infer an automatic cap from the wording of an unrelated read limit", async () => {
    const reason = "newest 2000 events shown (the channel may hold more)";
    await resetStore({ coverageDetails: [{ source: "System", kind: "limitReached", reason }] });
    const run = startComparison();
    await nextTick();
    expect(getComparisonState().phase).toBe("running");
    await settleComparisonQueries(2);
    await run;
    expect(settled()).toMatchObject({
      status: "partial",
      result: { channelsWithGaps: ["System"], gaps: [`Current period: System: ${reason}`] },
    });
  });

  it("requires a fresh read after a zero-limit invalid filter without claiming the automatic cap", async () => {
    await resetStore({ selectedChannels: new Set(["System"]), filterEventIds: "not-an-id" });
    await loadLive(["System"]);
    expect(invoke).toHaveBeenCalledWith("evtx_query_channels", expect.objectContaining({ maxEvents: 0 }));
    useEvtxStore.setState({ filterEventIds: "" });
    await comparePreviousPeriod(ANCHOR);
    expect(settled()).toMatchObject({
      status: "unavailable",
      reason: "currentPeriodIncomplete",
      detail: expect.stringContaining("Refresh System") as string,
    });
  });

  it("names the automatic cap and suggests deselection even when the gap is localized", async () => {
    await autoLoad({ Security: AUTO_LOAD_MAX_EVENTS, System: 5 });
    expect([...useEvtxStore.getState().loadedChannels].sort()).toEqual(["Security", "System"]);
    const details = useEvtxStore.getState().coverageDetails;
    expect(details).toContainEqual(expect.objectContaining({ source: "Security", kind: "limitReached" }));
    useEvtxStore.setState({
      coverageDetails: details.map((gap) => gap.kind === "limitReached"
        ? { ...gap, reason: "Limite de lecture atteinte" }
        : gap),
      coverageGaps: ["Security: Limite de lecture atteinte"],
    });

    await comparePreviousPeriod(ANCHOR);

    expect(settled()).toEqual({
      status: "unavailable",
      reason: "currentPeriodIncomplete",
      detail: `Security reached the automatic load's cap of 2,000 events, ${CAP_DETAIL_TAIL} Deselect Security to compare the other channels.`,
    });
    // No control reads a capped channel in full, so the copy must not offer one.
    expect((settled() as { detail: string }).detail).not.toMatch(/\bLoad\b/);
    expect(queryCommandCalls()).toBe(0);
  });

  it("is cancelled by a Clear once it is on show, since it holds no result and names channels that changed", async () => {
    await autoLoad({ System: AUTO_LOAD_MAX_EVENTS, Application: 5 });
    await comparePreviousPeriod(ANCHOR);
    expect(settled()).toMatchObject({
      status: "unavailable",
      reason: "currentPeriodIncomplete",
      detail: expect.stringContaining("System reached the automatic load's cap") as string,
    });
    answerClear();

    await useEvtxStore.getState().clearChannel("System", true);

    // It still named System as capped and advised deselecting a channel that now holds nothing.
    expect(getComparisonState()).toEqual({ phase: "idle" });
  });

  it("stays on show through updates that change nothing it names", async () => {
    await autoLoad({ System: AUTO_LOAD_MAX_EVENTS, Application: 5 });
    await comparePreviousPeriod(ANCHOR);
    expect(settled().status).toBe("unavailable");

    useEvtxStore.getState().setSelectedRecordId(3);
    useEvtxStore.getState().setSortField("level");
    useEvtxStore.getState().setGroupBy(["level"]);
    useEvtxStore.getState().toggleGroup("k");

    expect(getComparisonState().phase).toBe("settled");
  });

  it("says no channel can be compared when every selected channel is at the cap", async () => {
    await autoLoad({ Security: AUTO_LOAD_MAX_EVENTS, System: AUTO_LOAD_MAX_EVENTS });

    await comparePreviousPeriod(ANCHOR);

    expect(settled()).toEqual({
      status: "unavailable",
      reason: "currentPeriodIncomplete",
      detail: `System, Security reached the automatic load's cap of 2,000 events, ${CAP_DETAIL_TAIL} No channel can be compared while every loaded selected channel is at the cap.`,
    });
    expect((settled() as { detail: string }).detail).not.toContain("Deselect");
  });

  it("names Load for a stopped channel and Deselect for a capped one, when others remain", async () => {
    await autoLoad({ Security: AUTO_LOAD_MAX_EVENTS, System: 5 });
    invoke.mockImplementation(async (_name: string, rawArgs: unknown) =>
      streamedReply(rawArgs as QueryArgs, [record("Setup")], [{ ...STOPPED_GAP, source: "Setup" }])
    );
    await withClockRunning(useEvtxStore.getState().queryChannels(["Setup"]));
    installBridge();
    useEvtxStore.setState({ selectedChannels: new Set(["System", "Security", "Setup"]) });

    await comparePreviousPeriod(ANCHOR);

    expect(settled()).toEqual({
      status: "unavailable",
      reason: "currentPeriodIncomplete",
      detail: `Security reached the automatic load's cap of 2,000 events; Setup was not read in full, ${CAP_DETAIL_TAIL} Load Setup to read it in full. Deselect Security to compare the other channels.`,
    });
  });

  it("offers to deselect a capped channel when a channel still to be loaded in full would remain", async () => {
    await autoLoad({ Security: AUTO_LOAD_MAX_EVENTS });
    invoke.mockImplementation(async (_name: string, rawArgs: unknown) =>
      streamedReply(rawArgs as QueryArgs, [record("Setup")], [{ ...STOPPED_GAP, source: "Setup" }])
    );
    await withClockRunning(useEvtxStore.getState().queryChannels(["Setup"]));
    installBridge();
    useEvtxStore.setState({ selectedChannels: new Set(["Security", "Setup"]) });

    await comparePreviousPeriod(ANCHOR);

    expect(settled()).toEqual({
      status: "unavailable",
      reason: "currentPeriodIncomplete",
      detail: `Security reached the automatic load's cap of 2,000 events; Setup was not read in full, ${CAP_DETAIL_TAIL} Load Setup to read it in full. Deselect Security to compare the other channels.`,
    });
  });

  it("does not promise other channels when the only other selected channel was never loaded", async () => {
    // Deselecting Security would leave Application, which holds nothing and is not loaded: Compare
    // would then have no channel to compare. The copy must describe the channels that are compared.
    await autoLoad({ Security: AUTO_LOAD_MAX_EVENTS });
    useEvtxStore.setState({ selectedChannels: new Set(["Security", "Application"]) });
    expect(useEvtxStore.getState().loadedChannels.has("Application")).toBe(false);

    await comparePreviousPeriod(ANCHOR);

    expect(settled()).toEqual({
      status: "unavailable",
      reason: "currentPeriodIncomplete",
      detail: `Security reached the automatic load's cap of 2,000 events, ${CAP_DETAIL_TAIL} No channel can be compared while every loaded selected channel is at the cap.`,
    });
  });

  it("compares a channel the automatic load read to its end, anchored where that load read it", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(ANCHOR);
    await autoLoad({ Security: AUTO_LOAD_MAX_EVENTS - 1 });
    expect(
      useEvtxStore.getState().coverageGaps.some((gap) => gap.includes("may hold more"))
    ).toBe(false);
    // The comparison is anchored by the instant this load read Security. An earlier read, such as
    // the one that set the view up, must not be what the anchor comes from.
    const readAt = ANCHOR + 10 * HOUR;
    vi.setSystemTime(readAt);
    invoke.mockImplementation(async (name: string, rawArgs: unknown) => {
      if (name === "evtx_enumerate_channels") return [liveInfo("Security")];
      return streamedReply(
        rawArgs as QueryArgs,
        Array.from({ length: AUTO_LOAD_MAX_EVENTS - 1 }, () => record("Security"))
      );
    });
    useEvtxStore.setState({ sourceMode: null, loadedChannels: new Set<string>() });
    await withClockRunning(useEvtxStore.getState().enumerateChannels());
    installBridge();

    const run = startComparison();
    await settleComparisonQueries(1);
    await run;

    expect(comparisonQueries()[0].args.channels).toEqual(["Security"]);
    const outcome = settled();
    expect(outcome.status).toBe("complete");
    if (outcome.status === "complete") {
      expect(outcome.result.gaps).toEqual([]);
      expect(outcome.result.prior.anchorEpoch).toBe(readAt);
    }
  });

  it("refuses All time before it looks at completeness, since no load could fix that", async () => {
    await autoLoad({ Security: AUTO_LOAD_MAX_EVENTS });
    useEvtxStore.setState({ timeWindow: "all" });

    await comparePreviousPeriod(ANCHOR);

    expect(settled()).toMatchObject({ status: "unavailable", reason: "allTime" });
    expect(queryCommandCalls()).toBe(0);
  });

  it("does not hold a partly loaded channel against a comparison that does not include it", async () => {
    await resetStore({
      records: [record("Security")],
      selectedChannels: new Set(["System"]),
      loadedChannels: new Set(["System"]),
      coverageGaps: [`Security: newest ${AUTO_LOAD_MAX_EVENTS} events shown (the channel may hold more)`],
    });

    void startComparison();
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(1));
    expect(comparisonQueries()[0].args.channels).toEqual(["System"]);
  });
});

describe("what fixes the anchor of a live comparison", () => {
  beforeEach(freezeClockAtAnchor);

  const iso = (epoch: number) => new Date(epoch).toISOString();

  async function compareAll(total: number): Promise<void> {
    const run = comparePreviousPeriod(Date.now());
    await settleComparisonQueries(total);
    await run;
  }

  it("is not moved by a stopped load of a channel the comparison leaves out", async () => {
    // System and Application were read three hours before the Load of Security that was stopped.
    // Following the advice to deselect Security must not make them look short of that load.
    await loadLiveAt(["System", "Application"], ANCHOR - 3 * HOUR);
    vi.setSystemTime(ANCHOR);
    useEvtxStore.setState({ selectedChannels: new Set(["System", "Application", "Security"]) });
    await stoppedLoadOfSecurity();
    useEvtxStore.getState().setSelectedChannels(new Set(["System", "Application"]));

    await compareAll(2);

    const outcome = settled();
    expect(outcome.status).toBe("complete");
    if (outcome.status === "complete") {
      expect(outcome.result.prior.anchorEpoch).toBe(ANCHOR - 3 * HOUR);
      expect(outcome.result.gaps).toEqual([]);
    }
  });

  it("honors Stop during reconciliation even after a successful native reply", async () => {
    const refresh = useEvtxStore.getState().refreshLoadedChannels();
    await untilQueries(2);
    for (const query of queries) query.resolve(streamedReply(query.args, []));
    // The frozen clock keeps the stream grace period open after both replies.
    await nextTick();
    expect(useEvtxStore.getState().isLoading).toBe(true);
    await cancelActiveLoad();
    expect(cancelCalls()).toHaveLength(1);
    const generation = await withClockRunning(refresh);
    expect(useEvtxStore.getState().coverageDetails).toEqual([]);
    expect(useEvtxStore.getState().loadedChannels).toEqual(new Set(["System", "Application"]));
    expect(generation).toBeNull();
  });

  it("follows a refresh, which reads the loaded channels again", async () => {
    const refreshedAt = ANCHOR + 2 * HOUR;
    vi.setSystemTime(refreshedAt);
    invoke.mockImplementation(async (_name: string, rawArgs: unknown) =>
      streamedReply(rawArgs as QueryArgs, [])
    );
    const generation = await withClockRunning(useEvtxStore.getState().refreshLoadedChannels());
    expect(generation).toBe(useEvtxStore.getState().loadGeneration);
    installBridge();
    vi.setSystemTime(refreshedAt);

    await compareAll(2);

    const outcome = settled();
    expect(outcome.status).toBe("complete");
    if (outcome.status === "complete") expect(outcome.result.prior.anchorEpoch).toBe(refreshedAt);
  });

  it("does not take a stamp from a load that was superseded before it finished", async () => {
    // Load A reads Security at one instant and is superseded by Load B at a later one. A's reply
    // arrives last; it must not rewrite the instant B's current read set.
    useEvtxStore.setState({ selectedChannels: new Set(["Security"]), loadedChannels: new Set<string>() });
    const earlier = ANCHOR + HOUR;
    const later = ANCHOR + 2 * HOUR;
    vi.setSystemTime(earlier);
    const loadA = useEvtxStore.getState().queryChannels(["Security"]);
    await vi.waitFor(() => expect(queries).toHaveLength(1));
    vi.setSystemTime(later);
    const loadB = useEvtxStore.getState().queryChannels(["Security"]);
    await vi.waitFor(() => expect(queries).toHaveLength(2));

    queries[1].resolve(streamedReply(queries[1].args, []));
    await withClockRunning(loadB);
    queries[0].resolve(reply(0));
    await withClockRunning(loadA);
    expect(useEvtxStore.getState().loadedChannels.has("Security")).toBe(true);
    useEvtxStore.setState({ selectedChannels: new Set(["Security"]) });

    await compareAll(1);

    const outcome = settled();
    expect(outcome.status).toBe("complete");
    if (outcome.status === "complete") expect(outcome.result.prior.anchorEpoch).toBe(later);
  });

  it("is the earliest read among the compared channels, and states each later one's missing start", async () => {
    // Application was read three hours after System. Its own window starts three hours later, so
    // the first three hours of the comparison's current period are not in what it loaded.
    await loadLiveAt(["System"], ANCHOR - 3 * HOUR);
    await loadLiveAt(["Application"], ANCHOR);
    vi.setSystemTime(ANCHOR);

    await compareAll(2);

    const outcome = settled();
    expect(outcome.status).toBe("partial");
    if (outcome.status !== "partial") return;
    expect(outcome.result.prior.anchorEpoch).toBe(ANCHOR - 3 * HOUR);
    expect(outcome.result.gaps).toEqual([
      `Current period: Application was read at ${iso(ANCHOR)}, 3 h after the comparison anchor ${iso(ANCHOR - 3 * HOUR)}, so the first 3 h of its current period is not covered.`,
    ]);
  });

  it("reports only the part of a missing start that falls inside the window", async () => {
    // Last hour, with Application read ten hours after System: the whole window is missing, not ten
    // hours of it.
    useEvtxStore.setState({ timeWindow: "1h" });
    await loadLiveAt(["System"], ANCHOR);
    await loadLiveAt(["Application"], ANCHOR + 10 * HOUR);
    vi.setSystemTime(ANCHOR);
    useEvtxStore.setState({ timeWindow: "1h" });

    await compareAll(2);

    const outcome = settled();
    expect(outcome.status).toBe("partial");
    if (outcome.status === "partial") {
      expect(outcome.result.gaps[0]).toContain("10 h after the comparison anchor");
      expect(outcome.result.gaps[0]).toContain("so the first 1 h of its current period is not covered");
    }
  });

  async function loadFiveThroughThePool(staggerMs: number): Promise<void> {
    // Five channels through a pool of four: the fifth is read only when one of the first four has
    // answered, `staggerMs` after they began.
    const names = ["System", "Application", "Security", "Setup", "Operational"];
    useEvtxStore.setState({ channels: names.map(liveInfo), selectedChannels: new Set(names) });
    const started = Date.now();
    invoke.mockImplementation(async (_name: string, rawArgs: unknown) => {
      const args = rawArgs as QueryArgs;
      if (args.channels[0] === "Operational") return streamedReply(args, []);
      await new Promise((resolve) => setTimeout(resolve, 10));
      vi.setSystemTime(started + staggerMs);
      return streamedReply(args, []);
    });
    const load = useEvtxStore.getState().queryChannels(names);
    // The fifth read is issued when one of the first four has answered. Only then does the clock
    // start moving, so that read is stamped at exactly the stagger.
    while (queryCommandCalls() < names.length) await new Promise((resolve) => setTimeout(resolve, 5));
    await withClockRunning(load);
    installBridge();
    vi.setSystemTime(started);
    expect([...useEvtxStore.getState().loadedChannels].sort()).toEqual([...names].sort());
  }

  it("states a later channel's missing start once it exceeds one percent of the window", async () => {
    // One percent of 24 h is 14.4 minutes.
    await loadFiveThroughThePool(20 * 60 * 1000);

    await compareAll(5);

    const outcome = settled();
    expect(outcome.status).toBe("partial");
    if (outcome.status !== "partial") return;
    // The first four reads took 20 minutes, so the service may have evaluated any of their windows
    // up to 20 minutes late; the fifth began 20 minutes after the anchor, which is certain.
    expect(outcome.result.gaps).toEqual([
      `Current period: Operational was read at ${iso(ANCHOR + 20 * 60 * 1000)}, 20 min after the comparison anchor ${iso(ANCHOR)}, so the first 20 min of its current period is not covered.`,
      ...["System", "Application", "Security", "Setup"].map(
        (name) =>
          `Current period: ${name} may be missing up to 20 min at the start of its current period: the service evaluated its window at some point during a read that took 20 min.`
      ),
    ]);
  });

  it("marks a definite five-minute gap even within one percent of the window", async () => {
    await loadFiveThroughThePool(5 * 60 * 1000);
    await compareAll(5);
    const outcome = settled();
    expect(outcome.status).toBe("partial");
    if (outcome.status !== "partial") return;
    expect(outcome.result.channelsWithGaps).toContain("Operational");
    expect(outcome.result.gaps.join(" ")).toContain("the first 5 min");
    expect(outcome.result.prior.anchorEpoch).toBe(ANCHOR);
  });

  /** One channel's load, `readMs` long on the frozen clock: issued at `at`, replied `readMs` later. */
  async function loadWithReadOf(channel: string, at: number, readMs: number): Promise<void> {
    vi.setSystemTime(at);
    await loadLive([channel], at + readMs);
    installBridge();
  }

  it.each(["loadLive", "loadWithReadOf"])("releases a delayed comparison during %s", async (loader) => {
    useEvtxStore.setState({ selectedChannels: new Set(["System"]) });
    const run = startComparison();
    await untilQueries(1);
    const [pending] = comparisonQueries();
    if (!pending) throw new Error("Expected a pending comparison query");
    const { requestId } = pending.args;
    cancelComparison();
    await expectReturned(run);
    expect(invoke).not.toHaveBeenCalledWith("evtx_release_channel_query", { requestId });

    const load = loader === "loadLive" ? loadLive(["System"]) : loadWithReadOf("System", ANCHOR, HOUR);
    const bridge = invoke.getMockImplementation();
    if (!bridge) throw new Error("Expected the current load bridge");
    // Keep the release result even when the loader resets the shared mock.
    const release = vi.fn(bridge);
    invoke.mockImplementation((name, args) =>
      name === "evtx_release_channel_query" ? release(name, args) : bridge(name, args)
    );
    pending.resolve(reply(0));
    await load;
    expect(release.mock.calls).toEqual([["evtx_release_channel_query", { requestId }]]);
    await expect(release.mock.results[0]?.value).resolves.toBeUndefined();
  });

  it("states a possible gap for the anchoring channel when its own read was long", async () => {
    // The anchor is where the read was issued; the service evaluated the window at some point
    // during a 30 minute read, so up to 30 minutes of its start may be missing.
    await loadWithReadOf("System", ANCHOR, 30 * 60 * 1000);
    vi.setSystemTime(ANCHOR);
    useEvtxStore.setState({ selectedChannels: new Set(["System"]) });

    await compareAll(1);

    const outcome = settled();
    expect(outcome.status).toBe("partial");
    if (outcome.status !== "partial") return;
    expect(outcome.result.prior.anchorEpoch).toBe(ANCHOR);
    expect(useEvtxStore.getState().channelReadThrough.get("System")).toMatchObject({
      readThrough: outcome.result.prior.anchorEpoch,
      returnedCount: 0,
      oldestPlacedMs: null,
      serverFiltered: false,
    });
    expect(outcome.result.gaps).toEqual([
      "Current period: System may be missing up to 30 min at the start of its current period: the service evaluated its window at some point during a read that took 30 min.",
    ]);
    // The band cannot be ruled out, so a zero for the channel cannot be trusted either.
    expect(outcome.result.channelsWithGaps).toEqual(["System"]);
  });

  it("keeps a possible start gap when the wall clock steps back after evaluation", async () => {
    let elapsed = 0;
    const monotonic = vi.spyOn(performance, "now").mockImplementation(() => elapsed);
    try {
      vi.setSystemTime(ANCHOR);
      invoke.mockImplementation(async (name: string, rawArgs: unknown) => {
        if (name !== "evtx_query_channels") return undefined;
        elapsed = 30 * 60 * 1000;
        vi.setSystemTime(ANCHOR + elapsed);
        const result = streamedReply(rawArgs as QueryArgs, []);
        vi.setSystemTime(ANCHOR + 5 * 60 * 1000);
        return result;
      });
      await withClockRunning(useEvtxStore.getState().queryChannels(["System"]));
    } finally {
      monotonic.mockRestore();
      installBridge();
    }
    useEvtxStore.setState({ selectedChannels: new Set(["System"]) });
    await compareAll(1);
    const outcome = settled();
    expect(outcome.status).toBe("partial");
    if (outcome.status !== "partial") return;
    expect(outcome.result.prior.anchorEpoch).toBe(ANCHOR);
    expect(outcome.result.channelsWithGaps).toEqual(["System"]);
    expect(outcome.result.gaps[0]).toContain("System may be missing up to 30 min");
  });

  it("bounds the evaluation of a refreshed channel the same way", async () => {
    vi.setSystemTime(ANCHOR);
    invoke.mockImplementation(async (_name: string, rawArgs: unknown) => {
      vi.setSystemTime(ANCHOR + 30 * 60 * 1000);
      return streamedReply(rawArgs as QueryArgs, []);
    });
    await withClockRunning(useEvtxStore.getState().refreshLoadedChannels());
    installBridge();
    vi.setSystemTime(ANCHOR);
    useEvtxStore.setState({ selectedChannels: new Set(["System"]) });

    await compareAll(1);

    const outcome = settled();
    expect(outcome.status).toBe("partial");
    if (outcome.status === "partial") {
      expect(outcome.result.gaps).toEqual([
        "Current period: System may be missing up to 30 min at the start of its current period: the service evaluated its window at some point during a read that took 30 min.",
      ]);
    }
  });

  it("bounds the evaluation of an automatically loaded channel the same way", async () => {
    await resetStore({ sourceMode: null, loadedChannels: new Set<string>(), channels: [] });
    vi.setSystemTime(ANCHOR);
    invoke.mockImplementation(async (name: string, rawArgs: unknown) => {
      if (name === "evtx_enumerate_channels") return [liveInfo("Security")];
      vi.setSystemTime(ANCHOR + 30 * 60 * 1000);
      return streamedReply(rawArgs as QueryArgs, []);
    });
    await withClockRunning(useEvtxStore.getState().enumerateChannels());
    installBridge();
    vi.setSystemTime(ANCHOR);

    await compareAll(1);

    const outcome = settled();
    expect(outcome.status).toBe("partial");
    if (outcome.status === "partial") {
      expect(outcome.result.gaps).toEqual([
        "Current period: Security may be missing up to 30 min at the start of its current period: the service evaluated its window at some point during a read that took 30 min.",
      ]);
    }
  });

  it("leaves a short read on the anchoring channel complete", async () => {
    await loadWithReadOf("System", ANCHOR, 5 * 60 * 1000);
    vi.setSystemTime(ANCHOR);
    useEvtxStore.setState({ selectedChannels: new Set(["System"]) });

    await compareAll(1);

    const outcome = settled();
    expect(outcome.status).toBe("complete");
    if (outcome.status === "complete") expect(outcome.result.gaps).toEqual([]);
  });

  it("reports the known missing start for a later channel even on a slow read", async () => {
    await loadWithReadOf("System", ANCHOR, 0);
    await loadWithReadOf("Application", ANCHOR + 10 * 60 * 1000, 20 * 60 * 1000);
    vi.setSystemTime(ANCHOR);
    await compareAll(2);

    const later = settled();
    expect(later.status).toBe("partial");
    if (later.status === "partial") {
      expect(later.result.gaps[0]).toContain("the first 10 min of its current period is not covered");
    }

    // Issued 20 minutes after the anchor: at least that much is missing, whatever the reply.
    await loadWithReadOf("Application", ANCHOR + 20 * 60 * 1000, 30 * 60 * 1000);
    vi.setSystemTime(ANCHOR);
    await compareAll(2);

    const certain = settled();
    expect(certain.status).toBe("partial");
    if (certain.status === "partial") {
      expect(certain.result.gaps).toEqual([
        `Current period: Application was read at ${iso(ANCHOR + 20 * 60 * 1000)}, 20 min after the comparison anchor ${iso(ANCHOR)}, so the first 20 min of its current period is not covered.`,
      ]);
    }
  });

  it("keeps the current read stamp when a superseded load frees a worker", async () => {
    // Load B reads the channel still queued behind load A's first four workers.
    // Once superseded, A must neither issue its queued read nor change B's stamp.
    const names = ["System", "Application", "Security", "Setup", "Operational"];
    useEvtxStore.setState({ channels: names.map(liveInfo), loadedChannels: new Set<string>() });
    const loadedByB = ANCHOR + HOUR;
    const freedAt = ANCHOR + 3 * HOUR;
    vi.setSystemTime(ANCHOR);
    const loadA = useEvtxStore.getState().queryChannels(names);
    await untilQueries(4);

    vi.setSystemTime(loadedByB);
    const loadB = useEvtxStore.getState().queryChannels(["Operational"]);
    await untilQueries(5);
    queries[4].resolve(streamedReply(queries[4].args, []));
    await withClockRunning(loadB);
    expect(useEvtxStore.getState().loadedChannels.has("Operational")).toBe(true);

    vi.setSystemTime(freedAt);
    for (const query of queries.slice(0, 4)) query.resolve(reply(0));
    await withClockRunning(loadA);
    expect(queries).toHaveLength(5);
    installBridge();
    vi.setSystemTime(ANCHOR);
    useEvtxStore.setState({ selectedChannels: new Set(["Operational"]) });

    await compareAll(1);

    const outcome = settled();
    expect(outcome.status).toBe("complete");
    if (outcome.status === "complete") expect(outcome.result.prior.anchorEpoch).toBe(loadedByB);
  });

  it("limits the lines of a comparison of forty channels read at staggered times", async () => {
    const names = Array.from({ length: 40 }, (_, index) => `Channel${index}`);
    useEvtxStore.setState({
      channels: names.map(liveInfo),
      selectedChannels: new Set(names),
      loadedChannels: new Set<string>(),
    });
    // Each read answers three minutes after the one before, so the later channels begin well after
    // the first, by more than one percent of the window.
    invoke.mockImplementation(async (_name: string, rawArgs: unknown) => {
      await new Promise((resolve) => setTimeout(resolve, 2));
      vi.setSystemTime(Date.now() + 3 * 60 * 1000);
      return streamedReply(rawArgs as QueryArgs, []);
    });
    await withClockRunning(useEvtxStore.getState().queryChannels(names));
    installBridge();
    expect(useEvtxStore.getState().loadedChannels.size).toBe(40);

    await compareAll(40);

    const outcome = settled();
    expect(outcome.status).toBe("partial");
    if (outcome.status !== "partial") return;
    const missing = outcome.result.gaps.filter((gap) => gap.includes("after the comparison anchor"));
    const summaries = outcome.result.gaps.filter((gap) => /^and \d+ more not shown\.$/.test(gap));
    // Only the first four of forty reads started at the anchor. Name five of the 36 gaps.
    expect(missing).toHaveLength(5);
    expect(summaries).toEqual(["and 31 more not shown."]);
    expect(outcome.result.gaps.length).toBeLessThanOrEqual(12);
    // Every one of those channels is still withheld from a zero, however few lines say so.
    expect(outcome.result.channelsWithGaps.length).toBeGreaterThanOrEqual(36);
  });

  it("limits the possible gaps on their own, apart from the certain ones", async () => {
    // Seven channels each took thirty minutes to answer: seven possible gaps and no certain one.
    const names = Array.from({ length: 7 }, (_, index) => `Slow${index}`);
    useEvtxStore.setState({ channels: names.map(liveInfo), loadedChannels: new Set<string>() });
    for (const name of names) await loadWithReadOf(name, ANCHOR, 30 * 60 * 1000);
    vi.setSystemTime(ANCHOR);
    useEvtxStore.setState({ selectedChannels: new Set(names) });

    await compareAll(7);

    const outcome = settled();
    expect(outcome.status).toBe("partial");
    if (outcome.status !== "partial") return;
    expect(outcome.result.gaps).toHaveLength(6);
    expect(outcome.result.gaps.slice(0, 5).every((gap) => gap.includes("may be missing up to 30 min"))).toBe(true);
    expect(outcome.result.gaps[5]).toBe("and 2 more not shown.");
  });

  it("is unavailable, saying why, for a loaded channel whose read was never recorded", async () => {
    useEvtxStore.setState({
      selectedChannels: new Set(["System", "Mystery"]),
      loadedChannels: new Set(["System", "Mystery"]),
    });

    await comparePreviousPeriod(ANCHOR);

    expect(settled()).toEqual({
      status: "unavailable",
      reason: "notReady",
      detail: "When Mystery was read is not recorded, so the current period cannot be compared.",
    });
    expect(queryCommandCalls()).toBe(0);
  });
});

describe("comparing loaded files with their previous period", () => {
  function fileRecord(overrides: Partial<EvtxRecord>): EvtxRecord {
    return record("System", { sourceLabel: "System.evtx", ...overrides });
  }

  it.each(["mirrored", "untyped", "unreadable sibling"] as const)(
    "distinguishes empty manifest evidence from missing coverage (%s)",
    async (mode) => {
      const empty = { kind: "empty", path: "C:/logs/empty", reason: "folder contains no EVTX files" } as const;
      const denied = { kind: "accessDenied", path: "C:/logs/Security.evtx", reason: "access denied" } as const;
      const coverage = mode === "untyped" ? [] : mode === "mirrored" ? [empty] : [empty, denied];
      const notice = `${empty.path}: ${empty.reason}`;
      const loss = `${denied.path}: ${denied.reason}`;
      await resetStore({
        sourceMode: "files", loadedChannels: new Set<string>(), selectedChannels: new Set(["System"]),
        records: [
          fileRecord({ sourceLabel: "System.evtx.1", timestampEpoch: PRIOR_FROM }),
          fileRecord({ sourceLabel: "System.evtx.1", timestampEpoch: PRIOR_TO }),
          fileRecord({ timestampEpoch: PRIOR_TO + 1 }), fileRecord({ timestampEpoch: ANCHOR }),
        ],
        quickFilter: { ...DEFAULT_QUICK_FILTER, query: "absent" },
        sourceManifest: { entries: [], coverage },
        coverageDetails: coverage.map(({ path, ...gap }) => ({ source: path, ...gap })),
        coverageGaps: mode === "unreadable sibling" ? [notice, loss] : [notice],
      });
      await comparePreviousPeriod(ANCHOR);
      const outcome = settled();
      const clean = mode === "mirrored";
      expect(outcome.status).toBe(clean ? "complete" : "partial");
      if (outcome.status === "unavailable") return;
      expect(outcome.result.gaps).toEqual(clean ? [] : [mode === "untyped" ? notice : loss]);
      expect(outcome.result.channelsWithGaps).toEqual(clean ? [] : ["System"]);
      expect(outcome.result.counts.channels.get("System")).toBe(clean ? 0 : undefined);
      expect(useEvtxStore.getState().coverageGaps).toContain(notice);
    },
  );

  it("computes locally from the loaded records without querying anything", async () => {
    const records = [
      fileRecord({ timestampEpoch: PRIOR_FROM }),
      fileRecord({ timestampEpoch: PRIOR_FROM + HOUR, level: "Error", eventId: 55 }),
      fileRecord({ timestampEpoch: PRIOR_TO }),
      fileRecord({ timestampEpoch: ANCHOR }),
    ];
    await resetStore({ sourceMode: "files", records, loadedChannels: new Set<string>() });

    await comparePreviousPeriod(ANCHOR);

    const outcome = settled();
    expect(outcome.status).toBe("complete");
    if (outcome.status === "complete") {
      expect(outcome.result.mode).toBe("files");
      expect(outcome.result.counts.total).toBe(3);
      expect(outcome.result.counts.levels.Error).toBe(1);
    }
    expect(invoke).not.toHaveBeenCalled();
    expect(useEvtxStore.getState().records).toBe(records);
  });

  it.each([false, true])(
    "clears a settled files comparison when text rows are removed (mixed: %s)",
    async (mixed) => {
      const text = "setup.log";
      const lines = [PRIOR_FROM, ANCHOR].map((timestampEpoch) =>
        fileRecord({
          timestampEpoch,
          sourceLabel: text,
          channel: text,
          originKind: "log",
          eventId: 0,
          level: "Error",
        })
      );
      const events = mixed
        ? [fileRecord({ timestampEpoch: PRIOR_FROM }), fileRecord({ timestampEpoch: ANCHOR })]
        : [];
      await resetStore({
        sourceMode: "files",
        records: [...lines, ...events],
        loadedChannels: new Set<string>(),
        selectedChannels: new Set(mixed ? [text, "System"] : [text]),
      });
      await comparePreviousPeriod(ANCHOR);
      const outcome = settled();
      expect(outcome.status).toBe("complete");
      if (outcome.status !== "complete") return;
      expect(outcome.result.counts.total).toBe(mixed ? 2 : 1);
      expect(outcome.result.counts.levels.Error).toBe(1);
      expect(outcome.result.comparedChannels).toEqual(mixed ? ["System"] : []);
      expect([...outcome.result.counts.channels]).toEqual(mixed ? [["System", 1]] : []);

      answerClear();
      await useEvtxStore.getState().clearChannel(text, true);
      expect(useEvtxStore.getState().records).toEqual(events);
      expect(getComparisonState()).toEqual({ phase: "idle" });
    }
  );

  it("stays on show through updates that touch nothing it compared", async () => {
    // Files mode never fills loadedChannels, so a rule written as "a compared channel is not loaded"
    // would hold for every update and cancel a settled files comparison on a row click.
    const records = [
      fileRecord({ timestampEpoch: PRIOR_FROM }),
      fileRecord({ timestampEpoch: PRIOR_TO }),
      fileRecord({ timestampEpoch: ANCHOR }),
    ];
    await resetStore({ sourceMode: "files", records, loadedChannels: new Set<string>() });
    await comparePreviousPeriod(ANCHOR);
    expect(settled().status).toBe("complete");

    useEvtxStore.getState().setSelectedRecordId(5);
    useEvtxStore.getState().setSortField("level");
    useEvtxStore.getState().setSortDirection("desc");
    useEvtxStore.getState().setGroupBy(["level"]);
    useEvtxStore.getState().toggleGroup("k");

    expect(getComparisonState().phase).toBe("settled");
  });

  it("is partial, stating the load's own holes, when the files were damaged or truncated", async () => {
    const records = [
      fileRecord({ timestampEpoch: PRIOR_FROM }),
      fileRecord({ timestampEpoch: PRIOR_TO }),
      fileRecord({ timestampEpoch: ANCHOR }),
    ];
    await resetStore({
      sourceMode: "files",
      records,
      loadedChannels: new Set<string>(),
      coverageDetails: [
        { source: "System.evtx", kind: "chunk", reason: "chunk 12 could not be parsed", chunkId: 12 },
      ],
      sourceManifest: {
        entries: [],
        coverage: [{ kind: "accessDenied", path: "C:/logs/Security.evtx", reason: "access denied" }],
      },
    });

    await comparePreviousPeriod(ANCHOR);

    const outcome = settled();
    expect(outcome.status).toBe("partial");
    if (outcome.status === "partial") {
      expect(outcome.result.gaps).toEqual([
        "C:/logs/Security.evtx: access denied",
        "System.evtx chunk 12: chunk 12 could not be parsed",
      ]);
    }
    expect(invoke).not.toHaveBeenCalled();
  });

  it.each([false, true])(
    "keeps the parser's Security access denial in a files comparison (Clear Application: %s)",
    async (clearApplication) => {
      const system = [fileRecord({ timestampEpoch: PRIOR_FROM }), fileRecord({ timestampEpoch: ANCHOR })];
      const records = [...system];
      const channels = [
        { name: "System", eventCount: 2, sourceType: { file: { path: "System.evtx" } } },
      ];
      if (clearApplication) {
        records.push(record("Application", { sourceLabel: "Application.evtx" }));
        channels.push({ name: "Application", eventCount: 1, sourceType: { file: { path: "Application.evtx" } } });
      }
      const path = "C:/logs/Security.evtx";
      invoke.mockResolvedValueOnce(reply(records.length, {
        records,
        channels,
        coverage: [{ kind: "accessDenied", path, reason: "access denied" }],
      }));
      await useEvtxStore.getState().parseFiles([...channels.map((c) => c.sourceType.file.path), path]);
      expect(useEvtxStore.getState().loadError).toBeNull();
      useEvtxStore.setState({ timeWindow: "24h" });
      if (clearApplication) {
        answerClear();
        const result = await useEvtxStore.getState().clearChannel("Application", true);
        expect(result.status).toBe("cleared");
        expect(useEvtxStore.getState().records).toEqual(system);
      }

      await comparePreviousPeriod(ANCHOR);
      expect(settled()).toMatchObject({
        status: "partial",
        result: {
          comparedChannels: ["System"],
          counts: { total: 1 },
          gaps: ["C:/logs/Security.evtx: access denied"],
        },
      });
    }
  );

  it("is partial, stating the span, for an export captured before the anchor", async () => {
    await resetStore({
      sourceMode: "files",
      records: [
        fileRecord({ timestampEpoch: PRIOR_FROM }),
        fileRecord({ timestampEpoch: PRIOR_TO }),
        fileRecord({ timestampEpoch: ANCHOR - 20 * HOUR }),
      ],
      loadedChannels: new Set<string>(),
    });

    await comparePreviousPeriod(ANCHOR);

    const outcome = settled();
    expect(outcome.status).toBe("partial");
    if (outcome.status === "partial") {
      expect(outcome.result.gaps).toEqual([
        `System.evtx (System) has no events after ${new Date(ANCHOR - 20 * HOUR).toISOString()}, so the last 20 h of the current period is not covered.`,
      ]);
    }
  });

  it("is unavailable, not zero, when the files do not reach back to the previous period", async () => {
    await resetStore({
      sourceMode: "files",
      records: [fileRecord({ timestampEpoch: PRIOR_TO + 1 }), fileRecord({ timestampEpoch: ANCHOR })],
    });
    await comparePreviousPeriod(ANCHOR);
    expect(settled()).toEqual({
      status: "unavailable",
      reason: "priorPeriodNotSpanned",
      detail:
        "The loaded files do not cover the previous period. System.evtx (System) does not span it. No selected channel has entries that can be compared.",
    });
    expect(invoke).not.toHaveBeenCalled();
  });
});

describe("the visibility a comparison counts under", () => {
  it("is read from the view's own criteria, each from its own key", async () => {
    await resetStore({
      selectedChannels: new Set(["System"]),
      filterLevels: new Set<EvtxLevel>(["Error"]),
      filterEventIds: "1-10",
      filterSearch: "needle",
      quickFilter: { ...DEFAULT_QUICK_FILTER, query: "x", action: "hide" },
      timeZoneMode: "utc",
    });
    const state = useEvtxStore.getState();

    const visibility = comparisonVisibility(state);

    expect(visibility).toEqual({
      selectedChannels: state.selectedChannels,
      filterLevels: state.filterLevels,
      filterEventIds: "1-10",
      filterSearch: "needle",
      quickFilter: state.quickFilter,
      visibleColumns: state.columnConfig.order,
      timeZoneMode: "utc",
    });
    // The Sets are the store's own, so a consumer counts what the grid counts and not a copy that
    // could drift from it.
    expect(visibility.selectedChannels).toBe(state.selectedChannels);
    expect(visibility.filterLevels).toBe(state.filterLevels);
  });

  it("is what a comparison counts under, so a consumer of the result recounts the same rows", async () => {
    const records = [
      record("System", { sourceLabel: "System.evtx", timestampEpoch: PRIOR_FROM, level: "Error" }),
      record("System", { sourceLabel: "System.evtx", timestampEpoch: PRIOR_FROM + HOUR, level: "Warning" }),
      record("System", { sourceLabel: "System.evtx", timestampEpoch: PRIOR_TO, level: "Error" }),
      record("System", { sourceLabel: "System.evtx", timestampEpoch: ANCHOR, level: "Error" }),
    ];
    await resetStore({
      sourceMode: "files",
      records,
      loadedChannels: new Set<string>(),
      selectedChannels: new Set(["System"]),
      filterLevels: new Set<EvtxLevel>(["Error"]),
    });

    await comparePreviousPeriod(ANCHOR);

    const state = useEvtxStore.getState();
    const direct = compareLoadedFiles({
      records: state.records,
      window: state.timeWindow,
      anchorEpoch: ANCHOR,
      visibility: comparisonVisibility(state),
      coverageDetails: state.coverageDetails,
      sourceCoverage: state.sourceManifest?.coverage ?? [],
    });
    expect(settled()).toEqual(direct);
    const outcome = settled();
    expect(outcome.status).not.toBe("unavailable");
    if (outcome.status !== "unavailable") expect(outcome.result.counts.total).toBe(2);
  });
});

describe("a comparison is invalidated by what it compared", () => {
  it("skips native scans when invalidated during cancellation registration", async () => {
    let acknowledgeRegistration!: () => void;
    const acknowledgement = new Promise<void>((resolve) => {
      acknowledgeRegistration = resolve;
    });
    const bridge = invoke.getMockImplementation();
    if (!bridge) throw new Error("Expected the Tauri mock bridge before cancellation registration");
    invoke.mockImplementation((name, args) =>
      name === "evtx_register_channel_query" ? acknowledgement : bridge(name, args)
    );

    const run = startComparison();
    const current = getComparisonState();
    if (current.phase !== "running") throw new Error("Expected an active comparison");
    const { requestId } = current;
    expect(invoke).toHaveBeenCalledWith("evtx_register_channel_query", { requestId });
    expect(comparisonQueries()).toHaveLength(0);

    cancelComparison();
    await expectReturned(run);
    expect(invoke).not.toHaveBeenCalledWith("evtx_release_channel_query", { requestId });
    acknowledgeRegistration();

    await vi.waitFor(() =>
      expect(invoke).toHaveBeenCalledWith("evtx_release_channel_query", { requestId })
    );
    expect(comparisonQueries()).toHaveLength(0);
    expect(cancelCalls()).not.toContain(requestId);
    expect(getComparisonState()).toEqual({ phase: "idle" });
  });

  it("keeps the native registration through the last cancelled worker reply", async () => {
    const run = startComparison();
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
    const [first, last] = comparisonQueries();
    const { requestId } = first.args;

    cancelComparison();
    await expectReturned(run);
    expect(cancelCalls()).toContain(requestId);
    first.resolve(reply(0));
    await nextTick();
    expect(invoke).not.toHaveBeenCalledWith("evtx_release_channel_query", { requestId });

    last.reject(new Error("query stopped"));
    await vi.waitFor(() =>
      expect(invoke).toHaveBeenCalledWith("evtx_release_channel_query", { requestId })
    );
    expect(getComparisonState()).toEqual({ phase: "idle" });
  });

  const changes: Array<[string, () => void | Promise<void>]> = [
    ...transientChanges,
    ["the source mode", () => useEvtxStore.setState({ sourceMode: "files" })],
    ["the source paths", () => useEvtxStore.setState({ sourcePaths: ["other.evtx"] })],
    ["the remote machine", () => useEvtxStore.setState({ remoteMachine: "SRV02" })],
    ["a channel being deselected", () => useEvtxStore.getState().toggleChannel("Application")],
    ["every channel being deselected", () => useEvtxStore.getState().deselectAllChannels()],
    ["the selected channels being replaced", () => useEvtxStore.getState().setSelectedChannels(new Set(["System"]))],
    ["the time window", () => useEvtxStore.getState().setTimeWindow("7d")],
    ["a level toggle", () => useEvtxStore.getState().toggleFilterLevel("Verbose")],
    ["the event ID filter", () => useEvtxStore.getState().setFilterEventIds("4624")],
    ["the search text", () => useEvtxStore.getState().setFilterSearch("needle")],
    [
      "the quick filter",
      () => useEvtxStore.getState().setQuickFilter({ ...DEFAULT_QUICK_FILTER, query: "x" }),
    ],
    ["a new load superseding the current one", () => useEvtxStore.getState().beginSourceOpen().finish()],
    // The audit of every change that removes, replaces or re-reads a compared channel's records, or
    // changes which channels are loaded: each of these reaches the store through a different path.
    [
      "a Clear of a compared channel",
      async () => {
        answerClear();
        await useEvtxStore.getState().clearChannel("System", true);
      },
    ],
    ["a refresh of the loaded channels", () => void useEvtxStore.getState().refreshLoadedChannels()],
    ["a Load of another channel", () => void useEvtxStore.getState().queryChannels(["Setup"])],
    ["a reset", () => useEvtxStore.getState().reset()],
  ];

  it.each(changes)("cancels a comparison in flight when %s changes", async (_name, change) => {
    const run = startComparison();
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
    const requestId = comparisonQueries()[0].args.requestId;

    await change();

    expect(getComparisonState()).toEqual({ phase: "idle" });
    expect(cancelCalls()).toContain(requestId);

    // The call returns without the abandoned queries having replied, and whatever they still
    // deliver or reply afterwards is dropped.
    await expectReturned(run);
    deliver("System", 0, [priorEvent("System")], requestId);
    comparisonQueries().forEach((query) => query.resolve(reply(1)));
    await nextTick();
    expect(getComparisonState()).toEqual({ phase: "idle" });
  });

  it.each(changes)("clears a finished comparison when %s changes", async (_name, change) => {
    const run = startComparison();
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
    const requestId = comparisonQueries()[0].args.requestId;
    complete("System", 0, 0, requestId);
    complete("Application", 0, 0, requestId);
    comparisonQueries().forEach((query) => query.resolve(reply(0)));
    await run;
    expect(getComparisonState().phase).toBe("settled");

    await change();

    expect(getComparisonState()).toEqual({ phase: "idle" });
    // A finished comparison has no query left to stop.
    expect(cancelCalls()).not.toContain(requestId);
  });

  describe("a cancelled comparison whose reads never reply", () => {
    let unhandled: unknown[];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    beforeEach(() => {
      unhandled = [];
      process.on("unhandledRejection", onUnhandled);
    });
    afterEach(() => {
      process.off("unhandledRejection", onUnhandled);
    });

    it("hands the call back at once, and drops what the reads deliver, reply or reject afterwards", async () => {
      const run = startComparison();
      await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
      const [system, application] = comparisonQueries();
      const requestId = system.args.requestId;

      cancelComparison();

      // Neither query was resolved: the call does not wait on a scan the backend may not have
      // stopped.
      await expectReturned(run);
      expect(getComparisonState()).toEqual({ phase: "idle" });
      expect(cancelCalls()).toContain(requestId);

      deliver("System", 0, [priorEvent("System")], requestId);
      complete("System", 1, 1, requestId);
      system.resolve(reply(1));
      application.reject(new Error("the scan was stopped"));
      await nextTick();
      await nextTick();

      expect(getComparisonState()).toEqual({ phase: "idle" });
      expect(unhandled).toEqual([]);
    });

    it("also hands the call back when a newer comparison supersedes it", async () => {
      const run = startComparison();
      await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
      const first = comparisonQueries().map((query) => query);
      const firstRequestId = first[0].args.requestId;

      const second = startComparison();
      await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(4));
      const secondRequestId = comparisonQueries()[2].args.requestId;
      expect(secondRequestId).not.toBe(firstRequestId);

      await expectReturned(run);
      expect(cancelCalls()).toContain(firstRequestId);
      expect(getComparisonState()).toMatchObject({ phase: "running", requestId: secondRequestId });

      // The first comparison's late reply cannot touch the one now running.
      deliver("System", 0, [priorEvent("System")], firstRequestId);
      first.forEach((query) => query.resolve(reply(1)));
      await nextTick();
      expect(getComparisonState()).toMatchObject({ phase: "running", requestId: secondRequestId });

      comparisonQueries()
        .filter((query) => query.args.requestId === secondRequestId)
        .forEach((query) => {
          complete(query.args.channels[0], 0, 0, secondRequestId);
          query.resolve(reply(0));
        });
      await second;
      const outcome = settled();
      expect(outcome.status).toBe("complete");
      if (outcome.status === "complete") expect(outcome.result.counts.total).toBe(0);
    });
  });

  describe("a Clear of a channel that is loaded but was not compared", () => {
    /**
     * Security is loaded and not selected: the operator can Clear it from the channel list, and no
     * comparison depends on it. Only a channel that is loaded can be cleared, so a Clear of one that
     * is not loaded (the state a test starts from) does not exercise the predicate at all.
     */
    function loadSecurityUnselected(): void {
      useEvtxStore.setState({
        channels: LIVE_CHANNELS.map(liveInfo),
        loadedChannels: new Set(LIVE_CHANNELS),
      });
      expect(useEvtxStore.getState().selectedChannels).toEqual(new Set(["System", "Application"]));
    }

    async function clearSecurity(): Promise<void> {
      answerClear();
      await useEvtxStore.getState().clearChannel("Security", true);
      expect(useEvtxStore.getState().loadedChannels).toEqual(new Set(["System", "Application"]));
    }

    it("leaves a comparison in flight alone", async () => {
      loadSecurityUnselected();
      const run = startComparison();
      await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
      const requestId = comparisonQueries()[0].args.requestId;

      await clearSecurity();

      expect(getComparisonState()).toMatchObject({ phase: "running", requestId });
      expect(cancelCalls()).toEqual([]);
      complete("System", 0, 0, requestId);
      complete("Application", 0, 0, requestId);
      comparisonQueries().forEach((query) => query.resolve(reply(0)));
      await run;
      expect(settled().status).toBe("complete");
    });

    it("leaves a finished comparison alone", async () => {
      loadSecurityUnselected();
      const run = startComparison();
      await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
      const requestId = comparisonQueries()[0].args.requestId;
      complete("System", 0, 0, requestId);
      complete("Application", 0, 0, requestId);
      comparisonQueries().forEach((query) => query.resolve(reply(0)));
      await run;
      expect(settled().status).toBe("complete");

      await clearSecurity();

      expect(getComparisonState().phase).toBe("settled");
      expect(settled().status).toBe("complete");
    });
  });

  it("leaves a comparison alone for changes that do not alter what it compared", async () => {
    const run = startComparison();
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
    const requestId = comparisonQueries()[0].args.requestId;

    useEvtxStore.setState({ records: [record("System")] });
    useEvtxStore.getState().setSelectedRecordId(5);
    useEvtxStore.getState().setSortField("level");
    useEvtxStore.getState().setSortDirection("desc");
    useEvtxStore.getState().setGroupBy(["level"]);
    useEvtxStore.getState().toggleGroup("k");

    expect(getComparisonState()).toMatchObject({ phase: "running", requestId });
    expect(cancelCalls()).toEqual([]);
    complete("System", 0, 0, requestId);
    complete("Application", 0, 0, requestId);
    comparisonQueries().forEach((query) => query.resolve(reply(0)));
    await run;
    expect(settled().status).toBe("complete");
  });
});

describe("the anchor of a live comparison", () => {
  beforeEach(freezeClockAtAnchor);

  const iso = (epoch: number) => new Date(epoch).toISOString();
  const windowJson = (anchor: number) =>
    JSON.stringify({
      kind: "between",
      from: iso(anchor - 2 * DAY),
      to: iso(anchor - DAY - 1).slice(0, -1) + "9999Z",
    });

  async function runAndSettle(nowEpoch: number) {
    const run = comparePreviousPeriod(nowEpoch);
    await settleComparisonQueries(2);
    await run;
    return comparisonQueries()[0].args.filter.time;
  }

  const tailNextSequences = new Map<string, number>();

  /** Lets a test start and stop a live tail through the real store actions. */
  function installTailBridge(): void {
    tailNextSequences.clear();
    const base = invoke.getMockImplementation();
    invoke.mockImplementation((name: string, rawArgs: unknown) => {
      const args = rawArgs as { channel: string; requestId: string };
      if (name === "evtx_start_tail" || name === "evtx_stop_tail") {
        return Promise.resolve({
          requestId: args.requestId,
          channel: args.channel,
          mode: "subscription",
          active: name === "evtx_start_tail",
          nextSequence: name === "evtx_start_tail"
            ? 0
            : tailNextSequences.get(`${args.requestId}\u0000${args.channel}`) ?? 0,
          coverageGaps: [],
        });
      }
      return base ? base(name, rawArgs) : Promise.resolve(undefined);
    });
  }

  function tailBatch(
    channel: string,
    records: EvtxRecord[],
    sequence = 0,
    requestId: string | null = useEvtxStore.getState().tailRequestId
  ): void {
    const key = `${requestId}\u0000${channel}`;
    tailNextSequences.set(key, Math.max(tailNextSequences.get(key) ?? 0, sequence + 1));
    listeners.get("evtx-tail-batch")?.({
      payload: {
        requestId,
        channel,
        sequence,
        mode: "subscription",
        records,
        coverageGaps: [],
      },
    });
  }

  it("is when the channels were read, not the time the caller passes", async () => {
    vi.setSystemTime(ANCHOR + 3 * HOUR);

    const time = await runAndSettle(ANCHOR + 3 * HOUR);

    expect(JSON.stringify(time)).toBe(windowJson(ANCHOR));
    const outcome = settled();
    expect(outcome.status).toBe("complete");
    if (outcome.status === "complete") {
      expect(outcome.result.prior.anchorEpoch).toBe(ANCHOR);
      expect(outcome.result.anchorBasis).toBe("load");
      expect(outcome.result.notes).toEqual([]);
    }
  });

  it("is unmoved by a criterion change hours after the load, which would only move a clock-based anchor", async () => {
    vi.setSystemTime(ANCHOR + 3 * HOUR);
    useEvtxStore.getState().setFilterSearch("needle");

    const time = await runAndSettle(ANCHOR + 3 * HOUR);

    expect(JSON.stringify(time)).toBe(windowJson(ANCHOR));
    const outcome = settled();
    expect(outcome.status).toBe("complete");
    if (outcome.status === "complete") expect(outcome.result.prior.anchorEpoch).toBe(ANCHOR);
  });

  it("follows a new load, which evaluates its window again", async () => {
    vi.setSystemTime(ANCHOR + 3 * HOUR);
    await resetStore();
    vi.setSystemTime(ANCHOR + 3 * HOUR);

    const time = await runAndSettle(ANCHOR);

    expect(JSON.stringify(time)).toBe(windowJson(ANCHOR + 3 * HOUR));
  });

  it("does not count its own queries as a read of the current period", async () => {
    await loadLiveAt(["System"], ANCHOR - 3 * HOUR);
    vi.setSystemTime(ANCHOR + HOUR);
    const requests = new Set<string>();
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const run = comparePreviousPeriod(ANCHOR + HOUR);
      const pending = () => comparisonQueries().filter((query) => !requests.has(query.args.requestId));
      await vi.waitFor(() => expect(pending()).toHaveLength(2));
      const latest = pending();
      const requestId = latest[0].args.requestId;
      requests.add(requestId);
      for (const query of latest) {
        expect(query.args.requestId).toBe(requestId);
        expect(JSON.stringify(query.args.filter.time)).toBe(windowJson(ANCHOR - 3 * HOUR));
        complete(query.args.channels[0], 0, 0, requestId);
        query.resolve(reply(0));
      }
      await run;
      const outcome = settled();
      expect(outcome.status).toBe("partial");
      if (outcome.status === "partial") {
        expect(outcome.result.channelsWithGaps).toEqual(["Application"]);
        expect(outcome.result.gaps).toEqual([
          `Current period: Application was read at ${iso(ANCHOR)}, 3 h after the comparison anchor ${iso(ANCHOR - 3 * HOUR)}, so the first 3 h of its current period is not covered.`,
        ]);
      }
    }
  });

  describe("with a live tail", () => {
    it("stays at the load when the tail starts after it, and does not claim the span the tail never read", async () => {
      // The tail subscribes to events that have not happened yet. Two hours after the load it
      // starts, so nothing between the load and the tail's start is in the records or in a gap.
      installTailBridge();
      vi.setSystemTime(ANCHOR + 2 * HOUR);
      await useEvtxStore.getState().startLiveTail();
      const tailEvent = record("System", { timestampEpoch: ANCHOR + 2 * HOUR + 60_000 });
      tailBatch("System", [tailEvent]);
      vi.setSystemTime(ANCHOR + 3 * HOUR);

      const time = await runAndSettle(ANCHOR + 3 * HOUR);

      expect(JSON.stringify(time)).toBe(windowJson(ANCHOR));
      const outcome = settled();
      expect(outcome.status).toBe("complete");
      if (outcome.status !== "complete") return;
      expect(outcome.result.prior.anchorEpoch).toBe(ANCHOR);
      expect(outcome.result.anchorBasis).toBe("load");
      expect(outcome.result.hasTailForComparedChannels).toBe(true);
      // The tail's event is on the grid and in `records`, and outside the period compared.
      expect(useEvtxStore.getState().records).toContain(tailEvent);
      const current = countCurrentPeriod(
        useEvtxStore.getState().records,
        outcome.result,
        {
          selectedChannels: useEvtxStore.getState().selectedChannels,
          filterLevels: useEvtxStore.getState().filterLevels,
          filterEventIds: "",
          filterSearch: "",
          quickFilter: DEFAULT_QUICK_FILTER,
        }
      );
      expect(current.counts.total).toBe(0);
      // It is set aside before any period is considered, not found to lie outside one.
      expect(current.outsideWindowRecords).toBe(0);
    });

    it("keeps an untimed tail row out of current-period coverage", async () => {
      installTailBridge();
      await useEvtxStore.getState().startLiveTail();
      const untimed = record("System", { timestampEpoch: null, timestamp: "" });
      tailBatch("System", [untimed]);
      await runAndSettle(ANCHOR);
      expect(useEvtxStore.getState().records).toContain(untimed);
      expect(settled()).toMatchObject({
        status: "complete",
        result: { channelsWithGaps: [], gaps: [], notes: [], hasTailForComparedChannels: true },
      });
    });

    it("does not count a tail event stamped before the anchor, as a late-delivered event is", async () => {
      // A subscription can deliver an event after the load has read the channel while its own
      // timestamp lies inside the period. The tail appends it; it must not be counted.
      installTailBridge();
      vi.setSystemTime(ANCHOR + HOUR);
      await useEvtxStore.getState().startLiveTail();
      const lateArrival = record("System", { timestampEpoch: ANCHOR - 30 * 60 * 1000 });
      tailBatch("System", [lateArrival]);
      vi.setSystemTime(ANCHOR + 2 * HOUR);

      await runAndSettle(ANCHOR + 2 * HOUR);

      const outcome = settled();
      expect(outcome.status).toBe("complete");
      if (outcome.status !== "complete") return;
      expect(useEvtxStore.getState().records).toContain(lateArrival);
      const current = countCurrentPeriod(useEvtxStore.getState().records, outcome.result, {
        selectedChannels: useEvtxStore.getState().selectedChannels,
        filterLevels: useEvtxStore.getState().filterLevels,
        filterEventIds: "",
        filterSearch: "",
        quickFilter: DEFAULT_QUICK_FILTER,
      });
      expect(current.counts.total).toBe(0);
      expect(outcome.result.hasTailForComparedChannels).toBe(true);
    });

    it("keeps saying so after the tail is stopped, since its events remain on the grid", async () => {
      installTailBridge();
      vi.setSystemTime(ANCHOR + HOUR);
      await useEvtxStore.getState().startLiveTail();
      tailBatch("System", [record("System", { timestampEpoch: ANCHOR + HOUR })]);
      await useEvtxStore.getState().stopLiveTail();
      expect(useEvtxStore.getState().tailRequestId).toBeNull();
      vi.setSystemTime(ANCHOR + 2 * HOUR);

      const time = await runAndSettle(ANCHOR + 2 * HOUR);

      expect(JSON.stringify(time)).toBe(windowJson(ANCHOR));
      const outcome = settled();
      expect(outcome.status).toBe("complete");
      if (outcome.status === "complete") {
        expect(outcome.result.hasTailForComparedChannels).toBe(true);
      }
    });

    it("still says so after another channel is loaded, since the tail's rows stay on the grid", async () => {
      installTailBridge();
      vi.setSystemTime(ANCHOR + HOUR);
      await useEvtxStore.getState().startLiveTail();
      tailBatch("System", [
        record("System", { timestampEpoch: ANCHOR + HOUR }),
        record("System", { timestampEpoch: ANCHOR - 30 * 60 * 1000 }),
      ]);
      // Loading a channel the comparison does not include begins a new request, which tears the
      // tail down; the rows it appended to the channels that load does not read stay.
      await loadLive(["Setup"]);
      vi.setSystemTime(ANCHOR + 2 * HOUR);
      expect(useEvtxStore.getState().tailRequestId).toBeNull();
      expect(
        useEvtxStore.getState().records.filter((r) => r.channel === "System")
      ).toHaveLength(2);

      await runAndSettle(ANCHOR + 2 * HOUR);

      const outcome = settled();
      expect(outcome.status).toBe("complete");
      if (outcome.status === "complete") expect(outcome.result.hasTailForComparedChannels).toBe(true);
    });

    it("notes a tail that is running on a compared channel before it has appended anything", async () => {
      // Nothing has been appended yet, but the rows are coming, and the note would otherwise be
      // missing from the one comparison that was made before the first of them.
      installTailBridge();
      await useEvtxStore.getState().startLiveTail();
      expect(useEvtxStore.getState().records).toEqual([]);

      await runAndSettle(ANCHOR);

      const outcome = settled();
      expect(outcome.status).toBe("complete");
      if (outcome.status === "complete") expect(outcome.result.hasTailForComparedChannels).toBe(true);
    });

    it("notes the tail for a compared channel that holds its rows or is tailed, and for no other", async () => {
      installTailBridge();
      // Rows the load read are not the tail's, however many a channel holds.
      useEvtxStore.setState({
        records: [record("System", { timestampEpoch: ANCHOR - HOUR }), record("Application")],
      });
      vi.setSystemTime(ANCHOR + HOUR);
      await useEvtxStore.getState().startLiveTail();
      tailBatch("Application", [record("Application")]);
      await useEvtxStore.getState().stopLiveTail();
      expect(useEvtxStore.getState().tailRequestId).toBeNull();
      vi.setSystemTime(ANCHOR + 2 * HOUR);

      // The tail is stopped and appended only to Application: comparing System alone has no tail
      // rows and no tail to wait for.
      useEvtxStore.setState({ selectedChannels: new Set(["System"]) });
      const alone = comparePreviousPeriod(ANCHOR + 2 * HOUR);
      await settleComparisonQueries(1);
      await alone;
      const systemOnly = settled();
      expect(systemOnly.status).toBe("complete");
      if (systemOnly.status === "complete") expect(systemOnly.result.notes).toEqual([]);

      // Comparing Application, which holds the tail's rows, is noted.
      useEvtxStore.setState({ selectedChannels: new Set(["Application"]) });
      const held = comparePreviousPeriod(ANCHOR + 2 * HOUR);
      await settleComparisonQueries(2);
      await held;
      const withRows = settled();
      expect(withRows.status).toBe("complete");
      if (withRows.status === "complete") expect(withRows.result.hasTailForComparedChannels).toBe(true);
    });

    it("does not note a tail that runs only on channels that are not compared", async () => {
      installTailBridge();
      await useEvtxStore.getState().startLiveTail();
      // The tail is running, but only on Application; System, which is compared, is not tailed.
      useEvtxStore.setState({
        tailChannels: new Set(["Application"]),
        selectedChannels: new Set(["System"]),
      });
      expect(useEvtxStore.getState().tailRequestId).not.toBeNull();

      const run = comparePreviousPeriod(ANCHOR);
      await settleComparisonQueries(1);
      await run;

      const outcome = settled();
      expect(outcome.status).toBe("complete");
      if (outcome.status === "complete") expect(outcome.result.hasTailForComparedChannels).toBe(false);
    });

    it("counts, from the records it is given, the tail rows it set aside, as the counts do", async () => {
      // The presenter states the exclusion count from the same rows as the comparison figures.
      installTailBridge();
      vi.setSystemTime(ANCHOR + HOUR);
      await useEvtxStore.getState().startLiveTail();
      tailBatch("System", [record("System")]);

      await runAndSettle(ANCHOR + HOUR);
      const outcome = settled();
      if (outcome.status !== "complete") throw new Error(`expected complete, got ${outcome.status}`);
      const visibility = comparisonVisibility(useEvtxStore.getState());
      const presentation = () => buildComparisonPresentation({
        state: getComparisonState(),
        availability: { available: true },
        timeZoneMode: "utc",
        snapshotEpoch: ANCHOR,
        cleared: false,
        countCurrent: () => {
          const tally = countCurrentPeriod(useEvtxStore.getState().records, outcome.result, visibility);
          return {
            errors: tally.counts.levels.Error,
            distinctIds: tally.counts.distinctEvents,
            tailExcluded: tally.tailExcluded,
            unplacedRecords: tally.unplacedRecords,
          };
        },
      });
      expect(presentation().notes).toEqual([
        "Left out of the current period: 1 event appended by the live tail.",
      ]);

      // The same result remains on show while the next chart snapshot counts new exclusions.
      tailBatch("System", [record("System"), record("System"), record("System")], 1);
      expect(getComparisonState()).toMatchObject({ phase: "settled" });
      const after = settled();
      if (after.status === "complete") expect(after.result.hasTailForComparedChannels).toBe(true);
      expect(presentation().notes).toEqual([
        "Left out of the current period: 4 events appended by the live tail.",
      ]);
    });

    describe("starting a tail", () => {
      /**
       * Holds each `evtx_start_tail` until the test lets it land; with `held`, only those channels'
       * starts are held and the others land at once.
       */
      function holdTailStarts(held?: ReadonlySet<string>): Array<() => void> {
        const landings: Array<() => void> = [];
        const base = invoke.getMockImplementation();
        invoke.mockImplementation((name: string, rawArgs: unknown) => {
          const args = rawArgs as { channel: string; requestId: string };
          if (name !== "evtx_start_tail" || (held && !held.has(args.channel))) {
            return base ? base(name, rawArgs) : Promise.resolve(undefined);
          }
          return new Promise((resolve) =>
            landings.push(() =>
              resolve({
                requestId: args.requestId,
                channel: args.channel,
                mode: "subscription",
                active: true,
                nextSequence: 0,
                coverageGaps: [],
              })
            )
          );
        });
        return landings;
      }

      it("cancels a comparison on show, which would otherwise be missing the note", async () => {
        await runAndSettle(ANCHOR);
        const settledOutcome = settled();
        expect(settledOutcome.status).toBe("complete");
        if (settledOutcome.status === "complete") expect(settledOutcome.result.notes).toEqual([]);

        installTailBridge();
        await useEvtxStore.getState().startLiveTail();

        expect(getComparisonState()).toEqual({ phase: "idle" });
      });

      it("cancels a comparison in flight, and stops its reads", async () => {
        const run = comparePreviousPeriod(ANCHOR);
        await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
        const requestId = comparisonQueries()[0].args.requestId;

        installTailBridge();
        await useEvtxStore.getState().startLiveTail();

        expect(getComparisonState()).toEqual({ phase: "idle" });
        expect(cancelCalls()).toContain(requestId);
        await expectReturned(run);
        comparisonQueries().forEach((query) => query.resolve(reply(0)));
        await nextTick();
        expect(getComparisonState()).toEqual({ phase: "idle" });
      });

      it("cancels a comparison made while the start was still awaiting the service, when the start lands", async () => {
        installTailBridge();
        const landings = holdTailStarts();
        const starting = useEvtxStore.getState().startLiveTail();
        await vi.waitFor(() => expect(landings).toHaveLength(2));
        expect(useEvtxStore.getState().tailRequestId).toBeNull();

        await runAndSettle(ANCHOR);
        expect(getComparisonState().phase).toBe("settled");

        landings.forEach((land) => land());
        await starting;

        expect(useEvtxStore.getState().tailRequestId).not.toBeNull();
        expect(getComparisonState()).toEqual({ phase: "idle" });
      });

      /**
       * Starts a tail over System, Application, Security and `others`, all loaded, with System and
       * Application selected: Security's start lands at once and its first batch arrives before
       * the starts of the compared channels do, so the tail request is set and the tail holds
       * Security and the other channels that landed, and the compared channels are not tailed yet.
       */
      async function startTailWithAnEarlyBatch(others: string[] = []) {
        const loaded = [...LIVE_CHANNELS, ...others];
        useEvtxStore.setState({ channels: loaded.map(liveInfo), loadedChannels: new Set(loaded) });
        installTailBridge();
        const landings = holdTailStarts(new Set(["System", "Application"]));
        const starting = useEvtxStore.getState().startLiveTail();
        await vi.waitFor(() => expect(landings).toHaveLength(2));
        const tailStart = invoke.mock.calls.find((call) => call[0] === "evtx_start_tail");
        const tailRequest = (tailStart?.[1] as { requestId?: string } | undefined)?.requestId;
        if (!tailRequest) throw new Error("Expected evtx_start_tail with a request ID");
        tailBatch("Security", [record("Security")], 0, tailRequest);
        expect(useEvtxStore.getState().tailRequestId).toBe(tailRequest);
        expect(useEvtxStore.getState().tailChannels).toEqual(new Set(["Security"]));
        return {
          tailRequest,
          starting,
          land: async () => {
            landings.forEach((land) => land());
            await starting;
          },
        };
      }

      it("cancels a comparison made after an early batch from another channel, when the compared channels' starts land", async () => {
        const tail = await startTailWithAnEarlyBatch();

        // The compared channels are not being tailed yet and hold no tail rows: no note.
        await runAndSettle(ANCHOR);
        const outcome = settled();
        expect(outcome.status).toBe("complete");
        if (outcome.status === "complete") expect(outcome.result.notes).toEqual([]);

        // Their starts land. The tail request does not change, but rows are about to arrive for
        // channels the result was made without a note for.
        await tail.land();

        expect(useEvtxStore.getState().tailChannels).toEqual(new Set(LIVE_CHANNELS));
        expect(getComparisonState()).toEqual({ phase: "idle" });
      });

      it("cancels a comparison in flight when one compared channel enters the tail on a write of its own", async () => {
        const tail = await startTailWithAnEarlyBatch();
        const run = comparePreviousPeriod(ANCHOR);
        await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
        const requestId = comparisonQueries()[0].args.requestId;
        expect(getComparisonState()).toMatchObject({ phase: "running", requestId });

        // System's own first batch arrives before its start lands. The tail request is as it was,
        // and System is the only compared channel to enter the tail in this write: Application,
        // the other, has not.
        tailBatch("System", [record("System")], 0, tail.tailRequest);

        expect(useEvtxStore.getState().tailChannels).toEqual(new Set(["Security", "System"]));
        expect(getComparisonState()).toEqual({ phase: "idle" });
        expect(cancelCalls()).toContain(requestId);

        // The starts that were held land and the abandoned queries reply: nothing comes back.
        await expectReturned(run);
        await tail.land();
        comparisonQueries().forEach((query) => query.resolve(reply(0)));
        await nextTick();
        expect(getComparisonState()).toEqual({ phase: "idle" });
      });

      it("leaves a comparison alone when a channel it did not compare joins the tail", async () => {
        const tail = await startTailWithAnEarlyBatch(["Setup"]);
        await runAndSettle(ANCHOR);
        expect(settled().status).toBe("complete");

        // Setup is loaded and not selected: its first batch adds it to the tail and tells the
        // result nothing it needs, so the result stays.
        tailBatch("Setup", [record("Setup")], 0, tail.tailRequest);

        expect(useEvtxStore.getState().tailChannels).toEqual(new Set(["Security", "Setup"]));
        expect(getComparisonState().phase).toBe("settled");
        await tail.land();
      });

      async function pendingSystemReplacement() {
        installTailBridge();
        await useEvtxStore.getState().startLiveTail();
        useEvtxStore.setState({ selectedChannels: new Set(["System"]) });
        const base = invoke.getMockImplementation();
        const starts: Array<{ requestId: string; fail: () => void }> = [];
        invoke.mockImplementation((name: string, rawArgs: unknown) => {
          const args = rawArgs as { channel: string; requestId: string };
          if (name === "evtx_clear_channel") {
            return Promise.resolve({
              channel: args.channel,
              result: { status: "denied", detail: "Access is denied." },
            });
          }
          if (name === "evtx_start_tail" && args.channel === "System") {
            return new Promise<never>((_resolve, reject) => {
              starts.push({ requestId: args.requestId, fail: () => reject(new Error("restart failed")) });
            });
          }
          return base ? base(name, rawArgs) : Promise.resolve(undefined);
        });

        const clearing = useEvtxStore.getState().clearChannel("System", true);
        await nextTick();
        const restart = starts[0];
        if (!restart) throw new Error("System replacement Start was not issued");
        expect(useEvtxStore.getState().tailChannels).toEqual(new Set(["Application"]));
        return { clearing, restart };
      }

      it.each(["progress", "terminal", "new comparison"] as const)(
        "handles synchronous %s during an early replacement row",
        async (update) => {
          const { clearing, restart } = await pendingSystemReplacement();
          const run = comparePreviousPeriod(ANCHOR);
          await untilQueries(1);
          const [first] = comparisonQueries();
          const { requestId } = first.args;
          if (update === "terminal") {
            first.resolve(reply(0));
            await nextTick();
            expect(getComparisonState()).toMatchObject({ phase: "running", requestId });
          }
          const early = record("System", { timestampEpoch: ANCHOR - HOUR });
          let newer: Promise<void> | undefined;
          const unsubscribe = useEvtxStore.subscribe((state) => {
            if (!state.records.includes(early)) return;
            unsubscribe();
            if (update === "progress") {
              progress("System", 7, requestId);
              expect(getComparisonState()).toMatchObject({ phase: "running", requestId, scanned: 7 });
            } else if (update === "terminal") {
              complete("System", 0, 0, requestId);
              expect(settled()).toMatchObject({ status: "complete", result: { notes: [] } });
            } else {
              newer = comparePreviousPeriod(ANCHOR);
            }
          });
          try {
            tailBatch("System", [early], 0, restart.requestId);
          } finally {
            unsubscribe();
            restart.fail();
          }
          await expect(clearing).resolves.toMatchObject({ status: "denied" });
          const afterAppend = getComparisonState();
          if (update !== "terminal") {
            complete("System", 0, 0, requestId);
            first.resolve(reply(0));
          }
          await run;
          if (update === "terminal") expect(cancelCalls()).not.toContain(requestId);
          else expect(cancelCalls()).toContain(requestId);
          if (update !== "new comparison") {
            expect(afterAppend).toEqual({ phase: "idle" });
            expect(getComparisonState()).toEqual({ phase: "idle" });
          } else {
            if (!newer) throw new Error("The subscriber did not start a comparison");
            await untilQueries(2);
            const second = comparisonQueries()[1];
            expect(second.args.requestId).not.toBe(requestId);
            expect(afterAppend).toMatchObject({ phase: "running", requestId: second.args.requestId });
            complete("System", 0, 0, second.args.requestId);
            second.resolve(reply(0));
            await newer;
            expect(settled()).toMatchObject({
              status: "complete",
              result: { notes: [], hasTailForComparedChannels: true },
            });
          }
        }
      );

      it("invalidates a comparison when a failed replacement delivered an early tail row", async () => {
        const { clearing, restart } = await pendingSystemReplacement();
        const run = comparePreviousPeriod(ANCHOR);
        await untilQueries(1);
        const [query] = comparisonQueries();
        expect(query.args.channels).toEqual(["System"]);
        complete("System", 0, 0, query.args.requestId);
        query.resolve(reply(0));
        await run;
        expect(settled()).toMatchObject({ status: "complete", result: { notes: [] } });

        const early = record("System", { timestampEpoch: ANCHOR - HOUR });
        tailBatch("System", [early], 0, restart.requestId);
        restart.fail();
        await expect(clearing).resolves.toMatchObject({ status: "denied" });
        expect(useEvtxStore.getState().records).toContain(early);
        expect(getComparisonState()).toEqual({ phase: "idle" });
      });

      it("also cancels it when a denied Clear restarts the tail", async () => {
        installTailBridge();
        await useEvtxStore.getState().startLiveTail();
        await runAndSettle(ANCHOR);
        expect(getComparisonState().phase).toBe("settled");
        const base = invoke.getMockImplementation();
        invoke.mockImplementation((name: string, rawArgs: unknown) =>
          name === "evtx_clear_channel"
            ? Promise.resolve({
                channel: (rawArgs as { channel: string }).channel,
                result: { status: "denied", detail: "Access is denied." },
              })
            : base
              ? base(name, rawArgs)
              : Promise.resolve(undefined)
        );

        await useEvtxStore.getState().clearChannel("System", true);

        expect(getComparisonState()).toEqual({ phase: "idle" });
      });

      it("leaves a comparison on show when the tail is stopped, which adds nothing to the grid", async () => {
        installTailBridge();
        await useEvtxStore.getState().startLiveTail();
        await runAndSettle(ANCHOR);
        expect(getComparisonState().phase).toBe("settled");

        await useEvtxStore.getState().stopLiveTail();

        expect(useEvtxStore.getState().tailRequestId).toBeNull();
        expect(getComparisonState().phase).toBe("settled");
      });

      it("leaves a comparison alone for an append under a tail that was already running", async () => {
        installTailBridge();
        await useEvtxStore.getState().startLiveTail();
        const run = comparePreviousPeriod(ANCHOR);
        await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
        const requestId = comparisonQueries()[0].args.requestId;

        tailBatch("System", [record("System")]);
        tailBatch("Application", [record("Application")]);
        expect(getComparisonState()).toMatchObject({ phase: "running", requestId });

        for (const query of comparisonQueries()) {
          complete(query.args.channels[0], 0, 0, requestId);
          query.resolve(reply(0));
        }
        await run;
        expect(getComparisonState().phase).toBe("settled");
        tailBatch("System", [record("System")], 1);
        expect(getComparisonState().phase).toBe("settled");
      });
    });

    it("adds no note once a tail that appended nothing has been stopped", async () => {
      installTailBridge();
      await useEvtxStore.getState().startLiveTail();
      await useEvtxStore.getState().stopLiveTail();
      expect(useEvtxStore.getState().tailRequestId).toBeNull();

      await runAndSettle(ANCHOR);

      const outcome = settled();
      expect(outcome.status).toBe("complete");
      if (outcome.status === "complete") expect(outcome.result.notes).toEqual([]);
    });
  });
});

describe("the current period's own gaps", () => {
  beforeEach(freezeClockAtAnchor);

  async function compareAndSettle() {
    const run = comparePreviousPeriod(ANCHOR);
    await vi.waitFor(() => expect(comparisonQueries().length).toBeGreaterThan(0));
    const queued = comparisonQueries();
    for (const query of queued) {
      complete(query.args.channels[0], 0, 0, query.args.requestId);
      query.resolve(reply(0));
    }
    await run;
    return settled();
  }

  const renderGap = {
    source: "System",
    kind: "record" as const,
    reason: "40 events could not be rendered and are missing from this view",
  };

  it("marks only the current channel with a visible untimed row as partial", async () => {
    await resetStore({ records: [record("System", { timestampEpoch: null, timestamp: "" })] });
    const outcome = await compareAndSettle();
    expect(outcome.status).toBe("partial");
    if (outcome.status !== "partial") return;
    expect(outcome.result.channelsWithGaps).toEqual(["System"]);
    expect(outcome.result.gaps).toEqual([expect.stringMatching(/^Current period:/)]);
    expect(outcome.result.counts.channels.get("System")).toBe(0);
    const { records, selectedChannels, filterLevels, filterEventIds, filterSearch, quickFilter } = useEvtxStore.getState();
    const current = countCurrentPeriod(records, outcome.result, {
      selectedChannels, filterLevels, filterEventIds, filterSearch, quickFilter,
    });
    expect(current.unplacedRecords).toBe(1);
    expect(current.counts.channels.has("System")).toBe(false);
    expect(current.counts.channels.get("Application")).toBe(0);
  });

  it("ignores an untimed current row hidden by the event ID filter", async () => {
    await resetStore({ records: [record("System", { timestampEpoch: null, timestamp: "", eventId: 1 })], filterEventIds: "2" });
    expect(await compareAndSettle()).toMatchObject({
      status: "complete",
      result: { channelsWithGaps: [], gaps: [] },
    });
  });

  it("makes the comparison partial, with the gap stated, for a loaded channel that is missing events", async () => {
    await resetStore({ coverageDetails: [renderGap] });

    const outcome = await compareAndSettle();

    expect(outcome.status).toBe("partial");
    if (outcome.status === "partial") {
      expect(outcome.result.gaps).toEqual([
        "Current period: System: 40 events could not be rendered and are missing from this view",
      ]);
    }
  });

  it.each(["tailDelivery", "tailReceiptMissing"] as const)(
    "excludes %s from the frozen comparison but retains a scan gap for the same channel",
    async (kind) => {
      const loss = { source: "System", kind, tailSequence: 3, reason: "live tail batch 3 was not received" };
      useEvtxStore.setState({ coverageDetails: [loss] });
      expect(await compareAndSettle()).toMatchObject({
        status: "complete",
        result: { gaps: [], channelsWithGaps: [] },
      });

      installBridge();
      await resetStore({ coverageDetails: [loss, renderGap] });
      expect(await compareAndSettle()).toMatchObject({
        status: "partial",
        result: { channelsWithGaps: ["System"], gaps: [`Current period: System: ${renderGap.reason}`] },
      });
    },
  );

  it("publishes the compared channels, and marks a channel with a reported hole as untrustworthy at zero", async () => {
    await resetStore({ coverageDetails: [renderGap] });

    const outcome = await compareAndSettle();

    expect(outcome.status).toBe("partial");
    if (outcome.status !== "partial") return;
    expect(outcome.result.comparedChannels).toEqual(["System", "Application"]);
    expect(outcome.result.channelsWithGaps).toEqual(["System"]);
  });

  it("reports a selected denied channel without rows while querying only loaded channels", async () => {
    await resetStore({
      records: [record("System")],
      channels: [liveInfo("System"), liveInfo("Security")],
      selectedChannels: new Set(["System", "Security"]),
      loadedChannels: new Set(["System"]),
      coverageDetails: [
        { source: "Security", kind: "accessDenied", unreadChannel: "Security", reason: "access denied" },
      ],
    });

    const outcome = await compareAndSettle();

    expect(comparisonQueries().map((query) => query.args.channels)).toEqual([["System"]]);
    expect(outcome).toMatchObject({
      status: "partial",
      result: {
        comparedChannels: ["System"],
        gaps: ["Current period: Security: access denied"],
      },
    });
  });

  it("reports a newly denied channel after refreshing and comparing again", async () => {
    await resetStore({
      channels: [liveInfo("System"), liveInfo("Security")],
      selectedChannels: new Set(["System", "Security"]),
      loadedChannels: new Set(["System", "Security"]),
    });
    const denial = { source: "Security", kind: "accessDenied", unreadChannel: "Security", reason: "access denied" };
    invoke.mockImplementation(async (_name: string, rawArgs: unknown) => {
      const args = rawArgs as QueryArgs;
      return args.channels[0] === "Security"
        ? streamedReply(args, [], [denial])
        : streamedReply(args, [record("System")]);
    });
    const generation = await withClockRunning(useEvtxStore.getState().refreshLoadedChannels());
    expect(generation).toBe(useEvtxStore.getState().loadGeneration);
    expect(useEvtxStore.getState().loadedChannels).toEqual(new Set(["System"]));
    installBridge();

    expect(await compareAndSettle()).toMatchObject({
      status: "partial",
      result: { comparedChannels: ["System"], gaps: ["Current period: Security: access denied"] },
    });
    expect(comparisonQueries().map((query) => query.args.channels)).toEqual([["System"]]);
  });

  it("keeps a selected denial when refreshing only the loaded channels before comparison", async () => {
    await resetStore({
      channels: [liveInfo("System"), liveInfo("Security")],
      selectedChannels: new Set(["System", "Security"]),
      loadedChannels: new Set(["System"]),
      coverageDetails: [
        { source: "Security", kind: "accessDenied", unreadChannel: "Security", reason: "access denied" },
      ],
    });
    invoke.mockImplementation(async (_name: string, rawArgs: unknown) =>
      streamedReply(rawArgs as QueryArgs, [record("System")])
    );
    const generation = await withClockRunning(useEvtxStore.getState().refreshLoadedChannels());
    expect(generation).toBe(useEvtxStore.getState().loadGeneration);
    expect(useEvtxStore.getState().coverageDetails).toContainEqual(
      expect.objectContaining({ source: "Security", kind: "accessDenied" }),
    );
    installBridge();

    expect(await compareAndSettle()).toMatchObject({
      status: "partial",
      result: { comparedChannels: ["System"], gaps: ["Current period: Security: access denied"] },
    });
    expect(comparisonQueries().map((query) => query.args.channels)).toEqual([["System"]]);
  });

  it("reports a selected sibling watch denial before refresh without counting tail delivery loss", async () => {
    const refusal = { source: "Security", kind: "accessDenied", reason: "Polling read was refused" };
    await resetStore({
      records: [record("Application")],
      channels: [liveInfo("Application"), liveInfo("Security")],
      selectedChannels: new Set(["Application", "Security"]),
      loadedChannels: new Set(["Application"]),
      tailCoverageGaps: [
        refusal,
        { ...refusal, source: "HOST-B/Security", remoteMachine: "HOST-B", unreadChannel: "Security" },
        { ...refusal, source: "System" },
        { source: "Security", kind: "tailDelivery", tailSequence: 3, reason: "live tail batch 3 was not received" },
      ],
    });

    expect(await compareAndSettle()).toMatchObject({
      status: "partial",
      result: { comparedChannels: ["Application"], gaps: ["Current period: Security: Polling read was refused"] },
    });
    expect(comparisonQueries().map((query) => query.args.channels)).toEqual([["Application"]]);
  });

  it.each([
    { action: "load", providerOnly: false },
    { action: "refresh", providerOnly: false },
    { action: "refresh", providerOnly: true },
  ])("reports a selected channel with only error messages after $action (provider gap: $providerOnly)", async ({ action, providerOnly }) => {
    const names = ["System", "Security"];
    const error = "Security: Read interrupted.";
    await resetStore({
      channels: names.map(liveInfo),
      selectedChannels: new Set(names),
      loadedChannels: new Set(action === "load" ? [] : names),
    });
    invoke.mockImplementation(async (_name: string, rawArgs: unknown) => {
      const args = rawArgs as QueryArgs;
      const provider = { source: "Security", kind: "provider", reason: "message text unavailable" };
      return args.channels[0] === "Security"
        ? { ...streamedReply(args, [], providerOnly ? [provider] : []), errorMessages: [error] }
        : streamedReply(args, [record("System")]);
    });
    const store = useEvtxStore.getState();
    if (action === "load") await withClockRunning(store.queryChannels(names));
    else await withClockRunning(store.refreshLoadedChannels());
    expect(useEvtxStore.getState().loadedChannels).toEqual(new Set(["System"]));
    expect(useEvtxStore.getState().coverageGaps).toContain(error);
    installBridge();

    expect(await compareAndSettle()).toMatchObject({
      status: "partial",
      result: { comparedChannels: ["System"], gaps: [`Current period: ${error}`] },
    });
    expect(comparisonQueries().map((query) => query.args.channels)).toEqual([["System"]]);
  });

  it("does not count a gap that belongs to a channel the comparison does not read", async () => {
    await resetStore({
      coverageDetails: [{ ...renderGap, source: "Security" }],
      selectedChannels: new Set(["System"]),
    });
    expect((await compareAndSettle()).status).toBe("complete");
  });

  it.each([
    { via: "batch", channels: ["Application"], terminal: 1 },
    { via: "batch", channels: ["Application", "System"], terminal: 2 },
    { via: "reply", channels: ["Application"], terminal: 1 },
    { via: "reply", channels: ["Application", "System"], terminal: 2 },
    { via: "batch", channels: ["System"], terminal: 2 },
  ])("keeps a current System gap for $via rows $channels and terminal $terminal", async ({ via, channels, terminal }) => {
    useEvtxStore.setState({ selectedChannels: new Set(["System"]), loadedChannels: new Set<string>() });
    const rows = channels.map((channel) => record(channel));
    const foreignSeen = new Set<string>();
    const unsubscribe = useEvtxStore.subscribe(({ records }) => {
      for (const row of records) if (row.channel !== "System") foreignSeen.add(row.channel);
    });
    try {
      const load = useEvtxStore.getState().queryChannels(["System"]);
      await untilQueries(1);
      const [query] = queries;
      const { requestId } = query.args;
      if (via === "batch") deliver("System", 0, rows, requestId);
      complete("System", via === "batch" ? 1 : 0, terminal, requestId);
      query.resolve(reply(rows.length, {
        channels: [{ ...liveInfo("System"), eventCount: rows.length }],
        records: via === "reply" ? rows : [],
      }));
      await withClockRunning(load);
    } finally {
      unsubscribe();
    }

    const state = useEvtxStore.getState();
    expect.soft([...foreignSeen]).toEqual([]);
    expect.soft(state.records.map((row) => row.eventRecordId)).toEqual(
      rows.filter((row) => row.channel === "System").map((row) => row.eventRecordId)
    );
    expect.soft(state.coverageDetails).toContainEqual(expect.objectContaining({ source: "System" }));

    invoke.mockImplementation(async (name: string, rawArgs: unknown) =>
      name === "evtx_query_channels" ? streamedReply(rawArgs as QueryArgs, []) : undefined
    );
    await withClockRunning(startComparison());
    const outcome = settled();
    expect(["partial", "unavailable"]).toContain(outcome.status);
    if (outcome.status === "partial") expect(outcome.result.channelsWithGaps).toEqual(["System"]);
  });

  it.each([
    { evidence: "a mirrored provider diagnostic", interrupted: false },
    { evidence: "an independent read interruption alongside a provider diagnostic", interrupted: true },
  ])("reconciles $evidence from the current load before comparing", async ({ interrupted }) => {
    useEvtxStore.setState({ selectedChannels: new Set(["System"]), loadedChannels: new Set<string>() });
    const row = record("System");
    const provider = { source: "System", kind: "provider", reason: "message text unavailable" };
    const error = "System: Read interrupted.";
    invoke.mockImplementation(async (_name: string, rawArgs: unknown) => ({
      ...streamedReply(rawArgs as QueryArgs, [row], [provider]),
      errorMessages: ["System: message text unavailable", ...(interrupted ? [error, error] : [])],
    }));
    await withClockRunning(useEvtxStore.getState().queryChannels(["System"]));
    installBridge();
    expect(useEvtxStore.getState().loadedChannels.has("System")).toBe(true);
    expect(useEvtxStore.getState().records.map((entry) => entry.eventRecordId)).toEqual([row.eventRecordId]);

    const outcome = await compareAndSettle();
    expect(outcome.status).toBe(interrupted ? "partial" : "complete");
    if (outcome.status === "complete" || outcome.status === "partial") {
      expect(outcome.result.channelsWithGaps).toEqual(interrupted ? ["System"] : []);
      expect(outcome.result.gaps).toEqual(interrupted ? [`Current period: ${error}`] : []);
    }
  });

  it("counts a provider-description gap only while a search reads the message text", async () => {
    const providerGap = {
      source: "System",
      kind: "provider" as const,
      reason: "message text unavailable",
    };
    await resetStore({ coverageDetails: [providerGap] });
    expect((await compareAndSettle()).status).toBe("complete");

    await resetStore({ coverageDetails: [providerGap], filterSearch: "timeout" });
    const outcome = await compareAndSettle();
    expect(outcome.status).toBe("partial");
    if (outcome.status === "partial") {
      expect(outcome.result.gaps).toEqual(["Current period: System: message text unavailable"]);
    }
  });
});

describe("a channel delivered by subscriptions", () => {
  beforeEach(freezeClockAtAnchor);

  async function compareWith(names: string[]) {
    await loadLive(["ForwardedEvents"]);
    vi.setSystemTime(ANCHOR);
    useEvtxStore.setState({ selectedChannels: new Set(names) });
    const run = comparePreviousPeriod(ANCHOR);
    await settleComparisonQueries(names.length);
    await run;
    return settled();
  }

  it("notes that events written after the read are not counted, as a note and not a gap", async () => {
    const outcome = await compareWith(["System", "ForwardedEvents"]);

    expect(outcome.status).toBe("complete");
    if (outcome.status === "complete") {
      expect(outcome.result.notes).toEqual([
        "ForwardedEvents is delivered by subscriptions; events written to it after the read are not counted, so the current period can be low against the previous period.",
      ]);
      expect(outcome.result.gaps).toEqual([]);
    }
  });

  it("adds no such note when ForwardedEvents is not compared", async () => {
    const outcome = await compareWith(["System"]);

    expect(outcome.status).toBe("complete");
    if (outcome.status === "complete") expect(outcome.result.notes).toEqual([]);
  });
});

describe("a remote source", () => {
  beforeEach(freezeClockAtAnchor);

  it("notes whose clock cut the periods, without calling it a gap", async () => {
    await resetStore({ remoteMachine: "SRV01" });
    const run = comparePreviousPeriod(ANCHOR);
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
    for (const query of comparisonQueries()) {
      complete(query.args.channels[0], 0, 0, query.args.requestId);
      query.resolve(reply(0));
    }
    await run;

    const outcome = settled();
    expect(outcome.status).toBe("complete");
    if (outcome.status === "complete") {
      expect(outcome.result.notes).toEqual(["Periods are computed on this computer's clock"]);
    }
  });
});

describe("a comparison's progress", () => {
  beforeEach(freezeClockAtAnchor);

  it("reaches the comparison and not the load", async () => {
    void comparePreviousPeriod(ANCHOR);
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
    const requestId = comparisonQueries()[0].args.requestId;
    useEvtxStore.setState({ loadingChannel: "Application", loadingProgress: 7 });

    progress("System", 1_000, requestId);
    progress("Application", 250, requestId);

    expect(getComparisonState()).toMatchObject({ phase: "running", scanned: 1_250 });
    expect(useEvtxStore.getState().loadingProgress).toBe(7);
    expect(useEvtxStore.getState().loadingChannel).toBe("Application");
  });
});

describe("what makes a comparison depend on the clock and the columns", () => {
  beforeEach(freezeClockAtAnchor);

  async function runningComparison() {
    const run = comparePreviousPeriod(ANCHOR);
    await vi.waitFor(() => expect(comparisonQueries()).toHaveLength(2));
    return { run, requestId: comparisonQueries()[0].args.requestId };
  }

  const changes: Array<[string, () => void]> = [
    ["the time zone", () => useEvtxStore.getState().setTimeZoneMode("utc")],
    ["the column order", () => useEvtxStore.getState().moveColumnBy("level", 1)],
  ];

  it.each(changes)("is cancelled by %s while a quick filter reads it", async (_name, change) => {
    useEvtxStore.getState().setQuickFilter({ ...DEFAULT_QUICK_FILTER, query: "needle" });
    const { requestId } = await runningComparison();

    change();

    expect(getComparisonState()).toEqual({ phase: "idle" });
    expect(cancelCalls()).toContain(requestId);
  });

  it.each(changes)("survives %s when no quick filter is set", async (_name, change) => {
    const { requestId } = await runningComparison();

    change();

    expect(getComparisonState()).toMatchObject({ phase: "running", requestId });
    expect(cancelCalls()).toEqual([]);
  });
});
