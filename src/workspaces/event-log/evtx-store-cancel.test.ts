/**
 * Stopping an in-flight live channel load.
 *
 * The explicit Load is deliberately unbounded, because a whole channel has to stay reachable by an
 * operator who asks for it. On a channel the size of the measured Security log that read is
 * minutes long, so the operator gets a stop control and an honest report of what a stopped read
 * did not fetch. These tests pin both halves of that contract: the stop command goes out under the
 * current request, and a reply that carries a `cancelled` coverage gap leaves the partial records
 * visible without marking the channel loaded — Load stays available for a fresh full read.
 *
 * The Tauri bridge is mocked because the store imports it at module scope.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";
import { deferred } from "../../test-utils/deferred";
import type { EvtxLevel, EvtxRecord } from "./types";

const invoke = vi.hoisted(() => vi.fn());

const listeners = vi.hoisted(() => new Map<string, (event: { payload: unknown }) => void>());
vi.mock("@tauri-apps/api/core", () => ({ invoke }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn((name: string, handler: (event: { payload: unknown }) => void) => {
    listeners.set(name, handler);
    return Promise.resolve(() => {});
  }),
}));

const { cancelActiveLoad, useEvtxStore } = await import("./evtx-store");

const ALL_LEVELS: EvtxLevel[] = [
  "Critical",
  "Error",
  "Warning",
  "Information",
  "Verbose",
];

function recordFor(channelName: string, id: number): EvtxRecord {
  return {
    id,
    eventRecordId: id,
    timestamp: "2026-08-12T12:00:00.000Z",
    timestampEpoch: 1_000 + id,
    provider: "P",
    channel: channelName,
    eventId: 1,
    level: "Information",
    computer: "C",
    message: "m",
    eventData: [],
    rawXml: "<Event/>",
    sourceLabel: "Live",
    mapped: [],
  };
}

interface QueryArgs {
  channels?: string[];
  maxEvents?: number | null;
  requestId?: string;
}

function requireQuery(args: QueryArgs | undefined) {
  const channel = args?.channels?.[0];
  const requestId = args?.requestId;
  if (typeof channel !== "string" || !channel.trim()) throw new Error("Missing query channel");
  if (typeof requestId !== "string" || !requestId.trim()) throw new Error("Missing query request ID");
  return { channel, requestId };
}

/** Delivers a record batch the way the backend emits one. */
function deliver(
  channelName: string,
  sequence: number,
  records: EvtxRecord[],
  requestId: string | undefined
): void {
  listeners.get("evtx-record-batch")?.({
    payload: { requestId, channel: channelName, sequence, records },
  });
}

/** Delivers the terminal marker that says a channel's batches are done. */
function complete(
  channelName: string,
  sequenceCount: number,
  totalRecords: number,
  requestId: string | undefined
): void {
  listeners.get("evtx-record-stream-complete")?.({
    payload: { requestId, channel: channelName, sequenceCount, totalRecords },
  });
}

function resetStore() {
  useEvtxStore.setState({
    records: [],
    channels: [],
    coverageGaps: [],
    coverageDetails: [],
    sourceManifest: null,
    loadedChannels: new Set<string>(),
    selectedChannels: new Set<string>(),
    remoteMachine: null,
    sourceMode: null,
    isLoading: false,
    loadError: null,
    timeWindow: "24h",
    filterLevels: new Set<EvtxLevel>(ALL_LEVELS),
    filterEventIds: "",
  });
}

describe("cancelling an in-flight channel load", () => {
  beforeEach(() => {
    invoke.mockReset();
    resetStore();
  });

  it("sends the stop command under the request that is currently reading", async () => {
    invoke.mockResolvedValue(undefined);
    useEvtxStore.setState({ isLoading: true });

    await cancelActiveLoad();

    expect(invoke).toHaveBeenCalledTimes(1);
    expect(invoke).toHaveBeenCalledWith("evtx_cancel_channel_query", {
      requestId: expect.any(String) as string,
    });
  });

  it("stays silent when nothing is loading", async () => {
    await cancelActiveLoad();

    expect(invoke).not.toHaveBeenCalled();
  });

  it("keeps a selected sibling refusal when stopping a Load waiting for Clear", async () => {
    const pending = deferred<{ channel: string; result: { status: "cleared" } }>();
    const refusal = { source: "Setup", kind: "accessDenied" as const, reason: "Polling read was refused" };
    useEvtxStore.setState({
      sourceMode: "live", loadedChannels: new Set(["Application", "Security"]),
      selectedChannels: new Set(["Application", "Security", "Setup", "System"]),
      tailCoverageGaps: [refusal],
    });
    invoke.mockImplementation((name: string) => name === "evtx_clear_channel" ? pending.promise : undefined);
    const gaps = () => {
      const { coverageDetails, tailCoverageGaps } = useEvtxStore.getState();
      return [...coverageDetails, ...tailCoverageGaps];
    };
    const clear = useEvtxStore.getState().clearChannel("Application", true);
    const load = useEvtxStore.getState().queryChannels(["System"]);
    const waiting = gaps();
    await cancelActiveLoad();
    const stopped = gaps();
    pending.resolve({ channel: "Application", result: { status: "cleared" } });
    await expect(clear).resolves.toEqual({ status: "cleared" });
    await load;
    const settled = gaps();
    useEvtxStore.setState({ tailCoverageGaps: [] });
    expect(invoke).not.toHaveBeenCalledWith("evtx_query_channels", expect.anything());
    expect(waiting).toEqual([refusal]);
    expect.soft(stopped).toEqual([refusal]);
    expect(settled).toEqual([refusal]);
  });

  it("stops a Load waiting for Clear before any query starts", async () => {
    const pendingClear = deferred<{ channel: string; result: { status: "cleared" } }>();
    useEvtxStore.setState({ sourceMode: "live", loadedChannels: new Set(["Application", "Security"]) });
    invoke.mockImplementation(async (name: string) => {
      if (name === "evtx_clear_channel") return pendingClear.promise;
      if (name === "evtx_query_channels") throw new Error("query started after Stop");
      return undefined;
    });

    const clear = useEvtxStore.getState().clearChannel("Application", true);
    const load = useEvtxStore.getState().queryChannels(["System"]);
    const loadingBeforeStop = useEvtxStore.getState().isLoading;
    useEvtxStore.getState().setFilterEventIds("1000");
    await cancelActiveLoad();
    const loadingAfterStop = useEvtxStore.getState().isLoading;
    pendingClear.resolve({ channel: "Application", result: { status: "cleared" } });
    await expect(clear).resolves.toEqual({ status: "cleared" });
    await load;

    expect(loadingBeforeStop).toBe(true);
    expect(loadingAfterStop).toBe(false);
    expect(invoke).not.toHaveBeenCalledWith("evtx_query_channels", expect.anything());
  });

  it.each([1, 5])("keeps a stopped remote refresh visible and starts no queued reads (%i channels)", async (count) => {
    const machine = "lab-host";
    const names = ["Security", "System", "Application", "Setup", "ForwardedEvents"].slice(0, count);
    const initial = names.slice(0, 4);
    const sourceType = { remote: { machine } };
    const started: string[] = [];
    const release = deferred<void>();
    useEvtxStore.setState({
      sourceMode: "live",
      remoteMachine: machine,
      channels: names.map((name) => ({ name, eventCount: 1, sourceType })),
      loadedChannels: new Set(names),
      selectedChannels: new Set(names),
    });
    invoke.mockImplementation(async (name: string, args: QueryArgs) => {
      if (name !== "evtx_query_remote_channels") return undefined;
      const { channel } = requireQuery(args);
      started.push(channel);
      deliver(channel, 0, [{ ...recordFor(channel, 1), sourceLabel: `Remote: ${machine}` }], args.requestId);
      await release.promise;
      complete(channel, 1, 1, args.requestId);
      const source = `${machine}/${channel}`;
      const reason = "operator stopped the load after 1 events were fetched (the channel may hold more)";
      return {
        records: [], channels: [{ name: channel, eventCount: 1, sourceType }],
        totalRecords: 1, parseErrors: 0, errorMessages: [`${source}: ${reason}`],
        coverageGaps: [{ source, kind: "cancelled", reason }],
      };
    });

    const refresh = useEvtxStore.getState().refreshLoadedChannels();
    await vi.waitFor(() => expect(started).toEqual(initial));
    await cancelActiveLoad();
    release.resolve(undefined);
    await refresh;

    const state = useEvtxStore.getState();
    expect(started).toEqual(initial);
    expect(state.records.map((row) => row.channel).sort()).toEqual([...initial].sort());
    expect(state.loadedChannels.size).toBe(0);
    expect(state.selectedChannels).toEqual(new Set(names));
    expect(state.coverageDetails).toContainEqual(expect.objectContaining({
      source: "lab-host/Security", kind: "cancelled",
    }));
    for (const channel of names.slice(4)) {
      expect(state.coverageDetails).toContainEqual(expect.objectContaining({
        source: `${machine}/${channel}`, kind: "cancelled",
        reason: "operator stopped the load before this channel was read",
      }));
    }
    expect(state).toMatchObject({ sourceMode: "live", remoteMachine: machine, isLoading: false });
  });

  it.each([false, true])("keeps earlier retry evidence when Stop skips a channel (queued filter %s)", async (editFilter) => {
    const channels = ["Security", "System", "Application", "Setup", "ForwardedEvents"];
    const prior = { source: "ForwardedEvents", kind: "record" as const, reason: "earlier unreadable event" };
    useEvtxStore.setState({
      sourceMode: "live", selectedChannels: new Set(channels),
      records: [recordFor(prior.source, 99)], coverageDetails: [prior],
      coverageGaps: ["ForwardedEvents: earlier unreadable event"],
    });
    const release = deferred<void>();
    const started: string[] = [];
    invoke.mockImplementation(async (name: string, args: QueryArgs) => {
      if (name !== "evtx_query_channels") return;
      const { channel } = requireQuery(args);
      started.push(channel);
      deliver(channel, 0, [recordFor(channel, 1)], args.requestId);
      await release.promise;
      complete(channel, 1, 1, args.requestId);
      return {
        records: [], channels: [{ name: channel, eventCount: 1, sourceType: "live" }],
        totalRecords: 1, parseErrors: 0, errorMessages: [],
        coverageGaps: [{ source: channel, kind: "cancelled", reason: "operator stopped the load" }],
      };
    });
    const load = useEvtxStore.getState().queryChannels(channels);
    await vi.waitFor(() => expect(started).toHaveLength(4));
    if (editFilter) useEvtxStore.getState().setFilterEventIds("1000");
    await cancelActiveLoad();
    release.resolve(undefined);
    await load;
    const state = useEvtxStore.getState();
    expect(started).toEqual(channels.slice(0, 4));
    expect(state.coverageDetails).toContainEqual(prior);
    expect(state.coverageDetails).toContainEqual(expect.objectContaining({ source: prior.source, kind: "cancelled" }));
    expect(state.records.map((r) => r.eventRecordId)).toContain(99);
    expect(state.isLoading).toBe(false);
  });

  it("holds queued reads until Stop settles and allows a retry after a rejected Stop", async () => {
    const channels = ["Security", "System", "Application", "Setup", "ForwardedEvents"];
    const firstFour = deferred<void>();
    const last = deferred<void>();
    const stop = deferred<void>();
    const started: string[] = [];
    let attempts = 0;
    const warning = vi.spyOn(console, "warn").mockImplementation(() => {});
    useEvtxStore.setState({ sourceMode: "live", selectedChannels: new Set(channels) });
    invoke.mockImplementation(async (name: string, args: QueryArgs) => {
      if (name === "evtx_cancel_channel_query") {
        if (++attempts === 1) return stop.promise;
        last.resolve(undefined);
        return;
      }
      const { channel } = requireQuery(args);
      started.push(channel);
      await (channel === "ForwardedEvents" ? last : firstFour).promise;
      complete(channel, 0, 0, args.requestId);
      return {
        records: [], channels: [{ name: channel, eventCount: 0, sourceType: "live" }],
        totalRecords: 0, parseErrors: 0, errorMessages: [],
      };
    });
    try {
      const load = useEvtxStore.getState().queryChannels(channels);
      await vi.waitFor(() => expect(started).toEqual(channels.slice(0, 4)));
      const pending = cancelActiveLoad();
      firstFour.resolve(undefined);
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(started).toEqual(channels.slice(0, 4));
      stop.reject(new Error("cancel unavailable"));
      await pending;
      await vi.waitFor(() => expect(started).toEqual(channels));
      await cancelActiveLoad();
      await load;
      expect(attempts).toBe(2);
      expect(useEvtxStore.getState().isLoading).toBe(false);
    } finally {
      warning.mockRestore();
    }
  });

  it.each([
    { operation: "load", beforeReply: false, stopAgain: false },
    { operation: "refresh", beforeReply: false, stopAgain: false },
    { operation: "load", beforeReply: true, stopAgain: false },
    { operation: "refresh", beforeReply: true, stopAgain: false },
    { operation: "load", beforeReply: true, stopAgain: true },
    { operation: "refresh", beforeReply: true, stopAgain: true },
  ])("does not replay queued filters after stopping a completed $operation (early edit $beforeReply, repeat Stop $stopAgain)", async ({ operation, beforeReply, stopAgain }) => {
    const freshId = stopAgain ? 1002 : 1001;
    const channel = "Application";
    const finalReply = deferred<void>();
    const queries: string[] = [];
    useEvtxStore.setState({
      sourceMode: "live",
      channels: [{ name: channel, eventCount: 1, sourceType: "live" }],
      selectedChannels: new Set([channel]),
      loadedChannels: new Set(operation === "refresh" ? [channel] : []),
    });
    invoke.mockImplementation(async (name: string, args: QueryArgs) => {
      if (name === "evtx_cancel_channel_query") return;
      expect(name).toBe("evtx_query_channels");
      queries.push(requireQuery(args).requestId);
      await finalReply.promise;
      deliver(channel, 0, [recordFor(channel, 10 + queries.length)], args.requestId);
      complete(channel, 1, 1, args.requestId);
      return {
        records: [], channels: [{ name: channel, eventCount: 1, sourceType: "live" }],
        totalRecords: 1, parseErrors: 0, errorMessages: [],
      };
    });
    const state = useEvtxStore.getState();
    const load = operation === "refresh" ? state.refreshLoadedChannels() : state.loadSelectedChannels();
    await vi.waitFor(() => expect(queries).toHaveLength(1));
    state.setFilterEventIds("1000");
    state.setTimeWindow("7d");
    await cancelActiveLoad();
    if (beforeReply) state.setFilterEventIds("1001");
    if (stopAgain) await cancelActiveLoad();
    expect(queries).toHaveLength(1);
    finalReply.resolve(undefined);
    await load;
    if (!beforeReply || stopAgain) {
      await vi.waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(false));
      expect(queries).toHaveLength(1);
      expect(useEvtxStore.getState().records.map((row) => row.eventRecordId)).toEqual([11]);
      expect(useEvtxStore.getState().coverageDetails).toEqual([]);
      expect(useEvtxStore.getState().loadedChannels).toEqual(new Set([channel]));
      state.setFilterEventIds(String(freshId));
    }
    await vi.waitFor(() => expect(queries).toHaveLength(2));
    await vi.waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(false));
    expect(queries).toHaveLength(2);
    expect(invoke).toHaveBeenCalledWith("evtx_query_channels", expect.objectContaining({
      requestId: queries[1],
      filter: expect.objectContaining({
        time: { kind: "last", milliseconds: 24 * 60 * 60 * 1000 },
        eventIds: [{ kind: "single", id: freshId }],
      }),
    }));
    expect(useEvtxStore.getState().timeWindow).toBe("24h");
    expect(invoke.mock.calls.filter(([name]) => name === "evtx_cancel_channel_query")).toEqual([
      ["evtx_cancel_channel_query", { requestId: queries[0] }],
    ]);
    expect(useEvtxStore.getState().records.map((row) => row.eventRecordId)).toEqual([12]);
  });

  it("keeps the partial records, says the load was stopped, and leaves Load available", async () => {
    // A deliberately stopped read is a partial read. The rows that did arrive are real and stay
    // on screen; the gap says what was not fetched; and the channel must not count as loaded,
    // because the operator's only path back to a full read is the unbounded Load button.
    const gate = deferred<void>();
    const cancelledGap = {
      source: "Security",
      kind: "cancelled" as const,
      reason:
        "operator stopped the load after 3 events were fetched (the channel may hold more)",
    };
    invoke.mockImplementation(async (name: string, rawArgs: unknown) => {
      if (name === "evtx_cancel_channel_query") {
        gate.resolve(undefined);
        return undefined;
      }
      const args = rawArgs as QueryArgs;
      const channelName = args.channels?.[0] ?? "";
      deliver(
        channelName,
        0,
        [recordFor("Security", 1), recordFor("Security", 2), recordFor("Security", 3)],
        args.requestId
      );
      complete(channelName, 1, 3, args.requestId);
      await gate.promise;
      return {
        records: [],
        channels: [{ name: channelName, eventCount: 3, sourceType: "live" as const }],
        totalRecords: 3,
        parseErrors: 0,
        errorMessages: [],
        coverageGaps: [cancelledGap],
      };
    });

    useEvtxStore.setState({
      sourceMode: "live",
      channels: [{ name: "Security", eventCount: 3, sourceType: "live" }],
      selectedChannels: new Set(["Security"]),
      loadedChannels: new Set<string>(),
    });
    const load = useEvtxStore.getState().queryChannels(["Security"]);
    await vi.waitFor(() =>
      expect(invoke).toHaveBeenCalledWith(
        "evtx_query_channels",
        expect.objectContaining({ channels: ["Security"], maxEvents: null })
      )
    );

    void cancelActiveLoad();
    await load;

    const state = useEvtxStore.getState();
    expect(state.isLoading).toBe(false);
    expect(state.records.map((record) => record.eventRecordId)).toEqual([1, 2, 3]);
    expect(state.loadedChannels.has("Security")).toBe(false);
    expect(
      state.coverageGaps.find(
        (gap) => gap.startsWith("Security") && gap.includes("operator stopped the load")
      )
    ).toBeDefined();
  });
});
