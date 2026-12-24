import { beforeEach, describe, expect, it, vi } from "vitest";
import type { EvtxClearResponse } from "../../lib/commands";
import { deferred } from "../../test-utils/deferred";
import type {
  EventLogSourceManifest,
  EvtxParseResult,
  EvtxRecord,
} from "./types";

const expandEventLogSources = vi.hoisted(() => vi.fn());
const clearEventLogChannel = vi.hoisted(() => vi.fn());
const invoke = vi.hoisted(() => vi.fn());

vi.mock("../../lib/commands", async (importOriginal) => ({
  ...await importOriginal<typeof import("../../lib/commands")>(),
  clearEventLogChannel,
  expandEventLogSources,
}));
vi.mock("../../stores/ui-store", () => ({
  useUiStore: { getState: () => ({ ensureWorkspaceVisible: vi.fn() }) },
}));
vi.mock("@tauri-apps/api/core", () => ({ invoke }));
const listeners = vi.hoisted(
  () => new Map<string, (event: { payload: unknown }) => void>(),
);
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn((name: string, handler: (event: { payload: unknown }) => void) => {
    listeners.set(name, handler);
    return Promise.resolve(() => undefined);
  }),
}));

const { useEvtxStore } = await import("./evtx-store");
const { openEventLogSource, openEventLogSources } =
  await import("./open-event-log-source");

function liveQueryRequestId(call: readonly unknown[] | undefined): string {
  if (call?.[0] !== "evtx_query_channels") throw new Error("Missing live query call");
  const args = call[1];
  const id = args && typeof args === "object" && "requestId" in args ? args.requestId : undefined;
  if (typeof id !== "string" || !id.trim()) throw new Error("Missing live query request ID");
  return id;
}

function manifest(path: string): EventLogSourceManifest {
  return {
    entries: [{ sourceId: path.toLowerCase(), path, kind: "file" }],
    coverage: [],
  };
}

function record(channel: string): EvtxRecord {
  return {
    id: 1,
    eventRecordId: 1,
    timestamp: "2026-08-22T12:00:00.000Z",
    timestampEpoch: 1,
    provider: "Provider",
    channel,
    eventId: 1000,
    level: "Information",
    computer: "HOST",
    message: `${channel} event`,
    eventData: [],
    rawXml: "<Event/>",
    sourceLabel: `${channel}.evtx`,
    mapped: [],
  };
}

function parseResult(event: EvtxRecord): EvtxParseResult {
  return {
    records: [event],
    channels: [
      {
        name: event.channel,
        eventCount: 1,
        sourceType: { file: { path: event.sourceLabel } },
      },
    ],
    totalRecords: 1,
    parseErrors: 0,
    errorMessages: [],
  };
}

describe("source-open integration", () => {
  beforeEach(() => {
    useEvtxStore.getState().reset();
    clearEventLogChannel.mockReset();
    expandEventLogSources.mockReset();
    invoke.mockReset();
  });

  it("does not commit an older parse while a newer source is still expanding", async () => {
    const olderManifest = manifest("/logs/older/Application.evtx");
    const newerExpansion = deferred<EventLogSourceManifest>();
    const olderParse = deferred<EvtxParseResult>();
    expandEventLogSources
      .mockResolvedValueOnce(olderManifest)
      .mockReturnValueOnce(newerExpansion.promise);
    invoke.mockReturnValueOnce(olderParse.promise);

    const olderOpen = openEventLogSources([
      { kind: "folder", path: "/logs/older" },
    ]);
    await vi.waitFor(() =>
      expect(invoke).toHaveBeenCalledWith("evtx_parse_manifest", {
        manifest: olderManifest,
      }),
    );

    const newerResult = openEventLogSources([
      { kind: "folder", path: "/logs/newer" },
    ]).then(
      () => null,
      (error: unknown) => error,
    );
    olderParse.resolve(parseResult(record("Older")));
    await olderOpen;

    expect(useEvtxStore.getState().records).toEqual([]);

    newerExpansion.reject(new Error("newer expansion failed"));
    expect(await newerResult).toEqual(new Error("newer expansion failed"));
    expect(useEvtxStore.getState().loadError).toBe("newer expansion failed");
    expect(useEvtxStore.getState().isLoading).toBe(false);
  });

  it("does not let an older enumeration replace a newer expanding source", async () => {
    const existingRecord = record("Existing");
    const olderEnumeration = deferred<
      Array<{ name: string; eventCount: number; sourceType: "live" }>
    >();
    const newerExpansion = deferred<EventLogSourceManifest>();
    useEvtxStore.setState({
      records: [existingRecord],
      channels: [
        {
          name: "Existing",
          eventCount: 1,
          sourceType: { file: { path: "Existing.evtx" } },
        },
      ],
      sourceMode: "files",
    });
    invoke.mockImplementation((command: string) => {
      if (command === "evtx_enumerate_channels") return olderEnumeration.promise;
      throw new Error(`Unexpected command: ${command}`);
    });
    expandEventLogSources.mockReturnValueOnce(newerExpansion.promise);

    const enumerationResult = useEvtxStore.getState().enumerateChannels();
    const newerResult = openEventLogSources([
      { kind: "folder", path: "/logs/newer" },
    ]).then(
      () => null,
      (error: unknown) => error,
    );
    olderEnumeration.resolve([
      { name: "Custom", eventCount: 0, sourceType: "live" },
    ]);
    await enumerationResult;
    newerExpansion.reject(new Error("newer expansion failed"));
    expect(await newerResult).toEqual(new Error("newer expansion failed"));

    const state = useEvtxStore.getState();
    expect(state.records).toEqual([existingRecord]);
    expect(state.channels).toEqual([
      {
        name: "Existing",
        eventCount: 1,
        sourceType: { file: { path: "Existing.evtx" } },
      },
    ]);
    expect(state.sourceMode).toBe("files");
    expect(state.loadError).toBe("newer expansion failed");
  });

  it("rejects a current file parse failure after recording it", async () => {
    invoke.mockRejectedValueOnce(new Error("file parse failed"));

    await expect(
      openEventLogSource({ kind: "file", path: "/logs/broken.evtx" }),
    ).rejects.toThrow("file parse failed");

    const state = useEvtxStore.getState();
    expect(state.isLoading).toBe(false);
    expect(state.loadError).toBe("file parse failed");
  });

  it("rejects a current manifest parse failure after recording it", async () => {
    const brokenManifest = manifest("/logs/broken/Application.evtx");
    expandEventLogSources.mockResolvedValueOnce(brokenManifest);
    invoke.mockRejectedValueOnce(new Error("manifest parse failed"));

    await expect(
      openEventLogSources([{ kind: "folder", path: "/logs/broken" }]),
    ).rejects.toThrow("manifest parse failed");

    const state = useEvtxStore.getState();
    expect(state.isLoading).toBe(false);
    expect(state.loadError).toBe("manifest parse failed");
    expect(state.sourceManifest).toEqual(brokenManifest);
  });

  it("resolves a stale parse failure without replacing the current error", async () => {
    const olderManifest = manifest("/logs/older/Application.evtx");
    const olderParse = deferred<EvtxParseResult>();
    expandEventLogSources
      .mockResolvedValueOnce(olderManifest)
      .mockRejectedValueOnce(new Error("newer expansion failed"));
    invoke.mockReturnValueOnce(olderParse.promise);

    const olderResult = openEventLogSources([
      { kind: "folder", path: "/logs/older" },
    ]).then(
      () => null,
      (error: unknown) => error,
    );
    await vi.waitFor(() =>
      expect(invoke).toHaveBeenCalledWith("evtx_parse_manifest", {
        manifest: olderManifest,
      }),
    );
    const newerResult = openEventLogSources([
      { kind: "folder", path: "/logs/newer" },
    ]).then(
      () => null,
      (error: unknown) => error,
    );
    expect(await newerResult).toEqual(new Error("newer expansion failed"));

    olderParse.reject(new Error("older parse failed"));
    expect(await olderResult).toBeNull();
    expect(useEvtxStore.getState().loadError).toBe("newer expansion failed");
    expect(useEvtxStore.getState().isLoading).toBe(false);
  });

  it("does not parse an older expansion after local enumeration becomes current", async () => {
    const olderManifest = manifest("/logs/older/Application.evtx");
    const olderExpansion = deferred<EventLogSourceManifest>();
    expandEventLogSources.mockReturnValueOnce(olderExpansion.promise);
    invoke.mockImplementation((command: string) => {
      if (command === "evtx_enumerate_channels") return Promise.resolve([]);
      if (command === "evtx_parse_manifest") {
        return Promise.resolve(parseResult(record("Older")));
      }
      throw new Error(`Unexpected command: ${command}`);
    });

    const olderOpen = openEventLogSources([
      { kind: "folder", path: "/logs/older" },
    ]);
    await useEvtxStore.getState().enumerateLocalChannels();
    olderExpansion.resolve(olderManifest);
    await olderOpen;

    expect(invoke).not.toHaveBeenCalledWith("evtx_parse_manifest", {
      manifest: olderManifest,
    });
    expect(useEvtxStore.getState().sourceMode).toBe("live");
    expect(useEvtxStore.getState().records).toEqual([]);
  });

  it.each(["single", "multiple"] as const)(
    "keeps newer enumeration when a %s source open has just expanded",
    async (opener) => {
      const source = { kind: "folder", path: "/logs/older" } as const;
      const olderManifest = manifest("/logs/older/Application.evtx");
      const olderExpansion = deferred<EventLogSourceManifest>();
      const olderParse = deferred<EvtxParseResult>();
      expandEventLogSources.mockReturnValueOnce(olderExpansion.promise);
      invoke.mockImplementation((command: string) => {
        if (command === "evtx_enumerate_channels") return Promise.resolve([]);
        if (command === "evtx_parse_manifest") {
          return olderParse.promise;
        }
        throw new Error(`Unexpected command: ${command}`);
      });

      const olderOpen = opener === "single"
        ? openEventLogSource(source)
        : openEventLogSources([source]);
      olderExpansion.resolve(olderManifest);
      const enumeration = new Promise<void>((resolve, reject) => {
        // Enumeration starts in the microtask immediately after expansion resumes.
        queueMicrotask(() => {
          useEvtxStore.getState().enumerateLocalChannels().then(resolve, reject);
        });
      });
      await enumeration;
      olderParse.resolve(parseResult(record("Older")));
      await olderOpen;

      const commands = invoke.mock.calls.map(([command]) => command);
      const enumerationIndex = commands.indexOf("evtx_enumerate_channels");
      expect(enumerationIndex).toBeGreaterThanOrEqual(0);
      expect(commands.slice(enumerationIndex + 1)).not.toContain("evtx_parse_manifest");
      expect(useEvtxStore.getState().sourceMode).toBe("live");
      expect(useEvtxStore.getState().records).toEqual([]);
      expect(useEvtxStore.getState().sourceManifest).toBeNull();
    },
  );

  it.each([
    ["local", "pending"],
    ["local", "rejected"],
    ["remote", "pending"],
    ["remote", "rejected"],
  ] as const)("uses the latest criteria once when %s enumeration supersedes a %s folder", async (target, folderState) => {
    const completeStream = listeners.get("evtx-record-stream-complete");
    if (!completeStream) throw new Error("Missing live query completion listener");

    const expansion = deferred<EventLogSourceManifest>();
    const refetchReply = deferred<EvtxParseResult>();
    const olderManifest = manifest("/logs/older/Application.evtx");
    const emptyLiveResult = (channel: string): EvtxParseResult => ({
      records: [],
      channels: [{ name: channel, eventCount: 0, sourceType: "live" }],
      totalRecords: 0,
      parseErrors: 0,
      errorMessages: [],
    });
    const finishLiveQuery = (channel: string, requestId: string) =>
      completeStream({
        payload: { channel, requestId, sequenceCount: 0, totalRecords: 0 },
      });

    useEvtxStore.setState({
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
      sourceMode: "live",
      loadedChannels: new Set(["Application"]),
    });
    const enumerateCommand = target === "local"
      ? "evtx_enumerate_channels"
      : "evtx_enumerate_remote_channels";
    const currentQueryCommand = target === "local"
      ? "evtx_query_channels"
      : "evtx_query_remote_channels";
    const enumerate = () => target === "local"
      ? useEvtxStore.getState().enumerateLocalChannels()
      : useEvtxStore.getState().enumerateRemoteChannels("REMOTE");
    expandEventLogSources.mockReturnValueOnce(expansion.promise);
    invoke.mockImplementation(
      (command: string, args: { channels: string[]; requestId: string }) => {
        if (command === enumerateCommand) {
          return Promise.resolve([
            { name: "Security", eventCount: 0, sourceType: "live", enabledState: "enabled" },
          ]);
        }
        if (command === "evtx_query_channels" || command === currentQueryCommand) {
          const [channel] = args.channels;
          if (channel === "Application") return refetchReply.promise;
          finishLiveQuery(channel, args.requestId);
          return Promise.resolve(emptyLiveResult(channel));
        }
        if (command === "evtx_parse_manifest") {
          return Promise.resolve(parseResult(record("Older")));
        }
        throw new Error(`Unexpected command: ${command}`);
      },
    );

    const refetch = useEvtxStore.getState().refreshLoadedChannels();
    const { requestId } = invoke.mock.calls[0][1];
    useEvtxStore.getState().setFilterEventIds("1000");
    const olderResult = openEventLogSource({ kind: "folder", path: "/logs/older" }).then(
      () => null,
      (error: unknown) => error,
    );
    const expansionError = new Error("expansion unavailable");
    let enumeration: Promise<void> | undefined;
    if (folderState === "rejected") {
      expansion.reject(expansionError);
      expect(await olderResult).toEqual(expansionError);
      expect(useEvtxStore.getState().isLoading).toBe(true);
      enumeration = enumerate();
      expect(invoke.mock.calls.map(([command]) => command)).toContain(enumerateCommand);
    }

    finishLiveQuery("Application", requestId);
    refetchReply.resolve(emptyLiveResult("Application"));
    await refetch;
    await (enumeration ?? enumerate());
    if (folderState === "pending") {
      expansion.resolve(olderManifest);
      expect(await olderResult).toBeNull();
    }
    await vi.waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(false));

    expect(invoke).not.toHaveBeenCalledWith("evtx_parse_manifest", {
      manifest: olderManifest,
    });
    const liveQueries = invoke.mock.calls
      .filter(([command]) => command === "evtx_query_channels" || command === currentQueryCommand);
    expect(liveQueries).toEqual([
      ["evtx_query_channels", expect.objectContaining({ channels: ["Application"], requestId })],
      [
        currentQueryCommand,
        expect.objectContaining({
          channels: ["Security"],
          filter: expect.objectContaining({
            eventIds: [{ kind: "single", id: 1000 }],
            eventIdMode: "include",
          }),
        }),
      ],
    ]);
  });

  it("does not parse an older expansion after remote validation becomes current", async () => {
    const olderManifest = manifest("/logs/older/Application.evtx");
    const olderExpansion = deferred<EventLogSourceManifest>();
    expandEventLogSources.mockReturnValueOnce(olderExpansion.promise);
    invoke.mockImplementation((command: string) => {
      if (command === "evtx_parse_manifest") {
        return Promise.resolve(parseResult(record("Older")));
      }
      throw new Error(`Unexpected command: ${command}`);
    });

    const olderOpen = openEventLogSources([
      { kind: "folder", path: "/logs/older" },
    ]);
    await useEvtxStore.getState().enumerateRemoteChannels("bad\0host");
    olderExpansion.resolve(olderManifest);
    await olderOpen;

    expect(invoke).not.toHaveBeenCalledWith("evtx_parse_manifest", {
      manifest: olderManifest,
    });
    expect(useEvtxStore.getState().sourceMode).toBeNull();
    expect(useEvtxStore.getState().loadError).toBe(
      "Enter a valid remote computer name.",
    );
  });

  it("does not republish a folder error over the query its subscriber started", async () => {
    const { eventLogWorkspace } = await import("./index");
    const open = eventLogWorkspace.onOpenSource;
    if (!open) throw new Error("Missing event log source opener");
    const complete = listeners.get("evtx-record-stream-complete");
    if (!complete) throw new Error("Missing live query completion listener");
    const channel = "Application";
    const info = { name: channel, eventCount: 0, sourceType: "live" as const };
    const reply = deferred<EvtxParseResult>();
    const error = new Error("expansion unavailable");
    useEvtxStore.setState({ sourceMode: "live", channels: [info] });
    invoke.mockReturnValueOnce(reply.promise);
    expandEventLogSources.mockRejectedValueOnce(error);
    let query: Promise<void> | undefined;
    const unsubscribe = useEvtxStore.subscribe((state) => {
      if (state.loadError !== error.message) return;
      unsubscribe();
      query = state.queryChannels([channel]);
    });
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      await expect(open(
        { kind: "folder", path: "/logs/unavailable" }, "drag-drop.path-open",
      )).rejects.toBe(error);
    } finally {
      unsubscribe();
      log.mockRestore();
    }
    const pending = useEvtxStore.getState();
    expect(invoke).toHaveBeenCalledWith("evtx_query_channels", expect.objectContaining({ channels: [channel] }));
    if (!query) throw new Error("Subscriber did not start a live query");
    const requestId = liveQueryRequestId(invoke.mock.calls.find(([name]) => name === "evtx_query_channels"));
    complete({ payload: { channel, requestId, sequenceCount: 0, totalRecords: 0 } });
    reply.resolve({ records: [], channels: [info], totalRecords: 0, parseErrors: 0, errorMessages: [] });
    await query;

    expect(pending.isLoading).toBe(true);
    expect(pending.loadError).toBeNull();
    const settled = useEvtxStore.getState();
    expect(settled.isLoading).toBe(false);
    expect(settled.loadError).toBeNull();
    expect(settled.loadedChannels).toEqual(new Set([channel]));
  });

  it.each(["ordinary", "automatic"] as const)("keeps an %s streamed query loading after a folder expansion fails", async (mode) => {
    const batch = listeners.get("evtx-record-batch");
    const complete = listeners.get("evtx-record-stream-complete");
    if (!batch || !complete) throw new Error("Missing live query listeners");
    const reply = deferred<EvtxParseResult>();
    const channel = "Application";
    const info = { name: channel, eventCount: 0, sourceType: "live" as const };
    if (mode === "automatic") {
      invoke.mockResolvedValueOnce([info]);
    } else {
      useEvtxStore.setState({
        sourceMode: "live",
        channels: [info],
        selectedChannels: new Set([channel]),
      });
    }
    invoke.mockReturnValueOnce(reply.promise);
    expandEventLogSources.mockRejectedValueOnce(new Error("expansion unavailable"));

    const query = mode === "automatic"
      ? useEvtxStore.getState().enumerateChannels()
      : useEvtxStore.getState().queryChannels([channel]);
    await vi.waitFor(() => expect(invoke).toHaveBeenLastCalledWith(
      "evtx_query_channels",
      expect.objectContaining({ channels: [channel], requestId: expect.any(String) }),
    ));
    const requestId = liveQueryRequestId(invoke.mock.lastCall);
    const first = record(channel);
    batch({ payload: { channel, requestId, sequence: 0, records: [first] } });
    await Promise.resolve();
    expect(useEvtxStore.getState().records).toHaveLength(1);
    await expect(
      openEventLogSource({ kind: "folder", path: "/logs/newer" }),
    ).rejects.toThrow("expansion unavailable");
    const pending = useEvtxStore.getState();

    const second = { ...first, id: 2, eventRecordId: 2, timestampEpoch: 2 };
    batch({ payload: { channel, requestId, sequence: 1, records: [second] } });
    complete({ payload: { channel, requestId, sequenceCount: 2, totalRecords: 2 } });
    reply.resolve({
      records: [],
      channels: [{ name: channel, eventCount: 2, sourceType: "live" }],
      totalRecords: 2,
      parseErrors: 0,
      errorMessages: [],
    });
    await query;

    expect(pending.isLoading).toBe(true);
    expect(pending.loadError).toBe("expansion unavailable");
    const settled = useEvtxStore.getState();
    expect(settled.isLoading).toBe(false);
    expect(settled.loadError).toBe("expansion unavailable");
    expect(settled.records.map((row) => row.eventRecordId).sort()).toEqual([1, 2]);
    expect(settled.loadedChannels).toEqual(new Set([channel]));
    expect(settled.coverageGaps).toEqual([]);
  });

  it("keeps a live channel refetch loading after a folder expansion fails", async () => {
    const completeStream = listeners.get("evtx-record-stream-complete");
    if (!completeStream) throw new Error("Missing live query completion listener");

    const refetchReply = deferred<EvtxParseResult>();
    useEvtxStore.setState({
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
      sourceMode: "live",
      loadedChannels: new Set(["Application"]),
    });
    invoke.mockReturnValueOnce(refetchReply.promise);
    expandEventLogSources.mockRejectedValueOnce(new Error("expansion unavailable"));

    const refetch = useEvtxStore.getState().refreshLoadedChannels();
    expect(invoke).toHaveBeenCalledWith(
      "evtx_query_channels",
      expect.objectContaining({ channels: ["Application"], requestId: expect.any(String) }),
    );
    const { requestId } = invoke.mock.calls[0][1];
    expect(useEvtxStore.getState().isLoading).toBe(true);

    await expect(
      openEventLogSource({ kind: "folder", path: "/logs/newer" }),
    ).rejects.toThrow("expansion unavailable");
    const pendingState = useEvtxStore.getState();

    completeStream({
      payload: { channel: "Application", requestId, sequenceCount: 0, totalRecords: 0 },
    });
    refetchReply.resolve({
      records: [],
      channels: [{ name: "Application", eventCount: 0, sourceType: "live" }],
      totalRecords: 0,
      parseErrors: 0,
      errorMessages: [],
    });
    await refetch;

    expect(pendingState.loadError).toBe("expansion unavailable");
    expect(pendingState.isLoading).toBe(true);
    const settledState = useEvtxStore.getState();
    expect(settledState.isLoading).toBe(false);
    expect(settledState.channels).toEqual([
      { name: "Application", eventCount: 0, sourceType: "live" },
    ]);
    expect(settledState.loadError).toBe("expansion unavailable");
  });

  it("keeps a newer folder error when the active live refresh fails", async () => {
    const refetchReply = deferred<never>();
    const folderError = new Error("folder expansion unavailable");
    const refreshError = new Error("live channel unavailable");
    useEvtxStore.setState({
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
      sourceMode: "live",
      loadedChannels: new Set(["Application"]),
    });
    invoke.mockReturnValueOnce(refetchReply.promise);
    expandEventLogSources.mockRejectedValueOnce(folderError);

    const refetch = useEvtxStore.getState().refreshLoadedChannels();
    expect(invoke).toHaveBeenCalledWith(
      "evtx_query_channels",
      expect.objectContaining({ channels: ["Application"] }),
    );
    await expect(
      openEventLogSource({ kind: "folder", path: "/logs/newer" }),
    ).rejects.toBe(folderError);
    expect(useEvtxStore.getState()).toMatchObject({
      isLoading: true,
      loadError: folderError.message,
    });

    refetchReply.reject(refreshError);
    await refetch;

    const settled = useEvtxStore.getState();
    expect(settled.isLoading).toBe(false);
    expect(settled.coverageGaps).toContain("Application: query failed (live channel unavailable)");
    expect(settled.loadError).toBe(folderError.message);
  });

  it.each([
    ["succeeds", false],
    ["succeeds", true],
    ["fails before the active refetch settles", false],
    ["fails before the active refetch settles", true],
    ["fails after the active refetch settles", false],
    ["fails after the active refetch settles", true],
  ] as const)(
    "handles a queued live refresh when folder expansion %s (refetch rejected: %s)",
    async (outcome, rejectRefetch) => {
      const expansionFailsFirst = outcome === "fails before the active refetch settles";
      const completeStream = listeners.get("evtx-record-stream-complete");
      if (!completeStream) throw new Error("Missing live query completion listener");

      const source = { kind: "folder", path: "/logs/newer" } as const;
      const newerManifest = manifest("/logs/newer/Application.evtx");
      const expansion = deferred<EventLogSourceManifest>();
      const refetchReply = deferred<EvtxParseResult>();
      const queuedRefetchReply = deferred<EvtxParseResult>();
      const liveResult: EvtxParseResult = {
        records: [],
        channels: [{ name: "Application", eventCount: 0, sourceType: "live" }],
        totalRecords: 0,
        parseErrors: 0,
        errorMessages: [],
      };
      const finishLiveQuery = (requestId: string) =>
        completeStream({
          payload: { channel: "Application", requestId, sequenceCount: 0, totalRecords: 0 },
        });

      useEvtxStore.setState({
        channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
        sourceMode: "live",
        loadedChannels: new Set(["Application"]),
      });
      expandEventLogSources.mockReturnValueOnce(expansion.promise);
      invoke
        .mockReturnValueOnce(refetchReply.promise)
        .mockImplementation((command: string) => {
          if (command === "evtx_query_channels") return queuedRefetchReply.promise;
          if (command === "evtx_parse_manifest") {
            return Promise.resolve(parseResult(record("Application")));
          }
          throw new Error(`Unexpected command: ${command}`);
        });

      const refetch = useEvtxStore.getState().refreshLoadedChannels();
      expect(invoke).toHaveBeenCalledWith(
        "evtx_query_channels",
        expect.objectContaining({ channels: ["Application"], requestId: expect.any(String) }),
      );
      const { requestId } = invoke.mock.calls[0][1];
      useEvtxStore.getState().setFilterEventIds("1000");
      const folderResult = (
        outcome === "succeeds" ? openEventLogSources([source]) : openEventLogSource(source)
      ).then(
        () => null,
        (error: unknown) => error,
      );
      expect(expandEventLogSources).toHaveBeenCalledWith([source]);

      const expansionError = new Error("expansion unavailable");
      if (expansionFailsFirst) {
        expansion.reject(expansionError);
        await folderResult;
        expect(invoke).toHaveBeenCalledTimes(1);
        expect(useEvtxStore.getState().loadError).toBe(expansionError.message);
      }

      if (rejectRefetch) {
        const settlements: ReturnType<typeof useEvtxStore.getState>[] = [];
        const unsubscribe = useEvtxStore.subscribe((state, previous) => {
          if (previous.isLoading && !state.isLoading) settlements.push(state);
        });
        refetchReply.reject(new Error("live channel unavailable"));
        await refetch.finally(unsubscribe);
        expect(settlements).toHaveLength(1);
        const [state] = settlements;
        expect(state.records).toHaveLength(0);
        expect(state.loadedChannels.size).toBe(0);
        expect(state.coverageGaps).toContain("Application: query failed (live channel unavailable)");
      } else {
        finishLiveQuery(requestId);
        refetchReply.resolve(liveResult);
        await refetch;
      }
      if (!expansionFailsFirst) {
        const stateWhileExpanding = useEvtxStore.getState();
        expect(invoke).toHaveBeenCalledTimes(1);
        if (!rejectRefetch) {
          expect(stateWhileExpanding.channels).toEqual(liveResult.channels);
          expect(stateWhileExpanding.loadedChannels).toEqual(new Set(["Application"]));
        }

        if (outcome === "succeeds") expansion.resolve(newerManifest);
        else expansion.reject(expansionError);
      }
      const openError = await folderResult;

      if (outcome === "succeeds") {
        expect(openError).toBeNull();
        expect(invoke).toHaveBeenCalledTimes(2);
        expect(invoke).toHaveBeenNthCalledWith(2, "evtx_parse_manifest", {
          manifest: newerManifest,
        });
        expect(useEvtxStore.getState().sourceMode).toBe("files");
        expect(useEvtxStore.getState().sourceManifest).toEqual(newerManifest);
      } else {
        expect(openError).toEqual(expansionError);
        await vi.waitFor(() =>
          expect(invoke).toHaveBeenNthCalledWith(
            2,
            "evtx_query_channels",
            expect.objectContaining({
              channels: ["Application"],
              filter: expect.objectContaining({
                eventIds: [{ kind: "single", id: 1000 }],
                eventIdMode: "include",
              }),
            }),
          ),
        );

        const { requestId: queuedRequestId } = invoke.mock.calls[1][1];
        const whileQueuedRefreshRuns = useEvtxStore.getState();
        finishLiveQuery(queuedRequestId);
        queuedRefetchReply.resolve(liveResult);
        await vi.waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(false));
        const afterQueuedRefresh = useEvtxStore.getState();
        expect(invoke).toHaveBeenCalledTimes(2);

        const explicitReply = deferred<EvtxParseResult>();
        invoke.mockReturnValueOnce(explicitReply.promise);
        const explicitRefresh = useEvtxStore.getState().refreshLoadedChannels();
        const { requestId: explicitRequestId } = invoke.mock.calls[2][1];
        const atExplicitRefreshStart = useEvtxStore.getState();
        finishLiveQuery(explicitRequestId);
        explicitReply.resolve(liveResult);
        await explicitRefresh;

        expect(whileQueuedRefreshRuns.isLoading).toBe(true);
        expect(whileQueuedRefreshRuns.loadError).toBe(expansionError.message);
        expect(afterQueuedRefresh.loadError).toBe(expansionError.message);
        expect(atExplicitRefreshStart.isLoading).toBe(true);
        expect(atExplicitRefreshStart.loadError).toBeNull();
        expect(useEvtxStore.getState().loadError).toBeNull();
      }
    },
  );

  it.each(["success", "failure", "synchronous failure"] as const)(
    "defers Refresh when its reset subscriber opens a folder (%s)", async (outcome) => {
      const channel = "Application";
      const existing = record(channel);
      const info = { name: channel, eventCount: 1, sourceType: "live" as const };
      const next = manifest("/logs/new/System.evtx");
      const expansion = deferred<EventLogSourceManifest>();
      const failure = new Error("expansion unavailable");
      const complete = listeners.get("evtx-record-stream-complete");
      if (!complete) throw new Error("Missing live query completion listener");
      useEvtxStore.setState({
        sourceMode: "live", records: [existing], channels: [info], loadedChannels: new Set([channel]),
      });
      if (outcome === "synchronous failure") {
        expandEventLogSources.mockImplementationOnce(() => { throw failure; });
      } else {
        expandEventLogSources.mockReturnValueOnce(expansion.promise);
      }
      const errorsAtRead: Array<string | null> = [];
      invoke.mockImplementation(async (command: string, args: unknown) => {
        if (command === "evtx_parse_manifest") return parseResult(record("System"));
        const requestId = liveQueryRequestId([command, args]);
        errorsAtRead.push(useEvtxStore.getState().loadError);
        complete({ payload: { channel, requestId, sequenceCount: 0, totalRecords: 1 } });
        return { ...parseResult({ ...existing, eventRecordId: 2 }), channels: [info] };
      });

      let opening: Promise<unknown> | undefined;
      const unsubscribe = useEvtxStore.subscribe(() => {
        unsubscribe();
        opening = openEventLogSources([{ kind: "folder", path: "/logs/new" }])
          .catch((error: unknown) => error);
      });
      const refreshing = useEvtxStore.getState().refreshLoadedChannels();
      unsubscribe();
      if (!opening) throw new Error("Refresh subscriber did not open the folder");
      await Promise.resolve();
      const pending = useEvtxStore.getState();
      const earlyReads = errorsAtRead.length;
      if (outcome === "success") expansion.resolve(next);
      if (outcome === "failure") expansion.reject(failure);
      const result = await opening;
      await refreshing;
      await vi.waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(false));

      if (outcome !== "synchronous failure") {
        expect(earlyReads).toBe(0);
        expect(pending.records).toEqual([existing]);
        expect(pending.loadedChannels).toEqual(new Set([channel]));
      }
      const settled = useEvtxStore.getState();
      if (outcome === "success") {
        expect(result).toBeUndefined();
        expect(errorsAtRead).toEqual([]);
        expect(settled.sourceManifest).toEqual(next);
        expect(settled.records.map(row => row.channel)).toEqual(["System"]);
      } else {
        expect(result).toBe(failure);
        expect(errorsAtRead).toEqual([failure.message]);
        expect(invoke).toHaveBeenCalledWith("evtx_query_channels", expect.objectContaining({ channels: [channel] }));
        expect(settled.records.map(row => row.eventRecordId)).toEqual([2]);
        expect(settled.loadError).toBe(failure.message);
      }
    },
  );

  it.each([
    { action: "queryChannels", outcome: "success" },
    { action: "parseFiles", outcome: "failure" },
    { action: "parseManifest", outcome: "failure" },
    { action: "enumerateChannels", outcome: "success" },
    { action: "enumerateChannels", outcome: "failure" },
  ] as const)("gives a reset subscriber's folder priority over $action ($outcome)", async ({ action, outcome }) => {
    const channel = "Application";
    const existing = record(channel);
    const info = { name: channel, eventCount: 1, sourceType: "live" as const };
    const olderPath = "/logs/older/Security.evtx";
    const next = manifest("/logs/new/System.evtx");
    const expansion = deferred<EventLogSourceManifest>();
    const olderReply = deferred<void>();
    const failure = new Error("expansion unavailable");
    const complete = listeners.get("evtx-record-stream-complete");
    if (!complete) throw new Error("Missing live query completion listener");
    useEvtxStore.setState({
      sourceMode: "live", records: [existing], channels: [info], loadedChannels: new Set([channel]),
    });
    expandEventLogSources.mockReturnValueOnce(expansion.promise);
    invoke.mockImplementation(async (command: string, args?: { manifest?: EventLogSourceManifest }) => {
      if (command === "evtx_parse_manifest" && args?.manifest === next) return parseResult(record("System"));
      await olderReply.promise;
      if (command === "evtx_enumerate_channels") return [];
      if (command === "evtx_query_channels") {
        const requestId = liveQueryRequestId([command, args]);
        complete({ payload: { channel, requestId, sequenceCount: 0, totalRecords: 1 } });
        return { ...parseResult({ ...existing, eventRecordId: 2 }), channels: [info] };
      }
      return parseResult(record("Security"));
    });

    const state = useEvtxStore.getState();
    let opening: Promise<unknown> | undefined;
    const unsubscribe = useEvtxStore.subscribe(() => {
      unsubscribe();
      opening = openEventLogSources([{ kind: "folder", path: "/logs/new" }])
        .catch((error: unknown) => error);
      if (action === "queryChannels") void state.refreshLoadedChannels();
    });
    const older = {
      queryChannels: () => state.queryChannels([channel]),
      parseFiles: () => state.parseFiles([olderPath]),
      parseManifest: () => state.parseManifest(manifest(olderPath)),
      enumerateChannels: () => state.enumerateChannels(),
    }[action]();
    unsubscribe();
    if (!opening) throw new Error("Reset subscriber did not open the folder");
    const pending = useEvtxStore.getState();
    if (outcome === "failure") {
      expansion.reject(failure);
      await opening;
    }
    olderReply.resolve(undefined);
    await older;
    const beforeExpansion = invoke.mock.calls.map(([command]) => command);
    if (outcome === "success") expansion.resolve(next);
    const result = await opening;
    await vi.waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(false));

    const settled = useEvtxStore.getState();
    if (outcome === "success") {
      expect(result).toBeUndefined();
      expect(settled.sourceManifest).toEqual(next);
      expect(settled.records.map(row => row.channel)).toEqual(["System"]);
    } else {
      expect(result).toBe(failure);
      expect(settled.loadError).toBe(failure.message);
      expect(settled.records).toEqual([existing]);
    }
    expect(pending.records).toEqual([existing]);
    expect(pending.loadedChannels).toEqual(new Set([channel]));
    expect(beforeExpansion).toEqual([]);
  });

  it("defers manual Refresh while a folder source expands", async () => {
    const folder = { kind: "folder", path: "/logs/new" } as const;
    const nextManifest = manifest("/logs/new/Application.evtx");
    const expansion = deferred<EventLogSourceManifest>();
    useEvtxStore.setState({
      sourceMode: "live",
      loadedChannels: new Set(["Application"]),
    });
    expandEventLogSources.mockReturnValueOnce(expansion.promise);
    invoke.mockImplementation(async (command: string) => {
      if (command === "evtx_parse_manifest") return parseResult(record("Application"));
      throw new Error(`Unexpected command: ${command}`);
    });

    const open = openEventLogSource(folder);
    await useEvtxStore.getState().refreshLoadedChannels();
    expansion.resolve(nextManifest);
    await open;

    expect(invoke).not.toHaveBeenCalledWith("evtx_query_channels", expect.anything());
    expect(invoke).toHaveBeenCalledWith("evtx_parse_manifest", { manifest: nextManifest });
    expect(useEvtxStore.getState().sourceManifest).toEqual(nextManifest);
  });

  it.each(["success", "failure"] as const)("keeps a failed source open visible through queued refresh %s", async (outcome) => {
    const clearReply = deferred<EvtxClearResponse>();
    const expansion = deferred<EventLogSourceManifest>();
    const query = deferred<EvtxParseResult>();
    const expansionError = new Error("expansion unavailable");
    const systemChannel = { name: "System", eventCount: 0, sourceType: "live" as const };
    useEvtxStore.setState({
      sourceMode: "live",
      loadedChannels: new Set(["Application", "System"]),
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }, systemChannel],
      records: [record("Application")],
    });
    clearEventLogChannel.mockReturnValueOnce(clearReply.promise);
    expandEventLogSources.mockReturnValueOnce(expansion.promise);
    invoke.mockReturnValueOnce(query.promise);

    const clear = useEvtxStore.getState().clearChannel("Application", true);
    expect(clearEventLogChannel).toHaveBeenCalledWith("Application", true, null);
    useEvtxStore.getState().setFilterEventIds("1000");
    const open = openEventLogSource({ kind: "folder", path: "/logs/new" });
    const rejection = expect(open).rejects.toBe(expansionError);
    expansion.reject(expansionError);
    await rejection;

    expect(invoke).not.toHaveBeenCalled();
    expect(useEvtxStore.getState().loadError).toBe(expansionError.message);
    clearReply.resolve({ channel: "Application", result: { status: "cleared" } });
    await expect(clear).resolves.toEqual({ status: "cleared" });
    await vi.waitFor(() => expect(invoke).toHaveBeenCalledTimes(1));
    expect(invoke).toHaveBeenCalledWith(
      "evtx_query_channels",
      expect.objectContaining({
        channels: ["System"],
        filter: expect.objectContaining({ eventIds: [{ kind: "single", id: 1000 }] }),
      }),
    );
    expect(useEvtxStore.getState().isLoading).toBe(true);
    expect(useEvtxStore.getState().loadError).toBe(expansionError.message);

    if (outcome === "failure") {
      query.reject(new Error("deferred refresh failed"));
    } else {
      const { requestId } = invoke.mock.calls[0][1];
      const completeStream = listeners.get("evtx-record-stream-complete");
      if (!completeStream) throw new Error("Missing live query completion listener");
      completeStream({
        payload: { channel: "System", requestId, sequenceCount: 0, totalRecords: 0 },
      });
      query.resolve({
        records: [],
        channels: [systemChannel],
        totalRecords: 0,
        parseErrors: 0,
        errorMessages: [],
      });
    }
    await vi.waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(false));
    const settled = useEvtxStore.getState();
    expect(settled.loadedChannels).toEqual(new Set(outcome === "success" ? ["System"] : []));
    if (outcome === "failure") {
      expect(settled.coverageGaps).toContain("System: query failed (deferred refresh failed)");
    }
    expect(settled.records.some((event) => event.channel === "Application")).toBe(false);
    expect(settled.loadError).toBe(expansionError.message);
  });

  it("keeps stable live data and tailing when a new expansion fails", async () => {
    const existingRecord = record("Application");
    useEvtxStore.setState({
      records: [existingRecord],
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
      sourceMode: "live",
      loadedChannels: new Set(["Application"]),
    });
    invoke.mockImplementationOnce(
      (_command: string, args: { requestId: string; channel: string }) =>
        Promise.resolve({
          requestId: args.requestId,
          channel: args.channel,
          mode: "polling",
          active: true,
          nextSequence: 0,
          coverageGaps: [],
        }),
    );
    await useEvtxStore.getState().startLiveTail();
    const tailRequestId = useEvtxStore.getState().tailRequestId;
    invoke.mockClear();
    expandEventLogSources.mockRejectedValueOnce(
      new Error("expansion unavailable"),
    );

    await expect(
      openEventLogSources([{ kind: "folder", path: "/logs/newer" }]),
    ).rejects.toThrow("expansion unavailable");

    const state = useEvtxStore.getState();
    expect(state.records).toEqual([existingRecord]);
    expect(state.tailMode).toBe("polling");
    expect(state.tailRequestId).toBe(tailRequestId);
    expect(state.tailChannels).toEqual(new Set(["Application"]));
    expect(invoke).not.toHaveBeenCalledWith(
      "evtx_stop_tail",
      expect.anything(),
    );
  });
});
