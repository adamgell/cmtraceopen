import { firewallSnapshot, firewallPayload } from "../test-utils/firewall";
import { act, cleanup, fireEvent, render, renderHook, screen, waitFor } from "@testing-library/react";
import { useUiStore } from "../stores/ui-store";
import { MacosDiagDefenderTab } from "../workspaces/macos-diag/MacosDiagDefenderTab";
import { MacosDiagIntuneLogsTab } from "../workspaces/macos-diag/MacosDiagIntuneLogsTab";
import { useMacosDiagStore } from "../workspaces/macos-diag/macos-diag-store";
import { MergeLegendBar } from "../components/log-view/MergeLegendBar";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { allocateTailWatchEpoch, listLogSourceFolder, openLogFile, openLogSourceFile, parseFilesBatch, startTail, stopTail, pauseTail, resumeTail, type TailWatchStart } from "../lib/commands";
import { loadFilesAsLogSource, loadLogSource, prepareFirewallReread, switchToTab } from "../lib/log-source";
import { deferred } from "../test-utils/deferred";
import { getSelectedLogEntry, useLogStore } from "../stores/log-store";
import type {
  AggregateSourceFile,
  FolderListingResult,
  LogSource,
  LogEntry,
  ParserSelectionInfo,
  TailPayload,
} from "../types/log";
import { useFileWatcher } from "./use-file-watcher";
import { clearCachedTabSnapshot, getCachedTabSnapshot, setCachedTabSnapshot } from "../lib/tab-snapshot-cache";

const PLAIN_SELECTION: ParserSelectionInfo = {
  parser: "plain",
  implementation: "plainText",
  provenance: "fallback",
  parseQuality: "textFallback",
  recordFraming: "physicalLine",
  dateOrder: null,
};

const eventMocks = vi.hoisted(() => ({
  tailListener: null as ((event: { payload: unknown }) => void) | null,
  unlisten: vi.fn(),
  listen: vi.fn(
    async (
      _event: string,
      listener: (event: { payload: unknown }) => void,
    ) => {
      eventMocks.tailListener = listener;
      return eventMocks.unlisten;
    },
  ),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: eventMocks.listen,
}));

let nextNativeEpoch = 0;

vi.mock("../lib/commands", () => ({
  allocateTailWatchEpoch: vi.fn(async () => ++nextNativeEpoch),
  openLogFile: vi.fn(),
  openLogSourceFile: vi.fn(),
  macosInspectDefender: vi.fn(),
  macosScanIntuneLogs: vi.fn(),
  listLogSourceFolder: vi.fn(),
  parseFilesBatch: vi.fn(),
  startTail: vi.fn(async () => undefined),
  stopTail: vi.fn(async () => undefined),
  pauseTail: vi.fn(async () => undefined),
  resumeTail: vi.fn(async () => undefined),
}));

const startTailMock = vi.mocked(startTail);
const stopTailMock = vi.mocked(stopTail);

function multilineEntry(): LogEntry {
  return {
    id: 0,
    lineNumber: 1,
    message: "[Sync] started\ncontinuation one\ncontinuation two",
    component: "Sync",
    timestamp: 1_731_689_407_285,
    timestampDisplay: "2024-11-15 16:50:07.285",
    severity: "Info",
    thread: null,
    threadDisplay: null,
    sourceFile: null,
    format: "Timestamped",
    filePath: "/logs/Log_1.log",
    timezoneOffset: 0,
  };
}

const tailSequences = new Map<string, number>();
beforeEach(() => { tailSequences.clear(); });

function emptyTailPayload(overrides: Partial<TailPayload> = {}): TailPayload {
  const filePath = overrides.filePath ?? "/logs/Log_1.log";
  const epoch = overrides.ordinaryWatchEpoch ?? ordinaryTailEpoch(filePath);
  const key = JSON.stringify([filePath, epoch]);
  const sequence = overrides.ordinaryTailSequence ?? (tailSequences.get(key) ?? 0) + 1;
  tailSequences.set(key, Math.max(sequence, tailSequences.get(key) ?? 0));
  return {
    ordinaryWatchEpoch: epoch,
    ordinaryTailSequence: sequence,
    amendments: [],
    filePath: "/logs/Log_1.log",
    parseErrors: 0,
    observedThroughLine: null,
    reset: false,
    ...overrides,
    entries: (overrides.entries ?? []).map(entry => ({
      sourceRecordId: entry.id,
      ...entry,
    })),
  };
}

function ordinaryTailEpoch(filePath: string): number {
  const starts = startTailMock.mock.calls.filter(([path]) => path === filePath);
  const control = startControl(starts[starts.length - 1]?.[1]);
  // Untracked-path fixtures still need a valid wire value.
  return typeof control === "number" ? control : 1;
}

function startControl(start: TailWatchStart | undefined) {
  return start && ("ordinaryWatchEpoch" in start ? start.ordinaryWatchEpoch : start.firewallControl);
}

describe("useFileWatcher tail start state", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    eventMocks.tailListener = null;
    useLogStore.getState().clear();
  });

  afterEach(() => {
    cleanup();
  });

  it("starts a single-file tail with the seed attached to its accepted parse", async () => {
    const entry = multilineEntry();
    const allocation = deferred<number>();
    vi.mocked(allocateTailWatchEpoch).mockReturnValueOnce(allocation.promise);
    useLogStore.setState({
      openFilePath: "/logs/Log_1.log",
      sourceOpenMode: "single-file",
      ordinaryTailSeed: "fixture-seed",
      formatDetected: "Timestamped",
      byteOffset: 512,
      totalLines: 3,
      entries: [entry],
    });
    useLogStore.getState().registerFirewallSource(firewallSnapshot(entry.filePath));
    const staleFirewall = useLogStore.getState().beginFirewallWatch(entry.filePath, ++nextNativeEpoch);
    if (!staleFirewall) throw new Error("Expected a stale firewall owner");

    renderHook(() => useFileWatcher());
    act(() => {
      eventMocks.tailListener?.({
        payload: firewallPayload({
          filePath: entry.filePath, reset: true, observedThroughLine: 0, firewallControl: staleFirewall,
        }),
      });
      useLogStore.setState({ isPaused: true });
    });
    expect(useLogStore.getState().entries).toEqual([entry]);
    expect(pauseTail).not.toHaveBeenCalled();
    expect(startTailMock).not.toHaveBeenCalled();
    await act(async () => allocation.resolve(++nextNativeEpoch));

    await waitFor(() =>
      expect(startTailMock).toHaveBeenCalledWith(
        "/logs/Log_1.log",
        { ordinaryTailSeed: "fixture-seed", ordinaryWatchEpoch: expect.any(Number) },
      ),
    );
  });

  it("keeps physical coverage for a same-line IME append before merging a tab", async () => {
    const filePath = "/logs/AgentExecutor.log";
    const first: LogEntry = { ...multilineEntry(), filePath, format: "Ccm", message: "Initial" };
    useLogStore.setState({
      openFilePath: filePath,
      sourceOpenMode: "single-file",
      ordinaryTailSeed: "fixture-seed",
      formatDetected: "Ccm",
      byteOffset: 512,
      totalLines: 1,
      entries: [first],
    });
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(startTailMock).toHaveBeenCalled());
    act(() => {
      eventMocks.tailListener?.({ payload: emptyTailPayload({
        filePath,
        entries: [{ ...first, id: 1, message: "Recovered" }],
        observedThroughLine: 1,
      }) });
    });
    expect(useLogStore.getState().entries).toHaveLength(2);
    expect(useLogStore.getState().totalLines).toBe(1);
  });

  it("applies a duplicate logical-record amendment only once", async () => {
    useLogStore.setState({
      openFilePath: "/logs/Log_1.log",
      sourceOpenMode: "single-file",
      ordinaryTailSeed: "fixture-seed",
      formatDetected: "Timestamped",
      byteOffset: 512,
      totalLines: 1,
      entries: [
        {
          ...multilineEntry(),
          message: "[Sync] started",
        },
      ],
    });

    renderHook(() => useFileWatcher());
    await waitFor(() => expect(eventMocks.tailListener).not.toBeNull());

    const payload: TailPayload = {
      ordinaryWatchEpoch: ordinaryTailEpoch("/logs/Log_1.log"),
      entries: [],
      amendments: [
        {
          entryId: 0,
          entryLineNumber: 1,
          continuationStartLine: 2,
          continuationEndLine: 2,
          messageUtf16Start: 14,
          messageSuffix: "\ncontinuation",
          errorCodeSpans: [],
        },
      ],
      filePath: "/logs/Log_1.log",
      parseErrors: 0,
      observedThroughLine: 2,
      reset: false,
    };

    act(() => {
      eventMocks.tailListener?.({ payload });
      eventMocks.tailListener?.({ payload: structuredClone(payload) });
    });

    expect(useLogStore.getState().entries[0].message).toBe(
      "[Sync] started\ncontinuation",
    );
    expect(useLogStore.getState().totalLines).toBe(2);
  });

  it.each([false, true])("receives the immediate first batch after listener registration (strict=%s)", async (reactStrictMode) => {
    const entry = multilineEntry();
    const ready = deferred<void>();
    const retired = vi.fn();
    if (reactStrictMode) eventMocks.listen.mockResolvedValueOnce(retired);
    eventMocks.listen.mockImplementationOnce(async (_event, listener) => {
      await ready.promise;
      eventMocks.tailListener = listener;
      return eventMocks.unlisten;
    });
    startTailMock.mockImplementationOnce(async () => {
      eventMocks.tailListener?.({ payload: emptyTailPayload({ entries: [entry], observedThroughLine: 3 }) });
    });
    useLogStore.setState({
      openFilePath: entry.filePath, sourceOpenMode: "single-file",
      ordinaryTailSeed: "fixture-seed", formatDetected: "Timestamped",
    });

    renderHook(() => useFileWatcher(), { reactStrictMode });
    await act(async () => { useLogStore.setState({ isPaused: true }); });
    if (reactStrictMode) expect(retired).toHaveBeenCalledOnce();
    expect.soft(startTailMock).not.toHaveBeenCalled();
    await act(async () => { ready.resolve(); });

    expect(startTailMock).toHaveBeenCalledOnce();
    expect(useLogStore.getState().entries).toMatchObject([entry]);
    expect(pauseTail).toHaveBeenCalledWith(entry.filePath, ordinaryTailEpoch(entry.filePath));
  });

  it("unlistens from tail events when the hook unmounts", async () => {
    const { unmount } = renderHook(() => useFileWatcher());
    await waitFor(() => expect(eventMocks.tailListener).not.toBeNull());

    unmount();

    await waitFor(() => expect(eventMocks.unlisten).toHaveBeenCalledOnce());
  });

  it("clears stale single-file rows on an empty reset while retaining physical coverage", async () => {
    const staleEntry = multilineEntry();
    useLogStore.setState({
      openFilePath: "/logs/Log_1.log",
      sourceOpenMode: "single-file",
      ordinaryTailSeed: "fixture-seed",
      formatDetected: "Timestamped",
      byteOffset: 512,
      totalLines: 5,
      entries: [staleEntry],
    });

    renderHook(() => useFileWatcher());
    await waitFor(() => expect(eventMocks.tailListener).not.toBeNull());

    act(() =>
      eventMocks.tailListener?.({
        payload: emptyTailPayload({
          observedThroughLine: 2,
          reset: true,
        }),
      }),
    );

    expect(useLogStore.getState().entries).toEqual([]);
    expect(useLogStore.getState().totalLines).toBe(2);
  });

  it("rejects malformed tail line and amendment coordinates at the event boundary", async () => {
    const entry = { ...multilineEntry(), message: "[Sync] started" };
    useLogStore.setState({
      openFilePath: "/logs/Log_1.log",
      sourceOpenMode: "single-file",
      ordinaryTailSeed: "fixture-seed",
      formatDetected: "Timestamped",
      byteOffset: 512,
      totalLines: 1,
      entries: [entry],
    });
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);

    renderHook(() => useFileWatcher());
    await waitFor(() => expect(eventMocks.tailListener).not.toBeNull());

    act(() => {
      eventMocks.tailListener?.({
        payload: {
          ...emptyTailPayload(),
          observedThroughLine: -1,
        },
      });
      eventMocks.tailListener?.({
        payload: {
          ...emptyTailPayload(),
          amendments: [
            {
              entryId: 0,
              entryLineNumber: 1,
              continuationStartLine: 0,
              continuationEndLine: 2,
              messageUtf16Start: 14,
              messageSuffix: "\ninvalid",
              errorCodeSpans: [],
            },
          ],
        },
      });
    });

    expect(errorSpy).toHaveBeenCalledTimes(2);
    expect(useLogStore.getState().entries).toEqual([entry]);
    expect(useLogStore.getState().totalLines).toBe(1);
    errorSpy.mockRestore();
  });

  it("keeps aggregate file counts authoritative and ignores untracked payloads", async () => {
    useLogStore.setState({
      sourceOpenMode: "aggregate-folder",
      formatDetected: "Timestamped",
      totalLines: 2,
      aggregateFiles: [
        {
          filePath: "/logs/a.log",
          totalLines: 1,
          parseErrors: 0,
          ordinaryTailSeed: "fixture-seed",
          fileSize: 512,
          byteOffset: 512,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
        {
          filePath: "/logs/b.log",
          totalLines: 1,
          parseErrors: 0,
          ordinaryTailSeed: "fixture-seed",
          fileSize: 256,
          byteOffset: 256,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
      ],
      entries: [
        { ...multilineEntry(), filePath: "/logs/a.log", message: "[Sync] started" },
        {
          ...multilineEntry(),
          id: 10,
          filePath: "/logs/b.log",
          message: "unrelated",
        },
      ],
    });

    renderHook(() => useFileWatcher());
    await waitFor(() => expect(eventMocks.tailListener).not.toBeNull());

    const payload: TailPayload = {
      ordinaryWatchEpoch: ordinaryTailEpoch("/logs/a.log"),
      entries: [
        {
          ...multilineEntry(),
          id: 1,
          lineNumber: 3,
          filePath: "/logs/a.log",
          message: "[Sync] finished",
        },
      ],
      amendments: [
        {
          entryId: 0,
          entryLineNumber: 1,
          continuationStartLine: 2,
          continuationEndLine: 2,
          messageUtf16Start: 14,
          messageSuffix: "\ncontinuation",
          errorCodeSpans: [],
        },
      ],
      filePath: "/logs/a.log",
      parseErrors: 0,
      observedThroughLine: 3,
      reset: false,
    };

    act(() => eventMocks.tailListener?.({ payload }));

    expect(useLogStore.getState().aggregateFiles).toMatchObject([
      { filePath: "/logs/a.log", totalLines: 3 },
      { filePath: "/logs/b.log", totalLines: 1 },
    ]);
    expect(useLogStore.getState().totalLines).toBe(4);
    expect(
      useLogStore.getState().entries.find((entry) => entry.filePath === "/logs/a.log")
        ?.message,
    ).toBe("[Sync] started\ncontinuation");

    const beforeUntracked = structuredClone(useLogStore.getState().entries);
    act(() =>
      eventMocks.tailListener?.({
        payload: {
          ...payload,
          amendments: [],
          entries: [
            {
              ...multilineEntry(),
              id: 99,
              lineNumber: 99,
              filePath: "/logs/untracked.log",
            },
          ],
          filePath: "/logs/untracked.log",
          observedThroughLine: 101,
        },
      }),
    );

    expect(useLogStore.getState().entries).toEqual(beforeUntracked);
    expect(useLogStore.getState().totalLines).toBe(4);
  });

  it("keeps aggregate tails running when batch accounting changes", async () => {
    useLogStore.setState({
      sourceOpenMode: "aggregate-folder",
      formatDetected: "Timestamped",
      totalLines: 1,
      aggregateFiles: [
        {
          filePath: "/logs/a.log",
          totalLines: 1,
          parseErrors: 0,
          ordinaryTailSeed: "fixture-seed",
          fileSize: 512,
          byteOffset: 512,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
      ],
      entries: [
        {
          ...multilineEntry(),
          filePath: "/logs/a.log",
          message: "[Sync] started",
        },
      ],
    });

    renderHook(() => useFileWatcher());
    await waitFor(() => expect(eventMocks.tailListener).not.toBeNull());
    expect(startTailMock).toHaveBeenCalledOnce();

    act(() =>
      eventMocks.tailListener?.({
        payload: emptyTailPayload({
          filePath: "/logs/a.log",
          observedThroughLine: 2,
        }),
      }),
    );

    expect(startTailMock).toHaveBeenCalledOnce();
    expect(stopTailMock).not.toHaveBeenCalled();
  });

  it.each([
    ["single-file", "ordinary"],
    ["single-file", "Firewall"],
    ["aggregate-folder", "ordinary"],
    ["aggregate-folder", "Firewall"],
  ] as const)("retires only the current rejected start in a %s %s watch", async (mode, kind) => {
    const entry = multilineEntry();
    const ordinary = {
      filePath: entry.filePath, formatDetected: "Timestamped" as const, parserSelection: PLAIN_SELECTION,
      byteOffset: 512, ordinaryTailSeed: "fixture-seed", fileSize: 512, modifiedUnixMs: null,
      totalLines: 1, parseErrors: 0, entries: [entry],
    };
    const firewall = firewallSnapshot("/logs/firewall.log");
    const target = kind === "ordinary" ? ordinary : firewall;
    const path = target.filePath;
    const count = mode === "single-file" ? 1 : 2;
    if (mode === "single-file") {
      vi.mocked(openLogSourceFile).mockResolvedValueOnce(target);
      await loadLogSource({ kind: "file", path });
    } else {
      vi.mocked(parseFilesBatch).mockResolvedValueOnce([ordinary, firewall]);
      await loadFilesAsLogSource([ordinary.filePath, firewall.filePath]);
    }
    const loaded = { ...useLogStore.getState().sourceStatus, detail: "One file was skipped." };
    expect(loaded.kind).toBe("loaded");
    useLogStore.getState().setSourceStatus(loaded);
    const entries = useLogStore.getState().entries;
    const retired = deferred<void>();
    const current = deferred<void>();
    for (const start of [retired, current]) {
      for (let i = 0; i < count; i++) {
        startTailMock.mockImplementationOnce((file) => file === path ? start.promise : Promise.resolve());
      }
    }
    const first = renderHook(() => useFileWatcher());
    await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(count));
    first.unmount();
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(2 * count));
    const starts = startTailMock.mock.calls.filter(([file]) => file === path);
    expect(starts).toHaveLength(2);
    expect(startControl(starts[1][1])).not.toEqual(startControl(starts[0][1]));
    const before = useLogStore.getState();
    if (kind === "ordinary") expect(before.ordinaryWatchEpochs.get(path)).toEqual(startControl(starts[1][1]));
    else expect(before.firewallSources[path]).toMatchObject({ active: true, sessionId: firewall.firewallSessionId });

    await act(async () => { retired.reject(new Error("retired native diagnostic")); });
    const winner = useLogStore.getState();
    expect(winner.sourceStatus).toEqual(loaded);
    expect(winner.ordinaryWatchEpochs).toEqual(before.ordinaryWatchEpochs);
    expect(winner.firewallSources).toEqual(before.firewallSources);

    await act(async () => { current.reject(new Error("private native diagnostic")); });
    const failed = useLogStore.getState();
    expect(failed.entries).toBe(entries);
    if (kind === "ordinary") {
      expect.soft(failed.ordinaryWatchEpochs.has(path)).toBe(false);
      expect(failed.firewallSources).toEqual(before.firewallSources);
    } else {
      expect.soft(failed.firewallSources[path]).toEqual({ ...before.firewallSources[path], active: false });
      expect(failed.ordinaryWatchEpochs).toEqual(before.ordinaryWatchEpochs);
    }
    const name = kind === "ordinary" ? "Log_1.log" : "firewall.log";
    expect(failed.sourceStatus).toEqual({
      ...loaded, detail: `${loaded.detail} Live updates did not start for ${name}. Reopen the log to resume.`,
    });
  });

  async function loadOrdinaryForWatchFailure() {
    const entry = multilineEntry();
    const path = entry.filePath;
    vi.mocked(openLogSourceFile).mockResolvedValueOnce({
      filePath: path, formatDetected: "Timestamped", parserSelection: PLAIN_SELECTION,
      byteOffset: 512, ordinaryTailSeed: "fixture-seed", fileSize: 512, modifiedUnixMs: null,
      totalLines: 3, parseErrors: 0, entries: [entry],
    });
    await loadLogSource({ kind: "file", path });
    const { entries, sourceStatus } = useLogStore.getState();
    const loaded = { ...sourceStatus, detail: "One file was skipped." };
    expect(loaded.kind).toBe("loaded");
    useLogStore.getState().setSourceStatus(loaded);
    const message = "Live updates did not start for Log_1.log. Reopen the log to resume.";
    return { path, entries, loaded, message, warned: { ...loaded, detail: `${loaded.detail} ${message}` } };
  }

  it.each([false, true])("reports ordinary watch failure despite a stale Firewall owner unless replaced (newer=%s)", async (newer) => {
    const { path, entries, loaded, message, warned } = await loadOrdinaryForWatchFailure();
    useLogStore.getState().registerFirewallSource(firewallSnapshot(path));
    expect(useLogStore.getState().beginFirewallWatch(path, ++nextNativeEpoch)).toBeDefined();
    const allocation = deferred<number>();
    vi.mocked(allocateTailWatchEpoch).mockReturnValueOnce(allocation.promise);
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      renderHook(() => useFileWatcher());
      if (newer) act(() => useLogStore.getState().beginOrdinaryWatches(new Map([[path, ++nextNativeEpoch]])));
      await act(async () => { allocation.reject(new Error("epoch unavailable")); });
      const state = useLogStore.getState();
      expect(allocateTailWatchEpoch).toHaveBeenCalledOnce();
      expect(startTailMock).not.toHaveBeenCalled();
      expect(state.entries).toBe(entries);
      expect(state.ordinaryWatchEpochs.get(path)).toBe(newer ? nextNativeEpoch : undefined);
      expect.soft(state.watchStartNotice).toEqual(newer ? null : { message });
      expect(state.sourceStatus).toEqual(newer ? loaded : warned);
    } finally {
      error.mockRestore();
    }
  });

  it.each([false, true])("deduplicates ordinary watch failure on remount and clears it on recovery (dismissed=%s)", async (dismissed) => {
    const { entries, loaded, message, warned } = await loadOrdinaryForWatchFailure();
    for (let attempt = 1; attempt <= 2; attempt++) {
      startTailMock.mockRejectedValueOnce(new Error("watch unavailable"));
      const hook = renderHook(() => useFileWatcher());
      await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(attempt));
      expect(useLogStore.getState().watchStartNotice).toEqual({ message });
      expect.soft(useLogStore.getState().sourceStatus).toEqual(warned);
      hook.unmount();
    }
    if (dismissed) useLogStore.setState({ watchStartNotice: null });
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(resumeTail).toHaveBeenCalledOnce());
    const recovered = useLogStore.getState();
    expect(recovered.entries).toBe(entries);
    expect.soft(recovered.watchStartNotice).toBeNull();
    expect(recovered.sourceStatus).toEqual(loaded);
  });

  it("restarts aggregate tails when the same files are explicitly reloaded", async () => {
    const aggregateFiles: AggregateSourceFile[] = [
      {
        filePath: "/logs/a.log",
        totalLines: 1,
        parseErrors: 0,
        ordinaryTailSeed: "fixture-seed",
        fileSize: 512,
        byteOffset: 512,
        formatDetected: "Plain",
        parserSelection: PLAIN_SELECTION,
      },
    ];
    useLogStore.setState({
      sourceOpenMode: "aggregate-folder",
      formatDetected: "Timestamped",
      totalLines: 1,
      aggregateFiles,
      entries: [
        {
          ...multilineEntry(),
          filePath: "/logs/a.log",
          message: "[Sync] started",
        },
      ],
    });

    renderHook(() => useFileWatcher());
    await waitFor(() => expect(startTailMock).toHaveBeenCalledOnce());

    act(() => useLogStore.getState().setAggregateFiles(structuredClone(aggregateFiles)));

    await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(2));
    expect(stopTailMock).toHaveBeenCalledWith("/logs/a.log", expect.any(Number));
  });

  it.each([false, true])("rejects a retired same-path tail after reload (reset=%s)", async (reset) => {
    const filePath = multilineEntry().filePath;
    const source: LogSource = { kind: "folder", path: "/logs" };
    const listing: FolderListingResult = {
      sourceKind: "folder",
      source,
      entries: [{
        name: "Log_1.log", path: filePath, isDir: false, sizeBytes: 512, modifiedUnixMs: null,
      }],
    };
    const nativeParse = (message: string) => ({
      filePath,
      formatDetected: "Timestamped" as const,
      parserSelection: PLAIN_SELECTION,
      byteOffset: 512,
      ordinaryTailSeed: message,
      fileSize: 512,
      modifiedUnixMs: null,
      totalLines: 1,
      parseErrors: 0,
      entries: [{ ...multilineEntry(), message }],
    });
    vi.mocked(listLogSourceFolder).mockResolvedValueOnce(listing).mockResolvedValueOnce(listing);
    vi.mocked(parseFilesBatch)
      .mockResolvedValueOnce([nativeParse("[Sync] started")])
      .mockResolvedValueOnce([nativeParse("[Sync] finished")]);

    renderHook(() => useFileWatcher());
    await act(async () => { expect(await loadLogSource(source)).not.toBeNull(); });
    await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(1));
    await act(async () => { expect(await loadLogSource(source)).not.toBeNull(); });
    await waitFor(() => {
      expect(startTailMock.mock.calls.map(([path]) => path)).toEqual([filePath, filePath]);
      expect(startTailMock.mock.calls.map(([, start]) =>
        "ordinaryTailSeed" in start ? start.ordinaryTailSeed : undefined,
      )).toEqual(["[Sync] started", "[Sync] finished"]);
      expect(eventMocks.tailListener).not.toBeNull();
    });

    const retiredEpoch = startControl(startTailMock.mock.calls[0][1]);
    const currentEpoch = startControl(startTailMock.mock.calls[1][1]);
    if (typeof retiredEpoch !== "number" || typeof currentEpoch !== "number") {
      throw new Error("Expected ordinary watch epochs for both accepted loads");
    }
    expect(currentEpoch).toBeGreaterThan(retiredEpoch);
    expect(stopTailMock).toHaveBeenCalledWith(filePath, retiredEpoch);
    const emit = (ordinaryWatchEpoch: number, payload: Partial<TailPayload>) => act(() => {
      eventMocks.tailListener?.({
        payload: emptyTailPayload({ ...payload, ordinaryWatchEpoch }),
      });
    });
    const view = () => {
      const { entries, totalLines, aggregateFiles } = useLogStore.getState();
      return {
        messages: entries.map((entry) => entry.message),
        totalLines,
        files: aggregateFiles.map((file) => [file.filePath, file.totalLines, file.parseErrors]),
      };
    };
    emit(currentEpoch, {
      entries: [{ ...multilineEntry(), id: 1, lineNumber: 2, message: "[Sync] started" }],
      observedThroughLine: 2,
      parseErrors: 1,
    });
    const checkpoint = {
      messages: ["[Sync] finished", "[Sync] started"],
      totalLines: 2,
      files: [[filePath, 2, 1]],
    };
    expect(view()).toEqual(checkpoint);
    emit(retiredEpoch, {
      reset,
      entries: reset ? [] : [{
        ...multilineEntry(), id: 5, lineNumber: 6, message: "[Sync] started\ncontinuation one",
      }],
      observedThroughLine: 7,
      parseErrors: 3,
    });
    expect(view()).toEqual(checkpoint);
  });

  it("fences a same-path replacement before the watcher effect restarts", async () => {
    const entry = { ...multilineEntry(), message: "initial" };
    const path = entry.filePath;
    useLogStore.setState({
      openFilePath: path,
      sourceOpenMode: "single-file",
      ordinaryTailSeed: "fixture-seed",
      formatDetected: "Timestamped",
      totalLines: 1,
      entries: [entry],
    });
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(startTailMock).toHaveBeenCalledOnce());
    const retiredEpoch = ordinaryTailEpoch(path);
    const replacement = { ...entry, message: "replacement" };

    act(() => {
      useLogStore.getState().setEntries([replacement], "replacement-seed");
      // Deliver while the old effect is still mounted.
      expect(startTailMock).toHaveBeenCalledTimes(1);
      eventMocks.tailListener?.({
        payload: emptyTailPayload({
          filePath: path, reset: true, observedThroughLine: 7, ordinaryWatchEpoch: retiredEpoch,
        }),
      });
    });

    expect(useLogStore.getState().entries).toEqual([replacement]);
    expect(useLogStore.getState().totalLines).toBe(1);
    await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(2));
    expect(ordinaryTailEpoch(path)).toBeGreaterThan(retiredEpoch);
  });

  it.each(["resolve", "reject"])("ignores a retired epoch request after replacement (%s)", async (settlement) => {
    const entry = multilineEntry();
    const path = entry.filePath;
    const retiredAllocation = deferred<number>();
    const retiredEpoch = ++nextNativeEpoch;
    vi.mocked(allocateTailWatchEpoch).mockReturnValueOnce(retiredAllocation.promise);
    useLogStore.setState({
      openFilePath: path,
      sourceOpenMode: "single-file",
      ordinaryTailSeed: "fixture-seed",
      formatDetected: "Timestamped",
      entries: [entry],
    });
    renderHook(() => useFileWatcher());
    expect(startTailMock).not.toHaveBeenCalled();

    act(() => useLogStore.getState().setEntries([{ ...entry, message: "replacement" }], "replacement-seed"));
    await waitFor(() => expect(startTailMock).toHaveBeenCalledOnce());
    const currentEpoch = ordinaryTailEpoch(path);
    expect(currentEpoch).toBeGreaterThan(retiredEpoch);
    expect(startTailMock).toHaveBeenCalledWith(path, {
      ordinaryWatchEpoch: currentEpoch, ordinaryTailSeed: "replacement-seed",
    });

    const { sourceStatus } = useLogStore.getState();
    await act(async () => {
      if (settlement === "resolve") retiredAllocation.resolve(retiredEpoch);
      else retiredAllocation.reject(new Error("retired allocation"));
    });
    expect(useLogStore.getState().sourceStatus).toEqual(sourceStatus);
    expect(useLogStore.getState().watchStartNotice).toBeNull();
    expect(startTailMock).toHaveBeenCalledOnce();
    expect(stopTailMock).not.toHaveBeenCalled();
    expect(useLogStore.getState().ordinaryWatchEpochs.get(path)).toBe(currentEpoch);
    act(() => eventMocks.tailListener?.({
      payload: emptyTailPayload({
        filePath: path,
        entries: [{ ...entry, id: 1, lineNumber: 2, message: "current tail" }],
        observedThroughLine: 2,
      }),
    }));
    expect(useLogStore.getState().entries.map(({ message }) => message)).toEqual(["replacement", "current tail"]);
  });

  it("keeps the new cursor when row publication replaces the source", async () => {
    const entry = { ...multilineEntry(), message: "initial" };
    const path = entry.filePath;
    useLogStore.setState({
      openFilePath: path,
      sourceOpenMode: "single-file",
      ordinaryTailSeed: "fixture-seed",
      formatDetected: "Timestamped",
      totalLines: 1,
      entries: [entry],
    });
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(startTailMock).toHaveBeenCalledOnce());
    const replacement = { ...entry, message: "replacement" };
    const unsubscribe = useLogStore.subscribe((state) => {
      if (state.entries[state.entries.length - 1]?.message === "late line") {
        state.setEntries([replacement], "replacement-seed");
        state.setTotalLines(1);
      }
    });
    try {
      act(() => eventMocks.tailListener?.({
        payload: emptyTailPayload({
          filePath: path,
          entries: [{ ...entry, id: 1, lineNumber: 6, message: "late line" }],
          observedThroughLine: 7,
        }),
      }));
    } finally {
      unsubscribe();
    }
    expect(useLogStore.getState().entries).toEqual([replacement]);
    expect(useLogStore.getState().totalLines).toBe(1);
  });

  it("retains aggregate parse gaps and empty-reset physical coverage", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    useLogStore.setState({
      sourceOpenMode: "aggregate-folder",
      formatDetected: "Timestamped",
      totalLines: 6,
      aggregateFiles: [
        {
          filePath: "/logs/a.log",
          totalLines: 4,
          parseErrors: 1,
          ordinaryTailSeed: "fixture-seed",
          fileSize: 512,
          byteOffset: 512,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
        {
          filePath: "/logs/b.log",
          totalLines: 2,
          parseErrors: 0,
          ordinaryTailSeed: "fixture-seed",
          fileSize: 256,
          byteOffset: 256,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
      ],
      entries: [
        { ...multilineEntry(), filePath: "/logs/a.log", message: "stale" },
        { ...multilineEntry(), id: 2, filePath: "/logs/b.log", message: "keep" },
      ],
    });

    renderHook(() => useFileWatcher());
    await waitFor(() => expect(eventMocks.tailListener).not.toBeNull());

    act(() =>
      eventMocks.tailListener?.({
        payload: emptyTailPayload({
          filePath: "/logs/a.log",
          observedThroughLine: 3,
          parseErrors: 2,
          reset: true,
        }),
      }),
    );

    expect(useLogStore.getState().entries).toMatchObject([
      { filePath: "/logs/b.log", message: "keep" },
    ]);
    expect(useLogStore.getState().aggregateFiles).toMatchObject([
      { filePath: "/logs/a.log", totalLines: 3, parseErrors: 3 },
      { filePath: "/logs/b.log", totalLines: 2, parseErrors: 0 },
    ]);
    expect(useLogStore.getState().totalLines).toBe(5);
    warnSpy.mockRestore();
  });
});

describe("firewall watch epochs", () => {
  beforeEach(() => { vi.clearAllMocks(); useLogStore.getState().clear(); });
  afterEach(cleanup);
  function install() {
    const snapshot = firewallSnapshot();
    useLogStore.getState().registerFirewallSource(snapshot);
    useLogStore.setState({ openFilePath: snapshot.filePath, sourceOpenMode: "single-file", formatDetected: "Timestamped", entries: snapshot.entries });
    return snapshot;
  }
  it.each(["epoch", "listener", "start"] as const)(
    "skips a displaced Firewall session when its %s arrives after a rejected reread",
    async (pending) => {
      const a = firewallSnapshot("/synthetic/pending-a.log");
      const b = firewallSnapshot("/synthetic/pending-b.log");
      vi.mocked(parseFilesBatch).mockResolvedValueOnce([a, b]);
      await loadFilesAsLogSource([a.filePath, b.filePath]);
      const prior = useLogStore.getState().entries;
      const loaded = { ...useLogStore.getState().sourceStatus, detail: "One file was skipped." };
      useLogStore.getState().setSourceStatus(loaded);
      const ready = deferred<void>();
      if (pending !== "listener") {
        startTailMock.mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error("watch unavailable"));
        const first = renderHook(() => useFileWatcher());
        await waitFor(() => expect(useLogStore.getState().watchStartNotice?.message).toBe(
          "Live updates did not start for pending-b.log. Reopen the log to resume.",
        ));
        first.unmount();
        startTailMock.mockClear();
        vi.mocked(resumeTail).mockClear();
        vi.mocked(allocateTailWatchEpoch).mockClear();
      }
      if (pending === "start") {
        startTailMock.mockReturnValueOnce(ready.promise);
      } else if (pending === "epoch") {
        vi.mocked(allocateTailWatchEpoch).mockImplementationOnce(async () => {
          const epoch = ++nextNativeEpoch;
          await ready.promise;
          return epoch;
        });
      } else {
        eventMocks.listen.mockImplementationOnce(async (_event, listener) => {
          await ready.promise;
          eventMocks.tailListener = listener;
          return eventMocks.unlisten;
        });
      }
      renderHook(() => useFileWatcher());
      expect(allocateTailWatchEpoch).toHaveBeenCalledOnce();
      if (pending === "start") {
        await waitFor(() => expect(resumeTail).toHaveBeenCalledWith(b.filePath, expect.anything()));
        expect.soft(useLogStore.getState().watchStartNotice).toBeNull();
        expect.soft(useLogStore.getState().sourceStatus).toEqual(loaded);
      } else {
        expect(startTailMock).not.toHaveBeenCalled();
      }

      vi.mocked(openLogSourceFile).mockResolvedValueOnce({
        ...a, entries: [], totalLines: 0, firewallSessionId: "replacement-session",
      });
      await act(async () => {
        const result = await loadLogSource({ kind: "file", path: a.filePath }, {
          staged: {
            beforeRead: (paths) => prepareFirewallReread(paths, new Map()),
            accept: (_source, files) => files.some((file) => file.entries.length > 0),
          },
        });
        expect(result?.parseResult?.firewallSessionId).toBe("replacement-session");
      });
      await act(async () => { ready.resolve(); });

      const retained = useLogStore.getState();
      expect(retained.entries).toBe(prior);
      expect.soft(retained.firewallSources[a.filePath]?.active).not.toBe(true);
      expect(retained.firewallSources[b.filePath]).toMatchObject({
        sessionId: b.firewallSessionId, active: true,
      });
      const starts = startTailMock.mock.calls;
      expect(starts.map(([path]) => path)).toEqual(pending === "start" ? [a.filePath, b.filePath] : [b.filePath]);
      expect(resumeTail).toHaveBeenCalledOnce();
      expect(resumeTail).toHaveBeenCalledWith(b.filePath, startControl(starts[starts.length - 1][1]));
      expect.soft(retained.watchStartNotice).toBeNull();
      expect(retained.sourceStatus).toEqual(loaded);
    },
  );

  it("passes the current token through pause/resume and ignores a delayed cancelled start", async () => {
    const snapshot = install();
    let finish!: () => void;
    startTailMock.mockReturnValueOnce(new Promise<void>(resolve => { finish = resolve; }));
    const first = renderHook(() => useFileWatcher());
    await waitFor(() => expect(startTailMock).toHaveBeenCalledOnce());
    const oldToken = startControl(startTailMock.mock.calls[0][1]);
    act(() => useLogStore.setState({ isPaused: true }));
    await waitFor(() => expect(pauseTail).toHaveBeenCalledWith(snapshot.filePath, oldToken));
    first.unmount();
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(2));
    const token = startControl(startTailMock.mock.calls[1][1]);
    await waitFor(() => expect(pauseTail).toHaveBeenCalledWith(snapshot.filePath, token));
    vi.mocked(pauseTail).mockClear(); vi.mocked(resumeTail).mockClear();
    await act(async () => finish());
    expect(pauseTail).not.toHaveBeenCalled(); expect(resumeTail).not.toHaveBeenCalled();
    act(() => useLogStore.setState({ isPaused: false }));
    await waitFor(() => expect(resumeTail).toHaveBeenCalledWith(snapshot.filePath, token));
  });
  it("ignores same-path events from an old native session or watch epoch", async () => {
    const snapshot = install();
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(startTailMock).toHaveBeenCalledOnce());
    const current = startControl(startTailMock.mock.calls[0][1]);
    if (!current || typeof current === "number") throw new Error("Expected firewall watch control");
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    act(() => {
      eventMocks.tailListener?.({ payload: firewallPayload({ reset: true, firewallControl: { ...current, sourceSessionId: "old-session" } }) });
      eventMocks.tailListener?.({ payload: firewallPayload({ reset: true, firewallControl: { ...current, watchEpoch: current.watchEpoch + 1 } }) });
      eventMocks.tailListener?.({
        payload: emptyTailPayload({ reset: true, filePath: snapshot.filePath, ordinaryWatchEpoch: undefined }),
      });
    });
    expect(useLogStore.getState().entries).toEqual(snapshot.entries);
    act(() => eventMocks.tailListener?.({ payload: firewallPayload({ reset: true, observedThroughLine: 0, firewallControl: current }) }));
    expect(useLogStore.getState().entries).toEqual([]);
    error.mockRestore();
  });
  it("allocates a new source-owned epoch after remount and stops the captured epoch", async () => {
    const snapshot = firewallSnapshot();
    useLogStore.getState().registerFirewallSource(snapshot);
    useLogStore.setState({ openFilePath: snapshot.filePath, sourceOpenMode: "single-file", formatDetected: "Timestamped", entries: snapshot.entries });
    const first = renderHook(() => useFileWatcher());
    await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(1));
    const firstToken = startControl(startTailMock.mock.calls[0][1]);
    if (!firstToken || typeof firstToken === "number") throw new Error("Expected firewall watch control");
    expect(firstToken.sourceSessionId).toBe(snapshot.firewallSessionId);
    first.unmount();
    expect(stopTailMock).toHaveBeenCalledWith(snapshot.filePath, firstToken);
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(2));
    expect(startControl(startTailMock.mock.calls[1][1])).toMatchObject({ watchEpoch: firstToken.watchEpoch + 1 });
  });
});

describe("merged tab live tailing", () => {
  function requireFixture<T>(value: T | undefined | null, label: string): T {
    if (value == null) throw new Error(`Missing test fixture: ${label}`);
    return value;
  }

  beforeEach(() => {
    vi.clearAllMocks();
    eventMocks.tailListener = null;
    useLogStore.getState().clear();
  });

  afterEach(() => {
    cleanup();
  });

  function seedMergedTab(options: { firewallPaths?: string[] } = {}) {
    const at = (filePath: string, id: number, lineNumber: number, timestamp: number, message: string): LogEntry => ({
      ...multilineEntry(), id, lineNumber, timestamp, message, filePath,
    });
    for (const [filePath, entries] of [
      ["/logs/IntuneManagementExtension.log", [at("/logs/IntuneManagementExtension.log", 0, 1, 1_000, "ime start"), at("/logs/IntuneManagementExtension.log", 1, 2, 4_000, "ime later")]],
      ["/logs/AgentExecutor.log", [at("/logs/AgentExecutor.log", 0, 1, 2_000, "agent start")]],
    ] as const) {
      setCachedTabSnapshot(filePath, {
        ordinaryTailSeed: options.firewallPaths?.includes(filePath) ? undefined : filePath,
        entries: [...entries], totalLines: entries.length, byteOffset: 100, formatDetected: "Timestamped",
        parserSelection: PLAIN_SELECTION, sourceOpenMode: "single-file", selectedSourceFilePath: filePath, activeColumns: ["message"],
      });
    }
    useLogStore.setState({
      openFilePath: "/logs/IntuneManagementExtension.log",
      formatDetected: "Timestamped",
      // Only presence matters to merged tabs; the firewall session shape is owned elsewhere.
      firewallSources: Object.fromEntries(
        (options.firewallPaths ?? []).map((path) => [path, { sessionId: "fw", watchEpoch: 0, active: false }]),
      ) as never,
    });
    useLogStore.getState().createMergedTab(["/logs/IntuneManagementExtension.log", "/logs/AgentExecutor.log"]);
  }

  it("tails every source file of a merged tab", async () => {
    seedMergedTab();
    renderHook(() => useFileWatcher());

    await waitFor(() => {
      const watched = startTailMock.mock.calls.map((call) => call[0]);
      expect(watched).toEqual(expect.arrayContaining(["/logs/IntuneManagementExtension.log", "/logs/AgentExecutor.log"]));
    });
    expect(allocateTailWatchEpoch).toHaveBeenCalledOnce();
    expect(new Set(startTailMock.mock.calls.map((call) => startControl(call[1]))).size).toBe(1);
  });

  it("inserts tailed lines into the merged timeline in timestamp order", async () => {
    seedMergedTab();
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(eventMocks.tailListener).not.toBeNull());

    act(() => {
      eventMocks.tailListener?.({
        payload: emptyTailPayload({
          filePath: "/logs/AgentExecutor.log",
          entries: [{ ...multilineEntry(), id: 1, lineNumber: 2, timestamp: 3_000, message: "agent finished", filePath: "/logs/AgentExecutor.log" }],
          observedThroughLine: 2,
        }),
      });
    });

    const state = useLogStore.getState();
    expect(state.entries.map((e) => e.message)).toEqual(["ime start", "agent start", "agent finished", "ime later"]);
    expect(state.mergedTabState?.mergedEntries.map((e) => e.message)).toContain("agent finished");
  });

  const IME = "/logs/IntuneManagementExtension.log";
  const AGENT = "/logs/AgentExecutor.log";
  const tailed = (filePath: string, lineNumber: number, timestamp: number | null, message: string): LogEntry => ({
    ...multilineEntry(), id: 0, lineNumber, timestamp, message, filePath,
    ...(timestamp === null ? { timestampDisplay: null } : {}),
  });
  async function mountMerged() {
    seedMergedTab();
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(eventMocks.tailListener).not.toBeNull());
  }
  // The watcher only accepts batches that report having read through their
  // highest line, so report exactly that unless a test says otherwise.
  const throughLine = (payload: Partial<TailPayload>) =>
    Math.max(
      0,
      ...(payload.entries ?? []).map((e) => e.lineNumber + e.message.split("\n").length - 1),
      ...(payload.amendments ?? []).map((a) => a.continuationEndLine),
    ) || null;
  const emit = (payload: Partial<TailPayload>) =>
    act(() => {
      eventMocks.tailListener?.({
        payload: emptyTailPayload({ observedThroughLine: throughLine(payload), ...payload }),
      });
    });
  const messages = () => useLogStore.getState().entries.map((e) => e.message);
  it.each([
    { Tab: MacosDiagDefenderTab, name: "Open" },
    { Tab: MacosDiagIntuneLogsTab, name: "Open in log viewer" },
  ])("transfers merged watches to the macOS diagnostic file via $name", async ({ Tab, name }) => {
    const ui = useUiStore.getState();
    const diag = useMacosDiagStore.getState();
    const file = {
      path: "/logs/Log_1.log", fileName: "Log_1.log", sourceDirectory: "/logs",
      sizeBytes: 512, modifiedUnixMs: null,
    };
    const source = { kind: "file" as const, path: file.path };
    const result = {
      entries: [multilineEntry()], filePath: file.path, formatDetected: "Timestamped" as const,
      parserSelection: PLAIN_SELECTION, byteOffset: 512, fileSize: 512, modifiedUnixMs: null,
      ordinaryTailSeed: "diagnostic-seed", totalLines: 3, parseErrors: 0,
    };
    vi.mocked(openLogFile).mockResolvedValue(result);
    vi.mocked(openLogSourceFile).mockResolvedValue(result);
    try {
      useUiStore.setState({
        currentPlatform: "macos", activeWorkspace: "macos-diag", activeView: "macos-diag",
        openTabs: [], activeTabIndex: -1,
      });
      diag.setDefenderResult({ health: null, logFiles: [file], diagFiles: [] });
      diag.setIntuneLogScan({ files: [file], scannedDirectories: ["/logs"], totalSizeBytes: 512 });
      await mountMerged();
      await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(2));
      const oldEpoch = ordinaryTailEpoch(AGENT);
      render(<Tab />);
      fireEvent.click(screen.getByRole("button", { name }));
      await waitFor(() => {
        expect(useUiStore.getState().activeView).toBe("log");
        expect(startTailMock.mock.calls.length).toBeGreaterThan(2);
      });

      // A late delivery and a fresh append from the prior merge must both be ignored.
      const late = { filePath: AGENT, entries: [{ ...tailed(AGENT, 2, 3_000, "agent finished"), id: 1 }] };
      emit({ ...late, ordinaryWatchEpoch: oldEpoch });
      emit(late);
      expect(messages()).toEqual([result.entries[0].message]);
      const { openTabs, activeTabIndex } = useUiStore.getState();
      expect(openTabs[activeTabIndex]).toMatchObject({ filePath: file.path, sourceContext: { source } });
      const state = useLogStore.getState();
      expect(state.activeSource).toEqual(source);
      expect(state.sourceOpenMode).toBe("single-file");
      expect(state.openFilePath).toBe(file.path);
      expect([...state.ordinaryWatchEpochs.keys()]).toEqual([file.path]);
      expect(startTailMock).toHaveBeenCalledWith(file.path, {
        ordinaryWatchEpoch: state.ordinaryWatchEpochs.get(file.path), ordinaryTailSeed: result.ordinaryTailSeed,
      });
      expect(stopTailMock).toHaveBeenCalledWith(AGENT, oldEpoch);
      expect(stopTailMock).toHaveBeenCalledWith(IME, oldEpoch);
      expect(openLogSourceFile).toHaveBeenCalledWith(source);
    } finally {
      cleanup();
      clearCachedTabSnapshot(file.path);
      useMacosDiagStore.setState(diag, true);
      useUiStore.setState(ui, true);
    }
  });

  function entryWithMessage(message: string): LogEntry {
    const found = useLogStore.getState().entries.find((e) => e.message === message);
    if (!found) throw new Error(`fixture row "${message}" is missing from the merged view`);
    return found;
  }

  type NativeRolloverTrace = {
    initialA: TailPayload;
    initialB: TailPayload;
    resetA: TailPayload;
  };
  const nativeTrace = import.meta.env.VITE_CMTRACE_ROLLOVER_TRACE;

  it.skipIf(!nativeTrace)("retains only the proven generation from a real watcher rollover", async () => {
    const { initialA, initialB, resetA } = JSON.parse(nativeTrace) as NativeRolloverTrace;
    seedMergedTab();
    const template = getCachedTabSnapshot(AGENT);
    if (!template) throw new Error("Snapshot template is missing");
    const a = initialA.filePath;
    const b = initialB.filePath;
    for (const initial of [initialA, initialB]) {
      setCachedTabSnapshot(initial.filePath, {
        ...template,
        ordinaryTailSeed: initial.filePath,
        entries: initial.entries,
        totalLines: initial.observedThroughLine ?? 0,
        selectedSourceFilePath: initial.filePath,
      });
    }
    useLogStore.getState().createMergedTab([a, b]);
    renderHook(() => useFileWatcher());
    await waitFor(() => {
      expect(eventMocks.tailListener).not.toBeNull();
      expect(startTailMock).toHaveBeenCalledTimes(2);
    });

    const oldA = entryWithMessage(initialA.entries[0].message);
    const oldB = entryWithMessage(initialB.entries[0].message);
    const replacement = resetA.entries[0];
    const firstEpoch = ordinaryTailEpoch(a);
    // The snapshot already includes the first batch. Replay its receipt as well
    // so the watcher sequence remains complete before the replacement.
    emit({ ...initialA, ordinaryWatchEpoch: firstEpoch });
    expect(entryWithMessage(oldA.message)).toBe(oldA);
    const rollover = { ...resetA, ordinaryWatchEpoch: firstEpoch };
    emit(rollover);

    const retained = entryWithMessage(oldA.message);
    expect(retained).toMatchObject({
      id: oldA.id,
      filePath: a,
      lineNumber: 1,
      retiredSource: {
        path: expect.stringContaining("explicit-archive.lo_"),
        identity: initialA.sourceIdentity,
      },
    });
    const live = entryWithMessage(replacement.message);
    expect(live).toMatchObject({ filePath: a, lineNumber: 1, sourceRecordId: oldA.sourceRecordId });
    expect(live.id).not.toBe(retained.id);
    const finalBatch = requireFixture(resetA.retiredSource?.finalBatch, "final archive batch");
    expect(finalBatch.entries).toHaveLength(1);
    expect(entryWithMessage(finalBatch.entries[0].message)).toMatchObject({
      filePath: a,
      lineNumber: 2,
      sourceRecordId: 1,
      retiredSource: { identity: initialA.sourceIdentity },
    });
    expect(useLogStore.getState().mergedTabState?.tailCursors?.[a]).toBe(1);
    expect(entryWithMessage(oldB.message)).toBe(oldB);

    const afterRollover = useLogStore.getState().entries;
    emit(rollover);
    emit({
      ...initialA,
      ordinaryWatchEpoch: firstEpoch,
      ordinaryTailSequence: (rollover.ordinaryTailSequence ?? 0) + 1,
      entries: [{ ...initialA.entries[0], lineNumber: 2 }],
      observedThroughLine: 2,
    });
    expect(useLogStore.getState().entries).toBe(afterRollover);

    act(() => useLogStore.setState({ formatDetected: "Plain" }));
    await waitFor(() => expect(ordinaryTailEpoch(a)).toBeGreaterThan(firstEpoch));
    emit(rollover);
    emit({ ...rollover, ordinaryWatchEpoch: ordinaryTailEpoch(a), ordinaryTailSequence: 1 });
    expect(useLogStore.getState().entries).toBe(afterRollover);

    emit({
      ...rollover,
      ordinaryWatchEpoch: ordinaryTailEpoch(a),
      ordinaryTailSequence: 2,
      entries: [{ ...replacement, message: oldB.message }],
      retiredSource: undefined,
    });
    const liveRows = useLogStore.getState().entries.filter((entry) => entry.filePath === a && !entry.retiredSource);
    expect(liveRows.map((entry) => entry.message)).toEqual([oldB.message]);

    emit({
      ...rollover,
      ordinaryWatchEpoch: ordinaryTailEpoch(a),
      ordinaryTailSequence: 3,
      entries: [],
      observedThroughLine: null,
      retiredSource: undefined,
    });
    expect(useLogStore.getState().entries).toEqual(expect.arrayContaining([retained, oldB]));
    expect(useLogStore.getState().entries.filter((entry) => entry.filePath === a && !entry.retiredSource)).toHaveLength(0);
  });

  const fileIdentity = (generation: number) =>
    "0000000000000001:" + generation.toString(16).padStart(32, "0");

  const parsed = (filePath: string, text: string) => {
    const lines = text.trimEnd().split(/\r?\n/);
    return {
      filePath, formatDetected: "Plain" as const, parserSelection: PLAIN_SELECTION,
      ordinaryTailSeed: text, byteOffset: text.length, fileSize: text.length,
      modifiedUnixMs: null, totalLines: lines.length, parseErrors: 0,
      entries: lines.map((message, id) => ({
        ...tailed(filePath, id + 1, null, message), id, format: "Plain" as const,
      })),
    };
  };

  it.each([
    ["merged", false], ["aggregate-folder", false], ["merged", true], ["aggregate-folder", true],
  ] as const)("restores the accepted %s reset after equal-size regrowth (evicted=%s)", async (mode, evicted) => {
    const ui = useUiStore.getState();
    const initial = parsed(IME, "ime start\nime later\n");
    const rewritten = parsed(IME, "replacement header\r\n");
    expect(rewritten.fileSize).toBe(initial.byteOffset);
    const replacement = { ...rewritten.entries[0], id: 2, sourceRecordId: 0 };
    const origin = "verified IME reset seed";
    try {
      vi.mocked(parseFilesBatch).mockResolvedValueOnce([parsed(AGENT, "agent start\n"), initial]);
      expect(await loadFilesAsLogSource([AGENT, IME])).toMatchObject({
        files: [{ filePath: AGENT }, initial],
      });
      if (mode === "merged") useLogStore.getState().createMergedTab([IME, AGENT]);
      const hook = renderHook(() => useFileWatcher());
      await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(2));
      const epoch = requireFixture(useLogStore.getState().ordinaryWatchEpochs.get(IME), "IME watch");
      if (evicted) clearCachedTabSnapshot(IME);
      const source = { filePath: IME, ordinaryWatchEpoch: epoch, sourceIdentity: fileIdentity(1) };
      emit({ ...source, reset: true, ordinaryTailSeed: origin, entries: [] });
      expect(messages()).toEqual(["agent start"]);
      emit({ ...source, entries: [replacement] });
      expect(entryWithMessage(replacement.message).sourceRecordId).toBe(0);
      expect(allocateTailWatchEpoch).toHaveBeenCalledOnce();
      expect(stopTailMock).not.toHaveBeenCalled();
      if (evicted) {
        hook.unmount();
        renderHook(() => useFileWatcher());
        await waitFor(() => expect(ordinaryTailEpoch(IME)).toBeGreaterThan(epoch));
        expect(startTailMock).toHaveBeenCalledWith(IME, {
          ordinaryTailSeed: origin, ordinaryWatchEpoch: ordinaryTailEpoch(IME),
        });
        expect(getCachedTabSnapshot(IME)).toBeUndefined();
        return;
      }

      await act(async () => switchToTab(IME, null));
      await waitFor(() => expect(ordinaryTailEpoch(IME)).toBeGreaterThan(epoch));
      const restored = ordinaryTailEpoch(IME);
      expect(useLogStore.getState()).toMatchObject({
        sourceOpenMode: "single-file", ordinaryTailSeed: origin, byteOffset: 0, totalLines: 1, entries: [replacement],
      });
      expect(startTailMock).toHaveBeenCalledWith(IME, { ordinaryTailSeed: origin, ordinaryWatchEpoch: restored });

      act(() => useLogStore.getState().createMergedTab([IME, AGENT]));
      await waitFor(() => expect(ordinaryTailEpoch(IME)).toBeGreaterThan(restored));
      expect(startTailMock).toHaveBeenCalledWith(IME, { ordinaryTailSeed: origin, ordinaryWatchEpoch: ordinaryTailEpoch(IME) });
      const merged = requireFixture(useLogStore.getState().mergedTabState, "recreated merge");
      expect(merged.mergedEntries.filter(row => row.filePath === IME)).toMatchObject([
        { message: replacement.message, sourceRecordId: 0, lineNumber: 1 },
      ]);
      expect(merged.tailCursors?.[IME]).toBe(1);
      expect(merged.tailEvents?.[IME]).toMatchObject({ epoch, sequence: 2, sourceIdentity: source.sourceIdentity, seedLine: 0 });
    } finally {
      cleanup();
      clearCachedTabSnapshot(IME);
      clearCachedTabSnapshot(AGENT);
      useUiStore.setState(ui, true);
    }
  });

  it.each(["active", "inactive", "restored"])("merges the live single-file generation after truncation and equal-size regrowth (%s)", async mode => {
    const ui = useUiStore.getState();
    const initial = parsed(IME, "ime start\nime later\n");
    const rewritten = parsed(IME, "replacement header\r\n");
    expect(rewritten.fileSize).toBe(initial.byteOffset);
    try {
      useUiStore.setState({ openTabs: [], activeTabIndex: -1 });
      for (const result of [parsed(AGENT, "agent start\n"), initial]) {
        vi.mocked(openLogSourceFile).mockResolvedValueOnce(result);
        expect(await loadLogSource({ kind: "file", path: result.filePath })).not.toBeNull();
      }
      renderHook(() => useFileWatcher());
      await waitFor(() => {
        expect(startTailMock).toHaveBeenCalledTimes(1);
        expect(eventMocks.tailListener).not.toBeNull();
      });
      const source = { filePath: IME, sourceIdentity: fileIdentity(1) };
      const origin = "verified IME reset seed";
      const originalEpoch = ordinaryTailEpoch(IME);
      emit({ ...source, reset: true, ordinaryTailSeed: origin, entries: [] });
      expect(messages()).toEqual([]);
      emit({ ...source, entries: rewritten.entries });
      expect(messages()).toEqual(["replacement header"]);
      expect(useLogStore.getState().totalLines).toBe(1);
      if (mode !== "active") {
        await act(async () => switchToTab(AGENT, null));
        await waitFor(() => expect(startTailMock).toHaveBeenCalledWith(AGENT, expect.anything()));
      }
      if (mode === "restored") {
        await act(async () => switchToTab(IME, null));
        await waitFor(() => expect(ordinaryTailEpoch(IME)).toBeGreaterThan(originalEpoch));
        expect(messages()).toEqual(["replacement header"]);
        emit({ ...source, reset: true, ordinaryTailSeed: origin, replayFromStart: true, entries: rewritten.entries });
        expect(messages()).toEqual(["replacement header"]);
      }
      const beforeMergeEpoch = ordinaryTailEpoch(IME);

      act(() => useLogStore.getState().createMergedTab([IME, AGENT]));
      await waitFor(() => expect(startTailMock).toHaveBeenCalledWith(AGENT, expect.anything()));
      const merged = requireFixture(useLogStore.getState().mergedTabState, "merged tab");
      expect({
        rows: merged.mergedEntries.filter((row) => row.filePath === IME).map((row) => row.message),
        cursor: merged.tailCursors?.[IME],
        represented: merged.representedThrough?.[IME],
        staleRestart: startTailMock.mock.calls.slice(1).some(([path, start]) =>
          path === IME && "ordinaryTailSeed" in start && start.ordinaryTailSeed === initial.ordinaryTailSeed),
      }).toEqual({ rows: ["replacement header"], cursor: 1, represented: 1, staleRestart: false });
      await waitFor(() => expect(ordinaryTailEpoch(IME)).toBeGreaterThan(beforeMergeEpoch));
      const restart = ordinaryTailEpoch(IME);
      expect(startTailMock).toHaveBeenCalledWith(IME, { ordinaryTailSeed: origin, ordinaryWatchEpoch: restart });
      const selected = entryWithMessage("replacement header");
      act(() => useLogStore.getState().selectEntry(selected.id));
      emit({ ...source, ordinaryWatchEpoch: originalEpoch, reset: true, entries: initial.entries });
      emit({ ...source, ordinaryTailSeed: origin, reset: true, replayFromStart: true, entries: rewritten.entries });
      expect(useLogStore.getState().selectedId).toBe(selected.id);
      emit({ ...source, entries: [{ ...rewritten.entries[0], id: 1, lineNumber: 2, message: "after restart" }] });
      expect(useLogStore.getState().entries.filter(row => row.filePath === IME).map(row => row.message))
        .toEqual(["replacement header", "after restart"]);
    } finally {
      cleanup();
      clearCachedTabSnapshot(IME);
      clearCachedTabSnapshot(AGENT);
      useUiStore.setState(ui, true);
    }
  });

  it.each(["continuation", "inferred severity", "same-line rewrite", "earlier rewrite", "earlier severity rewrite"] as const)(
    "checks Company Portal rows across a stale-seed restart (%s)", async (mode) => {
      await mountMerged();
      const first = tailed(IME, 1, 5_000, "[Sync] started");
      const last = { ...tailed(IME, 2, 6_000, "[Sync] finished"), id: 1 };
      const reset = {
        filePath: IME, reset: true, ordinaryTailSequence: 1,
        replacedIdentity: fileIdentity(0), sourceIdentity: fileIdentity(1),
      };
      emit({ ...reset, entries: [first, last], retiredSource: { path: "/logs/ime-archive.lo_" } });
      const live = () => useLogStore.getState().entries.filter((row) => row.filePath === IME && !row.retiredSource);
      const ids = live().map((row) => row.id);
      expect(live().map((row) => row.message)).toEqual([first.message, last.message]);
      act(() => useLogStore.getState().selectEntry(ids[0]));
      const epoch = ordinaryTailEpoch(IME);
      act(() => useLogStore.setState({ formatDetected: "Plain" }));
      await waitFor(() => expect(ordinaryTailEpoch(IME)).toBeGreaterThan(epoch));

      const head = { ...first };
      if (mode === "earlier rewrite") head.message = last.message;
      if (mode === "earlier severity rewrite") head.severity = "Warning";
      const prefix = mode === "same-line rewrite" ? last.message + " first continuation" : last.message;
      const extended = { ...last, message: prefix + "\nfirst continuation" };
      if (mode === "inferred severity" || mode === "earlier severity rewrite") {
        // NOTICE has no fixed level. The parser infers severity from the complete message.
        expect(live()[1].severity).toBe("Info");
        extended.message = last.message + "\nSystem.Net.Http.HttpRequestException: response status 403";
        extended.severity = "Error";
      }
      // The next header closes the second record but is itself still pending.
      emit({ ...reset, entries: [head, extended], observedThroughLine: 3 });
      expect(live().map((row) => row.message)).toEqual([head.message, extended.message]);
      expect(useLogStore.getState().mergedTabState?.tailCursors?.[IME]).toBe(3);
      expect(live().map((row) => row.severity)).toEqual([head.severity, extended.severity]);
      if (mode !== "continuation" && mode !== "inferred severity") {
        expect(useLogStore.getState().selectedId).toBeNull();
        expect(live().every((row) => !ids.includes(row.id))).toBe(true);
        return;
      }
      expect(useLogStore.getState().selectedId).toBe(ids[0]);
      expect(live().map((row) => row.id)).toEqual(ids);
      emit({
        filePath: IME, sourceIdentity: reset.sourceIdentity, ordinaryTailSequence: 2,
        entries: [{ ...first, id: 2, lineNumber: 4, timestamp: 7_000 }],
      });
      expect(live().map((row) => row.lineNumber)).toEqual([1, 2, 4]);
      expect(live().slice(0, 2).map((row) => row.id)).toEqual(ids);
      expect(useLogStore.getState().selectedId).toBe(ids[0]);
      expect(useLogStore.getState().mergedTabState?.tailCursors?.[IME]).toBe(4);
    },
  );

  it.each(["matching", "missing", "changed"] as const)(
    "checks an IME replacement replay with a new same-line record (%s)", async mode => {
      await mountMerged();
      const first: LogEntry = { ...tailed(AGENT, 1, 5_000, "Initial"), format: "Ccm", sourceRecordId: 0 };
      const second: LogEntry = { ...tailed(AGENT, 1, 6_000, "Recovered"), format: "Ccm", id: 1, sourceRecordId: 1 };
      const reset = {
        filePath: AGENT, reset: true, ordinaryTailSequence: 1,
        replacedIdentity: fileIdentity(0), sourceIdentity: fileIdentity(1),
      };
      emit({ ...reset, entries: [first], retiredSource: { path: "/logs/AgentExecutor.lo_" } });
      const archived = entryWithMessage("agent start");
      const selected = entryWithMessage(first.message);
      act(() => useLogStore.getState().selectEntry(selected.id));
      const epoch = ordinaryTailEpoch(AGENT);
      act(() => useLogStore.setState({ formatDetected: "Plain" }));
      await waitFor(() => expect(ordinaryTailEpoch(AGENT)).toBeGreaterThan(epoch));

      const replay = mode === "changed" ? { ...first, severity: "Warning" as const } : first;
      const entries = mode === "missing" ? [second] : [replay, second];
      emit({ ...reset, entries });

      const state = useLogStore.getState();
      const live = state.entries.filter(row => row.filePath === AGENT && !row.retiredSource);
      expect(live.map(row => [row.sourceRecordId, row.severity])).toEqual(
        entries.map(row => [row.sourceRecordId, row.severity]),
      );
      expect(entryWithMessage("agent start")).toBe(archived);
      expect(archived.retiredSource?.identity).toBe(fileIdentity(0));
      if (mode === "matching") {
        expect(live[0].id).toBe(selected.id);
        expect(live[1].id).not.toBe(selected.id);
        expect(state.selectedId).toBe(selected.id);
      } else {
        expect(live.some(row => row.id === selected.id)).toBe(false);
        expect(state.selectedId).toBeNull();
      }
    },
  );

  it("accepts a complete shorter prefix after a stale-seed restart", async () => {
    await mountMerged();
    const first = tailed(IME, 1, 5_000, "[Sync] started");
    const last = { ...tailed(IME, 2, 6_000, "[Sync] finished"), id: 1 };
    const reset = {
      filePath: IME, reset: true, ordinaryTailSequence: 1,
      replacedIdentity: fileIdentity(0), sourceIdentity: fileIdentity(1),
    };
    emit({ ...reset, entries: [first, last], retiredSource: { path: "/logs/ime-archive.lo_" } });
    act(() => useLogStore.getState().selectEntry(entryWithMessage(last.message).id));
    const epoch = ordinaryTailEpoch(IME);
    act(() => useLogStore.setState({ formatDetected: "Plain" }));
    await waitFor(() => expect(ordinaryTailEpoch(IME)).toBeGreaterThan(epoch));
    emit({ ...reset, entries: [first] });
    expect(messages()).toContain(first.message);
    expect(messages()).not.toContain(last.message);
    expect(useLogStore.getState().selectedId).toBeNull();
    expect(useLogStore.getState().mergedTabState?.tailCursors?.[IME]).toBe(1);
  });

  it("keeps equal-time continuations with their generation after a verified rollover", async () => {
    await mountMerged();
    const unaffected = entryWithMessage("agent start");
    emit({
      filePath: IME,
      ordinaryTailSequence: 1,
      entries: [tailed(IME, 3, null, "retired continuation")],
    });
    expect(messages()).toEqual(["ime start", "agent start", "ime later", "retired continuation"]);

    emit({
      filePath: IME,
      ordinaryTailSequence: 2,
      reset: true,
      replacedIdentity: fileIdentity(0),
      sourceIdentity: fileIdentity(1),
      retiredSource: { path: "/logs/ime-archive.lo_" },
      entries: [
        tailed(IME, 1, 3_500, "earlier replacement record"),
        tailed(IME, 2, 4_000, "replacement header"),
        tailed(IME, 3, null, "replacement continuation"),
      ],
    });
    expect(messages()).toEqual([
      "ime start",
      "agent start",
      "earlier replacement record",
      "ime later",
      "retired continuation",
      "replacement header",
      "replacement continuation",
    ]);
    expect(entryWithMessage("retired continuation").retiredSource).toMatchObject({
      identity: fileIdentity(0),
    });
    expect(entryWithMessage("agent start")).toBe(unaffected);

    emit({
      filePath: IME,
      ordinaryTailSequence: 3,
      sourceIdentity: fileIdentity(1),
      entries: [tailed(IME, 4, null, "another replacement continuation")],
    });
    expect(messages().slice(-4)).toEqual([
      "retired continuation",
      "replacement header",
      "replacement continuation",
      "another replacement continuation",
    ]);
  });

  it("keeps a retired trailer before an intervening sibling and the active continuation after it", async () => {
    await mountMerged();
    const sibling = entryWithMessage("ime later");
    const oldHeader = entryWithMessage("agent start");
    emit({ filePath: AGENT, ordinaryTailSequence: 1, sourceIdentity: fileIdentity(0), observedThroughLine: 1 });
    const reset = {
      filePath: AGENT,
      ordinaryTailSequence: 2,
      reset: true,
      replacedIdentity: fileIdentity(0),
      sourceIdentity: fileIdentity(1),
      retiredSource: {
        path: "/logs/AgentExecutor.lo_",
        finalBatch: {
          entries: [tailed(AGENT, 2, null, "unread retired trailer")],
          amendments: [],
          observedThroughLine: 2,
          parseErrors: 0,
          readIncomplete: false,
        },
      },
      entries: [tailed(AGENT, 1, 5_000, "replacement header")],
    };
    emit(reset);
    emit({
      filePath: AGENT,
      ordinaryTailSequence: 3,
      sourceIdentity: fileIdentity(1),
      entries: [tailed(AGENT, 2, null, "replacement continuation")],
    });
    expect(messages()).toEqual([
      "ime start",
      "agent start",
      "unread retired trailer",
      "ime later",
      "replacement header",
      "replacement continuation",
    ]);
    expect(entryWithMessage("ime later")).toBe(sibling);
    expect(entryWithMessage("agent start").id).toBe(oldHeader.id);
    expect(entryWithMessage("unread retired trailer").retiredSource).toEqual({
      path: "/logs/AgentExecutor.lo_",
      identity: fileIdentity(0),
    });
    const entries = useLogStore.getState().entries;
    emit(reset);
    expect(useLogStore.getState().entries).toBe(entries);
  });

  it.each([true, false])("keeps unread retired rows only for the verified old owner (%s)", async (proofMatches) => {
    await mountMerged();
    const unaffected = entryWithMessage("agent start");
    const oldHeader = entryWithMessage("ime later");
    emit({ filePath: IME, ordinaryTailSequence: 1, sourceIdentity: fileIdentity(0), observedThroughLine: 2 });
    const reset = {
      filePath: IME,
      ordinaryTailSequence: 2,
      reset: true,
      replacedIdentity: fileIdentity(proofMatches ? 0 : 8),
      sourceIdentity: fileIdentity(1),
      retiredSource: {
        path: "/logs/ime-archive.lo_",
        finalBatch: {
          entries: [tailed(IME, 4, null, "unread retired trailer")],
          amendments: [{
            entryId: 10,
            entryLineNumber: 2,
            continuationStartLine: 3,
            continuationEndLine: 3,
            messageUtf16Start: "ime later".length,
            messageSuffix: "\nold continuation",
            errorCodeSpans: [],
          }],
          observedThroughLine: 4,
          parseErrors: 0,
          readIncomplete: false,
        },
      },
      entries: [
        tailed(IME, 1, 4_000, "replacement header"),
        tailed(IME, 2, null, "replacement continuation"),
      ],
    };

    emit(reset);
    if (proofMatches) {
      expect(messages()).toEqual([
        "ime start",
        "agent start",
        "ime later\nold continuation",
        "unread retired trailer",
        "replacement header",
        "replacement continuation",
      ]);
      expect(entryWithMessage("ime later\nold continuation").id).toBe(oldHeader.id);
      const trailer = entryWithMessage("unread retired trailer");
      expect(trailer.retiredSource).toEqual({ path: "/logs/ime-archive.lo_", identity: fileIdentity(0) });
      expect(trailer.id).toBeGreaterThan(oldHeader.id);
      expect(entryWithMessage("replacement header").id).toBeGreaterThan(trailer.id);
    } else {
      expect(messages()).toEqual(["agent start", "replacement header", "replacement continuation"]);
    }

    const state = useLogStore.getState();
    expect(state.mergedTabState?.tailCursors?.[IME]).toBe(2);
    expect(entryWithMessage("agent start")).toBe(unaffected);
    emit(reset);
    expect(useLogStore.getState().entries).toBe(state.entries);
  });

  it.each([
    { readIncomplete: true, parseErrors: 0, verified: true, partial: true },
    { readIncomplete: false, parseErrors: 2, verified: true, partial: true },
    { readIncomplete: false, parseErrors: 0, verified: true, partial: false },
    { readIncomplete: true, parseErrors: 2, verified: false, partial: false },
  ])("shows partial coverage only for verified rollover gaps ($readIncomplete, $parseErrors, $verified)", async ({ readIncomplete, parseErrors, verified, partial }) => {
    await mountMerged();
    render(<MergeLegendBar />);
    const ime = () => screen.getByRole("button", { name: /IntuneManagementExtension\.log/ });
    const agent = () => screen.getByRole("button", { name: /AgentExecutor\.log/ });
    emit({ filePath: IME, ordinaryTailSequence: 1, sourceIdentity: fileIdentity(0), observedThroughLine: 2 });
    emit({
      filePath: IME, ordinaryTailSequence: 2, reset: true,
      replacedIdentity: fileIdentity(verified ? 0 : 8), sourceIdentity: fileIdentity(1),
      retiredSource: {
        path: "/logs/ime-archive.lo_",
        finalBatch: { entries: [], amendments: [], observedThroughLine: 2, parseErrors, readIncomplete },
      },
      entries: [tailed(IME, 1, 5_000, "replacement header")],
    });
    expect(entryWithMessage("replacement header").filePath).toBe(IME);
    expect(agent()).not.toHaveTextContent(/partial coverage/i);
    if (!partial) {
      expect(ime()).not.toHaveTextContent(/partial coverage/i);
      return;
    }
    expect(ime()).toHaveTextContent(/partial coverage/i);
    expect(screen.getByText(/partial coverage/i)).toBeVisible();
    emit({
      filePath: IME, ordinaryTailSequence: 3, reset: true,
      replacedIdentity: fileIdentity(1), sourceIdentity: fileIdentity(2),
      retiredSource: { path: "/logs/ime-archive.lo_" },
      entries: [tailed(IME, 1, 6_000, "generation 2")],
    });
    expect(entryWithMessage("generation 2").filePath).toBe(IME);
    expect(ime()).toHaveTextContent(/partial coverage/i);
    act(() => useLogStore.getState().closeMergedTab());
    expect(screen.queryByText(/partial coverage/i)).toBeNull();
    act(() => seedMergedTab());
    expect(ime()).not.toHaveTextContent(/partial coverage/i);
  });

  it("keeps the latest proven retired generation per source and clears an evicted selection", async () => {
    await mountMerged();
    const initial = entryWithMessage("ime start");
    const unaffected = entryWithMessage("agent start");

    function rotate(generation: number) {
      emit({
        filePath: IME,
        ordinaryTailSequence: generation,
        reset: true,
        replacedIdentity: fileIdentity(generation - 1),
        sourceIdentity: fileIdentity(generation),
        retiredSource: { path: "/logs/ime-archive.lo_" },
        entries: [tailed(IME, 1, 4_000 + generation, "generation " + generation)],
      });
    }

    rotate(1);
    expect(entryWithMessage("ime start").id).toBe(initial.id);
    const firstLive = entryWithMessage("generation 1");
    expect(firstLive.id).not.toBe(initial.id);
    act(() => useLogStore.getState().selectEntry(initial.id));

    rotate(2);
    expect(messages()).not.toContain("ime start");
    expect(messages()).not.toContain("ime later");
    expect(useLogStore.getState().selectedId).toBeNull();
    expect(entryWithMessage("generation 1")).toMatchObject({
      id: firstLive.id,
      retiredSource: { path: "/logs/ime-archive.lo_", identity: fileIdentity(1) },
    });

    rotate(3);
    expect(messages()).not.toContain("generation 1");
    expect(entryWithMessage("generation 2").retiredSource).toMatchObject({ identity: fileIdentity(2) });
    expect(entryWithMessage("generation 3").id).toBeGreaterThan(firstLive.id);
    expect(entryWithMessage("agent start")).toBe(unaffected);
  });

  it("does not replay a sequence-less reset into a replacement or reuse its display id after an empty reset", async () => {
    await mountMerged();
    const generation = fileIdentity(1);
    emit({
      filePath: IME,
      ordinaryTailSequence: 1,
      reset: true,
      replacedIdentity: fileIdentity(0),
      sourceIdentity: generation,
      retiredSource: { path: "/logs/ime-archive.lo_" },
      entries: [tailed(IME, 1, 4_001, "replacement")],
    });
    const replacement = entryWithMessage("replacement");
    const afterRollover = useLogStore.getState().entries;
    act(() => useLogStore.getState().selectEntry(replacement.id));

    emit({
      filePath: IME,
      ordinaryTailSequence: undefined,
      reset: true,
      entries: [tailed(IME, 1, 4_002, "unsequenced replay")],
    });
    expect(useLogStore.getState().entries).toBe(afterRollover);
    expect(useLogStore.getState().selectedId).toBe(replacement.id);

    emit({ filePath: IME, ordinaryTailSequence: 2, reset: true, sourceIdentity: generation });
    expect(useLogStore.getState().selectedId).toBeNull();
    expect(messages()).toContain("ime start");
    emit({
      filePath: IME,
      ordinaryTailSequence: 3,
      sourceIdentity: generation,
      entries: [tailed(IME, 1, 4_003, "after empty reset")],
    });
    expect(entryWithMessage("after empty reset").id).toBeGreaterThan(replacement.id);
    expect(useLogStore.getState().selectedId).toBeNull();
  });

  it("continues each source record ID before allocating a merged display ID", async () => {
    seedMergedTab();
    const agentSnapshot = getCachedTabSnapshot(AGENT);
    if (!agentSnapshot) throw new Error("Agent snapshot is missing");

    // Blank physical lines still advance the source cursor without creating records.
    setCachedTabSnapshot(AGENT, { ...agentSnapshot, totalLines: 3 });
    const emptyPath = "/logs/empty.log";
    setCachedTabSnapshot(emptyPath, {
      ...agentSnapshot,
      ordinaryTailSeed: emptyPath,
      entries: [],
      totalLines: 2,
      selectedSourceFilePath: emptyPath,
    });
    useLogStore.getState().createMergedTab([IME, AGENT, emptyPath]);
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(eventMocks.tailListener).not.toBeNull());

    const agentStart = startTailMock.mock.calls.find(([path]) => path === AGENT);
    if (!agentStart) throw new Error("Agent watcher did not start");
    expect.soft(agentStart).toEqual([AGENT, { ordinaryTailSeed: AGENT, ordinaryWatchEpoch: expect.any(Number) }]);
    expect.soft(startTailMock).toHaveBeenCalledWith(IME, { ordinaryTailSeed: IME, ordinaryWatchEpoch: expect.any(Number) });
    expect(startTailMock).toHaveBeenCalledWith(emptyPath, { ordinaryTailSeed: emptyPath, ordinaryWatchEpoch: expect.any(Number) });

    emit({
      filePath: AGENT,
      entries: [{ ...tailed(AGENT, 4, 3_000, "agent finished"), id: 1 }],
    });

    expect(entryWithMessage("agent finished")).toMatchObject({
      id: 3,
      sourceRecordId: 1,
      lineNumber: 4,
    });
  });

  it("keeps a stack-trace line under its record when it arrives in a later batch", async () => {
    await mountMerged();

    emit({ filePath: AGENT, entries: [tailed(AGENT, 2, 3_000, "agent error")] });
    emit({ filePath: AGENT, entries: [tailed(AGENT, 3, null, "   at Foo.Bar()")] });

    expect(messages()).toEqual(["ime start", "agent start", "agent error", "   at Foo.Bar()", "ime later"]);
  });

  it("replaces only the rotated source's lines on a reset", async () => {
    await mountMerged();

    emit({ filePath: AGENT, reset: true, entries: [tailed(AGENT, 1, 5_000, "agent rotated")] });

    expect(messages()).toEqual(["ime start", "ime later", "agent rotated"]);
  });

  it("applies a continuation amendment to the merged record", async () => {
    await mountMerged();

    emit({
      filePath: AGENT,
      amendments: [{
        entryId: 0,
        entryLineNumber: 1,
        continuationStartLine: 2,
        continuationEndLine: 2,
        messageUtf16Start: "agent start".length,
        messageSuffix: "\ncontinued",
        errorCodeSpans: [],
      }],
    });

    expect(messages()).toContain("agent start\ncontinued");
    expect(useLogStore.getState().mergedTabState?.mergedEntries.map((e) => e.message)).toContain("agent start\ncontinued");
  });

  it.each(["live", "retired", "conflict"] as const)("checks overlapping merged continuations after restart (%s)", async (mode) => {
    await mountMerged();
    const epoch = ordinaryTailEpoch(AGENT);
    const header = entryWithMessage("agent start");
    const line = "\nrequest failed with 0x80070005";
    const next = "\ncontinued 🧪 0x80070005";
    const span = (end: number) => ({
      start: end - 10, end, codeHex: "0x80070005", codeDecimal: "-2147024891",
      description: "Access is denied.", category: "Win32", outcome: "failure" as const,
    });
    const prefix = header.message + line;
    const full = prefix + next;
    const first = {
      entryId: 0, entryLineNumber: 1, continuationStartLine: 2, continuationEndLine: 2,
      messageUtf16Start: header.message.length, messageSuffix: line,
      errorCodeSpans: [span(prefix.length)],
    };
    emit({ filePath: AGENT, sourceIdentity: fileIdentity(0), amendments: [first] });
    expect(entryWithMessage(prefix).errorCodeSpans).toEqual(first.errorCodeSpans);
    act(() => useLogStore.setState({ formatDetected: "Plain" }));
    await waitFor(() => expect(ordinaryTailEpoch(AGENT)).toBeGreaterThan(epoch));

    const replay = {
      ...first, continuationEndLine: 3,
      messageSuffix: (mode === "conflict" ? line.replace("failed", "passed") : line) + next,
      errorCodeSpans: [span(prefix.length), span(full.length)],
    };
    if (mode === "retired") {
      emit({
        // Native publication restarts at one for the new watch.
        ordinaryTailSequence: 1,
        filePath: AGENT, reset: true, replacedIdentity: fileIdentity(0), sourceIdentity: fileIdentity(1),
        entries: [tailed(AGENT, 1, 5_000, "agent rotated")],
        retiredSource: { path: "/logs/AgentExecutor.lo_", finalBatch: {
          entries: [], amendments: [replay], observedThroughLine: 3, parseErrors: 0, readIncomplete: false,
        } },
      });
    } else {
      emit({ filePath: AGENT, sourceIdentity: fileIdentity(0), amendments: [replay] });
    }
    if (mode === "conflict") {
      expect(entryWithMessage(prefix).errorCodeSpans).toEqual(first.errorCodeSpans);
      expect(messages()).not.toContain(full);
      return;
    }
    expect(entryWithMessage(full)).toMatchObject({ id: header.id, errorCodeSpans: replay.errorCodeSpans });
    if (mode === "retired") {
      expect(entryWithMessage(full).retiredSource?.identity).toBe(fileIdentity(0));
      expect(messages()).toContain("agent rotated");
      return;
    }
    emit({ filePath: AGENT, sourceIdentity: fileIdentity(0), amendments: [{
      ...first, continuationStartLine: 4, continuationEndLine: 4,
      messageUtf16Start: full.length, messageSuffix: "\nretry scheduled", errorCodeSpans: [],
    }] });
    expect(entryWithMessage(full + "\nretry scheduled").errorCodeSpans).toEqual(replay.errorCodeSpans);
  });

  it("keeps tailing a hidden source so it is current when shown again", async () => {
    await mountMerged();
    act(() => useLogStore.getState().setFileVisibility(AGENT, false));

    emit({ filePath: AGENT, entries: [tailed(AGENT, 2, 3_000, "agent finished")] });
    expect(messages()).toEqual(["ime start", "ime later"]);

    act(() => useLogStore.getState().setFileVisibility(AGENT, true));
    expect(messages()).toEqual(["ime start", "agent start", "agent finished", "ime later"]);
  });

  it("ignores tail events for files outside the merged tab", async () => {
    await mountMerged();
    const before = useLogStore.getState().entries;

    emit({ filePath: "/logs/Other.log", entries: [tailed("/logs/Other.log", 1, 3_000, "unrelated")] });

    expect(useLogStore.getState().entries).toBe(before);
  });

  it("pauses every merged source", async () => {
    await mountMerged();

    act(() => useLogStore.getState().togglePause());

    await waitFor(() => {
      expect(pauseTail).toHaveBeenCalledWith(IME, ordinaryTailEpoch(IME));
      expect(pauseTail).toHaveBeenCalledWith(AGENT, ordinaryTailEpoch(AGENT));
    });
  });

  it("clears the selection when the selected row's source is reset", async () => {
    await mountMerged();
    const selected = entryWithMessage("agent start");
    act(() => {
      useLogStore.setState({ selectedId: selected.id, autoCorrelate: true, correlationWindowMs: 5_000 });
      useLogStore.getState().updateCorrelation();
    });
    expect(useLogStore.getState().correlatedEntries).not.toHaveLength(0);

    emit({ filePath: AGENT, reset: true, entries: [tailed(AGENT, 1, 2_000, "agent rotated")] });

    const state = useLogStore.getState();
    expect(state.selectedId).toBeNull();
    expect(state.correlatedEntries).toEqual([]);
    expect(state.entries.find((e) => e.message === "agent rotated")?.id).not.toBe(selected.id);
  });

  it("keeps the selection and refreshes correlation when another source is reset", async () => {
    await mountMerged();
    const selected = entryWithMessage("ime start");
    act(() => {
      useLogStore.setState({ selectedId: selected.id, autoCorrelate: true, correlationWindowMs: 5_000 });
      useLogStore.getState().updateCorrelation();
    });
    expect(useLogStore.getState().correlatedEntries.map((c) => c.entry.message)).toEqual(["agent start"]);

    emit({ filePath: AGENT, reset: true, entries: [tailed(AGENT, 1, 60_000, "agent rotated")] });

    const state = useLogStore.getState();
    expect(state.selectedId).toBe(selected.id);
    expect(state.correlatedEntries).toEqual([]);
  });

  it("leaves firewall sources as a snapshot and ignores their tail events", async () => {
    const snapshot = firewallSnapshot(AGENT);
    setCachedTabSnapshot(AGENT, {
      ...snapshot, sourceOpenMode: "single-file", selectedSourceFilePath: AGENT, activeColumns: ["message"],
    });
    setCachedTabSnapshot(IME, {
      ordinaryTailSeed: IME, entries: [tailed(IME, 1, 1_000, "ime start")], totalLines: 1, byteOffset: 100,
      formatDetected: "Timestamped", parserSelection: PLAIN_SELECTION, sourceOpenMode: "single-file",
      selectedSourceFilePath: IME, activeColumns: ["message"],
    });
    useLogStore.getState().registerFirewallSource(snapshot);
    useLogStore.setState({
      openFilePath: AGENT, sourceOpenMode: "single-file", formatDetected: snapshot.formatDetected, entries: snapshot.entries,
    });
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(startTailMock).toHaveBeenCalledOnce());
    const firewallControl = startControl(startTailMock.mock.calls[0][1]);
    if (!firewallControl || typeof firewallControl === "number") throw new Error("Expected firewall watch control");
    expect(firewallControl.sourceSessionId).toBe(snapshot.firewallSessionId);

    act(() => useLogStore.getState().createMergedTab([IME, AGENT]));
    await waitFor(() => expect(startTailMock).toHaveBeenCalledWith(IME, { ordinaryTailSeed: IME, ordinaryWatchEpoch: expect.any(Number) }));
    expect(stopTailMock).toHaveBeenCalledWith(AGENT, firewallControl);
    expect(startTailMock.mock.calls.map(([path]) => path)).toEqual([AGENT, IME]);
    const before = useLogStore.getState();
    expect(before.mergedTabState?.sourceTails).toEqual({ [IME]: IME });
    const receive = requireFixture(eventMocks.tailListener, "tail listener");
    const apply = vi.spyOn(before, "applyFirewallTail");
    try {
      act(() => receive({ payload: firewallPayload({ filePath: AGENT, firewallControl, reset: true, observedThroughLine: 0 }) }));
      expect(apply).not.toHaveBeenCalled();
      expect(useLogStore.getState().entries).toBe(before.entries);
      expect(messages()).toContain(snapshot.entries[0].message);
    } finally {
      apply.mockRestore();
    }
  });

  it.each([
    ["alone", false, false],
    ["matching prefix", false, false],
    ["conflicting prefix", false, true],
    ["split matching prefix", true, false],
    ["split conflicting prefix", true, true],
  ] as const)(
    "checks a same-file Company Portal replay after restart (%s)", async (mode, split, conflict) => {
      await mountMerged();
      const batch = { filePath: AGENT, sourceIdentity: fileIdentity(0), ordinaryTailSequence: 1, reset: false };
      const prefix = mode === "alone" ? [] : [{ ...tailed(AGENT, 2, 3_000, "[Sync] started"), id: 1 }];
      const header = {
        ...tailed(AGENT, 2 + prefix.length, 3_500, "[Sync] finished"), id: 1 + prefix.length,
      };
      // The first watcher debounced the header before the continuation arrived.
      emit({ ...batch, entries: [...prefix, header] });
      const live = () => useLogStore.getState().entries.filter((row) => row.filePath === AGENT);
      const before = live();
      const selected = entryWithMessage(header.message);
      expect(selected.sourceRecordId).toBe(header.id);
      expect(selected.id).not.toBe(header.id);
      act(() => useLogStore.getState().selectEntry(selected.id));
      const epoch = ordinaryTailEpoch(AGENT);
      act(() => useLogStore.setState({ formatDetected: "Plain" }));
      await waitFor(() => expect(ordinaryTailEpoch(AGENT)).toBeGreaterThan(epoch));

      // The new watcher starts after snapshot line 1 and emits complete logical rows.
      const extended = { ...header, message: header.message + "\nfirst continuation" };
      const replay = conflict ? prefix.map((row) => ({ ...row, message: "agent finished" })) : prefix;
      if (split) {
        emit({ ...batch, entries: replay });
        emit({ ...batch, ordinaryTailSequence: 2, entries: [extended] });
      } else {
        emit({ ...batch, entries: [...replay, extended] });
      }

      const expected = conflict ? before : [...before.slice(0, -1), { ...selected, message: extended.message }];
      expect(live()).toMatchObject(expected);
      const state = useLogStore.getState();
      expect(state.mergedTabState?.mergedEntries.filter((row) => row.filePath === AGENT)).toMatchObject(expected);
      expect(state.selectedId).toBe(selected.id);
      if (!conflict) expect(state.mergedTabState?.tailCursors?.[AGENT]).toBe(header.lineNumber + 1);
    },
  );

  it.each(["whole", "split", "split conflict", "held", "conflicting prefix", "wrong record"] as const)(
    "checks a restarted Company Portal replay flushed during rollover (%s)", async (mode) => {
      await mountMerged();
      const batch = { filePath: AGENT, sourceIdentity: fileIdentity(0), ordinaryTailSequence: 1 };
      const prefix = { ...tailed(AGENT, 2, 3_000, "[Sync] started"), id: 1, sourceRecordId: 1 };
      const header = { ...tailed(AGENT, 3, 3_500, "[Sync] finished"), id: 2, sourceRecordId: 2 };
      emit({ ...batch, entries: [prefix, header] });
      const selected = entryWithMessage(header.message);
      act(() => useLogStore.getState().selectEntry(selected.id));
      const epoch = ordinaryTailEpoch(AGENT);
      act(() => useLogStore.setState({ formatDetected: "Plain" }));
      await waitFor(() => expect(ordinaryTailEpoch(AGENT)).toBeGreaterThan(epoch));

      const split = mode === "split" || mode === "split conflict" || mode === "held";
      if (split) emit({
        ...batch, entries: [mode === "split conflict" ? { ...prefix, message: "other" } : prefix],
        observedThroughLine: mode === "held" ? header.lineNumber : prefix.lineNumber,
      });
      const extended = {
        ...header, message: header.message + "\nfirst continuation",
        sourceRecordId: mode === "wrong record" ? 8 : 2,
      };
      const replay = mode === "conflicting prefix" ? { ...prefix, message: "other" } : prefix;
      const trailer = { ...tailed(AGENT, 5, 4_500, "last archive row"), id: 3, sourceRecordId: 3 };
      emit({
        filePath: AGENT, reset: true, ordinaryTailSequence: split ? 2 : 1,
        replacedIdentity: fileIdentity(0), sourceIdentity: fileIdentity(1),
        entries: [tailed(AGENT, 1, 5_000, "new generation")],
        retiredSource: { path: "/logs/AgentExecutor.lo_", finalBatch: {
          entries: split ? [extended, trailer] : [replay, extended, trailer],
          amendments: [], observedThroughLine: 5, parseErrors: 0, readIncomplete: false,
        } },
      });

      const state = useLogStore.getState();
      const matched = mode === "whole" || mode === "split" || mode === "held";
      const archived = state.entries.filter((row) => row.filePath === AGENT && row.retiredSource);
      if (matched) {
        expect(archived.map((row) => row.message)).toEqual([
          "agent start", prefix.message, extended.message, trailer.message,
        ]);
        expect(archived[2]).toMatchObject({ id: selected.id, sourceRecordId: 2, retiredSource: { identity: fileIdentity(0) } });
        expect(state.selectedId).toBe(selected.id);
      } else {
        // The old prefix and the trailer may belong to different rewrites of this file.
        expect(archived).toEqual([]);
        expect(state.selectedId).toBeNull();
        expect(state.mergedTabState?.partialArchiveSources?.has(AGENT)).toBe(true);
      }
      expect(state.mergedTabState?.tailCursors?.[AGENT]).toBe(1);
      expect(state.entries.filter((row) => row.filePath === AGENT && !row.retiredSource).map((row) => row.message))
        .toEqual(["new generation"]);
    },
  );

  it("keeps a row emitted after its open header was observed exactly once", async () => {
    await mountMerged();
    const batch = { filePath: IME, sourceIdentity: fileIdentity(0), observedThroughLine: 3 };
    emit({ ...batch, ordinaryTailSequence: 1, entries: [] });
    const row = tailed(IME, 3, 5_000, "[Sync] finished");
    emit({ ...batch, ordinaryTailSequence: 2, entries: [row] });
    const displayed = entryWithMessage(row.message);
    emit({ ...batch, ordinaryTailSequence: 3, entries: [row] });
    expect(useLogStore.getState().entries.filter((entry) => entry.message === row.message)).toEqual([displayed]);
  });

  it.each(["ordinary", "firewall snapshot", "unmount"] as const)(
    "reports initial merged epoch allocation failure only for affected sources (%s)", async (mode) => {
      const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
      try {
        seedMergedTab({ firewallPaths: mode === "firewall snapshot" ? [AGENT] : [] });
        const { sourceStatus } = useLogStore.getState();
        vi.mocked(allocateTailWatchEpoch).mockRejectedValueOnce(new Error("epoch unavailable"));
        const hook = renderHook(() => useFileWatcher());
        render(<MergeLegendBar />);
        if (mode === "unmount") hook.unmount();
        await act(async () => { await Promise.resolve(); });

        expect(allocateTailWatchEpoch).toHaveBeenCalledOnce();
        expect(startTailMock).not.toHaveBeenCalled();
        expect(useLogStore.getState().ordinaryWatchEpochs.size).toBe(0);
        expect(useLogStore.getState().sourceStatus).toEqual(sourceStatus);
        expect(useLogStore.getState().watchStartNotice).toBeNull();
        const ime = screen.getByRole("button", { name: /IntuneManagementExtension\.log/ });
        const agent = screen.getByRole("button", { name: /AgentExecutor\.log/ });
        if (mode === "unmount") expect(ime).not.toHaveTextContent(/not live/i);
        else expect(ime).toHaveTextContent(/not live/i);
        if (mode === "ordinary") expect(agent).toHaveTextContent(/not live/i);
        else expect(agent).not.toHaveTextContent(/not live/i);
      } finally {
        error.mockRestore();
      }
    },
  );

  it.each([true, false])("isolates a rejected merged Start and reports exhausted retries (recovers=%s)", async (recovers) => {
    vi.useFakeTimers();
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
    let attempts = 0;
    startTailMock.mockImplementation(async (path) => {
      if (path === IME && (++attempts === 1 || !recovers)) throw new Error("watch unavailable");
    });
    try {
      seedMergedTab();
      renderHook(() => useFileWatcher());
      render(<MergeLegendBar />);
      await act(async () => { await vi.runAllTimersAsync(); });
      expect(startTailMock.mock.calls.filter(([path]) => path === AGENT)).toHaveLength(1);
      const starts = startTailMock.mock.calls.filter(([path]) => path === IME);
      expect(starts).toHaveLength(2);
      expect(ordinaryTailEpoch(IME)).toBeGreaterThan(Number(startControl(starts[0][1])));
      expect(useLogStore.getState().ordinaryWatchEpochs.get(AGENT)).toBe(ordinaryTailEpoch(AGENT));
      expect(screen.getByRole("button", { name: /AgentExecutor\.log/ })).not.toHaveTextContent(/not live/i);
      const ime = screen.getByRole("button", { name: /IntuneManagementExtension\.log/ });
      if (recovers) {
        expect(attempts).toBe(2);
        expect(useLogStore.getState().ordinaryWatchEpochs.get(IME)).toBe(ordinaryTailEpoch(IME));
        expect(ime).not.toHaveTextContent(/not live/i);
      } else {
        expect(useLogStore.getState().ordinaryWatchEpochs.has(IME)).toBe(false);
        expect(ime).toHaveTextContent(/not live/i);
      }
    } finally {
      cleanup();
      startTailMock.mockImplementation(async () => undefined);
      error.mockRestore();
      vi.useRealTimers();
    }
  });

  it.each(["unmount", "new lease"])("abandons a stale merged retry after %s", async (mode) => {
    vi.useFakeTimers();
    startTailMock.mockRejectedValueOnce(new Error("watch unavailable"));
    try {
      seedMergedTab();
      const hook = renderHook(() => useFileWatcher());
      await act(async () => { await vi.advanceTimersByTimeAsync(0); });
      expect(startTailMock).toHaveBeenCalledTimes(2);
      if (mode === "unmount") {
        hook.unmount();
        await vi.runAllTimersAsync();
        expect(allocateTailWatchEpoch).toHaveBeenCalledTimes(1);
      } else {
        const allocation = deferred<number>();
        vi.mocked(allocateTailWatchEpoch).mockReturnValueOnce(allocation.promise);
        await act(async () => { await vi.runAllTimersAsync(); });
        expect(allocateTailWatchEpoch).toHaveBeenCalledTimes(2);
        const stale = ++nextNativeEpoch;
        const replacement = ++nextNativeEpoch;
        const state = useLogStore.getState();
        act(() => state.beginOrdinaryWatches(new Map(state.ordinaryWatchEpochs).set(IME, replacement)));
        await act(async () => { allocation.resolve(stale); });
        expect(useLogStore.getState().ordinaryWatchEpochs.get(IME)).toBe(replacement);
      }
      expect(startTailMock).toHaveBeenCalledTimes(2);
    } finally {
      cleanup();
      vi.useRealTimers();
    }
  });

  it("amends the original Company Portal row before emitting the next header once", async () => {
    await mountMerged();
    const batch = { filePath: AGENT, sourceIdentity: fileIdentity(0) };
    const original = entryWithMessage("agent start");
    emit({ ...batch, observedThroughLine: 2 });
    expect(entryWithMessage(original.message)).toBe(original);
    const suffix = "\nfirst continuation\nsecond continuation";
    emit({ ...batch, observedThroughLine: 3, amendments: [{
      entryId: 0, entryLineNumber: 1, continuationStartLine: 2, continuationEndLine: 3,
      messageUtf16Start: original.message.length, messageSuffix: suffix, errorCodeSpans: [],
    }] });
    expect(entryWithMessage(original.message + suffix).id).toBe(original.id);
    const header = { ...tailed(AGENT, 4, 5_000, "[Sync] finished"), id: 1 };
    emit({ ...batch, entries: [header] });
    emit({ ...batch, entries: [header] });
    expect(useLogStore.getState().entries.filter(row => row.filePath === AGENT).map(row => row.message))
      .toEqual([original.message + suffix, header.message]);
  });

  it.each([
    ["matching", false], ["matching", true], ["changed", false], ["changed", true],
  ] as const)("verifies a replayed snapshot amendment before the next header (%s, split=%s)", async (mode, split) => {
    await mountMerged();
    await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(2));
    const batch = { filePath: AGENT, sourceIdentity: fileIdentity(0) };
    const original = entryWithMessage("agent start");
    const amendment = {
      entryId: 0, entryLineNumber: 1, continuationStartLine: 2, continuationEndLine: 2,
      messageUtf16Start: original.message.length, messageSuffix: "\nfirst continuation", errorCodeSpans: [],
    };
    emit({ ...batch, amendments: [amendment] });
    const amended = original.message + amendment.messageSuffix;
    expect(entryWithMessage(amended).id).toBe(original.id);
    const epoch = ordinaryTailEpoch(AGENT);
    act(() => useLogStore.setState({ formatDetected: "Plain" }));
    await waitFor(() => expect(ordinaryTailEpoch(AGENT)).toBeGreaterThan(epoch));

    const matching = mode === "matching";
    const replay = matching ? amendment : { ...amendment, messageSuffix: "\nFirst continuation" };
    const header = { ...tailed(AGENT, 3, 5_000, "[Sync] finished"), id: 1 };
    if (split) emit({ ...batch, amendments: [replay] });
    emit({ ...batch, amendments: split ? [] : [replay], entries: [header] });

    const { entries, mergedTabState } = useLogStore.getState();
    expect(entries.filter(row => row.filePath === AGENT).map(row => row.message))
      .toEqual(matching ? [amended, header.message] : [amended]);
    expect(entryWithMessage(amended).id).toBe(original.id);
    expect(mergedTabState?.representedThrough?.[AGENT]).toBe(matching ? 3 : 2);
    expect(mergedTabState?.partialArchiveSources?.has(AGENT) ?? false).toBe(!matching);
  });

  it.each([0, 1, 2])("requires all displayed rows before retiring a replay without a final batch (%i replayed)", async count => {
    await mountMerged();
    const batch = { filePath: AGENT, sourceIdentity: fileIdentity(0) };
    const rows = [
      { ...tailed(AGENT, 2, 3_000, "previous first"), id: 1 },
      { ...tailed(AGENT, 3, 3_500, "previous last"), id: 2 },
    ];
    emit({ ...batch, entries: rows });
    const epoch = ordinaryTailEpoch(AGENT);
    act(() => useLogStore.setState({ formatDetected: "Plain" }));
    await waitFor(() => expect(ordinaryTailEpoch(AGENT)).toBeGreaterThan(epoch));
    if (count) emit({ ...batch, entries: rows.slice(0, count) });
    emit({
      filePath: AGENT, reset: true, replacedIdentity: batch.sourceIdentity, sourceIdentity: fileIdentity(1),
      retiredSource: { path: "/logs/AgentExecutor.lo_" },
      ordinaryTailSeed: "replacement-seed",
      entries: [
        { ...tailed(AGENT, 1, 5_000, "replacement"), id: 0 },
        { ...tailed(AGENT, 2, 5_100, "replacement second"), id: 1 },
      ],
    });
    const live = useLogStore.getState();
    expect(live.entries.filter(row => row.retiredSource).map(row => row.message))
      .toEqual(count === 2 ? ["agent start", "previous first", "previous last"] : []);
    expect(live.mergedTabState?.partialArchiveSources?.has(AGENT) ?? false).toBe(count !== 2);
    expect(messages()).toContain("replacement");
    emit({
      filePath: AGENT, sourceIdentity: fileIdentity(1),
      entries: [{ ...tailed(AGENT, 3, 5_200, "replacement third"), id: 2 }],
    });
    expect(messages()).toContain("replacement third");
  });

  it.each(["same", "changed", "split", "missing"])("checks post-snapshot IME ordinals on the seed line (%s)", async mode => {
    seedMergedTab();
    const initial = requireFixture(getCachedTabSnapshot(AGENT), "IME snapshot");
    setCachedTabSnapshot(AGENT, { ...initial, entries: [{ ...initial.entries[0], format: "Ccm" }] });
    useLogStore.getState().createMergedTab([IME, AGENT]);
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(2));
    const batch = { filePath: AGENT, sourceIdentity: fileIdentity(0) };
    const shared = { ...tailed(AGENT, 1, 2_500, "same line"), format: "Ccm" as const, id: 1 };
    const next = { ...tailed(AGENT, 2, 3_000, "second"), format: "Ccm" as const, id: 2 };
    const prior = mode === "same" || mode === "split" ? [shared, next] : [shared];
    emit({ ...batch, entries: prior });
    const before = messages();
    expect(before).toContain(shared.message);
    const epoch = ordinaryTailEpoch(AGENT);
    act(() => useLogStore.setState({ formatDetected: "Plain" }));
    await waitFor(() => expect(ordinaryTailEpoch(AGENT)).toBeGreaterThan(epoch));
    if (mode === "split") emit({ ...batch, entries: [shared] });
    const replay = mode === "changed" ? [{ ...shared, message: "rewritten" }] : mode === "same" ? [shared] : [];
    const last = { ...next, id: 3, lineNumber: 3, message: "last" };
    emit({ ...batch, entries: [...replay, next, last] });
    const conflict = mode === "changed" || mode === "missing";
    if (conflict) expect(messages()).toEqual(before);
    else expect(messages()).toEqual(["ime start", "agent start", "same line", "second", "last", "ime later"]);
    expect(useLogStore.getState().mergedTabState?.partialArchiveSources?.has(AGENT) ?? false).toBe(conflict);
  });

  it.each(["matching", "changed", "missing"] as const)(
    "requires a verified prefix before appending a restarted merged tail (%s)", async mode => {
      await mountMerged();
      await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(2));
      const batch = { filePath: AGENT, sourceIdentity: fileIdentity(0), ordinaryTailSequence: 1 };
      const line2 = { ...tailed(AGENT, 2, 3_000, "agent finished"), id: 1 };
      const line3 = { ...tailed(AGENT, 3, 3_500, "agent next"), id: 2 };
      emit({ ...batch, entries: [line2] });
      const before = messages();
      const displayed = entryWithMessage(line2.message);
      const epoch = ordinaryTailEpoch(AGENT);
      act(() => useLogStore.setState({ formatDetected: "Plain" }));
      await waitFor(() => expect(ordinaryTailEpoch(AGENT)).toBeGreaterThan(epoch));
      const replay = mode === "changed" ? { ...line2, message: "[Sync] finished" } : line2;
      emit({ ...batch, entries: mode === "missing" ? [line3] : [replay, line3] });
      const merged = () => useLogStore.getState().mergedTabState;
      if (mode === "matching") {
        expect(messages()).toEqual(["ime start", "agent start", line2.message, line3.message, "ime later"]);
        expect(entryWithMessage(line2.message).id).toBe(displayed.id);
        expect(merged()?.representedThrough?.[AGENT]).toBe(3);
        expect(merged()?.partialArchiveSources?.has(AGENT)).toBeFalsy();
        return;
      }
      expect(messages()).toEqual(before);
      expect(merged()?.representedThrough?.[AGENT]).toBe(2);
      expect(merged()?.partialArchiveSources?.has(AGENT)).toBe(true);
      emit({ ...batch, ordinaryTailSequence: 2, entries: [{ ...line3, id: 3, lineNumber: 4 }] });
      expect(messages()).toEqual(before);
      emit({
        filePath: AGENT, reset: true, ordinaryTailSequence: 3,
        replacedIdentity: batch.sourceIdentity, sourceIdentity: fileIdentity(1),
        retiredSource: { path: "/logs/AgentExecutor.lo_" },
        entries: [tailed(AGENT, 1, 5_000, "agent rotated")],
      });
      expect(messages()).toEqual(["ime start", "ime later", "agent rotated"]);
      expect(merged()?.partialArchiveSources?.has(AGENT)).toBe(true);
    },
  );

  it.each(["same watch", "matching", "changed", "split conflict"])(
    "checks merged replay without native identity (%s)", async mode => {
      seedMergedTab();
      const first = renderHook(() => useFileWatcher());
      await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(2));
      const line2 = { ...tailed(AGENT, 2, 3_000, "agent finished"), id: 1 };
      const line3 = { ...tailed(AGENT, 3, 3_500, "agent next"), id: 2 };
      const line4 = { ...tailed(AGENT, 4, 5_000, "[Sync] started"), id: 3 };
      emit({ filePath: AGENT, entries: [line2, line3] });
      const before = messages();
      expect(before).toContain(line3.message);
      const conflict = mode === "changed" || mode === "split conflict";
      if (mode === "same watch") {
        emit({ filePath: AGENT, entries: [line4] });
      } else {
        const epoch = ordinaryTailEpoch(AGENT);
        first.unmount();
        renderHook(() => useFileWatcher());
        await waitFor(() => expect(ordinaryTailEpoch(AGENT)).toBeGreaterThan(epoch));
        const split = mode === "split conflict";
        if (split) emit({ filePath: AGENT, entries: [line2] });
        const replay = conflict ? { ...line3, message: "[Sync] finished" } : line3;
        emit({ filePath: AGENT, entries: split ? [replay, line4] : [line2, replay, line4] });
      }
      const merged = useLogStore.getState().mergedTabState;
      expect(messages()).toEqual(conflict ? before : [...before, line4.message]);
      expect(merged?.representedThrough?.[AGENT]).toBe(conflict ? 3 : 4);
      expect(merged?.partialArchiveSources?.has(AGENT) ?? false).toBe(conflict);
    },
  );

  it.each([1, 2, 3])("requests full merged replay after an append on remount (%i rows)", async count => {
    seedMergedTab();
    const snapshot = requireFixture(getCachedTabSnapshot(AGENT), "agent snapshot");
    const rows = [
      ...snapshot.entries,
      { ...tailed(AGENT, 2, 3_000, "agent finished"), id: 1 },
      { ...tailed(AGENT, 3, 3_500, "agent next"), id: 2 },
    ];
    const source = { filePath: AGENT, sourceIdentity: fileIdentity(0) };
    const first = renderHook(() => useFileWatcher());
    await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(2));
    const epoch = ordinaryTailEpoch(AGENT);
    expect(startTailMock).toHaveBeenCalledWith(AGENT, { ordinaryTailSeed: AGENT, ordinaryWatchEpoch: epoch });
    emit({ ...source, entries: rows.slice(1) });
    const selected = entryWithMessage("agent next");
    act(() => useLogStore.getState().selectEntry(selected.id));

    first.unmount();
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(ordinaryTailEpoch(AGENT)).toBeGreaterThan(epoch));
    const restart = startTailMock.mock.calls.filter(([path]) => path === AGENT)[1]?.[1];
    expect.soft(restart).toEqual({
      ordinaryTailSeed: AGENT, ordinaryWatchEpoch: ordinaryTailEpoch(AGENT), replayFromStart: true,
    });
    const current = rows.slice(0, count);
    if (restart && "replayFromStart" in restart && restart.replayFromStart === true) {
      emit({ ...source, reset: true, replayFromStart: true, ordinaryTailSeed: "agent-origin", entries: current });
    } else if (count > 1) {
      emit({ ...source, entries: current.slice(1) });
    }

    const state = useLogStore.getState();
    expect(state.entries.filter(row => row.filePath === AGENT).map(row => row.message))
      .toEqual(current.map(row => row.message));
    expect(state.mergedTabState?.tailCursors?.[AGENT]).toBe(count);
    expect(state.mergedTabState?.representedThrough?.[AGENT]).toBe(count);
    expect(state.selectedId).toBe(count === rows.length ? selected.id : null);
  });

  it("drops lines a restarted watcher replays from the snapshot offset", async () => {
    await mountMerged();
    const batch = { filePath: AGENT, entries: [tailed(AGENT, 2, 3_000, "agent finished")] };
    emit(batch);

    // Any change to the start effect's inputs restarts every merged tail from
    // its original snapshot offset, so the native reader re-sends line 2.
    act(() => useLogStore.setState({ formatDetected: "Plain" }));
    await waitFor(() =>
      expect(startTailMock.mock.calls.filter((call) => call[0] === AGENT)).toHaveLength(2),
    );
    emit(batch);
    emit({ filePath: AGENT, entries: [tailed(AGENT, 3, 3_500, "agent next")] });

    expect(messages()).toEqual(["ime start", "agent start", "agent finished", "agent next", "ime later"]);
  });

  it("keeps replacement source ordinals separate from merged display IDs", async () => {
    await mountMerged();
    emit({ filePath: AGENT, entries: [tailed(AGENT, 2, 3_000, "agent finished")] });

    emit({
      filePath: AGENT, reset: true,
      entries: [{ ...tailed(AGENT, 1, 5_000, "agent rotated"), id: 8, sourceRecordId: 0 }],
    });
    emit({
      filePath: AGENT,
      entries: [{ ...tailed(AGENT, 2, 6_000, "agent after rotation"), id: 9, sourceRecordId: 1 }],
    });

    expect(messages()).toEqual(["ime start", "ime later", "agent rotated", "agent after rotation"]);
    expect(entryWithMessage("agent rotated")).toMatchObject({ sourceRecordId: 0 });
    expect(entryWithMessage("agent after rotation")).toMatchObject({ sourceRecordId: 1 });
  });

  it("does not start a single-file tail when the merged tab closes", async () => {
    await mountMerged();
    await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(2));

    act(() => useLogStore.getState().closeMergedTab());
    await waitFor(() => expect(stopTailMock).toHaveBeenCalledTimes(2));

    // openFilePath still names the IME log, but no view owns its tail now.
    expect(useLogStore.getState().openFilePath).toBe(IME);
    expect(startTailMock).toHaveBeenCalledTimes(2);
  });

  it("stops every merged tail when the merged tab closes", async () => {
    await mountMerged();
    await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(2));

    act(() => useLogStore.getState().closeMergedTab());

    await waitFor(() => {
      expect(stopTailMock).toHaveBeenCalledWith(IME, expect.any(Number));
      expect(stopTailMock).toHaveBeenCalledWith(AGENT, expect.any(Number));
    });
  });

  it.each([false, true])("ignores a late batch after closing a merged tab (reset=%s)", async (reset) => {
    await mountMerged();
    act(() => useLogStore.getState().closeMergedTab());
    const before = useLogStore.getState();

    emit({ filePath: IME, reset, entries: [tailed(IME, 3, 5_000, "ime later")] });

    expect(useLogStore.getState()).toBe(before);
    expect(messages()).toEqual([]);
  });

  const compareSources = () => useLogStore.getState().createDiff(
    { filePath: IME, label: "IME" },
    { filePath: AGENT, label: "Agent" },
  );

  it.each(["single append", "merged append", "merged amendment"])(
    "preserves a manual selection during Find on %s",
    async (update) => {
      useLogStore.setState({ sourceOpenMode: "single-file", activeColumns: ["message"] });
      useLogStore.getState().setEntries([
        tailed(IME, 1, 1_000, "ime start"),
        { ...tailed(IME, 2, 4_000, "ime later"), id: 1 },
      ]);
      useLogStore.getState().setFindQuery("ime start");
      useLogStore.getState().recomputeFindMatches();
      expect(useLogStore.getState().selectedId).toBe(0);
      useLogStore.getState().selectEntry(1);
      if (update === "single append") {
        useLogStore.getState().appendEntries([{ ...tailed(IME, 3, 5_000, "ime start"), id: 2 }]);
      } else {
        await mountMerged();
        expect(useLogStore.getState().selectedId).toBe(entryWithMessage("ime start").id);
        act(() => useLogStore.getState().selectEntry(entryWithMessage("agent start").id));
        if (update === "merged append") {
          emit({ filePath: IME, entries: [{ ...tailed(IME, 3, 5_000, "ime start"), id: 2 }] });
        } else {
          emit({ filePath: IME, amendments: [{
            entryId: 1, entryLineNumber: 2, continuationStartLine: 3, continuationEndLine: 3,
            messageUtf16Start: "ime later".length, messageSuffix: "\nime start", errorCodeSpans: [],
          }] });
        }
      }
      expect(useLogStore.getState().findMatchIds).toHaveLength(2);
      expect(useLogStore.getState().selectedId).toBe(1);
    },
  );

  it("correlates the merged Find selection after closing a live comparison", async () => {
    await mountMerged();
    emit({ filePath: AGENT, entries: [{ ...tailed(AGENT, 2, 4_200, "agent finished"), id: 1 }] });
    act(() => {
      useLogStore.setState({ autoCorrelate: true, correlationWindowMs: 1_100 });
      compareSources();
      useLogStore.getState().setFindQuery("ime later");
      useLogStore.getState().recomputeFindMatches();
    });
    expect(getSelectedLogEntry(useLogStore.getState())?.message).toBe("ime later");
    expect(useLogStore.getState().selectedId).toBe(entryWithMessage("agent start").id);

    emit({ filePath: AGENT, entries: [{ ...tailed(AGENT, 3, 30_000, "agent later"), id: 2 }] });
    expect(messages()).toContain("agent later");
    act(() => useLogStore.getState().closeDiff());

    const state = useLogStore.getState();
    expect(state.selectedId).toBe(entryWithMessage("ime later").id);
    expect(state.correlatedEntries.map(({ entry }) => entry.message)).toEqual(["agent finished"]);
  });

  it("keeps the single-file tail live while comparison rows stay fixed", async () => {
    const initialEntry = tailed(IME, 1, 1_000, "ime start");
    for (const entry of [initialEntry, tailed(AGENT, 1, 2_000, "agent start")]) {
      setCachedTabSnapshot(entry.filePath, {
        entries: [entry],
        totalLines: 1,
        byteOffset: 100,
        formatDetected: "Timestamped",
        parserSelection: PLAIN_SELECTION,
        sourceOpenMode: "single-file",
        ordinaryTailSeed: "fixture-seed",
        selectedSourceFilePath: entry.filePath,
        activeColumns: ["message"],
      });
    }
    useLogStore.setState({
      openFilePath: IME,
      sourceOpenMode: "single-file",
      ordinaryTailSeed: "fixture-seed",
      formatDetected: "Timestamped",
      byteOffset: 100,
      totalLines: 1,
      entries: [initialEntry],
    });

    renderHook(() => useFileWatcher());
    await waitFor(() => expect(eventMocks.tailListener).not.toBeNull());
    expect(startTailMock).toHaveBeenCalledOnce();
    expect(startTailMock.mock.calls[0][0]).toBe(IME);

    emit({ filePath: IME, entries: [{ ...tailed(IME, 2, 4_000, "[Sync] finished"), id: 1 }] });
    expect(messages()).toEqual(["ime start", "[Sync] finished"]);

    act(compareSources);
    const comparison = requireFixture(useLogStore.getState().diffState, "active comparison");
    const comparisonMessages = [comparison.entriesA, comparison.entriesB].map((rows) =>
      rows.map((entry) => entry.message),
    );

    emit({ filePath: IME, entries: [{ ...tailed(IME, 3, 5_000, "ime later"), id: 2 }] });
    expect(messages()).toEqual(["ime start", "[Sync] finished", "ime later"]);
    const currentComparison = requireFixture(useLogStore.getState().diffState, "active comparison");
    expect([currentComparison.entriesA, currentComparison.entriesB].map((rows) =>
      rows.map((entry) => entry.message),
    )).toEqual(comparisonMessages);
    expect(stopTailMock).not.toHaveBeenCalled();

    act(() => useLogStore.getState().closeDiff());
    expect(messages()).toEqual(["ime start", "[Sync] finished", "ime later"]);
    expect(startTailMock).toHaveBeenCalledOnce();
    expect(stopTailMock).not.toHaveBeenCalled();
  });

  it("retains live single-file rows when a comparison-time folder refresh uses cache", async () => {
    seedMergedTab();
    const snapshot = requireFixture(getCachedTabSnapshot(IME), "cached IME tab");
    const folderSource: LogSource = { kind: "folder", path: "/logs" };
    useLogStore.setState({
      ...snapshot,
      activeSource: folderSource,
      mergedTabState: null,
    });
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(eventMocks.tailListener).not.toBeNull());
    act(compareSources);
    expect(useLogStore.getState().sourceOpenMode).toBe("diff");

    emit({ filePath: IME, entries: [{ ...tailed(IME, 3, 5_000, "[Sync] finished"), id: 2 }] });
    const listing = deferred<FolderListingResult>();
    vi.mocked(listLogSourceFolder).mockReturnValueOnce(listing.promise);
    const refresh = loadLogSource(folderSource, { selectedFilePath: IME });
    expect(listLogSourceFolder).toHaveBeenCalledWith(folderSource);

    act(() => useLogStore.getState().setDiffDisplayMode("unified"));

    const parserSelection: ParserSelectionInfo = { ...PLAIN_SELECTION, dateOrder: "monthFirst" };
    emit({
      filePath: IME,
      entries: [{ ...tailed(IME, 4, 6_000, "[Sync] started"), id: 3 }],
      observedThroughLine: 5,
      parserSelection,
    });
    const liveMessages = ["ime start", "ime later", "[Sync] finished", "[Sync] started"];
    expect(messages()).toEqual(liveMessages);
    expect(useLogStore.getState().totalLines).toBe(5);

    listing.resolve({
      sourceKind: "folder",
      source: folderSource,
      entries: [{ name: "IntuneManagementExtension.log", path: IME, isDir: false, sizeBytes: 100, modifiedUnixMs: null }],
    });
    expect((await refresh)?.selectedFilePath).toBe(IME);
    expect(useLogStore.getState().sourceOpenMode).toBe("single-file");
    expect(useLogStore.getState().diffState).toBeNull();

    expect(messages()).toEqual(liveMessages);
    expect(useLogStore.getState()).toMatchObject({
      openFilePath: IME,
      totalLines: 5,
      parserSelection,
      byteOffset: 100,
    });
    expect(startTailMock).toHaveBeenCalledOnce();
    expect(stopTailMock).not.toHaveBeenCalled();
  });

  it("keeps a replacement comparison selected when an earlier folder refresh completes", async () => {
    seedMergedTab();
    const snapshot = requireFixture(getCachedTabSnapshot(IME), "cached IME tab");
    const folderSource: LogSource = { kind: "folder", path: "/logs" };
    useLogStore.setState({
      ...snapshot,
      activeSource: folderSource,
      mergedTabState: null,
    });
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(startTailMock).toHaveBeenCalledOnce());
    act(compareSources);
    const originalEntries = requireFixture(useLogStore.getState().diffState, "active comparison").entriesA;

    const listing = deferred<FolderListingResult>();
    vi.mocked(listLogSourceFolder).mockReturnValueOnce(listing.promise);
    const refresh = loadLogSource(folderSource, { selectedFilePath: IME });
    expect(listLogSourceFolder).toHaveBeenCalledWith(folderSource);

    act(compareSources);
    const replacement = requireFixture(useLogStore.getState().diffState, "active comparison");
    expect(replacement.entriesA).not.toBe(originalEntries);
    const selectedId = replacement.entriesA[0].id;
    act(() => useLogStore.getState().selectEntry(selectedId));

    listing.resolve({
      sourceKind: "folder",
      source: folderSource,
      entries: [{ name: "IntuneManagementExtension.log", path: IME, isDir: false, sizeBytes: 100, modifiedUnixMs: null }],
    });
    expect((await refresh)?.selectedFilePath).toBe(IME);

    const current = useLogStore.getState();
    expect(current.sourceOpenMode).toBe("diff");
    expect(current.diffState?.entriesA).toBe(replacement.entriesA);
    expect(current.selectedId).toBe(selectedId);
    expect(startTailMock).toHaveBeenCalledOnce();
    expect(stopTailMock).not.toHaveBeenCalled();
  });

  it.each(["single-file", "merged", "aggregate-folder"] as const)(
    "keeps %s tailing through replacement comparisons",
    async (mode) => {
      seedMergedTab();
      if (mode !== "merged") {
        useLogStore.setState({
          sourceOpenMode: mode,
          ordinaryTailSeed: mode === "single-file" ? IME : undefined,
          mergedTabState: null,
          entries: [tailed(IME, 1, 1_000, "ime start")],
          aggregateFiles: mode === "aggregate-folder" ? [{
            filePath: IME, totalLines: 1, parseErrors: 0, fileSize: 100, ordinaryTailSeed: "fixture-seed",
            byteOffset: 100, formatDetected: "Timestamped", parserSelection: PLAIN_SELECTION,
          }] : [],
        });
      }
      renderHook(() => useFileWatcher());
      await waitFor(() => expect(eventMocks.tailListener).not.toBeNull());
      const initialStarts = mode === "merged" ? 2 : 1;
      expect(startTailMock).toHaveBeenCalledTimes(initialStarts);

      act(compareSources);
      act(compareSources);
      expect(useLogStore.getState().sourceOpenMode).toBe("diff");
      emit({ filePath: IME, entries: [{ ...tailed(IME, 3, 5_000, "[Sync] finished"), id: 1 }] });
      const expectedMessages = mode === "merged"
        ? ["ime start", "agent start", "ime later", "[Sync] finished"]
        : ["ime start", "[Sync] finished"];
      expect(messages()).toEqual(expectedMessages);
      expect(stopTailMock).not.toHaveBeenCalled();

      act(() => useLogStore.getState().closeDiff());

      expect(useLogStore.getState().sourceOpenMode).toBe(mode);
      expect(messages()).toEqual(expectedMessages);
      expect(startTailMock).toHaveBeenCalledTimes(initialStarts);
      expect(stopTailMock).not.toHaveBeenCalled();
    },
  );

  it("ignores tail events during a comparison with no retained source", async () => {
    seedMergedTab();
    useLogStore.getState().closeMergedTab();
    renderHook(() => useFileWatcher());
    await waitFor(() => expect(eventMocks.tailListener).not.toBeNull());
    act(compareSources);
    const before = useLogStore.getState();
    expect(before.sourceOpenMode).toBe("diff");
    expect(before.preDiffSourceOpenMode).toBeNull();
    expect(startTailMock).not.toHaveBeenCalled();

    emit({ filePath: IME, entries: [tailed(IME, 3, 5_000, "ime later")] });
    emit({ filePath: IME, reset: true, entries: [] });
    emit({ filePath: IME, amendments: [{
      entryId: 0, entryLineNumber: 1, continuationStartLine: 2, continuationEndLine: 2,
      messageUtf16Start: "ime start".length, messageSuffix: "\ncontinued", errorCodeSpans: [],
    }] });

    expect(useLogStore.getState()).toBe(before);
  });

  it("keeps the comparison selection when a retained merged source resets", async () => {
    await mountMerged();
    await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(2));
    act(compareSources);
    const snapshot = requireFixture(useLogStore.getState().diffState, "active comparison");
    const selectedId = snapshot.entriesA[0].id;
    act(() => useLogStore.getState().selectEntry(selectedId));

    emit({ filePath: IME, reset: true, entries: [tailed(IME, 1, 6_000, "replacement")] });

    expect(messages()).toContain("replacement");
    expect(useLogStore.getState().diffState).toBe(snapshot);
    expect(useLogStore.getState().selectedId).toBe(selectedId);
    expect(getSelectedLogEntry(useLogStore.getState())).toBe(snapshot.entriesA[0]);

    act(() => {
      useLogStore.getState().setFindQuery("replacement");
      useLogStore.getState().recomputeFindMatches();
    });
    expect(useLogStore.getState().findMatchIds).toEqual([]);
    expect(getSelectedLogEntry(useLogStore.getState())).toBe(snapshot.entriesA[0]);

    act(() => useLogStore.getState().closeDiff());
    expect(getSelectedLogEntry(useLogStore.getState())?.message).toBe("replacement");
  });

  it("stops the retained tails when another source replaces the compared view", async () => {
    await mountMerged();
    await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(2));
    act(compareSources);
    expect(stopTailMock).not.toHaveBeenCalled();

    const replacement = "/logs/Other.log";
    act(() => useLogStore.setState({
      sourceOpenMode: "single-file",
      ordinaryTailSeed: "fixture-seed",
      mergedTabState: null,
      openFilePath: replacement,
      entries: [],
      totalLines: 0,
      byteOffset: 0,
    }));
    await waitFor(() => expect(startTailMock).toHaveBeenCalledTimes(3));
    expect(startTailMock.mock.calls[2][0]).toBe(replacement);
    expect(stopTailMock).toHaveBeenCalledTimes(2);
    expect(stopTailMock).toHaveBeenCalledWith(IME, expect.any(Number));
    expect(stopTailMock).toHaveBeenCalledWith(AGENT, expect.any(Number));

    act(() => useLogStore.getState().closeDiff());
    expect(useLogStore.getState().sourceOpenMode).toBe("single-file");
    expect(startTailMock).toHaveBeenCalledTimes(3);
    expect(stopTailMock).toHaveBeenCalledTimes(2);
  });
});
