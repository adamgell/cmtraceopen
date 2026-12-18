import { invoke } from "@tauri-apps/api/core";
import { renderHook } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { useUiStore } from "../stores/ui-store";

const analyzeDsregcmdPath = vi.hoisted(() => vi.fn());
const recordRecentPath = vi.hoisted(() => vi.fn());
const inspectPathKind = vi.hoisted(() => vi.fn());
const expandEventLogSources = vi.hoisted(() => vi.fn());

vi.mock("../lib/dsregcmd-source", () => ({
  analyzeDsregcmdPath,
  analyzeDsregcmdSource: vi.fn(),
  refreshCurrentDsregcmdSource: vi.fn(),
}));

vi.mock("../lib/recent-entries", () => ({
  recordRecentPath,
  recordRecentSource: vi.fn(),
}));

vi.mock("../lib/commands", () => ({
  inspectPathKind,
  expandEventLogSources,
}));

const listeners = vi.hoisted(() => new Map<string, (event: { payload: unknown }) => void>());
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, handler: (event: { payload: unknown }) => void) => {
    listeners.set(name, handler);
    return () => {};
  }),
}));

import { useAppActions } from "./use-app-actions";

describe("openPathForActiveWorkspace dsregcmd", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    analyzeDsregcmdPath.mockResolvedValue({});
    recordRecentPath.mockResolvedValue(undefined);
    inspectPathKind.mockRejectedValue(new Error("inspect failed"));
    useUiStore.setState({
      activeWorkspace: "dsregcmd",
      activeView: "dsregcmd",
      currentPlatform: "windows",
      enabledWorkspaces: null,
    });
  });

  it("skips Recent when the dropped path was superseded", async () => {
    analyzeDsregcmdPath.mockResolvedValueOnce(null);
    const { result } = renderHook(() => useAppActions());
    await result.current.openPathForActiveWorkspace("C:/Evidence/old");
    expect(recordRecentPath).not.toHaveBeenCalled();
  });

  it("retries an uninspectable drop as a folder and records Recent", async () => {
    const { result } = renderHook(() => useAppActions());
    await result.current.openPathForActiveWorkspace("C:/Evidence/dsregcmd");

    expect(analyzeDsregcmdPath).toHaveBeenCalledWith("C:/Evidence/dsregcmd", {
      fallbackToFolder: true,
    });
    expect(recordRecentPath).toHaveBeenCalledWith("C:/Evidence/dsregcmd", "dsregcmd");
  });
});

describe("openPathForActiveWorkspace event-log", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    inspectPathKind.mockRejectedValue(new Error("inspect failed"));
    vi.mocked(invoke)
      .mockRejectedValueOnce(new Error("not a file"))
      .mockResolvedValueOnce({
        records: [], channels: [], totalRecords: 0, parseErrors: 0, errorMessages: [],
      });
    useUiStore.setState({
      activeWorkspace: "event-log",
      activeView: "event-log",
      currentPlatform: "windows",
      enabledWorkspaces: null,
    });
  });

  it("retries an uninspectable drop as a folder after a file open fails", async () => {
    const { useEvtxStore } = await import("../workspaces/event-log/evtx-store");
    const setLoadError = vi.spyOn(useEvtxStore.getState(), "setLoadError");
    const path = "C:/Windows/System32/winevt/Logs";
    const manifest = {
      entries: [{ sourceId: "app", kind: "file", path: path + "/Application.evtx" }],
      coverage: [],
    };
    expandEventLogSources.mockResolvedValueOnce(manifest);
    const { result } = renderHook(() => useAppActions());
    await result.current.openPathForActiveWorkspace(path);

    expect(invoke).toHaveBeenNthCalledWith(1, "evtx_parse_files", { paths: [path] });
    expect(setLoadError).toHaveBeenCalledTimes(1);
    expect(setLoadError).toHaveBeenCalledWith("not a file");
    expect(setLoadError).toHaveBeenCalledBefore(expandEventLogSources);
    expect(expandEventLogSources).toHaveBeenCalledWith([{ kind: "folder", path }]);
    expect(invoke).toHaveBeenNthCalledWith(2, "evtx_parse_manifest", { manifest });
    expect(useEvtxStore.getState().sourceManifest).toEqual(manifest);
    expect(useEvtxStore.getState().loadError).toBeNull();
  });

  it.each(["published error", "queued error", "initial generation"] as const)(
    "skips obsolete file work and folder fallback when a query starts at %s", async (timing) => {
      const { useEvtxStore } = await import("../workspaces/event-log/evtx-store");
      useEvtxStore.getState().reset();
      const beforeParse = timing === "initial generation";
      if (beforeParse) {
        vi.mocked(invoke).mockReset().mockResolvedValueOnce({
          records: [], channels: [], totalRecords: 0, parseErrors: 0, errorMessages: [],
        });
      }
      const { result } = renderHook(() => useAppActions());
      const path = "C:/Windows/System32/winevt/Logs";
      let replacement: Promise<void> | undefined;
      const unsubscribe = useEvtxStore.subscribe((state, previous) => {
        const trigger = beforeParse
          ? state.loadGeneration !== previous.loadGeneration
          : state.loadError === "not a file" && previous.loadError === state.loadError;
        if (!trigger) return;
        unsubscribe();
        const start = () => { replacement = state.queryChannels(["System"]); };
        if (timing === "queued error") queueMicrotask(start);
        else start();
      });
      try {
        const [drop] = await Promise.allSettled([result.current.openPathForActiveWorkspace(path)]);
        if (!replacement) throw new Error("Subscriber did not start a replacement query");
        const query = vi.mocked(invoke).mock.calls.find(([name]) => name === "evtx_query_channels");
        if (!query) throw new Error("Missing live query call");
        const args = query[1];
        const requestId = args && typeof args === "object" && "requestId" in args ? args.requestId : undefined;
        if (typeof requestId !== "string" || !requestId.trim()) throw new Error("Missing live query request ID");
        const complete = listeners.get("evtx-record-stream-complete");
        if (!complete) throw new Error("Missing live query completion listener");
        complete({
          payload: { channel: "System", requestId, sequenceCount: 0, totalRecords: 0 },
        });
        await replacement;
        expect(vi.mocked(invoke).mock.calls.map(([name]) => name)).toEqual(
          beforeParse ? ["evtx_query_channels"] : ["evtx_parse_files", "evtx_query_channels"],
        );
        expect(expandEventLogSources).not.toHaveBeenCalled();
        expect(drop.status).toBe("fulfilled");
        expect(invoke).toHaveBeenCalledWith("evtx_query_channels", expect.objectContaining({ channels: ["System"] }));
        expect(useEvtxStore.getState().loadedChannels.has("System")).toBe(true);
        expect(useEvtxStore.getState().isLoading).toBe(false);
        expect(useEvtxStore.getState().loadError).toBeNull();
      } finally {
        unsubscribe();
        useEvtxStore.getState().reset();
      }
    },
  );
});
