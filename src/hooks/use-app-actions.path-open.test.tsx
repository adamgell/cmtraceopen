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

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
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
});
