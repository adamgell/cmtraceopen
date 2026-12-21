import { describe, it, expect, beforeEach, vi } from "vitest";
import { invoke } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";
import { readTextFile } from "@tauri-apps/plugin-fs";
import { loadFilesAsLogSource, loadPathAsLogSource } from "./log-source";
import { restoreSession } from "./session-restore";
import { useFilterStore } from "../stores/filter-store";
import { useUiStore } from "../stores/ui-store";
import { useLogStore } from "../stores/log-store";

// Keep restore off the real backend/file loaders — we only care that the saved
// filter clauses end up in the filter store (issue #193).
vi.mock("./log-source", () => ({
  loadPathAsLogSource: vi.fn().mockResolvedValue({}),
  loadFilesAsLogSource: vi.fn(),
}));

const restoredLoadResult = {
  source: { kind: "file", path: "/tmp/app.log" } as const,
  entries: [],
  selectedFilePath: "/tmp/app.log",
  parseResult: null,
};

function sessionJson(clauses: unknown[], tabCount = 1): string {
  const tabs = Array.from({ length: tabCount }, (_, index) => {
    const filePath = index === 0 ? "/tmp/app.log" : `/tmp/app-${index}.log`;
    return {
      filePath,
      fileHash: "abc",
      fileSize: 100,
      selectedId: null,
      scrollPosition: null,
      activeColumns: [],
    };
  });

  return JSON.stringify({
    version: 1,
    savedAt: "2026-01-01T00:00:00Z",
    workspace: "log",
    tabs,
    activeTabIndex: 0,
    mergedTabState: null,
    filters: {
      clauses,
      findQuery: "",
      findCaseSensitive: false,
      findUseRegex: false,
      highlightText: "",
    },
    workspaceState: { type: "log" },
  });
}

/**
 * Restore reads through Rust (`read_session_file`) rather than the fs plugin, so
 * the mock has to be per-command: `compute_file_hash` goes through the same
 * `invoke` and must keep returning a matching hash.
 */
function mockRestoreContent(content: string): void {
  vi.mocked(invoke).mockImplementation((command) =>
    command === "read_session_file"
      ? Promise.resolve(content)
      : Promise.resolve({ hash: "abc", sizeBytes: 100 }),
  );
}

describe("restoreSession filter restore (issue #193)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(loadPathAsLogSource)
      .mockReset()
      .mockResolvedValue(restoredLoadResult);
    vi.mocked(loadFilesAsLogSource).mockReset().mockResolvedValue({
      source: { kind: "folder", path: "/logs" },
      files: [],
    });
    // compute_file_hash returns a matching hash so the tab is considered valid.
    mockRestoreContent(sessionJson([]));
    useFilterStore.getState().clearFilter();
  });

  it("writes the saved filter clauses back into the filter store", async () => {
    mockRestoreContent(
      sessionJson([{ field: "Message", op: "Contains", value: "error" }])
    );

    expect(useFilterStore.getState().clauses).toHaveLength(0);

    await restoreSession("/tmp/session.cmtrace");

    const clauses = useFilterStore.getState().clauses;
    expect(clauses).toEqual([{ field: "Message", op: "Contains", value: "error" }]);
  });

  it("restores directly from a stored session path without opening a picker", async () => {
    useUiStore.setState({ recentSessions: ["/tmp/stored.cmtrace"] });
    const path = useUiStore.getState().recentSessions[0];

    await expect(restoreSession(path)).resolves.toBe(path);

    expect(invoke).toHaveBeenCalledWith("read_session_file", { path });
    expect(open).not.toHaveBeenCalled();
    expect(readTextFile).not.toHaveBeenCalled();
    expect(loadPathAsLogSource).toHaveBeenCalledWith("/tmp/app.log", {
      fallbackToFolder: false,
    });
    expect(useUiStore.getState().recentSessions[0]).toBe(path);
  });

  it.each(["native refusal", "non-string IPC result", "invalid JSON", "invalid session shape"])(
    "leaves existing state intact after %s",
    async (failure) => {
      useLogStore.setState({ highlightText: "keep highlight", findQuery: "keep query" });
      useUiStore.setState({ recentSessions: ["/tmp/previous.cmtrace"] });
      if (failure === "native refusal") {
        vi.mocked(invoke).mockRejectedValue(new Error("linked session entry"));
      } else if (failure === "non-string IPC result") {
        vi.mocked(invoke).mockResolvedValueOnce([sessionJson([])]);
      } else {
        mockRestoreContent(failure === "invalid JSON" ? "ordinary non-JSON text" : "{}");
      }
      const beforeUi = useUiStore.getState();
      const beforeLog = useLogStore.getState();
      const beforeFilters = useFilterStore.getState();

      await expect(restoreSession("/tmp/rejected.cmtrace")).resolves.toBeNull();

      expect(useUiStore.getState()).toBe(beforeUi);
      expect(useLogStore.getState()).toBe(beforeLog);
      expect(useFilterStore.getState()).toBe(beforeFilters);
      expect(loadPathAsLogSource).not.toHaveBeenCalled();
      expect(loadFilesAsLogSource).not.toHaveBeenCalled();
      expect(invoke).toHaveBeenCalledTimes(1);
    },
  );

  it("does not aggregate after an individual restore is superseded", async () => {
    mockRestoreContent(sessionJson([], 2));
    vi.mocked(loadPathAsLogSource).mockResolvedValueOnce(null);

    await expect(restoreSession("/tmp/session.cmtrace")).resolves.toBeNull();
    expect(loadPathAsLogSource).toHaveBeenCalledTimes(1);
    expect(loadFilesAsLogSource).not.toHaveBeenCalled();
  });
  it("aborts when aggregate restore is superseded", async () => {
    mockRestoreContent(sessionJson([], 2));
    vi.mocked(loadPathAsLogSource).mockRejectedValue(new Error("load failed"));
    vi.mocked(loadFilesAsLogSource).mockResolvedValue(null);

    await expect(restoreSession("/tmp/session.cmtrace")).resolves.toBeNull();
    expect(loadFilesAsLogSource).toHaveBeenCalledWith([
      "/tmp/app.log",
      "/tmp/app-1.log",
    ]);
  });


  it("leaves the filter cleared when the session had no clauses", async () => {
    mockRestoreContent(sessionJson([]));

    await restoreSession("/tmp/session.cmtrace");

    expect(useFilterStore.getState().clauses).toHaveLength(0);
  });
});
