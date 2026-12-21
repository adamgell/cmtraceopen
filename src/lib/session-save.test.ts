import { message, save } from "@tauri-apps/plugin-dialog";
import { useLogStore } from "../stores/log-store";
import { writeTextFile } from "@tauri-apps/plugin-fs";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { useUiStore } from "../stores/ui-store";
import { saveSession } from "./session-save";

vi.mock("@tauri-apps/plugin-dialog", () => ({ open: vi.fn(), save: vi.fn(), message: vi.fn() }));

describe("saveSession", () => {
  beforeEach(() => {
    vi.mocked(save).mockReset();
    vi.mocked(writeTextFile).mockReset();
    useUiStore.setState({
      activeWorkspace: "esp-diagnostics",
      activeView: "esp-diagnostics",
      openTabs: [],
      activeTabIndex: -1,
    });
  });

  it.each(["/tmp/incident", "/tmp/incident.txt", "/tmp/.cmtrace"])(
    "asks again before writing an unreadable session name %s",
    async (path) => {
      useUiStore.getState().openTab("/tmp/app.log", "app.log");
      useUiStore.setState({ recentSessions: ["/tmp/previous.cmtrace"] });
      vi.mocked(save).mockResolvedValueOnce(path).mockResolvedValueOnce(null);

      await expect(saveSession()).resolves.toBeNull();
      expect(save).toHaveBeenNthCalledWith(2, expect.objectContaining({ title: expect.stringMatching(/\.cmtrace/i) }));
      expect(writeTextFile).not.toHaveBeenCalled();
      expect(useUiStore.getState().recentSessions).toEqual(["/tmp/previous.cmtrace"]);
    },
  );

  it("writes only the corrected session path confirmed by the user", async () => {
    useUiStore.getState().openTab("/tmp/app.log", "app.log");
    vi.mocked(save).mockResolvedValueOnce("/tmp/incident").mockResolvedValueOnce("/tmp/other.CmTrAcE");

    await expect(saveSession()).resolves.toBe("/tmp/other.CmTrAcE");
    expect(writeTextFile).toHaveBeenCalledExactlyOnceWith("/tmp/other.CmTrAcE", expect.any(String));
    expect(useUiStore.getState().recentSessions[0]).toBe("/tmp/other.CmTrAcE");
  });

  it("enforces the reader's 16 MiB limit in UTF-8 bytes before offering to overwrite", async () => {
    const limit = 16 * 1024 * 1024;
    const path = "/tmp/existing.cmtrace";
    const bytes = () => {
      const write = vi.mocked(writeTextFile).mock.calls.at(-1);
      if (!write) throw new Error("Expected saveSession to call writeTextFile before measuring session size");
      return new TextEncoder().encode(write[1]).length;
    };
    useUiStore.getState().openTab("/tmp/app.log", "app.log");
    vi.mocked(save).mockResolvedValue(path);
    const { findQuery } = useLogStore.getState();
    try {
      useLogStore.setState({ findQuery: "" });
      await saveSession();
      const prefix = "x".repeat(limit - bytes() - 1);
      useLogStore.setState({ findQuery: prefix + "e" });
      await expect(saveSession()).resolves.toBe(path);
      expect(bytes()).toBe(limit);
      vi.mocked(save).mockClear();
      vi.mocked(writeTextFile).mockClear();
      useUiStore.setState({ recentSessions: [] });
      useLogStore.setState({ findQuery: prefix + "é" });
      await expect(saveSession()).resolves.toBeNull();
      expect(save).not.toHaveBeenCalled();
      expect(writeTextFile).not.toHaveBeenCalled();
      expect(useUiStore.getState().recentSessions).toEqual([]);
      expect(message).toHaveBeenCalledWith(expect.stringContaining("16 MiB"), expect.objectContaining({ kind: "error" }));
    } finally {
      useLogStore.setState({ findQuery });
    }
  });

  it("does not offer to save a tabless non-Log workspace", async () => {
    await expect(saveSession()).resolves.toBeNull();

    expect(save).not.toHaveBeenCalled();
    expect(writeTextFile).not.toHaveBeenCalled();
  });
});
