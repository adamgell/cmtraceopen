import { save } from "@tauri-apps/plugin-dialog";
import { writeTextFile } from "@tauri-apps/plugin-fs";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { useUiStore } from "../stores/ui-store";
import { saveSession } from "./session-save";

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

  it("does not offer to save a tabless non-Log workspace", async () => {
    await expect(saveSession()).resolves.toBeNull();

    expect(save).not.toHaveBeenCalled();
    expect(writeTextFile).not.toHaveBeenCalled();
  });
});
