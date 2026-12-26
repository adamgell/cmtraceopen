import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { useUiStore, getAvailableWorkspaces, isIntuneWorkspace } from "./ui-store";
import { DEFAULT_THEME_ID, getAllThemes } from "../lib/themes";
import { MULTI_FILE_OPEN_TRIGGER, TAB_SWITCH_TRIGGER } from "../lib/log-load-triggers";

describe("ui-store", () => {
  beforeEach(() => {
    // Reset key state without triggering workspace guards
    useUiStore.setState({
      activeWorkspace: "log",
      activeView: "log",
      openTabs: [],
      activeTabIndex: -1,
    });
  });

  describe("activeView", () => {
    it("defaults to log workspace", () => {
      expect(useUiStore.getState().activeView).toBe("log");
    });

    it("disables startup update checks by default", () => {
      expect(useUiStore.getInitialState().autoUpdateEnabled).toBe(false);
    });

    it("switches workspace", () => {
      useUiStore.getState().setActiveView("intune");
      expect(useUiStore.getState().activeView).toBe("intune");
    });
  });

  describe("always on top", () => {
    it("defaults to off", () => {
      expect(useUiStore.getInitialState().alwaysOnTop).toBe(false);
    });

    it("toggles the preference", () => {
      useUiStore.getState().setAlwaysOnTop(true);
      expect(useUiStore.getState().alwaysOnTop).toBe(true);
      useUiStore.getState().setAlwaysOnTop(false);
      expect(useUiStore.getState().alwaysOnTop).toBe(false);
    });

    it("persists the preference so it survives a restart", () => {
      useUiStore.getState().setAlwaysOnTop(true);
      const persisted = JSON.parse(
        localStorage.getItem("cmtraceopen-ui-preferences") ?? "{}",
      );
      expect(persisted.state?.alwaysOnTop).toBe(true);
    });
  });

  describe("DNS banner dismissal", () => {
    it("keeps dismissed paths in the current session only", async () => {
      await useUiStore.persist.clearStorage();
      useUiStore.setState({ dismissedDnsBannerPaths: [] });

      useUiStore.getState().dismissDnsBannerPath("C:/Logs/DnsServer.log");
      expect(useUiStore.getState().dismissedDnsBannerPaths).toEqual([
        "C:/Logs/DnsServer.log",
      ]);

      const persisted = JSON.parse(
        localStorage.getItem("cmtraceopen-ui-preferences") ?? "{}",
      );
      expect(persisted.state?.dismissedDnsBannerPaths).toBeUndefined();

      localStorage.setItem(
        "cmtraceopen-ui-preferences",
        JSON.stringify({
          state: {
            dismissedDnsBannerPaths: ["C:/Logs/DnsServer.log"],
          },
        }),
      );
      useUiStore.setState({ dismissedDnsBannerPaths: [] });

      await useUiStore.persist.rehydrate();

      expect(useUiStore.getState().dismissedDnsBannerPaths).toEqual([]);
    });
  });

  describe("persisted preferences", () => {
    it("finishes hydration when no preferences have been stored yet", async () => {
      await useUiStore.persist.clearStorage();

      await useUiStore.persist.rehydrate();

      expect(useUiStore.persist.hasHydrated()).toBe(true);
      expect(useUiStore.getState().activeView).toBe("log");
    });

    it("restores single-line Log Text when the saved limit is invalid", async () => {
      useUiStore.getState().setLogTextLineLimit(4);
      localStorage.setItem(
        "cmtraceopen-ui-preferences",
        JSON.stringify({ state: { logTextLineLimit: 99 } }),
      );
      await useUiStore.persist.rehydrate();
      expect(useUiStore.getState().logTextLineLimit).toBe(1);
    });

    it("rehydrates only Graph opt-in and discards transient authentication state", async () => {
      useUiStore.setState({
        graphApiEnabled: false,
        graphApiStatus: "disconnected",
        graphApiCapability: null,
        graphApiLastAttempt: null,
      });
      localStorage.setItem(
        "cmtraceopen-ui-preferences",
        JSON.stringify({
          state: {
            graphApiEnabled: true,
            graphApiStatus: "connected",
            graphApiCapability: { kind: "available" },
            graphApiLastAttempt: {
              outcome: "connected",
              message: "stale-attempt",
            },
          },
        }),
      );

      await useUiStore.persist.rehydrate();

      expect(useUiStore.getState().graphApiEnabled).toBe(true);
      expect(useUiStore.getState().graphApiStatus).toBe("disconnected");
      expect(useUiStore.getState().graphApiCapability).toBeNull();
      expect(useUiStore.getState().graphApiLastAttempt).toBeNull();
    });
  });

  describe("font size controls", () => {
    it("increases log list font size", () => {
      const initial = useUiStore.getState().logListFontSize;
      useUiStore.getState().increaseLogListFontSize();
      expect(useUiStore.getState().logListFontSize).toBe(initial + 1);
    });

    it("decreases log list font size", () => {
      useUiStore.getState().increaseLogListFontSize();
      useUiStore.getState().increaseLogListFontSize();
      const increased = useUiStore.getState().logListFontSize;
      useUiStore.getState().decreaseLogListFontSize();
      expect(useUiStore.getState().logListFontSize).toBe(increased - 1);
    });

    it("resets log list font size to default", () => {
      useUiStore.getState().increaseLogListFontSize();
      useUiStore.getState().resetLogListFontSize();
      expect(useUiStore.getState().logListFontSize).toBe(13);
    });
  });

  describe("theme", () => {
    it("sets theme ID", () => {
      useUiStore.getState().setThemeId("dark");
      expect(useUiStore.getState().themeId).toBe("dark");

      useUiStore.getState().setThemeId("solarized-dark");
      expect(useUiStore.getState().themeId).toBe("solarized-dark");
    });

    it("sanitizes a persisted removed theme id to the default theme", async () => {
      useUiStore.setState({ themeId: "dark" });
      localStorage.setItem(
        "cmtraceopen-ui-preferences",
        JSON.stringify({ state: { themeId: "hotdog-stand" } }),
      );

      await useUiStore.persist.rehydrate();

      expect(useUiStore.getState().themeId).toBe(DEFAULT_THEME_ID);
    });

    it("keeps every registered theme id on rehydrate", async () => {
      for (const theme of getAllThemes()) {
        useUiStore.setState({ themeId: DEFAULT_THEME_ID });
        localStorage.setItem(
          "cmtraceopen-ui-preferences",
          JSON.stringify({ state: { themeId: theme.id } }),
        );

        await useUiStore.persist.rehydrate();

        expect(useUiStore.getState().themeId).toBe(theme.id);
      }
    });

    it("does not offer the removed hotdog-stand theme", () => {
      const ids: string[] = getAllThemes().map((t) => t.id);
      expect(ids).not.toContain("hotdog-stand");
    });
  });

  describe("tab management", () => {
    it("opens a tab", () => {
      useUiStore.getState().openTab("/test.log", "test.log");

      expect(useUiStore.getState().openTabs).toHaveLength(1);
      expect(useUiStore.getState().openTabs[0].filePath).toBe("/test.log");
      expect(useUiStore.getState().activeTabIndex).toBe(0);
    });

    it("does not duplicate tabs for same file path", () => {
      useUiStore.getState().openTab("/test.log", "test.log");
      useUiStore.getState().openTab("/test.log", "test.log");

      expect(useUiStore.getState().openTabs).toHaveLength(1);
    });

    it("closes a tab", () => {
      useUiStore.getState().openTab("/a.log", "a.log");
      useUiStore.getState().openTab("/b.log", "b.log");

      expect(useUiStore.getState().openTabs).toHaveLength(2);
      useUiStore.getState().closeTab(0);
      expect(useUiStore.getState().openTabs).toHaveLength(1);
      expect(useUiStore.getState().openTabs[0].filePath).toBe("/b.log");
    });

    it("switches active tab", () => {
      useUiStore.getState().openTab("/a.log", "a.log");
      useUiStore.getState().openTab("/b.log", "b.log");

      useUiStore.getState().switchTab(0);
      expect(useUiStore.getState().activeTabIndex).toBe(0);
    });
  });

  describe("log load view visibility", () => {
    beforeEach(() => {
      useUiStore.setState({ currentPlatform: "macos" });
    });

    afterEach(() => {
      useUiStore.setState({
        currentPlatform: useUiStore.getInitialState().currentPlatform,
      });
    });

    it("keeps the macOS JAMF workspace active when a log opens from its log list", () => {
      useUiStore.getState().setActiveWorkspace("macos-jamf");

      // Selecting a file in the workspace's own log list loads it and opens a
      // tab; AppShell's active-tab effect then asks for the log view.
      useUiStore.getState().openTab("/var/log/jamf/install.log", "install.log");
      useUiStore.getState().ensureLogViewVisible("tab-switch");

      const state = useUiStore.getState();
      expect(state.activeTabIndex).toBe(0);
      expect(state.openTabs[0].filePath).toBe("/var/log/jamf/install.log");
      expect(state.activeWorkspace).toBe("macos-jamf");
      expect(state.activeView).toBe("macos-jamf");
    });

    it("still hands logs from other workspaces to the Log workspace", () => {
      useUiStore.getState().setActiveWorkspace("macos-diag");
      expect(useUiStore.getState().activeWorkspace).toBe("macos-diag");

      useUiStore.getState().openTab("/var/log/jamf/install.log", "install.log");
      useUiStore.getState().ensureLogViewVisible("tab-switch");

      expect(useUiStore.getState().activeWorkspace).toBe("log");
    });

    // Every trigger a caller passes to ensureLogViewVisible today, plus one nothing passes.
    const OTHER_TRIGGERS = [
      "toolbar.open-all-family",
      "app-actions.show-find",
      "app-actions.show-filter",
      "app-actions.refresh",
      "file-association.path-open",
      "app-actions.open-file",
      "a trigger nobody has written yet",
    ];

    it.each([TAB_SWITCH_TRIGGER, MULTI_FILE_OPEN_TRIGGER])(
      "keeps the Event Logs workspace active for the %s trigger its add flow produces",
      (trigger) => {
        useUiStore.getState().setActiveWorkspace("event-log");
        expect(useUiStore.getState().activeWorkspace).toBe("event-log");

        useUiStore.getState().openTab("/var/log/install.log", "install.log");
        useUiStore.getState().ensureLogViewVisible(trigger);

        const state = useUiStore.getState();
        expect(state.openTabs[0].filePath).toBe("/var/log/install.log");
        expect(state.activeWorkspace).toBe("event-log");
        expect(state.activeView).toBe("event-log");
      },
    );

    it.each(OTHER_TRIGGERS)(
      "hands a text-log load asked for as %s from Event Logs to the Log workspace",
      (trigger) => {
        useUiStore.getState().setActiveWorkspace("event-log");
        expect(useUiStore.getState().activeWorkspace).toBe("event-log");

        useUiStore.getState().ensureLogViewVisible(trigger);

        expect(useUiStore.getState().activeWorkspace).toBe("log");
        expect(useUiStore.getState().activeView).toBe("log");
      },
    );

    it.each([TAB_SWITCH_TRIGGER, MULTI_FILE_OPEN_TRIGGER, ...OTHER_TRIGGERS])(
      "keeps the macOS JAMF workspace active for a log load asked for as %s",
      (trigger) => {
        useUiStore.getState().setActiveWorkspace("macos-jamf");
        expect(useUiStore.getState().activeWorkspace).toBe("macos-jamf");

        useUiStore.getState().ensureLogViewVisible(trigger);

        expect(useUiStore.getState().activeWorkspace).toBe("macos-jamf");
      },
    );

    it.each([TAB_SWITCH_TRIGGER, MULTI_FILE_OPEN_TRIGGER, ...OTHER_TRIGGERS])(
      "still hands a log asked for as %s from a workspace that keeps no view to the Log workspace",
      (trigger) => {
        useUiStore.getState().setActiveWorkspace("macos-diag");
        expect(useUiStore.getState().activeWorkspace).toBe("macos-diag");

        useUiStore.getState().ensureLogViewVisible(trigger);

        expect(useUiStore.getState().activeWorkspace).toBe("log");
      },
    );

    it("still leaves the Event Logs workspace on an explicit switch", () => {
      useUiStore.getState().setActiveWorkspace("event-log");

      useUiStore
        .getState()
        .ensureWorkspaceVisible("log", "toolbar.workspace-select");

      expect(useUiStore.getState().activeWorkspace).toBe("log");
    });

    it("still leaves the macOS JAMF workspace on an explicit switch", () => {
      useUiStore.getState().setActiveWorkspace("macos-jamf");

      useUiStore
        .getState()
        .ensureWorkspaceVisible("log", "toolbar.workspace-select");

      expect(useUiStore.getState().activeWorkspace).toBe("log");
    });
  });

  describe("column widths", () => {
    it("sets and retrieves column width", () => {
      useUiStore.getState().setColumnWidth("message", 500);
      expect(useUiStore.getState().columnWidths["message"]).toBe(500);
    });

    it("resets column widths", () => {
      useUiStore.getState().setColumnWidth("message", 500);
      useUiStore.getState().resetColumnWidths();
      expect(useUiStore.getState().columnWidths).toEqual({});
    });
  });

  describe("toggle panels", () => {
    it("toggles sidebar", () => {
      const initial = useUiStore.getState().sidebarCollapsed;
      useUiStore.getState().toggleSidebar();
      expect(useUiStore.getState().sidebarCollapsed).toBe(!initial);
    });

    it("toggles info pane", () => {
      const initial = useUiStore.getState().showInfoPane;
      useUiStore.getState().toggleInfoPane();
      expect(useUiStore.getState().showInfoPane).toBe(!initial);
    });

    it("toggles details", () => {
      const initial = useUiStore.getState().showDetails;
      useUiStore.getState().toggleDetails();
      expect(useUiStore.getState().showDetails).toBe(!initial);
    });
  });

  describe("dialogs", () => {
    beforeEach(() => {
      useUiStore.setState(useUiStore.getInitialState(), true);
    });

    it("closes all transient dialogs", () => {
      useUiStore.getState().setShowFindBar(true);
      useUiStore.getState().setShowFilterDialog(true);

      useUiStore.getState().closeTransientDialogs("test");

      const state = useUiStore.getState();
      expect(state.showFindBar).toBe(false);
      expect(state.showFilterDialog).toBe(false);
    });

    it("queues modal requests in arrival order without discarding their state", () => {
      useUiStore.getState().setShowAboutDialog(true);
      useUiStore.getState().setElevationPrompt({
        request: {
          reason: "explicitMenu",
          workspace: "log",
          target: { kind: "workspace" },
        },
      });
      useUiStore.getState().setCollectionResult({
        bundlePath: "C:/Temp/diagnostics.zip",
        bundleId: "collection-1",
        artifactCounts: { collected: 4, missing: 0, failed: 0, total: 4 },
        durationMs: 100,
        gaps: [],
      });

      const state = useUiStore.getState();
      expect(state.modalOwner).toBe("about");
      expect(state.modalQueue).toEqual(["elevationPrompt", "collectionResult"]);
      expect(state.showAboutDialog).toBe(true);
      expect(state.elevationPrompt).not.toBeNull();
      expect(state.collectionResult?.bundleId).toBe("collection-1");
    });

    it("promotes the next queued modal when the owner completes", () => {
      useUiStore.getState().setShowFileAssociationPrompt(true);
      useUiStore.getState().setShowSettingsDialog(true);

      expect(useUiStore.getState().modalOwner).toBe("fileAssociationPrompt");
      expect(useUiStore.getState().modalQueue).toEqual(["settings"]);

      useUiStore.getState().setShowFileAssociationPrompt(false);

      expect(useUiStore.getState().modalOwner).toBe("settings");
      expect(useUiStore.getState().modalQueue).toEqual([]);
      expect(useUiStore.getState().showSettingsDialog).toBe(true);
    });

    it("does not enqueue the same pending modal more than once", () => {
      useUiStore.getState().setShowAboutDialog(true);
      useUiStore.getState().setShowCollectDiagnosticsDialog(true);
      useUiStore.getState().setShowCollectDiagnosticsDialog(true);

      const state = useUiStore.getState();
      expect(state.modalOwner).toBe("about");
      expect(state.modalQueue).toEqual(["collectDiagnostics"]);
      expect(state.showAboutDialog).toBe(true);
      expect(state.showCollectDiagnosticsDialog).toBe(true);
    });

    it("removes a queued local owner and cannot later promote it", () => {
      useUiStore.getState().setShowAboutDialog(true);
      useUiStore.getState().requestModal("eventLogChannelClear");

      useUiStore.getState().releaseModal("eventLogChannelClear");
      useUiStore.getState().setShowAboutDialog(false);

      expect(useUiStore.getState().modalOwner).toBeNull();
      expect(useUiStore.getState().modalQueue).toEqual([]);
    });

    it("closes transient requests deterministically without losing a collection result", () => {
      useUiStore.getState().setShowAboutDialog(true);
      useUiStore.getState().requestModal("eventLogChannelClear");
      useUiStore.getState().setCollectionResult({
        bundlePath: "C:/Temp/diagnostics.zip",
        bundleId: "collection-2",
        artifactCounts: { collected: 4, missing: 0, failed: 0, total: 4 },
        durationMs: 100,
        gaps: [],
      });

      useUiStore.getState().closeTransientDialogs("test");

      const state = useUiStore.getState();
      expect(state.showAboutDialog).toBe(false);
      expect(state.modalOwner).toBe("eventLogChannelClear");
      expect(state.modalQueue).toEqual(["collectionResult"]);
      expect(state.collectionResult?.bundleId).toBe("collection-2");
    });

    it("keeps the EVTX subset export dialog when other transient dialogs are dismissed", () => {
      useUiStore.getState().setShowAboutDialog(true);
      useUiStore.getState().requestModal("eventLogSubsetExport");

      useUiStore.getState().closeTransientDialogs("test");

      const state = useUiStore.getState();
      expect(state.showAboutDialog).toBe(false);
      expect(state.modalOwner).toBe("eventLogSubsetExport");
      expect(state.modalQueue).toEqual([]);
    });

    it("retains a locked registration owner while clearing other transient requests", () => {
      useUiStore.getState().setShowFileAssociationPrompt(true);
      useUiStore.getState().setFileAssociationPromptBusy(true);
      useUiStore.getState().setShowUpdateDialog(true);
      useUiStore.getState().setCollectionResult({
        bundlePath: "C:/Temp/diagnostics.zip",
        bundleId: "collection-after-registration",
        artifactCounts: { collected: 4, missing: 0, failed: 0, total: 4 },
        durationMs: 100,
        gaps: [],
      });

      useUiStore.getState().closeTransientDialogs("test");
      useUiStore.getState().setShowFileAssociationPrompt(false);

      const locked = useUiStore.getState();
      expect(locked.modalOwner).toBe("fileAssociationPrompt");
      expect(locked.modalQueue).toEqual(["collectionResult"]);
      expect(locked.showFileAssociationPrompt).toBe(true);
      expect(locked.showUpdateDialog).toBe(false);

      useUiStore.getState().setFileAssociationPromptBusy(false);
      useUiStore.getState().setShowFileAssociationPrompt(false);
      expect(useUiStore.getState().modalOwner).toBe("collectionResult");
    });
  });

  describe("error lookup history", () => {
    it("adds and caps at 10 entries", () => {
      for (let i = 0; i < 12; i++) {
        useUiStore.getState().addErrorLookupHistoryEntry({
          codeHex: `0x8007000${i}`,
          codeDecimal: `${i}`,
          description: `Error ${i}`,
          category: "Windows",
          found: true,
          timestamp: Date.now(),
        });
      }

      expect(useUiStore.getState().errorLookupHistory).toHaveLength(10);
    });

    it("clears history", () => {
      useUiStore.getState().addErrorLookupHistoryEntry({
        codeHex: "0x80070001",
        codeDecimal: "1",
        description: "Test",
        category: "Windows",
        found: true,
        timestamp: Date.now(),
      });

      useUiStore.getState().clearErrorLookupHistory();
      expect(useUiStore.getState().errorLookupHistory).toHaveLength(0);
    });
  });
});

describe("getAvailableWorkspaces", () => {
  it("returns all workspaces for windows", () => {
    const workspaces = getAvailableWorkspaces("windows");
    expect(workspaces).toContain("log");
    expect(workspaces).toContain("intune");
    expect(workspaces).toContain("dsregcmd");
    expect(workspaces).toContain("deployment");
    expect(workspaces).toContain("sysmon");
    expect(workspaces).not.toContain("macos-diag");
  });

  it("returns macos workspaces for macos", () => {
    const workspaces = getAvailableWorkspaces("macos");
    expect(workspaces).toContain("log");
    expect(workspaces).toContain("macos-diag");
    expect(workspaces).not.toContain("sysmon");
    expect(workspaces).not.toContain("dsregcmd");
    expect(workspaces).not.toContain("deployment");
  });

  it("returns linux workspaces for linux", () => {
    const workspaces = getAvailableWorkspaces("linux");
    expect(workspaces).toContain("log");
    expect(workspaces).not.toContain("sysmon");
    expect(workspaces).not.toContain("dsregcmd");
    expect(workspaces).not.toContain("macos-diag");
  });

  it("filters workspaces to the backend-enabled set", () => {
    const workspaces = getAvailableWorkspaces("windows", ["log"]);
    expect(workspaces).toEqual(["log"]);
  });

  it("falls back to log when the backend disables the active workspace", () => {
    useUiStore.getState().setActiveView("intune");

    useUiStore.getState().setEnabledWorkspaces(["log"]);

    expect(useUiStore.getState().activeWorkspace).toBe("log");
    expect(useUiStore.getState().activeView).toBe("log");
  });
});

describe("isIntuneWorkspace", () => {
  it("identifies intune workspaces", () => {
    expect(isIntuneWorkspace("intune")).toBe(true);
    expect(isIntuneWorkspace("new-intune")).toBe(true);
    expect(isIntuneWorkspace("log")).toBe(false);
    expect(isIntuneWorkspace("dsregcmd")).toBe(false);
  });
});
