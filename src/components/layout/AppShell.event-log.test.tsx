/**
 * Adding a text log from Event Logs must not move the user out of it.
 *
 * The unit tests on `ensureLogViewVisible` name the seam; this one runs the real helper through the
 * real loaders into a rendered AppShell, because the ejection does not come from the loaders. It
 * comes from AppShell's active-tab effect, which asks for the Log view whenever a tab opens. A test
 * that stopped at the helper would pass while the app still switched workspaces.
 */
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { KnownSourceMetadata, LogEntry, ParseResult } from "../../types/log";

const commands = vi.hoisted(() => ({ overrides: {} as Record<string, ReturnType<typeof vi.fn>> }));
const dialog = vi.hoisted(() => ({ open: vi.fn() }));

vi.mock("../../lib/commands", async (importOriginal) => {
  const original = await importOriginal<typeof import("../../lib/commands")>();
  commands.overrides = {
    getKnownLogSources: vi.fn().mockResolvedValue([]),
    inspectPathKind: vi.fn().mockResolvedValue("file"),
    listLogSourceFolder: vi.fn(),
    openLogFile: vi.fn(),
    openLogSourceFile: vi.fn(),
    parseFilesBatch: vi.fn(),
    parseRegistryFile: vi.fn(),
    stopTail: vi.fn().mockResolvedValue(undefined),
  };
  return { ...original, ...commands.overrides };
});
vi.mock("@tauri-apps/plugin-dialog", () => dialog);

vi.mock("../log-view/LogListView", () => ({ LogListView: () => <div>log content</div> }));
vi.mock("../../workspaces/event-log/EventLogWorkspace", () => ({
  EventLogWorkspace: () => <div>event logs</div>,
}));
vi.mock("../../workspaces/macos-diag/MacosDiagWorkspace", () => ({
  MacosDiagWorkspace: () => <div>macos diagnostics</div>,
}));

// The status bar and workspaces lazily subscribe to native events.
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));
vi.mock("@tauri-apps/plugin-os", () => ({ platform: () => "macos" }));
vi.mock("@tauri-apps/api/webviewWindow", () => ({
  getCurrentWebviewWindow: () => ({
    onDragDropEvent: vi.fn().mockResolvedValue(() => undefined),
  }),
}));

import { AppShell } from "./AppShell";
import { clearAllTabSnapshots } from "../../lib/tab-snapshot-cache";
import { useLogStore } from "../../stores/log-store";
import { useUiStore } from "../../stores/ui-store";
import { addLogSource } from "../../workspaces/event-log/add-log-source";

function entry(filePath: string, line: number): LogEntry {
  return {
    id: line,
    lineNumber: line,
    message: `line ${line}`,
    component: null,
    timestamp: 1_000 + line,
    timestampDisplay: null,
    severity: "Info",
    thread: null,
    threadDisplay: null,
    sourceFile: null,
    format: "Ccm",
    filePath,
    timezoneOffset: null,
  };
}

function parsed(filePath: string): ParseResult {
  return {
    entries: [entry(filePath, 1), entry(filePath, 2)],
    formatDetected: "Ccm",
    parserSelection: {
      parser: "ccm",
      implementation: "ccm",
      provenance: "dedicated",
      parseQuality: "structured",
      recordFraming: "physicalLine",
      dateOrder: null,
    },
    totalLines: 2,
    parseErrors: 0,
    filePath,
    fileSize: 1,
    modifiedUnixMs: null,
    byteOffset: 0,
  };
}

const LOG_A = "/var/log/a.log";
const LOG_B = "/var/log/b.log";

describe("adding a text log from the Event Logs channel pane", () => {
  beforeEach(() => {
    vi.stubGlobal(
      "ResizeObserver",
      class {
        observe() {}
        disconnect() {}
      },
    );
    useLogStore.getState().clear();
    clearAllTabSnapshots();
    useUiStore.setState(useUiStore.getInitialState(), true);
    useUiStore.setState({ currentPlatform: "macos" });
    commands.overrides.openLogSourceFile.mockImplementation(async (source: { path: string }) =>
      parsed(source.path),
    );
    commands.overrides.parseFilesBatch.mockImplementation(async (paths: string[]) =>
      paths.map(parsed),
    );
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    clearAllTabSnapshots();
  });

  it("keeps Event Logs active when one file opens a tab", async () => {
    useUiStore.getState().setActiveWorkspace("event-log");
    render(<AppShell />);
    dialog.open.mockResolvedValue([LOG_A]);

    let outcome;
    await act(async () => {
      outcome = await addLogSource("file");
    });

    expect(outcome).toEqual({ status: "added", notice: null });
    // The tab opened, so the active-tab effect that asks for the Log view has run.
    expect(useUiStore.getState().openTabs.map((tab) => tab.filePath)).toEqual([LOG_A]);
    expect(useLogStore.getState().entries).toHaveLength(2);
    expect(useUiStore.getState().activeWorkspace).toBe("event-log");
    expect(useUiStore.getState().activeView).toBe("event-log");
  });

  it("keeps Event Logs active when several files load as one aggregate", async () => {
    useUiStore.getState().setActiveWorkspace("event-log");
    render(<AppShell />);
    dialog.open.mockResolvedValue([LOG_A, LOG_B]);

    await act(async () => {
      await addLogSource("file");
    });

    expect(useLogStore.getState().sourceOpenMode).toBe("aggregate-folder");
    expect(useLogStore.getState().entries).toHaveLength(4);
    expect(useUiStore.getState().activeWorkspace).toBe("event-log");
  });

  it("adds a detected registry export in the background while retaining the previous log", async () => {
    const exportPath = "/var/log/policy.txt";
    useUiStore.getState().setActiveWorkspace("event-log");
    render(<AppShell />);
    dialog.open.mockResolvedValueOnce([LOG_A]).mockResolvedValueOnce([exportPath]);
    await act(async () => {
      await addLogSource("file");
    });
    const registry = parsed(exportPath);
    commands.overrides.openLogSourceFile.mockResolvedValueOnce({
      ...registry,
      entries: [],
      parserSelection: { ...registry.parserSelection, parser: "registry" },
    });
    commands.overrides.parseRegistryFile.mockResolvedValueOnce({
      filePath: exportPath, keys: [], fileSize: 1, totalKeys: 0, totalValues: 0, parseErrors: 0,
    });

    let outcome;
    await act(async () => {
      outcome = await addLogSource("file");
    });

    expect(useLogStore.getState().entries.map((entry) => entry.filePath)).toEqual([LOG_A, LOG_A]);
    expect(useUiStore.getState().activeWorkspace).toBe("event-log");
    const { openTabs, activeTabIndex } = useUiStore.getState();
    expect(openTabs[activeTabIndex]?.filePath).toBe(LOG_A);
    expect(openTabs).toEqual(expect.arrayContaining([
      expect.objectContaining({ filePath: exportPath, fileKind: "registry" }),
    ]));
    expect(outcome).toMatchObject({ status: "notAdded" });
  });

  describe("controls: the same adds from a workspace that keeps no view", () => {
    // They show this harness really does eject, which is what gives the tests above their
    // meaning. Each asserts where it starts, so a workspace that stopped being available cannot
    // turn it into a test that passes for the wrong reason.
    it("opens the Log workspace for one file, through the active-tab effect", async () => {
      useUiStore.getState().setActiveWorkspace("macos-diag");
      expect(useUiStore.getState().activeWorkspace).toBe("macos-diag");
      render(<AppShell />);
      dialog.open.mockResolvedValue([LOG_A]);

      await act(async () => {
        await addLogSource("file");
      });

      expect(useUiStore.getState().openTabs.map((tab) => tab.filePath)).toEqual([LOG_A]);
      expect(useUiStore.getState().activeWorkspace).toBe("log");
    });

    it("opens the Log workspace for several files, through the multi-file load", async () => {
      useUiStore.getState().setActiveWorkspace("macos-diag");
      expect(useUiStore.getState().activeWorkspace).toBe("macos-diag");
      render(<AppShell />);
      dialog.open.mockResolvedValue([LOG_A, LOG_B]);

      await act(async () => {
        await addLogSource("file");
      });

      // No tab opens for an aggregate, so only the loader's own request can have moved the view.
      expect(useUiStore.getState().openTabs).toEqual([]);
      expect(useLogStore.getState().sourceOpenMode).toBe("aggregate-folder");
      expect(useUiStore.getState().activeWorkspace).toBe("log");
    });
  });

  it("hands the toolbar's Open all family load from Event Logs to the Log workspace", async () => {
    const family: KnownSourceMetadata = {
      id: "test-source",
      label: "Test source",
      description: "A known file",
      platform: "all",
      sourceKind: "known",
      source: {
        kind: "known",
        sourceId: "test-source",
        defaultPath: LOG_A,
        pathKind: "file",
      },
      filePatterns: [],
      grouping: {
        familyId: "test-family",
        familyLabel: "Test family",
        groupId: "test-group",
        groupLabel: "Test group",
        groupOrder: 1,
        sourceOrder: 1,
      },
    };
    commands.overrides.getKnownLogSources.mockResolvedValue([family]);
    useUiStore.getState().setActiveWorkspace("event-log");
    expect(useUiStore.getState().activeWorkspace).toBe("event-log");
    render(<AppShell />);

    const opener = await screen.findByRole("button", { name: "Open known log source..." });
    await waitFor(() => expect(opener).toBeEnabled());
    fireEvent.click(opener);
    fireEvent.click(await screen.findByRole("menuitem", { name: "Test family" }));
    await act(async () => {
      fireEvent.click(await screen.findByRole("menuitem", { name: "Open all Test family" }));
    });

    // The toolbar asks for the Log view as "toolbar.open-all-family", which Event Logs does not keep,
    // so its failures and skipped files show where the log store's status is shown.
    await waitFor(() => expect(useUiStore.getState().activeWorkspace).toBe("log"));
    expect(commands.overrides.openLogSourceFile).toHaveBeenCalled();
  });
});
