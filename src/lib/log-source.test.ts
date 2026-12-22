import { firewallEntry, firewallPayload, firewallSnapshot } from "../test-utils/firewall";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { deferred } from "../test-utils/deferred";
import type {
  FolderEntry,
  FolderListingResult,
  KnownSourceMetadata,
  LogEntry,
  LogSource,
  ParseResult,
  PathDiagnostic,
} from "../types/log";
import type { EvidenceBundleMetadata } from "../types/evidence";
import type { RegistryParseResult } from "../types/registry";
import { useLogStore, setCachedTabSnapshot, clearAllTabSnapshots } from "../stores/log-store";
import type { TabEntrySnapshot } from "./tab-snapshot-cache";
import { useUiStore } from "../stores/ui-store";
import {
  loadFilesAsLogSource,
  loadLogSource,
  loadPathAsLogSource,
  loadSelectedLogFile,
  switchToTab,
} from "./log-source";

const commands = vi.hoisted(() => ({
  getKnownLogSources: vi.fn(),
  listLogSourceFolder: vi.fn(),
  inspectPathKind: vi.fn(),
  openLogFile: vi.fn(),
  openLogSourceFile: vi.fn(),
  parseFilesBatch: vi.fn(),
  parseRegistryFile: vi.fn(),
  stopTail: vi.fn(),
}));

vi.mock("./commands", () => commands);

const deviceInventoryFolder: LogSource = {
  kind: "known",
  sourceId: "windows-intune-device-inventory-logs",
  defaultPath: "C:\\Program Files\\Microsoft Device Inventory Agent\\Logs",
  pathKind: "folder",
};

const deviceInventoryFiles: LogSource[] = [
  {
    kind: "known",
    sourceId: "windows-intune-device-inventory-harvester-log",
    defaultPath:
      "C:\\Program Files\\Microsoft Device Inventory Agent\\Logs\\IntuneInventoryHarvesterLog.log",
    pathKind: "file",
  },
  {
    kind: "known",
    sourceId: "windows-intune-device-inventory-adaptor-log",
    defaultPath:
      "C:\\Program Files\\Microsoft Device Inventory Agent\\Logs\\InventoryAdaptor.log",
    pathKind: "file",
  },
];

const folderEntries: FolderEntry[] = [
  {
    name: "IntuneInventoryHarvesterLog.log",
    path: `${deviceInventoryFolder.defaultPath}\\IntuneInventoryHarvesterLog.log`,
    isDir: false,
    sizeBytes: 1,
    modifiedUnixMs: 0,
  },
];

const parseResult: ParseResult = {
  entries: [],
  formatDetected: "Plain",
  parserSelection: {
    parser: "plain",
    implementation: "plainText",
    provenance: "fallback",
    parseQuality: "textFallback",
    recordFraming: "physicalLine",
    dateOrder: null,
  },
  totalLines: 0,
  parseErrors: 0,
  filePath: folderEntries[0].path,
  fileSize: 1,
  modifiedUnixMs: null,
  byteOffset: 0,
};

describe("Device Inventory known-source routing", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    useLogStore.getState().clear();
    useLogStore.setState({
      knownSources: [deviceInventoryFolder, ...deviceInventoryFiles].map((source) => ({
          id: source.kind === "known" ? source.sourceId : "",
          label: source.kind === "known" ? source.sourceId : "",
          description: "Device Inventory source",
          platform: "windows",
          sourceKind: "known",
          source,
          filePatterns: ["*.log", "*.log_"],
        })) satisfies KnownSourceMetadata[],
    });
    commands.listLogSourceFolder.mockResolvedValue({
      sourceKind: "known",
      source: deviceInventoryFolder,
      entries: folderEntries,
      bundleMetadata: null,
    });
    commands.parseFilesBatch.mockResolvedValue([parseResult]);
    commands.openLogSourceFile.mockResolvedValue(parseResult);
    commands.stopTail.mockResolvedValue(undefined);
  });

  it("loads the Device Inventory folder through the batch loader without a selected file", async () => {
    const result = await loadLogSource(deviceInventoryFolder);

    expect(result).not.toBeNull();
    expect(result?.selectedFilePath).toBeNull();
    expect(commands.listLogSourceFolder).toHaveBeenCalledWith(deviceInventoryFolder);
    expect(commands.parseFilesBatch).toHaveBeenCalledWith(
      [folderEntries[0].path],
      expect.any(Number),
      expect.any(Number),
    );
    expect(commands.openLogSourceFile).not.toHaveBeenCalled();
  });

  it("carries the child errors of a known folder on its result", async () => {
    const childErrors: PathDiagnostic[] = [
      { path: deviceInventoryFolder.defaultPath, kind: "other", reason: "entry is not readable" },
    ];
    commands.listLogSourceFolder.mockResolvedValue({
      sourceKind: "known",
      source: deviceInventoryFolder,
      entries: folderEntries,
      childErrors,
      bundleMetadata: null,
    });

    const result = await loadLogSource(deviceInventoryFolder);

    expect(result?.childErrors).toEqual(childErrors);
  });

  it.each(deviceInventoryFiles)(
    "opens direct Device Inventory file source $sourceId",
    async (source) => {
      const result = await loadLogSource(source);

      expect(result).not.toBeNull();
      expect(result?.selectedFilePath).toBe(parseResult.filePath);
      expect(commands.openLogSourceFile).toHaveBeenCalledWith(source);
      expect(commands.listLogSourceFolder).not.toHaveBeenCalled();
    }
  );
});

function makeEntry(id: number, filePath: string, message: string): LogEntry {
  return {
    id,
    lineNumber: id,
    message,
    component: "AppEnforce",
    timestamp: id,
    timestampDisplay: `2026-07-26 12:00:0${id}.000`,
    severity: "Info",
    thread: null,
    threadDisplay: null,
    sourceFile: null,
    format: "Ccm",
    filePath,
    timezoneOffset: null,
  };
}

function snapshotFor(filePath: string, message: string): TabEntrySnapshot {
  return {
    ordinaryTailSeed: filePath,
    entries: [makeEntry(1, filePath, message)],
    formatDetected: "Ccm",
    parserSelection: {
      parser: "ccm",
      implementation: "ccm",
      provenance: "dedicated",
      parseQuality: "structured",
      recordFraming: "physicalLine",
      dateOrder: null,
    },
    totalLines: 1,
    byteOffset: 0,
    selectedSourceFilePath: filePath,
    sourceOpenMode: "single-file",
    activeColumns: ["severity", "dateTime", "message"],
  };
}
function evidenceBundleMetadata(): EvidenceBundleMetadata {
  return {
    manifestPath: "C:/Evidence/manifest.json",
    notesPath: "C:/Evidence/notes.md",
    evidenceRoot: "C:/Evidence",
    primaryEntryPoints: ["evidence/ime.log"],
    availablePrimaryEntryPoints: ["evidence/ime.log"],
    bundleId: "bundle-fixture",
    bundleLabel: "Fixture bundle",
    createdUtc: "2026-08-18T12:00:00Z",
    caseReference: "CASE-018",
    summary: "Fixture bundle",
    collectorProfile: "quick",
    collectorVersion: "1.0.0",
    collectedUtc: "2026-08-18T12:00:00Z",
    deviceName: "TEST-PC",
    primaryUser: "analyst",
    platform: "windows",
    osVersion: "10.0.26100",
    tenant: "contoso",
    artifactCounts: {
      collected: 1,
      missing: 0,
      failed: 0,
      skipped: 0,
    },
  };
}




describe("switchToTab", () => {
  const fileA = "C:/Windows/CCM/Logs/AppEnforce.log";
  const fileB = "C:/Windows/CCM/Logs/CIAgent.log";
  const folderSource: LogSource = { kind: "folder", path: "C:/Windows/CCM/Logs" };

  beforeEach(() => {
    vi.resetAllMocks();
    useLogStore.getState().clear();
    useLogStore.getState().clearFind();
    useUiStore.getState().clearTabs();
    clearAllTabSnapshots();
    commands.listLogSourceFolder.mockResolvedValue({
      sourceKind: "folder",
      source: folderSource,
      entries: [],
      bundleMetadata: null,
    });
    commands.stopTail.mockResolvedValue(undefined);
  });
  function compareCachedFiles() {
    setCachedTabSnapshot(fileA, snapshotFor(fileA, "AppEnforce line"));
    setCachedTabSnapshot(fileB, snapshotFor(fileB, "CIAgent line"));
    useLogStore.getState().createDiff(
      { filePath: fileA, label: "AppEnforce.log" },
      { filePath: fileB, label: "CIAgent.log" },
    );
  }

  it("selects the first diff Find result and preserves manual selection on live append", () => {
    compareCachedFiles();
    const store = useLogStore.getState();
    vi.useFakeTimers();
    try {
      store.setFindQuery("line");
      vi.advanceTimersByTime(200);
      expect(useLogStore.getState()).toMatchObject({ findMatchIds: [0, 1], findCurrentIndex: 0, selectedId: 0 });
      store.findNext("test");
      expect(useLogStore.getState().selectedId).toBe(1);
      store.setFindQuery("AppEnforce line");
      vi.advanceTimersByTime(200);
      store.selectEntry(1);
      store.appendEntries(snapshotFor(fileA, "AppEnforce line").entries);
      expect(useLogStore.getState()).toMatchObject({ findMatchIds: [0], selectedId: 1 });
    } finally {
      vi.useRealTimers();
    }
  });

  it("replaces comparison Find results when switching to a cached tab", async () => {
    compareCachedFiles();
    useLogStore.setState({ findQuery: "AppEnforce line" });
    useLogStore.getState().recomputeFindMatches();
    expect(useLogStore.getState().findMatchIds).toEqual([0]);
    await switchToTab(fileB, null);
    expect(useLogStore.getState()).toMatchObject({ sourceOpenMode: "single-file", findMatchIds: [], findCurrentIndex: -1 });
  });

  it("replaces comparison Find results when creating a merged tab", () => {
    compareCachedFiles();
    useLogStore.setState({ findQuery: "line" });
    useLogStore.getState().recomputeFindMatches();
    expect(useLogStore.getState().findMatchIds).toEqual([0, 1]);
    const fileC = "C:/Windows/CCM/Logs/CBS.log";
    setCachedTabSnapshot(fileC, snapshotFor(fileC, "CBS line"));
    useLogStore.getState().createMergedTab([fileA, fileB, fileC]);
    const state = useLogStore.getState();
    expect(state.findMatchIds).toEqual(state.entries.map((entry) => entry.id));
    expect(state.selectedId).toBe(state.entries[0].id);
  });

  it("keeps the retained tail when a sidebar file fails to open during comparison", async () => {
    const snapshot = snapshotFor(fileA, "AppEnforce line");
    setCachedTabSnapshot(fileA, snapshot);
    setCachedTabSnapshot(fileB, snapshotFor(fileB, "CIAgent line"));
    useLogStore.setState({ ...snapshot, openFilePath: fileA, activeSource: folderSource });
    useLogStore.getState().beginOrdinaryWatches(new Map([[fileA, 1]]));
    useLogStore.getState().createDiff(
      { filePath: fileA, label: "AppEnforce.log" },
      { filePath: fileB, label: "CIAgent.log" },
    );
    const comparison = useLogStore.getState().diffState;
    expect(comparison).not.toBeNull();

    const failedPath = "C:/Windows/CCM/Logs/Start.log";
    const error = new Error("selected file failed");
    commands.openLogFile.mockRejectedValueOnce(error);

    await expect(loadSelectedLogFile(failedPath, folderSource)).rejects.toBe(error);

    expect(commands.openLogFile).toHaveBeenCalledWith(failedPath);
    expect(useLogStore.getState().diffState).toBe(comparison);
    expect(useLogStore.getState().openFilePath).toBe(fileA);
    expect(useLogStore.getState().ordinaryWatchEpochs.get(fileA)).toBe(1);
    expect(commands.stopTail).not.toHaveBeenCalled();
  });

  it("propagates registry parse failures from selected-file loads", async () => {
    const source: LogSource = { kind: "file", path: fileB };
    const registryResult: ParseResult = {
      ...parseResult,
      filePath: fileB,
      parserSelection: {
        ...parseResult.parserSelection,
        parser: "registry",
        implementation: "registry",
      },
    };
    const parseError = new Error("registry fixture is unreadable");
    commands.openLogFile.mockResolvedValueOnce(registryResult);
    commands.parseRegistryFile.mockRejectedValueOnce(parseError);

    await expect(loadSelectedLogFile(fileB, source)).rejects.toThrow(
      "registry fixture is unreadable",
    );
    expect(useLogStore.getState().isLoading).toBe(false);
  });
  it("returns null when a stale registry parse rejects", async () => {
    const fileSourceA: LogSource = { kind: "file", path: fileA };
    const fileSourceB: LogSource = { kind: "file", path: fileB };
    const registryResult: ParseResult = {
      ...parseResult,
      filePath: fileA,
      parserSelection: {
        ...parseResult.parserSelection,
        parser: "registry",
        implementation: "registry",
      },
    };
    const parseError = new Error("registry fixture is unreadable");
    const pendingRegistry = deferred<RegistryParseResult>();
    setCachedTabSnapshot(fileB, snapshotFor(fileB, "CIAgent line"));
    commands.openLogFile.mockResolvedValueOnce(registryResult);
    commands.parseRegistryFile.mockReturnValueOnce(pendingRegistry.promise);

    const pendingLoad = loadSelectedLogFile(fileA, fileSourceA);
    await vi.waitFor(() => {
      expect(commands.parseRegistryFile).toHaveBeenCalledWith(fileA);
    });

    await switchToTab(fileB, {
      sourceKind: "file",
      sourcePath: fileB,
      source: fileSourceB,
    });
    pendingRegistry.reject(parseError);

    await expect(pendingLoad).resolves.toBeNull();
  });
  it("returns null when registry application becomes stale", async () => {
    const fileSourceA: LogSource = { kind: "file", path: fileA };
    const fileSourceB: LogSource = { kind: "file", path: fileB };
    const registryResult: ParseResult = {
      ...parseResult,
      filePath: fileA,
      parserSelection: {
        ...parseResult.parserSelection,
        parser: "registry",
        implementation: "registry",
      },
    };
    const registryData: RegistryParseResult = {
      keys: [],
      filePath: fileA,
      fileSize: 1,
      totalKeys: 0,
      totalValues: 0,
      parseErrors: 0,
    };
    const pendingRegistry = deferred<RegistryParseResult>();
    setCachedTabSnapshot(fileB, snapshotFor(fileB, "CIAgent line"));
    commands.openLogFile.mockResolvedValueOnce(registryResult);
    commands.parseRegistryFile.mockReturnValueOnce(pendingRegistry.promise);

    const pendingLoad = loadSelectedLogFile(fileA, fileSourceA);
    await vi.waitFor(() => {
      expect(commands.parseRegistryFile).toHaveBeenCalledWith(fileA);
    });

    await switchToTab(fileB, {
      sourceKind: "file",
      sourcePath: fileB,
      source: fileSourceB,
    });
    pendingRegistry.resolve(registryData);

    await expect(pendingLoad).resolves.toBeNull();
  });

  it("adopts a known file source as the active source instead of listing it", async () => {
    // #657: the panel header kept the previously loaded source because the
    // known file source was routed through the folder lane, whose listing call
    // refuses a file source and the refusal was swallowed.
    const cbsSource: LogSource = {
      kind: "known",
      sourceId: "windows-cbs-log",
      defaultPath: "C:\\Windows\\Logs\\CBS\\CBS.log",
      pathKind: "file",
    };
    const dismSource: LogSource = {
      kind: "known",
      sourceId: "windows-dism-log",
      defaultPath: "C:\\Windows\\Logs\\DISM\\dism.log",
      pathKind: "file",
    };
    commands.listLogSourceFolder.mockImplementation((source: LogSource) =>
      source.kind === "known" && source.pathKind === "file"
        ? Promise.reject(
            new Error(
              `Source kind '${source.kind}' does not resolve to a single file path.`
            )
          )
        : Promise.resolve({
            sourceKind: "folder",
            source: folderSource,
            entries: [],
            bundleMetadata: null,
          })
    );
    setCachedTabSnapshot(cbsSource.defaultPath, snapshotFor(cbsSource.defaultPath, "CBS line"));
    useLogStore.setState({
      openFilePath: dismSource.defaultPath,
      selectedSourceFilePath: dismSource.defaultPath,
      activeSource: dismSource,
      sourceEntries: [],
      bundleMetadata: null,
    });

    await switchToTab(cbsSource.defaultPath, {
      sourceKind: "known",
      sourcePath: cbsSource.defaultPath,
      source: cbsSource,
    });

    expect(useLogStore.getState().activeSource).toEqual(cbsSource);
    expect(useLogStore.getState().openFilePath).toBe(cbsSource.defaultPath);
    expect(commands.listLogSourceFolder).not.toHaveBeenCalled();
  });

  it("reports cached file metadata as unknown without replacing the source listing", async () => {
    setCachedTabSnapshot(fileB, snapshotFor(fileB, "CIAgent line"));
    const listed = [{ ...folderEntries[0], path: fileB, modifiedUnixMs: 1_700_000_000_000 }];
    useLogStore.setState({ activeSource: folderSource, sourceEntries: listed });

    const result = await loadSelectedLogFile(fileB, folderSource);

    expect(result?.ordinaryTailSeed).toBe(fileB);
    expect(useLogStore.getState().ordinaryTailSeed).toBe(fileB);
    expect(result?.modifiedUnixMs).toBeNull();
    expect(result?.entries).toEqual(snapshotFor(fileB, "CIAgent line").entries);
    expect(useLogStore.getState().sourceEntries).toEqual(listed);
    expect(commands.openLogFile).not.toHaveBeenCalled();
  });

  it("restores a cached migrated tab as a standalone file", async () => {
    setCachedTabSnapshot(fileB, snapshotFor(fileB, "CIAgent line"));
    useLogStore.setState({
      openFilePath: fileA,
      selectedSourceFilePath: fileA,
      entries: snapshotFor(fileA, "AppEnforce line").entries,
      activeSource: folderSource,
      sourceEntries: folderEntries,
      bundleMetadata: evidenceBundleMetadata(),
    });

    await switchToTab(fileB, null);

    expect(useLogStore.getState().openFilePath).toBe(fileB);
    expect(useLogStore.getState().activeSource).toEqual({
      kind: "file",
      path: fileB,
    });
    expect(useLogStore.getState().sourceEntries).toEqual([]);
    expect(useLogStore.getState().bundleMetadata).toBeNull();
  });
  it.each(["uncached", "cached"] as const)(
    "keeps the displayed source consistent when a failed staged add interrupts an %s folder tab restore",
    async (mode) => {
      const metadata = evidenceBundleMetadata();
      const active: LogSource = { kind: "folder", path: "C:/Evidence" };
      const activePath = "C:/Evidence/evidence/ime.log";
      const activeListing = [{ ...folderEntries[0], name: "ime.log", path: activePath }];
      const activeRows = [makeEntry(1, activePath, "initial line")];
      commands.listLogSourceFolder.mockResolvedValueOnce({
        sourceKind: "folder", source: active, entries: activeListing, bundleMetadata: metadata,
      });
      commands.openLogFile.mockResolvedValueOnce({
        ...parseResult, filePath: activePath, entries: activeRows, totalLines: 1,
      });
      await loadLogSource(active, { selectedFilePath: activePath });
      const activeTab = () => {
        const { openTabs, activeTabIndex } = useUiStore.getState();
        return openTabs[activeTabIndex];
      };
      expect(activeTab()?.filePath).toBe(activePath);
      const before = useLogStore.getState();
      expect(before).toMatchObject({
        activeSource: active, entries: activeRows, sourceEntries: activeListing,
        bundleMetadata: metadata, sourceStatus: { kind: "loaded" },
      });

      const cached = mode === "cached";
      const target = snapshotFor(fileB, "CIAgent line");
      const context = {
        sourceKind: "folder" as const, sourcePath: folderSource.path, source: folderSource,
      };
      const targetListing: FolderListingResult = {
        sourceKind: "folder", source: folderSource, bundleMetadata: null,
        entries: [{ ...folderEntries[0], name: "CIAgent.log", path: fileB }],
      };
      const listing = deferred<FolderListingResult>();
      const read = deferred<ParseResult>();
      if (cached) {
        setCachedTabSnapshot(fileB, target);
        commands.listLogSourceFolder.mockReturnValueOnce(listing.promise);
      } else {
        commands.listLogSourceFolder.mockResolvedValueOnce(targetListing);
        commands.openLogFile.mockReturnValueOnce(read.promise);
      }
      // Cached rows display immediately. The uncached request starts with A still selected.
      useUiStore.getState().openTab(fileB, "CIAgent.log", context, undefined, { activate: cached });
      const switching = switchToTab(fileB, context);
      await vi.waitFor(() => {
        expect(commands.listLogSourceFolder).toHaveBeenCalledWith(folderSource);
        if (!cached) expect(commands.openLogFile).toHaveBeenCalledWith(fileB);
      });
      const displayedPath = cached ? fileB : activePath;
      const displayed = {
        activeSource: cached ? folderSource : active,
        openFilePath: displayedPath,
        selectedSourceFilePath: displayedPath,
        sourceOpenMode: "single-file",
        entries: cached ? target.entries : activeRows,
        sourceEntries: cached ? [] : activeListing,
        bundleMetadata: cached ? null : metadata,
        sourceStatus: cached
          ? { kind: "loaded", message: expect.stringContaining("CIAgent.log") }
          : before.sourceStatus,
      };
      const checkDisplayed = () => {
        expect.soft(activeTab()).toMatchObject({
          filePath: displayedPath, sourceContext: { source: displayed.activeSource },
        });
        expect.soft(useLogStore.getState()).toMatchObject(displayed);
      };
      checkDisplayed();

      commands.openLogSourceFile.mockRejectedValueOnce(new Error("staged read failed"));
      await expect(loadLogSource(
        { kind: "file", path: "C:/b/two.log" },
        { staged: { beforeRead: async () => {}, accept: () => true } },
      )).rejects.toThrow("staged read failed");
      const checkSettled = () => {
        checkDisplayed();
        expect.soft(useLogStore.getState()).toMatchObject({
          isLoading: false, folderLoadProgress: null, folderLoadRequestId: null,
        });
      };
      checkSettled();

      if (cached) listing.resolve(targetListing);
      else read.resolve({ ...parseResult, filePath: fileB, entries: target.entries, totalLines: 1 });
      await switching;
      checkSettled();
      if (cached) expect(commands.openLogFile).toHaveBeenCalledTimes(1);
    },
  );

  it("swaps the list to the cached file before folder restore finishes", async () => {
    setCachedTabSnapshot(fileA, snapshotFor(fileA, "AppEnforce line"));
    setCachedTabSnapshot(fileB, snapshotFor(fileB, "CIAgent line"));
    useLogStore.setState({
      openFilePath: fileA,
      selectedSourceFilePath: fileA,
      entries: snapshotFor(fileA, "AppEnforce line").entries,
      activeSource: { kind: "file", path: fileA },
      sourceOpenMode: "aggregate-folder",
    });

    const listing = deferred<FolderListingResult>();
    commands.listLogSourceFolder.mockReturnValue(listing.promise);

    const pending = switchToTab(fileB, {
      sourceKind: "folder",
      sourcePath: folderSource.path,
      source: folderSource,
    });

    await vi.waitFor(() => {
      expect(useLogStore.getState().openFilePath).toBe(fileB);
      expect(useLogStore.getState().selectedSourceFilePath).toBe(fileB);
      expect(useLogStore.getState().entries.map((entry) => entry.message)).toEqual([
        "CIAgent line",
      ]);
    });
    expect(useLogStore.getState().sourceOpenMode).toBe("single-file");

    listing.resolve({
      sourceKind: "folder",
      source: folderSource,
      entries: [],
      bundleMetadata: null,
    });
    await pending;
    expect(commands.openLogFile).not.toHaveBeenCalled();
  });

  it("restores each cached file when switching back and forth", async () => {
    setCachedTabSnapshot(fileA, snapshotFor(fileA, "AppEnforce line"));
    setCachedTabSnapshot(fileB, snapshotFor(fileB, "CIAgent line"));
    useLogStore.setState({
      openFilePath: fileA,
      selectedSourceFilePath: fileA,
      entries: snapshotFor(fileA, "AppEnforce line").entries,
      activeSource: folderSource,
    });
    const ctx = {
      sourceKind: "folder" as const,
      sourcePath: folderSource.path,
      source: folderSource,
    };

    await switchToTab(fileB, ctx);
    expect(useLogStore.getState().openFilePath).toBe(fileB);
    expect(useLogStore.getState().ordinaryTailSeed).toBe(fileB);
    expect(useLogStore.getState().entries[0]?.message).toBe("CIAgent line");

    await switchToTab(fileA, ctx);
    expect(useLogStore.getState().openFilePath).toBe(fileA);
    expect(useLogStore.getState().ordinaryTailSeed).toBe(fileA);
    expect(useLogStore.getState().entries[0]?.message).toBe("AppEnforce line");
  });

  it("does not apply a stale folder listing after a later tab switch", async () => {
    const otherFolder: LogSource = { kind: "folder", path: "C:/Windows/CCM/Logs/Other" };
    const fileC = "C:/Windows/CCM/Logs/Start.log";
    setCachedTabSnapshot(fileA, snapshotFor(fileA, "AppEnforce line"));
    setCachedTabSnapshot(fileB, snapshotFor(fileB, "CIAgent line"));
    setCachedTabSnapshot(fileC, snapshotFor(fileC, "Start line"));
    useLogStore.setState({
      openFilePath: fileC,
      selectedSourceFilePath: fileC,
      entries: snapshotFor(fileC, "Start line").entries,
      activeSource: { kind: "folder", path: "C:/Windows/CCM/Logs/Start" },
    });
    const firstListing = deferred<FolderListingResult>();
    commands.listLogSourceFolder.mockReturnValueOnce(firstListing.promise);
    commands.listLogSourceFolder.mockResolvedValueOnce({
      sourceKind: "folder",
      source: otherFolder,
      entries: [
        {
          name: "CIAgent.log",
          path: fileB,
          isDir: false,
          sizeBytes: 1,
          modifiedUnixMs: null,
        },
      ],
      bundleMetadata: null,
    });

    const first = switchToTab(fileA, {
      sourceKind: "folder",
      sourcePath: folderSource.path,
      source: folderSource,
    });
    const second = switchToTab(fileB, {
      sourceKind: "folder",
      sourcePath: otherFolder.path,
      source: otherFolder,
    });

    await second;
    expect(useLogStore.getState().activeSource).toEqual(otherFolder);

    firstListing.resolve({
      sourceKind: "folder",
      source: folderSource,
      entries: [
        {
          name: "AppEnforce.log",
          path: fileA,
          isDir: false,
          sizeBytes: 1,
          modifiedUnixMs: null,
        },
      ],
      bundleMetadata: null,
    });
    await first;
    expect(useLogStore.getState().activeSource).toEqual(otherFolder);
    expect(useLogStore.getState().sourceEntries.map((entry) => entry.path)).toEqual([fileB]);
  });

  it("discards a folder restore when switching to a cached standalone file", async () => {
    const fileC = "C:/Windows/CCM/Logs/Start.log";
    const fileSource: LogSource = { kind: "file", path: fileB };
    setCachedTabSnapshot(fileA, snapshotFor(fileA, "AppEnforce line"));
    setCachedTabSnapshot(fileB, snapshotFor(fileB, "CIAgent line"));
    setCachedTabSnapshot(fileC, snapshotFor(fileC, "Start line"));
    useLogStore.setState({
      openFilePath: fileC,
      selectedSourceFilePath: fileC,
      entries: snapshotFor(fileC, "Start line").entries,
      activeSource: { kind: "file", path: fileC },
    });

    const staleListing = deferred<FolderListingResult>();
    commands.listLogSourceFolder.mockReturnValueOnce(staleListing.promise);

    const folderSwitch = switchToTab(fileA, {
      sourceKind: "folder",
      sourcePath: folderSource.path,
      source: folderSource,
    });
    const standaloneSwitch = switchToTab(fileB, {
      sourceKind: "file",
      sourcePath: fileB,
      source: fileSource,
    });

    await standaloneSwitch;
    expect(useLogStore.getState().openFilePath).toBe(fileB);
    expect(useLogStore.getState().activeSource).toEqual(fileSource);
    expect(useLogStore.getState().sourceEntries).toEqual([]);

    staleListing.resolve({
      sourceKind: "folder",
      source: folderSource,
      entries: [
        {
          name: "AppEnforce.log",
          path: fileA,
          isDir: false,
          sizeBytes: 1,
          modifiedUnixMs: null,
        },
      ],
      bundleMetadata: null,
    });
    await folderSwitch;

    expect(useLogStore.getState().openFilePath).toBe(fileB);
    expect(useLogStore.getState().activeSource).toEqual(fileSource);
    expect(useLogStore.getState().sourceEntries).toEqual([]);
    expect(useLogStore.getState().bundleMetadata).toBeNull();
  });
  it("does not apply a stale cache-miss file load after a later tab switch", async () => {
    const fileC = "C:/Windows/CCM/Logs/Start.log";
    const fileSource: LogSource = { kind: "file", path: fileB };
    const fileASnapshot = snapshotFor(fileA, "AppEnforce line");
    setCachedTabSnapshot(fileB, snapshotFor(fileB, "CIAgent line"));
    useLogStore.setState({
      openFilePath: fileC,
      selectedSourceFilePath: fileC,
      entries: snapshotFor(fileC, "Start line").entries,
      activeSource: { kind: "file", path: fileC },
    });

    const listing = deferred<FolderListingResult>();
    const parsed = deferred<ParseResult>();
    commands.listLogSourceFolder.mockReturnValueOnce(listing.promise);
    commands.openLogFile.mockReturnValueOnce(parsed.promise);

    const folderSwitch = switchToTab(fileA, {
      sourceKind: "folder",
      sourcePath: folderSource.path,
      source: folderSource,
    });

    listing.resolve({
      sourceKind: "folder",
      source: folderSource,
      entries: [
        {
          name: "AppEnforce.log",
          path: fileA,
          isDir: false,
          sizeBytes: 1,
          modifiedUnixMs: null,
        },
      ],
      bundleMetadata: null,
    });
    await vi.waitFor(() => {
      expect(commands.openLogFile).toHaveBeenCalledWith(fileA);
    });

    const standaloneSwitch = switchToTab(fileB, {
      sourceKind: "file",
      sourcePath: fileB,
      source: fileSource,
    });
    await standaloneSwitch;
    expect(useLogStore.getState().openFilePath).toBe(fileB);

    parsed.resolve({
      ...parseResult,
      filePath: fileA,
      entries: fileASnapshot.entries,
      parserSelection: fileASnapshot.parserSelection ?? parseResult.parserSelection,
    });
    await folderSwitch;

    expect(useLogStore.getState().openFilePath).toBe(fileB);
    expect(useLogStore.getState().entries[0]?.message).toBe("CIAgent line");
    expect(useLogStore.getState().activeSource).toEqual(fileSource);
  });
  it.each(["standalone", "migrated", "known"] as const)(
    "clears the previous bundle before activation reenters an uncached %s file switch",
    async (kind) => {
      const metadata = evidenceBundleMetadata();
      const bundle: LogSource = { kind: "folder", path: "C:/Evidence" };
      const activePath = "C:/Evidence/evidence/ime.log";
      const listing = [{ ...folderEntries[0], name: "ime.log", path: activePath }];
      commands.listLogSourceFolder.mockResolvedValueOnce({
        sourceKind: "folder", source: bundle, entries: listing, bundleMetadata: metadata,
      });
      commands.openLogFile.mockResolvedValueOnce({
        ...parseResult, filePath: activePath, entries: [makeEntry(1, activePath, "initial line")], totalLines: 1,
      });
      await loadLogSource(bundle, { selectedFilePath: activePath });
      expect(useLogStore.getState()).toMatchObject({
        activeSource: bundle, openFilePath: activePath, sourceEntries: listing, bundleMetadata: metadata,
      });

      const target: LogSource = kind === "known"
        ? { kind: "known", sourceId: "known-target", defaultPath: fileB, pathKind: "file" }
        : { kind: "file", path: fileB };
      const context = kind === "migrated" ? null : {
        sourceKind: target.kind, sourcePath: fileB, source: target,
      };
      const rows = [makeEntry(2, fileB, "CIAgent line")];
      commands.openLogFile.mockResolvedValueOnce({
        ...parseResult, filePath: fileB, entries: rows, totalLines: 1,
      });
      const activations: ReturnType<typeof useLogStore.getState>[] = [];
      const reentries: Promise<void>[] = [];
      const unsubscribe = useUiStore.subscribe(({ openTabs, activeTabIndex }, previous) => {
        const active = openTabs[activeTabIndex];
        if (active?.filePath === fileB && previous.activeTabIndex !== activeTabIndex) {
          activations.push(useLogStore.getState());
          reentries.push(switchToTab(active.filePath, active.sourceContext));
        }
      });
      try {
        await switchToTab(fileB, context);
        await Promise.all(reentries);
      } finally {
        unsubscribe();
      }

      expect(activations).toHaveLength(1);
      expect(commands.openLogFile).toHaveBeenLastCalledWith(fileB);
      expect(commands.listLogSourceFolder).toHaveBeenCalledTimes(1);
      for (const state of [activations[0], useLogStore.getState()]) {
        expect.soft(state).toMatchObject({
          activeSource: target,
          openFilePath: fileB,
          selectedSourceFilePath: fileB,
          sourceOpenMode: "single-file",
          entries: rows,
          sourceEntries: [],
          bundleMetadata: null,
          sourceStatus: { kind: "loaded" },
        });
      }
      expect(useLogStore.getState().isLoading).toBe(false);
    },
  );

  it("clears folder context after an uncached standalone switch", async () => {
    const fileSourceB: LogSource = { kind: "file", path: fileB };
    useLogStore.setState({
      openFilePath: fileA,
      selectedSourceFilePath: fileA,
      entries: snapshotFor(fileA, "AppEnforce line").entries,
      activeSource: folderSource,
      sourceEntries: folderEntries,
      bundleMetadata: evidenceBundleMetadata(),
    });
    commands.openLogFile.mockResolvedValueOnce({
      ...parseResult,
      filePath: fileB,
      entries: [makeEntry(2, fileB, "CIAgent line")],
    });

    await switchToTab(fileB, {
      sourceKind: "file",
      sourcePath: fileB,
      source: fileSourceB,
    });

    expect(useLogStore.getState().openFilePath).toBe(fileB);
    expect(useLogStore.getState().activeSource).toEqual(fileSourceB);
    expect(useLogStore.getState().sourceEntries).toEqual([]);
    expect(useLogStore.getState().bundleMetadata).toBeNull();
  });
  it("returns null when a selected-file load becomes stale", async () => {
    const fileSourceA: LogSource = { kind: "file", path: fileA };
    const fileSourceB: LogSource = { kind: "file", path: fileB };
    setCachedTabSnapshot(fileB, snapshotFor(fileB, "CIAgent line"));

    const staleResult = deferred<ParseResult>();
    commands.openLogFile.mockReturnValueOnce(staleResult.promise);

    const pendingLoad = loadSelectedLogFile(fileA, fileSourceA);
    await vi.waitFor(() => {
      expect(commands.openLogFile).toHaveBeenCalledWith(fileA);
    });

    await switchToTab(fileB, {
      sourceKind: "file",
      sourcePath: fileB,
      source: fileSourceB,
    });

    staleResult.resolve({
      ...parseResult,
      filePath: fileA,
      entries: [makeEntry(1, fileA, "AppEnforce line")],
    });

    await expect(pendingLoad).resolves.toBeNull();
    expect(useLogStore.getState().openFilePath).toBe(fileB);
    expect(useLogStore.getState().activeSource).toEqual(fileSourceB);
  });
  it("returns null when a stale selected-file load rejects", async () => {
    const fileSourceA: LogSource = { kind: "file", path: fileA };
    const fileSourceB: LogSource = { kind: "file", path: fileB };
    setCachedTabSnapshot(fileB, snapshotFor(fileB, "CIAgent line"));

    const staleResult = deferred<ParseResult>();
    commands.openLogFile.mockReturnValueOnce(staleResult.promise);

    const pendingLoad = loadSelectedLogFile(fileA, fileSourceA);
    await vi.waitFor(() => {
      expect(commands.openLogFile).toHaveBeenCalledWith(fileA);
    });

    await switchToTab(fileB, {
      sourceKind: "file",
      sourcePath: fileB,
      source: fileSourceB,
    });

    staleResult.reject(new Error("selected file failed"));

    await expect(pendingLoad).resolves.toBeNull();
    expect(useLogStore.getState().openFilePath).toBe(fileB);
    expect(useLogStore.getState().activeSource).toEqual(fileSourceB);
  });
  it("invalidates a pending switch when reselecting the displayed tab", async () => {
    const fileSourceA: LogSource = { kind: "file", path: fileA };
    const fileSourceB: LogSource = { kind: "file", path: fileB };
    const fileASnapshot = snapshotFor(fileA, "AppEnforce line");
    setCachedTabSnapshot(fileA, fileASnapshot);
    useLogStore.setState({
      openFilePath: fileA,
      selectedSourceFilePath: fileA,
      entries: fileASnapshot.entries,
      activeSource: fileSourceA,
    });

    const parsed = deferred<ParseResult>();
    commands.openLogFile.mockReturnValueOnce(parsed.promise);

    const pendingSwitch = switchToTab(fileB, {
      sourceKind: "file",
      sourcePath: fileB,
      source: fileSourceB,
    });
    await vi.waitFor(() => {
      expect(commands.openLogFile).toHaveBeenCalledWith(fileB);
    });

    await switchToTab(fileA, {
      sourceKind: "file",
      sourcePath: fileA,
      source: fileSourceA,
    });
    expect(useLogStore.getState().openFilePath).toBe(fileA);
    expect(useLogStore.getState().entries[0]?.message).toBe("AppEnforce line");

    parsed.resolve({
      ...parseResult,
      filePath: fileB,
      entries: [makeEntry(2, fileB, "CIAgent line")],
    });
    await pendingSwitch;

    expect(useLogStore.getState().openFilePath).toBe(fileA);
    expect(useLogStore.getState().entries[0]?.message).toBe("AppEnforce line");
    expect(useLogStore.getState().activeSource).toEqual(fileSourceA);
    expect(useLogStore.getState().isLoading).toBe(false);
  });
  it("invalidates a pending tab switch when opening a new source", async () => {
    const fileSourceA: LogSource = { kind: "file", path: fileA };
    const fileSourceB: LogSource = { kind: "file", path: fileB };
    const staleResult = deferred<ParseResult>();
    const sourceResult: ParseResult = {
      ...parseResult,
      filePath: fileA,
      entries: [makeEntry(1, fileA, "AppEnforce line")],
    };

    commands.openLogFile.mockReturnValueOnce(staleResult.promise);
    commands.openLogSourceFile.mockResolvedValueOnce(sourceResult);

    const staleSwitch = switchToTab(fileB, {
      sourceKind: "file",
      sourcePath: fileB,
      source: fileSourceB,
    });
    await vi.waitFor(() => {
      expect(commands.openLogFile).toHaveBeenCalledWith(fileB);
    });

    await loadLogSource(fileSourceA);

    staleResult.resolve({
      ...parseResult,
      filePath: fileB,
      entries: [makeEntry(2, fileB, "CIAgent line")],
    });
    await staleSwitch;

    expect(useLogStore.getState().openFilePath).toBe(fileA);
    expect(useLogStore.getState().entries[0]?.message).toBe("AppEnforce line");
    expect(useLogStore.getState().activeSource).toEqual(fileSourceA);
  });
  it("clears stale folder progress when switching tabs", async () => {
    const fileSourceB: LogSource = { kind: "file", path: fileB };
    setCachedTabSnapshot(fileB, snapshotFor(fileB, "CIAgent line"));
    useLogStore.setState({
      openFilePath: fileA,
      entries: snapshotFor(fileA, "AppEnforce line").entries,
      folderLoadProgress: 0.5,
    });

    await switchToTab(fileB, {
      sourceKind: "file",
      sourcePath: fileB,
      source: fileSourceB,
    });

    expect(useLogStore.getState().folderLoadProgress).toBeNull();
  });
  it("ignores a stale source load after a later tab switch", async () => {
    const fileSourceA: LogSource = { kind: "file", path: fileA };
    const fileSourceB: LogSource = { kind: "file", path: fileB };
    const fileBSnapshot = snapshotFor(fileB, "CIAgent line");
    setCachedTabSnapshot(fileB, fileBSnapshot);
    useLogStore.setState({
      openFilePath: fileA,
      selectedSourceFilePath: fileA,
      entries: snapshotFor(fileA, "AppEnforce line").entries,
      activeSource: fileSourceA,
    });

    const sourceResult = deferred<ParseResult>();
    commands.openLogSourceFile.mockReturnValueOnce(sourceResult.promise);

    const pendingLoad = loadLogSource(fileSourceA);
    await vi.waitFor(() => {
      expect(commands.openLogSourceFile).toHaveBeenCalledWith(fileSourceA);
    });

    await switchToTab(fileB, {
      sourceKind: "file",
      sourcePath: fileB,
      source: fileSourceB,
    });
    expect(useLogStore.getState().openFilePath).toBe(fileB);
    expect(useLogStore.getState().entries[0]?.message).toBe("CIAgent line");

    sourceResult.resolve({
      ...parseResult,
      filePath: fileA,
      entries: [makeEntry(1, fileA, "AppEnforce line")],
    });
    await expect(pendingLoad).resolves.toBeNull();

    expect(useLogStore.getState().openFilePath).toBe(fileB);
    expect(useLogStore.getState().entries[0]?.message).toBe("CIAgent line");
    expect(useLogStore.getState().activeSource).toEqual(fileSourceB);
  });
  it("ignores stale loads from overlapping migrated-tab switches", async () => {
    const fileC = "C:/Windows/CCM/Logs/Start.log";
    const fileSourceA: LogSource = { kind: "file", path: fileA };
    useLogStore.setState({
      openFilePath: fileA,
      selectedSourceFilePath: fileA,
      entries: snapshotFor(fileA, "AppEnforce line").entries,
      activeSource: fileSourceA,
      sourceEntries: folderEntries,
      bundleMetadata: evidenceBundleMetadata(),
    });

    const staleResult = deferred<ParseResult>();
    commands.openLogFile
      .mockReturnValueOnce(staleResult.promise)
      .mockResolvedValueOnce({
        ...parseResult,
        filePath: fileC,
        entries: [makeEntry(2, fileC, "Start line")],
      });

    const staleSwitch = switchToTab(fileB, null);
    await vi.waitFor(() => {
      expect(commands.openLogFile).toHaveBeenCalledWith(fileB);
    });

    await switchToTab(fileC, null);
    expect(useLogStore.getState().sourceEntries).toEqual([]);
    expect(useLogStore.getState().bundleMetadata).toBeNull();
    expect(useLogStore.getState().openFilePath).toBe(fileC);
    expect(useLogStore.getState().entries[0]?.message).toBe("Start line");

    staleResult.resolve({
      ...parseResult,
      filePath: fileB,
      entries: [makeEntry(2, fileB, "CIAgent line")],
    });
    await staleSwitch;

    expect(useLogStore.getState().openFilePath).toBe(fileC);
    expect(useLogStore.getState().entries[0]?.message).toBe("Start line");
    expect(useLogStore.getState().activeSource).toEqual({
      kind: "file",
      path: fileC,
    });
  });
});

describe("source loading progress ownership", () => {
  const folderSource: LogSource = { kind: "folder", path: "C:/Windows/CCM/Logs" };
  const sourceEntries: FolderEntry[] = [
    {
      name: "AppEnforce.log",
      path: "C:/Windows/CCM/Logs/AppEnforce.log",
      isDir: false,
      sizeBytes: 1,
      modifiedUnixMs: null,
    },
  ];

  beforeEach(() => {
    vi.resetAllMocks();
    useLogStore.getState().clear();
    useUiStore.getState().clearTabs();
    clearAllTabSnapshots();
    commands.stopTail.mockResolvedValue(undefined);
    commands.listLogSourceFolder.mockResolvedValue({
      sourceKind: "folder",
      source: folderSource,
      entries: sourceEntries,
      bundleMetadata: null,
    });
  });

  it.each(["file", "known"] as const)("activation preserves the successful %s open result", async (kind) => {
    const previousPath = sourceEntries[0].path;
    const targetPath = "C:/Windows/CCM/Logs/CIAgent.log";
    const known = {
      kind: "known",
      sourceId: "known-target",
      defaultPath: targetPath,
      pathKind: "file",
    } as const;
    const target: LogSource = kind === "known" ? known : { kind: "file", path: targetPath };
    useLogStore.setState({ knownSources: [{
      id: known.sourceId,
      label: "Known target",
      description: "Test source",
      platform: "windows",
      sourceKind: "known",
      source: known,
      filePatterns: ["*.log"],
    }] });
    commands.openLogSourceFile.mockResolvedValueOnce({ ...parseResult, filePath: previousPath });
    await loadLogSource({ kind: "file", path: previousPath });
    useLogStore.getState().beginOrdinaryWatches(new Map([[previousPath, 1]]));

    const previousStop = deferred<void>();
    commands.stopTail.mockReturnValueOnce(previousStop.promise);
    commands.openLogSourceFile.mockResolvedValueOnce({ ...parseResult, filePath: targetPath });
    const unsubscribe = useUiStore.subscribe(({ openTabs, activeTabIndex }, previous) => {
      const active = openTabs[activeTabIndex];
      if (active?.filePath === targetPath && previous.activeTabIndex !== activeTabIndex) {
        void switchToTab(active.filePath, active.sourceContext);
      }
    });
    const opening = loadLogSource(target);
    try {
      await vi.waitFor(() => expect(commands.stopTail).toHaveBeenCalledWith(previousPath, 1));
      // Retiring the previous watch cannot leave its tab displayed during Stop.
      expect(useLogStore.getState().openFilePath).toBe(targetPath);
      await expect(opening).resolves.toMatchObject({ selectedFilePath: targetPath });
    } finally {
      unsubscribe();
      previousStop.resolve();
    }

    expect(useLogStore.getState().openFilePath).toBe(targetPath);
  });

  it("never exposes a retired watch on the displayed tab between batch parsing and commit", async () => {
    const currentPath = "C:/a/one.log";
    const paths = [sourceEntries[0].path, "C:/Windows/CCM/Logs/CIAgent.log"];
    commands.openLogSourceFile.mockResolvedValueOnce({
      ...parseResult, filePath: currentPath, ordinaryTailSeed: "accepted-current",
    });
    await loadLogSource({ kind: "file", path: currentPath });
    useLogStore.getState().beginOrdinaryWatches(new Map([[currentPath, 1]]));
    const pending = deferred<ParseResult[]>();
    commands.parseFilesBatch.mockReturnValueOnce(pending.promise);
    const opening = loadFilesAsLogSource(paths);
    await vi.waitFor(() => expect(commands.parseFilesBatch).toHaveBeenCalled());

    pending.resolve(paths.map((filePath) => ({ ...parseResult, filePath })));
    const returning = new Promise<void>((resolve, reject) => {
      queueMicrotask(() => {
        const state = useLogStore.getState();
        if (state.sourceOpenMode !== "aggregate-folder" && state.ordinaryWatchEpochs.get(currentPath) !== 1) {
          reject(new Error("The displayed watch was retired before the batch committed"));
        }
        switchToTab(currentPath, null).then(resolve, reject);
      });
    });
    await Promise.all([opening, returning]);
    expect(useLogStore.getState().openFilePath).toBe(currentPath);
  });

  describe.each(["folder", "multi-file"] as const)("ordinary %s batch", (mode) => {
    const paths = [sourceEntries[0].path, "C:/Windows/CCM/Logs/CIAgent.log"];

    function openBatch() {
      if (mode === "multi-file") return loadFilesAsLogSource(paths);
      commands.listLogSourceFolder.mockResolvedValueOnce({
        sourceKind: "folder",
        source: folderSource,
        entries: [sourceEntries[0], { ...sourceEntries[0], name: "CIAgent.log", path: paths[1] }],
      });
      return loadLogSource(folderSource);
    }

    it.each(["ordinary", "Firewall"] as const)(
      "keeps the displayed %s watch when a failed staged add supersedes the batch",
      async (watch) => {
        const currentPath = "C:/a/one.log";
        const current = watch === "Firewall"
          ? firewallSnapshot(currentPath)
          : { ...parseResult, filePath: currentPath, ordinaryTailSeed: "accepted-current" };
        commands.openLogSourceFile.mockResolvedValueOnce(current);
        await loadLogSource({ kind: "file", path: currentPath });
        const state = useLogStore.getState();
        if (watch === "Firewall") {
          expect(state.beginFirewallWatch(currentPath, 1)).toBeDefined();
        } else {
          state.beginOrdinaryWatches(new Map([[currentPath, 1]]));
        }
        const expectCurrentWatch = () => {
          const active = useLogStore.getState();
          expect.soft(active.openFilePath).toBe(currentPath);
          if (watch === "Firewall") {
            expect.soft(active.firewallSources[currentPath]).toMatchObject({
              sessionId: current.firewallSessionId,
              watchEpoch: 1,
              active: true,
            });
          } else {
            expect.soft(active.ordinaryWatchEpochs.get(currentPath)).toBe(1);
          }
        };
        expectCurrentWatch();
        commands.stopTail.mockClear();

        const pendingBatch = deferred<ParseResult[]>();
        commands.parseFilesBatch.mockReturnValueOnce(pendingBatch.promise);
        const opening = openBatch();
        await vi.waitFor(() => expect(commands.parseFilesBatch).toHaveBeenCalled());
        expectCurrentWatch();

        commands.openLogSourceFile.mockRejectedValueOnce(new Error("staged read failed"));
        await expect(loadLogSource(
          { kind: "file", path: "C:/b/two.log" },
          { staged: { beforeRead: async () => {}, accept: () => true } },
        )).rejects.toThrow("staged read failed");
        pendingBatch.resolve([{ ...parseResult, filePath: paths[0] }]);
        await expect(opening).resolves.toBeNull();

        expectCurrentWatch();
        expect(commands.stopTail).not.toHaveBeenCalled();
      },
    );

    it("reports stopped live updates when a failed staged add interrupts a Firewall reread", async () => {
      const currentPath = paths[0];
      const current = firewallSnapshot(currentPath);
      commands.openLogSourceFile.mockResolvedValueOnce(current);
      await loadLogSource({ kind: "file", path: currentPath });
      const control = useLogStore.getState().beginFirewallWatch(currentPath, 1);
      expect(control).toBeDefined();
      const priorEntries = useLogStore.getState().entries;
      commands.stopTail.mockClear();

      const pendingBatch = deferred<ParseResult[]>();
      commands.parseFilesBatch.mockReturnValueOnce(pendingBatch.promise);
      const opening = openBatch();
      await vi.waitFor(() => expect(commands.parseFilesBatch).toHaveBeenCalled());
      expect(commands.stopTail.mock.calls).toEqual([[currentPath, control]]);
      expect(commands.stopTail.mock.invocationCallOrder[0])
        .toBeLessThan(commands.parseFilesBatch.mock.invocationCallOrder[0]);

      commands.openLogSourceFile.mockRejectedValueOnce(new Error("staged read failed"));
      await expect(loadLogSource(
        { kind: "file", path: "C:/b/two.log" },
        { staged: { beforeRead: async () => {}, accept: () => true } },
      )).rejects.toThrow("staged read failed");
      pendingBatch.resolve([{ ...current, firewallSessionId: "discarded-reread" }]);
      await expect(opening).resolves.toBeNull();

      const retained = useLogStore.getState();
      expect(retained.openFilePath).toBe(currentPath);
      expect(retained.entries).toBe(priorEntries);
      expect(retained.firewallSources[currentPath]).toMatchObject({
        sessionId: current.firewallSessionId, watchEpoch: 1, active: false,
      });
      const notice = [retained.sourceStatus.message, retained.sourceStatus.detail].join(" ");
      expect(notice).toContain(sourceEntries[0].name);
      expect(notice).toMatch(/live updates stopped/i);
    });

    it("reports an error when none of the requested files could be read", async () => {
      commands.parseFilesBatch.mockResolvedValueOnce([]);
      await openBatch();

      expect(commands.parseFilesBatch).toHaveBeenCalledWith(paths, expect.any(Number), 0);
      expect(useLogStore.getState()).toMatchObject({
        isLoading: false,
        folderLoadProgress: null,
        sourceStatus: { kind: "error", message: expect.stringMatching(/\S/) },
      });
    });

    it("retains a successfully parsed empty file when its sibling cannot be read", async () => {
      commands.parseFilesBatch.mockResolvedValueOnce([{ ...parseResult, filePath: paths[0] }]);
      await openBatch();

      expect(useLogStore.getState()).toMatchObject({
        isLoading: false,
        folderLoadProgress: null,
        aggregateFiles: [{ filePath: paths[0] }],
        sourceStatus: { kind: "loaded" },
      });
    });
  });

  it("shows the multi-file batch error after parsing rejects", async () => {
    commands.parseFilesBatch.mockRejectedValueOnce(new Error("batch failed"));
    await expect(loadFilesAsLogSource([
      sourceEntries[0].path,
      "C:/Windows/CCM/Logs/CIAgent.log",
    ])).rejects.toThrow("batch failed");

    expect(useLogStore.getState()).toMatchObject({
      isLoading: false,
      folderLoadProgress: null,
      sourceStatus: { kind: "error", detail: "batch failed" },
    });
  });

  it("shows the attempted source's error when a regular progressive open fails", async () => {
    useLogStore.getState().setActiveSource({ kind: "file", path: sourceEntries[0].path });
    commands.parseFilesBatch.mockRejectedValueOnce(new Error("batch failed"));

    await expect(loadLogSource(folderSource)).rejects.toThrow("batch failed");

    expect(useLogStore.getState()).toMatchObject({
      activeSource: folderSource,
      sourceEntries: [],
      folderLoadProgress: null,
      sourceStatus: { kind: "error", detail: "batch failed" },
    });
  });
  it("commits selected-file recovery before a pending watch stop can be superseded", async () => {
    const currentPath = "C:/a/one.log";
    commands.openLogSourceFile.mockResolvedValueOnce({
      ...parseResult, filePath: currentPath, ordinaryTailSeed: "accepted-current",
    });
    await loadLogSource({ kind: "file", path: currentPath });
    useLogStore.getState().beginOrdinaryWatches(new Map([[currentPath, 1]]));

    const pendingStop = deferred<void>();
    commands.stopTail.mockReturnValueOnce(pendingStop.promise);
    commands.openLogFile.mockRejectedValueOnce(new Error("selected file failed"));
    const recovery = loadLogSource(folderSource, { selectedFilePath: sourceEntries[0].path });
    const expectRecovered = () => {
      const state = useLogStore.getState();
      expect.soft(state.activeSource).toEqual(folderSource);
      expect.soft(state.sourceEntries).toEqual(sourceEntries);
      expect.soft(state.sourceStatus.kind).toBe("awaiting-file-selection");
      expect.soft(state.openFilePath).not.toBe(currentPath);
      expect.soft(state.ordinaryWatchEpochs.has(currentPath)).toBe(false);
    };
    try {
      await vi.waitFor(() => expect(commands.stopTail).toHaveBeenCalledWith(currentPath, 1));
      expectRecovered();
      commands.openLogSourceFile.mockRejectedValueOnce(new Error("staged read failed"));
      await expect(loadLogSource(
        { kind: "file", path: "C:/b/two.log" },
        { staged: { beforeRead: async () => {}, accept: () => true } },
      )).rejects.toThrow("staged read failed");
      expectRecovered();
    } finally {
      pendingStop.resolve();
      await recovery;
    }
    expectRecovered();
  });

  it("returns null when selected-file recovery becomes stale", async () => {
    const selectedPath = sourceEntries[0].path;
    const currentPath = "C:/Windows/CCM/Logs/Current.log";
    const pendingOpenLogFile = deferred<ParseResult>();
    commands.openLogFile.mockReturnValueOnce(pendingOpenLogFile.promise);
    const staleLoad = loadLogSource(folderSource, {
      selectedFilePath: selectedPath,
    });
    await vi.waitFor(() => {
      expect(commands.openLogFile).toHaveBeenCalledWith(selectedPath);
    });

    commands.openLogSourceFile.mockResolvedValueOnce({
      ...parseResult,
      filePath: currentPath,
    });
    await loadLogSource({ kind: "file", path: currentPath });
    pendingOpenLogFile.reject(new Error("selected file failed"));

    await expect(staleLoad).resolves.toBeNull();
  });

  it("ignores a path probe superseded by a newer source load", async () => {
    useLogStore.setState({
      folderLoadProgress: 0.5,
      folderLoadRequestId: 123,
    });
    const pathKind = deferred<"file" | "folder" | "unknown">();
    commands.inspectPathKind.mockReturnValueOnce(pathKind.promise);
    const stalePathLoad = loadPathAsLogSource(
      "C:/Windows/CCM/Logs/Stale.log",
    );
    expect(useLogStore.getState().folderLoadProgress).toBeNull();
    expect(useLogStore.getState().folderLoadRequestId).toBeNull();
    await vi.waitFor(() => {
      expect(commands.inspectPathKind).toHaveBeenCalledWith(
        "C:/Windows/CCM/Logs/Stale.log",
      );
    });

    commands.openLogSourceFile.mockResolvedValueOnce({
      ...parseResult,
      filePath: "C:/Windows/CCM/Logs/Current.log",
    });
    await loadLogSource({
      kind: "file",
      path: "C:/Windows/CCM/Logs/Current.log",
    });

    pathKind.resolve("file");

    await expect(stalePathLoad).resolves.toBeNull();
    expect(commands.openLogSourceFile).toHaveBeenCalledTimes(1);
  });

  it.each(["selected folder file", "single file"] as const)(
    "preserves the active bundle when a failed staged add interrupts an ordinary %s read",
    async (kind) => {
      const metadata = evidenceBundleMetadata();
      if (metadata.evidenceRoot !== "C:/Evidence") {
        throw new Error("Expected the active bundle fixture to be rooted at C:/Evidence");
      }
      const active: LogSource = { kind: "folder", path: metadata.evidenceRoot };
      const activePath = "C:/Evidence/evidence/ime.log";
      const listing = [{ ...sourceEntries[0], name: "ime.log", path: activePath }];
      const rows = [makeEntry(1, activePath, "initial line")];
      commands.listLogSourceFolder.mockResolvedValueOnce({
        sourceKind: "folder",
        source: active,
        entries: listing,
        bundleMetadata: metadata,
      });
      commands.openLogFile.mockResolvedValueOnce({
        ...parseResult, filePath: activePath, entries: rows, totalLines: 1,
      });
      await loadLogSource(active, { selectedFilePath: activePath });
      const activeFile = {
        activeSource: active,
        openFilePath: activePath,
        selectedSourceFilePath: activePath,
        sourceOpenMode: "single-file",
        sourceEntries: listing,
        bundleMetadata: metadata,
        entries: rows,
      };
      const before = useLogStore.getState();
      expect(before).toMatchObject({ ...activeFile, sourceStatus: { kind: "loaded" } });

      const pending = deferred<ParseResult>();
      const targetPath = sourceEntries[0].path;
      const target: LogSource = { kind: "file", path: targetPath };
      const selected = kind === "selected folder file";
      const read = selected ? commands.openLogFile : commands.openLogSourceFile;
      read.mockReturnValueOnce(pending.promise);
      const opening = selected
        ? loadLogSource(folderSource, { selectedFilePath: targetPath })
        : loadLogSource(target);
      await vi.waitFor(() => expect(read).toHaveBeenCalledWith(selected ? targetPath : target));
      const duringRead = useLogStore.getState();

      commands.openLogSourceFile.mockRejectedValueOnce(new Error("staged read failed"));
      await expect(loadLogSource(
        { kind: "file", path: "C:/b/two.log" },
        { staged: { beforeRead: async () => {}, accept: () => true } },
      )).rejects.toThrow("staged read failed");
      const afterFailure = useLogStore.getState();

      pending.resolve({ ...parseResult, filePath: targetPath });
      await expect(opening).resolves.toBeNull();
      expect.soft(duringRead).toMatchObject(activeFile);
      for (const state of [afterFailure, useLogStore.getState()]) {
        expect.soft(state).toMatchObject({
          ...activeFile,
          sourceStatus: before.sourceStatus,
          isLoading: false,
          folderLoadProgress: null,
          folderLoadRequestId: null,
        });
      }
    },
  );

  it("keeps the active file when a failed staged add interrupts an ordinary folder parse", async () => {
    const activePath = "C:/a/one.log";
    const active: LogSource = { kind: "file", path: activePath };
    commands.openLogSourceFile.mockResolvedValueOnce({
      ...parseResult,
      filePath: activePath,
      entries: [{ ...makeEntry(0, activePath, "initial line"), lineNumber: 1 }],
      totalLines: 1,
    });
    await loadLogSource(active);
    const before = useLogStore.getState();
    expect(before.entries).toHaveLength(1);
    expect(before.sourceStatus).toMatchObject({ kind: "loaded" });

    const pendingBatch = deferred<ParseResult[]>();
    commands.parseFilesBatch.mockReturnValueOnce(pendingBatch.promise);
    const folderLoad = loadLogSource(folderSource);
    await vi.waitFor(() => {
      expect(commands.parseFilesBatch).toHaveBeenCalledWith(
        [sourceEntries[0].path], expect.any(Number), 0,
      );
    });
    const duringParse = useLogStore.getState();

    commands.openLogSourceFile.mockRejectedValueOnce(new Error("staged read failed"));
    await expect(loadLogSource(
      { kind: "file", path: "C:/b/two.log" },
      { staged: { beforeRead: async () => {}, accept: () => true } },
    )).rejects.toThrow("staged read failed");
    const afterFailure = useLogStore.getState();

    pendingBatch.resolve([{ ...parseResult, filePath: sourceEntries[0].path }]);
    await expect(folderLoad).resolves.toBeNull();

    const activeFile = {
      activeSource: active,
      openFilePath: activePath,
      selectedSourceFilePath: activePath,
      sourceEntries: before.sourceEntries,
      entries: before.entries,
    };
    expect.soft(duringParse).toMatchObject(activeFile);
    for (const state of [afterFailure, useLogStore.getState()]) {
      expect.soft(state).toMatchObject({
        ...activeFile,
        sourceStatus: before.sourceStatus,
        isLoading: false,
        folderLoadProgress: null,
        folderLoadRequestId: null,
      });
    }
  });

  it("returns null when a progressive folder load is superseded", async () => {
    const pendingBatch = deferred<ParseResult[]>();
    commands.parseFilesBatch.mockReturnValueOnce(pendingBatch.promise);

    const staleFolderLoad = loadLogSource(folderSource);
    await vi.waitFor(() => {
      expect(commands.parseFilesBatch).toHaveBeenCalledWith(
        [sourceEntries[0].path],
        expect.any(Number),
        expect.any(Number),
      );
    });

    commands.openLogSourceFile.mockResolvedValueOnce({
      ...parseResult,
      filePath: "C:/Windows/CCM/Logs/Current.log",
    });
    await loadLogSource({
      kind: "file",
      path: "C:/Windows/CCM/Logs/Current.log",
    });

    pendingBatch.resolve([]);
    await expect(staleFolderLoad).resolves.toBeNull();
  });

  it("carries the folder listing's child errors on the result of a folder load", async () => {
    // The store keeps nothing of them, and a caller that reports coverage needs them.
    const childErrors: PathDiagnostic[] = [
      { path: folderSource.path, kind: "limitReached", reason: "folder listing reached the 4096-entry limit" },
      { path: "C:/Windows/CCM/Logs/locked", kind: "other", reason: "entry is not readable" },
    ];
    commands.listLogSourceFolder.mockResolvedValue({
      sourceKind: "folder",
      source: folderSource,
      entries: sourceEntries,
      childErrors,
      bundleMetadata: null,
    });
    commands.parseFilesBatch.mockResolvedValue([]);

    const result = await loadLogSource(folderSource);

    expect(result?.childErrors).toEqual(childErrors);
  });

  it("leaves the loading flag false when a cached file takes over from a folder load", async () => {
    // The sidebar's click: loadSelectedLogFile with no generation of its own, so it claims one
    // and supersedes the folder load. That load's finally clears the flag only while it is still
    // current, so the cache hit has to leave it false itself.
    const cachedPath = sourceEntries[0].path;
    setCachedTabSnapshot(cachedPath, snapshotFor(cachedPath, "cached line"));
    const pendingBatch = deferred<ParseResult[]>();
    commands.parseFilesBatch.mockReturnValueOnce(pendingBatch.promise);

    const staleFolderLoad = loadLogSource(folderSource);
    await vi.waitFor(() => expect(commands.parseFilesBatch).toHaveBeenCalled());
    expect(useLogStore.getState().isLoading).toBe(true);

    await loadSelectedLogFile(cachedPath, folderSource);

    expect(useLogStore.getState().isLoading).toBe(false);
    expect(useLogStore.getState().entries[0]?.message).toBe("cached line");
    const afterTakeover = {
      entries: useLogStore.getState().entries,
      activeSource: useLogStore.getState().activeSource,
      sourceOpenMode: useLogStore.getState().sourceOpenMode,
    };

    // The superseded load finishes with a parse of its own and writes none of it: not the
    // entries, not the source, not the mode, and it does not touch the flag.
    pendingBatch.resolve([
      {
        ...parseResult,
        filePath: cachedPath,
        entries: [makeEntry(7, cachedPath, "stale folder line")],
      },
    ]);
    await expect(staleFolderLoad).resolves.toBeNull();

    expect(useLogStore.getState().isLoading).toBe(false);
    expect(useLogStore.getState().entries).toBe(afterTakeover.entries);
    expect(useLogStore.getState().activeSource).toBe(afterTakeover.activeSource);
    expect(useLogStore.getState().sourceOpenMode).toBe(afterTakeover.sourceOpenMode);
  });

  it("leaves the loading flag false when a cached file takes over from a multi-file load", async () => {
    const cachedPath = sourceEntries[0].path;
    setCachedTabSnapshot(cachedPath, snapshotFor(cachedPath, "cached line"));
    const pendingBatch = deferred<ParseResult[]>();
    commands.parseFilesBatch.mockReturnValueOnce(pendingBatch.promise);

    const staleLoad = loadFilesAsLogSource(["C:/a/one.log", "C:/b/two.log"]);
    await vi.waitFor(() => expect(commands.parseFilesBatch).toHaveBeenCalled());
    expect(useLogStore.getState().isLoading).toBe(true);

    await loadSelectedLogFile(cachedPath, folderSource);
    expect(useLogStore.getState().isLoading).toBe(false);

    pendingBatch.resolve([]);
    await expect(staleLoad).resolves.toBeNull();
    expect(useLogStore.getState().isLoading).toBe(false);
    expect(useLogStore.getState().entries[0]?.message).toBe("cached line");
  });

  it("falls back to the folder lane after a current file load fails", async () => {
    commands.inspectPathKind.mockResolvedValue("file");
    commands.openLogSourceFile.mockRejectedValueOnce(new Error("is a directory"));
    commands.parseFilesBatch.mockResolvedValueOnce([]);

    const result = await loadPathAsLogSource("C:/Windows/CCM/Logs");

    expect(result?.source).toEqual(folderSource);
    expect(commands.listLogSourceFolder).toHaveBeenCalledWith(folderSource);
  });

  it.each(["folder", "multi-file"] as const)("keeps initial source ordinals in a %s view", async (mode) => {
    const fileA = "C:/Windows/CCM/Logs/AppEnforce.log";
    const fileB = "C:/Windows/CCM/Logs/CIAgent.log";
    const paths = [fileA, fileB];
    commands.parseFilesBatch.mockResolvedValueOnce(paths.map(filePath => ({
      ...parseResult,
      filePath,
      ordinaryTailSeed: filePath,
      entries: [{ ...makeEntry(0, filePath, "initial line"), lineNumber: 1 }],
      totalLines: 1,
    })));
    commands.listLogSourceFolder.mockResolvedValueOnce({
      sourceKind: "folder",
      source: folderSource,
      entries: paths.map(path => ({ ...folderEntries[0], path })),
    });

    if (mode === "folder") await loadLogSource(folderSource);
    else await loadFilesAsLogSource(paths);
    useLogStore.getState().appendAggregateEntries(fileB, [
      { ...makeEntry(3, fileB, "tailed line"), lineNumber: 2, sourceRecordId: 1 },
    ]);

    expect(useLogStore.getState().entries).toMatchObject([
      { filePath: fileA, id: 0, sourceRecordId: 0 },
      { filePath: fileB, id: 1, sourceRecordId: 0 },
      { filePath: fileB, id: 2, sourceRecordId: 1 },
    ]);
  });

  it("carries each file's modified time into the source entries", async () => {
    const rows: ParseResult[] = [
      {
        ...parseResult,
        filePath: "C:/Windows/CCM/Logs/AppEnforce.log",
        modifiedUnixMs: 1_700_000_000_000,
      },
      {
        ...parseResult,
        filePath: "C:/Windows/CCM/Logs/CIAgent.log",
        modifiedUnixMs: null,
      },
      {
        ...parseResult,
        filePath: "C:/Windows/CCM/Logs/Epoch.log",
        modifiedUnixMs: 0,
      },
    ];
    commands.parseFilesBatch.mockResolvedValueOnce(rows);

    await loadFilesAsLogSource(rows.map((row) => row.filePath));

    expect(
      useLogStore.getState().sourceEntries.map((entry) => entry.modifiedUnixMs),
    ).toEqual([1_700_000_000_000, null, 0]);
  });

  it("clears prior progress before starting a multi-file load", async () => {
    const stopTailRequest = deferred<void>();
    const currentPath = "C:/Windows/CCM/Logs/Current.log";
    useLogStore.setState({
      openFilePath: currentPath,
      folderLoadProgress: 0.5,
    });
    const epoch = 1;
    useLogStore.getState().beginOrdinaryWatches(new Map([[currentPath, epoch]]));
    commands.stopTail.mockReturnValueOnce(stopTailRequest.promise);
    commands.parseFilesBatch.mockResolvedValueOnce([]);

    const pendingLoad = loadFilesAsLogSource([
      "C:/Windows/CCM/Logs/AppEnforce.log",
      "C:/Windows/CCM/Logs/CIAgent.log",
    ]);
    await vi.waitFor(() => {
      expect(commands.stopTail).toHaveBeenCalledWith(currentPath, epoch);
    });

    expect(useLogStore.getState().folderLoadProgress).toBeNull();

    stopTailRequest.resolve();
    await pendingLoad;
  });
  it("returns false when a multi-file load is superseded", async () => {
    const pendingBatch = deferred<ParseResult[]>();
    const currentPath = "C:/Windows/CCM/Logs/Current.log";
    commands.parseFilesBatch.mockReturnValueOnce(pendingBatch.promise);

    const staleLoad = loadFilesAsLogSource([
      "C:/Windows/CCM/Logs/AppEnforce.log",
      "C:/Windows/CCM/Logs/CIAgent.log",
    ]);
    await vi.waitFor(() => {
      expect(commands.parseFilesBatch).toHaveBeenCalled();
    });

    commands.openLogSourceFile.mockResolvedValueOnce({
      ...parseResult,
      filePath: currentPath,
    });
    await loadLogSource({ kind: "file", path: currentPath });

    pendingBatch.resolve([]);
    await expect(staleLoad).resolves.toBeNull();
  });

  it("keeps the live watch when tab switches supersede a pending direct open", async () => {
    const currentPath = "C:/Windows/CCM/Logs/Current.log";
    const pendingPath = "C:/Windows/CCM/Logs/Pending.log";
    const uncachedPath = "C:/Windows/CCM/Logs/Uncached.log";
    commands.openLogSourceFile.mockResolvedValueOnce({
      ...parseResult, filePath: currentPath, ordinaryTailSeed: "accepted-current",
    });
    await loadLogSource({ kind: "file", path: currentPath });
    useLogStore.getState().beginOrdinaryWatches(new Map([[currentPath, 1]]));
    useLogStore.getState().appendEntries([makeEntry(1, currentPath, "live row")]);
    commands.stopTail.mockClear();

    const pendingOpen = deferred<ParseResult>();
    commands.openLogSourceFile.mockClear().mockReturnValueOnce(pendingOpen.promise);
    const opening = loadLogSource({ kind: "file", path: pendingPath });
    await vi.waitFor(() => expect(commands.openLogSourceFile).toHaveBeenCalled());

    const pendingTab = deferred<ParseResult>();
    commands.openLogFile.mockReturnValueOnce(pendingTab.promise);
    const switching = switchToTab(uncachedPath, null);
    await vi.waitFor(() => expect(commands.openLogFile).toHaveBeenCalledWith(uncachedPath));
    await switchToTab(currentPath, null);
    pendingOpen.resolve({ ...parseResult, filePath: pendingPath });
    pendingTab.resolve({ ...parseResult, filePath: uncachedPath });
    await expect(opening).resolves.toBeNull();
    await switching;

    expect(useLogStore.getState().openFilePath).toBe(currentPath);
    const entries = useLogStore.getState().entries;
    expect(entries[entries.length - 1]?.message).toBe("live row");
    expect(useLogStore.getState().ordinaryWatchEpochs.get(currentPath)).toBe(1);
    expect(commands.stopTail).not.toHaveBeenCalled();
  });
});

describe("firewall source ownership ingestion", () => {
  beforeEach(() => {
    vi.resetAllMocks(); useLogStore.getState().clear(); useUiStore.getState().clearTabs(); clearAllTabSnapshots();
    commands.stopTail.mockResolvedValue(undefined);
  });
  it.each(["direct", "uncached selection"] as const)(
    "stops the old Firewall watch and reports an interrupted same-path %s reread",
    async (mode) => {
      const current = firewallSnapshot("/synthetic/a.log");
      const path = current.filePath;
      const source = { kind: "file", path } as const;
      commands.openLogSourceFile.mockResolvedValueOnce(current);
      await loadLogSource(source);
      const prior = useLogStore.getState();
      const control = prior.beginFirewallWatch(path, 1);
      expect(control).toBeDefined();
      if (mode === "uncached selection") clearAllTabSnapshots();

      const nativeRead = mode === "direct" ? commands.openLogSourceFile : commands.openLogFile;
      const stop = deferred<void>();
      const read = deferred<ParseResult>();
      commands.stopTail.mockClear().mockReturnValueOnce(stop.promise);
      nativeRead.mockClear().mockReturnValueOnce(read.promise);
      const opening = mode === "direct"
        ? loadLogSource(source)
        : loadSelectedLogFile(path, { kind: "folder", path: "/synthetic" });
      await vi.waitFor(() => expect(commands.stopTail.mock.calls.length + nativeRead.mock.calls.length).toBeGreaterThan(0));
      expect.soft(commands.stopTail.mock.calls).toEqual([[path, control]]);
      expect.soft(nativeRead).not.toHaveBeenCalled();
      stop.resolve();
      await vi.waitFor(() => expect(nativeRead).toHaveBeenCalledTimes(1));
      expect.soft(useLogStore.getState().firewallSources[path]?.active).toBe(false);

      commands.openLogSourceFile.mockRejectedValueOnce(new Error("staged read failed"));
      await expect(loadLogSource(
        { kind: "file", path: "/other/b.log" },
        { staged: { beforeRead: async () => {}, accept: () => true } },
      )).rejects.toThrow("staged read failed");
      read.resolve({ ...current, firewallSessionId: "discarded-reread" });
      await expect(opening).resolves.toBeNull();

      const retained = useLogStore.getState();
      expect(retained.openFilePath).toBe(path);
      expect(retained.entries).toBe(prior.entries);
      expect.soft(retained.firewallSources[path]).toMatchObject({
        sessionId: current.firewallSessionId, watchEpoch: 1, active: false,
      });
      const notice = [retained.sourceStatus.message, retained.sourceStatus.detail].join(" ");
      expect(notice).toContain("a.log");
      expect(notice).toMatch(/live updates stopped/i);
    },
  );

  it("installs the native session for a single file and stops that session on navigation", async () => {
    const snapshot = firewallSnapshot();
    commands.openLogSourceFile.mockResolvedValueOnce(snapshot);
    await loadLogSource({ kind: "file", path: snapshot.filePath });
    expect(useLogStore.getState().firewallSources[snapshot.filePath]?.sessionId).toBe(snapshot.firewallSessionId);
    const token = useLogStore.getState().beginFirewallWatch(snapshot.filePath, 1);
    const next = "/synthetic/ordinary.log";
    commands.openLogSourceFile.mockResolvedValueOnce({ ...parseResult, filePath: next });
    await loadLogSource({ kind: "file", path: next });
    expect(commands.stopTail).toHaveBeenCalledWith(snapshot.filePath, token);
  });
  it.each([0, 1])("retains both stopped Firewall names when stale batch %i finishes first", async (first) => {
    const sources = [firewallSnapshot("/synthetic/a.log"), firewallSnapshot("/synthetic/b.log")];
    commands.parseFilesBatch.mockResolvedValueOnce(sources);
    await loadFilesAsLogSource(sources.map((source) => source.filePath));
    const prior = useLogStore.getState();
    const controls = sources.map(({ filePath }) => prior.beginFirewallWatch(filePath, 1));
    controls.forEach((control) => expect(control).toBeDefined());
    commands.parseFilesBatch.mockClear();
    commands.stopTail.mockClear();

    const pending = [deferred<ParseResult[]>(), deferred<ParseResult[]>()];
    const openings = [];
    for (const [index, source] of sources.entries()) {
      commands.parseFilesBatch.mockReturnValueOnce(pending[index].promise);
      openings.push(loadFilesAsLogSource([source.filePath, `/other/${index}.log`]));
      await vi.waitFor(() => expect(commands.parseFilesBatch).toHaveBeenCalledTimes(index + 1));
    }
    expect(commands.stopTail.mock.calls).toEqual(sources.map(({ filePath }, i) => [filePath, controls[i]]));

    commands.openLogSourceFile.mockRejectedValueOnce(new Error("staged read failed"));
    await expect(loadLogSource(
      { kind: "file", path: "/other/failed.log" },
      { staged: { beforeRead: async () => {}, accept: () => true } },
    )).rejects.toThrow("staged read failed");
    for (const index of [first, 1 - first]) {
      pending[index].resolve([{ ...sources[index], firewallSessionId: `discarded-${index}` }]);
      await expect(openings[index]).resolves.toBeNull();
    }

    const retained = useLogStore.getState();
    expect(retained.sourceOpenMode).toBe("aggregate-folder");
    expect(retained.entries).toBe(prior.entries);
    for (const source of sources) {
      expect(retained.firewallSources[source.filePath]).toMatchObject({
        sessionId: source.firewallSessionId, watchEpoch: 1, active: false,
      });
    }
    const notice = [retained.sourceStatus.message, retained.sourceStatus.detail].join(" ");
    expect(notice).toMatch(/live updates stopped/i);
    expect(notice).toContain("a.log");
    expect(notice).toContain("b.log");
  });

  it("captures native source IDs before assigning aggregate display IDs", async () => {
    const sources = [firewallSnapshot("/synthetic/a.log"), firewallSnapshot("/synthetic/b.log")];
    commands.parseFilesBatch.mockResolvedValueOnce(sources);
    await loadFilesAsLogSource(sources.map(s => s.filePath));
    expect(useLogStore.getState().entries.map(e => e.id)).toEqual([0, 1]);
    for (const source of sources) {
      expect(useLogStore.getState().firewallSources[source.filePath]?.sourceIds[4]).toBe(0);
    }
  });
  it("reopens a tailed aggregate Firewall file in source line order", async () => {
    const source = firewallSnapshot("/synthetic/a.log");
    const other = firewallSnapshot("/synthetic/b.log");
    commands.parseFilesBatch.mockResolvedValueOnce([source, other]);
    await expect(loadFilesAsLogSource([source.filePath, other.filePath])).resolves.toMatchObject({
      files: [source, other],
    });

    const state = useLogStore.getState();
    const untouched = state.entries.find((entry) => entry.filePath === other.filePath);
    const firewallControl = state.beginFirewallWatch(source.filePath, 1);
    expect(firewallControl).toBeDefined();
    state.applyFirewallTail(firewallPayload({
      filePath: source.filePath,
      firewallControl,
      observedThroughLine: 5,
      firewallCoverage: source.firewallCoverage ?? undefined,
      entries: [firewallEntry({
        filePath: source.filePath,
        id: 1,
        lineNumber: 5,
        timestamp: Date.UTC(2042, 3, 5, 6, 7, 9),
      })],
    }));

    const aggregate = useLogStore.getState();
    expect(aggregate.sourceOpenMode).toBe("aggregate-folder");
    expect(aggregate.entries.map(({ filePath, lineNumber }) => [filePath, lineNumber])).toEqual([
      [source.filePath, 5],
      [source.filePath, 4],
      [other.filePath, 4],
    ]);
    expect(aggregate.entries[2]).toBe(untouched);

    await loadSelectedLogFile(source.filePath, { kind: "folder", path: "/synthetic" });

    const reopened = useLogStore.getState();
    expect(reopened.sourceOpenMode).toBe("single-file");
    expect(reopened.entries.map(({ lineNumber, id }) => [lineNumber, id])).toEqual([[4, 0], [5, 1]]);
    expect(reopened.entries[0].timestamp).toBeNull();
    expect(reopened.totalLines).toBe(5);
    expect(commands.openLogSourceFile).not.toHaveBeenCalled();
  });
  it("installs independent sessions for folder batch loading", async () => {
    const sources = [firewallSnapshot("/synthetic/a.log"), firewallSnapshot("/synthetic/b.log")];
    commands.listLogSourceFolder.mockResolvedValueOnce({ sourceKind: "folder", source: { kind: "folder", path: "/synthetic" },
      entries: sources.map(s => ({ name: s.filePath.split("/").pop(), path: s.filePath, isDir: false, sizeBytes: 256, modifiedUnixMs: null })) });
    commands.parseFilesBatch.mockResolvedValueOnce(sources);
    await loadLogSource({ kind: "folder", path: "/synthetic" });
    expect(Object.keys(useLogStore.getState().firewallSources).sort()).toEqual(sources.map(s => s.filePath));
  });
});
