import {
  getKnownLogSources,
  inspectPathKind,
  listLogSourceFolder,
  openLogFile,
  openLogSourceFile,
  parseFilesBatch,
  parseRegistryFile,
  stopTail,
} from "./commands";
import { getTailSourceOpenMode, useLogStore, setCachedTabSnapshot, getCachedTabSnapshot } from "../stores/log-store";
import { clearCachedTabSnapshot, type TabEntrySnapshot } from "./tab-snapshot-cache";
import { sameFirewallControl } from "../stores/firewall-state";
import { normalizeLogPath } from "../workspaces/event-log/unified-timeline";
import { getColumnsForParser, getColumnsForAggregate } from "./column-config";
import { getBaseName } from "./file-paths";
import { offerElevationForSourceFailure } from "./elevation-recovery";
import {
  readAccessDenied,
  type AccessDeniedClassification,
} from "./source-error";
import { useUiStore, type TabFileKind, type TabSourceContext } from "../stores/ui-store";
import { MULTI_FILE_OPEN_TRIGGER } from "./log-load-triggers";
import { useFilterStore } from "../stores/filter-store";
import type {
  AggregateSourceFile,
  FolderEntry,
  FolderListingResult,
  KnownSourceMetadata,
  LogEntry,
  LogSource,
  ParseResult,
  PathDiagnostic,
} from "../types/log";
import type { RegistryParseResult } from "../types/registry";

function buildTabSourceContext(source: LogSource): TabSourceContext {
  return {
    sourceKind: source.kind,
    sourcePath:
      source.kind === "file"
        ? null
        : source.kind === "folder"
          ? source.path
          : source.defaultPath,
    source,
  };
}

export interface LoadLogSourceOptions {
  selectedFilePath?: string | null;
  /** Stage a whole-source open and replace the active source only when accepted. */
  staged?: {
    skipFolderFile?: (path: string) => boolean;
    beforeRead: (paths: readonly string[]) => Promise<void>;
    accept: (source: LogSource, files: readonly ParseResult[]) => boolean;
  };
}

export interface LoadPathAsLogSourceOptions extends LoadLogSourceOptions {
  preferFolder?: boolean;
  fallbackToFolder?: boolean;
}

export interface LoadLogSourceResult {
  source: LogSource;
  entries: FolderEntry[];
  selectedFilePath: string | null;
  parseResult: ParseResult | null;
  /**
   * What a folder listing could not include: entries that were unreadable or unsafe, and the
   * listing's own limits. Only the folder lanes set it; a caller that reports coverage reads it
   * here because the store keeps nothing of it.
   */
  childErrors?: PathDiagnostic[];
  folderRead?: { files: ParseResult[]; isEvidenceBundle: boolean };
}

interface LogSourceBatchResult {
  source: LogSource;
  files: ParseResult[];
}

const KNOWN_SOURCE_BY_PRESET_MENU_ID: Record<string, string> = {
  "preset.windows.ime": "windows-intune-ime-logs",
};

const KNOWN_SOURCE_BY_MENU_ID: Record<string, string> = {};
let tabSwitchGeneration = 0;

function isCurrentTabSwitch(generation: number): boolean {
  return generation === tabSwitchGeneration;
}

/** Observe later activations without superseding an in-flight load while a dialog is open. */
export function captureLogSourceGeneration(): () => boolean {
  const generation = tabSwitchGeneration;
  return () => isCurrentTabSwitch(generation);
}

export interface KnownSourceCatalogActionIds {
  sourceId?: string | null;
  presetMenuId?: string | null;
  menuId?: string | null;
}


/**
 * Sort a source failure into the category the status line reports.
 *
 * Exported for tests: the split between "missing" and "error" is the whole
 * point of the Access Denied work, and it is far easier to pin here than
 * through a full source load.
 */
export function classifySourceError(error: unknown): {
  kind: "missing" | "error";
  message: string;
  accessDenied: AccessDeniedClassification | null;
} {
  // A backend verdict wins outright. It comes from the OS error kind/code, so
  // unlike the text match below it stays correct on a localized Windows install.
  const accessDenied = readAccessDenied(error);
  if (accessDenied) {
    // "error", not "missing": the source exists, we are simply not allowed to
    // read it, and telling the user it is missing sends them looking for the
    // wrong problem.
    return { kind: "error", message: accessDenied.message, accessDenied };
  }

  const message = error instanceof Error ? error.message : String(error);

  // Fallback for failures that never reached the classifier. Only genuine
  // not-found wording counts as missing.
  // The error codes are anchored: unanchored, "os error 2" also matches
  // "os error 21" (is-a-directory) and "os error 32" (sharing violation),
  // neither of which means the source is gone.
  if (
    /not found|cannot find|no such file|os error 2\b|os error 3\b/i.test(message)
  ) {
    return {
      kind: "missing",
      message,
      accessDenied: null,
    };
  }

  // Everything else, including permission wording with no structured verdict,
  // is a generic error. Calling a permission refusal "missing" is the exact
  // misclassification this work exists to remove: it sends the user looking for
  // a file that is sitting right where they left it. It still carries no
  // verdict, so it never offers elevation off localized message text either.
  return {
    kind: "error",
    message,
    accessDenied: null,
  };
}

export function getLogSourcePath(source: LogSource): string {
  if (source.kind === "known") {
    return source.defaultPath;
  }

  return source.path;
}

async function stopCurrentTailIfNeeded(
  nextFilePath: string | null,
  state = useLogStore.getState(),
): Promise<void> {
  const mode = getTailSourceOpenMode(state);
  const currentWatches = mode === "aggregate-folder"
    ? state.aggregateFiles.map(file => ({
      path: file.filePath, expectsOrdinary: file.ordinaryTailSeed !== undefined,
    }))
    : mode === "merged"
      ? Object.keys(state.mergedTabState?.sourceTails ?? {}).map(path => ({ path, expectsOrdinary: true }))
      : state.openFilePath
        ? [{ path: state.openFilePath, expectsOrdinary: state.ordinaryTailSeed !== undefined }]
        : [];

  if (currentWatches.length === 0) {
    return;
  }

  if (nextFilePath && currentWatches.length === 1 && currentWatches[0].path === nextFilePath) {
    return;
  }

  const ordinaryWatches = new Map<string, number>();
  for (const { path } of currentWatches) {
    const epoch = state.ordinaryWatchEpochs.get(path);
    if (epoch !== undefined) ordinaryWatches.set(path, epoch);
  }
  state.endOrdinaryWatches(ordinaryWatches);

  await Promise.all(
    currentWatches.map(({ path: currentPath, expectsOrdinary }) => {
      const owner = expectsOrdinary ? undefined : state.firewallSources[currentPath];
      const control = ordinaryWatches.get(currentPath) ?? (owner?.active
        ? { sourceSessionId: owner.sessionId, watchEpoch: owner.watchEpoch }
        : undefined);
      if (control === undefined) return;
      if (typeof control !== "number") state.endFirewallWatch(currentPath, control);
      return stopTail(currentPath, control).catch((error) => {
        console.warn("[log-source] failed to stop current tail", {
          currentPath,
          error,
        });
      });
    })
  );
}

function installSelectedSource(source: LogSource, listing?: FolderListingResult): void {
  const state = useLogStore.getState();
  state.setActiveSource(source);
  // Activation can synchronously reenter switchToTab. Finish the sidebar
  // context here while preserving the listing for an existing folder selection.
  if (listing || isFileTabSource(source)) {
    state.setSourceEntries(listing?.entries ?? []);
    state.setBundleMetadata(listing?.bundleMetadata ?? null);
  }
}

async function applyParseResultToStore(
  source: LogSource,
  selectedFilePath: string,
  result: ParseResult,
  switchGeneration: number,
  container?: "file" | FolderListingResult,
  keepSourceOnFailure = false,
): Promise<boolean> {
  if (!isCurrentTabSwitch(switchGeneration)) return false;
  const listing = container === "file" ? undefined : container;
  const fileName = selectedFilePath.split(/[\\/]/).pop() ?? selectedFilePath;
  const tabSourceContext = buildTabSourceContext(source);
  const activateTab = (previous: ReturnType<typeof useLogStore.getState>, fileKind: TabFileKind) => {
    // For staged adds the mounted watcher releases its captured control.
    if (container === "file" && !keepSourceOnFailure) {
      void stopCurrentTailIfNeeded(selectedFilePath, previous);
    }
    useUiStore.getState().openTab(selectedFilePath, fileName, tabSourceContext, fileKind);
  };
  // Registry files use a dedicated viewer — load structured data instead of log entries
  if (result.parserSelection?.parser === "registry") {
    if (keepSourceOnFailure && useUiStore.getState().openTabs.some(
      (tab) => tab.filePath === selectedFilePath && tab.fileKind !== "registry",
    )) return true;

    let registryData: RegistryParseResult;
    try {
      registryData = await parseRegistryFile(selectedFilePath);
    } catch (err) {
      if (!isCurrentTabSwitch(switchGeneration)) return false;
      console.error("[log-source] failed to load registry file", err);
      throw err;
    }
    const { setCachedRegistry, useRegistryStore } = await import("../stores/registry-store");
    if (!isCurrentTabSwitch(switchGeneration)) return false;
    const state = useLogStore.getState();
    if (!keepSourceOnFailure) {
      state.registerFirewallSource(result);
      installSelectedSource(source, listing);
      state.setSelectedSourceFilePath(selectedFilePath);
      state.setSourceOpenMode("single-file");
      state.setAggregateFiles([]);
      state.setEntries([]);
      state.setFormatDetected(result.formatDetected);
      state.setParserSelection(result.parserSelection);
      state.setSourceStatus({
        kind: "loaded",
        message: `Loaded ${getBaseName(selectedFilePath)}.`,
      });
    }

    setCachedTabSnapshot(selectedFilePath, {
      entries: [],
      formatDetected: result.formatDetected,
      parserSelection: result.parserSelection,
      totalLines: 0,
      byteOffset: 0,
      selectedSourceFilePath: selectedFilePath,
      sourceOpenMode: "single-file",
      activeColumns: [],
    });

    setCachedRegistry(selectedFilePath, registryData);
    if (keepSourceOnFailure) {
      useUiStore.getState().openTab(selectedFilePath, fileName, tabSourceContext, "registry", {
        activate: false,
      });
    } else {
      useRegistryStore.getState().setRegistryData(registryData);
      activateTab(state, "registry");
    }
    return true;
  }

  if (useUiStore.getState().openTabs.some(
    (tab) => tab.filePath === selectedFilePath && tab.fileKind === "registry",
  )) {
    const { clearCachedRegistry } = await import("../stores/registry-store");
    if (!isCurrentTabSwitch(switchGeneration)) return false;
    clearCachedRegistry(selectedFilePath);
  }
  const state = useLogStore.getState();
  const columns = getColumnsForParser(result.parserSelection.parser);
  state.registerFirewallSource(result);
  installSelectedSource(source, listing);
  state.setSelectedSourceFilePath(selectedFilePath);
  state.setSourceOpenMode("single-file");
  state.setAggregateFiles([]);
  state.setEntries(result.entries, result.ordinaryTailSeed);
  state.setFormatDetected(result.formatDetected);
  state.setParserSelection(result.parserSelection);
  state.setTotalLines(result.totalLines);
  state.setByteOffset(result.byteOffset);
  state.setActiveColumns(columns);
  useUiStore.getState().resetColumnWidths();
  state.selectEntry(null);
  state.setSourceStatus({
    kind: "loaded",
    message: `Loaded ${getBaseName(selectedFilePath)}.`,
  });

  // Cache the parsed snapshot so tab switches are instant (no re-parse)
  setCachedTabSnapshot(selectedFilePath, {
    entries: result.entries,
    formatDetected: result.formatDetected,
    parserSelection: result.parserSelection,
    totalLines: result.totalLines,
    ordinaryTailSeed: result.ordinaryTailSeed,
    byteOffset: result.byteOffset,
    selectedSourceFilePath: selectedFilePath,
    sourceOpenMode: "single-file",
    activeColumns: columns,
  });

  // Open (or switch to) a tab for the loaded file
  activateTab(state, "log");
  return true;
}

function clearSelectedFileState(source: LogSource, entries: FolderEntry[]): void {
  const state = useLogStore.getState();

  state.setActiveSource(source);
  state.setSourceEntries(entries);
  state.clearActiveFile();
}

export type StoppedWatches = Map<string, Parameters<typeof sameFirewallControl>[1]>;

export async function prepareFirewallReread(
  paths: readonly string[],
  stopped?: StoppedWatches,
  platform = useUiStore.getState().currentPlatform,
): Promise<void> {
  const state = useLogStore.getState();
  // Native parsing replaces the Firewall owner even when the result has no rows.
  const watchKey = (path: string) => normalizeLogPath(path, platform).replace(/\/\.(?=\/|$)/g, "");
  const requested = new Set(paths.map(watchKey));
  const results = await Promise.allSettled(Object.entries(state.firewallSources).map(async ([path, owner]) => {
    if (!requested.has(watchKey(path))) return;
    const control = { sourceSessionId: owner.sessionId, watchEpoch: owner.watchEpoch };
    if (owner.active) {
      try {
        await stopTail(path, control);
      } catch (error) {
        const reason = error instanceof Error ? error.message : String(error);
        throw new Error(`Could not stop live updates for ${getBaseName(path)} (${reason})`);
      }
    }
    state.endFirewallWatch(path, control, "reread");
    // A newer read can install its owner and cache while this stop is pending.
    const live = useLogStore.getState();
    if (!sameFirewallControl(live.firewallSources[path], control)) return;
    const mode = getTailSourceOpenMode(live);
    const displayed = mode === "aggregate-folder"
      ? live.aggregateFiles.some(file => file.filePath === path && file.firewallSessionId === owner.sessionId)
      : mode === "single-file" && live.openFilePath === path && live.ordinaryTailSeed === undefined;
    if (owner.active || displayed) stopped?.set(path, control);
    clearCachedTabSnapshot(path);
  }));
  const failedStop = results.find((result) => result.status === "rejected");
  if (failedStop) throw failedStop.reason;
}

function reportInterruptedFirewallReread(stopped: StoppedWatches): void {
  if (stopped.size === 0) return;
  const state = useLogStore.getState();
  if (state.sourceStatus.kind !== "loaded") return;
  const mode = getTailSourceOpenMode(state);
  const displayed = mode === "aggregate-folder"
    ? state.aggregateFiles.filter((file) =>
        file.firewallSessionId != null &&
        file.firewallSessionId === state.firewallSources[file.filePath]?.sessionId,
      ).map((file) => file.filePath)
    : mode === "single-file" && state.openFilePath && state.ordinaryTailSeed === undefined ? [state.openFilePath] : [];
  const affected = displayed.filter((path) => {
    const owner = state.firewallSources[path];
    return owner && !owner.active && (owner.watchEpoch > 0 || owner.displaced === true);
  });
  // Only a still-current stop may publish. Include every stopped watch in the
  // displayed source so overlapping reads cannot erase each other's notices.
  if (!affected.some((path) => {
    const control = stopped.get(path);
    return control && sameFirewallControl(state.firewallSources[path], control);
  })) return;
  const names = affected.slice(0, 3).map((path) => getBaseName(path)).join(", ");
  const more = affected.length > 3 ? ` and ${affected.length - 3} more` : "";
  state.setSourceStatus({
    ...state.sourceStatus,
    detail: `Live updates stopped for ${names}${more}. Reopen ${affected.length === 1 ? "the log" : "the affected logs"} to resume.`,
  });
}

async function cacheBatchResults(results: readonly ParseResult[], generation: number): Promise<void> {
  const registryPaths = new Set(useUiStore.getState().openTabs
    .filter((tab) => tab.fileKind === "registry").map((tab) => tab.filePath));
  const replaced = new Set(results
    .filter((result) => result.parserSelection.parser !== "registry" && registryPaths.has(result.filePath))
    .map((result) => result.filePath));
  if (replaced.size > 0) {
    const { clearCachedRegistry } = await import("../stores/registry-store");
    if (!isCurrentTabSwitch(generation)) return;
    for (const path of replaced) clearCachedRegistry(path);
  }

  const state = useLogStore.getState();
  for (const result of results) {
    state.registerFirewallSource(result);
    setCachedTabSnapshot(result.filePath, {
      entries: result.entries,
      formatDetected: result.formatDetected,
      parserSelection: result.parserSelection,
      totalLines: result.totalLines,
      ordinaryTailSeed: result.ordinaryTailSeed,
      byteOffset: result.byteOffset,
      selectedSourceFilePath: result.filePath,
      sourceOpenMode: "single-file",
      activeColumns: getColumnsForParser(result.parserSelection.parser),
    });
  }
  if (replaced.size > 0) {
    useUiStore.setState(({ openTabs }) => ({
      openTabs: openTabs.map((tab) => replaced.has(tab.filePath)
        ? { ...tab, fileKind: "log" as const }
        : tab),
    }));
  }
}

function reportUnreadableBatch(source: LogSource, listing?: FolderListingResult): void {
  const state = useLogStore.getState();
  clearSelectedFileState(source, listing?.entries ?? []);
  state.setBundleMetadata(listing?.bundleMetadata ?? null);
  state.setFolderLoadProgress(null);
  state.setSourceStatus({ kind: "error", message: "Could not read any of the requested files." });
}

/**
 * Progressive folder loader: sends ALL file paths to Rust in a single IPC call,
 * where Rayon parses them in parallel across all CPU cores. This eliminates
 * N-1 IPC round-trips and leverages true OS-thread parallelism.
 *
 * The UI shows an indeterminate progress spinner during the single IPC call,
 * then caches all results for instant tab switching.
 */
async function loadFolderProgressive(
  source: LogSource,
  listing: FolderListingResult,
  loadGeneration: number,
  staged: LoadLogSourceOptions["staged"],
  stopped: StoppedWatches,
): Promise<ParseResult[]> {
  if (!isCurrentTabSwitch(loadGeneration)) return [];
  const keepSourceOnFailure = staged !== undefined;
  const state = useLogStore.getState();
  const folderEntries = listing.entries;
  const fileEntries = folderEntries.filter((entry) => !entry.isDir && !staged?.skipFolderFile?.(entry.path));
  const folderPath = getLogSourcePath(source) ?? "folder";
  const folderName = getBaseName(folderPath);

  if (fileEntries.length === 0) {
    if (keepSourceOnFailure) return [];
    void stopCurrentTailIfNeeded(null);
    state.setActiveSource(source);
    state.setSourceEntries(folderEntries);
    state.setBundleMetadata(listing.bundleMetadata ?? null);
    state.setSelectedSourceFilePath(null);
    state.setSourceOpenMode("aggregate-folder");
    state.setAggregateFiles([]);
    state.setEntries([]);
    state.selectEntry(null);
    state.setFolderLoadProgress(null);
    state.setSourceStatus({
      kind: "empty",
      message: "Source loaded, but no files were found.",
    });
    return [];
  }

  // Show loading overlay with progress tracking
  state.setFolderLoadRequestId(loadGeneration);
  const totalFiles = fileEntries.length;
  state.setFolderLoadProgress({ current: 0, total: totalFiles, currentFile: "" });

  const startTime = performance.now();

  // Parse files in batches to avoid IPC / memory pressure crashes on large
  // evidence bundles (200+ files).  Each batch is sent as a single IPC call
  // and parsed in parallel on Rust's Rayon thread pool.
  const BATCH_SIZE = 30;
  const allResults: ParseResult[] = [];
  const paths = fileEntries.map((e) => e.path);

  const totalBatches = Math.ceil(paths.length / BATCH_SIZE);
  console.info(`[log-source] starting batched parse: ${totalFiles} files in ${totalBatches} batches of ${BATCH_SIZE}`);

  for (let offset = 0; offset < paths.length; offset += BATCH_SIZE) {
    const batchIndex = Math.floor(offset / BATCH_SIZE) + 1;
    const batch = paths.slice(offset, offset + BATCH_SIZE);

    console.info(`[log-source] batch ${batchIndex}/${totalBatches} — sending ${batch.length} files to Rust:`, batch);

    // Yield to the browser so React can paint progress updates (driven
    // by real-time "parse-progress" events from Rust) before we kick off
    // the next batch IPC call.
    await new Promise((r) => setTimeout(r, 0));
    if (!isCurrentTabSwitch(loadGeneration)) return [];

    const batchStart = performance.now();
    await (staged ? staged.beforeRead(batch) : prepareFirewallReread(batch, stopped));
    if (!isCurrentTabSwitch(loadGeneration)) return [];
    const batchResults = await parseFilesBatch(batch, loadGeneration, offset);
    if (!isCurrentTabSwitch(loadGeneration)) return [];
    const batchMs = Math.round(performance.now() - batchStart);

    console.info(`[log-source] batch ${batchIndex}/${totalBatches} — completed ${batchResults.length} files in ${batchMs} ms`);

    allResults.push(...batchResults);
  }

  const parseMs = Math.round(performance.now() - startTime);
  console.info(`[log-source] all batches complete in ${parseMs} ms — assembling aggregate view`);

  // Yield so the "Finalizing..." progress text renders before the heavy
  // in-memory assembly work below.
  await new Promise((r) => setTimeout(r, 0));
  if (!isCurrentTabSwitch(loadGeneration)) return [];

  if (staged && !staged.accept(source, allResults)) {
    state.setFolderLoadProgress(null);
    return allResults;
  }
  if (!staged) {
    void stopCurrentTailIfNeeded(null);
    if (allResults.length === 0) {
      reportUnreadableBatch(source, listing);
      return allResults;
    }
  }

  await cacheBatchResults(allResults, loadGeneration);
  if (!isCurrentTabSwitch(loadGeneration)) return [];

  // Build aggregate view — use Array.concat or indexed copy instead of
  // push(...spread) to avoid blowing the JS call stack on large entry arrays.
  const aggregateFiles: AggregateSourceFile[] = [];
  let totalLines = 0;
  let totalEntryCount = 0;

  for (const result of allResults) {
    totalLines += result.totalLines;
    totalEntryCount += result.entries.length;
    aggregateFiles.push({
      filePath: result.filePath,
      totalLines: result.totalLines,
      parseErrors: result.parseErrors,
      fileSize: result.fileSize,
      ordinaryTailSeed: result.ordinaryTailSeed,
      byteOffset: result.byteOffset,
      formatDetected: result.formatDetected,
      parserSelection: result.parserSelection,
      firewallSessionId: result.firewallSessionId,
      firewallCoverage: result.firewallCoverage,
      firewallDecoding: result.firewallDecoding,
    });
  }

  // Pre-allocate and copy with sequential IDs in one pass
  const allEntries = new Array<LogEntry>(totalEntryCount);
  let writeIndex = 0;
  for (const result of allResults) {
    for (let j = 0; j < result.entries.length; j++) {
      const entry = result.entries[j];
      allEntries[writeIndex] = {
        ...entry,
        ...(result.ordinaryTailSeed !== undefined && { sourceRecordId: entry.id }),
        id: writeIndex,
      };
      writeIndex++;
    }
  }

  if (!isCurrentTabSwitch(loadGeneration)) return [];
  // Apply the final aggregate state
  state.setActiveSource(source);
  state.setSourceEntries(folderEntries);
  state.setBundleMetadata(listing.bundleMetadata ?? null);
  state.setSelectedSourceFilePath(null);
  state.setSourceOpenMode("aggregate-folder");
  state.setAggregateFiles(aggregateFiles);
  state.setEntries(allEntries);
  state.setFormatDetected(null);
  state.setParserSelection(null);
  state.setTotalLines(totalLines);
  state.setByteOffset(0);
  // Derive aggregate columns from the union of all parsers + filePath
  const aggregateColumns = getColumnsForAggregate(
    allResults.map((r) => r.parserSelection.parser)
  );
  state.setActiveColumns(aggregateColumns);
  useUiStore.getState().resetColumnWidths();
  state.selectEntry(null);
  state.setFolderLoadProgress(null);
  state.setSourceStatus({
    kind: "loaded",
    message: `Loaded ${aggregateFiles.length} file${aggregateFiles.length === 1 ? "" : "s"} from ${folderName}.`,
    detail: `Parsed in ${parseMs} ms (parallel).`,
  });

  console.info("[log-source] batch folder load complete", {
    fileCount: aggregateFiles.length,
    totalEntries: allEntries.length,
    parseMs,
  });
  return allResults;
}
/**
 * Recover from a selected file that would not load inside a folder source.
 *
 * The folder listing itself succeeded, so this is a recovery rather than a
 * rethrow and the failure never reaches `loadLogSource`'s catch. That makes it
 * the second place an Access Denied verdict has to be honoured: dropping it here
 * reported a protected file as a generic load failure and left the user with no
 * route to elevation, which is the same misreport the folder lane exists to
 * prevent.
 */
function recoverFromSelectedFileLoadFailure(
  source: LogSource,
  listing: FolderListingResult,
  selectedFilePath: string,
  error: unknown,
  loadGeneration: number,
): LoadLogSourceResult | null {
  if (!isCurrentTabSwitch(loadGeneration)) {
    return null;
  }
  const state = useLogStore.getState();
  const { kind, message, accessDenied } = classifySourceError(error);

  console.warn("[log-source] selected source file failed to load", {
    source,
    selectedFilePath,
    error,
  });

  if (!isCurrentTabSwitch(loadGeneration)) {
    return null;
  }
  // Publish the folder as soon as its predecessor's watch is retired.
  void stopCurrentTailIfNeeded(null);
  const { entries } = listing;
  clearSelectedFileState(source, entries);
  state.setBundleMetadata(listing.bundleMetadata ?? null);

  state.setSourceStatus({
    kind: "awaiting-file-selection",
    message: accessDenied
      ? `Access to this file was denied: ${getBaseName(selectedFilePath)}.`
      : kind === "missing"
        ? `Selected file is no longer available: ${getBaseName(selectedFilePath)}.`
        : `Could not load selected file: ${getBaseName(selectedFilePath)}.`,
    detail:
      !accessDenied && kind === "missing"
        ? "The source was reloaded without that file. Select another file from the sidebar."
        : message,
  });

  if (accessDenied) {
    // The file, not the folder: elevating and reopening the folder would land
    // on the same refusal. Fire and forget, matching `loadLogSource`.
    void offerElevationForSourceFailure({
      error,
      source: { kind: "file", path: selectedFilePath },
    });
  }

  return {
    source,
    entries,
    selectedFilePath: null,
    parseResult: null,
  };
}


export interface RefreshSourceContext {
  source: LogSource;
  selectedFilePath: string | null;
}

export function getCurrentRefreshSourceContext(): RefreshSourceContext | null {
  const state = useLogStore.getState();
  const source =
    state.activeSource ??
    (state.openFilePath ? { kind: "file", path: state.openFilePath } : null);

  if (!source) {
    return null;
  }

  return {
    source,
    selectedFilePath: state.selectedSourceFilePath ?? null,
  };
}

export async function refreshCurrentLogSource(trigger: string): Promise<boolean> {
  const context = getCurrentRefreshSourceContext();

  if (!context) {
    console.info("[log-source] skipped refresh because no active source context", {
      trigger,
    });
    return false;
  }

  console.info("[log-source] refreshing active source context", {
    trigger,
    source: context.source,
    selectedFilePath: context.selectedFilePath,
  });

  const result = await loadLogSource(context.source, {
    selectedFilePath: context.selectedFilePath,
  });
  return result !== null;
}
export async function refreshKnownLogSources(): Promise<KnownSourceMetadata[]> {
  console.info("[log-source] refreshing known source metadata");

  const sources = await getKnownLogSources();
  useLogStore.getState().setKnownSources(sources);

  return sources;
}

export function resolveKnownSourceIdFromCatalogAction(
  ids: KnownSourceCatalogActionIds
): string | null {
  const explicitSourceId = ids.sourceId?.trim();

  if (explicitSourceId) {
    return explicitSourceId;
  }

  if (ids.presetMenuId) {
    const presetSourceId = KNOWN_SOURCE_BY_PRESET_MENU_ID[ids.presetMenuId];

    if (presetSourceId) {
      return presetSourceId;
    }
  }

  if (ids.menuId) {
    const menuSourceId = KNOWN_SOURCE_BY_MENU_ID[ids.menuId];

    if (menuSourceId) {
      return menuSourceId;
    }
  }

  return null;
}

export async function getKnownSourceMetadataById(
  sourceId: string
): Promise<KnownSourceMetadata | null> {
  const state = useLogStore.getState();
  const knownSources =
    state.knownSources.length > 0 ? state.knownSources : await refreshKnownLogSources();

  return knownSources.find((source) => source.id === sourceId) ?? null;
}

/**
 * Cached snapshots retain no file metadata, so their parse results report no
 * modified time. The existing sidebar listing retains its own metadata.
 * The cast covers the snapshot's nullable format and parser selection.
 */
function cachedParseResult(
  filePath: string,
  cached: TabEntrySnapshot,
  overrides: Partial<Pick<
    TabEntrySnapshot,
    "entries" | "formatDetected" | "parserSelection" | "totalLines" | "byteOffset"
  >> = {},
): ParseResult {
  return {
    entries: cached.entries,
    formatDetected: cached.formatDetected ?? null,
    parserSelection: cached.parserSelection ?? null,
    totalLines: cached.totalLines,
    parseErrors: 0,
    filePath,
    fileSize: 0,
    modifiedUnixMs: null,
    ordinaryTailSeed: cached.ordinaryTailSeed,
    byteOffset: cached.byteOffset,
    ...overrides,
  } as ParseResult;
}

function getActiveComparisonIdentity(
  state: ReturnType<typeof useLogStore.getState>,
): readonly LogEntry[] | null {
  return state.sourceOpenMode === "diff" ? state.diffState?.entriesA ?? null : null;
}

export async function loadSelectedLogFile(
  filePath: string,
  source: LogSource,
  switchGeneration?: number,
  originatingComparison = getActiveComparisonIdentity(useLogStore.getState()),
  listing?: FolderListingResult,
): Promise<ParseResult | null> {
  const loadGeneration = switchGeneration ?? ++tabSwitchGeneration;
  if (switchGeneration !== undefined && !isCurrentTabSwitch(switchGeneration)) return null;
  const state = useLogStore.getState();
  state.setFolderLoadProgress(null);
  // Check cache first — if the file was already parsed (e.g., during folder
  // batch load), skip the IPC call entirely and apply from cache.
  const cached = getCachedTabSnapshot(filePath);
  if (cached) {
    // A cache hit that claimed its own generation supersedes any load still in flight, and that
    // load's finally clears the flag only while its generation is current, so it never will. Clear
    // it here, as switchToTab does. Nothing the superseded load can still do writes entries, the
    // active source or the open mode: each write follows an isCurrentTabSwitch check.
    if (switchGeneration === undefined) state.setLoading(false);
    // Registry files from cache — load via the registry pipeline
    if (cached.parserSelection?.parser === "registry") {
      console.info("[log-source] loadSelectedLogFile registry from cache", { filePath });

      const { getCachedRegistry, setCachedRegistry, useRegistryStore } = await import("../stores/registry-store");
      if (!isCurrentTabSwitch(loadGeneration)) return null;

      let regData = getCachedRegistry(filePath);
      if (!regData) {
        regData = await parseRegistryFile(filePath);
        if (!isCurrentTabSwitch(loadGeneration)) return null;
        setCachedRegistry(filePath, regData);
      }
      if (!isCurrentTabSwitch(loadGeneration)) return null;

      if (listing || isFileTabSource(source)) installSelectedSource(source, listing);
      state.setSelectedSourceFilePath(filePath);
      state.setSourceOpenMode("single-file");
      state.setEntries([]);
      state.setFormatDetected(cached.formatDetected);
      state.setParserSelection(cached.parserSelection);
      state.setSourceStatus({
        kind: "loaded",
        message: `Loaded ${getBaseName(filePath)}.`,
      });
      const fileName = filePath.split(/[\\/]/).pop() ?? filePath;
      useUiStore.getState().openTab(filePath, fileName, buildTabSourceContext(source), "registry");
      useRegistryStore.getState().setRegistryData(regData);

      return cachedParseResult(filePath, cached, {
        entries: [],
        totalLines: 0,
        byteOffset: 0,
      });
    }

    console.info("[log-source] loadSelectedLogFile from cache (instant)", { filePath });

    const loadedStatus = {
      kind: "loaded" as const,
      message: `Loaded ${getBaseName(filePath)} from cache.`,
    };
    const fileName = filePath.split(/[\\/]/).pop() ?? filePath;
    const tabSourceContext = buildTabSourceContext(source);
    const live = useLogStore.getState();
    if (listing || isFileTabSource(source)) installSelectedSource(source, listing);
    if (
      live.openFilePath === filePath &&
      getTailSourceOpenMode(live) === "single-file" &&
      cached.sourceOpenMode === "single-file"
    ) {
      // The mounted watch can append while the folder listing is in flight.
      if (originatingComparison !== null && getActiveComparisonIdentity(live) === originatingComparison) {
        live.closeDiff();
      }
      state.setSourceStatus(loadedStatus);
      useUiStore.getState().openTab(filePath, fileName, tabSourceContext);
      return cachedParseResult(filePath, cached, {
        entries: live.entries,
        formatDetected: live.formatDetected,
        parserSelection: live.parserSelection,
        totalLines: live.totalLines,
        byteOffset: live.byteOffset,
      });
    }

    state.setEntries(cached.entries, cached.ordinaryTailSeed);
    state.setSelectedSourceFilePath(cached.selectedSourceFilePath);
    state.setOpenFilePath(filePath);
    state.setFormatDetected(cached.formatDetected);
    state.setParserSelection(cached.parserSelection);
    state.setTotalLines(cached.totalLines);
    state.setByteOffset(cached.byteOffset);
    state.setSourceOpenMode(cached.sourceOpenMode);
    state.setActiveColumns(cached.activeColumns);
    state.selectEntry(null);
    state.setSourceStatus(loadedStatus);

    // Open/switch to a tab for this file
    useUiStore.getState().openTab(filePath, fileName, tabSourceContext);

    // Return a synthetic ParseResult to satisfy callers
    return cachedParseResult(filePath, cached);
  }

  console.info("[log-source] loading selected file (IPC)", {
    sourceKind: source.kind,
    filePath,
  });

  if (!isCurrentTabSwitch(loadGeneration)) return null;
  state.setLoading(true);
  const stopped: StoppedWatches = new Map();

  try {
    if (!isCurrentTabSwitch(loadGeneration)) return null;

    let result: ParseResult;
    try {
      if (Object.keys(useLogStore.getState().firewallSources).length > 0) {
        await prepareFirewallReread([filePath], stopped);
        if (!isCurrentTabSwitch(loadGeneration)) return null;
      }
      result = await openLogFile(filePath);
    } catch (error) {
      if (!isCurrentTabSwitch(loadGeneration)) return null;
      throw error;
    }
    if (!isCurrentTabSwitch(loadGeneration)) return null;
    // A successful source install lets the mounted watcher release the old path.
    const applied = await applyParseResultToStore(
      source,
      result.filePath,
      result,
      loadGeneration,
      listing,
    );
    return applied ? result : null;
  } finally {
    if (isCurrentTabSwitch(loadGeneration)) {
      state.setLoading(false);
    } else {
      reportInterruptedFirewallReread(stopped);
    }
  }
}

/**
 * Fast-path tab switch: restores parsed entries from an in-memory cache when
 * available (zero IPC, instant). Falls back to re-loading from disk on cache
 * miss. For folder/known-source tabs, also restores the sidebar folder listing.
 */
export async function switchToTab(
  filePath: string,
  sourceContext: TabSourceContext | null
): Promise<void> {
  const logState = useLogStore.getState();
  const currentPath = logState.openFilePath;
  const generation = ++tabSwitchGeneration;
  logState.setLoading(false);
  logState.setFolderLoadProgress(null);

  // Already showing this file — invalidate any older pending switch and stop
  // its loading indicator.
  if (currentPath === filePath) return;

  // ── Registry tab: restore from registry cache ──────────────────────
  {
    const uiTabs = useUiStore.getState().openTabs;
    const tab = uiTabs.find((t) => t.filePath === filePath);
    if (tab?.fileKind === "registry") {
      logState.setOpenFilePath(filePath);
      logState.setSelectedSourceFilePath(filePath);
      logState.setSourceOpenMode("single-file");
      logState.setEntries([]);

      // Restore sidebar context
      if (sourceContext) {
        if (!(await restoreSourceContext(sourceContext, generation))) return;
      }

      // Restore registry data from cache (or reload)
      const { getCachedRegistry, setCachedRegistry, useRegistryStore } = await import("../stores/registry-store");
      if (!isCurrentTabSwitch(generation)) return;
      const cachedReg = getCachedRegistry(filePath);
      if (cachedReg) {
        useRegistryStore.getState().setRegistryData(cachedReg);
      } else {
        const regData = await parseRegistryFile(filePath);
        if (!isCurrentTabSwitch(generation)) return;
        setCachedRegistry(filePath, regData);
        useRegistryStore.getState().setRegistryData(regData);
      }
      return;
    }
  }

  // ── Try cache first (instant, no IPC) ──────────────────────────────
  const cached = getCachedTabSnapshot(filePath);
  if (cached) {
    console.info("[log-source] tab switch from cache (instant)", { filePath });

    if (!sourceContext) {
      // Migrated tabs retain a file path but no source context.
      logState.setActiveSource({ kind: "file", path: filePath });
      logState.setSourceEntries([]);
      logState.setBundleMetadata(null);
    }

    logState.setEntries(cached.entries, cached.ordinaryTailSeed);
    logState.setSelectedSourceFilePath(cached.selectedSourceFilePath);
    logState.setOpenFilePath(filePath);
    logState.setFormatDetected(cached.formatDetected);
    logState.setParserSelection(cached.parserSelection);
    logState.setTotalLines(cached.totalLines);
    logState.setByteOffset(cached.byteOffset);
    logState.setAggregateFiles([]);
    logState.setSourceOpenMode(cached.sourceOpenMode);
    logState.selectEntry(null);
    logState.setActiveColumns(cached.activeColumns);
    useUiStore.getState().resetColumnWidths();
    logState.setSourceStatus({
      kind: "loaded",
      message: `Loaded ${getBaseName(filePath)}.`,
    });

    if (sourceContext) {
      try {
        if (!(await restoreSourceContext(sourceContext, generation))) return;
      } catch (error) {
        // The cached entries are still usable, so a source that can no longer
        // be listed must not turn the tab switch into a failure.
        console.warn(
          "[log-source] source context restore failed after tab switch",
          { filePath, error }
        );
      }
    }
    return;
  }
  // Migrated tabs retain a file path but no source context.
  const source = sourceContext?.source ?? await resolveSourceForPath(filePath, false, false);
  if (!isCurrentTabSwitch(generation)) return;
  if (isFileTabSource(source)) {
    await loadSelectedLogFile(filePath, source, generation);
    return;
  }

  // Keep the displayed folder intact until the uncached file is ready.
  const listing = needsTabListing(source) ? await listLogSourceFolder(source) : undefined;
  if (!isCurrentTabSwitch(generation)) return;
  await loadSelectedLogFile(filePath, source, generation, undefined, listing);
}

function isFileTabSource(source: LogSource): boolean {
  return source.kind === "file" || (source.kind === "known" && source.pathKind === "file");
}

function needsTabListing(source: LogSource): boolean {
  const { activeSource, sourceEntries, bundleMetadata } = useLogStore.getState();
  return !activeSource || activeSource.kind !== source.kind ||
    getLogSourcePath(activeSource) !== getLogSourcePath(source) ||
    (sourceEntries.length === 0 && !bundleMetadata);
}

/** Restore sidebar context for a tab whose contents are already displayed. */
async function restoreSourceContext(
  sourceContext: TabSourceContext,
  restoreGeneration: number,
): Promise<boolean> {
  if (!isCurrentTabSwitch(restoreGeneration)) return false;
  const { source } = sourceContext;
  const file = isFileTabSource(source);
  if (!file && !needsTabListing(source)) return true;

  // Cached rows are already visible. A delayed or failed listing must never
  // leave those rows paired with another folder's evidence.
  const logState = useLogStore.getState();
  logState.setActiveSource(source);
  logState.setSourceEntries([]);
  logState.setBundleMetadata(null);
  if (file) return true;

  const listing = await listLogSourceFolder(source);
  if (!isCurrentTabSwitch(restoreGeneration)) return false;
  installSelectedSource(source, listing);
  return true;
}

/**
 * Load multiple files as a merged aggregate view.
 * Reuses the same batch-parse + merge logic as folder loading.
 */
export async function loadFilesAsLogSource(
  paths: string[],
  { staged }: Pick<LoadLogSourceOptions, "staged"> = {},
): Promise<LogSourceBatchResult | null> {
  if (paths.length === 0) return null;

  // Single file — use normal single-file flow
  if (paths.length === 1) {
    const result = await loadPathAsLogSource(paths[0], {
      fallbackToFolder: false,
      staged,
    });
    return result
      ? { source: result.source, files: result.parseResult ? [result.parseResult] : [] }
      : null;
  }
  const loadGeneration = ++tabSwitchGeneration;
  const keepSourceOnFailure = staged !== undefined;

  const state = useLogStore.getState();
  state.setFolderLoadProgress(null);
  state.setFolderLoadRequestId(loadGeneration);

  if (!isCurrentTabSwitch(loadGeneration)) return null;
  const retirePreviousSource = () => {
    void stopCurrentTailIfNeeded(null);
    useFilterStore.getState().clearFilter();
  };

  state.setFolderLoadProgress({ current: 0, total: paths.length, currentFile: "" });
  if (!keepSourceOnFailure) state.setLoading(true);

  const startTime = performance.now();
  // The sidebar and correlation use the same folder scope for a multi-file selection.
  const source: LogSource = { kind: "folder", path: getCommonDirectory(paths) };
  const stopped: StoppedWatches = new Map();

  try {
    await (staged ? staged.beforeRead(paths) : prepareFirewallReread(paths, stopped));
    if (!isCurrentTabSwitch(loadGeneration)) return null;
    const results = await parseFilesBatch(paths, loadGeneration, 0);
    if (!isCurrentTabSwitch(loadGeneration)) return null;
    const parseMs = Math.round(performance.now() - startTime);
    const batch = { source, files: results };
    if (staged && !staged.accept(source, results)) return batch;
    if (!staged) {
      retirePreviousSource();
      if (results.length === 0) {
        reportUnreadableBatch(source);
        return batch;
      }
    }

    await cacheBatchResults(results, loadGeneration);
    if (!isCurrentTabSwitch(loadGeneration)) return null;

    // Build aggregate view — avoid push(...spread) to prevent call stack overflow
    const aggregateFiles: AggregateSourceFile[] = [];
    let totalLines = 0;
    let totalEntryCount = 0;

    for (const result of results) {
      totalLines += result.totalLines;
      totalEntryCount += result.entries.length;
      aggregateFiles.push({
        filePath: result.filePath,
        totalLines: result.totalLines,
        parseErrors: result.parseErrors,
        fileSize: result.fileSize,
        ordinaryTailSeed: result.ordinaryTailSeed,
        byteOffset: result.byteOffset,
        formatDetected: result.formatDetected,
        parserSelection: result.parserSelection,
        firewallSessionId: result.firewallSessionId,
        firewallCoverage: result.firewallCoverage,
        firewallDecoding: result.firewallDecoding,
      });
    }

    // Pre-allocate and copy with sequential IDs in one pass
    const allEntries = new Array<LogEntry>(totalEntryCount);
    let writeIndex = 0;
    for (const result of results) {
      for (let j = 0; j < result.entries.length; j++) {
        const entry = result.entries[j];
        allEntries[writeIndex] = {
          ...entry,
          ...(result.ordinaryTailSeed !== undefined && { sourceRecordId: entry.id }),
          id: writeIndex,
        };
        writeIndex++;
      }
    }

    // Preserve each parsed file's metadata, including null for an unavailable time.
    const folderEntries: FolderEntry[] = results.map((r) => ({
      path: r.filePath,
      name: r.filePath.split(/[\\/]/).pop() ?? r.filePath,
      isDir: false,
      sizeBytes: r.fileSize,
      modifiedUnixMs: r.modifiedUnixMs,
    }));

    if (!isCurrentTabSwitch(loadGeneration)) return null;
    state.setActiveSource(source);
    state.setSourceEntries(folderEntries);
    state.setSelectedSourceFilePath(null);
    state.setSourceOpenMode("aggregate-folder");
    state.setAggregateFiles(aggregateFiles);
    state.setEntries(allEntries);
    state.setFormatDetected(null);
    state.setParserSelection(null);
    state.setBundleMetadata(null);
    state.setTotalLines(totalLines);
    state.setByteOffset(0);
    const aggregateColumns = getColumnsForAggregate(
      results.map((r) => r.parserSelection.parser)
    );
    state.setActiveColumns(aggregateColumns);
    useUiStore.getState().resetColumnWidths();
    state.selectEntry(null);
    state.setFolderLoadProgress(null);

    useUiStore.getState().ensureLogViewVisible(MULTI_FILE_OPEN_TRIGGER);

    state.setSourceStatus({
      kind: "loaded",
      message: `Loaded ${aggregateFiles.length} files.`,
      detail: `Parsed in ${parseMs} ms (parallel).`,
    });
    return batch;
  } catch (error) {
    if (!isCurrentTabSwitch(loadGeneration)) return null;
    if (!staged) {
      const { kind, message } = classifySourceError(error);
      retirePreviousSource();
      clearSelectedFileState(source, []);
      state.setBundleMetadata(null);
      state.setSourceStatus({ kind, message: "Failed to load the selected files.", detail: message });
    }
    throw error;
  } finally {
    if (isCurrentTabSwitch(loadGeneration)) {
      state.setLoading(false);
      state.setFolderLoadProgress(null);
    } else if (!staged) {
      reportInterruptedFirewallReread(stopped);
    }
  }
}

/** Derive the longest common directory prefix from a list of file paths. */
function getCommonDirectory(paths: string[]): string {
  if (paths.length === 0) return "";
  if (paths.length === 1) {
    const parts = paths[0].split(/[\\/]/);
    parts.pop(); // remove filename
    return parts.join("/") || "/";
  }

  const split = paths.map((p) => p.split(/[\\/]/));
  const minLen = Math.min(...split.map((s) => s.length));
  let common = 0;
  for (let i = 0; i < minLen; i++) {
    if (split.every((s) => s[i] === split[0][i])) {
      common = i + 1;
    } else {
      break;
    }
  }

  // At minimum, return the directory portion (exclude the filename segment)
  const commonParts = split[0].slice(0, common);
  return commonParts.join("/") || "/";
}

/**
 * Choose the lane a raw, user-supplied path should be opened through.
 *
 * The kind is established before the lane is picked, and that ordering is the
 * whole point. The file lane ends at `open_log_file`, and on Windows opening a
 * directory without `FILE_FLAG_BACKUP_SEMANTICS` fails with
 * `ERROR_ACCESS_DENIED`, which the backend classifier would otherwise have to
 * distinguish from a genuine permission refusal. A folder that reached the file
 * lane therefore raised "Restart as administrator?", and confirming it
 * re-attempted the very same folder as a file, so the prompt could never
 * succeed.
 *
 * Living here rather than at any one caller is deliberate: every entry point
 * that turns a dropped, pasted, restored, or argv-supplied path into a source
 * goes through `loadPathAsLogSource`, so one guard covers all of them. The
 * Intune and ESP workspaces already probe the kind the same way before building
 * their own source.
 *
 * An explicitly file-only request also keeps the file lane even if the path now
 * names a directory. That preserves the caller's declared scope, which is
 * especially important for a one-time elevation restore. A probe that cannot
 * answer likewise keeps the historical file-first behaviour.
 */
async function resolveSourceForPath(
  path: string,
  preferFolder: boolean,
  allowFolder: boolean
): Promise<LogSource> {
  if (preferFolder) {
    return { kind: "folder", path };
  }
  if (!allowFolder) {
    return { kind: "file", path };
  }

  let pathKind: "file" | "folder" | "unknown";
  try {
    pathKind = await inspectPathKind(path);
  } catch (error) {
    console.warn("[log-source] could not determine path kind, assuming file", {
      path,
      error,
    });
    pathKind = "unknown";
  }

  return pathKind === "folder"
    ? { kind: "folder", path }
    : { kind: "file", path };
}

export async function loadPathAsLogSource(
  path: string,
  options: LoadPathAsLogSourceOptions = {}
): Promise<LoadLogSourceResult | null> {
  const probeGeneration = ++tabSwitchGeneration;
  useLogStore.getState().setFolderLoadProgress(null);
  const loadOptions: LoadLogSourceOptions = {
    selectedFilePath: options.selectedFilePath ?? null,
    staged: options.staged,
  };

  const primarySource = await resolveSourceForPath(
    path,
    options.preferFolder === true,
    options.fallbackToFolder !== false
  );
  if (!isCurrentTabSwitch(probeGeneration)) return null;

  try {
    return await loadLogSource(primarySource, loadOptions, probeGeneration);
  } catch (error) {
    if (!isCurrentTabSwitch(probeGeneration)) return null;
    const allowFolderFallback = options.fallbackToFolder !== false;

    // Keyed off the lane actually taken, not off `preferFolder`: the kind probe
    // can also select the folder lane, and retrying a folder as a folder would
    // just repeat the same failure.
    if (primarySource.kind === "folder" || !allowFolderFallback) {
      throw error;
    }

    if (!isCurrentTabSwitch(probeGeneration)) return null;
    console.info("[log-source] retrying path as folder source", { path });
    return loadLogSource({ kind: "folder", path }, loadOptions, probeGeneration);
  }
}

export async function loadLogSource(
  source: LogSource,
  options: LoadLogSourceOptions = {},
  existingGeneration?: number,
): Promise<LoadLogSourceResult | null> {
  // A new source load supersedes any pending tab restoration. Path probes pass
  // their already-claimed generation through so a current load error can still
  // take its documented folder fallback.
  const loadGeneration = existingGeneration ?? ++tabSwitchGeneration;
  const state = useLogStore.getState();
  const originatingComparison = getActiveComparisonIdentity(state);
  const requestedFilePath = options.selectedFilePath ?? null;
  const staged = requestedFilePath ? undefined : options.staged;
  const keepSourceOnFailure = staged !== undefined;
  state.setFolderLoadProgress(null);

  console.info("[log-source] loading source container", {
    source,
    selectedFilePath: options.selectedFilePath ?? null,
  });

  const isFileSource = source.kind === "file" || (source.kind === "known" && source.pathKind === "file");
  let singleReadStops: StoppedWatches | undefined;
  // A staged add may supersede this read and fail. Keep the displayed source's
  // status until the current read commits its result or reports its failure.
  if (!keepSourceOnFailure) state.setLoading(true);

  try {
    if (source.kind === "known") {
      const knownSources = state.knownSources.length > 0
        ? state.knownSources
        : await refreshKnownLogSources();
      if (!isCurrentTabSwitch(loadGeneration)) return null;
      if (!knownSources.some((item) => item.id === source.sourceId)) {
        throw new Error(`Known source '${source.sourceId}' was not found.`);
      }
    }

    if (isFileSource) {
      if (!isCurrentTabSwitch(loadGeneration)) return null;
      if (staged) {
        await staged.beforeRead([getLogSourcePath(source)]);
      } else if (Object.keys(useLogStore.getState().firewallSources).length > 0) {
        singleReadStops = new Map();
        await prepareFirewallReread([getLogSourcePath(source)], singleReadStops);
      }
      if (!isCurrentTabSwitch(loadGeneration)) return null;
      const result = await openLogSourceFile(source);
      if (!isCurrentTabSwitch(loadGeneration)) return null;

      const loaded: LoadLogSourceResult = {
        source,
        entries: [],
        selectedFilePath: result.filePath,
        parseResult: result,
      };
      if (
        staged &&
        !staged.accept(source, [result]) &&
        result.parserSelection.parser !== "registry"
      ) {
        return loaded;
      }

      const applied = await applyParseResultToStore(
        source,
        result.filePath,
        result,
        loadGeneration,
        "file",
        keepSourceOnFailure,
      );
      if (!applied) return null;

      return loaded;
    }

    const listing = await listLogSourceFolder(source);
    if (!isCurrentTabSwitch(loadGeneration)) {
      return null;
    }

    if (!requestedFilePath) {
      const stopped: StoppedWatches = new Map();
      let files: ParseResult[];
      try {
        files = await loadFolderProgressive(source, listing, loadGeneration, staged, stopped);
      } finally {
        if (!staged && !isCurrentTabSwitch(loadGeneration)) {
          reportInterruptedFirewallReread(stopped);
        }
      }
      if (!isCurrentTabSwitch(loadGeneration)) {
        return null;
      }

      return {
        source,
        entries: listing.entries,
        selectedFilePath: null,
        parseResult: null,
        childErrors: listing.childErrors,
        folderRead: { files, isEvidenceBundle: listing.bundleMetadata != null },
      };
    }

    return await recoverOrLoadSelectedFolderFile(
      source,
      listing,
      requestedFilePath,
      loadGeneration,
      originatingComparison,
    );
  } catch (error) {
    if (!isCurrentTabSwitch(loadGeneration)) {
      return null;
    }
    const { kind, message, accessDenied } = classifySourceError(error);

    state.setFolderLoadProgress(null);
    if (!keepSourceOnFailure) {
      if (!isFileSource && !requestedFilePath) void stopCurrentTailIfNeeded(null);
      state.setActiveSource(source);
      state.setSourceEntries([]);
      state.setBundleMetadata(null);
      state.clearActiveFile();
      state.setSourceStatus({
        kind,
        message: accessDenied
          ? // Native diagnostics carry the bounded path that was actually denied.
            accessDenied.path
            ? `Access to this source was denied: ${accessDenied.path}`
            : "Access to this source was denied."
          : kind === "missing"
            ? `Source path is missing or inaccessible: ${getLogSourcePath(source)}`
            : "Failed to load source.",
        detail: message,
      });
    }

    console.error("[log-source] failed to load source", {
      source,
      error,
    });

    if (accessDenied) {
      // Fire and forget: the offer is a suggestion, and the original error must
      // propagate unchanged to whoever called us.
      void offerElevationForSourceFailure({ error, source });
    }

    throw error;
  } finally {
    if (isCurrentTabSwitch(loadGeneration)) {
      state.setLoading(false);
    } else if (singleReadStops) {
      reportInterruptedFirewallReread(singleReadStops);
    }
  }
}

async function recoverOrLoadSelectedFolderFile(
  source: LogSource,
  listing: FolderListingResult,
  requestedFilePath: string,
  loadGeneration: number,
  originatingComparison: readonly LogEntry[] | null,
): Promise<LoadLogSourceResult | null> {
  try {
    const result = await loadSelectedLogFile(
      requestedFilePath,
      source,
      loadGeneration,
      originatingComparison,
      listing,
    );
    if (!result || !isCurrentTabSwitch(loadGeneration)) {
      return null;
    }

    return {
      source,
      entries: listing.entries,
      selectedFilePath: result.filePath,
      parseResult: result,
    };
  } catch (error) {
    return recoverFromSelectedFileLoadFailure(
      source,
      listing,
      requestedFilePath,
      error,
      loadGeneration,
    );
  }
}
