/**
 * "Add log source..." (spec 8.19): opens a text log from the Event Logs channel pane.
 *
 * It runs the same loaders the Log workspace's own Open runs, so the log lands in the global log
 * store and the workspace's analysis session picks it up. It does NOT merge: a single file or a
 * folder becomes the store's active source, exactly as it does from the Log workspace, and the
 * previous log stays a tab there but is no longer correlated (`scopeLogEntries` hands the session
 * the active source only unless the store is in "merged" mode). The pane says which mode is live.
 *
 * Why this has its own dialogs: the ones in `use-app-actions` take their filters and their route
 * from the ACTIVE workspace, so in Event Logs they open EVTX. Here the filters are the Log
 * workspace's, and a selection that cannot be a text log is refused before anything loads:
 * registry files, which the loaders hand to the registry viewer and which would leave the store
 * with no entries, and event logs, which Event Logs opens through its own source picker.
 *
 * The attempted parse determines the outcome. The previous source remains correlated unless the
 * new source supplies text-log rows. The pane independently reports how many text logs are live.
 *
 * The Log workspace's filter is cleared after the add correlates at least one new log.
 */
import { open } from "@tauri-apps/plugin-dialog";
import { stopTail } from "../../lib/commands";
import { getBaseName } from "../../lib/file-paths";
import {
  captureLogSourceGeneration,
  classifySourceError,
  getLogSourcePath,
  loadFilesAsLogSource,
  loadPathAsLogSource,
  type LoadLogSourceOptions,
  type LoadLogSourceResult,
} from "../../lib/log-source";
import { clearCachedTabSnapshot } from "../../lib/tab-snapshot-cache";
import { useFilterStore } from "../../stores/filter-store";
import { sameFirewallControl } from "../../stores/firewall-state";
import { useLogStore } from "../../stores/log-store";
import { useUiStore } from "../../stores/ui-store";
import type { LogSource, ParseResult, PlatformKind } from "../../types/log";
import { logWorkspace } from "../log";
import { logEntryBelongsToSource, normalizeLogPath } from "./unified-timeline";

export type AddLogSourceKind = "file" | "folder";

/**
 * What an add did. Messages say what happened to the add; none states how many text logs are
 * correlated, because that changes under a report that stays on screen.
 */
export type AddLogSourceOutcome =
  /** The dialog was dismissed, or a newer load superseded this one. Nothing is reported. */
  | { status: "cancelled" }
  /** The selection was refused before anything was loaded; the store is untouched. */
  | { status: "rejected"; message: string }
  /**
   * At least one file the add loaded is correlated now. `notice` names what was not read or not
   * covered, when anything was not.
   */
  | { status: "added"; notice: string | null }
  /** The add loaded, and none of its files is correlated: a log with no entries, a registry export. */
  | { status: "notAdded"; message: string }
  /** The load failed, or read nothing. */
  | { status: "failed"; message: string };

/**
 * The Log workspace's Open filters without the registry viewer's. "All Files" stays, so what cannot
 * be a text log is refused after it is picked, with the reason (`refusalFor`).
 */
const TEXT_LOG_FILE_FILTERS = (logWorkspace.fileFilters ?? [
  { name: "All Files", extensions: ["*"] },
]).filter((filter) => !filter.extensions.some((ext) => ext.toLowerCase() === "reg"));

const MAX_NAMED = 3;
const MAX_REASON_LENGTH = 120;

const isRegistryFile = (path: string) => /\.reg$/i.test(path);

/**
 * The names the event-log backend treats as EVTX (`is_evtx_candidate`, event_log/parser.rs): a
 * name that ends in `.evtx`, contains `.evtx.` (a rotation or backup, such as `.evtx.bak`), or ends
 * in `.evtx~`.
 */
function isEventLogFile(path: string): boolean {
  const name = (getBaseName(path) || path).toLowerCase();
  return name.endsWith(".evtx") || name.includes(".evtx.") || name.endsWith(".evtx~");
}

/** The first few names, then how many more. */
function nameList(names: readonly string[]): string {
  const shown = names.slice(0, MAX_NAMED);
  const more = names.length - shown.length;
  return more > 0 ? `${shown.join(", ")} and ${more} more` : shown.join(", ");
}

function nameFiles(paths: readonly string[]): string {
  return nameList(paths.map((path) => getBaseName(path) || path));
}

const plural = (count: number, one: string, many: string) => (count === 1 ? one : many);

const sentence = (text: string) => text.replace(/[.\s]+$/, "") + ".";

function hasCorrelatedRows(
  file: ParseResult,
  source: LogSource,
  platform: Exclude<PlatformKind, "all">,
): boolean {
  if (file.parserSelection.parser === "registry") return false;
  const key = normalizeLogPath(file.filePath, platform);
  return file.entries.some(
    (entry) =>
      normalizeLogPath(entry.filePath, platform) === key &&
      logEntryBelongsToSource(entry, source, platform),
  );
}

async function pickPaths(kind: AddLogSourceKind): Promise<string[]> {
  if (kind === "folder") {
    const selected = await open({ directory: true, multiple: false });
    return typeof selected === "string" ? [selected] : [];
  }
  const selected = await open({ multiple: true, filters: TEXT_LOG_FILE_FILTERS });
  if (!selected) return [];
  return [...new Set(Array.isArray(selected) ? selected : [selected])];
}

/** What the attempt was asked to read, for the message that names it. */
function describeRequest(kind: AddLogSourceKind, paths: readonly string[]): string {
  if (kind === "folder") return `folder ${getBaseName(paths[0]) || paths[0]}`;
  return nameFiles(paths);
}

/** Why a selection cannot be added, or null. The whole selection is refused, not a part of it. */
function refusalFor(paths: readonly string[]): string | null {
  const registry = paths.filter(isRegistryFile);
  const eventLogs = paths.filter(isEventLogFile);
  const reasons: string[] = [];
  if (registry.length > 0) {
    reasons.push(
      `${nameFiles(registry)} ${plural(
        registry.length,
        "is a registry file, which opens",
        "are registry files, which open",
      )} in the Log workspace.`,
    );
  }
  if (eventLogs.length > 0) {
    reasons.push(
      `${nameFiles(eventLogs)} ${plural(
        eventLogs.length,
        "is an event log file",
        "are event log files",
      )}; Event Logs opens EVTX files through its source picker.`,
    );
  }
  return reasons.length > 0 ? `Not added: ${reasons.join(" ")}` : null;
}

const shortReason = (reason: string) =>
  reason.length > MAX_REASON_LENGTH ? `${reason.slice(0, MAX_REASON_LENGTH - 3)}...` : reason;

/**
 * What a folder add did not cover, from what the loaders know: the listing's own diagnostics and
 * limits, the subfolders a non-bundle folder load never enters, and, for an evidence bundle, the
 * kinds of file its collector skips without counting them anywhere the UI can read.
 *
 * A `childErrors` record carries only a path and a reason, and no kind. A record whose path is a
 * child names an item that could not be listed, but that item may be a file or a directory (a bundle
 * records a subdirectory it could not enter under the subdirectory's own path, and the files inside
 * it are then unknown), so the items are named and never counted as entries or files. A record whose
 * path is the listed folder itself describes the listing: its limits (entries, work, diagnostics, a
 * bundle's truncation) stand for entries that were never listed, however many, so it is reported
 * without a count. The decision is the record's path, never its message.
 */
function folderCoverage(
  result: LoadLogSourceResult,
  isBundle: boolean,
  keyOf: (path: string) => string,
): string[] {
  const parts: string[] = [];
  const childErrors = result.childErrors ?? [];
  const folderKey = keyOf(getLogSourcePath(result.source));
  const entryErrors = childErrors.filter((diagnostic) => keyOf(diagnostic.path) !== folderKey);
  const listingErrors = childErrors.filter((diagnostic) => keyOf(diagnostic.path) === folderKey);
  if (entryErrors.length > 0) {
    const described = entryErrors.map(
      (diagnostic) =>
        `${getBaseName(diagnostic.path) || diagnostic.path} (${shortReason(diagnostic.reason.replace(/[.\s]+$/, ""))})`,
    );
    // The remainder is "K more" records, not entries or files: a record does not say which it is.
    parts.push(`Could not list: ${nameList(described)}.`);
  }
  if (listingErrors.length > 0) {
    const reasons = listingErrors.map((diagnostic) =>
      shortReason(diagnostic.reason.replace(/[.\s]+$/, "")),
    );
    parts.push(
      `The folder listing itself reported: ${nameList(reasons)}. How many entries that left out is unknown.`,
    );
  }
  if (isBundle) {
    parts.push("Binary and oversized files in an evidence bundle are not read.");
  } else {
    const subfolders = result.entries.filter((entry) => entry.isDir).map((entry) => entry.name);
    if (subfolders.length > 0) {
      parts.push(
        `${subfolders.length} ${plural(subfolders.length, "subfolder", "subfolders")} not read: ${nameList(subfolders)}.`,
      );
    }
  }
  return parts;
}

function failed(request: string, reason: string, coverage: readonly string[] = []): AddLogSourceOutcome {
  return {
    status: "failed",
    message: [`Could not add ${request}: ${sentence(reason)}`, ...coverage].join(" "),
  };
}

/**
 * Asks for a file or folder and loads it as the store's active text-log source.
 *
 * Never throws: a failure is an outcome. The caller disables its control while this runs.
 */
export async function addLogSource(kind: AddLogSourceKind): Promise<AddLogSourceOutcome> {
  const isCurrent = captureLogSourceGeneration();
  let paths: string[];
  try {
    paths = await pickPaths(kind);
  } catch (error) {
    if (!isCurrent()) return { status: "cancelled" };
    const reason = error instanceof Error ? error.message : String(error);
    return { status: "failed", message: `Could not open the file dialog: ${sentence(reason)}` };
  }
  if (!isCurrent() || paths.length === 0) return { status: "cancelled" };

  const refusal = refusalFor(paths);
  if (refusal !== null) return { status: "rejected", message: refusal };

  return loadAndReport(kind, paths);
}

async function prepareFirewallReread(
  paths: readonly string[],
  keyOf: (path: string) => string,
  stopped: Set<string>,
): Promise<void> {
  const state = useLogStore.getState();
  // Native parsing replaces the Firewall owner recorded under the parsed path,
  // even when the result has no rows. Stop that owner's exact watch before rereading.
  const watchKey = (path: string) => keyOf(path).replace(/\/\.(?=\/|$)/g, "");
  const requested = new Set(paths.map(watchKey));
  const results = await Promise.allSettled(Object.entries(state.firewallSources).map(async ([path, owner]) => {
    if (!requested.has(watchKey(path))) return;
    if (owner.active) {
      const control = { sourceSessionId: owner.sessionId, watchEpoch: owner.watchEpoch };
      try {
        await stopTail(path, control);
      } catch (error) {
        const reason = error instanceof Error ? error.message : String(error);
        throw new Error(`Could not stop live updates for ${getBaseName(path)} (${reason})`);
      }
      state.endFirewallWatch(path, control);
      // A newer read can install its owner and cache while this stop is pending.
      if (!sameFirewallControl(useLogStore.getState().firewallSources[path], control)) return;
      stopped.add(path);
    }
    // A later tab switch must reopen the file and obtain the new native owner.
    clearCachedTabSnapshot(path);
  }));
  const failedStop = results.find((result) => result.status === "rejected");
  if (failedStop) throw failedStop.reason;
}

/** Loads the selection and reports its correlation and coverage. */
async function loadAndReport(
  kind: AddLogSourceKind,
  paths: readonly string[],
): Promise<AddLogSourceOutcome> {
  const request = describeRequest(kind, paths);
  const platform = useUiStore.getState().currentPlatform;
  const keyOf = (path: string) => normalizeLogPath(path, platform);
  const stopped = new Set<string>();
  const staged: NonNullable<LoadLogSourceOptions["staged"]> = {
    beforeRead: (readPaths) => prepareFirewallReread(readPaths, keyOf, stopped),
    accept: (source, files) => files.some((file) => hasCorrelatedRows(file, source, platform)),
  };
  const stoppedNotice = () => stopped.size > 0
    ? [`Live updates stopped for ${nameFiles([...stopped].sort())}. Reopen ${stopped.size === 1 ? "the log" : "the affected logs"} to resume.`]
    : [];
  let pathResult: LoadLogSourceResult | null = null;
  let source: LogSource;
  let files: ParseResult[];
  try {
    if (kind === "folder" || paths.length === 1) {
      pathResult = await loadPathAsLogSource(paths[0], {
        preferFolder: kind === "folder",
        fallbackToFolder: kind === "folder",
        staged,
      });
      if (pathResult === null) return { status: "cancelled" };
      source = pathResult.source;
      files = pathResult.folderRead?.files ?? (pathResult.parseResult ? [pathResult.parseResult] : []);
    } else {
      const result = await loadFilesAsLogSource([...paths], { staged });
      if (result === null) return { status: "cancelled" };
      source = result.source;
      files = result.files;
    }
  } catch (error) {
    return failed(request, classifySourceError(error).message, stoppedNotice());
  }

  const coverage = pathResult?.folderRead
    ? folderCoverage(pathResult, pathResult.folderRead.isEvidenceBundle, keyOf)
    : [];
  if (files.length === 0) {
    return failed(
      request,
      kind === "folder" ? "no readable log file was found" : "no text log could be read",
      [...coverage, ...stoppedNotice()],
    );
  }

  const loadedKeys = new Set(files.map((file) => keyOf(file.filePath)));
  const expected = pathResult?.folderRead
    ? pathResult.entries.filter((entry) => !entry.isDir).map((entry) => entry.path)
    : paths;
  const notRead = expected.filter((path) => !loadedKeys.has(keyOf(path)));

  const unlisted = files.filter((file) => !hasCorrelatedRows(file, source, platform));
  const registryExports = unlisted
    .filter((file) => file.parserSelection.parser === "registry")
    .map((file) => file.filePath);
  const noEntries = unlisted
    .filter((file) => file.parserSelection.parser !== "registry")
    .map((file) => file.filePath);

  const parts: string[] = [];
  if (notRead.length > 0) parts.push(`Not read: ${nameFiles(notRead)}.`);
  if (registryExports.length > 0) {
    parts.push(
      `${nameFiles(registryExports)} ${plural(
        registryExports.length,
        "is a registry export",
        "are registry exports",
      )}; registry files are not correlated.`,
    );
  }
  if (noEntries.length > 0) {
    parts.push(`${nameFiles(noEntries)} ${plural(noEntries.length, "holds", "hold")} no entries.`);
  }
  parts.push(...coverage);

  if (unlisted.length === files.length) {
    return { status: "notAdded", message: `Not added: ${[...parts, ...stoppedNotice()].join(" ")}` };
  }

  // The add took: the filter that applied to the previous log no longer describes anything.
  useFilterStore.getState().clearFilter();
  return { status: "added", notice: parts.length > 0 ? parts.join(" ") : null };
}
