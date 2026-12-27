import { firewallSearchText } from "../lib/firewall-fields";
import { reconcileFirewallRows, sameFirewallControl, sourceFromSnapshot, type FirewallSourceState } from "./firewall-state";
import { create } from "zustand";
import type {
  FirewallControlToken,
  ParseResult,
  TailPayload,
  RetiredLogSource,
  RetiredTailFinalBatch,
  AggregateSourceFile,
  EvidenceBundleMetadata,
  FolderEntry,
  KnownSourceMetadata,
  KnownSourceToolbarFamily,
  LogEntry,
  LogFormat,
  LogSource,
  ParserSelectionInfo,
  TailEntryAmendment,
} from "../types/log";
import {
  type ColumnId,
  DEFAULT_COLUMNS,
  getColumnDef,
} from "../lib/column-config";
import { formatLogEntryTimestamp } from "../lib/date-time-format";
import { getBaseName } from "../lib/file-paths";
import { buildGuidNameMap, mergeGuidNameMap } from "../lib/guid-name-map";
import {
  type MergedTabState,
  type CorrelatedEntry,
  assignFileColors,
  buildMergeCacheKey,
  countEntriesByFile,
  entryEndLine,
  maxEntryEndLine,
  mergeEntries,
  replaceFileInMerge,
  filterByVisibility,
  findCorrelatedEntries,
} from "../lib/merge-entries";
import { getThemeById } from "../lib/themes";
import { useUiStore } from "./ui-store";
import {
  type DiffState,
  type DiffSource,
  classifyEntries,
  filterByTimeRange,
  getDiffDisplayEntries,
} from "../lib/diff-entries";

export type { MergedTabState, CorrelatedEntry };
export type { DiffState, DiffSource };
// The tab-snapshot cache lives in `lib/tab-snapshot-cache` so ui-store
// can import its helpers without going through log-store. Re-exported
// here for backward compat with existing call sites.
import {
  getCachedTabSnapshot,
  setCachedTabSnapshot,
  clearCachedTabSnapshot,
  clearAllTabSnapshots,
} from "../lib/tab-snapshot-cache";
import type { SourceOpenMode } from "../lib/tab-snapshot-cache";
export type { TabEntrySnapshot, SourceOpenMode } from "../lib/tab-snapshot-cache";
export {
  getCachedTabSnapshot,
  setCachedTabSnapshot,
  clearCachedTabSnapshot,
  clearAllTabSnapshots,
};

export type SourceStatusKind =
  | "idle"
  | "loading"
  | "loaded"
  | "awaiting-file-selection"
  | "empty"
  | "missing"
  | "error";

export interface SourceStatus {
  kind: SourceStatusKind;
  message: string;
  detail?: string;
}

export interface StreamStateSnapshot {
  mode: "idle" | "loading" | "live" | "paused";
  label: string;
}

export interface ParserSelectionDisplay {
  parserLabel: string;
  implementationLabel: string;
  provenanceLabel: string;
  qualityLabel: string;
  framingLabel: string;
  dateOrderLabel: string | null;
}

const UNGROUPED_TOOLBAR_GROUP_ID = "ungrouped";
const UNGROUPED_TOOLBAR_GROUP_LABEL = "Other Sources";

function canApplyTailAmendment(
  entry: LogEntry,
  amendment: TailEntryAmendment,
): boolean {
  const expectedContinuationStartLine =
    entry.lineNumber + entry.message.split("\n").length;
  if (
    amendment.messageSuffix.length === 0 ||
    !amendment.messageSuffix.startsWith("\n") ||
    amendment.entryLineNumber !== entry.lineNumber ||
    amendment.continuationStartLine !== expectedContinuationStartLine ||
    amendment.continuationEndLine < amendment.continuationStartLine ||
    entry.message.length !== amendment.messageUtf16Start
  ) {
    return false;
  }

  const physicalLineCount =
    amendment.continuationEndLine - amendment.continuationStartLine + 1;
  const suffixLineCount = amendment.messageSuffix.split("\n").length - 1;
  const amendedMessageLength =
    amendment.messageUtf16Start + amendment.messageSuffix.length;
  return (
    suffixLineCount === physicalLineCount &&
    amendment.errorCodeSpans.every(
      (span) =>
        span.start >= amendment.messageUtf16Start &&
        span.end > span.start &&
        span.end <= amendedMessageLength,
    )
  );
}

type ReplayAmendment = TailEntryAmendment & Pick<LogEntry, "severity">;

function applyTailAmendment(
  entry: LogEntry,
  amendment: TailEntryAmendment,
): LogEntry {
  return {
    ...entry,
    message: entry.message + amendment.messageSuffix,
    errorCodeSpans: [
      ...(entry.errorCodeSpans ?? []),
      ...amendment.errorCodeSpans,
    ],
  };
}

function mergedTailAmendment(
  entries: readonly LogEntry[],
  filePath: string,
  amendment: TailEntryAmendment,
) {
  const index = entries.findIndex((entry) =>
    entry.filePath === filePath && !entry.retiredSource &&
    entry.lineNumber === amendment.entryLineNumber,
  );
  if (index < 0) return null;
  const entry = entries[index];
  const start = amendment.messageUtf16Start;
  const end = entry.message.length;
  let fresh = amendment;
  if (start < end) {
    // A restarted reader can send old and new lines in one amendment.
    // Verify the original boundary and the complete replayed text before trimming.
    if (
      entry.message[start] !== "\n" ||
      !amendment.messageSuffix.startsWith(entry.message.slice(start)) ||
      !canApplyTailAmendment({ ...entry, message: entry.message.slice(0, start) }, amendment)
    ) return null;

    fresh = {
      ...amendment,
      continuationStartLine: entry.lineNumber + entry.message.split("\n").length,
      messageUtf16Start: end,
      messageSuffix: amendment.messageSuffix.slice(end - start),
      // Absolute spans crossing the join stay here so the strict check rejects them.
      errorCodeSpans: amendment.errorCodeSpans.filter((span) => span.end > end),
    };
  }
  if (!canApplyTailAmendment(entry, fresh)) return null;
  return { index, amendedEntry: applyTailAmendment(entry, fresh) };
}

const LAST_SORT_ORDER = Number.MAX_SAFE_INTEGER;

/**
 * Build a test function for the find query.
 * Returns null if the query is empty or (in regex mode) invalid.
 */
function buildFindMatcher(
  query: string,
  caseSensitive: boolean,
  useRegex: boolean
): ((text: string) => boolean) | null {
  if (!query) return null;

  if (useRegex) {
    try {
      const flags = caseSensitive ? "" : "i";
      const re = new RegExp(query, flags);
      return (text) => re.test(text);
    } catch {
      return null; // invalid regex
    }
  }

  const needle = caseSensitive ? query : query.toLowerCase();
  return (text) => {
    const haystack = caseSensitive ? text : text.toLowerCase();
    return haystack.includes(needle);
  };
}

/**
 * Collect all entry text values that should be searched,
 * based on the currently active columns.
 */
function getSearchableText(entry: LogEntry, columns: ColumnId[]): string {
  const parts: string[] = [entry.message];
  if (entry.firewall) parts.push(firewallSearchText(entry));

  for (const colId of columns) {
    if (colId === "message" || colId === "severity" || colId === "lineNumber") continue;
    if (colId === "dateTime") {
      const ts = formatLogEntryTimestamp(entry);
      if (ts) parts.push(ts);
      continue;
    }
    const def = getColumnDef(colId);
    if (def) {
      const val = def.accessor(entry);
      if (val != null) parts.push(String(val));
    }
  }

  return parts.join(" ");
}

/**
 * Scan all entries and return ordered array of matching entry IDs.
 */
function computeFindMatches(
  entries: readonly LogEntry[],
  query: string,
  caseSensitive: boolean,
  useRegex: boolean,
  activeColumns: ColumnId[]
): number[] {
  const matcher = buildFindMatcher(query.trim(), caseSensitive, useRegex);
  if (!matcher) return [];

  const matchIds: number[] = [];
  for (const entry of entries) {
    const text = getSearchableText(entry, activeColumns);
    if (matcher(text)) {
      matchIds.push(entry.id);
    }
  }
  return matchIds;
}

export function hasSourceContext(
  activeSource: LogSource | null,
  openFilePath: string | null
): boolean {
  return activeSource !== null || openFilePath !== null;
}

export function getStreamStateSnapshot(
  isLoading: boolean,
  isPaused: boolean,
  activeSource: LogSource | null,
  openFilePath: string | null
): StreamStateSnapshot {
  if (isLoading) {
    return {
      mode: "loading",
      label: "Loading",
    };
  }

  if (!hasSourceContext(activeSource, openFilePath)) {
    return {
      mode: "idle",
      label: "Idle",
    };
  }

  if (isPaused) {
    return {
      mode: "paused",
      label: "Paused",
    };
  }

  return {
    mode: "live",
    label: "Live",
  };
}

export function getActiveSourcePath(source: LogSource | null): string | null {
  if (!source) {
    return null;
  }

  if (source.kind === "known") {
    return source.defaultPath;
  }

  return source.path;
}

export function getActiveSourceLabel(
  source: LogSource | null,
  knownSources: KnownSourceMetadata[]
): string {
  if (!source) {
    return "No source selected";
  }

  if (source.kind === "known") {
    return knownSources.find((item) => item.id === source.sourceId)?.label ?? source.sourceId;
  }

  return getBaseName(source.path) || source.path;
}

export function getSourceFailureReason(status: SourceStatus): string | null {
  if (status.kind !== "missing" && status.kind !== "error") {
    return null;
  }

  return status.detail ?? status.message;
}

function getParserLabel(parser: ParserSelectionInfo["parser"]): string {
  switch (parser) {
    case "ccm":
      return "CCM";
    case "simple":
      return "Simple";
    case "timestamped":
      return "Timestamped";
    case "plain":
      return "Plain text";
    case "windowsFirewall":
      return "Windows Firewall";
    case "iisW3c":
      return "IIS W3C";
    case "panther":
      return "Panther";
    case "cbs":
      return "CBS";
    case "dism":
      return "DISM";
    case "reportingEvents":
      return "ReportingEvents";
    case "msi":
      return "MSI";
    case "psadtLegacy":
      return "PSADT Legacy";
    case "intuneMacOs":
      return "Intune macOS";
    case "intuneDeviceInventory":
      return "Intune Device Inventory";
    case "dhcp":
      return "DHCP Server";
    case "burn":
      return "WiX/Burn";
    case "patchMyPcDetection":
      return "PatchMyPC Detection";
    case "registry":
      return "Registry";
    case "secureBootLog":
      return "Secure Boot Log";
    case "dnsDebug":
      return "DNS Debug Log";
    case "dnsAudit":
      return "DNS Audit (EVTX)";
    case "cmtLog":
      return "CmtLog";
    case "companyPortal":
      return "Company Portal";
  }
}

function getImplementationLabel(
  implementation: ParserSelectionInfo["implementation"]
): string {
  switch (implementation) {
    case "ccm":
      return "CCM parser";
    case "simple":
      return "Simple parser";
    case "genericTimestamped":
      return "Generic timestamped parser";
    case "windowsFirewall":
      return "Windows Firewall";
    case "iisW3c":
      return "IIS W3C Extended Log parser";
    case "reportingEvents":
      return "ReportingEvents parser";
    case "plainText":
      return "Plain text parser";
    case "msi":
      return "MSI verbose parser";
    case "psadtLegacy":
      return "PSADT Legacy parser";
    case "intuneMacOs":
      return "Intune macOS pipe-delimited parser";
    case "intuneDeviceInventory":
      return "Intune Device Inventory parser";
    case "dhcp":
      return "DHCP Server CSV parser";
    case "burn":
      return "WiX/Burn bootstrapper parser";
    case "patchMyPcDetection":
      return "PatchMyPC detection script parser";
    case "registry":
      return "Windows Registry export parser";
    case "secureBootLog":
      return "Secure Boot certificate update parser";
    case "dnsDebug":
      return "DNS debug log parser";
    case "dnsAudit":
      return "DNS audit EVTX parser";
    case "cmtLog":
      return "CmtLog parser";
    case "companyPortal":
      return "Company Portal Windows log parser";
  }
}

function getProvenanceLabel(
  provenance: ParserSelectionInfo["provenance"]
): string {
  switch (provenance) {
    case "dedicated":
      return "Dedicated";
    case "heuristic":
      return "Heuristic";
    case "fallback":
      return "Fallback";
  }
}

function getQualityLabel(quality: ParserSelectionInfo["parseQuality"]): string {
  switch (quality) {
    case "structured":
      return "Structured";
    case "semiStructured":
      return "Semi-structured";
    case "textFallback":
      return "Text fallback";
  }
}

function getFramingLabel(framing: ParserSelectionInfo["recordFraming"]): string {
  switch (framing) {
    case "physicalLine":
      return "Physical lines";
    case "logicalRecord":
      return "Logical records";
  }
}

function getDateOrderLabel(
  dateOrder: ParserSelectionInfo["dateOrder"]
): string | null {
  switch (dateOrder) {
    case "monthFirst":
      return "Month-first dates";
    case "dayFirst":
      return "Day-first dates";
    default:
      return null;
  }
}

export function getParserSelectionDisplay(
  selection: ParserSelectionInfo | null
): ParserSelectionDisplay | null {
  if (!selection) {
    return null;
  }

  return {
    parserLabel: getParserLabel(selection.parser),
    implementationLabel: getImplementationLabel(selection.implementation),
    provenanceLabel: getProvenanceLabel(selection.provenance),
    qualityLabel: getQualityLabel(selection.parseQuality),
    framingLabel: getFramingLabel(selection.recordFraming),
    dateOrderLabel: getDateOrderLabel(selection.dateOrder),
  };
}

export interface AggregateParserDisplay {
  /** How many distinct parsers read the files in the merged stream. */
  parserCount: number;
  /** The single parser's label, or null when the stream mixes parsers. */
  parserLabel: string | null;
  /** The format every file shares, or "Mixed" when they differ. */
  formatLabel: string;
  provenanceLabel: string;
  qualityLabel: string;
}

/**
 * Summarize the parsers behind an aggregate folder stream.
 *
 * Every file in the merged stream was read by whichever parser matched it, so
 * the stream has no single parser selection of its own. Reporting "Unknown
 * format" for a folder whose files were all read by their dedicated parser hid
 * the provenance the analyst needs, and adopting one file's selection would
 * claim a format the other files do not have (#657). Values every file shares
 * are reported as they are; a mix says so.
 */
export function getAggregateParserDisplay(
  files: AggregateSourceFile[]
): AggregateParserDisplay | null {
  if (files.length === 0) {
    return null;
  }

  const formats = new Set(files.map((file) => file.formatDetected));
  const parsers = new Set(files.map((file) => file.parserSelection.parser));
  const provenances = new Set(
    files.map((file) => getProvenanceLabel(file.parserSelection.provenance))
  );
  const qualities = new Set(
    files.map((file) => getQualityLabel(file.parserSelection.parseQuality))
  );
  const soleParser = parsers.size === 1 ? [...parsers][0] : null;

  return {
    parserCount: parsers.size,
    parserLabel: soleParser === null ? null : getParserLabel(soleParser),
    formatLabel: formats.size === 1 ? [...formats][0] : "Mixed",
    provenanceLabel:
      provenances.size === 1 ? [...provenances][0] : "Mixed provenance",
    qualityLabel: qualities.size === 1 ? [...qualities][0] : "Mixed quality",
  };
}

function buildAggregateFileOrder(files: AggregateSourceFile[]): Record<string, number> {
  return Object.fromEntries(files.map((file, index) => [file.filePath, index]));
}

/** Compare native row contents independently of merged display coordinates. */
function sourceRowContent(entry: LogEntry): string {
  const { id: _id, mergeTimestamp: _mergeTimestamp, sourceRecordId, errorCodeSpans = [], ...source } = entry;
  return JSON.stringify([sourceRecordId, source, errorCodeSpans]);
}

/** The replay boundary includes only the accepted snapshot and rows since emitted. */
function representedLine(merged: MergedTabState, path: string): number {
  return merged.representedThrough?.[path] ?? 0;
}

function canShareImeLine(entry: LogEntry): boolean {
  return entry.format === "Ccm" ||
    (entry.format === "Plain" && entry.tags?.includes("cmtrace:unparsed-ime-record") === true);
}

// A single physical line can contain multiple complete IME records.
function afterReplayBoundary(row: LogEntry, line: number, ordinal: number): boolean {
  return row.lineNumber > line ||
    (row.lineNumber === line && canShareImeLine(row) && (row.sourceRecordId ?? -1) > ordinal);
}

function matchesContinuation(
  row: LogEntry, amendment: TailEntryAmendment, through: number,
): boolean {
  const start = amendment.messageUtf16Start;
  if (row.message[start] !== "\n" || through > entryEndLine(row) ||
      !canApplyTailAmendment({ ...row, message: row.message.slice(0, start) }, amendment)) return false;
  const lines = through - amendment.continuationStartLine + 1;
  const expected = row.message.slice(start).split("\n").slice(0, lines + 1).join("\n");
  const actual = amendment.messageSuffix.split("\n").slice(0, lines + 1).join("\n");
  const end = start + expected.length;
  return expected === actual &&
    JSON.stringify((row.errorCodeSpans ?? []).filter(span => span.end > start && span.start < end)) ===
    JSON.stringify(amendment.errorCodeSpans.filter(span => span.start < end));
}

function freshMergedRows(
  incoming: readonly LogEntry[], displayed: readonly LogEntry[], filePath: string, through: number,
): LogEntry[] {
  // IME can emit another record before LF, even on a multiline record's last line.
  let lastRecord: number | undefined;
  if (incoming.some(row => row.lineNumber === through && canShareImeLine(row))) {
    for (const row of displayed) {
      if (row.filePath !== filePath || row.retiredSource || row.sourceRecordId === undefined ||
          !canShareImeLine(row) || entryEndLine(row) > through) continue;
      // IME attributes can wrap beyond the rendered message. Use the source
      // ordinal to admit a later record at the snapshot's physical boundary.
      lastRecord = Math.max(lastRecord ?? -1, row.sourceRecordId);
    }
  }
  return incoming.filter(row => {
    if (row.lineNumber > through) return true;
    if (row.lineNumber !== through || !canShareImeLine(row) || lastRecord === undefined ||
        row.sourceRecordId === undefined || row.sourceRecordId <= lastRecord) return false;
    lastRecord = row.sourceRecordId;
    return true;
  });
}

function withTailCursor(
  merged: MergedTabState, filePath: string, observed: number, represented: number,
): MergedTabState {
  return {
    ...merged,
    tailCursors: { ...merged.tailCursors, [filePath]: observed },
    representedThrough: { ...merged.representedThrough, [filePath]: represented },
  };
}

function mergedRowIdentity(merged: MergedTabState, row: LogEntry) {
  return row.retiredSource ? row.retiredSource.identity : merged.tailEvents?.[row.filePath]?.sourceIdentity;
}

/** Keep both watcher histories, but show a verified physical record only once. */
function projectMerged(merged: MergedTabState, state?: LogState) {
  const { mergedEntries, tailEvents, fileVisibility } = merged;
  const identityOf = (row: LogEntry) => mergedRowIdentity(merged, row);
  const owners = new Map<string, string>();
  const shared = new Set<string>();
  for (const row of mergedEntries) {
    const identity = identityOf(row);
    if (!identity || row.sourceRecordId === undefined) continue;
    const owner = owners.get(identity);
    if (owner === undefined) owners.set(identity, row.filePath);
    else if (owner !== row.filePath) shared.add(identity);
  }

  const excluded = new Set<number>();
  let selection: number | undefined;
  if (shared.size) {
    const preferred = new Map<string, LogEntry>();
    // Prefer a visible copy, then the live one that still supports source navigation.
    const priority = (row: LogEntry) =>
      (fileVisibility[row.filePath] !== false ? 2 : 0) + (row.retiredSource ? 0 : 1);
    for (const row of mergedEntries) {
      const identity = identityOf(row);
      if (!identity || !shared.has(identity) || row.sourceRecordId === undefined) continue;
      // Paths can differ. Require the same generation, ordinal, line and full contents.
      const generation = row.retiredSource
        ? row.retiredSource.generation
        : tailEvents?.[row.filePath]?.generation;
      const key = sourceRowContent({ ...row, filePath: `${identity}:${generation ?? 0}`, retiredSource: undefined });
      const copy = preferred.get(key);
      if (!copy) {
        preferred.set(key, row);
        continue;
      }
      if (copy.filePath === row.filePath) continue;
      const [keep, omit] = priority(row) > priority(copy) ? [row, copy] : [copy, row];
      preferred.set(key, keep);
      excluded.add(omit.id);
      if (state?.sourceOpenMode === "merged" && (selection ?? state.selectedId) === omit.id &&
          fileVisibility[keep.filePath] !== false) selection = keep.id;
    }
  }
  const excludedAliasIds = excluded.size ? excluded : undefined;
  return {
    mergedTabState: { ...merged, excludedAliasIds },
    entries: filterByVisibility(mergedEntries, fileVisibility, excludedAliasIds),
    ...(selection === undefined ? {} : { selectedId: selection }),
  };
}

function withMergedEntries(state: LogState, merged: MergedTabState, mergedEntries: LogEntry[]) {
  return projectMerged({
    ...merged,
    mergedEntries,
    cacheKey: buildMergeCacheKey(merged.sourceFilePaths, countEntriesByFile(mergedEntries)),
  }, state);
}

function compareMergedLogEntries(
  left: LogEntry,
  right: LogEntry,
  fileOrder: Record<string, number>
): number {
  if (left.timestamp != null && right.timestamp != null && left.timestamp !== right.timestamp) {
    return left.timestamp - right.timestamp;
  }

  if (left.timestamp != null && right.timestamp == null) {
    return -1;
  }

  if (left.timestamp == null && right.timestamp != null) {
    return 1;
  }

  const leftOrder = fileOrder[left.filePath] ?? Number.MAX_SAFE_INTEGER;
  const rightOrder = fileOrder[right.filePath] ?? Number.MAX_SAFE_INTEGER;

  if (leftOrder !== rightOrder) {
    return leftOrder - rightOrder;
  }

  if (left.lineNumber !== right.lineNumber) {
    return left.lineNumber - right.lineNumber;
  }

  return left.message.localeCompare(right.message);
}

function buildToolbarKnownSourceFamilies(
  sources: KnownSourceMetadata[]
): KnownSourceToolbarFamily[] {
  const families = new Map<string, KnownSourceToolbarFamily>();

  for (const source of sources) {
    const grouping = source.grouping;
    const familyId = grouping?.familyId ?? UNGROUPED_TOOLBAR_GROUP_ID;
    const familyLabel = grouping?.familyLabel ?? UNGROUPED_TOOLBAR_GROUP_LABEL;
    const groupId = grouping
      ? `${grouping.familyId}:${grouping.groupId}`
      : UNGROUPED_TOOLBAR_GROUP_ID;
    const groupLabel = grouping?.groupLabel ?? UNGROUPED_TOOLBAR_GROUP_LABEL;
    const groupOrder = grouping?.groupOrder ?? LAST_SORT_ORDER;
    const familySortOrder = grouping?.groupOrder ?? LAST_SORT_ORDER;

    let family = families.get(familyId);
    if (!family) {
      family = {
        id: familyId,
        label: familyLabel,
        sortOrder: familySortOrder,
        groups: [],
      };
      families.set(familyId, family);
    }

    if (familySortOrder < family.sortOrder) {
      family.sortOrder = familySortOrder;
    }

    let group = family.groups.find((g) => g.id === groupId);
    if (!group) {
      group = {
        id: groupId,
        label: groupLabel,
        sortOrder: groupOrder,
        sources: [],
      };
      family.groups.push(group);
    }

    group.sources.push(source);
  }

  return Array.from(families.values())
    .map((family) => ({
      ...family,
      groups: family.groups
        .map((group) => ({
          ...group,
          sources: [...group.sources].sort((a, b) => {
            const aOrder = a.grouping?.sourceOrder ?? LAST_SORT_ORDER;
            const bOrder = b.grouping?.sourceOrder ?? LAST_SORT_ORDER;
            return aOrder !== bOrder
              ? aOrder - bOrder
              : a.label.localeCompare(b.label);
          }),
        }))
        .sort((a, b) =>
          a.sortOrder !== b.sortOrder
            ? a.sortOrder - b.sortOrder
            : a.label.localeCompare(b.label)
        ),
    }))
    .sort((a, b) =>
      a.sortOrder !== b.sortOrder
        ? a.sortOrder - b.sortOrder
        : a.label.localeCompare(b.label)
    );
}

interface LogState {
  entries: LogEntry[];
  selectedId: number | null;
  isPaused: boolean;
  isLoading: boolean;
  sourceOpenMode: SourceOpenMode;
  formatDetected: LogFormat | null;
  parserSelection: ParserSelectionInfo | null;
  totalLines: number;
  /** Currently selected/tailed file path. */
  openFilePath: string | null;
  /** Broad source container (file, folder, or known source). */
  activeSource: LogSource | null;
  /** Folder entries for folder-like sources. */
  sourceEntries: FolderEntry[];
  /** Evidence bundle metadata when the active folder is a recognized bundle root. */
  bundleMetadata: EvidenceBundleMetadata | null;
  /** Known source metadata catalog for menu/sidebar usage. */
  knownSources: KnownSourceMetadata[];
  /** Toolbar-ready grouped known source catalog. */
  knownSourceToolbarFamilies: KnownSourceToolbarFamily[];
  /** Selected file inside the active source container. */
  selectedSourceFilePath: string | null;
  /** Included files when the active source is loaded as an aggregate folder stream. */
  aggregateFiles: AggregateSourceFile[];
  /** Changes when an accepted tail source or its initial rows are replaced. */
  aggregateTailGeneration: number;
  /** Basename-only startup warning for this tail generation, separate from load diagnostics. */
  watchStartNotice: { message: string } | null;
  /** File Status ownership survives dismissal of the pane notice. */
  watchStartStatus: { original: SourceStatus; issued: SourceStatus } | null;
  /** User-visible source loading/selection state. */
  sourceStatus: SourceStatus;
  highlightText: string;
  highlightCaseSensitive: boolean;
  findQuery: string;
  findCaseSensitive: boolean;
  findUseRegex: boolean;
  findRegexError: string | null;
  findMatchIds: number[];
  findCurrentIndex: number;
  /** Byte offset reached by the accepted file parse. */
  byteOffset: number;
  ordinaryTailSeed?: string;
  /** Which columns to show — derived from detected parser, not a user preference. */
  activeColumns: ColumnId[];
  /** Folder loading progress (0–1) while progressive loading is active, null otherwise. */
  folderLoadProgress: number | null;
  /** Request generation that owns parse-progress events for the active batch. */
  folderLoadRequestId: number | null;
  /** Name of the file currently being parsed during folder loading. */
  folderLoadCurrentFile: string | null;
  /** Total file count in the current folder load. */
  folderLoadTotalFiles: number | null;
  /** Number of files completed so far. */
  folderLoadCompletedFiles: number | null;
  /** GUID→app name map built from "Get policies" log entries. */
  guidNameMap: Record<string, string>;
  mergedTabState: MergedTabState | null;
  correlationWindowMs: number;
  autoCorrelate: boolean;
  correlatedEntries: CorrelatedEntry[];
  diffState: DiffState | null;
  /** The retained view to resume when its comparison closes. */
  preDiffSourceOpenMode: Exclude<SourceOpenMode, "diff">;
  /** One navigation request against the loaded entries at the time it was submitted. */
  pendingScrollTarget: { filePath: string; lineNumber: number; entries: LogEntry[] } | null;

  firewallSources: Record<string, FirewallSourceState>;
  ordinaryWatchEpochs: ReadonlyMap<string, number>;
  beginOrdinaryWatches: (watches: ReadonlyMap<string, number>) => void;
  endOrdinaryWatches: (watches: ReadonlyMap<string, number>) => void;
  registerFirewallSource: (snapshot: ParseResult) => void;
  beginFirewallWatch: (filePath: string, epoch: number) => FirewallControlToken | undefined;
  endFirewallWatch: (filePath: string, token: FirewallControlToken, reason?: "reread") => void;
  applyFirewallTail: (payload: TailPayload) => void;

  hasActiveSource: () => boolean;
  canRefreshSource: () => boolean;
  hasFindSession: () => boolean;
  setEntries: (entries: LogEntry[], ordinaryTailSeed?: string) => void;
  appendEntries: (entries: LogEntry[]) => void;
  /** Append a validated bounded suffix to an incomplete rendered record. */
  amendEntry: (amendment: TailEntryAmendment) => void;
  /** Replace the single-file view after a tailed file was truncated/rotated. */
  resetEntries: (entries: LogEntry[], ordinaryTailSeed?: string) => void;
  selectEntry: (id: number | null) => void;
  togglePause: () => void;
  setLoading: (loading: boolean) => void;
  setFormatDetected: (format: LogFormat | null) => void;
  setParserSelection: (selection: ParserSelectionInfo | null) => void;
  setTotalLines: (count: number) => void;
  setOpenFilePath: (path: string | null) => void;
  setActiveSource: (source: LogSource | null) => void;
  setSourceEntries: (entries: FolderEntry[]) => void;
  setBundleMetadata: (metadata: EvidenceBundleMetadata | null) => void;
  setKnownSources: (sources: KnownSourceMetadata[]) => void;
  setSelectedSourceFilePath: (path: string | null) => void;
  setSourceStatus: (status: SourceStatus) => void;
  clearSourceStatus: () => void;
  setByteOffset: (offset: number) => void;
  setActiveColumns: (columns: ColumnId[]) => void;
  setSourceOpenMode: (mode: SourceOpenMode) => void;
  setAggregateFiles: (files: AggregateSourceFile[]) => void;
  setHighlightText: (text: string) => void;
  setHighlightCaseSensitive: (sensitive: boolean) => void;
  setFindQuery: (text: string) => void;
  setFindCaseSensitive: (sensitive: boolean) => void;
  setFindUseRegex: (useRegex: boolean) => void;
  recomputeFindMatches: () => void;
  appendAggregateEntries: (filePath: string, entries: LogEntry[]) => void;
  /** Append a validated suffix while preserving an aggregate row's display id. */
  amendAggregateEntry: (filePath: string, amendment: TailEntryAmendment) => void;
  /** Advance one aggregate file's authoritative physical line count. */
  observeAggregateTailLine: (filePath: string, lineNumber: number) => void;
  /** Accumulate incremental parser/framing coverage gaps for one aggregate file. */
  recordAggregateTailParseErrors: (filePath: string, parseErrors: number) => void;
  /** Replace one file's entries in an aggregate stream after it was truncated/rotated. */
  resetAggregateEntries: (filePath: string, entries: LogEntry[], ordinaryTailSeed?: string) => void;
  findNext: (trigger: string) => void;
  findPrevious: (trigger: string) => void;
  clearFind: () => void;
  clearActiveFile: () => void;
  clear: () => void;
  setFolderLoadRequestId: (requestId: number | null) => void;
  setFolderLoadProgress: (progress: {
    current: number;
    total: number;
    currentFile: string;
  } | null) => void;
  setPendingScrollTarget: (target: { filePath: string; lineNumber: number } | null) => void;
  createMergedTab: (sourceFilePaths: string[]) => void;
  closeMergedTab: () => void;
  /** Insert tailed lines from one source file into the merged timeline. */
  appendMergedEntries: (filePath: string, entries: LogEntry[], observedThroughLine?: number | null) => void;
  /** Apply a tailed continuation to a multi-line record in the merged timeline. */
  amendMergedEntry: (filePath: string, amendment: TailEntryAmendment, replaySeverity?: LogEntry["severity"]) => void;
  /** One merged source was truncated/rotated: replace its lines with the fresh read. */
  admitMergedTail: (payload: TailPayload) => {
    sequence: number;
    reset: boolean;
    replayAmendment?: ReplayAmendment;
    retiredSource?: RetiredLogSource;
    retiredFinalBatch?: RetiredTailFinalBatch;
  } | null;
  resetMergedEntries: (
    filePath: string,
    entries: LogEntry[],
    observedThroughLine?: number | null,
    retiredSource?: RetiredLogSource,
    retiredFinalBatch?: RetiredTailFinalBatch,
    retiredReplay?: ReplayAmendment,
  ) => void;
  setFileVisibility: (filePath: string, visible: boolean) => void;
  setAllFileVisibility: (visible: boolean) => void;
  setCorrelationWindowMs: (ms: number) => void;
  setAutoCorrelate: (enabled: boolean) => void;
  updateCorrelation: () => void;
  createDiff: (sourceA: DiffSource, sourceB: DiffSource) => void;
  closeDiff: () => void;
  setDiffDisplayMode: (mode: "side-by-side" | "unified") => void;
}

/** The source whose rows are retained underneath a comparison. */
export function getTailSourceOpenMode(state: {
  sourceOpenMode: SourceOpenMode;
  preDiffSourceOpenMode: Exclude<SourceOpenMode, "diff">;
}): Exclude<SourceOpenMode, "diff"> {
  return state.sourceOpenMode === "diff" ? state.preDiffSourceOpenMode : state.sourceOpenMode;
}

export function hasDisplayedEntries(state: LogState): boolean {
  const comparison = state.sourceOpenMode === "diff" ? state.diffState : null;
  return comparison
    ? comparison.entriesA.length > 0 || comparison.entriesB.length > 0
    : state.entries.length > 0;
}

export function getSelectedLogEntry(state: LogState): LogEntry | null {
  const { selectedId, sourceOpenMode, diffState, entries } = state;
  if (selectedId === null) return null;
  if (sourceOpenMode === "diff") {
    return diffState?.entriesA.find((entry) => entry.id === selectedId) ??
      diffState?.entriesB.find((entry) => entry.id === selectedId) ?? null;
  }
  return entries.find((entry) => entry.id === selectedId) ?? null;
}

/** Debounced version of recomputeAndSetMatches for keystroke-driven updates. */
let recomputeTimer: ReturnType<typeof setTimeout> | null = null;
const RECOMPUTE_DEBOUNCE_MS = 150;

function debouncedRecomputeAndSetMatches(): void {
  if (recomputeTimer !== null) clearTimeout(recomputeTimer);
  recomputeTimer = setTimeout(() => {
    recomputeTimer = null;
    recomputeAndSetMatches(true);
  }, RECOMPUTE_DEBOUNCE_MS);
}

/** Recompute matches and update store state. Called on query/option changes. */
function recomputeAndSetMatches(selectMatch = false): void {
  const state = useLogStore.getState();
  if (state.sourceOpenMode === "diff" && !selectMatch) return;
  if (selectMatch && recomputeTimer !== null) {
    clearTimeout(recomputeTimer);
    recomputeTimer = null;
  }
  const query = state.findQuery.trim();

  if (!query) {
    useLogStore.setState({ findMatchIds: [], findCurrentIndex: -1, findRegexError: null });
    return;
  }

  // Validate regex before computing
  if (state.findUseRegex) {
    try {
      new RegExp(query, state.findCaseSensitive ? "" : "i");
    } catch (e) {
      useLogStore.setState({
        findMatchIds: [],
        findCurrentIndex: -1,
        findRegexError: e instanceof Error ? e.message : "Invalid regex",
      });
      return;
    }
  }

  const comparison = state.sourceOpenMode === "diff" ? state.diffState : null;
  const entries = comparison ? getDiffDisplayEntries(comparison) : state.entries;
  const matchIds = computeFindMatches(
    entries,
    query,
    state.findCaseSensitive,
    state.findUseRegex,
    comparison ? ["dateTime", "component"] : state.activeColumns
  );

  if (!selectMatch && state.selectedId !== null) {
    const previousMatch = state.findMatchIds[state.findCurrentIndex];
    const selectedIndex = matchIds.indexOf(state.selectedId);
    useLogStore.setState({
      findMatchIds: matchIds,
      findCurrentIndex: selectedIndex >= 0 ? selectedIndex : matchIds.indexOf(previousMatch),
      findRegexError: null,
    });
    return;
  }

  // Try to keep current position near the previously selected entry
  let newIndex = -1;
  if (matchIds.length > 0) {
    if (state.selectedId !== null) {
      const idx = matchIds.indexOf(state.selectedId);
      if (idx >= 0) {
        newIndex = idx;
      } else {
        // Find the nearest match after the current selection by entry order
        const selectedEntryIdx = entries.findIndex((e) => e.id === state.selectedId);
        if (selectedEntryIdx >= 0) {
          const entryIdToIndex = new Map(entries.map((e, i) => [e.id, i]));
          let candidateIndex = -1;
          for (let i = 0; i < matchIds.length; i++) {
            const matchEntryIdx = entryIdToIndex.get(matchIds[i]);
            if (matchEntryIdx !== undefined && matchEntryIdx > selectedEntryIdx) {
              candidateIndex = i;
              break;
            }
          }
          newIndex = candidateIndex >= 0 ? candidateIndex : 0;
        } else {
          newIndex = 0;
        }
      }
    } else {
      newIndex = 0;
    }
  }

  useLogStore.setState({
    findMatchIds: matchIds,
    findCurrentIndex: newIndex,
    findRegexError: null,
    ...(newIndex >= 0 ? { selectedId: matchIds[newIndex] } : {}),
  });
  if (selectMatch && state.sourceOpenMode === "merged") {
    useLogStore.getState().updateCorrelation();
  }
}

export function withoutWatchStartFailure(state: LogState) {
  const prior = state.watchStartStatus;
  return {
    sourceStatus: prior?.issued === state.sourceStatus ? prior.original : state.sourceStatus,
    watchStartNotice: null,
    watchStartStatus: null,
  };
}

function retireOrdinaryWatches(state: LogState) {
  return {
    ordinaryWatchEpochs: new Map<string, number>(),
    aggregateTailGeneration: state.aggregateTailGeneration + 1,
    ...withoutWatchStartFailure(state),
  };
}

function carryPendingScrollTarget(
  state: LogState,
  entries: LogEntry[],
  resetFilePath?: string,
): LogState["pendingScrollTarget"] {
  const target = state.pendingScrollTarget;
  if (!target || target.entries !== state.entries || target.filePath === resetFilePath) return null;
  return { ...target, entries };
}

export const useLogStore = create<LogState>((set, get) => ({
  ordinaryWatchEpochs: new Map(),
  beginOrdinaryWatches: (ordinaryWatchEpochs) => set({ ordinaryWatchEpochs }),
  endOrdinaryWatches: (watches) => set((state) => {
    let remaining: Map<string, number> | undefined;
    for (const [path, epoch] of watches) {
      if (state.ordinaryWatchEpochs.get(path) !== epoch) continue;
      remaining ??= new Map(state.ordinaryWatchEpochs);
      remaining.delete(path);
    }
    return remaining ? { ordinaryWatchEpochs: remaining } : state;
  }),
  firewallSources: {},
  registerFirewallSource: (snapshot) => set(state => {
    const sources = { ...state.firewallSources };
    const source = sourceFromSnapshot(snapshot, sources[snapshot.filePath]);
    if (source) sources[snapshot.filePath] = source;
    else delete sources[snapshot.filePath];
    return { firewallSources: sources };
  }),
  beginFirewallWatch: (filePath, epoch) => {
    let token: FirewallControlToken | undefined;
    set(state => {
      const source = state.firewallSources[filePath];
      if (!source || source.displaced || !Number.isSafeInteger(epoch) || epoch <= source.watchEpoch) return state;
      token = { sourceSessionId: source.sessionId, watchEpoch: epoch };
      return { firewallSources: { ...state.firewallSources, [filePath]: { ...source, watchEpoch: token.watchEpoch, active: true } } };
    });
    return token;
  },
  endFirewallWatch: (filePath, token, reason) => set(state => {
    const source = state.firewallSources[filePath];
    if (!sameFirewallControl(source, token)) return state;
    const ended = { ...source, active: false, ...(reason === "reread" && { displaced: true }) };
    return { firewallSources: { ...state.firewallSources, [filePath]: ended } };
  }),
  applyFirewallTail: (payload) => {
    let applied = false;
    let acceptedSource: FirewallSourceState | undefined;
    set(state => {
      const mode = getTailSourceOpenMode(state);
      const aggregate = mode === "aggregate-folder";
      const ownsSource = aggregate
        ? state.aggregateFiles.some(file => file.filePath === payload.filePath)
        : mode === "single-file" && state.openFilePath === payload.filePath;
      if (!ownsSource) return state;
      const source = state.firewallSources[payload.filePath];
      if (!source) return state;
      const reconciled = reconcileFirewallRows(state.entries, source, payload, aggregate);
      if (!reconciled) return state;
      const observed = payload.observedThroughLine ?? 0;
      const aggregateFiles = aggregate ? state.aggregateFiles.map(file => file.filePath === payload.filePath ? {
        ...file, totalLines: payload.reset ? observed : Math.max(file.totalLines, observed),
        parseErrors: reconciled.source.parseErrors, firewallCoverage: reconciled.source.coverage, firewallDecoding: reconciled.source.decoding,
      } : file) : state.aggregateFiles;
      const entries = reconciled.entries;
      if (aggregate) {
        const fileOrder = buildAggregateFileOrder(aggregateFiles);
        entries.sort((left, right) => compareMergedLogEntries(left, right, fileOrder));
      }
      applied = true;
      acceptedSource = reconciled.source;
      return { entries, aggregateFiles,
        pendingScrollTarget: payload.reset && !aggregate
          ? null
          : carryPendingScrollTarget(state, entries, payload.reset ? payload.filePath : undefined),
        firewallSources: { ...state.firewallSources, [payload.filePath]: reconciled.source },
        totalLines: aggregate ? aggregateFiles.reduce((sum, file) => sum + file.totalLines, 0) : payload.reset ? observed : Math.max(state.totalLines, observed),
        guidNameMap: buildGuidNameMap(entries),
        selectedId: state.sourceOpenMode !== "diff" && state.selectedId !== null &&
          !entries.some(row => row.id === state.selectedId) ? null : state.selectedId };
    });
    if (applied) {
      const state = get();
      const cached = getCachedTabSnapshot(payload.filePath);
      const source = state.firewallSources[payload.filePath];
      const mode = getTailSourceOpenMode(state);
      const aggregate = mode === "aggregate-folder";
      const ownsView = aggregate
        ? state.aggregateFiles.some(file => file.filePath === payload.filePath)
        : mode === "single-file" && state.openFilePath === payload.filePath;
      // Subscribers can replace the source or active view during publication.
      if (cached && source && source === acceptedSource && ownsView) {
        const entries = state.entries
          .filter(row => row.filePath === payload.filePath)
          .map(row => ({ ...row, id: source.sourceIds[row.lineNumber] }));
        // The cached tab reopens as a single file, where rows follow their source lines.
        if (aggregate) entries.sort((left, right) => left.lineNumber - right.lineNumber);
        const totalLines = aggregate
          ? state.aggregateFiles.find(file => file.filePath === payload.filePath)?.totalLines ?? cached.totalLines
          : state.totalLines;
        setCachedTabSnapshot(payload.filePath, { ...cached, entries, totalLines });
      }
      recomputeAndSetMatches();
    }
  },
  entries: [],
  selectedId: null,
  isPaused: false,
  isLoading: false,
  sourceOpenMode: null,
  formatDetected: null,
  parserSelection: null,
  totalLines: 0,
  openFilePath: null,
  activeSource: null,
  sourceEntries: [],
  bundleMetadata: null,
  knownSources: [],
  knownSourceToolbarFamilies: [],
  selectedSourceFilePath: null,
  aggregateFiles: [],
  aggregateTailGeneration: 0,
  watchStartNotice: null,
  watchStartStatus: null,
  sourceStatus: {
    kind: "idle",
    message: "Ready",
  },
  highlightText: "",
  highlightCaseSensitive: false,
  findQuery: "",
  findCaseSensitive: false,
  findUseRegex: false,
  findRegexError: null,
  findMatchIds: [],
  findCurrentIndex: -1,
  byteOffset: 0,
  folderLoadProgress: null,
  folderLoadRequestId: null,
  folderLoadCurrentFile: null,
  folderLoadTotalFiles: null,
  folderLoadCompletedFiles: null,
  activeColumns: DEFAULT_COLUMNS,
  guidNameMap: {},
  mergedTabState: null,
  correlationWindowMs: 1000,
  autoCorrelate: true,
  correlatedEntries: [],
  diffState: null,
  preDiffSourceOpenMode: null,
  pendingScrollTarget: null,

  hasActiveSource: () => {
    const state = get();
    return hasSourceContext(state.activeSource, state.openFilePath);
  },
  canRefreshSource: () => {
    const state = get();
    return !state.isLoading && hasSourceContext(state.activeSource, state.openFilePath);
  },
  hasFindSession: () => get().findQuery.trim().length > 0 && get().findMatchIds.length > 0,
  setEntries: (entries, ordinaryTailSeed) => {
    set((state) => ({
      ...retireOrdinaryWatches(state),
      ordinaryTailSeed,
      entries,
      guidNameMap: buildGuidNameMap(entries),
      selectedId:
        state.sourceOpenMode !== "diff" && state.selectedId !== null &&
        !entries.some((entry) => entry.id === state.selectedId)
          ? null
          : state.selectedId,
    }));
    if (get().sourceOpenMode !== "diff") recomputeAndSetMatches(true);
  },
  appendEntries: (newEntries) => {
    set((state) => {
      const entries = [...state.entries, ...newEntries];
      return {
        entries,
        pendingScrollTarget: carryPendingScrollTarget(state, entries),
        totalLines: maxEntryEndLine(newEntries, state.totalLines),
        guidNameMap: mergeGuidNameMap(state.guidNameMap, newEntries),
      };
    });
    recomputeAndSetMatches();
  },
  amendEntry: (amendment) => {
    let amendmentApplied = false;
    set((state) => {
      const entryIndex = state.entries.findIndex(
        (entry) =>
          entry.id === amendment.entryId &&
          canApplyTailAmendment(entry, amendment),
      );
      if (entryIndex < 0) {
        return state;
      }

      amendmentApplied = true;
      const entries = [...state.entries];
      entries[entryIndex] = applyTailAmendment(entries[entryIndex], amendment);
      return {
        entries,
        pendingScrollTarget: carryPendingScrollTarget(state, entries),
        totalLines: Math.max(
          state.totalLines,
          amendment.continuationEndLine,
        ),
        guidNameMap: buildGuidNameMap(entries),
      };
    });
    if (amendmentApplied) {
      recomputeAndSetMatches();
    }
  },
  resetEntries: (newEntries, ordinaryTailSeed) => {
    // The tailed file was truncated/rotated: `newEntries` are a fresh read from
    // the start of the file, so replace the whole view instead of appending.
    // Without this, rotated logs accumulate forever and eventually OOM.
    set((state) => ({
      entries: newEntries,
      ...(ordinaryTailSeed ? { ordinaryTailSeed, byteOffset: 0 } : {}),
      totalLines: newEntries.length,
      guidNameMap: buildGuidNameMap(newEntries),
      selectedId:
        state.sourceOpenMode !== "diff" && state.selectedId !== null &&
        !newEntries.some((entry) => entry.id === state.selectedId)
          ? null
          : state.selectedId,
    }));
    recomputeAndSetMatches();
  },
  appendAggregateEntries: (filePath, newEntries) => {
    set((state) => {
      if (
        state.aggregateFiles.length > 0 &&
        !state.aggregateFiles.some((file) => file.filePath === filePath)
      ) {
        return state;
      }

      const nextId = state.entries.reduce(
        (maxId, entry) => Math.max(maxId, entry.id),
        -1
      ) + 1;
      const entriesWithIds = newEntries.map((entry, index) => ({
        ...entry,
        filePath,
        id: nextId + index,
      }));
      const fileOrder = buildAggregateFileOrder(state.aggregateFiles);
      const entries = [...state.entries, ...entriesWithIds].sort((left, right) =>
        compareMergedLogEntries(left, right, fileOrder)
      );
      const highestLine = newEntries.reduce(
        (maximum, entry) => Math.max(maximum, entry.lineNumber),
        0,
      );
      const aggregateFiles = state.aggregateFiles.map((file) =>
        file.filePath === filePath
          ? { ...file, totalLines: Math.max(file.totalLines, highestLine) }
          : file,
      );

      return {
        entries,
        pendingScrollTarget: carryPendingScrollTarget(state, entries),
        aggregateFiles,
        totalLines:
          aggregateFiles.length > 0
            ? aggregateFiles.reduce((sum, file) => sum + file.totalLines, 0)
            : state.totalLines + entriesWithIds.length,
        guidNameMap: mergeGuidNameMap(state.guidNameMap, newEntries),
      };
    });
    recomputeAndSetMatches();
  },
  amendAggregateEntry: (filePath, amendment) => {
    let amendmentApplied = false;
    set((state) => {
      const entryIndex = state.entries.findIndex(
        (entry) =>
          entry.filePath === filePath &&
          canApplyTailAmendment(entry, amendment),
      );
      if (entryIndex < 0) {
        return state;
      }

      amendmentApplied = true;
      const amendedEntry = applyTailAmendment(
        state.entries[entryIndex],
        amendment,
      );
      const entries = [...state.entries];
      entries[entryIndex] = amendedEntry;
      const isTrackedFile = state.aggregateFiles.some(
        (file) => file.filePath === filePath,
      );
      const aggregateFiles = isTrackedFile
        ? state.aggregateFiles.map((file) =>
            file.filePath === filePath
              ? {
                  ...file,
                  totalLines: Math.max(
                    file.totalLines,
                    amendment.continuationEndLine,
                  ),
                }
              : file,
          )
        : state.aggregateFiles;
      return {
        entries,
        pendingScrollTarget: carryPendingScrollTarget(state, entries),
        aggregateFiles,
        totalLines: isTrackedFile
          ? aggregateFiles.reduce((sum, file) => sum + file.totalLines, 0)
          : Math.max(state.totalLines, amendment.continuationEndLine),
        guidNameMap: mergeGuidNameMap(state.guidNameMap, [amendedEntry]),
      };
    });
    if (amendmentApplied) {
      recomputeAndSetMatches();
    }
  },
  observeAggregateTailLine: (filePath, lineNumber) => {
    set((state) => {
      const targetFile = state.aggregateFiles.find(
        (file) => file.filePath === filePath,
      );
      if (!targetFile || lineNumber <= targetFile.totalLines) {
        return state;
      }

      const aggregateFiles = state.aggregateFiles.map((file) =>
        file.filePath === filePath ? { ...file, totalLines: lineNumber } : file,
      );
      return {
        aggregateFiles,
        totalLines: aggregateFiles.reduce(
          (sum, file) => sum + file.totalLines,
          0,
        ),
      };
    });
  },
  recordAggregateTailParseErrors: (filePath, parseErrors) => {
    set((state) => {
      if (!Number.isSafeInteger(parseErrors) || parseErrors <= 0) {
        return state;
      }
      const targetFile = state.aggregateFiles.find(
        (file) => file.filePath === filePath,
      );
      if (!targetFile) {
        return state;
      }

      return {
        aggregateFiles: state.aggregateFiles.map((file) =>
          file.filePath === filePath
            ? { ...file, parseErrors: file.parseErrors + parseErrors }
            : file,
        ),
      };
    });
  },
  resetAggregateEntries: (filePath, newEntries, ordinaryTailSeed) => {
    // One file in the aggregate stream was truncated/rotated: drop its stale
    // entries and re-insert the fresh read, keeping the merged sort order.
    set((state) => {
      const remaining = state.entries.filter((entry) => entry.filePath !== filePath);
      const nextId = remaining.reduce(
        (maxId, entry) => Math.max(maxId, entry.id),
        -1
      ) + 1;
      const entriesWithIds = newEntries.map((entry, index) => ({
        ...entry,
        filePath,
        id: nextId + index,
      }));
      const fileOrder = buildAggregateFileOrder(state.aggregateFiles);
      const entries = [...remaining, ...entriesWithIds].sort((left, right) =>
        compareMergedLogEntries(left, right, fileOrder)
      );
      const highestLine = newEntries.reduce(
        (maximum, entry) => Math.max(maximum, entry.lineNumber),
        0,
      );
      const aggregateFiles = state.aggregateFiles.map((file) =>
        file.filePath === filePath
          ? { ...file, totalLines: highestLine, ordinaryTailSeed: ordinaryTailSeed ?? file.ordinaryTailSeed }
          : file,
      );

      return {
        entries,
        pendingScrollTarget: carryPendingScrollTarget(state, entries, filePath),
        aggregateFiles,
        totalLines:
          aggregateFiles.length > 0
            ? aggregateFiles.reduce((sum, file) => sum + file.totalLines, 0)
            : entries.length,
        guidNameMap: buildGuidNameMap(entries),
        selectedId:
          state.sourceOpenMode !== "diff" && state.selectedId !== null &&
          !remaining.some((entry) => entry.id === state.selectedId)
            ? null
            : state.selectedId,
      };
    });
    recomputeAndSetMatches();
  },
  selectEntry: (id) => {
    set({ selectedId: id });
    setTimeout(() => useLogStore.getState().updateCorrelation(), 0);
  },
  togglePause: () => set((state) => ({ isPaused: !state.isPaused })),
  setLoading: (loading) => set({ isLoading: loading }),
  setFormatDetected: (format) => set({ formatDetected: format }),
  setParserSelection: (selection) => set({ parserSelection: selection }),
  setTotalLines: (count) => set({ totalLines: count }),
  setSourceOpenMode: (mode) => set((state) => ({
    sourceOpenMode: mode,
    ...(mode !== "diff" && mode !== getTailSourceOpenMode(state)
      ? retireOrdinaryWatches(state)
      : {}),
  })),
  setAggregateFiles: (files) =>
    set((state) => ({
      ...retireOrdinaryWatches(state),
      aggregateFiles: files,
    })),
  setOpenFilePath: (path) =>
    set((state) => ({
      ...(path !== state.openFilePath && getTailSourceOpenMode(state) === "single-file"
        ? retireOrdinaryWatches(state)
        : {}),
      openFilePath: path,
      selectedSourceFilePath: path,
    })),
  setActiveSource: (source) => set({ activeSource: source }),
  setSourceEntries: (entries) => set({ sourceEntries: entries }),
  setBundleMetadata: (metadata) => set({ bundleMetadata: metadata }),
  setKnownSources: (sources) =>
    set({
      knownSources: sources,
      knownSourceToolbarFamilies: buildToolbarKnownSourceFamilies(sources),
    }),
  setSelectedSourceFilePath: (path) =>
    get().setOpenFilePath(path),
  setSourceStatus: (status) => set({ sourceStatus: status }),
  clearSourceStatus: () =>
    set({
      sourceStatus: {
        kind: "idle",
        message: "Ready",
      },
    }),
  setByteOffset: (offset) => set({ byteOffset: offset }),
  setActiveColumns: (columns) => {
    set({ activeColumns: columns });
    recomputeAndSetMatches();
  },
  setHighlightText: (text) => set({ highlightText: text }),
  setHighlightCaseSensitive: (sensitive) =>
    set({ highlightCaseSensitive: sensitive }),
  setFindQuery: (text) => {
    set({ findQuery: text });
    debouncedRecomputeAndSetMatches();
  },
  setFindCaseSensitive: (sensitive) => {
    set({ findCaseSensitive: sensitive });
    recomputeAndSetMatches(true);
  },
  setFindUseRegex: (useRegex) => {
    set({ findUseRegex: useRegex });
    recomputeAndSetMatches(true);
  },
  recomputeFindMatches: () => recomputeAndSetMatches(true),
  findNext: (_trigger) => {
    const state = get();
    if (state.findMatchIds.length === 0) return;
    const nextIndex = (state.findCurrentIndex + 1) % state.findMatchIds.length;
    set({ findCurrentIndex: nextIndex, selectedId: state.findMatchIds[nextIndex] });
    if (state.sourceOpenMode === "merged") get().updateCorrelation();
  },
  findPrevious: (_trigger) => {
    const state = get();
    if (state.findMatchIds.length === 0) return;
    const prevIndex = state.findCurrentIndex <= 0
      ? state.findMatchIds.length - 1
      : state.findCurrentIndex - 1;
    set({ findCurrentIndex: prevIndex, selectedId: state.findMatchIds[prevIndex] });
    if (state.sourceOpenMode === "merged") get().updateCorrelation();
  },
  clearFind: () => set({
    findQuery: "",
    findMatchIds: [],
    findCurrentIndex: -1,
    findRegexError: null,
  }),
  clearActiveFile: () =>
    set((state) => ({
      ...retireOrdinaryWatches(state),
      entries: [],
      selectedId: null,
      isPaused: false,
      sourceOpenMode: null,
      formatDetected: null,
      parserSelection: null,
      totalLines: 0,
      openFilePath: null,
      selectedSourceFilePath: null,
      aggregateFiles: [],
      activeColumns: DEFAULT_COLUMNS,
      byteOffset: 0,
      ordinaryTailSeed: undefined,
      guidNameMap: {},
      mergedTabState: null,
      correlatedEntries: [],
      diffState: null,
      preDiffSourceOpenMode: null,
      findMatchIds: [],
      findCurrentIndex: -1,
      findRegexError: null,
      pendingScrollTarget: null,
    })),
  clear: () =>
    set((state) => ({
      ...retireOrdinaryWatches(state),
      firewallSources: {},
      entries: [],
      selectedId: null,
      isPaused: false,
      sourceOpenMode: null,
      formatDetected: null,
      parserSelection: null,
      totalLines: 0,
      openFilePath: null,
      activeSource: null,
      sourceEntries: [],
      bundleMetadata: null,
      knownSources: [],
      knownSourceToolbarFamilies: [],
      selectedSourceFilePath: null,
      aggregateFiles: [],
      activeColumns: DEFAULT_COLUMNS,
      sourceStatus: {
        kind: "idle",
        message: "Ready",
      },
      byteOffset: 0,
      ordinaryTailSeed: undefined,
      folderLoadProgress: null,
      folderLoadRequestId: null,
      folderLoadCurrentFile: null,
      folderLoadTotalFiles: null,
      folderLoadCompletedFiles: null,
      guidNameMap: {},
      mergedTabState: null,
      correlatedEntries: [],
      diffState: null,
      preDiffSourceOpenMode: null,
      findMatchIds: [],
      findCurrentIndex: -1,
      findRegexError: null,
      pendingScrollTarget: null,
    })),
  setFolderLoadRequestId: (requestId) => set({ folderLoadRequestId: requestId }),
  setFolderLoadProgress: (progress) =>
    set(
      progress
        ? {
            folderLoadProgress: progress.current / progress.total,
            folderLoadCurrentFile: progress.currentFile,
            folderLoadTotalFiles: progress.total,
            folderLoadCompletedFiles: progress.current,
          }
        : {
            folderLoadProgress: null,
            folderLoadCurrentFile: null,
            folderLoadTotalFiles: null,
            folderLoadCompletedFiles: null,
            folderLoadRequestId: null,
          }
    ),
  setPendingScrollTarget: (target) => set((state) => ({
    pendingScrollTarget: target ? { ...target, entries: state.entries } : null,
  })),

  createMergedTab: (sourceFilePaths) => {
    const entriesByFile: Record<string, LogEntry[]> = {};
    const entryCounts: Record<string, number> = {};
    const sourceTails: Record<string, string> = {};
    const tailCursors: Record<string, number> = {};
    const representedThrough: Record<string, number> = {};
    const tailEvents: NonNullable<MergedTabState["tailEvents"]> = {};
    for (const fp of sourceFilePaths) {
      const snapshot = getCachedTabSnapshot(fp);
      if (snapshot) {
        entriesByFile[fp] = snapshot.entries;
        entryCounts[fp] = snapshot.entries.length;
        // Firewall sources reconcile rows through their own session-owned
        // path, which does not know about merged tabs, so they stay a
        // snapshot here rather than being tailed.
        if (snapshot.ordinaryTailSeed === undefined) continue;
        sourceTails[fp] = snapshot.ordinaryTailSeed;
        tailCursors[fp] = snapshot.totalLines;
        representedThrough[fp] = snapshot.resetReceipt ? maxEntryEndLine(snapshot.entries, 0) : snapshot.totalLines;
        if (snapshot.resetReceipt) {
          tailEvents[fp] = { ...snapshot.resetReceipt, seedLine: 0, ordinaryTailSeed: snapshot.ordinaryTailSeed };
        }
      }
    }

    const validPaths = Object.keys(entriesByFile);
    if (validPaths.length < 2) return;

    const themeId = useUiStore.getState().themeId;
    const mergeColors = getThemeById(themeId).severityPalette.mergeColors;
    const colorAssignments = assignFileColors(validPaths, mergeColors);
    const fileVisibility: Record<string, boolean> = {};
    for (const fp of validPaths) {
      fileVisibility[fp] = true;
    }

    const merged = mergeEntries(entriesByFile);
    const cacheKey = buildMergeCacheKey(validPaths, entryCounts);

    set((state) => ({
      ...retireOrdinaryWatches(state),
      ...projectMerged({
        sourceFilePaths: validPaths,
        colorAssignments,
        fileVisibility,
        mergedEntries: merged,
        nextEntryId: merged.length,
        cacheKey,
        sourceTails,
        tailCursors,
        representedThrough,
        tailEvents,
      }),
      sourceOpenMode: "merged" as SourceOpenMode,
      selectedId: null,
      correlatedEntries: [],
    }));
    recomputeAndSetMatches(true);
  },

  admitMergedTail: (payload) => {
    const { filePath, ordinaryWatchEpoch: epoch, ordinaryTailSequence: sequence,
      sourceIdentity, replacedIdentity, retiredSource } = payload;
    const state = get();
    const merged = state.mergedTabState;
    if (!merged || !merged.sourceFilePaths.includes(filePath) ||
        epoch === undefined || state.ordinaryWatchEpochs.get(filePath) !== epoch ||
        sequence === undefined) {
      return null;
    }

    const previous = merged.tailEvents?.[filePath];
    if (previous?.epoch === epoch && sequence <= previous.sequence) return null;
    const cursor = representedLine(merged, filePath);
    const seedLine = previous?.seedLine ?? cursor;
    const seedRecordId = previous?.seedRecordId ?? (seedLine === 0 ? -1 : merged.mergedEntries.reduce((last, row) =>
      row.filePath === filePath && !row.retiredSource ? Math.max(last, row.sourceRecordId ?? -1) : last, -1));
    const replayRecordId = previous?.epoch === epoch ? previous.replayThroughRecordId ?? seedRecordId : seedRecordId;
    // A failed emission consumes a sequence number. Its batch could have
    // replaced the entire file, so no later append can identify the cached rows.
    const expectedSequence = previous?.epoch === epoch ? previous.sequence + 1 : 1;
    const missedPublication = previous?.awaitingReset === true || sequence !== expectedSequence;
    const awaitReplacement = () => {
      set({ mergedTabState: {
        ...merged,
        partialArchiveSources: new Set(merged.partialArchiveSources).add(filePath),
        tailEvents: {
          ...merged.tailEvents,
          [filePath]: { ...previous, epoch, sequence, seedLine, seedRecordId, awaitingReset: true },
        },
      } });
      return null;
    };
    if (!payload.reset && missedPublication) return awaitReplacement();
    if (!payload.reset && previous?.sourceIdentity && sourceIdentity &&
        previous.sourceIdentity !== sourceIdentity) return null;
    const through = payload.observedThroughLine ?? 0;
    const sameSource = previous !== undefined && sourceIdentity !== undefined &&
      previous.sourceIdentity === sourceIdentity;

    // A replacement replays from byte zero. An unchanged source restarts at the
    // original snapshot offset and may deliver that replay in several batches.
    const resetReplay = !missedPublication && (replacedIdentity !== undefined || payload.replayFromStart) &&
      sameSource && through >= cursor;
    // A restart can flush its last open record from the retired handle. Only
    // the old generation can prove a replay in that case.
    const retiring = !missedPublication && payload.reset && !sameSource && !!retiredSource &&
      replacedIdentity !== undefined && previous?.sourceIdentity === replacedIdentity;
    const batch = retiring ? retiredSource.finalBatch ?? {
      entries: [], amendments: [], observedThroughLine: null, parseErrors: 0,
    } : payload;
    const batchThrough = batch.observedThroughLine ?? 0;
    let replayAfter: number | undefined;
    if (previous && (retiring || !payload.reset)) {
      if (epoch > previous.epoch && sequence === 1) replayAfter = seedLine;
      if (epoch === previous.epoch && sequence === previous.sequence + 1) {
        replayAfter = previous.replayThroughLine;
      }
    }
    let amendmentConflict = false;
    for (const amendment of batch.amendments) {
      if (replayAfter === undefined || replayAfter >= cursor) break;
      const row = merged.mergedEntries.find(entry => entry.filePath === filePath && !entry.retiredSource &&
        entry.sourceRecordId === amendment.entryId && entry.lineNumber === amendment.entryLineNumber);
      const end = Math.min(cursor, amendment.continuationEndLine);
      if (!row || amendment.continuationStartLine !== replayAfter + 1 || !matchesContinuation(row, amendment, end)) {
        amendmentConflict = true;
        break;
      }
      replayAfter = end;
    }
    const owesPrefix = (line: number, ordinal: number) => line < cursor ||
      (line === cursor && merged.mergedEntries.some(row => row.filePath === filePath && !row.retiredSource &&
        afterReplayBoundary(row, line, ordinal)));
    const needsProof = replayAfter !== undefined && owesPrefix(replayAfter, replayRecordId);
    const offsetReplay = batch.parseErrors === 0 && needsProof &&
      batch.entries.some((entry) => entry.lineNumber <= cursor);
    // Observed coverage can include an open header that hasn't produced a record yet.
    const replayEnd = offsetReplay ? maxEntryEndLine(batch.entries, 0) : 0;
    const endRecordId = offsetReplay ? batch.entries.reduce((last, row) =>
      Math.max(last, row.sourceRecordId ?? -1), replayRecordId) : replayRecordId;
    let replay = false;
    let replayAmendment: ReplayAmendment | undefined;
    if (resetReplay || offsetReplay) {
      const lowerBound = replayAfter ?? 0;
      const displayedRows = merged.mergedEntries.filter((entry) =>
        entry.filePath === filePath && !entry.retiredSource &&
        (resetReplay || (afterReplayBoundary(entry, lowerBound, replayRecordId) &&
          !afterReplayBoundary(entry, replayEnd, endRecordId)))
      );
      const readbackRows = batch.entries.filter((entry) => entry.lineNumber <= cursor);
      const readbackByRecord = new Map(readbackRows.map(entry => [entry.sourceRecordId, entry]));
      replay = !readbackByRecord.has(undefined) && readbackByRecord.size === readbackRows.length &&
        displayedRows.every((entry) => {
          const readback = readbackByRecord.get(entry.sourceRecordId);
          if (!readback || readback.lineNumber !== entry.lineNumber) return false;
          readbackByRecord.delete(entry.sourceRecordId);
          const content = sourceRowContent(readback);
          if (content === sourceRowContent(entry)) return true;

          // A restarted reader can close the last displayed record with new physical lines.
          if (replayAmendment || !readback.message.startsWith(entry.message + "\n")) return false;
          const start = entry.message.length;
          const endLine = entryEndLine(readback);
          if (entryEndLine(entry) !== cursor || endLine <= cursor || endLine > batchThrough) return false;
          if (batch.entries.some((row) => row.lineNumber > cursor && row.lineNumber <= endLine)) return false;
          replayAmendment = {
            severity: readback.severity,
            entryId: readback.id,
            entryLineNumber: entry.lineNumber,
            continuationStartLine: cursor + 1,
            continuationEndLine: endLine,
            messageUtf16Start: start,
            messageSuffix: readback.message.slice(start),
            errorCodeSpans: (readback.errorCodeSpans ?? []).filter((span) => span.end > start),
          };
          // Unknown header levels are inferred from the complete logical message.
          return canApplyTailAmendment(entry, replayAmendment) &&
            sourceRowContent({ ...applyTailAmendment(entry, replayAmendment), severity: readback.severity }) === content;
        });
      // A complete IME record may have been appended to the last physical line.
      // All displayed records must match before admitting any new ordinals there.
      if (replay && readbackByRecord.size > 0) {
        const extra = [...readbackByRecord.values()];
        replay = freshMergedRows(extra, displayedRows, filePath, cursor).length === extra.length;
      }
    }
    // A restart must account for the rows between the seed and the displayed
    // cursor before its new rows can extend that generation.
    const unfinished = needsProof && (!replay || owesPrefix(replayEnd, endRecordId));
    const failedReplay = amendmentConflict || (needsProof &&
      (batch.parseErrors > 0 || (batch.entries.length > 0 && !replay) || (retiring && unfinished)));
    if (!payload.reset && failedReplay) return awaitReplacement();
    const reset = payload.reset && !(resetReplay && replay);
    // Incomplete proof belongs to the retired file, never its replacement.
    const replayThroughLine = !reset && unfinished ? (replay ? replayEnd : replayAfter) : undefined;
    const replayThroughRecordId = !reset && unfinished ? endRecordId : undefined;
    const archiveGap = missedPublication || failedReplay ||
      (previous !== undefined && previous.epoch !== epoch && !previous.sourceIdentity);
    const proofMatches = replacedIdentity !== undefined && !archiveGap &&
      (previous?.sourceIdentity === undefined || previous.sourceIdentity === replacedIdentity);
    // An in-place rewrite keeps its filesystem identity but starts a new set of
    // record ordinals. Carry that boundary across later renames and restarts.
    let generation = previous?.generation ?? 0;
    let retainedGenerations = merged.retainedGenerations;
    if (sourceIdentity && !sameSource) {
      // Within one watch, the replacement identifies the preceding file even
      // if its identity was unavailable at truncation. A restarted watch can
      // name the original seed instead, so keep its pending generation.
      if (reset && replacedIdentity && previous?.epoch === epoch && !previous.sourceIdentity) {
        if (!archiveGap && generation > (retainedGenerations?.get(replacedIdentity) ?? 0)) {
          retainedGenerations = new Map(retainedGenerations).set(replacedIdentity, generation);
        }
        generation = 0;
      } else if (previous?.sourceIdentity) {
        generation = 0;
      }
      for (const receipt of Object.values(merged.tailEvents ?? {})) {
        if (receipt.sourceIdentity === sourceIdentity) generation = Math.max(generation, receipt.generation ?? 0);
      }
      // Keep rewrite history only for identities still represented in this tab.
      const retained = new Map<string, number>();
      for (const row of merged.mergedEntries) {
        if (row.retiredSource?.identity === sourceIdentity) {
          generation = Math.max(generation, row.retiredSource.generation ?? 0);
        }
        if (!retainedGenerations) continue;
        const identity = mergedRowIdentity(merged, row);
        const latest = identity && retainedGenerations.get(identity);
        if (identity && latest) retained.set(identity, latest);
      }
      generation = Math.max(generation, retained.get(sourceIdentity) ?? 0);
      retainedGenerations = retained.size ? retained : undefined;
    }
    if (reset && (sameSource || !replacedIdentity)) generation++;
    // A truncated file can move away empty, leaving no row to record the rewrite.
    if ((reset || !sameSource) && sourceIdentity && generation > (retainedGenerations?.get(sourceIdentity) ?? 0)) {
      retainedGenerations = new Map(retainedGenerations).set(sourceIdentity, generation);
    }
    const next = {
      ...merged,
      ...(missedPublication || (reset && replacedIdentity && archiveGap)
        ? { partialArchiveSources: new Set(merged.partialArchiveSources).add(filePath) }
        : {}),
      retainedGenerations,
      tailEvents: {
        ...merged.tailEvents,
        [filePath]: {
          epoch, sequence, sourceIdentity, generation, replayThroughLine, replayThroughRecordId,
          ordinaryTailSeed: payload.ordinaryTailSeed ?? previous?.ordinaryTailSeed,
          seedLine: payload.ordinaryTailSeed ? 0 : seedLine,
          seedRecordId: payload.ordinaryTailSeed ? -1 : seedRecordId,
        },
      },
    };
    // An identity-only receipt can establish or withdraw proof without adding a row.
    if (!payload.reset && previous?.sourceIdentity !== sourceIdentity && merged.mergedEntries.some(row => {
      const identity = mergedRowIdentity(merged, row);
      return row.filePath !== filePath && identity !== undefined &&
        (identity === sourceIdentity || identity === previous?.sourceIdentity);
    })) {
      const updated = projectMerged(next, state);
      set({ ...updated, pendingScrollTarget: carryPendingScrollTarget(state, updated.entries) });
      recomputeAndSetMatches();
      get().updateCorrelation();
    } else {
      set({ mergedTabState: next });
    }
    const verifiedReset = retiredSource && proofMatches && reset;
    return {
      sequence,
      reset,
      replayAmendment: replay ? replayAmendment : undefined,
      retiredSource: verifiedReset ? {
        path: retiredSource.path, identity: replacedIdentity,
        ...(previous?.generation ? { generation: previous.generation } : {}),
      } : undefined,
      retiredFinalBatch: verifiedReset ? retiredSource.finalBatch : undefined,
    };
  },

  appendMergedEntries: (filePath, newEntries, observedThroughLine = null) => {
    let appended = false;
    set((state) => {
      const merged = state.mergedTabState;
      if (!merged || !merged.sourceFilePaths.includes(filePath)) return state;

      const cursor = merged.tailCursors?.[filePath] ?? 0;
      const represented = representedLine(merged, filePath);
      const fresh = freshMergedRows(newEntries, merged.mergedEntries, filePath, represented);
      const nextRepresented = maxEntryEndLine(fresh, represented);
      const nextCursor = Math.max(cursor, observedThroughLine ?? 0, nextRepresented);
      if (fresh.length === 0) {
        return nextCursor === cursor
          ? state
          : { mergedTabState: withTailCursor(merged, filePath, nextCursor, represented) };
      }

      appended = true;
      const added = fresh.map((entry, index) => ({
        ...entry,
        filePath,
        id: merged.nextEntryId + index,
      }));
      const fileEntries = [
        ...merged.mergedEntries.filter((entry) => entry.filePath === filePath && !entry.retiredSource),
        ...added,
      ];
      const updated = withMergedEntries(
        state,
        withTailCursor({ ...merged, nextEntryId: merged.nextEntryId + added.length }, filePath, nextCursor, nextRepresented),
        replaceFileInMerge(merged.mergedEntries, filePath, fileEntries),
      );
      return {
        ...updated,
        pendingScrollTarget: carryPendingScrollTarget(state, updated.entries),
        guidNameMap: mergeGuidNameMap(state.guidNameMap, fresh),
      };
    });
    if (appended) {
      recomputeAndSetMatches();
      useLogStore.getState().updateCorrelation();
    }
  },

  amendMergedEntry: (filePath, amendment, replaySeverity) => {
    let amendmentApplied = false;
    set((state) => {
      const merged = state.mergedTabState;
      if (!merged) return state;
      const result = mergedTailAmendment(merged.mergedEntries, filePath, amendment);
      if (!result) return state;

      amendmentApplied = true;
      const { index, amendedEntry } = result;
      if (replaySeverity !== undefined) amendedEntry.severity = replaySeverity;
      const mergedEntries = [...merged.mergedEntries];
      mergedEntries[index] = amendedEntry;
      const cursor = merged.tailCursors?.[filePath] ?? 0;
      const updated = withMergedEntries(
        state,
        withTailCursor(
          merged, filePath, Math.max(cursor, amendment.continuationEndLine),
          Math.max(representedLine(merged, filePath), amendment.continuationEndLine),
        ),
        mergedEntries,
      );
      return {
        ...updated,
        pendingScrollTarget: carryPendingScrollTarget(state, updated.entries),
        guidNameMap: mergeGuidNameMap(state.guidNameMap, [amendedEntry]),
      };
    });
    if (amendmentApplied) {
      recomputeAndSetMatches();
      useLogStore.getState().updateCorrelation();
    }
  },

  resetMergedEntries: (filePath, newEntries, observedThroughLine = null, retiredSource, retiredFinalBatch, retiredReplay) => {
    set((state) => {
      const merged = state.mergedTabState;
      if (!merged || !merged.sourceFilePaths.includes(filePath)) return state;

      const isLiveSourceRow = (entry: LogEntry) => entry.filePath === filePath && !entry.retiredSource;
      // Keep one proven retired generation per source, alongside its replacement.
      let remaining = merged.mergedEntries.filter((entry) => !isLiveSourceRow(entry));
      let nextId = merged.nextEntryId;
      if (retiredSource) {
        const retiredRows = merged.mergedEntries.filter(isLiveSourceRow);
        let oldCursor = representedLine(merged, filePath);
        if (retiredReplay) {
          const result = mergedTailAmendment(retiredRows, filePath, retiredReplay);
          if (result) {
            retiredRows[result.index] = { ...result.amendedEntry, severity: retiredReplay.severity };
            oldCursor = retiredReplay.continuationEndLine;
          }
        }
        for (const amendment of retiredFinalBatch?.amendments ?? []) {
          const result = mergedTailAmendment(retiredRows, filePath, amendment);
          if (!result) continue;
          retiredRows[result.index] = result.amendedEntry;
          oldCursor = Math.max(oldCursor, amendment.continuationEndLine);
        }
        const finalRows = freshMergedRows(retiredFinalBatch?.entries ?? [], retiredRows, filePath, oldCursor);
        for (const entry of finalRows) {
          retiredRows.push({ ...entry, filePath, id: nextId++ });
        }
        remaining = replaceFileInMerge(
          remaining.filter((entry) => entry.filePath !== filePath),
          filePath,
          retiredRows.map((entry) => ({ ...entry, retiredSource })),
        );
      }
      const fresh = newEntries.map((entry, index) => ({
        ...entry,
        filePath,
        id: nextId + index,
      }));
      // The file restarted from line 1, so the cursor restarts with it.
      const cursor = maxEntryEndLine(fresh, observedThroughLine ?? 0);
      const mergedEntries = replaceFileInMerge(remaining, filePath, fresh);
      const next = withTailCursor(
        { ...merged, nextEntryId: nextId + fresh.length }, filePath, cursor, maxEntryEndLine(fresh, 0),
      );
      if (retiredSource && retiredFinalBatch && (retiredFinalBatch.readIncomplete || retiredFinalBatch.parseErrors > 0)) {
        next.partialArchiveSources = new Set(merged.partialArchiveSources).add(filePath);
      }
      const updated = withMergedEntries(state, next, mergedEntries);
      const selectionWasRemoved = state.sourceOpenMode !== "diff" && state.selectedId !== null &&
        !updated.entries.some(entry => entry.id === (updated.selectedId ?? state.selectedId));
      return {
        ...updated,
        pendingScrollTarget: carryPendingScrollTarget(state, updated.entries, filePath),
        guidNameMap: buildGuidNameMap(mergedEntries),
        ...(selectionWasRemoved ? { selectedId: null, correlatedEntries: [] } : {}),
      };
    });
    recomputeAndSetMatches();
    useLogStore.getState().updateCorrelation();
  },

  closeMergedTab: () => {
    set((state) => ({
      ...retireOrdinaryWatches(state),
      mergedTabState: null,
      entries: [],
      sourceOpenMode: null,
      selectedId: null,
      correlatedEntries: [],
    }));
  },

  setFileVisibility: (filePath, visible) => {
    set((state) => {
      if (!state.mergedTabState) return {};
      const fileVisibility = {
        ...state.mergedTabState.fileVisibility,
        [filePath]: visible,
      };
      return {
        ...projectMerged({ ...state.mergedTabState, fileVisibility }),
        selectedId: null,
        correlatedEntries: [],
      };
    });
    recomputeAndSetMatches(true);
  },

  setAllFileVisibility: (visible) => {
    set((state) => {
      if (!state.mergedTabState) return {};
      const fileVisibility: Record<string, boolean> = {};
      for (const fp of state.mergedTabState.sourceFilePaths) {
        fileVisibility[fp] = visible;
      }
      return {
        ...projectMerged({ ...state.mergedTabState, fileVisibility }),
        selectedId: null,
        correlatedEntries: [],
      };
    });
    recomputeAndSetMatches(true);
  },

  setCorrelationWindowMs: (ms) => {
    set({ correlationWindowMs: ms });
    setTimeout(() => useLogStore.getState().updateCorrelation(), 0);
  },

  setAutoCorrelate: (enabled) => {
    set({ autoCorrelate: enabled });
    setTimeout(() => useLogStore.getState().updateCorrelation(), 0);
  },

  updateCorrelation: () => {
    const state = useLogStore.getState();
    if (state.sourceOpenMode !== "merged" || !state.mergedTabState || !state.autoCorrelate || state.selectedId == null) {
      if (state.correlatedEntries.length > 0) {
        useLogStore.setState({ correlatedEntries: [] });
      }
      return;
    }

    const selectedEntry = state.entries.find((e) => e.id === state.selectedId);
    if (!selectedEntry) {
      useLogStore.setState({ correlatedEntries: [] });
      return;
    }

    const correlated = findCorrelatedEntries(
      state.mergedTabState.mergedEntries,
      selectedEntry,
      state.correlationWindowMs,
      state.mergedTabState.colorAssignments,
      state.mergedTabState.excludedAliasIds,
    );
    useLogStore.setState({ correlatedEntries: correlated });
  },

  createDiff: (sourceA, sourceB) => {
    // Get entries from cache
    const snapshotA = getCachedTabSnapshot(sourceA.filePath);
    const snapshotB = getCachedTabSnapshot(sourceB.filePath);
    if (!snapshotA || !snapshotB) return;

    let entriesA = snapshotA.entries;
    let entriesB = snapshotB.entries;

    // Apply time range filter if specified
    if (sourceA.startTime != null && sourceA.endTime != null) {
      entriesA = filterByTimeRange(entriesA, sourceA.startTime, sourceA.endTime);
    }
    if (sourceB.startTime != null && sourceB.endTime != null) {
      entriesB = filterByTimeRange(entriesB, sourceB.startTime, sourceB.endTime);
    }

    // Reassign IDs to avoid collisions between files
    let nextId = 0;
    entriesA = entriesA.map((e) => ({ ...e, id: nextId++ }));
    entriesB = entriesB.map((e) => ({ ...e, id: nextId++ }));

    const { commonKeys, onlyAKeys, onlyBKeys, entryClassification, stats } =
      classifyEntries(entriesA, entriesB);

    const state = get();
    set({
      // Replacing an active comparison keeps its original return view.
      preDiffSourceOpenMode: state.sourceOpenMode === "diff"
        ? state.preDiffSourceOpenMode
        : state.sourceOpenMode,
      diffState: {
        mode: sourceA.filePath === sourceB.filePath ? "time-range" : "two-file",
        sourceA,
        sourceB,
        displayMode: "side-by-side",
        entriesA,
        entriesB,
        commonKeys,
        onlyAKeys,
        onlyBKeys,
        entryClassification,
        stats,
      },
      sourceOpenMode: "diff" as SourceOpenMode,
      selectedId: null,
      correlatedEntries: [],
    });
    recomputeAndSetMatches(true);
  },

  closeDiff: () => {
    const wasComparing = get().sourceOpenMode === "diff";
    set((state) => ({
      diffState: null,
      // A tab switch may already have selected a different view.
      sourceOpenMode: state.sourceOpenMode === "diff"
        ? state.preDiffSourceOpenMode
        : state.sourceOpenMode,
      preDiffSourceOpenMode: null,
      selectedId: state.sourceOpenMode === "diff" ? null : state.selectedId,
    }));
    if (wasComparing) recomputeAndSetMatches(true);
  },

  setDiffDisplayMode: (mode) => {
    set((state) => {
      if (!state.diffState || state.diffState.displayMode === mode) return state;
      const diffState = { ...state.diffState, displayMode: mode };
      if (state.sourceOpenMode !== "diff" || state.findMatchIds.length === 0) return { diffState };
      const current = state.findMatchIds[state.findCurrentIndex];
      const matches = new Set(state.findMatchIds);
      const findMatchIds = getDiffDisplayEntries(diffState)
        .filter((entry) => matches.has(entry.id))
        .map((entry) => entry.id);
      return { diffState, findMatchIds, findCurrentIndex: findMatchIds.indexOf(current) };
    });
  },
}));

// Navigation belongs to one view of the source, even while the list is unmounted.
useLogStore.subscribe((state, previous) => {
  if (!state.pendingScrollTarget || state.pendingScrollTarget !== previous.pendingScrollTarget) return;
  if (
    state.entries !== previous.entries ||
    state.activeSource !== previous.activeSource ||
    state.openFilePath !== previous.openFilePath ||
    state.sourceOpenMode !== previous.sourceOpenMode
  ) {
    state.setPendingScrollTarget(null);
  }
});
