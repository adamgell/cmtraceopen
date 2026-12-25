/**
 * Pure filtering helpers for the event log view.
 *
 * Deliberately separate from `evtx-store.ts`, which subscribes to Tauri events at module scope.
 * Importing the store from a test fires that subscription, so anything worth unit-testing lives
 * here where it can be imported without a Tauri runtime.
 */
import type { LogEntry } from "../../types/log";
import {
  EVTX_TIME_WINDOW_MS,
  type EvtxFilterRecord,
  type EvtxLevel,
  type EvtxRecord,
  type EvtxTimeWindow,
} from "./types";
import {
  availableColumns,
  columnValue,
  discoverInsertionStrings,
  discoverMappedProperties,
  type EvtxColumnId,
} from "./evtx-columns";
import { compareEventTimes, eventDateKey, type EvtxTimeZoneMode } from "./evtx-time";
import {
  parseFieldQuery,
  type EvtxFieldQuery,
  type EvtxQueryError,
  type EvtxQueryField,
} from "./evtx-query-grammar";

export type EvtxSortField = "time" | "eventId" | "level" | "provider" | "channel";
export type EvtxSortDirection = "asc" | "desc";

/** Delimiters accepted by the multi-string quick-filter grammar. */
export const EVTX_STRING_QUERY_SEPARATOR = /[,;\r\n]+/;

const LEVEL_ORDER: Record<EvtxLevel, number> = {
  Critical: 0,
  Error: 1,
  Warning: 2,
  Information: 3,
  Verbose: 4,
};

/** Every level, most severe first: the order the level toggles and the counts use. */
export const EVTX_LEVELS: readonly EvtxLevel[] = [
  "Critical",
  "Error",
  "Warning",
  "Information",
  "Verbose",
];

/**
 * Count loaded events by level in one pass. Archived text rows have their own log-entry count.
 *
 * The level toggles show these as the loaded totals, so callers pass the loaded records and not the
 * visible ones: a toggle's count is what turning it on can show, not what the other filters leave.
 * A level with no loaded records is zero here. Whether that zero means "none exist" or "none were
 * requested" is the caller's to decide: see `levelsFilteredAtSource`.
 */
export function countByLevel(records: readonly EvtxRecord[]): Record<EvtxLevel, number> {
  const counts: Record<EvtxLevel, number> = {
    Critical: 0,
    Error: 0,
    Warning: 0,
    Information: 0,
    Verbose: 0,
  };
  for (const record of records) {
    if (record.originKind !== "log") counts[record.level] += 1;
  }
  return counts;
}

/**
 * True when a live query sends a level predicate to the event service, so records at a deselected
 * level are never loaded.
 *
 * Information is a raw-level domain with no upper bound (6..254), and the XPath compiler caps its OR
 * expressions, so any selection that includes Information is evaluated locally instead. Only a
 * strict subset without Information is pushed down.
 *
 * `evtx-store.ts` keeps its own copy of this predicate in `buildServerFilter`; it does not call this
 * function. The filter row's unknown counts depend on this one, so `evtx-store-server-filter.test.ts`
 * pins the two together for every level subset. Merging them is a store change that belongs to
 * Phase 6a (#834).
 */
export function levelsFilteredAtSource(levels: ReadonlySet<EvtxLevel>): boolean {
  return levels.size > 0 && levels.size < EVTX_LEVELS.length && !levels.has("Information");
}

/**
 * The level selection after one toggle: the level flips, and emptying the selection selects every
 * level again, since "no level" is never a view the operator wants.
 */
export function levelsAfterToggle(
  levels: ReadonlySet<EvtxLevel>,
  level: EvtxLevel,
): Set<EvtxLevel> {
  const next = new Set(levels);
  if (next.has(level)) next.delete(level);
  else next.add(level);
  return next.size === 0 ? new Set(EVTX_LEVELS) : next;
}

export function sortRecords(
  records: readonly EvtxRecord[],
  field: EvtxSortField,
  direction: EvtxSortDirection
): EvtxRecord[] {
  return [...records].sort((a, b) => {
    let comparison = 0;
    switch (field) {
      case "time":
        comparison = compareEventTimes(a.timestampEpoch, b.timestampEpoch);
        break;
      case "eventId":
        comparison = a.eventId - b.eventId;
        break;
      case "level":
        comparison = LEVEL_ORDER[a.level] - LEVEL_ORDER[b.level];
        break;
      case "provider":
        comparison = a.provider.localeCompare(b.provider);
        break;
      case "channel":
        comparison = a.channel.localeCompare(b.channel);
        break;
    }
    return direction === "asc" ? comparison : -comparison;
  });
}

/**
 * The quick-filter grammars supported by the event viewer. `fieldQuery` is the field-scoped search
 * grammar (`evtx-query-grammar.ts`), the same one the search box speaks.
 */
export type EvtxQuickFilterMode =
  | "oneString"
  | "multipleWords"
  | "multipleStrings"
  | "allWords"
  | "allStrings"
  | "eventIds"
  | "fieldQuery";

/** Which rendered event columns a quick filter searches. */
export type EvtxQuickFilterScope = "allColumns" | "visibleColumns";

/** Whether matching records are retained or removed. */
export type EvtxQuickFilterAction = "show" | "hide";

export const EVTX_QUICK_FILTER_MODES: readonly EvtxQuickFilterMode[] = [
  "oneString",
  "multipleWords",
  "multipleStrings",
  "allWords",
  "allStrings",
  "eventIds",
  "fieldQuery",
];
export const EVTX_QUICK_FILTER_SCOPES: readonly EvtxQuickFilterScope[] = [
  "allColumns",
  "visibleColumns",
];
export const EVTX_QUICK_FILTER_ACTIONS: readonly EvtxQuickFilterAction[] = [
  "show",
  "hide",
];
/** Interactive filter state shared by local evaluation, persistence, and the UI. */
export interface EvtxQuickFilter {
  mode: EvtxQuickFilterMode;
  query: string;
  scope: EvtxQuickFilterScope;
  action: EvtxQuickFilterAction;
  caseSensitive: boolean;
  highlight: boolean;
}

/** Criteria that can be compiled into the backend query before records load. */
export interface EvtxBeforeLoadCriteria {
  levels: EvtxLevel[];
  eventIds: string;
  timeWindow: EvtxTimeWindow;
  selectedChannels?: string[];
}

/** Criteria evaluated synchronously by the shared local visible selector as records arrive/render. */
export interface EvtxOnLoadCriteria {
  search: string;
  quickFilter: EvtxQuickFilter;
}

/** Criteria applied only after records are loaded for presentation. */
export interface EvtxAfterLoadCriteria {
  groupBy: EvtxGroupField[];
}

/** Single typed contract shared by server derivation, local matching, and persistence. */
export interface EvtxFilterModel {
  beforeLoad: EvtxBeforeLoadCriteria;
  onLoad: EvtxOnLoadCriteria;
  afterLoad: EvtxAfterLoadCriteria;
}

export const DEFAULT_QUICK_FILTER: EvtxQuickFilter = {
  mode: "oneString",
  query: "",
  scope: "allColumns",
  action: "show",
  caseSensitive: false,
  highlight: true,
};
/**
 * Whether a record is a Windows event, as opposed to a line of an archived text log.
 *
 * A text-log line is shaped like a record (archive.rs `text_entry_to_record`) but has no event ID
 * (it carries 0), names its component as the provider and its source label as the channel, so
 * anything keyed by event identity or by channel must set it aside. Levels and totals follow the
 * visible rows and do count it. The origin decides, never the event ID: an event may carry ID 0.
 * Every consumer asks here, so the rule has one definition.
 */
export function isEventRecord(record: Pick<EvtxRecord, "originKind">): boolean {
  return record.originKind !== "log";
}

/** Tests the same inclusive lower boundary used by the server's `timediff <=` XPath predicate. */
export function isWithinTimeWindow(
  timestampEpoch: number | null,
  window: EvtxTimeWindow,
  nowEpoch = Date.now()
): boolean {
  if (window === "all") return true;
  return timestampEpoch !== null && timestampEpoch >= nowEpoch - EVTX_TIME_WINDOW_MS[window];
}

/** One parsed Event ID or inclusive range from the filter grammar. */
export type EvtxEventIdSelector =
  | { kind: "single"; id: number }
  | { kind: "range"; low: number; high: number };

export interface EvtxEventIdSelectorParseResult {
  selectors: EvtxEventIdSelector[];
  invalid: boolean;
}

/** Parses IDs without expanding ranges, for the server-side XPath contract. */
export function parseEventIdSelectors(raw: string): EvtxEventIdSelectorParseResult {
  const trimmed = raw.trim();
  if (!trimmed) return { selectors: [], invalid: false };
  const selectors: EvtxEventIdSelector[] = [];
  let invalid = false;
  for (const token of trimmed.split(/[\s,]+/).filter(Boolean)) {
    const range = token.match(/^(\d+)-(\d+)$/);
    if (range) {
      const low = Number(range[1]);
      const high = Number(range[2]);
      if (
        !Number.isSafeInteger(low) ||
        !Number.isSafeInteger(high) ||
        low > MAX_EVENT_ID ||
        high > MAX_EVENT_ID
      ) {
        invalid = true;
        continue;
      }
      selectors.push({
        kind: "range",
        low: Math.min(low, high),
        high: Math.max(low, high),
      });
      continue;
    }
    if (!/^\d+$/.test(token)) {
      invalid = true;
      continue;
    }
    const id = Number(token);
    if (!Number.isSafeInteger(id) || id > MAX_EVENT_ID) {
      invalid = true;
      continue;
    }
    selectors.push({ kind: "single", id });
  }
  return { selectors, invalid };
}
function eventIdMatchesSelectors(record: EvtxFilterRecord, parsed: EvtxEventIdSelectorParseResult): boolean {
  if (record.originKind === "log") return false;
  const { eventId } = record;
  return !parsed.invalid && parsed.selectors.some((selector) =>
    selector.kind === "single"
      ? selector.id === eventId
      : eventId >= selector.low && eventId <= selector.high
  );
}



/**
 * Largest unsigned 32-bit Event ID accepted by the Event Log query contract. Ranges are matched
 * without expansion, so valid IDs are not rejected due to a 16-bit assumption.
 */
const MAX_EVENT_ID = 0xffffffff;
/** The subset of store state that decides which records are on screen. */
export interface VisibleRecordsInput<T extends EvtxFilterRecord = EvtxRecord> {
  records: readonly T[];
  selectedChannels: Set<string>;
  filterLevels: Set<EvtxLevel>;
  filterEventIds: string;
  /** The applied search, read as a field query (`compileFieldQuery`): the last text that parsed. */
  filterSearch: string;
  quickFilter?: EvtxQuickFilter;
  /** The ordered column ids currently shown by the grid. */
  visibleColumns?: readonly EvtxColumnId[];
  /** Timezone used by the rendered timestamp column. */
  timeZoneMode?: EvtxTimeZoneMode;
  /** Before-load time criterion retained for local/file evaluation. */
  timeWindow?: EvtxTimeWindow;
  /** Injectable clock for deterministic boundary tests; production uses Date.now(). */
  nowEpoch?: number;
  /** Parsed once by selectVisibleRecords for the whole visible-record pass. */
  eventIdSelectors?: EvtxEventIdSelectorParseResult;
}

function normalizeText(value: string, caseSensitive: boolean): string {
  return caseSensitive ? value : value.toLocaleLowerCase();
}

function queryParts(query: string, separator: RegExp, caseSensitive: boolean): string[] {
  return query
    .split(separator)
    .map((part) => normalizeText(part.trim(), caseSensitive))
    .filter(Boolean);
}

function searchableValues(
  record: EvtxFilterRecord,
  scope: EvtxQuickFilterScope,
  visibleColumns: readonly EvtxColumnId[] | undefined,
  caseSensitive: boolean,
  timeZoneMode: EvtxTimeZoneMode,
  discoveredColumns?: readonly EvtxColumnId[]
): string[] {
  const columns =
    scope === "visibleColumns" && visibleColumns
      ? visibleColumns
      : discoveredColumns ??
        availableColumns(
          discoverMappedProperties([record]),
          discoverInsertionStrings([record])
        ).map((column) => column.id);
  const values = columns.map((id) => columnValue(record, id, timeZoneMode));
  if (scope === "allColumns") {
    for (const field of record.eventData ?? []) values.push(field.value);
  }
  return values.map((value) => normalizeText(value, caseSensitive)).filter(Boolean);
}

/** The fields whose term is a substring of one record property. */
type EvtxQueryTextField = Exclude<EvtxQueryField, "id" | "level">;

function queryFieldText(record: EvtxFilterRecord, field: EvtxQueryTextField): string {
  switch (field) {
    case "provider":
      return record.provider;
    case "channel":
      return isEventRecord(record) ? record.channel : "";
    case "computer":
      return record.computer ?? "";
    case "source":
      // For text logs this is the analysis origin's file, never the code file named by a CCM line.
      return record.sourceLabel ?? "";
  }
}

export function literalSearchPattern(value: string, caseSensitive: boolean, global = false): RegExp {
  const literal = value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(literal, `${global ? "g" : ""}${caseSensitive ? "" : "i"}`);
}

type EvtxCompiledTerm = { negated: boolean } & (
  | { kind: "text"; pattern: RegExp }
  | { kind: "id"; selectors: EvtxEventIdSelectorParseResult }
  | { kind: "level"; levels: ReadonlySet<EvtxLevel> }
  | { kind: "textField"; field: EvtxQueryTextField; pattern: RegExp }
  | { kind: "data"; name: string; pattern: RegExp }
);

/** A field query ready to test records with: every clause must match, any one term in a clause. */
export interface EvtxCompiledFieldQuery {
  clauses: EvtxCompiledTerm[][];
}

export type EvtxFieldQueryResult =
  | { ok: true; query: EvtxCompiledFieldQuery; parsed: EvtxFieldQuery }
  | { ok: false; error: EvtxQueryError };

/** Each level by name, case-insensitively, and "info", the label the filter row's toggle shows. */
function levelForQueryName(name: string): EvtxLevel | undefined {
  const lower = name.toLowerCase();
  if (lower === "info") return "Information";
  return EVTX_LEVELS.find((level) => level.toLowerCase() === lower);
}

/**
 * Gives each term of a field query its meaning and checks its value.
 *
 * - `id:` reads its value with the Event ID grammar (`parseEventIdSelectors`): a comma list of IDs
 *   and inclusive ranges, matched exactly, as the Event IDs quick-filter mode does.
 * - `level:` takes a comma list of level names, mapped through `EVTX_LEVELS`.
 * - `provider:`, `channel:`, `computer:`, `source:` (the record's source label) and
 *   `data.<Name>:` (the record's EventData field of that name) match a case-insensitive
 *   substring. `caseSensitive` does not apply to them, and neither does a quick filter's scope.
 * - Free text is a substring too, case-sensitive only when `caseSensitive`; which values it
 *   searches is the caller's (`matchesFieldQuery`).
 *
 * The first malformed term fails the whole query: an invalid query never filters on what is left.
 */
export function compileFieldQuery(text: string, caseSensitive: boolean): EvtxFieldQueryResult {
  const parsed = parseFieldQuery(text);
  if (!parsed.ok) return parsed;
  const clauses: EvtxCompiledTerm[][] = [];
  for (const clause of parsed.query.clauses) {
    const compiled: EvtxCompiledTerm[] = [];
    for (const term of clause) {
      const { negated, value } = term;
      if (term.kind === "text") {
        compiled.push({ kind: "text", negated, pattern: literalSearchPattern(value, caseSensitive) });
      } else if (term.kind === "data") {
        compiled.push({
          kind: "data",
          negated,
          name: term.name.toLowerCase(),
          pattern: literalSearchPattern(value, false),
        });
      } else if (term.field === "id") {
        const selectors = parseEventIdSelectors(value);
        if (selectors.invalid || selectors.selectors.length === 0) {
          return {
            ok: false,
            error: {
              position: term.valuePosition,
              message: `id: takes Event IDs and ranges from 0 to ${MAX_EVENT_ID}, as in id:4624,4625 or id:4624-4634, not "${value}".`,
            },
          };
        }
        compiled.push({ kind: "id", negated, selectors });
      } else if (term.field === "level") {
        const levels = new Set<EvtxLevel>();
        let offset = 0;
        for (const entry of value.split(",")) {
          const name = entry.trim();
          const entryPosition = term.valuePosition + offset + (entry.length - entry.trimStart().length);
          offset += entry.length + 1;
          if (!name) continue;
          const level = levelForQueryName(name);
          if (!level) {
            return {
              ok: false,
              error: {
                position: entryPosition,
                message: `level: takes critical, error, warning, info, information or verbose, not "${name}".`,
              },
            };
          }
          levels.add(level);
        }
        if (levels.size === 0) {
          return { ok: false, error: { position: term.position, message: "level: needs a value." } };
        }
        compiled.push({ kind: "level", negated, levels });
      } else {
        compiled.push({
          kind: "textField",
          negated,
          field: term.field,
          pattern: literalSearchPattern(value, false),
        });
      }
    }
    clauses.push(compiled);
  }
  return { ok: true, query: { clauses }, parsed: parsed.query };
}

/** The first problem in a field query for the operator to read, or null when there is none. */
export function fieldQueryError(text: string): EvtxQueryError | null {
  if (!text.trim()) return null;
  const result = compileFieldQuery(text, false);
  return result.ok ? null : result.error;
}

/**
 * Whether a quick filter can be applied as edited: every mode but a field query that does not
 * parse. The Event IDs mode keeps its own rule for an invalid list (`recordMatchesVisibleFilter`).
 */
export function quickFilterApplies(filter: EvtxQuickFilter): boolean {
  return filter.mode !== "fieldQuery" || fieldQueryError(filter.query) === null;
}

function termMatches(
  record: EvtxFilterRecord,
  term: EvtxCompiledTerm,
  matchesText: (pattern: RegExp) => boolean
): boolean {
  switch (term.kind) {
    case "text":
      return matchesText(term.pattern);
    case "id":
      return eventIdMatchesSelectors(record, term.selectors);
    case "level":
      return term.levels.has(record.level);
    case "textField":
      return term.pattern.test(queryFieldText(record, term.field));
    case "data":
      // A record without the field does not match, so a negated term keeps it.
      return isEventRecord(record) && (record.eventData ?? []).some(
        (field) => field.name?.toLowerCase() === term.name && term.pattern.test(field.value)
      );
  }
}

/** Tests a record against a compiled field query; `matchesText` decides what free text searches. */
function matchesFieldQuery(
  record: EvtxFilterRecord,
  query: EvtxCompiledFieldQuery,
  matchesText: (pattern: RegExp) => boolean
): boolean {
  return query.clauses.every((clause) =>
    clause.some((term) => {
      const matched = termMatches(record, term, matchesText);
      return term.negated ? !matched : matched;
    })
  );
}

function searchBoxText(record: EvtxFilterRecord): (pattern: RegExp) => boolean {
  return (pattern) => pattern.test(record.message ?? "") || pattern.test(record.provider);
}

/** True when a record's quick-filter grammar matches at least one searched value. */
export function matchesQuickFilter(
  record: EvtxFilterRecord,
  quickFilter: EvtxQuickFilter,
  visibleColumns?: readonly EvtxColumnId[],
  timeZoneMode: EvtxTimeZoneMode = "local",
  parsedEventIdSelectors?: EvtxEventIdSelectorParseResult,
  discoveredColumns?: readonly EvtxColumnId[],
  compiledFieldQuery?: EvtxFieldQueryResult
): boolean {
  const query = quickFilter.query.trim();
  if (!query) return false;

  if (quickFilter.mode === "eventIds") {
    return eventIdMatchesSelectors(
      record,
      parsedEventIdSelectors ?? parseEventIdSelectors(query)
    );
  }

  if (quickFilter.mode === "fieldQuery") {
    const compiled = compiledFieldQuery ?? compileFieldQuery(query, quickFilter.caseSensitive);
    if (!compiled.ok) return false;
    // Free text searches what the other text modes search: the scoped columns, plus EventData
    // for all columns. A field term names its field, so the scope does not apply to it.
    let values: string[] | undefined;
    return matchesFieldQuery(record, compiled.query, (pattern) => {
      values ??= searchableValues(
        record,
        quickFilter.scope,
        visibleColumns,
        true, // Preserve the original text. The compiled pattern carries the Case setting.
        timeZoneMode,
        discoveredColumns
      );
      return values.some((value) => pattern.test(value));
    });
  }

  const values = searchableValues(
    record,
    quickFilter.scope,
    visibleColumns,
    quickFilter.caseSensitive,
    timeZoneMode,
    discoveredColumns
  );
  const normalizedQuery = normalizeText(query, quickFilter.caseSensitive);
  const contains = (term: string) => values.some((value) => value.includes(term));

  switch (quickFilter.mode) {
    case "oneString":
      return contains(normalizedQuery);
    case "multipleWords": {
      const words = queryParts(query, /\s+/, quickFilter.caseSensitive);
      return words.length > 0 && words.some(contains);
    }
    case "multipleStrings": {
      const strings = queryParts(
        query,
        EVTX_STRING_QUERY_SEPARATOR,
        quickFilter.caseSensitive,
      );
      return strings.length > 0 && strings.some(contains);
    }
    case "allWords": {
      const words = queryParts(query, /\s+/, quickFilter.caseSensitive);
      return words.length > 0 && words.every(contains);
    }
    case "allStrings": {
      const strings = queryParts(
        query,
        EVTX_STRING_QUERY_SEPARATOR,
        quickFilter.caseSensitive,
      );
      return strings.length > 0 && strings.every(contains);
    }
  }
}

/** A record's final visibility after all filter stages have been evaluated. */
export function recordMatchesVisibleFilter(
  record: EvtxFilterRecord,
  input: Pick<
    VisibleRecordsInput,
    "filterEventIds" | "filterSearch" | "filterLevels" | "selectedChannels"
  > & {
    quickFilter?: EvtxQuickFilter;
    visibleColumns?: readonly EvtxColumnId[];
    eventIdSelectors?: EvtxEventIdSelectorParseResult;
    quickEventIdSelectors?: EvtxEventIdSelectorParseResult;
    quickFilterColumns?: readonly EvtxColumnId[];
    /** `filterSearch` compiled once by selectVisibleRecords for the whole pass. */
    searchQuery?: EvtxFieldQueryResult;
    /** A `fieldQuery` quick filter compiled once by selectVisibleRecords for the whole pass. */
    quickFieldQuery?: EvtxFieldQueryResult;
    timeWindow?: EvtxTimeWindow;
    timeZoneMode?: EvtxTimeZoneMode;
    nowEpoch?: number;
  }
): boolean {
  if (!input.selectedChannels.has(record.channel)) return false;
  if (
    input.timeWindow &&
    !isWithinTimeWindow(record.timestampEpoch, input.timeWindow, input.nowEpoch)
  ) {
    return false;
  }
  if (!input.filterLevels.has(record.level)) return false;
  if (input.eventIdSelectors) {
    if (!eventIdMatchesSelectors(record, input.eventIdSelectors)) return false;
  } else if (
    input.filterEventIds.trim() &&
    !eventIdMatchesSelectors(record, parseEventIdSelectors(input.filterEventIds))
  ) {
    return false;
  }
  const search =
    input.searchQuery ??
    (input.filterSearch.trim() ? compileFieldQuery(input.filterSearch, false) : undefined);
  // A search that does not parse is not applied at all (spec 8.3), never in part. The store keeps
  // the last search that parsed as `filterSearch`, so one only reaches here from outside the store.
  if (search?.ok && !matchesFieldQuery(record, search.query, searchBoxText(record))) {
    return false;
  }
  const quickFilter = input.quickFilter;
  if (!quickFilter || !quickFilter.query.trim()) return true;

  if (
    quickFilter.mode === "eventIds" &&
    (!input.quickEventIdSelectors ||
      input.quickEventIdSelectors.invalid ||
      input.quickEventIdSelectors.selectors.length === 0)
  ) {
    return quickFilter.action === "hide";
  }
  const quickFieldQuery =
    quickFilter.mode === "fieldQuery"
      ? input.quickFieldQuery ?? compileFieldQuery(quickFilter.query, quickFilter.caseSensitive)
      : undefined;
  // A field query that does not parse is not applied, whether it would show or hide (spec 8.3).
  // The Event IDs mode above keeps its own rule.
  if (quickFieldQuery && !quickFieldQuery.ok) return true;
  const matched = matchesQuickFilter(
    record,
    quickFilter,
    input.visibleColumns,
    input.timeZoneMode,
    input.quickEventIdSelectors,
    input.quickFilterColumns,
    quickFieldQuery
  );
  return quickFilter.action === "hide" ? !matched : matched;
}

/**
 * The records currently on screen, before sorting.
 *
 * Shared so an export writes exactly what the operator is looking at. Recomputing the predicate at
 * the export site would let the two drift, and an export that quietly differs from the view is
 * worse than no export at all.
 */
export function selectVisibleRecords<T extends EvtxFilterRecord>(input: VisibleRecordsInput<T>): T[] {
  const quickFilterColumns =
    input.quickFilter?.query.trim() &&
    input.quickFilter.mode !== "eventIds" &&
    (input.quickFilter.scope === "allColumns" || input.visibleColumns === undefined)
      ? availableColumns(
          discoverMappedProperties(input.records),
          discoverInsertionStrings(input.records)
        ).map((column) => column.id)
      : undefined;
  const predicateInput = {
    ...input,
    nowEpoch: input.nowEpoch ?? Date.now(),
    eventIdSelectors: input.filterEventIds.trim()
      ? parseEventIdSelectors(input.filterEventIds)
      : undefined,
    quickEventIdSelectors:
      input.quickFilter?.mode === "eventIds" && input.quickFilter.query.trim()
        ? parseEventIdSelectors(input.quickFilter.query)
        : undefined,
    quickFilterColumns,
    searchQuery: input.filterSearch.trim()
      ? compileFieldQuery(input.filterSearch, false)
      : undefined,
    quickFieldQuery:
      input.quickFilter?.mode === "fieldQuery" && input.quickFilter.query.trim()
        ? compileFieldQuery(input.quickFilter.query, input.quickFilter.caseSensitive)
        : undefined,
  };
  return input.records.filter((record) => recordMatchesVisibleFilter(record, predicateInput));
}

// Event-only searches leave the correlated text logs in context. A source term opts the
// entire expression into text matching, including its other OR arms and negated terms.
function sourceQuery(text: string, caseSensitive: boolean) {
  if (!text.trim()) return undefined;
  const compiled = compileFieldQuery(text, caseSensitive);
  if (!compiled.ok) return undefined;
  return compiled.query.clauses.some((clause) =>
    clause.some((term) => term.kind === "textField" && term.field === "source")
  ) ? compiled : undefined;
}

export function selectAnalysisLogEntries(
  entries: LogEntry[],
  filterSearch: string,
  quickFilter: EvtxQuickFilter,
  visibleColumns: readonly EvtxColumnId[],
  timeZoneMode: EvtxTimeZoneMode,
): LogEntry[] {
  if (entries.length === 0) return entries;
  const search = sourceQuery(filterSearch, false);
  const quick = quickFilter.mode === "fieldQuery"
    ? sourceQuery(quickFilter.query, quickFilter.caseSensitive)
    : undefined;
  if (!search && !quick) return entries;
  const columns = quick ? availableColumns([]).map(({ id }) => id) : undefined;
  return entries.filter((entry) => {
    // Match analysisEntryInput's file identity and archive.rs text_entry_to_record's fields.
    const sourceLabel = entry.retiredSource?.path ?? entry.filePath;
    const record: EvtxFilterRecord = {
      originKind: "log",
      sourceLabel,
      channel: sourceLabel,
      eventId: 0,
      eventRecordId: entry.lineNumber,
      timestampEpoch: entry.timestamp,
      timestamp: entry.timestampDisplay ?? "",
      level: entry.severity === "Error" || entry.severity === "Warning" ? entry.severity : "Information",
      provider: entry.component ?? "",
      message: entry.message,
      threadId: entry.thread,
    };
    if (search && !matchesFieldQuery(record, search.query, searchBoxText(record))) return false;
    if (!quick) return true;
    const matched = matchesQuickFilter(record, quickFilter, visibleColumns, timeZoneMode, undefined, columns, quick);
    return quickFilter.action === "hide" ? !matched : matched;
  });
}

/** A field the event list can group by. */
export type EvtxGroupField = "level" | "provider" | "channel" | "eventId" | "day";

export const EVTX_GROUP_LABELS: Record<EvtxGroupField, string> = {
  level: "Level",
  provider: "Provider",
  channel: "Channel",
  eventId: "Event ID",
  day: "Day",
};

/** A group header row. */
export interface EvtxGroupRow {
  kind: "group";
  /** Stable identity across renders, built from the whole ancestry so sibling groups never collide. */
  key: string;
  field: EvtxGroupField;
  label: string;
  /** Nesting level, zero for the outermost grouping. */
  depth: number;
  /** Records beneath this header, including those inside nested groups. */
  count: number;
  collapsed: boolean;
}

/** A record row. */
export interface EvtxRecordRow {
  kind: "record";
  record: EvtxRecord;
  depth: number;
}

export type EvtxRow = EvtxGroupRow | EvtxRecordRow;

function groupValue(
  record: EvtxRecord,
  field: EvtxGroupField,
  timeZone: EvtxTimeZoneMode
): string {
  switch (field) {
    case "level":
      return record.level;
    case "provider":
      return record.provider || "(no provider)";
    case "channel":
      return record.channel || "(no channel)";
    case "eventId":
      return isEventRecord(record) ? String(record.eventId) : "(no Event ID)";
    case "day":
      // The same zone the timestamps are displayed in, so an event never appears under a day that
      // disagrees with the time printed beside it.
      return record.timestampEpoch === null
        ? "(no absolute date)"
        : eventDateKey(record.timestampEpoch, timeZone);
  }
}

/**
 * Flattens records into the row list a virtualized list renders.
 *
 * Returns a flat array rather than a tree because the list virtualizes on row index; a tree would
 * have to be flattened on every render anyway.
 *
 * Group order follows `groupBy`, and within the deepest group the incoming record order is
 * preserved, so whatever sort the operator chose still applies inside each group.
 */
export function buildGroupedRows(
  records: EvtxRecord[],
  groupBy: EvtxGroupField[],
  collapsedKeys: ReadonlySet<string>,
  timeZone: EvtxTimeZoneMode = "local"
): EvtxRow[] {
  if (groupBy.length === 0) {
    return records.map((record) => ({ kind: "record", record, depth: 0 }));
  }

  const rows: EvtxRow[] = [];

  const walk = (subset: EvtxRecord[], depth: number, parentKey: string) => {
    if (depth >= groupBy.length) {
      for (const record of subset) {
        rows.push({ kind: "record", record, depth });
      }
      return;
    }

    const field = groupBy[depth];
    // Insertion order is preserved by Map, so groups appear in the order they are first seen,
    // which follows the caller's sort rather than imposing an alphabetical one.
    const buckets = new Map<string, EvtxRecord[]>();
    for (const record of subset) {
      const value = groupValue(record, field, timeZone);
      const bucket = buckets.get(value);
      if (bucket) bucket.push(record);
      else buckets.set(value, [record]);
    }

    for (const [value, bucket] of buckets) {
      // Encoded, so a value containing the delimiters cannot forge another group's ancestry. Two
      // distinct paths sharing a key would make collapsing one collapse the other.
      const key = `${parentKey}/${field}=${encodeURIComponent(value)}`;
      const collapsed = collapsedKeys.has(key);
      rows.push({
        kind: "group",
        key,
        field,
        label: value,
        depth,
        count: bucket.length,
        collapsed,
      });
      if (!collapsed) {
        walk(bucket, depth + 1, key);
      }
    }
  };

  walk(records, 0, "");
  return rows;
}

/** Every group key present for `records` under `groupBy`, for expand-all and collapse-all. */
export function allGroupKeys(
  records: EvtxRecord[],
  groupBy: EvtxGroupField[]
): Set<string> {
  const keys = new Set<string>();
  for (const row of buildGroupedRows(records, groupBy, new Set())) {
    if (row.kind === "group") keys.add(row.key);
  }
  return keys;
}
