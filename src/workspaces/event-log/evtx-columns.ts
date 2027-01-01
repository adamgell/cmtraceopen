/**
 * Column configuration for the event list.
 *
 * FullEventLogView exposes sixteen columns with a chooser that reorders them and sets widths; we
 * showed six with no control at all. The model is kept pure so ordering and validation are
 * testable without a React or Tauri runtime.
 */
import type { EvtxFilterRecord } from "./types";
import { formatEventTime, submittedEventTime, type EvtxTimeZoneMode } from "./evtx-time";

/**
 * A column whose meaning is fixed by the event schema.
 */
export type EvtxFixedColumnId =
  | "level"
  | "timestamp"
  | "eventId"
  | "recordId"
  | "channel"
  | "provider"
  | "computer"
  | "task"
  | "opcode"
  | "processId"
  | "threadId"
  | "keywords"
  | "message"
  | "links";

/**
 * A column produced by an event map, such as `PayloadData1` or `RemoteHost`.
 *
 * These cannot be a fixed list: which ones exist depends on which maps are loaded and which events
 * they matched. Encoding the property in the id keeps the configuration a flat list of strings,
 * which is what makes it survive being written to disk by one build and read by another.
 */
export type EvtxMappedColumnId = `mapped:${string}`;

/**
 * A column carrying one of the event's insertion strings, by position.
 *
 * FullEventLogView exposes these as `String 1..N`: the values an event carried, whatever the
 * provider named them, so a record set with no map can still be read as a table. Positional rather
 * than named on purpose -- a named column needs a map, and the events a map does not cover are
 * exactly the ones an operator needs to see the values for.
 */
export type EvtxStringColumnId = `string:${number}`;

export type EvtxColumnId =
  | EvtxFixedColumnId
  | EvtxMappedColumnId
  | EvtxStringColumnId;

const MAPPED_PREFIX = "mapped:";
const STRING_PREFIX = "string:";

/** How many insertion-string columns are ever offered. */
export const MAX_INSERTION_STRING_COLUMNS = 10;

/** The column id carrying the event's `position`th insertion string, counting from one. */
export function stringColumnId(position: number): EvtxStringColumnId {
  return `${STRING_PREFIX}${position}`;
}

/** The position behind a column id, or null when the column is not an insertion string. */
export function stringColumnPosition(id: string): number | null {
  if (!id.startsWith(STRING_PREFIX)) return null;
  const position = Number(id.slice(STRING_PREFIX.length));
  if (!Number.isInteger(position)) return null;
  if (position < 1 || position > MAX_INSERTION_STRING_COLUMNS) return null;
  // Only the spelling this module writes names a column. `Number()` is happy with
  // `1.5`, `1e0` and `" 2"`, and a persisted configuration carrying one of those
  // would reach the renderer as a fractional position or inflate the count of
  // columns a stored layout retains.
  if (stringColumnId(position) !== id) return null;
  return position;
}

/** The column id carrying an event map's `property`. */
export function mappedColumnId(property: string): EvtxMappedColumnId {
  return `${MAPPED_PREFIX}${property}`;
}

/** The map property behind a column id, or null when the column is a fixed one. */
export function mappedColumnProperty(id: string): string | null {
  return id.startsWith(MAPPED_PREFIX) ? id.slice(MAPPED_PREFIX.length) : null;
}

/**
 * The map columns present in a set of records.
 *
 * Discovered from the data rather than declared, because a map only contributes a column to events
 * it actually matched. Offering every property every map could ever emit would fill the chooser
 * with columns that are empty for the log in front of the operator.
 */
export function discoverMappedProperties(
  records: readonly Pick<EvtxFilterRecord, "mapped">[]
): string[] {
  const seen = new Set<string>();
  for (const record of records) {
    for (const column of record.mapped ?? []) {
      seen.add(column.property);
    }
  }
  return [...seen].sort();
}

/** A renderable spec for a map column, derived from its id alone. */
function mappedColumnSpec(id: EvtxMappedColumnId): EvtxColumnSpec {
  return {
    id,
    label: mappedColumnProperty(id) ?? id,
    defaultWidth: 140,
    defaultVisible: false,
  };
}

/**
 * How many insertion strings the loaded records have values for, capped.
 *
 * A record set where one event carries twelve values and the rest carry two would otherwise offer
 * ten columns that are empty for almost every row.
 */
export function discoverInsertionStrings(
  records: readonly Pick<EvtxFilterRecord, "insertionStrings">[]
): number {
  let widest = 0;
  for (const record of records) {
    widest = Math.max(widest, record.insertionStrings?.length ?? 0);
  }
  return Math.min(widest, MAX_INSERTION_STRING_COLUMNS);
}

/**
 * The highest insertion-string position a stored configuration still refers to.
 *
 * A configuration outlives the records it was arranged against. An operator who
 * shows `String 3` and then opens a file carrying two values must still find that
 * column in the chooser: dropping it from the offer list means hiding it once
 * loses it for good, with no way back.
 */
export function retainedInsertionStrings(config: EvtxColumnConfig): number {
  let highest = 0;
  const consider = (id: string) => {
    const position = stringColumnPosition(id);
    if (position !== null && position > highest) highest = position;
  };
  for (const id of config.order) consider(id);
  for (const id of Object.keys(config.widths)) consider(id);
  return highest;
}

/** A renderable spec for an insertion-string column, derived from its id alone. */
function stringColumnSpec(id: EvtxStringColumnId): EvtxColumnSpec {
  return {
    id,
    label: `String ${stringColumnPosition(id) ?? 1}`,
    defaultWidth: 140,
    defaultVisible: false,
  };
}

/**
 * Every column offerable for the loaded records: the fixed ones, then whatever the maps produced,
 * then the insertion strings the records turned out to carry.
 */
export function availableColumns(
  mappedProperties: readonly string[],
  insertionStrings = 0
): EvtxColumnSpec[] {
  const count = Math.max(
    0,
    Math.min(Math.trunc(insertionStrings), MAX_INSERTION_STRING_COLUMNS)
  );
  return [
    ...EVTX_COLUMNS,
    ...mappedProperties.map((property) => mappedColumnSpec(mappedColumnId(property))),
    ...Array.from({ length: Number.isFinite(count) ? count : 0 }, (_, index) =>
      stringColumnSpec(stringColumnId(index + 1))
    ),
  ];
}

export interface EvtxColumnSpec {
  id: EvtxColumnId;
  label: string;
  /**
   * The table header's text when `label` does not fit the column's default width. `label` stays
   * the name used by the chooser and by each cell's accessible name.
   */
  headerLabel?: string;
  /** Default width in pixels, or null for the column that absorbs remaining space. */
  defaultWidth: number | null;
  /** Shown when no configuration has been saved. */
  defaultVisible: boolean;
}

/**
 * Every column, in the order a fresh install presents them.
 *
 * Default widths are the mockup widths scaled by 13/12 and rounded (spec 8.7).
 * The Links default also sets its minimum rendered width.
 */
export const EVTX_COLUMNS: EvtxColumnSpec[] = [
  { id: "level", label: "Level", defaultWidth: 32, defaultVisible: true },
  { id: "timestamp", label: "Event Time", defaultWidth: 154, defaultVisible: true },
  // "Event ID" in 600 weight is wider than the 52 px column and ellipsized in the header.
  { id: "eventId", label: "Event ID", headerLabel: "ID", defaultWidth: 52, defaultVisible: true },
  { id: "recordId", label: "Record ID", defaultWidth: 70, defaultVisible: false },
  { id: "channel", label: "Channel", defaultWidth: 120, defaultVisible: true },
  { id: "provider", label: "Provider", defaultWidth: 162, defaultVisible: true },
  { id: "computer", label: "Computer", defaultWidth: 120, defaultVisible: false },
  { id: "task", label: "Task", defaultWidth: 60, defaultVisible: false },
  { id: "opcode", label: "Opcode", defaultWidth: 60, defaultVisible: false },
  { id: "processId", label: "PID", defaultWidth: 60, defaultVisible: false },
  { id: "threadId", label: "TID", defaultWidth: 60, defaultVisible: false },
  { id: "keywords", label: "Keywords", defaultWidth: 140, defaultVisible: false },
  // Unbounded: the description absorbs whatever width remains.
  { id: "message", label: "Description", defaultWidth: null, defaultVisible: true },
  // After the description, at the right edge (spec 8.7). It holds a count of correlation edges,
  // not a field of the event, so it has no text value (see `fixedColumnValue`).
  { id: "links", label: "Links", defaultWidth: 44, defaultVisible: true },
];

const COLUMN_IDS = new Set<string>(EVTX_COLUMNS.map((column) => column.id));

export function isFixedColumnId(candidate: string): candidate is EvtxFixedColumnId {
  return COLUMN_IDS.has(candidate);
}

/**
 * Fixed columns keyed by id.
 *
 * Module scope because EVTX_COLUMNS never changes and the row renderer calls visibleColumns once
 * per rendered row; rebuilding the map there allocated one per row per render.
 */
const FIXED_COLUMNS_BY_ID = new Map<string, EvtxColumnSpec>(
  EVTX_COLUMNS.map((column) => [column.id, column])
);

/**
 * Whether a stored id is one this build can render.
 *
 * A map column is accepted whatever its property, because the maps loaded at the time the
 * configuration was written may not be loaded now. Dropping it would silently discard a column the
 * operator arranged, and it costs nothing to keep: a map column with no matching value renders
 * empty, exactly as an event that the map did not match already does.
 */
function isKnownColumnId(candidate: string): boolean {
  if (isFixedColumnId(candidate)) return true;
  if (stringColumnPosition(candidate) !== null) return true;
  const property = mappedColumnProperty(candidate);
  return property !== null && property.length > 0;
}

export interface EvtxColumnConfig {
  /** Visible columns in display order. */
  order: EvtxColumnId[];
  /** Width overrides, keyed by column id. */
  widths: Partial<Record<EvtxColumnId, number>>;
}

/** The configuration a fresh install starts from. */
export function defaultColumnConfig(): EvtxColumnConfig {
  return {
    order: EVTX_COLUMNS.filter((column) => column.defaultVisible).map((column) => column.id),
    widths: {},
  };
}

/**
 * Coerces stored configuration into something this build can render.
 *
 * Configuration outlives the build that wrote it. A removed column would otherwise render as an
 * empty cell forever, and a column added by a later build would be invisible with no way to reach
 * it, so unknown ids are dropped and the order is deduplicated.
 */
export function sanitizeColumnConfig(input: unknown): EvtxColumnConfig {
  const raw =
    typeof input === "object" && input !== null && !Array.isArray(input)
      ? (input as Record<string, unknown>)
      : {};

  const seen = new Set<EvtxColumnId>();
  const order: EvtxColumnId[] = [];
  if (Array.isArray(raw.order)) {
    for (const candidate of raw.order) {
      if (typeof candidate !== "string" || !isKnownColumnId(candidate)) continue;
      const id = candidate as EvtxColumnId;
      if (seen.has(id)) continue;
      seen.add(id);
      order.push(id);
    }
  }

  const widths: Partial<Record<EvtxColumnId, number>> = {};
  if (typeof raw.widths === "object" && raw.widths !== null) {
    for (const [key, value] of Object.entries(raw.widths as Record<string, unknown>)) {
      if (!isKnownColumnId(key)) continue;
      // A zero or negative width would hide a column the operator believes is shown.
      if (typeof value === "number" && Number.isFinite(value) && value >= 24) {
        widths[key as EvtxColumnId] = Math.round(value);
      }
    }
  }

  // Every column hidden leaves an empty list with no way back, so that falls back to the defaults.
  return order.length > 0 ? { order, widths } : { ...defaultColumnConfig(), widths };
}

/** Specs for the visible columns, in display order. */
export function visibleColumns(config: EvtxColumnConfig): EvtxColumnSpec[] {
  return config.order
    .map((id) => {
      const fixed = FIXED_COLUMNS_BY_ID.get(id);
      if (fixed) return fixed;
      // Synthesized from the id, so rendering a map or insertion-string column needs no knowledge
      // of which maps are loaded or how wide the records were. That keeps the row renderer
      // independent of load order.
      if (stringColumnPosition(id) !== null) {
        return stringColumnSpec(id as EvtxStringColumnId);
      }
      return mappedColumnProperty(id) ? mappedColumnSpec(id as EvtxMappedColumnId) : undefined;
    })
    .filter((column): column is EvtxColumnSpec => column !== undefined);
}

/** Rendered width shared by the header, row cells and row minimum. */
export function columnWidth(config: EvtxColumnConfig, column: EvtxColumnSpec): number | null {
  const override = config.widths[column.id];
  if (override === undefined) return column.defaultWidth;
  return column.id === "links" && column.defaultWidth !== null
    ? Math.max(column.defaultWidth, override)
    : override;
}

/** Moves a column one position earlier or later, ignoring moves off either end. */
export function moveColumn(
  config: EvtxColumnConfig,
  id: EvtxColumnId,
  direction: -1 | 1
): EvtxColumnConfig {
  const index = config.order.indexOf(id);
  const target = index + direction;
  if (index < 0 || target < 0 || target >= config.order.length) return config;
  const order = [...config.order];
  [order[index], order[target]] = [order[target], order[index]];
  return { ...config, order };
}

/** Shows or hides a column, appending a newly shown one at the end. */
export function toggleColumn(config: EvtxColumnConfig, id: EvtxColumnId): EvtxColumnConfig {
  if (config.order.includes(id)) {
    const order = config.order.filter((existing) => existing !== id);
    // Refuse to hide the last column; an empty list has no affordance to recover from.
    if (order.length === 0) return config;
    // Retain even the default width: after a narrower file loads, this may be the
    // last reference that keeps an insertion-string column in the chooser.
    const widths = stringColumnPosition(id) !== null
      ? { ...config.widths, [id]: config.widths[id] ?? stringColumnSpec(id as EvtxStringColumnId).defaultWidth }
      : config.widths;
    return { ...config, order, widths };
  }
  return { ...config, order: [...config.order, id] };
}

/**
 * Renders a record's value for a column, as displayed text.
 *
 * The time zone is explicit rather than implied. This column previously printed the raw string
 * Windows wrote, which is UTC, while the rest of the workspace showed local time, so the same
 * event carried two different clocks depending on where it was read.
 */
export function columnValue(
  record: EvtxFilterRecord,
  id: EvtxColumnId,
  timeZone: EvtxTimeZoneMode = "local"
): string {
  const stringPosition = stringColumnPosition(id);
  if (stringPosition !== null) {
    // Positional: the value the event carried at that place, whatever the provider named it. A
    // record with fewer values renders empty rather than shifting later ones up, so column N means
    // the same thing on every row.
    return record.insertionStrings?.[stringPosition - 1] ?? "";
  }
  const mappedProperty = mappedColumnProperty(id);
  if (mappedProperty !== null) {
    const column = record.mapped?.find((entry) => entry.property === mappedProperty);
    // An event the map did not match, or matched incompletely, renders empty. Showing a partially
    // substituted template would put a literal %3 in a column an operator is scanning.
    return column && column.complete ? column.text : "";
  }
  return fixedColumnValue(record, id as EvtxFixedColumnId, timeZone);
}

/**
 * Renders a fixed column.
 *
 * Split out so the switch stays exhaustive over `EvtxFixedColumnId`. Folding map columns into the
 * same switch would widen it to a template literal type and lose the compile error that catches a
 * newly added column nobody wrote a case for.
 */
function fixedColumnValue(
  record: EvtxFilterRecord,
  id: EvtxFixedColumnId,
  timeZone: EvtxTimeZoneMode
): string {
  switch (id) {
    case "level":
      return record.level;
    case "timestamp": {
      const at = submittedEventTime(record);
      if (at === null) return record.originKind === "log" ? record.timestamp ?? "" : "";
      return formatEventTime(at, timeZone, record.timestamp);
    }
    case "eventId":
      return record.originKind === "log" || record.eventIdMissing ? "" : String(record.eventId);
    case "recordId":
      return record.eventRecordIdText ??
        (record.eventRecordId == null || (record.originKind !== "log" && record.eventRecordId === 0)
          ? ""
          : String(record.eventRecordId));
    case "channel":
      return record.channel;
    case "provider":
      return record.provider;
    case "computer":
      return record.computer ?? "";
    // Absent values render empty rather than as 0, matching the record model: the provider wrote
    // nothing, and 0 would be a value it never claimed.
    case "task":
      return record.task != null ? String(record.task) : "";
    case "opcode":
      return record.opcode != null ? String(record.opcode) : "";
    case "processId":
      return record.processId != null ? String(record.processId) : "";
    case "threadId":
      return record.threadId != null ? String(record.threadId) : "";
    case "keywords":
      return record.keywords ?? "";
    case "message":
      return record.message ?? "";
    // Not a field of the event: the count comes from the correlation edges, which the record does
    // not carry. Empty rather than "0", so quick-filter search never matches a value nothing
    // established, and an unknown count is never read as none.
    case "links":
      return "";
  }
}
