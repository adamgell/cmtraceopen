/**
 * Fixtures for the Correlation view's tests: edges from the parser crate's own reducer
 * (`__fixtures__/correlation-edges.json`), synthetic edges for what the engine cannot yet produce,
 * events and the loaded records they name, and `makeData`, which builds the shared correlation data
 * as the hook stores it (the real chain model over these items and edges).
 *
 * Test code only: nothing outside a test file imports it.
 */
import { tokens } from "@fluentui/react-components";
import type { LogEntry } from "../../types/log";
import type { CMTraceTheme } from "../../lib/themes/types";
import fixtureDocument from "./__fixtures__/correlation-edges.json";
import { STRENGTH_ORDER, buildCorrelationChains, itemsByOriginId } from "./evtx-correlation-chains";
import { buildEvtxVisualTokens, resolveToken } from "./evtx-visual-tokens";
import { classifyCoverageGaps, type CorrelationGaps } from "./evtx-correlation-gaps";
import { linkPartnerCounts } from "./evtx-origin-links";
import { originLookup } from "./evtx-origin-scope";
import { UNAVAILABLE_CORRELATION, type EvtxCorrelationData } from "./useEvtxCorrelation";
import type { EvtxRecord } from "./types";
import {
  assertUnifiedTimelineShape,
  timelineOriginId,
  type TimelineCorrelationEdge,
  type TimelineItem,
  type TimelineSeverity,
  type TimelineOrigin,
  type UnplacedItem,
} from "./unified-timeline";

export const rid = (n: number) => `source4:Live|machine10:DESKTOP-01|channel6:System|record${n}`;
export const T0 = Date.UTC(2026, 9, 6, 10, 20, 0);
export const CLEAR_GAPS = classifyCoverageGaps([], 0);

export function fixtureEdges(name: string, offset = 0): TimelineCorrelationEdge[] {
  const scenarios = fixtureDocument.scenarios as unknown as Record<
    string,
    { edges: unknown[]; coverageGaps: unknown[] }
  >;
  const scenario = scenarios[name];
  if (scenario === undefined) throw new Error(`no fixture scenario ${name}`);
  const shifted = JSON.parse(
    JSON.stringify(scenario).replace(/record(\d+)/g, (_m, n: string) => `record${Number(n) + offset}`),
  ) as typeof scenario;
  return assertUnifiedTimelineShape({
    items: [],
    unplaced: [],
    edges: shifted.edges,
    coverageGaps: shifted.coverageGaps,
  }).edges;
}

export function synthetic(
  id: string,
  fromId: string,
  toId: string,
  strength: TimelineCorrelationEdge["strength"] = "exact",
): TimelineCorrelationEdge {
  return {
    id,
    fromId,
    toId,
    key: { kind: "activityId", value: `key-${id}` },
    strength,
    confidence: "high",
    candidateIds: [],
    evidence: [
      { originId: fromId, field: "activityId", value: `key-${id}` },
      { originId: toId, field: "activityId", value: `key-${id}` },
    ],
    coverage: { state: "covered" },
  };
}

/** Every origin id an edge set names. */
export function idsOf(edges: readonly TimelineCorrelationEdge[]): string[] {
  const ids = new Set<string>();
  for (const edge of edges) {
    ids.add(edge.fromId);
    if (edge.toId !== null) ids.add(edge.toId);
    for (const candidate of edge.candidateIds) ids.add(candidate);
  }
  return [...ids];
}

export const numberOf = (id: string) => Number(/record(\d+)$/.exec(id)?.[1]);

export function eventItem(
  n: number,
  timestampMs: number,
  severity: TimelineSeverity = "info",
  message = `message ${n}`,
): TimelineItem {
  return {
    timestampMs,
    severity,
    message,
    origin: {
      kind: "event",
      stableId: rid(n),
      source: "Live",
      machine: "DESKTOP-01",
      bundle: null,
      channel: "System",
      provider: "P",
      processId: null,
      eventId: 100 + n,
      recordId: n,
    },
  };
}

/** The loaded record the origin of `eventItem(n)` names, field for field. */
export function recordFor(n: number): EvtxRecord & { timestampEpoch: number } {
  return {
    id: n,
    eventRecordId: n,
    eventRecordIdText: String(n),
    timestamp: "",
    timestampEpoch: T0 + n * 1_000,
    provider: "P",
    channel: "System",
    eventId: 100 + n,
    level: "Information",
    computer: "DESKTOP-01",
    message: `message ${n}`,
    eventData: [],
    rawXml: "",
    sourceLabel: "Live",
  };
}

/** A complete first page for small workspace fixtures, using the submitted order for identity. */
export function scopedPage({ records, entries }: {
  records: readonly EvtxRecord[];
  entries: readonly LogEntry[];
}) {
  const items: TimelineItem[] = [];
  const unplacedPreview: UnplacedItem[] = [];
  function add(origin: TimelineOrigin, timestampMs: number | null, message: string, severity: TimelineSeverity,
    logInput?: UnplacedItem["logInput"]) {
    if (timestampMs == null) {
      unplacedPreview.push({ origin, message, reason: "missingTimestamp", logInput });
    } else {
      items.push({ origin, message, timestampMs, severity });
    }
  }

  records.forEach((row, inputOrdinal) => {
    if (row.originKind === "log") {
      add({ kind: "log", file: row.channel, source: row.channel, line: row.id, recordId: row.eventRecordId,
        component: null, machine: null, bundle: null }, row.timestampEpoch, row.message, "info",
      { kind: "record", ordinal: inputOrdinal });
      return;
    }
    const part = (text: string) => new TextEncoder().encode(text).length + ":" + text;
    const id = row.eventRecordIdText ?? String(row.eventRecordId);
    add({
      kind: "event", inputOrdinal,
      stableId: `source${part(row.sourceLabel)}|machine${part(row.computer)}|channel${part(row.channel)}|record${id}`,
      source: row.sourceLabel, machine: row.computer, bundle: null, channel: row.channel, provider: row.provider,
      processId: row.processId ?? null, eventId: row.eventId, recordId: row.eventRecordId, recordIdText: id,
    }, row.timestampEpoch, row.message, row.level === "Information" ? "info" : row.level.toLowerCase() as TimelineSeverity);
  });
  entries.forEach((entry, ordinal) => {
    add({ kind: "log", file: entry.filePath, source: entry.sourceFile ?? entry.filePath,
      line: entry.lineNumber, recordId: entry.id, component: entry.component ?? null, machine: null, bundle: null },
    entry.timestamp, entry.message, entry.severity === "Error" ? "error" : entry.severity === "Warning" ? "warning" : "info",
    { kind: "entry", ordinal });
  });
  items.sort((a, b) => a.timestampMs - b.timestampMs);
  const eventItems = items.filter(({ origin }) => origin.kind === "event").length;
  const totals = { totalItems: items.length, eventItems, logItems: items.length - eventItems,
    totalUnplaced: unplacedPreview.length };
  return { totals, items, unplacedPreview };
}

export interface DataOptions {
  items: TimelineItem[];
  edges: TimelineCorrelationEdge[];
  totalEdges?: number;
  hasItems?: boolean;
  gaps?: CorrelationGaps;
  updating?: boolean;
  builtFor?: string;
  stage?: EvtxCorrelationData["stage"];
  scan?: Partial<EvtxCorrelationData["scan"]>;
  nextScan?: EvtxCorrelationData["nextScan"];
  unplaced?: Partial<EvtxCorrelationData["unplaced"]>;
  unplacedList?: EvtxCorrelationData["unplacedList"];
  edgeState?: Partial<EvtxCorrelationData["edges"]>;
  error?: string | null;
  retry?: () => void;
  /** Overrides the counts-only model; null is a session whose counts are not in yet. */
  counts?: EvtxCorrelationData["counts"];
  /** What the session was built from; by default nothing was narrowed. Null is not known. */
  scope?: EvtxCorrelationData["scope"];
}

/** Nine events loaded and nine visible, no text logs: nothing narrowed. */
export const UNNARROWED_SCOPE = { visibleCount: 9, loadedCount: 9, textLogCount: 0 } as const;

/**
 * The colors the overview strip's wash must keep 3:1 against, read straight from the token map, for
 * a test to measure what the code under test decided. It is deliberately not the code's own palette.
 */
export function tokenPalette(theme: CMTraceTheme) {
  const visual = buildEvtxVisualTokens(theme);
  const resolve = (value: string) => resolveToken(value, theme);
  return {
    surface: resolve(tokens.colorNeutralBackground1),
    fill: resolve(tokens.colorNeutralBackground1Selected),
    bars: STRENGTH_ORDER.map((strength) => resolve(visual.strengthBars[strength])),
    border: resolve(tokens.colorNeutralStrokeAccessible),
    focus: resolve(tokens.colorStrokeFocus2),
  };
}

/** The edge total the hook would store: a count, or null when none can be trusted. */
function knownEdgeTotal(total: number): number | null {
  return Number.isSafeInteger(total) && total >= 0 ? total : null;
}

/** The edges-only model of the session, as the hook keeps it beside the full one. */
export function makeCounts(options: DataOptions): NonNullable<EvtxCorrelationData["counts"]> {
  const total = options.totalEdges ?? options.edges.length;
  const model = buildCorrelationChains({
    items: [],
    timelineEdges: options.edges,
    totalTimelineEdges: total,
    findings: [],
  });
  return {
    model,
    builtFor: options.builtFor ?? "session:1",
    edges: {
      loaded: options.edges.length,
      totalEdges: knownEdgeTotal(total),
      complete: model.edgeInputComplete,
      error: null,
      ...options.edgeState,
    },
    linkPartners: linkPartnerCounts(model.linkedPairs),
    updating: options.updating ?? false,
  };
}

/** Shared data as the hook would store it: the real chain model over these items and edges. */
export function makeData(options: DataOptions): EvtxCorrelationData {
  const hasItems = options.hasItems ?? true;
  const allItems = hasItems ? options.items : [];
  const origins = originLookup(allItems, []);
  const items = allItems.filter(({ origin }) => !Array.isArray(origins.get(timelineOriginId(origin))));
  const model = buildCorrelationChains({
    items,
    timelineEdges: options.edges,
    totalTimelineEdges: options.totalEdges ?? options.edges.length,
    findings: [],
  });
  const itemsById = itemsByOriginId(items);
  return {
    ...UNAVAILABLE_CORRELATION,
    stage: options.stage ?? "ready",
    builtFor: options.builtFor ?? "session:1",
    model,
    hasItems,
    itemsById,
    origins: !hasItems || options.unplaced?.unplacedListComplete === false ? null : origins,
    edges: {
      loaded: options.edges.length,
      totalEdges: knownEdgeTotal(options.totalEdges ?? options.edges.length),
      complete: model.edgeInputComplete,
      error: null,
      ...options.edgeState,
    },
    gaps: options.gaps ?? CLEAR_GAPS,
    scope: options.scope === undefined ? UNNARROWED_SCOPE : options.scope,
    scan: { state: "complete", progress: null, stoppedBy: null, error: null, ...options.scan },
    nextScan: options.nextScan ?? null,
    unplaced: {
      scanComplete: true,
      unplacedListComplete: true,
      unplacedIds: new Set(),
      ...options.unplaced,
    },
    linkPartners: linkPartnerCounts(model.linkedPairs),
    unplacedList: options.unplacedList ?? null,
    counts: options.counts === undefined ? makeCounts(options) : options.counts,
    updating: options.updating ?? false,
    error: options.error ?? null,
    retry: options.retry ?? (() => undefined),
  };
}
