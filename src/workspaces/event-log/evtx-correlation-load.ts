/**
 * Loads what the correlation chain model needs from an analysis session (spec 8.11, "Correlation
 * details are paged and bounded").
 *
 * No React and no store: the IO is injected (`CorrelationLoadDeps`), and cancellation is a
 * callback, so the hook owns the generation guard and the tests own the session.
 *
 * Two steps, each behind one function:
 * - `loadAnalysisEdges` reads the correlation edges. The reply to the first timeline page carries a
 *   bounded preview; when the preview is short of that SAME reply's `totalEdges`, the rest is paged
 *   with `queryEventLogAnalysisEdges`. Nothing is called when the preview is complete.
 * - `loadLinkedItems` looks up the placed timeline items the edges name, with explicit misses.
 *
 * Rules, all enforced here:
 * - The first timeline page supplies the edge total. A missing or invalid count is UNKNOWN
 *   (`null`), which `modelEdgeTotal` passes to the chain model as a non-finite number.
 * - Each continuation must match the session, revision, requested offset and original edge total.
 *   A mismatch stops the load with an error and preserves the verified edges.
 * - Cancellation is checked before every call and after every reply.
 * - A failed page is retried as the unified timeline retries (`EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT` more tries,
 *   100 ms doubling), then the load stops with what it has and says it is incomplete.
 * - Retained data is bounded by `EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT` by default. Exceeding it
 *   stops the load with an edge paging error or `stoppedBy: "budget"` for linked items.
 */
import {
  InvalidCommandResponseError,
  type EventLogAnalysisGapSourcePage,
  queryEventLogAnalysisGapSources,
  type EventLogAnalysisCoverageGapSources,
  originPageMatchesRequest,
  queryEventLogAnalysisEdges,
  EVENT_LOG_ANALYSIS_ORIGIN_ID_BATCH_SIZE,
  EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT,
  queryEventLogAnalysisTimelineOrigins,
  type EventLogAnalysisTimelineOrigins,
  type EventLogAnalysisEdgePage,
  type EventLogAnalysisSessionStatus,
  type EventLogAnalysisTimelinePage,
} from "../../lib/commands";
import {
  EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT,
  EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT,
} from "./evtx-timeline-paging";
import { hasUsableTimestamp } from "./evtx-filter";
import { archiveRecordForEvidence } from "./evtx-insights-data";
import { archivedIdentityMatches, buildOriginIndex, resolveOriginRecords } from "./evtx-origin-record";
import type { EvtxRecord } from "./types";
import {
  timelineOriginId,
  type TimelineCorrelationEdge,
  type TimelineItem,
  type UnplacedItem,
} from "./unified-timeline";

/** The most rows one call can return (`MAX_ANALYSIS_TIMELINE_PAGE_ITEMS` in analysis_session.rs). */
export const CORRELATION_EDGE_PAGE_SIZE = 1_000;

export interface CorrelationLoadDeps {
  queryGapSources?: typeof queryEventLogAnalysisGapSources;
  queryOriginItems: typeof queryEventLogAnalysisTimelineOrigins;
  queryEdgePage: (
    sessionId: string,
    offset: number,
    limit: number,
  ) => Promise<EventLogAnalysisEdgePage>;
  sleep: (ms: number) => Promise<void>;
}

export const DEFAULT_CORRELATION_LOAD_DEPS: Required<CorrelationLoadDeps> = {
  queryGapSources: queryEventLogAnalysisGapSources,
  queryOriginItems: queryEventLogAnalysisTimelineOrigins,
  queryEdgePage: queryEventLogAnalysisEdges,
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
};

/** Thrown when `isCancelled` turns true. It is not a failure: the caller has moved on. */
export class CorrelationLoadCancelled extends Error {
  constructor() {
    super("The correlation load was superseded.");
    this.name = "CorrelationLoadCancelled";
  }
}

export function timelineTotalsMatch(
  status: EventLogAnalysisSessionStatus,
  page: EventLogAnalysisTimelinePage,
): boolean {
  return page.totalItems === status.totalItems && page.eventItems === status.eventItems &&
    page.logItems === status.logItems && page.totalUnplaced === status.totalUnplaced &&
    page.totalEdges === status.totalEdges && page.totalCoverageGaps === status.totalCoverageGaps;
}

/** A total that can be trusted as a count, or null. Never 0 for "not known". */
export function knownTotal(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0
    ? value
    : null;
}

/**
 * The `totalTimelineEdges` for `buildCorrelationChains`. An unknown total is NaN, which the model
 * reads as an incomplete input (`edgeInputComplete` false, `unloadedEdgeCount` 0). Defaulting it to
 * 0 would make a model built from a bounded preview read as complete.
 */
export function modelEdgeTotal(total: number | null): number {
  return total ?? Number.NaN;
}

/** Every origin id the edges name: both endpoints and the candidates of an ambiguous relation. */
export function edgeEndpointIds(
  edges: readonly TimelineCorrelationEdge[],
): Set<string> {
  const ids = new Set<string>();
  for (const edge of edges) {
    ids.add(edge.fromId);
    if (edge.toId !== null) ids.add(edge.toId);
    for (const candidate of edge.candidateIds) ids.add(candidate);
  }
  return ids;
}

export function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** The caller can cap remaining attempts, including the initial call. */
export async function withRetry<T>(
  call: () => Promise<T>,
  isCancelled: () => boolean,
  sleep: (ms: number) => Promise<void>,
  maxAttempts = EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT + 1,
): Promise<T> {
  for (let attempt = 0; ; attempt += 1) {
    if (isCancelled()) throw new CorrelationLoadCancelled();
    try {
      const result = await call();
      if (isCancelled()) throw new CorrelationLoadCancelled();
      return result;
    } catch (error) {
      if (error instanceof CorrelationLoadCancelled) throw error;
      if (isCancelled()) throw new CorrelationLoadCancelled();
      if (
        error instanceof InvalidCommandResponseError ||
        attempt >= EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT ||
        attempt + 1 >= maxAttempts
      ) {
        throw error;
      }
      await sleep(100 * 2 ** attempt);
    }
  }
}

export function sessionKeyOf(
  status: Pick<EventLogAnalysisSessionStatus, "sessionId" | "revision"> | null,
): string | null {
  return status === null ? null : `${status.sessionId}:${status.revision}`;
}

export function sessionProblem(
  reply: { sessionId: string; revision: number },
  status: Pick<EventLogAnalysisSessionStatus, "sessionId" | "revision">,
): string | null {
  return reply.sessionId !== status.sessionId || reply.revision !== status.revision
    ? "The event-log analysis session changed while paging."
    : null;
}

/** Why a reply cannot be used for this session, or null when it can. */
export function replyProblem(
  reply: { sessionId: string; revision: number; offset: number },
  status: Pick<EventLogAnalysisSessionStatus, "sessionId" | "revision">,
  offset: number,
): string | null {
  const session = sessionProblem(reply, status);
  if (session !== null) return session;
  if (reply.offset !== offset) {
    return "The event-log analysis returned the wrong page.";
  }
  return null;
}

/** Whether the first timeline page belongs to the session `status` describes. */
function pageMatchesStatus(
  status: Pick<EventLogAnalysisSessionStatus, "sessionId" | "revision">,
  page: Pick<EventLogAnalysisTimelinePage, "sessionId" | "revision">,
): boolean {
  return page.sessionId === status.sessionId && page.revision === status.revision;
}

/** Each load spends a local allowance. The hook saves its balance only with accepted data. */
interface RetentionBudget {
  remaining: number;
}

const MAX_GAP_SOURCE_CONTINUATIONS = 64;

export async function loadGapSources(
  status: EventLogAnalysisSessionStatus,
  first: EventLogAnalysisCoverageGapSources,
  deps: Required<CorrelationLoadDeps>,
  isCancelled: () => boolean,
  settleMs: number,
  budget: RetentionBudget = { remaining: EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT },
): Promise<EventLogAnalysisCoverageGapSources | "failed" | "rejected" | null> {
  if (isCancelled()) throw new CorrelationLoadCancelled();
  const totalSources = knownTotal(first.totalSources);
  if (totalSources === null || !Array.isArray(first.sources) ||
      first.sources.length === 0 || first.sources.length > totalSources) return null;
  const sources: EventLogAnalysisCoverageGapSources["sources"] = [];
  const names = new Set<string>();
  const appendSources = (rows: typeof sources): boolean => {
    for (const row of rows) {
      const source = row?.source;
      if (typeof source !== "string" || !source || names.has(source)) return false;
      names.add(source);
      sources.push({ source });
    }
    return true;
  };
  if (!appendSources(first.sources)) return null;
  const encoder = new TextEncoder();
  let bytes = encoder.encode(JSON.stringify(sources)).length;
  if (bytes > budget.remaining) return null;
  await deps.sleep(settleMs);
  if (isCancelled()) throw new CorrelationLoadCancelled();
  for (let i = 0; sources.length < totalSources; i += 1) {
    if (i >= MAX_GAP_SOURCE_CONTINUATIONS) return null;
    const offset = sources.length;
    let page: EventLogAnalysisGapSourcePage | null;
    try {
      page = await withRetry(
        () => deps.queryGapSources(status.sessionId, status.revision, offset).catch((error: unknown) => {
          if (error instanceof InvalidCommandResponseError) return null;
          throw error;
        }),
        isCancelled,
        deps.sleep,
      );
    } catch (error) {
      if (error instanceof CorrelationLoadCancelled) throw error;
      return "failed";
    }
    if (!page || replyProblem(page, status, offset) || page.totalSources !== totalSources ||
        !Array.isArray(page.sources) || page.sources.length === 0 ||
        page.sources.length > totalSources - offset) return "rejected";
    bytes += encoder.encode(JSON.stringify(page.sources)).length;
    if (bytes > budget.remaining) return null;
    if (!appendSources(page.sources)) return "rejected";
  }
  budget.remaining -= bytes;
  return { sources, totalSources };
}

export interface LoadEdgesInput {
  budget?: RetentionBudget;
  /** Null while no session is published. */
  status: EventLogAnalysisSessionStatus | null;
  /** The reply for offset 0: its `edgesPreview` and its own `totalEdges` travel together. */
  initialPage: EventLogAnalysisTimelinePage | null;
  isCancelled: () => boolean;
  deps?: Partial<CorrelationLoadDeps>;
}

export interface LoadedEdges {
  edges: TimelineCorrelationEdge[];
  /**
   * The first timeline page's edge count, or null when the page is unavailable, belongs to
   * another session or revision, or has an invalid count. Pass it through `modelEdgeTotal`.
   */
  totalEdges: number | null;
  /** Every edge the session holds was loaded. False when unknown, short or failed. */
  complete: boolean;
  /** Why paging stopped, when it did. */
  stoppedBy: "budget" | "error" | null;
  error: string | null;
}

/**
 * The correlation edges of the session. With no usable session or first page the result is empty
 * and UNKNOWN (`totalEdges: null`), never a total of 0.
 */
export async function loadAnalysisEdges(input: LoadEdgesInput): Promise<LoadedEdges> {
  const { status, initialPage, isCancelled } = input;
  if (isCancelled()) throw new CorrelationLoadCancelled();
  if (status === null || initialPage === null || !pageMatchesStatus(status, initialPage)) {
    return { edges: [], totalEdges: null, complete: false, stoppedBy: null, error: null };
  }
  const deps = { ...DEFAULT_CORRELATION_LOAD_DEPS, ...input.deps };
  const edges: TimelineCorrelationEdge[] = [];
  const total = knownTotal(initialPage.totalEdges);
  const result = (
    error: string | null,
    stoppedBy: LoadedEdges["stoppedBy"] = error === null ? null : "error",
  ): LoadedEdges => ({
    edges,
    totalEdges: total,
    complete: stoppedBy === null && total !== null && edges.length === total,
    stoppedBy,
    error,
  });
  const budgetError = "The correlation edges exceeded the timeline byte budget.";
  const budget = input.budget ?? { remaining: EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT };
  const previewBytes = new TextEncoder().encode(JSON.stringify(initialPage.edgesPreview)).length;
  if (previewBytes > budget.remaining) return result(budgetError, "budget");
  budget.remaining -= previewBytes;
  edges.push(...initialPage.edgesPreview);
  if (total === null) return result(null);

  let offset = edges.length;
  while (edges.length < total) {
    let page: EventLogAnalysisEdgePage;
    try {
      page = await withRetry(
        () => deps.queryEdgePage(status.sessionId, offset, CORRELATION_EDGE_PAGE_SIZE),
        isCancelled,
        deps.sleep,
      );
    } catch (error) {
      if (error instanceof CorrelationLoadCancelled) throw error;
      return result(messageOf(error));
    }
    const problem = replyProblem(page, status, offset);
    if (problem !== null) return result(problem);
    if (page.totalEdges !== total) {
      return result("The event-log analysis returned an inconsistent edge count.");
    }
    if (page.serializedBytes > budget.remaining) return result(budgetError, "budget");
    budget.remaining -= page.serializedBytes;
    edges.push(...page.edges);
    if (page.nextOffset !== null && page.nextOffset <= offset) {
      return result("The event-log analysis returned a page that makes no progress.");
    }
    if (page.nextOffset === null) break;
    offset = page.nextOffset;
  }
  return result(null);
}

export interface LinkedItemsProgress {
  checkedIds: number;
  totalIds: number;
  retainedItems: number;
}

export interface LoadLinkedItemsInput {
  status: EventLogAnalysisSessionStatus | null;
  initialPage: EventLogAnalysisTimelinePage | null;
  wantedIds: ReadonlySet<string>;
  isCancelled: () => boolean;
  onProgress?: (progress: LinkedItemsProgress) => void;
  /** Newly validated origin rows, including any unfinished occurrence group. */
  onOriginPage?: (rows: readonly TimelineItem[]) => void;
  /** Inspect a request-matched reply that contradicts the preview for vetoes only. */
  onPreviewMismatch?: (rows: readonly TimelineItem[]) => void;
  /** Read the validated prefix once on cancellation, before an outstanding reply drains. */
  registerCancellationSnapshot?: (read: () => LoadedLinkedItems) => void;
  /** Most serialized bytes to retain. Defaults to the timeline cache bound. */
  byteBudget?: number;
  deps?: Partial<CorrelationLoadDeps>;
}

type PendingOwner = Omit<OrdinalOwner, "kind"> | null;

export interface LoadedLinkedItems {
  /** Includes each occurrence, in timeline order within its origin ID. */
  items: TimelineItem[];
  /** Requested IDs confirmed to have no placed timeline item. */
  notFoundIds: string[];
  /** IDs still awaiting a result, including any partially returned duplicate group. */
  pendingIds: string[];
  /** Unretained claims can only veto joins. Null marks a dispute with no trusted owner. */
  pendingOrdinals: ReadonlyMap<number, PendingOwner>;
  complete: boolean;
  checkedIds: number;
  totalIds: number;
  retainedBytes: number;
  stoppedBy: "budget" | "error" | null;
  error: string | null;
}

export interface OrdinalOwner {
  id: string;
  kind: "placed" | "untimed" | "archive";
  processId: number | null;
  /** Present only for placed archive records, including epoch zero. */
  archiveTimestampMs?: number;
}

/** Null records a timed occurrence observed without an input position. */
type TimedLogPosition = NonNullable<TimelineItem["logInput"]> | null;
export type TimedLogPositions = Map<string, TimedLogPosition>;

export function recordOrdinal({ origin, logInput }: TimelineItem | UnplacedItem) {
  return origin.kind === "event" ? origin.inputOrdinal
    : logInput?.kind === "record" ? logInput.ordinal : undefined;
}

/** Details rejects repeats. A submitted record cannot be both placed and untimed. */
export function conflictingOriginIds(
  placed: readonly TimelineItem[],
  unplaced: readonly UnplacedItem[] = [],
  preview: readonly TimelineItem[] = [],
  pendingOrdinals?: LoadedLinkedItems["pendingOrdinals"],
  disputedOrdinals: Set<number> = new Set(),
  owners: Map<number, OrdinalOwner> = new Map(),
  submitted?: readonly EvtxRecord[],
  timedLogPositions: TimedLogPositions = new Map(),
) {
  const seen = new Set<string>();
  const conflicts = new Set<string>();
  const disputedIds = new Set<string>();
  const observed = new Map<number, number>();
  // Positioned provenance can be checked without a loaded record set or a field lookup.
  const index = submitted && buildOriginIndex([], submitted);
  function visit({ origin, logInput }: Pick<TimelineItem, "origin" | "logInput">, timestampMs: number | null) {
    if (index && origin.kind === "event" && origin.inputOrdinal !== undefined) {
      const ordinal = origin.inputOrdinal;
      const record = index.inputs?.[ordinal];
      // Native placement can recover a Windows timestamp from text when the epoch is absent.
      if (record && !disputedOrdinals.has(ordinal) &&
        ((timestampMs !== null && hasUsableTimestamp(record) && record.timestampEpoch !== timestampMs) ||
          resolveOriginRecords(origin, index).kind === "unresolvedInput")) disputedOrdinals.add(ordinal);
    } else if (submitted && timestampMs !== null && origin.kind === "log" && logInput?.kind === "record") {
      const record = archiveRecordForEvidence(
        { archiveRecordIndex: logInput.ordinal, entryId: origin.recordId, lineNumber: origin.line },
        submitted, disputedOrdinals,
      );
      if (!record || !archivedIdentityMatches(origin, record)) disputedOrdinals.add(logInput.ordinal);
    }
    const id = timelineOriginId(origin);
    if (seen.has(id)) {
      // A shorter retry can hide another timed log with the same origin ID.
      if (origin.kind === "log" && timestampMs !== null) veto(id);
      else conflicts.add(id);
    }
    seen.add(id);
    return id;
  }
  function veto(id: string) {
    conflicts.add(id);
    disputedIds.add(id);
  }
  function observeTimedLog(id: string, position: TimedLogPosition) {
    const first = timedLogPositions.get(id);
    if (first === undefined) timedLogPositions.set(id, position);
    else if (first?.kind !== position?.kind || first?.ordinal !== position?.ordinal) veto(id);
  }
  // Remember only the first owner per position. Replaying a page keeps the same owner.
  function claim(
    ordinal: number, id: string | null, kind: OrdinalOwner["kind"],
    processId: number | null = null, archiveTimestampMs?: number,
  ) {
    const prior = owners.get(ordinal);
    const record = submitted?.[ordinal];
    const archive = kind === "archive" || archiveTimestampMs !== undefined;
    const contradictsRecord = submitted !== undefined && (
      !record || archive !== (record.originKind === "log") ||
      (kind !== "placed" && hasUsableTimestamp(record)) ||
      (archiveTimestampMs !== undefined && record.timestampEpoch !== archiveTimestampMs)
    );
    // A missing PID neither contradicts nor erases an explicit observation, including zero.
    const expected = record?.processId ?? prior?.processId;
    const pidConflict = processId !== null && expected != null && processId !== expected;
    const ownerConflict = prior && (prior.id !== id || prior.kind !== kind ||
      prior.archiveTimestampMs !== archiveTimestampMs);
    if (id === null || contradictsRecord || pidConflict || ownerConflict) {
      disputedOrdinals.add(ordinal);
    } else if (!disputedOrdinals.has(ordinal) && (!prior || (prior.processId === null && processId !== null))) {
      const owner: OrdinalOwner = { id, kind, processId };
      if (archiveTimestampMs !== undefined) owner.archiveTimestampMs = archiveTimestampMs;
      owners.set(ordinal, owner);
      if (record && record.processId == null && processId !== null) observed.set(ordinal, processId);
    }
    if (!disputedOrdinals.has(ordinal)) {
      if (id !== null && archiveTimestampMs !== undefined) observeTimedLog(id, { kind: "record", ordinal });
      return;
    }
    observed.delete(ordinal);
    if (prior && prior.kind !== "archive") veto(prior.id);
    if (id !== null && kind !== "archive") veto(id);
  }
  function visitPlaced(row: TimelineItem) {
    const id = visit(row, row.timestampMs);
    if (row.origin.kind === "log" && row.logInput?.kind !== "record") {
      observeTimedLog(id, row.logInput ?? null);
      return;
    }
    const ordinal = recordOrdinal(row);
    if (ordinal === undefined) return;
    if (row.origin.kind === "event") claim(ordinal, id, "placed", row.origin.processId);
    else claim(ordinal, id, "placed", null, row.timestampMs);
  }
  placed.forEach(visitPlaced);
  // A complete lookup already includes every placed occurrence of its requested IDs.
  // Filter before visiting so repeats among the remaining preview rows still count.
  preview.filter(({ origin }) => !seen.has(timelineOriginId(origin))).forEach(visitPlaced);
  // A pending occurrence can veto a join but cannot supply a record.
  for (const [ordinal, owner] of pendingOrdinals ?? []) {
    claim(ordinal, owner?.id ?? null, "placed", owner?.processId, owner?.archiveTimestampMs);
  }

  // Each untimed submission claims its own position, even when stable IDs match.
  const untimedOrdinals = new Set<number>();
  for (const row of unplaced) {
    const id = visit(row, null);
    const ordinal = recordOrdinal(row);
    if (ordinal === undefined) continue;
    if (untimedOrdinals.has(ordinal)) disputedOrdinals.add(ordinal);
    untimedOrdinals.add(ordinal);
    if (row.origin.kind === "event") claim(ordinal, id, "untimed", row.origin.processId);
    else claim(ordinal, id, "archive");
  }
  const disputedRows = new Set<UnplacedItem>();
  for (const row of unplaced) {
    const ordinal = recordOrdinal(row);
    if (ordinal !== undefined && disputedOrdinals.has(ordinal)) disputedRows.add(row);
  }
  const observedProcessIds: ReadonlyMap<number, number> = observed;
  return { duplicateOriginIds: conflicts, disputedIds, disputedRows, observedProcessIds };
}

/** The IDs already match. Check the record join independently of projected display text. */
export function samePreviewOrigin(a: TimelineItem["origin"], b: TimelineItem["origin"]): boolean {
  if (a.machine !== b.machine || a.bundle !== b.bundle) return false;
  // A log ID already includes the source, file, line and record number.
  if (a.kind === "log") return b.kind === "log" && a.component === b.component;
  return b.kind === "event" && a.inputOrdinal === b.inputOrdinal &&
    (a.inputOrdinal === undefined || a.processId == null || b.processId == null || a.processId === b.processId) &&
    a.source === b.source && a.channel === b.channel && a.provider === b.provider &&
    Boolean(a.providerMissing) === Boolean(b.providerMissing) &&
    a.eventId === b.eventId && Boolean(a.eventIdMissing) === Boolean(b.eventIdMissing) &&
    a.recordId === b.recordId && (a.recordIdText ?? null) === (b.recordIdText ?? null);
}

/** The first timeline page and the native origin index share the same occurrence order. */
function originReplyCoversPreview(
  page: EventLogAnalysisTimelineOrigins,
  ids: readonly string[],
  end: number,
  preview: ReadonlyMap<string, readonly TimelineItem[]>,
  pendingOrdinals: Map<number, PendingOwner>,
): boolean {
  const found = new Map<string, number>();
  let matches = true;
  for (const row of page.items) {
    const id = timelineOriginId(row.origin);
    const group = preview.get(id);
    if (!group) continue;
    const index = found.get(id) ?? (id === ids[page.offset] ? page.occurrenceOffset : 0);
    const prior = group[index];
    if (prior && (!samePreviewOrigin(prior.origin, row.origin) ||
      prior.logInput?.kind !== row.logInput?.kind || prior.logInput?.ordinal !== row.logInput?.ordinal ||
      (prior.logInput !== undefined && prior.timestampMs !== row.timestampMs))) {
      matches = false;
      // A contradictory occurrence can disprove either position without supplying an owner or PID.
      for (const item of [prior, row]) {
        const ordinal = recordOrdinal(item);
        if (ordinal !== undefined) pendingOrdinals.set(ordinal, null);
      }
    }
    found.set(id, index + 1);
  }
  for (let i = page.offset; i < end; i++) {
    const id = ids[i];
    if ((found.get(id) ?? 0) < (preview.get(id)?.length ?? 0)) return false;
  }
  return matches;
}

export async function loadLinkedItems(input: LoadLinkedItemsInput): Promise<LoadedLinkedItems> {
  const { status, initialPage, wantedIds, isCancelled } = input;
  if (isCancelled()) throw new CorrelationLoadCancelled();
  const ids = [...wantedIds];
  const items: TimelineItem[] = [];
  const notFoundIds: string[] = [];
  let retainedItems = 0;
  let checkedIds = 0;
  let retainedBytes = 0;

  const pendingOrdinals = new Map<number, PendingOwner>();
  function notePending(rows: readonly TimelineItem[], start = 0) {
    for (let i = start; i < rows.length; i++) {
      const row = rows[i];
      const ordinal = recordOrdinal(row);
      if (ordinal === undefined) continue;
      const prior = pendingOrdinals.get(ordinal);
      if (prior === null) continue;
      const id = timelineOriginId(row.origin);
      const owner: NonNullable<PendingOwner> = row.origin.kind === "event"
        ? { id, processId: row.origin.processId }
        : { id, processId: null, archiveTimestampMs: row.timestampMs };
      const pidConflict = prior?.processId != null && owner.processId !== null && prior.processId !== owner.processId;
      if (prior && (prior.id !== id || prior.archiveTimestampMs !== owner.archiveTimestampMs || pidConflict)) {
        pendingOrdinals.set(ordinal, null);
      } else if (!prior || (prior.processId === null && owner.processId !== null)) {
        pendingOrdinals.set(ordinal, owner);
      }
    }
  }

  const result = (
    stoppedBy: LoadedLinkedItems["stoppedBy"] = null,
    error: string | null = null,
    complete = stoppedBy === null && checkedIds === ids.length,
  ): LoadedLinkedItems => {
    notePending(items, retainedItems);
    return {
      items: retainedItems === items.length ? items : items.slice(0, retainedItems),
      notFoundIds, complete, pendingIds: ids.slice(checkedIds), pendingOrdinals,
      checkedIds, totalIds: ids.length, retainedBytes, stoppedBy, error,
    };
  };
  if (status === null || initialPage === null || !pageMatchesStatus(status, initialPage)) {
    return result(null, null, false);
  }
  if (ids.length === 0) return result();
  input.registerCancellationSnapshot?.(result);

  const byteBudget = input.byteBudget ?? EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT;
  const absorb = (
    rows: TimelineItem[], missing: string[], bytes: number, checked: number, nextOccurrenceOffset = 0,
  ) => {
    for (const row of rows) items.push(row);
    for (const id of missing) notFoundIds.push(id);
    retainedBytes += bytes;
    checkedIds = checked;
    // The validated cursor counts the whole unfinished group, including rows from earlier pages.
    retainedItems = items.length - nextOccurrenceOffset;
    input.onProgress?.({ checkedIds, totalIds: ids.length, retainedItems });
  };

  // An exhaustive first page already proves both the hits and the misses.
  if (initialPage.offset === 0 && initialPage.nextOffset === null &&
      initialPage.items.length === status.totalItems) {
    const rows = initialPage.items.filter(({ origin }) => wantedIds.has(timelineOriginId(origin)));
    const found = new Set(rows.map(({ origin }) => timelineOriginId(origin)));
    const missing = ids.filter((id) => !found.has(id));
    const bytes = new TextEncoder().encode(JSON.stringify({ items: rows, notFoundIds: missing })).length;
    if (bytes > byteBudget) {
      notePending(rows);
      return result("budget");
    }
    absorb(rows, missing, bytes, ids.length);
    return result();
  }

  const preview = new Map<string, TimelineItem[]>();
  for (const row of initialPage.items) {
    const id = timelineOriginId(row.origin);
    const group = preview.get(id);
    if (group) group.push(row);
    else preview.set(id, [row]);
  }
  const deps = { ...DEFAULT_CORRELATION_LOAD_DEPS, ...input.deps };
  // Rust reserves both widest u32 cursors so every continuation can reuse the same ID list.
  const encoder = new TextEncoder();
  const envelopeBytes = encoder.encode(JSON.stringify({
    sessionId: status.sessionId, revision: status.revision, originIds: [],
    offset: 0xffff_ffff, occurrenceOffset: 0xffff_ffff,
  })).length;
  while (checkedIds < ids.length) {
    const start = checkedIds;
    const limit = Math.min(ids.length, start + EVENT_LOG_ANALYSIS_ORIGIN_ID_BATCH_SIZE);
    let remaining = EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT - envelopeBytes;
    let batchEnd = start;
    while (batchEnd < limit) {
      // The envelope includes the brackets. Add each escaped string and its leading comma.
      const idBytes = encoder.encode(JSON.stringify(ids[batchEnd])).length;
      remaining -= idBytes + (batchEnd === start ? 0 : 1);
      if (remaining < 0) break;
      batchEnd++;
    }
    if (batchEnd === start) {
      return result("error", "The origin lookup request exceeded its serialized byte budget.");
    }
    const batch = ids.slice(start, batchEnd);
    let offset = 0;
    let occurrenceOffset = 0;
    while (true) {
      let page: EventLogAnalysisTimelineOrigins;
      try {
        page = await withRetry(
          () => deps.queryOriginItems(status.sessionId, status.revision, batch, offset, occurrenceOffset),
          isCancelled,
          deps.sleep,
        );
      } catch (error) {
        if (error instanceof CorrelationLoadCancelled) throw error;
        return result("error", messageOf(error));
      }

      const problem = replyProblem(page, status, offset);
      if (problem !== null) return result("error", problem);
      const end = page.nextOffset ?? batch.length;
      const invalidLookup = "The event-log analysis returned an invalid origin lookup.";
      if (
        (page.nextOffset === null
          ? page.omittedBy !== null
          : page.omittedBy !== "rows" && page.omittedBy !== "bytes") ||
        !originPageMatchesRequest(page, batch, offset, occurrenceOffset)
      ) {
        return result("error", invalidLookup);
      }
      if (!originReplyCoversPreview(page, batch, end, preview, pendingOrdinals)) {
        input.onPreviewMismatch?.(page.items);
        return result("error", invalidLookup);
      }
      // A validated row can disprove a submitted position even when it cannot be retained.
      input.onOriginPage?.(page.items);
      if (retainedBytes + page.serializedBytes > byteBudget) {
        notePending(page.items);
        return result("budget");
      }
      absorb(page.items, page.notFoundIds, page.serializedBytes, start + end, page.nextOccurrenceOffset);
      if (page.nextOffset === null) break;
      offset = page.nextOffset;
      occurrenceOffset = page.nextOccurrenceOffset;
    }
  }
  return result();
}
