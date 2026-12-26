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
 * - A total that is missing or not a non-negative safe integer is UNKNOWN (`null`). It is never
 *   turned into 0, and `modelEdgeTotal` gives the chain model a non-finite number for it, which the
 *   model reads as an incomplete input.
 * - Each total comes from the reply it arrived with. A reply for another session or revision, or
 *   for another offset, stops the load and is reported; it is never merged.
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
  queryEventLogAnalysisEdges,
  EVENT_LOG_ANALYSIS_ORIGIN_ID_BATCH_SIZE,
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
import {
  timelineOriginId,
  type TimelineCorrelationEdge,
  type TimelineItem,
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

/**
 * Runs `call`, trying again after a failure with the unified timeline's backoff (100 ms doubling,
 * `EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT` more tries) and then throwing the last error. Once
 * `isCancelled` is true it throws `CorrelationLoadCancelled` instead, before a call, after a reply
 * and in place of a failure: a call that fails because the session it asked about was closed by the
 * caller's own supersession is not a failure to report.
 */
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

/**
 * The key a model, a window and a scan carry for the session they were read from: its id and its
 * revision. Two things read from one session have the same key; a reader that pairs them compares
 * keys, never ids alone. Null when there is no session.
 */
export function sessionKeyOf(
  status: Pick<EventLogAnalysisSessionStatus, "sessionId" | "revision"> | null,
): string | null {
  return status === null ? null : `${status.sessionId}:${status.revision}`;
}

/**
 * Why a reply belongs to another session or revision than `status`, or null when it does not. The
 * session is immutable once published, so a mismatch means the caller has moved on.
 */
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

const MAX_GAP_SOURCE_CONTINUATIONS = 64;

export async function loadGapSources(
  status: EventLogAnalysisSessionStatus,
  first: EventLogAnalysisCoverageGapSources,
  deps: Required<CorrelationLoadDeps>,
  isCancelled: () => boolean,
  settleMs: number,
): Promise<EventLogAnalysisCoverageGapSources | "failed" | "rejected" | null> {
  const { totalSources } = first;
  const sources = [...first.sources];
  if (sources.length === 0) return null;
  const names = new Set(sources.map(({ source }) => source));
  const encoder = new TextEncoder();
  let bytes = encoder.encode(JSON.stringify(sources)).length;
  if (bytes > EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT) return null;
  await deps.sleep(settleMs);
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
    if (bytes > EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT) return null;
    for (const row of page.sources) {
      const source = row?.source;
      if (typeof source !== "string" || !source || names.has(source)) return "rejected";
      names.add(source);
      sources.push({ source });
    }
  }
  return { sources, totalSources };
}

export interface LoadEdgesInput {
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
   * The `totalEdges` of the reply the newest edges came from, or null when no reply gave a trusted
   * one (no session, no first page, or a total that is not a count). Pass it through
   * `modelEdgeTotal`.
   */
  totalEdges: number | null;
  /** Every edge the session holds was loaded. False when unknown, short or failed. */
  complete: boolean;
  /** Why paging stopped, when it did. */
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
    return { edges: [], totalEdges: null, complete: false, error: null };
  }
  const deps = { ...DEFAULT_CORRELATION_LOAD_DEPS, ...input.deps };
  const edges: TimelineCorrelationEdge[] = [];
  let total = knownTotal(initialPage.totalEdges);
  const result = (error: string | null): LoadedEdges => ({
    edges,
    totalEdges: total,
    complete: error === null && total !== null && edges.length === total,
    error,
  });
  const budgetError = "The correlation edges exceeded the timeline byte budget.";
  let retainedBytes = new TextEncoder().encode(JSON.stringify(initialPage.edgesPreview)).length;
  if (retainedBytes > EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT) return result(budgetError);
  edges.push(...initialPage.edgesPreview);
  if (total === null || edges.length >= total) return result(null);

  let offset = edges.length;
  while (total === null || edges.length < total) {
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
    if (retainedBytes + page.serializedBytes > EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT) {
      return result(budgetError);
    }
    retainedBytes += page.serializedBytes;
    edges.push(...page.edges);
    total = knownTotal(page.totalEdges);
    if (page.nextOffset === null) break;
    if (page.nextOffset <= offset) {
      return result("The event-log analysis returned a page that makes no progress.");
    }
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
  /** Most serialized bytes to retain. Defaults to the timeline cache bound. */
  byteBudget?: number;
  deps?: Partial<CorrelationLoadDeps>;
}

export interface LoadedLinkedItems {
  /** Includes each occurrence, in timeline order within its origin ID. */
  items: TimelineItem[];
  /** Requested IDs confirmed to have no placed timeline item. */
  notFoundIds: string[];
  /** IDs still awaiting a result, including any partially returned duplicate group. */
  pendingIds: string[];
  complete: boolean;
  checkedIds: number;
  totalIds: number;
  retainedBytes: number;
  stoppedBy: "budget" | "error" | null;
  error: string | null;
}

/** Verify that every ID the cursor passes has a result and later IDs are untouched. */
function originReplyCoversRange(
  page: EventLogAnalysisTimelineOrigins,
  ids: readonly string[],
  end: number,
): boolean {
  const partial = page.nextOccurrenceOffset > 0;
  const expected = new Set(ids.slice(page.offset, end + Number(partial)));
  const found = new Map<string, number>();
  for (const { origin } of page.items) {
    const id = timelineOriginId(origin);
    if (!expected.has(id)) return false;
    found.set(id, (found.get(id) ?? 0) + 1);
  }
  const missing = new Set<string>();
  for (const id of page.notFoundIds) {
    if (
      !expected.has(id) || found.has(id) || missing.has(id) ||
      (partial && id === ids[end]) ||
      (page.occurrenceOffset > 0 && id === ids[page.offset])
    ) {
      return false;
    }
    missing.add(id);
  }
  if (partial) {
    const previousOccurrences = end === page.offset ? page.occurrenceOffset : 0;
    const id = ids[end];
    if (id === undefined || found.get(id) !== page.nextOccurrenceOffset - previousOccurrences) return false;
  }
  return found.size + missing.size === expected.size;
}

export async function loadLinkedItems(input: LoadLinkedItemsInput): Promise<LoadedLinkedItems> {
  const { status, initialPage, wantedIds, isCancelled } = input;
  if (isCancelled()) throw new CorrelationLoadCancelled();
  const ids = [...wantedIds];
  const items: TimelineItem[] = [];
  const notFoundIds: string[] = [];
  let checkedIds = 0;
  let retainedBytes = 0;

  const result = (
    stoppedBy: LoadedLinkedItems["stoppedBy"] = null,
    error: string | null = null,
    complete = stoppedBy === null && checkedIds === ids.length,
  ): LoadedLinkedItems => ({
    items, notFoundIds, complete, pendingIds: ids.slice(checkedIds),
    checkedIds, totalIds: ids.length, retainedBytes, stoppedBy, error,
  });
  if (status === null || initialPage === null || !pageMatchesStatus(status, initialPage)) {
    return result(null, null, false);
  }
  if (ids.length === 0) return result();

  const byteBudget = input.byteBudget ?? EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT;
  const absorb = (rows: TimelineItem[], missing: string[], bytes: number, checked: number) => {
    items.push(...rows);
    notFoundIds.push(...missing);
    retainedBytes += bytes;
    checkedIds = checked;
    input.onProgress?.({ checkedIds, totalIds: ids.length, retainedItems: items.length });
  };

  // An exhaustive first page already proves both the hits and the misses.
  if (initialPage.offset === 0 && initialPage.nextOffset === null &&
      initialPage.items.length === status.totalItems) {
    const rows = initialPage.items.filter(({ origin }) => wantedIds.has(timelineOriginId(origin)));
    const found = new Set(rows.map(({ origin }) => timelineOriginId(origin)));
    const missing = ids.filter((id) => !found.has(id));
    const bytes = new TextEncoder().encode(JSON.stringify({ items: rows, notFoundIds: missing })).length;
    if (bytes > byteBudget) return result("budget");
    absorb(rows, missing, bytes, ids.length);
    return result();
  }

  const deps = { ...DEFAULT_CORRELATION_LOAD_DEPS, ...input.deps };
  for (let start = 0; start < ids.length; start += EVENT_LOG_ANALYSIS_ORIGIN_ID_BATCH_SIZE) {
    const batch = ids.slice(start, start + EVENT_LOG_ANALYSIS_ORIGIN_ID_BATCH_SIZE);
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
      if (page.occurrenceOffset !== occurrenceOffset ||
          (page.nextOffset === null
            ? page.omittedBy !== null || page.nextOccurrenceOffset !== 0
            : end >= batch.length || end < offset || page.omittedBy === null ||
              (end === offset && page.nextOccurrenceOffset <= occurrenceOffset)) ||
          !originReplyCoversRange(page, batch, end)) {
        return result("error", "The event-log analysis returned an invalid origin lookup.");
      }
      if (retainedBytes + page.serializedBytes > byteBudget) return result("budget");
      absorb(page.items, page.notFoundIds, page.serializedBytes, start + end);
      if (page.nextOffset === null) break;
      offset = page.nextOffset;
      occurrenceOffset = page.nextOccurrenceOffset;
    }
  }
  return result();
}
