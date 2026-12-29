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
  /** Inspect each validated continuation for masking before applying the retention budget. */
  onValidatedPage?: (edges: readonly TimelineCorrelationEdge[]) => void;
  /** The retained prefix used to resolve conflicts if a later read is cancelled. */
  onAccepted?: (edges: readonly TimelineCorrelationEdge[]) => void;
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
    input.onValidatedPage?.(page.edges);
    if (page.serializedBytes > budget.remaining) return result(budgetError, "budget");
    budget.remaining -= page.serializedBytes;
    edges.push(...page.edges);
    input.onAccepted?.(edges);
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
  /** Read the validated prefix once on cancellation, before an outstanding reply drains. */
  registerCancellationSnapshot?: (read: () => LoadedLinkedItems) => void;
  /** Accumulate validated masking evidence within one revision. Null marks a conflict. */
  enrollmentMasks?: Map<string, string | null>;
  enrollmentIds?: Set<string>;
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
  /** Validated but unretained claims can only veto joins. Null means competing owners. */
  pendingOrdinals: ReadonlyMap<number, string | null>;
  complete: boolean;
  checkedIds: number;
  totalIds: number;
  retainedBytes: number;
  stoppedBy: "budget" | "error" | null;
  error: string | null;
}

/** Details rejects repeats. A submitted record cannot be both placed and untimed. */
export function conflictingOriginIds(
  placed: readonly TimelineItem[],
  unplaced: readonly UnplacedItem[] = [],
  preview: readonly TimelineItem[] = [],
  pendingOrdinals?: LoadedLinkedItems["pendingOrdinals"],
  // Accumulate only the disputed input positions across pages of this revision.
  disputedUnplacedOrdinals: Set<number> = new Set(),
) {
  const seen = new Set<string>();
  const owners = new Map<number, string>();
  const conflicts = new Set<string>();
  const disputedIds = new Set<string>();
  function visit({ origin }: Pick<TimelineItem, "origin">) {
    const id = timelineOriginId(origin);
    if (seen.has(id)) conflicts.add(id);
    seen.add(id);
    if (origin.kind !== "event" || origin.inputOrdinal === undefined) return;
    const prior = owners.get(origin.inputOrdinal);
    if (prior === undefined) owners.set(origin.inputOrdinal, id);
    else {
      conflicts.add(prior);
      conflicts.add(id);
      if (prior !== id) {
        disputedIds.add(prior);
        disputedIds.add(id);
      }
    }
  }
  placed.forEach(visit);
  // A complete lookup already includes every placed occurrence of its requested IDs.
  // Filter before visiting so repeats among the remaining preview rows still count.
  preview.filter(({ origin }) => !seen.has(timelineOriginId(origin))).forEach(visit);
  function veto(ordinal: number) {
    const owner = owners.get(ordinal);
    if (owner !== undefined) {
      conflicts.add(owner);
      disputedIds.add(owner);
    }
  }
  // Check placement before adding untimed owners, even for a matching stable ID.
  const disputedRows = new Set<UnplacedItem>();
  for (const row of unplaced) {
    const { origin, logInput } = row;
    const ordinal = origin.kind === "event" ? origin.inputOrdinal
      : logInput?.kind === "record" ? logInput.ordinal : undefined;
    if (ordinal !== undefined && (owners.has(ordinal) || pendingOrdinals?.has(ordinal) ||
        disputedUnplacedOrdinals.has(ordinal))) {
      disputedUnplacedOrdinals.add(ordinal);
      disputedRows.add(row);
      veto(ordinal);
    }
  }
  for (const row of unplaced) {
    const ordinal = row.origin.kind === "event" ? row.origin.inputOrdinal : undefined;
    const repeated = ordinal !== undefined && owners.has(ordinal);
    visit(row);
    // Untimed occurrences are distinct submissions even when their stable IDs match.
    if (ordinal !== undefined && (repeated || disputedRows.has(row))) veto(ordinal);
  }
  // An archive claim can also dispute an untimed event anywhere in the preview.
  for (const { origin, logInput } of unplaced) {
    if (origin.kind === "log" && logInput?.kind === "record") veto(logInput.ordinal);
  }
  // A split lookup can repeat the same placed occurrence already in the preview.
  for (const [ordinal, id] of pendingOrdinals ?? []) {
    if (owners.get(ordinal) !== id) veto(ordinal);
  }
  return { duplicateOriginIds: conflicts, disputedIds, disputedRows };
}

/** The IDs already match. Check the record join independently of projected display text. */
export function samePreviewOrigin(a: TimelineItem["origin"], b: TimelineItem["origin"]): boolean {
  if (a.machine !== b.machine || a.bundle !== b.bundle) return false;
  // A log ID already includes the source, file, line and record number.
  if (a.kind === "log") return b.kind === "log" && a.component === b.component;
  return b.kind === "event" && a.inputOrdinal === b.inputOrdinal &&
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
  preview: ReadonlyMap<string, readonly TimelineItem["origin"][]>,
): boolean {
  const found = new Map<string, number>();
  for (const { origin } of page.items) {
    const id = timelineOriginId(origin);
    const group = preview.get(id);
    if (!group) continue;
    const index = found.get(id) ?? (id === ids[page.offset] ? page.occurrenceOffset : 0);
    if (index < group.length && !samePreviewOrigin(group[index], origin)) return false;
    found.set(id, index + 1);
  }
  for (let i = page.offset; i < end; i++) {
    const id = ids[i];
    if ((found.get(id) ?? 0) < (preview.get(id)?.length ?? 0)) return false;
  }
  return true;
}

export function enrollmentGuid(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const bare = raw.trim().replace(/^\{|\}$/g, "").toLowerCase();
  return bare.length === 36 && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(bare) ? bare : null;
}

export function rememberEnrollment(
  rows: readonly Pick<TimelineItem, "origin">[],
  { enrollmentMasks, enrollmentIds }: Pick<LoadLinkedItemsInput, "enrollmentMasks" | "enrollmentIds">,
) {
  if (!enrollmentMasks) return;
  for (const { origin } of rows) {
    if (origin.kind !== "event") continue;
    const { stableId, enrollmentId, identityConflicts } = origin;
    const conflicted = identityConflicts?.includes("enrollmentId");
    if (!enrollmentId && !conflicted) continue;
    const value = enrollmentGuid(enrollmentId);
    if (value) enrollmentIds?.add(value);
    const previous = enrollmentMasks.get(stableId);
    enrollmentMasks.set(stableId, !conflicted && (previous === undefined || previous === value) ? value : null);
  }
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

  const pendingOrdinals = new Map<number, string | null>();
  function notePending(rows: readonly TimelineItem[], start = 0) {
    for (let i = start; i < rows.length; i++) {
      const origin = rows[i]?.origin;
      if (origin?.kind === "event" && origin.inputOrdinal !== undefined) {
        const id = timelineOriginId(origin);
        const prior = pendingOrdinals.get(origin.inputOrdinal);
        pendingOrdinals.set(origin.inputOrdinal, prior === undefined || prior === id ? id : null);
      }
    }
  }

  const noteEnrollment = (rows: readonly Pick<TimelineItem, "origin">[]) => rememberEnrollment(rows, input);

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

  // A shorter retry may omit a preview occurrence that the lookup never reached.
  if (initialPage.offset === 0) {
    noteEnrollment(initialPage.items);
    noteEnrollment(initialPage.unplacedPreview);
  }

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

  const preview = new Map<string, TimelineItem["origin"][]>();
  for (const { origin } of initialPage.items) {
    const id = timelineOriginId(origin);
    const group = preview.get(id);
    if (group) group.push(origin);
    else preview.set(id, [origin]);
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
      if (
        (page.nextOffset === null
          ? page.omittedBy !== null
          : page.omittedBy !== "rows" && page.omittedBy !== "bytes") ||
        !originPageMatchesRequest(page, batch, offset, occurrenceOffset) ||
        !originReplyCoversPreview(page, batch, end, preview)
      ) {
        return result("error", "The event-log analysis returned an invalid origin lookup.");
      }
      noteEnrollment(page.items);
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
