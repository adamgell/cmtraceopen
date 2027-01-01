/**
 * The timeline items within a window around one instant, read from a finalized analysis session
 * (spec 8.12 and Q-10; issue 842; the remaining acceptance item of 857). The dock reads it, and the
 * Details context list (11b) reads it again, so there is one place that knows how a window is paged.
 *
 * No React and no store: the IO is injected (`CorrelationWindowDeps`) and cancellation is a
 * callback, as in evtx-correlation-load.ts, whose retry, session and offset checks it shares.
 *
 * The backend answers the closed interval `[centerMs - halfWidthMs, centerMs + halfWidthMs]` with
 * the longest byte-bounded prefix of it and says how many in-window items it left out
 * (`omittedItems`) and where they begin (`nextOffset`). Continuations normally use the next offset.
 * The dock estimates the next page's reach from the previous reply's row count. If that would
 * miss the first in-window row at or after the center, it starts its last affordable page there.
 * Actual row sizes can vary. The dock keeps its width. Details may instead read a narrower
 * window or a page spanning the center. A small reply can leave room to fill the gap before it.
 * Any skipped rows still unread prevent a claim of complete coverage across the gap.
 *
 * It never windows again from the last timestamp it read: rows tied on that timestamp would be read
 * twice or not at all.
 *
 * Rules, all enforced here:
 * - `windowItems` comes from the backend's window count or an entirely observed center tie.
 *   It is `null` when no reply gave a count, and is never turned into 0.
 * - A read allows up to six transport attempts including retries and up to 24 MiB of serialized
 *   replies. Each request needs room for a full reply. If a limit or failure leaves rows unread,
 *   the result reports the reason and the exact omissions when the window count is known.
 * - Every reply must belong to the session and revision that were asked about, and a continuation
 *   page to the offset that was asked for. A reply that does not is NOT merged and not kept: the
 *   session changed under the read, so everything read is dropped and the error says so.
 * - Every item must lie inside the window and no earlier than the one before it. One that does not
 *   drops the read the same way.
 * - A failed call is retried as the unified timeline retries; after that the read stops with what it
 *   has. Cancellation throws `CorrelationLoadCancelled` before a call, after a reply, and in place
 *   of a failure: a call that fails because the caller itself closed the session is not reported.
 */
import {
  EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT,
  InvalidCommandResponseError,
  queryEventLogAnalysisTimeline,
  queryEventLogAnalysisTimelineWindow,
  type EventLogAnalysisSessionStatus,
  type EventLogAnalysisTimelinePage,
  type EventLogAnalysisTimelineWindow,
} from "../../lib/commands";
import {
  CorrelationLoadCancelled,
  messageOf,
  recordOrdinal,
  replyProblem,
  sessionKeyOf,
  sessionProblem,
  withRetry,
} from "./evtx-correlation-load";
import {
  EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT,
  EVENT_LOG_TIMELINE_PAGE_SIZE,
} from "./evtx-timeline-paging";
import type { TimelineItem } from "./unified-timeline";

/** Spec 8.13 item 7 requires the 12 nearest items. */
export const DETAIL_CONTEXT_ROW_CAP = 12;

/** Rows asked for per call: the most one call can return (`MAX_ANALYSIS_TIMELINE_PAGE_ITEMS`). */
const CORRELATION_WINDOW_LIMIT = EVENT_LOG_TIMELINE_PAGE_SIZE;

/** All window and page requests share six transport attempts, including retries. */
const CORRELATION_WINDOW_MAX_CALLS = 6;

export interface CorrelationWindowDeps {
  queryWindow: (
    sessionId: string,
    startMs: number,
    endMs: number,
    limit: number,
  ) => Promise<EventLogAnalysisTimelineWindow>;
  queryTimelinePage: (
    sessionId: string,
    offset: number,
    limit: number,
  ) => Promise<EventLogAnalysisTimelinePage>;
  sleep: (ms: number) => Promise<void>;
}

export const DEFAULT_CORRELATION_WINDOW_DEPS: CorrelationWindowDeps = {
  queryWindow: queryEventLogAnalysisTimelineWindow,
  queryTimelinePage: queryEventLogAnalysisTimeline,
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
};

/** Why a read stopped before it had every in-window item. */
type WindowStopReason = "callLimit" | "budget" | "error";

export interface LoadedCorrelationWindow {
  /** The session and revision the items were read from (`sessionKeyOf`). */
  sessionKey: string;
  centerMs: number;
  halfWidthMs: number;
  startMs: number;
  endMs: number;
  /** The items that were read, in timeline order. Empty when the read was dropped. */
  items: TimelineItem[];
  /** Every item inside the window, read or not: the backend's count, or null when no reply gave it. */
  windowItems: number | null;
  /** In-window items that were not read: exact when `windowItems` is known, else null. */
  omittedItems: number | null;
  /** A centered probe contributed rows beyond an unread part of the interval. */
  hasUnreadGap?: true;
  /** A complete point or a retained probe verifies every entry at the center timestamp. */
  centerComplete?: true;
  /** Off-center record claims can veto selection even after their rows are discarded. */
  offCenterRecordOrdinals?: ReadonlySet<number>;
  /** Every item in the reported interval was read, even if widening stopped at that interval. */
  complete: boolean;
  stoppedBy: WindowStopReason | null;
  error: string | null;
  /** The engine's serialized size of everything read: what the byte budget is measured on. */
  retainedBytes: number;
  /** Every transport attempt, including the initial window and retries. */
  calls: number;
}

export interface CorrelationWindowWidening {
  narrowHalfWidthsMs: readonly number[];
  hasEnough: (window: LoadedCorrelationWindow) => boolean;
}

export type CorrelationWindowStatus = Pick<EventLogAnalysisSessionStatus, "sessionId" | "revision"> &
  Partial<Pick<EventLogAnalysisSessionStatus, "eventItems" | "logItems">>;

export type PublishedWindowStatus = CorrelationWindowStatus & Pick<EventLogAnalysisSessionStatus, "totalItems">;

interface LoadCorrelationWindowInput {
  /** Session-wide placed count, when known before the first read. */
  expectedTotalItems?: number;
  status: CorrelationWindowStatus;
  centerMs: number;
  halfWidthMs: number;
  isCancelled: () => boolean;
  /** Rows per call, 1 to 1,000. Defaults to the most a call can return. */
  limit?: number;
  /** Most calls in the read. Defaults to `CORRELATION_WINDOW_MAX_CALLS`. */
  maxCalls?: number;
  /** Most bytes (as the engine serialized them) to keep. Defaults to the timeline cache bound. */
  byteBudget?: number;
  deps?: Partial<CorrelationWindowDeps>;
  widening?: CorrelationWindowWidening;
}

/**
 * The items of the closed window around `centerMs`. See the file header for what it guarantees.
 * Throws only `CorrelationLoadCancelled`; every other outcome is a result.
 */
export async function loadCorrelationWindow(
  input: LoadCorrelationWindowInput,
): Promise<LoadedCorrelationWindow> {
  const { widening } = input;
  const maxCalls = Math.min(input.maxCalls ?? CORRELATION_WINDOW_MAX_CALLS, CORRELATION_WINDOW_MAX_CALLS);
  const byteBudget = Math.min(input.byteBudget ?? EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT, EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT);
  const { eventItems, logItems } = input.status;
  const probes: ProbeState = {
    seenEvents: 0, seenLogs: 0, totalItems: input.expectedTotalItems,
    counts: eventItems !== undefined && logItems !== undefined ? { eventItems, logItems } : undefined,
  };
  if (widening === undefined) return readCorrelationWindow({ ...input, maxCalls, byteBudget }, probes);

  let calls = 0;
  let retainedBytes = 0;
  const withProgress = (read: LoadedCorrelationWindow): LoadedCorrelationWindow => ({
    ...read, calls, retainedBytes,
    ...(read.items.length > 0 && probes.offCenterRecordOrdinals
      ? { offCenterRecordOrdinals: probes.offCenterRecordOrdinals } : {}),
  });
  let lastComplete: LoadedCorrelationWindow | undefined;
  for (const halfWidthMs of [...widening.narrowHalfWidthsMs, input.halfWidthMs]) {
    const window = await readCorrelationWindow({
      ...input, halfWidthMs, maxCalls: maxCalls - calls, byteBudget: byteBudget - retainedBytes,
    }, probes);
    calls += window.calls;
    retainedBytes += window.retainedBytes;
    const result = withProgress(window);
    if (lastComplete && window.requestFailed) {
      return { ...withProgress(lastComplete), stoppedBy: "error", error: window.error };
    }
    // A validated wider prefix can split a tie or omit centered rows even after passing the center.
    if (lastComplete && !window.complete && window.windowItems !== null && window.stoppedBy !== null) {
      let covered = 0;
      for (const item of window.items) {
        if (item.timestampMs > lastComplete.endMs) break;
        if (item.timestampMs >= lastComplete.startMs) covered += 1;
      }
      if (covered < lastComplete.items.length) {
        return { ...withProgress(lastComplete), stoppedBy: window.stoppedBy, error: window.error };
      }
    }
    if (!window.complete) {
      return window.windowItems !== null && probes.complete !== undefined
        ? { ...result, centerComplete: true }
        : result;
    }
    if (halfWidthMs === input.halfWidthMs || widening.hasEnough(window)) return result;
    if (window.items.length > 0) lastComplete = window;
    if (byteBudget - retainedBytes < EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT) return { ...result, stoppedBy: "budget" };
    if (calls >= maxCalls) return { ...result, stoppedBy: "callLimit" };
  }
  throw new Error("Missing final correlation window.");
}

interface ProbeState {
  seenEvents: number;
  seenLogs: number;
  offCenterRecordOrdinals?: Set<number>;
  counts?: Pick<EventLogAnalysisTimelinePage, "eventItems" | "logItems">;
  totalItems?: number;
  centerOffset?: number;
  complete?: { offset: number; startMs: number; endMs: number; items: TimelineItem[] };
}

type WindowRead = LoadedCorrelationWindow & { requestFailed?: true; gapBeforeProbe?: true };

async function readCorrelationWindow(
  input: LoadCorrelationWindowInput,
  probes?: ProbeState,
  outer?: { nextOffset: number; endOffset: number },
): Promise<WindowRead> {
  const { status, centerMs, halfWidthMs, isCancelled } = input;
  const deps = { ...DEFAULT_CORRELATION_WINDOW_DEPS, ...input.deps };
  const limit = input.limit ?? CORRELATION_WINDOW_LIMIT;
  const maxCalls = input.maxCalls ?? CORRELATION_WINDOW_MAX_CALLS;
  const byteBudget = input.byteBudget ?? EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT;
  const startMs = centerMs - halfWidthMs;
  const endMs = centerMs + halfWidthMs;
  const sessionKey = sessionKeyOf(status) as string;
  if (isCancelled()) throw new CorrelationLoadCancelled();

  const base = { sessionKey, centerMs, halfWidthMs, startMs, endMs };
  // What a read that has no usable items says. The count is unknown, never 0.
  const dropped = (error: string, calls: number): LoadedCorrelationWindow => ({
    ...base,
    items: [],
    windowItems: null,
    omittedItems: null,
    complete: false,
    stoppedBy: "error",
    error,
    retainedBytes: 0,
    calls,
  });

  if (
    !Number.isSafeInteger(centerMs) ||
    !Number.isSafeInteger(halfWidthMs) ||
    halfWidthMs < 0 ||
    !Number.isSafeInteger(startMs) ||
    !Number.isSafeInteger(endMs)
  ) {
    return dropped("The correlation window needs a whole-millisecond center and half width.", 0);
  }
  if (!Number.isInteger(limit) || limit < 1 || limit > CORRELATION_WINDOW_LIMIT || maxCalls < 1) {
    return dropped(`The correlation window reads 1 to ${CORRELATION_WINDOW_LIMIT} rows per call.`, 0);
  }

  if (!Number.isSafeInteger(maxCalls) || !Number.isSafeInteger(byteBudget) || byteBudget < 0) {
    return dropped("Invalid correlation read limits.", 0);
  }
  if (byteBudget < EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT) {
    return { ...dropped("The correlation window cannot fit one page.", 0), stoppedBy: "budget" };
  }
  let calls = 0;
  const request = <T>(call: () => Promise<T>): Promise<T> =>
    withRetry(() => {
      calls += 1;
      return call();
    }, isCancelled, deps.sleep, maxCalls - calls);
  let first: EventLogAnalysisTimelineWindow;
  try {
    first = await request(() => deps.queryWindow(status.sessionId, startMs, endMs, limit));
  } catch (error) {
    if (error instanceof CorrelationLoadCancelled) throw error;
    const failure = dropped(messageOf(error), calls);
    return error instanceof InvalidCommandResponseError ? failure : { ...failure, requestFailed: true };
  }
  const mismatch =
    sessionProblem(first, status) ??
    (first.startMs !== startMs || first.endMs !== endMs
      ? "The event-log analysis returned another window."
      : null);
  if (mismatch !== null) return dropped(mismatch, calls);
  const centerOffset = first.offset + first.windowItemsBeforeCenter;
  if (probes !== undefined) {
    probes.totalItems ??= first.totalItems;
    probes.centerOffset ??= centerOffset;
    if (first.totalItems !== probes.totalItems || centerOffset !== probes.centerOffset ||
      (probes.counts && probes.counts.eventItems + probes.counts.logItems !== first.totalItems)) {
      return dropped("The event-log analysis session changed while paging.", calls);
    }
  }
  let prior = probes?.complete;
  if (prior && (
    startMs > prior.startMs || endMs < prior.endMs ||
    first.offset > prior.offset ||
    first.offset + first.windowItems < prior.offset + prior.items.length
  )) {
    return dropped("The event-log analysis session changed while paging.", calls);
  }
  if (outer && (
    first.offset < outer.nextOffset ||
    first.offset + first.windowItems > outer.endOffset
  )) {
    return dropped("The event-log analysis session changed while paging.", calls);
  }
  if (first.items.length > limit) {
    return dropped("The event-log analysis returned more rows than were asked for.", calls);
  }

  const observed: ProbeState = probes ?? { seenEvents: 0, seenLogs: 0 };
  const items: TimelineItem[] = [];
  let retainedBytes = 0;
  // A speculative last reply can leave enough bytes to fill the gap before it.
  let pending: { offset: number; items: TimelineItem[] } | undefined;
  let centerComplete = false;
  // Items must lie in the window and never go back in time. Returns why not, or null.
  const itemProblem = (read: readonly TimelineItem[], at = first.offset): string | null => {
    let previous = items.length > 0 ? (items[items.length - 1] as TimelineItem).timestampMs : startMs;
    const next = pending?.items[0];
    for (const [index, item] of read.entries()) {
      if (item.timestampMs < startMs || item.timestampMs > endMs || item.timestampMs < previous ||
        (next && item.timestampMs > next.timestampMs)) {
        return "The event-log analysis returned an entry outside the window or out of order.";
      }
      if ((item.timestampMs < centerMs) !== (at + index < centerOffset)) {
        return "The event-log analysis session changed while paging.";
      }
      // Widening repeats the prior complete interval. A final narrower probe is disjoint from its prefix.
      const expected = prior?.items[at + index - prior.offset];
      if (prior) {
        // A complete probe fixes both the rows at its offsets and the limits of its closed interval.
        const inside = item.timestampMs >= prior.startMs && item.timestampMs <= prior.endMs;
        if (expected === undefined ? inside : (
          item.timestampMs !== expected.timestampMs ||
          item.logInput?.kind !== expected.logInput?.kind || item.logInput?.ordinal !== expected.logInput?.ordinal ||
          // decodeTimelineOrigin emits fields in a fixed order, including details outside the stable ID.
          JSON.stringify(item.origin) !== JSON.stringify(expected.origin) ||
          item.severity !== expected.severity || item.message !== expected.message ||
          item.messageProjected !== expected.messageProjected
        )) {
          return "The event-log analysis session changed while paging.";
        }
      }
      if (expected === undefined) {
        if (item.origin.kind === "event") observed.seenEvents += 1;
        else observed.seenLogs += 1;
        if (input.widening && probes && item.timestampMs !== centerMs) {
          const ordinal = recordOrdinal(item);
          if (ordinal !== undefined) (probes.offCenterRecordOrdinals ??= new Set()).add(ordinal);
        }
      }
      previous = item.timestampMs;
    }
    if (observed.counts && (
      observed.seenEvents > observed.counts.eventItems || observed.seenLogs > observed.counts.logItems
    )) {
      return "The event-log analysis session changed while paging.";
    }
    return null;
  };
  const outsideWindow = itemProblem(first.items);
  if (outsideWindow !== null) return dropped(outsideWindow, calls);
  items.push(...first.items);
  retainedBytes += first.serializedBytes;

  const windowItems = first.windowItems;
  let remaining = first.omittedItems;
  let offset = first.nextOffset;
  let lastReplyRows = first.items.length;
  const result = (
    stoppedBy: WindowStopReason | null,
    error: string | null,
    continuationFailed = false,
  ): WindowRead => {
    if (pending) {
      items.push(...pending.items);
    } else if (prior && (continuationFailed || stoppedBy === "callLimit" || stoppedBy === "budget")) {
      // The prefix and prior probe share absolute offsets. Append only the contiguous unread suffix.
      const overlap = first.offset + items.length - prior.offset;
      if (overlap >= 0 && overlap < prior.items.length) {
        items.push(...prior.items.slice(overlap));
        if (error === null && items.length === windowItems) stoppedBy = null;
      }
    }
    const complete = stoppedBy === null && error === null && items.length === windowItems;
    if (complete && probes) probes.complete = { offset: first.offset, startMs, endMs, items };
    return {
      ...base,
      items,
      windowItems,
      omittedItems: windowItems - items.length,
      ...(outer && first.offset > outer.nextOffset && items.length > 0 ? { gapBeforeProbe: true as const } : {}),
      ...(pending?.items.length ? { hasUnreadGap: true as const } : {}),
      ...((complete && halfWidthMs === 0) || (!complete && centerComplete)
        ? { centerComplete: true as const }
        : {}),
      complete,
      stoppedBy,
      error,
      retainedBytes,
      calls,
    };
  };

  while (remaining > 0) {
    if (offset === null) {
      return result("error", "The event-log analysis lost track of where the window continues.");
    }
    if (pending && offset === pending.offset) {
      // These rows were already validated and charged when the reply arrived.
      items.push(...pending.items);
      offset += pending.items.length;
      remaining -= pending.items.length;
      pending = undefined;
      if (remaining === 0) break;
    }
    if (byteBudget - retainedBytes < EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT) {
      return result("budget", null);
    }
    if (calls >= maxCalls) return result("callLimit", null);
    // Prefer a page that can finish the window. Otherwise reserve the last read for
    // the center if a full page would leave too few slots for the context list.
    const slotsFromCenter = items.length + limit - first.windowItemsBeforeCenter;
    const last = items[items.length - 1];
    const lastReply = calls + 1 === maxCalls || byteBudget - retainedBytes < 2 * EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT;
    const narrowest = !pending && !prior && input.widening && halfWidthMs === input.widening.narrowHalfWidthsMs[0]
      ? input.widening : undefined;
    if (
      narrowest && lastReply && last && last.timestampMs < centerMs &&
      remaining > limit &&
      (slotsFromCenter <= 0 || (
        limit >= DETAIL_CONTEXT_ROW_CAP && slotsFromCenter < DETAIL_CONTEXT_ROW_CAP &&
        // Narrowing excludes the last timestamp. Preserve a short tie when paging can reach the center.
        items[items.length - DETAIL_CONTEXT_ROW_CAP]?.timestampMs === last.timestampMs
      ))
    ) {
      const { gapBeforeProbe, ...narrower } = await readCorrelationWindow({
        ...input,
        halfWidthMs: centerMs - last.timestampMs - 1,
        maxCalls: maxCalls - calls,
        byteBudget: byteBudget - retainedBytes,
      }, probes, {
        nextOffset: offset,
        endOffset: first.offset + windowItems,
      });
      calls += narrower.calls;
      retainedBytes += narrower.retainedBytes;
      if (narrower.requestFailed) return result("error", narrower.error);
      if (narrower.windowItems === null || narrowest.hasEnough(narrower)) {
        return { ...narrower, calls, retainedBytes };
      }
      if (narrower.complete && probes?.complete) {
        prior = probes.complete;
        pending = prior;
        continue;
      }
      items.push(...narrower.items);
      const merged = result(narrower.stoppedBy, narrower.error);
      return gapBeforeProbe || narrower.hasUnreadGap ? { ...merged, hasUnreadGap: true } : merged;
    }
    const needsCenter = input.widening === undefined && !pending &&
      centerOffset - offset >= lastReplyRows && first.windowItemsBeforeCenter < windowItems;
    let at: number = offset;
    if (narrowest && lastReply && remaining > limit && slotsFromCenter === 1) {
      // One slot can reach the selected entry but cannot establish the end of its tie.
      // Keep preceding neighbors in the same page when the prefix has too few at its last timestamp.
      at = Math.max(offset, centerOffset - DETAIL_CONTEXT_ROW_CAP);
    }
    let clip = 0;
    let page: EventLogAnalysisTimelinePage;
    try {
      page = await request(() => {
        // request has charged this attempt. A retry can now be the last chance to reach the center.
        if (needsCenter && (lastReply || calls === maxCalls)) at = centerOffset;
        clip = Math.min(limit, (pending?.offset ?? first.offset + windowItems) - at);
        return deps.queryTimelinePage(status.sessionId, at, clip);
      });
    } catch (error) {
      if (error instanceof CorrelationLoadCancelled) throw error;
      if (error instanceof InvalidCommandResponseError) return dropped(messageOf(error), calls);
      return result("error", messageOf(error), true);
    }
    const problem = replyProblem(page, status, at);
    if (problem !== null) return dropped(problem, calls);
    observed.counts ??= { eventItems: page.eventItems, logItems: page.logItems };
    if (
      page.totalItems !== first.totalItems || page.eventItems + page.logItems !== first.totalItems ||
      page.eventItems !== observed.counts.eventItems || page.logItems !== observed.counts.logItems
    ) {
      return dropped("The event-log analysis session changed while paging.", calls);
    }
    if (page.items.length > clip) {
      return dropped("The event-log analysis returned more rows than were asked for.", calls);
    }
    if (page.items.length === 0) {
      return result("error", "The event-log analysis returned a page that makes no progress.");
    }
    const pageEnd = at + page.items.length;
    if (pageEnd > page.totalItems || page.nextOffset !== (pageEnd < page.totalItems ? pageEnd : null)) {
      return dropped("The event-log analysis returned a page that makes no progress.", calls);
    }
    const outside = itemProblem(page.items, at);
    if (outside !== null) return dropped(outside, calls);
    if (at === offset) items.push(...page.items);
    retainedBytes += page.serializedBytes;
    const after = first.offset + windowItems - pageEnd;
    if (at !== offset) {
      // The page started at or before the center offset. Passing the timestamp or reaching the window end closes the tie.
      centerComplete = after === 0 || page.items.some((item) => item.timestampMs > centerMs);
      if (centerComplete && narrowest) {
        const centered = page.items.filter((item) => item.timestampMs === centerMs);
        if (centered.length >= DETAIL_CONTEXT_ROW_CAP) {
          const point: LoadedCorrelationWindow = {
            ...base, halfWidthMs: 0, startMs: centerMs, endMs: centerMs,
            items: centered, windowItems: centered.length, omittedItems: 0, complete: true, stoppedBy: null,
            centerComplete: true, error: null, calls, retainedBytes,
          };
          if (narrowest.hasEnough(point)) return point;
        }
      }
      pending = { offset: at, items: page.items };
      continue;
    }
    remaining = after;
    offset = page.nextOffset;
    lastReplyRows = page.items.length;
  }
  return result(null, null);
}
