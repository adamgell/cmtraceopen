import { useEffect, useMemo, useRef, useState } from "react";
import type { EventLogAnalysisSessionStatus, EventLogAnalysisTimelinePage } from "../../lib/commands";
import { knownTotal } from "./evtx-correlation-load";
import {
  EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT,
  EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT,
  EVENT_LOG_TIMELINE_PAGE_SIZE,
  EVENT_LOG_TIMELINE_PREVIEW_ITEM_LIMIT,
} from "./evtx-timeline-paging";
import type { TimelineItem, UnplacedItem } from "./unified-timeline";

export const EVENT_LOG_TIMELINE_CACHE_RADIUS = 1;

export interface TimelinePageCacheSegment {
  items: TimelineItem[];
  serializedBytes: number;
}

export type TimelinePageCache = Map<number, TimelinePageCacheSegment>;

export interface TimelineRetentionWindow {
  start: number;
  endExclusive: number;
}

export function timelineRetentionWindowForRange(
  firstIndex: number,
  lastIndex: number,
  totalItems: number,
  radius: number,
): TimelineRetentionWindow {
  if (totalItems <= 0) return { start: 0, endExclusive: 0 };
  const pageSize = EVENT_LOG_TIMELINE_PAGE_SIZE;
  const firstOffset = Math.floor(Math.max(firstIndex, 0) / pageSize) * pageSize;
  const lastOffset =
    Math.floor(Math.max(lastIndex, firstIndex, 0) / pageSize) * pageSize;
  return {
    start: Math.max(firstOffset - radius * pageSize, 0),
    endExclusive: Math.min(
      lastOffset + (radius + 1) * pageSize,
      totalItems,
    ),
  };
}

export function retainTimelinePageCache(
  cache: TimelinePageCache,
  window: TimelineRetentionWindow,
  visibleRange: { first: number; last: number },
): TimelinePageCache {
  const candidates: Array<{
    offset: number;
    segment: TimelinePageCacheSegment;
    visible: boolean;
    distance: number;
  }> = [];
  for (const [offset, segment] of cache) {
    const start = offset;
    const end = offset + segment.items.length;
    if (start >= window.endExclusive || end <= window.start) continue;
    const visible =
      start <= visibleRange.last && end > visibleRange.first;
    const distance = visible
      ? 0
      : end <= visibleRange.first
        ? visibleRange.first - end
        : start - visibleRange.last;
    candidates.push({
      offset,
      segment,
      visible,
      distance,
    });
  }
  candidates.sort(
    (left, right) =>
      Number(right.visible) - Number(left.visible) ||
      left.distance - right.distance ||
      left.offset - right.offset,
  );

  const retained: TimelinePageCache = new Map();
  let retainedBytes = 0;
  for (const candidate of candidates) {
    if (
      !candidate.visible &&
      retainedBytes + candidate.segment.serializedBytes >
        EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT
    ) {
      continue;
    }
    retained.set(candidate.offset, candidate.segment);
    retainedBytes += candidate.segment.serializedBytes;
  }
  return retained;
}

function timelinePageCachesEqual(
  left: TimelinePageCache,
  right: TimelinePageCache,
): boolean {
  if (left === right) return true;
  if (left.size !== right.size) return false;
  for (const [offset, segment] of left) {
    if (right.get(offset) !== segment) return false;
  }
  return true;
}

export function timelinePageCacheRowCount(cache: TimelinePageCache): number {
  let count = 0;
  for (const segment of cache.values()) count += segment.items.length;
  return count;
}

export function timelinePageCacheByteCount(cache: TimelinePageCache): number {
  let count = 0;
  for (const segment of cache.values()) count += segment.serializedBytes;
  return count;
}

export function timelinePageCacheSegment(
  items: TimelineItem[],
  serializedBytes: number,
): TimelinePageCacheSegment {
  return { items, serializedBytes };
}

export function timelinePageCacheItem(
  cache: TimelinePageCache,
  index: number,
): TimelineItem | undefined {
  for (const [offset, segment] of cache) {
    if (index >= offset && index < offset + segment.items.length) {
      return segment.items[index - offset];
    }
  }
  return undefined;
}

function firstMissingTimelineIndex(
  cache: TimelinePageCache,
  firstIndex: number,
  lastIndex: number,
): number | null {
  for (let index = firstIndex; index <= lastIndex; index += 1) {
    if (timelinePageCacheItem(cache, index) === undefined) return index;
  }
  return null;
}

export interface UnifiedTimelineSource {
  status?: EventLogAnalysisSessionStatus | null;
  initialPage?: EventLogAnalysisTimelinePage | null;
  disputedArchiveOrdinals?: ReadonlySet<number> | null;
  onValidatedPage?: (page: EventLogAnalysisTimelinePage) => void;
  loadPage?: (
    offset: number,
    limit: number,
  ) => Promise<EventLogAnalysisTimelinePage>;
}

function unplacedRecordOrdinal({ origin, logInput }: UnplacedItem) {
  return origin.kind === "event" ? origin.inputOrdinal
    : logInput?.kind === "record" ? logInput.ordinal : undefined;
}

function placedClaims(watched: ReadonlySet<number>, items: readonly TimelineItem[]) {
  const claims = new Set<number>();
  if (watched.size === 0) return claims;
  for (const { origin } of items) {
    if (origin.kind === "event" && origin.inputOrdinal !== undefined && watched.has(origin.inputOrdinal)) {
      claims.add(origin.inputOrdinal);
    }
  }
  return claims;
}

/** Page the inclusive virtual range for the current analysis session. */
export function useUnifiedTimelinePaging({
  status = null,
  initialPage: incomingPage = null,
  disputedArchiveOrdinals,
  onValidatedPage,
  loadPage,
  firstVirtualIndex,
  lastVirtualIndex,
}: UnifiedTimelineSource & { firstVirtualIndex: number; lastVirtualIndex: number }) {
  const totalItems = knownTotal(status?.totalItems) ?? 0;

  const sessionId = status?.sessionId ?? null;
  const sessionRevision = status?.revision ?? null;
  const initialPage =
    sessionId !== null &&
    sessionRevision !== null &&
    incomingPage !== null &&
    incomingPage.sessionId === sessionId &&
    incomingPage.revision === sessionRevision
      ? incomingPage
      : null;

  // A shallow copy of the page carries the same rows and continuation.
  const initialItems = initialPage?.items;
  const initialOffset = initialPage?.offset ?? 0;
  const initialBytes = initialPage?.serializedBytes ?? 0;
  const nextOffset = initialPage?.nextOffset ?? null;
  const seed = useMemo(() => {
    const pages: TimelinePageCache = new Map();
    if (initialItems !== undefined) {
      pages.set(initialOffset, timelinePageCacheSegment(initialItems, initialBytes));
    }
    return { sessionId, sessionRevision, pages, nextOffset };
  }, [sessionId, sessionRevision, initialItems, initialOffset, initialBytes, nextOffset]);

  const unplaced = initialPage?.unplacedPreview;
  const { watched, initialClaims } = useMemo(() => {
    const ordinals = new Set<number>();
    const claims = new Set<number>();
    for (const row of unplaced?.slice(0, EVENT_LOG_TIMELINE_PREVIEW_ITEM_LIMIT) ?? []) {
      const ordinal = unplacedRecordOrdinal(row);
      if (ordinal === undefined) continue;
      ordinals.add(ordinal);
      // Links can discover a competing claim before the visible page arrives.
      if (disputedArchiveOrdinals?.has(ordinal)) claims.add(ordinal);
    }
    for (const ordinal of placedClaims(ordinals, initialItems ?? [])) claims.add(ordinal);
    return { watched: ordinals, initialClaims: claims };
  }, [unplaced, initialItems, disputedArchiveOrdinals]);
  const watchedRef = useRef(watched);
  const [observedClaims, setObservedClaims] = useState<ReadonlySet<number>>(initialClaims);
  const [activeSeed, setActiveSeed] = useState(seed);
  const sameRevision = activeSeed.sessionId === sessionId && activeSeed.sessionRevision === sessionRevision;
  const [cachedPages, setLoadedPages] = useState(seed.pages);
  const [cachedFailure, setFailedPage] = useState<{
    offset: number;
    message: string;
  } | null>(null);
  // The first render of a new source precedes the effect that resets the request state.
  const loadedPages = activeSeed === seed ? cachedPages : seed.pages;
  const failedPage = activeSeed === seed ? cachedFailure : null;
  const loadedPagesRef = useRef<TimelinePageCache>(loadedPages);
  const visibleRangeRef = useRef({ first: 0, last: 0 });
  const retentionWindowRef = useRef<TimelineRetentionWindow>({
    start: 0,
    endExclusive: 0,
  });
  const continuationOffsetRef = useRef<number | null>(null);
  const pendingPageRequestRef = useRef<{
    offset: number;
    token: symbol;
    generation: number;
  } | null>(null);
  const pageSessionGenerationRef = useRef(0);
  const retryAttemptsRef = useRef(new Map<string, number>());
  const automaticRetryRef = useRef<{
    offset: number;
    generation: number;
    timer: number;
  } | null>(null);
  const [requestRevision, setRequestRevision] = useState(0);

  // Replacing the first page can release cached rows without resolving an observed conflict.
  useEffect(() => {
    watchedRef.current = watched;
    setObservedClaims((previous) => {
      if (!sameRevision) return initialClaims;
      if (unplaced === undefined) return previous;
      const next = new Set(initialClaims);
      for (const ordinal of previous) {
        if (watched.has(ordinal)) next.add(ordinal);
      }
      return next.size === previous.size && [...next].every((ordinal) => previous.has(ordinal))
        ? previous : next;
    });
  }, [sameRevision, unplaced, watched, initialClaims]);

  useEffect(() => {
    continuationOffsetRef.current = seed.nextOffset;
    retryAttemptsRef.current.clear();
    loadedPagesRef.current = seed.pages;
    setActiveSeed(seed);
    setLoadedPages(seed.pages);
    setFailedPage(null);

    return () => {
      pageSessionGenerationRef.current += 1;
      pendingPageRequestRef.current = null;
      if (automaticRetryRef.current !== null) {
        window.clearTimeout(automaticRetryRef.current.timer);
        automaticRetryRef.current = null;
      }
    };
  }, [seed]);

  const retentionWindow = useMemo(
    () =>
      timelineRetentionWindowForRange(
        firstVirtualIndex,
        lastVirtualIndex,
        totalItems,
        EVENT_LOG_TIMELINE_CACHE_RADIUS,
      ),
    [firstVirtualIndex, lastVirtualIndex, totalItems],
  );

  useEffect(() => {
    visibleRangeRef.current = {
      first: firstVirtualIndex,
      last: lastVirtualIndex,
    };
    retentionWindowRef.current = retentionWindow;
    const continuationOffset = continuationOffsetRef.current;
    if (
      continuationOffset !== null &&
      (continuationOffset < firstVirtualIndex ||
        continuationOffset > lastVirtualIndex)
    ) {
      continuationOffsetRef.current = null;
    }
    const automaticRetry = automaticRetryRef.current;
    if (
      automaticRetry !== null &&
      (automaticRetry.offset < firstVirtualIndex ||
        automaticRetry.offset > lastVirtualIndex)
    ) {
      window.clearTimeout(automaticRetry.timer);
      automaticRetryRef.current = null;
    }
    const retained = retainTimelinePageCache(
      loadedPagesRef.current,
      retentionWindow,
      { first: firstVirtualIndex, last: lastVirtualIndex },
    );
    if (!timelinePageCachesEqual(retained, loadedPagesRef.current)) {
      loadedPagesRef.current = retained;
      setLoadedPages(retained);
    }
    setFailedPage((existing) =>
      existing !== null &&
      (existing.offset < firstVirtualIndex || existing.offset > lastVirtualIndex)
        ? null
        : existing,
    );
  }, [
    firstVirtualIndex,
    lastVirtualIndex,
    retentionWindow,
  ]);

  useEffect(() => {
    if (
      status === null ||
      loadPage === undefined ||
      totalItems === 0
    ) {
      return;
    }
    if (
      pendingPageRequestRef.current !== null ||
      automaticRetryRef.current !== null
    ) {
      return;
    }
    const continuationOffset = continuationOffsetRef.current;
    const offset =
      continuationOffset !== null &&
      continuationOffset >= firstVirtualIndex &&
      continuationOffset <= lastVirtualIndex &&
      timelinePageCacheItem(loadedPagesRef.current, continuationOffset) ===
        undefined
        ? continuationOffset
        : firstMissingTimelineIndex(
            loadedPagesRef.current,
            firstVirtualIndex,
            lastVirtualIndex,
          );
    if (offset === null || failedPage?.offset === offset) return;
    continuationOffsetRef.current = null;

    const token = Symbol("timeline-page-request");
    const generation = pageSessionGenerationRef.current;
    pendingPageRequestRef.current = { offset, token, generation };
    void loadPage(offset, EVENT_LOG_TIMELINE_PAGE_SIZE)
      .then((page) => {
        if (
          pendingPageRequestRef.current?.token !== token ||
          pageSessionGenerationRef.current !== generation
        ) {
          return;
        }
        if (
          page.sessionId !== status.sessionId ||
          page.revision !== status.revision
        ) {
          throw new Error("The event-log analysis session changed while paging.");
        }
        if (page.offset !== offset) {
          throw new Error("The event-log analysis returned the wrong timeline page.");
        }
        // A validated claim survives eviction, even if the viewport moved during this request.
        onValidatedPage?.(page);
        const claims = placedClaims(watchedRef.current, page.items);
        if (claims.size > 0) {
          setObservedClaims((previous) => new Set([...previous, ...claims]));
        }
        const currentWindow = retentionWindowRef.current;
        if (
          page.offset + page.items.length <= currentWindow.start ||
          page.offset >= currentWindow.endExclusive
        ) {
          return;
        }
        const next = new Map(loadedPagesRef.current);
        next.set(
          page.offset,
          timelinePageCacheSegment(page.items, page.serializedBytes),
        );
        const retained = retainTimelinePageCache(
          next,
          currentWindow,
          visibleRangeRef.current,
        );
        if (!timelinePageCachesEqual(retained, loadedPagesRef.current)) {
          loadedPagesRef.current = retained;
          setLoadedPages(retained);
        }
        setFailedPage(null);
        retryAttemptsRef.current.delete(`${generation}:${offset}`);
        const visibleRange = visibleRangeRef.current;
        if (
          page.nextOffset !== null &&
          page.nextOffset >= visibleRange.first &&
          page.nextOffset <= visibleRange.last &&
          timelinePageCacheItem(retained, page.nextOffset) === undefined
        ) {
          continuationOffsetRef.current = page.nextOffset;
        }
      })
      .catch((error: unknown) => {
        if (
          pendingPageRequestRef.current?.token === token &&
          pageSessionGenerationRef.current === generation &&
          offset >= visibleRangeRef.current.first &&
          offset <= visibleRangeRef.current.last
        ) {
          const retryKey = `${generation}:${offset}`;
          const attempt = (retryAttemptsRef.current.get(retryKey) ?? 0) + 1;
          retryAttemptsRef.current.set(retryKey, attempt);
          if (attempt <= EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT) {
            const timer = window.setTimeout(
              () => {
                const retry = automaticRetryRef.current;
                if (
                  retry?.generation !== generation ||
                  retry.offset !== offset
                ) {
                  return;
                }
                automaticRetryRef.current = null;
                if (
                  pageSessionGenerationRef.current === generation &&
                  offset >= visibleRangeRef.current.first &&
                  offset <= visibleRangeRef.current.last
                ) {
                  setRequestRevision((revision) => revision + 1);
                }
              },
              100 * 2 ** (attempt - 1),
            );
            automaticRetryRef.current = { offset, generation, timer };
          } else {
            setFailedPage({
              offset,
              message: error instanceof Error ? error.message : String(error),
            });
          }
        }
      })
      .finally(() => {
        if (pendingPageRequestRef.current?.token === token) {
          pendingPageRequestRef.current = null;
          setRequestRevision((revision) => revision + 1);
        }
      });
  }, [
    failedPage,
    loadPage,
    onValidatedPage,
    loadedPages,
    requestRevision,
    status,
    totalItems,
    firstVirtualIndex,
    lastVirtualIndex,
  ]);

  function retry() {
    if (failedPage === null) return;
    retryAttemptsRef.current.delete(`${pageSessionGenerationRef.current}:${failedPage.offset}`);
    setFailedPage(null);
    setRequestRevision((revision) => revision + 1);
  }

  return {
    initialPage,
    failedPage,
    retry,
    hasPlacedClaim: (row: UnplacedItem) => {
      const ordinal = unplacedRecordOrdinal(row);
      return ordinal !== undefined &&
        (initialClaims.has(ordinal) || (sameRevision && observedClaims.has(ordinal)));
    },
    itemAt: (index: number) => timelinePageCacheItem(loadedPages, index),
  };
}
