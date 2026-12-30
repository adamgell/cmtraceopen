/**
 * The window of timeline items around one instant of an analysis session, read for a surface that
 * shows what was recorded around an event: the correlation dock (spec 8.12, #842) and the Details
 * context list (#843). One reader, so there is one place that knows when a window is asked for.
 *
 * It takes the session (`status`), the instant (`centerMs`), the half width and whether the surface
 * is `active`; it knows nothing of the surface. Rules, all enforced here:
 * - R5, no query while the surface is collapsed or hidden (`active` false). Keep the last read.
 *   On reopening, retry a failed read even if it returned some rows.
 *   Complete reads and intentional call or byte limits remain reusable.
 * - A read answers one session, revision, center, and requested width. Details also keys its
 *   widening decision by selection because two records at one instant can have different matches.
 *   A dock request still depends only on the instant, so renumbering its record costs no query.
 * - A true debounce, in the generation-guard sleep pattern the correlation hook uses: a request
 *   waits `selectionSettleMs` (150 ms) after a selection or width change, and `sessionSettleMs`
 *   (the hook's `CORRELATION_SETTLE_MS`, 500 ms) after the session changed, so a held arrow key and
 *   a live tail rebuilding the session do not issue IPC per step. A request that is superseded
 *   during its wait, or in flight, is dropped: a late reply never overwrites a newer one.
 * - The kept window is not cleared when the session changes: a consumer pairs it with the counts of
 *   its own session (`buildDockModel` does, and shows an earlier pair as updating).
 * - A retry asks again now, with no settle.
 *
 * `evtx-throttle.ts` is not used: it is a throttle, not a debounce, and stays as it is.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { CorrelationWindowStatus } from "./evtx-correlation-window";
import type { EvtxRecord } from "./types";
import { CorrelationLoadCancelled, messageOf, sessionKeyOf } from "./evtx-correlation-load";
import {
  DEFAULT_CORRELATION_WINDOW_DEPS,
  loadCorrelationWindow,
  type CorrelationWindowDeps,
  type CorrelationWindowWidening,
  type LoadedCorrelationWindow,
} from "./evtx-correlation-window";
import { CORRELATION_SETTLE_MS } from "./useEvtxCorrelation";

/** Wait after a selection or width change before the window is read. */
const CORRELATION_SELECTION_SETTLE_MS = 150;

interface UseEvtxCorrelationWindowOptions {
  /** The published session, or null while none is. */
  status: CorrelationWindowStatus | null;
  /** The selected event's instant, or null when there is nothing to read around (none, or untimed). */
  centerMs: number | null;
  halfWidthMs: number;
  expectedTotalItems?: number;
  widening?: CorrelationWindowWidening & { selection: EvtxRecord };
  /** The surface is shown and expanded. A collapsed or hidden one reads nothing. */
  active: boolean;
  selectionSettleMs?: number;
  sessionSettleMs?: number;
  deps?: Partial<CorrelationWindowDeps>;
}

interface EvtxCorrelationWindowState {
  /** The last read, whatever it answered; the model decides whether it answers the selection. */
  window: LoadedCorrelationWindow | null;
  /** A read is waiting or under way. */
  reading: boolean;
  /** Asks again now. */
  retry: () => void;
}

interface CorrelationWindowRead {
  window: LoadedCorrelationWindow;
  requestedWidthMs: number;
  countsKey: string;
  selection: EvtxRecord | null;
}

export function useEvtxCorrelationWindow(options: UseEvtxCorrelationWindowOptions): EvtxCorrelationWindowState {
  const { status, centerMs, halfWidthMs, active, widening, expectedTotalItems } = options;
  const selection = widening?.selection ?? null;
  const selectionSettleMs = options.selectionSettleMs ?? CORRELATION_SELECTION_SETTLE_MS;
  const sessionSettleMs = options.sessionSettleMs ?? CORRELATION_SETTLE_MS;
  const key = sessionKeyOf(status);

  const [read, setRead] = useState<CorrelationWindowRead | null>(null);
  const [reading, setReading] = useState(false);
  const [retryNonce, setRetryNonce] = useState(0);
  const generationRef = useRef(0);
  const readRef = useRef<CorrelationWindowRead | null>(null);
  const sessionRef = useRef<{ key: string; readyAt: number } | null>(null);
  const countsKey = [expectedTotalItems, status?.eventItems, status?.logItems].join(":");
  const request = useMemo(
    () => ({ active, key, centerMs, halfWidthMs, selection, countsKey }),
    [active, key, centerMs, halfWidthMs, selection, countsKey],
  );
  const retryRef = useRef<{ request: typeof request; pending: boolean } | null>(null);

  useEffect(() => {
    // Consume a retry even when the same commit hides or replaces its request.
    const current = retryRef.current;
    const retrying = current?.request === request && current.pending;
    retryRef.current = null;
    const generation = (generationRef.current += 1);
    const cancelled = () => generationRef.current !== generation;
    const stop = () => {
      generationRef.current += 1;
    };
    if (key === null || status === null) {
      setReading(false);
      return stop;
    }
    // A revision starts settling even while hidden or without a selected instant.
    const now = performance.now();
    const session = sessionRef.current;
    const readyAt = session && session.key !== key ? now + sessionSettleMs : session?.readyAt ?? 0;
    sessionRef.current = { key, readyAt };
    if (!active || centerMs === null) {
      setReading(false);
      return stop;
    }
    retryRef.current = { request, pending: false };
    const previous = readRef.current;
    if (
      !retrying &&
      previous !== null &&
      previous.requestedWidthMs === halfWidthMs &&
      previous.countsKey === countsKey &&
      previous.selection === selection &&
      previous.window.windowItems !== null &&
      previous.window.stoppedBy !== "error" &&
      previous.window.sessionKey === key &&
      previous.window.centerMs === centerMs
    ) {
      sessionRef.current = { key, readyAt: 0 };
      setReading(false);
      return stop;
    }

    const settle = retrying ? 0 : Math.max(selectionSettleMs, Math.ceil(readyAt - now));
    const deps = { ...DEFAULT_CORRELATION_WINDOW_DEPS, ...options.deps };
    setReading(true);
    void (async () => {
      try {
        await deps.sleep(settle);
        if (cancelled()) return;
        const result = await loadCorrelationWindow({
          status,
          centerMs,
          halfWidthMs,
          isCancelled: cancelled,
          deps,
          widening,
          expectedTotalItems,
        });
        if (cancelled()) return;
        const completed = { window: result, requestedWidthMs: halfWidthMs, selection, countsKey };
        readRef.current = completed;
        setRead(completed);
        setReading(false);
      } catch (error) {
        // Cancellation is the only expected throw: the read was superseded, and says nothing.
        if (cancelled() || error instanceof CorrelationLoadCancelled) return;
        const failed: LoadedCorrelationWindow = {
          sessionKey: key,
          centerMs,
          halfWidthMs,
          startMs: centerMs - halfWidthMs,
          endMs: centerMs + halfWidthMs,
          items: [],
          windowItems: null,
          omittedItems: null,
          complete: false,
          stoppedBy: "error",
          error: messageOf(error),
          retainedBytes: 0,
          calls: 0,
        };
        readRef.current = null;
        setRead({ window: failed, requestedWidthMs: halfWidthMs, selection, countsKey });
        setReading(false);
      }
    })();
    return stop;
    // The session key and selection identify the request. Capture its widening predicate,
    // settle times and dependencies from the same committed render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [request, retryNonce]);

  const retry = useCallback(() => {
    const current = retryRef.current;
    if (current?.request !== request) return;
    current.pending = true;
    setRetryNonce((nonce) => nonce + 1);
  }, [request]);

  const matches = read !== null && read.selection === selection && read.countsKey === countsKey;
  return { window: matches ? read.window : null, reading, retry };
}
