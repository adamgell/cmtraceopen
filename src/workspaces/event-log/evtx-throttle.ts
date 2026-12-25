/**
 * Throttling for the derivations that follow the loaded events (spec section 11): the Insights
 * rail's cards and the histogram. Kept out of both so neither depends on the other's module.
 */
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { EvtxRecord } from "./types";

export const DERIVATION_THROTTLE_MS = 75;
const NO_RECORDS: readonly EvtxRecord[] = [];

/**
 * Publish the initial records immediately. The first change starts a timer that publishes the
 * latest batch without restarting on every update, so a continuous tail cannot starve the cards.
 * Clearing the records discards both the published snapshot and the pending batch.
 */
export function useThrottledRecords(records: readonly EvtxRecord[], delayMs: number): readonly EvtxRecord[] {
  const reset = records.length === 0;
  const value = reset ? NO_RECORDS : records;
  const [published, setPublished] = useState(value);
  const latestRef = useRef(value);
  const timerRef = useRef<number | null>(null);
  useLayoutEffect(() => {
    latestRef.current = value;
    if (reset) {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = null;
      if (published !== NO_RECORDS) setPublished(NO_RECORDS);
      return;
    }
    if (published === value || timerRef.current !== null) return;
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      setPublished(latestRef.current);
    }, delayMs);
  }, [value, published, delayMs, reset]);
  useEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = null;
    },
    [],
  );
  return reset ? NO_RECORDS : published;
}

/**
 * `value`, published at most once per `delayMs`: the first change starts a timer that publishes the
 * latest value when it fires, and further changes do not restart it (the analysis pump's precedent).
 * A pure trailing debounce would starve the cards while a tail never goes quiet for the delay. The
 * first value is immediate.
 */
export function useThrottledValue<T>(value: T, delayMs: number): T {
  const [published, setPublished] = useState(value);
  const latestRef = useRef(value);
  const timerRef = useRef<number | null>(null);
  useLayoutEffect(() => {
    latestRef.current = value;
    if (Object.is(published, value) || timerRef.current !== null) return;
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      setPublished(latestRef.current);
    }, delayMs);
  }, [value, published, delayMs]);
  useLayoutEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = null;
    },
    [],
  );
  return published;
}
