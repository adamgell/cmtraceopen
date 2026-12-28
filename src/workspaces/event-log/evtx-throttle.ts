/**
 * Throttling for the derivations that follow the loaded events (spec section 11): the Insights
 * rail's cards and the histogram. Kept out of both so neither depends on the other's module.
 */
import { useLayoutEffect, useRef, useState } from "react";
import type { EvtxRecord } from "./types";

export const DERIVATION_THROTTLE_MS = 75;
const NO_RECORDS: readonly EvtxRecord[] = [];

export function useThrottledRecords(
  records: readonly EvtxRecord[],
  delayMs: number,
  revision = 0,
): readonly EvtxRecord[] {
  const reset = records.length === 0;
  return useThrottledValue(reset ? NO_RECORDS : records, delayMs, reset, revision);
}

/** Publish on a fixed interval. Reset or a new source revision cancels pending work. */
export function useThrottledValue<T>(value: T, delayMs: number, reset = false, revision = 0): T {
  const [published, setPublished] = useState(() => ({ value, revision }));
  const changed = !Object.is(published.revision, revision);
  const latestRef = useRef(value);
  const timerRef = useRef<number | null>(null);
  useLayoutEffect(() => {
    latestRef.current = value;
    if (reset || changed) {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = null;
      if (changed || !Object.is(published.value, value)) setPublished({ value, revision });
      return;
    }
    if (Object.is(published.value, value) || timerRef.current !== null) return;
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      setPublished({ value: latestRef.current, revision });
    }, delayMs);
  }, [value, published, delayMs, reset, revision, changed]);
  useLayoutEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = null;
    },
    [],
  );
  return reset || changed ? value : published.value;
}
