/**
 * Throttling for the derivations that follow the loaded events (spec section 11): the Insights
 * rail's cards and the histogram. Kept out of both so neither depends on the other's module.
 */
import { useLayoutEffect, useRef, useState } from "react";
import type { EvtxRecord } from "./types";

export const DERIVATION_THROTTLE_MS = 75;
const NO_RECORDS: readonly EvtxRecord[] = [];

export function useThrottledRecords(records: readonly EvtxRecord[], delayMs: number): readonly EvtxRecord[] {
  const reset = records.length === 0;
  return useThrottledValue(reset ? NO_RECORDS : records, delayMs, reset);
}

/** Publish on a fixed interval so steady traffic cannot starve updates. Reset clears pending work. */
export function useThrottledValue<T>(value: T, delayMs: number, reset = false): T {
  const [published, setPublished] = useState(() => value);
  const latestRef = useRef(value);
  const timerRef = useRef<number | null>(null);
  useLayoutEffect(() => {
    latestRef.current = value;
    if (reset) {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = null;
      if (!Object.is(published, value)) setPublished(() => value);
      return;
    }
    if (Object.is(published, value) || timerRef.current !== null) return;
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      setPublished(() => latestRef.current);
    }, delayMs);
  }, [value, published, delayMs, reset]);
  useLayoutEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = null;
    },
    [],
  );
  return reset ? value : published;
}
