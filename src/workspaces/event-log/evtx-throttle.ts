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
 * Clearing the records or changing the source revision discards both the published snapshot
 * and the pending batch before the next gesture.
 */
export function useThrottledRecords(
  records: readonly EvtxRecord[],
  delayMs: number,
  revision = 0,
): readonly EvtxRecord[] {
  const previousRevision = useRef(revision);
  const reset = records.length === 0;
  const value = reset ? NO_RECORDS : records;
  const [published, setPublished] = useState(value);
  const latestRef = useRef(value);
  const timerRef = useRef<number | null>(null);
  useLayoutEffect(() => {
    latestRef.current = value;
    const changed = previousRevision.current !== revision;
    previousRevision.current = revision;
    if (reset || changed) {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = null;
      if (published !== value) setPublished(value);
      return;
    }
    if (published === value || timerRef.current !== null) return;
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      setPublished(latestRef.current);
    }, delayMs);
  }, [value, published, delayMs, reset, revision]);
  useEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = null;
    },
    [],
  );
  return reset ? NO_RECORDS : published;
}
