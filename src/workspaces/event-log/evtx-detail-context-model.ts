import {
  DETAIL_CONTEXT_ROW_CAP,
  type CorrelationWindowWidening,
  type LoadedCorrelationWindow,
} from "./evtx-correlation-window";
import type { TimelineItem } from "./unified-timeline";

export const DETAIL_CONTEXT_HALF_WIDTH_MS = 300_000;

type Displayable = (item: TimelineItem) => boolean;

function coversNearest(window: LoadedCorrelationWindow, count: number): boolean {
  return window.complete && window.halfWidthMs > 0 &&
    (count >= DETAIL_CONTEXT_ROW_CAP || window.halfWidthMs === DETAIL_CONTEXT_HALF_WIDTH_MS);
}

export function detailContextWidening(displayable: Displayable): CorrelationWindowWidening {
  return {
    narrowHalfWidthsMs: [5_000, 30_000, 120_000],
    hasEnough: (window) => coversNearest(window, window.items.filter(displayable).length),
  };
}

/** The caller supplies the verified occurrence from this read, or null. */
export function rankDetailContext(
  window: LoadedCorrelationWindow,
  displayable: Displayable,
  selected: TimelineItem | null,
) {
  const centerItem = selected?.timestampMs === window.centerMs ? selected : null;
  const rows = window.items.filter(displayable)
    .map((item, order) => ({ item, order, distance: Math.abs(item.timestampMs - window.centerMs) }))
    .sort((a, b) => a.distance - b.distance || Number(b.item === centerItem) - Number(a.item === centerItem))
    .slice(0, DETAIL_CONTEXT_ROW_CAP)
    .sort((a, b) => a.order - b.order)
    .map(({ item }) => item);
  return { rows, nearestProven: coversNearest(window, rows.length) };
}
