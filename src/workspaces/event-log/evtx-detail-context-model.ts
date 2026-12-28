import {
  DETAIL_CONTEXT_ROW_CAP,
  type CorrelationWindowWidening,
  type LoadedCorrelationWindow,
} from "./evtx-correlation-window";
import { buildOriginIndex, soleRecordForOrigin } from "./evtx-origin-record";
import type { EvtxRecord } from "./types";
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

export function bindDetailContext(
  window: LoadedCorrelationWindow | null,
  sessionKey: string | null,
  loaded: readonly EvtxRecord[],
  submitted: readonly EvtxRecord[],
  selectedRecord: EvtxRecord | null,
  displayable: Displayable,
) {
  if (!window || window.sessionKey !== sessionKey || !selectedRecord ||
    selectedRecord.timestampEpoch !== window.centerMs) return null;
  const index = buildOriginIndex(loaded, submitted);
  if (!index.has(selectedRecord) || !submitted.includes(selectedRecord)) return null;

  // An ordered, contiguous prefix past the center includes every item tied at that instant.
  const last = window.items[window.items.length - 1];
  const passedCenter = !window.hasUnreadGap && last && last.timestampMs > window.centerMs;
  // Filtering or capping the read must never make an ambiguous occurrence unique.
  const matches = window.complete || window.centerComplete || passedCenter
    ? window.items.filter((item) => item.timestampMs === window.centerMs &&
      soleRecordForOrigin(item.origin, index) === selectedRecord)
    : [];
  const candidate = matches.length === 1 ? matches[0] : null;
  const selected = candidate && displayable(candidate) ? candidate : null;
  return { ...rankDetailContext(window, displayable, selected), selected };
}
