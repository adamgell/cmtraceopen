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

function contextRows(window: LoadedCorrelationWindow, displayable: Displayable) {
  return window.items.filter((item) =>
    Math.abs(item.timestampMs - window.centerMs) <= DETAIL_CONTEXT_HALF_WIDTH_MS && displayable(item));
}

function coversNearest(window: LoadedCorrelationWindow, rows: readonly TimelineItem[]): boolean {
  if (window.error !== null || window.stoppedBy === "error" || window.hasUnreadGap) return false;
  if (window.complete && window.halfWidthMs === DETAIL_CONTEXT_HALF_WIDTH_MS) return true;
  if (rows.length < DETAIL_CONTEXT_ROW_CAP) return false;
  if (window.halfWidthMs === 0) return window.complete && window.centerComplete === true;
  if (window.complete) return true;

  // The reader validates timeline order. An unread tail can tie the last observed row,
  // so twelve displayable rows must be strictly closer, even if that last row is hidden.
  const last = window.items[window.items.length - 1];
  if (!last || last.timestampMs <= window.centerMs) return false;
  const boundary = last.timestampMs - window.centerMs;
  let closer = 0;
  for (const row of rows) {
    if (Math.abs(row.timestampMs - window.centerMs) < boundary) {
      closer += 1;
      if (closer === DETAIL_CONTEXT_ROW_CAP) return true;
    }
  }
  return false;
}

export function detailContextWidening(displayable: Displayable): CorrelationWindowWidening {
  return {
    narrowHalfWidthsMs: [5_000, 30_000, 120_000],
    hasEnough: (window) => coversNearest(window, contextRows(window, displayable)),
  };
}

/** The caller supplies the verified occurrence from this read, or null. */
export function rankDetailContext(
  window: LoadedCorrelationWindow,
  displayable: Displayable,
  selected: TimelineItem | null,
) {
  const centerItem = selected?.timestampMs === window.centerMs ? selected : null;
  const rows = contextRows(window, displayable)
    .map((item, order) => ({ item, order, distance: Math.abs(item.timestampMs - window.centerMs) }))
    .sort((a, b) => a.distance - b.distance || Number(b.item === centerItem) - Number(a.item === centerItem))
    .slice(0, DETAIL_CONTEXT_ROW_CAP)
    .sort((a, b) => a.order - b.order)
    .map(({ item }) => item);
  return { rows, nearestProven: coversNearest(window, rows) };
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
  const ordinal = submitted.indexOf(selectedRecord);
  if (!index.has(selectedRecord) || ordinal < 0) return null;

  // An ordered, contiguous prefix past the center includes every item tied at that instant.
  const last = window.items[window.items.length - 1];
  const passedCenter = !window.hasUnreadGap && last && last.timestampMs > window.centerMs;
  // Count ordinal claims before provenance or visibility can hide a conflict.
  const claims = (window.complete || window.centerComplete || passedCenter) &&
    submitted.lastIndexOf(selectedRecord) === ordinal
    ? window.items.filter(({ origin }) => origin.kind === "event" && origin.inputOrdinal === ordinal)
    : [];
  const candidate = claims.length === 1 ? claims[0] : null;
  const selected = candidate && candidate.timestampMs === window.centerMs &&
    soleRecordForOrigin(candidate.origin, index) === selectedRecord && displayable(candidate) ? candidate : null;
  return { ...rankDetailContext(window, displayable, selected), selected };
}
