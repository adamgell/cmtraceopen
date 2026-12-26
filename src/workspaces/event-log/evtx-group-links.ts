import {
  queryEventLogAnalysisEdges,
  queryEventLogAnalysisTimeline,
  type EventLogAnalysisEdgePage,
  type EventLogAnalysisSessionStatus,
  type EventLogAnalysisTimelinePage,
} from "../../lib/commands";
import { boundUtf8WithDigest } from "../../lib/bounded-utf8";
import { CORRELATION_EDGE_PAGE_SIZE } from "./evtx-correlation-load";
import { EVENT_LOG_TIMELINE_PAGE_SIZE } from "./evtx-timeline-paging";
import { linkedTimelinePairs, timelineLinkObservation } from "./evtx-correlation-chains";
import { normalizedProvenance } from "./evtx-correlation-origin-index";
import { parseU64Text } from "./evtx-coverage";
import { ENGINE_TIMELINE_IDENTITY_TEXT_BYTES, timelineTextMatches } from "./evtx-insights-data";
import type { EvtxRecord } from "./types";
import { timelineOriginId } from "./unified-timeline";

function eventKey(
  ambiguous: Set<string>, source: string, machine: string | null, channel: string,
  id: number, text?: string | null,
): string | null {
  if (!source || !machine || !channel) return null;
  const key = (number: bigint) => JSON.stringify([source, machine, channel, number.toString()]);
  const numeric = Number.isSafeInteger(id) ? BigInt(id) : null;
  const exact = text == null ? numeric : parseU64Text(text.trim());
  if (!exact || exact < 0n || (numeric !== null && numeric !== exact)) {
    // A malformed decimal can leave a numeric native identity. Neither alias is unique.
    if (numeric) ambiguous.add(key(numeric));
    if (exact) ambiguous.add(key(exact));
    return null;
  }
  return key(exact);
}

function indexRecord(record: EvtxRecord, byKey: Map<string, EvtxRecord>, ambiguous: Set<string>) {
  const limit = ENGINE_TIMELINE_IDENTITY_TEXT_BYTES;
  const channel = boundUtf8WithDigest(record.channel, limit, true);
  const add = (source: string, machine: string | null) => {
    const key = eventKey(ambiguous, source, machine, channel, record.eventRecordId, record.eventRecordIdText);
    if (!key) return;
    if (byKey.has(key)) ambiguous.add(key);
    byKey.set(key, record);
  };
  // Oversized inputs arrive bounded before the engine normalizes machine provenance.
  const source = boundUtf8WithDigest(record.sourceLabel, limit);
  const machine = normalizedProvenance(boundUtf8WithDigest(record.computer, limit, true));
  add(source, machine);
  if (source === record.sourceLabel && machine === record.computer) return;

  // Whole inputs use the Windows source digest where applicable and normalize the machine first.
  const folded = boundUtf8WithDigest(record.sourceLabel, limit, true);
  const nativeSource = timelineTextMatches(folded, record.sourceLabel) ? folded : source;
  const normalized = normalizedProvenance(record.computer);
  const nativeMachine = normalized === null ? null : boundUtf8WithDigest(normalized, limit, true);
  if (nativeSource !== source || nativeMachine !== machine) add(nativeSource, nativeMachine);
}

function validPage(
  page: EventLogAnalysisTimelinePage | EventLogAnalysisEdgePage,
  status: EventLogAnalysisSessionStatus,
  offset: number,
): boolean {
  if (page.sessionId !== status.sessionId || page.revision !== status.revision ||
      page.offset !== offset || page.totalEdges !== status.totalEdges) return false;
  if ("items" in page && (page.totalItems !== status.totalItems ||
      page.eventItems !== status.eventItems || page.logItems !== status.logItems ||
      page.totalUnplaced !== status.totalUnplaced)) return false;
  const total = "items" in page ? status.totalItems : status.totalEdges;
  const end = offset + ("items" in page ? page.items.length : page.edges.length);
  if ("items" in page && total === 0) return offset === 0 && end === 0 && page.nextOffset === null;
  return end > offset && end <= total && page.nextOffset === (end === total ? null : end);
}

/** The native preview is a contiguous prefix. A later observation can veto an earlier link. */
async function loadPairs(
  status: EventLogAnalysisSessionStatus,
  first: EventLogAnalysisTimelinePage,
  cancelled: () => boolean,
): Promise<[string, string][] | undefined> {
  const observations = first.edgesPreview.map(timelineLinkObservation);
  if (observations.length > status.totalEdges) return undefined;
  while (observations.length < status.totalEdges) {
    const next = await queryEventLogAnalysisEdges(status.sessionId, observations.length, CORRELATION_EDGE_PAGE_SIZE);
    if (cancelled() || !validPage(next, status, observations.length)) return undefined;
    observations.push(...next.edges.map(timelineLinkObservation));
  }
  return linkedTimelinePairs(observations);
}

export async function groupedLinkedRecordIds(
  records: readonly EvtxRecord[],
  status: EventLogAnalysisSessionStatus,
  first: EventLogAnalysisTimelinePage,
  cancelled: () => boolean,
): Promise<ReadonlySet<number> | undefined> {
  // Unplaced origins are returned only on the first page. They are outside the placed counts.
  if (!status.finalized || !status.totalEdges ||
      first.unplacedPreview.length > status.totalUnplaced ||
      status.totalItems !== status.eventItems + status.logItems ||
      !validPage(first, status, 0) || cancelled()) return undefined;
  const pairs = await loadPairs(status, first, cancelled);
  if (cancelled() || !pairs) return undefined;
  const linked = new Set<number>();
  if (!pairs.length) return linked;

  const ambiguous = new Set<string>();
  const byKey = new Map<string, EvtxRecord>();
  let eventCount = 0;
  for (const record of records) {
    if (record.originKind === "log") continue;
    eventCount++;
    indexRecord(record, byKey, ambiguous);
  }
  const unplacedEvents = first.unplacedPreview.filter(item => item.origin.kind === "event").length;
  const unseenEvents = eventCount - status.eventItems - unplacedEvents;
  const omittedRows = status.totalUnplaced - first.unplacedPreview.length;
  if (unseenEvents < 0 || unseenEvents > omittedRows) return undefined;

  // A resolved log is a valid peer (null). An absent or conflicting endpoint is undefined.
  const origins = new Map<string, string | null | undefined>();
  const seenKeys = new Map<EvtxRecord, string>();
  const mismatchedKeys = new Set<string>();
  function observe(origin: EventLogAnalysisTimelinePage["items"][number]["origin"], at: number | null) {
    const id = timelineOriginId(origin);
    const unique = Boolean(id) && !origins.has(id);
    if (origin.kind === "log") {
      origins.set(id, unique ? null : undefined);
      return;
    }
    const key = eventKey(mismatchedKeys, origin.source, origin.machine, origin.channel,
      origin.recordId, origin.recordIdText);
    const record = key && !ambiguous.has(key) ? byKey.get(key) : undefined;
    if (key && record) {
      const previous = seenKeys.get(record);
      if (previous) {
        ambiguous.add(previous);
        ambiguous.add(key);
      }
      seenKeys.set(record, key);
    }
    const resolved = unique && !origin.identityConflicts?.length && record &&
      timelineTextMatches(origin.provider, record.provider, "provider") &&
      Boolean(record.providerMissing) === Boolean(origin.providerMissing) &&
      Boolean(record.eventIdMissing) === Boolean(origin.eventIdMissing) &&
      (origin.inputOrdinal === undefined || records[origin.inputOrdinal] === record) &&
      record.eventId === origin.eventId && record.timestampEpoch === at;
    origins.set(id, resolved ? key : undefined);
  }
  for (const item of first.unplacedPreview) observe(item.origin, null);
  let placedEvents = 0;
  let page = first;
  for (;;) {
    for (const { origin, timestampMs } of page.items) {
      if (origin.kind === "event") placedEvents++;
      observe(origin, timestampMs);
    }
    const offset = page.nextOffset;
    if (offset === null) break;
    page = await queryEventLogAnalysisTimeline(status.sessionId, offset, EVENT_LOG_TIMELINE_PAGE_SIZE);
    if (cancelled() || !validPage(page, status, offset)) return undefined;
  }
  if (placedEvents !== status.eventItems) return undefined;

  // Wait for all pages so a mismatch can invalidate an alias observed in either order.
  // A shared key cannot identify which record's alias to invalidate.
  for (const key of mismatchedKeys) {
    if (ambiguous.has(key)) continue;
    const record = byKey.get(key);
    if (!record) continue;
    const observedKey = seenKeys.get(record);
    if (observedKey !== undefined) ambiguous.add(observedKey);
    ambiguous.add(key);
  }
  // A live prepend can renumber records during a page read. Check uniqueness
  // against the same IDs we return, after the final await.
  const gridCounts = new Map<number, number>();
  for (const record of records) {
    if (record.originKind !== "log") gridCounts.set(record.id, (gridCounts.get(record.id) ?? 0) + 1);
  }
  function resolve(id: string): number | null | undefined {
    const key = origins.get(id);
    if (key == null) return key;
    const row = byKey.get(key);
    return row && !ambiguous.has(key) && gridCounts.get(row.id) === 1 ? row.id : undefined;
  }
  for (const [left, right] of pairs) {
    const a = resolve(left);
    const b = resolve(right);
    if (a === undefined || b === undefined) continue;
    if (a !== null) linked.add(a);
    if (b !== null) linked.add(b);
  }
  return linked;
}
