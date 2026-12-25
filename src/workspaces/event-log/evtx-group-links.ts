import {
  queryEventLogAnalysisEdges,
  queryEventLogAnalysisTimeline,
  type EventLogAnalysisEdgePage,
  type EventLogAnalysisSessionStatus,
  type EventLogAnalysisTimelinePage,
} from "../../lib/commands";
import { CORRELATION_EDGE_PAGE_SIZE } from "./evtx-correlation-load";
import { EVENT_LOG_TIMELINE_PAGE_SIZE } from "./evtx-timeline-paging";
import { linkedTimelinePairs, timelineLinkObservation } from "./evtx-correlation-chains";
import { parseU64Text } from "./evtx-coverage";
import type { EvtxRecord } from "./types";
import { timelineOriginId } from "./unified-timeline";

function eventKey(
  ambiguous: Set<string>, source: string, machine: string | null, channel: string,
  id: number, text?: string | null,
): string | null {
  if (!source || !machine?.trim() || !channel) return null;
  const key = (number: bigint) => JSON.stringify([source, machine.trim(), channel, number.toString()]);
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
  const gridCounts = new Map<number, number>();
  let eventCount = 0;
  for (const record of records) {
    if (record.originKind === "log") continue;
    eventCount++;
    gridCounts.set(record.id, (gridCounts.get(record.id) ?? 0) + 1);
    const key = eventKey(ambiguous, record.sourceLabel, record.computer, record.channel,
      record.eventRecordId, record.eventRecordIdText);
    if (!key) continue;
    if (byKey.has(key)) ambiguous.add(key);
    byKey.set(key, record);
  }
  const unplacedEvents = first.unplacedPreview.filter(item => item.origin.kind === "event").length;
  const unseenEvents = eventCount - status.eventItems - unplacedEvents;
  const omittedRows = status.totalUnplaced - first.unplacedPreview.length;
  if (unseenEvents < 0 || unseenEvents > omittedRows) return undefined;

  // A resolved log is a valid peer (null). An absent or conflicting endpoint is undefined.
  const origins = new Map<string, string | null | undefined>();
  const seenKeys = new Set<string>();
  function observe(origin: EventLogAnalysisTimelinePage["items"][number]["origin"], at: number | null) {
    const id = timelineOriginId(origin);
    const unique = Boolean(id) && !origins.has(id);
    if (origin.kind === "log") {
      origins.set(id, unique ? null : undefined);
      return;
    }
    const key = eventKey(ambiguous, origin.source, origin.machine, origin.channel,
      origin.recordId, origin.recordIdText);
    if (key && seenKeys.has(key)) ambiguous.add(key);
    if (key) seenKeys.add(key);
    const record = key ? byKey.get(key) : undefined;
    const resolved = unique && !origin.identityConflicts?.length && record &&
      (origin.inputOrdinal === undefined || records[origin.inputOrdinal] === record) &&
      gridCounts.get(record.id) === 1 && record.provider === origin.provider &&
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
  function resolve(id: string): number | null | undefined {
    const key = origins.get(id);
    if (key == null) return key;
    return ambiguous.has(key) ? undefined : byKey.get(key)?.id;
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
