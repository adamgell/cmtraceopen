import {
  queryEventLogAnalysisEdges,
  queryEventLogAnalysisTimeline,
  type EventLogAnalysisEdgePage,
  type EventLogAnalysisSessionStatus,
  type EventLogAnalysisTimelinePage,
} from "../../lib/commands";
import { boundUtf8WithDigest } from "../../lib/bounded-utf8";
import { EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT, EVENT_LOG_ANALYSIS_PAGE_SIZE } from "./event-analysis-session";
import { linkedTimelinePairs, timelineLinkObservation, type CorrelationLinkedPair } from "./evtx-correlation-chains";
import {
  competingCitationDisagrees, rememberSubmittedConflicts, retainObservedFields, type PositionClaim,
} from "./evtx-detail-context-model";
import { submittedEventTime } from "./evtx-time";
import type { EvtxCorrelationData } from "./useEvtxCorrelation";
import { parseU64Text } from "./evtx-coverage";
import { hasExactTimelineIdentity, timelineRecordIdentity } from "./evtx-insights-data";
import { buildOriginIndex, resolveOriginRecords, soleRecordForOrigin } from "./evtx-origin-record";
import { normalizedProvenance, timelineTextMatches } from "./evtx-origin-text";
import type { EvtxRecord } from "./types";
import { timelineOriginId, type TimelineOrigin } from "./unified-timeline";

function identityKey(source: string, machine: string | null, channel: string, text: string): string {
  return JSON.stringify([source, machine, channel, text]);
}

function eventKey(
  ambiguous: Set<string>, source: string, machine: string | null, channel: string,
  id: number, text?: string | null,
): string | null {
  if (!source || !machine || !channel) return null;
  const key = (number: bigint) => identityKey(source, machine, channel, number.toString());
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

function originKey(
  origin: Extract<TimelineOrigin, { kind: "event" }>, ordinalRecord: EvtxRecord | null, mismatchedKeys: Set<string>,
) {
  // A verified input row retains the decimal text behind a native digest.
  const key = eventKey(mismatchedKeys, origin.source, origin.machine, origin.channel,
    origin.recordId, ordinalRecord?.eventRecordIdText ?? origin.recordIdText);
  // An unverified digest can dispute a row even when its ordinal is absent or wrong.
  if (!key && origin.recordIdText) {
    mismatchedKeys.add(identityKey(origin.source, origin.machine, origin.channel, origin.recordIdText));
  }
  return key;
}

function indexRecord<T>(record: EvtxRecord, byKey: Map<string, T>, ambiguous: Set<string>, value: T) {
  const limit = EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT;
  const channel = boundUtf8WithDigest(record.channel, limit, true);
  const text = record.eventRecordIdText;
  const compact = text && text.length > limit ? boundUtf8WithDigest(text, limit) : null;
  function remember(key: string) {
    if (byKey.has(key)) ambiguous.add(key);
    byKey.set(key, value);
  }
  function add(source: string, machine: string | null) {
    const key = eventKey(ambiguous, source, machine, channel, record.eventRecordId, text);
    if (!key) return;
    remember(key);
    if (compact) remember(identityKey(source, machine, channel, compact));
  }

  // Projected inputs reach the engine already bounded. Keep each source and machine pair together.
  const source = boundUtf8WithDigest(record.sourceLabel, limit);
  const machine = normalizedProvenance(boundUtf8WithDigest(record.computer, limit, true));
  add(source, machine);
  if (source === record.sourceLabel && machine === record.computer) return;

  // Whole inputs normalize the machine first and fold Windows source digests.
  const folded = boundUtf8WithDigest(record.sourceLabel, limit, true);
  const nativeSource = timelineTextMatches(folded, record.sourceLabel) ? folded : source;
  const normalized = normalizedProvenance(record.computer);
  const nativeMachine = normalized === null ? null : boundUtf8WithDigest(normalized, limit, true);
  if (nativeSource !== source || nativeMachine !== machine) add(nativeSource, nativeMachine);
}

function matchesEventClaim(
  origin: Extract<TimelineOrigin, { kind: "event" }>, at: number | null,
  record: EvtxRecord, ordinalRecord: EvtxRecord | null,
) {
  if (!origin.stableId || origin.identityConflicts?.length || submittedEventTime(record) !== at ||
      (origin.processId != null && record.processId != null && origin.processId !== record.processId)) return false;
  if (origin.inputOrdinal !== undefined) return ordinalRecord === record;
  return hasExactTimelineIdentity(record) &&
    timelineRecordIdentity(record) === (origin.recordIdText ?? String(origin.recordId)) &&
    (origin.recordId === record.eventRecordId ||
      (origin.recordId === 2 ** 53 && record.eventRecordId > Number.MAX_SAFE_INTEGER)) &&
    timelineTextMatches(origin.provider, record.provider, "provider") &&
    Boolean(record.providerMissing) === Boolean(origin.providerMissing) &&
    Boolean(record.eventIdMissing) === Boolean(origin.eventIdMissing) && record.eventId === origin.eventId;
}

/** An alias can dispute a submitted position but never authorize a link. */
export function createEventAliasVeto(records: readonly EvtxRecord[]) {
  const positioned = buildOriginIndex([], records);
  // Comparison only. These values never enter the verified position or PID indexes.
  const positionedFields = new Map<number, PositionClaim>();
  const unboundFields = new Map<number, PositionClaim>();
  function compareSparse(
    ordinal: number, record: EvtxRecord, origin: Extract<TimelineOrigin, { kind: "event" }>,
    disputed: Set<number>, fields: Map<number, readonly string[]>,
  ) {
    function compare(prior: PositionClaim | undefined) {
      if (!prior || prior.stableId !== origin.stableId) return;
      if (prior.processId != null && origin.processId != null && prior.processId !== origin.processId) {
        disputed.add(ordinal);
      }
      rememberSubmittedConflicts(fields, ordinal, prior, origin);
    }
    const unbound = origin.inputOrdinal === undefined;
    compare(unboundFields.get(ordinal));
    if (unbound) compare(positionedFields.get(ordinal));
    const source = unbound ? unboundFields : positionedFields;
    const prior = source.get(ordinal);
    if (prior && prior.stableId !== origin.stableId) return;
    const claim = retainObservedFields(prior, origin, record);
    if (claim && !prior) source.set(ordinal, claim);
  }
  let byKey: Map<string, number> | undefined;
  const ambiguous = new Set<string>();
  function uniqueOrdinal(key: string) {
    if (!byKey) {
      byKey = new Map<string, number>();
      for (const [ordinal, record] of records.entries()) {
        if (record.originKind !== "log") indexRecord(record, byKey, ambiguous, ordinal);
      }
    }
    return ambiguous.has(key) ? undefined : byKey.get(key);
  }
  return (origin: TimelineOrigin, at: number | null, disputed: Set<number>, fields: Map<number, readonly string[]>) => {
    if (origin.kind !== "event") return;
    if (origin.inputOrdinal !== undefined) {
      // The empty membership index checks submitted provenance only. Placement is checked by conflictingOriginIds.
      const agrees = resolveOriginRecords(origin, positioned).kind === "matches";
      if (!agrees || !origin.stableId) disputed.add(origin.inputOrdinal);
      if (agrees) {
        const record = records[origin.inputOrdinal];
        if (record && at !== null && submittedEventTime(record) === at &&
            !origin.identityConflicts?.length && !disputed.has(origin.inputOrdinal)) {
          compareSparse(origin.inputOrdinal, record, origin, disputed, fields);
        }
        return;
      }
    }
    if (!origin.source || !origin.machine || !origin.channel) return;
    const aliases = new Set<string>();
    const key = originKey(origin, null, aliases);
    for (const alias of aliases) {
      const ordinal = uniqueOrdinal(alias);
      if (ordinal !== undefined) disputed.add(ordinal);
    }
    const ordinal = key === null ? undefined : uniqueOrdinal(key);
    if (ordinal !== undefined) {
      const record = records[ordinal];
      if (record && !matchesEventClaim(origin, at, record, null)) disputed.add(ordinal);
      else if (record && at !== null && origin.inputOrdinal === undefined && !disputed.has(ordinal)) {
        // An unbound row may contradict a cited field but cannot supply a verified position.
        rememberSubmittedConflicts(fields, ordinal, record, origin);
        compareSparse(ordinal, record, origin, disputed, fields);
      }
    }
    return ordinal;
  };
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
      page.totalUnplaced !== status.totalUnplaced || page.totalCoverageGaps !== status.totalCoverageGaps ||
      !Number.isSafeInteger(page.totalCoverageGaps) || page.coverageGapsPreview.length > page.totalCoverageGaps)) return false;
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
): Promise<CorrelationLinkedPair[] | undefined> {
  const observations = first.edgesPreview.map(timelineLinkObservation);
  if (observations.length > status.totalEdges) return undefined;
  while (observations.length < status.totalEdges) {
    const next = await queryEventLogAnalysisEdges(status.sessionId, observations.length, EVENT_LOG_ANALYSIS_PAGE_SIZE);
    if (cancelled() || !validPage(next, status, observations.length)) return undefined;
    observations.push(...next.edges.map(timelineLinkObservation));
  }
  return linkedTimelinePairs(observations);
}

export interface GroupedPair extends CorrelationLinkedPair {
  a: EvtxRecord | null;
  b: EvtxRecord | null;
}

export function groupedLinkedRecords(
  pairs: readonly GroupedPair[] | undefined, records: readonly EvtxRecord[] = [],
  ordinals?: ReadonlySet<number>, originIds?: ReadonlySet<string>,
  disputes?: EvtxCorrelationData["currentLinkDisputes"],
): ReadonlySet<EvtxRecord> | undefined {
  if (!pairs) return undefined;
  const disputed = new Set<EvtxRecord>();
  for (const ordinal of ordinals ?? []) {
    const record = records[ordinal];
    if (record) disputed.add(record);
  }
  const fields = new Map<EvtxRecord, readonly string[]>();
  for (const [ordinal, names] of disputes?.fields ?? []) {
    const record = records[ordinal];
    if (record) fields.set(record, names);
  }
  const linked = new Set<EvtxRecord>();
  for (const { left, right, a, b, endpointObservations } of pairs) {
    if (originIds?.has(left) || originIds?.has(right) || disputes?.ids.has(left) || disputes?.ids.has(right) ||
        (a && disputed.has(a)) || (b && disputed.has(b))) continue;
    if (endpointObservations && disputes && (fields.size || disputes.competing.size)) {
      const blocked = new Map<string, Set<string>>();
      for (const rows of endpointObservations) {
        for (const row of rows) {
          const record = row.originId === left ? a : b;
          if (!(record && fields.get(record)?.includes(row.field)) &&
              !competingCitationDisagrees(row, disputes.competing)) continue;
          const names = blocked.get(row.originId) ?? new Set<string>();
          names.add(row.field);
          blocked.set(row.originId, names);
        }
      }
      if (!endpointObservations.some(rows => rows.every(row => !blocked.get(row.originId)?.has(row.field)))) continue;
    }
    if (a) linked.add(a);
    if (b) linked.add(b);
  }
  return linked;
}

export async function loadGroupedPairs(
  records: readonly EvtxRecord[],
  status: EventLogAnalysisSessionStatus,
  first: EventLogAnalysisTimelinePage,
  cancelled: () => boolean,
  onValidatedPage?: (page: EventLogAnalysisTimelinePage) => void,
): Promise<readonly GroupedPair[] | undefined> {
  // Unplaced origins are returned only on the first page. They are outside the placed counts.
  if (!status.finalized || !status.totalEdges ||
      first.unplacedPreview.length > status.totalUnplaced ||
      status.totalItems !== status.eventItems + status.logItems ||
      !validPage(first, status, 0) || cancelled()) return undefined;
  const pairs = await loadPairs(status, first, cancelled);
  if (cancelled() || !pairs) return undefined;
  // A live merge can renumber the same records even after publication.
  const linked: GroupedPair[] = [];
  if (!pairs.length) return linked;

  const ambiguous = new Set<string>();
  const byKey = new Map<string, EvtxRecord>();
  const index = buildOriginIndex(records, records);
  let eventCount = 0;
  for (const record of records) {
    if (record.originKind === "log") continue;
    eventCount++;
    indexRecord(record, byKey, ambiguous, record);
  }
  const unplacedEvents = first.unplacedPreview.filter(item => item.origin.kind === "event").length;
  const unseenEvents = eventCount - status.eventItems - unplacedEvents;
  const omittedRows = status.totalUnplaced - first.unplacedPreview.length;
  if (unseenEvents < 0 || unseenEvents > omittedRows) return undefined;

  // A resolved log is a valid peer (null). An absent or conflicting endpoint is undefined.
  const origins = new Map<string, EvtxRecord | null | undefined>();
  const seen = new Set<EvtxRecord>();
  const conflicts = new Set<EvtxRecord>();
  const mismatchedKeys = new Set<string>();
  function observe(origin: EventLogAnalysisTimelinePage["items"][number]["origin"], at: number | null) {
    const id = timelineOriginId(origin);
    const unique = Boolean(id) && !origins.has(id);
    if (origin.kind === "log") {
      origins.set(id, unique ? null : undefined);
      return;
    }
    const ordinalRecord = soleRecordForOrigin(origin, index);
    // A failed ordinal claim still disputes any other origin naming that input.
    if (origin.inputOrdinal !== undefined && !ordinalRecord) {
      const disputed = records[origin.inputOrdinal];
      if (disputed) conflicts.add(disputed);
    }
    const key = originKey(origin, ordinalRecord, mismatchedKeys);
    const record = key && !ambiguous.has(key) ? byKey.get(key) : undefined;
    const claim = record ?? ordinalRecord;
    if (record && ordinalRecord && record !== ordinalRecord) {
      conflicts.add(record);
      conflicts.add(ordinalRecord);
    } else if (claim) {
      if (seen.has(claim)) conflicts.add(claim);
      seen.add(claim);
    }
    const resolved = unique && record && matchesEventClaim(origin, at, record, ordinalRecord);
    origins.set(id, resolved ? record : undefined);
  }
  for (const item of first.unplacedPreview) observe(item.origin, null);
  let placedEvents = 0;
  let page = first;
  for (;;) {
    for (const { origin, timestampMs } of page.items) {
      if (origin.kind === "event") placedEvents++;
      observe(origin, timestampMs);
    }
    const placedLogs = page.offset + page.items.length - placedEvents;
    if (placedEvents > status.eventItems || placedLogs > status.logItems) return undefined;
    if (page !== first) onValidatedPage?.(page);
    const offset = page.nextOffset;
    if (offset === null) break;
    page = await queryEventLogAnalysisTimeline(status.sessionId, offset, EVENT_LOG_ANALYSIS_PAGE_SIZE);
    if (cancelled() || !validPage(page, status, offset)) return undefined;
  }

  // A malformed origin can contradict a different projection of the same row on any page.
  for (const key of mismatchedKeys) {
    const record = byKey.get(key);
    if (record && !ambiguous.has(key)) conflicts.add(record);
  }
  // A hidden live prepend can renumber the same objects during paging.
  const gridCounts = new Map<number, number>();
  for (const record of records) {
    if (record.originKind !== "log") gridCounts.set(record.id, (gridCounts.get(record.id) ?? 0) + 1);
  }
  function resolve(id: string): EvtxRecord | null | undefined {
    const record = origins.get(id);
    if (record == null) return record;
    return !conflicts.has(record) && gridCounts.get(record.id) === 1 ? record : undefined;
  }
  for (const pair of pairs) {
    const a = resolve(pair.left);
    const b = resolve(pair.right);
    if (a === undefined || b === undefined) continue;
    linked.push({ ...pair, a, b });
  }
  return linked;
}
