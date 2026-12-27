/**
 * Joins timeline origins to the loaded event records (spec sections 8.11 and 9, ADR-002).
 *
 * Pure: no React, no stores. Three things need the join, and they share this module so they cannot
 * disagree: the chain's record scope ("Filter table to chain"), selecting a marker's record, and
 * the per-record links count.
 *
 * The input ordinal addresses the session's original record array. Check the exact object is
 * still loaded and its fields agree. Only an origin without an ordinal uses the field lookup.
 * Neither path reads, parses or rebuilds a stable id string.
 *
 * The origin is what the ENGINE made of the record, and the engine changes three things on the way
 * (event_log/timeline.rs, analysis_session.rs): it compacts every identity text over 256 UTF-8 bytes
 * into a bounded prefix and digest, trims machine and component and drops
 * placeholder words BEFORE it compacts them, and it rewrites a record identity it refuses before it
 * builds the origin. The join reproduces each (`timelineTextMatches`, `provenanceAgrees`,
 * `engineTimelineRecordIdentity`) and does not compare text any other way.
 *
 * Rules, all enforced here:
 * - A record names the origin only when the event ID, the record identity (the engine's order, as
 *   the engine left it on the origin), the provider, the channel, the source label and the
 *   normalized machine ALL agree.
 * - Without an ordinal, several matching records are ONE ambiguous reference. Every candidate
 *   is kept and counted. A field lookup with no usable identity matches nothing.
 * - A text-log ORIGIN is not resolved by the event join (`resolveOriginRecords` answers "notEvent")
 *   and so is not counted by it, as finding evidence is not. An archive text row IS a loaded grid
 *   record (`originKind` "log") and the engine gives it a log origin; `logOriginNamesRecord` is the
 *   strict matcher for that pair.
 * - Nothing here holds a record id: `EvtxRecord.id` is renumbered on every merge, so a result is
 *   held by record OBJECT and resolved at use time.
 */
import { boundUtf8WithDigest, trimUnicodeWhitespace } from "../../lib/bounded-utf8";
import { analysisRecordInput, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT } from "./event-analysis-session";
import { bundleOfSource } from "./evtx-collector-bundle";
import type { CorrelationChain } from "./evtx-correlation-chains";
import { countScopeReferences, type EvtxRecordScopeCounts } from "./evtx-filter";
import {
  ENGINE_TIMELINE_IDENTITY_TEXT_BYTES,
  buildEvidenceIndex,
  engineRecordIdentity,
  engineTimelineRecordIdentity,
  isWindowsEvent,
  recordsForOriginIdentity,
  timelineTextMatches,
  type EvidenceIndex,
} from "./evtx-insights-data";
import { gapsClearCompleteness, type CorrelationGaps } from "./evtx-correlation-gaps";
import { preferItem } from "./evtx-correlation-chains";
import type { EvtxRecord } from "./types";
import {
  timelineOriginId,
  type TimelineItem,
  type TimelineOrigin,
  type UnplacedItem,
} from "./unified-timeline";

type EventOrigin = Extract<TimelineOrigin, { kind: "event" }>;

function joinEventId(event: EventOrigin | EvtxRecord): number | null {
  return event.eventIdMissing ? null : event.eventId;
}

/** Pick the same representative for a placed origin as the chain title. */
export function itemsByOriginId(
  items: readonly TimelineItem[],
  idOf: (item: TimelineItem) => string = (item) => timelineOriginId(item.origin),
): Map<string, TimelineItem> {
  const byId = new Map<string, TimelineItem>();
  for (const item of items) {
    const id = idOf(item);
    const existing = byId.get(id);
    byId.set(id, existing === undefined ? item : preferItem(existing, item));
  }
  return byId;
}

/** Omitted occurrences in read order. Keep each representative exactly once, even for repeated references. */
export function repeatedItems(
  items: readonly TimelineItem[],
  representatives = itemsByOriginId(items),
): TimelineItem[] {
  const kept = new Set(representatives.values());
  return items.filter((item) => !kept.delete(item));
}

// The stable ID omits provider and event ID. Compare the same record join across pages and windows.
function joinKey(origin: TimelineOrigin): string {
  const id = timelineOriginId(origin);
  return origin.kind === "event"
    ? JSON.stringify([id, origin.inputOrdinal, joinEventId(origin), originIdentityText(origin),
        Boolean(origin.providerMissing), origin.provider, origin.channel, origin.source, origin.machine])
    : JSON.stringify([id]);
}

/** Null marks a log or conflicting record identities. Repeated observations of one event agree. */
export function eventWitnesses(items: readonly TimelineItem[], unplaced: readonly UnplacedItem[]) {
  const keys = new Map<string, string | null>();
  const add = ({ origin }: { origin: TimelineOrigin }) => {
    const id = timelineOriginId(origin);
    const key = origin.kind === "event" ? joinKey(origin) : null;
    const previous = keys.get(id);
    keys.set(id, previous === undefined || previous === key ? key : null);
  };
  items.forEach(add);
  unplaced.forEach(add);
  return keys;
}

/** Timeline origins by the origin id the edges name them with. */
type LookupOrigin = TimelineOrigin | EventOrigin[];
/** Null when omitted unplaced origins could share any of the observed IDs. */
export type OriginLookup = ReadonlyMap<string, LookupOrigin> | null;

/**
 * Every origin the session gave us, by id: the placed items AND the unplaced ones. The engine
 * correlates unplaced origins too (an event with no parseable timestamp can share an ActivityId
 * with a timed one), so a member that has no item can still be an unplaced origin whose record is
 * loaded. A placed item takes precedence only for equivalent record joins.
 */
export function originLookup(
  items: Iterable<TimelineItem>,
  unplaced: readonly UnplacedItem[],
): Map<string, LookupOrigin> {
  const byId = new Map<string, LookupOrigin>();
  const add = (origin: TimelineOrigin) => {
    const id = timelineOriginId(origin);
    const existing = byId.get(id);
    if (existing === undefined) byId.set(id, origin);
    else if (origin.kind === "event") {
      if (Array.isArray(existing)) existing.push(origin);
      else if (existing.kind === "event") byId.set(id, [existing, origin]);
    }
  };

  const placed = new Map<string, TimelineItem>();
  for (const item of items) {
    const key = joinKey(item.origin);
    const previous = placed.get(key);
    placed.set(key, previous === undefined ? item : preferItem(previous, item));
  }
  for (const { origin } of placed.values()) add(origin);
  const unplacedKeys = new Set<string>();
  for (const { origin } of unplaced) {
    const key = joinKey(origin);
    if (placed.has(key) || unplacedKeys.has(key)) continue;
    unplacedKeys.add(key);
    add(origin);
  }
  return byId;
}

/** The words the engine treats as "no machine" (`normalized_provenance` in event_log/timeline.rs). */
const NO_PROVENANCE = new Set([
  "unknown",
  "n/a",
  "na",
  "none",
  "null",
  "not available",
  "not_applicable",
]);

/**
 * The engine's machine and component normalization (`normalized_provenance`): trimmed, and nothing
 * for empty or a placeholder word. It runs BEFORE the 256-byte compaction.
 */
export function normalizedProvenance(value: string): string | null {
  const trimmed = trimUnicodeWhitespace(value);
  if (trimmed === "") return null;
  const lowered = trimmed.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
  return NO_PROVENANCE.has(lowered) ? null : trimmed;
}

/**
 * Whether an origin's machine (or a log origin's component) is the record's. The engine normalizes
 * the record's value first and compacts what is left (`origin_of`, then `compact_timeline_origin`),
 * so the record's value is normalized here BEFORE it is compared: a name that is padded past 256
 * bytes and fits once trimmed is not compacted at all, and comparing before trimming would find
 * another length and digest. `null` on the origin means the engine found no usable value.
 *
 * A record the transport projected (over 8 MiB) reached the engine already bounded to the identity
 * limit, so the engine normalized the BOUNDED text; that order is accepted too.
 */
export function provenanceAgrees(
  origin: string | null,
  record: string,
  field: "machine" | "component" = "machine",
): boolean {
  const normalized = normalizedProvenance(record);
  if (origin === normalized) return true;
  const limit = EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT;
  const fold = field === "machine";
  if (normalized !== null && origin === boundUtf8WithDigest(normalized, limit, fold)) return true;
  return origin === normalizedProvenance(boundUtf8WithDigest(record, limit, fold));
}

/**
 * The origin's record identity text, by the same rule the record side uses
 * (`engineRecordIdentity`): the engine's own, so a record and the origin built from it are keyed
 * alike whatever their text looks like. Read from the origin's fields; the stable id is never
 * consulted.
 */
export function originIdentityText(origin: EventOrigin): string | null {
  return engineRecordIdentity(origin.recordIdText, origin.recordId);
}

/**
 * Whether the origin's own fields, other than its identity, agree with the record's. The engine
 * copies provider, channel and source label from the record and compacts each over 256 UTF-8 bytes
 * into its own form (a record the transport projected arrives already bounded in the transport's
 * form), so those go through `timelineTextMatches`; the machine is normalized first and then
 * compared (`provenanceAgrees`), which is the engine's order.
 */
function fieldsAgree(origin: EventOrigin, record: EvtxRecord): boolean {
  if (joinEventId(origin) !== joinEventId(record)) return false;
  if (Boolean(origin.providerMissing) !== Boolean(record.providerMissing)) return false;
  if (!timelineTextMatches(origin.provider, record.provider, "provider")) return false;
  if (!timelineTextMatches(origin.channel, record.channel, "channel")) return false;
  if (!timelineTextMatches(origin.source, record.sourceLabel)) return false;
  return provenanceAgrees(origin.machine, record.computer);
}

/** The largest line number a log origin carries (`u32::MAX`): a larger record id is clamped to it. */
const LOG_LINE_MAX = 4_294_967_295;

/** Native log identities preserve case except for the machine digest. */
function compactLogIdentity(value: string | null, foldAscii = false): string | null {
  return value === null ? null : boundUtf8WithDigest(value, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT, foldAscii);
}

/** Match the fields produced by origin_of followed by compact_timeline_origin. */
export function logOriginNamesRecord(origin: TimelineOrigin, record: EvtxRecord): boolean {
  if (origin.kind !== "log" || record.originKind !== "log") return false;
  const id = record.eventRecordId;
  if (!Number.isSafeInteger(id) || id < 0) return false;
  if (origin.recordId !== id) return false;
  if (origin.line !== Math.min(id, LOG_LINE_MAX)) return false;
  const expected = archiveLogOrigin(record);
  return expected !== null && origin.file === expected.file && origin.source === expected.source &&
    origin.machine === expected.machine && origin.component === expected.component && origin.bundle === expected.bundle;
}

/** The log origin of the exact archive row sent to the diagnosis session. */
export function archiveLogOrigin(record: EvtxRecord | undefined): Extract<TimelineOrigin, { kind: "log" }> | null {
  if (record?.originKind !== "log" || !Number.isSafeInteger(record.eventRecordId) || record.eventRecordId < 0) return null;
  const file = boundUtf8WithDigest(record.sourceLabel, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT);
  const bundle = bundleOfSource(record.sourceLabel);
  // Projection can truncate the bundle path or bound a field before normalization.
  const checkProjection =
    (file !== record.sourceLabel && bundleOfSource(file) !== bundle) ||
    compactLogIdentity(record.provider, true) !== record.provider ||
    compactLogIdentity(record.computer, true) !== record.computer;
  const received = checkProjection ? analysisRecordInput(record).input.record : record;
  const receivedBundle = received.sourceLabel === record.sourceLabel ? bundle : bundleOfSource(received.sourceLabel);
  return {
    kind: "log",
    file,
    source: file,
    component: compactLogIdentity(normalizedProvenance(received.provider)),
    machine: compactLogIdentity(normalizedProvenance(received.computer), true),
    bundle: compactLogIdentity(receivedBundle),
    line: Math.min(record.eventRecordId, LOG_LINE_MAX),
    recordId: record.eventRecordId,
  };
}

/**
 * Whether the event join can never name `record`, whatever the timeline holds: an EVENT record whose
 * timeline origin carries no usable record identity. The engine still places such a record and gives
 * it an origin, but the join matches events by the identity the origin carries and an origin with
 * none matches nothing (`resolveOriginRecords`: "noUsableIdentity"). The origin's identity is what
 * `engineTimelineRecordIdentity` predicts, which is the join's own mirror of the engine's refusal of
 * a malformed identity, so there is one definition. A log-kind record is matched by
 * `logOriginNamesRecord`, not by identity.
 */
export function isUnmatchableEvent(record: EvtxRecord): boolean {
  return record.originKind !== "log" && engineTimelineRecordIdentity(record) === null;
}

export type OriginResolution =
  /**
   * A log origin: the EVENT join does not resolve it. (An archive text row is a loaded grid record
   * with a log origin; `logOriginNamesRecord` is the matcher for that pair.)
   */
  | { kind: "notEvent" }
  /** The record carried no identity a record can be matched on. */
  | { kind: "noUsableIdentity" }
  /** The session input is unavailable or contradicts the origin. */
  | { kind: "unresolvedInput" }
  /** The loaded records the origin names: none (not loaded), one, or several (ambiguous). */
  | { kind: "matches"; records: readonly EvtxRecord[] };

/** Build only the lookup a reply needs. Original input slots include archived text rows. */
export function buildOriginIndex(loaded: readonly EvtxRecord[], inputs?: readonly EvtxRecord[]) {
  let fields: EvidenceIndex | undefined;
  let membership: Set<EvtxRecord> | undefined;
  return {
    inputs,
    has(record: EvtxRecord) {
      return (membership ??= new Set(loaded)).has(record);
    },
    get fields() {
      return (fields ??= buildEvidenceIndex(inputs ?? loaded));
    },
  };
}

type OriginIndex = ReturnType<typeof buildOriginIndex>;
type ProviderBuckets = Map<string, Map<string, EvtxRecord[]>>;

const providerKey = (name: string) =>
  boundUtf8WithDigest(name, ENGINE_TIMELINE_IDENTITY_TEXT_BYTES, true);

/** Multiple providers can share an event and record identity. Read that evidence bucket once. */
function fieldCandidates(
  index: EvidenceIndex,
  origin: EventOrigin,
  identity: string,
  buckets?: ProviderBuckets,
): readonly EvtxRecord[] {
  const eventId = joinEventId(origin);
  if (!buckets) return recordsForOriginIdentity(index, eventId, identity);
  const key = JSON.stringify([eventId, identity]);
  let providers = buckets.get(key);
  if (providers === undefined) {
    providers = new Map<string, EvtxRecord[]>();
    buckets.set(key, providers);
    for (const row of recordsForOriginIdentity(index, eventId, identity)) {
      const provider = providerKey(row.provider);
      const rows = providers.get(provider);
      if (rows) rows.push(row);
      else providers.set(provider, [row]);
    }
  }
  return providers.get(providerKey(origin.provider)) ?? [];
}

export function resolveOriginRecords(
  origin: TimelineOrigin,
  index: OriginIndex,
): OriginResolution {
  if (origin.kind !== "event") return { kind: "notEvent" };
  return resolveEventOrigin(origin, index);
}

/** Field agreement can rule a candidate out. Only the session slot can confirm an ordinal. */
export function eventOriginAgrees(origin: EventOrigin, record: EvtxRecord): boolean {
  return isWindowsEvent(record) && engineTimelineRecordIdentity(record) === originIdentityText(origin) &&
    fieldsAgree(origin, record);
}

function resolveEventOrigin(
  origin: EventOrigin,
  index: OriginIndex,
  buckets?: ProviderBuckets,
): OriginResolution {
  if (origin.inputOrdinal !== undefined) {
    const record = index.inputs?.[origin.inputOrdinal];
    if (record === undefined || !eventOriginAgrees(origin, record)) return { kind: "unresolvedInput" };
    return { kind: "matches", records: index.has(record) ? [record] : [] };
  }
  const identity = originIdentityText(origin);
  if (identity === null) return { kind: "noUsableIdentity" };
  const records = fieldCandidates(index.fields, origin, identity, buckets).filter((record) =>
    fieldsAgree(origin, record),
  );
  // Losing a session candidate cannot make its twin the unique source of this origin.
  if (index.inputs !== undefined && records.some((record) => !index.has(record))) {
    return { kind: "unresolvedInput" };
  }
  return { kind: "matches", records };
}

/** The one record an origin names, or null when it names none or several (never a guess). */
export function soleRecordForOrigin(
  origin: TimelineOrigin,
  index: OriginIndex,
): EvtxRecord | null {
  const resolution = resolveOriginRecords(origin, index);
  return resolution.kind === "matches" && resolution.records.length === 1
    ? (resolution.records[0] as EvtxRecord)
    : null;
}

/** Possible matches include unresolved inputs so the dock can withhold them from context. */
export function originsNaming(
  record: EvtxRecord,
  items: Iterable<TimelineItem | LookupOrigin>,
  inputRecords?: readonly EvtxRecord[],
) {
  const naming = new Set<string>();
  let unresolvedInput = false;
  const index = record.originKind === "log" ? null : buildOriginIndex([record], inputRecords);
  const logSlot = index === null ? inputRecords?.indexOf(record) : undefined;
  let centered: TimelineItem | undefined;
  if (logSlot === -1) return { naming, unresolvedInput, centered };
  for (const item of items) {
    // A shared ID with several unplaced candidates cannot identify one selected row.
    if (Array.isArray(item)) continue;
    const origin = "origin" in item ? item.origin : item;
    if (index === null) {
      if (!logOriginNamesRecord(origin, record)) continue;
      if (naming.size === 0) {
        unresolvedInput = inputRecords === undefined || inputRecords.some(
          (other, slot) => slot !== logSlot && logOriginNamesRecord(origin, other),
        );
      }
    } else {
      if (origin.kind !== "event") continue;
      const resolution = resolveOriginRecords(origin, index);
      if (resolution.kind === "unresolvedInput") {
        if (("origin" in item && item.timestampMs !== record.timestampEpoch) || !eventOriginAgrees(origin, record)) continue;
        unresolvedInput = true;
      } else if (resolution.kind !== "matches" || !resolution.records.includes(record)) {
        continue;
      }
    }
    naming.add(timelineOriginId(origin));
    // Only matching occurrences may represent this record, even when another shares its ID.
    if (naming.size === 1 && "origin" in item && item.timestampMs === record.timestampEpoch) {
      centered = centered === undefined ? item : preferItem(centered, item);
    }
  }
  return { naming, unresolvedInput, centered: naming.size === 1 ? centered : undefined };
}

type UnknownLane = Pick<EventOrigin, "source" | "channel" | "machine"> & {
  eventIds: Set<number | null>;
  providers: Map<string, { provider: string; eventIds: Set<number | null> }>;
};

function addUnknownLane(lanes: Map<string, UnknownLane> | undefined, origin: EventOrigin): void {
  if (lanes === undefined) return;
  const { source, channel, machine, provider } = origin;
  const key = JSON.stringify([source, channel, machine]);
  let lane = lanes.get(key);
  if (lane === undefined) {
    lane = { source, channel, machine, eventIds: new Set(), providers: new Map() };
    lanes.set(key, lane);
  }
  const eventId = origin.eventIdMissing ? null : origin.eventId;
  lane.eventIds.add(eventId);
  const providerId = origin.providerMissing ? "" : providerKey(provider);
  let bucket = lane.providers.get(providerId);
  if (bucket === undefined) {
    bucket = { provider, eventIds: new Set() };
    lane.providers.set(providerId, bucket);
  }
  bucket.eventIds.add(eventId);
}

function resolveLookupOrigin(
  origin: LookupOrigin,
  index: OriginIndex,
  unknownLanes?: Map<string, UnknownLane>,
  unknownRecords?: Set<EvtxRecord>,
): OriginResolution {
  if (!Array.isArray(origin) && origin.kind !== "event") return { kind: "notEvent" };
  const candidates = Array.isArray(origin) ? origin : [origin];
  const buckets: ProviderBuckets | undefined = candidates.length > 1 ? new Map() : undefined;
  let records: Set<EvtxRecord> | undefined;
  let unresolvedInput = false;
  let removedInput = false;
  for (const candidate of candidates) {
    const resolution = resolveEventOrigin(candidate, index, buckets);
    if (resolution.kind !== "matches") {
      if (resolution.kind === "unresolvedInput") {
        unresolvedInput = true;
        // The slot may point outside the source and channel claimed by the origin.
        const slot = candidate.inputOrdinal === undefined ? undefined : index.inputs?.[candidate.inputOrdinal];
        if (slot && index.has(slot)) unknownRecords?.add(slot);
      }
      addUnknownLane(unknownLanes, candidate);
      continue;
    }
    if (candidates.length === 1) return resolution;
    if (candidate.inputOrdinal !== undefined && resolution.records.length === 0) removedInput = true;
    records ??= new Set<EvtxRecord>();
    for (const record of resolution.records) records.add(record);
  }
  // A contradictory or removed input cannot make the remaining candidate a unique match.
  if (unresolvedInput || (removedInput && records?.size === 1)) {
    if (records) for (const record of records) unknownRecords?.add(record);
    return { kind: "unresolvedInput" };
  }
  return records ? { kind: "matches", records: [...records] } : { kind: "noUsableIdentity" };
}

export interface ChainScope {
  /** The distinct loaded records the chain's event members name. */
  records: EvtxRecord[];
  /**
   * One entry per event member: the loaded records it names (none, one, or several). `counts` is
   * computed from this, and the record scope keeps it so it can be pruned by reference. A scope
   * built without it counts every pruned record as one "not loaded" reference (6a record 24).
   */
  references: EvtxRecord[][];
  /** Reference indexes whose timeline ID has distinct event origins. */
  conflictingOrigins?: ReadonlySet<number>;
  counts: EvtxRecordScopeCounts;
}

export interface ChainScopeOptions {
  /**
   * Whether every timeline edge of the session was loaded (`CorrelationChainModel.edgeInputComplete`).
   * When it is not, the chain may have more members than the edges loaded show, so the scope is
   * marked bounded and never claims to be the whole chain.
   */
  edgeInputComplete: boolean;
}

/**
 * The loaded records a chain's event members name, and what could not be resolved.
 *
 * Every member, placed or not, is looked up in `origins` (the placed items and the unplaced
 * origins). One with an origin is one reference: it names zero, one or several loaded records, or
 * has no usable identity and is counted apart without a reference, as in `scopeForFinding`. A
 * member with NO origin at all (its item was not read, and it is not on the unplaced list) is
 * UNRESOLVED: nothing is known about which record it names, so it is counted in its own class and
 * is never called "not loaded", which is an absence found by looking. Text-log members are not
 * grid records and are not counted.
 */
export function scopeForChain(
  chain: Pick<CorrelationChain, "memberIds" | "unresolvedMemberIds">,
  origins: OriginLookup,
  index: OriginIndex,
  options: ChainScopeOptions,
): ChainScope {
  const records = new Set<EvtxRecord>();
  const references: EvtxRecord[][] = [];
  const conflictingOrigins = new Set<number>();
  let noUsableIdentity = 0;
  let unresolved = 0;
  for (const memberId of new Set([...chain.memberIds, ...chain.unresolvedMemberIds])) {
    const origin = origins?.get(memberId);
    if (origin === undefined) {
      unresolved += 1;
      continue;
    }
    const resolution = resolveLookupOrigin(origin, index);
    if (resolution.kind === "notEvent") continue;
    if (resolution.kind === "unresolvedInput") {
      unresolved += 1;
      continue;
    }
    if (resolution.kind === "noUsableIdentity") {
      noUsableIdentity += 1;
      continue;
    }
    if (Array.isArray(origin)) conflictingOrigins.add(references.length);
    references.push([...resolution.records]);
    for (const record of resolution.records) records.add(record);
  }
  return {
    records: [...records],
    references,
    ...(conflictingOrigins.size > 0 ? { conflictingOrigins } : {}),
    counts: countScopeReferences(
      references,
      noUsableIdentity,
      !options.edgeInputComplete,
      unresolved,
      conflictingOrigins,
    ),
  };
}

/**
 * Distinct partners per origin id, from the model's reduced exact and candidate pairs (pass
 * `CorrelationChainModel.linkedPairs`, which the render cap does not trim). An id with no partner
 * is absent: a count is never 0.
 */
export function linkPartnerCounts(
  pairs: readonly { left: string; right: string }[],
): Map<string, number> {
  const partners = new Map<string, Set<string>>();
  const add = (from: string, to: string) => {
    const set = partners.get(from);
    if (set === undefined) partners.set(from, new Set([to]));
    else set.add(to);
  };
  for (const pair of pairs) {
    if (pair.left === pair.right) continue;
    add(pair.left, pair.right);
    add(pair.right, pair.left);
  }
  return new Map([...partners].map(([id, set]) => [id, set.size]));
}

export interface LinkIndexOptions {
  /** Every loaded record: needed to find the records of a channel an origin could not be resolved in. */
  records: readonly EvtxRecord[];
  /** Every timeline edge of the session was loaded (`CorrelationChainModel.edgeInputComplete`). */
  edgeInputComplete: boolean;
  /** The scan read every timeline page (`LoadedLinkedItems.complete`). */
  scanComplete: boolean;
  /**
   * The engine's correlation coverage gaps (`classifyCoverageGaps`). Required: the absence of gaps
   * must be said, not assumed, because a record the engine never correlated has no edge and would
   * otherwise read as having no link. The origin each gap names has to be in `origins`, so the
   * caller reads those items too (their ids are `gaps.originIds`).
   */
  gaps: CorrelationGaps;
}

export interface RecordLinkCounts {
  /** Partners per loaded record, positive only, held by record OBJECT. */
  counts: Map<EvtxRecord, number>;
  /**
   * Records whose link status is UNKNOWN even where the index is otherwise complete: every
   * candidate of an origin that names several (an origin cannot be told apart from its twin, so
   * which copy carries the link is unknown), and every record of a source and channel in which an
   * origin had no usable identity (that origin could be any record there), and every record of an
   * origin a correlation coverage gap names (the engine never correlated it, so it has no edge
   * because none was computed, not because none exists).
   */
  unknownRecords: Set<EvtxRecord>;
  /**
   * Linked origins that could not be placed at all: no origin was read for them, so their channel
   * is not known either. Any record might be theirs.
   */
  unmatchedOrigins: number;
  /** Linked origins with a loaded match and multiple distinct joins or loaded records. */
  ambiguousOrigins: number;
  /** Linked origins with a usable identity that name no loaded record. Their records are not here. */
  unloadedOrigins: number;
  /**
   * Origins a correlation coverage gap names that were not among the origins read, so which
   * records they are cannot be told.
   */
  unattributedGapOrigins: number;
  /**
   * The edges are complete, the scan is complete, no origin was unmatched, and the engine's gaps
   * allow it: there is no global gap, the source list is complete, and
   * every gap's origin was read. Only then may a record with no count be read as having no link
   * (`recordLinkStatus`).
   */
  complete: boolean;
}

/**
 * What the Links cell may say about one record. An empty cell means "no Exact or Candidate edge"
 * (spec 8.7), so it is for `none` only: a record the index could not resolve is `unknown`, and a
 * count that may be short is `atLeast`.
 */
export type RecordLinkStatus =
  | { kind: "linked"; count: number; atLeast: boolean }
  | { kind: "unknown" }
  | { kind: "none" };

/**
 * The link count of each loaded record, and which records the index cannot speak for. An origin is
 * given to a record only when it names exactly one, so a count is never attributed by guessing
 * between candidates. A text-log origin is not a record and affects no record's status.
 */
export function linkCountsByRecord(
  partnerCounts: ReadonlyMap<string, number>,
  origins: OriginLookup,
  index: OriginIndex,
  options: LinkIndexOptions,
): RecordLinkCounts {
  const counts = new Map<EvtxRecord, number>();
  const unknownRecords = new Set<EvtxRecord>();
  const unknownLanes = new Map<string, UnknownLane>();
  let unmatchedOrigins = 0;
  let ambiguousOrigins = 0;
  let unloadedOrigins = 0;
  for (const [originId, partners] of partnerCounts) {
    if (partners <= 0) continue;
    const origin = origins?.get(originId);
    if (origin === undefined) {
      unmatchedOrigins += 1;
      continue;
    }
    const resolution = resolveLookupOrigin(origin, index, unknownLanes, unknownRecords);
    if (resolution.kind !== "matches") continue;
    if (resolution.records.length === 0) {
      unloadedOrigins += 1;
    } else if (Array.isArray(origin) || resolution.records.length > 1) {
      ambiguousOrigins += 1;
      for (const record of resolution.records) unknownRecords.add(record);
    } else if (options.edgeInputComplete) {
      // The weakest observation wins, so an unseen edge can veto an apparent link.
      const record = resolution.records[0] as EvtxRecord;
      counts.set(record, Math.max(counts.get(record) ?? 0, partners));
    }
  }
  // An origin the engine's gaps name was not correlated: its records are unknown, edge or no edge.
  let unattributedGapOrigins = 0;
  for (const gapOriginId of options.gaps.originIds) {
    const origin = origins?.get(gapOriginId);
    if (origin === undefined) {
      unattributedGapOrigins += 1;
      continue;
    }
    const resolution = resolveLookupOrigin(origin, index, unknownLanes, unknownRecords);
    if (resolution.kind !== "matches") continue;
    for (const record of resolution.records) unknownRecords.add(record);
  }
  if (unknownLanes.size > 0) {
    for (const record of options.records) {
      if (record.originKind === "log") continue;
      const provider = record.providerMissing ? "" : providerKey(record.provider);
      const includesEvent = (ids: ReadonlySet<number | null> | undefined) =>
        ids !== undefined && (record.eventIdMissing || ids.has(null) || ids.has(record.eventId));
      for (const { source, channel, machine, eventIds, providers } of unknownLanes.values()) {
        const wildcardIds = provider === "" ? eventIds : providers.get("")?.eventIds;
        const bucket = providers.get(provider);
        if (
          (includesEvent(wildcardIds) ||
            (bucket !== undefined && includesEvent(bucket.eventIds) &&
              timelineTextMatches(bucket.provider, record.provider, "provider"))) &&
          timelineTextMatches(source, record.sourceLabel) &&
          timelineTextMatches(channel, record.channel, "channel") &&
          (machine === null || provenanceAgrees(machine, record.computer))
        ) {
          unknownRecords.add(record);
          break;
        }
      }
    }
  }
  return {
    counts,
    unknownRecords,
    unmatchedOrigins,
    ambiguousOrigins,
    unloadedOrigins,
    unattributedGapOrigins,
    complete:
      origins !== null &&
      options.edgeInputComplete &&
      options.scanComplete &&
      unmatchedOrigins === 0 &&
      unattributedGapOrigins === 0 &&
      !gapsClearCompleteness(options.gaps),
  };
}

/** What a record's Links cell may show, from `linkCountsByRecord`. */
export function recordLinkStatus(result: RecordLinkCounts, record: EvtxRecord): RecordLinkStatus {
  const count = result.counts.get(record);
  const unknown = result.unknownRecords.has(record);
  if (count !== undefined) {
    return { kind: "linked", count, atLeast: unknown || !result.complete };
  }
  return unknown || !result.complete ? { kind: "unknown" } : { kind: "none" };
}
