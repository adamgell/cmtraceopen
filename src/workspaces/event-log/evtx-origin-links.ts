import { gapsClearCompleteness, type CorrelationGaps } from "./evtx-correlation-gaps";
import { isWindowsEvent } from "./evtx-insights-data";
import {
  resolveOriginRecords,
  soleRecordForOrigin,
  type buildOriginIndex,
  type OriginResolution,
} from "./evtx-origin-record";
import { resolveLookupOrigin, type OriginLookup } from "./evtx-origin-scope";
import { normalizedProvenance, provenanceAgrees, timelineTextMatches } from "./evtx-origin-text";
import type { EvtxRecord } from "./types";
import type { TimelineOrigin } from "./unified-timeline";

type EventOrigin = Extract<TimelineOrigin, { kind: "event" }>;

/** Count distinct partners in the reduced pairs, independently of the chain display limit. */
export function linkPartnerCounts(pairs: readonly { left: string; right: string }[]): Map<string, number> {
  const partners = new Map<string, Set<string>>();
  function add(id: string, partner: string) {
    const existing = partners.get(id);
    if (existing) existing.add(partner);
    else partners.set(id, new Set([partner]));
  }
  for (const { left, right } of pairs) {
    if (left === right) continue;
    add(left, right);
    add(right, left);
  }
  return new Map([...partners].map(([id, set]) => [id, set.size]));
}

export interface LinkIndexOptions {
  records: readonly EvtxRecord[];
  edgeInputComplete: boolean;
  scanComplete: boolean;
  gaps: CorrelationGaps;
}

export interface RecordLinkCounts {
  counts: Map<EvtxRecord, number>;
  unknownRecords: Set<EvtxRecord>;
  unmatchedOrigins: number;
  ambiguousOrigins: number;
  unloadedOrigins: number;
  unattributedGapOrigins: number;
  complete: boolean;
}

export type RecordLinkStatus =
  | { kind: "linked"; count: number; atLeast: boolean }
  | { kind: "unknown" }
  | { kind: "none" };

/** Missing descriptors widen uncertainty. A real event ID of zero still limits it. */
function couldName(origin: EventOrigin, row: EvtxRecord): boolean {
  return (origin.eventIdMissing || row.eventIdMissing || origin.eventId === row.eventId)
    && (origin.providerMissing || row.providerMissing || timelineTextMatches(origin.provider, row.provider, "provider"))
    && timelineTextMatches(origin.source, row.sourceLabel)
    && timelineTextMatches(origin.channel, row.channel, "channel")
    && (origin.machine === null || normalizedProvenance(row.computer) === null
      || provenanceAgrees(origin.machine, row.computer));
}

export function linkCountsByRecord(
  partnerCounts: ReadonlyMap<string, number>,
  origins: OriginLookup,
  index: ReturnType<typeof buildOriginIndex>,
  options: LinkIndexOptions,
): RecordLinkCounts {
  const counts = new Map<EvtxRecord, number>();
  const unknownRecords = new Set<EvtxRecord>();
  if (index.inputs !== undefined && index.inputs !== options.records) {
    const submitted = new Set(index.inputs);
    for (const row of options.records) {
      if (isWindowsEvent(row) && !submitted.has(row)) unknownRecords.add(row);
    }
  }
  const uncertainSources = new Map<number | null, Map<string, EventOrigin>>();
  let unmatchedOrigins = 0;
  let ambiguousOrigins = 0;
  let unloadedOrigins = 0;
  let unattributedGapOrigins = 0;

  function markUnknown(origin: EventOrigin, result: OriginResolution) {
    if (result.kind === "matches") {
      for (const row of result.records) unknownRecords.add(row);
      return;
    }
    // A contradictory position may name a loaded object outside the claimed source.
    const slot = origin.inputOrdinal === undefined ? undefined : index.inputs?.[origin.inputOrdinal];
    if (slot && isWindowsEvent(slot) && index.has(slot)) unknownRecords.add(slot);
    const eventId = origin.eventIdMissing ? null : origin.eventId;
    const key = JSON.stringify([
      origin.source, origin.channel, origin.machine, origin.providerMissing ? null : origin.provider,
    ]);
    const sources = uncertainSources.get(eventId);
    if (sources) sources.set(key, origin);
    else uncertainSources.set(eventId, new Map([[key, origin]]));
  }

  for (const id of new Set([...partnerCounts.keys(), ...options.gaps.originIds])) {
    const partners = partnerCounts.get(id) ?? 0;
    const linked = Number.isSafeInteger(partners) && partners > 0;
    const gap = options.gaps.originIds.has(id);
    if (!linked && !gap) continue;
    const origin = origins?.get(id);
    if (origin === undefined) {
      if (linked) unmatchedOrigins++;
      if (gap) unattributedGapOrigins++;
      continue;
    }
    if (!Array.isArray(origin)) {
      if (origin.kind === "log") continue;
      if (origin.kind === "disputed") {
        for (const claim of origin.claims) markUnknown(claim, resolveOriginRecords(claim, index));
        continue;
      }
    }
    const verified = Array.isArray(origin) ? null : soleRecordForOrigin(origin, index);
    if (verified) {
      // An unseen edge can veto an apparent link. A partial item scan only limits its count.
      if (linked && options.edgeInputComplete) counts.set(verified, Math.max(counts.get(verified) ?? 0, partners));
      if (gap) unknownRecords.add(verified);
      continue;
    }

    const result = resolveLookupOrigin(origin, index);
    if (linked && result.kind === "matches") {
      if (result.records.length === 0) unloadedOrigins++;
      else if (Array.isArray(origin) || result.records.length > 1) ambiguousOrigins++;
    }
    if (Array.isArray(origin)) {
      // The aggregate can be unresolved while individual occurrences still identify affected rows.
      for (const candidate of origin) markUnknown(candidate, resolveOriginRecords(candidate, index));
    } else {
      markUnknown(origin, result);
    }
  }

  if (uncertainSources.size > 0) {
    const wildcard = uncertainSources.get(null);
    for (const row of options.records) {
      if (!isWindowsEvent(row) || !index.has(row) || unknownRecords.has(row)) continue;
      const groups = row.eventIdMissing
        ? uncertainSources.values()
        : [uncertainSources.get(row.eventId), wildcard];
      for (const sources of groups) {
        if (!sources) continue;
        for (const origin of sources.values()) {
          if (!couldName(origin, row)) continue;
          unknownRecords.add(row);
          break;
        }
        if (unknownRecords.has(row)) break;
      }
    }
  }
  return {
    counts, unknownRecords, unmatchedOrigins, ambiguousOrigins, unloadedOrigins, unattributedGapOrigins,
    complete: origins !== null && options.edgeInputComplete && options.scanComplete
      && unmatchedOrigins === 0 && unattributedGapOrigins === 0 && !gapsClearCompleteness(options.gaps),
  };
}

export function recordLinkStatus(result: RecordLinkCounts, record: EvtxRecord): RecordLinkStatus {
  const count = result.counts.get(record);
  const uncertain = !result.complete || result.unknownRecords.has(record);
  if (count !== undefined) return { kind: "linked", count, atLeast: uncertain };
  return uncertain ? { kind: "unknown" } : { kind: "none" };
}
