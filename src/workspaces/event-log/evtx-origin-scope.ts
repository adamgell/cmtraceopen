import type { CorrelationChain } from "./evtx-correlation-chains";
import { countScopeReferences, type EvtxRecordScopeCounts } from "./evtx-filter";
import { resolveOriginRecords, type buildOriginIndex, type OriginResolution } from "./evtx-origin-record";
import type { EvtxRecord } from "./types";
import { timelineOriginId, type TimelineItem, type TimelineOrigin, type UnplacedItem } from "./unified-timeline";

type EventOrigin = Extract<TimelineOrigin, { kind: "event" }>;
type LookupOrigin = TimelineOrigin | EventOrigin[] | { kind: "disputed"; claims: readonly EventOrigin[] };
type OriginIndex = ReturnType<typeof buildOriginIndex>;
export type OriginLookup = ReadonlyMap<string, LookupOrigin> | null;

/** Keep one occurrence per distinct record join, preferring placed items for equivalent joins. */
export function originLookup(
  placed: Iterable<TimelineItem>,
  unplaced: readonly UnplacedItem[],
): Map<string, LookupOrigin> {
  const byId = new Map<string, LookupOrigin>();
  const seen = new Set<string>();
  function add(origin: TimelineOrigin) {
    const id = timelineOriginId(origin);
    const previous = byId.get(id);
    if (origin.kind === "log") {
      if (previous === undefined) byId.set(id, origin);
      return;
    }
    const key = JSON.stringify([
      id, origin.inputOrdinal, origin.recordId, origin.recordIdText,
      origin.eventId, Boolean(origin.eventIdMissing), origin.provider, Boolean(origin.providerMissing),
      origin.channel, origin.source, origin.machine,
    ]);
    if (seen.has(key)) return;
    seen.add(key);
    if (Array.isArray(previous)) previous.push(origin);
    else if (previous?.kind === "event") byId.set(id, [previous, origin]);
    else byId.set(id, origin);
  }
  for (const item of placed) add(item.origin);
  for (const item of unplaced) add(item.origin);
  return byId;
}

/** Restrict record joins without changing displayed items or accepting preview rows as matches. */
export function markDisputedOrigins(
  origins: Map<string, LookupOrigin>,
  resolved: readonly TimelineItem[],
  preview: readonly TimelineItem[],
  unplaced: readonly UnplacedItem[],
  pendingOrdinals: ReadonlySet<number>,
) {
  const owners = new Map<number, string>();
  const disputed = new Set<string>();
  function visit({ origin }: Pick<TimelineItem, "origin">) {
    if (origin.kind !== "event" || origin.inputOrdinal === undefined) return;
    const { inputOrdinal, stableId } = origin;
    const prior = owners.get(inputOrdinal);
    if (prior === undefined) owners.set(inputOrdinal, stableId);
    else if (prior !== stableId) {
      disputed.add(prior);
      disputed.add(stableId);
    }
    // Completed and pending IDs are disjoint. Only completed joins can be vetoed.
    if (pendingOrdinals.has(inputOrdinal) && origins.has(stableId)) disputed.add(stableId);
  }
  resolved.forEach(visit);
  preview.forEach(visit);
  unplaced.forEach(visit);
  for (const { origin, logInput } of unplaced) {
    if (origin.kind !== "log" || logInput?.kind !== "record") continue;
    const owner = owners.get(logInput.ordinal);
    if (owner !== undefined) disputed.add(owner);
  }
  for (const id of disputed) {
    const origin = origins.get(id);
    const claims = Array.isArray(origin) ? origin : origin?.kind === "event" ? [origin] : null;
    if (claims) origins.set(id, { kind: "disputed", claims });
  }
}

/** A contradictory slot or a hidden competing copy cannot establish a unique match. */
export function resolveLookupOrigin(origin: LookupOrigin, index: OriginIndex): OriginResolution {
  if (!Array.isArray(origin)) {
    if (origin.kind === "disputed") return { kind: "unresolvedInput" };
    return resolveOriginRecords(origin, index);
  }
  let records: Set<EvtxRecord> | undefined;
  let hiddenInput = false;
  for (const candidate of origin) {
    const result = resolveOriginRecords(candidate, index);
    if (result.kind === "unresolvedInput") return result;
    if (result.kind !== "matches") continue;
    if (candidate.inputOrdinal !== undefined && result.records.length === 0) hiddenInput = true;
    records ??= new Set<EvtxRecord>();
    for (const record of result.records) records.add(record);
  }
  if (!records) return { kind: "noUsableIdentity" };
  if (hiddenInput && records.size === 1) return { kind: "unresolvedInput" };
  return { kind: "matches", records: [...records] };
}

export interface ChainScope {
  records: EvtxRecord[];
  references: EvtxRecord[][];
  conflictingOrigins?: ReadonlySet<number>;
  counts: EvtxRecordScopeCounts;
}

export function scopeForChain(
  chain: Pick<CorrelationChain, "memberIds" | "unresolvedMemberIds">,
  origins: OriginLookup,
  index: OriginIndex,
  options: { edgeInputComplete: boolean },
): ChainScope {
  const records = new Set<EvtxRecord>();
  const references: EvtxRecord[][] = [];
  const conflictingOrigins = new Set<number>();
  let unresolved = 0;
  let noUsableIdentity = 0;
  for (const id of new Set([...chain.memberIds, ...chain.unresolvedMemberIds])) {
    const origin = origins?.get(id);
    const result = origin === undefined ? undefined : resolveLookupOrigin(origin, index);
    if (!result || result.kind === "unresolvedInput") {
      unresolved++;
      continue;
    }
    if (result.kind === "notEvent") continue;
    if (result.kind === "noUsableIdentity") {
      noUsableIdentity++;
      continue;
    }
    if (Array.isArray(origin)) conflictingOrigins.add(references.length);
    references.push([...result.records]);
    for (const record of result.records) records.add(record);
  }
  return {
    records: [...records],
    references,
    ...(conflictingOrigins.size ? { conflictingOrigins } : {}),
    counts: countScopeReferences(references, noUsableIdentity, !options.edgeInputComplete, unresolved, conflictingOrigins),
  };
}
