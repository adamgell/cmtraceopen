import { conflictingOriginIds, recordOrdinal, samePreviewOrigin } from "./evtx-correlation-load";
import {
  DETAIL_CONTEXT_ROW_CAP,
  type CorrelationWindowWidening,
  type LoadedCorrelationWindow,
} from "./evtx-correlation-window";
import { trimUnicodeWhitespace } from "../../lib/bounded-utf8";
import type { CorrelationEvidenceRow } from "./evtx-correlation-chains";
import { normalizedProvenance } from "./evtx-origin-text";
import { instant, submittedEventTime } from "./evtx-time";
import { archiveRecordForEvidence } from "./evtx-insights-data";
import { archivedIdentityMatches, archivePeerKey, buildOriginIndex, soleRecordForOrigin } from "./evtx-origin-record";
import type { EvtxRecord } from "./types";
import { timelineOriginId, type TimelineItem } from "./unified-timeline";
import { gapsClearCompleteness } from "./evtx-correlation-gaps";
import type { EvtxCorrelationData } from "./useEvtxCorrelation";

export const DETAIL_CONTEXT_HALF_WIDTH_MS = 300_000;

type Displayable = (item: TimelineItem) => boolean;

/** Check all window claims before restricting peers to the displayed rows. */
export function detailLinkTargets(
  context: ReturnType<typeof bindDetailContext> | ReturnType<typeof bindWindowSelection>,
  window: LoadedCorrelationWindow | null,
  loaded: readonly EvtxRecord[],
  submitted: readonly EvtxRecord[],
  disputedOrdinals?: ReadonlySet<number>,
  observedProcessIds?: ReadonlyMap<number, number>,
  conflicts?: Set<string>,
  preview: readonly TimelineItem[] = [],
  cited?: ReturnType<typeof citedLinkClaims>,
) {
  // Rejected replies have no retained rows. A validated prefix can still disprove an identity.
  if (!context || !window?.items.length) return null;
  const { duplicateOriginIds } = "duplicateOriginIds" in context ? context
    : conflictingOriginIds(window.items, [], [], undefined, undefined, undefined, submitted);
  const index = buildOriginIndex(loaded, submitted);
  // Index only records claimed by this window, then discard repeated submitted objects in one pass.
  const positions = new Map<EvtxRecord, number | null>();
  const repeated = new Map<string, TimelineItem[]>();
  for (const item of window.items) {
    const id = timelineOriginId(item.origin);
    if (duplicateOriginIds.has(id)) {
      const rows = repeated.get(id) ?? [];
      rows.push(item);
      repeated.set(id, rows);
    }
    const ordinal = recordOrdinal(item);
    if (ordinal === undefined) continue;
    const record = submitted[ordinal];
    if (record) positions.set(record, positions.has(record) ? null : ordinal);
  }
  submitted.forEach((record, ordinal) => {
    if (positions.get(record) !== ordinal) positions.delete(record);
  });
  const firstById = new Map<string, TimelineItem | null>();
  for (const item of preview) {
    const id = timelineOriginId(item.origin);
    firstById.set(id, firstById.has(id) ? null : item);
  }
  const conflictingFields = new Map<number, readonly string[]>();
  const verified = (item: TimelineItem) => {
    const { origin, timestampMs } = item;
    const id = timelineOriginId(origin);
    if (origin.kind === "log") {
      const first = firstById.get(id);
      if (first && !sameWindowOccurrence(first, item)) {
        conflicts?.add(id);
        return false;
      }
      return true;
    }
    const ordinal = origin.inputOrdinal;
    if (ordinal === undefined || disputedOrdinals?.has(ordinal) ||
      (timestampMs === window.centerMs && window.offCenterRecordOrdinals?.has(ordinal))) return false;
    const record = submitted[ordinal];
    if (!record || positions.get(record) !== ordinal) return false;
    const submittedTime = submittedEventTime(record);
    if (submittedTime === null) return false;
    const observed = record.processId ?? observedProcessIds?.get(ordinal);
    const pidConflict = observed != null && origin.processId != null && observed !== origin.processId;
    // Isolate a PID contradiction for veto only. Never authorize the conflicting occurrence.
    const checked = pidConflict ? { ...origin, processId: null } : origin;
    if (soleRecordForOrigin(checked, index) !== record) {
      // Isolate a machine disagreement for veto only. This branch never authorizes a link.
      const expected = identityValue("scope", record.computer);
      const actual = machine(item);
      if (conflicts && !record.computerMissing && expected && actual && expected !== actual &&
        soleRecordForOrigin({ ...checked, machine: normalizedProvenance(record.computer) }, index) === record) {
        conflicts.add(origin.stableId);
      }
      return false;
    }
    if (submittedTime !== timestampMs || pidConflict || origin.identityConflicts?.length) {
      conflicts?.add(origin.stableId);
      return false;
    }
    rememberSubmittedConflicts(conflictingFields, ordinal, record, origin);
    const expected = cited?.get(origin.stableId);
    if (expected) rememberSubmittedConflicts(conflictingFields, ordinal, expected, origin);
    const first = firstById.get(origin.stableId);
    if (first?.origin.kind === "event" && first.timestampMs === timestampMs &&
      samePreviewOrigin(first.origin, origin)) {
      claimsAgree(origin.stableId, [first.origin, origin], conflicts);
    }
    return true;
  };
  // A proven disagreement survives even when this read has no displayed edge or excludes the peer.
  const verifiedRows = new Set(window.items.filter(item =>
    !duplicateOriginIds.has(timelineOriginId(item.origin)) && verified(item)));
  const detail = "rows" in context ? context : null;
  const selected = detail?.selected ?? null;
  const peers = new Map<string, TimelineItem>();
  for (const row of detail?.rows ?? []) {
    if (row !== selected && verifiedRows.has(row)) peers.set(timelineOriginId(row.origin), row);
  }
  // Only a complete window with a verified center may request or display links.
  const selectedId = detail?.nearestProven && window.complete && window.stoppedBy === null &&
    window.error === null && !window.hasUnreadGap && selected?.origin.kind === "event" &&
    verifiedRows.has(selected) && peers.size > 0 ? timelineOriginId(selected.origin) : null;
  // Record matching positions for future shorter reads only after choosing direct targets.
  for (const [id, rows] of repeated) {
    const first = rows[0];
    const claims: LinkClaim[] = [];
    let pid: number | undefined;
    const matches = first && rows.length > 1 && rows.every(item => {
      const { origin } = item;
      if (first.origin.kind !== "event" || origin.kind !== "event" || origin.inputOrdinal === undefined ||
        first.timestampMs !== item.timestampMs || !verified(item) ||
        !samePreviewOrigin(first.origin, { ...origin, inputOrdinal: first.origin.inputOrdinal })) return false;
      const record = submitted[origin.inputOrdinal];
      if (!record) return false;
      const observed = origin.processId ?? record.processId ?? observedProcessIds?.get(origin.inputOrdinal);
      if (pid !== undefined && observed !== undefined && pid !== observed) return false;
      pid ??= observed;
      claims.push(origin, record);
      return true;
    });
    if (matches && consistentLinkIdentity(claims)) {
      for (const row of rows) verifiedRows.add(row);
    } else {
      conflicts?.add(id);
    }
  }
  return { selected, selectedId, peers, verifiedRows, submitted, observedProcessIds, sessionKey: window.sessionKey,
    ...(conflictingFields.size ? { conflictingFields } : {}),
  };
}

type EventOrigin = Extract<TimelineItem["origin"], { kind: "event" }>;
const CITED_FIELDS = ["activityId", "relatedActivityId", "sessionId", "deviceId", "enrollmentId", "userId"] as const;
const LINK_IDENTITY_FIELDS = [...CITED_FIELDS, "processStartTime"] as const;
type LinkClaim = Pick<EventOrigin, (typeof LINK_IDENTITY_FIELDS)[number]> & { processId?: number | null };

/** Match unified_timeline's normalized_identity and its separate enrollment GUID rule. */
function identityValue(field: (typeof LINK_IDENTITY_FIELDS)[number] | "scope", raw: string) {
  if (field === "processStartTime") return instant(raw);
  const text = trimUnicodeWhitespace(raw);
  if (field === "enrollmentId") {
    const guid = text.startsWith("{") && text.endsWith("}") ? text.slice(1, -1) : text;
    return /^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$/.test(guid) &&
      guid !== "00000000-0000-0000-0000-000000000000" ? guid.toLowerCase() : null;
  }
  const value = text.replace(/\.+$/u, "");
  return normalizedProvenance(value) === null ? null : value.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
}

function sameWindowOccurrence(a: TimelineItem, b: TimelineItem) {
  return a.timestampMs === b.timestampMs && a.logInput?.kind === b.logInput?.kind &&
    a.logInput?.ordinal === b.logInput?.ordinal && samePreviewOrigin(a.origin, b.origin);
}

export function consistentLinkIdentity(claims: readonly LinkClaim[]) {
  return LINK_IDENTITY_FIELDS.every((field) => {
    const first = claims.find((claim) => claim[field] != null)?.[field];
    if (first == null) return true;
    const expected = identityValue(field, first);
    return expected !== null && claims.every((claim) => {
      const value = claim[field];
      return value == null || identityValue(field, value) === expected;
    });
  });
}

/** Borrow one unambiguous supported value per endpoint field for the duration of a lookup. */
export function citedLinkClaims(rows: Iterable<CorrelationEvidenceRow>) {
  const claims = new Map<string, LinkClaim>();
  for (const { originId, field, value } of rows) {
    const name = field === "processStart" ? "processStartTime" : CITED_FIELDS.find((key) => key === field);
    if (!name) continue;
    let raw = value;
    let pid: number | undefined;
    if (name === "processStartTime") {
      const parts = /^([1-9]\d{0,9})\|(.+)$/.exec(value);
      if (!parts || Number(parts[1]) > 0xffffffff) continue;
      pid = Number(parts[1]);
      raw = parts[2];
    }
    if (!raw) continue;
    const normalized = identityValue(name, raw);
    if (normalized === null) continue;
    const claim: LinkClaim = claims.get(originId) ?? {};
    const prior = claim[name];
    if (prior === undefined) {
      claim[name] = raw;
      if (pid !== undefined) claim.processId = pid;
    } else if (prior !== null && (identityValue(name, prior) !== normalized ||
      (pid !== undefined && claim.processId !== pid))) {
      claim[name] = null;
      if (pid !== undefined) claim.processId = null;
    }
    claims.set(originId, claim);
  }
  return claims;
}

export type PositionClaim = LinkClaim & { stableId: string; disputedFields?: readonly string[] };

/** An unpositioned observation can veto a citation, but cannot establish an endpoint. */
export function rememberUnpositionedFields(known: Map<string, PositionClaim>, origin: EventOrigin) {
  const prior = known.get(origin.stableId);
  const claim = retainObservedFields(prior && { ...prior }, origin);
  if (!claim) return false;
  if (prior) {
    const before = prior.disputedFields ?? [];
    const fields = disputedClaimFields(before, prior, origin);
    if (fields !== before) claim.disputedFields = fields;
    else if (claim.processId === prior.processId &&
      LINK_IDENTITY_FIELDS.every(field => claim[field] === prior[field])) return false;
  }
  known.set(origin.stableId, claim);
  return true;
}

/** Keep one verified value per field for competing citations or a partial edge read. */
export function rememberCompetingCitations(
  known: Map<string, PositionClaim>, position: PositionClaim, cited: LinkClaim | undefined,
  submitted?: LinkClaim, partial = false,
) {
  if (!cited && !partial) return false;
  const claim = known.get(position.stableId) ?? { stableId: position.stableId } as PositionClaim;
  let changed = false;
  for (const field of LINK_IDENTITY_FIELDS) {
    if ((!partial && cited?.[field] !== null) || claim[field] != null) continue;
    const value = position[field] ?? submitted?.[field];
    if (value == null || identityValue(field, value) === null) continue;
    claim[field] = value;
    changed = true;
  }
  const pid = position.processId ?? submitted?.processId;
  if ((partial || cited?.processId === null) && pid != null && claim.processId == null) {
    claim.processId = pid;
    changed = true;
  }
  if (changed) known.set(position.stableId, claim);
  return changed;
}

export function competingCitationDisagrees(row: CorrelationEvidenceRow, known: ReadonlyMap<string, PositionClaim>) {
  const claim = known.get(row.originId);
  if (!claim) return false;
  if (claim.disputedFields?.includes(row.field)) return true;
  const cited = citedLinkClaims([row]).get(row.originId);
  if (!cited) return false;
  if (cited.processId != null && claim.processId != null && cited.processId !== claim.processId) return true;
  return LINK_IDENTITY_FIELDS.some(field => {
    const expected = cited[field];
    const observed = claim[field];
    return expected != null && observed != null && identityValue(field, expected) !== identityValue(field, observed);
  });
}

/** Only verified occurrences contribute evidence. Retain one value per position and field. */
export function rememberPositionClaim(
  seen: Map<number, PositionClaim>, firstOrdinalById: Map<string, number>, origin: EventOrigin,
  conflicts: Map<number, readonly string[]>, disputed: Set<string>, ambiguousPositionIds: Set<string>,
  cited?: ReturnType<typeof citedLinkClaims>,
) {
  const ordinal = origin.inputOrdinal;
  if (ordinal === undefined) return;
  const claim: PositionClaim = seen.get(ordinal) ?? { stableId: origin.stableId };
  if (claim.stableId !== origin.stableId) {
    disputed.add(claim.stableId);
    disputed.add(origin.stableId);
    return;
  }
  const first = firstOrdinalById.get(origin.stableId);
  if (first === undefined) firstOrdinalById.set(origin.stableId, ordinal);
  // Distinct submitted occurrences can share a stable ID. Only their direct lookup is ambiguous.
  else if (first !== ordinal) ambiguousPositionIds.add(origin.stableId);
  if (claim.processId != null && origin.processId != null && claim.processId !== origin.processId) {
    disputed.add(origin.stableId);
  }
  rememberSubmittedConflicts(conflicts, ordinal, claim, origin);
  const expected = cited?.get(origin.stableId);
  if (expected) rememberSubmittedConflicts(conflicts, ordinal, expected, origin);
  retainObservedFields(claim, origin);
  seen.set(ordinal, claim);
}

/** Keep the first usable observation of each field absent from the supplied baseline. */
export function retainObservedFields(claim: PositionClaim | undefined, origin: EventOrigin, baseline?: LinkClaim) {
  if (baseline?.processId == null && origin.processId != null) {
    (claim ??= { stableId: origin.stableId }).processId ??= origin.processId;
  }
  for (const field of LINK_IDENTITY_FIELDS) {
    const raw = origin[field];
    if (baseline?.[field] == null && claim?.[field] == null && raw != null && identityValue(field, raw) !== null) {
      (claim ??= { stableId: origin.stableId })[field] = raw;
    }
  }
  return claim;
}

/** A submitted disagreement vetoes only observations citing that field. */
export function rememberSubmittedConflicts(
  conflicts: Map<number, readonly string[]>, ordinal: number, record: LinkClaim, origin: LinkClaim,
) {
  const prior = conflicts.get(ordinal) ?? [];
  const fields = disputedClaimFields(prior, record, origin);
  if (fields !== prior) conflicts.set(ordinal, fields);
}

function disputedClaimFields(prior: readonly string[], record: LinkClaim, origin: LinkClaim) {
  let fields = prior;
  for (const field of LINK_IDENTITY_FIELDS) {
    const submitted = record[field];
    const observed = origin[field];
    const pidConflict = field === "processStartTime" && record.processId != null &&
      origin.processId != null && record.processId !== origin.processId;
    if (!pidConflict) {
      if (submitted == null || observed == null || submitted === observed) continue;
      const expected = identityValue(field, submitted);
      const actual = identityValue(field, observed);
      if (expected === null || actual === null || expected === actual) continue;
    }
    const cited = field === "processStartTime" ? "processStart" : field;
    if (!fields.includes(cited)) fields = [...fields, cited];
  }
  return fields;
}

function claimsAgree(id: string, claims: readonly LinkClaim[], conflicts?: Set<string>) {
  if (consistentLinkIdentity(claims)) return true;
  // Only individually valid claims can establish a revision-wide disagreement.
  if (claims.every((claim) => consistentLinkIdentity([claim]))) conflicts?.add(id);
  return false;
}

const encoder = new TextEncoder();
const part = (s: string) => encoder.encode(s).length + ":" + s;
export function machine({ origin }: TimelineItem) {
  return identityValue("scope", (origin.machine ?? "").replace(/[.\p{White_Space}]+$/u, ""));
}

export function dockCitationVetoed(
  row: CorrelationEvidenceRow, data: EvtxCorrelationData, occurrences: ReadonlyMap<string, TimelineItem>,
) {
  const { originId, field } = row;
  const item = data.itemsById.get(originId);
  if (!item) return data.linkIdentity?.unresolvedFields?.get(originId)?.has(field) === true;
  const { origin } = item;
  if (origin.kind !== "event" || origin.inputOrdinal === undefined) return false;
  const sighted = occurrences.get(originId);
  if (sighted?.origin.kind === "event" && !citationAgrees(row, [sighted.origin], sighted)) return true;
  const ordinal = origin.inputOrdinal;
  const record = data.inputRecords[ordinal];
  if (field === "processStart") {
    const observed = data.currentObservedProcessIds?.get(ordinal);
    if ((observed !== undefined && observed !== origin.processId) ||
      (record?.processId != null && record.processId !== origin.processId)) return true;
  }
  return !citationAgrees(row, record ? [origin, record] : [origin], item, data.linkIdentity?.conflictingFields);
}

function citationAgrees(
  { field, value }: CorrelationEvidenceRow, claims: readonly LinkClaim[], item: TimelineItem,
  conflictingFields?: ReadonlyMap<number, readonly string[]>,
) {
  const { origin } = item;
  const [placed] = claims;
  if (origin.kind !== "event" || !placed) return false;
  if (origin.inputOrdinal !== undefined && conflictingFields?.get(origin.inputOrdinal)?.includes(field)) return false;
  if (field === "secondary") {
    const split = value.indexOf("|");
    return split > 0 && value.slice(0, split) === machine(item) &&
      trimUnicodeWhitespace(value.slice(split + 1)) !== "";
  }
  if (field === "processStart") {
    const pid = origin.processId;
    const start = instant(origin.processStartTime ?? "");
    return pid != null && Number.isInteger(pid) && pid > 0 && pid <= 0xffffffff &&
      placed.processId === pid && placed.processStartTime != null &&
      start !== null && value.startsWith(pid + "|") && instant(value.slice(String(pid).length + 1)) === start &&
      claims.every(c => c.processStartTime == null || instant(c.processStartTime) === start);
  }
  if (field === "providerChannelEventRecord") {
    const raw = trimUnicodeWhitespace(origin.source).replace(/\.+$/, "");
    const source = /^[A-Za-z]:/.test(raw) || (!raw.startsWith("/") && raw.includes("\\"))
      ? identityValue("scope", raw) : normalizedProvenance(raw);
    const provider = identityValue("scope", origin.provider);
    const channel = identityValue("scope", origin.channel);
    const record = origin.recordIdText ?? (Number.isSafeInteger(origin.recordId) ? String(origin.recordId) : "");
    return !!source && !!provider && !!channel && !origin.providerMissing && !origin.eventIdMissing &&
      /^[0-9]*[1-9][0-9]*$/.test(record) &&
      value === [part(source), part(provider), part(channel), origin.eventId, part(record)].join("|");
  }
  const cited = CITED_FIELDS.find((name) => name === field);
  if (!cited || placed[cited] == null || origin[cited] == null) return false;
  const expected = identityValue(cited, value);
  return expected !== null && claims.every((claim) => {
    const raw = claim[cited];
    return raw == null || identityValue(cited, raw) === expected;
  });
}

export function detailLinkEvidenceComplete(data: EvtxCorrelationData) {
  return data.edges.complete && data.edges.error === null && data.model?.edgeInputComplete === true &&
    data.scan.state === "complete" && data.unplaced.unplacedListComplete && !gapsClearCompleteness(data.gaps);
}

export function detailLinks(
  targets: ReturnType<typeof detailLinkTargets>,
  data: EvtxCorrelationData,
  conflicts?: Set<string>,
) {
  const links = new Map<TimelineItem, "exact" | "candidate">();
  const { model, duplicateOriginIds, origins, gaps } = data;
  if (!targets || data.builtFor !== targets.sessionKey || data.inputRecords !== targets.submitted ||
    data.stage !== "ready" || data.updating || data.error !== null || !data.hasItems ||
    !origins || !duplicateOriginIds) return links;

  const { selectedId, selected, peers } = targets;
  const preview = new Map<string, EventOrigin>();
  for (const { origin } of data.linkIdentity?.preview ?? []) {
    if (origin.kind === "event" && (origin.stableId === selectedId || peers.has(origin.stableId))) {
      preview.set(origin.stableId, origin);
    }
  }
  const claimsFor = (id: string, item: TimelineItem): LinkClaim[] | null => {
    const placed = data.itemsById.get(id);
    const origin = origins.get(id);
    if (!placed || !origin || Array.isArray(origin) || origin.kind === "disputed" ||
      duplicateOriginIds.has(id) || gaps.originIds.has(id) || data.unplaced.unplacedIds.has(id)) return null;
    if (!sameWindowOccurrence(placed, item)) {
      if (placed.origin.kind === "log") conflicts?.add(id);
      return null;
    }
    if (placed.origin.kind === "log") return [];
    const { inputOrdinal, processId, identityConflicts } = placed.origin;
    if (inputOrdinal === undefined || identityConflicts?.length || item.origin.kind !== "event" ||
      data.linkIdentity?.conflictingIds.has(id)) return null;
    const observed = targets.observedProcessIds?.get(inputOrdinal);
    if (observed !== undefined && processId != null && observed !== processId) return null;
    const claims: LinkClaim[] = [placed.origin, item.origin];
    const first = preview.get(id);
    if (first) claims.push(first);
    const record = targets.submitted[inputOrdinal];
    if (!record || record.computerMissing) return null;
    if (conflicts?.has(id) || !claimsAgree(id, claims, conflicts)) return null;
    // The submitted record can disprove the specific field cited by an edge.
    claims.push(record);
    return claims;
  };
  // Compare the entire verified window before restricting badges to the selected pairs.
  const checked = new Map<string, LinkClaim[]>();
  for (const item of targets.verifiedRows) {
    const id = timelineOriginId(item.origin);
    const claims = claimsFor(id, item);
    if (claims && (id === selectedId || peers.has(id))) checked.set(id, claims);
  }
  if (selectedId === null || !selected) return links;
  const selectedClaims = checked.get(selectedId);
  if (!selectedClaims || !model || !detailLinkEvidenceComplete(data)) return links;
  for (const pair of model.linkedPairs) {
    if (!pair.endpointObservations) continue;
    const id = pair.left === selectedId ? pair.right : pair.right === selectedId ? pair.left : null;
    if (id === null) continue;
    const peer = peers.get(id);
    if (!peer || !machine(selected) || machine(peer) !== machine(selected)) continue;
    const peerClaims = checked.get(id);
    if (!peerClaims) continue;
    // A competing observation vetoes only the field it contradicts at that endpoint.
    const selectedVetoes = new Set<string>();
    const peerVetoes = new Set<string>();
    const vetoes = (row: CorrelationEvidenceRow) => row.originId === selectedId ? selectedVetoes : peerVetoes;
    for (const rows of pair.endpointObservations) {
      for (const row of rows) {
        const agrees = row.originId === selectedId
          ? citationAgrees(row, selectedClaims, selected, data.linkIdentity?.conflictingFields)
          : citationAgrees(row, peerClaims, peer, data.linkIdentity?.conflictingFields);
        if (!agrees) vetoes(row).add(row.field);
      }
    }
    if (pair.endpointObservations.some(rows => rows.length > 0 && rows.every(row => !vetoes(row).has(row.field)))) {
      links.set(peer, pair.strength);
    }
  }
  return links;
}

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

function unresolvedArchivePositions(
  submitted: readonly EvtxRecord[],
  window: LoadedCorrelationWindow,
  isLoaded: (record: EvtxRecord) => boolean,
  disputedOrdinals?: ReadonlySet<number>,
) {
  const claims = new Map<number, TimelineItem | null>();
  for (const item of window.items) {
    const position = recordOrdinal(item);
    if (position !== undefined) claims.set(position, claims.has(position) ? null : item);
  }
  // A lookup can name an offscreen endpoint. Its submitted twins still compete.
  const positions = new Map<string, number[]>();
  for (const [position, record] of submitted.entries()) {
    if (record.originKind !== "log" || record.timestampEpoch === null) continue;
    const key = archivePeerKey(record);
    const group = positions.get(key);
    if (group) group.push(position);
    else positions.set(key, [position]);
  }

  const unresolved = new Set<number>();
  for (const group of positions.values()) {
    if (group.length === 1) continue;
    const proven = new Set<EvtxRecord>();
    for (const position of group) {
      const item = claims.get(position);
      if (!item || (item.timestampMs === window.centerMs && window.offCenterRecordOrdinals?.has(position))) break;
      const owner = claimedArchiveRecord(item, submitted, disputedOrdinals);
      if (!owner || !isLoaded(owner) || proven.has(owner)) break;
      proven.add(owner);
    }
    if (proven.size !== group.length) {
      for (const position of group) unresolved.add(position);
    }
  }
  return unresolved;
}

function claimedArchiveRecord(
  candidate: TimelineItem,
  submitted: readonly EvtxRecord[],
  disputedOrdinals?: ReadonlySet<number>,
): EvtxRecord | null {
  const { origin, logInput } = candidate;
  if (origin.kind !== "log" || logInput?.kind !== "record") return null;
  const { ordinal } = logInput;
  const record = archiveRecordForEvidence(
    { archiveRecordIndex: ordinal, entryId: origin.recordId, lineNumber: origin.line },
    submitted, disputedOrdinals,
  );
  return record && record.timestampEpoch === candidate.timestampMs && archivedIdentityMatches(origin, record)
    ? record : null;
}

export function bindWindowSelection(
  window: LoadedCorrelationWindow | null,
  sessionKey: string | null,
  loaded: readonly EvtxRecord[],
  submitted: readonly EvtxRecord[],
  selectedRecord: EvtxRecord | null,
  displayable: Displayable,
  disputedOrdinals?: ReadonlySet<number>,
  observedProcessIds?: ReadonlyMap<number, number>,
) {
  if (!window || window.sessionKey !== sessionKey || !selectedRecord ||
    submittedEventTime(selectedRecord) !== window.centerMs) return null;
  const index = buildOriginIndex(loaded, submitted);
  const ordinal = submitted.indexOf(selectedRecord);
  if (!index.has(selectedRecord) || ordinal < 0) return null;
  let unresolvedArchive: ReadonlySet<number> | undefined;
  const verifyArchive = (item: TimelineItem) => {
    if (item.logInput?.kind !== "record") return null;
    const owner = claimedArchiveRecord(item, submitted, disputedOrdinals);
    if (!owner || !index.has(owner)) return null;
    unresolvedArchive ??= unresolvedArchivePositions(submitted, window, index.has, disputedOrdinals);
    return unresolvedArchive.has(item.logInput.ordinal) ? null : item;
  };

  // A contiguous prefix closes a timestamp only after reading a strictly later item.
  const last = window.items[window.items.length - 1];
  const timestampComplete = (timestampMs: number) => window.complete ||
    (timestampMs === window.centerMs && window.centerComplete === true) ||
    (!window.hasUnreadGap && last !== undefined && last.timestampMs > timestampMs);
  let candidate: TimelineItem | null = null;
  if (timestampComplete(window.centerMs) &&
    submitted.lastIndexOf(selectedRecord) === ordinal && !window.offCenterRecordOrdinals?.has(ordinal) &&
    !disputedOrdinals?.has(ordinal)) {
    // Count ordinal claims before provenance or visibility can hide a conflict.
    const claims = window.items.filter((item) => recordOrdinal(item) === ordinal);
    const claim = claims.length === 1 && claims[0]?.timestampMs === window.centerMs ? claims[0] : undefined;
    if (claim && selectedRecord.originKind === "log") {
      candidate = verifyArchive(claim);
    } else if (claim?.origin.kind === "event") {
      const observed = observedProcessIds?.get(ordinal);
      if ((observed === undefined || claim.origin.processId == null || claim.origin.processId === observed) &&
        soleRecordForOrigin(claim.origin, index) === selectedRecord) candidate = claim;
    }
  }
  const selected = candidate && displayable(candidate) ? candidate : null;
  const disputed = new Set<number>();
  const { duplicateOriginIds } = conflictingOriginIds(window.items, [], [], undefined, disputed, undefined, submitted);
  const occurrences: ReadonlyMap<string, TimelineItem> = new Map(window.items.map(item => [timelineOriginId(item.origin), item]));
  const verifiedOccurrence = (item: TimelineItem, purpose: "navigation" | "membership") => {
    const { origin } = item;
    const id = timelineOriginId(origin);
    const observed = occurrences.get(id);
    if (duplicateOriginIds.has(id) || (observed && !sameWindowOccurrence(item, observed))) return false;
    if (!observed && window.complete && item.timestampMs >= window.startMs && item.timestampMs <= window.endMs) return false;
    if (origin.kind === "log" && item.logInput?.kind === "entry") return displayable(observed ?? item);
    const position = recordOrdinal(item);
    if (position === undefined || disputed.has(position) || disputedOrdinals?.has(position)) return false;
    if (origin.kind === "log") {
      return submitted[position]?.timestampEpoch === item.timestampMs && verifyArchive(item) !== null;
    }
    const record = submitted[position];
    return !!record && (purpose === "navigation" || !record.computerMissing) &&
      submittedEventTime(record) === item.timestampMs &&
      (record.timestampEpoch !== null || observed !== undefined) && soleRecordForOrigin(origin, index) === record;
  };
  const verifiedMember = (item: TimelineItem) => verifiedOccurrence(item, "membership");
  const verifiedEvent = (item: TimelineItem) =>
    item.origin.kind === "event" && verifiedOccurrence(item, "navigation");
  const nearbyCandidates = () => {
    const blocked = new Set(disputed);
    const seen = new Set<number>();
    const entryCounts = new Map<number, number>();
    // Two occurrences in one window compete even when their IDs match or one is hidden.
    for (const item of window.items) {
      if (item.origin.kind === "log" && item.logInput?.kind === "entry") {
        const { ordinal } = item.logInput;
        entryCounts.set(ordinal, (entryCounts.get(ordinal) ?? 0) + 1);
        continue;
      }
      const position = recordOrdinal(item);
      if (position === undefined) continue;
      const pid = item.origin.kind === "event" ? item.origin.processId : null;
      const observed = observedProcessIds?.get(position);
      if (seen.has(position) || disputedOrdinals?.has(position) ||
        (item.timestampMs === window.centerMs && window.offCenterRecordOrdinals?.has(position)) ||
        (pid != null && observed !== undefined && pid !== observed)) blocked.add(position);
      seen.add(position);
    }
    return window.items.filter((item) => {
      if (!displayable(item)) return false;
      const position = recordOrdinal(item);
      if (position === undefined) {
        return item.origin.kind === "log" && item.logInput?.kind === "entry" &&
          entryCounts.get(item.logInput.ordinal) === 1;
      }
      const record = submitted[position];
      return record !== undefined && record !== selectedRecord && !blocked.has(position) && index.has(record);
    });
  };
  // A position can identify the selection even when another occurrence shares its chain ID.
  let verifiedId: string | null | undefined;
  const uniqueSelectedId = () => {
    if (!selected) return null;
    if (verifiedId !== undefined) return verifiedId;
    const id = timelineOriginId(selected.origin);
    verifiedId = window.items.some((item) => item !== selected && timelineOriginId(item.origin) === id) ? null : id;
    return verifiedId;
  };
  return { selected, archiveSelection: selectedRecord.originKind === "log",
    nearbyCandidates, uniqueSelectedId, verifiedMember, verifiedEvent, verifyArchive, timestampComplete,
    duplicateOriginIds, occurrences, window, sessionKey: window.sessionKey, inputRecords: submitted };
}

export function bindDetailContext(
  window: LoadedCorrelationWindow | null,
  sessionKey: string | null,
  loaded: readonly EvtxRecord[],
  submitted: readonly EvtxRecord[],
  selectedRecord: EvtxRecord | null,
  displayable: Displayable,
  disputedOrdinals?: ReadonlySet<number>,
  observedProcessIds?: ReadonlyMap<number, number>,
) {
  const binding = bindWindowSelection(
    window, sessionKey, loaded, submitted, selectedRecord, displayable, disputedOrdinals, observedProcessIds,
  );
  if (!window || !binding) return null;
  const { selected } = binding;
  return { ...rankDetailContext(window, displayable, selected), selected };
}
