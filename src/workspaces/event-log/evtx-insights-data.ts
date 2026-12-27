/**
 * Pure derivations for the Insights rail (spec sections 8.13 and 11): no React, no stores.
 *
 * `summarizeRecords` takes its level counts from `countByLevel` in `evtx-filter.ts`, the count the
 * filter row's toggles show, so the rail and the filter row cannot disagree about one.
 */
import { boundUtf8WithDigest } from "../../lib/bounded-utf8";
import {
  countByLevel,
  countScopeReferences,
  EVTX_LEVELS,
  hasUsableTimestamp,
  MISSING_EVENT_ID,
  type EvtxRecordScopeCounts,
  type EvtxRecordScopeKind,
} from "./evtx-filter";
import type {
  DiagnosisEventEvidence,
  DiagnosisFinding,
  DiagnosisSummary,
  EvtxLevel,
  EvtxRecord,
} from "./types";

export const TOP_EVENT_ID_COUNT = 7;
export const SAME_ID_BIN_COUNT = 24;

/** Counts as the app shows them elsewhere (the status bar uses the same locale formatting). */
export function formatCount(value: number): string {
  return value.toLocaleString();
}

export interface LevelMixEntry {
  level: EvtxLevel;
  count: number;
}

export interface TopEventId {
  eventId: number;
  count: number;
}

export interface RecordSummary {
  total: number;
  levelMix: LevelMixEntry[];
  topEventIds: TopEventId[];
}

export function isWindowsEvent(record: EvtxRecord): boolean {
  return record.originKind !== "log";
}

export function recordDetailsLabel(record: EvtxRecord): string {
  if (!isWindowsEvent(record)) return "Log entry";
  return record.eventIdMissing ? MISSING_EVENT_ID : `Event ${record.eventId}`;
}

export function summarizeRecords(records: readonly EvtxRecord[]): RecordSummary {
  const idCounts = new Map<number, number>();
  let total = 0;
  for (const record of records) {
    if (!isWindowsEvent(record)) continue;
    total += 1;
    if (record.eventIdMissing) continue;
    idCounts.set(record.eventId, (idCounts.get(record.eventId) ?? 0) + 1);
  }
  // Most severe first, the order of the level-mix bar and its legend.
  const levelCounts = countByLevel(records);
  const levelMix = EVTX_LEVELS.flatMap((level) => {
    const count = levelCounts[level];
    return count > 0 ? [{ level, count }] : [];
  });
  const topEventIds = [...idCounts.entries()]
    .map(([eventId, count]) => ({ eventId, count }))
    .sort((a, b) => b.count - a.count || a.eventId - b.eventId)
    .slice(0, TOP_EVENT_ID_COUNT);
  return { total, levelMix, topEventIds };
}

export interface SameIdSeries {
  /** Every matching record, including any without a usable timestamp. */
  occurrences: number;
  /** Counts per bin over the window; empty when no match has a usable timestamp. */
  bins: number[];
  /** Earliest usable timestamp among the matches, or null. */
  firstEpoch: number | null;
}

/**
 * The same event ID from the same provider across `window`, the visible records. A record without
 * a usable timestamp is counted as an occurrence but never binned (it must not read as bin 0).
 * The window spans the usable timestamps of visible Windows events, so archived text rows
 * cannot shift an occurrence to a different bin.
 */
export function buildSameIdSeries(
  window: readonly EvtxRecord[],
  selected: EvtxRecord,
  binCount = SAME_ID_BIN_COUNT,
): SameIdSeries {
  if (!isWindowsEvent(selected) || selected.eventIdMissing) {
    return { occurrences: 0, bins: [], firstEpoch: null };
  }
  const matches = window.filter(
    (record) =>
      isWindowsEvent(record) &&
      !record.eventIdMissing &&
      record.eventId === selected.eventId &&
      record.provider === selected.provider,
  );
  const timed = matches.filter(hasUsableTimestamp);
  if (timed.length === 0) {
    return { occurrences: matches.length, bins: [], firstEpoch: null };
  }
  let start = Infinity;
  let end = -Infinity;
  for (const record of window) {
    if (!isWindowsEvent(record) || !hasUsableTimestamp(record)) continue;
    start = Math.min(start, record.timestampEpoch);
    end = Math.max(end, record.timestampEpoch);
  }
  const span = end - start;
  const bins = new Array<number>(binCount).fill(0);
  let first = Infinity;
  for (const record of timed) {
    first = Math.min(first, record.timestampEpoch);
    const index =
      span <= 0
        ? 0
        : Math.min(binCount - 1, Math.floor(((record.timestampEpoch - start) / span) * binCount));
    bins[index] += 1;
  }
  return { occurrences: matches.length, bins, firstEpoch: first };
}

/**
 * The record before or after `id` in `ordered`, or null at the ends or when `id` is not in the
 * list (a selection the current filters hide has no neighbor).
 */
export function neighborRecordId(
  ordered: readonly EvtxRecord[],
  id: number | null,
  step: -1 | 1,
): number | null {
  if (id === null) return null;
  const index = ordered.findIndex((record) => record.id === id);
  if (index < 0) return null;
  return ordered[index + step]?.id ?? null;
}

/**
 * True when `value` is present and is not the parser's single "0" placeholder. This is a DISPLAY
 * test. Any other text, "000" included, is shown as written. `recordForEvidence` separately
 * validates the submitted position and event coordinates for navigation.
 */
function hasRecordIdText(value: string | null | undefined): value is string {
  return typeof value === "string" && value.length > 0 && value !== "0";
}

/**
 * How an evidence reference NAMES its record for display, following the engine's `stable_id`
 * order: a `recordIdText` that is present and not the single "0" placeholder (shown as written,
 * so "000" reads "record 000"), then `fallbackIdentity`, then a non-zero `recordId`. A record the
 * provider never numbered says so and is never printed as "record 0". The label alone cannot
 * establish which submitted row a finding cites.
 */
export function eventRecordIdentity(evidence: DiagnosisEventEvidence): string {
  if (hasRecordIdText(evidence.recordIdText)) return `record ${evidence.recordIdText}`;
  if (evidence.fallbackIdentity) return `ref ${evidence.fallbackIdentity.slice(0, 8)}`;
  if (evidence.recordId !== 0) return `record ${evidence.recordId}`;
  return "no record ID";
}

/** Whether the findings' event evidence spans more than one source or machine. */
export function evidenceSpansSources(findings: readonly DiagnosisFinding[]): boolean {
  const sources = new Set<string>();
  const machines = new Set<string>();
  for (const finding of findings) {
    for (const evidence of finding.evidence) {
      if (evidence.kind !== "event") continue;
      sources.add(evidence.value.source);
      machines.add(evidence.value.machine ?? "");
    }
  }
  return sources.size > 1 || machines.size > 1;
}

export function eventEvidenceLabel(
  evidence: DiagnosisEventEvidence,
  includeOrigin: boolean,
): string {
  const parts = [
    String(evidence.eventId),
    evidence.channel ?? evidence.provider,
    eventRecordIdentity(evidence),
  ];
  if (includeOrigin) {
    parts.push(evidence.source);
    if (evidence.machine) parts.push(evidence.machine);
  }
  return parts.join(" · ");
}

export const ENGINE_TIMELINE_IDENTITY_TEXT_BYTES = 256;

/** The native engine folds ASCII in digests for Windows sources, channels and providers.
 * The transport may already have bounded a source using its original case. Prefixes
 * always stay exact, including any text that looks like a redaction token.
 */
export function timelineTextMatches(
  originValue: string,
  recordValue: string,
  field: "source" | "channel" | "provider" = "source",
): boolean {
  if (originValue === recordValue) return true;
  const limit = ENGINE_TIMELINE_IDENTITY_TEXT_BYTES;
  if (field !== "source") return originValue === boundUtf8WithDigest(recordValue, limit, true);
  if (originValue === boundUtf8WithDigest(recordValue, limit)) return true;
  const path = recordValue.replace(/^\p{White_Space}+/u, "");
  const windows = /^[a-zA-Z]:/.test(path) || (!path.startsWith("/") && path.includes("\\"));
  return windows && originValue === boundUtf8WithDigest(recordValue, limit, true);
}

/**
 * The engine's record identity (`stable_event_id`, event_log/timeline.rs): the TRIMMED text when it
 * is digits with a non-zero digit, otherwise the non-zero number, otherwise none. Padded text
 * (" 7"), all-zero text ("000") and text that is not digits are therefore the record the number
 * names, exactly as the engine reads them, so a loaded record and the timeline origin the engine
 * built from it are keyed the same.
 *
 * A number past the safe-integer range reaches the engine as 2^53 (`eventLogAnalysisRecordForTransport`),
 * so it is read that way here.
 */
export function engineRecordIdentity(
  text: string | null | undefined,
  numericId: number,
): string | null {
  const trimmed = typeof text === "string" ? text.trim() : "";
  if (/^\d+$/.test(trimmed) && /[1-9]/.test(trimmed)) return trimmed;
  if (!Number.isFinite(numericId) || numericId <= 0) return null;
  return String(Number.isSafeInteger(numericId) ? numericId : Number.MAX_SAFE_INTEGER + 1);
}

/** The record's identity text in the engine's order, or null when the provider never numbered it. */
function recordIdentityText(record: EvtxRecord): string | null {
  return engineRecordIdentity(record.eventRecordIdText, record.eventRecordId);
}

/** `MAX_SAFE_EVENT_RECORD_ID` (event_log/models.rs): 2^53 - 1, the largest id a JavaScript number holds. */
const ENGINE_MAX_SAFE_EVENT_RECORD_ID = Number.MAX_SAFE_INTEGER;
const U64_MAX = BigInt("18446744073709551615");

/**
 * Whether the engine refuses this identity (`diagnosis_record_identity`, event_log/commands.rs):
 * text that is empty or not all ASCII digits (padding counts, so " 7" is refused), text outside
 * u64, text that differs from a numeric id the transport could carry exactly, or a numeric id past
 * 2^53 - 1 with no text. `sentId` is the number the transport sends.
 */
function isMalformedEngineIdentity(text: string | null, sentId: number): boolean {
  if (text === null) return sentId > ENGINE_MAX_SAFE_EVENT_RECORD_ID;
  if (!/^[0-9]+$/.test(text)) return true;
  const parsed = BigInt(text);
  if (parsed > U64_MAX) return true;
  return sentId <= ENGINE_MAX_SAFE_EVENT_RECORD_ID && parsed !== BigInt(sentId);
}

/**
 * The identity the ENGINE gives the timeline origin built from this record, which is not always
 * the one `engineRecordIdentity` reads off the record. An event record whose identity the engine
 * refuses (`isMalformedEngineIdentity`) is rewritten before its origin is built
 * (`sanitize_malformed_timeline_record`, event_log/analysis_session.rs): it keeps its numeric id
 * when that is 1 to 2^53 - 1, as the text of that number, and otherwise has no identity at all.
 * Diagnosis skips malformed records. `recordForEvidence` checks the original submitted record
 * independently of this timeline rewrite. Text-log records are never rewritten. An absent
 * `originKind` defaults to an event. Negative or fractional IDs cannot be sent and have no origin.
 */
export function engineTimelineRecordIdentity(record: EvtxRecord): string | null {
  const numeric = record.eventRecordId;
  if (!Number.isInteger(numeric) || numeric < 0) return null;
  const text = typeof record.eventRecordIdText === "string" ? record.eventRecordIdText : null;
  const sent = Number.isSafeInteger(numeric) ? numeric : ENGINE_MAX_SAFE_EVENT_RECORD_ID + 1;
  if (record.originKind !== "log" && isMalformedEngineIdentity(text, sent)) {
    return sent > 0 && sent <= ENGINE_MAX_SAFE_EVENT_RECORD_ID ? String(sent) : null;
  }
  return engineRecordIdentity(text, numeric);
}

/** Only the original submitted array gives a native position meaning. Display fields are labels. */
function recordForEvidence(
  value: DiagnosisEventEvidence,
  submitted: readonly EvtxRecord[],
): EvtxRecord | null {
  const index = value.inputRecordIndex;
  if (index === null || !Number.isSafeInteger(index) || index < 0 || index >= submitted.length) return null;
  const record = submitted[index];
  if (!record || !isWindowsEvent(record) || record.eventIdMissing || record.eventId !== value.eventId) return null;

  const numeric = record.eventRecordId;
  const text = record.eventRecordIdText ?? null;
  if (!Number.isInteger(numeric) || numeric < 0 || isMalformedEngineIdentity(text, numeric)) return null;
  // The native adapter preserves supplied decimal text, including leading zeroes. Unsafe
  // numeric IDs travel as a stand-in on input, so compare the reply to the exact text.
  const exact = text ?? String(numeric);
  if ((value.recordIdText ?? String(value.recordId)) !== exact || value.recordId !== Number(exact)) return null;
  const fallback = value.fallbackIdentity;
  if (value.recordId === 0) {
    // Only unnumbered events carry a native hash. Masking can alter it in the display reply.
    if (numeric !== 0 || typeof fallback !== "string" || !/^[0-9a-f]{64}$/.test(fallback)) return null;
  } else if (fallback !== undefined && fallback !== null) {
    return null;
  }
  return record;
}

/** A detached row or a newly assigned grid ID cannot inherit a finding from this session. */
export function findingForRecord(
  findings: readonly DiagnosisFinding[],
  record: EvtxRecord,
  submitted: readonly EvtxRecord[],
): DiagnosisFinding | null {
  return findings.find((finding) => finding.evidence.some((ref) =>
    ref.kind === "event" && recordForEvidence(ref.value, submitted) === record,
  )) ?? null;
}

/**
 * The source of the coverage gap the engine adds when it bounded its response
 * (`DIAGNOSIS_RESPONSE_PROJECTION_SOURCE`, analysis_session.rs line 41, placed at line 1244). It is
 * the only signal that anything was omitted, and it is not per finding.
 */
export const DIAGNOSIS_PROJECTION_GAP_SOURCE = "diagnosis-response-projection";

/** Whether the engine bounded this diagnosis response, so any finding may cite more than it sent. */
export function summaryIsBounded(summary: DiagnosisSummary): boolean {
  const isProjection = (gap: { source: string }) => gap.source === DIAGNOSIS_PROJECTION_GAP_SOURCE;
  return (
    summary.coverageGaps.some(isProjection) ||
    summary.findings.some((finding) => finding.coverageGaps.some(isProjection))
  );
}

/** Loaded event identities for timeline origins. Diagnosis references address their own snapshot. */
export interface EvidenceIndex {
  readonly byIdentity: ReadonlyMap<string, readonly EvtxRecord[]>;
}

const identityKey = (eventId: number, identity: string) => `${eventId}\u0000${identity}`;
/** Timeline-only keys cover rewritten record identities and absent event IDs. */
const originIdentityKey = (eventId: number | null, identity: string) => `origin\u0000${eventId}\u0000${identity}`;

export function buildEvidenceIndex(records: readonly EvtxRecord[]): EvidenceIndex {
  const index = new Map<string, EvtxRecord[]>();
  const add = (key: string, record: EvtxRecord) => {
    const bucket = index.get(key);
    if (bucket) bucket.push(record);
    else index.set(key, [record]);
  };
  for (const record of records) {
    if (!isWindowsEvent(record)) continue;
    const eventId = record.eventIdMissing ? null : record.eventId;
    const identity = eventId === null ? null : recordIdentityText(record);
    if (identity !== null) add(identityKey(record.eventId, identity), record);
    // An origin can still name a numbered record whose EventID was absent.
    const originIdentity = engineTimelineRecordIdentity(record);
    if (originIdentity !== null && originIdentity !== identity) {
      add(originIdentityKey(eventId, originIdentity), record);
    }
  }
  return { byIdentity: index };
}

/**
 * The loaded records the index holds for one event ID and one record identity text (the text
 * `recordIdentityText` gives a record). Empty when none is loaded. For a caller that names a
 * record by something other than a diagnosis evidence reference, such as a timeline origin.
 */
export function recordsForIdentity(
  index: EvidenceIndex,
  eventId: number,
  identity: string,
): readonly EvtxRecord[] {
  return index.byIdentity.get(identityKey(eventId, identity)) ?? [];
}

/**
 * The loaded records whose timeline origin carries this event ID and identity text
 * (`engineTimelineRecordIdentity`). The same records as `recordsForIdentity` for every record the
 * engine accepts as it is; a record it rewrote is found under the identity it was rewritten to, and
 * not under the one it came with.
 */
export function recordsForOriginIdentity(
  index: EvidenceIndex,
  eventId: number | null,
  identity: string,
): readonly EvtxRecord[] {
  const regular = eventId === null ? [] : recordsForIdentity(index, eventId, identity);
  const rewritten = index.byIdentity.get(originIdentityKey(eventId, identity)) ?? [];
  return [...regular, ...rewritten].filter(
    (record) => engineTimelineRecordIdentity(record) === identity,
  );
}

export interface FindingScope {
  records: EvtxRecord[];
  /** One singleton per resolved citation. Pruning can later leave an empty reference. */
  references: EvtxRecord[][];
  counts: EvtxRecordScopeCounts;
}

export function scopeForFinding(
  finding: DiagnosisFinding,
  submitted: readonly EvtxRecord[],
  engineBounded: boolean,
): FindingScope {
  const records = new Set<EvtxRecord>();
  const unresolvedPositions = new Set<number>();
  let withoutPosition = 0;
  for (const ref of finding.evidence) {
    if (ref.kind !== "event") continue;
    const record = recordForEvidence(ref.value, submitted);
    if (record) records.add(record);
    else if (ref.value.inputRecordIndex === null) withoutPosition += 1;
    else unresolvedPositions.add(ref.value.inputRecordIndex);
  }
  // Identical display labels cannot prove that two null positions cite the same event.
  const unattributed = withoutPosition + unresolvedPositions.size;
  const references = Array.from(records, (record) => [record]);
  const bounded = engineBounded || finding.evidenceOmitted > 0;
  return {
    records: [...records],
    references,
    counts: {
      ...countScopeReferences(references, 0, bounded),
      ...(unattributed > 0 ? { unattributed } : {}),
    },
  };
}

/**
 * One sentence for each way a record scope falls short of what it was made from, apart from each
 * other and in a fixed order. Empty when it falls short in none. The words follow the scope's
 * KIND: a finding CITES events, a chain is made of entries, and the reason a chain scope can be
 * bounded is its edges, not a diagnosis response. The kind is required so a caller cannot forget
 * it and get a finding's wording for a chain.
 */
export function describeScopeCounts(
  counts: EvtxRecordScopeCounts,
  kind: EvtxRecordScopeKind,
): string[] {
  const chain = kind === "chain";
  const sentences: string[] = [];
  const events = (n: number) =>
    chain
      ? `${formatCount(n)} ${n === 1 ? "event" : "events"} of this chain`
      : `${formatCount(n)} cited ${n === 1 ? "event" : "events"}`;
  const entries = (n: number) =>
    chain
      ? `${formatCount(n)} ${n === 1 ? "entry" : "entries"} of this chain`
      : `${formatCount(n)} cited ${n === 1 ? "entry" : "entries"}`;
  if (counts.notLoaded > 0) {
    sentences.push(`${events(counts.notLoaded)} ${counts.notLoaded === 1 ? "is" : "are"} not loaded.`);
  }
  if (counts.noUsableIdentity > 0) {
    sentences.push(
      `${events(counts.noUsableIdentity)} cannot be matched to a loaded event: no usable record identity.`,
    );
  }
  const unresolved = counts.unresolved ?? 0;
  if (unresolved > 0) {
    // A chain can also contain a read item whose session input could not be verified.
    sentences.push(
      chain
        ? `${entries(unresolved)} could not be matched to a record.`
        : `${entries(unresolved)} could not be matched to a record because ${unresolved === 1 ? "its timeline item was" : "their timeline items were"} not read.`,
    );
  }
  if (counts.unattributed) {
    const n = counts.unattributed;
    sentences.push(
      `${formatCount(n)} cited ${n === 1 ? "reference" : "references"} could not be attributed to a single event. No event was selected for ${n === 1 ? "that reference" : "those references"}.`,
    );
  }
  if (counts.ambiguous > 0) {
    sentences.push(
      chain
        ? `${entries(counts.ambiguous)} ${counts.ambiguous === 1 ? "has" : "have"} an ambiguous event identity. Every loaded match is included.`
        : `${formatCount(counts.ambiguous)} cited ${counts.ambiguous === 1 ? "reference matches" : "references match"} more than one loaded event. Every match is included.`,
    );
  }
  if (counts.bounded) {
    sentences.push(
      chain
        ? "Edges were not all loaded, so this chain may include more events."
        : "The diagnosis response is bounded, so this finding may cite more events than were sent.",
    );
  }
  return sentences;
}

/**
 * The record with `id`. Record ids are assigned as indexes when records are merged, so the index
 * is tried first and a scan is only the fallback; the lookup is O(1) in the common case.
 */
export function findRecordById(
  records: readonly EvtxRecord[],
  id: number | null,
): EvtxRecord | null {
  if (id === null) return null;
  const direct = records[id];
  if (direct?.id === id) return direct;
  return records.find((record) => record.id === id) ?? null;
}
