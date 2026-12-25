/**
 * Pure derivations for the Insights rail (spec sections 8.13 and 11): no React, no stores.
 *
 * `summarizeRecords` takes its level counts from `countByLevel` in `evtx-filter.ts`, the count the
 * filter row's toggles show, so the rail and the filter row cannot disagree about one.
 */
import { boundUtf8WithDigest } from "../../lib/bounded-utf8";
import { EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT } from "./event-analysis-session";
import {
  countByLevel,
  countScopeReferences,
  EVTX_LEVELS,
  hasUsableTimestamp,
  MISSING_EVENT_ID,
  type EvtxRecordScopeCounts,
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

/** True when `value` is a real EventRecordID text: present and not the parser's zero placeholder. */
function hasRecordIdText(value: string | null | undefined): value is string {
  return typeof value === "string" && value.length > 0 && value !== "0";
}

/**
 * How an evidence reference names its record, following the engine's `stable_id` order: a
 * non-zero `recordIdText`, then `fallbackIdentity`, then a non-zero `recordId`. A record the
 * provider never numbered says so; it is never printed as "record 0".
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

/** The redaction token the engine writes: `[kind:16 hex digits]`, as in `[host:0123456789abcdef]`. */
const REDACTION_TOKEN = /\[[a-z]+:[0-9a-f]{16}\]/g;

/** The suffix `boundUtf8WithDigest` writes on a value it bounded. */
const TRUNCATED_SUFFIX = /\u2026\[truncated:([0-9a-f]{16})\]$/;

/** Anchor both ends and consume each interior literal at its first possible position.
 * Each token needs at least one character. Taking the earliest match leaves the
 * most room for later tokens and avoids backtracking on repeated literals.
 */
function matchesWithTokens(evidence: string, raw: string): boolean {
  const parts = evidence.split(REDACTION_TOKEN);
  if (parts.length === 1) return evidence === raw;
  const first = parts[0];
  const last = parts[parts.length - 1];
  if (!raw.startsWith(first) || !raw.endsWith(last)) return false;
  const end = raw.length - last.length;
  let cursor = first.length;
  for (let i = 1; i < parts.length - 1; i++) {
    if (cursor >= end) return false;
    const at = raw.indexOf(parts[i], cursor + 1);
    if (at < 0) return false;
    cursor = at + parts[i].length;
  }
  return cursor < end;
}

/**
 * Whether an evidence value from the redacted display projection names the record's raw value.
 * The engine redacts identifiers partially: a profile segment or a machine name inside a longer
 * string becomes a `[kind:hex16]` token (`C:\Users\[user:...]\Downloads\System.evtx`,
 * `Remote: [host:...]`). A value with tokens is compared with each token as a non-empty wildcard
 * and the rest literal; a value without tokens must be equal.
 *
 * An identity field over the transport's byte limit reaches the engine digest-bounded: a prefix
 * plus `\u2026[truncated:hex16]`. When the EVIDENCE carries that suffix, the record's value is
 * bounded the same way; its digest must equal the evidence's, and the prefixes are compared with
 * the same token rule. Evidence without the suffix is never matched against a long value as if it
 * were bounded.
 */
export function redactedValueMatches(evidenceValue: string, recordValue: string, foldAscii = false): boolean {
  const truncated = TRUNCATED_SUFFIX.exec(evidenceValue);
  if (!truncated) return matchesWithTokens(evidenceValue, recordValue);
  const bounded = boundUtf8WithDigest(recordValue, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT, foldAscii);
  const boundedSuffix = TRUNCATED_SUFFIX.exec(bounded);
  if (!boundedSuffix || boundedSuffix[1] !== truncated[1]) return false;
  return matchesWithTokens(
    evidenceValue.slice(0, truncated.index),
    bounded.slice(0, boundedSuffix.index),
  );
}

/** The record's identity text in the engine's order, or null when the provider never numbered it. */
function recordIdentityText(record: EvtxRecord): string | null {
  if (hasRecordIdText(record.eventRecordIdText)) return record.eventRecordIdText;
  return record.eventRecordId !== 0 ? String(record.eventRecordId) : null;
}

/**
 * Whether event evidence names `record`. Matched on the fields that survive redaction: event ID,
 * provider, channel, and the record identity in the engine's `stable_id` order (non-zero
 * `recordIdText`, then `fallbackIdentity`, then non-zero `recordId`). A `fallbackIdentity` is a hash
 * the record cannot reproduce, so evidence identified only that way never matches. Machine, source,
 * provider and channel are compared with `redactedValueMatches`, so partial redaction still matches.
 */
export function evidenceMatchesRecord(
  value: DiagnosisEventEvidence,
  record: EvtxRecord,
): boolean {
  if (!isWindowsEvent(record) || record.eventIdMissing || value.eventId !== record.eventId) return false;
  // Record identity first: it is a string compare, so a live tail does not build patterns for every
  // record that merely shares the event ID.
  const own = recordIdentityText(record);
  if (own === null) return false;
  if (hasRecordIdText(value.recordIdText)) {
    if (value.recordIdText !== own) return false;
  } else if (value.fallbackIdentity) {
    return false;
  } else if (value.recordId === 0 || String(value.recordId) !== own) {
    return false;
  }
  // projectRecordForAnalysis folds ASCII for these three digests, but not for the source.
  if (!redactedValueMatches(value.provider, record.provider, true)) return false;
  if (value.channel && !redactedValueMatches(value.channel, record.channel, true)) return false;
  if (value.machine && !redactedValueMatches(value.machine, record.computer, true)) return false;
  if (value.source === "Remote: [redacted]") {
    // Mirror diagnosis.rs redacted_remote_source_label only for this source field.
    if (!record.sourceLabel.startsWith("Remote: ")) return false;
    const machine = record.sourceLabel.slice("Remote: ".length);
    return machine.length > 0 && !/^\p{White_Space}|\p{White_Space}$|[\/\\\p{Cc}]/u.test(machine);
  }
  return !value.source || redactedValueMatches(value.source, record.sourceLabel);
}

/**
 * The first finding (in the order given) whose event evidence names `record`, and only when that
 * evidence names exactly one of the `loaded` records. Several candidates (two archives from
 * different machines sharing channel, provider, ID and record ID) or none means no match: the UI
 * never guesses which record a finding means.
 */
export function findingForRecord(
  findings: readonly DiagnosisFinding[],
  record: EvtxRecord,
  loaded: readonly EvtxRecord[],
): DiagnosisFinding | null {
  for (const finding of findings) {
    for (const evidence of finding.evidence) {
      if (evidence.kind !== "event" || !evidenceMatchesRecord(evidence.value, record)) continue;
      let candidates = 0;
      for (const other of loaded) {
        if (evidenceMatchesRecord(evidence.value, other) && ++candidates > 1) break;
      }
      if (candidates === 1) return finding;
    }
  }
  return null;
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

/** Loaded records by the identity an evidence reference names: event ID and record identity. */
export type EvidenceIndex = ReadonlyMap<string, readonly EvtxRecord[]>;

const identityKey = (eventId: number, identity: string) => `${eventId}\u0000${identity}`;

/**
 * Indexes `records` once, so resolving a finding costs a lookup per reference and not a pass over
 * every loaded record. A record the provider never numbered has no identity and is not indexed.
 */
export function buildEvidenceIndex(records: readonly EvtxRecord[]): EvidenceIndex {
  const index = new Map<string, EvtxRecord[]>();
  for (const record of records) {
    if (record.eventIdMissing) continue;
    const identity = recordIdentityText(record);
    if (identity === null) continue;
    const key = identityKey(record.eventId, identity);
    const bucket = index.get(key);
    if (bucket) bucket.push(record);
    else index.set(key, [record]);
  }
  return index;
}

/** The identity an evidence reference names, in the engine's `stable_id` order, or null when it has none a record can match. */
function evidenceIdentityText(value: DiagnosisEventEvidence): string | null {
  if (hasRecordIdText(value.recordIdText)) return value.recordIdText;
  if (value.fallbackIdentity) return null;
  return value.recordId === 0 ? null : String(value.recordId);
}

export interface FindingScope {
  /** The distinct loaded records the finding's event evidence names, in the order it names them. */
  records: EvtxRecord[];
  /**
   * For each distinct cited reference with a usable identity, the loaded records it names (none,
   * one, or several). `counts` is computed from this, and a scope keeps it so it can be pruned.
   */
  references: EvtxRecord[][];
  /** Why the scope is not necessarily everything the finding cites. */
  counts: EvtxRecordScopeCounts;
}

/**
 * Two references are the same when everything the matcher reads from them is the same: citing one
 * event twice is one reference, while the same record ID from two sources is two.
 */
function referenceKey(value: DiagnosisEventEvidence, identity: string | null): string {
  return JSON.stringify([
    value.eventId,
    identity,
    identity === null ? value.fallbackIdentity || null : null,
    value.provider,
    value.channel ?? null,
    value.machine ?? null,
    value.source ?? null,
  ]);
}

/**
 * The loaded records a finding's event evidence names, and what could not be resolved.
 *
 * Every reference is resolved with `evidenceMatchesRecord`, the one matcher (redaction tokens and
 * digest-bounded values included). A reference that names more than one loaded record adds all of
 * them and is counted as ambiguous: the UI does not guess which one the engine meant, and it does
 * not drop any. References are counted once each however many times the finding cites them. Evidence
 * that is not an event (text-log lines, Intune, SCCM) is not a grid record and is not counted.
 * `engineBounded` is `summaryIsBounded` for the summary the finding came from.
 */
export function scopeForFinding(
  finding: DiagnosisFinding,
  index: EvidenceIndex,
  engineBounded: boolean,
): FindingScope {
  const records = new Set<EvtxRecord>();
  const references: EvtxRecord[][] = [];
  const seen = new Set<string>();
  let noUsableIdentity = 0;
  for (const evidence of finding.evidence) {
    if (evidence.kind !== "event") continue;
    const identity = evidenceIdentityText(evidence.value);
    const key = referenceKey(evidence.value, identity);
    if (seen.has(key)) continue;
    seen.add(key);
    if (identity === null) {
      noUsableIdentity += 1;
      continue;
    }
    const matches = (index.get(identityKey(evidence.value.eventId, identity)) ?? []).filter(
      (record) => evidenceMatchesRecord(evidence.value, record),
    );
    references.push(matches);
    for (const record of matches) records.add(record);
  }
  const bounded = engineBounded || finding.evidenceOmitted > 0;
  return {
    records: [...records],
    references,
    counts: countScopeReferences(references, noUsableIdentity, bounded),
  };
}

/**
 * One sentence for each way a record scope falls short of what it was made from, apart from each
 * other and in a fixed order. Empty when it falls short in none.
 */
export function describeScopeCounts(counts: EvtxRecordScopeCounts): string[] {
  const sentences: string[] = [];
  const events = (n: number) => `${formatCount(n)} cited ${n === 1 ? "event" : "events"}`;
  if (counts.notLoaded > 0) {
    sentences.push(`${events(counts.notLoaded)} ${counts.notLoaded === 1 ? "is" : "are"} not loaded.`);
  }
  if (counts.noUsableIdentity > 0) {
    sentences.push(
      `${events(counts.noUsableIdentity)} cannot be matched to a loaded event: no usable record identity.`,
    );
  }
  if (counts.ambiguous > 0) {
    sentences.push(
      `${formatCount(counts.ambiguous)} cited ${counts.ambiguous === 1 ? "reference matches" : "references match"} more than one loaded event. Every match is included.`,
    );
  }
  if (counts.bounded) {
    sentences.push("The diagnosis response is bounded, so this finding may cite more events than were sent.");
  }
  return sentences;
}

export interface CorrelationBreakdown {
  exact: number;
  candidate: number;
  ambiguous: number;
  coverageBlocked: number;
  /** The preview holds every edge the overview counts. */
  complete: boolean;
  /** exact + candidate + ambiguous: the only edges that are correlations. */
  correlations: number;
}

/**
 * Correlation counts for the summary card. Only exact, candidate and ambiguous edges are
 * correlations; a coverage-blocked relation is a coverage state (soul.md) and is counted apart,
 * never folded into the total.
 */
export function correlationBreakdown(summary: DiagnosisSummary): CorrelationBreakdown {
  const count = (status: string) =>
    summary.correlations.filter((edge) => edge.status === status).length;
  const exact = count("exact");
  const candidate = count("candidate");
  const ambiguous = count("ambiguous");
  return {
    exact,
    candidate,
    ambiguous,
    coverageBlocked: count("coverageBlocked"),
    complete: summary.correlations.length >= summary.overview.correlationCount,
    correlations: exact + candidate + ambiguous,
  };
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
