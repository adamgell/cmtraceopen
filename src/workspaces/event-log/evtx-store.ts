import { create } from "zustand";
import { remoteHostKey } from "../../lib/event-log-machine";
import { eventContent, sameEventContent } from "./evtx-record-identity";
import { useEvtxCorrelationStore } from "./evtx-correlation-store";
import {
  assertParseResultShape,
  formatCoverageGap,
  mergeCoverageGaps,
  mergeStructuredCoverageGaps,
  mergeTailCoverageDelivery,
  sourceCoverageMessages,
  unmatchedReadErrors,
} from "./evtx-coverage";
import { compareEventTimes, type EvtxTimeZoneMode } from "./evtx-time";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  EvtxRecord,
  EvtxChannelInfo,
  EvtxCoverageGap,
  EvtxLevel,
  EvtxParseResult,
  EvtxArchiveMember,
  EvtxTimeWindow,
  EventLogSourceCoverage,
  EventLogSourceManifest,
  EventQueryFilterSubset,
  EvtxLiveMode,
  EvtxTailBatch,
  EvtxTailStatus,
} from "./types";
import { EVTX_TIME_WINDOW_MS } from "./types";
import {
  clearEventLogChannel,
  isEventLogTailBatch,
  isInvalidEventLogTailResponse,
  startEventLogTail,
  stopEventLogTail,
  type EvtxClearStatusResult,
} from "../../lib/commands";

// Re-exported so callers have one import site; the implementation lives in a Tauri-free module.
export { selectVisibleRecords } from "./evtx-filter";
import {
  countScopeReferences,
  DEFAULT_QUICK_FILTER,
  EVTX_LEVELS,
  EVTX_RAW_LEVEL,
  fieldQueryError,
  levelsAfterToggle,
  levelsFilteredAtSource,
  parseEventIdSelectors,
  quickFilterApplies,
  selectVisibleRecords,
  type EvtxBeforeLoadCriteria,
  type EvtxEventIdSelector,
  type EvtxGroupField,
  type EvtxOnLoadCriteria,
  type EvtxQuickFilter,
  type EvtxRecordScope,
  type EvtxTimeRange,
} from "./evtx-filter";
import {
  defaultColumnConfig,
  moveColumn,
  sanitizeColumnConfig,
  toggleColumn,
  type EvtxColumnConfig,
  type EvtxColumnId,
} from "./evtx-columns";
import {
  beginLiveComparison,
  cancelComparison,
  channelStartGap,
  comparedChannelsOfComparison,
  comparisonProjection,
  getComparisonState,
  computePriorWindow,
  isComparisonRequestId,
  isTailAppended,
  isUnplaced,
  markTailAppended,
  messageTextCriterionActive,
  observeComparisonBatch,
  observeComparisonComplete,
  observeComparisonProgress,
  publishComparisonUnavailable,
  publishFilesComparison,
  type ChannelRead,
  type ComparisonBatch,
  type ComparisonProjection,
  type ComparisonVisibility,
} from "./evtx-comparison";

type ServerFilter = EventQueryFilterSubset & {
  eventIds?: EvtxEventIdSelector[];
  eventIdMode?: "include";
};

const MAX_CONCURRENT_CHANNEL_QUERIES = 4;

/**
 * How many events the automatic load takes per channel.
 *
 * The time window alone does not bound a channel. Security held 239,704 events in twenty-four hours
 * on the machine this was measured on and took 318 seconds to read, so the workspace sat empty
 * behind one channel before the operator had asked for anything. The newest slice arrives in
 * seconds, and the explicit Load remains the way to fetch a channel in full.
 *
 * That measurement justifies bounding the read; it does not pin this number. The value itself is a
 * deliberate choice, picked to hold a busy channel's recent activity without paying for a whole
 * day of it, and it is not a figure anything here measured.
 */
const AUTO_LOAD_MAX_EVENTS = 2_000;

async function mapWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  mapper: (item: T) => Promise<R>
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIndex = 0;
  async function worker(): Promise<void> {
    while (nextIndex < items.length) {
      const index = nextIndex++;
      results[index] = await mapper(items[index]);
    }
  }
  await Promise.all(
    Array.from({ length: Math.min(concurrency, items.length) }, () => worker())
  );
  return results;
}

function decimalIdParts(record: EvtxRecord): {
  valid: boolean;
  digits: string;
  raw: string;
} {
  const rawText = record.eventRecordIdText?.trim() ?? "";
  if (/^\d+$/.test(rawText) && !/^0+$/.test(rawText)) {
    return { valid: true, digits: rawText.replace(/^0+(?=\d)/, ""), raw: rawText };
  }
  if (!rawText && Number.isSafeInteger(record.eventRecordId) && record.eventRecordId !== 0) {
    const raw = String(record.eventRecordId);
    if (/^\d+$/.test(raw)) return { valid: true, digits: raw, raw };
  }
  return { valid: false, digits: "", raw: rawText };
}

function compareDecimalRecordIds(a: EvtxRecord, b: EvtxRecord): number {
  const aId = decimalIdParts(a);
  const bId = decimalIdParts(b);
  if (aId.valid !== bId.valid) return aId.valid ? -1 : 1;
  if (aId.valid) {
    if (aId.digits.length !== bId.digits.length) {
      return aId.digits.length < bId.digits.length ? -1 : 1;
    }
    const numericComparison = aId.digits < bId.digits ? -1 : aId.digits > bId.digits ? 1 : 0;
    if (numericComparison !== 0) return numericComparison;
  }
  return aId.raw.localeCompare(bId.raw);
}

function compareStoredRecords(a: EvtxRecord, b: EvtxRecord): number {
  return (
    compareEventTimes(a.timestampEpoch, b.timestampEpoch) ||
    a.sourceLabel.localeCompare(b.sourceLabel) ||
    a.channel.localeCompare(b.channel) ||
    compareDecimalRecordIds(a, b) ||
    a.eventId - b.eventId
  );
}
function recordKey(record: EvtxRecord): string | null {
  const identity = decimalIdParts(record);
  if (!identity.valid) return null;
  return JSON.stringify([record.sourceLabel, record.computer, record.channel, identity.digits]);
}

const recordFingerprintCache = new WeakMap<EvtxRecord, string>();

function recordFingerprint(record: EvtxRecord): string {
  const cached = recordFingerprintCache.get(record);
  if (cached !== undefined) return cached;

  const fingerprint = eventContent(record);
  recordFingerprintCache.set(record, fingerprint);
  return fingerprint;
}

type NumberedRecordIndex = Map<string, EvtxRecord | Map<string, EvtxRecord>>;

/** Keep a direct reference for the common case and compare content only for a reused key. */
function indexNumberedRecord(
  index: NumberedRecordIndex,
  key: string,
  record: EvtxRecord,
): EvtxRecord | undefined {
  const bucket = index.get(key);
  if (bucket === undefined) {
    index.set(key, record);
    return undefined;
  }
  if (bucket === record || (!(bucket instanceof Map) && sameEventContent(bucket, record))) {
    return bucket;
  }
  const fingerprint = recordFingerprint(record);
  if (bucket instanceof Map) {
    const existing = bucket.get(fingerprint);
    if (existing) return existing;
    bucket.set(fingerprint, record);
  } else {
    const existingFingerprint = recordFingerprint(bucket);
    if (existingFingerprint === fingerprint) return bucket;
    index.set(key, new Map([[existingFingerprint, bucket], [fingerprint, record]]));
  }
  return undefined;
}

function selectionKeyForIndex(records: EvtxRecord[], index: number): string | null {
  const record = records[index];
  if (!record) return null;
  const stableKey = recordKey(record);
  const fingerprint = recordFingerprint(record);
  if (stableKey !== null) return `stable:${stableKey}\u0000${fingerprint}`;
  // Producer-less records can have identical content. Give selection a local occurrence.
  let occurrence = 0;
  for (let current = 0; current < index; current++) {
    const previous = records[current];
    if (recordKey(previous) === null && recordFingerprint(previous) === fingerprint) occurrence++;
  }
  return `transient:${fingerprint}\u0000${occurrence}`;
}

function findSelectionIndex(records: EvtxRecord[], key: string): number {
  const occurrences = new Map<string, number>();
  for (let index = 0; index < records.length; index++) {
    const record = records[index];
    const stableKey = recordKey(record);
    if (stableKey !== null) {
      const prefix = `stable:${stableKey}\u0000`;
      if (key.startsWith(prefix) && key.slice(prefix.length) === recordFingerprint(record)) return index;
      continue;
    }
    const fingerprint = recordFingerprint(record);
    const occurrence = occurrences.get(fingerprint) ?? 0;
    occurrences.set(fingerprint, occurrence + 1);
    if (`transient:${fingerprint}\u0000${occurrence}` === key) return index;
  }
  return -1;
}

function appendUniqueRecords(
  existing: EvtxRecord[],
  incoming: EvtxRecord[],
  options: { deduplicateProducerless?: boolean } = {}
): { records: EvtxRecord[]; droppedAgainstExisting: number } {
  const numberedRecords: NumberedRecordIndex = new Map();
  for (const record of existing) {
    const key = recordKey(record);
    if (key !== null) indexNumberedRecord(numberedRecords, key, record);
  }
  const existingRecordSet = new Set(existing);
  const seenRecords = new Set(existing);
  const existingProducerlessFingerprints = options.deduplicateProducerless
    ? new Set(
        existing
          .filter((record) => recordKey(record) === null)
          .map(recordFingerprint)
      )
    : null;
  const producerlessFingerprints = existingProducerlessFingerprints
    ? new Set(existingProducerlessFingerprints)
    : null;
  const unique: EvtxRecord[] = [];
  let droppedAgainstExisting = 0;
  for (const record of incoming) {
    const key = recordKey(record);
    if (key === null) {
      // Stream reconciliation can present the same logical record as distinct objects in the
      // live batch and terminal reply. Only that boundary has enough context to compare fallback
      // fingerprints; ordinary merges must keep equivalent producer-less rows separate.
      if (seenRecords.has(record)) {
        if (existingRecordSet.has(record)) droppedAgainstExisting++;
        continue;
      }
      if (producerlessFingerprints !== null) {
        const fingerprint = recordFingerprint(record);
        if (producerlessFingerprints.has(fingerprint)) {
          if (existingProducerlessFingerprints?.has(fingerprint)) {
            droppedAgainstExisting++;
          }
          continue;
        }
        producerlessFingerprints.add(fingerprint);
      }
      seenRecords.add(record);
      unique.push(record);
      continue;
    }
    const existingCopy = indexNumberedRecord(numberedRecords, key, record);
    if (existingCopy) {
      if (existingRecordSet.has(existingCopy)) droppedAgainstExisting++;
      continue;
    }
    unique.push(record);
  }
  return {
    records: [...existing, ...unique],
    droppedAgainstExisting,
  };
}

function appendRecords(target: EvtxRecord[], incoming: readonly EvtxRecord[]): void {
  for (const record of incoming) target.push(record);
}
let preservedSelectedRecordKey: string | null = null;

type TailReceipts = {
  received: Set<number>;
  nextSequence: number;
  unreadSequences: Map<string, TailSequenceRange>;
};
const tailSequences = new Map<string, TailReceipts>();
const tailWatches = new Map<string, { machine: string | null; generation: number }>();

function tailSequenceKey(requestId: string, channel: string): string {
  return `${requestId}\u0000${channel}`;
}

function tailSequenceReceipts(key: string): TailReceipts {
  let receipts = tailSequences.get(key);
  if (!receipts) {
    receipts = { received: new Set(), nextSequence: 0, unreadSequences: new Map() };
    tailSequences.set(key, receipts);
  }
  return receipts;
}

type LiveCoverageSource = Pick<EvtxCoverageGap, "source" | "remoteMachine">;

export function normalizeRemoteEventLogMachine(machine: string): string | null {
  const unprefixed = machine.trim().replace(/^[/\\]+/, "");
  if (/[/\\\u0000-\u001f\u007f-\u009f]/.test(unprefixed)) return null;
  return unprefixed.trim() || null;
}

function liveCoverageSource(machine: string | null | undefined, channel: string): LiveCoverageSource {
  return machine ? { source: `${machine}/${channel}`, remoteMachine: machine } : { source: channel };
}

function liveQueryFailure(machine: string | null, channel: string, message: string): EvtxCoverageGap {
  return {
    ...liveCoverageSource(machine, channel),
    kind: "record",
    reason: `query failed (${message})`,
  };
}

type TailCoverageOwner = {
  source: LiveCoverageSource;
  tailWatchGeneration?: number;
};

function tailCoverageOwner(requestId: string, channel: string): TailCoverageOwner {
  const watch = tailWatches.get(requestId);
  return {
    source: liveCoverageSource(watch?.machine, channel),
    tailWatchGeneration: watch?.generation,
  };
}

function matchesLiveGapSource(
  gap: EvtxCoverageGap,
  remoteMachine: string | undefined,
  ownerSource?: string,
): boolean {
  if (gap.remoteMachine !== undefined && gap.remoteMachine !== remoteMachine) return false;
  if (gap.unreadChannel !== undefined &&
      gap.source !== liveCoverageSource(remoteMachine, gap.unreadChannel).source) return false;
  if (gap.source === ownerSource) return true;
  if (gap.kind !== "accessDenied" && gap.kind !== "record") return false;
  if (gap.unreadChannel !== undefined) return true;
  if (remoteMachine !== undefined) return gap.source.startsWith(`${remoteMachine}/`);
  // A bare local channel can fail before enumeration. A path needs local evidence.
  return !/[\\/:]|\.evtx$/i.test(gap.source) || useEvtxStore.getState().channels.some(
    (channel) => channel.sourceType === "live" && channel.name === gap.source,
  );
}

function tagLiveCoverageGaps(
  gaps: EvtxCoverageGap[],
  owner: LiveCoverageSource,
  tailWatchGeneration?: number,
): EvtxCoverageGap[] {
  if (owner.remoteMachine === undefined && tailWatchGeneration === undefined) return gaps;
  return gaps.flatMap((gap): EvtxCoverageGap[] => {
    if (!matchesLiveGapSource(gap, owner.remoteMachine, owner.source)) {
      if (tailWatchGeneration !== undefined &&
          (gap.kind === "accessDenied" || gap.unreadChannel !== undefined || gap.remoteMachine !== undefined)) {
        return [];
      }
      return [gap];
    }
    if (gap.source === owner.source && tailWatchGeneration !== undefined && isTailDeliveryLoss(gap)) {
      return [{ ...gap, ...owner, tailWatchGeneration }];
    }
    return owner.remoteMachine === undefined ? [gap] : [{ ...gap, remoteMachine: owner.remoteMachine }];
  });
}

function matchesLiveCoverageSource(gap: LiveCoverageSource, owner: LiveCoverageSource): boolean {
  return gap.source === owner.source && gap.remoteMachine === owner.remoteMachine;
}

function tailStopGap(outcome: TailStopOutcome, error: string): EvtxCoverageGap {
  return { ...outcome.source, kind: "tailStop", reason: `live tail stop failed (${error})` };
}

function tailStopGapKey(gap: EvtxCoverageGap): string {
  return JSON.stringify([gap.source, gap.remoteMachine, gap.kind, gap.reason]);
}

function aggregateTailMode(modes: EvtxLiveMode[]): EvtxLiveMode | null {
  const unique = new Set(modes);
  if (unique.size === 0) return null;
  if (unique.size > 1) return "mixed";
  return modes[0];
}

type TailStopOutcome = TailCoverageOwner & {
  requestId: string;
  channel: string;
  attempt: number;
  status?: EvtxTailStatus;
  received?: ReadonlySet<number>;
  error?: string;
};

const appliedTailStops = new WeakSet<TailStopOutcome>();
const retiringTailCoverage = new Map<string, TailCoverageOwner & {
  channel: string;
  received: Set<number>;
  delivery: EvtxCoverageGap[];
}>();

// A late receipt can outlive its watch. Keep one read position per retained channel.
const latestTailReads = new Map<string, { source: LiveCoverageSource; generation: number; sequence: number }>();

function precedesTailRead(owner: TailCoverageOwner, channel: string, sequence: number): boolean {
  const read = latestTailReads.get(channel);
  const generation = owner.tailWatchGeneration;
  return read !== undefined && generation !== undefined && matchesLiveCoverageSource(read.source, owner.source) &&
    (generation < read.generation || (generation === read.generation && sequence < read.sequence));
}

function unreadKey(gap: EvtxCoverageGap): string {
  return `${gap.kind}:${gap.reason}`;
}

function reconcileTailUnread(
  gaps: EvtxCoverageGap[],
  owner: TailCoverageOwner,
  channel: string,
  sequence: number,
  unreadSequences?: ReadonlyMap<string, TailSequenceRange>,
): EvtxCoverageGap[] {
  if (!precedesTailRead(owner, channel, sequence)) return gaps;
  const stale = (gap: EvtxCoverageGap) => gap.unreadChannel === channel &&
    matchesLiveCoverageSource(gap, owner.source) &&
    precedesTailRead(owner, channel, unreadSequences?.get(unreadKey(gap))?.first ?? sequence);
  if (!gaps.some(stale)) return gaps;
  const ordered = gaps.flatMap((gap): EvtxCoverageGap[] => {
    if (!stale(gap)) return [gap];
    const { unreadChannel, ...detail } = gap;
    // Identical refusals may have merged before the intervening read arrived.
    const range = unreadSequences?.get(unreadKey(gap));
    return range && !precedesTailRead(owner, channel, range.last) ? [detail, gap] : [detail];
  });
  // Incoming deliveries still need their omission totals summed by the delivery merge.
  return unreadSequences ? mergeStructuredCoverageGaps([], ordered) : ordered;
}

function discardRetiringTailCoverage(channels: ReadonlySet<string>): void {
  for (const channel of channels) latestTailReads.delete(channel);
  for (const [key, watch] of retiringTailCoverage) {
    if (channels.has(watch.channel)) retiringTailCoverage.delete(key);
  }
}

type TailSequenceRange = { first: number; last: number };

function missingTailRange(owner: TailCoverageOwner, first: number, last: number): EvtxCoverageGap {
  const sequence = first === last
    ? { reason: `live tail batch ${first} was not received` }
    : { reason: `live tail batches ${first}–${last} were not received`, tailLastSequence: last };
  return {
    ...owner.source,
    kind: "tailReceiptMissing",
    tailWatchGeneration: owner.tailWatchGeneration,
    tailSequence: first,
    ...sequence,
  };
}

function matchesTailCoverageOwner(gap: EvtxCoverageGap, owner: TailCoverageOwner): boolean {
  return matchesLiveCoverageSource(gap, owner.source) &&
    gap.tailWatchGeneration === owner.tailWatchGeneration;
}

function isInferredTailGap(gap: EvtxCoverageGap, owner: TailCoverageOwner): boolean {
  return gap.kind === "tailReceiptMissing" && matchesTailCoverageOwner(gap, owner);
}

function isTailDeliveryLoss(gap: EvtxCoverageGap): boolean {
  return gap.kind === "tailReceiptMissing" || gap.kind === "tailDelivery";
}

function isRetainedTailCoverage(gap: EvtxCoverageGap): boolean {
  return !isTailDeliveryLoss(gap) && gap.kind !== "tailStart" &&
    gap.kind !== "tailStop" && gap.kind !== "tailPollingFallback";
}

// A refused reread permits retry while earlier rows and their evidence remain visible.
export function retainedTailChannels(state: Pick<EvtxState, "loadedChannels" | "records">): Set<string> {
  const channels = new Set(state.loadedChannels);
  for (const record of state.records) channels.add(record.channel);
  return channels;
}

/** Retire the sequence space while keeping evidence for rows that are still loaded. */
function carryLoadedTailCoverage(
  state: Pick<EvtxState, "remoteMachine" | "loadedChannels" | "records" | "coverageDetails" | "tailCoverageGaps">,
  channels = retainedTailChannels(state),
): Pick<EvtxState, "coverageDetails" | "tailCoverageGaps"> {
  const remoteMachine = state.remoteMachine;
  const loadedSources = new Set(
    [...channels].map((channel) => liveCoverageSource(remoteMachine, channel).source),
  );
  const retained = state.tailCoverageGaps.filter((gap) =>
    channels.size > 0 && gap.remoteMachine === (remoteMachine ?? undefined) &&
    matchesLiveGapSource(gap, gap.remoteMachine, loadedSources.has(gap.source) ? gap.source : undefined),
  );
  // A failed Stop still owns its warning until that specific watch recovers.
  const pendingStops = new Set(tailStopGapOwners.values());
  const warnings = state.tailCoverageGaps.filter((gap) =>
    gap.kind === "tailStop" && pendingStops.has(tailStopGapKey(gap)) &&
    clearMachineKey(gap.remoteMachine ?? null) === clearMachineKey(remoteMachine),
  );
  return {
    coverageDetails: mergeStructuredCoverageGaps(state.coverageDetails, retained.filter(isTailDeliveryLoss)),
    tailCoverageGaps: [...retained.filter(isRetainedTailCoverage), ...warnings],
  };
}

function reportedTailRanges(
  coverage: readonly EvtxCoverageGap[],
  owner: TailCoverageOwner,
): TailSequenceRange[] {
  return coverage.flatMap((gap) =>
    matchesTailCoverageOwner(gap, owner) && gap.kind === "tailDelivery" && gap.tailSequence !== undefined
      ? [{ first: gap.tailSequence, last: gap.tailLastSequence ?? gap.tailSequence }]
      : [],
  );
}

/** Subtract sorted receipt and native-report ranges without enumerating missing sequences. */
function inferTailHoles(
  owner: TailCoverageOwner,
  first: number,
  last: number,
  accounted: readonly TailSequenceRange[],
): EvtxCoverageGap[] {
  const gaps: EvtxCoverageGap[] = [];
  let cursor = first;
  for (const range of accounted) {
    if (range.last < cursor) continue;
    if (range.first > last) break;
    if (range.first > cursor) gaps.push(missingTailRange(owner, cursor, range.first - 1));
    if (range.last >= last) return gaps;
    cursor = range.last + 1;
  }
  if (cursor <= last) gaps.push(missingTailRange(owner, cursor, last));
  return gaps;
}

function repairTailReceipt(
  coverage: EvtxCoverageGap[],
  batchCoverage: readonly EvtxCoverageGap[],
  owner: TailCoverageOwner,
  previousNextSequence: number,
  sequence: number,
): EvtxCoverageGap[] {
  if (previousNextSequence === sequence && batchCoverage.length === 0) return coverage;
  const reported = reportedTailRanges(batchCoverage, owner);
  if (reported.length === 0 && previousNextSequence === sequence) {
    return mergeTailCoverageDelivery(coverage, batchCoverage);
  }
  const accounted = [...reported, { first: sequence, last: sequence }]
    .sort((left, right) => left.first - right.first);
  const retained = coverage.flatMap((gap) =>
    isInferredTailGap(gap, owner) && gap.tailSequence !== undefined
      ? inferTailHoles(owner, gap.tailSequence, gap.tailLastSequence ?? gap.tailSequence, accounted)
      : [gap],
  );
  // Existing native reports can arrive before a later sequence opens an inferred interval.
  // They affect only this newly inferred interval and are never discarded by a late receipt.
  const newHole = previousNextSequence < sequence
    ? inferTailHoles(owner, previousNextSequence, sequence - 1, [
      ...reportedTailRanges(coverage, owner), ...accounted,
    ].sort((left, right) => left.first - right.first))
    : [];
  return mergeTailCoverageDelivery(retained, [...newHole, ...batchCoverage]);
}

function mergeTailStopCoverage(
  existing: EvtxCoverageGap[],
  outcome: TailStopOutcome,
): EvtxCoverageGap[] {
  if (!outcome.status || appliedTailStops.has(outcome)) return existing;
  appliedTailStops.add(outcome);
  const { source, status, received, tailWatchGeneration } = outcome;
  const reported = tagLiveCoverageGaps(status.coverageGaps, source, tailWatchGeneration);
  const accounted = [
    ...reportedTailRanges(existing, outcome),
    ...reportedTailRanges(reported, outcome),
    ...Array.from(received ?? [], (sequence) => ({ first: sequence, last: sequence })),
  ].sort((left, right) => left.first - right.first);
  const missing = inferTailHoles(outcome, 0, status.nextSequence - 1, accounted);
  const terminal = mergeTailCoverageDelivery(
    existing.filter((gap) => !isInferredTailGap(gap, outcome)),
    [...reported, ...missing],
  ).filter((gap) => gap.kind !== "tailPollingFallback" || !matchesLiveCoverageSource(gap, source));
  // A replacement may have read the source before the previous Stop settled.
  return reconcileTailUnread(terminal, outcome, outcome.channel, status.nextSequence);
}

// Each request and channel owns at most one warning. Multiple watches can
// share the same visible warning until the last of them recovers.
const tailStopGapOwners = new Map<string, string>();

function reconcileTailStopFailures(
  existing: EvtxCoverageGap[],
  outcomes: readonly TailStopOutcome[],
): EvtxCoverageGap[] {
  const released = new Set<string>();
  const failures: EvtxCoverageGap[] = [];
  for (const outcome of outcomes) {
    const owner = tailSequenceKey(outcome.requestId, outcome.channel);
    const previous = tailStopGapOwners.get(owner);
    if (previous !== undefined) released.add(previous);
    if (outcome.error !== undefined) {
      const gap = tailStopGap(outcome, outcome.error);
      tailStopGapOwners.set(owner, tailStopGapKey(gap));
      failures.push(gap);
    } else {
      tailStopGapOwners.delete(owner);
    }
  }
  for (const key of tailStopGapOwners.values()) released.delete(key);
  const retained = released.size === 0 ? existing : existing.filter(
    (gap) => gap.kind !== "tailStop" || !released.has(tailStopGapKey(gap)),
  );
  return failures.length > 0 ? mergeStructuredCoverageGaps(retained, failures) : retained;
}

function canUpdateStaleTailGap(outcome: TailStopOutcome): boolean {
  const state = useEvtxStore.getState();
  return (
    (state.sourceMode === "live" ||
      (state.sourceMode === null && state.isLoading && automaticLoad?.requestId === activeRequestId)) &&
    clearMachineKey(outcome.source.remoteMachine ?? null) === clearMachineKey(state.remoteMachine)
  );
}

function retiredBatchGaps(payload: EvtxTailBatch, owner: TailCoverageOwner): EvtxCoverageGap[] | null {
  const gaps = payload.coverageGaps.filter((gap) =>
    matchesLiveGapSource(gap, owner.source.remoteMachine, owner.source.source),
  );
  if (payload.records.length === 0 && payload.coverageGaps.length > 0 && gaps.length === 0) return null;
  const delivery = tagLiveCoverageGaps(gaps, owner.source, owner.tailWatchGeneration)
    .filter((gap) => gap.kind !== "tailPollingFallback");
  if (payload.records.length > 0) {
    delivery.push({
      ...owner.source,
      kind: "tailDelivery",
      tailWatchGeneration: owner.tailWatchGeneration,
      tailSequence: payload.sequence,
      tailExcludedRecords: payload.records.length,
      reason: `live tail batch ${payload.sequence} arrived after retirement (${payload.records.length} records excluded)`,
    });
  }
  return reconcileTailUnread(delivery, owner, payload.channel, payload.sequence);
}

// A retired refusal can arrive after its identical replacement has already been indexed.
function carryRetiredUnread(gaps: readonly EvtxCoverageGap[], retired: TailCoverageOwner, channel: string): void {
  const requestId = activeTailOwners.get(channel);
  if (requestId === undefined || retired.tailWatchGeneration === undefined) return;
  const current = tailCoverageOwner(requestId, channel);
  if (current.tailWatchGeneration === undefined || current.tailWatchGeneration <= retired.tailWatchGeneration ||
      !matchesLiveCoverageSource(current.source, retired.source)) return;
  const outstanding = tailSequences.get(tailSequenceKey(requestId, channel))?.unreadSequences;
  if (!outstanding?.size) return;
  for (const gap of gaps) {
    if (gap.unreadChannel !== channel || !matchesLiveCoverageSource(gap, retired.source)) continue;
    const range = outstanding.get(unreadKey(gap));
    if (range) range.first = -1;
  }
}

function receiveRetiredTailBatch(payload: EvtxTailBatch, key: string): void {
  const watch = retiringTailCoverage.get(key);
  if (watch) {
    if (watch.received.has(payload.sequence)) return;
    const delivery = retiredBatchGaps(payload, watch);
    if (!delivery) return;
    watch.received.add(payload.sequence);
    watch.delivery = mergeTailCoverageDelivery(watch.delivery, delivery);
    return;
  }

  // Stop can reach JavaScript before the final flush. Only the watch's unfilled
  // intervals below nextSequence permit late delivery. Each receipt consumes its slot.
  const state = useEvtxStore.getState();
  const source = liveCoverageSource(state.remoteMachine, payload.channel);
  const missing = (gap: EvtxCoverageGap) =>
    gap.kind === "tailReceiptMissing" && matchesLiveCoverageSource(gap, source) &&
    gap.tailWatchGeneration !== undefined && payload.requestId === tailWatchId(gap.tailWatchGeneration) &&
    gap.tailSequence !== undefined && gap.tailSequence <= payload.sequence &&
    payload.sequence <= (gap.tailLastSequence ?? gap.tailSequence);
  const archived = state.coverageDetails.find(missing);
  const hole = archived ?? state.tailCoverageGaps.find(missing);
  if (!hole) return;
  const owner = { source, tailWatchGeneration: hole.tailWatchGeneration };
  const delivery = retiredBatchGaps(payload, owner);
  if (!delivery) return;
  carryRetiredUnread(delivery, owner, payload.channel);
  const next = payload.sequence + 1;
  if (archived) {
    useEvtxStore.setState({
      coverageDetails: repairTailReceipt(
        state.coverageDetails, delivery.filter(isTailDeliveryLoss), owner, next, payload.sequence,
      ),
      tailCoverageGaps: mergeTailCoverageDelivery(state.tailCoverageGaps, delivery.filter(isRetainedTailCoverage)),
    });
  } else {
    useEvtxStore.setState({
      tailCoverageGaps: repairTailReceipt(state.tailCoverageGaps, delivery, owner, next, payload.sequence),
    });
  }
}

function archiveRetiredTailStop(outcome: TailStopOutcome, key: string): void {
  const watch = retiringTailCoverage.get(key);
  if (!watch || !outcome.status) return;
  retiringTailCoverage.delete(key);
  if (outcome.status.active || appliedTailStops.has(outcome)) return;

  useEvtxStore.setState((state) => {
    const source = liveCoverageSource(state.remoteMachine, outcome.channel);
    const retained = state.loadedChannels.has(outcome.channel) ||
      state.records.some((record) => record.channel === outcome.channel);
    if (!retained || !matchesLiveCoverageSource(outcome.source, source)) {
      return state;
    }
    const terminal = mergeTailStopCoverage(watch.delivery, outcome)
      .filter((gap) => matchesLiveGapSource(gap, source.remoteMachine, source.source));
    carryRetiredUnread(terminal, outcome, outcome.channel);
    return {
      // Only replace inferred holes carried from this watch. A previous watch
      // can have an independent loss with the same channel and sequence.
      coverageDetails: mergeStructuredCoverageGaps(
        state.coverageDetails.filter((gap) => !isInferredTailGap(gap, outcome)),
        terminal.filter(isTailDeliveryLoss),
      ),
      tailCoverageGaps: mergeTailCoverageDelivery(
        state.tailCoverageGaps.filter((gap) => !(isTailDeliveryLoss(gap) && matchesTailCoverageOwner(gap, outcome))),
        terminal.filter(isRetainedTailCoverage),
      ),
    };
  });
}

function reportStaleTailStopOutcome(reply: TailStopOutcome): void {
  if (!isLatestTailStop(reply)) return;
  const outcome = consumeTailStop(reply);
  const key = tailSequenceKey(outcome.requestId, outcome.channel);
  if (outcome.status) {
    tailStopOperations.delete(key);
    archiveRetiredTailStop(outcome, key);
    pruneTailWatch(outcome.requestId);
    if (!tailStopGapOwners.has(key)) return;
  }
  if (!canUpdateStaleTailGap(outcome)) return;
  useEvtxStore.setState((state) => ({
    tailCoverageGaps: reconcileTailStopFailures(state.tailCoverageGaps, [outcome]),
  }));
}

function observeStaleTailStop(requestId: string, channel: string): void {
  void stopTailRequest(requestId, channel).then(reportStaleTailStopOutcome);
}

// A failed stop belongs to the backend request that could not be stopped, not to whichever load
// happens to be current when the rejection arrives. Keeping this retry state outside the Zustand
// view prevents stale cleanup from contaminating a newer session while ensuring it is not lost.
const pendingTailStops = new Map<string, Set<string>>();
const tailStopLatestAttempts = new Map<string, number>();
// An active owner's Stop can settle before its siblings. Keep that promise
// available until the collective Stop, Clear, or a newer load consumes it.
const tailStopOperations = new Map<string, Promise<TailStopOutcome>>();
let tailStopGeneration = 0;

function rememberTailStop(requestId: string, channel: string): void {
  let channels = pendingTailStops.get(requestId);
  if (!channels) {
    channels = new Set<string>();
    pendingTailStops.set(requestId, channels);
  }
  channels.add(channel);
}

function forgetTailStop(requestId: string, channel: string): void {
  const channels = pendingTailStops.get(requestId);
  channels?.delete(channel);
  if (channels?.size === 0) pendingTailStops.delete(requestId);
}

function stopTailRequest(requestId: string, channel: string): Promise<TailStopOutcome> {
  const key = tailSequenceKey(requestId, channel);
  const existing = tailStopOperations.get(key);
  if (existing) return existing;

  rememberTailStop(requestId, channel);
  const attempt = ++tailStopGeneration;
  tailStopLatestAttempts.set(key, attempt);
  const owner = tailCoverageOwner(requestId, channel);
  const operation = Promise.resolve()
    .then(() => stopEventLogTail(requestId, channel, owner.source.source))
    .then(
      (status) => ({ requestId, channel, attempt, ...owner, status }),
      (error: unknown) => {
        if (tailStopLatestAttempts.get(key) === attempt) {
          tailStopOperations.delete(key);
          rememberTailStop(requestId, channel);
        }
        return {
          requestId,
          channel,
          attempt,
          ...owner,
          error: (error instanceof Error ? error.message : String(error)) || "no error details",
        };
      }
    );
  tailStopOperations.set(key, operation);
  return operation;
}

// A sibling can still be stopping when this reply arrives. Check the final
// receipt set at consumption, before releasing ownership or authorizing Clear.
function consumeTailStop(outcome: TailStopOutcome): TailStopOutcome {
  const { requestId, channel, status } = outcome;
  if (!status || !isLatestTailStop(outcome)) return outcome;
  const key = tailSequenceKey(requestId, channel);
  const live = tailSequences.get(key);
  const retired = retiringTailCoverage.get(key);
  const received = live?.received ?? retired?.received ?? outcome.received;
  let nextSequence = live?.nextSequence ?? 0;
  if (retired) {
    for (const sequence of retired.received) nextSequence = Math.max(nextSequence, sequence + 1);
  }
  if (status.nextSequence < nextSequence) {
    tailStopOperations.delete(key);
    delete outcome.status;
    outcome.error = `Stop reported next sequence ${status.nextSequence} after batch ${nextSequence - 1}`;
    return outcome;
  }
  outcome.received = received;
  forgetTailStop(requestId, channel);
  if (activeTailOwners.get(channel) !== requestId) tailSequences.delete(key);
  pruneTailWatch(requestId);
  return outcome;
}

function isLatestTailStop(outcome: TailStopOutcome): boolean {
  return tailStopLatestAttempts.get(tailSequenceKey(outcome.requestId, outcome.channel)) === outcome.attempt;
}

// Native streams can outlive a webview reload and deliver to its replacement.
const requestNamespace = crypto.randomUUID();
let requestGeneration = 0;
let activeRequestId = "initial";
let waitingForClear: { requestId: string; criteria: FilterSnapshot } | null = null;
let activeReadCriteria: FilterSnapshot | null = null;
let activeLiveQueryRequestId: string | null = null;
let liveQueryStop: Promise<boolean> | null = null;
let refreshRequested = false;
let refreshAttempts: readonly string[] = [];
let sourceOpenErrorGeneration: number | null = null;

function discardQueuedRefresh(): void {
  refreshRequested = false;
  refreshAttempts = [];
  sourceOpenErrorGeneration = null;
}

/**
 * When each loaded channel's current-period read was issued (taken immediately before its query is
 * invoked) and when it replied (taken as the invoke resolves). The service evaluates the window
 * after the invoke, at a time this side does not observe, so the reply bounds it from above and the
 * issue time from below. A stamp is written only when a current request merges the channel's
 * result, so a superseded load, which is never merged, cannot rewrite it, and comparison reads,
 * which never reach a merge, leave it alone.
 */
type LoadedChannelRead = ChannelRead & {
  filter: ServerFilter;
  limit: "zero" | "bounded" | "automaticCap" | null;
  unmatchedErrors: string[];
};
const channelReadEpochs = new Map<string, LoadedChannelRead>();

function beginChannelRead(): () => ChannelRead {
  const issuedEpoch = Date.now();
  const started = performance.now();
  return () => ({
    issuedEpoch,
    // A clock correction must not hide time spent evaluating the live query.
    repliedEpoch: Math.max(Date.now(), issuedEpoch + Math.ceil(performance.now() - started)),
  });
}

let tailGeneration = 0;
let activeTailRequestId: string | null = null;
let activeTailSourceRequestId: string | null = null;
const activeTailOwners = new Map<string, string>();
const activeTailModes = new Map<string, EvtxLiveMode>();
const pendingTailStarts = new Map<string, Set<string>>();
const pendingTailStopsByRequest = new Set<string>();

function tailWatchId(generation: number): string {
  return `event-log-tail-${requestNamespace}-${generation}`;
}

function allocateTailWatch(machine: string | null): string {
  const generation = ++tailGeneration;
  const requestId = tailWatchId(generation);
  tailWatches.set(requestId, { machine, generation });
  return requestId;
}

function pruneTailWatch(requestId: string): void {
  if (![...activeTailOwners.values()].includes(requestId) && !pendingTailStarts.has(requestId) && !pendingTailStops.has(requestId)) {
    tailWatches.delete(requestId);
  }
}

function resolveTailStart(requestId: string, channel: string): void {
  const channels = pendingTailStarts.get(requestId);
  channels?.delete(channel);
  if (channels?.size === 0) pendingTailStarts.delete(requestId);
}

function isCurrentTailStart(requestId: string, sourceRequestId: string): boolean {
  return (
    activeTailRequestId === requestId &&
    activeTailSourceRequestId === sourceRequestId &&
    isCurrentRequest(sourceRequestId)
  );
}

function retireLoadedTailWatches(state: EvtxState, retained: ReadonlySet<string>): void {
  for (const [channel, owner] of activeTailOwners) {
    if (!retained.has(channel)) continue;
    const key = tailSequenceKey(owner, channel);
    const watch = tailCoverageOwner(owner, channel);
    const delivery = state.tailCoverageGaps.filter(
      (gap) => isTailDeliveryLoss(gap) && matchesTailCoverageOwner(gap, watch),
    );
    retiringTailCoverage.set(key, {
      ...watch,
      channel,
      // Stop and a retiring batch must see the same set until Stop settles.
      received: tailSequences.get(key)?.received ?? new Set(),
      delivery,
    });
  }
}

function cleanupFailedTailStart(requestId: string, channel: string, error: unknown): void {
  if (!isInvalidEventLogTailResponse(error)) {
    retiringTailCoverage.delete(tailSequenceKey(requestId, channel));
    return;
  }
  // A batch can arrive before Start replies. Keep its receipts until cleanup Stop
  // confirms the final counter. A superseded watch already has its own snapshot.
  if (activeTailOwners.get(channel) === requestId) {
    retireLoadedTailWatches(useEvtxStore.getState(), new Set([channel]));
  }
  observeStaleTailStop(requestId, channel);
}

/** Detaches an existing start before assigning a newer tail request. */
function supersedeActiveTailStart(state: EvtxState): void {
  const staleWatches = [...activeTailOwners];
  if (staleWatches.length > 0) retireLoadedTailWatches(state, retainedTailChannels(state));
  activeTailRequestId = null;
  activeTailSourceRequestId = null;
  activeTailOwners.clear();
  activeTailModes.clear();

  for (const [channel, owner] of staleWatches) {
    // Let a pending Start clean up after its native registration settles.
    if (pendingTailStarts.get(owner)?.has(channel)) continue;
    observeStaleTailStop(owner, channel);
    pruneTailWatch(owner);
  }
}

function retryPendingTailStops(): void {
  for (const [requestId, channels] of pendingTailStops) {
    for (const channel of channels) {
      if (activeTailOwners.get(channel) !== requestId) observeStaleTailStop(requestId, channel);
    }
  }
}

function beginRequest(
  kind?: "liveQuery",
  onSourceOpen?: (generation: number) => void,
): string | null {
  const generation = useEvtxStore.getState().loadGeneration;
  const state = useEvtxStore.getState();
  const retained = kind === "liveQuery" ? retainedTailChannels(state) : null;
  const carried = retained ? carryLoadedTailCoverage(state, retained) : { tailCoverageGaps: [] };
  for (const channel of latestTailReads.keys()) {
    if (!retained?.has(channel)) latestTailReads.delete(channel);
  }
  if (retained) {
    for (const [key, watch] of retiringTailCoverage) {
      if (!retained.has(watch.channel)) retiringTailCoverage.delete(key);
    }
    retireLoadedTailWatches(state, retained);
  } else {
    retiringTailCoverage.clear();
  }
  const cleanupRequests = new Map<string, Set<string>>();
  for (const [requestId, channels] of pendingTailStops) {
    cleanupRequests.set(requestId, new Set(channels));
  }
  for (const [channel, owner] of activeTailOwners) {
    if (pendingTailStarts.get(owner)?.has(channel)) continue;
    const channels = cleanupRequests.get(owner) ?? new Set<string>();
    channels.add(channel);
    cleanupRequests.set(owner, channels);
  }
  activeTailRequestId = null;
  activeTailSourceRequestId = null;
  activeTailOwners.clear();
  activeTailModes.clear();
  const requestId = `event-log-${requestNamespace}-${++requestGeneration}`;
  activeRequestId = requestId;
  activeReadCriteria = null;
  waitingForClear = null;
  activeLiveQueryRequestId = null;
  liveQueryStop = null;
  // Drop the visible tail identity before any asynchronous stale-stop completion can observe it.
  // Some load paths (notably channel enumeration) do not otherwise rewrite these fields.
  if (!retained) tailStopGapOwners.clear();
  cancelAllPendingStreams();
  tailSequences.clear();
  // Register pending Stops before subscribers see the detached watch.
  for (const [staleId, channels] of cleanupRequests) {
    for (const channel of channels) observeStaleTailStop(staleId, channel);
  }
  useEvtxStore.setState({
    tailMode: null,
    tailStartFailed: false,
    ...(kind !== "liveQuery" ? { deferredClearError: null } : {}),
    tailRequestId: null,
    tailChannels: new Set<string>(),
    ...carried,
  });
  // A reset subscriber can start another request or advance only the source generation.
  if (!isCurrentRequest(requestId)) return null;
  const currentGeneration = useEvtxStore.getState().loadGeneration;
  if (currentGeneration !== generation) {
    onSourceOpen?.(currentGeneration);
    return null;
  }
  if (kind === "liveQuery") activeLiveQueryRequestId = requestId;
  return requestId;
}

function isCurrentRequest(requestId: string): boolean {
  return requestId === activeRequestId;
}

/**
 * The automatic load currently running, with the scope it is reading for and the request it belongs
 * to.
 *
 * Kept outside the Zustand view: it describes work in flight, not what is on screen, and a remount
 * must be able to find it before the store has published anything.
 */
let automaticLoad: { scope: string; requestId: string; promise: Promise<void> } | null = null;

/**
 * What makes one automatic load a different request from another: the machine it reads and the
 * criteria it reads with.
 *
 * These are exactly the inputs the server filter is built from, and they are all readable before any
 * backend call, so the decision to join a running load is made before the enumeration starts. The
 * core channel list is deliberately not part of it: it is fixed, and which of those channels the
 * service allows is read from the enumeration that the load itself performs.
 */
function automaticLoadScope(): string {
  const state = useEvtxStore.getState();
  return [
    state.remoteMachine ?? "",
    state.timeWindow,
    state.filterEventIds,
    [...state.filterLevels].sort().join(","),
  ].join("\u0000");
}

type StreamTerminal = {
  channel: string;
  requestId: string;
  sequenceCount: number;
  totalRecords: number;
};

type EventQueryResult = EvtxParseResult & { undeliveredTerminals?: StreamTerminal[] };

async function invokeEventQuery(
  requestId: string,
  remoteMachine: string | null,
  channel: string,
  maxEvents: number | null,
  filter: ServerFilter
): Promise<{ result: EvtxParseResult; read: LoadedChannelRead | null }> {
  // A worker freed after Stop must not open a fresh native query. A failed
  // Stop leaves the queue runnable. Recheck ownership after awaiting IPC.
  const stop = isCurrentRequest(requestId) ? liveQueryStop : null;
  if ((stop && await stop) || !isCurrentRequest(requestId)) {
    acknowledgeStreamedRecords(channel, requestId);
    return {
      read: null,
      result: {
        records: [], channels: [], totalRecords: 0, parseErrors: 0, errorMessages: [],
        coverageGaps: [{
          source: remoteMachine ? `${remoteMachine}/${channel}` : channel,
          kind: "cancelled",
          reason: "operator stopped the load before this channel was read",
        }],
      },
    };
  }
  const finishRead = beginChannelRead();
  const result = await invokeChannelQuery(requestId, remoteMachine, channel, maxEvents, filter);
  const limit = maxEvents === 0 ? "zero"
    : maxEvents !== null && result.totalRecords >= maxEvents ? "bounded" : null;
  return { result, read: { ...finishRead(), filter, limit, unmatchedErrors: [] } };
}

async function invokeChannelQuery(
  requestId: string,
  remoteMachine: string | null,
  channel: string,
  maxEvents: number | null,
  filter: ServerFilter,
  projection?: ComparisonProjection
): Promise<EventQueryResult> {
  const args = {
    channels: [channel],
    maxEvents,
    filter,
    requestId,
    ...(projection === undefined ? {} : { comparisonProjection: projection }),
  };
  const result = await (remoteMachine
    ? invoke<EventQueryResult>("evtx_query_remote_channels", { ...args, machine: remoteMachine })
    : invoke<EventQueryResult>("evtx_query_channels", args));
  // A failed terminal notification travels with its reply. Ordinary replies still
  // wait for the event, since batches can arrive after the invoke resolves.
  for (const terminal of result.undeliveredTerminals ?? []) {
    if (terminal.channel === channel && terminal.requestId === requestId) {
      observeStreamTerminal(terminal);
    }
  }
  return result;
}
function mergeRecordsPreservingSelection(
  existing: EvtxRecord[],
  selectedRecordId: number | null,
  incoming: EvtxRecord[],
  options: { preserveMissingSelection?: boolean } = {}
): { records: EvtxRecord[]; selectedRecordId: number | null } {
  const selectedKey = preservedSelectedRecordKey;
  const selected =
    selectedKey === null
      ? selectedRecordId === null
        ? null
        : existing.find((record) => record.id === selectedRecordId) ?? null
      : (() => {
          const existingIndex = findSelectionIndex(existing, selectedKey);
          if (existingIndex >= 0) return existing[existingIndex];
          const incomingIndex = findSelectionIndex(incoming, selectedKey);
          return incomingIndex >= 0 ? incoming[incomingIndex] : null;
        })();
  const records = appendUniqueRecords(existing, incoming).records;
  records.sort(compareStoredRecords);
  for (let index = 0; index < records.length; index++) records[index].id = index;
  const selectedIdentity =
    selected === null
      ? null
      : selectedKey !== null
        ? selectedKey
        : selectionKeyForIndex(existing, existing.indexOf(selected));
  const remappedSelectedRecordId =
    selected === null
      ? null
      : selectedIdentity === null
        ? records.findIndex((record) => record === selected)
        : findSelectionIndex(records, selectedIdentity);
  if (selected !== null || selectedKey === null || !options.preserveMissingSelection) {
    preservedSelectedRecordKey = null;
  }
  return {
    records,
    selectedRecordId:
      remappedSelectedRecordId !== null && remappedSelectedRecordId >= 0
        ? remappedSelectedRecordId
        : null,
  };
}
function captureSelectedRecord(records: EvtxRecord[], selectedRecordId: number | null): void {
  const selectedIndex =
    selectedRecordId === null ? -1 : records.findIndex((record) => record.id === selectedRecordId);
  preservedSelectedRecordKey =
    selectedIndex < 0 ? null : selectionKeyForIndex(records, selectedIndex);
}
export type EvtxSourceMode = "files" | "live" | null;
export type EvtxSortField = "time" | "eventId" | "level" | "provider" | "channel";
export type EvtxSortDirection = "asc" | "desc";

/**
 * Whether a channel may be acquired, and therefore whether it belongs in the bulk selection.
 *
 * Only the service reporting a channel as switched off excludes it. A channel that is not recording
 * holds nothing the service will let us read, so asking for it buys a coverage-gap line that
 * describes the machine's configuration rather than anything missing from the view; on the machine
 * those lines came from that is 85 of 517 enumerated channels. `unknown` is acquired, because the
 * only alternative is hiding a channel whose configuration could not be read.
 */
export function channelCanHoldEvents(channel: EvtxChannelInfo): boolean {
  // Every state named, with absence read as `unknown`. Deliberately not a truthiness test: written
  // as `if (channel.enabledState)` the two states that are not "switched off" collapse together,
  // and `unknown` -- the answer a failed probe gives -- would read as a reason to hide the channel.
  switch (channel.enabledState ?? "unknown") {
    case "enabled":
    case "unknown":
      return true;
    case "disabled":
      return false;
  }
}

/** A saved view retains missing channels for disclosure. Only eligible channels can be picked or loaded. */
export function eligibleSelectedChannels(
  state: Pick<EvtxState, "sourceMode" | "channels" | "selectedChannels">
): ReadonlySet<string> {
  if (state.sourceMode !== "live") return state.selectedChannels;
  const eligible = new Set(state.selectedChannels);
  for (const channel of state.channels) {
    if (!channelCanHoldEvents(channel)) eligible.delete(channel.name);
  }
  return eligible;
}

/**
 * Builds the filter handed to the backend, which compiles it to XPath.
 *
 * Only criteria with an exact XPath equivalent are pushed down. Text, case sensitivity, visible
 * column scope and hide mode stay local; sending an approximation would silently broaden or narrow
 * the query compared with the rows the operator sees.
 */
function buildServerFilter(
  timeWindow: EvtxTimeWindow,
  filterEventIds: string,
  filterLevels: Set<EvtxLevel>
): ServerFilter {
  const filter: ServerFilter =
    timeWindow === "all"
      ? {}
      : { time: { kind: "last", milliseconds: EVTX_TIME_WINDOW_MS[timeWindow] } };

  const parsedIds = parseEventIdSelectors(filterEventIds);
  if (parsedIds.selectors.length > 0 && !parsedIds.invalid) {
    filter.eventIds = parsedIds.selectors;
    filter.eventIdMode = "include";
  }

  // Information includes an unbounded provider-specific raw-level domain (6..254). The parser
  // intentionally caps XPath OR expressions, so leave level selection local whenever Information
  // is selected rather than issuing an over-budget or incomplete server predicate. The filter row
  // reads the same rule (`levelsFilteredAtSource`) to show an unrequested level as unknown.
  if (levelsFilteredAtSource(filterLevels)) {
    filter.levels = [...filterLevels].map((level) => EVTX_RAW_LEVEL[level]);
  }
  return filter;
}
/**
 * One string per distinct refetch request: the filter the service is sent and how many events the
 * refetch asks for.
 *
 * A refetch empties the records and reloads every loaded channel, so the setters below refetch only
 * when this key changes. While Information is selected the level predicate is never sent, so a
 * toggle changes nothing the service sees and the criterion is just a local filter. The request has
 * a second part that the filter does not carry: an invalid Event ID list is dropped from the filter,
 * yet the refetch sends maxEvents 0 for it and reads nothing. So an invalid list is keyed apart from
 * no list; otherwise clearing one would look like no change and leave an empty read on screen.
 * Exported so the filter row can say which toggles reload. Levels are sorted: the same set in
 * another insertion order is the same request.
 */
export function serverFilterKey(
  timeWindow: EvtxTimeWindow,
  filterEventIds: string,
  filterLevels: Set<EvtxLevel>
): string {
  const filter = buildServerFilter(timeWindow, filterEventIds, filterLevels);
  return JSON.stringify({
    filter: { ...filter, levels: filter.levels && [...filter.levels].sort() },
    readsNothing: hasInvalidEventIdFilter(filterEventIds),
  });
}
function hasInvalidEventIdFilter(raw: string): boolean {
  const trimmed = raw.trim();
  return trimmed.length > 0 && parseEventIdSelectors(trimmed).invalid;
}

type FilterSnapshot = {
  timeWindow: EvtxTimeWindow;
  filterEventIds: string;
  filterLevels: Set<EvtxLevel>;
};

/**
 * What one load read for one channel, recorded at its commit. The Grouped view's trend derives a
 * live channel's read span from this alone, never from the records on screen, which local filters,
 * tail appends and unreadable or skewed timestamps all change.
 */
export interface ChannelReadRecord {
  /** `Date.now()` taken just before the channel's query was sent. */
  readThrough: number;
  /** The oldest placed TimeCreated among the records this load returned, or null if none had one. */
  oldestPlacedMs: number | null;
  /** How many records this load returned for the channel. */
  returnedCount: number;
  /** The query reached its event limit in reverse write order, so no empty interval is proven. */
  capped?: boolean;
  /**
   * True when the query asked for less than every event in its time window: an Event ID list or a
   * level restriction went to the service, or an invalid Event ID filter asked for no events.
   */
  serverFiltered: boolean;
  /** Earliest proven instant for an empty time-only query. Only an unbounded query reads all time. */
  emptyReadStart?: number | "all";
  /** Predicate actually sent for a filtered read. A zero-limit read proves no span. */
  filter?: ServerFilter;
}

/** True when a load with these criteria asks the service for less than its whole time window. */
function readIsServerFiltered(snapshot: FilterSnapshot): boolean {
  if (hasInvalidEventIdFilter(snapshot.filterEventIds)) return true;
  const filter = buildServerFilter(
    snapshot.timeWindow,
    snapshot.filterEventIds,
    snapshot.filterLevels
  );
  return filter.eventIds !== undefined || filter.levels !== undefined;
}

/** Only this channel's returned rows or an unambiguous reply count establish its read span. */
function channelReadRecord(
  channel: string,
  read: LoadedChannelRead,
  records: readonly EvtxRecord[],
  replyChannels: readonly EvtxChannelInfo[],
  serverFiltered: boolean
): ChannelReadRecord | undefined {
  const matching = replyChannels.filter((entry) => entry.name === channel);
  const count = matching.length === 1 ? matching[0].eventCount : undefined;
  const replyCount = typeof count === "number" && Number.isSafeInteger(count) && count >= 0 ? count : undefined;
  let oldestPlacedMs: number | null = null;
  let returned = 0;
  for (const record of records) {
    if (record.channel !== channel) continue;
    returned += 1;
    const at = record.timestampEpoch;
    if (at !== null && Number.isFinite(at) && (oldestPlacedMs === null || at < oldestPlacedMs)) {
      oldestPlacedMs = at;
    }
  }
  if (returned === 0 && replyCount === undefined) return undefined;
  const returnedCount = replyCount === undefined ? returned : Math.max(replyCount, returned);
  let emptyReadStart: ChannelReadRecord["emptyReadStart"];
  if (returnedCount === 0 && !serverFiltered && read.limit === null) {
    const time = read.filter.time;
    if (time === undefined) emptyReadStart = "all";
    else if (time.kind === "last") emptyReadStart = read.repliedEpoch - time.milliseconds;
  }
  return {
    readThrough: read.issuedEpoch,
    oldestPlacedMs,
    returnedCount,
    ...(read.limit === "bounded" || read.limit === "automaticCap" ? { capped: true } : {}),
    ...(emptyReadStart !== undefined ? { emptyReadStart } : {}),
    serverFiltered,
    ...(serverFiltered && read.limit !== "zero" ? { filter: read.filter } : {}),
  };
}

function snapshotFilterInputs(
  timeWindow: EvtxTimeWindow,
  filterEventIds: string,
  filterLevels: Set<EvtxLevel>
): FilterSnapshot {
  return {
    timeWindow,
    filterEventIds,
    filterLevels: new Set(filterLevels),
  };
}

function snapshotReadCriteria(requestId: string): FilterSnapshot {
  const { timeWindow, filterEventIds, filterLevels } = useEvtxStore.getState();
  const criteria = snapshotFilterInputs(timeWindow, filterEventIds, filterLevels);
  if (isCurrentRequest(requestId)) activeReadCriteria = criteria;
  return criteria;
}

function rememberClearWait(requestId: string): void {
  const { timeWindow, filterEventIds, filterLevels } = useEvtxStore.getState();
  waitingForClear = { requestId, criteria: snapshotFilterInputs(timeWindow, filterEventIds, filterLevels) };
}

// Publish restored criteria in the same update that ends the read. A fresh edit
// after Stop can still have its own replay pending when the old reply arrives.
function settledCriteria(read: FilterSnapshot, canReplay: boolean): Partial<FilterSnapshot> {
  if (!canReplay) discardQueuedRefresh();
  if (refreshRequested) return {};
  const { timeWindow, filterEventIds, filterLevels } = useEvtxStore.getState();
  return serverFilterKey(timeWindow, filterEventIds, filterLevels) ===
    serverFilterKey(read.timeWindow, read.filterEventIds, read.filterLevels) ? {} : read;
}

export interface EventLogSourceOpenOperation {
  loadGeneration: number;
  finish: () => void;
}

/**
 * Which source the workspace is showing: its mode, machine and paths, or null for no source (a
 * reset, or a file parse that has not finished). The store records it when a load completes
 * (`completedSourceKey`) and the workspace compares it with the current one, so both compute it here.
 */
export function sourceKeyOf(source: {
  sourceMode: EvtxSourceMode;
  remoteMachine: string | null;
  sourcePaths: readonly string[];
}): string | null {
  return source.sourceMode === null
    ? null
    : [source.sourceMode, source.remoteMachine ?? "", ...source.sourcePaths].join("\u0000");
}

/**
 * `scope` kept to the records still in `remaining`, or null when none are. The counts are of
 * references: each reference keeps the candidates that remain, one left with none is not loaded, and
 * only one left with several is ambiguous, so removing one of two candidates of a reference does not
 * make an event "not loaded". A scope without references counts each record that left as one.
 */
function pruneRecordScope(
  scope: EvtxRecordScope | null,
  remaining: readonly EvtxRecord[]
): EvtxRecordScope | null {
  if (scope === null) return null;
  const present = new Set(remaining);
  const kept = [...scope.records].filter((record) => present.has(record));
  if (kept.length === 0) return null;
  if (kept.length === scope.records.size) return scope;
  if (scope.references === undefined) {
    return {
      ...scope,
      records: new Set(kept),
      counts: { ...scope.counts, notLoaded: scope.counts.notLoaded + scope.records.size - kept.length },
    };
  }
  const references = scope.references.map((candidates) =>
    candidates.filter((record) => present.has(record))
  );
  return {
    ...scope,
    records: new Set(kept),
    references,
    counts: {
      ...scope.counts,
      ...countScopeReferences(
        references,
        scope.counts.noUsableIdentity,
        scope.counts.bounded,
        scope.counts.unresolved,
        scope.conflictingOrigins,
      ),
    },
  };
}

interface EvtxState {
  /**
   * The source (`sourceKeyOf`) whose load last completed, set as a load ends and cleared with the
   * source. The workspace shows its full-screen spinner only for a source whose first load has not
   * completed, so a refetch that starts in the same tick as the end of the first load cannot bring
   * the spinner back.
   */
  completedSourceKey: string | null;
  records: EvtxRecord[];
  channels: EvtxChannelInfo[];
  sourceMode: EvtxSourceMode;
  /** Paths currently represented by `records`; used to protect export destinations. */
  sourcePaths: string[];
  /** Remote target used for live queries; credentials stay in the Windows session only. */
  remoteMachine: string | null;
  isLoading: boolean;
  loadingChannel: string | null;
  loadingProgress: number | null;
  loadError: string | null;
  coverageGaps: string[];
  sourceManifest: EventLogSourceManifest | null;
  selectedChannels: Set<string>;
  loadedChannels: Set<string>;
  /**
   * Per loaded live channel, what its current load read (`ChannelReadRecord`), recorded in the same
   * `set()` that commits the load. Live-tail appends never touch it. Reset with `loadedChannels`,
   * and dropped for a channel that is reloaded or cleared. Phase 17a (#849, PR #951) keeps a
   * per-channel issued/replied record; whichever lane lands second unifies the two.
   */
  channelReadThrough: ReadonlyMap<string, ChannelReadRecord>;
  /**
   * Structured parser locations behind `coverageGaps`. The legacy strings remain for live
   * streaming diagnostics, while file recovery gaps retain chunk/record identity here.
   */
  coverageDetails: EvtxCoverageGap[];
  archiveMembers: EvtxArchiveMember[];
  filterLevels: Set<EvtxLevel>;
  filterEventIds: string;
  /** Applying a saved filter or view replaces the draft even when the committed IDs are unchanged. */
  eventIdsDraftReset: number;
  /**
   * The search applied to the records: the last text the search box held that parsed as a field
   * query (spec 8.3: a query that does not parse is not applied). Every view, count, chip and
   * export reads this one.
   */
  filterSearch: string;
  /** The search box's text while it is not applied, else null: the box shows `filterSearch`. */
  filterSearchDraft: string | null;
  /**
   * The quick filter applied, retained across every refetch like the other on-load criteria: the
   * last one edited that `quickFilterApplies`.
   */
  quickFilter: EvtxQuickFilter;
  /** The quick filter as edited while it is not applied, else null: More filters shows `quickFilter`. */
  quickFilterDraft: EvtxQuickFilter | null;
  timeWindow: EvtxTimeWindow;
  /**
   * The transient time range (a brush on the histogram): a span inside the loaded events, applied
   * locally. Never read from the service and never saved. Cleared when a load starts or the source
   * changes; see the subscription below the store.
   */
  timeRange: EvtxTimeRange | null;
  /** Invalidates drafts even when React batches a complete reload into one render. */
  brushRevision: number;
  /**
   * The transient record scope (a finding's or chain's events), held by record object because ids
   * are renumbered on every merge. Cleared with `timeRange`, and pruned when a channel is cleared.
   */
  recordScope: EvtxRecordScope | null;
  /** Which clock event times are shown in. */
  timeZoneMode: EvtxTimeZoneMode;
  columnConfig: EvtxColumnConfig;
  groupBy: EvtxGroupField[];
  collapsedGroups: Set<string>;
  sortField: EvtxSortField;
  sortDirection: EvtxSortDirection;
  selectedRecordId: number | null;
loadGeneration: number;
  tailMode: EvtxLiveMode | null;
  /** The current source's latest tail start completed without an active channel. */
  tailStartFailed: boolean;
  tailRequestId: string | null;
  tailChannels: Set<string>;
  clearingMachines: Map<string | null, Promise<void>>;
  deferredClearError: { channel: string; message: string } | null;
  tailCoverageGaps: EvtxCoverageGap[];
  beginSourceOpen: () => EventLogSourceOpenOperation;
  parseFiles: (paths: string[]) => Promise<void>;
  parseManifest: (manifest: EventLogSourceManifest) => Promise<void>;
  enumerateChannels: () => Promise<void>;
  enumerateLocalChannels: () => Promise<void>;
  enumerateRemoteChannels: (machine: string) => Promise<void>;
  queryChannels: (
    channels: string[],
    maxEvents?: number,
    boundedChannels?: ReadonlySet<string>
  ) => Promise<void>;
  loadSelectedChannels: () => Promise<void>;
  /** A completed refresh returns its generation. Stop, refusal and supersession return null. */
  refreshLoadedChannels: () => Promise<number | null>;
  startLiveTail: () => Promise<EvtxTailStatus[]>;
  stopLiveTail: () => Promise<void>;
  clearChannel: (channel: string, confirmed: boolean) => Promise<EvtxClearStatusResult>;
  setLoadError: (error: string | null) => void;
  setTimeZoneMode: (mode: EvtxTimeZoneMode) => void;
  setSelectedChannels: (channels: Set<string>) => void;
  toggleChannel: (channel: string) => void;
  selectAllChannels: () => void;
  deselectAllChannels: () => void;
  setFilterLevels: (levels: Set<EvtxLevel>) => void;
  toggleFilterLevel: (level: EvtxLevel) => void;
  setFilterEventIds: (eventIds: string) => void;
  showLoadedEventId: (eventId: number) => void;
  setBeforeLoadCriteria: (criteria: EvtxBeforeLoadCriteria) => void;
  /** An edit: applies the text when it parses, and otherwise keeps it as the draft. */
  setFilterSearch: (search: string) => void;
  /** An edit: applies the filter when it can be applied, and otherwise keeps it as the draft. */
  setQuickFilter: (filter: EvtxQuickFilter) => void;
  /**
   * Replaces both on-load criteria, as a saved filter does. A search or quick filter that cannot
   * be applied leaves none applied, rather than the one from before the load.
   */
  setOnLoadCriteria: (criteria: EvtxOnLoadCriteria) => void;
  setTimeWindow: (window: EvtxTimeWindow) => void;
  /**
   * Sets the transient time range, or clears it with null. A reversed pair is put in order. Refused
   * (false) for a range that is not finite or holds no time, and for any range while a load runs:
   * the records are being replaced and the range would meet other ones. Never refetches.
   */
  setTimeRange: (range: EvtxTimeRange | null) => boolean;
  /**
   * Sets the transient record scope, or clears it with null. Refused (false) for a scope with no
   * record still loaded, and while a load runs. Records of the scope that are not loaded are dropped
   * and counted as not loaded. Never refetches.
   */
  setRecordScope: (scope: EvtxRecordScope | null) => boolean;
  /** Clears both transient criteria. */
  clearTransientCriteria: () => void;
  setGroupBy: (fields: EvtxGroupField[]) => void;
  toggleColumnVisible: (id: EvtxColumnId) => void;
  moveColumnBy: (id: EvtxColumnId, direction: -1 | 1) => void;
  resetColumns: () => void;
  toggleGroup: (key: string) => void;
  setSortField: (field: EvtxSortField) => void;
  setSortDirection: (direction: EvtxSortDirection) => void;
  setSelectedRecordId: (id: number | null) => void;
  reset: () => void;
}

function hasUsableChannelData(
  recordCount: number,
  eventCount: number,
  gapCount: number,
  streamIncomplete: boolean,
  cancelled: boolean
): boolean {
  // A cancelled load is a deliberately partial read. Its records are real and stay on screen,
  // but the channel must not count as loaded: the Load button has to stay available for a
  // fresh full read instead of being replaced by a bounded Refresh.
  return (
    !cancelled && !streamIncomplete && (gapCount === 0 || recordCount > 0 || eventCount > 0)
  );
}
function hasStructuredEvtxBasename(value: string, channel: string): boolean {
  const lowerValue = value.toLowerCase();
  const lowerBasename = `${channel}.evtx`.toLowerCase();
  for (let start = 0; start <= lowerValue.length - lowerBasename.length; start++) {
    if (start > 0 && value[start - 1] !== "/" && value[start - 1] !== "\\") continue;
    if (!lowerValue.startsWith(lowerBasename, start)) continue;
    const end = start + lowerBasename.length;
    const suffix = value[end];
    if (suffix === undefined || suffix === ":" || suffix.trim() === "") return true;
  }
  return false;
}

function coverageBelongsToChannel(
  value: string,
  channel: string,
  remoteMachine: string | null
): boolean {
  const source = remoteMachine ? `${remoteMachine}/${channel}` : channel;
  if (value === source || value.startsWith(`${source}:`)) return true;

  // Structured file coverage keeps the source path (for example
  // `/logs/Application.evtx`) rather than the live channel banner. Match only an exact
  // basename, not arbitrary channel substrings such as `App` in `Application.evtx`.
  return hasStructuredEvtxBasename(value, channel);
}

function coverageDetailBelongsToChannel(
  detail: EvtxCoverageGap,
  channel: string,
  remoteMachine: string | null,
): boolean {
  if (remoteMachine !== null || detail.remoteMachine !== undefined || isTailDeliveryLoss(detail)) {
    return matchesLiveCoverageSource(detail, liveCoverageSource(remoteMachine, channel));
  }
  return coverageBelongsToChannel(detail.source, channel, null);
}

// A selected channel can have a read failure reported by another channel's watch.
// Keep that evidence until the request actually retries the affected channel.
function selectedUnreadGaps(state: EvtxState, retried: readonly string[]): EvtxCoverageGap[] {
  const { remoteMachine } = state;
  const unread = new Set(state.selectedChannels);
  for (const channel of retried) unread.delete(channel);
  const sources = new Set([...unread].map((channel) => liveCoverageSource(remoteMachine, channel).source));
  return mergeStructuredCoverageGaps(state.coverageDetails, state.tailCoverageGaps).filter((gap) =>
    !gap.kind.startsWith("tail") &&
    (gap.remoteMachine ?? null) === remoteMachine &&
    sources.has(gap.source) &&
    (gap.unreadChannel === undefined ||
      gap.source === liveCoverageSource(remoteMachine, gap.unreadChannel).source)
  );
}

function mergeSourceCoverage(
  details: EvtxCoverageGap[],
  coverage: readonly EventLogSourceCoverage[] = [],
): EvtxCoverageGap[] {
  if (coverage.length === 0) return details;
  return mergeStructuredCoverageGaps(
    details,
    coverage.map(({ path, kind, reason }) => ({ source: path, kind, reason })),
  );
}

function applyParseResult(
  result: EvtxParseResult,
  sourceMode: EvtxSourceMode,
  sourceCoverage: readonly EventLogSourceCoverage[] = [],
): Partial<EvtxState> {
  const channelNames = new Set(result.channels.map((c) => c.name));
  const coverageMessages = [
    ...sourceCoverageMessages(sourceCoverage),
    ...sourceCoverageMessages(result.coverage ?? []),
  ];
  return {
    records: result.records,
    channels: result.channels,
    sourceMode,
    isLoading: false,
    loadError: null,
    coverageGaps: [
      ...new Set([
        ...result.errorMessages,
        ...coverageMessages,
        ...(result.coverageGaps ?? []).map(formatCoverageGap),
      ]),
    ],
    coverageDetails: mergeSourceCoverage(result.coverageGaps ?? [], result.coverage),
    archiveMembers: result.archiveMembers ?? [],
    selectedChannels: channelNames,
    selectedRecordId: null,
    tailMode: null,
    tailStartFailed: false,
    tailRequestId: null,
    tailChannels: new Set<string>(),
    tailCoverageGaps: [],
  };
}

function clearMachineKey(machine: string | null): string | null {
  return machine === null ? null : remoteHostKey(machine).toLowerCase();
}

export function isEventLogSourceClearing(state: EvtxState): boolean {
  return state.clearingMachines.has(clearMachineKey(state.remoteMachine));
}

export const useEvtxStore = create<EvtxState>()((set, get) => {
  let refreshScheduled = false;
  let pendingSourceOpenGeneration: number | null = null;
  const preserveSourceOpenError = Symbol();

  const supersedePendingLoad = (generation: number) => {
    const state = get();
    if (!state.isLoading || activeLiveQueryRequestId === activeRequestId) {
      set({ loadGeneration: generation });
      return;
    }

    // Retire the old load before notifying subscribers that may start a new one.
    automaticLoad = null;
    discardQueuedRefresh();
    cancelAllPendingStreams();
    activeRequestIds.clear();
    set({
      loadGeneration: generation,
      isLoading: false,
      loadingChannel: null,
      loadingProgress: null,
    });
  };

  const discardSourceOpenRefresh = () => {
    pendingSourceOpenGeneration = null;
    discardQueuedRefresh();
  };

  const refreshBeforeLoad = (attempted?: readonly string[]): void => {
    refreshRequested = true;
    if (attempted) refreshAttempts = attempted;
    if (refreshScheduled) return;
    refreshScheduled = true;
    queueMicrotask(() => {
      refreshScheduled = false;
      if (!refreshRequested) return;
      const state = get();
      if (sourceOpenErrorGeneration !== state.loadGeneration) sourceOpenErrorGeneration = null;
      if (
        state.isLoading ||
        isEventLogSourceClearing(state) ||
        pendingSourceOpenGeneration === state.loadGeneration
      ) return;

      const preserveError = sourceOpenErrorGeneration !== null;
      const attempted = refreshAttempts;
      discardQueuedRefresh();
      if (state.sourceMode !== "live") return;
      const holders = retainedTailChannels(state);
      for (const channel of attempted) holders.add(channel);
      if (holders.size > 0) {
        void store.refreshLoadedChannels(preserveError ? preserveSourceOpenError : undefined, [...holders]);
      }
    });
  };

  const deferRefreshForSourceOpen = (generation: number, attempted?: readonly string[]): void => {
    // Expansion may have failed and finished before the subscriber returned.
    if (pendingSourceOpenGeneration !== generation) sourceOpenErrorGeneration = generation;
    refreshBeforeLoad(attempted);
  };

  const currentServerFilterKey = () => {
    const { timeWindow, filterEventIds, filterLevels } = get();
    return serverFilterKey(timeWindow, filterEventIds, filterLevels);
  };
  // Refetches only when the setter changed the request the service would receive.
  const refreshIfServerFilterChanged = (before: string) => {
    if (currentServerFilterKey() !== before) refreshBeforeLoad();
  };

  const store = ({
  records: [],
  remoteMachine: null,
  clearingMachines: new Map<string | null, Promise<void>>(),
  deferredClearError: null,
  channels: [],
  completedSourceKey: null,
  sourceMode: null,
  sourcePaths: [],
  isLoading: false,
  loadError: null,
  loadingChannel: null,
  loadingProgress: null,
  loadGeneration: 0,
  coverageGaps: [],
  coverageDetails: [],
  archiveMembers: [],
  sourceManifest: null,
  selectedChannels: new Set<string>(),
  loadedChannels: new Set<string>(),
  channelReadThrough: new Map<string, ChannelReadRecord>(),
  filterLevels: new Set<EvtxLevel>(EVTX_LEVELS),
  filterEventIds: "",
  eventIdsDraftReset: 0,
  filterSearch: "",
  filterSearchDraft: null,
  quickFilter: { ...DEFAULT_QUICK_FILTER },
  quickFilterDraft: null,
  timeZoneMode: "local" as EvtxTimeZoneMode,
  timeWindow: "24h",
  timeRange: null,
  brushRevision: 0,
  recordScope: null,
  columnConfig: defaultColumnConfig(),
  groupBy: [],
  collapsedGroups: new Set<string>(),
  sortField: "time",
  sortDirection: "asc",
  selectedRecordId: null,
  tailMode: null,
  tailStartFailed: false,
  tailRequestId: null,
  tailChannels: new Set<string>(),
  tailCoverageGaps: [],
  beginSourceOpen: () => {
    const generation = get().loadGeneration + 1;
    pendingSourceOpenGeneration = generation;
    supersedePendingLoad(generation);
    return {
      loadGeneration: generation,
      finish: () => {
        if (pendingSourceOpenGeneration !== generation) return;
        pendingSourceOpenGeneration = null;
        if (generation !== get().loadGeneration || !refreshRequested) return;
        // A successful parse advances the generation before its source open finishes.
        sourceOpenErrorGeneration = generation;
        refreshBeforeLoad();
      },
    };
  },
  parseFiles: async (paths) => {
    const previousTimeWindow = get().timeWindow;
    const generation = get().loadGeneration + 1;
    const requestId = beginRequest();
    if (requestId === null) return;
    preservedSelectedRecordKey = null;
    invalidateAllStreamedRecords(requestId);
    discardQueuedRefresh();
    set({
      loadGeneration: generation,
      records: [],
      channels: [],
      sourceMode: null,
      sourcePaths: [],
      remoteMachine: null,
      loadedChannels: new Set<string>(),
      channelReadThrough: new Map<string, ChannelReadRecord>(),
      selectedRecordId: null,
      coverageGaps: [],
      coverageDetails: [],
      archiveMembers: [],
      sourceManifest: null,
      tailMode: null,
      tailRequestId: null,
      tailChannels: new Set<string>(),
      tailCoverageGaps: [],
      timeWindow: "all",
      isLoading: true,
      loadError: null,
    });
    try {
      const result = await invoke<EvtxParseResult>("evtx_parse_files", { paths });
      if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
      const checked = assertParseResultShape(result);
      set({
        ...applyParseResult(
          {
            ...result,
            errorMessages: checked.errorMessages,
            coverageGaps: checked.coverageGaps,
            coverage: checked.coverage,
            archiveMembers: checked.archiveMembers,
          },
          "files",
        ),
        sourcePaths: [...paths],
        loadGeneration: generation,
      });
    } catch (error) {
      if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
      const message = error instanceof Error ? error.message : String(error);
      set({
        isLoading: false,
        loadError: message,
        sourceManifest: null,
        coverageDetails: [],
        timeWindow: previousTimeWindow,
      });
      throw error;
    }
  },

  parseManifest: async (manifest) => {
    const previousTimeWindow = get().timeWindow;
    const generation = get().loadGeneration + 1;
    const requestId = beginRequest();
    if (requestId === null) return;
    preservedSelectedRecordKey = null;
    invalidateAllStreamedRecords(requestId);
    discardQueuedRefresh();
    set({
      loadGeneration: generation,
      records: [],
      channels: [],
      sourceMode: null,
      sourcePaths: manifest.entries.map((entry) => entry.path),
      remoteMachine: null,
      loadedChannels: new Set<string>(),
      channelReadThrough: new Map<string, ChannelReadRecord>(),
      selectedRecordId: null,
      coverageGaps: [],
      coverageDetails: [],
      archiveMembers: [],
      sourceManifest: manifest,
      tailMode: null,
      tailRequestId: null,
      tailChannels: new Set<string>(),
      tailCoverageGaps: [],
      timeWindow: "all",
      isLoading: true,
      loadError: null,
    });
    try {
      const result = await invoke<EvtxParseResult>("evtx_parse_manifest", { manifest });
      if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
      const checked = assertParseResultShape(result);
      set({
        ...applyParseResult(
          {
            ...result,
            errorMessages: checked.errorMessages,
            coverageGaps: checked.coverageGaps,
            coverage: checked.coverage,
            archiveMembers: checked.archiveMembers,
          },
          "files",
          manifest.coverage,
        ),
        sourceManifest: manifest,
        loadGeneration: generation,
      });
    } catch (error) {
      if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
      const message = error instanceof Error ? error.message : String(error);
      set({
        isLoading: false,
        loadError: message,
        sourceManifest: manifest,
        coverageGaps: sourceCoverageMessages(manifest.coverage),
        timeWindow: previousTimeWindow,
      });
      throw error;
    }
  },

  enumerateChannels: async () => {
    // One automatic load per scope. A remount used to start a second scan of every channel while
    // the first was still reading, which stacked three concurrent Security scans on the machine
    // this was measured on. A caller whose scope differs, another machine or criteria the running
    // scan is not reading with, starts its own: the load already running answers the wrong request.
    const scope = automaticLoadScope();
    const running = automaticLoad;
    // A load whose request a newer one has already superseded is not worth joining: every write it
    // makes is rejected as stale, so a caller that joined it would wait for a load that publishes
    // nothing.
    if (running?.scope === scope && isCurrentRequest(running.requestId)) return running.promise;

    const requestId = beginRequest();
    if (requestId === null) return;
    const run = (async () => {
      const generation = get().loadGeneration + 1;
      const remoteMachine = get().remoteMachine;
      // A pending Clear can reach this source through a different remote name.
      const clears = get().clearingMachines;
      const pendingClear = clears.size > 0 ? Promise.all(clears.values()) : undefined;
      if (pendingClear) rememberClearWait(requestId);
      captureSelectedRecord(get().records, get().selectedRecordId);
      invalidateAllStreamedRecords(requestId);
      set({
        loadGeneration: generation,
        isLoading: true,
        loadError: null,
        sourceManifest: null,
        coverageDetails: [],
        archiveMembers: [],
        timeWindow:
          get().sourceMode === null && get().timeWindow === "all" ? "24h" : get().timeWindow,
      });
      const filterSnapshot = snapshotReadCriteria(requestId);
      const serverFiltered = readIsServerFiltered(filterSnapshot);
      try {
        if (pendingClear) {
          await pendingClear;
          if (waitingForClear?.requestId === requestId) waitingForClear = null;
          if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
        }
        const channels = remoteMachine
          ? await invoke<EvtxChannelInfo[]>("evtx_enumerate_remote_channels", {
              machine: remoteMachine,
            })
          : await invoke<EvtxChannelInfo[]>("evtx_enumerate_channels");
        if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;

        // Step 2: Auto-query the core Windows Logs channels immediately
        const coreChannels = ["Application", "System", "Security", "Setup"];
        // A switched-off core channel is not acquired: the service refuses it, and every refusal was
        // reported as a coverage gap even though there was nothing in the channel to read. An unknown
        // one still is.
        const availableCore = coreChannels.filter((c) => {
          const info = channels.find((ch) => ch.name === c);
          return info !== undefined && channelCanHoldEvents(info);
        });
        let updatedChannels = channels;
        let loadError: string | null = null;
        const emptyRemoteGaps: EvtxCoverageGap[] = remoteMachine && channels.length === 0
          ? [{ source: remoteMachine, remoteMachine, kind: "empty", reason: "remote source is empty (no channels available)" }]
          : [];

        // Show channels immediately, then load events in parallel
        const selectedNames = new Set(availableCore);
        captureSelectedRecord(get().records, get().selectedRecordId);
        set({
          channels: updatedChannels,
          sourceMode: "live",
          sourcePaths: [],
          remoteMachine,
          sourceManifest: null,
          isLoading: true,
          loadError: null,
          coverageGaps: emptyRemoteGaps.map(formatCoverageGap),
          coverageDetails: emptyRemoteGaps,
          archiveMembers: [],
          selectedChannels: selectedNames,
          loadedChannels: new Set<string>(),
          channelReadThrough: new Map<string, ChannelReadRecord>(),
          records: [],
          selectedRecordId: null,
        });
        if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
        activeLiveQueryRequestId = requestId;
        // Live query records arrive through the batch event. This path invokes the backend directly
        // rather than through queryChannels, so it must drain the same stream before merging.
        const mergeResult = (
          ch: string,
          reconciliation: StreamReconciliation,
          read: LoadedChannelRead | null
        ) => {
          if (!isCurrentRequest(requestId)) return;
          const state = get();
          const { checked, result, records, gaps } = reconciliation;
          const merged = mergeRecordsPreservingSelection(
            state.records,
            state.selectedRecordId,
            records,
            { preserveMissingSelection: true }
          );

          const countMap = new Map(result.channels.map((c) => [c.name, c.eventCount]));
          const newChannels = state.channels.map((c) => ({
            ...c,
            eventCount: countMap.get(c.name) ?? c.eventCount,
          }));
          const newLoaded = new Set(state.loadedChannels);
          const channelHasUsableData = hasUsableChannelData(
            records.length,
            result.channels.find((c) => c.name === ch)?.eventCount ?? 0,
            gaps.length,
            reconciliation.missingSequences.length > 0 || reconciliation.recordShortfall,
            checked.coverageGaps.some((gap) => gap.kind === "cancelled")
          );
          const readThrough = new Map(state.channelReadThrough);
          readThrough.delete(ch);
          if (channelHasUsableData && read !== null) {
            newLoaded.add(ch);
            channelReadEpochs.set(ch, read);
            const stamp = channelReadRecord(ch, read, records, result.channels, serverFiltered);
            if (stamp !== undefined) readThrough.set(ch, stamp);
          } else {
            newLoaded.delete(ch);
          }

          set({
            ...merged,
            channels: newChannels,
            loadedChannels: newLoaded,
            channelReadThrough: readThrough,
            // Channels load one at a time and each may report its own gaps, so they accumulate
            // rather than replace. Deduplicated because re-querying a channel would otherwise
            // repeat the same line.
            coverageGaps: mergeCoverageGaps(state.coverageGaps, gaps),
            coverageDetails: mergeStructuredCoverageGaps(
              state.coverageDetails,
              checked.coverageGaps
            ),
          });
        };
        // Bounded like the bulk paths are: the automatic selection is the four core channels today,
        // and routing it through the same pool keeps a longer list from fanning out at the service
        // all at once. Each channel is still merged the moment it lands.
        await mapWithConcurrency(
          availableCore,
          MAX_CONCURRENT_CHANNEL_QUERIES,
          async (ch) => {
            if (!isCurrentRequest(requestId)) return;
            const context = remoteMachine ? `${remoteMachine}/${ch}` : ch;
            resetStreamedRecords([ch], requestId);
            try {
              const { result, read } = await invokeEventQuery(
                requestId,
                remoteMachine,
                ch,
                hasInvalidEventIdFilter(filterSnapshot.filterEventIds) ? 0 : AUTO_LOAD_MAX_EVENTS,
                buildServerFilter(
                  filterSnapshot.timeWindow,
                  filterSnapshot.filterEventIds,
                  filterSnapshot.filterLevels
                )
              );
              observeStreamReply(ch, requestId, { kind: "success" });
              if (!isCurrentRequest(requestId)) return;
              await waitForStreamReconciliation(ch, requestId);
              if (!isCurrentRequest(requestId)) return;
              const reconciliation = reconcileStreamedResult(
                ch,
                requestId,
                result,
                liveCoverageSource(remoteMachine, ch),
                read,
                "automatic"
              );
              if (!isCurrentRequest(requestId)) return;
              mergeResult(ch, reconciliation, read);
              acknowledgeStreamedRecords(ch, requestId);
            } catch (e) {
              if (!isCurrentRequest(requestId)) return;
              const msg = e instanceof Error ? e.message : String(e);
              observeStreamReply(ch, requestId, { kind: "error", message: msg });
              await waitForStreamReconciliation(ch, requestId);
              if (!isCurrentRequest(requestId)) return;
              console.warn(`[evtx] Failed to query ${context}: ${msg}`);
              if (!loadError) loadError = `${context}: ${msg}`;
              drainStreamedRecords(ch, requestId);
              acknowledgeStreamedRecords(ch, requestId);
              const gap = liveQueryFailure(remoteMachine, ch, msg);
              set((s) => ({
                coverageGaps: mergeCoverageGaps(s.coverageGaps, [formatCoverageGap(gap)]),
                coverageDetails: mergeStructuredCoverageGaps(s.coverageDetails, [gap]),
              }));
            }
          }
        );
        const stopped = liveQueryStop && await liveQueryStop;
        if (!isCurrentRequest(requestId)) return;
        preservedSelectedRecordKey = null;
        const finalState = get();
        const cancelled = finalState.coverageDetails.some((gap) => gap.kind === "cancelled");
        if (!stopped && cancelled) discardQueuedRefresh();
        const remoteQueryFailed =
          remoteMachine !== null &&
          (availableCore.length === 0
            ? channels.length === 0
            : finalState.loadedChannels.size === 0 &&
              finalState.coverageGaps.length > 0 &&
              !cancelled &&
              !finalState.coverageDetails.some((gap) => gap.unreadChannel !== undefined));
        activeLiveQueryRequestId = null;
        set({
          ...settledCriteria(filterSnapshot, !remoteQueryFailed),
          sourceMode: remoteQueryFailed ? null : "live",
          isLoading: false,
          loadingChannel: null,
          loadingProgress: null,
          loadError: finalState.loadError ?? loadError,
        });
        if (isCurrentRequest(requestId) && refreshRequested) {
          refreshBeforeLoad(availableCore);
        }
      } catch (error) {
        if (!isCurrentRequest(requestId)) return;
        if (activeLiveQueryRequestId !== requestId && get().loadGeneration !== generation) return;
        preservedSelectedRecordKey = null;
        activeLiveQueryRequestId = null;
        let kind: EvtxCoverageGap["kind"] = "record";
        let message: string;
        if (
          remoteMachine &&
          typeof error === "object" && error !== null &&
          "kind" in error && (error.kind === "accessDenied" || error.kind === "record") &&
          "reason" in error && typeof error.reason === "string"
        ) {
          kind = error.kind;
          message = error.reason;
        } else {
          message = error instanceof Error ? error.message : String(error);
        }
        const remoteGaps: EvtxCoverageGap[] = remoteMachine
          ? [{ source: remoteMachine, remoteMachine, kind, reason: message }]
          : [];
        set((state) => ({
          ...settledCriteria(filterSnapshot, false),
          isLoading: false,
          loadError: state.loadError ?? message,
          coverageGaps: mergeCoverageGaps(state.coverageGaps, remoteGaps.map(formatCoverageGap)),
          coverageDetails: mergeStructuredCoverageGaps(state.coverageDetails, remoteGaps),
        }));
      }
    })();
    // Cleared however the load ends, including an unexpected throw, so one failed load cannot leave
    // every later mount waiting on a load that is no longer running.
    const promise = run.finally(() => {
      if (automaticLoad?.promise === promise) automaticLoad = null;
    });
    automaticLoad = { scope, requestId, promise };
    return promise;
  },

  enumerateLocalChannels: async () => {
    discardSourceOpenRefresh();
    const generation = get().loadGeneration;
    const requestId = activeRequestId;
    set({
      remoteMachine: null,
      channels: [],
      records: [],
      sourceMode: null,
      sourceManifest: null,
      coverageGaps: [],
      coverageDetails: [],
      archiveMembers: [],
      selectedChannels: new Set<string>(),
      loadedChannels: new Set<string>(),
      channelReadThrough: new Map<string, ChannelReadRecord>(),
      selectedRecordId: null,
    });
    if (get().loadGeneration !== generation || !isCurrentRequest(requestId)) return;
    await get().enumerateChannels();
  },
  enumerateRemoteChannels: async (machine) => {
    discardSourceOpenRefresh();
    const generation = get().loadGeneration + 1;
    supersedePendingLoad(generation);
    if (get().loadGeneration !== generation) return;
    const requestId = beginRequest();
    if (requestId === null || get().loadGeneration !== generation) return;
    set({
      remoteMachine: null,
      channels: [],
      records: [],
      sourceMode: null,
      sourceManifest: null,
      coverageGaps: [],
      coverageDetails: [],
      archiveMembers: [],
      selectedChannels: new Set<string>(),
      loadedChannels: new Set<string>(),
      channelReadThrough: new Map<string, ChannelReadRecord>(),
      selectedRecordId: null,
      isLoading: false,
      loadError: null,
    });
    if (get().loadGeneration !== generation || !isCurrentRequest(requestId)) return;
    const normalized = normalizeRemoteEventLogMachine(machine);
    if (normalized === null) {
      set({
        isLoading: false,
        loadError: "Enter a valid remote computer name.",
      });
      return;
    }
    set({
      remoteMachine: normalized,
      channels: [],
      records: [],
      sourceMode: null,
      sourceManifest: null,
      coverageGaps: [],
      coverageDetails: [],
      archiveMembers: [],
      selectedChannels: new Set<string>(),
      loadedChannels: new Set<string>(),
      channelReadThrough: new Map<string, ChannelReadRecord>(),
      selectedRecordId: null,
      loadError: null,
    });
    if (get().loadGeneration !== generation || !isCurrentRequest(requestId)) return;
    await get().enumerateChannels();
  },

  queryChannels: async (channels, maxEvents, boundedChannels) => {
    const retriedChannels = new Set(channels);
    const generation = get().loadGeneration + 1;
    const requestId = beginRequest(
      "liveQuery",
      boundedChannels === undefined ? undefined : (opened) => deferRefreshForSourceOpen(opened, channels)
    );
    if (requestId === null) return;
    const remoteMachine = get().remoteMachine;
    const clears = get().clearingMachines;
    const pendingClear = clears.size > 0 ? Promise.all(clears.values()) : undefined;
    if (pendingClear) rememberClearWait(requestId);
    captureSelectedRecord(get().records, get().selectedRecordId);
    set((state) => ({
      channelReadThrough: new Map(
        [...state.channelReadThrough].filter(([channel]) => !channels.includes(channel))
      ),
      isLoading: true,
      loadError: null,
      // Prior gaps remain evidence about the retained rows. Read status belongs to the new attempt.
      coverageDetails: get().coverageDetails.map((gap) => {
        const { unreadChannel, ...detail } = gap;
        return unreadChannel !== undefined && retriedChannels.has(unreadChannel) ? detail : gap;
      }),
      sourceManifest: null,
      archiveMembers: [],
      selectedRecordId: null,
      loadGeneration: generation,
      tailMode: null,
      tailRequestId: null,
      tailChannels: new Set<string>(),
    }));
    if (!isCurrentRequest(requestId)) return;
    if (pendingClear) {
      await pendingClear;
      if (waitingForClear?.requestId === requestId) waitingForClear = null;
    }
    if (!isCurrentRequest(requestId)) return;
    // Streamed rows may appear before this query commits. Keep the previous
    // watch's delivery history for channels that already have retained rows.
    const channelsWithPriorRows = new Set<string>();
    for (const { channel } of get().records) channelsWithPriorRows.add(channel);
    const filterSnapshot = snapshotReadCriteria(requestId);
    const serverFiltered = readIsServerFiltered(filterSnapshot);
    // One request per channel rather than one request for all of them. The backend collects a
    // whole request's records into a single vector before replying, so asking for forty channels
    // at once held every event of every channel in memory twice, once per channel and once in the
    // combined vector, before anything reached the screen.
    //
    // It also isolates failure. A single request fails as a whole, so one unreadable channel threw
    // away the results of every channel queried alongside it and left the view empty.
    let loadError: string | null = null;
    // Anything left over from an earlier attempt at these channels is dropped, so a retry cannot
    // count a previous run's batches towards this one.
    invalidateAllStreamedRecords(requestId);
    for (const channel of channels) resetStreamedRecords([channel], requestId);

    const results = await mapWithConcurrency(
      channels,
      MAX_CONCURRENT_CHANNEL_QUERIES,
      async (ch) => {
        try {
          const { result, read } = await invokeEventQuery(
            requestId,
            remoteMachine,
            ch,
            hasInvalidEventIdFilter(filterSnapshot.filterEventIds)
              ? 0
              : boundedChannels?.has(ch) ? AUTO_LOAD_MAX_EVENTS : maxEvents ?? null,
            buildServerFilter(
              filterSnapshot.timeWindow,
              filterSnapshot.filterEventIds,
              filterSnapshot.filterLevels
            )
          );
          observeStreamReply(ch, requestId, { kind: "success" });
          return { channel: ch, result, error: null as string | null, read };
        } catch (e) {
          const message = e instanceof Error ? e.message : String(e);
          observeStreamReply(ch, requestId, { kind: "error", message });
          const context = remoteMachine ? `${remoteMachine}/${ch}` : ch;
          console.warn(`[evtx] Failed to query ${context}: ${message}`);
          if (!loadError) loadError = `${context}: ${message}`;
          return { channel: ch, result: null, error: message, read: null };
        }
      }
    );
    if (!isCurrentRequest(requestId)) return;
    const recordsToMerge: EvtxRecord[] = [];
    const eventCounts = new Map<string, number>();
    const processedChannels = new Set<string>();
    const channelUsability = new Map<string, boolean>();
    const channelReads = new Map<string, LoadedChannelRead>();
    const readRecords = new Map<string, ChannelReadRecord>();
    const reportedGaps: string[] = [];
    const reportedDetails: EvtxCoverageGap[] = [];
    for (const { channel, result, error, read } of results) {
      if (!isCurrentRequest(requestId)) return;
      try {
        if (!result) {
          await waitForStreamReconciliation(channel, requestId);
          if (!isCurrentRequest(requestId)) return;
          appendRecords(recordsToMerge, drainStreamedRecords(channel, requestId).records);
          acknowledgeStreamedRecords(channel, requestId);
          const gap = liveQueryFailure(remoteMachine, channel, error ?? "unknown error");
          reportedGaps.push(formatCoverageGap(gap));
          reportedDetails.push(gap);
          continue;
        }
        await waitForStreamReconciliation(channel, requestId);
        if (!isCurrentRequest(requestId)) return;
        const reconciliation = reconcileStreamedResult(
          channel,
          requestId,
          result,
          liveCoverageSource(remoteMachine, channel),
          read,
          boundedChannels?.has(channel) ? "automatic" : "manual"
        );
        if (!isCurrentRequest(requestId)) return;
        const { checked, records } = reconciliation;
        appendRecords(recordsToMerge, records);
        for (const resultChannel of result.channels) {
          eventCounts.set(resultChannel.name, resultChannel.eventCount);
        }
        // Cancelled reads cannot replace earlier evidence for retained rows.
        if (!checked.coverageGaps.some((gap) => gap.kind === "cancelled")) processedChannels.add(channel);
        reportedGaps.push(...reconciliation.gaps);
        reportedDetails.push(...checked.coverageGaps);
        const channelHasUsableData = hasUsableChannelData(
          records.length,
          result.channels.find((c) => c.name === channel)?.eventCount ?? 0,
          reconciliation.gaps.length,
          reconciliation.missingSequences.length > 0 || reconciliation.recordShortfall,
          checked.coverageGaps.some((gap) => gap.kind === "cancelled")
        );
        channelUsability.set(channel, channelHasUsableData);
        if (channelHasUsableData && read !== null) {
          channelReads.set(channel, read);
          const stamp = channelReadRecord(channel, read, records, result.channels, serverFiltered);
          if (stamp !== undefined) readRecords.set(channel, stamp);
        }
        acknowledgeStreamedRecords(channel, requestId);
      } catch (processingError) {
        if (!isCurrentRequest(requestId)) return;
        appendRecords(recordsToMerge, drainStreamedRecords(channel, requestId).records);
        acknowledgeStreamedRecords(channel, requestId);
        const message =
          processingError instanceof Error ? processingError.message : String(processingError);
        const context = remoteMachine ? `${remoteMachine}/${channel}` : channel;
        console.warn(`[evtx] Failed to process ${context}: ${message}`);
        if (!loadError) loadError = `${context}: ${message}`;
        const gap = liveQueryFailure(remoteMachine, channel, message);
        reportedGaps.push(formatCoverageGap(gap));
        reportedDetails.push(gap);
      }
    }

    // Commit all channel outcomes together. Hundreds of synchronous store publications made React
    // repeatedly restart its external-store subscribers and eventually trip its maximum-update
    // guard when "All channels" was used.
    // A successful Stop already retired the edits queued at acknowledgement.
    const stopped = liveQueryStop && await liveQueryStop;
    if (!isCurrentRequest(requestId)) return;
    if (!stopped && reportedDetails.some((gap) => gap.kind === "cancelled")) discardQueuedRefresh();
    if ([...channelUsability.values()].includes(false)) {
      for (const { channel } of get().records) {
        if (channelUsability.get(channel) === false) processedChannels.delete(channel);
      }
    }
    const processedChannelNames = [...processedChannels];
    const retiredTailChannels = new Set(processedChannelNames.filter((channel) => !channelsWithPriorRows.has(channel)));
    const retiredTailSources = [...retiredTailChannels].map((channel) => liveCoverageSource(remoteMachine, channel));
    const keepTailCoverage = (gap: EvtxCoverageGap) =>
      gap.kind === "tailStop" || !retiredTailSources.some((source) => matchesLiveCoverageSource(gap, source));
    discardRetiringTailCoverage(retiredTailChannels);
    clearVisibleRequestPublication(requestId);
    activeLiveQueryRequestId = null;
    for (const [channel, read] of channelReads) channelReadEpochs.set(channel, read);
    set((state) => {
      const merged = mergeRecordsPreservingSelection(
        state.records,
        state.selectedRecordId,
        recordsToMerge
      );
      const loadedChannels = new Set(state.loadedChannels);
      const channelReadThrough = new Map(state.channelReadThrough);
      for (const [channel, usable] of channelUsability) {
        const readRecord = readRecords.get(channel);
        if (usable) loadedChannels.add(channel);
        else loadedChannels.delete(channel);
        if (usable && readRecord !== undefined) channelReadThrough.set(channel, readRecord);
        else channelReadThrough.delete(channel);
      }
      return {
        ...merged,
        channelReadThrough,
        channels: state.channels.map((channel) => ({
          ...channel,
          eventCount: eventCounts.get(channel.name) ?? channel.eventCount,
        })),
        loadedChannels,
        coverageGaps: mergeCoverageGaps(
          reportedGaps,
          state.coverageGaps.filter(
            (gap) =>
              !processedChannelNames.some((channel) =>
                coverageBelongsToChannel(gap, channel, remoteMachine)
              )
          )
        ),
        // The channel pane shows three distinct reasons. Give this attempt priority over retained history.
        coverageDetails: mergeStructuredCoverageGaps([], [
          ...reportedDetails,
          ...state.coverageDetails.filter(
            (detail) => isTailDeliveryLoss(detail)
              ? keepTailCoverage(detail)
              : !processedChannelNames.some((channel) =>
                  coverageDetailBelongsToChannel(detail, channel, remoteMachine)
                )
          ),
        ]),
        tailCoverageGaps: state.tailCoverageGaps.filter(keepTailCoverage),
        ...settledCriteria(filterSnapshot, state.sourceMode === "live"),
        isLoading: false,
        loadError: state.loadError ?? loadError,
      };
    });
    if (!isCurrentRequest(requestId)) return;
    if (refreshRequested && get().loadGeneration !== generation) {
      refreshBeforeLoad(channels);
      return;
    }
    if (refreshRequested && get().sourceMode === "live") {
      discardQueuedRefresh();
      const state = get();
      const replay = new Set([...channels, ...state.loadedChannels]);
      const bounded = new Set(boundedChannels);
      // A partial channel can still have visible records after a stopped read.
      // Keep its bound on later replays even after it becomes loaded.
      for (const { channel } of state.records) {
        if (!replay.has(channel)) {
          replay.add(channel);
          bounded.add(channel);
        }
      }
      const refreshChannels = [...replay];
      const retainedGaps = selectedUnreadGaps(state, refreshChannels);
      set({
        records: [],
        loadedChannels: new Set<string>(),
        channelReadThrough: new Map<string, ChannelReadRecord>(),
        sourceManifest: null,
        coverageGaps: mergeCoverageGaps(
          state.coverageGaps.filter((gap) => !refreshChannels.some((channel) =>
            coverageBelongsToChannel(gap, channel, state.remoteMachine)
          )),
          retainedGaps.map(formatCoverageGap)
        ),
        coverageDetails: mergeStructuredCoverageGaps(
          state.coverageDetails.filter((detail) => !refreshChannels.some((channel) =>
            coverageDetailBelongsToChannel(detail, channel, state.remoteMachine)
          )),
          retainedGaps
        ),
        tailCoverageGaps: state.tailCoverageGaps.filter((gap) => gap.kind === "tailStop"),
      });
      if (!isCurrentRequest(requestId)) return;
      if (get().loadGeneration !== generation) {
        deferRefreshForSourceOpen(get().loadGeneration, refreshChannels);
        return;
      }
      void get().queryChannels(refreshChannels, maxEvents, bounded);
    } else {
      discardQueuedRefresh();
    }
  },
  loadSelectedChannels: async () => {
    const state = get();
    if (state.sourceMode === "live" && isEventLogSourceClearing(state)) return;
    const unloaded = [...eligibleSelectedChannels(state)].filter(
      (channel) => !state.loadedChannels.has(channel)
    );
    if (unloaded.length === 0) return;
    await get().queryChannels(unloaded);
  },
  refreshLoadedChannels: async (
    mode?: typeof preserveSourceOpenError,
    channels?: string[]
  ): Promise<number | null> => {
    const state = get();
    if (pendingSourceOpenGeneration === state.loadGeneration) {
      refreshBeforeLoad();
      return null;
    }
    if (state.sourceMode === "live" && isEventLogSourceClearing(state)) return null;
    const loaded = channels ?? [...state.loadedChannels];
    if (loaded.length === 0) return null;
    const requestId = beginRequest("liveQuery", (opened) => deferRefreshForSourceOpen(opened, loaded));
    if (requestId === null) return null;
    const current = get();
    // A subscriber can start Clear while beginRequest publishes the tail reset.
    if (state.sourceMode === "live" && isEventLogSourceClearing(current)) {
      activeLiveQueryRequestId = null;
      refreshRequested = true;
      if (mode === preserveSourceOpenError) sourceOpenErrorGeneration = state.loadGeneration;
      return null;
    }
    const generation = state.loadGeneration + 1;
    const remoteMachine = state.remoteMachine;
    captureSelectedRecord(get().records, get().selectedRecordId);
    invalidateAllStreamedRecords(requestId);
    const retainedGaps = selectedUnreadGaps(current, loaded);
    retiringTailCoverage.clear();
    latestTailReads.clear();
    set({
      records: [],
      loadedChannels: new Set<string>(),
      channelReadThrough: new Map<string, ChannelReadRecord>(),
      selectedRecordId: null,
      sourceManifest: null,
      loadGeneration: generation,
      isLoading: true,
      loadError: mode === preserveSourceOpenError ? state.loadError : null,
      coverageGaps: retainedGaps.map(formatCoverageGap),
      coverageDetails: retainedGaps,
      tailCoverageGaps: current.tailCoverageGaps.filter((gap) => gap.kind === "tailStop"),
      archiveMembers: [],
    });
    if (!isCurrentRequest(requestId)) return null;
    const filterSnapshot = snapshotReadCriteria(requestId);
    const serverFiltered = readIsServerFiltered(filterSnapshot);
    for (const channel of loaded) resetStreamedRecords([channel], requestId);
    // Refresh invokes the streaming command directly, so drain its batch before merging the
    // command reply (which intentionally carries only records not emitted in batches). Channel
    // completion metadata is published once after every worker settles; publishing it once per
    // channel can synchronously restart hundreds of React external-store subscribers.
    const results = await mapWithConcurrency(
      loaded,
      MAX_CONCURRENT_CHANNEL_QUERIES,
      async (channel) => {
        if (!isCurrentRequest(requestId)) {
          return { channel, result: null, error: null, stale: true, read: null };
        }
        try {
          const { result, read } = await invokeEventQuery(
            requestId,
            remoteMachine,
            channel,
            hasInvalidEventIdFilter(filterSnapshot.filterEventIds) ? 0 : AUTO_LOAD_MAX_EVENTS,
            buildServerFilter(
              filterSnapshot.timeWindow,
              filterSnapshot.filterEventIds,
              filterSnapshot.filterLevels
            )
          );
          observeStreamReply(channel, requestId, { kind: "success" });
          return { channel, result, error: null, stale: false, read };
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          observeStreamReply(channel, requestId, { kind: "error", message });
          return { channel, result: null, error: message, stale: false, read: null };
        }
      }
    );
    if (!isCurrentRequest(requestId)) return null;
    const recordsToMerge: EvtxRecord[] = [];
    const eventCounts = new Map<string, number>();
    const channelUsability = new Map<string, boolean>();
    const channelReads = new Map<string, LoadedChannelRead>();
    const channelReadThrough = new Map<string, ChannelReadRecord>();
    const reportedGaps: string[] = [];
    const reportedDetails: EvtxCoverageGap[] = [];
    let loadError: string | null = null;

    for (const { channel, result, error, stale, read } of results) {
      if (stale || !isCurrentRequest(requestId)) return null;
      const context = remoteMachine ? `${remoteMachine}/${channel}` : channel;
      try {
        if (!result) {
          await waitForStreamReconciliation(channel, requestId);
          if (!isCurrentRequest(requestId)) return null;
          appendRecords(recordsToMerge, drainStreamedRecords(channel, requestId).records);
          acknowledgeStreamedRecords(channel, requestId);
          const message = error ?? "unknown error";
          console.warn(`[evtx] Refresh failed for ${context}: ${message}`);
          loadError ??= `${context}: ${message}`;
          const gap = liveQueryFailure(remoteMachine, channel, message);
          reportedGaps.push(formatCoverageGap(gap));
          reportedDetails.push(gap);
          channelUsability.set(channel, false);
          continue;
        }

        await waitForStreamReconciliation(channel, requestId);
        if (!isCurrentRequest(requestId)) return null;
        const reconciliation = reconcileStreamedResult(
          channel,
          requestId,
          result,
          liveCoverageSource(remoteMachine, channel),
          read,
          "automatic"
        );
        if (!isCurrentRequest(requestId)) return null;
        const { checked, records } = reconciliation;
        appendRecords(recordsToMerge, records);
        for (const resultChannel of result.channels) {
          eventCounts.set(resultChannel.name, resultChannel.eventCount);
        }
        reportedGaps.push(...reconciliation.gaps);
        reportedDetails.push(...checked.coverageGaps);
        const usable = hasUsableChannelData(
          records.length,
          result.channels.find((candidate) => candidate.name === channel)?.eventCount ?? 0,
          reconciliation.gaps.length,
          reconciliation.missingSequences.length > 0 || reconciliation.recordShortfall,
          checked.coverageGaps.some((gap) => gap.kind === "cancelled")
        );
        channelUsability.set(channel, usable);
        if (usable && read !== null) {
          channelReads.set(channel, read);
          const stamp = channelReadRecord(channel, read, records, result.channels, serverFiltered);
          if (stamp !== undefined) channelReadThrough.set(channel, stamp);
        }
        acknowledgeStreamedRecords(channel, requestId);
      } catch (processingError) {
        if (!isCurrentRequest(requestId)) return null;
        appendRecords(recordsToMerge, drainStreamedRecords(channel, requestId).records);
        acknowledgeStreamedRecords(channel, requestId);
        const message =
          processingError instanceof Error ? processingError.message : String(processingError);
        console.warn(`[evtx] Failed to process refreshed ${context}: ${message}`);
        loadError ??= `${context}: ${message}`;
        const gap = liveQueryFailure(remoteMachine, channel, message);
        reportedGaps.push(formatCoverageGap(gap));
        reportedDetails.push(gap);
        channelUsability.set(channel, false);
      }
    }

    const stopped = liveQueryStop && await liveQueryStop;
    if (!isCurrentRequest(requestId)) return null;
    const cancelled = reportedDetails.some((gap) => gap.kind === "cancelled");
    if (!stopped && cancelled) discardQueuedRefresh();
    const finalState = get();
    const merged = mergeRecordsPreservingSelection(
      finalState.records,
      finalState.selectedRecordId,
      recordsToMerge
    );
    const loadedChannels = new Set(
      [...channelUsability].filter(([, usable]) => usable).map(([channel]) => channel)
    );
    for (const [channel, read] of channelReads) channelReadEpochs.set(channel, read);
    const nextCoverageGaps = mergeCoverageGaps(finalState.coverageGaps, reportedGaps);
    const remoteRefreshFailed =
      remoteMachine !== null &&
      loadedChannels.size === 0 &&
      nextCoverageGaps.length > 0 &&
      !cancelled &&
      !reportedDetails.some((gap) => gap.unreadChannel !== undefined);
    clearVisibleRequestPublication(requestId);
    activeLiveQueryRequestId = null;
    set({
      ...merged,
      channels: finalState.channels.map((channel) => ({
        ...channel,
        eventCount: eventCounts.get(channel.name) ?? channel.eventCount,
      })),
      loadedChannels,
      channelReadThrough,
      coverageGaps: nextCoverageGaps,
      coverageDetails: mergeStructuredCoverageGaps(
        finalState.coverageDetails,
        reportedDetails
      ),
      ...settledCriteria(filterSnapshot, !remoteRefreshFailed && finalState.sourceMode === "live"),
      sourceMode: remoteRefreshFailed ? null : finalState.sourceMode,
      isLoading: false,
      // A newer source open can report an error while the live refresh is settling.
      loadError: finalState.loadError ?? loadError,
      loadingChannel: null,
      loadingProgress: null,
    });
    if (isCurrentRequest(requestId) && refreshRequested) {
      refreshBeforeLoad(loaded);
    }
    // Stop can arrive after successful native replies while their last batches settle.
    return stopped || cancelled || !isCurrentRequest(requestId) ? null : generation;
  },
  startLiveTail: async () => {
    const state = get();
    if (state.sourceMode !== "live" || isEventLogSourceClearing(state)) return [];
    const channels = [...state.loadedChannels];
    if (channels.length === 0) return [];
    const sourceRequestId = activeRequestId;
    const generation = tailGeneration;
    const remoteMachine = state.remoteMachine;
    set({ ...carryLoadedTailCoverage(state), tailStartFailed: false });
    // Store subscribers can synchronously clear this source or start a newer request.
    if (!isCurrentRequest(sourceRequestId) || generation !== tailGeneration || isEventLogSourceClearing(get())) {
      return [];
    }

    const filterSnapshot = snapshotFilterInputs(
      state.timeWindow,
      state.filterEventIds,
      state.filterLevels
    );
    supersedeActiveTailStart(state);
    retryPendingTailStops();

    const requestId = allocateTailWatch(remoteMachine);
    activeTailRequestId = requestId;
    activeTailSourceRequestId = sourceRequestId;
    for (const channel of channels) activeTailOwners.set(channel, requestId);
    pendingTailStarts.set(requestId, new Set(channels));
    const statuses = await Promise.all(
      channels.map(async (channel) => {
        try {
          const status = await startEventLogTail({
            channel,
            requestId,
            filter: buildServerFilter(
              filterSnapshot.timeWindow,
              filterSnapshot.filterEventIds,
              filterSnapshot.filterLevels
            ),
            remoteMachine,
          });
          resolveTailStart(requestId, channel);
          if (status.active) {
            if (!isCurrentTailStart(requestId, sourceRequestId)) {
              observeStaleTailStop(requestId, channel);
            }
          } else {
            // A refused Start has no watcher to stop, even while sibling Starts are pending.
            retiringTailCoverage.delete(tailSequenceKey(requestId, channel));
            if (activeTailOwners.get(channel) === requestId) {
              activeTailOwners.delete(channel);
              activeTailModes.delete(channel);
            }
          }
          const owner = tailCoverageOwner(requestId, channel);
          return {
            ...status,
            coverageGaps: tagLiveCoverageGaps(status.coverageGaps, owner.source, owner.tailWatchGeneration),
          };
        } catch (error) {
          resolveTailStart(requestId, channel);
          cleanupFailedTailStart(requestId, channel, error);
          if (activeTailOwners.get(channel) === requestId) {
            activeTailOwners.delete(channel);
            activeTailModes.delete(channel);
          }
          const message = error instanceof Error ? error.message : String(error);
          return {
            requestId,
            channel,
            mode: "unsupported" as const,
            active: false,
            nextSequence: 0,
            coverageGaps: [{
              ...liveCoverageSource(remoteMachine, channel),
              kind: "tailStart" as const,
              reason: `live tail unavailable (${message})`,
            }],
          };
        }
      })
    );
    if (!isCurrentTailStart(requestId, sourceRequestId)) {
      pendingTailStarts.delete(requestId);
      pruneTailWatch(requestId);
      return [];
    }
    // Stop or Clear can retire or replace a watch while a sibling Start is pending.
    const loadedChannels = get().loadedChannels;
    const gaps: EvtxCoverageGap[] = [];
    for (const status of statuses) {
      const owner = activeTailOwners.get(status.channel);
      if (!loadedChannels.has(status.channel)) continue;
      if (status.active) {
        if (owner !== requestId) continue;
        if (!activeTailModes.has(status.channel)) activeTailModes.set(status.channel, status.mode);
      } else if (owner !== undefined) {
        continue;
      }
      gaps.push(...status.coverageGaps);
    }
    const currentTailChannels = new Set<string>();
    for (const channel of activeTailOwners.keys()) {
      const mode = activeTailModes.get(channel);
      if (mode === undefined) continue;
      currentTailChannels.add(channel);
    }
    pendingTailStarts.delete(requestId);
    if (activeTailOwners.size === 0) {
      activeTailRequestId = null;
      activeTailSourceRequestId = null;
    }
    pruneTailWatch(requestId);
    set((current) => ({
      tailMode: aggregateTailMode([...activeTailModes.values()]),
      tailStartFailed: currentTailChannels.size === 0,
      tailRequestId: activeTailRequestId,
      tailChannels: new Set(currentTailChannels),
      tailCoverageGaps: mergeTailCoverageDelivery(current.tailCoverageGaps, gaps),
    }));
    return statuses;
  },
  stopLiveTail: async () => {
    const state = get();
    const requestId = state.tailRequestId;
    const sourceRequestId = activeRequestId;
    if (!requestId || isEventLogSourceClearing(state) || pendingTailStopsByRequest.has(requestId)) return;
    const watches = [...activeTailOwners].filter(([channel]) => state.tailChannels.has(channel));
    // Keep one live receipt set through Stop so concurrently accepted batches stay visible.
    for (const [channel, owner] of watches) tailSequenceReceipts(tailSequenceKey(owner, channel));
    pendingTailStopsByRequest.add(requestId);
    let outcomes: TailStopOutcome[];
    try {
      outcomes = await Promise.all(
        watches.map(([channel, owner]) => stopTailRequest(owner, channel))
      );
    } finally {
      pendingTailStopsByRequest.delete(requestId);
    }
    const current = get();
    if (
      current.tailRequestId !== requestId ||
      activeRequestId !== sourceRequestId ||
      (activeTailRequestId !== null && activeTailRequestId !== requestId)
    ) {
      for (const [channel, owner] of watches) {
        tailSequences.delete(tailSequenceKey(owner, channel));
      }
      return;
    }

    const latestStops = outcomes.filter(isLatestTailStop).map(consumeTailStop);
    const completedStops = latestStops.filter((outcome) => outcome.status !== undefined);
    for (const outcome of completedStops) {
      const key = tailSequenceKey(outcome.requestId, outcome.channel);
      tailStopOperations.delete(key);
      tailSequences.delete(key);
    }
    const ownsStart = isCurrentTailStart(requestId, sourceRequestId);
    if (ownsStart) {
      for (const outcome of completedStops) {
        if (activeTailOwners.get(outcome.channel) === outcome.requestId) {
          activeTailOwners.delete(outcome.channel);
          activeTailModes.delete(outcome.channel);
        }
      }
    }
    const remainingChannels = new Set(
      [...current.tailChannels].filter((channel) => activeTailOwners.has(channel)),
    );
    // A sibling first published during Stop still belongs to the interrupted Start.
    const keepStart = [...remainingChannels].some((channel) =>
      state.tailChannels.has(channel) || activeTailOwners.get(channel) !== requestId,
    );
    if (ownsStart && !keepStart) {
      supersedeActiveTailStart(current);
      remainingChannels.clear();
    }
    for (const outcome of completedStops) pruneTailWatch(outcome.requestId);
    set((current) => ({
      tailMode: remainingChannels.size > 0 ? aggregateTailMode([...activeTailModes.values()]) : null,
      tailRequestId: remainingChannels.size > 0 ? requestId : null,
      tailStartFailed: false,
      tailChannels: remainingChannels,
      tailCoverageGaps: completedStops.reduce(
        mergeTailStopCoverage,
        reconcileTailStopFailures(current.tailCoverageGaps, latestStops),
      ).filter((gap) => remainingChannels.size > 0 || gap.kind !== "tailPollingFallback"),
    }));
  },

  clearChannel: async (channel, confirmed) => {
    const state = get();
    const machine = state.remoteMachine;
    const machineKey = clearMachineKey(machine);
    const requestId = state.tailRequestId;
    const sourceRequestId = activeRequestId;
    const watchRequestId = activeTailOwners.get(channel);
    const wasTailing = requestId !== null && watchRequestId !== undefined;
    const stoppedGeneration = watchRequestId ? tailWatches.get(watchRequestId)?.generation : undefined;
    if (state.isLoading) {
      return { status: "unavailable", detail: "Wait for Event Logs to finish loading before clearing a channel." };
    }
    if (activeTailRequestId !== null && pendingTailStarts.has(activeTailRequestId)) {
      return { status: "unavailable", detail: "Wait for Live Tail to finish starting before clearing a channel." };
    }
    if (requestId !== null && pendingTailStopsByRequest.has(requestId)) {
      return { status: "unavailable", detail: "Wait for Live Tail to finish stopping before clearing a channel." };
    }
    for (const [id, watch] of tailWatches) {
      if (clearMachineKey(watch.machine) !== machineKey || (id === watchRequestId && wasTailing)) continue;
      if (pendingTailStarts.get(id)?.has(channel) || pendingTailStops.get(id)?.has(channel)) {
        return { status: "unavailable", detail: "Wait for the previous live tail to stop before clearing this channel." };
      }
    }
    if (state.clearingMachines.has(machineKey)) {
      return { status: "unavailable", detail: `${channel}: a clear is already in progress` };
    }
    const ownsClearTail = () =>
      isCurrentRequest(sourceRequestId) &&
      requestId === get().tailRequestId &&
      (requestId === null
        ? activeTailRequestId === null
        : activeTailRequestId === requestId && activeTailSourceRequestId === sourceRequestId);
    let finishClear: () => void = () => undefined;
    const clearDone = new Promise<void>((resolve) => { finishClear = resolve; });
    set((current) => ({
      clearingMachines: new Map(current.clearingMachines).set(machineKey, clearDone),
      deferredClearError: current.deferredClearError?.channel === channel ? null : current.deferredClearError,
    }));
    let clearFailure: string | undefined;
    try {
      if (wasTailing) {
        const key = tailSequenceKey(watchRequestId, channel);
        const outcome = consumeTailStop(await stopTailRequest(watchRequestId, channel));
        const latest = isLatestTailStop(outcome);
        if (latest && outcome.status) tailStopOperations.delete(key);
        const stopped = latest && outcome.status !== undefined && activeTailOwners.get(channel) === watchRequestId;
        if (stopped) {
          activeTailOwners.delete(channel);
          activeTailModes.delete(channel);
        }
        if (latest && get().tailRequestId === requestId && isCurrentTailStart(requestId, sourceRequestId)) {
          // Retire the stopped watch with its final receipts. Clear still owns the request.
          set((current) => ({
            ...(stopped ? {
              tailChannels: new Set([...current.tailChannels].filter((name) => name !== channel)),
              tailMode: aggregateTailMode([...activeTailModes.values()]),
            } : {}),
            tailCoverageGaps: mergeTailStopCoverage(
              reconcileTailStopFailures(current.tailCoverageGaps, [outcome]),
              outcome,
            ),
          }));
        }
        if (outcome.error !== undefined) {
          clearFailure = `${channel}: live tail stop failed (${outcome.error})`;
          return {
            status: "unavailable",
            detail: clearFailure,
          };
        }
        tailSequences.delete(key);
        pruneTailWatch(watchRequestId);
      }
      if (!ownsClearTail()) {
        return {
          status: "unavailable",
          detail: `${channel}: clear cancelled because the event-log source or live tail changed`,
        };
      }
      const completion = await clearEventLogChannel(channel, confirmed, machine).then(
        ({ result }) => ({ result }),
        (error: unknown) => ({ error }),
      );
      const finishCommand = () => {
        if ("error" in completion) throw completion.error;
        return completion.result;
      };
      if ("error" in completion) {
        clearFailure = completion.error instanceof Error ? completion.error.message : String(completion.error);
      } else if ("detail" in completion.result) {
        clearFailure = completion.result.detail;
      }
      const currentAfterClear = get();
      const canMutateCurrentTail = ownsClearTail();
      if (
        "result" in completion &&
        completion.result.status === "cleared" &&
        clearMachineKey(currentAfterClear.remoteMachine) === machineKey &&
        (isCurrentRequest(sourceRequestId) || currentAfterClear.sourceMode === "live")
      ) {
        discardRetiringTailCoverage(new Set([channel]));
        const remainingTailChannels = new Set(
          [...currentAfterClear.tailChannels].filter((name) => name !== channel)
        );
        if (canMutateCurrentTail && wasTailing) activeTailModes.delete(channel);
        if (
          canMutateCurrentTail &&
          wasTailing &&
          remainingTailChannels.size === 0 &&
          activeTailRequestId === requestId &&
          activeTailSourceRequestId === sourceRequestId
        ) {
          activeTailRequestId = null;
          activeTailSourceRequestId = null;
        }
        const comparison = getComparisonState();
        const records = currentAfterClear.records.filter((record) => record.channel !== channel);
        set((current) => ({
          records,
          recordScope: pruneRecordScope(current.recordScope, records),
          loadedChannels: new Set([...current.loadedChannels].filter((name) => name !== channel)),
          channelReadThrough: new Map(
            [...current.channelReadThrough].filter(([name]) => name !== channel)
          ),
          tailStartFailed: current.tailStartFailed && [...current.loadedChannels].some((name) => name !== channel),
          channels: current.channels.map((info) =>
            info.name === channel ? { ...info, eventCount: 0 } : info
          ),
          sourceManifest: null,
          coverageGaps: current.coverageGaps.filter(
            (gap) => !coverageBelongsToChannel(gap, channel, current.remoteMachine)
          ),
          coverageDetails: mergeSourceCoverage(
            current.coverageDetails,
            current.sourceManifest?.coverage,
          ).filter((detail) => !coverageDetailBelongsToChannel(detail, channel, current.remoteMachine)),
          tailCoverageGaps: current.tailCoverageGaps.filter(
            (gap) => !matchesLiveCoverageSource(gap, liveCoverageSource(current.remoteMachine, channel))
          ),
          ...(canMutateCurrentTail ? {
            tailMode: remainingTailChannels.size > 0 ? aggregateTailMode([...activeTailModes.values()]) : null,
            tailRequestId: remainingTailChannels.size > 0 ? current.tailRequestId : null,
            tailChannels: remainingTailChannels,
          } : {}),
        }));
        // Files have no loadedChannels. Selected text captures contribute to totals too.
        if (
          currentAfterClear.sourceMode === "files" &&
          comparison.phase === "settled" &&
          currentAfterClear.selectedChannels.has(channel) &&
          records.length < currentAfterClear.records.length &&
          getComparisonState() === comparison
        ) {
          cancelComparison();
        }
      } else if (wasTailing && canMutateCurrentTail) {
        const source = liveCoverageSource(state.remoteMachine, channel);
        const historical = (gap: EvtxCoverageGap) => matchesLiveCoverageSource(gap, source) && isTailDeliveryLoss(gap);
        // A replacement subscription reads future events only. Its sequence numbers cannot
        // account for the interval between stopping the old watch and restarting it.
        const interruption: EvtxCoverageGap = {
          ...source,
          kind: "tailDelivery",
          tailWatchGeneration: stoppedGeneration,
          reason: "Clear interrupted live tail. Events written while it was stopped may be missing.",
        };
        set((current) => ({
          coverageDetails: mergeStructuredCoverageGaps(current.coverageDetails, [
            ...current.tailCoverageGaps.filter(historical), interruption,
          ]),
          tailCoverageGaps: current.tailCoverageGaps.filter((gap) => !historical(gap)),
        }));
        if (!isCurrentTailStart(requestId, sourceRequestId)) return finishCommand();

        const replacementId = allocateTailWatch(state.remoteMachine);
        const replacementKey = tailSequenceKey(replacementId, channel);
        pendingTailStarts.set(replacementId, new Set([channel]));
        activeTailOwners.set(channel, replacementId);
        let status: EvtxTailStatus | undefined;
        let gaps: EvtxCoverageGap[];
        try {
          status = await startEventLogTail({
            channel,
            requestId: replacementId,
            remoteMachine: state.remoteMachine,
            filter: buildServerFilter(state.timeWindow, state.filterEventIds, state.filterLevels),
          });
          const owner = tailCoverageOwner(replacementId, channel);
          gaps = tagLiveCoverageGaps(status.coverageGaps, owner.source, owner.tailWatchGeneration);
        } catch (error) {
          cleanupFailedTailStart(replacementId, channel, error);
          const message = error instanceof Error ? error.message : String(error);
          gaps = [{ ...source, kind: "tailStart", reason: `live tail unavailable (${message})` }];
        } finally {
          resolveTailStart(replacementId, channel);
        }
        if (status && !status.active) retiringTailCoverage.delete(replacementKey);
        if (!isCurrentTailStart(requestId, sourceRequestId) || activeTailOwners.get(channel) !== replacementId) {
          if (status?.active) observeStaleTailStop(replacementId, channel);
          tailSequences.delete(replacementKey);
          pruneTailWatch(replacementId);
          return finishCommand();
        }

        if (status?.active) {
          activeTailModes.set(channel, status.mode);
        } else {
          activeTailOwners.delete(channel);
          activeTailModes.delete(channel);
          tailSequences.delete(tailSequenceKey(replacementId, channel));
        }
        const tailChannels = new Set(activeTailOwners.keys());
        if (tailChannels.size === 0) {
          activeTailRequestId = null;
          activeTailSourceRequestId = null;
        }
        pruneTailWatch(replacementId);
        set((current) => ({
          tailChannels,
          tailRequestId: tailChannels.size > 0 ? requestId : null,
          tailStartFailed: tailChannels.size === 0,
          tailMode: tailChannels.size > 0 ? aggregateTailMode([...activeTailModes.values()]) : null,
          tailCoverageGaps: mergeTailCoverageDelivery(current.tailCoverageGaps, gaps),
        }));
      }
      return finishCommand();
    } finally {
      set((current) => {
        const clearingMachines = new Map(current.clearingMachines);
        clearingMachines.delete(machineKey);
        return { clearingMachines };
      });
      finishClear();
      if (refreshRequested) {
        // The queued refresh unmounts the picker. Keep its failure separate
        // from load errors so retrying this channel retires only its alert.
        if (clearFailure && isCurrentRequest(sourceRequestId) &&
            clearMachineKey(get().remoteMachine) === machineKey) {
          set({ deferredClearError: { channel, message: clearFailure } });
        }
        refreshBeforeLoad();
      }
    }
  },
  setLoadError: (error) => set({ loadError: error }),

  setTimeZoneMode: (mode) => set({ timeZoneMode: mode }),

  setSelectedChannels: (channels) => set({ selectedChannels: channels }),

  toggleChannel: (channel) => {
    const current = get().selectedChannels;
    const next = new Set(current);
    if (next.has(channel)) {
      next.delete(channel);
    } else {
      const known = get().channels.find((info) => info.name === channel);
      // A switched-off channel cannot be read, so selecting it only buys a gap line describing the
      // machine's configuration. An unknown channel is still selected: silence about a channel's
      // configuration is not a reason to hide it, and a channel that is not enumerated at all has
      // no state to judge it by. A channel already in the selection is still removable, so
      // deselecting never depends on this rule.
      if (known === undefined || channelCanHoldEvents(known)) next.add(channel);
    }
    set({ selectedChannels: next });
  },

  selectAllChannels: () => {
    // Only the channels that can hold events. A measured machine carried 85 switched-off channels
    // with no log file: the service refuses them, and every refusal became a line in the coverage
    // banner describing the machine rather than the view. The rest stay listed in the picker.
    const channelNames = new Set(
      get()
        .channels.filter((channel) => channelCanHoldEvents(channel))
        .map((channel) => channel.name)
    );
    set({ selectedChannels: channelNames });
  },

  deselectAllChannels: () => {
    set({ selectedChannels: new Set<string>() });
  },

  setFilterLevels: (levels) => {
    const before = currentServerFilterKey();
    set({ filterLevels: levels });
    refreshIfServerFilterChanged(before);
  },

  toggleFilterLevel: (level) => {
    const next = levelsAfterToggle(get().filterLevels, level);
    const before = currentServerFilterKey();
    set({ filterLevels: next });
    refreshIfServerFilterChanged(before);
  },

  setFilterEventIds: (eventIds) => {
    const before = currentServerFilterKey();
    set({ filterEventIds: eventIds });
    refreshIfServerFilterChanged(before);
  },
  // Show all narrows the loaded rows. A capped refresh could discard events counted in the group.
  showLoadedEventId: (eventId) =>
    set({ filterEventIds: String(eventId), collapsedGroups: new Set<string>() }),
  setBeforeLoadCriteria: (criteria) => {
    const before = currentServerFilterKey();
    set({
      filterLevels: new Set(criteria.levels),
      filterEventIds: criteria.eventIds,
      eventIdsDraftReset: get().eventIdsDraftReset + 1,
      timeWindow: criteria.timeWindow,
      ...(criteria.selectedChannels
        ? { selectedChannels: new Set(criteria.selectedChannels) }
        : {}),
    });
    refreshIfServerFilterChanged(before);
  },
  // Local criteria: none of these changes the server filter, so none refetches.
  setFilterSearch: (search) =>
    set(
      fieldQueryError(search)
        ? { filterSearchDraft: search }
        : { filterSearchDraft: null, filterSearch: search }
    ),
  setQuickFilter: (filter) =>
    set(
      quickFilterApplies(filter)
        ? { quickFilterDraft: null, quickFilter: { ...filter } }
        : { quickFilterDraft: { ...filter } }
    ),
  setOnLoadCriteria: ({ search, quickFilter }) => {
    const searchApplies = fieldQueryError(search) === null;
    const quickApplies = quickFilterApplies(quickFilter);
    set({
      filterSearch: searchApplies ? search : "",
      filterSearchDraft: searchApplies ? null : search,
      quickFilter: quickApplies ? { ...quickFilter } : { ...quickFilter, query: "" },
      quickFilterDraft: quickApplies ? null : { ...quickFilter },
    });
  },
  setTimeWindow: (window) => {
    const before = currentServerFilterKey();
    set({ timeWindow: window });
    refreshIfServerFilterChanged(before);
  },
  // Transient criteria are local to the view, so none of these refetches: they are not part of
  // `serverFilterKey`, and `refreshBeforeLoad` is never called for them.
  setTimeRange: (range) => {
    if (range === null) {
      set({ timeRange: null });
      return true;
    }
    if (get().isLoading) return false;
    if (!Number.isFinite(range.startMs) || !Number.isFinite(range.endMs)) return false;
    const startMs = Math.min(range.startMs, range.endMs);
    const endMs = Math.max(range.startMs, range.endMs);
    if (startMs === endMs) return false;
    set({ timeRange: { startMs, endMs } });
    return true;
  },
  setRecordScope: (scope) => {
    if (scope === null) {
      set({ recordScope: null });
      return true;
    }
    if (get().isLoading) return false;
    const loaded = pruneRecordScope(scope, get().records);
    if (loaded === null) return false;
    // A copy, so the caller's set cannot change what the view shows.
    set({ recordScope: { ...loaded, records: new Set(loaded.records) } });
    return true;
  },
  clearTransientCriteria: () => set({ timeRange: null, recordScope: null }),
  // Changing the grouping invalidates every collapse key, so the old set is discarded rather than
  // left to collapse unrelated groups that happen to share a key.
  setGroupBy: (fields) => set({ groupBy: fields, collapsedGroups: new Set<string>() }),
  toggleColumnVisible: (id) =>
    set({ columnConfig: sanitizeColumnConfig(toggleColumn(get().columnConfig, id)) }),
  moveColumnBy: (id, direction) =>
    set({ columnConfig: sanitizeColumnConfig(moveColumn(get().columnConfig, id, direction)) }),
  resetColumns: () => set({ columnConfig: defaultColumnConfig() }),
  toggleGroup: (key) => {
    const next = new Set(get().collapsedGroups);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    set({ collapsedGroups: next });
  },
  setSortField: (field) => set({ sortField: field }),
  setSortDirection: (direction) => set({ sortDirection: direction }),
  setSelectedRecordId: (id) => {
    preservedSelectedRecordKey = null;
    set({ selectedRecordId: id });
  },

  reset: () => {
    discardQueuedRefresh();
    pendingSourceOpenGeneration = null;
    const loadGeneration = get().loadGeneration + 1;
    preservedSelectedRecordKey = null;
    const requestId = beginRequest();
    if (requestId === null) return;
    invalidateAllStreamedRecords(requestId);
    tailStopGapOwners.clear();
    // A reset with no active source has no source-key transition for the listener below.
    if (get().sourceMode === null) useEvtxCorrelationStore.getState().selectChain(null);
    set({
      records: [],
      channels: [],
      sourceMode: null,
      sourcePaths: [],
      remoteMachine: null,
      isLoading: false,
      loadError: null,
      selectedChannels: new Set<string>(),
      loadedChannels: new Set<string>(),
      channelReadThrough: new Map<string, ChannelReadRecord>(),
      loadingChannel: null,
      loadingProgress: null,
      loadGeneration,
      filterLevels: new Set<EvtxLevel>(EVTX_LEVELS),
      filterEventIds: "",
      eventIdsDraftReset: get().eventIdsDraftReset + 1,
      filterSearch: "",
      filterSearchDraft: null,
      timeZoneMode: "local",
      quickFilter: { ...DEFAULT_QUICK_FILTER },
      quickFilterDraft: null,
      timeWindow: "24h",
      timeRange: null,
      recordScope: null,
      // Reset with everything else. Gaps describe records that are gone, so surviving a reset
      // would report a hole in a set no longer on screen, and a zone left over from a previous
      // session would silently reinterpret the next one's timestamps.
      coverageGaps: [],
      coverageDetails: [],
      archiveMembers: [],
      sourceManifest: null,
      columnConfig: defaultColumnConfig(),
      groupBy: [],
      collapsedGroups: new Set<string>(),
      sortField: "time",
      sortDirection: "asc",
      selectedRecordId: null,
      tailMode: null,
      tailStartFailed: false,
      tailRequestId: null,
      tailChannels: new Set<string>(),
      tailCoverageGaps: [],
    });
  },
}) satisfies EvtxState;
  return store;
});

// Records which source's load just completed, in the same tick as the end of that load. The store
// notifies this listener synchronously from inside the `set` that clears `isLoading`, so a read that
// starts right after (a replayed change) cannot be rendered before the key is recorded, and the
// workspace's first-load gate sees every load end whichever of the load sites finished it. The key
// is cleared with the source.
useEvtxStore.subscribe((state, previous) => {
  const key = sourceKeyOf(state);
  if (key === null) {
    if (state.completedSourceKey !== null) useEvtxStore.setState({ completedSourceKey: null });
    return;
  }
  if (previous.isLoading && !state.isLoading && state.completedSourceKey !== key) {
    useEvtxStore.setState({ completedSourceKey: key });
  }
});

// Retire drafts as soon as loading starts and publish the replacement grid at completion,
// even when React batches both transitions. A refused preflight changes only loadGeneration.
useEvtxStore.subscribe((state, previous) => {
  const sourceChanged =
    (state.sourceMode !== previous.sourceMode ||
      state.remoteMachine !== previous.remoteMachine ||
      state.sourcePaths !== previous.sourcePaths) &&
    sourceKeyOf(state) !== sourceKeyOf(previous);
  // Different captures can share a chain's smallest member and therefore its id.
  if (sourceChanged) useEvtxCorrelationStore.getState().selectChain(null);
  if (sourceChanged || previous.isLoading !== state.isLoading) {
    useEvtxStore.setState({ timeRange: null, recordScope: null, brushRevision: state.brushRevision + 1 });
  }
});

// Listen for progress events from the Rust backend
listen<{ requestId: string; channel: string; fetched: number }>(
  "evtx-query-progress",
  (event) => {
    const { requestId, channel, fetched } = event.payload;
    if (isComparisonRequestId(requestId)) {
      observeComparisonProgress(event.payload);
      return;
    }
    if (!isCurrentRequest(requestId) || activeRequestIds.get(channel) !== requestId) return;
    useEvtxStore.setState({
      loadingChannel: channel,
      loadingProgress: fetched,
    });
  }
);

/**
 * What a previous-period comparison is a statement about: the source, the channels read, the window,
 * the criteria the view applies, and the load whose records the current period was counted from. A
 * change to any of them makes the comparison describe something no longer on screen, so it is
 * cancelled and its result cleared. Streaming appends, selection and sorting change none of them.
 *
 * A load, refresh, source switch or reset begins a request and bumps loadGeneration.
 * Clear handles file rows directly. The subscription catches removal from live loadedChannels.
 * Stopping the tail keeps all rows. New tail rows are excluded from the count by identity.
 */
const COMPARISON_INPUTS: ReadonlyArray<keyof EvtxState> = [
  "sourceMode",
  "sourcePaths",
  "remoteMachine",
  "selectedChannels",
  "timeWindow",
  "timeRange",
  "recordScope",
  "filterLevels",
  "filterEventIds",
  "filterSearch",
  "quickFilter",
];
/** Only a quick filter reads the clock a timestamp is printed in or the columns it scans. */
const QUICK_FILTER_INPUTS: ReadonlyArray<keyof EvtxState> = ["timeZoneMode", "columnConfig"];
export function comparisonInputsChanged(state: EvtxState, previous: EvtxState): boolean {
  const changed = (keys: ReadonlyArray<keyof EvtxState>) =>
    keys.some((key) => state[key] !== previous[key]);
  return changed(COMPARISON_INPUTS) || (state.quickFilter.query.trim() !== "" && changed(QUICK_FILTER_INPUTS));
}

useEvtxStore.subscribe((state, previous) => {
  if (state.loadGeneration !== previous.loadGeneration || comparisonInputsChanged(state, previous)) {
    cancelComparison();
    return;
  }
  // Starting a live tail changes what is on screen for the compared channels, and a result made
  // before it has no note for rows that are about to arrive. The cancel is keyed on `tailRequestId`
  // becoming a new non-null value, not on `tailChannels` alone, which the tail listener rewrites as
  // a new Set on every append and `tailRequestId` rewrites with the same string: an append under a
  // tail that is already running changes neither the request nor what the result says. After a
  // denied Clear, the restored channel re-enters `tailChannels` under the same logical request.
  if (state.tailRequestId !== null && state.tailRequestId !== previous.tailRequestId) {
    cancelComparison();
    return;
  }
  // The request id alone misses a start whose first batch arrives early. A batch from one channel
  // sets `tailRequestId` before the start has landed for the others, so the landing then leaves the
  // request as it was and only adds channels to `tailChannels`. A comparison made in between has no
  // note for the channels that are about to be tailed, so it is cancelled when a channel it depends
  // on enters `tailChannels`. Once a start has landed, an append adds no channel to the set and a
  // stop removes them, so neither reaches this.
  if (
    comparedChannelsOfComparison().some(
      (channel) => state.tailChannels.has(channel) && !previous.tailChannels.has(channel)
    )
  ) {
    cancelComparison();
    return;
  }
  // A Clear takes a channel out of what is loaded without a load. A comparison depends on the
  // channels it compared, so it is cancelled when one of them was loaded and no longer is; it is
  // left alone when any other channel is cleared, and a load cancels it through `loadGeneration`.
  // The test is stated on the two sets and not on a set's identity, so it is false for files, which
  // never fill `loadedChannels`. An outcome that could not be made holds no result and names
  // channels it refused (a capped one, an unstamped one), so it depends on every channel and goes
  // with any change to what is loaded.
  const comparison = getComparisonState();
  const unavailable = comparison.phase === "settled" && comparison.outcome.status === "unavailable";
  if (
    (unavailable && state.loadedChannels !== previous.loadedChannels) ||
    comparedChannelsOfComparison().some(
      (channel) => previous.loadedChannels.has(channel) && !state.loadedChannels.has(channel)
    )
  ) {
    cancelComparison();
  }
});

type StreamReply =
  | { kind: "success" }
  | { kind: "error"; message: string };

interface PendingStream {
  channel: string;
  requestId: string;
  records: EvtxRecord[];
  numberedRecords: NumberedRecordIndex;
  producerlessRecords: Set<EvtxRecord>;
  hasForeignRows: boolean;
  sequences: Set<number>;
  terminal?: { sequenceCount: number; totalRecords: number };
  terminalSynthetic: boolean;
  reply?: StreamReply;
  consumerAcknowledged: boolean;
  settled: boolean;
  settling: boolean;
  terminalGraceDeadline?: number;
  terminalGraceTimer?: ReturnType<typeof setTimeout>;
  acknowledgementTimer?: ReturnType<typeof setTimeout>;
  waiters: Array<() => void>;
}

/**
 * A request may query more than one channel, so channel alone is not a stream identity. Keeping
 * the request in the key also lets a late event from an older query be rejected after a refresh.
 */
const pendingBatches = new Map<string, PendingStream>();
const activeRequestIds = new Map<string, string>();

function streamKey(channel: string, requestId: string): string {
  return `${requestId}\u0000${channel}`;
}

interface QueuedVisibleBatch {
  channel: string;
  requestId: string;
  records: EvtxRecord[];
}

const queuedVisibleBatches = new Map<string, QueuedVisibleBatch>();
let visibleBatchFlushScheduled = false;

interface VisibleRequestPublication {
  publishedRecordCount: number;
  unpublishedRecords: EvtxRecord[];
}

const visibleRequestPublications = new Map<string, VisibleRequestPublication>();
const queuedVisibleRequestIds = new Set<string>();

function flushQueuedVisibleBatches(): void {
  visibleBatchFlushScheduled = false;
  const queued = [...queuedVisibleBatches.values()];
  queuedVisibleBatches.clear();
  queuedVisibleRequestIds.clear();
  const recordsByRequest = new Map<string, EvtxRecord[]>();
  for (const batch of queued) {
    if (
      !isCurrentRequest(batch.requestId) ||
      activeRequestIds.get(batch.channel) !== batch.requestId
    ) {
      continue;
    }
    recordsByRequest.set(
      batch.requestId,
      appendUniqueRecords(recordsByRequest.get(batch.requestId) ?? [], batch.records).records
    );
  }
  for (const [requestId, records] of recordsByRequest) {
    if (!isCurrentRequest(requestId) || records.length === 0) continue;
    const state = useEvtxStore.getState();
    useEvtxStore.setState(
      mergeRecordsPreservingSelection(
        state.records,
        state.selectedRecordId,
        records,
        { preserveMissingSelection: true }
      )
    );
  }
}

function queueVisibleBatch(channel: string, requestId: string, records: EvtxRecord[]): void {
  const key = streamKey(channel, requestId);
  const existing = queuedVisibleBatches.get(key);
  queuedVisibleBatches.set(key, {
    channel,
    requestId,
    records: appendUniqueRecords(existing?.records ?? [], records).records,
  });
  queuedVisibleRequestIds.add(requestId);
  if (visibleBatchFlushScheduled) return;
  visibleBatchFlushScheduled = true;
  queueMicrotask(flushQueuedVisibleBatches);
}

function queueRequestVisibleRecords(
  channel: string,
  requestId: string,
  records: readonly EvtxRecord[]
): void {
  if (records.length === 0) return;
  let publication = visibleRequestPublications.get(requestId);
  if (!publication) {
    publication = { publishedRecordCount: 0, unpublishedRecords: [] };
    visibleRequestPublications.set(requestId, publication);
  }
  appendRecords(publication.unpublishedRecords, records);

  const publishThreshold = Math.max(1, publication.publishedRecordCount);
  if (
    publication.publishedRecordCount !== 0 &&
    !queuedVisibleRequestIds.has(requestId) &&
    publication.unpublishedRecords.length < publishThreshold
  ) {
    return;
  }

  const visibleRecords = publication.unpublishedRecords;
  publication.unpublishedRecords = [];
  publication.publishedRecordCount += visibleRecords.length;
  queueVisibleBatch(channel, requestId, visibleRecords);
}

function clearVisibleRequestPublication(requestId: string): void {
  visibleRequestPublications.delete(requestId);
  for (const [key, batch] of queuedVisibleBatches) {
    if (batch.requestId === requestId) queuedVisibleBatches.delete(key);
  }
  queuedVisibleRequestIds.delete(requestId);
}

function createPendingStream(channel: string, requestId: string): PendingStream {
  const pending: PendingStream = {
    channel,
    requestId,
    records: [],
    numberedRecords: new Map(),
    producerlessRecords: new Set<EvtxRecord>(),
    hasForeignRows: false,
    sequences: new Set<number>(),
    terminalSynthetic: false,
    consumerAcknowledged: false,
    settled: false,
    settling: false,
    waiters: [],
  };
  pendingBatches.set(streamKey(channel, requestId), pending);
  return pending;
}

function liveChannelRows(channel: string, records: EvtxRecord[]): EvtxRecord[] {
  const matches = (row: EvtxRecord) => row?.channel === channel;
  return records.every(matches) ? records : records.filter(matches);
}

function appendPendingStreamRecords(
  pending: PendingStream,
  records: readonly EvtxRecord[]
): EvtxRecord[] {
  const appended: EvtxRecord[] = [];
  for (const record of records) {
    const key = recordKey(record);
    if (key === null) {
      if (pending.producerlessRecords.has(record)) continue;
      pending.producerlessRecords.add(record);
    } else {
      if (indexNumberedRecord(pending.numberedRecords, key, record)) continue;
    }
    pending.records.push(record);
    appended.push(record);
  }
  return appended;
}

function pendingFor(channel: string, requestId: string): PendingStream | undefined {
  return pendingBatches.get(streamKey(channel, requestId));
}

function sequenceNumbers(pending: PendingStream): number[] {
  if (!pending.terminal) return [];
  const missing: number[] = [];
  for (let sequence = 0; sequence < pending.terminal.sequenceCount; sequence++) {
    if (!pending.sequences.has(sequence)) missing.push(sequence);
  }
  return missing;
}

const TERMINAL_BATCH_GRACE_MS = 25;

function resolvePendingWaiters(pending: PendingStream): void {
  const waiters = pending.waiters.splice(0);
  for (const resolve of waiters) resolve();
}

function cancelPendingStream(pending: PendingStream): void {
  if (pending.terminalGraceTimer !== undefined) {
    clearTimeout(pending.terminalGraceTimer);
    pending.terminalGraceTimer = undefined;
  }
  if (pending.acknowledgementTimer !== undefined) {
    clearTimeout(pending.acknowledgementTimer);
    pending.acknowledgementTimer = undefined;
  }
  pending.settling = false;
  pending.settled = true;
  resolvePendingWaiters(pending);
}

function cancelAllPendingStreams(): void {
  for (const pending of pendingBatches.values()) cancelPendingStream(pending);
  pendingBatches.clear();
  queuedVisibleBatches.clear();
  queuedVisibleRequestIds.clear();
  visibleRequestPublications.clear();
}

function settlePendingStream(pending: PendingStream): void {
  if (pending.settled || pending.settling || !pending.reply || !pending.terminal) return;
  // Keep the stream available for a bounded grace period even when the terminal claims every
  // sequence arrived. The backend can publish the invoke reply and terminal before the final event
  // callback is dispatched; resolving immediately lets the consumer acknowledge and delete that
  // state before the callback gets a chance to append its records.
  if (!pending.terminalSynthetic) {
    const now = Date.now();
    const deadline =
      pending.terminalGraceDeadline ??
      (pending.terminalGraceDeadline = now + TERMINAL_BATCH_GRACE_MS);
    const remaining = deadline - now;
    if (remaining > 0) {
      if (pending.terminalGraceTimer === undefined) {
        pending.terminalGraceTimer = setTimeout(() => {
          pending.terminalGraceTimer = undefined;
          settlePendingStream(pending);
        }, remaining);
      }
      return;
    }
  }
  pending.settling = true;
  queueMicrotask(() => {
    pending.settling = false;
    if (pending.settled || !pending.reply || !pending.terminal) return;
    pending.settled = true;
    resolvePendingWaiters(pending);
  });
}

function observeStreamReply(channel: string, requestId: string, reply: StreamReply): void {
  const pending = pendingFor(channel, requestId);
  if (!pending || pending.requestId !== requestId || pending.consumerAcknowledged) return;
  pending.reply = reply;
  if (reply.kind === "error") {
    // A rejected invoke is terminal from the consumer's point of view. It must not leave a waiter
    // behind for an event the backend could not deliver.
    let highest = -1;
    for (const sequence of pending.sequences) highest = Math.max(highest, sequence);
    pending.terminal = { sequenceCount: highest + 1, totalRecords: 0 };
    pending.terminalSynthetic = true;
    settlePendingStream(pending);
    return;
  }
  if (pending.terminal) settlePendingStream(pending);
}

function waitForStreamReconciliation(channel: string, requestId: string): Promise<void> {
  const pending = pendingFor(channel, requestId);
  if (!pending || pending.requestId !== requestId || pending.settled) return Promise.resolve();
  return new Promise<void>((resolve) => pending.waiters.push(resolve));
}

type StreamReconciliation = {
  checked: ReturnType<typeof assertParseResultShape>;
  result: EvtxParseResult;
  records: EvtxRecord[];
  missingSequences: number[];
  recordShortfall: boolean;
  gaps: string[];
};
function reconcileStreamedResult(
  channel: string,
  requestId: string,
  result: EvtxParseResult,
  source: LiveCoverageSource,
  read: LoadedChannelRead | null,
  mode: "automatic" | "manual"
): StreamReconciliation {
  const checked = assertParseResultShape(result);
  if (read) read.unmatchedErrors = unmatchedReadErrors(checked);
  checked.coverageGaps = tagLiveCoverageGaps(checked.coverageGaps, source);
  const addReadLimit = (reason: string) => {
    checked.coverageGaps.push({ ...source, kind: "limitReached", reason });
  };
  const streamed = drainStreamedRecords(channel, requestId);
  const pending = pendingFor(channel, requestId);
  const replyRows = liveChannelRows(channel, result.records);
  const hasForeignRows = pending?.hasForeignRows === true || replyRows.length !== result.records.length;
  const appended =
    replyRows.length === 0
      ? { records: streamed.records, droppedAgainstExisting: 0 }
      : appendUniqueRecords(streamed.records, replyRows, {
          deduplicateProducerless: true,
        });
  const records = appended.records;
  if (streamed.missingSequences.length > 0) {
    addReadLimit(`${streamed.missingSequences.length} batches of events were not received`);
  }
  // Neither transport leg can lower the number of rows the other says it sent.
  const expectedRaw = Math.max(checked.totalRecords ?? 0, pending?.terminal?.totalRecords ?? 0);
  // A logical row repeated across the batch and reply counts only once in the view.
  const expected = expectedRaw - appended.droppedAgainstExisting;
  const recordShortfall = records.length < expected;
  if (hasForeignRows) {
    addReadLimit("events from another channel were excluded from this read");
  } else if (recordShortfall) {
    addReadLimit(`${expected - records.length} of ${expected} events did not reach the view`);
  }
  if (mode === "automatic" && read && read.limit !== "zero" && records.length >= AUTO_LOAD_MAX_EVENTS) {
    // The reconciled rows prove the bound was reached even if the reply undercounted them.
    // Only usable reads publish this stamp. A stopped or short stream still needs Load.
    read.limit = "automaticCap";
    addReadLimit(`newest ${AUTO_LOAD_MAX_EVENTS} events shown (the channel may hold more)`);
  }
  const channelUnread =
    records.length === 0 &&
    streamed.missingSequences.length === 0 &&
    !recordShortfall &&
    result.channels.some((entry) => entry.name === channel && entry.eventCount === 0);
  // Accept native unread status only for the requested source and a reconciled empty result.
  const coverageGaps = checked.coverageGaps.map((gap) => {
    const { unreadChannel, ...detail } = gap;
    if (unreadChannel === undefined) return gap;
    return channelUnread && unreadChannel === channel && matchesLiveCoverageSource(gap, source)
      ? gap
      : detail;
  });
  // An empty failed read publishes no read stamp. Preserve its unmatched errors only
  // when no structured gap already limits the channel's event counts.
  const unreadErrors = records.length === 0 &&
    !result.channels.some((entry) => entry.name === channel && entry.eventCount > 0) &&
    !coverageGaps.some((gap) =>
      gap.kind !== "provider" && !gap.kind.startsWith("tail") &&
      coverageDetailBelongsToChannel(gap, channel, source.remoteMachine ?? null)
    )
    ? read?.unmatchedErrors ?? []
    : [];
  const prefix = `${source.source}: `;
  const otherSources: string[] = [];
  for (const message of unreadErrors) {
    // A sibling channel or another host owns its explicitly qualified error.
    if (!message.startsWith(prefix) && message.includes(": ")) {
      otherSources.push(message);
      continue;
    }
    coverageGaps.push({
      ...source,
      kind: "record",
      reason: message.startsWith(prefix) ? message.slice(prefix.length) : message,
    });
  }
  const formatted = coverageGaps.map(formatCoverageGap);
  return {
    checked: { ...checked, coverageGaps },
    result,
    records,
    missingSequences: streamed.missingSequences,
    recordShortfall: recordShortfall || hasForeignRows,
    gaps: [...(unreadErrors.length > 0 ? otherSources : checked.errorMessages), ...formatted],
  };
}

function invalidateAllStreamedRecords(requestId: string): void {
  const channels = new Set([
    ...[...pendingBatches.values()].map((pending) => pending.channel),
    ...activeRequestIds.keys(),
  ]);
  for (const channel of channels) resetStreamedRecords([channel], requestId);
}

listen<{ channel: string; requestId: string; sequence: number; records: EvtxRecord[] }>(
  "evtx-record-batch",
  (event) => {
    const { channel, requestId, sequence, records } = event.payload;
    if (!isCurrentRequest(requestId) || activeRequestIds.get(channel) !== requestId) return;
    const pending = pendingFor(channel, requestId) ?? createPendingStream(channel, requestId);
    if (pending.consumerAcknowledged || pending.sequences.has(sequence)) return;

    pending.sequences.add(sequence);
    if (records.length > 0) {
      // Early publication and interrupted reads both consume the pending stream.
      const matching = liveChannelRows(channel, records);
      if (matching.length !== records.length) pending.hasForeignRows = true;
      const appended = appendPendingStreamRecords(pending, matching);

      // Publish the first rows immediately, then double the visible prefix across the whole
      // request. A 400,000-record all-channel scan therefore causes O(log n) full-list merges
      // instead of one merge/sort/id remap for every 256-record batch or one-record channel.
      // Same-turn deliveries join the already queued publication.
      queueRequestVisibleRecords(channel, requestId, appended);
    }

    // A terminal can race the final batch. Keep the pending state until the consumer acknowledges
    // the drain; the records above remain available even after reconciliation has resolved.
    settlePendingStream(pending);
  }
);

listen<ComparisonBatch>("evtx-comparison-record-batch", (event) => {
  observeComparisonBatch(event.payload);
});

function observeStreamTerminal(terminal: StreamTerminal): void {
  const { channel, requestId, sequenceCount, totalRecords } = terminal;
  if (isComparisonRequestId(requestId)) {
    observeComparisonComplete(terminal);
    return;
  }
  if (!isCurrentRequest(requestId) || activeRequestIds.get(channel) !== requestId) return;
  if (!Number.isSafeInteger(sequenceCount) || sequenceCount < 0 ||
      !Number.isSafeInteger(totalRecords) || totalRecords < 0) return;
  const pending = pendingFor(channel, requestId) ?? createPendingStream(channel, requestId);
  if (pending.consumerAcknowledged) return;
  pending.terminal = { sequenceCount, totalRecords };
  pending.terminalSynthetic = false;
  settlePendingStream(pending);
}

listen<StreamTerminal>("evtx-record-stream-complete", (event) => observeStreamTerminal(event.payload));

function tailBatchSource(requestId: string, channel: string): string {
  const watch = tailWatches.get(requestId);
  if (watch) return liveCoverageSource(watch.machine, channel).source;
  // After Stop, the final flush can still fill a hole in the retained source.
  return retiringTailCoverage.get(tailSequenceKey(requestId, channel))?.source.source ??
    liveCoverageSource(useEvtxStore.getState().remoteMachine, channel).source;
}

listen<unknown>("evtx-tail-batch", (event) => {
  const payload = event.payload;
  if (!isEventLogTailBatch(payload, tailBatchSource)) return;
  const key = tailSequenceKey(payload.requestId, payload.channel);
  if (
    activeTailSourceRequestId === null ||
    !isCurrentRequest(activeTailSourceRequestId) ||
    activeTailRequestId === null ||
    activeTailOwners.get(payload.channel) !== payload.requestId
  ) {
    receiveRetiredTailBatch(payload, key);
    return;
  }
  const receipts = tailSequenceReceipts(key);
  if (receipts.received.has(payload.sequence)) return;
  markTailAppended(payload.records);

  const owner = tailCoverageOwner(payload.requestId, payload.channel);
  const delivery = tagLiveCoverageGaps(payload.coverageGaps, owner.source, owner.tailWatchGeneration);
  if (payload.records.length === 0 && payload.coverageGaps.length > 0 && delivery.length === 0) return;

  // A replacement may deliver before Start confirms it. Keep the rows and receipts.
  const pendingReplacement = payload.requestId !== activeTailRequestId &&
    pendingTailStarts.get(payload.requestId)?.has(payload.channel) === true;
  if (!pendingReplacement) activeTailModes.set(payload.channel, payload.mode);
  const previousNextSequence = receipts.nextSequence;
  receipts.received.add(payload.sequence);
  receipts.nextSequence = Math.max(previousNextSequence, payload.sequence + 1);

  // Start registers a watch. Only a row from its requested channel proves a read.
  const { channel, sequence } = payload;
  const generation = owner.tailWatchGeneration;
  const read = generation !== undefined && !precedesTailRead(owner, channel, sequence) &&
    payload.records.some((record) => record.channel === channel);
  if (read) latestTailReads.set(channel, { source: owner.source, generation, sequence });
  const ordered = reconcileTailUnread(delivery, owner, channel, sequence);

  const comparedChannels = pendingReplacement ? comparedChannelsOfComparison() : null;
  const previousRecords = comparedChannels?.includes(payload.channel) ? useEvtxStore.getState().records : null;
  useEvtxStore.setState((state) => {
    const merged = mergeRecordsPreservingSelection(
      state.records,
      state.selectedRecordId,
      payload.records
    );
    const { unreadSequences } = receipts;
    // A carried refusal predates this watch. Compare each current refusal at its own sequence.
    const prior = read
      ? reconcileTailUnread(state.tailCoverageGaps, owner, channel, -1, unreadSequences)
      : state.tailCoverageGaps;
    if (read) {
      for (const [key, range] of unreadSequences) {
        if (range.last < sequence) unreadSequences.delete(key);
        else if (range.first < sequence) range.first = range.last;
      }
    }
    for (const gap of ordered) {
      if (gap.unreadChannel !== channel || !matchesLiveCoverageSource(gap, owner.source)) continue;
      const key = unreadKey(gap);
      const range = unreadSequences.get(key);
      if (range) {
        range.first = Math.min(range.first, sequence);
        range.last = Math.max(range.last, sequence);
      } else {
        const carried = prior.some((previous) => previous.unreadChannel === channel &&
          matchesLiveCoverageSource(previous, owner.source) && unreadKey(previous) === key);
        unreadSequences.set(key, { first: carried ? -1 : sequence, last: sequence });
      }
    }
    return {
      ...merged,
      ...(pendingReplacement ? {} : {
        tailMode: aggregateTailMode([...activeTailModes.values()]),
        tailRequestId: activeTailRequestId,
        tailChannels: new Set([...state.tailChannels, payload.channel]),
      }),
      tailCoverageGaps: repairTailReceipt(prior, ordered, owner, previousNextSequence, sequence),
    };
  });
  // A replacement can deliver rows and then fail without ever entering tailChannels.
  // Each live run keeps its own channels array through synchronous progress and settlement.
  if (
    previousRecords !== null &&
    comparedChannelsOfComparison() === comparedChannels &&
    useEvtxStore.getState().records.length > previousRecords.length &&
    !previousRecords.some((record) => record.channel === payload.channel && isTailAppended(record))
  ) {
    cancelComparison();
  }
});

/** Takes everything received for `channel`, and reports whether it is contiguous. */
export function drainStreamedRecords(channel: string, requestId: string): {
  records: EvtxRecord[];
  missingSequences: number[];
} {
  const pending = pendingFor(channel, requestId);
  if (!pending || pending.requestId !== requestId) {
    return { records: [], missingSequences: [] };
  }
  return { records: pending.records, missingSequences: sequenceNumbers(pending) };
}

/**
 * A load path calls this only after merging the drained snapshot. Until then events may still
 * arrive after the terminal marker and must remain available for exactly-once draining.
 */
export function acknowledgeStreamedRecords(channel: string, requestId: string): void {
  const pending = pendingFor(channel, requestId);
  if (!pending) return;
  const remaining =
    pending.terminalGraceDeadline === undefined
      ? 0
      : pending.terminalGraceDeadline - Date.now();
  if (remaining > 0) {
    if (pending.acknowledgementTimer === undefined) {
      pending.acknowledgementTimer = setTimeout(() => {
        pending.acknowledgementTimer = undefined;
        if (pendingBatches.get(streamKey(channel, requestId)) === pending) {
          acknowledgeStreamedRecords(channel, requestId);
        }
      }, remaining);
    }
    return;
  }
  pending.consumerAcknowledged = true;
  clearTimeout(pending.terminalGraceTimer);
  pending.terminalGraceTimer = undefined;
  pending.waiters.length = 0;
  pendingBatches.delete(streamKey(channel, requestId));
  if (activeRequestIds.get(channel) === requestId) activeRequestIds.delete(channel);
}

/** Discards anything buffered for channels a query is about to start, and registers the request. */
export function resetStreamedRecords(channels: string[], requestId: string): void {
  for (const channel of channels) {
    const activeRequestId = activeRequestIds.get(channel);
    if (activeRequestId !== undefined) {
      queuedVisibleBatches.delete(streamKey(channel, activeRequestId));
      const activePending = pendingFor(channel, activeRequestId);
      if (activePending) cancelPendingStream(activePending);
      pendingBatches.delete(streamKey(channel, activeRequestId));
    }
    queuedVisibleBatches.delete(streamKey(channel, requestId));
    activeRequestIds.set(channel, requestId);
    createPendingStream(channel, requestId);
  }
}

/**
 * Stops the in-flight live channel query, if one is running.
 *
 * The backend flags the current request, its read loop stops between batches, and the query
 * resolves with the records already fetched plus a `cancelled` coverage gap. The gap keeps the
 * partial view honest, and a cancelled channel is not marked loaded, so Load stays available for
 * a fresh full read.
 *
 * Idempotent: cancelling a request that has already settled is a no-op on the backend.
 */
export async function cancelActiveLoad(): Promise<void> {
  if (!useEvtxStore.getState().isLoading) return;
  if (waitingForClear?.requestId === activeRequestId) {
    const restored = settledCriteria(waitingForClear.criteria, false);
    automaticLoad = null;
    const liveQuery = activeLiveQueryRequestId === activeRequestId;
    if (beginRequest(liveQuery ? "liveQuery" : undefined) === null) return;
    activeLiveQueryRequestId = null;
    useEvtxStore.setState({ ...restored, isLoading: false, loadingChannel: null, loadingProgress: null });
    return;
  }
  const stop = (liveQueryStop ??= requestLiveQueryStop(activeRequestId));
  const stopped = await stop;
  if (liveQueryStop !== stop) return;
  if (!stopped) liveQueryStop = null;
  if (!useEvtxStore.getState().isLoading) return;
  // Retire the queued criteria before a fresh edit can inherit them, even if
  // the stopped read has not delivered its final reply yet.
  if (activeReadCriteria && refreshRequested) {
    const restored = settledCriteria(activeReadCriteria, false);
    if (restored.timeWindow !== undefined) useEvtxStore.setState(restored);
  } else {
    discardQueuedRefresh();
  }
}

async function requestLiveQueryStop(requestId: string): Promise<boolean> {
  try {
    await invoke("evtx_cancel_channel_query", { requestId });
    return true;
  } catch (error) {
    console.warn("[evtx] Failed to cancel active load:", error);
    return false;
  }
}

// Stop can retire a queued refresh while leaving successful reads under older filters.
// Narrowing those reads is safe only when they cover the entire comparison.
function readCoversCriteria(
  read: LoadedChannelRead,
  requested: ServerFilter,
  anchorEpoch: number,
  lengthMs: number
): boolean {
  const { time } = read.filter;
  if (read.limit !== null || time?.kind === "between") return false;
  if (time && time.milliseconds !== lengthMs) {
    if (time.milliseconds < lengthMs || read.repliedEpoch - time.milliseconds > anchorEpoch - lengthMs) {
      return false;
    }
  }
  return serverPredicateCovers(read.filter, requested);
}

export function groupedLoadReads(
  reads: ReadonlyMap<string, ChannelReadRecord>,
  filterEventIds: string,
  filterLevels: Set<EvtxLevel>
): ReadonlyMap<string, ChannelReadRecord> {
  const requested = buildServerFilter("all", filterEventIds, filterLevels);
  return new Map([...reads].filter(([, read]) =>
    !read.serverFiltered || (read.filter !== undefined && serverPredicateCovers(read.filter, requested))
  ));
}

function serverPredicateCovers({ levels, eventIds }: ServerFilter, requested: ServerFilter): boolean {
  if (levels && !requested.levels?.every((level) => levels.includes(level))) return false;
  if (!eventIds) return true;
  if (!requested.eventIds) return false;

  // Check adjacent inclusive ranges without expanding them into individual IDs.
  const interval = (selector: EvtxEventIdSelector) =>
    selector.kind === "single" ? { low: selector.id, high: selector.id } : selector;
  const sorted = eventIds.map(interval).sort((a, b) => a.low - b.low);
  return requested.eventIds.every((selector) => {
    const { low, high } = interval(selector);
    let next = low;
    for (const loaded of sorted) {
      if (loaded.low > next) return false;
      next = Math.max(next, loaded.high + 1);
      if (next > high) return true;
    }
    return false;
  });
}

/**
 * Why a comparison cannot be made, in words that name only actions that exist: Load reads a channel
 * a stopped load left partly read, in full; deselecting leaves a channel out. No control reads a
 * capped channel in full. When nothing would remain to compare, it says so rather than promising a
 * result that does not exist.
 *
 * "Remain" means channels that would be compared: the loaded selected channels that are not listed,
 * and the listed ones that Load would bring in. A selected channel that was never loaded is not
 * compared, so deselecting around it leaves nothing.
 */
function incompleteCurrentPeriodDetail(
  capped: readonly string[],
  notReadInFull: readonly string[],
  compared: readonly string[]
): string {
  const listed = new Set([...capped, ...notReadInFull]);
  const othersRemain = notReadInFull.length > 0 || compared.some((channel) => !listed.has(channel));
  const causes = [
    ...(capped.length > 0
      ? [
          `${capped.join(", ")} reached the automatic load's cap of ${AUTO_LOAD_MAX_EVENTS.toLocaleString("en-US")} events`,
        ]
      : []),
    ...(notReadInFull.length > 0
      ? [
          `${notReadInFull.join(", ")} ${notReadInFull.length === 1 ? "was" : "were"} not read in full`,
        ]
      : []),
  ];
  const advice: string[] = [];
  if (notReadInFull.length > 0) {
    advice.push(
      `Load ${notReadInFull.join(", ")} to read ${notReadInFull.length === 1 ? "it" : "them"} in full.`
    );
  }
  if (capped.length > 0) {
    advice.push(
      othersRemain
        ? `Deselect ${capped.join(", ")} to compare the other channels.`
        : "No channel can be compared while every loaded selected channel is at the cap."
    );
  }
  return `${causes.join("; ")}, so the current period is only partly loaded. ${advice.join(" ")}`;
}

/**
 * The criteria a comparison counts under, other than the time window: the view's own channel
 * selection, levels, event IDs, search and quick filter, plus the columns and clock a quick filter
 * reads. The comparison counts its previous period with these, and whoever counts its current
 * period from the result (`countCurrentPeriod`) must count with the very same object, so the two
 * sides cannot be taken under different criteria. Any change to one of them cancels the comparison.
 */
export function comparisonVisibility(
  state: Pick<
    EvtxState,
    | "selectedChannels"
    | "filterLevels"
    | "filterEventIds"
    | "filterSearch"
    | "quickFilter"
    | "columnConfig"
    | "timeZoneMode"
  >
): ComparisonVisibility {
  return {
    selectedChannels: state.selectedChannels,
    filterLevels: state.filterLevels,
    filterEventIds: state.filterEventIds,
    filterSearch: state.filterSearch,
    quickFilter: state.quickFilter,
    visibleColumns: state.columnConfig.order,
    timeZoneMode: state.timeZoneMode,
  };
}

/**
 * Compares the current time window with the period of the same length immediately before it.
 *
 * Files are compared from the records already loaded, when they cover the previous period.
 * `nowEpoch` is the workspace's clock, the instant `isWithinTimeWindow` measures the window from,
 * and is used only for files. A live source's current period ends at the anchor, the earliest
 * instant a compared channel's current read was issued. A channel read later covers a window that
 * starts later, and the service evaluates a window at an instant after the invoke that is not
 * observed, so what each channel may lack from the start of the period is bounded from both sides
 * and stated. The workspace clock keeps moving after a load, and a criterion change hours later
 * must not move the comparison with it; neither does a load of a channel the comparison does not
 * include, nor a live tail, which reads only events that have not happened yet. The tail's events
 * stay on the grid, are never counted, and are named in a note as left out.
 *
 * A live source is queried again, once per loaded selected channel, with the view's own pushed-down
 * criteria and an explicit `between` window, under a request ID of its own: the events stream into
 * the comparison's aggregator and are discarded, never entering `records`. The outcome, including
 * why a comparison is unavailable or only partial, is published to `useComparisonStore`; it is
 * cleared when the source, channels, window or criteria change. The returned promise resolves when
 * the comparison settles, or is cancelled or superseded; a cancelled comparison does not hold it
 * for a read that has not replied.
 */
export async function comparePreviousPeriod(nowEpoch: number): Promise<void> {
  const state = useEvtxStore.getState();
  const notReady = state.isLoading
    ? "Events are still loading."
    : state.sourceMode === null
      ? "No source is open."
      : hasInvalidEventIdFilter(state.filterEventIds)
        ? "The event ID filter is not valid."
        : null;
  if (notReady !== null) {
    publishComparisonUnavailable("notReady", notReady);
    return;
  }

  if (state.timeRange !== null || state.recordScope !== null) {
    publishComparisonUnavailable(
      "notReady",
      "Clear the time range or record scope before comparing. These selections apply only to the loaded events."
    );
    return;
  }
  const visibility = comparisonVisibility(state);
  if (state.sourceMode === "files") {
    publishFilesComparison({
      records: state.records,
      window: state.timeWindow,
      anchorEpoch: nowEpoch,
      visibility,
      coverageDetails: state.coverageDetails,
      coverageGaps: state.coverageGaps,
      sourceCoverage: state.sourceManifest?.coverage ?? [],
    });
    return;
  }

  // Only channels the current view was counted from: a selected channel that was never loaded has
  // no current events, and counting its previous period would compare unlike sets.
  const selectedChannels = [...state.selectedChannels];
  const channels = selectedChannels.filter((channel) => state.loadedChannels.has(channel));

  // Where the current period ends: the earliest instant a compared channel's current read was
  // issued. The service evaluates a window after the invoke, at an instant this side does not
  // observe, so each channel's window ends at or after its own issue time, and the part of the
  // comparison's current period a later channel lacks is bounded below and above (see
  // `channelStartGap`). The workspace clock keeps moving after a load and is not used, and neither
  // is the tail: it reads only events that have not happened yet, so what lies between a read and
  // the tail's start is in neither the records nor a gap.
  const readEpochs = new Map<string, LoadedChannelRead>();
  for (const channel of channels) {
    const read = channelReadEpochs.get(channel);
    if (read !== undefined && Number.isFinite(read.issuedEpoch) && Number.isFinite(read.repliedEpoch)) {
      readEpochs.set(channel, read);
    }
  }
  // Until every compared channel is stamped this only tells a window that has no previous period
  // from one that has; it is never the anchor of a published result.
  const anchorEpoch =
    readEpochs.size > 0
      ? Math.min(...[...readEpochs.values()].map((read) => read.issuedEpoch))
      : nowEpoch;
  // Before anything about completeness: a window with no previous period cannot be fixed by loading.
  const windowResult = computePriorWindow(state.timeWindow, anchorEpoch);
  if (windowResult.status === "unavailable") {
    publishComparisonUnavailable(windowResult.reason, windowResult.detail);
    return;
  }
  const unstamped = channels.filter((channel) => !readEpochs.has(channel));
  if (unstamped.length > 0) {
    publishComparisonUnavailable(
      "notReady",
      `When ${unstamped.join(", ")} was read is not recorded, so the current period cannot be compared.`
    );
    return;
  }

  // The grid counts every selected channel that has records, wholly read or not. A channel left
  // partly on screen by a stopped load, or cut off at the automatic load's bound, is a slice of its
  // period; comparing a slice with a whole previous period would be a ratio of unlike sets.
  const channelsWithRecords = new Set(state.records.map((record) => record.channel));
  const notReadInFull = selectedChannels.filter(
    (channel) => channelsWithRecords.has(channel) && !state.loadedChannels.has(channel)
  );
  const capped = channels.filter((channel) => readEpochs.get(channel)?.limit === "automaticCap");
  if (notReadInFull.length > 0 || capped.length > 0) {
    publishComparisonUnavailable(
      "currentPeriodIncomplete",
      incompleteCurrentPeriodDetail(capped, notReadInFull, channels)
    );
    return;
  }

  const requested = buildServerFilter("all", state.filterEventIds, state.filterLevels);
  const stale = [...readEpochs]
    .filter(([, read]) => !readCoversCriteria(read, requested, anchorEpoch, windowResult.prior.lengthMs))
    .map(([channel]) => channel);
  if (stale.length > 0) {
    publishComparisonUnavailable(
      "currentPeriodIncomplete",
      `Refresh ${stale.join(", ")} before comparing. The loaded events do not cover the current filters and time window.`
    );
    return;
  }

  // What is short in the current period of the channels compared. These do not stop a comparison,
  // but a ratio against a clean previous period would otherwise read as complete.
  // One list per cause, so the comparison limits each on its own.
  const missingStarts = new Set<string>();
  const possibleStarts = new Set<string>();
  const reportedGaps = new Set<string>();
  const currentPeriodHoleChannels = new Set<string>();
  for (const [channel, read] of readEpochs) {
    for (const message of read.unmatchedErrors) {
      reportedGaps.add(message);
      currentPeriodHoleChannels.add(channel);
    }
    if (read.filter.time?.kind !== "last" || read.filter.time.milliseconds !== windowResult.prior.lengthMs) continue;
    const startGap = channelStartGap(channel, read, anchorEpoch, windowResult.prior.lengthMs);
    if (startGap !== null) {
      (startGap.definite ? missingStarts : possibleStarts).add(startGap.text);
      currentPeriodHoleChannels.add(channel);
    }
  }
  const textCriterion = messageTextCriterionActive(visibility);
  // A sibling watch can report an unread selection before the next refresh carries it forward.
  const currentCoverage = mergeStructuredCoverageGaps(state.coverageDetails, selectedUnreadGaps(state, channels));
  for (const detail of currentCoverage) {
    if (isTailDeliveryLoss(detail) || (detail.kind === "provider" && !textCriterion)) continue;
    // A denied selection can have no rows to compare, but its gap still limits the current period.
    const concerned = selectedChannels.filter((channel) =>
      coverageDetailBelongsToChannel(detail, channel, state.remoteMachine)
    );
    if (concerned.length > 0) {
      reportedGaps.add(formatCoverageGap(detail));
      for (const channel of concerned) currentPeriodHoleChannels.add(channel);
    }
  }
  // Tail delivery losses are excluded because the comparison never counts appended events.

  // Keep the exclusion policy in the comparison result. Charts count excluded rows
  // from the displayed snapshot because the tail can append after this comparison starts.
  const comparedChannels = new Set(channels);
  let hasTailForComparedChannels = state.tailRequestId !== null &&
    channels.some((channel) => state.tailChannels.has(channel));
  const unplaced: EvtxRecord[] = [];
  for (const record of state.records) {
    if (!comparedChannels.has(record.channel)) continue;
    if (isTailAppended(record)) hasTailForComparedChannels = true;
    else if (isUnplaced(record)) unplaced.push(record);
  }
  if (unplaced.length > 0) {
    for (const { channel } of selectVisibleRecords({
      ...visibility, records: unplaced, timeRange: null, scopeRecords: null,
    })) {
      currentPeriodHoleChannels.add(channel);
      reportedGaps.add(`${channel}: a visible event has no usable timestamp or level and could not be counted.`);
    }
  }
  const notes: string[] = [];
  // A collector's forwarded events arrive through subscriptions, in batches, after they were
  // written. The current period was read once; the previous period is read later and includes its
  // own late arrivals, so the current side can be low against it.
  if (channels.some((channel) => channel.toLowerCase() === "forwardedevents")) {
    notes.push(
      "ForwardedEvents is delivered by subscriptions; events written to it after the read are not counted, so the current period can be low against the previous period."
    );
  }

  let scansStarted = false;
  const session = beginLiveComparison({
    window: state.timeWindow,
    anchorEpoch,
    remote: state.remoteMachine !== null,
    notes,
    hasTailForComparedChannels,
    currentPeriodGaps: [[...missingStarts], [...possibleStarts], [...reportedGaps]],
    currentPeriodHoleChannels: [...currentPeriodHoleChannels],
    channels,
    visibility,
    cancelQuery: (requestId) => {
      if (!scansStarted) return;
      invoke("evtx_cancel_channel_query", { requestId }).catch((error: unknown) => {
        console.warn("[evtx] Failed to cancel the previous-period comparison:", error);
      });
    },
  });
  if (!session) return;

  const remoteMachine = state.remoteMachine;
  const filter: ServerFilter = {
    ...requested,
    time: { kind: "between", from: session.prior.from, to: session.prior.to },
  };
  const request = { requestId: session.requestId };
  const projection = comparisonProjection(visibility);
  const pool = (async () => {
    try {
      await invoke("evtx_register_channel_query", request);
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      for (const channel of channels) session.failed(channel, reason);
      return;
    }
    if (!session.isActive()) return;

    scansStarted = true;
    await mapWithConcurrency(channels, MAX_CONCURRENT_CHANNEL_QUERIES, async (channel) => {
      if (!session.isActive()) return;
      let result: EvtxParseResult;
      try {
        // A cap would make the previous period a different sample from the one
        // it is compared with. The comparison discards batches after counting.
        result = await invokeChannelQuery(
          session.requestId,
          remoteMachine,
          channel,
          null,
          filter,
          projection
        );
      } catch (error) {
        session.failed(channel, error instanceof Error ? error.message : String(error));
        return;
      }
      session.replied(channel, result);
    });
  })().finally(async () => {
    // Keep the shared flag until all issued workers have settled, even when the UI returns early.
    try {
      await invoke("evtx_release_channel_query", request);
    } catch (error) {
      console.warn("[evtx] Failed to release the previous-period query:", error);
    }
  });
  // The UI returns on cancel or supersession while the pool drains and releases the group.
  // The session drops late replies.
  pool.catch((error: unknown) => {
    console.debug("[evtx] A previous-period comparison read ended in an error:", error);
  });
  await Promise.race([pool, session.done]);
  await session.done;
}
