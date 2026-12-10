import { create } from "zustand";
import {
  assertParseResultShape,
  formatCoverageGap,
  mergeCoverageGaps,
  mergeStructuredCoverageGaps,
  sourceCoverageMessages,
} from "./evtx-coverage";
import type { EvtxTimeZoneMode } from "./evtx-time";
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
    a.timestampEpoch - b.timestampEpoch ||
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

  const fingerprint = JSON.stringify([
    record.sourceLabel,
    record.channel,
    record.timestamp,
    record.timestampEpoch,
    record.provider,
    record.eventId,
    record.level,
    record.computer,
    record.message,
    record.eventData.map((field) => [field.name, field.value]),
    record.rawXml,
    record.originKind ?? "event",
    record.task,
    record.opcode,
    record.processId,
    record.activityId,
    record.relatedActivityId,
    record.sessionId,
    record.deviceId,
    record.userId,
    record.processStartTime,
    record.threadId,
    record.userSid,
    record.keywords,
  ]);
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
  if (bucket === record) return bucket;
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
    if (recordFingerprint(records[current]) === fingerprint) occurrence++;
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

const tailSequences = new Map<string, Set<number>>();
const tailSequenceSnapshots = new Map<string, Set<number>>();

function tailSequenceKey(requestId: string, channel: string): string {
  return `${requestId}\u0000${channel}`;
}

function aggregateTailMode(modes: EvtxLiveMode[]): EvtxLiveMode {
  const unique = new Set(modes);
  if (unique.size === 0) return "unsupported";
  if (unique.size > 1) return "mixed";
  return modes[0];
}

type TailStopOutcome = {
  requestId: string;
  channel: string;
  attempt: number;
  status?: EvtxTailStatus;
  error?: string;
};

// A stale cleanup failure stays visible until that exact request/channel stop succeeds. The key is
// intentionally request-scoped so a retry cannot remove a current tail's unrelated gap.
const staleTailStopFailures = new Map<string, string>();
const tailStopGapOwners = new Map<string, Set<string>>();

function rememberTailStopGapOwner(gap: string, owner: string): void {
  let owners = tailStopGapOwners.get(gap);
  if (!owners) {
    owners = new Set<string>();
    tailStopGapOwners.set(gap, owners);
  }
  owners.add(owner);
}

function forgetTailStopGapOwner(gap: string, owner: string): boolean {
  const owners = tailStopGapOwners.get(gap);
  if (!owners?.delete(owner)) return false;
  if (owners.size === 0) tailStopGapOwners.delete(gap);
  return owners.size === 0;
}

function canUpdateStaleTailGap(requestId: string): boolean {
  const state = useEvtxStore.getState();
  return (
    (state.tailRequestId === null || state.tailRequestId === requestId) &&
    (activeTailRequestId === null || activeTailRequestId === requestId)
  );
}

function reportStaleTailStopOutcome(outcome: TailStopOutcome): void {
  if (!isLatestTailStop(outcome)) return;
  const failureKey = tailSequenceKey(outcome.requestId, outcome.channel);
  if (outcome.error) {
    const gap = `${outcome.channel}: live tail stop failed (${outcome.error})`;
    const previousGap = staleTailStopFailures.get(failureKey);
    if (previousGap !== undefined && previousGap !== gap) {
      forgetTailStopGapOwner(previousGap, failureKey);
    }
    staleTailStopFailures.set(failureKey, gap);
    rememberTailStopGapOwner(gap, failureKey);
    if (!canUpdateStaleTailGap(outcome.requestId)) return;
    useEvtxStore.setState((state) => ({
      tailCoverageGaps: mergeCoverageGaps(
        state.tailCoverageGaps.filter((currentGap) => currentGap !== previousGap),
        [gap]
      ),
    }));
    return;
  }

  const gap = staleTailStopFailures.get(failureKey);
  if (!gap) return;
  staleTailStopFailures.delete(failureKey);
  if (!forgetTailStopGapOwner(gap, failureKey)) return;
  if (!canUpdateStaleTailGap(outcome.requestId)) return;
  useEvtxStore.setState((state) => ({
    tailCoverageGaps: state.tailCoverageGaps.filter((currentGap) => currentGap !== gap),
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
const tailStopInFlight = new Map<string, Promise<TailStopOutcome>>();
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
  rememberTailStop(requestId, channel);
  const key = tailSequenceKey(requestId, channel);
  const existing = tailStopInFlight.get(key);
  if (existing) return existing;

  const attempt = ++tailStopGeneration;
  tailStopLatestAttempts.set(key, attempt);
  const operation = Promise.resolve()
    .then(() =>
      invoke<EvtxTailStatus>("evtx_stop_tail", {
        requestId,
        channel,
      })
    )
    .then(
      (status) => {
        if (tailStopLatestAttempts.get(key) === attempt) {
          tailStopInFlight.delete(key);
          forgetTailStop(requestId, channel);
          tailSequences.delete(key);
          tailSequenceSnapshots.delete(key);
        }
        return { requestId, channel, attempt, status };
      },
      (error: unknown) => {
        if (tailStopLatestAttempts.get(key) === attempt) {
          tailStopInFlight.delete(key);
          rememberTailStop(requestId, channel);
        }
        return {
          requestId,
          channel,
          attempt,
          error: error instanceof Error ? error.message : String(error),
        };
      }
    );
  tailStopInFlight.set(key, operation);
  return operation;
}

function isLatestTailStop(outcome: TailStopOutcome): boolean {
  return tailStopLatestAttempts.get(tailSequenceKey(outcome.requestId, outcome.channel)) === outcome.attempt;
}

let requestGeneration = 0;
let activeRequestId = "initial";
/**
 * The request the operator stopped (`cancelActiveLoad`), so the load that ends under it knows it was
 * stopped. Cleared when the next request begins.
 */
let stoppedRequestId: string | null = null;
/**
 * The server criteria the active request reads with, remembered by each load next to its own filter
 * snapshot (so a criterion that load itself adjusts, like the first live load's window, is what is
 * kept). A load that ends with a change queued that will not be replayed (it was stopped, its source
 * dropped, or it failed before reading) restores exactly these.
 */
let requestCriteria: { requestId: string; criteria: FilterSnapshot } | null = null;
let tailGeneration = 0;
let activeTailRequestId: string | null = null;
let activeTailSourceRequestId: string | null = null;
let activeTailChannels = new Set<string>();
const pendingTailStarts = new Map<string, Set<string>>();

function resolveTailStart(requestId: string, channel: string): void {
  const channels = pendingTailStarts.get(requestId);
  channels?.delete(channel);
  if (channels?.size === 0) pendingTailStarts.delete(requestId);
}

function captureTailSequenceSnapshot(requestId: string, channel: string): void {
  const key = tailSequenceKey(requestId, channel);
  tailSequenceSnapshots.set(key, new Set(tailSequences.get(key) ?? []));
}

function isCurrentTailStart(requestId: string, sourceRequestId: string): boolean {
  return (
    activeTailRequestId === requestId &&
    activeTailSourceRequestId === sourceRequestId &&
    isCurrentRequest(sourceRequestId)
  );
}

/**
 * Stops a backend tail whose start completed after its request was superseded. This deliberately
 * does not touch Zustand state: only the current start owns the visible tail identity.
 */
function cleanupStaleTailStart(
  requestId: string,
  sourceRequestId: string,
  channels: Iterable<string>
): void {
  if (isCurrentTailStart(requestId, sourceRequestId)) return;
  for (const channel of channels) {
    captureTailSequenceSnapshot(requestId, channel);
    observeStaleTailStop(requestId, channel);
  }
}

/** Detaches an existing start before assigning a newer tail request. */
function supersedeActiveTailStart(): void {
  const staleRequestId = activeTailRequestId;
  const staleChannels = new Set(activeTailChannels);
  activeTailRequestId = null;
  activeTailSourceRequestId = null;
  activeTailChannels = new Set<string>();
  if (!staleRequestId) return;

  for (const channel of staleChannels) {
    // A start still pending must be stopped after it resolves; stopping before it resolves can
    // race the backend registration and leave the newly-created worker orphaned.
    if (pendingTailStarts.get(staleRequestId)?.has(channel)) continue;
    captureTailSequenceSnapshot(staleRequestId, channel);
    observeStaleTailStop(staleRequestId, channel);
  }
}

function retryPendingTailStops(): void {
  for (const [requestId, channels] of pendingTailStops) {
    if (
      activeTailRequestId === requestId &&
      activeTailSourceRequestId === activeRequestId
    ) {
      continue;
    }
    for (const channel of channels) observeStaleTailStop(requestId, channel);
  }
}

function beginRequest(): string {
  const staleTailRequestId = activeTailRequestId;
  const staleTailChannels = new Set(activeTailChannels);
  const cleanupRequests = new Map<string, Set<string>>();
  for (const [requestId, channels] of pendingTailStops) {
    cleanupRequests.set(requestId, new Set(channels));
  }
  if (staleTailRequestId) {
    let channels = cleanupRequests.get(staleTailRequestId);
    if (!channels) {
      channels = new Set<string>();
      cleanupRequests.set(staleTailRequestId, channels);
    }
    for (const channel of staleTailChannels) {
      captureTailSequenceSnapshot(staleTailRequestId, channel);
      // A start still pending must be stopped after it resolves; stopping before it resolves can
      // race the backend registration and leave the newly-created worker orphaned.
      if (pendingTailStarts.get(staleTailRequestId)?.has(channel)) continue;
      channels.add(channel);
    }
  }
  activeTailRequestId = null;
  activeTailSourceRequestId = null;
  activeTailChannels = new Set<string>();
  activeRequestId = `event-log-${++requestGeneration}`;
  stoppedRequestId = null;
  // A new request supersedes every stale tail cleanup represented above. Remove its old failure
  // records before clearing the gap-owner index, otherwise a later stop completion can retain
  // request-scoped state that no longer has a visible owner.
  for (const requestId of cleanupRequests.keys()) {
    const prefix = `${requestId}\u0000`;
    for (const failureKey of staleTailStopFailures.keys()) {
      if (failureKey.startsWith(prefix)) staleTailStopFailures.delete(failureKey);
    }
  }
  // Drop the visible tail identity before any asynchronous stale-stop completion can observe it.
  // Some load paths (notably channel enumeration) do not otherwise rewrite these fields.
  tailStopGapOwners.clear();
  useEvtxStore.setState({
    tailMode: null,
    tailRequestId: null,
    tailChannels: new Set<string>(),
    tailCoverageGaps: [],
  });
  for (const [requestId, channels] of cleanupRequests) {
    for (const channel of channels) observeStaleTailStop(requestId, channel);
  }
  // A superseded load can be waiting for a terminal event that will never arrive. Resolve those
  // waiters before dropping the map so stale callers can observe the new request and return.
  cancelAllPendingStreams();
  tailSequences.clear();
  return activeRequestId;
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

function invokeEventQuery<T>(
  requestId: string,
  remoteMachine: string | null,
  channels: string[],
  maxEvents: number | null,
  filter: EventQueryFilterSubset
): Promise<T> {
  if (remoteMachine) {
    return invoke<T>("evtx_query_remote_channels", {
      machine: remoteMachine,
      channels,
      maxEvents,
      filter,
      requestId,
    });
  }

  return invoke<T>("evtx_query_channels", { channels, maxEvents, filter, requestId });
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
    counts: countScopeReferences(
      references,
      scope.counts.noUsableIdentity,
      scope.counts.bounded,
      scope.counts.unresolved,
    ),
  };
}

interface EvtxState {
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
  loadStartTime: number | null;
  loadElapsedMs: number | null;
  loadError: string | null;
  coverageGaps: string[];
  sourceManifest: EventLogSourceManifest | null;
  selectedChannels: Set<string>;
  loadedChannels: Set<string>;
  /**
   * The source (`sourceKeyOf`) whose load last completed, set as a load ends and cleared with the
   * source. The workspace shows its full-screen spinner only for a source whose first load has not
   * completed, so a refetch that starts in the same tick as the end of the first load cannot bring
   * the spinner back.
   */
  completedSourceKey: string | null;
  /**
   * Structured parser locations behind `coverageGaps`. The legacy strings remain for live
   * streaming diagnostics, while file recovery gaps retain chunk/record identity here.
   */
  coverageDetails: EvtxCoverageGap[];
  archiveMembers: EvtxArchiveMember[];
  filterLevels: Set<EvtxLevel>;
  filterEventIds: string;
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
  tailRequestId: string | null;
  tailChannels: Set<string>;
  tailCoverageGaps: string[];
  supersedePendingLoad: () => number;
  parseFiles: (paths: string[]) => Promise<void>;
  parseManifest: (manifest: EventLogSourceManifest) => Promise<void>;
  enumerateChannels: () => Promise<void>;
  enumerateLocalChannels: () => Promise<void>;
  enumerateRemoteChannels: (machine: string) => Promise<void>;
  /**
   * `boundedChannels` are read to the refetch bound (`AUTO_LOAD_MAX_EVENTS`) instead of `maxEvents`:
   * channels the operator did not ask to load, which a replay reads again only to keep their records
   * from sitting under criteria they were not read with.
   */
  queryChannels: (
    channels: string[],
    maxEvents?: number,
    boundedChannels?: readonly string[]
  ) => Promise<void>;
  loadSelectedChannels: () => Promise<void>;
  refreshLoadedChannels: () => Promise<void>;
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
    coverageDetails: result.coverageGaps ?? [],
    archiveMembers: result.archiveMembers ?? [],
    selectedChannels: channelNames,
    selectedRecordId: null,
    tailMode: null,
    tailRequestId: null,
    tailChannels: new Set<string>(),
    tailCoverageGaps: [],
  };
}

export const useEvtxStore = create<EvtxState>()((set, get) => {
  let refreshScheduled = false;
  let refreshRequested = false;
  const refreshBeforeLoad = () => {
    refreshRequested = true;
    if (refreshScheduled) return;
    refreshScheduled = true;
    queueMicrotask(() => {
      refreshScheduled = false;
      const state = get();
      if (state.isLoading) return;
      refreshRequested = false;
      // An operator change while idle on a live source reads again the channels that hold records:
      // the loaded ones, and those a Stop or a failure left only partly read. That is a new request,
      // not a replay of a stopped one, and it keeps the criteria shown equal to the ones the records
      // were read with. With no records at all there is nothing to reconcile and nothing is read.
      if (state.sourceMode !== "live") return;
      const holders = [
        ...new Set([...state.loadedChannels, ...state.records.map((record) => record.channel)]),
      ];
      if (holders.length > 0) void refreshChannels(holders);
    });
  };

  const currentServerFilterKey = () => {
    const { timeWindow, filterEventIds, filterLevels } = get();
    return serverFilterKey(timeWindow, filterEventIds, filterLevels);
  };
  // Refetches only when the setter changed the request the service would receive.
  const refreshIfServerFilterChanged = (before: string) => {
    if (currentServerFilterKey() !== before) refreshBeforeLoad();
  };

  /**
   * Forgets a change that was queued for the source being replaced, so it cannot replay on the new
   * one, and the snapshot that went with it.
   */
  const dropQueuedChange = () => {
    refreshRequested = false;
    requestCriteria = null;
  };

  /**
   * The one rule for a before-load change made while a load ran (`refreshRequested`), applied where
   * every kind of load ends: the channel refetch, the explicit Load and the first live load. The
   * invariant it keeps is literal: after every load end, either the criteria the controls show equal
   * the criteria the loaded data was read with, or exactly one replay runs, so at every load end a
   * window, level list or Event ID list is not left over data read with another one. The one state
   * outside a load end is a source that is not live, holding fragments, with a criterion changed while
   * idle: nothing is read there, by the ruling that only a live source is read.
   *
   * `settleQueuedChange` is the restore half: for every queued change that will not be replayed it
   * returns the criteria the load read with, to be written in the same `set` that clears `isLoading`
   * (never through the setters, which would queue a read, and never a frame later, which would show
   * the new window over old data). A change is not replayed when the operator stopped the load (Stop
   * means stop: no read starts on its own), or when the source is no longer live once the load has
   * ended (a remote refetch or first load that failed everywhere drops to no source), or when the load
   * failed before reading anything. A Stop leaves no cancelled gap on a channel whose scan had already
   * finished, or when the cancel failed, and a dropped source leaves fragments, so the coverage banner
   * cannot be relied on to say the criteria differ. Quick filter and search are not server criteria
   * and stay as the operator left them. `endingSourceMode` is the source mode the load's final `set`
   * writes, which is what `takeQueuedChange` will see.
   */
  const settleQueuedChange = (
    requestId: string,
    endingSourceMode: EvtxSourceMode
  ): Partial<EvtxState> => {
    if (!refreshRequested) return {};
    if (requestId !== stoppedRequestId && endingSourceMode === "live") return {};
    refreshRequested = false;
    const kept = requestCriteria?.requestId === requestId ? requestCriteria.criteria : null;
    return kept
      ? {
          timeWindow: kept.timeWindow,
          filterEventIds: kept.filterEventIds,
          filterLevels: new Set(kept.filterLevels),
        }
      : {};
  };

  /**
   * The replay half, evaluated after the load has ended: true when the caller should read again now,
   * which is exactly when `settleQueuedChange` left the queued change alone. A stopped load never
   * replays. Otherwise the caller replays against the channels its finished load attempted, not only
   * those that ended usable, so a load in which every channel failed still applies the newer
   * criterion once. An explicit Load also reads again every channel that holds records (to the
   * refetch bound, since it did not ask for them), so no channel's records are left under a window
   * they were not read with. Only a live source replays: a remote refetch or first load that failed everywhere
   * has dropped to no source, while an explicit Load never drops the source, so a remote Load that
   * failed everywhere stays live and replays once. Nothing retries: the flag is set only by an
   * operator change.
   */
  const takeQueuedChange = (finishedRequestId: string): boolean => {
    if (!refreshRequested) return false;
    refreshRequested = false;
    if (finishedRequestId === stoppedRequestId) return false;
    return get().sourceMode === "live";
  };

  /** Re-reads `loaded` with the current criteria: the channel refetch. */
  const refreshChannels = async (loaded: string[]): Promise<void> => {
    const state = get();
    if (loaded.length === 0) return;
    const requestId = beginRequest();
    const generation = state.loadGeneration + 1;
    const remoteMachine = state.remoteMachine;
    const startTime = performance.now();
    captureSelectedRecord(get().records, get().selectedRecordId);
    invalidateAllStreamedRecords(requestId);
    set({
      records: [],
      loadedChannels: new Set<string>(),
      selectedRecordId: null,
      sourceManifest: null,
      loadGeneration: generation,
      isLoading: true,
      loadError: null,
      loadStartTime: startTime,
      loadElapsedMs: null,
      coverageGaps: [],
      coverageDetails: [],
      archiveMembers: [],
    });
    const filterSnapshot = snapshotFilterInputs(
      get().timeWindow,
      get().filterEventIds,
      get().filterLevels
    );
    requestCriteria = { requestId, criteria: filterSnapshot };
    for (const channel of loaded) resetStreamedRecords([channel], requestId);
    // Refresh invokes the streaming command directly, so drain its batch before merging the
    // command reply (which intentionally carries only records not emitted in batches). Channel
    // completion metadata is published once after every worker settles; publishing it once per
    // channel can synchronously restart hundreds of React external-store subscribers.
    const results = await mapWithConcurrency(
      loaded,
      MAX_CONCURRENT_CHANNEL_QUERIES,
      async (channel) => {
        if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) {
          return { channel, result: null, error: null, stale: true };
        }
        try {
          const result = await invokeEventQuery<EvtxParseResult>(
            requestId,
            remoteMachine,
            [channel],
            hasInvalidEventIdFilter(filterSnapshot.filterEventIds) ? 0 : AUTO_LOAD_MAX_EVENTS,
            buildServerFilter(
              filterSnapshot.timeWindow,
              filterSnapshot.filterEventIds,
              filterSnapshot.filterLevels
            )
          );
          observeStreamReply(channel, requestId, { kind: "success" });
          return { channel, result, error: null, stale: false };
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          observeStreamReply(channel, requestId, { kind: "error", message });
          return { channel, result: null, error: message, stale: false };
        }
      }
    );
    if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
    const recordsToMerge: EvtxRecord[] = [];
    const eventCounts = new Map<string, number>();
    const channelUsability = new Map<string, boolean>();
    const reportedGaps: string[] = [];
    const reportedDetails: EvtxCoverageGap[] = [];
    let loadError: string | null = null;

    for (const { channel, result, error, stale } of results) {
      if (stale || !isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
      const context = remoteMachine ? `${remoteMachine}/${channel}` : channel;
      try {
        if (!result) {
          await waitForStreamReconciliation(channel, requestId);
          if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
          appendRecords(recordsToMerge, drainStreamedRecords(channel, requestId).records);
          acknowledgeStreamedRecords(channel, requestId);
          const message = error ?? "unknown error";
          console.warn(`[evtx] Refresh failed for ${context}: ${message}`);
          loadError ??= `${context}: ${message}`;
          reportedGaps.push(`${context}: not read (${message})`);
          channelUsability.set(channel, false);
          continue;
        }

        await waitForStreamReconciliation(channel, requestId);
        if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
        const reconciliation = reconcileStreamedResult(
          channel,
          requestId,
          result,
          context,
          AUTO_LOAD_MAX_EVENTS
        );
        if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
        const { checked, records } = reconciliation;
        appendRecords(recordsToMerge, records);
        for (const resultChannel of result.channels) {
          eventCounts.set(resultChannel.name, resultChannel.eventCount);
        }
        reportedGaps.push(...reconciliation.gaps);
        reportedDetails.push(...checked.coverageGaps);
        channelUsability.set(
          channel,
          hasUsableChannelData(
            records.length,
            result.channels.find((candidate) => candidate.name === channel)?.eventCount ?? 0,
            reconciliation.gaps.length,
            reconciliation.missingSequences.length > 0 || reconciliation.recordShortfall,
            checked.coverageGaps.some((gap) => gap.kind === "cancelled")
          )
        );
        acknowledgeStreamedRecords(channel, requestId);
      } catch (processingError) {
        if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
        appendRecords(recordsToMerge, drainStreamedRecords(channel, requestId).records);
        acknowledgeStreamedRecords(channel, requestId);
        const message =
          processingError instanceof Error ? processingError.message : String(processingError);
        console.warn(`[evtx] Failed to process refreshed ${context}: ${message}`);
        loadError ??= `${context}: ${message}`;
        reportedGaps.push(`${context}: not read (${message})`);
        channelUsability.set(channel, false);
      }
    }

    const finalState = get();
    const merged = mergeRecordsPreservingSelection(
      finalState.records,
      finalState.selectedRecordId,
      recordsToMerge
    );
    const loadedChannels = new Set(
      [...channelUsability].filter(([, usable]) => usable).map(([channel]) => channel)
    );
    const nextCoverageGaps = mergeCoverageGaps(finalState.coverageGaps, reportedGaps);
    const remoteRefreshFailed =
      remoteMachine !== null &&
      loadedChannels.size === 0 &&
      nextCoverageGaps.length > 0;
    clearVisibleRequestPublication(requestId);
    const endingSourceMode = remoteRefreshFailed ? null : finalState.sourceMode;
    set({
      ...merged,
      channels: finalState.channels.map((channel) => ({
        ...channel,
        eventCount: eventCounts.get(channel.name) ?? channel.eventCount,
      })),
      loadedChannels,
      coverageGaps: nextCoverageGaps,
      coverageDetails: mergeStructuredCoverageGaps(
        finalState.coverageDetails,
        reportedDetails
      ),
      sourceMode: endingSourceMode,
      isLoading: false,
      loadError,
      loadingChannel: null,
      loadingProgress: null,
      loadElapsedMs: performance.now() - startTime,
      ...settleQueuedChange(requestId, endingSourceMode),
    });
    if (takeQueuedChange(requestId)) void refreshChannels(loaded);
  };

  return ({
  records: [],
  remoteMachine: null,
  channels: [],
  sourceMode: null,
  sourcePaths: [],
  isLoading: false,
  loadError: null,
  loadingChannel: null,
  loadingProgress: null,
  loadStartTime: null,
  loadElapsedMs: null,
  loadGeneration: 0,
  coverageGaps: [],
  coverageDetails: [],
  archiveMembers: [],
  sourceManifest: null,
  selectedChannels: new Set<string>(),
  loadedChannels: new Set<string>(),
  completedSourceKey: null,
  filterLevels: new Set<EvtxLevel>(EVTX_LEVELS),
  filterEventIds: "",
  filterSearch: "",
  filterSearchDraft: null,
  quickFilter: { ...DEFAULT_QUICK_FILTER },
  quickFilterDraft: null,
  timeZoneMode: "local" as EvtxTimeZoneMode,
  timeWindow: "24h",
  timeRange: null,
  recordScope: null,
  columnConfig: defaultColumnConfig(),
  groupBy: [],
  collapsedGroups: new Set<string>(),
  sortField: "time",
  sortDirection: "asc",
  selectedRecordId: null,
  tailMode: null,
  tailRequestId: null,
  tailChannels: new Set<string>(),
  tailCoverageGaps: [],
  supersedePendingLoad: () => {
    const generation = get().loadGeneration + 1;
    set({ loadGeneration: generation });
    return generation;
  },
  parseFiles: async (paths) => {
    const previousTimeWindow = get().timeWindow;
    const generation = get().loadGeneration + 1;
    const requestId = beginRequest();
    preservedSelectedRecordKey = null;
    invalidateAllStreamedRecords(requestId);
    dropQueuedChange();
    set({
      loadGeneration: generation,
      records: [],
      channels: [],
      sourceMode: null,
      sourcePaths: [],
      remoteMachine: null,
      loadedChannels: new Set<string>(),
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
    preservedSelectedRecordKey = null;
    invalidateAllStreamedRecords(requestId);
    dropQueuedChange();
    set({
      loadGeneration: generation,
      records: [],
      channels: [],
      sourceMode: null,
      sourcePaths: manifest.entries.map((entry) => entry.path),
      remoteMachine: null,
      loadedChannels: new Set<string>(),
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
    const run = (async () => {
      const generation = get().loadGeneration + 1;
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
      const filterSnapshot = snapshotFilterInputs(
        get().timeWindow,
        get().filterEventIds,
        get().filterLevels
      );
      requestCriteria = { requestId, criteria: filterSnapshot };
      try {
        const remoteMachine = get().remoteMachine;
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
        const emptyRemoteGaps =
          remoteMachine && channels.length === 0
            ? [`${remoteMachine}: remote source is empty (no channels available)`]
            : [];

        // Show channels immediately, then load events in parallel
        const selectedNames = new Set(availableCore);
        const startTime = performance.now();
        captureSelectedRecord(get().records, get().selectedRecordId);
        set({
          channels: updatedChannels,
          sourceMode: "live",
          sourcePaths: [],
          remoteMachine,
          sourceManifest: null,
          isLoading: true,
          loadError: null,
          coverageGaps: emptyRemoteGaps,
          loadStartTime: startTime,
          coverageDetails: [],
          archiveMembers: [],
          loadElapsedMs: null,
          selectedChannels: selectedNames,
          loadedChannels: new Set<string>(),
          records: [],
          selectedRecordId: null,
        });
        // Live query records arrive through the batch event. This path invokes the backend directly
        // rather than through queryChannels, so it must drain the same stream before merging.
        const mergeResult = (ch: string, reconciliation: StreamReconciliation) => {
          if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
          const state = get();
          const { checked, result, records, gaps } = reconciliation;
          const merged = mergeRecordsPreservingSelection(
            state.records,
            state.selectedRecordId,
            records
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
          if (channelHasUsableData) newLoaded.add(ch);
          else newLoaded.delete(ch);

          set({
            ...merged,
            channels: newChannels,
            loadedChannels: newLoaded,
            loadElapsedMs: performance.now() - startTime,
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
            const context = remoteMachine ? `${remoteMachine}/${ch}` : ch;
            resetStreamedRecords([ch], requestId);
            try {
              const result = await invokeEventQuery<EvtxParseResult>(
                requestId,
                remoteMachine,
                [ch],
                hasInvalidEventIdFilter(filterSnapshot.filterEventIds) ? 0 : AUTO_LOAD_MAX_EVENTS,
                buildServerFilter(
                  filterSnapshot.timeWindow,
                  filterSnapshot.filterEventIds,
                  filterSnapshot.filterLevels
                )
              );
              observeStreamReply(ch, requestId, { kind: "success" });
              if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
              await waitForStreamReconciliation(ch, requestId);
              if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
              const reconciliation = reconcileStreamedResult(
                ch,
                requestId,
                result,
                context,
                AUTO_LOAD_MAX_EVENTS
              );
              if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
              mergeResult(ch, reconciliation);
              acknowledgeStreamedRecords(ch, requestId);
            } catch (e) {
              if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
              const msg = e instanceof Error ? e.message : String(e);
              observeStreamReply(ch, requestId, { kind: "error", message: msg });
              await waitForStreamReconciliation(ch, requestId);
              if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
              console.warn(`[evtx] Failed to query ${context}: ${msg}`);
              if (!loadError) loadError = `${context}: ${msg}`;
              drainStreamedRecords(ch, requestId);
              acknowledgeStreamedRecords(ch, requestId);
              set((s) => ({
                coverageGaps: mergeCoverageGaps(s.coverageGaps, [
                  `${context}: not read (${msg})`,
                ]),
              }));
            }
          }
        );
        if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
        const finalState = get();
        const remoteQueryFailed =
          remoteMachine !== null &&
          (availableCore.length === 0
            ? channels.length === 0
            : finalState.loadedChannels.size === 0 && finalState.coverageGaps.length > 0);
        const endingSourceMode = remoteQueryFailed ? null : "live";
        set({
          sourceMode: endingSourceMode,
          isLoading: false,
          loadingChannel: null,
          loadingProgress: null,
          loadElapsedMs: performance.now() - startTime,
          loadError,
          ...settleQueuedChange(requestId, endingSourceMode),
        });
        if (takeQueuedChange(requestId) && availableCore.length > 0) {
          void refreshChannels(availableCore);
        }
      } catch (error) {
        if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
        const message = error instanceof Error ? error.message : String(error);
        const remoteMachine = get().remoteMachine;
        const remoteGap = remoteMachine
          ? message.startsWith(`${remoteMachine}:`)
            ? message
            : message.includes("access denied") || message.includes("credentials rejected")
              ? `${remoteMachine}: remote source access denied (${message})`
              : message.includes("unavailable")
                ? `${remoteMachine}: remote source unavailable (${message})`
                : `${remoteMachine}: remote source query failed (${message})`
          : null;
        set((state) => ({
          isLoading: false,
          loadError: message,
          coverageGaps: remoteGap
            ? mergeCoverageGaps(state.coverageGaps, [remoteGap])
            : state.coverageGaps,
          // The enumeration itself failed, so nothing was read and nothing will replay: restore.
          ...settleQueuedChange(requestId, null),
        }));
        dropQueuedChange();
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
    dropQueuedChange();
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
      selectedRecordId: null,
    });
    await get().enumerateChannels();
  },
  enumerateRemoteChannels: async (machine) => {
    get().supersedePendingLoad();
    beginRequest();
    dropQueuedChange();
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
      selectedRecordId: null,
      isLoading: false,
      loadError: null,
    });
    const normalized = machine.trim().replace(/^[/\\]+/, "");
    if (!normalized || /[\u0000-\u001f\u007f]/.test(normalized)) {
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
      selectedRecordId: null,
      loadError: null,
    });
    await get().enumerateChannels();
  },

  queryChannels: async (channels, maxEvents, boundedChannels) => {
    const generation = get().loadGeneration + 1;
    const requestId = beginRequest();
    captureSelectedRecord(get().records, get().selectedRecordId);
    set({
      isLoading: true,
      loadError: null,
      sourceManifest: null,
      archiveMembers: [],
      selectedRecordId: null,
      loadGeneration: generation,
      tailMode: null,
      tailRequestId: null,
      tailChannels: new Set<string>(),
      tailCoverageGaps: [],
    });
    const remoteMachine = get().remoteMachine;
    const filterSnapshot = snapshotFilterInputs(
      get().timeWindow,
      get().filterEventIds,
      get().filterLevels
    );
    requestCriteria = { requestId, criteria: filterSnapshot };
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
          const result = await invokeEventQuery<EvtxParseResult>(
            requestId,
            remoteMachine,
            [ch],
            hasInvalidEventIdFilter(filterSnapshot.filterEventIds)
              ? 0
              : boundedChannels?.includes(ch)
                ? AUTO_LOAD_MAX_EVENTS
                : maxEvents ?? null,
            buildServerFilter(
              filterSnapshot.timeWindow,
              filterSnapshot.filterEventIds,
              filterSnapshot.filterLevels
            )
          );
          observeStreamReply(ch, requestId, { kind: "success" });
          return { channel: ch, result, error: null as string | null };
        } catch (e) {
          const message = e instanceof Error ? e.message : String(e);
          observeStreamReply(ch, requestId, { kind: "error", message });
          const context = remoteMachine ? `${remoteMachine}/${ch}` : ch;
          console.warn(`[evtx] Failed to query ${context}: ${message}`);
          if (!loadError) loadError = `${context}: ${message}`;
          return { channel: ch, result: null, error: message };
        }
      }
    );
    if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
    const recordsToMerge: EvtxRecord[] = [];
    const eventCounts = new Map<string, number>();
    const processedChannels = new Set<string>();
    const channelUsability = new Map<string, boolean>();
    const reportedGaps: string[] = [];
    const reportedDetails: EvtxCoverageGap[] = [];
    for (const { channel, result, error } of results) {
      if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
      const context = remoteMachine ? `${remoteMachine}/${channel}` : channel;
      try {
        if (!result) {
          await waitForStreamReconciliation(channel, requestId);
          if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
          appendRecords(recordsToMerge, drainStreamedRecords(channel, requestId).records);
          acknowledgeStreamedRecords(channel, requestId);
          reportedGaps.push(`${context}: not read (${error ?? "unknown error"})`);
          continue;
        }
        await waitForStreamReconciliation(channel, requestId);
        if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
        const reconciliation = reconcileStreamedResult(
          channel,
          requestId,
          result,
          context,
          // A bounded read that fills its bound may have been cut off, and says so.
          boundedChannels?.includes(channel) ? AUTO_LOAD_MAX_EVENTS : undefined
        );
        if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
        const { checked, records } = reconciliation;
        appendRecords(recordsToMerge, records);
        for (const resultChannel of result.channels) {
          eventCounts.set(resultChannel.name, resultChannel.eventCount);
        }
        processedChannels.add(channel);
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
        acknowledgeStreamedRecords(channel, requestId);
      } catch (processingError) {
        if (!isCurrentRequest(requestId) || get().loadGeneration !== generation) return;
        appendRecords(recordsToMerge, drainStreamedRecords(channel, requestId).records);
        acknowledgeStreamedRecords(channel, requestId);
        const message =
          processingError instanceof Error ? processingError.message : String(processingError);
        console.warn(`[evtx] Failed to process ${context}: ${message}`);
        if (!loadError) loadError = `${context}: ${message}`;
        reportedGaps.push(`${context}: not read (${message})`);
      }
    }

    // Commit all channel outcomes together. Hundreds of synchronous store publications made React
    // repeatedly restart its external-store subscribers and eventually trip its maximum-update
    // guard when "All channels" was used.
    const processedChannelNames = [...processedChannels];
    clearVisibleRequestPublication(requestId);
    // An explicit Load never changes the source mode.
    const settledCriteria = settleQueuedChange(requestId, get().sourceMode);
    set((state) => {
      const merged = mergeRecordsPreservingSelection(
        state.records,
        state.selectedRecordId,
        recordsToMerge
      );
      const loadedChannels = new Set(state.loadedChannels);
      for (const [channel, usable] of channelUsability) {
        if (usable) loadedChannels.add(channel);
        else loadedChannels.delete(channel);
      }
      return {
        ...merged,
        channels: state.channels.map((channel) => ({
          ...channel,
          eventCount: eventCounts.get(channel.name) ?? channel.eventCount,
        })),
        loadedChannels,
        coverageGaps: mergeCoverageGaps(
          state.coverageGaps.filter(
            (gap) =>
              !processedChannelNames.some((channel) =>
                coverageBelongsToChannel(gap, channel, remoteMachine)
              )
          ),
          reportedGaps
        ),
        coverageDetails: mergeStructuredCoverageGaps(
          state.coverageDetails.filter(
            (detail) =>
              !processedChannelNames.some((channel) =>
                coverageBelongsToChannel(detail.source, channel, remoteMachine)
              )
          ),
          reportedDetails
        ),
        isLoading: false,
        loadError,
        ...settledCriteria,
      };
    });
    if (takeQueuedChange(requestId)) {
      const replayChannels = [...new Set([...channels, ...get().loadedChannels])];
      // Channels that hold records this Load neither queried nor has loaded: partial reads an earlier
      // Stop or failure left behind. They are read again with the Load's channels, to the refetch
      // bound and not to the Load's own, so their records are never shown under a window they were
      // not read with and a read the operator stopped is not restarted unbounded. The bound chains:
      // a replay of a replay keeps it for the channels this call read bounded (they are loaded or
      // queried by now, so they no longer look like extras), and adds the extras it finds itself.
      const extras = [...new Set(get().records.map((record) => record.channel))].filter(
        (channel) => !replayChannels.includes(channel)
      );
      const reread = [...replayChannels, ...extras];
      const bounded = [
        ...new Set([
          ...(boundedChannels ?? []).filter((channel) => reread.includes(channel)),
          ...extras,
        ]),
      ];
      set((s) => ({
        records: s.records.filter((record) => !reread.includes(record.channel)),
        loadedChannels: new Set(
          [...s.loadedChannels].filter((channel) => !reread.includes(channel))
        ),
        sourceManifest: null,
        coverageGaps: s.coverageGaps.filter(
          (gap) =>
            !reread.some((channel) => coverageBelongsToChannel(gap, channel, s.remoteMachine))
        ),
        coverageDetails: s.coverageDetails.filter(
          (detail) =>
            !reread.some((channel) =>
              coverageBelongsToChannel(detail.source, channel, s.remoteMachine)
            )
        ),
      }));
      void get().queryChannels(reread, maxEvents, bounded);
    }
  },
  loadSelectedChannels: async () => {
    const state = get();
    const unloaded = [...state.selectedChannels].filter(
      (channel) => !state.loadedChannels.has(channel)
    );
    if (unloaded.length === 0) return;
    await get().queryChannels(unloaded);
  },
  refreshLoadedChannels: () => refreshChannels([...get().loadedChannels]),
  startLiveTail: async () => {
    const state = get();
    if (state.sourceMode !== "live") return [];
    const channels = [...state.loadedChannels];
    if (channels.length === 0) return [];
    tailStopGapOwners.clear();
    set({ tailCoverageGaps: [] });

    const sourceRequestId = activeRequestId;
    const filterSnapshot = snapshotFilterInputs(
      state.timeWindow,
      state.filterEventIds,
      state.filterLevels
    );
    supersedeActiveTailStart();
    retryPendingTailStops();

    const requestId = `event-log-tail-${++tailGeneration}`;
    const remoteMachine = state.remoteMachine;
    activeTailRequestId = requestId;
    activeTailSourceRequestId = sourceRequestId;
    activeTailChannels = new Set(channels);
    pendingTailStarts.set(requestId, new Set(channels));
    const startedChannels = new Set<string>();
    const statuses = await Promise.all(
      channels.map(async (channel) => {
        try {
          const status = await invoke<EvtxTailStatus>("evtx_start_tail", {
            channel,
            requestId,
            filter: buildServerFilter(
              filterSnapshot.timeWindow,
              filterSnapshot.filterEventIds,
              filterSnapshot.filterLevels
            ),
            remoteMachine,
          });
          startedChannels.add(channel);
          resolveTailStart(requestId, channel);
          if (!isCurrentTailStart(requestId, sourceRequestId)) {
            cleanupStaleTailStart(requestId, sourceRequestId, [channel]);
          }
          return status;
        } catch (error) {
          resolveTailStart(requestId, channel);
          const message = error instanceof Error ? error.message : String(error);
          return {
            requestId,
            channel,
            mode: "unsupported" as const,
            active: false,
            nextSequence: 0,
            coverageGaps: [`${channel}: live tail unavailable (${message})`],
          };
        }
      })
    );
    if (!isCurrentTailStart(requestId, sourceRequestId)) {
      cleanupStaleTailStart(requestId, sourceRequestId, startedChannels);
      pendingTailStarts.delete(requestId);
      return [];
    }
    const modes = statuses.map((status) => status.mode);
    const gaps = statuses.flatMap((status) => status.coverageGaps);
    const currentTailChannels = new Set(
      statuses.filter((status) => status.active).map((status) => status.channel)
    );
    activeTailChannels = currentTailChannels;
    pendingTailStarts.delete(requestId);
    set((current) => ({
      tailMode: aggregateTailMode(modes),
      tailRequestId: requestId,
      tailChannels: new Set(currentTailChannels),
      tailCoverageGaps: mergeCoverageGaps(current.tailCoverageGaps, gaps),
    }));
    return statuses;
  },
  stopLiveTail: async () => {
    const state = get();
    const requestId = state.tailRequestId;
    const sourceRequestId = activeRequestId;
    if (!requestId) return;
    const channels = [...state.tailChannels];
    const sequenceSnapshots = new Map(
      channels.map((channel) => {
        const key = tailSequenceKey(requestId, channel);
        const received = new Set(
          tailSequenceSnapshots.get(key) ?? tailSequences.get(key) ?? []
        );
        tailSequenceSnapshots.set(key, received);
        return [channel, received] as const;
      })
    );
    const outcomes = await Promise.all(
      channels.map((channel) => stopTailRequest(requestId, channel))
    );
    const current = get();
    if (
      current.tailRequestId !== requestId ||
      activeRequestId !== sourceRequestId ||
      (activeTailRequestId !== null && activeTailRequestId !== requestId)
    ) {
      for (const channel of channels) {
        tailSequences.delete(tailSequenceKey(requestId, channel));
      }
      return;
    }

    const successfulChannels = new Set<string>();
    const clearedGaps: string[] = [];
    const finalGaps: string[] = [];
    for (const outcome of outcomes) {
      if (!isLatestTailStop(outcome)) continue;
      if (outcome.error) {
        const gap = `${outcome.channel}: live tail stop failed (${outcome.error})`;
        rememberTailStopGapOwner(gap, tailSequenceKey(requestId, outcome.channel));
        finalGaps.push(gap);
        continue;
      }
      successfulChannels.add(outcome.channel);
      const failureKey = tailSequenceKey(requestId, outcome.channel);
      const previousGap = staleTailStopFailures.get(failureKey);
      if (previousGap) {
        staleTailStopFailures.delete(failureKey);
        if (forgetTailStopGapOwner(previousGap, failureKey)) {
          clearedGaps.push(previousGap);
        }
      }
      tailSequenceSnapshots.delete(failureKey);
      if (!outcome.status) continue;
      const received = sequenceSnapshots.get(outcome.channel) ?? new Set<number>();
      const missingSequences = Array.from(
        { length: outcome.status.nextSequence },
        (_, sequence) =>
          received.has(sequence)
            ? null
            : `${outcome.status!.channel}: live tail batch ${sequence} was not received`
      ).filter((gap): gap is string => gap !== null);
      finalGaps.push(...outcome.status.coverageGaps, ...missingSequences);
    }
    for (const channel of successfulChannels) {
      tailSequences.delete(tailSequenceKey(requestId, channel));
    }
    const failedChannels = new Set(
      outcomes
        .filter((outcome) => isLatestTailStop(outcome) && outcome.error)
        .map((outcome) => outcome.channel)
    );
    const clearedGapSet = new Set(clearedGaps);
    const remainingChannels = new Set(
      channels.filter((channel) => !successfulChannels.has(channel) || failedChannels.has(channel))
    );
    if (
      activeTailRequestId === requestId &&
      activeTailSourceRequestId === sourceRequestId
    ) {
      if (remainingChannels.size > 0) {
        activeTailChannels = new Set(remainingChannels);
      } else {
        activeTailRequestId = null;
        activeTailSourceRequestId = null;
        activeTailChannels = new Set<string>();
      }
    }
    if (remainingChannels.size > 0) {
      set((current) => ({
        tailMode: current.tailMode,
        tailRequestId: requestId,
        tailChannels: remainingChannels,
        tailCoverageGaps: mergeCoverageGaps(
          current.tailCoverageGaps.filter((gap) => !clearedGapSet.has(gap)),
          finalGaps
        ),
      }));
    } else {
      set((current) => ({
        tailMode: null,
        tailRequestId: null,
        tailChannels: new Set<string>(),
        tailCoverageGaps: mergeCoverageGaps(
          current.tailCoverageGaps.filter((gap) => !clearedGapSet.has(gap)),
          finalGaps
        ),
      }));
    }
  },

  clearChannel: async (channel, confirmed) => {
    const state = get();
    const requestId = state.tailRequestId;
    const sourceRequestId = activeRequestId;
    const wasTailing = requestId !== null && state.tailChannels.has(channel);
    if (wasTailing) {
      const key = tailSequenceKey(requestId, channel);
      const received = new Set(
        tailSequenceSnapshots.get(key) ?? tailSequences.get(key) ?? []
      );
      tailSequenceSnapshots.set(key, received);
      if (activeTailRequestId === requestId) activeTailChannels.delete(channel);
      const outcome = await stopTailRequest(requestId, channel);
      if (outcome.error) {
        const gap = `${channel}: live tail stop failed (${outcome.error})`;
        rememberTailStopGapOwner(gap, tailSequenceKey(requestId, channel));
        if (
          isLatestTailStop(outcome) &&
          get().tailRequestId === requestId &&
          isCurrentRequest(sourceRequestId) &&
          activeTailRequestId === requestId &&
          activeTailSourceRequestId === sourceRequestId
        ) {
          set((current) => ({
            tailCoverageGaps: mergeCoverageGaps(current.tailCoverageGaps, [gap]),
          }));
        }
        if (
          isLatestTailStop(outcome) &&
          activeTailRequestId === requestId &&
          activeTailSourceRequestId === sourceRequestId
        ) {
          activeTailChannels.add(channel);
        }
        return {
          status: "unavailable",
          detail: `${channel}: live tail stop failed (${outcome.error})`,
        };
      }
      if (outcome.status && isLatestTailStop(outcome)) {
        const missingSequences = Array.from(
          { length: outcome.status.nextSequence },
          (_, sequence) =>
            received.has(sequence)
              ? null
              : `${outcome.status!.channel}: live tail batch ${sequence} was not received`
        ).filter((gap): gap is string => gap !== null);
        if (
          isCurrentRequest(sourceRequestId) &&
          get().tailRequestId === requestId &&
          activeTailRequestId === requestId &&
          activeTailSourceRequestId === sourceRequestId &&
          (outcome.status.coverageGaps.length > 0 || missingSequences.length > 0)
        ) {
          set((current) => ({
            tailCoverageGaps: mergeCoverageGaps(current.tailCoverageGaps, [
              ...outcome.status!.coverageGaps,
              ...missingSequences,
            ]),
          }));
        }
      }
      tailSequences.delete(key);
      tailSequenceSnapshots.delete(key);
    }
    const currentAfterStop = get();
    const tailIdentityStillCurrent =
      requestId === null
        ? activeTailRequestId === null
        : activeTailRequestId === requestId &&
          activeTailSourceRequestId === sourceRequestId;
    if (
      !isCurrentRequest(sourceRequestId) ||
      currentAfterStop.tailRequestId !== requestId ||
      !tailIdentityStillCurrent
    ) {
      return {
        status: "unavailable",
        detail: `${channel}: clear cancelled because the event-log source or live tail changed`,
      };
    }
    const response = await clearEventLogChannel(
      channel,
      confirmed,
      get().remoteMachine
    );
    const result = response.result;
    const currentAfterClear = get();
    const canMutateCurrentTail =
      sourceRequestId === activeRequestId &&
      requestId === currentAfterClear.tailRequestId &&
      (requestId === null
        ? activeTailRequestId === null
        : activeTailRequestId === requestId &&
          activeTailSourceRequestId === sourceRequestId);
    if (result.status === "cleared" && canMutateCurrentTail) {
      const remainingTailChannels = new Set(
        [...currentAfterClear.tailChannels].filter((name) => name !== channel)
      );
      if (
        wasTailing &&
        remainingTailChannels.size === 0 &&
        activeTailRequestId === requestId &&
        activeTailSourceRequestId === sourceRequestId
      ) {
        activeTailRequestId = null;
        activeTailSourceRequestId = null;
        activeTailChannels = new Set<string>();
      }
      set((current) => {
        const tailChannels = new Set(
          [...current.tailChannels].filter((name) => name !== channel)
        );
        const remaining = current.records.filter((record) => record.channel !== channel);
        return {
          records: remaining,
          // The cleared channel's events are gone from the view; a scope that held some says so.
          recordScope: pruneRecordScope(current.recordScope, remaining),
          loadedChannels: new Set([...current.loadedChannels].filter((name) => name !== channel)),
          channels: current.channels.map((info) =>
            info.name === channel ? { ...info, eventCount: 0 } : info
          ),
          sourceManifest: null,
          coverageGaps: current.coverageGaps.filter(
            (gap) => !coverageBelongsToChannel(gap, channel, current.remoteMachine)
          ),
          coverageDetails: current.coverageDetails.filter(
            (detail) => !coverageBelongsToChannel(detail.source, channel, current.remoteMachine)
          ),
          tailCoverageGaps: current.tailCoverageGaps.filter(
            (gap) => !gap.startsWith(`${channel}:`)
          ),
          tailMode: tailChannels.size > 0 ? current.tailMode : null,
          tailRequestId: tailChannels.size > 0 ? current.tailRequestId : null,
          tailChannels,
        };
      });
    } else if (
      result.status !== "cleared" &&
      wasTailing &&
      canMutateCurrentTail
    ) {
      // A denied, unavailable, or cancelled clear must leave the live view in the state the
      // operator was using before confirmation.
      await get().startLiveTail();
    }
    return result;
  },
  setLoadError: (error) =>
    set(
      error === null
        ? { loadError: null }
        : { isLoading: false, loadError: error },
    ),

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
  setBeforeLoadCriteria: (criteria) => {
    const before = currentServerFilterKey();
    set({
      filterLevels: new Set(criteria.levels),
      filterEventIds: criteria.eventIds,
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
  setSelectedRecordId: (id) => set({ selectedRecordId: id }),

  reset: () => {
    const loadGeneration = get().loadGeneration + 1;
    staleTailStopFailures.clear();
    preservedSelectedRecordKey = null;
    const requestId = beginRequest();
    invalidateAllStreamedRecords(requestId);
    dropQueuedChange();
    tailStopGapOwners.clear();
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
      loadingChannel: null,
      loadingProgress: null,
      loadStartTime: null,
      loadElapsedMs: null,
      loadGeneration,
      filterLevels: new Set<EvtxLevel>(EVTX_LEVELS),
      filterEventIds: "",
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
      tailRequestId: null,
      tailChannels: new Set<string>(),
      tailCoverageGaps: [],
    });
  },
});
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

// Clears the transient criteria when a load starts or the source changes. Both are about records
// that are about to be replaced: a record scope holds record objects a load drops, and a time range
// was drawn over another set of events. One subscription covers every load entry and every source
// change, present and future, where editing each `set` that starts a load would cover only the ones
// it found. It is a second `set`, like the one above, and safe for the same reason: `isLoading` is
// already true and the workspace shows no visible records while it is, so the criteria are never
// applied to the new data.
useEvtxStore.subscribe((state, previous) => {
  if (state.timeRange === null && state.recordScope === null) return;
  if ((!previous.isLoading && state.isLoading) || sourceKeyOf(state) !== sourceKeyOf(previous)) {
    useEvtxStore.setState({ timeRange: null, recordScope: null });
  }
});

// Listen for progress events from the Rust backend
listen<{ requestId: string; channel: string; fetched: number }>(
  "evtx-query-progress",
  (event) => {
    if (!isCurrentRequest(event.payload.requestId)) return;
    useEvtxStore.setState({
      loadingChannel: event.payload.channel,
      loadingProgress: event.payload.fetched,
    });
  }
);
type StreamReply =
  | { kind: "success" }
  | { kind: "error"; message: string };

interface PendingStream {
  channel: string;
  requestId: string;
  records: EvtxRecord[];
  numberedRecords: NumberedRecordIndex;
  producerlessRecords: Set<EvtxRecord>;
  receivedRecordCount: number;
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
    receivedRecordCount: 0,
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
  context: string,
  cappedAt?: number
): StreamReconciliation {
  const checked = assertParseResultShape(result);
  const streamed = drainStreamedRecords(channel, requestId);
  const appended =
    result.records.length === 0
      ? { records: streamed.records, droppedAgainstExisting: 0 }
      : appendUniqueRecords(streamed.records, result.records, {
          deduplicateProducerless: true,
        });
  const records = appended.records;
  const gaps = [...checked.errorMessages, ...checked.coverageGaps.map(formatCoverageGap)];
  if (streamed.missingSequences.length > 0) {
    gaps.push(
      `${context}: ${streamed.missingSequences.length} batches of events were not received`
    );
  }
  const pending = pendingFor(channel, requestId);
  const expectedRaw =
    checked.totalRecords ??
    (pending?.terminal && pending.terminal.totalRecords > 0
      ? pending.terminal.totalRecords
      : null);
  // The stream and invoke reply can carry the same logical record. The backend count reflects
  // transport records, while the view owns the canonical identity set, so discount duplicates
  // observed across those two transport legs before deciding that records are missing.
  const duplicateRecordCount = appended.droppedAgainstExisting;
  const expected =
    expectedRaw === null
      ? null
      : Math.max(records.length, expectedRaw - duplicateRecordCount);
  const recordShortfall = expected !== null && records.length < expected;
  if (recordShortfall) {
    gaps.push(`${context}: ${expected - records.length} of ${expected} events did not reach the view`);
  }
  if (cappedAt !== undefined && records.length >= cappedAt) {
    // A channel that came back at the bound may hold more, and this side cannot tell: the read
    // stopped at the bound rather than counting the channel. Saying what was not read is the
    // difference between a partial view and a view that claims to be whole.
    gaps.push(`${context}: newest ${cappedAt} events shown (the channel may hold more)`);
  }
  return {
    checked,
    result,
    records,
    missingSequences: streamed.missingSequences,
    recordShortfall,
    gaps,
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
    pending.receivedRecordCount += records.length;
    if (records.length > 0) {
      const appended = appendPendingStreamRecords(pending, records);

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

listen<{ channel: string; requestId: string; sequenceCount: number; totalRecords: number }>(
  "evtx-record-stream-complete",
  (event) => {
    const { channel, requestId, sequenceCount, totalRecords } = event.payload;
    if (!isCurrentRequest(requestId) || activeRequestIds.get(channel) !== requestId) return;
    const pending = pendingFor(channel, requestId) ?? createPendingStream(channel, requestId);
    if (pending.consumerAcknowledged) return;
    pending.terminal = { sequenceCount, totalRecords };
    pending.terminalSynthetic = false;
    settlePendingStream(pending);
  }
);

listen<EvtxTailBatch>("evtx-tail-batch", (event) => {
  const payload = event.payload;
  if (
    activeTailSourceRequestId === null ||
    !isCurrentRequest(activeTailSourceRequestId) ||
    activeTailRequestId !== payload.requestId ||
    !activeTailChannels.has(payload.channel)
  ) {
    return;
  }
  const key = tailSequenceKey(payload.requestId, payload.channel);
  let sequences = tailSequences.get(key);
  if (!sequences) {
    sequences = new Set<number>();
    tailSequences.set(key, sequences);
  }
  if (sequences.has(payload.sequence)) return;

  const missing: string[] = [];
  let highest = -1;
  for (const sequence of sequences) highest = Math.max(highest, sequence);
  for (let sequence = highest + 1; sequence < payload.sequence; sequence++) {
    if (!sequences.has(sequence)) {
      missing.push(`${payload.channel}: live tail batch ${sequence} was not received`);
    }
  }
  sequences.add(payload.sequence);
  if (payload.coverageGaps.length > 0) missing.push(...payload.coverageGaps);

  useEvtxStore.setState((state) => {
    const merged = mergeRecordsPreservingSelection(
      state.records,
      state.selectedRecordId,
      payload.records
    );
    const existingMode = state.tailMode;
    const mode =
      existingMode === null || existingMode === payload.mode
        ? payload.mode
        : existingMode === "unsupported"
          ? payload.mode
          : "mixed";
    return {
      ...merged,
      tailMode: mode,
      tailRequestId: payload.requestId,
      tailChannels: new Set([...state.tailChannels, payload.channel]),
      tailCoverageGaps: mergeCoverageGaps(state.tailCoverageGaps, missing),
    };
  });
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
  // Recorded before the command goes out, and whether or not it succeeds: the operator pressed Stop,
  // so whatever load ends under this request must not be followed by a read of its own accord.
  stoppedRequestId = activeRequestId;
  try {
    await invoke("evtx_cancel_channel_query", { requestId: activeRequestId });
  } catch (error) {
    // A cancel that fails leaves the load running and the operator still holding the stop
    // control, so a failed stop is logged rather than turned into a failed load.
    console.warn("[evtx] Failed to cancel active load:", error);
  }
}
