/**
 * Comparing the current time window with the period immediately before it.
 *
 * The comparison is evidence for a delta KPI ("3x vs prior 24 h", "4 new vs prior 24 h"), so every
 * way it can fail to be a faithful count is a state the caller can see, never a zero. A previous
 * period that cannot be defined, a capture that does not reach it, a channel that could not be
 * read and an event that cannot be placed in time are each reported as such.
 *
 * Aggregation keeps counters and distinct (provider, event id) keys. Overlapping files also need
 * temporary identities to detect repeated events. No records or XML are published in a comparison.
 * Nothing here changes the store's records, the grid, the diagnosis or the analysis session.
 *
 * This module does no I/O and imports neither Tauri nor the store. The store owns the query
 * transport and routes streamed batches here by request ID.
 */

import { create } from "zustand";
import {
  availableColumns,
  isFixedColumnId,
  mappedColumnProperty,
  MAX_INSERTION_STRING_COLUMNS,
  stringColumnPosition,
  type EvtxFixedColumnId,
} from "./evtx-columns";
import { assertParseResultShape, formatCoverageGap, mergeCoverageGaps, unmatchedReadErrors } from "./evtx-coverage";
import {
  compileFieldQuery,
  isEventRecord,
  quickFilterHasTextTerms,
  selectVisibleRecords,
  type VisibleRecordsInput,
} from "./evtx-filter";
import {
  EVTX_TIME_WINDOW_MS,
  type EventLogSourceCoverage,
  type EvtxCoverageGap,
  type EvtxFilterRecord,
  type EvtxLevel,
  type EvtxParseResult,
  type EvtxRecord,
  type EvtxTimeWindow,
} from "./types";

/** A time window that has a length, and therefore a previous period. */
export type ComparableWindow = Exclude<EvtxTimeWindow, "all">;

/** The period of the same length that ends one millisecond before the current window begins. */
export interface PriorWindow {
  window: ComparableWindow;
  lengthMs: number;
  /**
   * The instant the current window was measured from, and where the current period ends. The
   * current period is `currentPeriodOf(prior)`, `[anchorEpoch - lengthMs, anchorEpoch]`. For a live
   * source it is the earliest
   * instant a compared channel's current read was issued, not the workspace clock, so it does not
   * equal `nowEpoch`; a consumer must count its current side over this period
   * (`countCurrentPeriod`) and not over a window measured from `nowEpoch`, or the two sides stop
   * meeting. Records the live tail appended are never counted, whatever their timestamp: a
   * subscription can deliver an event late with a timestamp inside the period.
   */
  anchorEpoch: number;
  /** Inclusive epoch-millisecond bounds. */
  fromMs: number;
  toMs: number;
  /** ISO 8601 UTC query bounds. The upper bound includes the last 100 ns tick. */
  from: string;
  to: string;
}

export type PriorWindowResult =
  | { status: "available"; prior: PriorWindow }
  | {
      status: "unavailable";
      reason: "allTime" | "unsupportedWindow" | "invalidAnchor";
      detail: string;
    };

/**
 * The previous period for a current window, anchored at `anchorEpoch`.
 *
 * `anchorEpoch` is the instant the current window was measured from. For a live source that is the
 * earliest instant a compared channel's current read was issued, because the workspace's `nowEpoch`
 * keeps moving after the load; for loaded files it is the workspace's `nowEpoch`, the value
 * `isWithinTimeWindow` subtracts the window from. The current window owns `[anchor - length, ...)`. The service treats
 * both `between` bounds as inclusive, so the previous period ends at `anchor - length - 1` ms;
 * ending it at `anchor - length` would count an event stamped on that exact millisecond in both
 * periods.
 *
 * Both periods are computed on this computer's clock. For a local source that is the clock that
 * stamps the events. For a remote source, skew between the two machines shifts the boundary: the
 * current period was cut by the target's clock (a `last` window is evaluated there) while the
 * previous period is cut by this one. The comparison cannot measure that skew, so the outcome for
 * a remote source carries a note saying whose clock the periods use.
 *
 * "All time" has no length and so no previous period. That is a different answer from "the files
 * do not cover it", and the caller words the two differently.
 */
export function computePriorWindow(window: EvtxTimeWindow, anchorEpoch: number): PriorWindowResult {
  if (window === "all") {
    return {
      status: "unavailable",
      reason: "allTime",
      detail: "All time has no previous period.",
    };
  }
  const lengthMs = EVTX_TIME_WINDOW_MS[window] as number | undefined;
  if (lengthMs === undefined) {
    return {
      status: "unavailable",
      reason: "unsupportedWindow",
      detail: `The time window "${String(window)}" has no defined length.`,
    };
  }
  const fromMs = anchorEpoch - 2 * lengthMs;
  const toMs = anchorEpoch - lengthMs - 1;
  if (
    !Number.isSafeInteger(anchorEpoch) ||
    anchorEpoch <= 0 ||
    Number.isNaN(new Date(anchorEpoch).getTime()) ||
    Number.isNaN(new Date(fromMs).getTime()) ||
    Number.isNaN(new Date(toMs).getTime())
  ) {
    return {
      status: "unavailable",
      reason: "invalidAnchor",
      detail: "The time the current window is measured from is not a usable date.",
    };
  }
  return {
    status: "available",
    prior: {
      window,
      lengthMs,
      anchorEpoch,
      fromMs,
      toMs,
      from: new Date(fromMs).toISOString(),
      // Windows accepts seven fractional digits. Include all ticks that the
      // viewer assigns to the final millisecond, before the current period starts.
      to: new Date(toMs).toISOString().replace(/Z$/, "9999Z"),
    },
  };
}

/** Null is unknown. Epoch zero and pre-1970 dates are valid. */
function hasUsableTimestamp(epoch: number | null): epoch is number {
  return epoch !== null && Number.isFinite(epoch);
}

/**
 * The current period a comparison measured: the window ending at its anchor, `[anchorEpoch -
 * lengthMs, anchorEpoch]`, inclusive. The one definition of it, so the current side is counted
 * over it (`countCurrentPeriod`) and anything that says which period was compared reads the same
 * bounds. The previous period ends one millisecond before it starts.
 */
export function currentPeriodOf(prior: Pick<PriorWindow, "anchorEpoch" | "lengthMs">): {
  fromMs: number;
  toMs: number;
} {
  return { fromMs: prior.anchorEpoch - prior.lengthMs, toMs: prior.anchorEpoch };
}

/** The key under which a (provider, event id) pair is stored in `ComparisonCounts.distinctEvents`. */
export function eventIdentityKey(provider: string, eventId: number): string {
  return `${provider}\u0000${eventId}`;
}

/** The criteria that decide which records the current view shows, other than the time window. */
export type ComparisonVisibility = Pick<
  VisibleRecordsInput,
  | "selectedChannels"
  | "filterLevels"
  | "filterEventIds"
  | "filterSearch"
  | "quickFilter"
  | "visibleColumns"
  | "timeZoneMode"
>;

// A caller can pass a wider store object. Only the frozen periods decide which timestamps count.
function selectComparisonRecords<T extends EvtxFilterRecord>(records: readonly T[], visibility: ComparisonVisibility) {
  return selectVisibleRecords({
    records,
    timeRange: null,
    scopeRecords: null,
    selectedChannels: visibility.selectedChannels,
    filterLevels: visibility.filterLevels,
    filterEventIds: visibility.filterEventIds,
    filterSearch: visibility.filterSearch,
    quickFilter: visibility.quickFilter,
    visibleColumns: visibility.visibleColumns,
    timeZoneMode: visibility.timeZoneMode,
  });
}

export interface ComparisonCounts {
  /** Events that fall in the previous period and pass the view's criteria. */
  total: number;
  levels: Record<EvtxLevel, number>;
  /** Event counts by the channel stamped on each record. */
  channels: ReadonlyMap<string, number>;
  /** Keys built by `eventIdentityKey`; the current period's set is built the same way. */
  distinctEvents: ReadonlySet<string>;
}

export interface ComparisonTally {
  counts: ComparisonCounts;
  /** Visible records with no usable timestamp or level: counted nowhere, so counts may be low. */
  unplacedRecords: number;
  /** The channels of those records, which may hold events of the period that went uncounted. */
  unplacedChannels: ReadonlySet<string>;
  /** Visible records stamped outside the previous period. Expected from files, a fault from a query. */
  outsideWindowRecords: number;
  /** A live reader returning an event outside the window cannot establish an empty period. */
  outsideWindowChannels: ReadonlySet<string>;
}

export interface ComparisonAggregator {
  add(records: readonly EvtxFilterRecord[]): void;
  finish(): ComparisonTally;
}

const ZERO_LEVELS: Readonly<Record<EvtxLevel, number>> = {
  Critical: 0, Error: 0, Warning: 0, Information: 0, Verbose: 0,
};

function isPlaced(candidate: EvtxFilterRecord): candidate is EvtxFilterRecord & { timestampEpoch: number } {
  return hasUsableTimestamp(candidate.timestampEpoch) &&
    Object.prototype.hasOwnProperty.call(ZERO_LEVELS, candidate.level);
}

export function isUnplaced(candidate: EvtxFilterRecord): boolean {
  return !isPlaced(candidate);
}

/**
 * Counts the records of the previous period that the current view would show.
 *
 * The visibility criteria are the grid's own (`selectVisibleRecords` without a time window), so a
 * ratio between the two periods compares like with like. The period is applied here as well as by
 * a live query, which keeps files and live on one definition and turns a query that returns
 * something outside its bounds into a visible fault instead of a quiet miscount.
 */
export function createAggregator(
  period: { fromMs: number; toMs: number },
  visibility: ComparisonVisibility
): ComparisonAggregator {
  let total = 0;
  let unplacedRecords = 0;
  const unplacedChannels = new Set<string>();
  let outsideWindowRecords = 0;
  const outsideWindowChannels = new Set<string>();
  const levels = { ...ZERO_LEVELS };
  const channels = new Map<string, number>();
  const distinctEvents = new Set<string>();

  return {
    add(records) {
      for (const candidate of selectComparisonRecords(records, visibility)) {
        if (!isPlaced(candidate)) {
          unplacedRecords++;
          unplacedChannels.add(candidate.channel);
        } else if (candidate.timestampEpoch < period.fromMs || candidate.timestampEpoch > period.toMs) {
          outsideWindowRecords++;
          outsideWindowChannels.add(candidate.channel);
        } else {
          total++;
          levels[candidate.level]++;
          // The total and the levels follow the visible rows, as the Charts tiles do, so a delta
          // sits beside the figure it is compared with. A text-log line has no event identity and
          // no channel, so it enters neither (its "channel" is its source label and its event ID
          // is 0), and the Distinct IDs tile and the channel figures leave it out the same way.
          if (isEventRecord(candidate)) {
            channels.set(candidate.channel, (channels.get(candidate.channel) ?? 0) + 1);
            if (!candidate.eventIdMissing) {
              distinctEvents.add(eventIdentityKey(candidate.provider, candidate.eventId));
            }
          }
        }
      }
    },
    finish() {
      return {
        counts: {
          total,
          levels: { ...levels },
          channels: new Map(channels),
          distinctEvents: new Set(distinctEvents),
        },
        unplacedRecords,
        unplacedChannels: new Set(unplacedChannels),
        outsideWindowRecords,
        outsideWindowChannels: new Set(outsideWindowChannels),
      };
    },
  };
}

/**
 * Records the live tail appended. A tail reads events that have not happened yet, so they belong
 * after the comparison's anchor, but a record's own timestamp does not guarantee it: a subscription
 * can deliver an event late (a collector's ForwardedEvents) or from a machine whose clock runs
 * behind. Whatever its timestamp, a record the tail appended is never part of the current period.
 *
 * What holds by construction is that `countCurrentPeriod` sets aside every tail-marked row it is
 * given and reports how many of the compared channels' it set aside (`tailExcluded`), from the same
 * records as its counts. The note a comparison carries cannot say how many: the tail keeps
 * appending after the result is on show, so any number it stated would drift from the rows then on
 * the grid.
 */
const tailAppendedRecords = new WeakSet<EvtxRecord>();

/** Marks records as appended by the live tail. */
export function markTailAppended(records: readonly EvtxRecord[]): void {
  for (const record of records) tailAppendedRecords.add(record);
}

export function isTailAppended(record: EvtxRecord): boolean {
  return tailAppendedRecords.has(record);
}

/** What `countCurrentPeriod` needs of a comparison result. */
export type CurrentPeriodBasis = Pick<
  ComparisonResult,
  "prior" | "comparedChannels" | "channelsWithGaps"
>;

/** The current side's tally, with the tail rows set aside to reach it. */
export interface CurrentPeriodTally extends ComparisonTally {
  /**
   * The rows the live tail appended to the compared channels that this count set aside, under the
   * criteria the counts use (`selectVisibleRecords` without a time window): a row the view's
   * channel selection, levels, event IDs, search or quick filter hide is not counted here either,
   * and neither is a row of a channel that is not compared. Taken from the same records as
   * `counts`, so the two cannot disagree.
   */
  tailExcluded: number;
}

/**
 * The events of the CURRENT period that the view shows, counted the way the previous period is.
 *
 * The current period is `[anchor - length, anchor]` for the anchor the comparison was made at. A
 * ratio needs both sides over periods that meet exactly; counting the current side from the grid's
 * window, measured from a clock that has since moved, would shift it away from the previous period
 * and read as a decline that never happened.
 *
 * Every compared channel with no event in the period is recorded as 0 only when it was read without
 * a hole and holds nothing that could not be placed in time, the rule the previous period follows;
 * otherwise it is absent, so a read zero differs from an unknown count.
 */
export function countCurrentPeriod(
  records: readonly EvtxRecord[],
  basis: CurrentPeriodBasis,
  visibility: ComparisonVisibility
): CurrentPeriodTally {
  const { prior } = basis;
  const aggregator = createAggregator(currentPeriodOf(prior), visibility);
  const tailRows = records.filter((candidate) => isTailAppended(candidate));
  aggregator.add(records.filter((candidate) => !isTailAppended(candidate)));
  const tally = aggregator.finish();
  const compared = new Set(basis.comparedChannels);
  const tailExcluded = selectComparisonRecords(
    tailRows.filter((candidate) => compared.has(candidate.channel)),
    visibility
  ).length;
  const withGaps = new Set(basis.channelsWithGaps);
  const channels = new Map(tally.counts.channels);
  for (const channel of basis.comparedChannels) {
    if (!channels.has(channel) && !withGaps.has(channel) && !tally.unplacedChannels.has(channel)) {
      channels.set(channel, 0);
    }
  }
  return { ...tally, counts: { ...tally.counts, channels }, tailExcluded };
}

export type ComparisonMode = "files" | "live";

/**
 * Where the anchor came from. `load` is the earliest instant a compared channel's current read was
 * issued, and `clock` the workspace's `nowEpoch` (loaded files). A live tail never sets it: the
 * tail reads only events that have not happened yet, so what lies between a read and the tail's
 * start is in neither the records nor a gap. `result.prior.anchorEpoch` is the anchor itself.
 */
export type ComparisonAnchorBasis = "load" | "clock";

export interface ComparisonResult {
  mode: ComparisonMode;
  /** The current window, for copy such as "vs prior 24 h". */
  window: ComparableWindow;
  prior: PriorWindow;
  anchorBasis: ComparisonAnchorBasis;
  counts: ComparisonCounts;
  /**
   * Why the counts may understate the previous period or misrepresent the current one. Empty
   * exactly when the status is complete.
   */
  gaps: string[];
  /** Context the reader should see that is not a shortfall, such as whose clock cut the periods. */
  notes: string[];
  /** The live comparison began with watched channels or retained rows from their tails. */
  hasTailForComparedChannels: boolean;
  unplacedRecords: number;
  /**
   * Queried channels that could not be read. Absent from `counts.channels`, never counted as 0. A
   * channel that was read in full and held no events is present with a count of 0.
   */
  unreadChannels: string[];
  /**
   * The channels compared, in order: those selected and loaded (live), or those whose captures hold
   * Windows events (files). A text log is a capture but no channel, so it is never listed here.
   */
  comparedChannels: string[];
  /**
   * Compared channels with a hole somewhere in what was read, in either period, or an event that
   * could not be placed in time. A count of 0 for one of these cannot be trusted, so
   * `countCurrentPeriod` leaves it absent.
   */
  channelsWithGaps: string[];
}

export type ComparisonUnavailableReason =
  | "allTime"
  | "unsupportedWindow"
  | "invalidAnchor"
  | "notReady"
  | "noChannels"
  | "currentPeriodIncomplete"
  | "noTimedRecords"
  | "priorPeriodNotSpanned"
  | "queryFailed";

export type ComparisonOutcome =
  | { status: "complete" | "partial"; result: ComparisonResult }
  | { status: "unavailable"; reason: ComparisonUnavailableReason; detail: string };

const FILES_NOT_COVERED = "The loaded files do not cover the previous period.";

/** Entries for one source, channel and computer, with their observed time span. */
export interface FilesCapture {
  source: string;
  channel: string;
  /** Present only when multiple computers share the source and channel. */
  computerLabel?: string;
  earliestMs: number;
  latestMs: number;
  /**
   * Whether the capture holds Windows events. A text log is a capture too, because its lines count
   * in the levels and must therefore span the previous period, but it is no channel: it is neither
   * compared as one nor given a count of 0.
   */
  holdsEvents: boolean;
}

interface RotationGap {
  channel: string;
  source: string;
  computerLabel?: string;
  fromMs: number;
  toMs: number;
}

// A path can include a ZIP container and member directories. Only its final
// component can identify a numbered rotation or a Windows automatic archive.
function rotationSource(source: string): string {
  const start = Math.max(source.lastIndexOf("/"), source.lastIndexOf("\\"), source.lastIndexOf(":")) + 1;
  const parent = source.slice(0, start);
  const file = source.slice(start);
  const numbered = /^(.+\.evtx)\.\d+$/i.exec(file);
  if (numbered) return parent + numbered[1];

  const archive = /^Archive-(.+)-(\d{4}-\d{2}-\d{2})-(\d{2})-(\d{2})-(\d{2})(?:-(\d{3}))?(\.evtx)$/i.exec(file);
  if (!archive) return source;
  const [, stem, date, hour, minute, second, millis = "000", extension] = archive;
  const stamp = `${date}T${hour}:${minute}:${second}.${millis}Z`;
  const epoch = Date.parse(stamp);
  // Date.parse can normalize impossible calendar dates into the next month.
  if (!Number.isFinite(epoch) || new Date(epoch).toISOString() !== stamp) return source;
  return parent + stem + extension;
}

interface RotationOverlap {
  fromMs: number;
  toMs: number;
}

interface CaptureCoverage {
  captures: FilesCapture[];
  spans: FilesCapture[];
  holes: RotationGap[];
  overlaps: Map<string, RotationOverlap[]>;
}

export type FilesCoverage =
  | ({ covered: true } & CaptureCoverage)
  | {
      covered: false;
      reason: "noTimedRecords" | "priorPeriodNotSpanned";
      detail: string;
    };

/**
 * Whether the loaded records can speak for the whole previous period.
 *
 * A capture covers the period when its earliest timed event is at or before the period's start and
 * its latest timed event is at or after the period's end: the log was already running when the
 * period began and was still being written when it finished, so a quiet stretch inside it is a real
 * absence of events. That holds only while the load itself reported no hole, such as a damaged
 * chunk or an exhausted record budget; `compareLoadedFiles` carries those as gaps.
 *
 * Check each computer and channel independently. A rotation family can jointly bracket
 * the period. Keep the original captures for file-specific load errors and mark every
 * uncovered interval between the observed spans.
 */
export function checkFilesCoverage(
  records: readonly EvtxRecord[],
  selectedChannels: ReadonlySet<string>,
  prior: PriorWindow
): FilesCoverage {
  const captures = new Map<string, FilesCapture>();
  const families = new Map<string, FilesCapture[]>();
  const hostsBySource = new Map<string, Map<string, FilesCapture[]>>();
  for (const candidate of records) {
    if (!selectedChannels.has(candidate.channel)) continue;
    const { sourceLabel: source, channel } = candidate;
    const holdsEvents = isEventRecord(candidate);
    const computer = holdsEvents ? candidate.computer.trim().toLowerCase() : "";
    const key = JSON.stringify([source, channel, computer, holdsEvents]);
    let capture = captures.get(key);
    if (!capture) {
      capture = {
        source,
        channel,
        holdsEvents,
        earliestMs: Number.POSITIVE_INFINITY,
        latestMs: Number.NEGATIVE_INFINITY,
      };
      captures.set(key, capture);
      const rotation = rotationSource(source);
      if (holdsEvents) {
        const labelKey = JSON.stringify([rotation, channel]);
        let hosts = hostsBySource.get(labelKey);
        if (!hosts) {
          hosts = new Map();
          hostsBySource.set(labelKey, hosts);
        }
        const parts = hosts.get(computer);
        if (parts) parts.push(capture);
        else hosts.set(computer, [capture]);
      }
      const channelIdentity = channel.trim().toLowerCase();
      const family = computer && computer !== "unknown" && channelIdentity && channelIdentity !== "unknown"
        ? JSON.stringify([rotation, channel, computer, holdsEvents])
        : key;
      const members = families.get(family);
      if (members) members.push(capture);
      else families.set(family, [capture]);
    }
    if (!hasUsableTimestamp(candidate.timestampEpoch)) continue;
    capture.earliestMs = Math.min(capture.earliestMs, candidate.timestampEpoch);
    capture.latestMs = Math.max(capture.latestMs, candidate.timestampEpoch);
  }

  // A forwarded log can be complete for one computer but short for another.
  for (const hosts of hostsBySource.values()) {
    if (hosts.size < 2) continue;
    for (const [computer, parts] of hosts) {
      const label = computer === "unknown" ? "unknown computer" : computer || "unnamed computer";
      for (const part of parts) part.computerLabel = label;
    }
  }

  if (captures.size === 0) {
    return {
      covered: false,
      reason: "noTimedRecords",
      detail: "No entries are loaded for the selected channels.",
    };
  }
  // Every capture that fails is collected, whatever its reason, so the refusal names all that stand
  // in the way and its advice is judged against all of them.
  const unspanned: FilesCapture[] = [];
  const untimed: FilesCapture[] = [];
  const spans: FilesCapture[] = [];
  const holes: RotationGap[] = [];
  const overlaps: CaptureCoverage["overlaps"] = new Map();
  for (const [family, members] of families) {
    const timed = members.filter((part) => {
      if (Number.isFinite(part.earliestMs)) return true;
      untimed.push(part);
      return false;
    });
    if (!timed.length) continue;
    timed.sort((a, b) => a.earliestMs - b.earliestMs || byCharacterCode(a.source, b.source));
    const span = { ...timed[0] };
    const ranges: RotationOverlap[] = [];
    for (const next of timed.slice(1)) {
      const start = Math.max(prior.fromMs, next.earliestMs);
      const end = Math.min(prior.anchorEpoch, span.latestMs, next.latestMs);
      if (start <= end) {
        // Starts are sorted. A later overlap can extend only the final range.
        const last = ranges[ranges.length - 1];
        if (last && start <= last.toMs) last.toMs = Math.max(last.toMs, end);
        else ranges.push({ fromMs: start, toMs: end });
      }
      const fromMs = Math.max(prior.fromMs, span.latestMs + 1);
      const toMs = Math.min(prior.anchorEpoch, next.earliestMs - 1);
      if (fromMs <= toMs) {
        holes.push({ channel: span.channel, source: next.source, computerLabel: next.computerLabel, fromMs, toMs });
      }
      if (next.latestMs > span.latestMs) {
        span.latestMs = next.latestMs;
        span.source = next.source;
      }
    }
    if (ranges.length) overlaps.set(family, ranges);
    const touchesPrior = timed.some((part) => part.earliestMs <= prior.toMs && part.latestMs >= prior.fromMs);
    if (span.earliestMs > prior.fromMs || span.latestMs < prior.toMs || !touchesPrior) {
      for (const part of timed) unspanned.push(part);
    } else {
      spans.push(span);
    }
  }
  if (unspanned.length > 0 || untimed.length > 0) {
    return {
      covered: false,
      // The code follows the lead sentence: any capture that does not span the period opens the
      // refusal with the spec's sentence, so it does not depend on the order the records came in.
      reason: unspanned.length > 0 ? "priorPeriodNotSpanned" : "noTimedRecords",
      detail: refusalDetail(unspanned, untimed, [...captures.values()]),
    };
  }
  return { covered: true, captures: [...captures.values()], spans, holes, overlaps };
}

function captureName(capture: Pick<FilesCapture, "source" | "channel" | "computerLabel">): string {
  const name = capture.source === capture.channel ? capture.source : `${capture.source} (${capture.channel})`;
  return capture.computerLabel ? `${name} on ${capture.computerLabel}` : name;
}

/** What a capture holds, for the lines that count it: events, or the lines of a text log. */
function entryNoun(capture: Pick<FilesCapture, "holdsEvents">, number: "one" | "many"): string {
  if (capture.holdsEvents) return number === "one" ? "event" : "events";
  return number === "one" ? "log line" : "log lines";
}

/** Limit the capture summary. Recovery instructions still list every affected channel. */
const MAX_NAMED_CAPTURES = 5;

/** Character-code order, the same in every locale, so what a refusal names never depends on one. */
function byCharacterCode(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * The names a refusal shows, sorted so the order the records came in cannot change them (nor which
 * five appear under the cap), at most `MAX_NAMED_CAPTURES` of them, then the rest counted.
 */
function nameUpToTheCap(names: readonly string[]): string {
  const sorted = [...names].sort(byCharacterCode);
  const rest = sorted.length - MAX_NAMED_CAPTURES;
  const shown = sorted.slice(0, MAX_NAMED_CAPTURES).join(", ");
  return rest > 0 ? `${shown}, and ${rest} more` : shown;
}

/** The sentence about the captures that cannot show whether they cover the period. */
function untimedSentence(untimed: readonly FilesCapture[]): string {
  const named = nameUpToTheCap(untimed.map(captureName));
  return untimed.length === 1
    ? `${named} has no ${entryNoun(untimed[0], "one")} with a usable timestamp, so it cannot show whether it covers the previous period.`
    : `These loaded captures have no entry with a usable timestamp, so they cannot show whether they cover the previous period: ${named}.`;
}

/** The sentence about the captures that do not span the period; it opens with the spec's sentence. */
function unspannedSentence(unspanned: readonly FilesCapture[]): string {
  const named = nameUpToTheCap(unspanned.map(captureName));
  return unspanned.length === 1
    ? `${FILES_NOT_COVERED} ${named} does not span it.`
    : `${FILES_NOT_COVERED} These do not span it: ${named}.`;
}

/**
 * Why loaded files cannot be compared. Every capture that stands in the way is named under the
 * sentence for its reason, and the spec's sentence comes first whenever any does not span the
 * period. The one action that exists is deselecting a channel (a selection is by channel, so a
 * channel's other sources go with it). It is promised as "to compare the other channels" only when,
 * with every failing capture's channel deselected, a selected channel remains, and every capture of
 * such a channel passes. When none remains it says only that no selected channel has entries that
 * can be compared: true of a channel whose captures fail, and of a selected channel that has no
 * entries at all, and the sentences before it already say why each capture fails.
 */
function refusalDetail(
  unspanned: readonly FilesCapture[],
  untimed: readonly FilesCapture[],
  all: readonly FilesCapture[]
): string {
  const sentences = [
    ...(unspanned.length > 0 ? [unspannedSentence(unspanned)] : []),
    ...(untimed.length > 0 ? [untimedSentence(untimed)] : []),
  ];

  // A channel with any failing capture is leaving, so a channel that remains has only passing ones.
  const leaving = [...new Set([...unspanned, ...untimed].map((capture) => capture.channel))];
  const remaining = all.some((capture) => !leaving.includes(capture.channel));
  sentences.push(
    remaining
      ? `Deselect ${leaving.sort(byCharacterCode).join(", ")} to compare the other channels.`
      : "No selected channel has entries that can be compared."
  );
  return sentences.join(" ");
}

function plural(count: number, singular: string, pluralForm: string): string {
  return count === 1 ? singular : pluralForm;
}

/**
 * Files count events and text-log lines together, as the totals and the levels do, so they are
 * entries; a live source reads no text log, so what it could not place are events.
 */
function unplacedGap(count: number, scope: "files" | "live"): string {
  return scope === "files"
    ? `${count} loaded ${plural(count, "entry has", "entries have")} no usable timestamp and could not be placed in either period.`
    : `${count} ${plural(count, "event has", "events have")} no usable timestamp and could not be placed in the previous period.`;
}

/** A length of time as the largest two units that matter, for gap text. */
function formatSpan(ms: number): string {
  if (ms < 1000) return `${Math.max(0, Math.round(ms))} ms`;
  const seconds = Math.round(ms / 1000);
  if (seconds < 60) return `${seconds} s`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) {
    const rest = minutes % 60;
    return rest === 0 ? `${hours} h` : `${hours} h ${rest} min`;
  }
  const days = Math.floor(hours / 24);
  const restHours = hours % 24;
  return restHours === 0 ? `${days} d` : `${days} d ${restHours} h`;
}

function isoOrUnknown(epochMs: number): string {
  return Number.isNaN(new Date(epochMs).getTime()) ? "an unknown time" : new Date(epochMs).toISOString();
}

/** The most gap lines one cause may add; the rest are counted, not listed. */
const MAX_LISTED_GAPS = 5;

export function limitGapLines(lines: readonly string[], noun = ""): string[] {
  if (lines.length <= MAX_LISTED_GAPS) return [...lines];
  const omitted = lines.length - MAX_LISTED_GAPS;
  const label = noun ? ` ${noun}${omitted === 1 ? "" : "s"}` : "";
  return [...lines.slice(0, MAX_LISTED_GAPS), `and ${omitted} more${label} not shown.`];
}

/** Ignore brief uncertainty in when a read ran. Always report a known missing interval. */
const MAX_UNREPORTED_START_BAND_SHARE = 0.01;

/** The start band, in milliseconds, that is a documented tolerance for a window of this length. */
function startBandTolerance(lengthMs: number): number {
  return lengthMs * MAX_UNREPORTED_START_BAND_SHARE;
}

/**
 * Whether a comparison no longer describes the period a figure beside it is measured over.
 *
 * `snapshotEpoch` is the instant that figure's window is measured from: the Charts tiles count
 * from the workspace's `nowEpoch`, while the comparison's current period ends at `anchorEpoch`, the
 * earliest instant a compared channel's read was issued. The tiles and the comparison describe the
 * same period only while those two instants are within the tolerance this module already treats as
 * silent for the start of a channel's current period (`channelStartGap`), the same one definition
 * of how far apart two windows over the same data may sit before the difference is worth saying.
 * Past it the comparison is stale: its delta is about a period the tiles no longer show.
 *
 * Either direction counts, and an instant that is not a usable date cannot be shown to be near the
 * anchor, so it is stale too.
 */
export function isComparisonStale(
  prior: Pick<PriorWindow, "anchorEpoch" | "lengthMs">,
  snapshotEpoch: number
): boolean {
  return (
    !Number.isFinite(snapshotEpoch) ||
    Math.abs(snapshotEpoch - prior.anchorEpoch) > startBandTolerance(prior.lengthMs)
  );
}

/**
 * When a channel's current-period read was issued, and when its invoke resolved. The service
 * evaluates the window at an instant between the two that is not observed, so they bound it.
 */
export interface ChannelRead {
  issuedEpoch: number;
  repliedEpoch: number;
}

export interface StartGap {
  /** True when the band is certain; false when the evaluation instant leaves it only possible. */
  definite: boolean;
  text: string;
}

/**
 * The earliest issue time anchors the comparison. A later read necessarily misses
 * at least its issue delay. For a read issued at the anchor, only the reply delay
 * bounds the possible loss. Apply the one-percent tolerance to that uncertainty.
 */
export function channelStartGap(
  channel: string,
  read: ChannelRead,
  anchorEpoch: number,
  lengthMs: number
): StartGap | null {
  const tolerance = startBandTolerance(lengthMs);
  const least = read.issuedEpoch - anchorEpoch;
  const most = Math.max(read.repliedEpoch - anchorEpoch, least);
  if (least <= 0 && most <= tolerance) return null;
  if (least > 0) {
    return {
      definite: true,
      text: `${channel} was read at ${isoOrUnknown(read.issuedEpoch)}, ${formatSpan(least)} after the comparison anchor ${isoOrUnknown(anchorEpoch)}, so the first ${formatSpan(Math.min(least, lengthMs))} of its current period is not covered.`,
    };
  }
  return {
    definite: false,
    text: `${channel} may be missing up to ${formatSpan(Math.min(most, lengthMs))} at the start of its current period: the service evaluated its window at some point during a read that took ${formatSpan(read.repliedEpoch - read.issuedEpoch)}.`,
  };
}

/**
 * Whether a text criterion could be silently changing the count.
 *
 * A provider-description gap means an event's message text was not rendered. That leaves every
 * count intact until a criterion reads the message: a search, or a quick filter whose scope
 * includes the message column. Then an event can drop out of the view on text it never had.
 */
export function messageTextCriterionActive(visibility: ComparisonVisibility): boolean {
  return comparisonProjection(visibility).fields.includes("message");
}

type ComparisonField = Exclude<EvtxFixedColumnId, "provider" | "channel" | "eventId" | "level" | "links"> | "sourceLabel";

export interface ComparisonProjection {
  fields: ComparisonField[];
  mappedProperties: string[];
  insertionPositions?: number[];
  allMapped: boolean;
  eventData: boolean;
  eventDataNames?: string[];
}

/** Count fields always travel. Add only the values the active search can inspect. */
export function comparisonProjection(visibility: ComparisonVisibility): ComparisonProjection {
  const fields = new Set<ComparisonField>();
  const names = new Set<string>();
  // Inspect every branch, including exclusions. Only free text uses the caller's search scope.
  const collectFields = (text: string, caseSensitive: boolean): boolean => {
    if (!text.trim()) return false;
    const compiled = compileFieldQuery(text, caseSensitive);
    if (!compiled.ok) return false;
    let freeText = false;
    for (const clause of compiled.query.clauses) {
      for (const term of clause) {
        if (term.kind === "text") freeText = true;
        else if (term.kind === "data") names.add(term.name);
        else if (term.kind === "textField") {
          if (term.field === "computer") fields.add("computer");
          if (term.field === "source") fields.add("sourceLabel");
        }
      }
    }
    return freeText;
  };
  if (collectFields(visibility.filterSearch, false)) fields.add("message");
  const quick = visibility.quickFilter;
  const textQuick = quick && quickFilterHasTextTerms(quick) &&
    (quick.mode !== "fieldQuery" || collectFields(quick.query, quick.caseSensitive))
    ? quick : undefined;
  const allMapped =
    textQuick !== undefined &&
    (textQuick.scope === "allColumns" || visibility.visibleColumns === undefined);
  const columns = textQuick
    ? allMapped
      ? availableColumns([], MAX_INSERTION_STRING_COLUMNS).map((column) => column.id)
      : visibility.visibleColumns ?? []
    : [];
  const mappedProperties = new Set<string>();
  const insertionPositions = new Set<number>();
  for (const column of columns) {
    if (column === "provider" || column === "channel" || column === "eventId" || column === "level") {
      continue;
    }
    const position = stringColumnPosition(column);
    if (position !== null) {
      insertionPositions.add(position);
      continue;
    }
    const property = mappedColumnProperty(column);
    if (property !== null) mappedProperties.add(property);
    else if (isFixedColumnId(column) && column !== "links") fields.add(column);
  }
  return {
    fields: [...fields],
    mappedProperties: [...mappedProperties],
    ...(insertionPositions.size > 0 ? { insertionPositions: [...insertionPositions] } : {}),
    allMapped,
    eventData: textQuick?.scope === "allColumns",
    ...(names.size ? { eventDataNames: [...names] } : {}),
  };
}

/** A coverage gap that can change a count, or that could while a text criterion is active. */
function gapAffectsCounts(kind: EvtxCoverageGap["kind"], visibility: ComparisonVisibility): boolean {
  return kind !== "provider" || messageTextCriterionActive(visibility);
}

/**
 * The previous period of loaded files, or why the files cannot speak for it.
 *
 * The first two steps of `compareLoadedFiles`, shared with whatever decides whether a comparison
 * can be offered at all (a disabled control), so the answer to "can it be compared" and the
 * answer the comparison then gives cannot differ. Pure, and cheap: one pass over the records, with
 * nothing counted.
 */
export type FilesPriorResult =
  | ({ status: "available"; prior: PriorWindow } & CaptureCoverage)
  | { status: "unavailable"; reason: ComparisonUnavailableReason; detail: string };

export function resolveFilesPrior(
  records: readonly EvtxRecord[],
  selectedChannels: ReadonlySet<string>,
  window: EvtxTimeWindow,
  anchorEpoch: number
): FilesPriorResult {
  const windowResult = computePriorWindow(window, anchorEpoch);
  if (windowResult.status === "unavailable") return windowResult;
  const coverage = checkFilesCoverage(records, selectedChannels, windowResult.prior);
  if (!coverage.covered) {
    return { status: "unavailable", reason: coverage.reason, detail: coverage.detail };
  }
  const { captures, spans, holes, overlaps } = coverage;
  return { status: "available", prior: windowResult.prior, captures, spans, holes, overlaps };
}

/**
 * The instant files are measured from: the latest usable timestamp among all the loaded records.
 *
 * A saved export is a snapshot, so "Last 24 h" means the last 24 hours it holds rather than the
 * last 24 hours before this computer's clock, by which a capture older than a day would show
 * nothing. It reads every loaded record whatever the channel selection, so choosing channels never
 * moves the window. With no record that can be placed in time there is no capture end to measure
 * from, and the clock is used. The one place this is defined, for the grid and the comparison alike.
 */
export function filesWindowAnchor(
  records: readonly Pick<EvtxRecord, "timestampEpoch">[],
  clockEpoch: number
): number {
  let latest = Number.NEGATIVE_INFINITY;
  for (const candidate of records) {
    if (hasUsableTimestamp(candidate.timestampEpoch) && candidate.timestampEpoch > latest) {
      latest = candidate.timestampEpoch;
    }
  }
  return latest === Number.NEGATIVE_INFINITY ? clockEpoch : latest;
}

export interface FilesComparisonInput {
  records: readonly EvtxRecord[];
  window: EvtxTimeWindow;
  /** The workspace's `nowEpoch`: the instant the current window is measured from. */
  anchorEpoch: number;
  visibility: ComparisonVisibility;
  /** Structured gaps the load recorded (damaged chunks and records, XML, record budget). */
  coverageDetails: readonly EvtxCoverageGap[];
  /** Display messages can include warnings with no structured counterpart. */
  coverageGaps?: readonly string[];
  /** Sources the manifest could not read or truncated. */
  sourceCoverage: readonly EventLogSourceCoverage[];
}

function inRotationOverlap(ranges: readonly RotationOverlap[], at: number): boolean {
  let low = 0;
  let high = ranges.length - 1;
  while (low <= high) {
    const mid = Math.floor((low + high) / 2);
    const range = ranges[mid];
    if (at < range.fromMs) high = mid - 1;
    else if (at > range.toMs) low = mid + 1;
    else return true;
  }
  return false;
}

// Only overlapping rotations need temporary event identities. XML stays a separate
// map key so it is never serialized into a second string or published in a gap.
function copiedRotationChannels(input: FilesComparisonInput, coverage: CaptureCoverage) {
  const copied = new Map<string, "possible" | "confirmed">();
  if (!coverage.overlaps.size) return copied;
  const rotations = new Map(coverage.captures.map(({ source }) => [source, rotationSource(source)]));
  const seen = new Map<string, Map<string, string>>();
  for (const row of selectComparisonRecords(input.records, input.visibility)) {
    if (!isEventRecord(row) || !isPlaced(row) || copied.get(row.channel) === "confirmed") continue;
    const family = JSON.stringify([rotations.get(row.sourceLabel), row.channel, row.computer.trim().toLowerCase(), true]);
    const ranges = coverage.overlaps.get(family);
    if (!ranges || !inRotationOverlap(ranges, row.timestampEpoch)) continue;
    if (!Number.isInteger(row.eventRecordId) || row.eventRecordId <= 0 || !row.rawXml.trim()) {
      copied.set(row.channel, "possible");
      continue;
    }
    const identity = JSON.stringify([
      family, row.provider, row.eventId, row.eventRecordId, row.eventRecordIdText ?? String(row.eventRecordId),
      row.timestampEpoch, row.timestamp,
    ]);
    let sources = seen.get(identity);
    if (!sources) {
      sources = new Map();
      seen.set(identity, sources);
    }
    const source = sources.get(row.rawXml);
    if (source !== undefined && source !== row.sourceLabel) copied.set(row.channel, "confirmed");
    else sources.set(row.rawXml, row.sourceLabel);
  }
  return copied;
}

/**
 * The previous-period counts computed from the records already loaded, or why they cannot be.
 *
 * The outcome is `partial`, with the shortfall stated, when:
 * - a loaded capture ends before the anchor, so part of the current period is not in the files (a
 *   capture older than the anchor never covers the current period it is compared with);
 * - the load reported a hole in a selected source (a damaged chunk, an exhausted record budget, a
 *   source it could not read); or
 * - visible events have no usable timestamp.
 *
 * Pure, so a caller can ask it whether the comparison is available (to disable a button) without
 * publishing anything.
 */
export function compareLoadedFiles(input: FilesComparisonInput): ComparisonOutcome {
  const resolved = resolveFilesPrior(
    input.records,
    input.visibility.selectedChannels,
    input.window,
    input.anchorEpoch
  );
  if (resolved.status === "unavailable") return resolved;
  const { prior, captures, spans, holes } = resolved;

  const aggregator = createAggregator(prior, input.visibility);
  aggregator.add(input.records);
  const tally = aggregator.finish();

  const gaps = limitGapLines(
    holes.map((hole) =>
      `${captureName(hole)} has a rotation gap from ${isoOrUnknown(hole.fromMs)} through ${isoOrUnknown(hole.toMs)}.`
    ).sort(byCharacterCode),
    "rotation gap"
  );
  const copied = copiedRotationChannels(input, resolved);
  gaps.push(...limitGapLines(
    [...copied.keys()].sort(byCharacterCode).map((channel) =>
      copied.get(channel) === "confirmed"
        ? `${channel} has duplicate events in overlapping EVTX files. Counts may include multiple copies.`
        : `${channel} may include duplicate events in overlapping EVTX files. A record ID or event XML is missing or invalid.`
    ),
    "rotation warning"
  ));
  const shortCaptures = spans
    .filter((capture) => capture.latestMs < prior.anchorEpoch)
    .sort(
      (a, b) =>
        a.latestMs - b.latestMs ||
        byCharacterCode(a.source, b.source) ||
        byCharacterCode(a.channel, b.channel) ||
        byCharacterCode(a.computerLabel ?? "", b.computerLabel ?? "")
    );
  gaps.push(
    ...limitGapLines(
      shortCaptures.map(
        (capture) =>
          `${captureName(capture)} has no ${entryNoun(capture, "many")} after ${isoOrUnknown(capture.latestMs)}, so the last ${formatSpan(prior.anchorEpoch - capture.latestMs)} of the current period is not covered.`
      )
    )
  );

  // Missing EVTX rows can belong to any channel, even in a standalone file.
  // Archived text lines have a fixed channel per source.
  const knownSources = new Set<string>();
  const eventSources = new Set<string>();
  const selectedSources = new Set<string>();
  for (const candidate of input.records) {
    knownSources.add(candidate.sourceLabel);
    if (isEventRecord(candidate)) eventSources.add(candidate.sourceLabel);
    if (input.visibility.selectedChannels.has(candidate.channel)) {
      selectedSources.add(candidate.sourceLabel);
    }
  }
  const carried = new Map<string, string>();
  const unmatched = new Set(unmatchedReadErrors({
    errorMessages: input.coverageGaps ?? [],
    coverageGaps: input.coverageDetails,
  }));
  let hasUnscopedEventLoss = false;
  for (const gap of input.coverageDetails) {
    if (gap.kind === "empty" || !gapAffectsCounts(gap.kind, input.visibility)) continue;
    const mayOmitEvents =
      gap.kind === "file" ||
      gap.kind === "unsupported" ||
      gap.kind === "chunk" ||
      gap.kind === "record" ||
      gap.kind === "xml" ||
      gap.kind === "limit" ||
      gap.kind === "cancelled";
    if (mayOmitEvents && eventSources.has(gap.source)) {
      hasUnscopedEventLoss = true;
    } else if (knownSources.has(gap.source) && !selectedSources.has(gap.source)) {
      continue;
    }
    carried.set(formatCoverageGap(gap), gap.source);
  }
  for (const entry of input.sourceCoverage) {
    const message = `${entry.path}: ${entry.reason}`;
    unmatched.delete(message);
    if (entry.kind !== "empty") carried.set(message, entry.path);
  }
  gaps.push(...limitGapLines([...carried.keys(), ...unmatched].sort(byCharacterCode)));

  if (tally.unplacedRecords > 0) gaps.push(unplacedGap(tally.unplacedRecords, "files"));

  // A clean capture cannot establish a zero if another source lost events from that channel
  // or if the missing events could belong to any compared channel.
  const counted = new Map(tally.counts.channels);
  const gapSources = new Set(carried.values());
  const captureSources = new Set(captures.map((capture) => capture.source));
  const hasUnscopedGap =
    unmatched.size > 0 || hasUnscopedEventLoss || [...gapSources].some((source) => !captureSources.has(source));
  const channelsWithAHole = new Set(
    captures
      .filter((capture) => gapSources.has(capture.source))
      .map((capture) => capture.channel)
  );
  const comparedChannels = [
    ...new Set(
      captures.filter((capture) => capture.holdsEvents).map((capture) => capture.channel)
    ),
  ];
  // A capture that stops before the anchor leaves the end of the current period unread too.
  const shortChannels = new Set(shortCaptures.map((capture) => capture.channel));
  for (const hole of holes) {
    if (hole.fromMs <= prior.toMs) channelsWithAHole.add(hole.channel);
    else shortChannels.add(hole.channel);
  }
  const channelsWithGaps = comparedChannels.filter(
    (channel) =>
      hasUnscopedGap ||
      copied.has(channel) ||
      channelsWithAHole.has(channel) ||
      shortChannels.has(channel) ||
      tally.unplacedChannels.has(channel)
  );
  for (const capture of captures) {
    if (
      capture.holdsEvents &&
      !counted.has(capture.channel) &&
      !hasUnscopedGap &&
      !channelsWithAHole.has(capture.channel) &&
      !tally.unplacedChannels.has(capture.channel)
    ) {
      counted.set(capture.channel, 0);
    }
  }

  return {
    status: gaps.length === 0 ? "complete" : "partial",
    result: {
      mode: "files",
      window: prior.window,
      prior,
      anchorBasis: "clock",
      counts: { ...tally.counts, channels: counted },
      gaps,
      notes: [],
      hasTailForComparedChannels: false,
      unplacedRecords: tally.unplacedRecords,
      unreadChannels: [],
      comparedChannels,
      channelsWithGaps,
    },
  };
}

// ---------------------------------------------------------------------------------------------
// Published state
// ---------------------------------------------------------------------------------------------

export type ComparisonState =
  | { phase: "idle" }
  | {
      phase: "running";
      mode: "live";
      requestId: string;
      prior: PriorWindow;
      /** The channels being compared. */
      channels: readonly string[];
      /**
       * Events the query has scanned so far, across channels. Progress of the work, not a count of
       * anything: the previous period's totals are published only when it settles.
       */
      scanned: number;
    }
  | { phase: "settled"; outcome: ComparisonOutcome };

/**
 * What the comparison currently is. A result is published once, when the comparison settles, and
 * never as a running tally: a delta against a half-read period is an estimate, and the workspace
 * shows no estimate.
 */
export const useComparisonStore = create<{ state: ComparisonState }>(() => ({
  state: { phase: "idle" },
}));

export function getComparisonState(): ComparisonState {
  return useComparisonStore.getState().state;
}

/**
 * The channels the comparison on show, or in flight, depends on; none when there is none. An
 * outcome that could not be made returns no channels here, since it holds no result to name them
 * from: it depends on every channel it refused, so the store cancels it on any change to what is
 * loaded. Any other comparison is cancelled when one of these is removed from what is loaded, and
 * left alone when any other channel is.
 */
export function comparedChannelsOfComparison(): readonly string[] {
  const state = getComparisonState();
  if (state.phase === "running") return state.channels;
  if (state.phase === "settled" && state.outcome.status !== "unavailable") {
    return state.outcome.result.comparedChannels;
  }
  return [];
}

function publish(state: ComparisonState): void {
  useComparisonStore.setState({ state });
}

/** Publishes that no comparison can be made, and why. Ends any comparison in flight. */
export function publishComparisonUnavailable(
  reason: ComparisonUnavailableReason,
  detail: string
): void {
  endActiveSession();
  publish({ phase: "settled", outcome: { status: "unavailable", reason, detail } });
}

/** Computes and publishes the files-mode comparison. Ends any comparison in flight. */
export function publishFilesComparison(input: FilesComparisonInput): ComparisonOutcome {
  endActiveSession();
  const outcome = compareLoadedFiles(input);
  publish({ phase: "settled", outcome });
  return outcome;
}

/**
 * Ends the comparison and clears its result.
 *
 * Stops the backend read of a comparison still in flight, so abandoning a comparison of a large
 * channel does not leave the scan running. Safe to call at any time and when nothing is running.
 */
export function cancelComparison(): void {
  endActiveSession();
  if (getComparisonState().phase !== "idle") publish({ phase: "idle" });
}

// ---------------------------------------------------------------------------------------------
// Live comparison
// ---------------------------------------------------------------------------------------------

/**
 * Request IDs of comparison queries. The store routes any batch carrying one to this module and
 * never to its own streams, so a comparison cannot be mistaken for, or merged into, a load.
 */
export const COMPARISON_REQUEST_ID_PREFIX = "event-log-compare-";

export function isComparisonRequestId(requestId: string): boolean {
  return requestId.startsWith(COMPARISON_REQUEST_ID_PREFIX);
}

/**
 * How long a channel waits, after the query replied, for batches the event channel has not yet
 * delivered. The reply and the end-of-stream marker travel on different paths from the batches, so
 * either can arrive first; the grace turns "the last batch is a moment behind" into a complete
 * count and "a batch was lost" into a stated gap.
 */
const COMPARISON_STRAGGLER_GRACE_MS = 250;

export interface LiveComparisonInput {
  window: EvtxTimeWindow;
  /** The earliest instant a compared channel's current read was issued. */
  anchorEpoch: number;
  /** True for a remote machine, whose clock this computer's clock is compared against. */
  remote: boolean;
  /** Context for the reader that is not a shortfall, such as events deliberately left out. */
  notes: readonly string[];
  hasTailForComparedChannels: boolean;
  /** The channels to read, each queried under the session's request ID. */
  channels: readonly string[];
  visibility: ComparisonVisibility;
  /**
   * Shortfalls in the CURRENT period that the load reported for the compared channels, already
   * worded and grouped by cause. They make the outcome partial: the previous period can be read
   * cleanly while the period it is compared with is not. Each cause is limited on its own, so one
   * flood of lines cannot starve another.
   */
  currentPeriodGaps: ReadonlyArray<readonly string[]>;
  /** The compared channels those gaps concern, whose current count of 0 cannot be trusted. */
  currentPeriodHoleChannels: readonly string[];
  /** Stops the backend read for a comparison that is cancelled or superseded before it settles. */
  cancelQuery: (requestId: string) => void;
}

export interface LiveComparisonSession {
  /** The dedicated request ID every channel query of this comparison must carry. */
  readonly requestId: string;
  /** The previous period the queries must be bounded to. */
  readonly prior: PriorWindow;
  /** Resolves when the comparison settles or is cancelled. */
  readonly done: Promise<void>;
  /** False once the comparison has settled, been cancelled or been superseded. */
  isActive(): boolean;
  /** A channel's query resolved. Ignored when the comparison is no longer active. */
  replied(channel: string, reply: EvtxParseResult): void;
  /** A channel's query rejected. Ignored when the comparison is no longer active. */
  failed(channel: string, message: string): void;
}

interface ChannelStream {
  received: number;
  foreignRows: number;
  sequences: Set<number>;
  terminal?: { sequenceCount: number; totalRecords: number };
  reply?: {
    expected: number | null;
    gaps: string[];
    replyRecords: number;
    emptyWithUnmarkedScanGaps: boolean;
  };
  failure?: string;
  /** Events the query reports having scanned so far (progress events). */
  fetched: number;
  settled: boolean;
  timer?: ReturnType<typeof setTimeout>;
  gaps: string[];
  unread: boolean;
}

interface ActiveSession {
  requestId: string;
  prior: PriorWindow;
  notes: string[];
  hasTailForComparedChannels: boolean;
  currentPeriodGaps: string[][];
  currentPeriodHoleChannels: Set<string>;
  /** Whether provider-description gaps can change a count, fixed when the comparison starts. */
  providerGapsMatter: boolean;
  channels: string[];
  streams: Map<string, ChannelStream>;
  aggregator: ComparisonAggregator;
  active: boolean;
  cancelQuery: (requestId: string) => void;
  resolveDone: () => void;
}

let activeSession: ActiveSession | null = null;

function endActiveSession(): void {
  const session = activeSession;
  if (!session) return;
  activeSession = null;
  session.active = false;
  for (const stream of session.streams.values()) clearTimeout(stream.timer);
  session.cancelQuery(session.requestId);
  session.resolveDone();
}

function missingSequences(stream: ChannelStream): number {
  if (!stream.terminal) return 0;
  const expected = stream.terminal.sequenceCount;
  let missing = expected;
  for (const sequence of stream.sequences) {
    if (Number.isSafeInteger(sequence) && sequence >= 0 && sequence < expected) missing--;
  }
  return missing;
}

function expectedEvents(stream: ChannelStream): number | null {
  return stream.reply?.expected ?? stream.terminal?.totalRecords ?? null;
}

function describeChannel(channel: string, stream: ChannelStream): void {
  const gaps: string[] = [];
  if (stream.foreignRows > 0) {
    const n = stream.foreignRows;
    gaps.push(`${channel}: ${n} ${plural(n, "event", "events")} belonged to a different channel and ${plural(n, "was", "were")} not counted`);
  }
  const anyUsable = stream.received > stream.foreignRows;
  if (stream.failure !== undefined) {
    stream.gaps = [`${channel}: ${stream.failure}`, ...gaps];
    stream.unread = !anyUsable;
    return;
  }
  const reply = stream.reply;
  if (reply) gaps.push(...reply.gaps);
  if (reply && reply.replyRecords > 0) {
    const n = reply.replyRecords;
    gaps.push(
      `${channel}: ${n} ${plural(n, "event arrived", "events arrived")} in the reply instead of the stream and ${plural(n, "was", "were")} not counted`
    );
  }
  const expected = expectedEvents(stream);
  if (expected === null) {
    gaps.push(`${channel}: the reader did not report how many events it sent`);
  }
  if (stream.terminal) {
    const missing = missingSequences(stream);
    if (stream.sequences.size > stream.terminal.sequenceCount - missing) {
      gaps.push(`${channel}: a batch arrived outside the reader's declared sequence range`);
    }
    if (missing > 0) {
      gaps.push(
        `${channel}: ${missing} ${plural(missing, "batch of events was", "batches of events were")} not received`
      );
    }
  } else {
    gaps.push(`${channel}: the end-of-stream marker was not received`);
  }
  if (expected !== null) {
    if (stream.received < expected) {
      gaps.push(
        `${channel}: ${expected - stream.received} of ${expected} events did not reach the comparison`
      );
    } else if (stream.received > expected && (reply?.gaps.length ?? 0) === 0) {
      gaps.push(`${channel}: more events arrived than the reader reported`);
    } else if (
      stream.received === expected &&
      stream.terminal &&
      stream.terminal.totalRecords !== expected
    ) {
      gaps.push(
        `${channel}: the reply reported ${expected} events but the end-of-stream marker reported ${stream.terminal.totalRecords}`
      );
    }
  }
  stream.gaps = gaps;
  // A refusal can follow a conversion failure without making the whole channel unread.
  // Any additional stream gap still counts against a channel with no usable events.
  const uncertainEmpty = reply?.emptyWithUnmarkedScanGaps && gaps.length === reply.gaps.length;
  stream.unread = !anyUsable && gaps.length > 0 && !uncertainEmpty;
}

function finishIfSettled(session: ActiveSession): void {
  if (!session.active) return;
  for (const stream of session.streams.values()) if (!stream.settled) return;

  const tally = session.aggregator.finish();
  const channelGaps = session.channels.flatMap(
    (channel) => session.streams.get(channel)?.gaps ?? []
  );
  // Every cause is limited, so a comparison of hundreds of channels states a few and counts the rest.
  const gaps = [...limitGapLines(channelGaps)];
  const unreadChannels = session.channels.filter((channel) => session.streams.get(channel)?.unread);
  if (tally.unplacedRecords > 0) gaps.push(unplacedGap(tally.unplacedRecords, "live"));
  if (tally.outsideWindowRecords > 0) {
    const n = tally.outsideWindowRecords;
    gaps.push(
      `${n} ${plural(n, "event the query returned lies", "events the query returned lie")} outside the previous period and ${plural(n, "was", "were")} not counted.`
    );
  }

  for (const cause of session.currentPeriodGaps) {
    gaps.push(...limitGapLines(cause.map((gap) => `Current period: ${gap}`)));
  }

  // A channel read in full that held no events in the period is a real zero, which an unread
  // channel, one whose stream reported anything missing, or one with an event that could not be
  // placed in time, is not.
  const counted = new Map(tally.counts.channels);
  for (const channel of session.channels) {
    const stream = session.streams.get(channel);
    if (
      !counted.has(channel) &&
      stream !== undefined &&
      stream.gaps.length === 0 &&
      !tally.unplacedChannels.has(channel) &&
      !tally.outsideWindowChannels.has(channel)
    ) {
      counted.set(channel, 0);
    }
  }

  const channelsWithGaps = session.channels.filter(
    (channel) =>
      (session.streams.get(channel)?.gaps.length ?? 0) > 0 ||
      session.currentPeriodHoleChannels.has(channel) ||
      tally.unplacedChannels.has(channel) ||
      tally.outsideWindowChannels.has(channel)
  );

  const outcome: ComparisonOutcome =
    unreadChannels.length === session.channels.length
      ? { status: "unavailable", reason: "queryFailed", detail: limitGapLines(channelGaps).join(" ") }
      : {
          status: gaps.length === 0 ? "complete" : "partial",
          result: {
            mode: "live",
            window: session.prior.window,
            prior: session.prior,
            anchorBasis: "load",
            counts: { ...tally.counts, channels: counted },
            gaps,
            notes: session.notes,
            hasTailForComparedChannels: session.hasTailForComparedChannels,
            unplacedRecords: tally.unplacedRecords,
            unreadChannels,
            comparedChannels: session.channels,
            channelsWithGaps,
          },
        };

  activeSession = null;
  session.active = false;
  publish({ phase: "settled", outcome });
  session.resolveDone();
}

function settleChannel(session: ActiveSession, channel: string, stream: ChannelStream): void {
  stream.settled = true;
  clearTimeout(stream.timer);
  stream.timer = undefined;
  describeChannel(channel, stream);
  finishIfSettled(session);
}

/**
 * Settles a channel once everything it will say has been heard: its query replied, its
 * end-of-stream marker arrived, no batch is missing and the events received equal the events the
 * reader reported. Anything short of that waits for the straggler grace and then settles with the
 * shortfall stated.
 */
function trySettleChannel(
  session: ActiveSession,
  channel: string,
  stream: ChannelStream,
  graceExpired = false
): void {
  if (!session.active || stream.settled) return;
  if (stream.failure !== undefined) {
    settleChannel(session, channel, stream);
    return;
  }
  if (!stream.reply) return;

  const expected = expectedEvents(stream);
  const reconciled =
    stream.terminal !== undefined &&
    stream.sequences.size === stream.terminal.sequenceCount &&
    missingSequences(stream) === 0 &&
    expected !== null &&
    stream.received >= expected;
  if (reconciled || graceExpired) {
    settleChannel(session, channel, stream);
    return;
  }
  stream.timer ??= setTimeout(
    () => trySettleChannel(session, channel, stream, true),
    COMPARISON_STRAGGLER_GRACE_MS
  );
}

/**
 * Starts a live comparison, or publishes why it cannot start and returns null.
 *
 * Ends whatever comparison was in flight or on show first. The caller issues one query per channel,
 * each under `session.requestId` and bounded by `session.prior`, and reports each channel's reply
 * or rejection on the session. Streamed batches reach the session through
 * `observeComparisonBatch`, which the store calls for any comparison request ID.
 */
export function beginLiveComparison(input: LiveComparisonInput): LiveComparisonSession | null {
  endActiveSession();
  const windowResult = computePriorWindow(input.window, input.anchorEpoch);
  if (windowResult.status === "unavailable") {
    publishComparisonUnavailable(windowResult.reason, windowResult.detail);
    return null;
  }
  const channels = [...new Set(input.channels)];
  if (channels.length === 0) {
    publishComparisonUnavailable("noChannels", "No loaded channel is selected to compare.");
    return null;
  }

  const { prior } = windowResult;
  const requestId = `${COMPARISON_REQUEST_ID_PREFIX}${crypto.randomUUID()}`;
  let resolveDone: () => void = () => {};
  const done = new Promise<void>((resolve) => {
    resolveDone = resolve;
  });
  const session: ActiveSession = {
    requestId,
    prior,
    notes: [
      ...(input.remote ? ["Periods are computed on this computer's clock"] : []),
      ...input.notes,
    ],
    hasTailForComparedChannels: input.hasTailForComparedChannels,
    currentPeriodGaps: input.currentPeriodGaps.map((cause) => [...cause]),
    currentPeriodHoleChannels: new Set(input.currentPeriodHoleChannels),
    providerGapsMatter: messageTextCriterionActive(input.visibility),
    channels,
    streams: new Map(
      channels.map((channel) => [
        channel,
        {
          received: 0,
          foreignRows: 0,
          fetched: 0,
          sequences: new Set<number>(),
          settled: false,
          gaps: [],
          unread: false,
        },
      ])
    ),
    aggregator: createAggregator(prior, input.visibility),
    active: true,
    cancelQuery: input.cancelQuery,
    resolveDone,
  };
  activeSession = session;
  publish({ phase: "running", mode: "live", requestId, prior, channels, scanned: 0 });

  return {
    requestId,
    prior,
    done,
    isActive: () => session.active,
    replied(channel, result) {
      const stream = session.active ? session.streams.get(channel) : undefined;
      if (!stream || stream.settled) return;
      try {
        const checked = assertParseResultShape(result);
        const coverage = checked.coverageGaps.filter(
          (gap) => gap.kind !== "provider" || session.providerGapsMatter
        );
        const errors = unmatchedReadErrors(checked);
        stream.reply = {
          expected: checked.totalRecords,
          gaps: mergeCoverageGaps(coverage.map(formatCoverageGap), errors),
          replyRecords: checked.records.length,
          emptyWithUnmarkedScanGaps:
            checked.totalRecords === 0 &&
            errors.length === 0 &&
            coverage.length > 0 &&
            coverage.every(
              (gap) => gap.unreadChannel === undefined && (gap.kind === "record" || gap.kind === "accessDenied")
            ),
        };
      } catch (error) {
        stream.failure = error instanceof Error ? error.message : String(error);
      }
      trySettleChannel(session, channel, stream);
    },
    failed(channel, message) {
      const stream = session.active ? session.streams.get(channel) : undefined;
      if (!stream || stream.settled) return;
      stream.failure = message;
      trySettleChannel(session, channel, stream);
    },
  };
}

export interface ComparisonBatch {
  requestId: string;
  channel: string;
  sequence: number;
  records: readonly EvtxFilterRecord[];
}

/**
 * Takes a streamed batch for the active comparison and aggregates it. A batch for any other
 * request, a cancelled or superseded comparison, a channel not being read, or a channel that has
 * already settled is dropped.
 */
export function observeComparisonBatch(batch: ComparisonBatch): void {
  const session = activeSession;
  if (!session || session.requestId !== batch.requestId) return;
  const stream = session.streams.get(batch.channel);
  if (!stream || stream.settled || stream.sequences.has(batch.sequence)) return;
  stream.sequences.add(batch.sequence);
  if (Array.isArray(batch.records) && batch.records.length > 0) {
    stream.received += batch.records.length;
    // Reconcile delivery against the full batch, but only credit this channel's rows.
    const matches = (row: EvtxFilterRecord) => row.channel === batch.channel;
    const records = batch.records.every(matches) ? batch.records : batch.records.filter(matches);
    stream.foreignRows += batch.records.length - records.length;
    session.aggregator.add(records);
  }
  trySettleChannel(session, batch.channel, stream);
}

export interface ComparisonStreamComplete {
  requestId: string;
  channel: string;
  sequenceCount: number;
  totalRecords: number;
}

/** Takes a channel's end-of-stream marker for the active comparison; otherwise drops it. */
export function observeComparisonComplete(complete: ComparisonStreamComplete): void {
  const session = activeSession;
  if (!session || session.requestId !== complete.requestId) return;
  const stream = session.streams.get(complete.channel);
  if (!stream || stream.settled) return;
  stream.terminal = {
    sequenceCount: complete.sequenceCount,
    totalRecords: complete.totalRecords,
  };
  trySettleChannel(session, complete.channel, stream);
}

export interface ComparisonProgress {
  requestId: string;
  channel: string;
  fetched: number;
}

/**
 * Takes a channel's scan progress for the active comparison and publishes the total scanned so far.
 * The query is unbounded, so this is the only sign of life a long scan gives; it carries no counts.
 */
export function observeComparisonProgress(progress: ComparisonProgress): void {
  const session = activeSession;
  if (!session || session.requestId !== progress.requestId) return;
  const stream = session.streams.get(progress.channel);
  if (!stream || stream.settled || !Number.isFinite(progress.fetched)) return;
  stream.fetched = Math.max(stream.fetched, progress.fetched);
  let scanned = 0;
  for (const each of session.streams.values()) scanned += each.fetched;
  publish({
    phase: "running",
    mode: "live",
    requestId: session.requestId,
    prior: session.prior,
    channels: session.channels,
    scanned,
  });
}
