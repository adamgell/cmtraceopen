/**
 * What the correlation dock shows for one selected event and one window read (spec 8.12, #842).
 *
 * Pure: no React, no stores, no IO. The component stays thin because every decision is made here and
 * tested here. The inputs are three facts the caller holds: the selected record, the window that was
 * read around it (`loadCorrelationWindow`), and the counts-only chain model of the session the window
 * came from. Nothing here scans the timeline: the dock reads the items inside its window and the rows
 * and edges the counts hold, and says plainly what that leaves out.
 *
 * The first half of that, which entry of the window is the selected event and what may be shown, is
 * `readWindowFacts`, which the Details context list reads too (#843): one ladder, two surfaces.
 *
 * Rules, all enforced here:
 * - A window answers ONE center. A record whose timestamp is another center is not paired with it.
 * - The counts are paired with the window only when they are the SAME session (`builtFor` equals the
 *   window's session key). Otherwise no entry is called linked or not linked, and no connector is
 *   drawn. A pair that belongs to an EARLIER session than the newest (`counts.updating`) is still a
 *   consistent pair, and is shown as it was with `updating` set, as the hook keeps its previous
 *   model while a newer session loads: nothing from the newer session is mixed into it.
 * - The selected record's origin is found in the other direction than the engine gives it: the window
 *   items are tested against the record with the origin join's own matchers. An id is never rebuilt.
 *   An origin that is no item of the window is not found, and the dock says so.
 * - The record's row is the strongest row of `rowsByMember` (uncapped, so a chain past the view's 100
 *   rows is found). Members of it that have no item in the window are counted and never placed.
 * - Every other entry of the window is CONTEXT: there by its time and for nothing else. It gets no
 *   connector, no chain and no count. Its words are `nearbyReason`'s: "not linked" only under the
 *   plot's full rule, "in another chain" when the edges show a partner, and otherwise "no loaded link".
 * - Every cap says how much it left out: nothing is hidden silently, and an unknown count is never
 *   shown as 0.
 */
import {
  engineTimelineRecordIdentity,
  isWindowsEvent,
  recordDetailsLabel,
  timelineTextMatches,
} from "./evtx-insights-data";
import {
  compareStrings,
  derivedTitle,
  messageHead,
  strongestRowOf,
  type CorrelationChain,
} from "./evtx-correlation-chains";
import {
  DOCK_SCOPE_NOTE,
  LINKS_LOADING_TEXT,
  NOT_IN_TIMELINE_NOTE,
  NOT_READ_NOTE,
  UNRESOLVED_INPUT_NOTE,
  STRENGTH_LABELS,
  UNREAD_SOURCES_NOTE,
  coverageGapNotice,
  dockOmissionNotice,
  edgeInputNotice,
  emptyWindowText,
  keyKindLabel,
  nearbyReason,
  nearbyReasonOfLabel,
  outsideWindowNote,
  partialChainTitle,
  scopeDisclosure,
  sourcesText,
  windowNotice,
  ambiguousEventNote,
  moreText,
  notReadNote,
  unmatchableNote,
  type NearbyReason,
  type OpenDisabled,
} from "./evtx-correlation-copy";
import { UNKNOWN_CORRELATION_GAPS } from "./evtx-correlation-gaps";
import {
  eventOriginAgrees,
  eventWitnesses,
  isUnmatchableEvent,
  itemsByOriginId,
  linkPartnerCounts,
  logOriginNamesRecord,
  originLookup,
  buildOriginIndex,
  originsNaming,
  resolveOriginRecords,
} from "./evtx-correlation-origin-index";
import {
  buildChainPlot,
  describeLanes,
  keyHeader,
  laneKeyOf,
  shortEntryId,
  type ChainPlot,
  type KeyHeader,
  type PlotMarker,
} from "./evtx-correlation-view-model";
import type { LoadedCorrelationWindow } from "./evtx-correlation-window";
import { chainInWindow } from "./evtx-correlation-chain-in-window";
import { hasUsableTimestamp } from "./evtx-filter";
import { formatClock, type EvtxTimeZoneMode } from "./evtx-time";
import type { EvtxRecord } from "./types";
import type { CorrelationCounts } from "./useEvtxCorrelation";
import { timelineOriginId, type TimelineItem, type TimelineOrigin } from "./unified-timeline";

/** Spec 8.12: up to five lanes. */
const DOCK_MAX_LANES = 5;
/** Context markers drawn at most, nearest the selected event first. */
const DOCK_NEARBY_MARKER_CAP = 60;
/** Spec 8.12: the chain's members as steps, up to four. */
const DOCK_STEP_CAP = 4;
/** Entries named on the "Also nearby" line. */
const DOCK_NEARBY_LINE_CAP = 4;

/** The part of the counts-only model the dock reads: one session's rows, partners, gaps and scope. */
export type DockCounts = Pick<
  CorrelationCounts,
  "model" | "builtFor" | "inputRecords" | "linkPartners" | "gaps" | "scope" | "unplacedList" | "unplacedListComplete" | "updating"
>;

export interface DockModelInput {
  /** The selected record, or null for none. */
  record: EvtxRecord | null;
  /** What was read around the record, or null before any read. */
  window: LoadedCorrelationWindow | null;
  /** The newest session's counts-only model, or null before it is in. */
  counts: DockCounts | null;
  /** A source was not fully read (a channel needs elevation, a file failed): entries may be missing. */
  unreadSources: boolean;
}

interface DockStep {
  id: string;
  timestampMs: number;
  /** The event ID, or the log file and line. */
  entry: string;
  message: string;
}

interface DockNearbyEntry {
  id: string;
  /** "{eventId} · {channel}" or "{file} · line {n}". */
  entry: string;
  /** Milliseconds from the selected event, negative before it. */
  deltaMs: number;
  reason: NearbyReason;
}

interface DockRow {
  id: string;
  strength: CorrelationChain["strength"];
  title: string;
  key: KeyHeader | null;
  memberCount: number;
  /** Members that have an item among the entries READ. */
  read: number;
  /** Members that have none: an exact count, never placed. Where they are is `outsideWindow`'s. */
  notShown: number;
  /**
   * How many of those are outside the window, known only when the window was read whole. In a window
   * that was not, a member without an item may be inside it and unread: null, never `notShown`.
   */
  outsideWindow: number | null;
  /** Other rows the selected event is also in. */
  otherRows: number;
}

/**
 * Which entry of the window is the selected event, decided in this order (an untimed record never
 * reaches here: it is `DockModel`'s "untimed"):
 * - `unmatchable`: an event record with no usable record identity, which the join can never name.
 *   Decided from the record alone, before any entry is looked at. No entry is drawn as context,
 *   since any of them could be the event itself (an origin input ordinal, #957, is the way out);
 * - `found`: one origin names the record. A Windows event must be placed at center, with every
 *   entry at that millisecond read.
 * - `ambiguous`: several do. They are left out of the context and counted;
 * - `notInTimeline`: none does, in a window that was read WHOLE, for a record the join could match;
 * - `notRead`: a partial read could not establish the selected entry or finish its timestamp tie.
 */
export type DockSelected =
  | { status: "found"; originId: string }
  | { status: "ambiguous"; candidates: number }
  | { status: "unmatchable" }
  | { status: "unresolvedInput" }
  | { status: "notInTimeline" }
  | { status: "notRead" };

/** What activating a marker can do: select its record, or nothing, and why. */
export type MarkerSelectability =
  /** Before a click: an event entry, selected if exactly one loaded record matches. */
  | "event"
  /** Before a click: a log entry, selected if exactly one loaded archive text row matches. */
  | "logLine"
  | "unresolvedInput"
  /** After a click: a line of a log file that has no record in the grid (a Log Viewer file). */
  | "log"
  | "selected"
  | "ambiguous"
  | "notLoaded"
  | "noIdentity";

/** What the dock knows about one drawn marker, for its accessible name. */
interface MarkerFacts {
  role: "selected" | "member" | "nearby";
  /** The words after "time only", for a nearby marker. */
  reason: NearbyReason | null;
  /** The row's strength, for a member. */
  strength: CorrelationChain["strength"] | null;
  key: KeyHeader | null;
  selectability: MarkerSelectability;
}

export interface DockReady {
  kind: "ready";
  selectionLabel: string;
  centerMs: number;
  halfWidthMs: number;
  /** The session and revision the window was read from. */
  sessionKey: string;
  /** "{n} sources", or "at least {n} sources" when the window was not read whole. */
  sources: string;
  sourceCount: number;
  /** The counts belong to the window's session: links and strengths are known for it. */
  paired: boolean;
  /**
   * The window and its counts are an earlier session's pair, shown while a newer session is read.
   * They agree with each other and with nothing newer; the dock says it is updating.
   */
  updating: boolean;
  /**
   * Every entry of the window was read. When false, every list below is taken from the entries READ:
   * "nearest" means the nearest of those (nearer ones may be unread), and the counts of what a list
   * leaves out are lower bounds (`moreStepsText` and `moreNearbyText` say "at least").
   */
  complete: boolean;
  selected: DockSelected;
  row: DockRow | null;
  steps: DockStep[];
  /** Members read that the steps do not name; a lower bound when the window was not read whole. */
  moreSteps: number;
  moreStepsText: string | null;
  nearby: DockNearbyEntry[];
  /** Nearby entries read that the line does not name; a lower bound when not read whole. */
  moreNearby: number;
  moreNearbyText: string | null;
  plot: ChainPlot;
  facts: ReadonlyMap<string, MarkerFacts>;
  markerItems: ReadonlyMap<string, TimelineItem>;
  /** One line each, in the order they are shown. */
  notices: string[];
  /** Set when no other source has an entry in a window that was read whole. */
  empty: { text: string; absolute: boolean } | null;
  open: { rowId: string } | { disabled: OpenDisabled };
}

export type DockModel =
  | { kind: "noSelection" }
  | { kind: "untimed" }
  /** There is no read for this selection (yet): the window is null or answers another center. */
  | { kind: "unread" }
  /** The first reply never came, so even the count of entries is not known. */
  | { kind: "failed"; error: string | null }
  | DockReady;

function isLinking(strength: CorrelationChain["strength"]): boolean {
  return strength === "exact" || strength === "candidate";
}

export function dockSelectionLabel(record: EvtxRecord): string {
  if (isWindowsEvent(record)) return recordDetailsLabel(record);
  const line = engineTimelineRecordIdentity(record);
  return line === null ? "log entry" : `log line ${line}`;
}

/** A cut preview can exclude hidden event collisions only when all omitted origins are logs. */
export function unverifiedLinks(
  items: readonly TimelineItem[], counts: DockCounts | null, sharedLogIds: ReadonlySet<string>,
): ReadonlySet<string> | null {
  const ids = new Set(sharedLogIds);
  if (counts === null) return ids;
  const { items: unplaced, total } = counts.unplacedList;
  if (!counts.unplacedListComplete || total !== unplaced.length) {
    if (!counts.unplacedList.omittedOriginsAreLogs || total === null || total <= unplaced.length) return null;
    const witnesses = counts.unplacedList.eventWitnesses;
    if (witnesses === undefined) return null;
    for (const [id, key] of eventWitnesses(items, [])) {
      const previous = witnesses.get(id);
      if (key === null || (previous !== undefined && previous !== key)) ids.add(id);
    }
    return ids;
  }
  if (unplaced.length === 0) return ids;
  const timed = originLookup(items, []);
  for (const [id, origins] of originLookup(items, unplaced)) {
    const placed = timed.get(id);
    if (placed !== undefined && !Array.isArray(placed) && Array.isArray(origins)) ids.add(id);
  }
  return ids;
}

/**
 * Why "Open in Correlation view" has no row to open. What is known of the selected event comes
 * first: it is true whether or not the links are in. Only an identified event waits for them.
 */
function openDisabledReason(selected: DockSelected, paired: boolean): OpenDisabled {
  switch (selected.status) {
    case "unmatchable":
    case "notRead":
    case "unresolvedInput":
    case "ambiguous":
    case "notInTimeline":
      return selected.status;
    case "found":
      return paired ? "notInChain" : "loading";
  }
}

/**
 * The instant a window is read around for `record`: its epoch, when it is a usable whole number of
 * milliseconds, else null (no selection, or an event that cannot be placed). The ONE definition: the
 * reader of the window (the dock's and the Details context's) and `readWindowFacts` decide it with
 * the same predicate, the one the time-range criterion uses.
 */
export function dockCenterMs(record: EvtxRecord | null): number | null {
  if (record === null || !hasUsableTimestamp(record) || !Number.isSafeInteger(record.timestampEpoch)) {
    return null;
  }
  return record.timestampEpoch;
}

/**
 * Nearest `centerMs` first, ties broken by `idOf` so the order never depends on the input order.
 * The one nearest-first order of the dock's context and of the Details context.
 */
export function compareByDistance<T extends { timestampMs: number }>(
  centerMs: number,
  idOf: (entry: T) => string,
): (a: T, b: T) => number {
  return (a, b) =>
    Math.abs(a.timestampMs - centerMs) - Math.abs(b.timestampMs - centerMs) ||
    compareStrings(idOf(a), idOf(b));
}

/**
 * What a window read says about the selected event, shared by every surface that lists the entries
 * around it. `kind` is `read` only for a record with a window that answers its instant and whose
 * first reply gave a count; the other kinds are the states before there is anything to list.
 */
export interface WindowRead {
  kind: "read";
  record: EvtxRecord;
  window: LoadedCorrelationWindow;
  /** Every entry inside the window, read or not: the first reply's count, which a read always has. */
  windowItems: number;
  /** The counts belong to the window's session (the keys are equal). */
  paired: boolean;
  /** The counts when `paired`, else null: nothing is ever read from counts of another session. */
  pairedCounts: DockCounts | null;
  /** The pair is an earlier session's, shown while a newer one is read. */
  updating: boolean;
  /** Window keys distinguish strict log joins sharing one engine ID. */
  idOf: (item: TimelineItem) => string;
  sharedLogIds: ReadonlySet<string>;
  byId: Map<string, TimelineItem>;
  /** Distinct representatives in the order their origin ids first appeared. */
  items: TimelineItem[];
  /** Window keys of the entries that name the record. */
  naming: ReadonlySet<string>;
  /** IDs with distinct record joins. No single representative can stand for them. */
  conflicts: ReadonlySet<string>;
  selected: DockSelected;
  /** Selected window key. The engine ID remains on selected. */
  originId: string | null;
  /** Whether an entry's link to the event can be said: the event is found, or is known to be absent. */
  identified: boolean;
  /**
   * What may be shown: nothing when the event cannot be told from the entries (unmatchable), and not
   * the entries that could each be the event when several name it (ambiguous). `items` itself
   * otherwise (the same array).
   */
  usable: TimelineItem[];
  /** The scope is narrower than what is loaded, or is not known. Unpaired counts cannot speak for it. */
  scopeNarrowed: boolean;
  /** The session's own count of entries it could not place in time, from the paired counts only. */
  unplacedTotal: number | null;
}

type WindowFacts =
  | { kind: "noSelection" }
  | { kind: "untimed" }
  /** There is no read for this selection (yet): the window is null or answers another center. */
  | { kind: "unread" }
  /** The first reply never came, so even the count of entries is not known. */
  | { kind: "failed"; error: string | null }
  | WindowRead;

/** Reads the window around the selected record: the ruled ladder, in one place. */
export function readWindowFacts(input: DockModelInput): WindowFacts {
  const { record, window, counts } = input;
  if (record === null) return { kind: "noSelection" };
  const center = dockCenterMs(record);
  if (center === null) return { kind: "untimed" };
  // A window answers one center. Another selection's window is never shown under this record.
  if (window === null || window.centerMs !== center) return { kind: "unread" };
  if (window.windowItems === null) return { kind: "failed", error: window.error };

  const paired = counts !== null && counts.builtFor === window.sessionKey;
  const pairedCounts = paired ? counts : null;
  const updating = pairedCounts !== null && pairedCounts.updating;
  let byId = itemsByOriginId(window.items);
  const sharedLogIds = new Set<string>();
  if (byId.size < window.items.length) {
    for (const { origin } of window.items) {
      if (origin.kind !== "log") continue;
      const id = timelineOriginId(origin);
      const other = byId.get(id)?.origin;
      if (other?.kind === "log" && (other.component !== origin.component ||
        other.machine !== origin.machine || other.bundle !== origin.bundle)) sharedLogIds.add(id);
    }
  }
  const idOf = ({ origin }: TimelineItem) => {
    const id = timelineOriginId(origin);
    return origin.kind === "log" && sharedLogIds.has(id)
      ? JSON.stringify([id, origin.component, origin.machine, origin.bundle])
      : id;
  };
  if (sharedLogIds.size > 0) byId = itemsByOriginId(window.items, idOf);
  const { naming, unresolvedInput, centered } = originsNaming(record, window.items, pairedCounts?.inputRecords);
  // Distinct matching origins remain ambiguous even when only one matches the instant.
  if (naming.size === 1) {
    if (centered === undefined) naming.clear();
    else byId.set(idOf(centered), centered);
  }
  const conflicts = new Set<string>();
  let candidates = naming.size;
  if (byId.size < window.items.length) {
    for (const [id, origins] of originLookup(window.items, [])) {
      if (!Array.isArray(origins)) continue;
      conflicts.add(id);
      if (naming.size === 1 && naming.has(id)) candidates = origins.length;
    }
  }
  let candidateId = candidates === 1 ? [...naming][0] : undefined;
  if (candidateId !== undefined && record.originKind !== "log") {
    // Ending at center can leave tied entries unread unless a complete probe covered them.
    const last = window.items[window.items.length - 1];
    const centerRead = window.complete || window.centerComplete || (last !== undefined && last.timestampMs > center);
    if (!centerRead) candidateId = undefined;
  }
  const items = [...byId.values()];
  const selected: DockSelected = unresolvedInput
    ? { status: "unresolvedInput" }
    : candidates === 0 && isUnmatchableEvent(record)
      ? { status: "unmatchable" }
      : candidateId !== undefined
        ? { status: "found", originId: candidateId }
        : candidates > 1
          ? { status: "ambiguous", candidates }
          : window.complete
            ? { status: "notInTimeline" }
            : { status: "notRead" };
  // Selection reports the engine ID. Withholding and nearest-entry checks use the window key.
  if (centered !== undefined && sharedLogIds.has(timelineOriginId(centered.origin))) {
    naming.clear();
    naming.add(idOf(centered));
  }
  const withholdCandidates = selected.status === "ambiguous" || selected.status === "unresolvedInput";
  const usable = selected.status === "unmatchable"
    ? []
    : withholdCandidates || conflicts.size > 0
      ? items.filter((item) => {
          const id = idOf(item);
          return !conflicts.has(id) && (!withholdCandidates || !naming.has(id));
        })
      : items;
  const scopeNarrowed =
    pairedCounts === null ||
    pairedCounts.scope?.archivedTextScoped === true ||
    pairedCounts.scope?.textLogsScoped === true ||
    scopeDisclosure(pairedCounts.scope) !== null;
  return {
    kind: "read",
    record,
    window,
    windowItems: window.windowItems,
    paired,
    pairedCounts,
    updating,
    byId,
    idOf,
    sharedLogIds,
    items,
    naming,
    conflicts,
    selected,
    originId: selected.status === "found" && centered !== undefined ? idOf(centered) : null,
    // An entry's link to the selected event can be said only when the event is identified.
    identified: selected.status === "found" || selected.status === "notInTimeline",
    usable,
    scopeNarrowed,
    // A zero proves absence only when the preview and session status agree.
    unplacedTotal: pairedCounts === null ||
      pairedCounts.unplacedList.total === null ||
      pairedCounts.unplacedList.total < pairedCounts.unplacedList.items.length ||
      (pairedCounts.unplacedList.total === 0 && !pairedCounts.unplacedListComplete)
      ? null
      : pairedCounts.unplacedList.total,
  };
}

export function buildDockModel(input: DockModelInput): DockModel {
  const windowRead = readWindowFacts(input);
  if (windowRead.kind !== "read") return windowRead;
  const {
    record,
    window,
    windowItems,
    pairedCounts,
    paired,
    updating,
    byId,
    items,
    selected,
    originId,
    identified,
    conflicts,
    usable: drawItems,
    idOf,
    sharedLogIds,
    scopeNarrowed,
    unplacedTotal,
  } = windowRead;

  // ---- its rows, from the uncapped index of the SAME session ----
  const rowsByMember = pairedCounts === null ? null : pairedCounts.model.rowsByMember;
  const candidateRows = rowsByMember !== null && originId !== null ? (rowsByMember.get(originId) ?? []) : [];
  const unverified = unverifiedLinks(window.items, pairedCounts, sharedLogIds);
  const cutLogPreview = pairedCounts?.unplacedList.omittedOriginsAreLogs === true;
  const suppressLabels = cutLogPreview || unverified === null || unverified.size > 0;
  // The first page can verify an off-window member without giving it a position in this window.
  const uncertainId = (id: string) => {
    if (unverified === null || unverified.has(id)) return true;
    if (!cutLogPreview || byId.has(id)) return false;
    return typeof pairedCounts.unplacedList.eventWitnesses?.get(id) !== "string";
  };
  const rows = suppressLabels
    ? candidateRows.filter((candidate) =>
        !candidate.memberIds.some(uncertainId) && !candidate.unresolvedMemberIds.some(uncertainId),
      )
    : candidateRows;
  const row = !suppressLabels && rowsByMember !== null && originId !== null
    ? strongestRowOf(rowsByMember, originId)
    : (rows[0] ?? null);
  const withheld = row === null && candidateRows.length > 0;
  const rowMembers =
    row === null
      ? []
      : [...new Set([...row.memberIds, ...row.unresolvedMemberIds])].sort(compareStrings);
  const readMembers = new Set<string>(
    row === null ? (originId === null ? [] : [originId]) : rowMembers.filter((id) => byId.has(id)),
  );

  // ---- lanes: at most five, the selected event's first, then the chain's, then the busiest ----
  const allLaneInfos = describeLanes(items.map((item) => item.origin));
  const laneInfos =
    drawItems === items ? allLaneInfos : describeLanes(drawItems.map((item) => item.origin));
  const laneOrder = new Map(laneInfos.map((lane, index) => [lane.key, index]));
  const entriesInLane = new Map<string, number>();
  for (const item of drawItems) {
    const key = laneKeyOf(item.origin);
    entriesInLane.set(key, (entriesInLane.get(key) ?? 0) + 1);
  }
  const selectedLane = originId === null ? null : laneKeyOf((byId.get(originId) as TimelineItem).origin);
  const resolvedMembers = [...readMembers].filter((id) => !conflicts.has(id));
  const memberLanes = new Set(
    resolvedMembers.map((id) => laneKeyOf((byId.get(id) as TimelineItem).origin)),
  );
  const priority = (key: string) => (key === selectedLane ? 0 : memberLanes.has(key) ? 1 : 2);
  const chosenLanes = new Set(
    laneInfos
      .map((lane) => lane.key)
      .sort(
        (a, b) =>
          priority(a) - priority(b) ||
          (entriesInLane.get(b) ?? 0) - (entriesInLane.get(a) ?? 0) ||
          (laneOrder.get(a) ?? 0) - (laneOrder.get(b) ?? 0),
      )
      .slice(0, DOCK_MAX_LANES),
  );
  const drawable = drawItems.filter((item) => chosenLanes.has(laneKeyOf(item.origin)));
  const drawableById = itemsByOriginId(drawable, idOf);
  const omittedSources = laneInfos.length - chosenLanes.size;
  const omittedSourceEntries = drawItems.length - drawable.length;

  // ---- the part of the row the plot is given ----
  const byTime = (a: string, b: string) =>
    ((byId.get(a) as TimelineItem).timestampMs - (byId.get(b) as TimelineItem).timestampMs) ||
    compareStrings(a, b);
  const part = chainInWindow(row, originId, drawableById);

  // ---- context: everything else in the window, nearest the selected event first ----
  const context = drawable
    .filter((item) => !readMembers.has(idOf(item)))
    .sort(compareByDistance<TimelineItem>(window.centerMs, idOf));
  const drawnContext = context.slice(0, DOCK_NEARBY_MARKER_CAP);
  const allContextCount = drawItems.filter((item) => !readMembers.has(idOf(item))).length;

  // Nearby labels need only a positive witness. Check the drawn entries' indexed rows.
  const verifiedNearby = new Map<string, number>();
  if (cutLogPreview && rowsByMember !== null) {
    for (const item of drawnContext) {
      const id = idOf(item);
      if (uncertainId(id)) continue;
      const linked = rowsByMember.get(id)?.some((candidate) => candidate.edges.some(({ left, right, strength }) =>
        right !== null && left !== right && isLinking(strength) &&
        ((left === id && !uncertainId(right)) || (right === id && !uncertainId(left))),
      ));
      if (linked) verifiedNearby.set(id, 1);
    }
  }

  const plot = buildChainPlot({
    chain: part,
    itemsById: drawableById,
    edgeInputComplete: !suppressLabels && pairedCounts !== null && pairedCounts.model.edgeInputComplete,
    // "Not linked" claims that no event missing from the session could carry the link. The scope says
    // events were left out of it; an unread source is records that never reached it; and a pair an
    // earlier session left behind is being replaced. Three inputs, each of which withdraws the claim.
    scopeNarrowed,
    unreadSources: input.unreadSources,
    updating,
    gaps: pairedCounts === null ? UNKNOWN_CORRELATION_GAPS : pairedCounts.gaps,
    window: { startMs: window.startMs, endMs: window.endMs },
    nearby: drawnContext,
    nearbyId: idOf,
    linkPartners: pairedCounts === null || unverified === null
      ? undefined
      : cutLogPreview
        ? verifiedNearby
        : unverified.size === 0
          ? pairedCounts.linkPartners
          : linkPartnerCounts(pairedCounts.model.linkedPairs.filter(
              ({ left, right }) => !unverified.has(left) && !unverified.has(right),
            )),
    selectionIdentified: identified && !withheld,
    selectedMemberId: originId,
  });

  // ---- entries the selected event shares a non-linking row with are named for it ----
  const annotations = new Map<string, NearbyReason>();
  for (const candidate of rows) {
    if (isLinking(candidate.strength)) continue;
    const reason: NearbyReason =
      candidate.strength === "ambiguous" ? "ambiguousWithEvent" : "coverageBlockedWithEvent";
    for (const id of [...candidate.memberIds, ...candidate.unresolvedMemberIds]) {
      if (id !== originId && !annotations.has(id)) annotations.set(id, reason);
    }
  }
  const reasonFor = (marker: PlotMarker): NearbyReason =>
    annotations.get(marker.id) ?? nearbyReasonOfLabel(marker.linkLabel);

  const nearby: DockNearbyEntry[] = [...plot.nearby]
    .sort(compareByDistance<PlotMarker>(window.centerMs, (marker) => marker.id))
    .slice(0, DOCK_NEARBY_LINE_CAP)
    .map((marker) => ({
      id: marker.id,
      entry: marker.entry,
      deltaMs: marker.timestampMs - window.centerMs,
      reason: reasonFor(marker),
    }));

  // ---- the summary of the row ----
  const keys = row === null ? null : keyHeader(row.keys);
  const lanesByKey = new Map(allLaneInfos.map((lane) => [lane.key, lane]));
  const memberItems = resolvedMembers.sort(byTime);
  const steps: DockStep[] = memberItems.slice(0, DOCK_STEP_CAP).map((id) => {
    const item = byId.get(id) as TimelineItem;
    return {
      id,
      timestampMs: item.timestampMs,
      entry: shortEntryId(item, lanesByKey.get(laneKeyOf(item.origin))),
      message: messageHead(item.message),
    };
  });
  const notShown = row === null ? 0 : rowMembers.filter((id) => !byId.has(id)).length;
  const dockRow: DockRow | null =
    row === null
      ? null
      : {
          id: row.id,
          strength: row.strength,
          // Only derive a title when every member has an unambiguous item in the window.
          title:
            memberItems.length === rowMembers.length
              ? (derivedTitle(rowMembers, byId) ??
                partialChainTitle(row.memberCount, readMembers.size, window.complete))
              : partialChainTitle(row.memberCount, readMembers.size, window.complete),
          key: keys,
          memberCount: row.memberCount,
          read: readMembers.size,
          notShown,
          outsideWindow: window.complete ? notShown : null,
          otherRows: rows.length - 1,
        };

  // ---- what each drawn marker is, for its name ----
  const facts = new Map<string, MarkerFacts>();
  for (const marker of [...plot.members, ...plot.nearby]) {
    const isSelected = marker.id === originId;
    const origin = drawableById.get(marker.id)?.origin;
    let resolution: MarkerSelectability = "event";
    if (isSelected) resolution = "selected";
    else if (marker.kind === "log") {
      resolution = pairedCounts?.inputRecords === undefined ? "unresolvedInput" : "logLine";
    } else if (origin?.kind === "event" && origin.inputOrdinal !== undefined) {
      const submitted = pairedCounts?.inputRecords?.[origin.inputOrdinal];
      if (submitted === undefined || !eventOriginAgrees(origin, submitted)) resolution = "unresolvedInput";
    }
    facts.set(marker.id, {
      role: isSelected ? "selected" : marker.role === "member" ? "member" : "nearby",
      reason: marker.role === "nearby" ? reasonFor(marker) : null,
      strength: marker.role === "member" && row !== null ? row.strength : null,
      key: marker.role === "member" ? keys : null,
      selectability: resolution,
    });
  }

  // ---- notices, in the order they are shown ----
  const notices: string[] = [];
  const push = (text: string | null) => {
    if (text !== null) notices.push(text);
  };
  push(windowNotice(window));
  if (pairedCounts === null) {
    push(LINKS_LOADING_TEXT);
  } else {
    push(
      edgeInputNotice({
        edgeInputComplete: pairedCounts.model.edgeInputComplete,
        unloadedEdgeCount: pairedCounts.model.unloadedEdgeCount,
      }),
    );
    push(coverageGapNotice(pairedCounts.gaps));
    const scope = scopeDisclosure(pairedCounts.scope);
    if (scope !== null) {
      push(scope.strengthNote);
      push(scope.textLogNote);
      push(DOCK_SCOPE_NOTE);
    }
  }
  if (input.unreadSources) push(UNREAD_SOURCES_NOTE);
  if (selected.status === "notInTimeline") push(NOT_IN_TIMELINE_NOTE);
  if (selected.status === "notRead") push(NOT_READ_NOTE);
  if (selected.status === "unresolvedInput") push(UNRESOLVED_INPUT_NOTE);
  if (selected.status === "ambiguous") push(ambiguousEventNote(selected.candidates));
  if (selected.status === "unmatchable") push(unmatchableNote(windowItems, window.halfWidthMs));
  if (dockRow !== null) {
    push(
      window.complete
        ? outsideWindowNote(dockRow.notShown, dockRow.memberCount)
        : notReadNote(dockRow.notShown, dockRow.memberCount),
    );
  }
  push(
    dockOmissionNotice({
      conflictingMarkers: conflicts.size,
      omittedMarkers: plot.omittedMarkers,
      omittedNearby: context.length - drawnContext.length + plot.omittedNearby,
      omittedConnectors: plot.omittedConnectors,
      omittedSources,
      omittedSourceEntries,
    }),
  );

  // ---- "no other sources", an absence claim, only for a window read whole ----
  const hasOtherSource = items.some((item) =>
    selectedLane === null ? true : laneKeyOf(item.origin) !== selectedLane,
  );
  const empty =
    window.complete && conflicts.size === 0 && !hasOtherSource
      ? emptyWindowText({
          halfWidthMs: window.halfWidthMs,
          scopeNarrowed,
          unreadSources: input.unreadSources,
          updating,
          unplacedTotal,
        })
      : null;

  const moreSteps = memberItems.length - steps.length;
  const moreNearby = Math.max(0, allContextCount - nearby.length);

  const open: DockReady["open"] = updating
    ? { disabled: "loading" }
    : dockRow !== null
      ? { rowId: dockRow.id }
      : { disabled: withheld ? "unverified" : openDisabledReason(selected, paired) };

  return {
    kind: "ready",
    selectionLabel: dockSelectionLabel(record),
    centerMs: window.centerMs,
    halfWidthMs: window.halfWidthMs,
    sessionKey: window.sessionKey,
    updating,
    sources: sourcesText(allLaneInfos.length, window.complete),
    sourceCount: allLaneInfos.length,
    paired,
    complete: window.complete,
    selected,
    row: dockRow,
    steps,
    moreSteps,
    moreStepsText: moreText(moreSteps, window.complete),
    nearby,
    moreNearby,
    moreNearbyText: moreText(moreNearby, window.complete),
    plot,
    facts,
    markerItems: drawableById,
    notices,
    empty,
    open,
  };
}

/** "an ambiguous", "a coverage blocked". */
function withArticle(noun: string): string {
  return `${/^[aeiou]/.test(noun) ? "an" : "a"} ${noun}`;
}

/** What activating a marker did or can do, in the words that end its accessible name. */
export function selectabilityPhrase(selectability: MarkerSelectability, kind: PlotMarker["kind"]): string {
  switch (selectability) {
    case "event":
      return "activate to select this event";
    case "unresolvedInput":
      return `the original ${kind} record cannot be verified, so activating it selects nothing`;
    case "logLine":
      return "activate to select this log line's record when exactly one is loaded";
    case "log":
      return "it is a line of a log file with no record in the grid, so activating it selects nothing";
    case "selected":
      return kind === "log" ? "the selected log line" : "the selected event";
    case "ambiguous":
      return "more than one loaded record matches, so activating it selects nothing";
    case "notLoaded":
      return "no loaded record matches, so activating it selects nothing";
    case "noIdentity":
      return "it has no usable record identity, so activating it selects nothing";
  }
}

/** What activating a marker found: the one record to select, or why there is none. */
type MarkerClick =
  | { kind: "select"; recordId: number }
  | { kind: "nothing"; selectability: Exclude<MarkerSelectability, "event" | "logLine" | "selected"> };

/** Keep the unique archive object so a later grid renumbering cannot change its identity. */
function resolveLogMarkerRecord(
  origin: Extract<TimelineOrigin, { kind: "log" }>,
  records: readonly EvtxRecord[],
  untimedOnly = false,
): { kind: "match"; record: EvtxRecord } | Extract<MarkerClick, { kind: "nothing" }> {
  const rows = records.filter((record) => record.originKind === "log");
  const named = rows.filter((row) => (!untimedOnly || row.timestampEpoch === null) && logOriginNamesRecord(origin, row));
  if (named.length === 1) return { kind: "match", record: named[0]! };
  if (named.length > 1) return { kind: "nothing", selectability: "ambiguous" };
  return {
    kind: "nothing",
    selectability: rows.some((row) => timelineTextMatches(origin.file, row.sourceLabel)) ? "notLoaded" : "log",
  };
}

/**
 * What a click on a marker does, decided from the loaded records (`records`, scanned when the click
 * needs it): it selects the record only when EXACTLY ONE loaded record matches the entry's origin.
 * An entry with no usable identity names none, and no or several matches would be a guess; each of
 * those selects nothing and says why, and the reason goes into the marker's accessible name
 * (`dockMarkerName`'s `selectability`).
 *
 * An event entry is matched by the origin join (`resolveOriginRecords`). A log entry is matched by the
 * strict log matcher (`logOriginNamesRecord`) against the loaded archive text rows, the same matcher
 * that identifies the SELECTED record when it is such a row, so one definition decides both. A log
 * entry that no row matches is `notLoaded` when some loaded row is of its file (the file is in the
 * grid, this line is not), and `log` when none is: a line of a Log Viewer file, which the grid has no
 * record of.
 */
export function resolveMarkerClick(
  origin: TimelineOrigin,
  records: readonly EvtxRecord[],
  citedRecord?: EvtxRecord,
  untimedOnly = false,
  inputRecords?: readonly EvtxRecord[],
): MarkerClick {
  if (origin.kind === "log") {
    const cited = inputRecords === undefined ? undefined : resolveLogMarkerRecord(origin, inputRecords, untimedOnly);
    if (cited?.kind === "nothing") return cited;
    const match = resolveLogMarkerRecord(origin, records, untimedOnly);
    if (match.kind === "nothing") return match;
    if (cited !== undefined && match.record !== cited.record) return { kind: "nothing", selectability: "notLoaded" };
    if (citedRecord !== undefined && match.record !== citedRecord) return { kind: "nothing", selectability: "notLoaded" };
    return { kind: "select", recordId: match.record.id };
  }
  const resolution = resolveOriginRecords(origin, buildOriginIndex(records, inputRecords));
  if (origin.inputOrdinal !== undefined && resolution.kind === "unresolvedInput") {
    return { kind: "nothing", selectability: "unresolvedInput" };
  }
  if (resolution.kind === "noUsableIdentity") return { kind: "nothing", selectability: "noIdentity" };
  if (resolution.kind === "matches" && resolution.records.length === 1) {
    return { kind: "select", recordId: (resolution.records[0] as EvtxRecord).id };
  }
  return {
    kind: "nothing",
    selectability: resolution.kind === "matches" && resolution.records.length > 1 ? "ambiguous" : "notLoaded",
  };
}

/** Archive markers must still resolve to the object submitted for this session. */
export function resolveSessionMarkerClick(
  origin: TimelineOrigin,
  inputRecords: readonly EvtxRecord[] | undefined,
  records: readonly EvtxRecord[],
): MarkerClick {
  if (origin.kind === "log" && inputRecords === undefined) return { kind: "nothing", selectability: "unresolvedInput" };
  return resolveMarkerClick(origin, records, undefined, false, inputRecords);
}

/**
 * A marker's accessible name: source, entry, level, time, the head of its message, what is known of
 * its link, and what activating it does. A nearby entry is named by `nearbyReason`, so it is never
 * called linked; a member is named by the row's strength and key. `selectability` is the one fact
 * only a click can settle (does exactly one loaded record match?): pass what the click found.
 */
export function dockMarkerName(
  model: Pick<DockReady, "facts" | "plot" | "updating" | "open">,
  marker: PlotMarker,
  timeZoneMode: EvtxTimeZoneMode,
  selectability?: MarkerSelectability,
): string {
  const facts = model.facts.get(marker.id);
  const lane = model.plot.lanes.find((candidate) => candidate.key === marker.laneKey);
  const relation =
    facts === undefined
      ? null
      : facts.role === "nearby"
        ? facts.reason === null
          ? null
          : nearbyReason(facts.reason)
        : facts.strength === null
          ? facts.role === "selected" && "disabled" in model.open && model.open.disabled === "notInChain"
            ? "no loaded chain"
            : null
          : isLinking(facts.strength)
            ? `${STRENGTH_LABELS[facts.strength].toLowerCase()} link${facts.key === null ? "" : ` by ${keyKindLabel(facts.key.kind)}`}`
            : `in ${withArticle(STRENGTH_LABELS[facts.strength].toLowerCase())} row, which establishes no link`;
  const head = messageHead(marker.message);
  return [
    lane?.label,
    marker.entry,
    marker.level,
    formatClock(marker.timestampMs, timeZoneMode, true),
    head === "" ? null : head,
    relation,
    model.updating ? "selection unavailable while updating" : selectabilityPhrase(selectability ?? facts?.selectability ?? "event", marker.kind),
  ]
    .filter((part): part is string => part !== undefined && part !== null)
    .join(", ");
}
