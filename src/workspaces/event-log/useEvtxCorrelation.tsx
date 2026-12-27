/**
 * The shared correlation data of the Event Logs workspace: one chain model per analysis session,
 * built once and read by the Correlation view, the rail card, the Chains tab, the Charts tile and
 * the status bar (spec 8.11 and 8.13: "same ordering, cap and D7 rules", one shared model).
 *
 * The workspace calls `useEvtxCorrelation` once and gives the result to `EvtxCorrelationProvider`.
 * The view is lazy and not kept alive, so this lives above it.
 *
 * Two stages, so that a count never waits on a scan:
 * - EDGES: from the first reply's preview, or paged when that reply says it is short. The model
 *   built from edges alone gives correct counts and the row count, but no titles, spans or
 *   positions, so `hasItems` is false and a consumer must not show those. It is kept apart as
 *   `counts`, for a consumer that needs counts only (the Insights card).
 * - ITEMS, only when `needItems` is true: the timeline pages are scanned for the items the edges
 *   name (`loadLinkedItems`), and the model is built again with them.
 *
 * Rules, all enforced here:
 * - A missing or non-finite edge total is unknown, never 0 (`edges.totalEdges` is null and the
 *   model reads the input as incomplete). With no session there is no model.
 * - Anything IPC waits for `settleMs` first, so a live tail that rebuilds the session every few
 *   hundred milliseconds does not start a scan per batch. A run is thrown away, not merged, when
 *   the session changes under it.
 * - While a session is being rebuilt the previous FULL model stays in `model`, with `updating`
 *   true, until the new scan completes: a counts-only model never replaces a full one. The newest
 *   counts are in `counts`.
 * - Everything a model is read with (`itemsById`, `origins`, `edges`, `scan`, `unplaced`) is stored
 *   with it and comes from the run that built it, never from a newer status.
 * - What a scan found answers for the exact edge set it was scanned for. A different edge set (a
 *   retry that loaded more edges) is scanned again.
 * - The model is built after the first paint (the build is not free at 25,000 edges).
 * - `findings` is empty (decision B on #838): chain titles are the derived `{eventId} · message`.
 */
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import type {
  EventLogAnalysisSessionStatus,
  EventLogAnalysisTimelinePage,
} from "../../lib/commands";
import {
  buildCorrelationChains,
  type ChainFindingCoverage,
  type CorrelationChainModel,
} from "./evtx-correlation-chains";
import {
  CorrelationLoadCancelled,
  DEFAULT_CORRELATION_LOAD_DEPS,
  edgeEndpointIds,
  knownTotal,
  loadAnalysisEdges,
  loadGapSources,
  loadLinkedItems,
  modelEdgeTotal,
  sessionKeyOf,
  type CorrelationLoadDeps,
  type LoadedEdges,
  type LoadedLinkedItems,
  type LinkedItemsProgress,
} from "./evtx-correlation-load";
import {
  classifyCoverageGaps,
  gapsClearCompleteness,
  UNKNOWN_CORRELATION_GAPS,
  type CorrelationGaps,
} from "./evtx-correlation-gaps";
import {
  eventWitnesses,
  itemsByOriginId,
  linkPartnerCounts,
  originLookup,
  type OriginLookup,
} from "./evtx-correlation-origin-index";
import { EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT } from "./evtx-timeline-paging";
import type { ScopeDisclosureInput } from "./evtx-correlation-copy";
import type { UnplacedEvidence } from "./evtx-correlation-view-model";
import type { EvtxRecord } from "./types";
import { timelineOriginId, type TimelineItem, type UnplacedItem } from "./unified-timeline";

/** Wait before any IPC, so a session that is replaced inside it costs nothing. */
export const CORRELATION_SETTLE_MS = 500;

/** Decision B on #838 is open: no finding title is joined to a chain. */
export const NO_FINDINGS: readonly ChainFindingCoverage[] = [];

function omittedOriginsAreLogs(
  status: EventLogAnalysisSessionStatus,
  page: EventLogAnalysisTimelinePage,
  scope: ScopeDisclosureInput | null,
): boolean {
  if (
    !status.finalized || scope === null || scope.visibleCount === null ||
    page.sessionId !== status.sessionId || page.revision !== status.revision ||
    page.offset !== 0 || page.totalItems !== status.totalItems ||
    status.totalItems !== status.eventItems + status.logItems ||
    page.items.length > status.totalItems ||
    (page.items.length === 0 && status.totalItems > 0) ||
    page.nextOffset !== (page.items.length === status.totalItems ? null : page.items.length) ||
    page.eventItems !== status.eventItems || page.logItems !== status.logItems ||
    page.totalUnplaced !== status.totalUnplaced || page.unplacedPreview.length >= status.totalUnplaced ||
    page.totalEdges !== status.totalEdges || page.totalCoverageGaps !== status.totalCoverageGaps
  ) return false;

  const archivedLogs = scope.visibleTextCount ?? 0;
  if ([scope.visibleCount, scope.loadedCount, scope.textLogCount, archivedLogs,
    status.totalItems, status.eventItems, status.logItems, status.totalUnplaced]
    .some((count) => knownTotal(count) === null) || scope.visibleCount > scope.loadedCount) return false;

  // The first page must fit the session-wide placed counts, even when more pages follow.
  const prefixEvents = page.items.filter(({ origin }) => origin.kind === "event").length;
  const unplacedEvents = page.unplacedPreview.filter(({ origin }) => origin.kind === "event").length;
  return prefixEvents <= status.eventItems &&
    page.items.length - prefixEvents <= status.logItems &&
    status.eventItems + unplacedEvents === scope.visibleCount &&
    status.logItems + (status.totalUnplaced - unplacedEvents) === scope.textLogCount + archivedLogs;
}

function readCorrelationGaps(
  status: EventLogAnalysisSessionStatus,
  page: EventLogAnalysisTimelinePage,
): CorrelationGaps {
  const evidence = page.coverageGapSources;
  const totalGaps = knownTotal(page.totalCoverageGaps);
  if (
    !status.finalized ||
    page.sessionId !== status.sessionId ||
    page.revision !== status.revision ||
    page.offset !== 0 ||
    totalGaps === null ||
    totalGaps !== status.totalCoverageGaps ||
    page.coverageGapsPreview.length > totalGaps ||
    evidence == null ||
    evidence.totalSources > totalGaps ||
    (evidence.totalSources === 0 && totalGaps > 0)
  ) {
    return UNKNOWN_CORRELATION_GAPS;
  }

  const sources = new Set(evidence.sources.map(({ source }) => source));
  const previewSources = new Set(page.coverageGapsPreview.map(({ source }) => source));
  const unpreviewedGaps = totalGaps - page.coverageGapsPreview.length;
  if (
    knownTotal(evidence.totalSources) === null ||
    sources.size !== evidence.sources.length ||
    [...sources].some((source) => typeof source !== "string" || source.length === 0) ||
    new Set([...sources, ...previewSources]).size > evidence.totalSources ||
    evidence.totalSources - previewSources.size > unpreviewedGaps
  ) {
    return UNKNOWN_CORRELATION_GAPS;
  }
  return classifyCoverageGaps(evidence.sources, evidence.totalSources);
}

export type CorrelationStage =
  /** No session. Nothing is known. */
  | "unavailable"
  /** A session is being built or loaded. A previous model, if any, is still shown and `updating` is true. */
  | "pending"
  /** Edges are in and the newest session has a counts-only model. */
  | "edgesOnly"
  /** The timeline is being scanned for the items the newest session's edges name. */
  | "scanning"
  /** The newest session's model was built with the items that were read. See `scan`. */
  | "ready";

export interface CorrelationScanState {
  state: "idle" | "running" | "complete" | "incomplete";
  progress: LinkedItemsProgress | null;
  stoppedBy: "budget" | "error" | null;
  error: string | null;
}

export interface CorrelationEdgeState {
  loaded: number;
  /** The total the newest reply gave, or null when none was trusted. Never 0 for unknown. */
  totalEdges: number | null;
  complete: boolean;
  error: string | null;
}

/**
 * The engine's unplaced list as the session's first reply gave it, with that SAME reply's own count.
 * The list is a bounded preview (at most 100 items, within a byte budget, with no pager), so the
 * count is what says how many more there are. Both come from the page the model was built from.
 */
interface UnplacedListData {
  /** The preview, in the engine's order. Each item is on the engine's unplaced list, so each is proven. */
  items: readonly UnplacedItem[];
  /**
   * The page's own `totalUnplaced`, or null when it was not a trusted count (missing, negative,
   * fractional, not a number). Never 0 for "not known": a count nobody gave is not an empty list.
   */
  total: number | null;
  /** The preview is cut, but the session accounts for every Windows event. */
  omittedOriginsAreLogs?: true;
  eventWitnesses?: ReadonlyMap<string, string | null>;
}

/** The counts-only model of the newest session, for a consumer that needs no items. */
export interface CorrelationCounts {
  /** Session slots for these counts, which may be newer than the full model. */
  inputRecords?: readonly EvtxRecord[];
  /** Built from edges alone: correct counts and row count, no titles, spans or positions. */
  model: CorrelationChainModel;
  builtFor: string;
  edges: CorrelationEdgeState;
  linkPartners: ReadonlyMap<string, number>;
  /**
   * The engine's correlation coverage gaps of the session `model` was built from: the same run, the
   * same first reply. A reader that pairs this model with anything else about its session (the
   * dock pairs it with a window of that session's items) must read the gaps here, never from
   * `EvtxCorrelationData.gaps`, which belongs to the full model and can be an older session's.
   */
  gaps: CorrelationGaps;
  /**
   * What the session `model` was built from, from the same run, for the same reason as `gaps`.
   * Null when the caller did not know it.
   */
  scope: ScopeDisclosureInput | null;
  /**
   * The newest session's unplaced list and count: a counts-only consumer (the Insights card)
   * reads them here, never from the model-side field, which may belong to an earlier session.
   */
  unplacedList: UnplacedListData;
  /** The preview length and both totals agree for this counts run. */
  unplacedListComplete: boolean;
  /** An earlier session's counts, shown while the newest is loaded. */
  updating: boolean;
}

export interface EvtxCorrelationData {
  /** Original record slots when the displayed model belongs to the current session. */
  inputRecords: readonly EvtxRecord[];
  /** How far the NEWEST session has got. The fields below describe `model`, which may be older. */
  stage: CorrelationStage;
  /** The `sessionId:revision` `model` was built for, or null. */
  builtFor: string | null;
  /**
   * The model for a consumer that needs items. It is the newest FULL model there is: while a newer
   * session is scanned the previous full model stays here, with `updating` true, and only a
   * completed scan replaces it. Before any scan finished it is the counts-only model
   * (`hasItems` false). Counts-only consumers read `counts`.
   */
  model: CorrelationChainModel | null;
  /** True once items were read: only then are titles, spans and positions meaningful. */
  hasItems: boolean;
  /** The items `model` was built with, by origin id. Empty until `hasItems`. */
  itemsById: ReadonlyMap<string, TimelineItem>;
  /** The placed items' origins and the unplaced origins `model` was built from: the join's input. */
  origins: OriginLookup;
  /** The edges `model` was built from. */
  edges: CorrelationEdgeState;
  /**
   * The engine's correlation coverage gaps of the session `model` was built from. Pass them to the
   * links index and to the plot: without them a record the engine never correlated reads as having
   * no link. The origins they name were read with the items, so `origins` holds them.
   */
  gaps: CorrelationGaps;
  /**
   * What the session `model` was built from: the visible, loaded and text-log counts at the time.
   * It travels with the model, so it is always the scope of the model shown, however many newer
   * sessions have been published since. Null when the caller did not know it.
   */
  scope: ScopeDisclosureInput | null;
  /** The scan `model` was built from. */
  scan: CorrelationScanState;
  /** The scan in flight for a newer session, with its progress, or null. */
  nextScan: CorrelationScanState | null;
  /**
   * What is known about members with no item, from the SAME session, page and scan `model` was
   * built from, never from a newer status that has not replaced it.
   */
  unplaced: UnplacedEvidence;
  /**
   * The unplaced list and count of the page `model` was built from (the Correlation view's "Not
   * placed" pane). Read it only together with `model`; the newest session's is in `counts`.
   *
   * Null is NO RUN: there is no session, so nothing was counted. It is not the same as a run whose
   * count was not trusted, `{ items: [], total: null }`, which may have unplaced items nobody
   * counted and so is shown as unknown. The two are told apart by type, never by a value.
   */
  unplacedList: UnplacedListData | null;
  /** Distinct exact and candidate partners per origin id, from the uncapped pairs of `model`. */
  linkPartners: ReadonlyMap<string, number>;
  /** The newest session's counts-only model, or null. */
  counts: CorrelationCounts | null;
  /** `model` belongs to an earlier session than the current one and is being rebuilt. */
  updating: boolean;
  /** A failure that is not a load result (those are in `edges` and `scan`), or null. */
  error: string | null;
  /** Runs the steps that failed or stopped early again. */
  retry: () => void;
}

const NO_UNPLACED: UnplacedEvidence = {
  scanComplete: false,
  unplacedListComplete: false,
  unplacedIds: new Set(),
};
const IDLE_SCAN: CorrelationScanState = {
  state: "idle",
  progress: null,
  stoppedBy: null,
  error: null,
};
const NO_EDGES: CorrelationEdgeState = {
  loaded: 0,
  totalEdges: null,
  complete: false,
  error: null,
};
const NO_INPUT_RECORDS: readonly EvtxRecord[] = [];
const NO_ITEMS: ReadonlyMap<string, TimelineItem> = new Map();
const NO_ORIGINS: OriginLookup = new Map();
const NO_PARTNERS: ReadonlyMap<string, number> = new Map();

export const UNAVAILABLE_CORRELATION: EvtxCorrelationData = {
  inputRecords: NO_INPUT_RECORDS,
  stage: "unavailable",
  builtFor: null,
  model: null,
  hasItems: false,
  itemsById: NO_ITEMS,
  origins: NO_ORIGINS,
  edges: NO_EDGES,
  gaps: UNKNOWN_CORRELATION_GAPS,
  scope: null,
  scan: IDLE_SCAN,
  nextScan: null,
  unplaced: NO_UNPLACED,
  unplacedList: null,
  linkPartners: NO_PARTNERS,
  counts: null,
  updating: false,
  error: null,
  retry: () => undefined,
};

/** One model with everything that was true when it was built, so nothing is paired across runs. */
interface ModelState {
  builtFor: string;
  model: CorrelationChainModel;
  hasItems: boolean;
  itemsById: ReadonlyMap<string, TimelineItem>;
  origins: OriginLookup;
  edges: CorrelationEdgeState;
  gaps: CorrelationGaps;
  scope: ScopeDisclosureInput | null;
  scan: CorrelationScanState;
  unplaced: UnplacedEvidence;
  unplacedList: UnplacedListData;
  linkPartners: ReadonlyMap<string, number>;
}

/**
 * What the runs have built so far; the hook turns it into `EvtxCorrelationData`.
 *
 * `error` belongs to a run that has ended: every successful publish of a later run (counts, a
 * reused model, a full model) and the gap that follows a session clears it, so a recovered session
 * never shows the old message beside its valid models.
 */
interface RunState {
  phase: CorrelationStage;
  /** The newest full model. Kept across sessions until a newer one is built. */
  detail: ModelState | null;
  /** The newest counts-only model. */
  counts: ModelState | null;
  nextScan: CorrelationScanState | null;
  error: string | null;
}

const EMPTY_RUN: RunState = {
  phase: "unavailable",
  detail: null,
  counts: null,
  nextScan: null,
  error: null,
};

/** What a session has already given, so toggling `needItems` does not reload the edges. */
interface SessionCache {
  page: EventLogAnalysisTimelinePage;
  edges?: LoadedEdges;
  counts?: ModelState;
  items?: LoadedLinkedItems;
  /** The edge load `items` was scanned for: the scan answers for exactly those endpoints. */
  itemsFor?: LoadedEdges;
  detail?: ModelState;
}

export interface UseEvtxCorrelationOptions {
  /** Original grid objects for this session, in submitted order. */
  inputRecords?: readonly EvtxRecord[];
  /** The published session, or null while none is. */
  status: EventLogAnalysisSessionStatus | null;
  /**
   * The reply for offset 0: its edge preview and its own `totalEdges` travel together. Pass the
   * same object for the life of a session: the hook keys what it has loaded on it.
   */
  initialPage: EventLogAnalysisTimelinePage | null;
  /** A session is being built, so a null `status` is a gap and not an end. */
  pending: boolean;
  /** A failed build has no session to read. The workspace must rebuild its snapshot. */
  buildFailure?: { error: string; retry: () => void } | null;
  /**
   * What THIS session (`status` and `initialPage`) was built from, given together with them so the
   * hook can store it with the models it builds. Null when there is no session or it is not known.
   */
  scope: ScopeDisclosureInput | null;
  /**
   * Whether a consumer needs titles, spans and positions (the Correlation view, the Chains tab).
   * Counts do not, so the Insights card alone never causes a scan.
   */
  needItems: boolean;
  settleMs?: number;
  deps?: Partial<CorrelationLoadDeps>;
}

/** Keep the first submitted objects for this key outside the cached models and scan callbacks. */
function useCurrentSessionInputs(
  data: EvtxCorrelationData,
  key: string | null,
  records: readonly EvtxRecord[] = NO_INPUT_RECORDS,
): EvtxCorrelationData {
  const [submitted, setSubmitted] = useState<{ key: string; records: readonly EvtxRecord[] } | null>(null);
  if ((submitted?.key ?? null) !== key) {
    setSubmitted(key === null ? null : { key, records });
  }
  return useMemo(() => {
    if (submitted === null || submitted.key !== key || submitted.records === NO_INPUT_RECORDS) return data;
    // Current counts can arrive while the previous full model remains visible.
    const inputRecords = data.builtFor === key ? submitted.records : NO_INPUT_RECORDS;
    const counts = data.counts !== null && data.counts.builtFor === key
      ? { ...data.counts, inputRecords: submitted.records }
      : data.counts;
    return { ...data, inputRecords, counts };
  }, [data, key, submitted]);
}

export function useEvtxCorrelation(options: UseEvtxCorrelationOptions): EvtxCorrelationData {
  const { status, initialPage, pending, needItems, scope } = options;
  const settleMs = options.settleMs ?? CORRELATION_SETTLE_MS;
  const depsRef = useRef(options.deps);
  depsRef.current = options.deps;

  const [run, setRun] = useState<RunState>(EMPTY_RUN);
  const [retryNonce, setRetryNonce] = useState(0);
  const generationRef = useRef(0);
  const cacheRef = useRef<SessionCache | null>(null);
  const retryRef = useRef(false);

  const sessionId = status?.sessionId ?? null;
  const revision = status?.revision ?? null;
  const key = sessionKeyOf(status);
  const validPage = status !== null && initialPage !== null && initialPage.offset === 0 &&
    initialPage.sessionId === status.sessionId && initialPage.revision === status.revision;

  useEffect(() => {
    const generation = (generationRef.current += 1);
    const cancelled = () => generationRef.current !== generation;
    const deps = { ...DEFAULT_CORRELATION_LOAD_DEPS, ...depsRef.current };
    const stop = () => {
      generationRef.current += 1;
    };

    if (!validPage) {
      // A gap while the session is rebuilt keeps the last models; the end of data clears them.
      cacheRef.current = null;
      setRun((previous) =>
        pending && (previous.detail !== null || previous.counts !== null)
          ? { ...previous, phase: "pending", nextScan: null, error: null }
          : { ...EMPTY_RUN, phase: pending ? "pending" : "unavailable" },
      );
      return stop;
    }

    const page = initialPage;
    if (cacheRef.current?.page !== page) {
      cacheRef.current = { page };
    }
    const cache = cacheRef.current;
    if (retryRef.current) {
      retryRef.current = false;
      if (cache.edges !== undefined && !cache.edges.complete) {
        // Every model built from the short edge set is stale, whatever its scan said.
        cache.edges = undefined;
        cache.counts = undefined;
        cache.items = undefined;
        cache.itemsFor = undefined;
        cache.detail = undefined;
      }
      const gaps = cache.counts?.gaps;
      const retrySources = gaps && !gaps.global && (gaps.sourceLoadFailed || gaps.sourcePageRejected);
      if (cache.detail?.scan.state === "incomplete" || retrySources) {
        cache.detail = undefined;
      }
    }
    const sessionKey = sessionKeyOf(status) as string;

    const update = (patch: Partial<RunState>) => {
      if (!cancelled()) setRun((previous) => ({ ...previous, ...patch }));
    };
    const edgeState = (loaded: LoadedEdges): CorrelationEdgeState => ({
      loaded: loaded.edges.length,
      totalEdges: loaded.totalEdges,
      complete: loaded.complete,
      error: loaded.error,
    });
    const build = (edges: LoadedEdges, items: readonly TimelineItem[]) =>
      buildCorrelationChains({
        items,
        timelineEdges: edges.edges,
        totalTimelineEdges: modelEdgeTotal(edges.totalEdges),
        findings: NO_FINDINGS,
      });
    const gaps = readCorrelationGaps(status, page);
    const preview = page.unplacedPreview;
    const pageTotal = knownTotal(page.totalUnplaced);
    // A contradictory zero would dismiss the pane and announce that nothing remains.
    const unplacedList: UnplacedListData = {
      items: preview,
      total: pageTotal === 0 && (status.totalUnplaced > 0 || preview.length > 0) ? null : pageTotal,
      ...(omittedOriginsAreLogs(status, page, scope) ? {
        omittedOriginsAreLogs: true as const,
        eventWitnesses: eventWitnesses(page.items, preview),
      } : {}),
    };
    const unplacedListComplete =
      unplacedList.total !== null &&
      unplacedList.items.length === unplacedList.total &&
      unplacedList.total === status.totalUnplaced;
    const unplacedEvidence = (scanComplete: boolean) => ({
      scanComplete,
      unplacedListComplete,
      unplacedIds: new Set(unplacedList.items.map((entry) => timelineOriginId(entry.origin))),
    });

    // A finished full model serves every consumer; a counts-only one serves a consumer that needs
    // no items. Neither is rebuilt for a toggle of `needItems`.
    if (cache.detail !== undefined) {
      const detail = cache.detail;
      setRun((previous) => ({
        ...previous,
        phase: "ready",
        detail,
        counts: cache.counts ?? previous.counts,
        nextScan: null,
        error: null,
      }));
      return stop;
    }
    if (!needItems && cache.counts !== undefined) {
      const counts = cache.counts;
      setRun((previous) => ({ ...previous, phase: "edgesOnly", counts, nextScan: null, error: null }));
      return stop;
    }
    // Until this session's own model is in, the previous ones stay and `updating` says so.
    setRun((previous) => ({
      ...previous,
      phase: previous.counts?.builtFor === sessionKey
        ? (needItems ? "scanning" : "edgesOnly")
        : "pending",
      nextScan: null,
      error: null,
    }));

    void (async () => {
      try {
        let edges = cache.edges;
        if (edges === undefined) {
          // The first reply's preview is enough when it holds every edge that same reply counts.
          const total = knownTotal(page.totalEdges);
          if (total === null || page.edgesPreview.length < total) {
            await deps.sleep(settleMs);
            if (cancelled()) return;
          }
          edges = await loadAnalysisEdges({ status, initialPage: page, isCancelled: cancelled, deps });
          cache.edges = edges;
        }
        const loadedEdges = edges;

        let counts = cache.counts;
        if (counts === undefined) {
          await deps.sleep(0);
          if (cancelled()) return;
          const model = build(loadedEdges, []);
          counts = {
            builtFor: sessionKey,
            model,
            hasItems: false,
            itemsById: NO_ITEMS,
            // An unscanned placed origin may share an ID with a previewed unplaced origin.
            origins: null,
            edges: edgeState(loadedEdges),
            gaps,
            scope,
            scan: IDLE_SCAN,
            unplaced: unplacedEvidence(false),
            unplacedList,
            linkPartners: linkPartnerCounts(model.linkedPairs),
          };
          cache.counts = counts;
        }
        update({ counts, phase: needItems ? "scanning" : "edgesOnly", error: null });
        if (!needItems) return;

        const first = initialPage.coverageGapSources;
        if (first && counts.gaps !== UNKNOWN_CORRELATION_GAPS &&
            counts.gaps.previewCut && !counts.gaps.global) {
          const evidence = await loadGapSources(status, first, deps, cancelled, settleMs);
          if (cancelled()) return;
          let recovered = gaps;
          if (evidence === "failed") {
            recovered = { ...gaps, sourceLoadFailed: true };
          } else if (evidence === "rejected") {
            recovered = { ...gaps, sourcePageRejected: true };
          } else if (evidence !== null) {
            // The prefix was valid. A contradictory later page can be requested again.
            const combined = readCorrelationGaps(status, { ...initialPage, coverageGapSources: evidence });
            recovered = combined === UNKNOWN_CORRELATION_GAPS
              ? { ...gaps, sourcePageRejected: true }
              : combined;
          }
          counts = { ...counts, gaps: recovered };
          cache.counts = counts;
          update({ counts });
        }
        // A gap can name an origin with no edges. Resolve it only when the evidence is complete.
        const wantedIds = edgeEndpointIds(loadedEdges.edges);
        if (!gapsClearCompleteness(counts.gaps)) {
          for (const id of counts.gaps.originIds) wantedIds.add(id);
        }
        const previous = cache.itemsFor === loadedEdges ? cache.items : undefined;
        if (previous) {
          for (const { origin } of previous.items) wantedIds.delete(timelineOriginId(origin));
          for (const id of previous.notFoundIds) wantedIds.delete(id);
        }
        let linked = previous;
        if (!linked || wantedIds.size > 0) {
          update({ nextScan: { state: "running", progress: null, stoppedBy: null, error: null } });
          if (page.nextOffset !== null && wantedIds.size > 0) {
            await deps.sleep(settleMs);
            if (cancelled()) return;
          }
          const retained = previous?.checkedIds ?? 0;
          const extra = await loadLinkedItems({
            status,
            initialPage: page,
            wantedIds,
            byteBudget: EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT - (previous?.retainedBytes ?? 0),
            isCancelled: cancelled,
            onProgress: (progress) => update({
              nextScan: {
                state: "running", stoppedBy: null, error: null,
                progress: {
                  checkedIds: retained + progress.checkedIds,
                  totalIds: retained + progress.totalIds,
                  retainedItems: (previous?.items.length ?? 0) + progress.retainedItems,
                },
              },
            }),
            deps,
          });
          if (cancelled()) return;
          linked = previous ? {
            ...extra,
            items: previous.items.concat(extra.items),
            notFoundIds: previous.notFoundIds.concat(extra.notFoundIds),
            checkedIds: retained + extra.checkedIds,
            totalIds: retained + extra.totalIds,
            retainedBytes: previous.retainedBytes + extra.retainedBytes,
          } : extra;
          if (linked.complete) {
            cache.items = linked;
            cache.itemsFor = loadedEdges;
          }
        }

        await deps.sleep(0);
        if (cancelled()) return;
        // A stopped lookup can have read only part of an origin's duplicate group.
        const pendingIds = new Set(linked.pendingIds);
        const resolvedItems = linked.items.filter(({ origin }) => !pendingIds.has(timelineOriginId(origin)));
        const resolvedUnplaced = unplacedList.items.filter(
          ({ origin }) => !pendingIds.has(timelineOriginId(origin)),
        );
        const unplaced = unplacedEvidence(linked.complete);
        for (const { origin } of resolvedItems) {
          unplaced.unplacedIds.delete(timelineOriginId(origin));
        }
        const origins = originLookup(resolvedItems, resolvedUnplaced);
        const unambiguousItems = resolvedItems.filter(
          ({ origin }) => !Array.isArray(origins.get(timelineOriginId(origin))),
        );
        const full = build(loadedEdges, unambiguousItems);
        const itemsById = itemsByOriginId(unambiguousItems);
        const detail: ModelState = {
          builtFor: sessionKey,
          model: full,
          hasItems: true,
          itemsById,
          origins: unplacedListComplete || (linked.complete && unplacedList.omittedOriginsAreLogs)
            ? origins
            : null,
          edges: edgeState(loadedEdges),
          gaps: counts.gaps,
          scope,
          scan: {
            state: linked.complete ? "complete" : "incomplete",
            progress: {
              checkedIds: linked.checkedIds,
              totalIds: linked.totalIds,
              retainedItems: linked.items.length,
            },
            stoppedBy: linked.stoppedBy,
            error: linked.error,
          },
          unplaced,
          unplacedList,
          linkPartners: linkPartnerCounts(full.linkedPairs),
        };
        cache.detail = detail;
        update({ detail, phase: "ready", nextScan: null, error: null });
      } catch (error) {
        // Cancellation is the only expected throw; anything else is shown, not swallowed.
        if (cancelled() || error instanceof CorrelationLoadCancelled) return;
        update({
          phase: cache.counts?.builtFor === sessionKey ? "edgesOnly" : "pending",
          nextScan: null,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    })();

    return stop;
    // `status` and `initialPage` are read through their identifiers: a new object for the same
    // session and revision is the same session. `initialPage` is listed because the first page
    // belongs to the session it was fetched for.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionId, revision, initialPage, pending, needItems, settleMs, retryNonce]);

  const retry = useCallback(() => {
    retryRef.current = true;
    setRetryNonce((nonce) => nonce + 1);
  }, []);

  // A hidden arrival updates the loaded count only for snapshots of the current session.
  const loadedCount = scope?.loadedCount;
  const refreshLoadedCount = (snapshot: ModelState | null): ModelState | null => {
    if (
      !snapshot?.scope ||
      snapshot.builtFor !== key ||
      loadedCount === undefined ||
      snapshot.scope.loadedCount === loadedCount
    ) {
      return snapshot;
    }
    return { ...snapshot, scope: { ...snapshot.scope, loadedCount } };
  };
  const detail = refreshLoadedCount(run.detail);
  const counts = refreshLoadedCount(run.counts);
  if (detail !== run.detail || counts !== run.counts) {
    setRun({ ...run, detail, counts });
  }

  const buildFailure = options.buildFailure;
  const data = useMemo<EvtxCorrelationData>(() => {
    if (key === null && buildFailure) {
      return { ...UNAVAILABLE_CORRELATION, stage: "pending", ...buildFailure };
    }
    // A fresh attempt starts before the loading effect runs. Keep keyboard focus in the
    // view during that render instead of briefly announcing that no data is available.
    if (pending && run.phase === "unavailable") return { ...UNAVAILABLE_CORRELATION, stage: "pending" };
    const primary = run.detail ?? run.counts;
    const countsAreCurrent = key !== null && run.counts?.builtFor === key;
    const scanIsCurrent = needItems && countsAreCurrent && run.phase === "scanning";
    const stage = run.phase === "scanning" && !scanIsCurrent
      ? (countsAreCurrent ? "edgesOnly" : "pending")
      : run.phase;
    return {
      stage,
      builtFor: primary?.builtFor ?? null,
      inputRecords: NO_INPUT_RECORDS,
      model: primary?.model ?? null,
      hasItems: primary?.hasItems ?? false,
      itemsById: primary?.itemsById ?? NO_ITEMS,
      origins: primary === null ? NO_ORIGINS : primary.origins,
      edges: primary?.edges ?? NO_EDGES,
      gaps: primary?.gaps ?? UNKNOWN_CORRELATION_GAPS,
      scope: primary?.scope ?? null,
      scan: primary?.scan ?? IDLE_SCAN,
      nextScan: scanIsCurrent ? run.nextScan : null,
      unplaced: primary?.unplaced ?? NO_UNPLACED,
      unplacedList: primary?.unplacedList ?? null,
      linkPartners: primary?.linkPartners ?? NO_PARTNERS,
      counts:
        run.counts === null
          ? null
          : {
              model: run.counts.model,
              builtFor: run.counts.builtFor,
              edges: run.counts.edges,
              linkPartners: run.counts.linkPartners,
              gaps: run.counts.gaps,
              scope: run.counts.scope,
              unplacedList: run.counts.unplacedList,
              unplacedListComplete: run.counts.unplaced.unplacedListComplete,
              updating: run.counts.builtFor !== key,
            },
      updating: primary !== null && primary.builtFor !== key,
      error: run.error,
      retry,
    };
  }, [run, key, needItems, retry, pending, buildFailure]);
  return useCurrentSessionInputs(data, validPage ? key : null, options.inputRecords);
}

const EvtxCorrelationContext = createContext<EvtxCorrelationData>(UNAVAILABLE_CORRELATION);

export function EvtxCorrelationProvider({
  value,
  children,
}: {
  value: EvtxCorrelationData;
  children: ReactNode;
}) {
  return <EvtxCorrelationContext.Provider value={value}>{children}</EvtxCorrelationContext.Provider>;
}

/** The workspace's shared correlation data. Outside a provider it reads as unavailable. */
export function useEvtxCorrelationData(): EvtxCorrelationData {
  return useContext(EvtxCorrelationContext);
}
