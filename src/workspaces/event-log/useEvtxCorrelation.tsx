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
 * - ITEMS, only when `needItems` is true. `loadLinkedItems` looks up origin IDs from edges and
 *   coverage gaps in bounded batches and reports IDs it could not find. The hook rebuilds the
 *   model with the items found.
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
 * - Item lookups are tied to the loaded edge set. A retry that loads more edges triggers a
 *   new lookup for that set.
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
  itemsByOriginId,
  supportedEndpointRows,
  type ChainFindingCoverage,
  type CorrelationChainModel,
} from "./evtx-correlation-chains";
import {
  CorrelationLoadCancelled,
  conflictingOriginIds,
  DEFAULT_CORRELATION_LOAD_DEPS,
  edgeEndpointIds,
  knownTotal,
  loadAnalysisEdges,
  loadGapSources,
  loadLinkedItems,
  modelEdgeTotal,
  samePreviewOrigin,
  sessionKeyOf,
  timelineTotalsMatch,
  type CorrelationLoadDeps,
  type LoadedEdges,
  type LoadedLinkedItems,
  type LinkedItemsProgress,
  type OrdinalOwner,
  type TimedLogPositions,
} from "./evtx-correlation-load";
import {
  gapsClearCompleteness,
  readCorrelationGaps,
  UNKNOWN_CORRELATION_GAPS,
  type CorrelationGaps,
} from "./evtx-correlation-gaps";
import {
  citedLinkClaims, competingCitationDisagrees, consistentLinkIdentity, rememberCompetingCitations,
  rememberPositionClaim, rememberSubmittedConflicts, rememberUnpositionedFields, type PositionClaim,
} from "./evtx-detail-context-model";
import { submittedEventTime } from "./evtx-time";
import { linkPartnerCounts } from "./evtx-origin-links";
import { buildOriginIndex, soleRecordForOrigin } from "./evtx-origin-record";
import { originLookup, withholdDisputedOrigins, type OriginLookup } from "./evtx-origin-scope";
import { EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT } from "./evtx-timeline-paging";
import type { ScopeDisclosureInput } from "./evtx-correlation-copy";
import type { UnplacedEvidence } from "./evtx-correlation-view-model";
import type { UnplacedListInput } from "./evtx-unplaced";
import type { EvtxRecord } from "./types";
import { timelineOriginId, type TimelineItem } from "./unified-timeline";

/** Wait before any IPC, so a session that is replaced inside it costs nothing. */
export const CORRELATION_SETTLE_MS = 500;

/** Decision B on #838 is open: no finding title is joined to a chain. */
export const NO_FINDINGS: readonly ChainFindingCoverage[] = [];

export function matchesCorrelationPage(
  status: EventLogAnalysisSessionStatus,
  page: EventLogAnalysisTimelinePage,
): boolean {
  if (
    !status.finalized || page.sessionId !== status.sessionId || page.revision !== status.revision ||
    page.offset !== 0 || !timelineTotalsMatch(status, page) ||
    [status.totalItems, status.eventItems, status.logItems, status.totalUnplaced,
      status.totalEdges, status.totalCoverageGaps].some((count) => knownTotal(count) === null) ||
    status.totalItems !== status.eventItems + status.logItems ||
    page.edgesPreview.length > status.totalEdges || page.unplacedPreview.length > status.totalUnplaced ||
    page.items.length > status.totalItems || (page.items.length === 0 && status.totalItems > 0) ||
    page.nextOffset !== (page.items.length === status.totalItems ? null : page.items.length)
  ) return false;

  // The first page must fit the session-wide placed counts, even when more pages follow.
  const prefixEvents = page.items.filter(({ origin }) => origin.kind === "event").length;
  return prefixEvents <= status.eventItems && page.items.length - prefixEvents <= status.logItems;
}

function omittedOriginsAreLogs(
  status: EventLogAnalysisSessionStatus,
  page: EventLogAnalysisTimelinePage,
  scope: ScopeDisclosureInput | null,
): boolean {
  if (scope === null || scope.visibleCount === null || !matchesCorrelationPage(status, page) ||
    page.unplacedPreview.length >= status.totalUnplaced) return false;

  const archivedLogs = scope.visibleTextCount ?? 0;
  if ([scope.visibleCount, scope.loadedCount, scope.textLogCount, archivedLogs]
    .some((count) => knownTotal(count) === null) || scope.visibleCount > scope.loadedCount) return false;

  const unplacedEvents = page.unplacedPreview.filter(({ origin }) => origin.kind === "event").length;
  return status.eventItems + unplacedEvents === scope.visibleCount &&
    status.logItems + (status.totalUnplaced - unplacedEvents) === scope.textLogCount + archivedLogs;
}

export type CorrelationStage =
  /** No session. Nothing is known. */
  | "unavailable"
  /** A session is being built or loaded. A previous model, if any, is still shown and `updating` is true. */
  | "pending"
  /** Edges are in and the newest session has a counts-only model. */
  | "edgesOnly"
  /** The hook is looking up items by origin ID for the newest session. */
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

/** The counts-only model of the newest session, for a consumer that needs no items. */
export interface CorrelationCounts {
  /** Supported paged citations can disprove a window claim before origin lookup finishes. */
  pagedClaims?: ReturnType<typeof citedLinkClaims>;
  /** Built from edges alone: correct counts and row count, no titles, spans or positions. */
  model: CorrelationChainModel;
  builtFor: string;
  edges: CorrelationEdgeState;
  gaps: CorrelationGaps;
  linkPartners: ReadonlyMap<string, number>;
  /** An earlier session's counts, shown while the newest is loaded. */
  updating: boolean;
}

export interface EvtxCorrelationData {
  /** Vetoes for the current submitted records, retained when the Links model is hidden. */
  currentDisputedOrdinals?: ReadonlySet<number>;
  currentLinkDisputes?: {
    ids: ReadonlySet<string>;
    fields: ReadonlyMap<number, readonly string[]>;
    competing: ReadonlyMap<string, PositionClaim>;
  };
  /** Explicit PIDs observed at positions whose submitted events omit the PID. */
  currentObservedProcessIds?: ReadonlyMap<number, number>;
  /** How far the NEWEST session has got. The fields below describe `model`, which may be older. */
  stage: CorrelationStage;
  /** The `sessionId:revision` `model` was built for, or null. */
  builtFor: string | null;
  /**
   * Consumers that need items keep the previous full model with `updating` true while the hook
   * looks up the newer session's origin IDs. Until the first lookup finishes, this holds the
   * counts-only model (`hasItems` false). Counts-only consumers read `counts`.
   */
  model: CorrelationChainModel | null;
  /** True once items were read: only then are titles, spans and positions meaningful. */
  hasItems: boolean;
  /** The items `model` was built with, by origin id. Empty until `hasItems`. */
  itemsById: ReadonlyMap<string, TimelineItem>;
  /** First-page identity claims can veto a direct link without disputing the selected occurrence. */
  linkIdentity?: {
    preview: readonly TimelineItem[];
    conflictingIds: ReadonlySet<string>;
    conflictingFields?: ReadonlyMap<number, readonly string[]>;
    unresolvedFields?: ReadonlyMap<string, ReadonlySet<string>>;
  };
  rememberLinkConflicts?: (ids: ReadonlySet<string>, fields?: ReadonlyMap<number, readonly string[]>,
    pendingRows?: ReadonlySet<TimelineItem>) => void;
  /** The placed items' origins and the unplaced origins `model` was built from: the join's input. */
  origins: OriginLookup;
  /** IDs repeated or claiming a contested input ordinal before origin lookup collapsed occurrences. */
  duplicateOriginIds: ReadonlySet<string> | null;
  /** Submitted objects in the displayed model's input order, including archived text rows. */
  inputRecords: readonly EvtxRecord[];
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
  /** The displayed model's first-page preview. Null when there is no model. */
  unplacedList: UnplacedListInput | null;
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
const NO_ITEMS: ReadonlyMap<string, TimelineItem> = new Map();
const NO_INPUT_RECORDS: readonly EvtxRecord[] = [];
const NO_ORIGINS: OriginLookup = new Map();
const NO_PARTNERS: ReadonlyMap<string, number> = new Map();

export const UNAVAILABLE_CORRELATION: EvtxCorrelationData = {
  stage: "unavailable",
  builtFor: null,
  model: null,
  hasItems: false,
  itemsById: NO_ITEMS,
  origins: NO_ORIGINS,
  duplicateOriginIds: null,
  inputRecords: NO_INPUT_RECORDS,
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
  pagedClaims?: CorrelationCounts["pagedClaims"];
  builtFor: string;
  model: CorrelationChainModel;
  hasItems: boolean;
  itemsById: ReadonlyMap<string, TimelineItem>;
  origins: OriginLookup;
  duplicateOriginIds?: ReadonlySet<string>;
  linkIdentity?: EvtxCorrelationData["linkIdentity"];
  inputRecords: readonly EvtxRecord[];
  edges: CorrelationEdgeState;
  gaps: CorrelationGaps;
  scope: ScopeDisclosureInput | null;
  scan: CorrelationScanState;
  unplaced: UnplacedEvidence;
  unplacedList: UnplacedListInput;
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
  error: { key: string; message: string } | null;
}

const EMPTY_RUN: RunState = {
  phase: "unavailable",
  detail: null,
  counts: null,
  nextScan: null,
  error: null,
};

type EventOrigin = Extract<TimelineItem["origin"], { kind: "event" }>;

// Compare provenance even when one read lacks a position. Position, PID and citation
// evidence have separate rules and an unpositioned observation cannot establish ownership.
function eventProvenance(origin: EventOrigin): EventOrigin {
  const { stableId, source, machine, bundle, channel, provider, providerMissing, eventId, eventIdMissing, recordId } = origin;
  return { kind: "event", stableId, source, machine, bundle, channel, provider, providerMissing,
    eventId, eventIdMissing, recordId, recordIdText: origin.recordIdText ?? String(recordId), processId: null };
}

/** Evidence that survives shorter retries without retaining earlier pages or rows. */
interface RevisionEvidence {
  key: string;
  eventProvenance: Map<string, { at: number; origin: EventOrigin; unresolvedConflict?: boolean }>;
  identityConflictIds: Set<string>;
  ambiguousPositionIds: Set<string>;
  conflictingFields: Map<number, readonly string[]>;
  positionClaims: Map<number, PositionClaim>;
  competingCitations: Map<string, PositionClaim>;
  disputedPairFields: Map<string, Set<string>>;
  firstOrdinalById: Map<string, number>;
  disputedOriginIds: Set<string>;
  disputedOrdinals: Set<number>;
  owners: Map<number, OrdinalOwner>;
  timedLogPositions?: TimedLogPositions;
}

function rememberVerifiedPosition(
  evidence: RevisionEvidence, origin: EventOrigin, fields: Map<number, readonly string[]>,
  cited?: ReturnType<typeof citedLinkClaims>,
) {
  rememberPositionClaim(evidence.positionClaims, evidence.firstOrdinalById, origin, fields,
    evidence.identityConflictIds, evidence.ambiguousPositionIds, cited);
  const id = origin.stableId;
  if (evidence.eventProvenance.get(id)?.unresolvedConflict && evidence.firstOrdinalById.has(id)) {
    evidence.identityConflictIds.add(id);
  }
}

function snapshotLinkIdentity(
  evidence: RevisionEvidence, preview: readonly TimelineItem[], itemsById: EvtxCorrelationData["itemsById"],
) {
  const unresolvedFields = new Map<string, Set<string>>();
  for (const [ordinal, fields] of evidence.conflictingFields) {
    const owner = evidence.owners.get(ordinal);
    const id = evidence.positionClaims.get(ordinal)?.stableId ??
      (owner?.kind === "placed" && owner.archiveTimestampMs === undefined ? owner.id : undefined);
    if (id === undefined || itemsById.has(id)) continue;
    const names = unresolvedFields.get(id) ?? new Set<string>();
    for (const field of fields) names.add(field);
    unresolvedFields.set(id, names);
  }
  const conflictingIds = new Set(evidence.identityConflictIds);
  for (const id of evidence.ambiguousPositionIds) conflictingIds.add(id);
  return { preview, conflictingIds,
    conflictingFields: new Map(evidence.conflictingFields), unresolvedFields };
}

/** What a session has already given, so toggling `needItems` does not reload the edges. */
interface SessionCache extends RevisionEvidence {
  page: EventLogAnalysisTimelinePage;
  edges?: LoadedEdges & { remainingBytes: number };
  counts?: ModelState & { sourceBytes: number };
  items?: LoadedLinkedItems;
  /** The edge load whose endpoints were requested in the cached item lookup. */
  itemsFor?: LoadedEdges;
  detail?: ModelState;
  disputedFields: Map<string, readonly string[]>;
}

/** A validated occurrence can disprove an edge before its duplicate group can supply an item. */
function rememberVerifiedFields(cache: SessionCache, ordinal: number) {
  const claim = cache.positionClaims.get(ordinal);
  const owner = cache.owners.get(ordinal);
  if (!claim || owner?.kind === "archive" || owner?.archiveTimestampMs !== undefined ||
      (owner && owner.id !== claim.stableId)) return false;
  const id = claim.stableId;
  const cited = cache.counts?.pagedClaims?.get(id);
  const record = cache.counts?.inputRecords[ordinal];
  const submitted = record?.originKind === "log" ? undefined : record;
  // A shorter page can replace a verified untimed preview before the ownership pass runs.
  if (!owner && (!submitted || submittedEventTime(submitted) !== null)) return false;
  if (submitted && cited) rememberSubmittedConflicts(cache.conflictingFields, ordinal, submitted, cited);
  // A short read can be contradicted by verified positions, but supplies no authoritative claims.
  const partial = cache.counts?.pagedClaims === undefined && cache.counts?.linkPartners.has(id) === true;
  const competing = rememberCompetingCitations(cache.competingCitations, claim, cited, submitted, partial);
  const known = cache.competingCitations.get(id);
  if (known) {
    rememberSubmittedConflicts(cache.conflictingFields, ordinal, known, claim);
    if (submitted) rememberSubmittedConflicts(cache.conflictingFields, ordinal, known, submitted);
  }
  const fields = cache.conflictingFields.get(ordinal);
  if (!fields?.length) return competing;
  const prior = cache.disputedFields.get(id) ?? [];
  const added = fields.filter(field => !prior.includes(field));
  if (!added.length) return competing;
  cache.disputedFields.set(id, [...prior, ...added]);
  return true;
}

/** Rebuild from the cached observations so a disputed bridge can split a component before ranking. */
function applyLinkDisputes(cache: SessionCache, detailOnly = false) {
  const { counts, detail, edges, disputedFields, identityConflictIds, competingCitations, disputedPairFields } = cache;
  const checkCitations = competingCitations.size > 0 || disputedPairFields.size > 0;
  if (!counts || !edges || (!disputedFields.size && !identityConflictIds.size && !checkCitations)) return;
  const canRemember = edges.complete && counts.model.edgeInputComplete && counts.pagedClaims !== undefined;
  const rebuild = (items: readonly TimelineItem[]) => {
    const model = buildCorrelationChains({
      items, timelineEdges: edges.edges, totalTimelineEdges: modelEdgeTotal(edges.totalEdges),
      disputedFields, identityConflictIds, findings: NO_FINDINGS,
      disputedPairFields,
      disputedCitation: competingCitations.size || (canRemember && disputedFields.size) ? (row, pairKey, fieldKey) => {
        if (!disputedFields.get(row.originId)?.includes(row.field) &&
            !competingCitationDisagrees(row, competingCitations)) return false;
        if (canRemember) {
          const fields = disputedPairFields.get(pairKey) ?? new Set<string>();
          fields.add(fieldKey);
          disputedPairFields.set(pairKey, fields);
        }
        return true;
      } : undefined,
    });
    return { model, linkPartners: linkPartnerCounts(model.linkedPairs) };
  };
  if (!detailOnly) cache.counts = { ...counts, ...rebuild([]) };
  if (detail) cache.detail = { ...detail, ...rebuild([...detail.itemsById.values()]) };
}

export interface UseEvtxCorrelationOptions {
  /** Disable all reads and hide the model while no consumer needs correlation. */
  enabled?: boolean;
  /** Insights alone uses complete previews or cached edges without starting a page read. */
  allowEdgePaging?: boolean;
  /** The published session, or null while none is. */
  status: EventLogAnalysisSessionStatus | null;
  /**
   * The reply for offset 0: its edge preview and its own `totalEdges` travel together. Pass the
   * same object for the life of a session: the hook keys what it has loaded on it.
   */
  initialPage: EventLogAnalysisTimelinePage | null;
  /** The exact record array submitted for this session, before timeline sorting. */
  inputRecords?: readonly EvtxRecord[];
  /** Shared with validated Table pages for this submitted snapshot. */
  owners?: Map<number, OrdinalOwner>;
  timedLogPositions?: TimedLogPositions;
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

export function useEvtxCorrelation(options: UseEvtxCorrelationOptions): EvtxCorrelationData {
  const { enabled = true, status, initialPage, pending, needItems, scope } = options;
  const settleMs = options.settleMs ?? CORRELATION_SETTLE_MS;
  const depsRef = useRef(options.deps);
  depsRef.current = options.deps;

  const [run, setRun] = useState<RunState>(EMPTY_RUN);
  const [disputes, setDisputes] = useState<{
    key: string;
    records: typeof options.inputRecords;
    ordinals?: ReadonlySet<number>;
    processIds?: ReadonlyMap<number, number>;
    links?: EvtxCorrelationData["currentLinkDisputes"];
  }>();
  const [retryNonce, setRetryNonce] = useState(0);
  const generationRef = useRef(0);
  const cacheRef = useRef<SessionCache | null>(null);
  const revisionRef = useRef<RevisionEvidence | null>(null);
  const publishLinkDisputes = useCallback((evidence: RevisionEvidence) => {
    const ids = new Set([...evidence.identityConflictIds, ...evidence.ambiguousPositionIds, ...evidence.disputedOriginIds]);
    if (!ids.size && !evidence.conflictingFields.size && !evidence.competingCitations.size) return;
    const fields = new Map(evidence.conflictingFields);
    const claims = new Map<string, PositionClaim>();
    for (const [id, claim] of evidence.competingCitations) claims.set(id, { ...claim });
    setDisputes(previous => {
      const current = previous?.key === evidence.key && previous.records === options.inputRecords ? previous : undefined;
      return { ...current, key: evidence.key, records: options.inputRecords, links: { ids, fields, competing: claims } };
    });
  }, [options.inputRecords]);
  // Outstanding replies can retain pages across a gap or a replacement first page.
  const loadsRef = useRef(new Map<string, Promise<void>>());
  const retryRef = useRef(false);

  const sessionId = status?.sessionId ?? null;
  const revision = status?.revision ?? null;
  const key = initialPage?.offset === 0 &&
    initialPage.sessionId === sessionId && initialPage.revision === revision
    ? sessionKeyOf(status)
    : null;
  const pageTotal = enabled && key !== null ? knownTotal(initialPage?.totalUnplaced) : null;
  const unplacedTotal = initialPage !== null && pageTotal !== null &&
    pageTotal === status?.totalUnplaced && pageTotal >= initialPage.unplacedPreview.length
    ? pageTotal
    : null;

  useEffect(() => {
    const generation = (generationRef.current += 1);
    const cancelled = () => generationRef.current !== generation;
    const deps = { ...DEFAULT_CORRELATION_LOAD_DEPS, ...depsRef.current };
    let preservePrefix: (() => void) | undefined;
    const stop = () => {
      generationRef.current += 1;
      preservePrefix?.();
      preservePrefix = undefined;
    };

    // A pending gap can temporarily hide both the status and the first page.
    const publishedKey = sessionKeyOf(status);
    if ((publishedKey !== null || !pending) && revisionRef.current?.key !== publishedKey) {
      revisionRef.current = null;
      setDisputes(undefined);
    }

    if (key !== null && revisionRef.current?.key !== key) {
      revisionRef.current = {
        key, eventProvenance: new Map(), identityConflictIds: new Set(), ambiguousPositionIds: new Set(), conflictingFields: new Map(),
        positionClaims: new Map(), competingCitations: new Map(), disputedPairFields: new Map(), firstOrdinalById: new Map(),
        disputedOriginIds: new Set(), disputedOrdinals: new Set(),
        owners: options.owners ?? new Map(),
        timedLogPositions: options.inputRecords ? options.timedLogPositions ?? new Map() : undefined,
      };
    }
    const pageMatches = key !== null && status !== null && initialPage !== null &&
      matchesCorrelationPage(status, initialPage);
    const cached = cacheRef.current;
    const needsPage = initialPage !== null && initialPage.edgesPreview.length !== initialPage.totalEdges &&
      !(cached?.page === initialPage && cached.key === key && cached.edges?.complete);
    const idle = !enabled || (options.allowEdgePaging === false && needsPage);
    // A preview can establish a veto even when this consumer cannot page the edges.
    if (pageMatches && revisionRef.current) {
      const evidence = revisionRef.current;
      const priorIds = evidence.identityConflictIds.size;
      const priorAmbiguities = evidence.ambiguousPositionIds.size;
      const cited = cached?.key === key && cached.counts?.inputRecords === options.inputRecords
        ? cached.counts?.pagedClaims : undefined;
      let fieldsChanged = false;
      for (const { origin } of initialPage.unplacedPreview) {
        if (origin.kind !== "event") continue;
        if (origin.identityConflicts?.length) evidence.identityConflictIds.add(origin.stableId);
        const ordinal = origin.inputOrdinal;
        if (!status.totalEdges) continue;
        if (ordinal === undefined) {
          if (!evidence.identityConflictIds.has(origin.stableId) &&
              rememberUnpositionedFields(evidence.competingCitations, origin)) fieldsChanged = true;
          continue;
        }
        const record = options.inputRecords?.[ordinal];
        if (!record || record.originKind === "log" || submittedEventTime(record) !== null ||
            soleRecordForOrigin(origin, buildOriginIndex([record], options.inputRecords)) !== record) continue;
        const fields = evidence.conflictingFields;
        const prior = fields.get(ordinal);
        rememberSubmittedConflicts(fields, ordinal, record, origin);
        rememberVerifiedPosition(evidence, origin, fields, cited);
        const expected = cited?.get(origin.stableId);
        if (expected) rememberSubmittedConflicts(fields, ordinal, record, expected);
        if (fields.get(ordinal) !== prior) fieldsChanged = true;
      }
      if (fieldsChanged || evidence.identityConflictIds.size !== priorIds ||
          evidence.ambiguousPositionIds.size !== priorAmbiguities) publishLinkDisputes(evidence);
    }
    if (cached?.detail && (idle || !needItems)) {
      const { scan, gaps } = cached.detail;
      if (scan.stoppedBy === "error" || gaps.sourceLoadFailed || gaps.sourcePageRejected) {
        cached.detail = undefined;
      }
    }
    if (idle) {
      if (key === null || cacheRef.current?.page !== initialPage || cacheRef.current?.key !== key) cacheRef.current = null;
      retryRef.current = cacheRef.current?.edges?.stoppedBy === "error";
      setRun(EMPTY_RUN);
      return stop;
    }

    if (status === null || initialPage === null || key === null || revisionRef.current === null) {
      // A gap while the session is rebuilt keeps the last models; the end of data clears them.
      cacheRef.current = null;
      setRun((previous) =>
        pending && (previous.detail !== null || previous.counts !== null)
          ? { ...previous, phase: "pending", nextScan: null, error: null }
          : { ...EMPTY_RUN, phase: pending ? "pending" : "unavailable" },
      );
      return stop;
    }

    if (cacheRef.current?.page !== initialPage || cacheRef.current?.key !== key) {
      cacheRef.current = { ...revisionRef.current, page: initialPage, disputedFields: new Map() };
    }
    const cache = cacheRef.current;
    let retrySources = false;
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
      retrySources = Boolean(gaps && !gaps.global && (gaps.sourceLoadFailed || gaps.sourcePageRejected));
      if (cache.detail?.scan.state === "incomplete") {
        cache.detail = undefined;
      }
    }
    const sessionKey = key;
    let publishedSize = cache.disputedOrdinals.size;

    const rememberDisputes = ({ disputedIds, disputedRows, observedProcessIds }: ReturnType<typeof conflictingOriginIds>) => {
      const ordinals = cache.disputedOrdinals.size > publishedSize ? new Set(cache.disputedOrdinals) : undefined;
      if (ordinals || observedProcessIds.size) {
        publishedSize = cache.disputedOrdinals.size;
        setDisputes((previous) => {
          const current = previous?.key === sessionKey && previous.records === options.inputRecords ? previous : undefined;
          let processIds = current?.processIds;
          if (observedProcessIds.size) {
            if (processIds) {
              const next = new Map(processIds);
              for (const [ordinal, pid] of observedProcessIds) next.set(ordinal, pid);
              processIds = next;
            } else {
              processIds = observedProcessIds;
            }
          }
          return { ...current, key: sessionKey, records: options.inputRecords, ordinals: ordinals ?? current?.ordinals, processIds };
        });
      }
      const priorIds = cache.disputedOriginIds.size;
      for (const id of disputedIds) cache.disputedOriginIds.add(id);
      if (cache.disputedOriginIds.size !== priorIds) publishLinkDisputes(cache);
      // Details still needs the vetoes when retry releases the partial item model.
      let current = cache.counts;
      if (!current) return;
      if (disputedRows.size > (current.unplacedList.disputedRows?.size ?? 0)) {
        current = { ...current, unplacedList: { ...current.unplacedList, disputedRows } };
      }
      const known = current.duplicateOriginIds;
      if ([...disputedIds].some((id) => !known?.has(id))) {
        current = { ...current, duplicateOriginIds: new Set([...(known ?? []), ...disputedIds]) };
      }
      cache.counts = current;
    };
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
    // From this run's own page and status, so the evidence belongs to the model it is stored with.
    const preview = initialPage.unplacedPreview;
    const unplacedList: UnplacedListInput = { items: preview, total: unplacedTotal };
    const unplacedListComplete = unplacedList.total === preview.length;
    const unplacedEvidence = (scanComplete: boolean) => ({
      scanComplete,
      unplacedListComplete,
      unplacedIds: new Set(initialPage.unplacedPreview.map((entry) => timelineOriginId(entry.origin))),
    });

    // A corrected status can change the proof without changing the page, edges or items.
    if (cache.counts && cache.counts.unplacedList.total !== unplacedList.total) {
      cache.counts = undefined;
      cache.detail = undefined;
    }

    // A finished full model serves every consumer; a counts-only one serves a consumer that needs
    // no items. Neither is rebuilt for a toggle of `needItems`.
    // Gap sources can recover before their additional origin lookup finishes.
    if (cache.detail !== undefined && !retrySources && cache.detail.gaps === cache.counts?.gaps) {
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
    const publishCounts = (counts: ModelState) => {
      // Retain older detail only while an item consumer is waiting for its replacement.
      if (needItems) update({ counts, phase: "scanning", error: null });
      else update({ ...EMPTY_RUN, counts, phase: "edgesOnly" });
    };
    if (!needItems && cache.counts !== undefined) {
      publishCounts(cache.counts);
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

    // Compare validated pages before interruption or a byte limit can discard their claims.
    // Retain only bounded identity fields and vetoes across interrupted loads.
    const previewEvents = new Map<string, EventOrigin>();
    const lookupEventIds = new Set<string>();
    const rememberIdentityConflicts = (
      rows: readonly TimelineItem[], fromPreview = false, cited?: ReturnType<typeof citedLinkClaims>,
    ) => {
      let fieldsChanged = false;
      for (const { origin, timestampMs } of rows) {
        if (origin.kind !== "event") continue;
        const ordinal = origin.inputOrdinal;
        if (ordinal !== undefined) {
          const record = options.inputRecords?.[ordinal];
          const time = record && record.originKind !== "log" ? submittedEventTime(record) : null;
          if (record && record.timestampEpoch === null && time !== null && time !== timestampMs &&
            soleRecordForOrigin(origin, buildOriginIndex([record], options.inputRecords)) === record) {
            cache.identityConflictIds.add(origin.stableId);
          }
          if (status.totalEdges > 0 && record && time === timestampMs &&
            soleRecordForOrigin(origin, buildOriginIndex([record], options.inputRecords)) === record) {
            rememberSubmittedConflicts(cache.conflictingFields, ordinal, record, origin);
            rememberVerifiedPosition(cache, origin, cache.conflictingFields, cited ?? cache.counts?.pagedClaims);
          }
        }
        const id = origin.stableId;
        const first = previewEvents.get(id);
        if (origin.identityConflicts?.length || (first?.inputOrdinal !== undefined &&
            ordinal !== undefined && !consistentLinkIdentity([first, origin]))) {
          cache.identityConflictIds.add(id);
        }
        const repeated = fromPreview ? first !== undefined : lookupEventIds.has(id);
        if (repeated) cache.ambiguousPositionIds.add(id);
        if (status.totalEdges > 0 && !cache.identityConflictIds.has(id)) {
          const prior = cache.eventProvenance.get(id);
          const provenance = eventProvenance(origin);
          if (!prior) cache.eventProvenance.set(id, { at: timestampMs, origin: provenance });
          else if (prior.at !== timestampMs || !samePreviewOrigin(prior.origin, provenance)) {
            // Distinct events can share an unresolved ID until a position is verified.
            if (repeated && !cache.firstOrdinalById.has(id) && prior.origin.machine === provenance.machine) {
              prior.unresolvedConflict = true;
            } else {
              cache.identityConflictIds.add(id);
            }
          }
        }
        if (ordinal === undefined && status.totalEdges > 0 && !cache.identityConflictIds.has(id) &&
            rememberUnpositionedFields(cache.competingCitations, origin)) fieldsChanged = true;
        if (!fromPreview) lookupEventIds.add(id);
        else if (!first) previewEvents.set(id, origin);
      }
      return fieldsChanged;
    };
    // Record conflicting positions before a shorter retry can replace this preview.
    let previewDuplicates: ReadonlySet<string> | undefined;
    if (pageMatches) {
      rememberIdentityConflicts(initialPage.items, true);
      const conflicts = conflictingOriginIds(
        initialPage.items, preview, [], undefined, cache.disputedOrdinals, cache.owners, options.inputRecords,
        cache.timedLogPositions,
      );
      previewDuplicates = conflicts.duplicateOriginIds;
      rememberDisputes(conflicts);
      if (conflicts.disputedRows.size) unplacedList.disputedRows = conflicts.disputedRows;
    }
    const loads = loadsRef.current;
    const previousLoad = loads.get(sessionKey);
    const load = (async () => {
      try {
        if (previousLoad) await previousLoad;
        if (cancelled()) return;
        let edges = cache.edges;
        if (cache.counts === undefined) {
          // Retire this revision's models only after the interrupted load has finished.
          setRun((previous) => ({
            ...previous,
            detail: previous.detail?.builtFor === sessionKey ? null : previous.detail,
            counts: previous.counts?.builtFor === sessionKey ? null : previous.counts,
          }));
        }
        if (edges === undefined) {
          // The first reply's preview is enough when it holds every edge that same reply counts.
          const total = knownTotal(initialPage.totalEdges);
          if (total === null || initialPage.edgesPreview.length < total) {
            await deps.sleep(settleMs);
            if (cancelled()) return;
          }
          const budget = { remaining: EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT };
          const loaded = await loadAnalysisEdges({ status, initialPage, isCancelled: cancelled, deps, budget });
          if (cancelled()) return;
          edges = { ...loaded, remainingBytes: budget.remaining };
          cache.edges = edges;
        }
        const loadedEdges = edges;
        const gaps = readCorrelationGaps(status, initialPage);

        const first = initialPage.coverageGapSources;
        let counts = cache.counts;
        if (counts === undefined) {
          await deps.sleep(0);
          if (cancelled()) return;
          const model = build(loadedEdges, []);
          const sourceBytes = first?.sources.length && gaps !== UNKNOWN_CORRELATION_GAPS
            ? new TextEncoder().encode(JSON.stringify(first.sources)).length
            : 0;
          const fits = sourceBytes <= loadedEdges.remainingBytes;
          const countsIds = new Set(previewDuplicates);
          for (const id of cache.disputedOriginIds) countsIds.add(id);
          counts = {
            builtFor: sessionKey,
            model,
            hasItems: false,
            itemsById: NO_ITEMS,
            // An unscanned placed origin may share an ID with a previewed unplaced origin.
            origins: null,
            ...(countsIds.size ? { duplicateOriginIds: countsIds } : {}),
            inputRecords: options.inputRecords ?? NO_INPUT_RECORDS,
            edges: edgeState(loadedEdges),
            gaps: fits ? gaps : UNKNOWN_CORRELATION_GAPS,
            sourceBytes: fits ? sourceBytes : 0,
            scope,
            scan: IDLE_SCAN,
            unplaced: unplacedEvidence(false),
            unplacedList,
            linkPartners: linkPartnerCounts(model.linkedPairs),
          };
          cache.counts = counts;
        }
        // Only the complete reduction can establish which pairs survived all observations.
        const cited = counts.pagedClaims ?? (loadedEdges.complete && counts.model.edgeInputComplete &&
          loadedEdges.edges.length > 0
          ? citedLinkClaims(supportedEndpointRows(loadedEdges.edges, counts.model.linkedPairs)) : undefined);
        if (cited && !counts.pagedClaims) {
          for (const [ordinal, claim] of cache.positionClaims) {
            const expected = cited.get(claim.stableId);
            if (expected) rememberSubmittedConflicts(cache.conflictingFields, ordinal, expected, claim);
          }
          counts = { ...counts, pagedClaims: cited };
          cache.counts = counts;
        }
        for (const ordinal of cache.positionClaims.keys()) rememberVerifiedFields(cache, ordinal);
        applyLinkDisputes(cache);
        publishLinkDisputes(cache);
        counts = cache.counts ?? counts;
        publishCounts(counts);
        if (!needItems) return;

        const previous = cache.itemsFor === loadedEdges ? cache.items : undefined;
        const available = loadedEdges.remainingBytes - (previous?.retainedBytes ?? 0);
        if (first && counts.gaps !== UNKNOWN_CORRELATION_GAPS &&
            counts.gaps.previewCut && !counts.gaps.global) {
          // A successful source load replaces the prefix and includes its bytes.
          const budget = { remaining: available };
          const evidence = await loadGapSources(status, first, deps, cancelled, settleMs, budget);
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
          const sourceBytes = recovered.previewCut ? counts.sourceBytes : available - budget.remaining;
          counts = { ...(cache.counts ?? counts), gaps: recovered, sourceBytes };
          cache.counts = counts;
          update({ counts });
        }
        // A gap can name an origin with no edges. Resolve it only when the evidence is complete.
        const wantedIds = edgeEndpointIds(loadedEdges.edges);
        if (!gapsClearCompleteness(counts.gaps)) {
          for (const id of counts.gaps.originIds) wantedIds.add(id);
        }
        if (previous) {
          for (const { origin } of previous.items) wantedIds.delete(timelineOriginId(origin));
          for (const id of previous.notFoundIds) wantedIds.delete(id);
        }
        let linked = previous;
        if (!linked || wantedIds.size > 0) {
          update({ nextScan: { state: "running", progress: null, stoppedBy: null, error: null } });
          if (initialPage.nextOffset !== null && wantedIds.size > 0) {
            await deps.sleep(settleMs);
            if (cancelled()) return;
          }
          const retained = previous?.checkedIds ?? 0;
          const rememberRejectedPage = (rows: readonly TimelineItem[]) => {
            if (cancelled() || cache.counts?.unplacedList.items !== preview) return;
            // Compare against trusted observations, retaining only contradictions from this reply.
            const conflicts = conflictingOriginIds(
              rows, preview, [], undefined, cache.disputedOrdinals, new Map(cache.owners),
              options.inputRecords, new Map(cache.timedLogPositions),
            );
            rememberDisputes({ ...conflicts, observedProcessIds: new Map() });
          };
          const extra = await loadLinkedItems({
            status,
            initialPage,
            wantedIds,
            byteBudget: available - counts.sourceBytes,
            isCancelled: cancelled,
            registerCancellationSnapshot: (read) => {
              preservePrefix = () => {
                const { items, pendingOrdinals } = read();
                const before = cache.counts;
                rememberDisputes(conflictingOriginIds(
                  previous ? previous.items.concat(items) : items, preview, initialPage.items,
                  pendingOrdinals, cache.disputedOrdinals, cache.owners, options.inputRecords, cache.timedLogPositions,
                ));
                const saved = cache.counts;
                if (!saved || saved === before) return;
                // A gap or session switch can leave these counts on screen after the cache is retired.
                setRun((state) => {
                  const shown = state.counts;
                  if (shown?.builtFor !== saved.builtFor || shown.model !== saved.model) return state;
                  const { duplicateOriginIds, unplacedList: { disputedRows } } = saved;
                  return { ...state, counts: {
                    ...shown,
                    ...(duplicateOriginIds ? { duplicateOriginIds } : {}),
                    ...(disputedRows ? { unplacedList: { ...shown.unplacedList, disputedRows } } : {}),
                  } };
                });
              };
            },
            onPreviewMismatch: rememberRejectedPage,
            onOriginPage: (rows) => {
              if (cancelled() || cache.counts?.unplacedList.items !== preview) return;
              const records = options.inputRecords;
              if (records && rows.some(({ origin }) => origin.kind === "event" &&
                origin.inputOrdinal !== undefined && records[origin.inputOrdinal] === undefined)) {
                preservePrefix?.();
                rememberRejectedPage(rows);
                update({ counts: cache.counts, detail: null });
                throw new Error("The origin lookup does not match this session or its inputs.");
              }
              const priorIdentityCount = cache.identityConflictIds.size;
              const priorAmbiguities = cache.ambiguousPositionIds.size;
              const fieldsChanged = rememberIdentityConflicts(rows, false, cited);
              // An unfinished group can already contradict a submitted record or a placed owner.
              const conflicts = conflictingOriginIds(
                rows, [], [], undefined, cache.disputedOrdinals, cache.owners, options.inputRecords,
                cache.timedLogPositions,
              );
              let changed = fieldsChanged || cache.identityConflictIds.size !== priorIdentityCount;
              for (const { origin } of rows) {
                if (origin.kind !== "event") continue;
                const ordinal = origin.inputOrdinal ?? cache.firstOrdinalById.get(origin.stableId);
                if (ordinal !== undefined && rememberVerifiedFields(cache, ordinal)) changed = true;
              }
              if (changed) applyLinkDisputes(cache);
              if (changed || cache.ambiguousPositionIds.size !== priorAmbiguities) publishLinkDisputes(cache);
              if (!conflicts.disputedIds.size) {
                if (conflicts.observedProcessIds.size) rememberDisputes(conflicts);
                if (changed) update({ counts: cache.counts });
                return;
              }
              if (preview.length && cache.disputedOrdinals.size > publishedSize) {
                conflicts.disputedRows = conflictingOriginIds(
                  [], preview, [], undefined, cache.disputedOrdinals, cache.owners, options.inputRecords,
                ).disputedRows;
              }
              rememberDisputes(conflicts);
              update({ counts: cache.counts });
            },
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
        const resolvedUnplaced = initialPage.unplacedPreview.filter(
          ({ origin }) => !pendingIds.has(timelineOriginId(origin)),
        );
        const unplaced = unplacedEvidence(linked.complete);
        for (const { origin } of resolvedItems) {
          unplaced.unplacedIds.delete(timelineOriginId(origin));
        }
        const conflicts = conflictingOriginIds(
          resolvedItems, initialPage.unplacedPreview, initialPage.items,
          linked.pendingOrdinals, cache.disputedOrdinals, cache.owners, options.inputRecords, cache.timedLogPositions,
        );
        const { duplicateOriginIds } = conflicts;
        const origins = originLookup(resolvedItems, resolvedUnplaced);
        const unambiguousItems = resolvedItems.filter(
          ({ origin }) => !Array.isArray(origins.get(timelineOriginId(origin))),
        );
        const full = build(loadedEdges, unambiguousItems);
        const itemsById = itemsByOriginId(unambiguousItems);
        for (const [id, item] of itemsById) origins.set(id, item.origin);
        // A shorter lookup cannot clear a previously observed competing ordinal claim.
        rememberDisputes(conflicts);
        counts = cache.counts ?? counts;
        // Keep the display model intact and restrict only the join to submitted records.
        for (const id of cache.disputedOriginIds) duplicateOriginIds.add(id);
        withholdDisputedOrigins(origins, counts.inputRecords, cache.disputedOrdinals, cache.disputedOriginIds);
        const detail: ModelState = {
          builtFor: sessionKey,
          model: full,
          duplicateOriginIds,
          linkIdentity: snapshotLinkIdentity(cache, initialPage.items, itemsById),
          hasItems: true,
          itemsById,
          inputRecords: counts.inputRecords,
          origins: unplacedListComplete || (linked.complete && omittedOriginsAreLogs(status, initialPage, scope))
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
          unplacedList: counts.unplacedList,
          linkPartners: linkPartnerCounts(full.linkedPairs),
        };
        cache.detail = detail;
        applyLinkDisputes(cache, true);
        update({ counts: cache.counts ?? counts, detail: cache.detail, phase: "ready", nextScan: null, error: null });
      } catch (error) {
        // A rejected origin page leaves the valid session available for an explicit retry.
        if (cancelled() || error instanceof CorrelationLoadCancelled) return;
        update({
          phase: cache.counts?.builtFor === sessionKey ? "edgesOnly" : "pending",
          nextScan: null,
          error: { key: sessionKey, message: error instanceof Error ? error.message : String(error) },
        });
      } finally {
        preservePrefix = undefined;
      }
    })();
    loads.set(sessionKey, load);
    const release = () => {
      if (loads.get(sessionKey) === load) loads.delete(sessionKey);
    };
    void load.then(release, release);

    return stop;
    // The same revision can reuse its first page while the status total changes
    // whether that page's unplaced count is corroborated.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, options.allowEdgePaging, sessionId, revision, status?.totalUnplaced, initialPage, unplacedTotal, pending, needItems, settleMs, retryNonce]);

  const retry = useCallback(() => {
    retryRef.current = true;
    setRun((previous) => {
      // Release partial items before the effect fetches them again against the same budget.
      if (previous.detail?.builtFor === key && previous.detail.scan.state === "incomplete") {
        return { ...previous, detail: null, phase: "edgesOnly", error: null };
      }
      return previous.error === null ? previous : { ...previous, error: null };
    });
    setRetryNonce((nonce) => nonce + 1);
  }, [key]);

  // Update the displayed revision before commit, even while an interrupted lookup drains.
  const displayed = run.detail ?? run.counts;
  if (enabled && displayed && displayed.builtFor === key) {
    let updated = displayed;
    if (displayed.scope && scope && (
      !Object.is(displayed.scope.loadedCount, scope.loadedCount) ||
      displayed.scope.archivedTextScoped !== scope.archivedTextScoped ||
      displayed.scope.openLogsSourceClipped !== scope.openLogsSourceClipped ||
      displayed.scope.textLogsTimeClipped !== scope.textLogsTimeClipped
    )) {
      updated = { ...updated, scope };
    }
    const total = displayed.unplacedList.total;
    if (total !== null && total !== unplacedTotal) {
      updated = {
        ...updated,
        origins: null,
        unplaced: { ...displayed.unplaced, unplacedListComplete: false },
        unplacedList: { ...displayed.unplacedList, total: null },
      };
    }
    if (updated !== displayed) {
      setRun(run.detail ? { ...run, detail: updated } : { ...run, counts: updated });
    }
  }

  const buildFailure = options.buildFailure;
  const current = disputes && disputes.key === key && disputes.records === options.inputRecords ? disputes : undefined;
  const rememberLinkConflicts = useCallback<NonNullable<EvtxCorrelationData["rememberLinkConflicts"]>>(
    (ids, fields, pendingRows) => {
      const evidence = revisionRef.current;
      if (!evidence || evidence.key !== key || !status?.totalEdges) return;
      const before = evidence.identityConflictIds.size;
      const priorAmbiguities = evidence.ambiguousPositionIds.size;
      if (pendingRows?.size) {
        const combined = new Map(fields);
        const cached = cacheRef.current;
        const cited = cached?.key === key ? cached.counts?.pagedClaims : undefined;
        for (const { origin } of pendingRows) {
          if (origin.kind === "event") rememberVerifiedPosition(evidence, origin, combined, cited);
        }
        fields = combined;
      }
      for (const id of ids) evidence.identityConflictIds.add(id);
      let changed = evidence.identityConflictIds.size !== before;
      for (const [ordinal, names] of fields ?? []) {
        const prior = evidence.conflictingFields.get(ordinal) ?? [];
        const added = names.filter(name => !prior.includes(name));
        if (!added.length) continue;
        evidence.conflictingFields.set(ordinal, [...prior, ...added]);
        changed = true;
      }
      const cache = cacheRef.current;
      if (!cache || cache.identityConflictIds !== evidence.identityConflictIds) {
        if (changed || evidence.ambiguousPositionIds.size !== priorAmbiguities) publishLinkDisputes(evidence);
        return;
      }
      for (const ordinal of fields?.keys() ?? []) {
        if (rememberVerifiedFields(cache, ordinal)) changed = true;
      }
      for (const { origin } of pendingRows ?? []) {
        if (origin.kind === "event" && origin.inputOrdinal !== undefined &&
            rememberVerifiedFields(cache, origin.inputOrdinal)) changed = true;
      }
      if (!changed && evidence.ambiguousPositionIds.size === priorAmbiguities) return;
      publishLinkDisputes(evidence);
      const priorCounts = cache.counts;
      const identity = cache.detail?.linkIdentity;
      if (identity && cache.detail) {
        const linkIdentity = snapshotLinkIdentity(evidence, identity.preview, cache.detail.itemsById);
        cache.detail = { ...cache.detail, linkIdentity };
      }
      if (changed) applyLinkDisputes(cache);
      const { counts, detail } = cache;
      setRun((previous) => {
        const refreshCounts = counts && counts !== priorCounts && previous.counts?.model === priorCounts?.model;
        const refreshDetail = detail && identity && previous.detail?.linkIdentity === identity;
        if (!refreshCounts && !refreshDetail) return previous;
        return { ...previous,
          counts: refreshCounts && previous.counts && counts
            ? { ...previous.counts, model: counts.model, linkPartners: counts.linkPartners } : previous.counts,
          detail: refreshDetail && previous.detail && detail
            ? { ...previous.detail, model: detail.model, linkPartners: detail.linkPartners, linkIdentity: detail.linkIdentity }
            : previous.detail,
        };
      });
    }, [key, status?.totalEdges, publishLinkDisputes],
  );
  return useMemo<EvtxCorrelationData>(() => {
    const currentDisputedOrdinals = current?.ordinals;
    const currentObservedProcessIds = current?.processIds;
    const currentLinkDisputes = current?.links;
    if (!enabled) return key === null ? UNAVAILABLE_CORRELATION : {
      ...UNAVAILABLE_CORRELATION, currentDisputedOrdinals, currentObservedProcessIds, currentLinkDisputes, rememberLinkConflicts,
    };
    if (key === null && buildFailure) {
      return { ...UNAVAILABLE_CORRELATION, stage: "pending", ...buildFailure };
    }
    if (key === null && !pending) return UNAVAILABLE_CORRELATION;
    // A fresh attempt starts before the loading effect runs. Keep keyboard focus in the
    // view during that render instead of briefly announcing that no data is available.
    if (pending && run.phase === "unavailable") return { ...UNAVAILABLE_CORRELATION, stage: "pending" };
    const primary = run.detail ?? run.counts;
    const countsAreCurrent = key !== null && run.counts?.builtFor === key;
    const stage = !countsAreCurrent
      ? "pending"
      : run.phase === "scanning" && !needItems ? "edgesOnly" : run.phase;
    return {
      stage,
      currentDisputedOrdinals,
      currentObservedProcessIds,
      currentLinkDisputes,
      builtFor: primary?.builtFor ?? null,
      model: primary?.model ?? null,
      hasItems: primary?.hasItems ?? false,
      itemsById: primary?.itemsById ?? NO_ITEMS,
      linkIdentity: primary?.linkIdentity,
      rememberLinkConflicts,
      origins: primary === null ? NO_ORIGINS : primary.origins,
      duplicateOriginIds: primary?.duplicateOriginIds ?? null,
      inputRecords: primary?.inputRecords ?? NO_INPUT_RECORDS,
      edges: primary?.edges ?? NO_EDGES,
      gaps: primary?.gaps ?? UNKNOWN_CORRELATION_GAPS,
      scope: primary?.scope ?? null,
      scan: primary?.scan ?? IDLE_SCAN,
      nextScan: stage === "scanning" ? run.nextScan : null,
      unplaced: primary?.unplaced ?? NO_UNPLACED,
      unplacedList: primary?.unplacedList ?? null,
      linkPartners: primary?.linkPartners ?? NO_PARTNERS,
      counts:
        run.counts === null
          ? null
          : {
              model: run.counts.model,
              builtFor: run.counts.builtFor,
              pagedClaims: run.counts.pagedClaims,
              edges: run.counts.edges,
              gaps: run.counts.gaps,
              linkPartners: run.counts.linkPartners,
              updating: run.counts.builtFor !== key ||
                (options.inputRecords !== undefined && run.counts.inputRecords !== options.inputRecords),
            },
      updating: primary !== null && primary.builtFor !== key,
      error: run.error && run.error.key === key ? run.error.message : null,
      retry,
    };
  }, [enabled, run, key, needItems, retry, pending, buildFailure, current, options.inputRecords, rememberLinkConflicts]);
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
