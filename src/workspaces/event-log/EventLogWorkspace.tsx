import {
  lazy,
  startTransition,
  useCallback,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  useEffect,
  Suspense,
  type ReactNode,
} from "react";
import { Button, ProgressBar, Spinner, tokens } from "@fluentui/react-components";
import {
  closeEventLogAnalysisSession,
  queryEventLogAnalysisTimeline,
  renderEventLogAnalysisReport,
  type EventLogAnalysisSessionStatus,
  type EventLogAnalysisTimelinePage,
} from "../../lib/commands";
import { projectDiagnosisCoverageGaps } from "../../lib/diagnosis-coverage-transport";
import { cancelActiveLoad, retainedTailChannels, sourceKeyOf, useEvtxStore, type EvtxSourceMode } from "./evtx-store";
import { useAnalysisLogEntries } from "./use-analysis-log-entries";
import { useUiStore } from "../../stores/ui-store";
import { getLogListMetrics } from "../../lib/log-accessibility";
import type { LogEntry } from "../../types/log";
import { SourcePicker } from "./SourcePicker";
import { ChannelPicker } from "./ChannelPicker";
import { EvtxFilterBar } from "./EvtxFilterBar";
import { EvtxFilterChips } from "./EvtxFilterChips";
import { EvtxHistogram } from "./EvtxHistogram";
import { EvtxCoverageBanner } from "./EvtxCoverageBanner";
import { EvtxTimeline } from "./EvtxTimeline";
import { UnifiedTimelineView } from "./UnifiedTimelineView";
import { EvtxInsightsRail } from "./EvtxInsightsRail";
import { railChainsFor } from "./EvtxRailChains";
import { DetailLinkDemand } from "./EvtxDetailContext";
import { EvtxViewBar } from "./EvtxViewBar";
import { eventLogReportScope } from "./evtx-export";
import { EvtxViewStrip } from "./EvtxViewStrip";
import { EvtxGroupedView } from "./EvtxGroupedView";
import { createEventAliasVeto, groupedLinkedRecords, loadGroupedPairs, type GroupedPair } from "./evtx-group-links";
import { conflictingOriginIds, recordOrdinal, sessionKeyOf, type OrdinalOwner, type TimedLogPositions } from "./evtx-correlation-load";
import type { LoadedCorrelationWindow } from "./evtx-correlation-window";
import { submittedEventTime } from "./evtx-time";
import { findRecordById, isWindowsEvent } from "./evtx-insights-data";
import { linkCountsByRecord } from "./evtx-origin-links";
import { buildOriginIndex, soleRecordForOrigin } from "./evtx-origin-record";
import { rememberSubmittedConflicts } from "./evtx-detail-context-model";
import type { TimelineItem, UnplacedItem } from "./unified-timeline";
import { withholdDisputedOrigins } from "./evtx-origin-scope";
import { unplacedCardLine } from "./evtx-unplaced";
import { EvtxCorrelationProvider, matchesCorrelationPage, useEvtxCorrelation } from "./useEvtxCorrelation";
import { EvtxResizeHandle } from "./EvtxResizeHandle";
import { effectiveResizeRange, proposeResize, useRowCappedSize } from "./use-row-capped-size";
import {
  EVTX_VIEW_PANEL_ID,
  evtxViewTabId,
  MAX_RAIL_WIDTH,
  MIN_DOCK_HEIGHT,
  MIN_RAIL_WIDTH,
  maxDockHeightFor,
  useEvtxLayoutStore,
  type EvtxViewId,
} from "./evtx-layout-store";
import { filesWindowAnchor } from "./evtx-comparison";
import {
  countHiddenForWantOfTimestamp,
  selectVisibleRecords,
  type VisibleRecordsInput,
} from "./evtx-filter";
import { coverageInputKeys, mergeDiagnosisCoverageGaps } from "./evtx-coverage";
import { CoverageClaimsProvider } from "./evtx-coverage-claims";
import { buildCorrelationChains } from "./evtx-correlation-chains";
import { chartWindowLabel } from "./evtx-chart-data";
import { orderChannelNames, textLogChannelNames } from "./evtx-channel-order";
import { hasConfirmedEmptyEventFile } from "./evtx-channel-stats";
import { useEvtxVisualTokens } from "./evtx-visual-tokens";
import { useEvtxChartComparison } from "./useEvtxChartComparison";
import {
  countTextLogSources,
  loadedChannelCountFor,
  readStateFor,
  summarizeVisibleRecords,
  useEvtxCorrelationStatusStore,
  useEvtxVisibleSummaryStore,
} from "./evtx-status-summary";
import type {
  DiagnosisSummary,
  EvtxCoverageGap,
  EvtxRecord,
} from "./types";
import {
  buildEventLogAnalysisSession,
  EventLogAnalysisCancelled,
} from "./event-analysis-session";

// The chart library stays out of the initial bundle (spec 8.10).
const EvtxChartsView = lazy(() => import("./EvtxChartsView"));


const DIAGNOSIS_DEBOUNCE_MS = 75;

const NO_EVENTS: EvtxRecord[] = [];

/**
 * The Timeline view's canvas code loads when the view is first shown (spec section 11: the swimlane
 * canvas is lazy-loaded), inside the Suspense boundary every view renders in.
 */
const EvtxSwimlaneView = lazy(() =>
  import("./EvtxSwimlaneView").then((module) => ({ default: module.EvtxSwimlaneView })),
);

/**
 * One entry per workbench view. A later phase adds its view file and changes one line here; a
 * lazily loaded view (`React.lazy`) works as-is because every render sits in a Suspense boundary.
 * `keepAlive` entries stay mounted while another view is active (hidden, not unmounted), so
 * switching away and back keeps the component and the unified timeline's page cache.
 */
export interface EvtxViewEntry {
  keepAlive: boolean;
  render: () => ReactNode;
}

const EvtxCorrelationDock = lazy(() => import("./EvtxCorrelationDock"));

const EVTX_RAIL_ID = "evtx-insights-rail";
const EVTX_DOCK_ID = "evtx-correlation-dock";

const EvtxCorrelationView = lazy(() => import("./EvtxCorrelationView"));

function LoadingView() {
  const f = useUiStore((s) => s.logListFontSize);
  const metrics = useMemo(() => getLogListMetrics(f), [f]);
  return (
    <div
      role="status"
      style={{
        padding: "12px",
        fontSize: `${Math.max(10, metrics.fontSize - 2)}px`,
        color: tokens.colorNeutralForeground3,
      }}
    >
      <strong style={{ color: tokens.colorNeutralForeground2 }}>Loading view</strong>...
    </div>
  );
}

/**
 * The tabpanel the Layout tablist controls. Each view renders inside its own Suspense boundary, so
 * a lazily loaded view shows a fallback here while the tablist and the other regions stay mounted.
 */
export function EvtxViewHost({
  views,
  activeView,
  minHeight = 0,
}: {
  views: Record<EvtxViewId, EvtxViewEntry>;
  activeView: EvtxViewId;
  minHeight?: number;
}) {
  return (
    <div
      role="tabpanel"
      id={EVTX_VIEW_PANEL_ID}
      aria-labelledby={evtxViewTabId(activeView)}
      style={{
        flex: 1,
        minHeight,
        display: "flex",
        flexDirection: "column",
        overflow: "hidden",
      }}
    >
      {(Object.keys(views) as EvtxViewId[]).map((view) => {
        const entry = views[view];
        const active = view === activeView;
        if (!active && !entry.keepAlive) return null;
        return (
          <div
            key={view}
            data-evtx-view={view}
            style={{
              flex: 1,
              minHeight: 0,
              display: active ? "flex" : "none",
              flexDirection: "column",
              overflow: "hidden",
            }}
          >
            <Suspense fallback={<LoadingView />}>
              {entry.render()}
            </Suspense>
          </div>
        );
      })}
    </div>
  );
}

interface EventLogAnalysisSnapshot {
  revision: number;
  /** The load generation this input was snapshotted under, not the one current when it resolves. */
  generation: number;
  readyAt: number;
  records: EvtxRecord[];
  entries: LogEntry[];
  coverageGaps: EvtxCoverageGap[];
  logsScoped: boolean;
}

interface EventLogAnalysisPump {
  mounted: boolean;
  revision: number;
  running: boolean;
  pending: EventLogAnalysisSnapshot | null;
  timer: number | null;
  publishedSessionId: string | null;
}

/** A control the operator types into or picks from: Escape there belongs to the control. */
function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  if (["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName)) return true;
  return ["textbox", "searchbox", "combobox", "spinbutton"].includes(target.getAttribute("role") ?? "");
}

/** A modal dialog is open, and Escape is its to spend. */
function isModalDialogOpen(): boolean {
  return document.querySelector('[aria-modal="true"], dialog[open]') !== null;
}

/**
 * Escape clears the transient time range (spec section 9). One window listener for the mounted
 * workspace, so it works wherever focus sits in it. It steps aside for anything that has already
 * used the key: a popover or menu that handled it (`defaultPrevented`), a control being typed into,
 * and an open modal dialog. It clears the range only: the record scope is cleared from its chip.
 */
function useClearTimeRangeOnEscape(): void {
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || event.defaultPrevented) return;
      if (isEditableTarget(event.target) || isModalDialogOpen()) return;
      const { timeRange, setTimeRange } = useEvtxStore.getState();
      if (timeRange === null) return;
      setTimeRange(null);
      event.preventDefault();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);
}

function countWindowsEvents(rows: readonly EvtxRecord[], sourceMode: EvtxSourceMode): number {
  return sourceMode === "live" ? rows.length : rows.reduce((n, row) => n + Number(isWindowsEvent(row)), 0);
}

interface TimelinePositions {
  ordinals: Map<number, number>;
  events: Map<string, { position: number | null; at: number; source: string; machine: string | null; channel: string; record: string }>;
}

// Timeline readers can replay the same absolute position. Window positions are local to one read.
function repeatedTimelineClaims(
  items: readonly TimelineItem[], aliasFor: ReturnType<typeof createEventAliasVeto> | undefined,
  offset: number | null, positions?: TimelinePositions, unplaced: readonly UnplacedItem[] = [],
) {
  const seen = (offset === null ? undefined : positions?.ordinals) ?? new Map<number, number>();
  const ordinals = new Set<number>();
  const originIds = new Set<string>();
  const fields = new Map<number, readonly string[]>();
  function repeated(key: number, position: number) {
    const first = seen.get(key);
    if (first === undefined) seen.set(key, position);
    return first !== undefined && first !== position;
  }
  function observe(item: TimelineItem | UnplacedItem, position: number) {
    const ordinal = recordOrdinal(item);
    if (ordinal !== undefined && repeated(ordinal, position)) ordinals.add(ordinal);
    const { origin } = item;
    const at = "timestampMs" in item ? item.timestampMs : null;
    const alias = aliasFor?.(origin, at, ordinals, fields);
    if (alias !== undefined && repeated(alias, position)) ordinals.add(alias);
    if (positions && at !== null && origin.kind === "event") {
      const { stableId, source, machine, channel } = origin;
      const record = origin.recordIdText ?? String(origin.recordId);
      const absolute = offset === null ? null : position;
      const prior = positions.events.get(stableId);
      if (!prior) positions.events.set(stableId, { position: absolute, at, source, machine, channel, record });
      else if ((prior.position !== null && absolute !== null && prior.position !== absolute) ||
          prior.at !== at || prior.source !== source || prior.machine !== machine ||
          prior.channel !== channel || prior.record !== record) {
        originIds.add(stableId);
      } else if (absolute !== null) prior.position ??= absolute;
    }
  }
  items.forEach((item, index) => observe(item, (offset ?? 0) + index));
  // Unplaced positions never overlap placed offsets. Untimed rows may share stable IDs.
  unplaced.forEach((item, index) => observe(item, -1 - index));
  return { ordinals, originIds, fields };
}

function addPageClaims<T>(prior: ReadonlySet<T>, claims: ReadonlySet<T>): ReadonlySet<T> {
  let next: Set<T> | undefined;
  for (const claim of claims) {
    if (!prior.has(claim)) (next ??= new Set(prior)).add(claim);
  }
  return next ?? prior;
}

function hasSameRecordMembership<T>(left: readonly T[], right: readonly T[]): boolean {
  return (
    left === right ||
    (left.length === right.length &&
      right.every((record, index) => record === left[index]))
  );
}

function useStableRecordMembership<T>(records: T[]): T[] {
  const [stableRecords, setStableRecords] = useState(records);
  const stableMembership = hasSameRecordMembership(stableRecords, records);

  useEffect(() => {
    if (!stableMembership) {
      setStableRecords(records);
    }
  }, [records, stableMembership]);

  return stableMembership ? stableRecords : records;
}

export function EventLogWorkspace() {
  useClearTimeRangeOnEscape();
  const sourceMode = useEvtxStore((s) => s.sourceMode);
  const remoteMachine = useEvtxStore((s) => s.remoteMachine);
  const timeWindow = useEvtxStore((s) => s.timeWindow);
  const isLoading = useEvtxStore((s) => s.isLoading);
  const loadError = useEvtxStore((s) => s.loadError);
  const clearError = useEvtxStore((s) => s.deferredClearError);
  const {
    scopedLogEntries, analysisLogEntries, openLogsSourceClipped, openLogsTimeClipped,
    sourceScoped, untimedLogCount, logStoreLoading,
    filterSearch, quickFilter, timeRange, timeZoneMode, columnOrder,
  } = useAnalysisLogEntries();
  const records = useEvtxStore((s) => s.records);
  const selectedChannels = useEvtxStore((s) => s.selectedChannels);
  const filterLevels = useEvtxStore((s) => s.filterLevels);
  const filterEventIds = useEvtxStore((s) => s.filterEventIds);
  const recordScope = useEvtxStore((s) => s.recordScope);
  const analysisEntries = useStableRecordMembership(analysisLogEntries);
  // Even if every line matches, a source or time filter changes the diagnosis scope.
  const logsScoped = analysisEntries.length > 0 && (sourceScoped || timeRange !== null);
  // Measure saved windows from the capture's end. Inspecting a live result keeps its boundary.
  const nowEpoch = useMemo(
    () => (sourceMode === "files" ? filesWindowAnchor(records, Date.now()) : Date.now()),
    [sourceMode, records, timeWindow],
  );
  // The histogram retains the record scope and all filters except the brush itself.
  const contextInput = useMemo<VisibleRecordsInput>(
    () => ({
      records,
      selectedChannels,
      filterLevels,
      nowEpoch,
      filterEventIds,
      filterSearch,
      quickFilter,
      visibleColumns: columnOrder,
      timeZoneMode,
      timeWindow,
      timeRange: null,
      scopeRecords: recordScope?.records ?? null,
    }),
    [
      records,
      selectedChannels,
      filterLevels,
      filterEventIds,
      filterSearch,
      quickFilter,
      columnOrder,
      timeZoneMode,
      timeWindow,
      recordScope,
      nowEpoch,
    ],
  );
  const visibleInput = useMemo<VisibleRecordsInput>(
    () => ({ ...contextInput, timeRange }),
    [contextInput, timeRange],
  );
  const contextRecords = useMemo(() => selectVisibleRecords(contextInput), [contextInput]);
  const visibleRecords = useMemo(
    () => (timeRange === null ? contextRecords : selectVisibleRecords(visibleInput)),
    [timeRange, contextRecords, visibleInput],
  );
  // Events a time range hides only because they carry no usable timestamp (spec 8.4 chip tooltip).
  const untimedHiddenCount = useMemo(
    () => (isLoading ? 0 : countHiddenForWantOfTimestamp(visibleInput)),
    [isLoading, visibleInput],
  );
  const analysisRecords = useStableRecordMembership(visibleRecords);

  // The global status bar shows the grid's own counts (spec 8.14), so the workspace publishes a
  // summary of `visibleRecords` above instead of the bar running a second pass. The summary is
  // keyed by the store's load generation, which every new load, refresh, source change and reset
  // bumps, so the bar never shows it against another source. Nothing is published while a query
  // runs or when the read produced nothing (a refused or failed load). Empty counts would
  // suggest a clean result while the totals are still unknown. The
  // summary is cleared on unmount.
  const loadGeneration = useEvtxStore((s) => s.loadGeneration);
  const loadedChannels = useEvtxStore((s) => s.loadedChannels);
  const loadedChannelCount = useMemo(
    () => loadedChannelCountFor({ sourceMode, loadedChannels, records }),
    [sourceMode, loadedChannels, records],
  );
  const textLogSourceCount = useMemo(
    () => countTextLogSources(scopedLogEntries, records),
    [scopedLogEntries, records],
  );
  const readState = useMemo(
    () => readStateFor({ sourceMode, loadedChannelCount: loadedChannels.size, records }),
    [sourceMode, loadedChannels, records],
  );
  useEffect(() => {
    useEvtxVisibleSummaryStore
      .getState()
      .publish(
        isLoading || readState === "nothing"
          ? null
          : summarizeVisibleRecords(
              visibleRecords,
              {
                records: records.length,
                channels: loadedChannelCount,
                textLogs: textLogSourceCount,
                // Files whose records are all text logs read no event: the event counts are
                // left out of the summary (unknown), and only the text-log count is kept.
                eventsRead: readState === "events",
              },
              loadGeneration,
            ),
      );
  }, [
    isLoading,
    readState,
    visibleRecords,
    records.length,
    loadedChannelCount,
    textLogSourceCount,
    loadGeneration,
  ]);
  useEffect(
    () => () => {
      useEvtxVisibleSummaryStore.getState().publish(null);
      useEvtxCorrelationStatusStore.getState().setAnalysis(null);
    },
    [],
  );
  const channels = useEvtxStore((s) => s.channels);
  const coverageGaps = useEvtxStore((s) => s.coverageGaps);
  const coverageDetails = useEvtxStore((s) => s.coverageDetails);
  const archiveMembers = useEvtxStore((s) => s.archiveMembers);
  const confirmedEmptyFile = useMemo(
    () => sourceMode === "files" && readState !== "events" && hasConfirmedEmptyEventFile(channels, coverageDetails),
    [sourceMode, readState, channels, coverageDetails],
  );
  const sourceManifest = useEvtxStore((s) => s.sourceManifest);
  const tailCoverageGaps = useEvtxStore((s) => s.tailCoverageGaps);
  const diagnosisCoverageGaps = useMemo(
    () =>
      mergeDiagnosisCoverageGaps(
        coverageDetails,
        sourceManifest?.coverage ?? [],
        coverageGaps,
        tailCoverageGaps,
      ),
    [coverageDetails, sourceManifest, coverageGaps, tailCoverageGaps],
  );

  const [analysisAttempt, setAnalysisAttempt] = useState(0);
  const [analysisError, setAnalysisError] = useState<string | null>(null);
  const diagnosisError = analysisError === null ? null : `Operational diagnosis could not be built: ${analysisError}`;
  const [analysis, setAnalysis] = useState<{
    snapshot: EventLogAnalysisSnapshot;
    diagnosis: DiagnosisSummary;
    coverageInput: readonly string[];
    status: EventLogAnalysisSessionStatus;
    page: EventLogAnalysisTimelinePage;
  } | null>(null);
  const analysisStatus = analysis?.status ?? null;
  const initialTimelinePage = analysis?.page ?? null;
  const [timelinePending, setTimelinePending] = useState(false);
  const timelineError = analysisError === null ? null : `Unified timeline could not be built: ${analysisError}`;
  const analysisPumpRef = useRef<EventLogAnalysisPump>({
    mounted: false,
    revision: 0,
    running: false,
    pending: null,
    timer: null,
    publishedSessionId: null,
  });

  const activeView = useEvtxLayoutStore((s) => s.activeView);
  const [groupedRecords, setGroupedRecords] = useState<readonly EvtxRecord[]>([]);
  const sameInputs = analysis !== null && !isLoading && !logStoreLoading &&
    analysis.snapshot.records === analysisRecords && analysis.snapshot.entries === analysisEntries &&
    analysis.snapshot.coverageGaps === diagnosisCoverageGaps && analysis.snapshot.logsScoped === logsScoped;
  const groupedAnalysis = activeView === "grouped" && sameInputs ? analysis : null;
  const currentAnalysis = sameInputs && !timelinePending ? analysis : null;
  // A page from this session can disprove a record link even if its input counts are inconsistent.
  const firstPageClaims = useMemo(() => {
    if (!currentAnalysis) return null;
    const { status, page, snapshot } = currentAnalysis;
    if (!matchesCorrelationPage(status, page)) return null;
    const timelinePositions: TimelinePositions = { ordinals: new Map(), events: new Map() };
    const aliasFor = createEventAliasVeto(snapshot.records);
    const { ordinals: firstPageDisputes, fields } = repeatedTimelineClaims(
      page.items, aliasFor, page.offset, timelinePositions, page.unplacedPreview,
    );
    const owners = new Map<number, OrdinalOwner>();
    const timedLogPositions: TimedLogPositions = new Map();
    const { observedProcessIds } = conflictingOriginIds(
      page.items, page.unplacedPreview, [], undefined, firstPageDisputes, owners, snapshot.records,
      timedLogPositions,
    );
    return { firstPageDisputes, fields, observedProcessIds, owners, timedLogPositions, timelinePositions, aliasFor };
  }, [currentAnalysis]);
  const linkAnalysis = useMemo(() => {
    if (!currentAnalysis || !firstPageClaims) return null;
    const { status, page, snapshot } = currentAnalysis;
    if (status.totalItems + status.totalUnplaced !== snapshot.records.length + snapshot.entries.length) return null;
    // Standalone log entries have their own positions outside the submitted record array.
    const outsideRecords = (ordinal: number | undefined) =>
      ordinal !== undefined && snapshot.records[ordinal] === undefined;
    if (page.items.some((row) => outsideRecords(recordOrdinal(row))) ||
      page.unplacedPreview.some((row) => outsideRecords(recordOrdinal(row)))) return null;
    // A matching total can still substitute a Windows event for a text log.
    // Any remaining Windows events must fit the unseen part of the unplaced list.
    const visibleCount = countWindowsEvents(snapshot.records, sourceMode);
    const previewEvents = page.unplacedPreview.filter(({ origin }) => origin.kind === "event").length;
    const unseen = visibleCount - status.eventItems - previewEvents;
    if (unseen < 0 || unseen > status.totalUnplaced - page.unplacedPreview.length) return null;
    return { ...currentAnalysis, visibleCount, observedProcessIds: firstPageClaims.observedProcessIds };
  }, [currentAnalysis, firstPageClaims, sourceMode]);
  const reportChannels = useMemo(() => {
    if (isLoading || sourceMode === null) return [];
    // A stopped read can retain rows without marking their channel as loaded.
    return sourceMode === "live"
      ? retainedTailChannels({ loadedChannels, records })
      : channels.map(({ name }) => name);
  }, [isLoading, sourceMode, loadedChannels, records, channels]);
  const renderReport = useMemo(() => {
    if (!linkAnalysis || sourceMode === null) return undefined;
    const { snapshot, status } = linkAnalysis;
    const scope = eventLogReportScope(
      sourceMode === "live" && remoteMachine !== null ? "remote" : sourceMode,
      visibleInput,
      reportChannels,
    );
    if (!scope) return undefined;
    // A refused open advances the generation but leaves the published session intact.
    const checkCurrent = () => {
      if (analysisPumpRef.current.publishedSessionId !== status.sessionId ||
        useEvtxStore.getState().loadGeneration !== loadGeneration) {
        throw new Error("Analysis changed while preparing the report");
      }
    };
    return async (signal?: AbortSignal) => {
      checkCurrent();
      // Archived text rows occupy positions in the submitted input, even when skipped here.
      const inputOrdinals: number[] = [];
      snapshot.records.forEach((row, index) => {
        if (isWindowsEvent(row)) inputOrdinals.push(index);
      });
      const markdown = await renderEventLogAnalysisReport({
        sessionId: status.sessionId, revision: status.revision, totalEdges: status.totalEdges,
        inputOrdinals, scope, coverageGaps: snapshot.coverageGaps,
      }, signal);
      checkCurrent();
      return markdown;
    };
  }, [linkAnalysis, sourceMode, remoteMachine, loadGeneration, visibleInput, reportChannels]);
  const showTableLinks = activeView === "table" && columnOrder.includes("links") && Boolean(linkAnalysis?.visibleCount);
  const visibleRailTab = useEvtxLayoutStore((s) => s.panels.insights ? s.railTab : null);
  const panels = useEvtxLayoutStore((s) => s.panels);
  const dockCollapsed = useEvtxLayoutStore((s) => s.dockCollapsed);
  const dockSelectionId = useEvtxStore((s) => panels.dock && !dockCollapsed ? s.selectedRecordId : null);
  const dockRecord = useMemo(
    () => findRecordById(linkAnalysis?.snapshot.records ?? NO_EVENTS, dockSelectionId),
    [linkAnalysis, dockSelectionId],
  );
  const [detailStatus, setDetailStatus] = useState<EventLogAnalysisSessionStatus | null>(null);
  const requestDetailLinks = useCallback((selectedId: string, peers: ReadonlySet<string>) => {
    if (!linkAnalysis) return;
    const { status, page } = linkAnalysis;
    if (page.edgesPreview.length === status.totalEdges && !page.edgesPreview.some(({ fromId, toId }) =>
      toId !== null && ((fromId === selectedId && peers.has(toId)) || (toId === selectedId && peers.has(fromId))),
    )) return;
    setDetailStatus(status);
    return () => setDetailStatus(null);
  }, [linkAnalysis]);
  const needItems = activeView === "correlation" || showTableLinks || visibleRailTab === "chains" ||
    (visibleRailTab === "details" && detailStatus === linkAnalysis?.status) ||
    (dockRecord !== null && submittedEventTime(dockRecord) !== null);
  const needsCorrelation = needItems || (visibleRailTab === "insights" && linkAnalysis !== null &&
    linkAnalysis.status.totalEdges > 0);
  const needsScope = needsCorrelation || visibleRailTab === "details";
  const linkScope = useMemo(() => {
    if (!needsScope || !linkAnalysis) return null;
    const { snapshot, visibleCount } = linkAnalysis;
    const loadedCount = records.length === snapshot.records.length ? visibleCount : countWindowsEvents(records, sourceMode);
    const loadedTextCount = records.length - loadedCount;
    const visibleTextCount = snapshot.records.length - visibleCount;
    let archivedTextScoped = false;
    let textLogsTimeClipped = openLogsTimeClipped;
    if (sourceMode === "files" && loadedTextCount > visibleTextCount) {
      // The histogram's records include every filter except the time brush.
      const eligibleTextCount = contextRecords.length === records.length ? loadedTextCount
        : contextRecords.length === snapshot.records.length ? visibleTextCount
        : contextRecords.length - countWindowsEvents(contextRecords, sourceMode);
      archivedTextScoped = loadedTextCount > eligibleTextCount;
      textLogsTimeClipped ||= eligibleTextCount > visibleTextCount;
    }
    return {
      visibleCount, visibleTextCount, loadedCount, textLogCount: snapshot.entries.length,
      ...(archivedTextScoped ? { archivedTextScoped: true as const } : {}),
      ...(snapshot.logsScoped ? { textLogsScoped: true as const } : {}),
      ...(openLogsSourceClipped ? { openLogsSourceClipped: true as const } : {}),
      ...(textLogsTimeClipped ? { textLogsTimeClipped: true as const } : {}),
    };
  }, [linkAnalysis, records, needsScope, sourceMode, contextRecords, openLogsSourceClipped, openLogsTimeClipped]);
  const correlationPending = timelinePending || isLoading || logStoreLoading || (analysis !== null && !currentAnalysis);
  const correlationError = analysisError ?? (currentAnalysis && !linkAnalysis
    ? "The analysis reply does not match this session or its inputs." : null);
  const buildFailure = useMemo(() => correlationError === null ? null : {
    error: correlationError,
    retry: () => {
      setAnalysisError(null);
      setTimelinePending(true);
      setAnalysisAttempt((attempt) => attempt + 1);
    },
  }, [correlationError]);
  const linkData = useEvtxCorrelation({
    enabled: needsCorrelation, needItems, allowEdgePaging: needItems, scope: linkScope, pending: correlationPending,
    buildFailure: correlationPending ? null : buildFailure,
    status: linkAnalysis?.status ?? null, initialPage: linkAnalysis?.page ?? null,
    inputRecords: linkAnalysis?.snapshot.records,
    owners: linkAnalysis ? firstPageClaims?.owners : undefined,
    timedLogPositions: linkAnalysis ? firstPageClaims?.timedLogPositions : undefined,
  });
  const unplacedLine = useMemo(() => {
    if (!linkAnalysis) return null;
    return unplacedCardLine({
      items: linkAnalysis.page.unplacedPreview,
      total: linkAnalysis.status.totalUnplaced,
    });
  }, [linkAnalysis]);
  const [pageDisputes, setPageDisputes] = useState<{
    status: EventLogAnalysisSessionStatus;
    ordinals: ReadonlySet<number>;
    originIds: ReadonlySet<string>;
    processIds: ReadonlyMap<number, number>;
  }>();
  const { rememberLinkConflicts } = linkData;
  useEffect(() => {
    if (firstPageClaims?.fields.size) rememberLinkConflicts?.(new Set(), firstPageClaims.fields);
  }, [firstPageClaims, rememberLinkConflicts]);
  const observeTimelinePage = useCallback((page: EventLogAnalysisTimelinePage | LoadedCorrelationWindow) => {
    if (!currentAnalysis) return;
    const { snapshot, status } = currentAnalysis;
    // Window rows can disprove placement. Their positive identity claims stay with the link verifier.
    const windowOnly = "windowItems" in page;
    const { ordinals: claims, originIds: repeatedIds, fields } = repeatedTimelineClaims(
      page.items, firstPageClaims?.aliasFor, windowOnly ? null : page.offset, firstPageClaims?.timelinePositions,
    );
    // A discarded wider prefix can place a centered record at a different instant.
    if (windowOnly && page.offCenterRecordOrdinals) {
      for (const ordinal of page.offCenterRecordOrdinals) {
        const record = snapshot.records[ordinal];
        if (record && submittedEventTime(record) === page.centerMs) claims.add(ordinal);
      }
    }
    const { disputedIds: claimants, observedProcessIds } = conflictingOriginIds(
      page.items, [], [], undefined, claims,
      windowOnly ? new Map(firstPageClaims?.owners) : firstPageClaims?.owners, snapshot.records,
      windowOnly ? new Map(firstPageClaims?.timedLogPositions) : firstPageClaims?.timedLogPositions,
    );
    if (status.totalEdges > 0 && rememberLinkConflicts) {
      const ids = new Set<string>();
      const verified = new Set<TimelineItem>();
      for (const item of page.items) {
        const { origin } = item;
        if (origin.kind !== "event") continue;
        // Positioned window claims belong to the window verifier. Unbound flags still veto their stable ID.
        if (windowOnly && origin.inputOrdinal !== undefined) continue;
        if (origin.identityConflicts?.length) {
          ids.add(origin.stableId);
          continue;
        }
        const ordinal = origin.inputOrdinal;
        if (ordinal === undefined || claims.has(ordinal) || firstPageClaims?.firstPageDisputes.has(ordinal)) continue;
        const record = snapshot.records[ordinal];
        if (!record || submittedEventTime(record) !== item.timestampMs ||
          soleRecordForOrigin(origin, buildOriginIndex([record], snapshot.records)) !== record) continue;
        rememberSubmittedConflicts(fields, ordinal, record, origin);
        verified.add(item);
      }
      if (!windowOnly) rememberLinkConflicts(ids, fields, verified);
      else if (ids.size || fields.size) rememberLinkConflicts(ids, fields);
    }
    for (const id of repeatedIds) claimants.add(id);
    const processIds = windowOnly ? new Map<number, number>() : observedProcessIds;
    if (!claims.size && !claimants.size && !processIds.size) return;
    setPageDisputes((prior) => {
      if (prior?.status !== status) return { status, ordinals: claims, originIds: claimants, processIds };
      const ordinals = addPageClaims(prior.ordinals, claims);
      const originIds = addPageClaims(prior.originIds, claimants);
      if (ordinals === prior.ordinals && originIds === prior.originIds && !processIds.size) return prior;
      return { status, ordinals, originIds,
        processIds: processIds.size ? new Map([...prior.processIds, ...processIds]) : prior.processIds };
    });
  }, [currentAnalysis, firstPageClaims, rememberLinkConflicts]);
  const detailLinkDemand = useMemo(() => linkAnalysis && ({
    request: requestDetailLinks, observeWindow: observeTimelinePage, key: sessionKeyOf(linkAnalysis.status),
    submitted: linkAnalysis.snapshot.records, preview: linkAnalysis.page.items, scope: linkScope,
    edgePreview: linkAnalysis.page.edgesPreview.length === linkAnalysis.status.totalEdges
      ? linkAnalysis.page.edgesPreview : undefined,
  }), [linkAnalysis, linkScope, requestDetailLinks, observeTimelinePage]);
  const currentPageDisputes = pageDisputes?.status === currentAnalysis?.status ? pageDisputes : undefined;
  const currentPageOrdinals = currentPageDisputes?.ordinals;
  const currentPageProcessIds = currentPageDisputes?.processIds;
  const { disputedOrdinals, observedProcessIds } = useMemo(() => {
    const disputedOrdinals = new Set(firstPageClaims?.firstPageDisputes);
    for (const ordinal of currentPageOrdinals ?? []) disputedOrdinals.add(ordinal);
    if (!linkAnalysis) return { disputedOrdinals, observedProcessIds: undefined };
    for (const ordinal of linkData.currentDisputedOrdinals ?? []) disputedOrdinals.add(ordinal);
    const observed = linkData.currentObservedProcessIds;
    if (!observed?.size && !currentPageProcessIds?.size) {
      return { disputedOrdinals, observedProcessIds: linkAnalysis.observedProcessIds };
    }
    const merged = new Map(linkAnalysis.observedProcessIds);
    for (const source of [currentPageProcessIds, observed]) {
      if (!source) continue;
      for (const [ordinal, pid] of source) {
        const known = merged.get(ordinal);
        if (known === undefined) merged.set(ordinal, pid);
        else if (known !== pid) disputedOrdinals.add(ordinal);
      }
    }
    return { disputedOrdinals, observedProcessIds: merged };
  }, [linkAnalysis, firstPageClaims, linkData.currentDisputedOrdinals, linkData.currentObservedProcessIds,
    currentPageOrdinals, currentPageProcessIds]);
  const linksAreCurrent = linkAnalysis !== null && !linkData.updating &&
    linkData.builtFor === sessionKeyOf(linkAnalysis.status) &&
    linkData.inputRecords === linkAnalysis.snapshot.records;
  const unplacedList = useMemo(() => {
    const list = linkData.unplacedList;
    if (!linksAreCurrent || !list || !currentPageOrdinals?.size) return list;
    const disputedRows = new Set(list.disputedRows);
    for (const row of list.items) {
      if (row.origin.kind === "log" && row.logInput?.kind === "record" &&
          currentPageOrdinals.has(row.logInput.ordinal)) {
        disputedRows.add(row);
      }
    }
    if (disputedRows.size === (list.disputedRows?.size ?? 0)) return list;
    return { ...list, disputedRows };
  }, [linksAreCurrent, linkData.unplacedList, currentPageOrdinals]);
  const origins = useMemo(() => {
    if (!linksAreCurrent || !currentPageDisputes?.ordinals.size || !linkData.origins) return linkData.origins;
    const next = new Map(linkData.origins);
    withholdDisputedOrigins(next, linkData.inputRecords, currentPageDisputes.ordinals, currentPageDisputes.originIds);
    return next;
  }, [linksAreCurrent, currentPageDisputes, linkData.origins, linkData.inputRecords]);
  const correlationData = useMemo(() => {
    if (!linksAreCurrent || (!currentPageDisputes && !disputedOrdinals.size && !observedProcessIds?.size)) return linkData;
    const ids = currentPageDisputes?.originIds;
    const duplicateOriginIds = ids?.size
      ? addPageClaims(linkData.duplicateOriginIds ?? new Set<string>(), ids)
      : linkData.duplicateOriginIds;
    return { ...linkData, unplacedList, origins, currentDisputedOrdinals: disputedOrdinals,
      currentObservedProcessIds: observedProcessIds, duplicateOriginIds };
  }, [linksAreCurrent, currentPageDisputes, disputedOrdinals, observedProcessIds, linkData, unplacedList, origins]);
  const railChains = needsCorrelation
    ? railChainsFor(correlationData, linksAreCurrent && !correlationPending, {
        missing: readState !== "events" || loadError !== null || diagnosisCoverageGaps.length > 0,
        filtered: analysisRecords.length < records.length || sourceScoped || timeRange !== null,
      }, unplacedLine)
    : null;
  const tableLinks = useMemo(() => {
    if (!showTableLinks || !linksAreCurrent || linkData.stage !== "ready" || !linkData.hasItems) return undefined;
    return linkCountsByRecord(linkData.linkPartners, origins, buildOriginIndex(records, linkData.inputRecords), {
      records, edgeInputComplete: linkData.edges.complete, scanComplete: linkData.scan.state === "complete",
      gaps: linkData.gaps,
    });
  }, [linksAreCurrent, linkData, origins, showTableLinks, records]);
  const [links, setLinks] = useState<{
    status: EventLogAnalysisSessionStatus;
    pairs: readonly GroupedPair[];
  }>();
  useEffect(() => {
    if (!groupedAnalysis || groupedAnalysis !== currentAnalysis || links?.status === groupedAnalysis.status) return;
    const { snapshot, status, page } = groupedAnalysis;
    let cancelled = false;
    void loadGroupedPairs(snapshot.records, status, page, () => cancelled, observeTimelinePage)
      .then((pairs) => {
        if (!cancelled && pairs) setLinks({ status, pairs });
      })
      .catch(() => {
        // A failed continuation leaves the link index unknown. Never publish a prefix.
      });
    return () => { cancelled = true; };
  }, [groupedAnalysis, currentAnalysis, links?.status, observeTimelinePage]);
  const linkedRecords = useMemo(() => {
    if (!groupedAnalysis || links?.status !== groupedAnalysis.status) return undefined;
    return groupedLinkedRecords(links.pairs, groupedAnalysis.snapshot.records, disputedOrdinals,
      currentPageDisputes?.originIds, linkData.currentLinkDisputes);
  }, [groupedAnalysis, links, disputedOrdinals, currentPageDisputes?.originIds, linkData.currentLinkDisputes]);
  const railWidth = useEvtxLayoutStore((s) => s.railWidth);
  const dockHeight = useEvtxLayoutStore((s) => s.dockHeight);
  const setRailWidth = useEvtxLayoutStore((s) => s.setRailWidth);
  // The rail is capped to a share of the body row (see its style), so the handle reports and
  // steps from the width actually rendered and its maximum never exceeds the cap.
  const { ref: railRef, ...railMeasure } = useRowCappedSize(1, railWidth);
  const railRange = effectiveResizeRange(railWidth, MIN_RAIL_WIDTH, MAX_RAIL_WIDTH, railMeasure);

  const setDockHeight = useEvtxLayoutStore((s) => s.setDockHeight);

  useEffect(() => {
    const pump = analysisPumpRef.current;
    pump.mounted = true;
    return () => {
      pump.mounted = false;
      pump.revision += 1;
      pump.pending = null;
      if (pump.timer !== null) window.clearTimeout(pump.timer);
      pump.timer = null;
      if (pump.publishedSessionId !== null) {
        void closeEventLogAnalysisSession(pump.publishedSessionId).catch(
          () => undefined,
        );
        pump.publishedSessionId = null;
      }
    };
  }, []);

  useEffect(() => {
    const pump = analysisPumpRef.current;
    const revision = pump.revision + 1;
    pump.revision = revision;
    pump.pending = null;
    if (pump.timer !== null) window.clearTimeout(pump.timer);
    pump.timer = null;
    if (pump.publishedSessionId !== null) {
      void closeEventLogAnalysisSession(pump.publishedSessionId).catch(
        () => undefined,
      );
      pump.publishedSessionId = null;
    }

    setAnalysisError(null);
    setAnalysis(null);
    setPageDisputes(undefined);
    setLinks(undefined);
    // Chain counts come from the analysis session just discarded. Phase 10 publishes the next
    // ones through evtx-status-summary once it has built the chain model; until the new session
    // is named below, the store holds none.
    useEvtxCorrelationStatusStore.getState().setAnalysis(null);

    if (isLoading || logStoreLoading) {
      setTimelinePending(true);
      return;
    }

    if (
      analysisRecords.length === 0 &&
      analysisEntries.length === 0 &&
      diagnosisCoverageGaps.length === 0
    ) {
      setTimelinePending(false);
      return;
    }

    setTimelinePending(true);
    pump.pending = {
      revision,
      generation: useEvtxStore.getState().loadGeneration,
      readyAt: Date.now() + DIAGNOSIS_DEBOUNCE_MS,
      records: analysisRecords,
      entries: analysisEntries,
      coverageGaps: diagnosisCoverageGaps,
      logsScoped,
    };

    function schedule(): void {
      if (
        !pump.mounted ||
        pump.running ||
        pump.pending === null ||
        pump.timer !== null
      ) {
        return;
      }
      const delay = Math.max(pump.pending.readyAt - Date.now(), 0);
      pump.timer = window.setTimeout(run, delay);
    }

    function run(): void {
      pump.timer = null;
      if (!pump.mounted || pump.running || pump.pending === null) return;
      const snapshot = pump.pending;
      pump.pending = null;
      pump.running = true;
      void buildEventLogAnalysisSession({
        records: snapshot.records,
        entries: snapshot.entries,
        coverageGaps: snapshot.coverageGaps,
        cancelled: () =>
          !pump.mounted || pump.revision !== snapshot.revision,
      })
        .then((result) => {
          if (!pump.mounted || pump.revision !== snapshot.revision) {
            void closeEventLogAnalysisSession(result.status.sessionId).catch(
              () => undefined,
            );
            return;
          }
          pump.publishedSessionId = result.status.sessionId;
          useEvtxCorrelationStatusStore.getState().setAnalysis({
            generation: snapshot.generation,
            sessionId: result.status.sessionId,
            revision: result.status.revision,
          });
          setAnalysis({
            snapshot,
            diagnosis: result.diagnosis,
            coverageInput: coverageInputKeys(projectDiagnosisCoverageGaps(snapshot.coverageGaps).retainedOriginals),
            status: result.status,
            page: result.initialPage,
          });
          setTimelinePending(false);
        })
        .catch((error: unknown) => {
          if (
            !pump.mounted ||
            pump.revision !== snapshot.revision ||
            error instanceof EventLogAnalysisCancelled
          ) {
            return;
          }
          const message =
            error instanceof Error ? error.message : String(error);
          setTimelinePending(false);
          setAnalysisError(message);
        })
        .finally(() => {
          pump.running = false;
          schedule();
        });
    }

    schedule();
  }, [
    analysisAttempt,
    analysisRecords,
    diagnosisCoverageGaps,
    analysisEntries,
    logsScoped,
    isLoading,
    logStoreLoading,
  ]);

  const loadTimelinePage = useCallback(
    async (offset: number, limit: number) => {
      if (analysisStatus === null) {
        throw new Error("The event-log analysis session is not ready.");
      }
      const page = await queryEventLogAnalysisTimeline(
        analysisStatus.sessionId,
        offset,
        limit,
      );
      if (page.revision !== analysisStatus.revision) {
        throw new Error("The event-log analysis session changed while paging.");
      }
      return page;
    },
    [analysisStatus],
  );

  // The full-screen spinner is for a source's first load only: until a load has completed for the
  // current source. A later refresh (a live level or Event ID change empties the records and
  // reloads the loaded channels) keeps the view bar, filter row, chip row, channel pane and rail
  // mounted, so the control that was just used keeps its focus, an open popover stays open, and the
  // filter row shows its own busy state. That holds when the first load found nothing, which is
  // when the operator is most likely to widen a filter. The store records which source a completed
  // load belonged to, in the same tick the load ends, so a replayed change that starts reading
  // straight away cannot be rendered before it is known that the first load finished.
  const sourcePaths = useEvtxStore((s) => s.sourcePaths);
  const completedSourceKey = useEvtxStore((s) => s.completedSourceKey);
  const sourceKey = sourceKeyOf({ sourceMode, remoteMachine, sourcePaths });
  const firstLoadDone = sourceKey !== null && completedSourceKey === sourceKey;

  const hasData =
    scopedLogEntries.length > 0 ||
    (sourceMode !== null &&
      (records.length > 0 ||
        channels.length > 0 ||
        archiveMembers.length > 0 ||
        coverageGaps.length > 0 ||
        diagnosisCoverageGaps.length > 0));

  // Today's stack: the unified timeline and the record grid. The diagnosis and the record details
  // live in the rail; Phases 10 and 11 move the unified timeline; Phase 7 restyles the grid.
  const renderTableView = () => (
    <>
      <div
        style={{
          // Share the space left by the toolbar, notices and details with the record grid.
          flex: "1 1 0",
          minHeight: 0,
          maxHeight: "320px",
          overflowY: "auto",
          overflowX: "hidden",
        }}
      >
        <UnifiedTimelineView
          key={
            analysisStatus === null
              ? "pending"
              : `${analysisStatus.sessionId}:${analysisStatus.revision}`
          }
          status={analysisStatus}
          initialPage={initialTimelinePage}
          disputedArchiveOrdinals={disputedOrdinals}
          onValidatedPage={observeTimelinePage}
          loadPage={loadTimelinePage}
          inputRecords={currentAnalysis?.snapshot.records}
          inputEntries={currentAnalysis?.snapshot.entries}
          pending={timelinePending}
        />
      </div>
      <div style={{ flex: "2 1 0", minHeight: 0, overflow: "hidden" }}>
        <EvtxTimeline
          nowEpoch={nowEpoch}
          linkCounts={tableLinks}
          selectionRecords={activeView === "timeline" ? contextRecords : undefined}
        />
      </div>
    </>
  );

  const visualTokens = useEvtxVisualTokens();
  const logListFontSize = useUiStore((s) => s.logListFontSize);
  const chartMetrics = useMemo(() => getLogListMetrics(logListFontSize), [logListFontSize]);

  // Keep the same floor across tabs. The Table grid gets two thirds of the view and
  // needs its header and five rows, with the remaining third for the timeline.
  const viewMinHeight = panels.dock
    ? Math.ceil((chartMetrics.headerLineHeight + 2 + 5 * chartMetrics.rowHeight) * 1.5)
    : 0;
  const [mainColumn, setMainColumn] = useState<HTMLDivElement | null>(null);
  const [dockMax, setDockMax] = useState(() => maxDockHeightFor(window.innerHeight));
  const measureDock = useCallback(() => {
    if (!mainColumn) return;
    const viewportMax = maxDockHeightFor(window.innerHeight);
    const height = viewMinHeight > 0 ? mainColumn.clientHeight : 0;
    setDockMax(height > 0
      ? Math.max(MIN_DOCK_HEIGHT, Math.min(viewportMax, height - viewMinHeight))
      : viewportMax);
  }, [mainColumn, viewMinHeight]);
  useLayoutEffect(() => {
    // A notice can change the available height without resizing the viewport.
    if (typeof ResizeObserver === "undefined") measureDock();
  });
  useLayoutEffect(() => {
    if (!mainColumn) return;
    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(measureDock);
    if (observer) {
      measureDock();
      observer.observe(mainColumn);
    }
    window.addEventListener("resize", measureDock);
    return () => {
      window.removeEventListener("resize", measureDock);
      observer?.disconnect();
    };
  }, [mainColumn, measureDock]);
  const effectiveDockHeight = Math.min(Math.max(dockHeight, MIN_DOCK_HEIGHT), dockMax);

  const chartChannelOrder = useMemo(() => {
    if (activeView !== "charts") return [];
    const names = channels.map((channel) => channel.name);
    const textLogs = textLogChannelNames(records, { channels: names, archiveMembers });
    return orderChannelNames(names.filter((name) => !textLogs.has(name)));
  }, [activeView, channels, records, archiveMembers]);
  const chartHideRules = useMemo(() => [quickFilter], [quickFilter]);
  const chartComparison = useEvtxChartComparison(activeView === "charts", nowEpoch);
  const [showCharts, setShowCharts] = useState(false);
  useEffect(() => {
    // Commit the status before the cold import can suspend. Later visits can render immediately.
    if (activeView === "charts" && readState === "events" && !showCharts) {
      startTransition(() => setShowCharts(true));
    }
  }, [activeView, readState, showCharts]);
  const chartsViewChains = useMemo(() => {
    if (activeView !== "charts" || isLoading || logStoreLoading || timelinePending || timelineError !== null ||
        analysisStatus === null || initialTimelinePage === null ||
        initialTimelinePage.sessionId !== analysisStatus.sessionId ||
        initialTimelinePage.revision !== analysisStatus.revision) return null;
    return buildCorrelationChains({
      items: initialTimelinePage.items,
      timelineEdges: initialTimelinePage.edgesPreview,
      totalTimelineEdges: initialTimelinePage.totalEdges,
      findings: [],
    });
  }, [activeView, isLoading, logStoreLoading, timelinePending, timelineError, analysisStatus, initialTimelinePage]);
  const renderChartsView = () => readState !== "events" ? (
    <div
      role="status"
      style={{ padding: 24, fontSize: chartMetrics.fontSize, color: tokens.colorNeutralForeground3 }}
    >
      {isLoading
        ? "Loading events..."
        : readState === "textLogsOnly"
          ? "No Windows events were read. Only text logs were loaded."
          : sourceMode === "live" && records.length > 0
            ? "Event counts are unknown. The read was incomplete. View partial results in Table."
            : "Event counts are unknown. No Windows event data is available."}
    </div>
  ) : !showCharts ? (
    <LoadingView />
  ) : (
    <EvtxChartsView
      key={loadGeneration}
      records={isLoading ? NO_EVENTS : visibleRecords}
      chains={chartsViewChains}
      hideRules={chartHideRules}
      channelOrder={chartChannelOrder}
      timeZoneMode={timeZoneMode}
      loadedChannelCount={loadedChannelCount}
      textLogCount={textLogSourceCount}
      loading={isLoading}
      windowLabel={chartWindowLabel(timeWindow)}
      comparison={chartComparison}
      metrics={chartMetrics}
      visualTokens={visualTokens}
    />
  );

  const views: Record<EvtxViewId, EvtxViewEntry> = {
    table: { keepAlive: true, render: renderTableView },
    grouped: {
      keepAlive: false,
      render: () => (
        <EvtxGroupedView
          key={sourceKey}
          records={visibleRecords}
          nowEpoch={nowEpoch}
          linkedRecords={linkedRecords}
          onNavigationChange={setGroupedRecords}
        />
      ),
    },
    // The context, like the histogram: the events the filters leave without the time range, so a
    // brush on the lanes never empties or rescales the lanes it was drawn on.
    timeline: {
      keepAlive: false,
      render: () => <EvtxSwimlaneView records={contextRecords} loading={isLoading} />,
    },
    charts: { keepAlive: false, render: renderChartsView },
    correlation: {
      keepAlive: false,
      render: () => (
        <EvtxCorrelationView messageSource={linkAnalysis && linksAreCurrent && linkData.builtFor ? {
          key: linkData.builtFor,
          records: linkAnalysis.snapshot.records,
          entries: linkAnalysis.snapshot.entries,
        } : undefined} />
      ),
    },
  };

  // The one polite live region for newly reported gaps, whichever surface shows them. It is the
  // first child of every branch below, so it stays mounted through the picker and the spinner and
  // is already in place when a load's first gaps arrive.
  const announcer = <EvtxCoverageBanner variant="announcer" />;

  if (!hasData && !isLoading) {
    return (
      <>
        {announcer}
        <SourcePicker />
      </>
    );
  }

  const loadErrorAlert = (loadError || clearError) && (
    <div
      role="alert"
      style={{
        color: tokens.colorPaletteRedForeground1,
        padding: "4px 12px",
      }}
    >
      {loadError}
      {clearError && <div>{clearError.channel}: {clearError.message}</div>}
    </div>
  );

  if (isLoading && records.length === 0 && !firstLoadDone) {
    return (
      <>
        {announcer}
        <div style={{ flex: 1, display: "flex", flexDirection: "column" }}>
          {loadErrorAlert}
          <div
            style={{
              flex: 1,
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              justifyContent: "center",
              gap: tokens.spacingVerticalS,
            }}
          >
            <Spinner label="Loading event logs..." />
            {sourceMode === "live" && channels.length > 0 && (
              <Button size="small" appearance="primary" onClick={() => void cancelActiveLoad()}>
                Stop load
              </Button>
            )}
          </div>
        </div>
      </>
    );
  }

  const workspace = (
    <div
      style={{
        flex: 1,
        display: "flex",
        flexDirection: "column",
        overflow: "hidden",
      }}
    >
      {loadErrorAlert}
      {diagnosisError && (
        <div
          role="alert"
          style={{
            color: tokens.colorPaletteRedForeground1,
            padding: "4px 12px",
          }}
        >
          {diagnosisError}
        </div>
      )}
      {isLoading && <ProgressBar style={{ width: "100%", flexShrink: 0 }} />}
      <EvtxViewStrip />
      <EvtxViewBar nowEpoch={nowEpoch} renderReport={renderReport} />
      <EvtxFilterBar nowEpoch={nowEpoch} />
      <EvtxFilterChips
        visibleCount={visibleRecords.length}
        loadedCount={records.length}
        untimedHiddenCount={untimedHiddenCount}
        untimedLogCount={logStoreLoading ? 0 : untimedLogCount}
      />
      {/* Spec 5.1 order: chip row, histogram, body. It charts the context, not the brushed set. */}
      {(isLoading || readState === "events" || confirmedEmptyFile) && (
        <EvtxHistogram records={isLoading || confirmedEmptyFile ? NO_EVENTS : contextRecords} loading={isLoading} />
      )}
      {/* The gaps no other surface shows (evtx-coverage-claims.tsx): the rail claims what its
          coverage note and its coverage disclosure render, while they are on screen. */}
      <EvtxCoverageBanner />

      {timelineError && (
        <div
          role="alert"
          style={{
            color: tokens.colorPaletteRedForeground1,
            padding: "4px 12px",
          }}
        >
          {timelineError}
        </div>
      )}

      <div
        style={{
          flex: 1,
          display: "flex",
          overflow: "hidden",
        }}
      >
        {/* Hidden, not unmounted: the picker keeps its search text, expanded nodes and width. */}
        {channels.length > 0 && (
          <div
            data-evtx-region="channels"
            // The body row's flex child, so this percentage resolves against the row. The pane
            // inside shrinks to fit (a cap on the pane itself would be relative to this
            // shrink-to-fit wrapper, i.e. to itself).
            style={{
              display: panels.channels ? "flex" : "none",
              flexShrink: 0,
              minWidth: 0,
              maxWidth: "40%",
            }}
          >
            <ChannelPicker />
          </div>
        )}

        <div
          ref={setMainColumn}
          data-evtx-region="main"
          style={{
            flex: 1,
            minWidth: 0,
            display: "flex",
            flexDirection: "column",
            overflowX: "hidden",
            overflowY: panels.dock ? "auto" : "hidden",
            backgroundColor: tokens.colorNeutralBackground1,
          }}
        >
          <EvtxViewHost views={views} activeView={activeView} minHeight={viewMinHeight} />

          <div
            id={EVTX_DOCK_ID}
            data-evtx-region="dock"
            style={{
              display: panels.dock ? "block" : "none",
              position: "relative",
              height: dockCollapsed ? "auto" : `${effectiveDockHeight}px`,
              flexShrink: 0,
              boxSizing: "border-box",
              borderTop: `1px solid ${tokens.colorNeutralStroke1}`,
              backgroundColor: tokens.colorNeutralBackground2,
            }}
          >
            {!dockCollapsed && (
              <EvtxResizeHandle
                orientation="horizontal"
                edge="start"
                label="Resize correlation dock"
                controls={EVTX_DOCK_ID}
                value={effectiveDockHeight}
                min={MIN_DOCK_HEIGHT}
                max={dockMax}
                direction={-1}
                onChange={(next) => {
                  // A viewport cap must not overwrite the stored preference on an unchanged resize.
                  const proposed = proposeResize(next, {
                    value: effectiveDockHeight,
                    min: MIN_DOCK_HEIGHT,
                    max: dockMax,
                  });
                  if (proposed !== null) setDockHeight(proposed, window.innerHeight);
                }}
              />
            )}
            <div style={{ height: dockCollapsed ? "auto" : "100%", overflow: "auto" }}>
              {panels.dock && (
                <Suspense fallback={null}>
                  <EvtxCorrelationDock
                    nowEpoch={nowEpoch}
                    analysisPending={correlationPending}
                    status={linkAnalysis?.status ?? null}
                    submitted={linkAnalysis?.snapshot.records ?? NO_EVENTS}
                    submittedEntries={linkAnalysis?.snapshot.entries}
                    disputedOrdinals={disputedOrdinals}
                    observedProcessIds={observedProcessIds}
                  />
                </Suspense>
              )}
            </div>
          </div>
        </div>

        {/* Hidden, not unmounted, so the rail's tab and scroll state survive a toggle. */}
        <aside
          id={EVTX_RAIL_ID}
          ref={railRef}
          data-evtx-region="rail"
          aria-label="Insights rail"
          style={{
            display: panels.insights ? "flex" : "none",
            flexDirection: "column",
            position: "relative",
            width: `${railWidth}px`,
            // The aside is a child of the body row, so this resolves against the row.
            minWidth: 0,
            maxWidth: "40%",
            flexShrink: 0,
            boxSizing: "border-box",
            borderLeft: `1px solid ${tokens.colorNeutralStroke2}`,
            backgroundColor: tokens.colorNeutralBackground2,
          }}
        >
          <EvtxResizeHandle
            orientation="vertical"
            edge="start"
            label="Resize insights rail"
            controls={EVTX_RAIL_ID}
            value={railRange.value}
            min={railRange.min}
            max={railRange.max}
            direction={-1}
            onChange={(next) => {
              // Same rule as the channel pane: never overwrite the requested width with a value
              // that leaves the rendered rail unchanged.
              const proposed = proposeResize(next, railRange);
              if (proposed !== null) setRailWidth(proposed);
            }}
          />
          {/* The rail scrolls its own tab bodies under a fixed tablist, so this wrapper does not. */}
          <div style={{ height: "100%", display: "flex", flexDirection: "column", overflow: "hidden" }}>
            <EvtxInsightsRail
              chains={railChains}
              contextStatus={linkAnalysis?.status ?? null}
              unplacedLine={unplacedLine}
              unplacedListUpdating={linkData.updating}
              disputedOrdinals={disputedOrdinals}
              observedProcessIds={observedProcessIds}
              summary={currentAnalysis?.diagnosis ?? null}
              records={currentAnalysis ? currentAnalysis.snapshot.records : analysisRecords}
              navigationRecords={activeView === "grouped" ? groupedRecords : analysisRecords}
              scopeLogCount={analysisEntries.length}
              sourceScoped={sourceScoped}
              pending={correlationPending}
              error={diagnosisError}
              summaryCoverageInput={currentAnalysis?.coverageInput ?? null}
            />
          </div>
        </aside>
      </div>
    </div>
  );

  return (
    <>
      {announcer}
      <CoverageClaimsProvider>
        <EvtxCorrelationProvider value={correlationData}>
          <DetailLinkDemand.Provider value={detailLinkDemand}>{workspace}</DetailLinkDemand.Provider>
        </EvtxCorrelationProvider>
      </CoverageClaimsProvider>
    </>
  );
}
