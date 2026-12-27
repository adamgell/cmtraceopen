import {
  lazy,
  startTransition,
  useCallback,
  useMemo,
  useReducer,
  useRef,
  useState,
  useEffect,
  useLayoutEffect,
  Suspense,
  type ReactNode,
} from "react";
import { Button, ProgressBar, Spinner, tokens } from "@fluentui/react-components";
import {
  closeEventLogAnalysisSession,
  queryEventLogAnalysisTimeline,
  type EventLogAnalysisSessionStatus,
  type EventLogAnalysisTimelinePage,
} from "../../lib/commands";
import { projectDiagnosisCoverageGaps } from "../../lib/diagnosis-coverage-transport";
import { cancelActiveLoad, sourceKeyOf, useEvtxStore } from "./evtx-store";
import { useLogStore } from "../../stores/log-store";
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
import {
  DOCK_MIN_HEIGHT_PX,
  dockHandleBounds,
  tableGridFloorPx,
  timelineStripHeightPx,
  viewMinHeightPx,
} from "./evtx-main-column-layout";
import { EvtxInsightsRail } from "./EvtxInsightsRail";
import { EvtxViewBar } from "./EvtxViewBar";
import { EvtxViewStrip } from "./EvtxViewStrip";
import { EvtxGroupedView } from "./EvtxGroupedView";
import { groupedLinkedRecordIds } from "./evtx-group-links";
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
  isWithinTimeRange,
  selectAnalysisLogEntries,
  selectVisibleRecords,
  type VisibleRecordsInput,
} from "./evtx-filter";
import { clipLogEntriesToTimeRange, scopeLogEntries } from "./unified-timeline";
import { coverageInputKeys, mergeDiagnosisCoverageGaps } from "./evtx-coverage";
import { CoverageClaimsProvider } from "./evtx-coverage-claims";
import { buildCorrelationChains } from "./evtx-correlation-chains";
import { chartWindowLabel } from "./evtx-chart-data";
import { hasConfirmedEmptyEventFile } from "./evtx-channel-stats";
import { orderChannelNames, textLogChannelNames } from "./evtx-channel-order";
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
import type { ScopeDisclosureInput } from "./evtx-correlation-copy";
import { isWindowsEvent } from "./evtx-insights-data";
import { EvtxCorrelationProvider, useEvtxCorrelation } from "./useEvtxCorrelation";
import { EvtxAnalysisSessionProvider } from "./evtx-analysis-session";
import { sessionKeyOf } from "./evtx-correlation-load";

// The view is lazy (spec 11); the hook and the provider above it are not, because the Insights
// card and later the status bar read the same shared data whether or not this view is open.
const EvtxCorrelationView = lazy(() => import("./EvtxCorrelationView"));
// The dock is lazy too (spec 11): its lanes, model and copy stay out of the entry chunk for a user
// who keeps the dock closed. It is mounted only while the dock is shown, so a hidden dock reads
// nothing (R5).
const EvtxCorrelationDock = lazy(() => import("./EvtxCorrelationDock"));

// The chart library stays out of the initial bundle (spec 8.10).
const EvtxChartsView = lazy(() => import("./EvtxChartsView"));

const DIAGNOSIS_DEBOUNCE_MS = 75;

const NO_EVENTS: EvtxRecord[] = [];

const NOT_IMPLEMENTED = "Not implemented in this phase";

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

const EVTX_RAIL_ID = "evtx-insights-rail";
const EVTX_DOCK_ID = "evtx-correlation-dock";

function RegionPlaceholder({ title, loading }: { title: string; loading?: boolean }) {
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
      <strong style={{ color: tokens.colorNeutralForeground2 }}>{title}</strong>
      {loading ? "..." : `: ${NOT_IMPLEMENTED}.`}
    </div>
  );
}

/**
 * The dock as it is rendered: its own box, and the main column's height, both measured. The chosen
 * height is only what the dock asks for; the Table's floor can render it smaller, and the resize
 * handle has to speak for what is there. Null until measured (and where nothing observes layout,
 * as in jsdom), when the chosen height stands in.
 */
function useDockMeasure(
  slot: HTMLElement | null,
  main: HTMLElement | null,
  tableBody: HTMLElement | null,
) {
  const [measure, setMeasure] = useState<{
    renderedHeight: number | null;
    mainHeight: number | null;
    scrollbarHeight: number;
  }>({
    scrollbarHeight: 0,
    renderedHeight: null,
    mainHeight: null,
  });
  useLayoutEffect(() => {
    if (slot === null || main === null) return;
    const read = () => {
      const rendered = slot.getBoundingClientRect().height;
      const mainHeight = main.clientHeight;
      const next = {
        renderedHeight: rendered > 0 ? rendered : null,
        mainHeight: mainHeight > 0 ? mainHeight : null,
        // The borderless row group loses scrollable height to classic horizontal scrollbars.
        scrollbarHeight: tableBody ? Math.max(0, tableBody.offsetHeight - tableBody.clientHeight) : 0,
      };
      setMeasure((previous) =>
        previous.renderedHeight === next.renderedHeight &&
        previous.mainHeight === next.mainHeight &&
        previous.scrollbarHeight === next.scrollbarHeight
          ? previous
          : next,
      );
    };
    read();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(read);
    observer.observe(slot);
    observer.observe(main);
    if (tableBody) observer.observe(tableBody);
    return () => observer.disconnect();
  }, [slot, main, tableBody]);
  return measure;
}

/**
 * The tabpanel the Layout tablist controls. Each view renders inside its own Suspense boundary, so
 * a lazily loaded view shows a fallback here while the tablist and the other regions stay mounted.
 *
 * `minHeightPx` is the least height the active view keeps (`viewMinHeightPx`: the Table's strip and
 * grid floor, the Correlation view's list and detail header, or the generic minimum). The panel is
 * a flex item of the main column, and a flex item that is only `flex: 1` shrinks to nothing; with
 * a floor it holds, and the column scrolls instead (evtx-main-column-layout.ts).
 */
export function EvtxViewHost({
  views,
  activeView,
  minHeightPx = 0,
}: {
  views: Record<EvtxViewId, EvtxViewEntry>;
  activeView: EvtxViewId;
  minHeightPx?: number;
}) {
  return (
    <div
      role="tabpanel"
      id={EVTX_VIEW_PANEL_ID}
      aria-labelledby={evtxViewTabId(activeView)}
      style={{
        flex: 1,
        minHeight: `${minHeightPx}px`,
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
            <Suspense fallback={<RegionPlaceholder title="Loading view" loading />}>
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
  textLogsScoped: boolean;
  textLogsTimeClipped: boolean;
}

interface EventLogAnalysisPump {
  mounted: boolean;
  revision: number;
  running: boolean;
  pending: EventLogAnalysisSnapshot | null;
  timer: number | null;
  publishedSessionId: string | null;
}

function closePublishedSession(pump: EventLogAnalysisPump): void {
  const sessionId = pump.publishedSessionId;
  if (sessionId === null) return;
  pump.publishedSessionId = null;
  void closeEventLogAnalysisSession(sessionId).catch(() => undefined);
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
  const timeWindow = useEvtxStore((s) => s.timeWindow);
  const isLoading = useEvtxStore((s) => s.isLoading);
  const loadError = useEvtxStore((s) => s.loadError);
  const clearError = useEvtxStore((s) => s.deferredClearError);
  const logEntries = useLogStore((s) => s.entries);
  const activeLogSource = useLogStore((s) => s.activeSource);
  const logSourceOpenMode = useLogStore((s) => s.sourceOpenMode);
  // A text-log load moves `activeSource` and `entries` in separate steps (a folder load moves the
  // source before it parses), so scoping the entries mid-load can drop logs that are about to be
  // replaced. No session is built from that state.
  const logStoreLoading = useLogStore((s) => s.isLoading);
  const currentPlatform = useUiStore((s) => s.currentPlatform);
  const scopedLogEntries = useMemo(
    () =>
      scopeLogEntries(
        logEntries,
        activeLogSource,
        logSourceOpenMode,
        currentPlatform,
      ),
    [logEntries, activeLogSource, logSourceOpenMode, currentPlatform],
  );
  const records = useEvtxStore((s) => s.records);
  const selectedChannels = useEvtxStore((s) => s.selectedChannels);
  const filterLevels = useEvtxStore((s) => s.filterLevels);
  const filterEventIds = useEvtxStore((s) => s.filterEventIds);
  const filterSearch = useEvtxStore((s) => s.filterSearch);
  const quickFilter = useEvtxStore((s) => s.quickFilter);
  const timeRange = useEvtxStore((s) => s.timeRange);
  const recordScope = useEvtxStore((s) => s.recordScope);
  const timeZoneMode = useEvtxStore((s) => s.timeZoneMode);
  const columnOrder = useEvtxStore((s) => s.columnConfig.order);
  const { entries: filteredEntries, sourceScoped } = useMemo(
    () => selectAnalysisLogEntries(scopedLogEntries, filterSearch, quickFilter, columnOrder, timeZoneMode),
    [scopedLogEntries, filterSearch, quickFilter, columnOrder, timeZoneMode],
  );
  const { entries: analysisLogEntries, untimedCount: untimedTextLogCount } = useMemo(
    () => clipLogEntriesToTimeRange(filteredEntries, timeRange),
    [filteredEntries, timeRange],
  );
  const analysisEntries = useStableRecordMembership(analysisLogEntries);
  const openLogsTimeClipped = analysisLogEntries.length < filteredEntries.length;
  const openLogsScoped = scopedLogEntries.length > 0 && (sourceScoped || timeRange !== null);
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
  // One input for every pass over the records, so the chip row's count cannot read another set.
  const visibleInput = useMemo<VisibleRecordsInput>(
    () => ({ ...contextInput, timeRange }),
    [contextInput, timeRange],
  );
  const contextRecords = useMemo(() => selectVisibleRecords(contextInput), [contextInput]);
  const visibleRecords = useMemo(
    () => (timeRange === null ? contextRecords : selectVisibleRecords(visibleInput)),
    [timeRange, contextRecords, visibleInput],
  );
  const textLogsTimeClipped = useMemo(
    () => openLogsTimeClipped || (
      timeRange !== null && visibleRecords.length < contextRecords.length &&
      contextRecords.some((record) => !isWindowsEvent(record) && !isWithinTimeRange(record, timeRange))
    ),
    [openLogsTimeClipped, timeRange, visibleRecords, contextRecords],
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
  const textLogsScoped = useMemo(() => {
    if (openLogsScoped) return true;
    if (sourceMode === "live" || textLogSourceCount === 0 || contextRecords.length === records.length) return false;
    // The pre-brush selection preserves input order. Only skipped archive rows narrow text here.
    let next = 0;
    for (const record of records) {
      if (record === contextRecords[next]) next++;
      else if (!isWindowsEvent(record)) return true;
    }
    return false;
  }, [openLogsScoped, sourceMode, textLogSourceCount, records, contextRecords]);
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

  const [analysisError, setAnalysisError] = useState<string | null>(null);
  const [analysisAttempt, retryAnalysis] = useReducer((attempt: number) => attempt + 1, 0);
  const diagnosisError = analysisError === null ? null : `Operational diagnosis could not be built: ${analysisError}`;
  const timelineError = analysisError === null ? null : `Unified timeline could not be built: ${analysisError}`;
  const [analysis, setAnalysis] = useState<{
    snapshot: EventLogAnalysisSnapshot;
    diagnosis: DiagnosisSummary;
    archiveEvidenceRecords: ReadonlyMap<number, EvtxRecord>;
    coverageInput: readonly string[];
    status: EventLogAnalysisSessionStatus;
    page: EventLogAnalysisTimelinePage;
    scope: ScopeDisclosureInput;
  } | null>(null);
  const analysisStatus = analysis?.status ?? null;
  const initialTimelinePage = analysis?.page ?? null;
  // Keep the latest hidden arrivals in the published scope while a replacement is pending.
  if (
    analysis &&
    sourceMode === "live" &&
    analysis.snapshot.records === analysisRecords &&
    analysis.scope.loadedCount !== records.length
  ) {
    setAnalysis({ ...analysis, scope: { ...analysis.scope, loadedCount: records.length } });
  }
  const analysisScope = analysis?.scope ?? null;
  const [timelinePending, setTimelinePending] = useState(false);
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
    analysis.snapshot.coverageGaps === diagnosisCoverageGaps &&
    analysis.snapshot.textLogsScoped === textLogsScoped &&
    analysis.snapshot.textLogsTimeClipped === textLogsTimeClipped;
  const groupedAnalysis = activeView === "grouped" && sameInputs ? analysis : null;
  const currentAnalysis = sameInputs && !timelinePending ? analysis : null;
  const [links, setLinks] = useState<{
    status: EventLogAnalysisSessionStatus;
    rows: readonly EvtxRecord[];
  }>();
  const linkRecords = groupedAnalysis?.snapshot.records;
  const linkStatus = groupedAnalysis?.status;
  const linkPage = groupedAnalysis?.page;
  useEffect(() => {
    if (!linkRecords || !linkStatus || !linkPage || links?.status === linkStatus) return;
    let cancelled = false;
    void groupedLinkedRecordIds(linkRecords, linkStatus, linkPage, () => cancelled)
      .then((ids) => {
        if (!cancelled && ids) {
          setLinks({ status: linkStatus, rows: linkRecords.filter((row) => ids.has(row.id)) });
        }
      })
      .catch(() => {
        // A failed continuation leaves the link index unknown. Never publish a prefix.
      });
    return () => { cancelled = true; };
  }, [linkRecords, linkStatus, linkPage, links?.status]);
  // A hidden earlier event can renumber grid IDs without changing the analyzed rows.
  const linkedRecordIds = useMemo(
    () => links && links.status === linkStatus ? new Set(links.rows.map((row) => row.id)) : undefined,
    [links, linkStatus, records],
  );
  const panels = useEvtxLayoutStore((s) => s.panels);
  const railWidth = useEvtxLayoutStore((s) => s.railWidth);
  const dockHeight = useEvtxLayoutStore((s) => s.dockHeight);
  const dockCollapsed = useEvtxLayoutStore((s) => s.dockCollapsed);
  const setRailWidth = useEvtxLayoutStore((s) => s.setRailWidth);
  // The rail is capped to a share of the body row (see its style), so the handle reports and
  // steps from the width actually rendered and its maximum never exceeds the cap.
  const { ref: railRef, ...railMeasure } = useRowCappedSize(1, railWidth);
  const railRange = effectiveResizeRange(railWidth, MIN_RAIL_WIDTH, MAX_RAIL_WIDTH, railMeasure);

  const setDockHeight = useEvtxLayoutStore((s) => s.setDockHeight);
  const [viewportHeight, setViewportHeight] = useState(() => window.innerHeight);
  useEffect(() => {
    const onResize = () => setViewportHeight(window.innerHeight);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);
  // The ceiling is half the viewport and the viewport changes, so it is applied in pixels here
  // rather than stored.
  const dockMax = maxDockHeightFor(viewportHeight);
  const effectiveDockHeight = Math.min(Math.max(dockHeight, MIN_DOCK_HEIGHT), dockMax);
  // The floors of the main column (evtx-main-column-layout.ts): the Table grid keeps five rows, the
  // dock gives way down to its header and one lane, and the column scrolls when they do not fit.
  const logListFontSize = useUiStore((s) => s.logListFontSize);
  const [dockSlot, setDockSlot] = useState<HTMLElement | null>(null);
  const [mainColumn, setMainColumn] = useState<HTMLElement | null>(null);
  const [tableBody, setTableBody] = useState<HTMLDivElement | null>(null);
  const dockMeasure = useDockMeasure(dockSlot, mainColumn, activeView === "table" ? tableBody : null);
  const scrollbarHeight = activeView === "table" ? dockMeasure.scrollbarHeight : 0;
  const tableGridFloor = tableGridFloorPx(logListFontSize) + scrollbarHeight;
  const dockMin = DOCK_MIN_HEIGHT_PX;
  const viewMin = viewMinHeightPx({
    view: activeView,
    windowHeight: viewportHeight,
    logListFontSize,
  }) + scrollbarHeight;
  // The handle describes the height left for the dock after the active view's floor.
  const dockHandle = dockHandleBounds({
    renderedHeight: dockMeasure.renderedHeight ?? effectiveDockHeight,
    availableHeight: dockMeasure.mainHeight === null ? Number.POSITIVE_INFINITY : dockMeasure.mainHeight - viewMin,
    storeMax: dockMax,
  });
  // A step is taken from the rendered height. At a bound it changes nothing, and the handle's value
  // already says it is there; the stored height is not rewritten by a step that moves nothing.
  const resizeDock = (next: number) => {
    const target = Math.min(dockHandle.max, Math.max(dockHandle.min, Math.round(next)));
    if (target === Math.round(dockHandle.value)) return;
    setDockHeight(target, window.innerHeight);
  };

  useEffect(() => {
    const pump = analysisPumpRef.current;
    pump.mounted = true;
    return () => {
      pump.mounted = false;
      pump.revision += 1;
      pump.pending = null;
      if (pump.timer !== null) window.clearTimeout(pump.timer);
      pump.timer = null;
      closePublishedSession(pump);
    };
  }, []);

  useEffect(() => {
    const pump = analysisPumpRef.current;
    const revision = pump.revision + 1;
    pump.revision = revision;
    pump.pending = null;
    if (pump.timer !== null) window.clearTimeout(pump.timer);
    pump.timer = null;
    closePublishedSession(pump);
    setAnalysis(null);
    setLinks(undefined);
    useEvtxCorrelationStatusStore.getState().setAnalysis(null);
    setAnalysisError(null);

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
      textLogsScoped,
      textLogsTimeClipped,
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
      // The grid can reassign IDs while the async builder sends chunks. Freeze the archive IDs
      // for transport and keep their original objects so findings can check current membership.
      const archiveEvidenceRecords = new Map<number, EvtxRecord>();
      const analysisInputRecords = snapshot.records.some((record) => record.originKind === "log")
        ? snapshot.records.map((record) => {
            if (record.originKind !== "log") return record;
            archiveEvidenceRecords.set(record.id, record);
            return { ...record };
          })
        : snapshot.records;
      void buildEventLogAnalysisSession({
        records: analysisInputRecords,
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
          // Visible counts belong to the session. Hidden live arrivals can update the loaded count after publication.
          const current = useEvtxStore.getState();
          let visibleTextCount = 0;
          let loadedCount = current.records.length;
          if (current.sourceMode !== "live") {
            for (const record of snapshot.records) {
              if (!isWindowsEvent(record)) visibleTextCount++;
            }
            for (const record of current.records) {
              if (!isWindowsEvent(record)) loadedCount--;
            }
          }
          const visibleEvents = snapshot.records.length - visibleTextCount;
          const eventsRead = visibleEvents > 0 || readStateFor({
            sourceMode: current.sourceMode,
            loadedChannelCount: current.loadedChannels.size,
            records: current.records,
          }) === "events";
          setAnalysis({
            snapshot,
            diagnosis: result.diagnosis,
            archiveEvidenceRecords,
            coverageInput: coverageInputKeys(projectDiagnosisCoverageGaps(snapshot.coverageGaps).retainedOriginals),
            status: result.status,
            page: result.initialPage,
            scope: {
              visibleCount: eventsRead ? visibleEvents : null,
              loadedCount,
              ...(visibleTextCount > 0 ? { visibleTextCount } : {}),
              textLogCount: snapshot.entries.length,
              ...(snapshot.textLogsScoped ? { textLogsScoped: true } : {}),
              ...(snapshot.textLogsTimeClipped ? { textLogsTimeClipped: true } : {}),
            },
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
    analysisRecords,
    diagnosisCoverageGaps,
    analysisEntries,
    analysisAttempt,
    textLogsTimeClipped,
    textLogsScoped,
    isLoading,
    logStoreLoading,
  ]);

  // One shared correlation model for the Correlation view, the Insights card and the later chains
  // tab, charts tile and status bar. `initialPage` is the STATE value: one object for the life of a
  // session, because the hook keys what it has loaded on it (a fresh object per render would
  // restart it every time). Items are scanned only while the Correlation view is the one shown;
  // counts-only consumers never cause a scan.
  const buildFailure = useMemo(() => analysisError === null ? null : {
    error: analysisError,
    retry: () => {
      // Retire the failed attempt before the hook can hand focus back to its Retry button.
      setAnalysisError(null);
      setTimelinePending(true);
      retryAnalysis();
    },
  }, [analysisError]);
  const correlation = useEvtxCorrelation({
    inputRecords: analysis?.snapshot.records,
    status: analysisStatus,
    initialPage: initialTimelinePage,
    pending: timelinePending,
    buildFailure,
    scope: analysisScope,
    needItems: activeView === "correlation",
  });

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
  const remoteMachine = useEvtxStore((s) => s.remoteMachine);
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
  // live in the rail. The Table keeps the unified timeline, so its unplaced and coverage previews
  // stay; Phase 7 restyles the grid.
  const renderTableView = () => (
    <>
      <div
        style={{
          height: `${timelineStripHeightPx(viewportHeight)}px`,
          flexShrink: 0,
          overflowY: "auto",
          overflowX: "hidden",
        }}
      >
        <UnifiedTimelineView
          key={sessionKeyOf(analysisStatus) ?? "pending"}
          status={analysisStatus}
          initialPage={initialTimelinePage}
          loadPage={loadTimelinePage}
          pending={timelinePending}
        />
      </div>
      <div style={{ flex: 1, minHeight: `${tableGridFloor}px`, overflow: "hidden" }}>
        <EvtxTimeline
          nowEpoch={nowEpoch}
          bodyRef={setTableBody}
          selectionRecords={activeView === "timeline" ? contextRecords : undefined}
        />
      </div>
    </>
  );

  const visualTokens = useEvtxVisualTokens();
  const chartMetrics = useMemo(() => getLogListMetrics(logListFontSize), [logListFontSize]);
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
    <RegionPlaceholder title="Loading view" loading />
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
          records={analysisRecords}
          nowEpoch={nowEpoch}
          linkedRecordIds={linkedRecordIds}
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
    correlation: { keepAlive: false, render: () => <EvtxCorrelationView /> },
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
    <EvtxAnalysisSessionProvider value={analysisStatus}>
      <EvtxCorrelationProvider value={correlation}>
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
          <EvtxViewBar nowEpoch={nowEpoch} />
          <EvtxFilterBar nowEpoch={nowEpoch} />
          <EvtxFilterChips
            visibleCount={visibleRecords.length}
            loadedCount={records.length}
            untimedHiddenCount={untimedHiddenCount}
            untimedLogCount={logStoreLoading ? 0 : untimedTextLogCount}
          />
          {/* Spec 5.1 order: chip row, histogram, body. It charts the context, not the brushed set. */}
          {(isLoading || readState === "events" || confirmedEmptyFile) && (
            <EvtxHistogram records={isLoading || confirmedEmptyFile ? NO_EVENTS : contextRecords} loading={isLoading} />
          )}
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
              data-evtx-region="main"
              ref={setMainColumn}
              style={{
                flex: 1,
                minWidth: 0,
                display: "flex",
                flexDirection: "column",
                // Scrolls, not clips: when the Table's floor and the dock's minimum do not fit
                // together, the column is taller than its box and the operator scrolls to the rest.
                overflowX: "hidden",
                overflowY: "auto",
                backgroundColor: tokens.colorNeutralBackground1,
              }}
            >
              <EvtxViewHost
                views={views}
                activeView={activeView}
                minHeightPx={viewMin}
              />

              {/*
                The dock's slot is always here, hidden when the dock is off, but the dock is mounted
                only while it is shown: a hidden dock reads nothing (R5) and its chunk loads on first
                use. Collapsed, the slot is as tall as the dock's header and has no resize handle and
                does not shrink. Expanded, the height the user chose is its basis, and it is the one
                item of the column that gives way: it shrinks down to its header plus one lane once
                the view has its floor, and the column scrolls past that (evtx-main-column-layout.ts).
                The scroll container inside it is a child of this box, whose height is a number of
                pixels (or auto), so it cannot be squeezed to a sliver of its own.
              */}
              <div
                id={EVTX_DOCK_ID}
                data-evtx-region="dock"
                ref={setDockSlot}
                style={{
                  display: panels.dock ? "block" : "none",
                  position: "relative",
                  height: dockCollapsed ? "auto" : `${effectiveDockHeight}px`,
                  flexShrink: dockCollapsed ? 0 : 1,
                  minHeight: dockCollapsed ? undefined : `${dockMin}px`,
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
                    value={dockHandle.value}
                    min={dockHandle.min}
                    max={dockHandle.max}
                    direction={-1}
                    onChange={resizeDock}
                  />
                )}
                <div data-evtx-dock-scroll="" style={{ height: dockCollapsed ? "auto" : "100%", overflow: "auto" }}>
                  {panels.dock && (
                    <Suspense fallback={null}>
                      <EvtxCorrelationDock inputRecords={analysis?.snapshot.records} />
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
                  summary={currentAnalysis?.diagnosis ?? null}
                  records={currentAnalysis ? currentAnalysis.snapshot.records : analysisRecords}
                  archiveEvidenceRecords={currentAnalysis?.archiveEvidenceRecords}
                  navigationRecords={activeView === "grouped" ? groupedRecords : analysisRecords}
                  pending={timelinePending || isLoading || logStoreLoading || (analysis !== null && !currentAnalysis)}
                  error={diagnosisError}
                  scope={currentAnalysis?.scope ?? null}
                  summaryCoverageInput={currentAnalysis?.coverageInput ?? null}
                />
              </div>
            </aside>
          </div>
        </div>
      </EvtxCorrelationProvider>
    </EvtxAnalysisSessionProvider>
  );

  return (
    <>
      {announcer}
      <CoverageClaimsProvider>{workspace}</CoverageClaimsProvider>
    </>
  );
}
