import {
  lazy,
  useCallback,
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
  type EventLogAnalysisSessionStatus,
  type EventLogAnalysisTimelinePage,
} from "../../lib/commands";
import { cancelActiveLoad, sourceKeyOf, useEvtxStore } from "./evtx-store";
import { useLogStore } from "../../stores/log-store";
import { useUiStore } from "../../stores/ui-store";
import { getLogListMetrics } from "../../lib/log-accessibility";
import type { LogEntry } from "../../types/log";
import { SourcePicker } from "./SourcePicker";
import { ChannelPicker } from "./ChannelPicker";
import { EvtxFilterBar } from "./EvtxFilterBar";
import { EvtxFilterChips } from "./EvtxFilterChips";
import { EvtxCoverageBanner } from "./EvtxCoverageBanner";
import { EventDiagnosisPanel } from "./EventDiagnosisPanel";
import { EvtxTimeline } from "./EvtxTimeline";
import { UnifiedTimelineView } from "./UnifiedTimelineView";
import { EvtxDetailPane } from "./EvtxDetailPane";
import { EvtxViewBar } from "./EvtxViewBar";
import { EvtxGroupedView } from "./EvtxGroupedView";
import { groupedLinkedRecordIds } from "./evtx-group-links";
import { EvtxResizeHandle } from "./EvtxResizeHandle";
import { effectiveResizeRange, proposeResize, useRowCappedSize } from "./use-row-capped-size";
import {
  EVTX_VIEW_LABELS,
  EVTX_VIEW_PANEL_ID,
  evtxViewTabId,
  MAX_RAIL_WIDTH,
  MIN_DOCK_HEIGHT,
  MIN_RAIL_WIDTH,
  maxDockHeightFor,
  useEvtxLayoutStore,
  type EvtxRailTabId,
  type EvtxViewId,
} from "./evtx-layout-store";
import { filesWindowAnchor } from "./evtx-comparison";
import { selectAnalysisLogEntries, selectVisibleRecords } from "./evtx-filter";
import { scopeLogEntries } from "./unified-timeline";
import { mergeDiagnosisCoverageGaps } from "./evtx-coverage";
import { buildCorrelationChains } from "./evtx-correlation-chains";
import { chartWindowLabel } from "./evtx-chart-data";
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

// The chart library stays out of the initial bundle (spec 8.10).
const EvtxChartsView = lazy(() => import("./EvtxChartsView"));

const DEFAULT_DETAIL_HEIGHT = 300;
const MIN_DETAIL_HEIGHT = 100;
const MAX_DETAIL_RATIO = 0.4;
const DIAGNOSIS_DEBOUNCE_MS = 75;

const NOT_IMPLEMENTED = "Not implemented in this phase";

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

/**
 * Rail contents by tab. The rail is off in this phase (its toggle is disabled), so these never
 * show; Phase 4 replaces each entry with the Insights, Chains and Details tabs.
 */
const RAIL_SLOTS: Record<EvtxRailTabId, () => ReactNode> = {
  insights: () => <RegionPlaceholder title="Insights" />,
  chains: () => <RegionPlaceholder title="Chains" />,
  details: () => <RegionPlaceholder title="Details" />,
};

/** Dock contents. Off in this phase; Phase 11 replaces the entry with the correlation dock. */
const DOCK_SLOTS: Record<"correlation", () => ReactNode> = {
  correlation: () => <RegionPlaceholder title="Correlation dock" />,
};

const EVTX_RAIL_ID = "evtx-insights-rail";
const EVTX_DOCK_ID = "evtx-correlation-dock";

function ViewPlaceholder({ view }: { view: EvtxViewId }) {
  return <RegionPlaceholder title={`${EVTX_VIEW_LABELS[view]} view`} />;
}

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
 * The tabpanel the Layout tablist controls. Each view renders inside its own Suspense boundary, so
 * a lazily loaded view shows a fallback here while the tablist and the other regions stay mounted.
 */
export function EvtxViewHost({
  views,
  activeView,
}: {
  views: Record<EvtxViewId, EvtxViewEntry>;
  activeView: EvtxViewId;
}) {
  return (
    <div
      role="tabpanel"
      id={EVTX_VIEW_PANEL_ID}
      aria-labelledby={evtxViewTabId(activeView)}
      style={{
        flex: 1,
        minHeight: 0,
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
}

interface EventLogAnalysisPump {
  mounted: boolean;
  revision: number;
  running: boolean;
  pending: EventLogAnalysisSnapshot | null;
  timer: number | null;
  publishedSessionId: string | null;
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
  const timeZoneMode = useEvtxStore((s) => s.timeZoneMode);
  const columnOrder = useEvtxStore((s) => s.columnConfig.order);
  // Measure saved windows from the capture's end. Inspecting a live result keeps its boundary.
  const nowEpoch = useMemo(
    () => (sourceMode === "files" ? filesWindowAnchor(records, Date.now()) : Date.now()),
    [sourceMode, records, timeWindow],
  );
  const visibleRecords = useMemo(
    () =>
      isLoading
        ? []
        : selectVisibleRecords({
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
          }),
    [
      isLoading,
      records,
      selectedChannels,
      filterLevels,
      filterEventIds,
      filterSearch,
      quickFilter,
      columnOrder,
      timeZoneMode,
      timeWindow,
      nowEpoch,
    ],
  );
  const analysisRecords = useStableRecordMembership(visibleRecords);
  const filteredEntries = useMemo(
    () => selectAnalysisLogEntries(scopedLogEntries, filterSearch, quickFilter, columnOrder, timeZoneMode),
    [scopedLogEntries, filterSearch, quickFilter, columnOrder, timeZoneMode],
  );
  const analysisEntries = useStableRecordMembership(filteredEntries);

  // The global status bar shows the grid's own counts (spec 8.14), so the workspace publishes a
  // summary of `visibleRecords` above instead of the bar running a second pass. The summary is
  // keyed by the store's load generation, which every new load, refresh, source change and reset
  // bumps, so the bar never shows it against another source. Nothing is published while a query
  // runs (`visibleRecords` is empty then) or when the read produced nothing (a refused or failed
  // load): "0 events, 0 errors" would read as a clean result, and those counts are unknown. The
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
  const sourceManifest = useEvtxStore((s) => s.sourceManifest);
  const tailCoverageGaps = useEvtxStore((s) => s.tailCoverageGaps);
  const selectedRecordId = useEvtxStore((s) => s.selectedRecordId);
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

  const [diagnosis, setDiagnosis] = useState<DiagnosisSummary | null>(null);
  const [diagnosisError, setDiagnosisError] = useState<string | null>(null);
  const [analysis, setAnalysis] = useState<{
    snapshot: EventLogAnalysisSnapshot;
    status: EventLogAnalysisSessionStatus;
    page: EventLogAnalysisTimelinePage;
  } | null>(null);
  const analysisStatus = analysis?.status ?? null;
  const initialTimelinePage = analysis?.page ?? null;
  const [timelinePending, setTimelinePending] = useState(false);
  const [timelineError, setTimelineError] = useState<string | null>(null);
  const analysisPumpRef = useRef<EventLogAnalysisPump>({
    mounted: false,
    revision: 0,
    running: false,
    pending: null,
    timer: null,
    publishedSessionId: null,
  });

  const activeView = useEvtxLayoutStore((s) => s.activeView);
  const groupedAnalysis = activeView === "grouped" && !isLoading && !logStoreLoading && analysis &&
    analysis.snapshot.records === analysisRecords &&
    analysis.snapshot.entries === scopedLogEntries && analysis.snapshot.coverageGaps === diagnosisCoverageGaps
    ? analysis : null;
  const [links, setLinks] = useState<{
    status: EventLogAnalysisSessionStatus;
    ids: ReadonlySet<number>;
  }>();
  useEffect(() => {
    if (!groupedAnalysis || links?.status === groupedAnalysis.status) return;
    const { snapshot, status, page } = groupedAnalysis;
    let cancelled = false;
    void groupedLinkedRecordIds(snapshot.records, status, page, () => cancelled)
      .then((ids) => {
        if (!cancelled && ids) setLinks({ status, ids });
      })
      .catch(() => {
        // A failed continuation leaves the link index unknown. Never publish a prefix.
      });
    return () => { cancelled = true; };
  }, [groupedAnalysis, links?.status]);
  const linkedRecordIds = links?.status === groupedAnalysis?.status ? links?.ids : undefined;
  const panels = useEvtxLayoutStore((s) => s.panels);
  const railTab = useEvtxLayoutStore((s) => s.railTab);
  const railWidth = useEvtxLayoutStore((s) => s.railWidth);
  const dockHeight = useEvtxLayoutStore((s) => s.dockHeight);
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

  const [detailHeight, setDetailHeight] = useState(DEFAULT_DETAIL_HEIGHT);
  const detailRef = useRef<HTMLDivElement>(null);
  const resizeRef = useRef<{ startY: number; startHeight: number } | null>(
    null,
  );

  useEffect(() => {
    const onMouseMove = (e: MouseEvent) => {
      const table = detailRef.current?.parentElement;
      if (!resizeRef.current || !table) return;
      const delta = resizeRef.current.startY - e.clientY;
      const newHeight = Math.max(
        MIN_DETAIL_HEIGHT,
        Math.min(
          resizeRef.current.startHeight + delta,
          table.clientHeight * MAX_DETAIL_RATIO,
        ),
      );
      setDetailHeight(newHeight);
    };
    const onMouseUp = () => {
      if (resizeRef.current) {
        resizeRef.current = null;
        document.body.style.cursor = "";
        document.body.style.userSelect = "";
      }
    };
    window.addEventListener("mousemove", onMouseMove);
    window.addEventListener("mouseup", onMouseUp);
    return () => {
      window.removeEventListener("mousemove", onMouseMove);
      window.removeEventListener("mouseup", onMouseUp);
      if (resizeRef.current) {
        resizeRef.current = null;
        document.body.style.cursor = "";
        document.body.style.userSelect = "";
      }
    };
  }, []);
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

    setDiagnosis(null);
    setDiagnosisError(null);
    setAnalysis(null);
    setLinks(undefined);
    setTimelineError(null);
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
          setAnalysis({ snapshot, status: result.status, page: result.initialPage });
          setDiagnosis(result.diagnosis);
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
          setDiagnosis(null);
          setDiagnosisError(
            `Operational diagnosis could not be built: ${message}`,
          );
          setTimelineError(`Unified timeline could not be built: ${message}`);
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

  // Today's stack: the unified timeline, the record grid and the detail pane. Phase 4 moves the
  // detail pane and the diagnosis card into the rail; Phase 7 restyles the grid.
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
          loadPage={loadTimelinePage}
          pending={timelinePending}
        />
      </div>
      <div style={{ flex: "2 1 0", minHeight: 0, overflow: "hidden" }}>
        <EvtxTimeline nowEpoch={nowEpoch} />
      </div>

      {/* Resize handle + detail pane */}
      {selectedRecordId != null && (
        <>
          <div
            style={{
              height: "4px",
              cursor: "row-resize",
              backgroundColor: tokens.colorNeutralStroke2,
              flexShrink: 0,
            }}
            onMouseDown={(e) => {
              if (!detailRef.current) return;
              e.preventDefault();
              resizeRef.current = {
                startY: e.clientY,
                startHeight: detailRef.current.getBoundingClientRect().height,
              };
              document.body.style.cursor = "row-resize";
              document.body.style.userSelect = "none";
            }}
          />
          <div
            ref={detailRef}
            style={{
              height: `${detailHeight}px`,
              maxHeight: `${MAX_DETAIL_RATIO * 100}%`,
              flexShrink: 0,
              overflow: "hidden",
            }}
          >
            <EvtxDetailPane />
          </div>
        </>
      )}
    </>
  );

  const visualTokens = useEvtxVisualTokens();
  const logListFontSize = useUiStore((s) => s.logListFontSize);
  const chartMetrics = useMemo(() => getLogListMetrics(logListFontSize), [logListFontSize]);
  const chartChannelOrder = useMemo(() => {
    if (activeView !== "charts") return [];
    const names = channels.map((channel) => channel.name);
    const textLogs = textLogChannelNames(records, { channels: names, archiveMembers });
    return orderChannelNames(names.filter((name) => !textLogs.has(name)));
  }, [activeView, channels, records, archiveMembers]);
  const chartHideRules = useMemo(() => [quickFilter], [quickFilter]);
  const chartComparison = useEvtxChartComparison(activeView === "charts", nowEpoch);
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
  ) : (
    <EvtxChartsView
      key={loadGeneration}
      records={visibleRecords}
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
          linkedRecordIds={linkedRecordIds}
        />
      ),
    },
    timeline: { keepAlive: false, render: () => <ViewPlaceholder view="timeline" /> },
    charts: { keepAlive: false, render: renderChartsView },
    correlation: { keepAlive: false, render: () => <ViewPlaceholder view="correlation" /> },
  };

  if (!hasData && !isLoading) {
    return <SourcePicker />;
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
    );
  }

  return (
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
      <EvtxViewBar nowEpoch={nowEpoch} />
      <EvtxFilterBar nowEpoch={nowEpoch} />
      <EvtxFilterChips visibleCount={visibleRecords.length} loadedCount={records.length} />
      <EvtxCoverageBanner />
      <EventDiagnosisPanel summary={diagnosis} />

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
          style={{
            flex: 1,
            minWidth: 0,
            display: "flex",
            flexDirection: "column",
            overflow: "hidden",
            backgroundColor: tokens.colorNeutralBackground1,
          }}
        >
          <EvtxViewHost views={views} activeView={activeView} />

          {/* Hidden, not unmounted, so the dock's future state survives a toggle. */}
          <div
            id={EVTX_DOCK_ID}
            data-evtx-region="dock"
            style={{
              display: panels.dock ? "block" : "none",
              position: "relative",
              height: `${effectiveDockHeight}px`,
              flexShrink: 0,
              boxSizing: "border-box",
              borderTop: `1px solid ${tokens.colorNeutralStroke1}`,
              backgroundColor: tokens.colorNeutralBackground2,
            }}
          >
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
                // The viewport can cap the dock below its stored height; a proposal that leaves
                // the rendered height unchanged must not overwrite the stored preference.
                const proposed = proposeResize(next, {
                  value: effectiveDockHeight,
                  min: MIN_DOCK_HEIGHT,
                  max: dockMax,
                });
                if (proposed !== null) setDockHeight(proposed, window.innerHeight);
              }}
            />
            <div style={{ height: "100%", overflow: "auto" }}>{DOCK_SLOTS.correlation()}</div>
          </div>
        </div>

        {/* Hidden, not unmounted, so the rail's future tab state survives a toggle. */}
        <aside
          id={EVTX_RAIL_ID}
          ref={railRef}
          data-evtx-region="rail"
          aria-label="Insights rail"
          style={{
            display: panels.insights ? "block" : "none",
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
          <div style={{ height: "100%", overflowY: "auto" }}>{RAIL_SLOTS[railTab]()}</div>
        </aside>
      </div>
    </div>
  );
}
