import {
  Fragment,
  Suspense,
  useEffect,
  useMemo,
  useRef,
  useState,
  type MouseEvent,
  type ReactNode,
} from "react";
import { Badge, Link, tokens } from "@fluentui/react-components";
import { isTauri } from "@tauri-apps/api/core";
import { openSponsorPage } from "../../lib/commands";
import {
  ArrowSync12Regular,
  ErrorCircle12Regular,
  Heart16Filled,
  Open12Regular,
  Warning12Regular,
} from "@fluentui/react-icons";
import { LOG_UI_FONT_FAMILY } from "../../lib/log-accessibility";
import { getBaseName } from "../../lib/file-paths";
import { getDiffDisplayEntries } from "../../lib/diff-entries";
import {
  getActiveSourceLabel,
  getAggregateParserDisplay,
  getParserSelectionDisplay,
  getSourceFailureReason,
  getStreamStateSnapshot,
  useLogStore,
} from "../../stores/log-store";
import {
  getFilterStatusSnapshot,
  useFilterStore,
} from "../../stores/filter-store";
import {
  getUiChromeStatus,
  isIntuneWorkspace,
  useUiStore,
  type GraphApiPhase,
} from "../../stores/ui-store";
import { useIntuneStore } from "../../workspaces/intune/intune-store";
import { useDsregcmdStore } from "../../workspaces/dsregcmd/dsregcmd-store";
import { getMdmState } from "../../workspaces/dsregcmd/dsregcmd-verdict";
import { useDeploymentStore } from "../../workspaces/deployment/deployment-store";
import { useSysmonStore } from "../../workspaces/sysmon/sysmon-store";
import {
  EVTX_VIEW_LABELS,
  useEvtxLayoutStore,
} from "../../workspaces/event-log/evtx-layout-store";
import {
  useEvtxStore,
  type EvtxSourceMode,
} from "../../workspaces/event-log/evtx-store";
import {
  formatEventTime,
  timeZoneLabel,
  type EvtxTimeZoneMode,
} from "../../workspaces/event-log/evtx-time";
import {
  currentCorrelationStatus,
  useEvtxCorrelationStatusStore,
  useEvtxVisibleSummaryStore,
  valueForGeneration,
  type EvtxCorrelationStatus,
  type EvtxVisibleSummary,
} from "../../workspaces/event-log/evtx-status-summary";
import { useSecureBootStore } from "../../workspaces/secureboot/secureboot-store";
import { getWorkspace } from "../../workspaces/registry";
import type { WorkspaceDefinition } from "../../workspaces/types";
import { useStatusBarForeground } from "./status-bar-foreground";

function SponsorLink({ foreground }: { foreground: string }) {
  const pending = useRef(false);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (!failed) return;
    const timer = window.setTimeout(() => setFailed(false), 6000);
    return () => window.clearTimeout(timer);
  }, [failed]);

  async function handleClick(event: MouseEvent<HTMLElement>) {
    if (event.type === "auxclick" ? event.button !== 1 : event.button !== 0) return;
    event.preventDefault();
    if (pending.current) return;
    pending.current = true;
    setFailed(false);
    try {
      await openSponsorPage();
    } catch {
      setFailed(true);
    } finally {
      pending.current = false;
    }
  }

  const linkProps = {
    title: "Sponsor @adamgell on GitHub",
    style: {
      display: "inline-flex",
      alignItems: "center",
      gap: "4px",
      flexShrink: 0,
      borderInlineStart: "1px solid currentColor",
      paddingInlineStart: "10px",
      color: foreground,
      fontSize: "12px",
      fontWeight: tokens.fontWeightSemibold,
    },
  } as const;
  const contents = (
    <>
      <Heart16Filled aria-hidden="true" />
      Sponsor on GitHub
      <Open12Regular aria-hidden="true" />
    </>
  );

  if (!isTauri()) {
    return (
      <Link
        {...linkProps}
        href="https://github.com/sponsors/adamgell"
        target="_blank"
        rel="noopener noreferrer"
      >
        {contents}
      </Link>
    );
  }

  return (
    <span style={{ position: "relative", display: "inline-flex", flexShrink: 0 }}>
      <Link
        {...linkProps}
        as="button"
        type="button"
        role="link"
        onClick={handleClick}
        onAuxClick={handleClick}
      >
        {contents}
      </Link>
      {failed && (
        <span
          role="alert"
          style={{
            position: "absolute",
            insetInlineEnd: 0,
            bottom: `calc(100% + ${tokens.spacingVerticalS})`,
            zIndex: 1,
            width: "max-content",
            maxWidth: "calc(100vw - 20px)",
            boxSizing: "border-box",
            whiteSpace: "normal",
            padding: `${tokens.spacingVerticalXS} ${tokens.spacingHorizontalS}`,
            border: `1px solid ${tokens.colorNeutralStrokeAccessible}`,
            borderRadius: tokens.borderRadiusMedium,
            backgroundColor: tokens.colorNeutralBackground1,
            color: tokens.colorNeutralForeground1,
            lineHeight: tokens.lineHeightBase200,
          }}
        >
          Could not open GitHub Sponsors.
        </span>
      )}
    </span>
  );
}

interface SeverityCounts {
  errors: number;
  warnings: number;
  info: number;
  success: number;
}

type GraphApiIndicatorPhase = Exclude<GraphApiPhase, "disconnected">;

const GRAPH_API_INDICATORS: Record<
  GraphApiIndicatorPhase,
  { color: string; title: string; label: string }
> = {
  signingIn: {
    color: tokens.colorNeutralForeground3,
    title: "Connecting to Graph API...",
    label: "Graph API: Connecting...",
  },
  cancelling: {
    color: tokens.colorNeutralForeground3,
    title: "Cancelling Microsoft Graph sign-in...",
    label: "Graph API: Cancelling...",
  },
  connected: {
    color: tokens.colorPaletteGreenForeground1,
    title: "Graph API connected — GUID resolution active",
    label: "Graph API: Connected",
  },
  unsupported: {
    color: tokens.colorPaletteYellowForeground2,
    title: "Microsoft Graph is unavailable on this host",
    label: "Graph API: Unavailable",
  },
  error: {
    color: tokens.colorPaletteRedForeground1,
    title: "Graph API connection failed",
    label: "Graph API: Error",
  },
};

/**
 * Colored text fails contrast on the brand background, so the right-hand
 * status carries its tone as an icon next to the label instead.
 */
type StatusTone = "progress" | "warning" | "error";

const STATUS_TONE_ICONS: Record<
  StatusTone,
  { Icon: typeof ErrorCircle12Regular; label: string }
> = {
  progress: { Icon: ArrowSync12Regular, label: "In progress" },
  warning: { Icon: Warning12Regular, label: "Warning" },
  error: { Icon: ErrorCircle12Regular, label: "Error" },
};

function formatSeverityCounts(counts: SeverityCounts): string {
  const parts: string[] = [];
  if (counts.errors > 0)
    parts.push(`${counts.errors} error${counts.errors === 1 ? "" : "s"}`);
  if (counts.warnings > 0)
    parts.push(`${counts.warnings} warning${counts.warnings === 1 ? "" : "s"}`);
  if (counts.info > 0) parts.push(`${counts.info} info`);
  if (counts.success > 0) parts.push(`${counts.success} success`);
  return parts.join(", ");
}

/**
 * Event Logs status text (spec 8.14). Counts render in the numeric font, so the text is built
 * from runs rather than one string. A segment is one run group; segments join with " · ".
 */
export interface EvtxStatusRun {
  text: string;
  /** Counts and times: `tokens.fontFamilyNumeric` with tabular figures (spec D4). */
  numeric?: boolean;
}
export type EvtxStatusSegment = readonly EvtxStatusRun[];

const EVTX_STATUS_SEPARATOR = " · ";

export function evtxStatusText(segments: readonly EvtxStatusSegment[]): string {
  return segments
    .map((segment) => segment.map((run) => run.text).join(""))
    .join(EVTX_STATUS_SEPARATOR);
}

function countRuns(count: number, singular: string, plural = `${singular}s`) {
  return [
    { text: count.toLocaleString(), numeric: true },
    { text: ` ${count === 1 ? singular : plural}` },
  ] satisfies EvtxStatusSegment;
}

export interface EvtxStatusCounts {
  sourceMode: Exclude<EvtxSourceMode, null>;
  /**
   * The workspace's summary of the source on screen, or null while it is not published for it:
   * the workspace is still mounting, a query has just finished, or the read produced nothing.
   * Every count is then left out rather than shown as zero or recounted here. When a summary
   * carries no event counts (files whose records are all text logs, so no event record was
   * read), the channel, event, error and warning counts are left out the same way and only the
   * text-log count, which is known, is kept.
   */
  rows: Pick<EvtxVisibleSummary, "textLogs" | "events"> | null;
}

/**
 * "{Live|Files} · {c} channels · {l} text logs · {n} events · {e} errors · {w} warnings", with
 * every count that is not known left out, never shown as zero.
 */
export function buildEvtxCountsSegments(
  counts: EvtxStatusCounts,
): EvtxStatusSegment[] {
  const { rows } = counts;
  const mode: EvtxStatusSegment = [
    { text: counts.sourceMode === "live" ? "Live" : "Files" },
  ];
  if (rows === null) return [mode];
  if (rows.events === null) {
    return rows.textLogs > 0 ? [mode, countRuns(rows.textLogs, "text log")] : [mode];
  }
  return [
    mode,
    countRuns(rows.events.channels, "channel"),
    countRuns(rows.textLogs, "text log"),
    countRuns(rows.events.visible, "event"),
    countRuns(rows.events.errors, "error"),
    countRuns(rows.events.warnings, "warning"),
  ];
}

/** "Correlation · {n} chains · {e} exact, {c} candidate, {a} ambiguous · {u} not placed". */
export function buildEvtxCorrelationSegments(
  status: EvtxCorrelationStatus,
): EvtxStatusSegment[] {
  const { exact, candidate, ambiguous, unplaced } = status;
  return [
    [{ text: "Correlation" }],
    countRuns(exact + candidate, "chain"),
    [
      { text: exact.toLocaleString(), numeric: true },
      { text: " exact, " },
      { text: candidate.toLocaleString(), numeric: true },
      { text: " candidate, " },
      { text: ambiguous.toLocaleString(), numeric: true },
      { text: " ambiguous" },
    ],
    [
      { text: unplaced.toLocaleString(), numeric: true },
      { text: " not placed" },
    ],
  ];
}

/** What an Event Logs load had loaded at one moment: how many records, and which channels. */
interface LoadedSnapshot {
  recordCount: number;
  channels: ReadonlySet<string>;
}

/** A cancelled retry can remove a loaded flag without reading anything new. */
function loadAddedData(
  start: LoadedSnapshot,
  recordCount: number,
  channels: ReadonlySet<string>,
): boolean {
  if (recordCount > start.recordCount) return true;
  for (const channel of channels) {
    if (!start.channels.has(channel)) return true;
  }
  return false;
}

/** `HH:MM:SS` plus the zone label, in the clock the grid shows event times in. */
export function formatEvtxUpdatedTime(
  epochMs: number,
  mode: EvtxTimeZoneMode,
): EvtxStatusSegment {
  // formatEventTime prints `YYYY-MM-DD HH:MM:SS.mmm`; the time of day is columns 11 to 19.
  return [
    { text: formatEventTime(epochMs, mode).slice(11, 19), numeric: true },
    { text: ` ${timeZoneLabel(mode, epochMs)}` },
  ];
}

const numericRunStyle = {
  fontFamily: tokens.fontFamilyNumeric,
  fontVariantNumeric: "tabular-nums",
} as const;

function EvtxStatusRuns({
  segments,
}: {
  segments: readonly EvtxStatusSegment[];
}) {
  return (
    <>
      {segments.map((segment, segmentIndex) => (
        <Fragment key={segmentIndex}>
          {segmentIndex > 0 ? EVTX_STATUS_SEPARATOR : null}
          {segment.map((run, runIndex) =>
            run.numeric ? (
              <span key={runIndex} style={numericRunStyle}>
                {run.text}
              </span>
            ) : (
              <Fragment key={runIndex}>{run.text}</Fragment>
            ),
          )}
        </Fragment>
      ))}
    </>
  );
}

export function WorkspaceStatusBarContent({
  workspace,
  children,
}: {
  workspace: WorkspaceDefinition;
  children: ReactNode;
}) {
  const StatusContent = workspace.statusBarContent;
  if (!StatusContent) {
    return <>{children}</>;
  }

  return (
    <Suspense fallback={<>{children}</>}>
      <StatusContent />
    </Suspense>
  );
}

export function StatusBar() {
  const foreground = useStatusBarForeground();
  const liveEntries = useLogStore((s) => s.sourceOpenMode === "diff" ? null : s.entries);
  const comparison = useLogStore((s) => s.sourceOpenMode === "diff" ? s.diffState : null);
  const entries = useMemo(
    () => comparison ? getDiffDisplayEntries(comparison) : liveEntries ?? [],
    [comparison, liveEntries],
  );
  const totalLines = useLogStore((s) => s.totalLines);
  const formatDetected = useLogStore((s) => s.formatDetected);
  const parserSelection = useLogStore((s) => s.parserSelection);
  const openFilePath = useLogStore((s) => s.openFilePath);
  const selectedSourceFilePath = useLogStore((s) => s.selectedSourceFilePath);
  const sourceOpenMode = useLogStore((s) => s.sourceOpenMode);
  const aggregateFiles = useLogStore((s) => s.aggregateFiles);
  const activeSource = useLogStore((s) => s.activeSource);
  const knownSources = useLogStore((s) => s.knownSources);
  const selectedId = useLogStore((s) => s.selectedId);
  const isLoading = useLogStore((s) => s.isLoading);
  const isPaused = useLogStore((s) => s.isPaused);
  const firewallTailStopped = useLogStore((s) => {
    const isStopped = (path: string) => {
      const owner = s.firewallSources[path];
      return owner !== undefined && !owner.active && (owner.watchEpoch > 0 || owner.displaced === true);
    };
    return s.sourceOpenMode === "aggregate-folder"
      ? s.aggregateFiles.some((file) => file.firewallSessionId != null &&
          file.firewallSessionId === s.firewallSources[file.filePath]?.sessionId && isStopped(file.filePath))
      : s.sourceOpenMode === "single-file" && s.openFilePath !== null &&
          s.ordinaryTailSeed === undefined && isStopped(s.openFilePath);
  });
  const sourceStatus = useLogStore((s) => s.sourceStatus);
  const folderLoadProgress = useLogStore((s) => s.folderLoadProgress);
  const folderLoadCurrentFile = useLogStore((s) => s.folderLoadCurrentFile);
  const folderLoadCompletedFiles = useLogStore(
    (s) => s.folderLoadCompletedFiles,
  );
  const folderLoadTotalFiles = useLogStore((s) => s.folderLoadTotalFiles);

  const activeView = useUiStore((s) => s.activeView);
  const showDetails = useUiStore((s) => s.showDetails);
  const showInfoPane = useUiStore((s) => s.showInfoPane);
  const showSponsorLink = useUiStore((s) => s.showSponsorLink);
  const openTabs = useUiStore((s) => s.openTabs);
  const activeTabIndex = useUiStore((s) => s.activeTabIndex);

  const graphApiStatus = useUiStore((s) => s.graphApiStatus);
  const graphApiIndicator =
    graphApiStatus === "disconnected"
      ? null
      : GRAPH_API_INDICATORS[graphApiStatus];

  const intuneAnalysisState = useIntuneStore((s) => s.analysisState);
  const intuneSummary = useIntuneStore((s) => s.summary);
  const intuneSourceContext = useIntuneStore((s) => s.sourceContext);
  const intuneTimelineScope = useIntuneStore((s) => s.timelineScope);

  const dsregcmdAnalysisState = useDsregcmdStore((s) => s.analysisState);
  const dsregcmdSourceContext = useDsregcmdStore((s) => s.sourceContext);
  const dsregcmdResult = useDsregcmdStore((s) => s.result);
  const dsregcmdIsAnalyzing = useDsregcmdStore((s) => s.isAnalyzing);

  const deploymentPhase = useDeploymentStore((s) => s.phase);
  const deploymentResult = useDeploymentStore((s) => s.result);

  const sysmonIsAnalyzing = useSysmonStore((s) => s.isAnalyzing);
  const sysmonSummary = useSysmonStore((s) => s.summary);
  const sysmonError = useSysmonStore((s) => s.analysisError);
  const sysmonSourcePath = useSysmonStore((s) => s.sourcePath);

  // The raw store references are only dereferenced inside the event-log branch below, so a test
  // that stubs `useEvtxStore` with a partial state keeps working for the other workspaces.
  const evtxRecords = useEvtxStore((s) => s.records);
  const evtxSourceMode = useEvtxStore((s) => s.sourceMode);
  const evtxIsLoading = useEvtxStore((s) => s.isLoading);
  const evtxLoadedChannels = useEvtxStore((s) => s.loadedChannels);
  const evtxTimeZoneMode = useEvtxStore((s) => s.timeZoneMode);
  const evtxLoadGeneration = useEvtxStore((s) => s.loadGeneration);
  const evtxLayoutView = useEvtxLayoutStore((s) => s.activeView);
  // Published by EventLogWorkspace from the rows it already computed. Each carries the load
  // generation it was computed under and is used only while that is still the current one.
  const evtxVisibleSummary = useEvtxVisibleSummaryStore((s) => s.summary);
  const evtxCorrelationStatus = useEvtxCorrelationStatusStore((s) => s.status);
  const evtxAnalysis = useEvtxCorrelationStatusStore((s) => s.analysis);

  const securebootAnalysisState = useSecureBootStore((s) => s.analysisState);
  const securebootResult = useSecureBootStore((s) => s.result);
  const securebootIsAnalyzing = useSecureBootStore((s) => s.isAnalyzing);

  const filterClauseCount = useFilterStore((s) => s.clauses.length);
  const filteredIds = useFilterStore((s) => comparison ? null : s.filteredIds);
  const isFiltering = useFilterStore((s) => s.isFiltering);
  const filterError = useFilterStore((s) => s.filterError);

  const { filteredCount, severityCounts } = useMemo(() => {
    let errors = 0;
    let warnings = 0;
    let info = 0;
    let success = 0;
    let counter = 0;

    for (const entry of entries) {
      if (filteredIds && !filteredIds.has(entry.id)) continue;
      counter++;
      switch (entry.severity) {
        case "Error":
          errors++;
          break;
        case "Warning":
          warnings++;
          break;
        case "Info":
          info++;
          break;
        case "Success":
          success++;
          break;
      }
    }

    return {
      filteredCount: counter,
      severityCounts: { errors, warnings, info, success },
    };
  }, [entries, filteredIds]);

  const selectedPosition = useMemo(() => {
    if (selectedId === null) {
      return null;
    }

    let counter = 0;

    for (const entry of entries) {
      if (filteredIds && !filteredIds.has(entry.id)) continue;
      counter++;
      if (entry.id === selectedId) {
        return counter;
      }
    }

    return null;
  }, [entries, filteredIds, selectedId]);

  // The bar observes loads across workspace switches. Stamp a completed load when it added
  // records or a newly read channel, even if that channel had no events in the window.
  // Refresh clears both at load start, so reading the same events back still counts.
  // Tail appends count as records arrive. Leave preexisting records unstamped on mount.
  const [evtxUpdatedAt, setEvtxUpdatedAt] = useState<number | null>(null);
  const observedRecordCountRef = useRef(evtxRecords.length);
  const wasLoadingRef = useRef(evtxIsLoading);
  const loadStartRef = useRef<LoadedSnapshot>({
    recordCount: evtxRecords.length,
    channels: evtxLoadedChannels,
  });
  useEffect(() => {
    const grew = evtxRecords.length > observedRecordCountRef.current;
    const loadStarted = !wasLoadingRef.current && evtxIsLoading;
    const loadFinished = wasLoadingRef.current && !evtxIsLoading;
    observedRecordCountRef.current = evtxRecords.length;
    wasLoadingRef.current = evtxIsLoading;
    if (loadStarted) {
      loadStartRef.current = { recordCount: evtxRecords.length, channels: evtxLoadedChannels };
    }
    if (
      evtxSourceMode === null ||
      (evtxRecords.length === 0 && (evtxSourceMode !== "live" || evtxLoadedChannels.size === 0))
    ) {
      setEvtxUpdatedAt(null);
      return;
    }
    if (evtxIsLoading) return;
    const completedRead =
      loadFinished && loadAddedData(loadStartRef.current, evtxRecords.length, evtxLoadedChannels);
    if (!grew && !completedRead) return;
    // A cancelled live read can add records even when no channel completed.
    setEvtxUpdatedAt(Date.now());
  }, [evtxRecords, evtxIsLoading, evtxSourceMode, evtxLoadedChannels]);

  let elapsedText = "";
  if (activeView === "log" && selectedId !== null && entries.length > 0) {
    const firstEntry = entries[0];
    const selectedEntry = entries.find((e) => e.id === selectedId);
    if (firstEntry?.timestamp && selectedEntry?.timestamp) {
      const diffMs = Math.abs(selectedEntry.timestamp - firstEntry.timestamp);
      const totalSeconds = Math.floor(diffMs / 1000);
      const ms = diffMs % 1000;
      const hours = Math.floor(totalSeconds / 3600);
      const minutes = Math.floor((totalSeconds % 3600) / 60);
      const seconds = totalSeconds % 60;
      elapsedText = `Elapsed ${hours}h ${minutes}m ${seconds}s ${ms}ms`;
    }
  }

  const activeFilePath = selectedSourceFilePath ?? openFilePath;
  const activeFileName = getBaseName(activeFilePath);
  const activeSourceLabel = getActiveSourceLabel(activeSource, knownSources);
  const failureReason = getSourceFailureReason(sourceStatus);
  const streamStatus = getStreamStateSnapshot(
    isLoading,
    isPaused,
    activeSource,
    openFilePath,
  );
  const parserDisplay = getParserSelectionDisplay(parserSelection);
  // The merged stream has no single parser selection, so it reports the
  // composition of the parsers that read its files instead of "Unknown".
  const aggregateParserDisplay = useMemo(
    () =>
      sourceOpenMode === "aggregate-folder"
        ? getAggregateParserDisplay(aggregateFiles)
        : null,
    [aggregateFiles, sourceOpenMode]
  );
  const uiChromeStatus = getUiChromeStatus(
    activeView,
    showDetails,
    showInfoPane,
  );
  const filterStatus = getFilterStatusSnapshot(
    filterClauseCount,
    filteredIds?.size ?? null,
    isFiltering,
    filterError,
  );

  let leftParts: string[] = [];
  let rightStatusText = "";
  let rightTone: StatusTone | undefined;
  // Set by the Event Logs branch, whose counts render in the numeric font. When present they
  // replace `leftParts` and `rightStatusText`.
  let leftSegments: readonly EvtxStatusSegment[] | null = null;
  let rightSegments: readonly EvtxStatusSegment[] | null = null;
  let leftTitleNote = "";

  if (activeView === "log" && comparison) {
    leftParts = [
      `Comparison ${comparison.sourceA.label} vs ${comparison.sourceB.label}`,
      uiChromeStatus.detailsLabel,
      uiChromeStatus.infoLabel,
    ];
    if (elapsedText) leftParts.push(elapsedText);
    rightStatusText = [
      selectedPosition === null
        ? `${entries.length.toLocaleString()} entries`
        : `Entry ${selectedPosition.toLocaleString()} of ${entries.length.toLocaleString()}`,
      formatSeverityCounts(severityCounts),
    ].filter(Boolean).join(" | ");
  } else if (activeView === "log") {
    leftParts = [
      firewallTailStopped && streamStatus.mode !== "loading"
        ? "Firewall live updates stopped"
        : streamStatus.label,
      uiChromeStatus.viewLabel,
      uiChromeStatus.detailsLabel,
      uiChromeStatus.infoLabel,
      sourceOpenMode === "aggregate-folder"
        ? `Source ${aggregateFiles.length} file${aggregateFiles.length === 1 ? "" : "s"}`
        : activeFileName
          ? `Source ${activeFileName}`
          : `Source ${activeSourceLabel}`,
    ];

    if (openTabs.length > 0) {
      leftParts.push(`Tab ${activeTabIndex + 1} of ${openTabs.length}`);
    }

    if (aggregateParserDisplay) {
      leftParts.push(
        aggregateParserDisplay.parserLabel
          ? `Parser ${aggregateParserDisplay.parserLabel}`
          : `${aggregateParserDisplay.parserCount} parsers`
      );
    } else if (parserDisplay) {
      leftParts.push(`Parser ${parserDisplay.parserLabel}`);
    }

    if (elapsedText) {
      leftParts.push(elapsedText);
    }

    const totalCount = entries.length;
    const isFilterActive = filteredIds !== null && filteredCount !== totalCount;

    const positionText =
      selectedPosition !== null
        ? isFilterActive
          ? `Entry ${selectedPosition.toLocaleString()} of ${filteredCount.toLocaleString()} (${totalCount.toLocaleString()} total)`
          : `Entry ${selectedPosition.toLocaleString()} of ${filteredCount.toLocaleString()}`
        : null;

    const entriesCountText = isFilterActive
      ? `${filteredCount.toLocaleString()} of ${totalCount.toLocaleString()} entries`
      : `${filteredCount.toLocaleString()} entries`;

    const severityText =
      filteredCount > 0 ? formatSeverityCounts(severityCounts) : null;

    // When a folder load is in progress, show real-time per-file progress
    // from Rust parse events instead of the generic status text.
    const folderLoadStatusText =
      folderLoadProgress !== null && folderLoadTotalFiles
        ? `Parsing ${folderLoadCompletedFiles ?? 0} of ${folderLoadTotalFiles} files${folderLoadCurrentFile ? ` — ${folderLoadCurrentFile}` : ""}`
        : null;

    const logStatusText =
      folderLoadStatusText ??
      (entries.length > 0
        ? [
            positionText ?? entriesCountText,
            `${totalLines} lines`,
            sourceOpenMode === "aggregate-folder"
              ? `${aggregateFiles.length} files`
              : null,
            severityText,
            `${aggregateParserDisplay?.formatLabel ?? formatDetected ?? "Unknown"} format`,
            aggregateParserDisplay?.provenanceLabel ??
              parserDisplay?.provenanceLabel,
            aggregateParserDisplay?.qualityLabel ?? parserDisplay?.qualityLabel,
          ]
            .filter((part): part is string => Boolean(part))
            .join(" | ")
        : failureReason
          ? `Reason: ${failureReason}`
          : sourceStatus.kind !== "idle"
            ? [
                sourceStatus.detail ?? sourceStatus.message,
                // A stream whose files parsed to no entries still knows which
                // parsers read them, so the merged view reports its composition
                // here too rather than only when it has rows to show.
                aggregateParserDisplay
                  ? `${aggregateParserDisplay.formatLabel} format`
                  : null,
                aggregateParserDisplay?.provenanceLabel,
                aggregateParserDisplay?.qualityLabel,
              ]
                .filter((part): part is string => Boolean(part))
                .join(" | ")
            : "");

    const filterStatusText = filterError
      ? `Filter error: ${filterError}`
      : filterStatus.label;

    rightStatusText = [logStatusText, filterStatusText]
      .filter((part) => part.length > 0)
      .join(" | ");
    rightTone = filterStatus.tone === "error" ? "error" : undefined;
  } else if (isIntuneWorkspace(activeView)) {
    const intuneSourceLabel = getBaseName(
      intuneAnalysisState.requestedPath ?? intuneSourceContext.analyzedPath,
    );

    leftParts = [
      getWorkspace(activeView).label,
      intuneAnalysisState.phase === "analyzing"
        ? "Analyzing"
        : intuneAnalysisState.phase === "error"
          ? "Analysis failed"
          : intuneAnalysisState.phase === "empty"
            ? "No IME logs found"
            : intuneSummary
              ? `Events ${intuneSummary.totalEvents}`
              : "No analysis",
    ];

    if (intuneSourceLabel) {
      leftParts.push(`Source ${intuneSourceLabel}`);
    }

    if (intuneTimelineScope.filePath) {
      leftParts.push(`Timeline ${getBaseName(intuneTimelineScope.filePath)}`);
    }

    if (intuneAnalysisState.phase === "analyzing") {
      rightStatusText =
        intuneAnalysisState.detail ?? intuneAnalysisState.message;
      rightTone = "progress";
    } else if (
      intuneAnalysisState.phase === "error" ||
      intuneAnalysisState.phase === "empty"
    ) {
      rightStatusText = [
        intuneAnalysisState.message,
        intuneAnalysisState.detail,
      ]
        .filter((part): part is string => Boolean(part))
        .join(" | ");
      rightTone = intuneAnalysisState.phase === "error" ? "error" : "warning";
    } else if (intuneSummary) {
      rightStatusText = [
        `${intuneSummary.totalEvents} events`,
        `${intuneSummary.totalDownloads} downloads`,
        intuneSummary.logTimeSpan,
      ]
        .filter((part): part is string => Boolean(part))
        .join(" | ");
    } else {
      rightStatusText = intuneAnalysisState.message;
    }
  } else if (activeView === "sysmon") {
    leftParts = [
      "Sysmon",
      sysmonIsAnalyzing
        ? "Analyzing"
        : sysmonError
          ? "Analysis failed"
          : sysmonSummary
            ? `${sysmonSummary.totalEvents.toLocaleString()} events`
            : "Ready",
    ];
    if (sysmonSourcePath) {
      leftParts.push(`Source ${getBaseName(sysmonSourcePath)}`);
    }
    if (sysmonIsAnalyzing) {
      rightStatusText = "Analyzing Sysmon EVTX files...";
      rightTone = "progress";
    } else if (sysmonError) {
      rightStatusText = sysmonError;
      rightTone = "error";
    } else if (sysmonSummary) {
      rightStatusText = [
        `${sysmonSummary.totalEvents.toLocaleString()} events`,
        `${sysmonSummary.uniqueProcesses.toLocaleString()} processes`,
        `${sysmonSummary.sourceFiles.length} files`,
      ].join(" | ");
    }
  } else if (activeView === "deployment") {
    leftParts = [
      "Software Deployment",
      deploymentPhase === "analyzing"
        ? "Analyzing"
        : deploymentPhase === "ready" && deploymentResult
          ? `${deploymentResult.totalFiles} files${
              deploymentResult.limitations.length > 0
                ? " (scan incomplete)"
                : ""
            }`
          : deploymentPhase === "error"
            ? "Analysis failed"
            : deploymentPhase === "empty"
              ? deploymentResult && deploymentResult.limitations.length > 0
                ? "Scan incomplete"
                : "No deployment logs found"
              : "Ready",
    ];
    if (deploymentResult) {
      rightStatusText = [
        `${deploymentResult.succeeded} succeeded`,
        `${deploymentResult.failed} failed`,
        deploymentResult.deferred > 0
          ? `${deploymentResult.deferred} deferred`
          : null,
      ]
        .filter(Boolean)
        .join(" | ");
    }
  } else if (activeView === "event-log") {
    if (evtxIsLoading) {
      leftSegments = [[{ text: "Loading..." }]];
      rightStatusText =
        evtxRecords.length > 0
          ? `${evtxRecords.length.toLocaleString()} events loaded...`
          : "Querying event logs...";
      rightTone = "progress";
    } else if (evtxSourceMode === null) {
      // Nothing is loaded, so there is nothing to count. Zeros here would read as a result.
      leftSegments = [[{ text: "Ready" }]];
    } else {
      // The event counts are the grid's rows (spec 8.14 and the acceptance "match the chip row
      // and the grid"). The bar does not recount: it reads what the workspace computed, and only
      // while that was computed for the source on screen.
      const rows = valueForGeneration(evtxVisibleSummary, evtxLoadGeneration);
      // The chain counts belong to the analysis session the workspace has on screen. They are
      // compared with that session, not with the load generation: a load that is refused or
      // fails bumps the generation and leaves the session, and its counts, on screen.
      const correlation = currentCorrelationStatus({
        analysis: evtxAnalysis,
        status: evtxCorrelationStatus,
      });
      if (rows !== null && evtxLayoutView === "correlation" && correlation !== null) {
        leftSegments = buildEvtxCorrelationSegments(correlation);
      } else {
        leftSegments = buildEvtxCountsSegments({ sourceMode: evtxSourceMode, rows });
        if (rows?.events != null && rows.events.visible !== rows.events.loaded) {
          // The chip row's "of {loaded}", for a filter that narrows the grid. It belongs to the
          // event count, so the Correlation variant, whose numbers are chains, does not carry it.
          leftTitleNote = ` (${rows.events.loaded.toLocaleString()} loaded)`;
        }
      }
      // A cancelled retry can drop the last loaded flag while the earlier records remain.
      // Their update time is still known even though the workspace withholds counts.
      const retainedLiveRecords =
        evtxSourceMode === "live" && evtxLoadedChannels.size === 0 && evtxRecords.length > 0;
      rightSegments = [
        [{ text: `${EVTX_VIEW_LABELS[evtxLayoutView]} view` }],
        ...(evtxUpdatedAt === null || (rows === null && !retainedLiveRecords)
          ? []
          : [
              [
                { text: "Updated " },
                ...formatEvtxUpdatedTime(evtxUpdatedAt, evtxTimeZoneMode),
              ] satisfies EvtxStatusSegment,
            ]),
      ];
    }
  } else if (activeView === "secureboot") {
    const sbDiagnostics = securebootResult?.diagnostics ?? [];
    const sbErrors = sbDiagnostics.filter((d) => d.severity === "error").length;
    const sbWarnings = sbDiagnostics.filter(
      (d) => d.severity === "warning",
    ).length;

    leftParts = [
      "Secure Boot",
      securebootIsAnalyzing
        ? "Analyzing"
        : securebootResult
          ? `Stage ${securebootResult.stage}`
          : "No analysis",
    ];

    if (securebootResult?.scanState.deviceName) {
      leftParts.push(securebootResult.scanState.deviceName);
    }

    if (securebootAnalysisState.phase === "analyzing") {
      rightStatusText =
        securebootAnalysisState.detail ?? securebootAnalysisState.message;
      rightTone = "progress";
    } else if (securebootAnalysisState.phase === "error") {
      rightStatusText = [
        securebootAnalysisState.message,
        securebootAnalysisState.detail,
      ]
        .filter((part): part is string => Boolean(part))
        .join(" | ");
      rightTone = "error";
    } else if (securebootResult) {
      rightStatusText = [
        `${sbDiagnostics.length} diagnostics`,
        `${sbErrors} errors`,
        `${sbWarnings} warnings`,
      ].join(" | ");
    } else {
      rightStatusText = securebootAnalysisState.message;
    }
  } else if (activeView === "dsregcmd") {
    const diagnostics = dsregcmdResult?.diagnostics ?? [];
    const errorCount = diagnostics.filter(
      (item) => item.severity === "Error",
    ).length;
    const warningCount = diagnostics.filter(
      (item) => item.severity === "Warning",
    ).length;

    leftParts = ["dsregcmd", dsregcmdIsAnalyzing ? "Analyzing" : "No analysis"];

    if (dsregcmdSourceContext.source !== null) {
      leftParts.push(`Source ${dsregcmdSourceContext.displayLabel}`);
    }

    if (dsregcmdAnalysisState.phase === "analyzing") {
      rightStatusText =
        dsregcmdAnalysisState.detail ?? dsregcmdAnalysisState.message;
      rightTone = "progress";
    } else if (dsregcmdAnalysisState.phase === "error") {
      rightStatusText = [
        dsregcmdAnalysisState.message,
        dsregcmdAnalysisState.detail,
      ]
        .filter((part): part is string => Boolean(part))
        .join(" | ");
      rightTone = "error";
    } else if (dsregcmdResult) {
      const infoCount = diagnostics.filter(
        (item) => item.severity === "Info",
      ).length;
      leftParts = [
        [
          "dsregcmd",
          dsregcmdSourceContext.displayLabel,
          dsregcmdResult.derived.joinTypeLabel,
          `MDM ${getMdmState(dsregcmdResult).label}`,
        ].join(" · "),
      ];
      rightSegments = [
        [
          { text: String(errorCount), numeric: true },
          { text: errorCount === 1 ? " error | " : " errors | " },
          { text: String(warningCount), numeric: true },
          { text: warningCount === 1 ? " warning | " : " warnings | " },
          { text: String(infoCount), numeric: true },
          { text: " info" },
        ],
      ];
    } else {
      rightStatusText = dsregcmdAnalysisState.message;
    }
  } else {
    // Workspaces without a branch above report only their view label rather
    // than borrowing another workspace's analysis state.
    leftParts = [uiChromeStatus.viewLabel];
  }

  const leftStatusText = leftSegments
    ? evtxStatusText(leftSegments)
    : leftParts.join(" • ");
  const rightDisplayText = rightSegments
    ? evtxStatusText(rightSegments)
    : rightStatusText;
  const toneIcon = rightTone ? STATUS_TONE_ICONS[rightTone] : null;

  const activeViewLabel =
    activeView === "log"
      ? "Log"
      : activeView === "intune"
        ? "Intune"
        : activeView === "new-intune"
          ? getWorkspace(activeView).label
          : activeView === "sysmon"
            ? "Sysmon Analysis"
            : activeView === "event-log"
              ? uiChromeStatus.viewLabel
              : activeView === "deployment"
                ? "Software Deployment"
                : activeView === "macos-diag"
                  ? "macOS Diagnostics"
                  : activeView === "macos-jamf"
                    ? "macOS JAMF"
                    : activeView === "secureboot"
                      ? "Secure Boot"
                      : activeView === "dsregcmd"
                        ? "dsregcmd"
                        : getWorkspace(activeView).label;

  return (
    <div
      data-testid="global-status-bar"
      data-workspace={activeView}
      style={{
        display: "flex",
        justifyContent: "space-between",
        alignItems: "center",
        padding: "0 10px",
        height: "24px",
        boxSizing: "border-box",
        backgroundColor: tokens.colorBrandBackground,
        color: foreground,
        fontSize: "12px",
        fontFamily: LOG_UI_FONT_FAMILY,
        flexShrink: 0,
        gap: "10px",
      }}
    >
      <WorkspaceStatusBarContent workspace={getWorkspace(activeView)}>
        <>
          <div
            style={{
              flex: 1,
              minWidth: "25%",
              display: "flex",
              alignItems: "center",
              gap: "8px",
              overflow: "hidden",
            }}
          >
            <Badge
              appearance="outline"
              color="brand"
              style={{ color: foreground, borderColor: foreground }}
            >
              {activeViewLabel}
            </Badge>
            <span
              data-testid="status-bar-left"
              title={`${leftStatusText}${leftTitleNote}`}
              style={{
                minWidth: 0,
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
              }}
            >
              {leftSegments ? (
                <EvtxStatusRuns segments={leftSegments} />
              ) : (
                leftStatusText
              )}
            </span>
          </div>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "10px",
              minWidth: 0,
            }}
          >
            {graphApiIndicator && (
              <span
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "4px",
                  flexShrink: 0,
                }}
                title={graphApiIndicator.title}
              >
                <span
                  style={{
                    width: "6px",
                    height: "6px",
                    borderRadius: "50%",
                    backgroundColor: graphApiIndicator.color,
                    boxShadow: `0 0 0 1px ${foreground}`,
                    display: "inline-block",
                  }}
                />
                {graphApiIndicator.label}
              </span>
            )}
            {toneIcon && (
              <toneIcon.Icon
                role="img"
                aria-label={toneIcon.label}
                style={{ flexShrink: 0 }}
              />
            )}
            <span
              data-testid="status-bar-right"
              title={rightDisplayText}
              style={{
                minWidth: 0,
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
                fontWeight: 500,
                fontVariantNumeric: "tabular-nums",
              }}
            >
              {rightSegments ? (
                <EvtxStatusRuns segments={rightSegments} />
              ) : (
                rightStatusText
              )}
            </span>
          </div>
        </>
      </WorkspaceStatusBarContent>
      {showSponsorLink && <SponsorLink foreground={foreground} />}
    </div>
  );
}
