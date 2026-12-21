import { Suspense, useMemo, type ReactNode } from "react";
import { Badge, tokens } from "@fluentui/react-components";
import {
  ArrowSync12Regular,
  ErrorCircle12Regular,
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
import { useDeploymentStore } from "../../workspaces/deployment/deployment-store";
import { useSysmonStore } from "../../workspaces/sysmon/sysmon-store";
import { useEvtxStore } from "../../workspaces/event-log/evtx-store";
import { useSecureBootStore } from "../../workspaces/secureboot/secureboot-store";
import { getWorkspace } from "../../workspaces/registry";
import type { WorkspaceDefinition } from "../../workspaces/types";
import { useStatusBarForeground } from "./status-bar-foreground";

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

  const evtxRecordCount = useEvtxStore((s) => s.records.length);
  const evtxSourceMode = useEvtxStore((s) => s.sourceMode);
  const evtxIsLoading = useEvtxStore((s) => s.isLoading);
  const evtxLoadedChannelCount = useEvtxStore((s) => s.loadedChannels.size);
  const evtxLoadElapsedMs = useEvtxStore((s) => s.loadElapsedMs);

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
      streamStatus.label,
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
    leftParts = [
      uiChromeStatus.viewLabel,
      evtxIsLoading
        ? "Loading..."
        : evtxSourceMode === "live"
          ? `${evtxLoadedChannelCount} channel${evtxLoadedChannelCount !== 1 ? "s" : ""} loaded`
          : evtxSourceMode === "files"
            ? "File mode"
            : "Ready",
    ];

    if (evtxIsLoading) {
      rightStatusText =
        evtxRecordCount > 0
          ? `${evtxRecordCount.toLocaleString()} events loaded...`
          : "Querying event logs...";
      rightTone = "progress";
    } else if (evtxRecordCount > 0) {
      const timeStr =
        evtxLoadElapsedMs != null
          ? ` in ${(evtxLoadElapsedMs / 1000).toFixed(1)}s`
          : "";
      rightStatusText = `${evtxRecordCount.toLocaleString()} events${timeStr}`;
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

    leftParts = [
      "dsregcmd",
      dsregcmdIsAnalyzing
        ? "Analyzing"
        : dsregcmdResult
          ? dsregcmdResult.derived.joinTypeLabel
          : "No analysis",
    ];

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
      rightStatusText = [
        `${diagnostics.length} diagnostics`,
        `${errorCount} errors`,
        `${warningCount} warnings`,
        `PRT ${dsregcmdResult.derived.azureAdPrtPresent === null ? "unknown" : dsregcmdResult.derived.azureAdPrtPresent ? "present" : "missing"}`,
      ].join(" | ");
    } else {
      rightStatusText = dsregcmdAnalysisState.message;
    }
  } else {
    // Workspaces without a branch above report only their view label rather
    // than borrowing another workspace's analysis state.
    leftParts = [uiChromeStatus.viewLabel];
  }

  const leftStatusText = leftParts.join(" • ");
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
              minWidth: 0,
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
              title={leftStatusText}
              style={{
                minWidth: 0,
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
              }}
            >
              {leftStatusText}
            </span>
          </div>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "10px",
              flexShrink: 0,
            }}
          >
            {graphApiIndicator && (
              <span
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "4px",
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
              title={rightStatusText}
              style={{
                minWidth: 0,
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
                fontWeight: 500,
                fontVariantNumeric: "tabular-nums",
              }}
            >
              {rightStatusText}
            </span>
          </div>
        </>
      </WorkspaceStatusBarContent>
    </div>
  );
}
