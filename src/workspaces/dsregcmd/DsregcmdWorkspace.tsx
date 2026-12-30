import {
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactElement,
} from "react";
import { Button, tokens } from "@fluentui/react-components";
import { ArrowLeft16Regular } from "@fluentui/react-icons";
import { getLogListMetrics } from "../../lib/log-accessibility";
import { DsregcmdRawInput, indexRawInput } from "./DsregcmdRawInput";
import { useUiStore } from "../../stores/ui-store";
import { save } from "@tauri-apps/plugin-dialog";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import {
  dsregcmdSectionDomId,
  useDsregcmdStore,
  type DsregcmdSectionId,
} from "./dsregcmd-store";
import { useDsregcmdDerived } from "./use-dsregcmd-derived";
import { DsregcmdEmptySourceActions } from "./DsregcmdToolbarAction";
import { DsregcmdEventLogSurface } from "./DsregcmdEventLogSurface";
import { writeTextOutputFile } from "../../lib/commands";
import { ExportPrivacyDialog } from "../../components/dialogs/ExportPrivacyDialog";
import {
  formatBool,
  formatConfidenceLabel,
  formatPhaseLabel,
  formatValue,
  getMdmVisibilityLabel,
  getSummaryText,
  getPolicyDisplayValue,
  buildTimelineItems,
  qualifyByCaptureConfidence,
  toneForCaptureConfidence,
  toneForJoinType,
  toneForMdmVisibility,
  toneForNgcReadiness,
  toneForPhase,
  toneForPrtState,
} from "./dsregcmd-formatters";
import { IssueCard } from "./DiagnosticInsightsCard";
import { FactsSection } from "./FactGroupRenderer";
import { DsregcmdVerdict } from "./DsregcmdVerdict";
import { sortDiagnostics } from "./dsregcmd-verdict";
import {
  SectionFrame,
  EmptyWorkspace,
  FlowBox,
} from "./PolicyEvidencePane";

export function DsregcmdWorkspace() {
  const result = useDsregcmdStore((s) => s.result);
  const resultRevision = useDsregcmdStore((s) => s.resultRevision);
  const rawInput = useDsregcmdStore((s) => s.rawInput);
  const sourceContext = useDsregcmdStore((s) => s.sourceContext);
  const analysisState = useDsregcmdStore((s) => s.analysisState);
  const isAnalyzing = useDsregcmdStore((s) => s.isAnalyzing);
  const [exportStatus, setExportStatus] = useState<{
    tone: "success" | "error";
    message: string;
  } | null>(null);
  const [statusExport, setStatusExport] = useState<{
    action: "copy" | "save";
    trigger: HTMLElement | null;
  } | null>(null);
  const raw = useMemo(() => indexRawInput(rawInput), [rawInput]);
  const [rawReveal, setRawReveal] = useState<{
    revision: number;
    highlighted?: ReadonlySet<number>;
  } | null>(null);
  const showRawInput = rawReveal?.revision === resultRevision;
  const showNotReported = useDsregcmdStore((s) => s.showNotReported);
  const setShowNotReported = useDsregcmdStore((s) => s.setShowNotReported);
  const activeTab = useDsregcmdStore((s) => s.activeTab);
  const setActiveTab = useDsregcmdStore((s) => s.setActiveTab);
  const setActiveSection = useDsregcmdStore((s) => s.setActiveSection);
  const navigateToSection = useDsregcmdStore((s) => s.navigateToSection);
  const pendingScrollSection = useDsregcmdStore((s) => s.pendingScrollSection);
  const clearPendingScroll = useDsregcmdStore((s) => s.clearPendingScroll);
  const scrollContainerRef = useRef<HTMLDivElement | null>(null);
  // Where the analysis view was scrolled, kept across the unmount that happens
  // while the event-log view shows so "Back to analysis" can return there.
  const analysisScrollTopRef = useRef(0);
  const restoreFocusOnBackRef = useRef(false);
  const backButtonRef = useRef<HTMLButtonElement>(null);
  const focusBackRevision = useRef<number | null>(null);
  const [linkedView, setLinkedView] = useState<{
    revision: number;
    title: string;
    ids: ReadonlySet<number>;
  } | null>(null);

  const fontSize = useUiStore((s) => getLogListMetrics(s.logListFontSize).fontSize);
  const findings = useMemo(
    () => sortDiagnostics(result?.diagnostics ?? []),
    [result?.diagnostics],
  );
  const linkedEvents = useMemo(() => {
    const events = result?.eventLogAnalysis;
    const byDiagnostic = new Map<string, Set<number>>();
    if (!events?.correlationLinks.length) return byDiagnostic;
    const occurrences = new Map<number, number>();
    for (const { id } of events.entries) {
      occurrences.set(id, (occurrences.get(id) ?? 0) + 1);
    }
    for (const link of events.correlationLinks) {
      const { linkedDiagnosticId, eventLogEntryId } = link;
      if (link.correlationKind !== "ErrorCodeMatch" || link.linkedIntuneEventId !== null ||
        !linkedDiagnosticId || occurrences.get(eventLogEntryId) !== 1) continue;
      const ids = byDiagnostic.get(linkedDiagnosticId) ?? new Set<number>();
      ids.add(eventLogEntryId);
      byDiagnostic.set(linkedDiagnosticId, ids);
    }
    return byDiagnostic;
  }, [result?.eventLogAnalysis]);
  const {
    errorCount,
    warningCount,
    displayPhase,
    displayConfidence,
    factGroups,
  } = useDsregcmdDerived();

  const summaryText = useMemo(
    () =>
      result && displayPhase && displayConfidence
        ? getSummaryText(
            result,
            sourceContext.source?.kind ?? "Unknown",
            displayPhase,
            displayConfidence,
          )
        : "",
    [displayConfidence, displayPhase, result, sourceContext.source?.kind],
  );
  const timelineItems = useMemo(
    () => (result ? buildTimelineItems(result.facts, result) : []),
    [result],
  );

  useEffect(() => {
    if (!exportStatus) {
      return undefined;
    }

    const timer = window.setTimeout(() => {
      setExportStatus(null);
    }, 5000);

    return () => {
      window.clearTimeout(timer);
    };
  }, [exportStatus]);

  const hasResult = result !== null;
  const showEventLogs = activeTab === "event-logs" && !!result?.eventLogAnalysis;

  useLayoutEffect(() => {
    if (linkedView && (!showEventLogs || linkedView.revision !== resultRevision)) setLinkedView(null);
  }, [linkedView, showEventLogs, resultRevision]);

  useLayoutEffect(() => {
    const requested = focusBackRevision.current === resultRevision;
    focusBackRevision.current = null;
    if (showEventLogs && requested) backButtonRef.current?.focus({ preventScroll: true });
  }, [showEventLogs, resultRevision]);

  useLayoutEffect(() => {
    if (!hasResult || showEventLogs || !showRawInput) setRawReveal(null);
  }, [hasResult, showEventLogs, showRawInput]);

  // Scroll-spy: the current nav item follows the first section whose top sits
  // in the upper band of the scroll container.
  useEffect(() => {
    if (!hasResult || showEventLogs) {
      return undefined;
    }
    const container = scrollContainerRef.current;
    if (!container) {
      return undefined;
    }

    const elements = Array.from(
      container.querySelectorAll<HTMLElement>("[data-dsregcmd-section]"),
    );
    const sectionOf = (element: Element) =>
      element.getAttribute("data-dsregcmd-section") as DsregcmdSectionId;
    const visible = new Set<Element>();

    // The last section can be too short to reach the upper band, so the end of
    // the scroll range selects it. Both the observer and the scroll handler
    // apply this rule so neither can overwrite the other's choice.
    const last = elements[elements.length - 1];
    const isAtEndOfRange = () =>
      container.scrollTop > 0 &&
      container.scrollTop + container.clientHeight >= container.scrollHeight - 2;

    // The observer only drives the active section; the scroll listener below
    // saves the offset and works without it.
    const observer =
      typeof IntersectionObserver === "undefined"
        ? null
        : new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            visible.add(entry.target);
          } else {
            visible.delete(entry.target);
          }
        }
        if (last && isAtEndOfRange()) {
          setActiveSection(sectionOf(last));
          return;
        }
        const first = elements.find((element) => visible.has(element));
        if (first) {
          setActiveSection(sectionOf(first));
        }
      },
      { root: container, rootMargin: "0px 0px -70% 0px", threshold: 0 },
    );
    elements.forEach((element) => observer?.observe(element));

    const handleScroll = () => {
      analysisScrollTopRef.current = container.scrollTop;
      if (last && isAtEndOfRange()) {
        setActiveSection(sectionOf(last));
      }
    };
    container.addEventListener("scroll", handleScroll, { passive: true });

    return () => {
      observer?.disconnect();
      container.removeEventListener("scroll", handleScroll);
    };
  }, [hasResult, setActiveSection, showEventLogs]);

  // A new result starts at the top.
  useEffect(() => {
    analysisScrollTopRef.current = 0;
  }, [result]);

  // Returning from the event-log view remounts the scroll container at the top;
  // put it back where the user left it.
  useLayoutEffect(() => {
    if (!hasResult || showEventLogs) {
      return;
    }
    const container = scrollContainerRef.current;
    if (container && analysisScrollTopRef.current > 0) {
      container.scrollTop = analysisScrollTopRef.current;
    }
    if (restoreFocusOnBackRef.current) {
      restoreFocusOnBackRef.current = false;
      const eventLogsLink = document.querySelector<HTMLAnchorElement>(
        `a[href="#${dsregcmdSectionDomId("event-logs")}"]`,
      );
      if (eventLogsLink) {
        eventLogsLink.focus();
      } else {
        container?.focus({ preventScroll: true });
      }
    }
  }, [hasResult, showEventLogs]);

  // A nav click may arrive while the event-log view is showing, when the target
  // section is not mounted yet; scroll once the analysis view has rendered.
  useEffect(() => {
    if (!pendingScrollSection || !hasResult || showEventLogs) {
      return;
    }
    document
      .getElementById(dsregcmdSectionDomId(pendingScrollSection))
      ?.scrollIntoView?.({ block: "start" });
    clearPendingScroll();
  }, [clearPendingScroll, hasResult, pendingScrollSection, showEventLogs]);

  useLayoutEffect(() => {
    setStatusExport(null);
    setExportStatus(null);
  }, [result, resultRevision]);

  const isCurrentAnalysis = () => {
    const current = useDsregcmdStore.getState();
    return current.result === result && current.resultRevision === resultRevision;
  };

  const setExportSuccess = (message: string) => {
    if (isCurrentAnalysis()) setExportStatus({ tone: "success", message });
  };

  const setExportError = (message: string) => {
    if (isCurrentAnalysis()) setExportStatus({ tone: "error", message });
  };

  const handleCopyJson = async () => {
    if (!result) {
      return;
    }

    try {
      await writeText(JSON.stringify(result, null, 2));
      setExportSuccess("Copied dsregcmd analysis JSON to the clipboard.");
    } catch (error) {
      console.error("[dsregcmd] failed to copy JSON export", { error });
      setExportError(
        error instanceof Error
          ? error.message
          : "Could not copy dsregcmd JSON to the clipboard.",
      );
    }
  };

  const handleCopySummary = async () => {
    if (!result) {
      return;
    }

    try {
      await writeText(summaryText);
      setExportSuccess("Copied dsregcmd summary to the clipboard.");
    } catch (error) {
      console.error("[dsregcmd] failed to copy summary export", { error });
      setExportError(
        error instanceof Error
          ? error.message
          : "Could not copy the dsregcmd summary to the clipboard.",
      );
    }
  };

  const requestStatusExport = (action: "copy" | "save", trigger: HTMLElement | null) => {
    if (!result || !isCurrentAnalysis()) return;
    if (!rawInput.trim()) {
      setExportError(`No dsregcmd status text is available to ${action}.`);
      return;
    }
    setExportStatus(null);
    setStatusExport({ action, trigger });
  };

  const exportStatusText = async () => {
    setStatusExport(null);
    if (!statusExport || !result || !isCurrentAnalysis()) return;
    const { action } = statusExport;

    try {
      if (action === "copy") {
        await writeText(rawInput);
        setExportSuccess("Copied full dsregcmd status text to the clipboard.");
        return;
      }
      const destination = await save({
        defaultPath: "dsregcmd-status-full.txt",
        filters: [{ name: "Text", extensions: ["txt"] }],
      });
      if (!destination || !isCurrentAnalysis()) return;
      await writeTextOutputFile(destination, rawInput);
      setExportSuccess("Saved full dsregcmd status text.");
    } catch {
      setExportError(`Could not ${action} full dsregcmd status text.`);
    }
  };

  const handleSaveExport = async (kind: "json" | "summary") => {
    if (!result) {
      return;
    }

    const defaultPath =
      kind === "json" ? "dsregcmd-analysis.json" : "dsregcmd-summary.txt";

    try {
      const destination = await save({
        defaultPath,
        filters:
          kind === "json"
            ? [{ name: "JSON", extensions: ["json"] }]
            : [{ name: "Text", extensions: ["txt"] }],
      });

      if (!destination || !isCurrentAnalysis()) {
        return;
      }

      const contents = kind === "json" ? JSON.stringify(result, null, 2) : summaryText;
      await writeTextOutputFile(destination, contents);
      setExportSuccess(
        `Saved ${kind === "json" ? "JSON export" : "summary export"} to ${destination}.`,
      );
    } catch (error) {
      console.error("[dsregcmd] failed to save export", { error, kind });
      setExportError(
        error instanceof Error
          ? error.message
          : `Could not save the ${kind === "json" ? "JSON" : "summary"} export.`,
      );
    }
  };

  const withPrivacyDialog = (content: ReactElement) => (
    <>
      {content}
      <ExportPrivacyDialog request={hasResult && statusExport ? {
        title: statusExport.action === "copy" ? "Copy status text" : "Save status text",
        returnFocusTo: statusExport.trigger,
        onCancel: () => setStatusExport(null),
        onConfirm: () => void exportStatusText(),
      } : null} />
    </>
  );

  if (!result && isAnalyzing) {
    return withPrivacyDialog(
      <EmptyWorkspace
        title="Analyzing dsregcmd source"
        body={
          analysisState.detail ??
          "Reading source text, extracting facts, and building the first-pass health view..."
        }
      />
    );
  }

  if (!result && analysisState.phase === "error") {
    return withPrivacyDialog(
      <EmptyWorkspace
        title="dsregcmd analysis failed"
        body={
          analysisState.detail ??
          "The selected dsregcmd source could not be analyzed."
        }
      />
    );
  }

  if (!result) {
    return withPrivacyDialog(
      <EmptyWorkspace
        title="No dsregcmd source loaded"
        body="Use the toolbar actions to analyze dsregcmd /status output. Open a bundle root, its evidence folder, or its command-output folder, or run a live capture that stages dsregcmd and registry evidence together."
      >
        <DsregcmdEmptySourceActions />
      </EmptyWorkspace>
    );
  }

  const stage = displayPhase ?? {
    phase: result.derived.dominantPhase,
    label: formatPhaseLabel(result.derived.dominantPhase),
    tone: toneForPhase(result.derived.dominantPhase),
    summary: result.derived.phaseSummary,
  };
  const confidence = displayConfidence ?? {
    confidence: result.derived.captureConfidence,
    reason: result.derived.captureConfidenceReason,
  };
  return withPrivacyDialog(
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        height: "100%",
        backgroundColor: tokens.colorNeutralBackground2,
      }}
    >
      {showEventLogs && result.eventLogAnalysis ? (
        <div
          key="event-logs"
          style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}
        >
          <div
            style={{
              padding: "4px 12px",
              flexShrink: 0,
              borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
              backgroundColor: tokens.colorNeutralBackground3,
            }}
          >
            <Button
              ref={backButtonRef}
              appearance="subtle"
              size="small"
              icon={<ArrowLeft16Regular />}
              onClick={() => {
                restoreFocusOnBackRef.current = true;
                setActiveTab("analysis");
              }}
            >
              Back to analysis
            </Button>
          </div>
          <DsregcmdEventLogSurface
            eventLogAnalysis={result.eventLogAnalysis}
            linkedView={linkedView?.revision === resultRevision ? linkedView : null}
          />
        </div>
      ) : (
      <div
        key="analysis"
        ref={scrollContainerRef}
        role="region"
        aria-label="DSRegCmd analysis"
        tabIndex={-1}
        style={{
          flex: 1,
          overflow: "auto",
          padding: "16px",
          display: "flex",
          flexDirection: "column",
          gap: "16px",
        }}
      >
        <div
          id={dsregcmdSectionDomId("overview")}
          data-dsregcmd-section="overview"
          style={{ display: "flex", flexDirection: "column", gap: "16px", flexShrink: 0 }}
        >
          <DsregcmdVerdict
            result={result}
            stage={stage}
            confidence={confidence}
            errorCount={errorCount}
            warningCount={warningCount}
            onCopySummary={handleCopySummary}
            onCopyJson={handleCopyJson}
            onStatusExport={requestStatusExport}
            onSaveExport={handleSaveExport}
            onShowRawInput={() => {
              setRawReveal({ revision: resultRevision });
              navigateToSection("export");
            }}
          />
        </div>

        <section id={dsregcmdSectionDomId("findings")} data-dsregcmd-section="findings">
          <h2 style={{ margin: 0, fontSize: 16, fontWeight: 600 }}>Findings</h2>
          <div style={{
            marginBottom: 12, color: tokens.colorNeutralForeground3, fontSize: fontSize - 1,
            fontFamily: tokens.fontFamilyNumeric, fontVariantNumeric: "tabular-nums",
          }}>
            {findings.length} · ranked by severity
          </div>
          {findings.length === 0 ? (
            <div style={{ fontSize: "13px", color: tokens.colorNeutralForeground2 }}>
              No diagnostics were produced for this dsregcmd capture.
            </div>
          ) : (
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
                gap: "12px",
              }}
            >
              {findings.map((issue) => (
                <IssueCard
                  key={`${resultRevision}:${issue.id}`}
                  issue={issue}
                  linkedEventCount={linkedEvents.get(issue.id)?.size ?? 0}
                  onOpenEvents={result.eventLogAnalysis ? (fromKeyboard) => {
                    const ids = linkedEvents.get(issue.id);
                    setLinkedView(ids ? { revision: resultRevision, title: issue.title, ids } : null);
                    focusBackRevision.current = fromKeyboard ? resultRevision : null;
                    setActiveTab("event-logs");
                  } : undefined}
                  onViewRaw={raw.hasMatch(issue.evidence)
                    ? () => setRawReveal({
                        revision: resultRevision,
                        highlighted: raw.matchingLines(issue.evidence),
                      })
                    : undefined}
                />
              ))}
            </div>
          )}
        </section>

        <div id={dsregcmdSectionDomId("facts")} data-dsregcmd-section="facts">
          <FactsSection
            groups={factGroups}
            diagnostics={result.diagnostics}
            showNotReported={showNotReported}
            setShowNotReported={setShowNotReported}
          />
        </div>

        <div id={dsregcmdSectionDomId("timeline")} data-dsregcmd-section="timeline">
        <SectionFrame
          title="Timeline"
          caption="Important timestamps surfaced from PRT, certificate, and diagnostics fields."
        >
          {timelineItems.length === 0 ? (
            <div style={{ fontSize: "13px", color: tokens.colorNeutralForeground2 }}>
              No timeline-friendly timestamps were found in this capture.
            </div>
          ) : (
            <div
              style={{ display: "flex", flexDirection: "column", gap: "10px" }}
            >
              {timelineItems.map((item, index) => {
                const palette =
                  item.tone === "warn"
                    ? { line: tokens.colorPaletteMarigoldForeground1, dot: tokens.colorPaletteMarigoldForeground1, card: tokens.colorPaletteYellowBackground1 }
                    : item.tone === "good"
                      ? { line: tokens.colorPaletteGreenForeground1, dot: tokens.colorPaletteGreenForeground1, card: tokens.colorPaletteGreenBackground1 }
                      : { line: tokens.colorNeutralStroke1, dot: tokens.colorNeutralForeground3, card: tokens.colorNeutralBackground3 };

                return (
                  <div
                    key={item.id}
                    style={{
                      display: "grid",
                      gridTemplateColumns: "20px 1fr",
                      gap: "10px",
                      alignItems: "stretch",
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        alignItems: "center",
                      }}
                    >
                      <div
                        style={{
                          width: "10px",
                          height: "10px",
                          borderRadius: tokens.borderRadiusCircular,
                          backgroundColor: palette.dot,
                          marginTop: "8px",
                        }}
                      />
                      {index < timelineItems.length - 1 && (
                        <div
                          style={{
                            flex: 1,
                            width: "2px",
                            backgroundColor: palette.line,
                            marginTop: "4px",
                          }}
                        />
                      )}
                    </div>
                    <div
                      style={{
                        border: `1px solid ${tokens.colorNeutralStroke2}`,
                        backgroundColor: palette.card,
                        padding: "10px 12px",
                      }}
                    >
                      <div
                        style={{
                          fontSize: "12px",
                          fontWeight: 700,
                          color: tokens.colorNeutralForeground1,
                        }}
                      >
                        {item.label}
                      </div>
                      <div
                        style={{
                          marginTop: "4px",
                          fontSize: "12px",
                          color: tokens.colorNeutralForeground2,
                          wordBreak: "break-word",
                        }}
                      >
                        {item.value}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </SectionFrame>
        </div>

        <div id={dsregcmdSectionDomId("flows")} data-dsregcmd-section="flows">
        <SectionFrame
          title="Flows"
          caption="Pragmatic first-pass flow boxes for registration, management, and token health."
        >
          <div
            style={{
              display: "flex",
              gap: "10px",
              flexWrap: "wrap",
              alignItems: "stretch",
            }}
          >
            <FlowBox
              title="Current phase"
              detail={`${stage.label}. ${stage.summary}`}
              tone={stage.tone}
            />
            <FlowBox
              title="Join posture"
              detail={`${result.derived.joinTypeLabel}. Azure AD joined: ${formatBool(result.facts.joinState.azureAdJoined)}. Domain joined: ${formatBool(result.facts.joinState.domainJoined)}.`}
              tone={toneForJoinType(result.derived.joinType)}
            />
            <FlowBox
              title="Device authentication"
              detail={qualifyByCaptureConfidence(
                confidence.confidence,
                `device auth status is ${formatValue(result.facts.deviceDetails.deviceAuthStatus)} and TPM protected is ${formatBool(result.facts.deviceDetails.tpmProtected)}.`,
              )}
              tone={
                !result.facts.deviceDetails.deviceAuthStatus
                  ? "neutral"
                  : result.facts.deviceDetails.deviceAuthStatus.toUpperCase() === "SUCCESS"
                    ? "good"
                    : "bad"
              }
            />
            <FlowBox
              title="Management"
              detail={qualifyByCaptureConfidence(
                confidence.confidence,
                `MDM visibility is ${getMdmVisibilityLabel(result.derived)} and compliance URL present is ${formatBool(result.derived.complianceUrlPresent)}. Missing fields are not proof that management is broken.`,
              )}
              tone={toneForMdmVisibility(result)}
            />
            <FlowBox
              title="PRT and session"
              detail={qualifyByCaptureConfidence(
                confidence.confidence,
                `PRT present is ${formatBool(result.derived.azureAdPrtPresent)}, stale is ${formatBool(result.derived.stalePrt)}, and remote SYSTEM is ${formatBool(result.derived.remoteSessionSystem)}.`,
              )}
              tone={toneForPrtState(
                result.derived.azureAdPrtPresent,
                result.derived.stalePrt,
              )}
            />
            <FlowBox
              title="NGC readiness"
              detail={qualifyByCaptureConfidence(
                confidence.confidence,
                `NGC is ${formatBool(result.facts.userState.ngcSet)}, policy enabled is ${formatValue(getPolicyDisplayValue(result.facts.userState.policyEnabled, result.policyEvidence.policyEnabled))}, PreReq Result is ${formatValue(result.facts.registration.preReqResult)}, and device eligible is ${formatBool(result.facts.userState.deviceEligible)}.`,
              )}
              tone={toneForNgcReadiness(result)}
            />
            <FlowBox
              title="Capture trust"
              detail={`${formatConfidenceLabel(confidence.confidence)} confidence. ${confidence.reason}`}
              tone={toneForCaptureConfidence(confidence.confidence)}
            />
          </div>
        </SectionFrame>
        </div>

        <SectionFrame
          title="Explainer"
          caption="Short practical notes for what this workspace is showing and how to use it."
        >
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))",
              gap: "12px",
            }}
          >
            <div
              style={{
                border: `1px solid ${tokens.colorNeutralStroke2}`,
                padding: "12px",
                backgroundColor: tokens.colorNeutralCardBackground,
              }}
            >
              <div
                style={{ fontSize: "12px", fontWeight: 700, color: tokens.colorNeutralForeground1 }}
              >
                How to read the verdict
              </div>
              <div
                style={{
                  marginTop: "8px",
                  fontSize: "12px",
                  lineHeight: 1.6,
                  color: tokens.colorNeutralForeground2,
                }}
              >
                The status chips summarize join state, device authentication,
                sign-in, management, and certificate health. Empty MDM URLs
                alone cannot tell you whether the device is enrolled.
              </div>
            </div>
            <div
              style={{
                border: `1px solid ${tokens.colorNeutralStroke2}`,
                padding: "12px",
                backgroundColor: tokens.colorNeutralCardBackground,
              }}
            >
              <div
                style={{ fontSize: "12px", fontWeight: 700, color: tokens.colorNeutralForeground1 }}
              >
                When the capture may mislead
              </div>
              <div
                style={{
                  marginTop: "8px",
                  fontSize: "12px",
                  lineHeight: 1.6,
                  color: tokens.colorNeutralForeground2,
                }}
              >
                SYSTEM and remote-session captures can distort user-scoped token
                state. Evidence bundle captures can also be older than the
                current device state, so compare timestamps before acting.
              </div>
            </div>
            <div
              style={{
                border: `1px solid ${tokens.colorNeutralStroke2}`,
                padding: "12px",
                backgroundColor: tokens.colorNeutralCardBackground,
              }}
            >
              <div
                style={{ fontSize: "12px", fontWeight: 700, color: tokens.colorNeutralForeground1 }}
              >
                Suggested next step
              </div>
              <div
                style={{
                  marginTop: "8px",
                  fontSize: "12px",
                  lineHeight: 1.6,
                  color: tokens.colorNeutralForeground2,
                }}
              >
                Start with the highest-severity issue card, validate the
                evidence line items against the grouped facts below, and then
                re-run capture after remediation to confirm the signal changes.
              </div>
            </div>
          </div>
        </SectionFrame>

        <div id={dsregcmdSectionDomId("export")} data-dsregcmd-section="export" role="region" aria-label="Export">
        <SectionFrame
          title="Export"
          caption="No-dependency export controls for handing off or attaching analysis output."
        >
          <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
            <Button
              appearance="secondary"
              onClick={() => void handleCopyJson()}
            >
              Copy JSON
            </Button>
            <Button
              appearance="secondary"
              onClick={(event) => requestStatusExport("copy", event.currentTarget)}
            >
              Copy status text
            </Button>
            <Button
              appearance="secondary"
              onClick={() => void handleCopySummary()}
            >
              Copy summary
            </Button>
            <Button
              appearance="secondary"
              onClick={() => void handleSaveExport("json")}
            >
              Save JSON...
            </Button>
            <Button
              appearance="secondary"
              onClick={(event) => requestStatusExport("save", event.currentTarget)}
            >
              Save status text...
            </Button>
            <Button
              appearance="secondary"
              onClick={() => void handleSaveExport("summary")}
            >
              Save summary...
            </Button>
            <Button
              appearance={showRawInput ? "primary" : "secondary"}
              aria-expanded={showRawInput}
              onClick={() => setRawReveal(showRawInput ? null : { revision: resultRevision })}
            >
              {showRawInput ? "Hide raw input" : "Show raw input"}
            </Button>
          </div>
          {showRawInput && (
            <DsregcmdRawInput
              lines={raw.lines}
              highlighted={rawReveal.highlighted}
              fontSize={fontSize}
            />
          )}
        </SectionFrame>
        </div>
      </div>
      )}
      <div role="status" aria-live="polite" style={{ flexShrink: 0 }}>
        {!showEventLogs && exportStatus && (
          <div
            style={{
              borderTop: `1px solid ${tokens.colorNeutralStroke2}`,
              backgroundColor: tokens.colorNeutralBackground1,
              padding: "6px 16px",
              fontSize: tokens.fontSizeBase200,
              overflowWrap: "anywhere",
              color: exportStatus.tone === "error" ? tokens.colorPaletteRedForeground1 : tokens.colorPaletteGreenForeground1,
            }}
          >
            {exportStatus.message}
          </div>
        )}
      </div>
    </div>
  );
}
