/**
 * The right-hand rail of the Event Logs workbench (spec sections 5.2 and 8.13).
 *
 * The Details tab shows the selected Windows event ID or “Log entry” for archived text.
 * Chains shows the workspace's current correlation model.
 *
 * The Insights panel stays mounted (hidden) across tab changes, so a row click does not reset
 * its disclosures or its scroll position, and a finding card can be focused from the Details
 * callout. The Details body mounts on demand and scrolls itself under its fixed header.
 */
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  type ReactNode,
} from "react";
import { Tab, TabList, tokens } from "@fluentui/react-components";
import type { DetailContextStatus } from "./EvtxDetailContext";
import { getLogListMetrics } from "../../lib/log-accessibility";
import { useUiStore } from "../../stores/ui-store";
import { EventDiagnosisPanel, displayedFindings } from "./EventDiagnosisPanel";
import { parseEventIdSelectors, type EvtxQuickFilter } from "./evtx-filter";
import type { FindingScope } from "./evtx-insights-data";
import { EvtxDetailPane } from "./EvtxDetailPane";
import { EvtxRailChains, type RailChains } from "./EvtxRailChains";
import {
  EVTX_RAIL_TAB_IDS,
  evtxRailPanelId,
  evtxRailTabId,
  useEvtxLayoutStore,
  type EvtxRailTabId,
} from "./evtx-layout-store";
import { findRecordById, formatCount, isWindowsEvent, recordDetailsLabel } from "./evtx-insights-data";
import { readStateFor } from "./evtx-status-summary";
import { useRailTextColors } from "./evtx-rail-text";
import { showArchiveRecord } from "./evtx-select-record";
import { useEvtxStore } from "./evtx-store";
import { DERIVATION_THROTTLE_MS, useThrottledRecords } from "./evtx-throttle";
import type { DiagnosisFinding, DiagnosisSummary, EvtxRecord } from "./types";

interface EvtxInsightsRailProps {
  chains?: RailChains | null;
  /** Validated timeline session for the submitted records, in their original order. */
  contextStatus?: DetailContextStatus | null;
  unplacedLine?: string | null;
  /** Correlation still shows a previous list while the current total is known. */
  unplacedListUpdating?: boolean;
  disputedOrdinals?: ReadonlySet<number>;
  observedProcessIds?: ReadonlyMap<number, number>;
  summary: DiagnosisSummary | null;
  /** The visible records the summary was built from. */
  records: readonly EvtxRecord[];
  /** The active view can restrict navigation to its expanded rows. */
  navigationRecords?: readonly EvtxRecord[];
  /** Open log entries included separately in the analysis session. */
  scopeLogCount?: number;
  /** A source field query applies to the open logs, even if every line matches. */
  sourceScoped?: boolean;
  /** A diagnosis build is under way; `summary` is null meanwhile. */
  pending?: boolean;
  /** Why the last diagnosis build failed. */
  error?: string | null;
  /**
   * The shared keys of the gaps `summary` was built from, by input ordinal (`coverageInputKeys`).
   * Retained with the summary, so the panel claims only gaps of the summary it shows.
   */
  summaryCoverageInput?: readonly string[] | null;
}


/**
 * The one event ID a quick filter is showing, or null: the applied filter is in Event IDs mode, shows
 * what matches, and names exactly one ID (a range or a list names more, and an invalid one none).
 */
export function soleQuickFilterEventId(filter: EvtxQuickFilter): number | null {
  if (filter.mode !== "eventIds" || filter.action !== "show") return null;
  const { selectors, invalid } = parseEventIdSelectors(filter.query);
  if (invalid || selectors.length !== 1) return null;
  const [only] = selectors;
  return only.kind === "single" && only.id !== undefined ? only.id : null;
}

/**
 * The quick filter after a click on a Top event IDs row. It REPLACES the quick filter slot: mode,
 * query and action become "this ID, show" while the operator's scope, case and highlight settings
 * stay, and the filter that was there is gone (its chip changes to this one). A click on the row
 * that is the only ID shown clears the query instead, as removing the chip does.
 */
export function quickFilterAfterEventIdClick(
  applied: EvtxQuickFilter,
  shown: EvtxQuickFilter,
  eventId: number,
): EvtxQuickFilter {
  const query = soleQuickFilterEventId(applied) === eventId ? "" : String(eventId);
  return { ...shown, mode: "eventIds", action: "show", query };
}

const NO_RECORDS: readonly EvtxRecord[] = [];
const NO_FINDINGS: readonly DiagnosisFinding[] = [];

function Count({ value, size, color }: { value: number; size: number; color: string }) {
  return (
    <span
      style={{
        marginLeft: "2px",
        fontSize: `${size}px`,
        fontWeight: 400,
        fontFamily: tokens.fontFamilyNumeric,
        color,
      }}
    >
      {formatCount(value)}
    </span>
  );
}

export function EvtxInsightsRail({
  chains = null,
  contextStatus = null,
  unplacedLine = null,
  unplacedListUpdating = false,
  disputedOrdinals,
  observedProcessIds,
  summary,
  records,
  navigationRecords = records,
  scopeLogCount = 0,
  sourceScoped = false,
  pending = false,
  error = null,
  summaryCoverageInput = null,
}: EvtxInsightsRailProps) {
  const railTab = useEvtxLayoutStore((s) => s.railTab);
  const setRailTab = useEvtxLayoutStore((s) => s.setRailTab);
  const railVisible = useEvtxLayoutStore((s) => s.panels.insights);
  const announceSharedUpdates = useEvtxLayoutStore((s) => s.activeView !== "correlation");
  const storeRecords = useEvtxStore((s) => s.records);
  const selectedRecordId = useEvtxStore((s) => s.selectedRecordId);
  const selectedRecord = useMemo(
    () => findRecordById(storeRecords, selectedRecordId),
    [storeRecords, selectedRecordId],
  );
  const activeEventId = useEvtxStore((s) => soleQuickFilterEventId(s.quickFilter));
  const railText = useRailTextColors();
  const logListFontSize = useUiStore((s) => s.logListFontSize);
  const countSize = useMemo(
    () => Math.max(10, getLogListMetrics(logListFontSize).fontSize - 1),
    [logListFontSize],
  );

  // A refresh can remount the rail before the selected event arrives in a later batch.
  const isLoading = useEvtxStore((s) => s.isLoading);
  const checkSavedDetails = useRef(railTab === "details" && selectedRecordId === null);
  useEffect(() => {
    if (!checkSavedDetails.current) return;
    const emptyDetails = railTab === "details" && selectedRecordId === null;
    if (emptyDetails && isLoading) return;
    checkSavedDetails.current = false;
    if (emptyDetails) setRailTab("insights");
  }, [isLoading, railTab, selectedRecordId, setRailTab]);

  const activeTab = railTab;
  const chainsActive = railVisible && activeTab === "chains";
  const lookup = chainsActive ? chains?.lookup : null;
  const data = chains?.data;
  const counts = data?.counts;
  const awaitingItems = data?.stage === "edgesOnly" || data?.stage === "scanning";
  const budgetLimited = data?.stage === "ready" && data.scan.state === "incomplete" && data.scan.stoppedBy === "budget";
  // The first-page unplaced list is independent of the linked-item lookup budget.
  const reviewBlocked = unplacedListUpdating || (budgetLimited && (
    !chains?.model || data.updating || data.inputRecords !== records || Boolean(error) ||
    (data.unplacedList?.total ?? 0) <= 0
  ));
  // Complete edge counts can precede the list or outlive a budget-limited item scan.
  const summaryModel = awaitingItems ||
    (budgetLimited && chains?.model != null && !data.updating && data.scan.error === null && counts?.builtFor === data.builtFor)
    ? data.error === null && counts && !counts.updating && counts.edges.complete &&
      counts.edges.error === null && counts.model.edgeInputComplete &&
      !counts.gaps.global && !counts.gaps.previewCut ? counts.model : null
    : chains?.canCount ? chains.model : null;
  const summaryLinks = (awaitingItems || budgetLimited) && summaryModel
    ? summaryModel.counts.exact + summaryModel.counts.candidate : 0;
  const chainCount = summaryLinks > 0 ? summaryLinks : chains?.count ?? null;

  // The diagnosis is cleared while it rebuilds. Keep showing the previous build, marked as
  // updating, so the reader's place survives a live-tail batch; drop it on failure or no input.
  // Snapshot the counts with each completed diagnosis so a pending build cannot change its scope.
  const lastBuildRef = useRef<{
    summary: DiagnosisSummary;
    records: readonly EvtxRecord[];
    scopeCount: number | null;
    scopeTextCount: number;
    scopeLogCount: number;
    loadedCount: number | undefined;
    coverageInput: readonly string[] | null;
  } | null>(null);
  if (summary && lastBuildRef.current?.summary !== summary) {
    const { sourceMode, loadedChannels, timeRange } = useEvtxStore.getState();
    let scopeTextCount = 0;
    let loadedCount = storeRecords.length;
    if (sourceMode !== "live") {
      for (const record of records) {
        if (!isWindowsEvent(record)) scopeTextCount += 1;
      }
      if (scopeLogCount > 0) {
        for (const record of storeRecords) {
          if (!isWindowsEvent(record)) loadedCount -= 1;
        }
      }
    }
    const events = records.length - scopeTextCount;
    const eventsRead = events > 0 || readStateFor({
      sourceMode,
      loadedChannelCount: loadedChannels.size,
      records: storeRecords,
    }) === "events";
    lastBuildRef.current = {
      summary,
      records,
      scopeCount: eventsRead ? events : null,
      scopeTextCount,
      scopeLogCount,
      loadedCount: timeRange !== null || sourceScoped ? undefined : loadedCount,
      coverageInput: summaryCoverageInput,
    };
  }
  if (error || (!summary && !pending)) lastBuildRef.current = null;
  const shown = summary || (pending && !error) ? lastBuildRef.current : null;
  const shownSummary = shown?.summary ?? null;
  const sameSummary = shown?.summary === summary && shown.records === records;
  const shownDisputes = sameSummary ? disputedOrdinals : undefined;
  const updating = pending || isLoading || (shown !== null && shown.records !== records);

  // Throttle the cards and Same ID series. Details navigation follows the grid immediately.
  const insightsActive = railVisible && activeTab === "insights";
  const debouncedRecords = useThrottledRecords(records, DERIVATION_THROTTLE_MS);
  // Publish a completed diagnosis and its cards together even if the throttle still holds older
  // rows. Retain that snapshot during a refresh. Other live batches follow the throttle.
  const useSnapshot = shown && (pending || shown.records === records);
  const cardRecords = insightsActive ? (useSnapshot ? shown.records : debouncedRecords) : NO_RECORDS;

  // A finding from the previous build is not evidence for the records now shown, so the Details
  // callout waits for the new build.
  const findings = useMemo(
    () =>
      shownSummary && !updating
        ? displayedFindings(shownSummary).items
        : NO_FINDINGS,
    [shownSummary, updating],
  );

  // "Filter to {n} events": the scope is the loaded events the finding names, its title is kept as
  // written (a rebuilt diagnosis may drop the finding), and Table is shown only if it was applied.
  //
  // Both handlers read the stores when called so the panel can keep stable callbacks.
  const filterToFinding = useCallback((finding: DiagnosisFinding, scope: FindingScope) => {
    const applied = useEvtxStore.getState().setRecordScope({
      kind: "finding",
      title: finding.title,
      records: new Set(scope.records),
      references: scope.references,
      counts: scope.counts,
    });
    if (applied) useEvtxLayoutStore.getState().setActiveView("table");
  }, []);
  // A Top event IDs row replaces the quick filter with that ID, an on-load criterion: no re-query.
  const filterToEventId = useCallback((eventId: number) => {
    const state = useEvtxStore.getState();
    state.setQuickFilter(
      quickFilterAfterEventIdClick(state.quickFilter, state.quickFilterDraft ?? state.quickFilter, eventId),
    );
  }, []);

  const insightsScrollRef = useRef<HTMLDivElement>(null);
  const savedScrollRef = useRef(0);
  // Hiding the panel (another tab, or the rail toggle) drops its scroll offset in a browser, so the
  // saved offset is put back when it is shown again.
  useLayoutEffect(() => {
    const element = insightsScrollRef.current;
    if (insightsActive && element) element.scrollTop = savedScrollRef.current;
  }, [insightsActive]);

  // A rule can emit several cards with the same finding ID in one response.
  const focusRequest = useRef<{ findings: readonly DiagnosisFinding[]; index: number } | null>(null);
  useLayoutEffect(() => {
    const request = focusRequest.current;
    focusRequest.current = null;
    if (!insightsActive || !request || request.findings !== findings) return;
    const card = insightsScrollRef.current?.querySelectorAll<HTMLElement>("article[data-finding-id]")[request.index];
    card?.scrollIntoView?.({ block: "nearest" });
    card?.focus();
  }, [insightsActive, findings]);

  // No count while a rebuild is pending: the old count would read as the new build's.
  const actionableCount = updating ? null : (shownSummary?.overview.actionableFindingCount ?? null);
  const labels: Record<EvtxRailTabId, ReactNode> = {
    insights: (
      <>
        Insights
        {actionableCount !== null && (
          // The space keeps the accessible name "Insights 3" rather than "Insights3".
          <>
            {" "}
            <Count value={actionableCount} size={countSize} color={railText.secondary} />
          </>
        )}
      </>
    ),
    chains: (
      <>
        Chains
        {chainCount !== null && (
          <> <Count value={chainCount} size={countSize} color={railText.secondary} /></>
        )}
      </>
    ),
    details: selectedRecord ? recordDetailsLabel(selectedRecord) : "Details",
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      <TabList
        size="small"
        aria-label="Rail tabs"
        selectedValue={activeTab}
        onTabSelect={(_, data) => {
          checkSavedDetails.current = false;
          setRailTab(data.value as EvtxRailTabId);
        }}
        style={{
          paddingLeft: "6px",
          borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
          flexShrink: 0,
          flexWrap: "wrap",
        }}
      >
        {EVTX_RAIL_TAB_IDS.map((tab) => (
          <Tab
            key={tab}
            id={evtxRailTabId(tab)}
            value={tab}
            aria-controls={evtxRailPanelId(tab)}
            style={activeTab === tab ? { color: railText.primary } : undefined}
          >
            {labels[tab]}
          </Tab>
        ))}
      </TabList>
      <div
        ref={insightsScrollRef}
        role="tabpanel"
        id={evtxRailPanelId("insights")}
        aria-labelledby={evtxRailTabId("insights")}
        hidden={activeTab !== "insights"}
        onScroll={(event) => {
          if (activeTab === "insights") savedScrollRef.current = event.currentTarget.scrollTop;
        }}
        style={{
          flex: 1,
          minHeight: 0,
          overflowX: "hidden",
          overflowY: "auto",
          padding: "12px",
          display: activeTab === "insights" ? "block" : "none",
        }}
      >
        <EventDiagnosisPanel
          summary={shownSummary}
          chainCounts={sameSummary && summaryModel && summaryModel.totalCount > 0 ? summaryModel.counts : null}
          unplacedLine={unplacedLine}
          unplacedListUpdating={reviewBlocked}
          canOpenCorrelation={!budgetLimited}
          records={insightsActive ? shown?.records : undefined}
          chartRecords={cardRecords}
          updating={updating}
          error={error}
          scopeCount={shown?.scopeCount ?? null}
          visible={insightsActive}
          coverageInput={shown?.coverageInput ?? null}
          scopeTextCount={shown?.scopeTextCount ?? 0}
          scopeLogCount={shown?.scopeLogCount ?? 0}
          loadedCount={shown?.loadedCount}
          disputedArchiveOrdinals={shownDisputes}
          onShowArchiveRecord={showArchiveRecord}
          onFilterToFinding={filterToFinding}
          onFilterToEventId={filterToEventId}
          recordsPending={cardRecords !== records}
          activeEventId={activeEventId}
        />
      </div>
      {lookup && (
        <div style={{ color: railText.secondary, padding: "12px 12px 0", overflowWrap: "anywhere" }}>
          <span role={announceSharedUpdates ? "status" : undefined}>Looking up timeline origins...</span>{" "}
          {lookup.progress !== null && (
            <span style={{ fontFamily: tokens.fontFamilyNumeric, fontVariantNumeric: "tabular-nums" }}>
              {lookup.progress.checkedIds.toLocaleString()} of {lookup.progress.totalIds.toLocaleString()}
            </span>
          )}
        </div>
      )}
      {chainsActive && (
        <div
          role="tabpanel"
          id={evtxRailPanelId("chains")}
          aria-labelledby={evtxRailTabId("chains")}
          aria-busy={lookup ? true : undefined}
          tabIndex={0}
          style={{ flex: 1, minHeight: 0, overflowY: "auto", padding: "12px", overflowWrap: "anywhere" }}
        >
          {lookup && summaryModel && (summaryLinks > 0 || unplacedLine) && (
            <div style={{ display: "grid", gap: "6px", color: railText.secondary }}>
              {summaryLinks > 0 && (
                <>
                  <div style={{ color: railText.primary, fontVariantNumeric: "tabular-nums" }}>
                    {formatCount(summaryModel.counts.exact)} exact · {formatCount(summaryModel.counts.candidate)} candidate
                  </div>
                  <div>Waiting for timeline origins before showing chain details.</div>
                </>
              )}
              {unplacedLine && <div>{unplacedLine}</div>}
            </div>
          )}
          <EvtxRailChains
            chains={chains}
            announceSharedUpdates={announceSharedUpdates}
            selectedRecord={selectedRecord ?? null}
            disputedOrdinals={data?.inputRecords === records ? disputedOrdinals : undefined}
            canReviewUnplaced={!updating && !error && !data?.updating && !reviewBlocked}
          />
        </div>
      )}
      {activeTab === "details" && (
        <div
          role="tabpanel"
          id={evtxRailPanelId("details")}
          aria-labelledby={evtxRailTabId("details")}
          style={{ flex: 1, minHeight: 0, overflow: "hidden" }}
        >
          <EvtxDetailPane
            visibleRecords={debouncedRecords}
            navigationRecords={navigationRecords}
            findings={findings}
            onRequestFindingFocus={(finding) => {
              focusRequest.current = { findings, index: findings.indexOf(finding) };
            }}
            contextStatus={shown && !updating ? contextStatus : null}
            contextUpdating={updating && !error}
            disputedOrdinals={shownDisputes}
            observedProcessIds={sameSummary && !updating ? observedProcessIds : undefined}
            submittedRecords={updating ? NO_RECORDS : shown?.records}
          />
        </div>
      )}
    </div>
  );
}
