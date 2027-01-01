import { useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Button, Dropdown, Option, tokens } from "@fluentui/react-components";
import { ChevronDown12Regular, ChevronUp12Regular, Dismiss12Regular } from "@fluentui/react-icons";
import type { LoadedCorrelationWindow, PublishedWindowStatus } from "./evtx-correlation-window";
import type { LogEntry } from "../../types/log";
import { bundleOfSource } from "./evtx-collector-bundle";
import { useUiStore } from "../../stores/ui-store";
import { EvtxCorrelationLanes, correlationSizes } from "./EvtxCorrelationLanes";
import { chainKeyEvidence } from "./evtx-correlation-chains";
import { coverageGapNotice, edgeInputNotice, keyKindLabel, scopeDisclosure, unresolvedNotice, whyStatement } from "./evtx-correlation-copy";
import { describeUnplaced, notPlacedLabel } from "./evtx-unplaced";
import { activeDockChain, buildDockPlot, dockEdgesComplete } from "./evtx-correlation-dock-model";
import { recordOrdinal, sessionKeyOf } from "./evtx-correlation-load";
import { isRecordVisible, isUniqueArchiveTarget, selectRecordAndShowDetails, showArchiveRecord } from "./evtx-select-record";
import { openCorrelationView } from "./evtx-correlation-store";
import { chainTitle, entriesText, keyHeader, laneKeyOf, type PlotMarker } from "./evtx-correlation-view-model";
import { bindWindowSelection } from "./evtx-detail-context-model";
import { useWindowLinks } from "./EvtxDetailContext";
import { findRecordById, recordDetailsLabel } from "./evtx-insights-data";
import { EVTX_DOCK_WINDOW_OPTIONS_MS, evtxPanelToggleId, evtxViewTabId, useEvtxLayoutStore } from "./evtx-layout-store";
import { hasUnreadSources } from "./evtx-coverage";
import { useEvtxStore } from "./evtx-store";
import { formatClock, formatEventTime, submittedEventTime, timeZoneLabel } from "./evtx-time";
import { useRailTextColors } from "./evtx-rail-text";
import { useEvtxVisualTokens } from "./evtx-visual-tokens";
import type { EvtxRecord } from "./types";
import { useEvtxCorrelationData } from "./useEvtxCorrelation";
import { useEvtxCorrelationWindow } from "./useEvtxCorrelationWindow";

function windowLabel(ms: number): string {
  return ms % 60_000 === 0 ? `±${ms / 60_000} min` : `±${ms / 1_000} s`;
}

function windowReadNotice(window: LoadedCorrelationWindow): string {
  const { stoppedBy, windowItems, omittedItems } = window;
  const reason = stoppedBy === "callLimit" ? "The request limit was reached."
    : stoppedBy === "budget" ? "The byte budget cannot cover another full page."
    : windowItems === null ? "Could not read the correlation window."
    : "Could not read more entries.";
  if (window.complete || windowItems === null || omittedItems === null) return reason;
  return `Incomplete window. ${reason} Read ${window.items.length.toLocaleString()} of ${windowItems.toLocaleString()}. ${omittedItems.toLocaleString()} omitted.`;
}

interface DockProps {
  nowEpoch: number;
  analysisPending?: boolean;
  status: PublishedWindowStatus | null;
  submitted: readonly EvtxRecord[];
  submittedEntries?: readonly LogEntry[];
  disputedOrdinals?: ReadonlySet<number>;
  observedProcessIds?: ReadonlyMap<number, number>;
}

export default function EvtxCorrelationDock({
  nowEpoch, analysisPending = false, status, submitted, submittedEntries, disputedOrdinals: suppliedDisputes, observedProcessIds,
}: DockProps) {
  const controlsId = useId();
  const bodyId = useId();
  const sizes = correlationSizes(useUiStore((s) => s.logListFontSize));
  const font = sizes.f;
  const visuals = useEvtxVisualTokens();
  const { primary } = useRailTextColors();
  const visible = useEvtxLayoutStore((s) => s.panels.dock);
  const loaded = useEvtxStore((s) => s.records);
  const sourceMode = useEvtxStore((s) => s.sourceMode);
  const timeWindow = useEvtxStore((s) => s.timeWindow);
  const selectedId = useEvtxStore((s) => s.selectedRecordId);
  const timeZoneMode = useEvtxStore((s) => s.timeZoneMode);
  const selection = useMemo(() => findRecordById(loaded, selectedId), [loaded, selectedId]);
  const centerMs = selection ? submittedEventTime(selection) : null;
  const data = useEvtxCorrelationData();
  const disputedOrdinals = useMemo(() => {
    const current = data.currentDisputedOrdinals;
    if (!current?.size || current === suppliedDisputes) return suppliedDisputes;
    if (!suppliedDisputes?.size) return current;
    return new Set([...suppliedDisputes, ...current]);
  }, [suppliedDisputes, data.currentDisputedOrdinals]);
  const halfWidthMs = useEvtxLayoutStore((s) => s.dockWindowMs);
  const collapsed = useEvtxLayoutStore((s) => s.dockCollapsed);
  const setWindow = useEvtxLayoutStore((s) => s.setDockWindowMs);
  const setCollapsed = useEvtxLayoutStore((s) => s.setDockCollapsed);
  const active = useMemo(() => visible && !collapsed && status !== null && centerMs !== null &&
    selection !== null && submitted.includes(selection), [visible, collapsed, status, centerMs, selection, submitted]);
  const details = useEvtxStore((s) => s.coverageDetails);
  const manifest = useEvtxStore((s) => s.sourceManifest?.coverage);
  const messages = useEvtxStore((s) => s.coverageGaps);
  const tail = useEvtxStore((s) => s.tailCoverageGaps);
  const unreadSources = useMemo(
    () => active && hasUnreadSources(details, manifest ?? [], messages, tail),
    [active, details, manifest, messages, tail],
  );
  const read = useEvtxCorrelationWindow({ status, centerMs, halfWidthMs, active, expectedTotalItems: status?.totalItems });
  const key = sessionKeyOf(status);
  const window = active && !read.reading && read.window?.sessionKey === key &&
    read.window.centerMs === centerMs && read.window.halfWidthMs === halfWidthMs ? read.window : null;
  const binding = useMemo(() => bindWindowSelection(
    window, key, loaded, submitted, selection,
    ({ logInput, origin, timestampMs }) => {
      if (logInput?.kind !== "entry") return true;
      if (origin.kind !== "log" || !Number.isSafeInteger(logInput.ordinal) || logInput.ordinal < 0) return false;
      const entry = submittedEntries?.[logInput.ordinal];
      if (!entry || entry.timestamp === null || entry.timestamp !== timestampMs) return false;
      const source = entry.sourceFile ?? entry.filePath;
      return origin.recordId === entry.id && origin.line === entry.lineNumber &&
        origin.file === entry.filePath && origin.source === source &&
        origin.component === entry.component && origin.machine === null &&
        origin.bundle === (bundleOfSource(source) ?? bundleOfSource(entry.filePath));
    },
    disputedOrdinals, observedProcessIds,
  ), [window, key, loaded, submitted, selection, submittedEntries, disputedOrdinals, observedProcessIds]);
  const analysisNotice = useMemo(() => {
    if (!window || data.updating || data.builtFor !== key || data.inputRecords !== submitted || !data.model) return null;
    const scope = scopeDisclosure(data.scope);
    // The dock needs the analysis count only, so skip building preview rows.
    const unplaced = describeUnplaced(data.unplacedList, 0);
    return [
      dockEdgesComplete(data) ? null : edgeInputNotice(data.model) ?? "Correlation evidence is incomplete.",
      coverageGapNotice(data.gaps),
      scope?.strengthNote,
      scope?.textLogNote,
      unplaced.present ? `${notPlacedLabel(unplaced)} in this analysis.` : null,
    ].filter(Boolean).join(" ");
  }, [window, data, key, submitted]);
  const { conflicts } = useWindowLinks(binding, window, loaded, submitted, disputedOrdinals, observedProcessIds);
  const plot = useMemo(() => buildDockPlot(binding, data, conflicts), [binding, data, conflicts]);
  const chain = useMemo(() => activeDockChain(binding, data, conflicts), [binding, data, conflicts]);
  // Count observations before excluding disputed markers and applying the lane limit.
  const observedSources = useMemo(() => window
    ? new Set(window.items.map(item => laneKeyOf(item.origin))).size : 0, [window]);
  const memberNotice = useMemo(() => {
    if (!chain || !binding) return null;
    const { window, occurrences } = binding;
    let missing = 0;
    for (const id of chain.memberIds) {
      if (occurrences.has(id)) continue;
      const item = data.itemsById.get(id);
      if (item && (!window.complete || item.timestampMs < window.startMs || item.timestampMs > window.endMs)) missing++;
    }
    if (!missing) return null;
    const where = window.complete ? "outside this window" : "not among the entries read";
    return `${missing.toLocaleString()} of ${entriesText(chain.memberIds.length)} ${missing === 1 ? "is" : "are"} ${where}.`;
  }, [chain, binding, data.itemsById]);
  const evidence = useMemo(() => chain && chainKeyEvidence(chain), [chain]);
  const header = evidence && keyHeader(evidence.keys);
  const badge = chain && visuals.strengths[chain.strength];
  const [inspection, inspect] = useState<{ marker: PlotMarker; refused: boolean } | null>(null);
  const tryActivateMarker = (marker: PlotMarker): boolean => {
    const { item } = marker;
    const live = useEvtxStore.getState();
    if (!binding?.selected || live.isLoading || live.records !== loaded ||
        live.selectedRecordId !== selectedId || item.timestampMs !== marker.timestampMs) return false;
    const ordinal = recordOrdinal(item);
    if (ordinal === undefined || disputedOrdinals?.has(ordinal) ||
        (item !== binding.selected && (!binding.timestampComplete(item.timestampMs) ||
          !binding.nearbyCandidates().includes(item)))) return false;
    const record = binding.inputRecords[ordinal];
    if (!record) return false;
    const anchor = live.sourceMode === sourceMode && live.timeWindow === timeWindow ? nowEpoch : undefined;
    if (item.origin.kind === "log") {
      return record.timestampEpoch === marker.timestampMs && isUniqueArchiveTarget(record, submitted) &&
        binding.verifyArchive(item) !== null && showArchiveRecord(record, anchor);
    }
    if (item.logInput !== undefined || record.originKind === "log" ||
        submitted.some((row, index) => index !== ordinal && row.id === record.id)) return false;
    if (item === binding.selected ? record !== selection : !binding.verifiedEvent(item)) return false;
    const owners = live.records.filter(row => row.id === record.id);
    if (owners.length !== 1 || owners[0] !== record || !isRecordVisible(record, live, anchor)) return false;
    selectRecordAndShowDetails(record.id);
    return true;
  };
  const activateMarker = (marker: PlotMarker) => {
    const standalone = marker.item.origin.kind === "log" && marker.item.logInput?.kind === "entry";
    inspect({ marker, refused: !standalone && !tryActivateMarker(marker) });
  };
  const toggle = useRef<HTMLButtonElement>(null);
  const detached = useRef<HTMLButtonElement | null>(null);
  const openButton = useRef<HTMLButtonElement | null>(null);
  const retryButton = useRef<HTMLButtonElement | null>(null);
  const bindAction = (button: typeof openButton, node: HTMLElement | null) => {
    const prior = button.current;
    if (!node && prior && prior.ownerDocument.activeElement === prior && prior.ownerDocument.hasFocus()) {
      detached.current = prior;
    }
    button.current = node instanceof HTMLButtonElement ? node : null;
  };
  const focusHeader = () => toggle.current?.focus({ preventScroll: true });
  useLayoutEffect(() => {
    const previous = detached.current;
    detached.current = null;
    if (!previous || previous.isConnected) return;
    const doc = previous.ownerDocument;
    if (doc.hasFocus() && (!doc.activeElement || doc.activeElement === doc.body)) focusHeader();
  });
  const markerName = (marker: PlotMarker) => [
    marker.entry, marker.level, formatEventTime(marker.timestampMs, timeZoneMode), marker.message,
    marker.linkLabel ?? (marker.item === binding?.selected ? "Selected" : "Chain entry"),
  ].join(", ");
  const preparing = visible && !collapsed && centerMs !== null && status === null && analysisPending;
  const busy = preparing || (active && window === null);
  const notice = !selection ? "Select an entry to see its time window."
    : centerMs === null ? selection.originKind === "log"
      ? "This log entry has no timestamp; it cannot be placed."
      : "This event has no timestamp; it cannot be placed."
    : preparing ? "Preparing the event analysis…"
    : !status ? "No current analysis is available."
    : !active ? "The selected entry is outside the current analysis."
    : !window ? "Reading the correlation window…"
    : !window.complete || window.stoppedBy !== null ? windowReadNotice(window)
    : !plot || !binding?.selected ? "The selected entry could not be verified in this window."
    : window.items.length === 1 ? `No other entries in this view within ${windowLabel(halfWidthMs)}.` : null;
  const close = () => {
    useEvtxLayoutStore.getState().setPanel("dock", false);
    document.getElementById(evtxPanelToggleId("dock"))?.focus();
  };

  return (
    <section aria-label="Correlation dock" aria-busy={busy} style={{ color: primary }}>
      <div style={{
        display: "flex", alignItems: "center", gap: "10px", padding: "6px 12px",
        position: "sticky", top: 0, zIndex: 1, minWidth: "max-content",
        backgroundColor: tokens.colorNeutralBackground2,
      }}>
        <span style={{ fontSize: `${font - 1}px`, fontWeight: 600 }}>Correlation</span>
        <span style={{ fontSize: sizes.lane, marginRight: "auto", fontFamily: tokens.fontFamilyNumeric }}>
          {selection && centerMs !== null && (
            <>around {recordDetailsLabel(selection)} · {formatClock(centerMs, timeZoneMode, true)} {timeZoneLabel(timeZoneMode, centerMs)}
              {plot && ` · ${plot.lanes.length} ${plot.lanes.length === 1 ? "source" : "sources"} shown`}
              {plot && window && (observedSources > plot.lanes.length || !window.complete) &&
                ` · ${window.complete ? "" : "at least "}${observedSources.toLocaleString()} ${observedSources === 1 ? "source" : "sources"} in this window`}</>
          )}
        </span>
        <div id={controlsId} hidden={collapsed}>
          {!collapsed && (
            <Dropdown
              aria-label="Correlation window"
              size="small"
              style={{ minWidth: "96px" }}
              button={{ style: { fontSize: `${font - 2}px` } }}
              value={windowLabel(halfWidthMs)}
              selectedOptions={[String(halfWidthMs)]}
              onOptionSelect={(_, data) => {
                if (data.optionValue !== undefined) setWindow(Number(data.optionValue));
              }}
            >
              {EVTX_DOCK_WINDOW_OPTIONS_MS.map((ms) => (
                <Option key={ms} value={String(ms)} text={windowLabel(ms)} style={{ fontSize: `${font - 2}px` }}>
                  {windowLabel(ms)}
                </Option>
              ))}
            </Dropdown>
          )}
        </div>
        {chain && (
          <Button key={`${key}:${chain.id}`} size="small" ref={(node) => bindAction(openButton, node)} onClick={() => {
            openCorrelationView(chain.id);
            document.getElementById(evtxViewTabId("correlation"))?.focus();
          }}>Open in Correlation view</Button>
        )}
        <Button
          ref={toggle}
          size="small"
          appearance="subtle"
          icon={collapsed ? <ChevronUp12Regular /> : <ChevronDown12Regular />}
          aria-label={collapsed ? "Expand correlation" : "Collapse correlation"}
          aria-expanded={!collapsed}
          aria-controls={`${controlsId} ${bodyId}`}
          onClick={() => setCollapsed(!collapsed)}
        />
        <Button
          size="small"
          appearance="subtle"
          icon={<Dismiss12Regular />}
          aria-label="Close correlation dock"
          onClick={close}
        />
      </div>
      <div id={bodyId} hidden={collapsed} style={{ margin: "0 12px 8px", fontSize: sizes.lane, overflowWrap: "anywhere" }}>
        {!collapsed && (
          <>
            {notice && <div role="status">{notice}</div>}
            {analysisNotice && <div role="status">{analysisNotice}</div>}
            {window && unreadSources && (
              <div role="status">Some sources were not fully read, so entries may be missing from this window.</div>
            )}
            {window?.stoppedBy === "error" && (
              <Button size="small" ref={(node) => bindAction(retryButton, node)} onClick={read.retry}>
                Retry window
              </Button>
            )}
            {plot && (
              <>
                <EvtxCorrelationLanes compact plot={plot} builtFor={key} timeZoneMode={timeZoneMode}
                  sizes={{ ...sizes, lane: sizes.label }} label={`Correlation window ${windowLabel(halfWidthMs)}`}
                  markerName={markerName} onActivate={binding?.selected ? activateMarker : undefined}
                  onEscape={focusHeader} detachedMarkerRef={detached} />
                {inspection && plot.lanes.some((lane) => lane.markers.includes(inspection.marker)) && (
                  <div role="status">
                    {markerName(inspection.marker)}
                    {inspection.refused && `. The original ${inspection.marker.item.origin.kind} record could not be verified.`}
                  </div>
                )}
                {(plot.omittedMarkers + plot.omittedNearby > 0 || plot.omittedConnectors > 0) && (
                  <div>{plot.omittedMarkers + plot.omittedNearby} {plot.omittedMarkers + plot.omittedNearby === 1 ? "marker" : "markers"} and{" "}
                    {plot.omittedConnectors} {plot.omittedConnectors === 1 ? "connector" : "connectors"} omitted.</div>
                )}
                {chain && badge && evidence && (
                  <div style={{ marginTop: 4 }}>
                    <span style={{ padding: "1px 6px", borderRadius: 8, fontWeight: 700, fontSize: sizes.label,
                      color: badge.foreground, backgroundColor: badge.background,
                      border: `1px ${badge.borderStyle} ${badge.border}` }}>{badge.label}</span>{" "}
                    <strong>{chainTitle(chain)}</strong>{" "}
                    {header && <code title={header.value}>key: {keyKindLabel(header.kind)} {header.shortValue}
                      {header.more > 0 && ` +${header.more} more`}</code>}
                    {evidence.partial ? <div>{whyStatement(chain, evidence)}</div> : (
                      <ol aria-label="Chain entries in this window" style={{ margin: "4px 0", paddingLeft: 20 }}>
                        {plot.members.slice(0, 4).map((marker) => (
                          <li key={marker.id}>{formatClock(marker.timestampMs, timeZoneMode, true)} · {marker.entry} · {marker.message}</li>
                        ))}
                      </ol>
                    )}
                    {plot.members.length > 4 && !evidence.partial && <div>+{plot.members.length - 4} more shown on the plot</div>}
                    {memberNotice && <div>{memberNotice}</div>}
                    {unresolvedNotice(chain, data.unplaced)}
                  </div>
                )}
                {plot.nearby.length > 0 && <div>Also nearby: {plot.nearby.slice(0, 4).map((marker) => marker.entry).join(" · ")}
                  {plot.nearby.length > 4 && ` +${plot.nearby.length - 4} more`}</div>}
              </>
            )}
          </>
        )}
      </div>
    </section>
  );
}
