import { createContext, useContext, useEffect, useMemo, type CSSProperties } from "react";
import { Link, tokens } from "@fluentui/react-components";
import { ArrowRight12Regular, Link12Regular } from "@fluentui/react-icons";
import { DETAIL_CONTEXT_ROW_CAP, type LoadedCorrelationWindow, type PublishedWindowStatus } from "./evtx-correlation-window";
import { useUiStore } from "../../stores/ui-store";
import { correlationSizes } from "./EvtxCorrelationLanes";
import { EvtxKindChip } from "./EvtxKindChip";
import { scopeDisclosure, textExclusionDisclosure, type ScopeDisclosureInput } from "./evtx-correlation-copy";
import { sessionKeyOf } from "./evtx-correlation-load";
import { openCorrelationView, useEvtxCorrelationStore } from "./evtx-correlation-store";
import { hasUnreadSources } from "./evtx-coverage";
import {
  bindDetailContext,
  citedLinkClaims,
  detailLinkEvidenceComplete,
  detailLinkTargets,
  detailLinks,
  DETAIL_CONTEXT_HALF_WIDTH_MS,
  detailContextWidening,
} from "./evtx-detail-context-model";
import { chipForOriginKind } from "./evtx-kind-chip-value";
import { evtxViewTabId, useEvtxLayoutStore } from "./evtx-layout-store";
import { useRailTextColors } from "./evtx-rail-text";
import { useEvtxStore } from "./evtx-store";
import { formatClock, submittedEventTime, timeZoneLabel } from "./evtx-time";
import { useEvtxVisualTokens } from "./evtx-visual-tokens";
import type { EvtxRecord } from "./types";
import { supportedEndpointRows } from "./evtx-correlation-chains";
import { originLabel, type TimelineCorrelationEdge, type TimelineItem } from "./unified-timeline";
import { useEvtxCorrelationData } from "./useEvtxCorrelation";
import { useEvtxCorrelationWindow } from "./useEvtxCorrelationWindow";

export const DetailLinkDemand = createContext<{
  observeWindow: (window: LoadedCorrelationWindow) => void;
  request: (selectedId: string, peers: ReadonlySet<string>) => (() => void) | undefined;
  key: string | null;
  submitted: readonly EvtxRecord[];
  scope: ScopeDisclosureInput | null;
  preview: readonly TimelineItem[];
  edgePreview?: readonly TimelineCorrelationEdge[];
} | null>(null);

export type DetailContextStatus = PublishedWindowStatus;

interface EvtxDetailContextProps {
  status: DetailContextStatus | null;
  updating?: boolean;
  loaded: readonly EvtxRecord[];
  submitted: readonly EvtxRecord[];
  disputedOrdinals?: ReadonlySet<number>;
  observedProcessIds?: ReadonlyMap<number, number>;
  selection: EvtxRecord;
  headingStyle: CSSProperties;
}

// Both placed Windows events and text log entries have a row in this section.
const displayable = () => true;
const widening = detailContextWidening(displayable);
const heading = "Context ±5 min";
const ellipsis: CSSProperties = { minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" };

function relativeTime(ms: number): string {
  const sign = ms > 0 ? "+" : "";
  return Math.abs(ms) < 1_000 ? `${sign}${ms} ms` : `${sign}${ms / 1_000} s`;
}

function readLimitNotice(window: LoadedCorrelationWindow) {
  const { halfWidthMs, windowItems, omittedItems, complete, stoppedBy } = window;
  if (stoppedBy === null || windowItems === null || omittedItems === null) return null;
  const width = halfWidthMs >= 60_000 ? `${halfWidthMs / 60_000} min` : `${halfWidthMs / 1_000} s`;
  const retained = complete && omittedItems === 0 && !window.hasUnreadGap;
  const reason = stoppedBy === "callLimit" ? "Request limit reached."
    : stoppedBy === "budget" ? "Data limit reached."
    : retained ? "Wider read failed." : "Read failed.";
  const text = retained ? `Read all entries within ±${width}. ${reason}`
    : omittedItems === 0 ? `Window ±${width}. ${reason}`
    : `${omittedItems} ${omittedItems === 1 ? "entry" : "entries"} unread within ±${width}. ${reason}`;
  return { text, retained };
}

export function useWindowSourceNotice(active: boolean) {
  const details = useEvtxStore((s) => s.coverageDetails);
  const manifest = useEvtxStore((s) => s.sourceManifest?.coverage);
  const messages = useEvtxStore((s) => s.coverageGaps);
  const tail = useEvtxStore((s) => s.tailCoverageGaps);
  return useMemo(
    () => active && hasUnreadSources(details, manifest ?? [], messages, tail)
      ? "Some sources were not fully read, so entries may be missing from this window."
      : null,
    [active, details, manifest, messages, tail],
  );
}

export function useWindowLinks(
  context: Parameters<typeof detailLinkTargets>[0],
  window: Parameters<typeof detailLinkTargets>[1],
  loaded: readonly EvtxRecord[],
  submitted: readonly EvtxRecord[],
  disputedOrdinals?: ReadonlySet<number>,
  observedProcessIds?: ReadonlyMap<number, number>,
) {
  const demand = useContext(DetailLinkDemand);
  const currentDemand = demand && demand.key === window?.sessionKey && demand.submitted === submitted ? demand : null;
  const preview = currentDemand?.preview;
  const observeWindow = context && preview ? demand?.observeWindow : undefined;
  useEffect(() => {
    if (window?.items.length && window.windowItems !== null) observeWindow?.(window);
  }, [observeWindow, window]);
  const correlation = useEvtxCorrelationData();
  const counts = correlation.counts;
  const edges = preview ? demand?.edgePreview : undefined;
  const paged = preview && counts && !counts.updating && counts.builtFor === window?.sessionKey
    ? counts.pagedClaims : undefined;
  const cited = useMemo(() => paged ?? (edges?.length ? citedLinkClaims(supportedEndpointRows(edges)) : undefined), [paged, edges]);
  const { targets, windowConflicts } = useMemo(() => {
    const windowConflicts = new Set<string>();
    const targets = detailLinkTargets(context, window, loaded, submitted, disputedOrdinals, observedProcessIds, windowConflicts, preview, cited);
    return { targets, windowConflicts };
  }, [context, window, loaded, submitted, disputedOrdinals, observedProcessIds, preview, cited]);
  const { links, conflicts } = useMemo(() => {
    const conflicts = new Set(windowConflicts);
    return { links: detailLinks(targets, correlation, conflicts), conflicts };
  }, [targets, correlation, windowConflicts]);
  useEffect(() => {
    const fields = preview ? targets?.conflictingFields : undefined;
    const verifiedRows = preview && edges?.length !== 0 ? targets?.verifiedRows : undefined;
    if (conflicts.size || fields || verifiedRows?.size) correlation.rememberLinkConflicts?.(conflicts, fields, verifiedRows);
  }, [conflicts, correlation, preview, targets, edges]);
  const scope = currentDemand?.scope;
  // A failed lookup can leave older detail on screen alongside counts for this window.
  const lookupFailed = correlation.stage === "edgesOnly" && correlation.error !== null &&
    currentDemand !== null && counts?.builtFor === currentDemand.key && !counts.updating;
  const currentSelection = targets?.selected && targets.verifiedRows.has(targets.selected) &&
    (!correlation.updating || lookupFailed) && !counts?.updating;
  const disclosure = links.size > 0 ? scopeDisclosure(correlation.scope)
    : currentSelection && scope && scope.visibleCount !== null ? textExclusionDisclosure(scope) : null;
  const linksIncomplete = currentSelection && targets?.selectedId != null && currentDemand !== null &&
    (lookupFailed || (correlation.stage === "ready" && correlation.builtFor === currentDemand.key &&
      correlation.inputRecords === currentDemand.submitted &&
      (!detailLinkEvidenceComplete(correlation) || correlation.gaps.originIds.has(targets.selectedId) ||
        [...targets.peers.keys()].some(id => correlation.gaps.originIds.has(id)))));
  return { targets, requestLinks: demand?.request, links, conflicts, disclosure, linksIncomplete };
}

export function EvtxDetailContext({
  status, updating = false, loaded, submitted, disputedOrdinals, observedProcessIds, selection, headingStyle,
}: EvtxDetailContextProps) {
  const visible = useEvtxLayoutStore((s) => s.panels.insights && s.railTab === "details");
  const text = useRailTextColors();
  const visuals = useEvtxVisualTokens();
  const sizes = correlationSizes(useUiStore((s) => s.logListFontSize));
  const timeZoneMode = useEvtxStore((s) => s.timeZoneMode);
  const centerMs = submittedEventTime(selection);
  const showContext = useMemo(
    () => visible && ((status === null && submitted.length === 0) || submitted.includes(selection)),
    [visible, status, submitted, selection],
  );
  const active = showContext && !updating && status !== null && centerMs !== null;
  const { window: lastWindow, reading } = useEvtxCorrelationWindow({
    status, centerMs, active, halfWidthMs: DETAIL_CONTEXT_HALF_WIDTH_MS,
    expectedTotalItems: status?.totalItems,
    widening: { ...widening, selection },
  });
  const window = reading ? null : lastWindow;
  const key = sessionKeyOf(status);
  const context = useMemo(
    () => active ? bindDetailContext(
      window, key, loaded, submitted, selection, displayable, disputedOrdinals, observedProcessIds,
    ) : null,
    [active, window, key, loaded, submitted, selection, disputedOrdinals, observedProcessIds],
  );
  const sourceNotice = useWindowSourceNotice(context !== null && window?.windowItems != null);
  const { links, targets, requestLinks, disclosure, linksIncomplete } = useWindowLinks(
    context, active ? window : null, loaded, submitted, disputedOrdinals, observedProcessIds,
  );
  useEffect(() => {
    if (requestLinks && targets?.selectedId != null) return requestLinks(targets.selectedId, new Set(targets.peers.keys()));
  }, [requestLinks, targets]);
  if (!showContext) return null;

  const zone = active ? timeZoneLabel(timeZoneMode, centerMs) : null;
  const offsetChanges = context?.rows.some((row) => timeZoneLabel(timeZoneMode, row.timestampMs) !== zone);
  let notice: string | null = null;
  if (centerMs === null) notice = "This record has no usable timestamp and cannot be placed on the timeline.";
  else if (updating) notice = "Updating event analysis…";
  else if (status === null) notice = "Event analysis is currently unavailable.";
  else if (!context) notice = "Reading context…";
  else if (window?.error) {
    notice = context.rows.length > 0
      ? "Partial context. The read failed and closer entries may be missing."
      : "Could not read context.";
  } else if (!context.nearestProven) notice = "Partial context. Closer entries may be missing.";
  else if (context.rows.length === 0) notice = "No timeline entries in this interval.";
  else if (context.rows.length === DETAIL_CONTEXT_ROW_CAP) notice = `Showing the nearest ${DETAIL_CONTEXT_ROW_CAP} entries.`;

  const readLimit = context && window ? readLimitNotice(window) : null;
  const busy = (updating && centerMs !== null) || (active && !context);
  return (
    <section aria-label={heading} aria-busy={busy || undefined} style={{ flexShrink: 0, minWidth: 0, color: text.primary }}>
      <div style={{ display: "flex", alignItems: "baseline", flexWrap: "wrap", columnGap: "6px" }}>
        <div style={headingStyle}>{heading}</div>
        {zone !== null && (
          <span style={{ marginLeft: "auto", fontSize: sizes.label, color: text.secondary }}>
            events + text logs{!offsetChanges && ` · ${zone}`}
          </span>
        )}
      </div>
      {/* A wider request can stop after every row in the retained interval was read. */}
      {!readLimit?.retained && notice && <div style={{ color: text.secondary }}>{notice}</div>}
      {readLimit && <div style={{ color: text.secondary }}>{readLimit.text}</div>}
      {sourceNotice && <div style={{ color: text.secondary }}>{sourceNotice}</div>}
      {context && context.rows.length > 0 && context.selected === null && (
        <div style={{ color: text.secondary }}>The selected record could not be identified in this window.</div>
      )}
      {linksIncomplete && <div style={{ color: text.secondary }}>Link information is incomplete. Nearby entries are shown by time.</div>}
      {disclosure && <div style={{ color: text.secondary }}>{disclosure.strengthNote}</div>}
      {disclosure?.textLogNote && <div style={{ color: text.secondary }}>{disclosure.textLogNote}</div>}
      {context && centerMs !== null && context.rows.length > 0 && (
        <ol style={{
          listStyle: "none", padding: 0, margin: 0, overflow: "hidden", lineHeight: 1.4,
          backgroundColor: tokens.colorNeutralBackground1,
          border: `1px solid ${tokens.colorNeutralStroke2}`, borderRadius: "6px",
        }}>
          {context.rows.map((item, index) => {
            const current = item === context.selected;
            const link = links.get(item);
            const linkLabel = link && `${visuals.strengths[link].label} link to selected event`;
            const secondary = current ? visuals.selection.foreground : text.cardSecondary;
            const source = originLabel(item.origin);
            return (
              <li
                key={index}
                aria-current={current || undefined}
                style={{
                  padding: "4px 8px",
                  backgroundColor: current ? visuals.selection.background : undefined,
                  color: current ? visuals.selection.foreground : text.primary,
                  boxShadow: current ? `inset 3px 0 0 ${visuals.selection.border}` : undefined,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                  <span style={{
                    width: "8ch", minWidth: "52px", flexShrink: 0, color: secondary,
                    fontFamily: tokens.fontFamilyNumeric, fontVariantNumeric: "tabular-nums", fontSize: sizes.label,
                  }}>
                    {formatClock(item.timestampMs, timeZoneMode, true)}
                  </span>
                  <EvtxKindChip chip={chipForOriginKind(item.origin.kind)} />
                  {link && (
                    <span role="img" aria-label={linkLabel} title={linkLabel} style={{
                      display: "inline-flex", flexShrink: 0, color: visuals.strengthBars[link],
                      borderBottom: `1px ${visuals.strengths[link].borderStyle} currentColor`,
                    }}>
                      <Link12Regular aria-hidden="true" />
                    </span>
                  )}
                  <span title={item.message} style={{ ...ellipsis, fontSize: Math.max(10, sizes.lane) }}>
                    {item.message || "Message unavailable"}
                  </span>
                </div>
                <div style={{ display: "flex", gap: "6px", fontSize: sizes.label, color: secondary }}>
                  <span style={{ flexShrink: 0, fontVariantNumeric: "tabular-nums" }}>
                    {relativeTime(item.timestampMs - centerMs)}
                  </span>
                  {offsetChanges && <span style={{ flexShrink: 0 }}>{timeZoneLabel(timeZoneMode, item.timestampMs)}</span>}
                  <span title={source} style={ellipsis}>{source}</span>
                  {current && <strong style={{ flexShrink: 0 }}>Selected</strong>}
                </div>
              </li>
            );
          })}
        </ol>
      )}
      <div style={{ padding: "6px 10px 8px" }}>
        <Link
          as="button"
          type="button"
          aria-description="Switches the main view to Correlation."
          onClick={() => {
            const selection = useEvtxCorrelationStore.getState();
            if (selection.unplacedOpen) selection.selectChain(selection.selectedChainId);
            openCorrelationView();
            document.getElementById(evtxViewTabId("correlation"))?.focus();
          }}
          style={{
            fontSize: Math.max(10, sizes.lane),
            fontWeight: 600,
            color: tokens.colorBrandForegroundLink,
            fontFamily: "inherit",
          }}
        >
          Open full correlation timeline{" "}
          <ArrowRight12Regular aria-hidden="true" style={{ verticalAlign: "middle" }} />
        </Link>
      </div>
    </section>
  );
}
