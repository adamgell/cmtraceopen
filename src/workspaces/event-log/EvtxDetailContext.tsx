import { createContext, useContext, useEffect, useMemo, type CSSProperties } from "react";
import { Link, tokens } from "@fluentui/react-components";
import { ArrowRight12Regular, Link12Regular } from "@fluentui/react-icons";
import type { PublishedWindowStatus } from "./evtx-correlation-window";
import { useUiStore } from "../../stores/ui-store";
import { correlationSizes } from "./EvtxCorrelationLanes";
import { EvtxKindChip } from "./EvtxKindChip";
import { scopeDisclosure } from "./evtx-correlation-copy";
import { gapsClearCompleteness, UNKNOWN_CORRELATION_GAPS } from "./evtx-correlation-gaps";
import { sessionKeyOf } from "./evtx-correlation-load";
import { openCorrelationView, useEvtxCorrelationStore, verifiedDetailChainId } from "./evtx-correlation-store";
import {
  bindDetailContext,
  citedLinkClaims,
  detailLinkTargets,
  detailLinks,
  DETAIL_CONTEXT_HALF_WIDTH_MS,
  detailContextWidening,
} from "./evtx-detail-context-model";
import { hasUsableTimestamp } from "./evtx-filter";
import { chipForOriginKind } from "./evtx-kind-chip-value";
import { evtxViewTabId, useEvtxLayoutStore } from "./evtx-layout-store";
import { useRailTextColors } from "./evtx-rail-text";
import { useEvtxStore } from "./evtx-store";
import { formatClock, timeZoneLabel } from "./evtx-time";
import { useEvtxVisualTokens } from "./evtx-visual-tokens";
import type { EvtxRecord } from "./types";
import { supportedEndpointRows } from "./evtx-correlation-chains";
import { originLabel, type TimelineCorrelationEdge, type TimelineItem } from "./unified-timeline";
import { useEvtxCorrelationData } from "./useEvtxCorrelation";
import { useEvtxCorrelationWindow } from "./useEvtxCorrelationWindow";

export const DetailLinkDemand = createContext<{
  request: (selectedId: string, peers: ReadonlySet<string>) => (() => void) | undefined;
  key: string | null;
  submitted: readonly EvtxRecord[];
  preview: readonly TimelineItem[];
  edgePreview?: readonly TimelineCorrelationEdge[];
} | null>(null);

export type DetailContextStatus = PublishedWindowStatus;

interface EvtxDetailContextProps {
  status: DetailContextStatus | null;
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

export function useWindowLinks(
  context: Parameters<typeof detailLinkTargets>[0],
  window: Parameters<typeof detailLinkTargets>[1],
  loaded: readonly EvtxRecord[],
  submitted: readonly EvtxRecord[],
  disputedOrdinals?: ReadonlySet<number>,
  observedProcessIds?: ReadonlyMap<number, number>,
) {
  const demand = useContext(DetailLinkDemand);
  const preview = demand && demand.key === window?.sessionKey && demand.submitted === submitted ? demand.preview : undefined;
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
  const disclosure = links.size > 0 ? scopeDisclosure(correlation.scope) : null;
  return { targets, requestLinks: demand?.request, links, conflicts, disclosure, correlation };
}

export function EvtxDetailContext({
  status, loaded, submitted, disputedOrdinals, observedProcessIds, selection, headingStyle,
}: EvtxDetailContextProps) {
  const visible = useEvtxLayoutStore((s) => s.panels.insights && s.railTab === "details");
  const text = useRailTextColors();
  const visuals = useEvtxVisualTokens();
  const sizes = correlationSizes(useUiStore((s) => s.logListFontSize));
  const timeZoneMode = useEvtxStore((s) => s.timeZoneMode);
  const centerMs = hasUsableTimestamp(selection) ? selection.timestampEpoch : null;
  const showContext = useMemo(
    () => visible && ((status === null && submitted.length === 0) || submitted.includes(selection)),
    [visible, status, submitted, selection],
  );
  const active = showContext && status !== null && centerMs !== null;
  const { window, reading } = useEvtxCorrelationWindow({
    status, centerMs, active, halfWidthMs: DETAIL_CONTEXT_HALF_WIDTH_MS,
    expectedTotalItems: status?.totalItems,
    widening: { ...widening, selection },
  });
  const key = sessionKeyOf(status);
  const context = useMemo(
    () => active ? bindDetailContext(
      window, key, loaded, submitted, selection, displayable, disputedOrdinals, observedProcessIds,
    ) : null,
    [active, window, key, loaded, submitted, selection, disputedOrdinals, observedProcessIds],
  );
  const { links, targets, requestLinks, disclosure, correlation } = useWindowLinks(
    context, active ? window : null, loaded, submitted, disputedOrdinals, observedProcessIds,
  );
  const counts = correlation.counts;
  const readingWindow = active && reading && Number.isSafeInteger(centerMs) && selection.originKind !== "log" &&
    status !== null && status.totalItems > 0 && status.eventItems !== 0 &&
    (requestLinks !== undefined || correlation.stage !== "unavailable");
  const readingEdges = targets?.selectedId != null && correlation.stage === "pending";
  // A retry republishes cached failures while the fresh gap page is still pending.
  const readingGaps = correlation.nextScan === null && counts?.gaps.previewCut &&
    counts.gaps !== UNKNOWN_CORRELATION_GAPS && !counts.gaps.global;
  const readingOrigins = targets?.selectedId != null && correlation.stage === "scanning" &&
    counts?.builtFor === targets.sessionKey && !counts.updating && counts.edges.complete && counts.edges.error === null &&
    // Cached origins can skip the scan while the verified model is still being built.
    (readingGaps || !gapsClearCompleteness(counts.gaps)) &&
    counts.model.linkedPairs.some(({ left, right }) =>
      (left === targets.selectedId && targets.peers.has(right)) || (right === targets.selectedId && targets.peers.has(left)));
  const busy = correlation.error === null && (readingWindow || readingEdges || readingOrigins);
  useEffect(() => {
    if (requestLinks && targets?.selectedId != null) return requestLinks(targets.selectedId, new Set(targets.peers.keys()));
  }, [requestLinks, targets]);
  if (!showContext) return null;

  const zone = active ? timeZoneLabel(timeZoneMode, centerMs) : null;
  const offsetChanges = context?.rows.some((row) => timeZoneLabel(timeZoneMode, row.timestampMs) !== zone);
  let notice: string | null = null;
  if (centerMs === null) notice = "This record has no usable timestamp and cannot be placed on the timeline.";
  else if (status === null) notice = "Event analysis is currently unavailable.";
  else if (!context) notice = "Reading context…";
  else if (window?.error) {
    notice = context.rows.length > 0
      ? "Partial context. The read failed and closer entries may be missing."
      : "Could not read context.";
  } else if (!context.nearestProven) notice = "Partial context. Closer entries may be missing.";
  else if (context.rows.length === 0) notice = "No timeline entries in this interval.";

  return (
    <section aria-label={heading} style={{ flexShrink: 0, minWidth: 0, color: text.primary }}>
      <div style={{ display: "flex", alignItems: "baseline", flexWrap: "wrap", columnGap: "6px" }}>
        <div style={headingStyle}>{heading}</div>
        {zone !== null && (
          <span style={{ marginLeft: "auto", fontSize: sizes.label, color: text.secondary }}>
            events + text logs{!offsetChanges && ` · ${zone}`}
          </span>
        )}
      </div>
      {notice && <div style={{ color: text.secondary }}>{notice}</div>}
      {context && context.rows.length > 0 && context.selected === null && (
        <div style={{ color: text.secondary }}>The selected record could not be identified in this window.</div>
      )}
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
          aria-description={busy ? "Reading the selected event’s correlation evidence." : "Switches the main view to Correlation."}
          aria-busy={busy || undefined}
          aria-disabled={busy || undefined}
          onClick={() => {
            if (busy) return;
            const live = useEvtxStore.getState();
            const current = useEvtxCorrelationStore.getState();
            const chainId = targets && !live.isLoading && live.records === loaded && live.selectedRecordId === selection.id
              ? verifiedDetailChainId(targets, correlation.model, links) : null;
            if (chainId && targets?.selected && centerMs !== null) {
              const peers = new Map([...targets.peers].filter(([, peer]) => links.has(peer)));
              openCorrelationView({
                chainId,
                targets: { ...targets, peers, verifiedRows: new Set([targets.selected, ...peers.values()]) },
                window: { startMs: centerMs - DETAIL_CONTEXT_HALF_WIDTH_MS, endMs: centerMs + DETAIL_CONTEXT_HALF_WIDTH_MS },
              });
            } else {
              if (current.unplacedOpen) current.selectChain(current.selectedChainId);
              openCorrelationView();
            }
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
