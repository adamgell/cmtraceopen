import { useMemo, useRef } from "react";
import type { LogEntry } from "../../types/log";
import type { EvtxRecord } from "./types";
import { buildOriginIndex } from "./evtx-origin-record";
import { conflictingUnplacedInputs, FullMessage, messagePreview } from "./EvtxFullMessage";
import { messagePreviewProps, unplacedMessageNotice } from "./evtx-unplaced";
import { EvtxKindChip } from "./EvtxKindChip";
import { chipForOriginKind } from "./evtx-kind-chip-value";
import { Button, tokens } from "@fluentui/react-components";
import { useVirtualizer } from "@tanstack/react-virtual";

import { LOG_MONOSPACE_FONT_FAMILY, LOG_UI_FONT_FAMILY, getLogListMetrics } from "../../lib/log-accessibility";
import { useUiStore } from "../../stores/ui-store";
import { buildCorrelationChains, timelineEdgeStrength } from "./evtx-correlation-chains";
import { formatEventTime } from "./evtx-time";
import { knownTotal } from "./evtx-correlation-load";
import { useEvtxStore } from "./evtx-store";
import { useUnifiedTimelinePaging, type UnifiedTimelineSource } from "./useUnifiedTimelinePaging";
import {
  isEventOrigin,
  originContext,
  originDetail,
  originLabel,
  type TimelineCorrelationEdge,
  type TimelineSeverity,
  type UnifiedTimeline,
} from "./unified-timeline";
import { EVENT_LOG_TIMELINE_PREVIEW_ITEM_LIMIT } from "./evtx-timeline-paging";

const EDGE_EVIDENCE_ROWS_SHOWN = 100;

const COLUMN_WIDTH = { kind: 40, time: 175, origin: 220, context: 180 };
const COLUMN_GAP = 10;
const ROW_PADDING_X = 12;
const SEVERITY_BORDER = 4;
const MESSAGE_MIN_EM = 12;
const FIXED_ROW_WIDTH = COLUMN_WIDTH.kind + COLUMN_WIDTH.time + COLUMN_WIDTH.origin + COLUMN_WIDTH.context
  + 4 * COLUMN_GAP + 2 * ROW_PADDING_X + SEVERITY_BORDER;

const SEVERITY_COLORS: Record<TimelineSeverity, string> = {
  critical: tokens.colorPaletteRedForeground1,
  error: tokens.colorPaletteRedForeground1,
  warning: tokens.colorPaletteMarigoldForeground1,
  info: tokens.colorBrandForeground1,
  verbose: tokens.colorNeutralForeground4,
};

function correlationEdgeLabel(edge: TimelineCorrelationEdge): string {
  const strength = timelineEdgeStrength(edge);
  const label = strength === "coverageBlocked" ? "coverage blocked" : strength;
  return `${label} · ${edge.confidence} · ${edge.key.kind}: ${edge.key.value}`;
}

export interface UnifiedTimelineViewProps extends UnifiedTimelineSource {
  pending?: boolean;
  inputRecords?: readonly EvtxRecord[];
  inputEntries?: readonly LogEntry[];
}

/**
 * The merged view of events and text logs.
 *
 * Rows carry a source badge because the whole value of the view is knowing, at a glance, which
 * side of the merge a line came from. Without it the two blur together and the reader loses the
 * distinction that makes the correlation meaningful.
 */
export function UnifiedTimelineView({ pending = false, inputRecords, inputEntries, ...source }: UnifiedTimelineViewProps) {
  const status = source.status ?? null;
  const timeZoneMode = useEvtxStore((s) => s.timeZoneMode);
  const logListFontSize = useUiStore((s) => s.logListFontSize);
  const metrics = useMemo(() => getLogListMetrics(logListFontSize), [logListFontSize]);

  const itemsTotal = knownTotal(status?.totalItems);
  const totalItems = itemsTotal ?? 0;
  const unplacedCount = status?.totalUnplaced ?? 0;
  const rowHeight = metrics.rowHeight + 2;
  // Keep rows readable when a narrow strip needs a horizontal scrollbar.
  const minListHeight = 3 * rowHeight;
  // Allow three row heights for the header and summary within the 320 px strip.
  const maxDetailsHeight = 320 - 3 * rowHeight - minListHeight;

  const parentRef = useRef<HTMLDivElement>(null);
  const virtualizer = useVirtualizer({
    count: totalItems,
    getScrollElement: () => parentRef.current,
    estimateSize: () => rowHeight,
    overscan: 12,
  });

  const virtualRows = virtualizer.getVirtualItems();
  const firstVirtualIndex = virtualRows[0]?.index ?? 0;
  const lastVirtualIndex =
    virtualRows[virtualRows.length - 1]?.index ?? firstVirtualIndex;

  const { initialPage, failedPage, retry, itemAt, hasPlacedClaim } = useUnifiedTimelinePaging({
    ...source,
    firstVirtualIndex,
    lastVirtualIndex,
  });

  const previewTimeline = useMemo<UnifiedTimeline>(
    () =>
      ({
        items: initialPage?.items ?? [],
        unplaced: initialPage?.unplacedPreview ?? [],
        edges: initialPage?.edgesPreview ?? [],
        coverageGaps: initialPage?.coverageGapsPreview ?? [],
      }),
    [initialPage],
  );

  const correlationEdges = previewTimeline.edges;
  const coverageGaps = previewTimeline.coverageGaps;
  const totalCorrelationEdges = initialPage?.totalEdges ?? status?.totalEdges ?? 0;
  const correlationModel = useMemo(
    () => buildCorrelationChains({
      items: previewTimeline.items,
      timelineEdges: correlationEdges,
      totalTimelineEdges: totalCorrelationEdges,
      findings: [],
    }),
    [previewTimeline.items, correlationEdges, totalCorrelationEdges],
  );
  const correlationCounts = correlationModel.edgeInputComplete ? correlationModel.counts : null;
  const coverageGapCount = status?.totalCoverageGaps ?? 0;
  const dropped =
    unplacedCount === 0
      ? null
      : `${unplacedCount.toLocaleString()} timeline ${unplacedCount === 1 ? "item" : "items"} could not be placed: no timestamp`;
  const conflicts = useMemo(() => conflictingUnplacedInputs(previewTimeline.unplaced), [previewTimeline.unplaced]);
  const unplacedPreview = previewTimeline.unplaced.slice(
    0,
    EVENT_LOG_TIMELINE_PREVIEW_ITEM_LIMIT,
  );
  const messageNotice = unplacedMessageNotice(unplacedPreview);
  const unplacedOmittedCount = unplacedCount - unplacedPreview.length;
  const records = useMemo(() => inputRecords && buildOriginIndex(inputRecords, inputRecords), [inputRecords]);
  const renderMessage = (row: UnifiedTimeline["unplaced"][number]) => {
    // The paging hook already rejects a first page from a different session or revision.
    const current = !pending && status?.finalized && initialPage?.offset === 0;
    return (
      <div style={{ minWidth: 0, flex: "1 1 100%", color: tokens.colorNeutralForeground1 }}>
        {current && !conflicts.has(row) && !hasPlacedClaim(row) ? (
          <FullMessage key={`${status?.sessionId}:${status?.revision}`}
            row={row} records={records} entries={inputEntries} fitToContainer />
        ) : messagePreview(row)}
      </div>
    );
  };
  const correlationPreview = correlationEdges.slice(0, EVENT_LOG_TIMELINE_PREVIEW_ITEM_LIMIT);
  const omittedCorrelationEdges =
    correlationModel.unloadedEdgeCount + correlationEdges.length - correlationPreview.length;
  const coverageGapPreview = coverageGaps.slice(0, EVENT_LOG_TIMELINE_PREVIEW_ITEM_LIMIT);
  const coverageGapOmittedCount = coverageGapCount - coverageGapPreview.length;

  const fontSize = metrics.fontSize;
  const smallFontSize = Math.max(9, fontSize - 3);
  const monoFontSize = Math.max(10, fontSize - 1);

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0 }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: "12px",
          padding: "4px 12px",
          borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
          backgroundColor: tokens.colorNeutralBackground2,
          fontSize: `${smallFontSize}px`,
          fontFamily: LOG_UI_FONT_FAMILY,
          color: tokens.colorNeutralForeground3,
          flexShrink: 0,
        }}
      >
        {status !== null && (
          <>
            <span>{status.logItems.toLocaleString()} {status.logItems === 1 ? "log line" : "log lines"}</span>
            <span>{status.eventItems.toLocaleString()} {status.eventItems === 1 ? "event" : "events"}</span>
          </>
        )}
        {/* Only shown when something was actually dropped; a "0 unplaced" badge would read as
            reassurance and invite no attention. */}
        {dropped && (
          <span
            style={{ color: tokens.colorPaletteMarigoldForeground1 }}
            title="These carried no timestamp, so placing them would invent a sequence the evidence does not support"
          >
            {dropped}
          </span>
        )}
        {!correlationModel.edgeInputComplete && (
          <span>
            {correlationModel.unloadedEdgeCount > 0
              ? "Correlation details are paged and bounded"
              : "Correlation counts unknown"}
          </span>
        )}
        {correlationCounts !== null &&
          correlationCounts.exact > 0 && (
          <span title="Unique explicit identity matches within one normalized machine">
            exact {correlationCounts.exact}
          </span>
        )}
        {correlationCounts !== null &&
          correlationCounts.candidate > 0 && (
          <span
            style={{ color: tokens.colorNeutralForeground4 }}
            title="Secondary identity only; not a causal relationship"
          >
            candidate {correlationCounts.candidate}
          </span>
        )}
        {correlationCounts !== null &&
          correlationCounts.ambiguous > 0 && (
          <span
            style={{ color: tokens.colorPaletteMarigoldForeground1 }}
            title="Contradictory or duplicate exact candidates remain unresolved"
          >
            ambiguous {correlationCounts.ambiguous}
          </span>
        )}
        {correlationCounts !== null && correlationCounts.coverageBlocked > 0 && (
          <span
            style={{ color: tokens.colorPaletteMarigoldForeground1 }}
            title="A coverage gap prevents this relationship from being linked"
          >
            coverage blocked {correlationCounts.coverageBlocked}
          </span>
        )}
        {coverageGapCount > 0 && (
          <span
            style={{ color: tokens.colorPaletteMarigoldForeground1 }}
            title="Missing or unsupported identity coverage prevents a stronger conclusion"
          >
            coverage gaps {coverageGapCount}
          </span>
        )}
      </div>
      {failedPage && (
        <div
          role="alert"
          style={{
            color: tokens.colorPaletteRedForeground1,
            padding: "4px 12px",
            flexShrink: 0,
          }}
        >
          A timeline page could not be loaded: {failedPage.message}{" "}
          <Button
            appearance="subtle"
            size="small"
            onClick={retry}
          >
            Retry timeline page
          </Button>
        </div>
      )}
      {(correlationEdges.length > 0 || correlationModel.unloadedEdgeCount > 0 || coverageGapCount > 0) && (
        <details
          style={{
            borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
            backgroundColor: tokens.colorNeutralBackground2,
            fontSize: `${smallFontSize}px`,
            fontFamily: LOG_UI_FONT_FAMILY,
            flexShrink: 0,
          }}
        >
          <summary style={{ cursor: "pointer", padding: "6px 12px" }}>
            Show correlation details
          </summary>
          <div
            role="region"
            aria-label="Correlation details"
            tabIndex={0}
            style={{
              display: "grid",
              gap: "4px",
              padding: "0 12px 6px",
              boxSizing: "border-box",
              maxHeight: `min(${maxDetailsHeight}px, 40vh)`,
              overflowY: "auto",
              overflowWrap: "anywhere",
            }}
          >
            {correlationPreview.map((edge) => (
              <div
                key={edge.id}
                data-testid="correlation-edge"
                style={{
                  display: "grid",
                  gap: "2px",
                  padding: "4px 6px",
                  borderLeft: `3px solid ${
                    edge.strength === "ambiguous"
                      ? tokens.colorPaletteMarigoldForeground1
                      : tokens.colorNeutralStroke2
                  }`,
                }}
              >
                <span>{correlationEdgeLabel(edge)}</span>
                <span>
                  from: {edge.fromId} → {edge.toId ?? "unresolved"}
                </span>
                {edge.candidateIds.length > 0 && (
                  <span>candidate IDs: {edge.candidateIds.join(", ")}</span>
                )}
                {edge.evidence.slice(0, EDGE_EVIDENCE_ROWS_SHOWN).map((evidence) => (
                  <span key={`${edge.id}-${evidence.originId}-${evidence.field}`}>
                    {evidence.field}: {evidence.value} ({evidence.originId})
                  </span>
                ))}
                {edge.evidence.length > EDGE_EVIDENCE_ROWS_SHOWN && (
                  <span>
                    Showing the first {EDGE_EVIDENCE_ROWS_SHOWN.toLocaleString()} of{" "}
                    {edge.evidence.length.toLocaleString()} evidence items;{" "}
                    {(edge.evidence.length - EDGE_EVIDENCE_ROWS_SHOWN).toLocaleString()} omitted.
                  </span>
                )}
                {edge.coverage.gap && (
                  <span>
                    coverage reason: {edge.coverage.gap.reason} ({edge.coverage.gap.source})
                  </span>
                )}
              </div>
            ))}
            {coverageGapPreview.map((gap, index) => (
              <div key={`coverage-gap-${index}`} data-testid="correlation-gap">
                coverage: {gap.reason} ({gap.source})
              </div>
            ))}
            {coverageGapOmittedCount > 0 && (
              <div>
                Showing the first {coverageGapPreview.length.toLocaleString()} of{" "}
                {coverageGapCount.toLocaleString()} coverage gaps;{" "}
                {coverageGapOmittedCount.toLocaleString()} omitted.
              </div>
            )}
            {omittedCorrelationEdges > 0 && (
              <div>
                Showing the first {correlationPreview.length.toLocaleString()} of{" "}
                {(correlationPreview.length + omittedCorrelationEdges).toLocaleString()} correlation edges.{" "}
                {omittedCorrelationEdges.toLocaleString()} omitted.
              </div>
            )}
          </div>
        </details>
      )}

      {totalItems === 0 ? (
        <div
          role="region"
          aria-label="Unified timeline preview"
          tabIndex={0}
          style={{
            flex: 1,
            containerType: "size",
            minHeight: minListHeight,
            boxSizing: "border-box",
            padding: unplacedCount > 0 ? "6px 12px" : "24px",
            textAlign: "center",
            color: tokens.colorNeutralForeground3,
            fontSize: `${fontSize}px`,
            fontFamily: LOG_UI_FONT_FAMILY,
            overflowY: "auto",
          }}
        >
          {pending ? (
            "Building the unified timeline..."
          ) : unplacedCount === 0 ? (
            "Nothing to place on the timeline yet. Load a log file and an event source to correlate them."
          ) : (
            <>
              <div style={{ marginBottom: "4px", fontWeight: 600 }}>{dropped}</div>
              <div
                role="list"
                aria-label="Unplaced timeline entries"
                style={{
                  display: "grid",
                  gap: "4px",
                  margin: "0 auto",
                  maxWidth: "1100px",
                  textAlign: "left",
                }}
              >
                {unplacedPreview.map((entry, index) => (
                  <div
                    key={`${originDetail(entry.origin)}-${index}`}
                    role="listitem"
                    title={originDetail(entry.origin)}
                    style={{
                      display: "flex",
                      flexWrap: "wrap",
                      minWidth: 0,
                      alignItems: "center",
                      gap: "10px",
                      padding: "6px 8px",
                      border: `1px solid ${tokens.colorNeutralStroke2}`,
                      backgroundColor: tokens.colorNeutralBackground2,
                      fontSize: `${smallFontSize}px`,
                      textAlign: "left",
                    }}
                  >
                    <span
                      style={{
                        width: "70px",
                        flexShrink: 0,
                        fontWeight: 700,
                        color: tokens.colorPaletteMarigoldForeground1,
                      }}
                    >
                      {isEventOrigin(entry.origin) ? "UNPLACED EVT" : "UNPLACED LOG"}
                    </span>
                    <span
                      style={{
                        width: "220px",
                        flexShrink: 0,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {originLabel(entry.origin)}
                    </span>
                    <span
                      style={{
                        width: "220px",
                        flexShrink: 0,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                        color: tokens.colorNeutralForeground4,
                      }}
                    >
                      {originContext(entry.origin)}
                    </span>
                    <span style={{ color: tokens.colorNeutralForeground3 }}>No timestamp</span>
                    {renderMessage(entry)}
                  </div>
                ))}
              </div>
              {messageNotice && <div style={{ fontSize: `${smallFontSize}px` }}>{messageNotice}</div>}
              {unplacedOmittedCount > 0 && (
                <div style={{ marginTop: "12px", fontSize: `${smallFontSize}px` }}>
                  Showing the first {unplacedPreview.length.toLocaleString()} of{" "}
                  {unplacedCount.toLocaleString()} unplaced entries;{" "}
                  {unplacedOmittedCount.toLocaleString()} omitted. Use the source details above to
                  investigate the missing timestamps.
                </div>
              )}
            </>
          )}
        </div>
      ) : (
        <div
          ref={parentRef}
          role="region"
          aria-label="Unified timeline entries"
          tabIndex={0}
          style={{
            overflowX: "auto",
            overflowY: "auto",
            flex: 1,
            minHeight: minListHeight,
            backgroundColor: tokens.colorNeutralBackground1,
            fontFamily: LOG_UI_FONT_FAMILY,
          }}
        >
          {/* Size messages against the space above the horizontal scrollbar. */}
          <div style={{ height: "100%", containerType: "size" }}>
            <div style={{
              height: `${virtualizer.getTotalSize()}px`,
              minWidth: FIXED_ROW_WIDTH + fontSize * MESSAGE_MIN_EM,
              position: "relative",
            }}>
              {virtualRows.map((virtualRow) => {
                const item = itemAt(virtualRow.index);
                if (!item) {
                  return (
                    <div
                      key={virtualRow.key}
                      data-index={virtualRow.index}
                      style={{
                        position: "absolute",
                        top: 0,
                        left: 0,
                        width: "100%",
                        height: `${virtualRow.size}px`,
                        transform: `translateY(${virtualRow.start}px)`,
                        padding: `2px ${ROW_PADDING_X}px`,
                        boxSizing: "border-box",
                        color: tokens.colorNeutralForeground4,
                        fontSize: `${smallFontSize}px`,
                      }}
                    >
                      Loading timeline row…
                    </div>
                  );
                }
                const color = SEVERITY_COLORS[item.severity];

                return (
                  <div
                    key={virtualRow.key}
                    data-index={virtualRow.index}
                    ref={virtualizer.measureElement}
                    style={{
                      position: "absolute",
                      top: 0,
                      left: 0,
                      width: "100%",
                      transform: `translateY(${virtualRow.start}px)`,
                      display: "flex",
                      alignItems: "center",
                      gap: COLUMN_GAP,
                      padding: `2px ${ROW_PADDING_X}px`,
                      boxSizing: "border-box",
                      borderLeft: `${SEVERITY_BORDER}px solid ${color}`,
                      borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
                      backgroundColor:
                        virtualRow.index % 2 === 0
                          ? tokens.colorNeutralBackground1
                          : tokens.colorNeutralBackground2,
                      fontSize: `${fontSize}px`,
                      lineHeight: `${metrics.rowLineHeight}px`,
                    }}
                  >
                    <span style={{ width: COLUMN_WIDTH.kind, flexShrink: 0, display: "flex", justifyContent: "center" }}>
                      <EvtxKindChip chip={chipForOriginKind(item.origin.kind)} />
                    </span>

                    <span
                      style={{
                        width: COLUMN_WIDTH.time,
                        flexShrink: 0,
                        fontFamily: LOG_MONOSPACE_FONT_FAMILY,
                        fontSize: `${monoFontSize}px`,
                        color: tokens.colorNeutralForeground3,
                      }}
                    >
                      {formatEventTime(item.timestampMs, timeZoneMode)}
                    </span>
                    <span
                      style={{
                        width: COLUMN_WIDTH.origin,
                        flexShrink: 0,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                        fontSize: `${smallFontSize}px`,
                        color: tokens.colorNeutralForeground3,
                      }}
                      title={originDetail(item.origin)}
                    >
                      {originLabel(item.origin)}
                    </span>

                    <span
                      style={{
                        width: COLUMN_WIDTH.context,
                        flexShrink: 0,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                        fontSize: `${smallFontSize}px`,
                        color: tokens.colorNeutralForeground4,
                      }}
                      title={originDetail(item.origin)}
                    >
                      {originContext(item.origin)}
                    </span>

                    <span
                      style={{
                        flex: 1,
                        minWidth: `${MESSAGE_MIN_EM}em`,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                        color: tokens.colorNeutralForeground1,
                      }}
                      {...messagePreviewProps(item, item.message)}
                    >
                      {item.message}
                    </span>
                  </div>
                );
              })}
            </div>
            {unplacedCount > 0 && (
              <div
                style={{
                  padding: "10px 12px",
                  borderTop: `1px solid ${tokens.colorNeutralStroke2}`,
                  color: tokens.colorPaletteMarigoldForeground1,
                  fontSize: `${smallFontSize}px`,
                }}
              >
                {unplacedPreview.map((unplaced, index) => (
                  <div
                    key={`${originDetail(unplaced.origin)}-${index}`}
                    style={{ padding: "4px 0" }}
                  >
                    {isEventOrigin(unplaced.origin) ? "Unplaced event" : "Unplaced log"}: no timestamp ·{" "}
                    {originContext(unplaced.origin)}
                    {renderMessage(unplaced)}
                  </div>
                ))}
                {messageNotice && <div>{messageNotice}</div>}
                {unplacedOmittedCount > 0 && (
                  <div style={{ padding: "4px 0" }}>
                    Showing the first {unplacedPreview.length.toLocaleString()} of{" "}
                    {unplacedCount.toLocaleString()} unplaced entries;{" "}
                    {unplacedOmittedCount.toLocaleString()} omitted.
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
