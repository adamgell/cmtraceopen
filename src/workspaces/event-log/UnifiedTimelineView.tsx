import { memo, useMemo, useRef, useState } from "react";
import { boundUtf8WithDigest } from "../../lib/bounded-utf8";
import { EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT } from "./event-analysis-session";
import type { LogEntry } from "../../types/log";
import type { EvtxRecord } from "./types";
import { buildOriginIndex, soleRecordForOrigin } from "./evtx-origin-record";
import { normalizedProvenance, provenanceAgrees, timelineTextMatches } from "./evtx-origin-text";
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

const UNPLACED_PREVIEW_LIMIT = 100;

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

// Match diagnosis_display_text_prefix when a scalar boundary splits a masking token.
function summaryCut(value: string, prefix: string) {
  const start = prefix.lastIndexOf("[");
  if (start >= 0) {
    const token = /\[(?:redacted|[a-z]+:[0-9a-fA-F]{16})\]/y;
    token.lastIndex = start;
    const marker = token.exec(value)?.[0];
    if (marker && token.lastIndex > prefix.length) return { prefix: prefix.slice(0, start), marker };
  }
  return { prefix, marker: "" };
}

// Expand only a native summary reproduced exactly from its ordered source fields.
function clippedMessage(record: EvtxRecord): (() => string) | null {
  const fields = record.eventData.slice(0, 5);
  if (fields.filter(({ name }) => name === "Message").length !== 1) return null;
  let clipped = false;
  const parts = fields.map(({ name, value }) => {
    const scalars = Array.from(value.slice(0, 162));
    if (scalars.length <= 80) return `${name}: ${value}`;
    if (name === "Message") clipped = true;
    const { prefix, marker } = summaryCut(value, scalars.slice(0, 77).join(""));
    if (!marker || marker.length > 77) return `${name}: ${prefix}...`;
    const shorter = scalars.slice(0, 77 - marker.length).join("");
    return `${name}: ${summaryCut(prefix, shorter).prefix}...${marker}`;
  });
  if (!clipped || parts.join("; ") !== record.message) return null;
  return () => fields.map(({ name, value }, i) =>
    name === "Message" ? `${name}: ${value}` : parts[i],
  ).join("; ");
}

interface MessageInput {
  row: UnifiedTimeline["unplaced"][number];
  records: ReturnType<typeof buildOriginIndex> | undefined;
  entries: readonly LogEntry[] | undefined;
}

function archivedComponentMatches(component: string | null, provider: string): boolean {
  if (provenanceAgrees(component, provider)) return true;
  // Native log components preserve case when compacted after normalization.
  const normalized = normalizedProvenance(provider);
  return normalized !== null && component === boundUtf8WithDigest(normalized, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT);
}

function localMessage({ row, records, entries }: MessageInput): (() => string) | null {
  const { origin, logInput } = row;
  const original = (message: string) => message !== row.message ? () => message : null;
  if (isEventOrigin(origin)) {
    const record = records && !logInput && soleRecordForOrigin(origin, records);
    if (!record || record.timestampEpoch !== null) return null;
    return clippedMessage(record) ?? original(record.message);
  }
  if (!logInput || !Number.isSafeInteger(logInput.ordinal) || logInput.ordinal < 0 ||
      !Number.isSafeInteger(origin.recordId) || origin.recordId < 0) return null;
  if (logInput.kind === "record") {
    const record = records?.inputs?.[logInput.ordinal];
    if (record?.originKind !== "log" || record.timestampEpoch !== null ||
        record.eventRecordId !== origin.recordId || origin.line !== Math.min(record.eventRecordId, 0xffff_ffff) ||
        !timelineTextMatches(origin.file, record.sourceLabel) || !timelineTextMatches(origin.source, record.sourceLabel) ||
        !provenanceAgrees(origin.machine, record.computer) || !archivedComponentMatches(origin.component, record.provider)) return null;
    return original(record.message);
  }
  if (logInput.kind !== "entry") return null;
  const entry = entries?.[logInput.ordinal];
  if (!entry || entry.timestamp !== null || (entry.sourceRecordId ?? entry.id) !== origin.recordId ||
      entry.lineNumber !== origin.line || origin.machine !== null) return null;
  const component = entry.component === null ? null
    : boundUtf8WithDigest(entry.component, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT);
  if (component !== origin.component) return null;
  const file = entry.retiredSource?.path ?? entry.filePath;
  if (!timelineTextMatches(origin.file, file) || !timelineTextMatches(origin.source, entry.sourceFile ?? file)) return null;
  return original(entry.message);
}

function messagePreview(message: string) {
  return <div style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{message}</div>;
}

const FullMessage = memo(function FullMessage(input: MessageInput) {
  const [open, setOpen] = useState(false);
  const read = localMessage(input);
  if (!read) return messagePreview(input.row.message);
  return (
    <>
      {!open && messagePreview(input.row.message)}
      <Button size="small" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "Hide full message" : "Show full message"}
      </Button>
      {open && (
        <div role="region" aria-label="Full message" tabIndex={0}
          style={{ maxHeight: "16rem", overflow: "auto", whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
          {read()}
        </div>
      )}
    </>
  );
});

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
  const rowHeight = metrics.rowHeight + 2;
  // Keep up to three placed rows, or room for the unplaced preview. The Table
  // strip scrolls if its actual height is too small for the list and details.
  const minListHeight = (totalItems === 0 ? 3 : Math.min(totalItems, 3)) * rowHeight;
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

  const { initialPage, failedPage, retry, itemAt } = useUnifiedTimelinePaging({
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
  const unplacedCount = status?.totalUnplaced ?? 0;
  const dropped =
    unplacedCount === 0
      ? null
      : `${unplacedCount.toLocaleString()} timeline ${unplacedCount === 1 ? "item" : "items"} could not be placed: no timestamp`;
  const unplacedPreview = previewTimeline.unplaced.slice(
    0,
    UNPLACED_PREVIEW_LIMIT,
  );
  const unplacedOmittedCount = unplacedCount - unplacedPreview.length;
  const records = useMemo(() => inputRecords && buildOriginIndex(inputRecords, inputRecords), [inputRecords]);
  const renderMessage = (row: UnifiedTimeline["unplaced"][number]) => {
    // The paging hook already rejects a first page from a different session or revision.
    const current = !pending && status?.finalized && initialPage?.offset === 0;
    return (
      <div style={{ minWidth: 0, flex: "1 1 100%", color: tokens.colorNeutralForeground1 }}>
        {current ? (
          <FullMessage key={`${status?.sessionId}:${status?.revision}`}
            row={row} records={records} entries={inputEntries} />
        ) : messagePreview(row.message)}
      </div>
    );
  };
  const correlationPreview = correlationEdges.slice(0, UNPLACED_PREVIEW_LIMIT);
  const omittedCorrelationEdges =
    correlationModel.unloadedEdgeCount + correlationEdges.length - correlationPreview.length;
  const coverageGapPreview = coverageGaps.slice(0, UNPLACED_PREVIEW_LIMIT);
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
            <span>{status.logItems.toLocaleString()} log lines</span>
            <span>{status.eventItems.toLocaleString()} events</span>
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
                {edge.evidence.slice(0, UNPLACED_PREVIEW_LIMIT).map((evidence) => (
                  <span key={`${edge.id}-${evidence.originId}-${evidence.field}`}>
                    {evidence.field}: {evidence.value} ({evidence.originId})
                  </span>
                ))}
                {edge.evidence.length > UNPLACED_PREVIEW_LIMIT && (
                  <span>
                    Showing the first {UNPLACED_PREVIEW_LIMIT.toLocaleString()} of{" "}
                    {edge.evidence.length.toLocaleString()} evidence items;{" "}
                    {(edge.evidence.length - UNPLACED_PREVIEW_LIMIT).toLocaleString()} omitted.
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
            overflowY: "auto",
            flex: 1,
            minHeight: minListHeight,
            backgroundColor: tokens.colorNeutralBackground1,
            fontFamily: LOG_UI_FONT_FAMILY,
          }}
        >
          <div style={{ height: `${virtualizer.getTotalSize()}px`, position: "relative" }}>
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
                      padding: "2px 12px",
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
              const fromEvent = isEventOrigin(item.origin);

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
                    gap: "10px",
                    padding: "2px 12px",
                    boxSizing: "border-box",
                    borderLeft: `4px solid ${color}`,
                    borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
                    backgroundColor:
                      virtualRow.index % 2 === 0
                        ? tokens.colorNeutralBackground1
                        : tokens.colorNeutralBackground2,
                    fontSize: `${fontSize}px`,
                    lineHeight: `${metrics.rowLineHeight}px`,
                  }}
                >
                  <span
                    style={{
                      width: "40px",
                      flexShrink: 0,
                      textAlign: "center",
                      fontSize: `${smallFontSize}px`,
                      fontWeight: 700,
                      borderRadius: "4px",
                      backgroundColor: fromEvent
                        ? tokens.colorBrandBackground2
                        : tokens.colorNeutralBackground4,
                      color: tokens.colorNeutralForeground2,
                    }}
                    title={fromEvent ? "Windows event" : "Text log line"}
                  >
                    {fromEvent ? "EVT" : "LOG"}
                  </span>

                  <span
                    style={{
                      width: "175px",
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
                      width: "220px",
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
                      width: "180px",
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
                      minWidth: 0,
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                      color: tokens.colorNeutralForeground1,
                    }}
                    title={item.message}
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
      )}
    </div>
  );
}
