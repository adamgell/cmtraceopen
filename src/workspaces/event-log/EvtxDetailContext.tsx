import { useMemo, type CSSProperties } from "react";
import { Link, tokens } from "@fluentui/react-components";
import { ArrowRight12Regular, Link12Regular } from "@fluentui/react-icons";
import type { EventLogAnalysisSessionStatus } from "../../lib/commands";
import { useUiStore } from "../../stores/ui-store";
import { correlationSizes } from "./EvtxCorrelationLanes";
import { EvtxKindChip } from "./EvtxKindChip";
import { sessionKeyOf } from "./evtx-correlation-load";
import { openCorrelationView } from "./evtx-correlation-store";
import {
  bindDetailContext,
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
import { originLabel } from "./unified-timeline";
import { useEvtxCorrelationData } from "./useEvtxCorrelation";
import { useEvtxCorrelationWindow } from "./useEvtxCorrelationWindow";

export type DetailContextStatus = Pick<EventLogAnalysisSessionStatus, "sessionId" | "revision" | "totalItems">;

interface EvtxDetailContextProps {
  status: DetailContextStatus | null;
  loaded: readonly EvtxRecord[];
  submitted: readonly EvtxRecord[];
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

export function EvtxDetailContext({ status, loaded, submitted, selection, headingStyle }: EvtxDetailContextProps) {
  const visible = useEvtxLayoutStore((s) => s.panels.insights && s.railTab === "details");
  const text = useRailTextColors();
  const visuals = useEvtxVisualTokens();
  const sizes = correlationSizes(useUiStore((s) => s.logListFontSize));
  const timeZoneMode = useEvtxStore((s) => s.timeZoneMode);
  const centerMs = hasUsableTimestamp(selection) ? selection.timestampEpoch : null;
  const active = useMemo(
    () => visible && status !== null && centerMs !== null && submitted.includes(selection),
    [visible, status, centerMs, submitted, selection],
  );
  const { window } = useEvtxCorrelationWindow({
    status, centerMs, active, halfWidthMs: DETAIL_CONTEXT_HALF_WIDTH_MS,
    widening: { ...widening, selection, expectedTotalItems: status?.totalItems },
  });
  const key = sessionKeyOf(status);
  const correlation = useEvtxCorrelationData();
  const disputedOrdinals = correlation.builtFor === key && correlation.inputRecords === submitted
    ? correlation.disputedOrdinals : undefined;
  const context = useMemo(
    () => active ? bindDetailContext(window, key, loaded, submitted, selection, displayable, disputedOrdinals) : null,
    [active, window, key, loaded, submitted, selection, disputedOrdinals],
  );
  const links = useMemo(() => detailLinks(context, window, correlation, loaded, submitted),
    [context, window, correlation, loaded, submitted]);
  if (!active || centerMs === null) return null;

  const zone = timeZoneLabel(timeZoneMode, centerMs);
  const offsetChanges = context?.rows.some((row) => timeZoneLabel(timeZoneMode, row.timestampMs) !== zone);
  let notice: string | null = null;
  if (!context) notice = "Reading context…";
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
        <span style={{ marginLeft: "auto", fontSize: sizes.label, color: text.secondary }}>
          events + text logs{!offsetChanges && ` · ${zone}`}
        </span>
      </div>
      {notice && <div style={{ color: text.secondary }}>{notice}</div>}
      {context && context.rows.length > 0 && (
        <ol style={{
          listStyle: "none", padding: 0, margin: 0, overflow: "hidden", lineHeight: 1.4,
          backgroundColor: tokens.colorNeutralBackground1,
          border: `1px solid ${tokens.colorNeutralStroke2}`, borderRadius: "6px",
        }}>
          {context.rows.map((item, index) => {
            const current = item === context.selected;
            const link = links.get(item);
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
                    <span role="img" aria-label={link === "exact" ? "Exact link to selected event" : "Candidate link to selected event"}
                      style={{ display: "inline-flex", flexShrink: 0, color: visuals.strengthBars[link] }}>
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
