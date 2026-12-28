import { useMemo, type CSSProperties } from "react";
import { tokens } from "@fluentui/react-components";
import type { EventLogAnalysisSessionStatus } from "../../lib/commands";
import { sessionKeyOf } from "./evtx-correlation-load";
import {
  bindDetailContext,
  DETAIL_CONTEXT_HALF_WIDTH_MS,
  detailContextWidening,
} from "./evtx-detail-context-model";
import { hasUsableTimestamp } from "./evtx-filter";
import { useEvtxLayoutStore } from "./evtx-layout-store";
import { useRailTextColors } from "./evtx-rail-text";
import type { EvtxRecord } from "./types";
import { originLabel } from "./unified-timeline";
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

function relativeTime(ms: number): string {
  const sign = ms > 0 ? "+" : "";
  return Math.abs(ms) < 1_000 ? `${sign}${ms} ms` : `${sign}${ms / 1_000} s`;
}

export function EvtxDetailContext({ status, loaded, submitted, selection, headingStyle }: EvtxDetailContextProps) {
  const visible = useEvtxLayoutStore((s) => s.panels.insights && s.railTab === "details");
  const text = useRailTextColors();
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
  const context = useMemo(
    () => active ? bindDetailContext(window, key, loaded, submitted, selection, displayable) : null,
    [active, window, key, loaded, submitted, selection],
  );
  if (!active || centerMs === null) return null;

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
      <div style={headingStyle}>{heading}</div>
      {notice && <div style={{ color: text.secondary }}>{notice}</div>}
      {context && context.rows.length > 0 && (
        <ol style={{ listStyle: "none", padding: 0, margin: 0 }}>
          {context.rows.map((item, index) => {
            const current = item === context.selected;
            return (
              <li
                key={index}
                aria-current={current || undefined}
                style={{
                  padding: "4px 8px",
                  borderInlineStart: `3px solid ${current ? tokens.colorBrandStroke1 : "transparent"}`,
                  backgroundColor: current ? tokens.colorNeutralBackground3 : undefined,
                  overflowWrap: "anywhere",
                }}
              >
                <div style={{ fontWeight: current ? 600 : 400 }}>
                  <span style={{ fontVariantNumeric: "tabular-nums" }}>
                    {relativeTime(item.timestampMs - centerMs)}
                  </span>{" · "}
                  <span style={{
                    border: "1px solid currentColor", borderRadius: "3px", padding: "0 3px",
                    fontSize: "max(10px, 0.85em)", fontWeight: 600,
                  }}>
                    {item.origin.kind === "event" ? "EVT" : "LOG"}
                  </span>{" "}
                  {originLabel(item.origin)}
                  {current && " · Selected"}
                </div>
                <div title={item.message} style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {item.message || "Message unavailable"}
                </div>
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}
