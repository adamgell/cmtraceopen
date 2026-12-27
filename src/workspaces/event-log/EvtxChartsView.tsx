/**
 * The Event Logs Charts view (spec 8.10): a KPI grid and four figures.
 *
 * Takes plain data and the resolved visual tokens, so wiring it into the
 * workspace is one line and no figure reads a store. Meant to be loaded with
 * `React.lazy` (default export).
 *
 * Library spike record (spec 8.10, Library choice; quote in the PR). Figures 3
 * and 4 are token-styled markup (HTML and CSS) rather than the SVG 8.10 names,
 * because spec 8.10's fallback rule applies (the Fluent charts cannot match the
 * mockup's density without style overrides beyond their public props); the PR
 * description records the decision. Evidence, with `@fluentui/react-charts` 9.3.27:
 * - `HeatMapChart`: it interpolates a continuous d3 color scale between its
 *   range stops instead of drawing the fixed theme steps. There are no cell gap,
 *   radius, cell size or empty-cell props, and the chart draws its own axes.
 *   Spec 8.10 needs 2 px gaps, radius 2, 18 px cells and a defined empty cell.
 * - `VerticalStackedBarChart` was built and captured through public props
 *   (`hideLegend`, `barGapMax`, `barMinimumHeight`, `barCornerRadius`,
 *   `maxBarWidth`, `xAxisInnerPadding`, `tickValues`, `margins`, a stack
 *   callout). It still needed three overrides outside them: (1) `height` is
 *   ignored, the chart sizes from its root element, so a fixed-height host
 *   plus CSS on the library's `.fui-cart__root` and `.fui-cart__chartWrapper`
 *   was required (`parentRef` left both axes empty); (2) the `styles` class
 *   names are not applied to the axes, so tick text at max(9, f - 4) (spec
 *   7.1) needed CSS on the library's `.tick text`; (3) the Y axis cannot be
 *   hidden by props and is drawn, which the spec's figure does not show. It
 *   also sorted numeric-looking string x values wrongly ("10" to "23" before
 *   "00" to "09"), worked around with "HH:00" labels.
 * - Figures 1 and 2 are token-styled rows, as the spec recommends.
 */
import { useEffect, useId, useMemo, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { Button, Tooltip, makeStyles, tokens } from "@fluentui/react-components";
import { Dismiss12Regular } from "@fluentui/react-icons";
import {
  LOG_UI_FONT_FAMILY,
  type LogListMetrics,
} from "../../lib/log-accessibility";
import {
  buildComparisonPresentation,
  type ComparisonPresentation,
  type ComparisonPresentationInput,
} from "./evtx-chart-comparison";
import {
  buildEvtxChartData,
  HOURS_PER_DAY,
  TOP_EVENT_ID_LIMIT,
  TREND_GLYPH,
  type EvtxChartData,
  type EvtxChartInput,
  type EvtxChartKpi,
} from "./evtx-chart-data";
import type { EvtxTimeZoneMode } from "./evtx-time";
import type { EvtxVisualTokens } from "./evtx-visual-tokens";

export interface EvtxChartsViewProps {
  records: EvtxChartInput["records"];
  chains: EvtxChartInput["chains"];
  hideRules: EvtxChartInput["hideRules"];
  channelOrder: EvtxChartInput["channelOrder"];
  timeZoneMode: EvtxTimeZoneMode;
  /** Loaded channels from `loadedChannelCountFor` (live: loaded channels; files: distinct event-record channels). */
  loadedChannelCount: EvtxChartInput["loadedChannelCount"];
  /** Distinct text-log sources from `countTextLogSources`, not lines. */
  textLogCount: EvtxChartInput["textLogCount"];
  /** A load is running: show a loading state, not "no events", while the visible list is empty. */
  loading?: boolean;
  /** The loaded window, for the Events KPI label, for example "24 h". */
  windowLabel?: string;
  /**
   * The previous-period comparison (spec 8.16): what its state is and the three actions. Absent,
   * the view offers no comparison. The figures it needs come in as plain data, so the view reads
   * no store.
   */
  comparison?: EvtxChartsComparisonProps | null;
  metrics: LogListMetrics;
  visualTokens: EvtxVisualTokens;
}

export interface EvtxChartsComparisonProps {
  input: ComparisonPresentationInput;
  /** Start a comparison with the previous period. */
  onCompare: () => void;
  /** Replace a comparison that is out of date. */
  onRecompare: () => void;
  /** End the comparison on show, or the one in flight. */
  onClear: () => void;
}

/**
 * A dashed outline distinguishes zero events from the faintest positive
 * count even when that fill is close to the chart surface.
 */
export const HEAT_EMPTY_CELL: CSSProperties = {
  background: "transparent",
  border: `1px dashed ${tokens.colorNeutralStrokeAccessible}`,
};

const hh = (hour: number) => String(hour).padStart(2, "0");

const numeric: CSSProperties = {
  fontFamily: tokens.fontFamilyNumeric,
  fontVariantNumeric: "tabular-nums",
};

const visuallyHidden = {
  position: "absolute",
  width: "1px",
  height: "1px",
  margin: "-1px",
  padding: 0,
  overflow: "hidden",
  clip: "rect(0 0 0 0)",
  whiteSpace: "nowrap",
  border: 0,
} as const;

const ellipsis: CSSProperties = {
  overflow: "hidden",
  textOverflow: "ellipsis",
  whiteSpace: "nowrap",
};

function Figure({
  label,
  title,
  qualifier,
  metrics,
  children,
}: {
  label: string;
  title: string;
  qualifier?: string | null;
  metrics: LogListMetrics;
  children: ReactNode;
}) {
  const f = metrics.fontSize;
  return (
    <figure
      aria-label={label}
      style={{
        position: "relative",
        margin: 0,
        minWidth: 0,
        border: `1px solid ${tokens.colorNeutralStroke2}`,
        borderRadius: 6,
        padding: "10px 12px",
        display: "flex",
        flexDirection: "column",
        gap: 8,
      }}
    >
      <figcaption style={{ display: "flex", flexWrap: "wrap", gap: "0 8px", alignItems: "baseline" }}>
        <span style={{ fontSize: f - 1, fontWeight: 600, color: tokens.colorNeutralForeground1 }}>
          {title}
        </span>
        {qualifier ? (
          <span style={{ fontSize: Math.max(10, f - 3), color: tokens.colorNeutralForeground2 }}>
            {qualifier}
          </span>
        ) : null}
      </figcaption>
      {children}
    </figure>
  );
}

function KpiCard({
  kpi,
  windowLabel,
  metrics,
}: {
  kpi: EvtxChartKpi;
  windowLabel?: string;
  metrics: LogListMetrics;
}) {
  const f = metrics.fontSize;
  const label =
    kpi.id === "events" && windowLabel ? `${kpi.label} (${windowLabel})` : kpi.label;
  return (
    <div
      data-kpi={kpi.id}
      style={{
        minWidth: 0,
        border: `1px solid ${tokens.colorNeutralStroke2}`,
        borderRadius: 6,
        padding: "10px 12px",
      }}
    >
      <div style={{ fontSize: f - 2, color: tokens.colorNeutralForeground2 }}>{label}</div>
      <div
        data-testid={`kpi-value-${kpi.id}`}
        style={{
          ...numeric,
          fontSize: f + 9,
          fontWeight: 600,
          lineHeight: 1.2,
          color: tokens.colorNeutralForeground1,
        }}
      >
        {kpi.value === null ? "n/a" : kpi.value.toLocaleString()}
      </div>
      {kpi.sublabel ? (
        <div
          data-testid={`kpi-sublabel-${kpi.id}`}
          style={{
            fontSize: Math.max(10, f - 3),
            // A comparison delta is evidence, and the third foreground measures under 4.5:1 in two
            // themes, so it takes the second. The other sublabels are Phase 14's and keep theirs.
            color: kpi.comparative ? tokens.colorNeutralForeground2 : tokens.colorNeutralForeground3,
          }}
        >
          {kpi.trend ? (
            <>
              {/* The glyph and its space are hidden from a screen reader, which says the direction. */}
              <span aria-hidden="true">{TREND_GLYPH[kpi.trend]} </span>
              <span data-testid="kpi-trend-direction" style={visuallyHidden}>
                {kpi.trend === "up" ? "Up " : "Down "}
              </span>
              {kpi.sublabel.slice(TREND_GLYPH[kpi.trend].length + 1)}
            </>
          ) : (
            kpi.sublabel
          )}
        </div>
      ) : null}
    </div>
  );
}

/** Text that wraps at any width: a refusal can be several sentences, and none of it is clipped. */
const wrapping: CSSProperties = {
  minWidth: 0,
  maxWidth: "100%",
  overflowWrap: "anywhere",
  whiteSpace: "normal",
};

function ComparisonBar({
  presentation,
  callbacks,
  metrics,
}: {
  presentation: ComparisonPresentation;
  callbacks: Pick<EvtxChartsComparisonProps, "onCompare" | "onRecompare" | "onClear">;
  metrics: LogListMetrics;
}) {
  const reasonId = useId();
  const f = metrics.fontSize;
  const text = Math.max(11, f - 1);
  const small = Math.max(10, f - 2);
  const { action, label, status, clearedNotice, reasons, notes, canClear } = presentation;
  const disabled = action?.disabled ?? false;

  const actionButton = action ? (
    <Button
      appearance="secondary"
      size="small"
      disabledFocusable={disabled}
      aria-describedby={disabled && action.reason ? reasonId : undefined}
      style={{ fontSize: text }}
      // A disabled-focusable button does not fire its click, so a refused comparison never starts.
      onClick={() => {
        if (action.kind === "compare") callbacks.onCompare();
        else callbacks.onRecompare();
      }}
    >
      {action.label}
    </Button>
  ) : null;

  return (
    <section
      aria-label="Comparison with the previous period"
      data-testid="comparison-bar"
      style={{ display: "flex", flexDirection: "column", alignItems: "flex-end", gap: 6, minWidth: 0 }}
    >
      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          justifyContent: "flex-end",
          alignItems: "center",
          gap: 8,
          maxWidth: "100%",
        }}
      >
        {label ? (
          <span
            data-testid="comparison-label"
            style={{ ...wrapping, fontSize: text, color: tokens.colorNeutralForeground2, textAlign: "right" }}
          >
            {label}
          </span>
        ) : null}
        {disabled && action?.reason ? (
          <span
            id={reasonId}
            data-testid="comparison-disabled-reason"
            style={{ ...wrapping, fontSize: small, color: tokens.colorNeutralForeground2, textAlign: "right" }}
          >
            {action.reason}
          </span>
        ) : null}
        {actionButton && disabled && action?.reason ? (
          // The visible reason is the accessible description; the tooltip is for the pointer only.
          <Tooltip content={action.reason} relationship="inaccessible">
            {actionButton}
          </Tooltip>
        ) : (
          actionButton
        )}
        {canClear ? (
          <Button
            appearance="subtle"
            size="small"
            icon={<Dismiss12Regular />}
            style={{ fontSize: text }}
            onClick={callbacks.onClear}
          >
            Clear comparison
          </Button>
        ) : null}
      </div>
      {/* Always present, so a change of state is announced when it happens. */}
      <div
        role="status"
        data-testid="comparison-status"
        style={{ ...wrapping, fontSize: text, color: tokens.colorNeutralForeground1, textAlign: "right" }}
      >
        {[status, clearedNotice].filter(Boolean).join(" ")}
      </div>
      {reasons.length > 0 ? (
        <ul
          data-testid="comparison-reasons"
          style={{ ...wrapping, margin: 0, paddingLeft: 18, fontSize: small, color: tokens.colorNeutralForeground2 }}
        >
          {reasons.map((reason) => (
            <li key={reason}>{reason}</li>
          ))}
        </ul>
      ) : null}
      {notes.length > 0 ? (
        <ul
          data-testid="comparison-notes"
          style={{ ...wrapping, margin: 0, paddingLeft: 18, fontSize: small, color: tokens.colorNeutralForeground2 }}
        >
          {notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}

function OmittedChannelsNote({
  data,
  metrics,
}: {
  data: EvtxChartData;
  metrics: LogListMetrics;
}) {
  if (data.omittedChannels.channels === 0) return null;
  return (
    <div style={{ fontSize: Math.max(10, metrics.fontSize - 3), color: tokens.colorNeutralForeground3 }}>
      {omittedChannelsText(data)}
    </div>
  );
}

/** Text-log lines have no channel, so figures 1 and 3 do not draw them; say so. */
function TextLogLinesNote({
  data,
  metrics,
}: {
  data: EvtxChartData;
  metrics: LogListMetrics;
}) {
  const n = data.textLogLineCount;
  if (n === 0) return null;
  return (
    <div style={{ fontSize: Math.max(10, metrics.fontSize - 3), color: tokens.colorNeutralForeground3 }}>
      {`${n.toLocaleString()} text-log ${n === 1 ? "line" : "lines"} not shown; text logs have no channel`}
    </div>
  );
}

function omittedChannelsText(data: EvtxChartData): string {
  const { channels, events } = data.omittedChannels;
  return `+${channels} more ${channels === 1 ? "channel" : "channels"} (${events.toLocaleString()} events) not shown`;
}

function ChannelFigure({
  data,
  metrics,
  visualTokens,
}: {
  data: EvtxChartData;
  metrics: LogListMetrics;
  visualTokens: EvtxVisualTokens;
}) {
  const f = metrics.fontSize;
  const max = data.channels.reduce((m, c) => Math.max(m, c.count), 0);
  return (
    <Figure
      label={`Events by channel: ${data.channels.length} channels, bar length is the event count`}
      title="Events by channel"
      metrics={metrics}
    >
      <ul style={{ listStyle: "none", margin: 0, padding: 0, display: "flex", flexDirection: "column", gap: 6 }}>
        {data.channels.map((c) => {
          const text = `${c.channel}: ${c.count} events, ${c.errors} errors, ${c.warnings} warnings`;
          return (
            <li
              key={c.channel}
              aria-label={text}
              title={text}
              style={{ display: "flex", alignItems: "center", gap: 8, fontSize: f - 1 }}
            >
              <span style={{ ...ellipsis, flex: "0 1 150px", width: 150, color: tokens.colorNeutralForeground2 }}>
                {c.channel}
              </span>
              <span style={{ flex: 1, minWidth: 0 }}>
                <span
                  data-bar="channel"
                  style={{
                    display: "block",
                    height: 14,
                    width: `${max === 0 ? 0 : (c.count / max) * 100}%`,
                    minWidth: 2,
                    background: visualTokens.channelColor(c.colorIndex),
                    borderRadius: "0 4px 4px 0",
                  }}
                />
              </span>
              <span style={{ ...numeric, flex: "0 0 40px", textAlign: "right", color: tokens.colorNeutralForeground1 }}>
                {c.count.toLocaleString()}
              </span>
            </li>
          );
        })}
      </ul>
      <OmittedChannelsNote data={data} metrics={metrics} />
      <TextLogLinesNote data={data} metrics={metrics} />
    </Figure>
  );
}

function TopIdsFigure({
  data,
  metrics,
  visualTokens,
}: {
  data: EvtxChartData;
  metrics: LogListMetrics;
  visualTokens: EvtxVisualTokens;
}) {
  const f = metrics.fontSize;
  const max = data.topIds.reduce((m, t) => Math.max(m, t.count), 0);
  return (
    <Figure
      label={`Top ${TOP_EVENT_ID_LIMIT} event IDs by count${data.topIdsQualifier ? `, ${data.topIdsQualifier}` : ""}`}
      title="Top event IDs"
      qualifier={data.topIdsQualifier}
      metrics={metrics}
    >
      <ul style={{ listStyle: "none", margin: 0, padding: 0, display: "flex", flexDirection: "column", gap: 6 }}>
        {data.topIds.map((t) => {
          const text = `${t.eventId} ${t.provider}: ${t.count} events`;
          return (
            <li
              key={`${t.provider}|${t.eventId}`}
              aria-label={text}
              title={text}
              style={{ display: "flex", alignItems: "center", gap: 8, fontSize: f - 1 }}
            >
              <span style={{ ...numeric, flex: "0 0 44px", fontWeight: 700, color: tokens.colorNeutralForeground1 }}>
                {t.eventId}
              </span>
              <span style={{ ...ellipsis, flex: "0 1 170px", width: 170, color: tokens.colorNeutralForeground2 }}>
                {t.provider}
              </span>
              <span style={{ flex: 1, minWidth: 0 }}>
                <span
                  data-bar="top-id"
                  style={{
                    display: "block",
                    height: 12,
                    width: `${max === 0 ? 0 : (t.count / max) * 100}%`,
                    minWidth: 2,
                    background: visualTokens.singleSeries,
                    borderRadius: "0 4px 4px 0",
                  }}
                />
              </span>
              <span style={{ ...numeric, flex: "0 0 34px", textAlign: "right", color: tokens.colorNeutralForeground1 }}>
                {t.count.toLocaleString()}
              </span>
            </li>
          );
        })}
      </ul>
    </Figure>
  );
}

function unplacedNote(count: number): string | null {
  if (count === 0) return null;
  return `${count.toLocaleString()} ${count === 1 ? "event has" : "events have"} no timestamp and ${count === 1 ? "is" : "are"} not placed`;
}

function HourAxis({
  metrics,
  leading,
  suffix = "",
}: {
  metrics: LogListMetrics;
  leading: number;
  /** Appended to each label, for example ":00". */
  suffix?: string;
}) {
  return (
    <div aria-hidden="true" style={{ display: "flex", gap: 8, fontSize: Math.max(9, metrics.fontSize - 4), color: tokens.colorNeutralForeground2 }}>
      {leading > 0 ? <span style={{ flex: `0 0 ${leading}px` }} /> : null}
      <div style={{ ...numeric, flex: 1, minWidth: 0, display: "grid", gridTemplateColumns: `repeat(${HOURS_PER_DAY}, minmax(0, 1fr))`, gap: 2 }}>
        {Array.from({ length: HOURS_PER_DAY }, (_, hour) => (
          <span key={hour} style={{ overflow: "visible", whiteSpace: "nowrap" }}>
            {hour % 6 === 0 ? `${hh(hour)}${suffix}` : ""}
          </span>
        ))}
      </div>
    </div>
  );
}

function unplacedErrorWarningNote(count: number): string | null {
  if (count === 0) return null;
  return count === 1
    ? "1 error or warning has no timestamp and is not placed"
    : `${count.toLocaleString()} errors and warnings have no timestamp and are not placed`;
}

// A local hour can include events from different UTC offsets.
const hourCaption = (mode: EvtxTimeZoneMode) =>
  mode === "utc" ? "hour of day, UTC" : "hour of day, local time";

const HEAT_LABEL_WIDTH = 120;
const heatCellTitle = (channel: string, hour: number, count: number) =>
  `${channel} · ${hh(hour)}:00 · ${count} events`;
const heatChannelLabel: CSSProperties = {
  ...ellipsis,
  display: "block",
  width: "40cqi",
  maxWidth: HEAT_LABEL_WIDTH,
};
const FORCED_COLORS = "@media (forced-colors: active)";

// Forced colors can map every fill to Canvas. Show the exact counts in the
// existing table, with horizontal scrolling for all 24 hours at any width.
const useHeatStyles = makeStyles({
  visual: { display: "flex", [FORCED_COLORS]: { display: "none" } },
  channel: {
    position: "sticky",
    left: 0,
    zIndex: 1,
    backgroundColor: "Canvas",
    textAlign: "left",
  },
  counts: {
    ...visuallyHidden,
    [FORCED_COLORS]: {
      containerType: "inline-size",
      position: "static",
      clip: "auto",
      width: "auto",
      minWidth: 0,
      height: "auto",
      margin: 0,
      overflow: "auto",
    },
  },
});

function HeatMapFigure({
  data,
  metrics,
  visualTokens,
  timeZoneMode,
}: {
  data: EvtxChartData;
  metrics: LogListMetrics;
  visualTokens: EvtxVisualTokens;
  timeZoneMode: EvtxTimeZoneMode;
}) {
  const f = metrics.fontSize;
  const small = Math.max(10, f - 3);
  const styles = useHeatStyles();
  const qualifier = [hourCaption(timeZoneMode), unplacedNote(data.unplacedEventCount)]
    .filter(Boolean)
    .join(" · ");
  return (
    <Figure
      label="Activity by hour of day and channel, heat map from fewer to more events"
      title="Activity by hour and channel"
      qualifier={qualifier}
      metrics={metrics}
    >
      <div aria-hidden="true" className={styles.visual} style={{ flexDirection: "column", gap: 2 }}>
        {data.heatMap.rows.map((row) => (
          <div key={row.channel} style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span style={{ ...ellipsis, flex: `0 0 ${HEAT_LABEL_WIDTH}px`, width: HEAT_LABEL_WIDTH, fontSize: f - 2, color: tokens.colorNeutralForeground2 }}>
              {row.channel}
            </span>
            <div style={{ flex: 1, minWidth: 0, display: "grid", gridTemplateColumns: `repeat(${HOURS_PER_DAY}, minmax(0, 1fr))`, gap: 2 }}>
              {row.counts.map((count, hour) => (
                <span
                  key={hour}
                  data-cell={count === 0 ? "empty" : `step-${row.steps[hour]}`}
                  title={heatCellTitle(row.channel, hour, count)}
                  style={{
                    height: 18,
                    borderRadius: 2,
                    boxSizing: "border-box",
                    ...(count === 0
                      ? HEAT_EMPTY_CELL
                      : { background: visualTokens.heatSteps[row.steps[hour]] }),
                  }}
                />
              ))}
            </div>
          </div>
        ))}
        <HourAxis metrics={metrics} leading={HEAT_LABEL_WIDTH} />
      </div>
      <div aria-hidden="true" className={styles.visual} style={{ alignItems: "center", gap: 4, fontSize: small, color: tokens.colorNeutralForeground2 }}>
        <span>None</span>
        <span style={{ width: 14, height: 10, borderRadius: 2, boxSizing: "border-box", ...HEAT_EMPTY_CELL }} />
        <span style={{ marginLeft: 6 }}>Fewer</span>
        {visualTokens.heatSteps.map((fill, i) => (
          <span key={i} style={{ width: 14, height: 10, borderRadius: 2, background: fill }} />
        ))}
        <span>More</span>
      </div>
      <OmittedChannelsNote data={data} metrics={metrics} />
      <TextLogLinesNote data={data} metrics={metrics} />
      <div className={styles.counts}>
        <table style={{ width: "100%", fontSize: f, fontFamily: LOG_UI_FONT_FAMILY }}>
          <caption>
            {data.omittedChannels.channels > 0
              ? `Events per hour of day by channel. ${omittedChannelsText(data)}.`
              : "Events per hour of day by channel"}
          </caption>
          <thead>
            <tr>
              <th scope="col" className={styles.channel}>
                <span style={heatChannelLabel} title="Channel">Channel</span>
              </th>
              {Array.from({ length: HOURS_PER_DAY }, (_, hour) => (
                <th key={hour} scope="col">{`${hh(hour)}:00`}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {data.heatMap.rows.map((row) => (
              <tr key={row.channel}>
                <th scope="row" className={styles.channel}>
                  <span style={heatChannelLabel} title={row.channel}>{row.channel}</span>
                </th>
                {row.counts.map((count, hour) => (
                  <td key={hour} style={numeric} title={heatCellTitle(row.channel, hour, count)}>{count}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Figure>
  );
}

const COLUMN_HEIGHT = 120;
const MIN_SEGMENT = 2;

function HourlyFigure({
  data,
  metrics,
  visualTokens,
  timeZoneMode,
}: {
  data: EvtxChartData;
  metrics: LogListMetrics;
  visualTokens: EvtxVisualTokens;
  timeZoneMode: EvtxTimeZoneMode;
}) {
  const f = metrics.fontSize;
  const small = Math.max(10, f - 3);
  const max = data.hourly.reduce((m, b) => Math.max(m, b.errors + b.warnings), 0);
  const scale = (n: number) =>
    n === 0 || max === 0 ? 0 : Math.max(MIN_SEGMENT, Math.round((n / max) * COLUMN_HEIGHT));
  const qualifier = [hourCaption(timeZoneMode), unplacedErrorWarningNote(data.unplacedErrorWarningCount)]
    .filter(Boolean)
    .join(" · ");
  const swatch = (color: string): CSSProperties => ({
    width: 8,
    height: 8,
    borderRadius: 2,
    background: color,
    display: "inline-block",
  });
  return (
    <Figure
      label="Errors and warnings per hour of day, stacked columns with errors below warnings"
      title="Errors and warnings per hour"
      qualifier={qualifier}
      metrics={metrics}
    >
      <div
        aria-hidden="true"
        style={{ display: "grid", gridTemplateColumns: `repeat(${HOURS_PER_DAY}, minmax(0, 1fr))`, gap: 2, height: COLUMN_HEIGHT, alignItems: "end" }}
      >
        {data.hourly.map((b) => (
          <div
            key={b.hour}
            data-hour={b.hour}
            title={`${hh(b.hour)}:00 · ${b.errors} errors, ${b.warnings} warnings`}
            style={{ display: "flex", flexDirection: "column-reverse", height: "100%" }}
          >
            {b.errors > 0 ? (
              <span
                data-segment="error"
                style={{ height: scale(b.errors), background: visualTokens.levels.Error.barColor, borderRadius: "0 0 2px 2px", flex: "0 0 auto" }}
              />
            ) : null}
            {b.warnings > 0 ? (
              <span
                data-segment="warning"
                style={{
                  height: scale(b.warnings),
                  background: visualTokens.levels.Warning.barColor,
                  borderBottom: b.errors > 0 ? `1px solid ${tokens.colorNeutralBackground1}` : undefined,
                  boxSizing: "content-box",
                  borderRadius: "2px 2px 0 0",
                  flex: "0 0 auto",
                }}
              />
            ) : null}
          </div>
        ))}
      </div>
      <HourAxis metrics={metrics} leading={0} suffix=":00" />
      <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: 8, fontSize: small, color: tokens.colorNeutralForeground3 }}>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
          <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
            <span style={swatch(visualTokens.levels.Error.barColor)} />
            Error
          </span>
          <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
            <span style={swatch(visualTokens.levels.Warning.barColor)} />
            Warning
          </span>
        </span>
        <span style={numeric}>
          {data.peak
            ? `Peak: ${data.peak.label} (${data.peak.count.toLocaleString()})`
            : "No errors or warnings placed in an hour"}
        </span>
      </div>
      <div style={visuallyHidden}>
        <table>
          <caption>Errors and warnings per hour of day</caption>
          <thead>
            <tr>
              <th scope="col">Hour</th>
              <th scope="col">Errors</th>
              <th scope="col">Warnings</th>
            </tr>
          </thead>
          <tbody>
            {data.hourly.map((b) => (
              <tr key={b.hour}>
                <th scope="row">{`${hh(b.hour)}:00`}</th>
                <td>{b.errors}</td>
                <td>{b.warnings}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Figure>
  );
}

/**
 * Chart data updates at most this often during live tail. Spec 11 words this as a debounce
 * (DIAGNOSIS_DEBOUNCE_MS precedent); this is a deliberate deviation, recorded here: a restarting
 * debounce never fires while batches arrive faster than the interval, so the charts would show
 * stale counts under a busy stream. The wait starts at the first change and fires no later than
 * this interval after it (a throttle with a trailing call), with the same 75 ms value.
 */
export const CHART_DATA_THROTTLE_MS = 75;

/**
 * The first value is used at once. After a change the latest value applies once `ms` has passed
 * since the first change not yet applied; changes during the wait do not restart it, so a steady
 * stream still updates every `ms`. Callers pass a memoized value: a new identity on every render
 * never equals the settled one, so the wait would restart after each update.
 */
function useThrottledValue<T>(value: T, ms: number): T {
  const [settled, setSettled] = useState(value);
  const latest = useRef(value);
  latest.current = value;
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    if (Object.is(settled, value) || timer.current !== null) return;
    timer.current = setTimeout(() => {
      timer.current = null;
      setSettled(latest.current);
    }, ms);
  }, [value, settled, ms]);
  useEffect(
    () => () => {
      if (timer.current !== null) clearTimeout(timer.current);
      timer.current = null;
    },
    [],
  );
  return settled;
}

/** What the figures and the comparison bar show, throttled as one value. */
interface ChartSnapshot {
  input: { chart: EvtxChartInput; comparison: ComparisonPresentationInput | null };
  loading: boolean;
  windowLabel: string | undefined;
}

export function EvtxChartsView({
  records,
  chains,
  hideRules,
  channelOrder,
  timeZoneMode,
  loadedChannelCount,
  textLogCount,
  loading = false,
  windowLabel,
  comparison = null,
  metrics,
  visualTokens,
}: EvtxChartsViewProps) {
  // The comparison's state travels in the same throttled input as the tiles, so a delta, its status
  // and the figures beside them are always from one snapshot and never from two moments.
  const input = useMemo(
    () => ({
      chart: { records, chains, hideRules, channelOrder, timeZoneMode, loadedChannelCount, textLogCount },
      comparison: comparison?.input ?? null,
    }),
    [records, chains, hideRules, channelOrder, timeZoneMode, loadedChannelCount, textLogCount, comparison?.input],
  );
  // Everything that describes the data settles together: the load state, the window label, the
  // clock and the comparison must change in the same render as the data they describe. Metrics and
  // tokens are presentation and apply at once.
  const snapshot = useMemo<ChartSnapshot>(
    () => ({ input, loading, windowLabel }),
    [input, loading, windowLabel],
  );
  const settled = useThrottledValue(snapshot, CHART_DATA_THROTTLE_MS);
  const presentation = useMemo(
    () => (settled.input.comparison ? buildComparisonPresentation(settled.input.comparison) : null),
    [settled.input],
  );
  const data = useMemo(
    () => buildEvtxChartData({ ...settled.input.chart, comparison: presentation?.deltas ?? null }),
    [settled.input, presentation],
  );
  const settledTimeZone = settled.input.chart.timeZoneMode;

  if (data.totalEvents === 0) {
    return (
      <div
        role="status"
        style={{ padding: 24, fontFamily: LOG_UI_FONT_FAMILY, fontSize: metrics.fontSize, color: tokens.colorNeutralForeground3 }}
      >
        {settled.loading ? "Loading events..." : "No events to chart. Load events or relax the filters."}
      </div>
    );
  }

  return (
    <div
      data-testid="evtx-charts-view"
      style={{ padding: 12, display: "flex", flexDirection: "column", gap: 12, fontFamily: LOG_UI_FONT_FAMILY, overflow: "auto", minHeight: 0 }}
    >
      {presentation && comparison ? (
        <ComparisonBar presentation={presentation} callbacks={comparison} metrics={metrics} />
      ) : null}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(6, minmax(0, 1fr))", gap: 10 }}>
        {data.kpis.map((kpi) => (
          <KpiCard key={kpi.id} kpi={kpi} windowLabel={settled.windowLabel} metrics={metrics} />
        ))}
      </div>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: 12 }}>
        <ChannelFigure data={data} metrics={metrics} visualTokens={visualTokens} />
        <TopIdsFigure data={data} metrics={metrics} visualTokens={visualTokens} />
        <HeatMapFigure data={data} metrics={metrics} visualTokens={visualTokens} timeZoneMode={settledTimeZone} />
        <HourlyFigure data={data} metrics={metrics} visualTokens={visualTokens} timeZoneMode={settledTimeZone} />
      </div>
    </div>
  );
}

export default EvtxChartsView;
