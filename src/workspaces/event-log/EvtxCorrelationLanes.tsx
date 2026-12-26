/**
 * The lane plot of the Correlation view (spec 8.11): one lane per source, a marker per entry, and
 * a connector per backed exact or candidate edge. Pure drawing: every decision (which entry is
 * pinned, which connector has evidence, which label a context marker may carry) is made by
 * `buildChainPlot`, and this component draws what it is given.
 *
 * Encoding, so that no meaning rides on color alone:
 * - strength: the line style and weight (solid 2.5 px for exact, dashed 1.5 px for candidate), the
 *   legend, and the "linked by" phrase in each marker's accessible name;
 * - level: the marker's accessible name and the Sequence list's icon and word; the fill is the
 *   level color;
 * - an entry outside the window: pinned at the edge, its fill at 55% opacity, its ring and label at
 *   full opacity (the fill alone is faded: the faded ring and label would miss 3:1 and 4.5:1 in most
 *   themes, spec 8.11 deviation recorded for ruling 15), with the arrow icon and how far outside it is;
 * - an entry that is not linked: a dotted outline, no fill, no connector.
 *
 * Keyboard: the markers are one tab stop (roving tabindex) in Sequence order. Left and Right move
 * between them, Home and End go to the ends, Enter and Space activate the focused one, and Escape
 * is handed to `onEscape` after `preventDefault`, so the workspace's Escape handler does not also
 * clear the time range.
 *
 * Two variants share all of the above. The `view` variant is the Correlation view's plot (spec 8.11).
 * The `dock` variant is the Correlation dock's (spec 8.12): 12 px glyphs in the same 24 px hit box,
 * a 170 px label column at max(10, f - 3), lanes 24 px tall with no label row under them, no height
 * cap (the dock caps the lanes at five instead), no per-marker text (the marker's accessible name
 * and tooltip carry it), and a 1 px rule at 50% of the track, which is the selected event's instant
 * because the dock's window is centered on it.
 *
 * Colors come from the visual tokens and the theme; text sizes from the log list font size.
 */
import { Fragment, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { createFocusOutlineStyle, makeStyles, tokens } from "@fluentui/react-components";
import { ArrowLeft12Regular, ArrowRight12Regular } from "@fluentui/react-icons";
import { useRailTextColors } from "./evtx-rail-text";
import { EvtxCorrelationTicks } from "./EvtxCorrelationTicks";
import type { CorrelationSizes } from "./evtx-correlation-sizes";
import type { EvtxTimeZoneMode } from "./evtx-time";
import { tickLabels, type ChainPlot, type PlotConnector, type PlotLane, type PlotMarker } from "./evtx-correlation-view-model";
import { useEvtxVisualTokens, type EvtxVisualTokens } from "./evtx-visual-tokens";

/** Spec 8.11: markers are 14 px; the lane label column is 184 px. */
export const CORRELATION_MARKER_PX = 14;
export const CORRELATION_LANE_LABEL_PX = 184;
/** The clickable box around a marker: WCAG 2.5.8 asks for 24 px, the drawn marker stays 14. */
export const CORRELATION_MARKER_HIT_PX = 24;
/** Spec 8.11: the lane plot is 240 px tall. */
const CORRELATION_PLOT_HEIGHT_PX = 240;
/** Spec 8.12: the dock draws 12 px markers, a 170 px label column and 24 px lanes. */
const DOCK_MARKER_PX = 12;
const DOCK_LANE_LABEL_PX = 170;
/** Spec 8.11: an exact connector is 2.5 px solid, a candidate one 1.5 px dashed `5 4`. */
export const CONNECTOR_STYLES = {
  exact: { width: 2.5, dash: undefined },
  candidate: { width: 1.5, dash: "5 4" },
} as const;
/** Spec 8.11: a pinned entry's fill is drawn at 55% opacity. Only the fill. */
export const PINNED_FILL_OPACITY = 0.55;

const useStyles = makeStyles({
  marker: {
    position: "absolute",
    width: `${CORRELATION_MARKER_HIT_PX}px`,
    height: `${CORRELATION_MARKER_HIT_PX}px`,
    padding: 0,
    border: "none",
    backgroundColor: "transparent",
    cursor: "pointer",
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
    ...createFocusOutlineStyle({ style: { outlineRadius: "4px" } }),
  },
});

type CorrelationLanesVariant = "view" | "dock";

/** What differs between the two variants, so the drawing below reads one object. */
interface LaneGeometry {
  markerPx: number;
  labelColumnPx: number;
  laneHeight: number;
  /** The lane label's text size. */
  laneLabelSize: number;
  /** The figure's height cap, or null for none. */
  maxHeight: number | null;
  /** A text label under each marker. */
  markerLabels: boolean;
  /** A rule at the middle of the track. */
  centerRule: boolean;
}

function geometryFor(variant: CorrelationLanesVariant, sizes: CorrelationSizes): LaneGeometry {
  return variant === "dock"
    ? {
        markerPx: DOCK_MARKER_PX,
        labelColumnPx: DOCK_LANE_LABEL_PX,
        laneHeight: CORRELATION_MARKER_HIT_PX,
        laneLabelSize: sizes.label,
        maxHeight: null,
        markerLabels: false,
        centerRule: true,
      }
    : {
        markerPx: CORRELATION_MARKER_PX,
        labelColumnPx: CORRELATION_LANE_LABEL_PX,
        laneHeight: CORRELATION_MARKER_HIT_PX + sizes.label + 10,
        laneLabelSize: sizes.lane,
        maxHeight: CORRELATION_PLOT_HEIGHT_PX,
        markerLabels: true,
        centerRule: false,
      };
}

const pct = (x: number) => `${x * 100}%`;

/** The glyph inside a marker's box: the ring, the fill and (for a log line) the rounded square. */
function MarkerGlyph({
  marker,
  visuals,
  markerPx,
}: {
  marker: PlotMarker;
  visuals: EvtxVisualTokens;
  markerPx: number;
}) {
  const dot = visuals.levels[marker.level].dotColor;
  const radius = marker.kind === "event" ? "50%" : "3px";
  const size = `${markerPx}px`;
  if (marker.role === "nearby") {
    return (
      <span
        aria-hidden="true"
        style={{
          width: size,
          height: size,
          borderRadius: radius,
          boxSizing: "border-box",
          border: `1px ${visuals.strengths.notCausal.borderStyle} ${visuals.strengths.notCausal.border}`,
          backgroundColor: "transparent",
        }}
      />
    );
  }
  return (
    <span
      aria-hidden="true"
      style={{
        position: "relative",
        width: size,
        height: size,
        borderRadius: radius,
        backgroundColor: tokens.colorNeutralBackground1,
        // The 2 px ring in the surface color and the 1 px outer ring in the level color, both at
        // full opacity. Only the fill below is ever faded.
        boxShadow: `0 0 0 2px ${tokens.colorNeutralBackground1}, 0 0 0 3px ${dot}`,
      }}
    >
      <span
        data-marker-fill=""
        style={{
          position: "absolute",
          inset: 0,
          borderRadius: radius,
          backgroundColor: dot,
          opacity: marker.placement.pinned !== null ? PINNED_FILL_OPACITY : 1,
        }}
      />
    </span>
  );
}

interface MarkerCentre {
  x: number;
  y: number;
  columnOrder: number;
}

function layoutLanes(plot: ChainPlot, width: number, rowHeight: number) {
  const centres = new Map<string, MarkerCentre>();
  const nextOrderByX = new Map<number, number>();
  let trackHeight = 0;
  const lanes = plot.lanes.map((lane: PlotLane) => {
    const sorted = [...lane.markers].sort(
      (a, b) => a.placement.x - b.placement.x || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
    );
    // Equal-sized targets free their rows in x order. Only the oldest row can be
    // first to fit. Advance a cursor so even a whole lane of ties takes one pass.
    const pending: { x: number; top: number; row: PlotMarker[] }[] = [];
    let head = 0;
    let height = 0;
    const entries = sorted.map((marker) => {
      const x = marker.placement.x;
      const first = pending[head];
      const reuse = first !== undefined && x > first.x &&
        (width === 0 || (x - first.x) * width >= CORRELATION_MARKER_HIT_PX);
      const row: PlotMarker[] = reuse ? first.row : [];
      const top = reuse ? first.top : height;
      if (reuse) head += 1;
      else height += rowHeight;
      pending.push({ x, top, row });
      const index = row.push(marker) - 1;
      return { marker, top, row, index };
    });
    // Reused rows can put markers at the same x in a different order from their IDs.
    const byColumn = [...entries].sort((a, b) => a.marker.placement.x - b.marker.placement.x || a.top - b.top);
    byColumn.forEach(({ marker, top }) => {
      const x = marker.placement.x;
      const columnOrder = nextOrderByX.get(x) ?? 0;
      nextOrderByX.set(x, columnOrder + 1);
      centres.set(marker.id, {
        x,
        y: trackHeight + top + CORRELATION_MARKER_HIT_PX / 2,
        columnOrder,
      });
    });
    const top = trackHeight;
    trackHeight += height;
    return { lane, top, height, entries };
  });
  return { lanes, centres, trackHeight: Math.max(rowHeight, trackHeight) };
}

/** Face inward and split the gap where two labels face each other. */
function labelBox(marker: PlotMarker, row: readonly PlotMarker[], index: number) {
  const x = marker.placement.x;
  if (x > 0.5) {
    const previous = row[index - 1]?.placement.x;
    const left = previous === undefined ? 0 : previous <= 0.5 ? (previous + x) / 2 : previous;
    return { left, width: x - left, rightAligned: true };
  }
  const next = row[index + 1]?.placement.x;
  const right = next === undefined ? 1 : next > 0.5 ? (x + next) / 2 : next;
  return { left: x, width: right - x, rightAligned: false };
}

function MarkerLabel({
  marker,
  top,
  box,
  stackedWidth,
  sizes,
  color,
}: {
  marker: PlotMarker;
  top: number;
  box: ReturnType<typeof labelBox>;
  stackedWidth: number;
  sizes: CorrelationSizes;
  color: string;
}) {
  const gutter = Math.min(12, stackedWidth * box.width / 2);
  const pinned = marker.placement.pinned;
  const text = pinned !== null ? (marker.pinLabel ?? marker.entry) : marker.entry;
  return (
    <span
      aria-hidden="true"
      data-marker-label=""
      style={{
        position: "absolute",
        top: `${top + CORRELATION_MARKER_HIT_PX}px`,
        ...(box.rightAligned
          ? { right: pct(1 - (box.left + box.width)), textAlign: "right" }
          : { left: pct(box.left) }),
        width: pct(box.width),
        boxSizing: gutter > 0 ? "border-box" : undefined,
        paddingInlineStart: gutter > 0 && !box.rightAligned ? gutter : undefined,
        paddingInlineEnd: gutter > 0 && box.rightAligned ? gutter : undefined,
        overflow: "hidden",
        whiteSpace: "nowrap",
        textOverflow: "ellipsis",
        fontSize: `${sizes.label}px`,
        lineHeight: `${sizes.label + 2}px`,
        color,
        fontFamily: tokens.fontFamilyNumeric,
      }}
    >
      {pinned === "before" && <ArrowLeft12Regular aria-hidden="true" style={{ verticalAlign: "middle" }} />}
      {pinned === "before" ? " " : ""}
      {text}
      {pinned === "after" ? " " : ""}
      {pinned === "after" && <ArrowRight12Regular aria-hidden="true" style={{ verticalAlign: "middle" }} />}
    </span>
  );
}

function ConnectorLine({
  connector,
  centres,
  axisWidth,
  visuals,
}: {
  connector: PlotConnector;
  centres: ReadonlyMap<string, MarkerCentre>;
  axisWidth: number;
  visuals: EvtxVisualTokens;
}) {
  const left = centres.get(connector.left);
  const right = centres.get(connector.right);
  if (left === undefined || right === undefined) return null;
  const style = CONNECTOR_STYLES[connector.strength];
  const stroke = {
    "data-connector": "",
    "data-strength": connector.strength,
    strokeWidth: style.width,
    strokeDasharray: style.dash,
    strokeLinecap: "butt",
    style: { stroke: visuals.strengths[connector.strength].border, vectorEffect: "non-scaling-stroke" },
  } as const;
  if (axisWidth > 0 && left.x === right.x && Math.abs(left.columnOrder - right.columnOrder) > 1) {
    const x = left.x * axisWidth;
    // Bow 16 px at the midpoint, away from the inward-facing captions.
    const controlX = x + (left.x <= 0.5 ? -32 : 32);
    const d = `M ${x} ${left.y} Q ${controlX} ${(left.y + right.y) / 2} ${x} ${right.y}`;
    return <path {...stroke} fill="none" d={d} />;
  }
  return <line {...stroke} x1={pct(left.x)} y1={left.y} x2={pct(right.x)} y2={right.y} />;
}

export interface EvtxCorrelationLanesProps {
  /** `view` (the default) is the Correlation view's plot; `dock` is the dock's. */
  variant?: CorrelationLanesVariant;
  plot: ChainPlot;
  timeZoneMode: EvtxTimeZoneMode;
  sizes: CorrelationSizes;
  /** The figure's accessible name: what the plot shows and where the same entries are listed. */
  label: string;
  /** A marker's accessible name. The view writes it: it knows the chain's keys and strength. */
  markerName: (marker: PlotMarker) => string;
  /** Enter, Space or a click on a marker. */
  onActivate?: (marker: PlotMarker) => void;
  /** Escape on a marker: the view moves focus back to the chain list. */
  onEscape?: () => void;
  /** The parent restores focus when the entire plot disappears. */
  detachedMarkerRef?: { current: HTMLButtonElement | null };
}

/** The lane plot. A chain with no placed entry draws a sentence instead, never an empty frame. */
export function EvtxCorrelationLanes({
  variant = "view",
  plot,
  timeZoneMode,
  sizes,
  label,
  markerName,
  onActivate,
  onEscape,
  detachedMarkerRef,
}: EvtxCorrelationLanesProps) {
  const styles = useStyles();
  const visuals = useEvtxVisualTokens();
  const { cardSecondary } = useRailTextColors();
  const geometry = geometryFor(variant, sizes);
  const { laneHeight: rowHeight } = geometry;
  const ordered = useMemo(() => [...plot.members, ...plot.nearby], [plot.members, plot.nearby]);
  const [focusedId, setFocusedId] = useState<string | null>(null);
  const buttons = useRef(new Map<string, HTMLButtonElement>());
  const localDetachedFocus = useRef<HTMLButtonElement | null>(null);
  const detachedFocus = detachedMarkerRef ?? localDetachedFocus;
  const tabStopId =
    focusedId !== null && ordered.some((marker) => marker.id === focusedId)
      ? focusedId
      : (ordered[0]?.id ?? null);
  const orderById = useMemo(
    () => new Map(ordered.map((marker, index) => [marker.id, index])),
    [ordered],
  );

  const axisRef = useRef<HTMLDivElement>(null);
  const [axisWidth, setAxisWidth] = useState(0);
  const { lanes, centres, trackHeight } = useMemo(
    () => layoutLanes(plot, axisWidth, rowHeight),
    [plot, axisWidth, rowHeight],
  );
  const hasWindow = plot.window !== null;
  useLayoutEffect(() => {
    const axis = axisRef.current;
    if (!axis) return;
    const measure = () => setAxisWidth(axis.clientWidth);
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(axis);
    return () => observer.disconnect();
  }, [hasWindow]);

  // A callback ref can detach during an ordinary rerender. Restore focus
  // only if the focused marker actually left the document.
  useLayoutEffect(() => {
    const previous = detachedFocus.current;
    detachedFocus.current = null;
    if (!previous || previous.isConnected) return;
    const doc = previous.ownerDocument;
    if (doc.activeElement !== null && doc.activeElement !== doc.body) return;
    if (tabStopId === null) onEscape?.();
    else buttons.current.get(tabStopId)?.focus();
  });

  if (plot.window === null) {
    return (
      <figure
        aria-label={label}
        style={{
          margin: 0,
          padding: "12px 10px",
          border: `1px solid ${tokens.colorNeutralStroke2}`,
          borderRadius: "6px",
          backgroundColor: tokens.colorNeutralBackground1,
          fontSize: `${sizes.lane}px`,
          color: tokens.colorNeutralForeground2,
        }}
      >
        No entry of this chain has a loaded timeline position, so there is nothing to plot.
      </figure>
    );
  }

  const moveFocus = (from: number, to: number) => {
    const target = ordered[Math.min(Math.max(to, 0), ordered.length - 1)];
    if (target === undefined || to === from) return;
    setFocusedId(target.id);
    buttons.current.get(target.id)?.focus();
  };
  const onKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    switch (event.key) {
      case "ArrowRight":
        event.preventDefault();
        moveFocus(index, index + 1);
        return;
      case "ArrowLeft":
        event.preventDefault();
        moveFocus(index, index - 1);
        return;
      case "Home":
        event.preventDefault();
        moveFocus(index, 0);
        return;
      case "End":
        event.preventDefault();
        moveFocus(index, ordered.length - 1);
        return;
      case "Escape":
        // Handled here: the workspace's own Escape handler would otherwise clear the time range.
        event.preventDefault();
        onEscape?.();
        return;
    }
  };

  // With seconds always: a lane window can be as narrow as 10 s. The day (and year) join the label
  // when the window crosses midnight or is not in this year, so one clock never names two days.
  const labels = tickLabels(plot.ticks, timeZoneMode, { withSeconds: true });
  const last = labels.length - 1;
  const labelWidth = Math.max(0, ...labels.map((label) => label.length)) * sizes.tick * 0.625;
  // EvtxCorrelationTicks caps each label at 64% of an interval. Allow an 8 px gap too.
  const spacing = Math.max(labelWidth / 0.64, 1.5 * labelWidth + 8);
  const axisLabels = labels.filter((_, index) => {
    if (axisWidth === 0 || index === 0) return true;
    if (index === last) return axisWidth >= 2 * labelWidth + 8;
    if (index === last / 2) return axisWidth >= 2 * spacing;
    return axisWidth >= last * spacing;
  });

  return (
    <figure
      aria-label={label}
      data-testid="lane-plot"
      data-variant={variant}
      style={{
        margin: 0,
        border: `1px solid ${tokens.colorNeutralStroke2}`,
        borderRadius: "6px",
        padding: "6px 10px",
        backgroundColor: tokens.colorNeutralBackground1,
        ...(geometry.maxHeight === null
          ? {}
          : { maxHeight: `${geometry.maxHeight}px`, overflowY: "auto" as const }),
        overflowX: "hidden",
        boxSizing: "border-box",
      }}
    >
      <div style={{ display: "flex" }}>
        <div style={{ width: `${geometry.labelColumnPx}px`, flexShrink: 0 }}>
          {lanes.map(({ lane, height }) => (
            <div
              key={lane.key}
              title={lane.detail}
              data-lane-label=""
              style={{
                height: `${height}px`,
                boxSizing: "border-box",
                paddingTop: `${CORRELATION_MARKER_HIT_PX / 2 - geometry.laneLabelSize / 2 - 1}px`,
                paddingRight: "8px",
                fontSize: `${geometry.laneLabelSize}px`,
                lineHeight: `${geometry.laneLabelSize + 2}px`,
                color: tokens.colorNeutralForeground2,
                overflow: "hidden",
                whiteSpace: "nowrap",
                textOverflow: "ellipsis",
              }}
            >
              {lane.label}
            </div>
          ))}
        </div>
        <div style={{ flex: 1, minWidth: 0, padding: "0 12px" }}>
          <div style={{ position: "relative", height: `${trackHeight}px` }}>
            {lanes.map(({ lane, top }) => (
              <div
                key={lane.key}
                aria-hidden="true"
                style={{
                  position: "absolute",
                  left: 0,
                  right: 0,
                  top: `${top + CORRELATION_MARKER_HIT_PX / 2}px`,
                  borderTop: `1px solid ${tokens.colorNeutralStroke2}`,
                }}
              />
            ))}
            {geometry.centerRule && (
              <div
                aria-hidden="true"
                data-center-rule=""
                style={{
                  position: "absolute",
                  left: "50%",
                  top: 0,
                  bottom: 0,
                  width: "1px",
                  backgroundColor: tokens.colorNeutralStrokeAccessible,
                }}
              />
            )}
            <svg
              aria-hidden="true"
              width="100%"
              height={trackHeight}
              style={{ position: "absolute", inset: 0, overflow: "visible" }}
            >
              {plot.connectors.map((connector) => (
                <ConnectorLine
                  key={`${connector.left}|${connector.right}|${connector.strength}`}
                  connector={connector}
                  centres={centres}
                  axisWidth={axisWidth}
                  visuals={visuals}
                />
              ))}
            </svg>
            {lanes.map(({ lane, top: laneTop, height, entries }) => {
              return (
                <div
                  key={lane.key}
                  data-lane={lane.key}
                  style={{
                    position: "absolute",
                    left: 0,
                    right: 0,
                    top: `${laneTop}px`,
                    height: `${height}px`,
                  }}
                >
                  {entries.map(({ marker, top, row, index }) => {
                    const orderIndex = orderById.get(marker.id);
                    if (orderIndex === undefined) throw new Error("Displayed marker missing from keyboard order");
                    return (
                      <Fragment key={marker.id}>
                        <button
                          type="button"
                          ref={(node) => {
                            if (node === null) {
                              const previous = buttons.current.get(marker.id);
                              if (previous && previous.ownerDocument.activeElement === previous && previous.ownerDocument.hasFocus()) {
                                detachedFocus.current = previous;
                              }
                              buttons.current.delete(marker.id);
                            } else {
                              buttons.current.set(marker.id, node);
                            }
                          }}
                          className={styles.marker}
                          data-marker={marker.id}
                          data-role={marker.role}
                          data-kind={marker.kind}
                          data-level={marker.level}
                          data-pinned={marker.placement.pinned ?? undefined}
                          tabIndex={marker.id === tabStopId ? 0 : -1}
                          aria-label={markerName(marker)}
                          aria-disabled={variant === "dock" && !onActivate ? true : undefined}
                          title={markerName(marker)}
                          style={{
                            left: `calc(${pct(marker.placement.x)} - ${CORRELATION_MARKER_HIT_PX / 2}px)`,
                            top,
                          }}
                          onFocus={() => setFocusedId(marker.id)}
                          onClick={() => onActivate?.(marker)}
                          onKeyDown={(event) => onKeyDown(event, orderIndex)}
                        >
                          <MarkerGlyph marker={marker} visuals={visuals} markerPx={geometry.markerPx} />
                        </button>
                        {geometry.markerLabels && (
                          <MarkerLabel
                            marker={marker}
                            top={top}
                            box={labelBox(marker, row, index)}
                            stackedWidth={height > rowHeight ? axisWidth : 0}
                            sizes={sizes}
                            color={cardSecondary}
                          />
                        )}
                      </Fragment>
                    );
                  })}
                </div>
              );
            })}
          </div>
          <div ref={axisRef} data-axis="" style={{ position: "relative", height: `${sizes.tick + 6}px`, marginTop: "2px" }}>
            <EvtxCorrelationTicks labels={axisLabels} size={sizes.tick} color={cardSecondary} />
          </div>
        </div>
      </div>
    </figure>
  );
}

function LegendItem({ children, label, color, size }: { children: ReactNode; label: string; color: string; size: number }) {
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: "6px", fontSize: `${size}px`, color }}>
      {children}
      {label}
    </span>
  );
}

/**
 * The key to the plot (spec 8.11 header): a solid line for exact, a dashed one for candidate, the
 * dotted outline for an entry that is not linked (only when such a marker is drawn), and the two
 * marker shapes. The wording for the dotted entry is the plot's own, so the legend can never say
 * "Not linked" where a marker says "No loaded link".
 */
export function CorrelationLegend({ plot, sizes }: { plot: ChainPlot; sizes: CorrelationSizes }) {
  const visuals = useEvtxVisualTokens();
  const { cardSecondary } = useRailTextColors();
  const swatch = (strength: "exact" | "candidate") => (
    <svg aria-hidden="true" width="28" height="6" style={{ flexShrink: 0 }}>
      <line
        x1="0"
        x2="28"
        y1="3"
        y2="3"
        strokeWidth={CONNECTOR_STYLES[strength].width}
        strokeDasharray={CONNECTOR_STYLES[strength].dash}
        style={{ stroke: visuals.strengths[strength].border, vectorEffect: "non-scaling-stroke" }}
      />
    </svg>
  );
  const shape = (radius: string, outlined: boolean) => (
    <span
      aria-hidden="true"
      style={{
        width: "10px",
        height: "10px",
        boxSizing: "border-box",
        borderRadius: radius,
        border: outlined
          ? `1px ${visuals.strengths.notCausal.borderStyle} ${visuals.strengths.notCausal.border}`
          : `1px solid ${tokens.colorNeutralForeground2}`,
        backgroundColor: outlined ? "transparent" : tokens.colorNeutralForeground2,
        flexShrink: 0,
      }}
    />
  );
  return (
    <div
      role="group"
      aria-label="Legend"
      data-testid="correlation-legend"
      style={{ display: "flex", flexWrap: "wrap", columnGap: "14px", rowGap: "4px" }}
    >
      <LegendItem label="exact" color={cardSecondary} size={sizes.label}>
        {swatch("exact")}
      </LegendItem>
      <LegendItem label="candidate" color={cardSecondary} size={sizes.label}>
        {swatch("candidate")}
      </LegendItem>
      {plot.showsNotLinkedLegend && (
        <LegendItem label={`${plot.notLinkedLabel.toLowerCase()} (no line)`} color={cardSecondary} size={sizes.label}>
          {shape("50%", true)}
        </LegendItem>
      )}
      <LegendItem label="Event" color={cardSecondary} size={sizes.label}>
        {shape("50%", false)}
      </LegendItem>
      <LegendItem label="Log line" color={cardSecondary} size={sizes.label}>
        {shape("3px", false)}
      </LegendItem>
    </div>
  );
}
