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
 * Colors come from the visual tokens and the theme; text sizes from the log list font size.
 */
import { Fragment, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { createFocusOutlineStyle, makeStyles, tokens } from "@fluentui/react-components";
import { ArrowLeft12Regular, ArrowRight12Regular } from "@fluentui/react-icons";
import { getLogListMetrics } from "../../lib/log-accessibility";
import { useRailTextColors } from "./evtx-rail-text";
import { eventDateKey, formatClock, formatEventDay, formatEventTime, timeRangeNeedsYear, timeZoneLabel, type EvtxTimeZoneMode } from "./evtx-time";
import type { ChainPlot, PlotConnector, PlotLane, PlotMarker } from "./evtx-correlation-view-model";
import { useEvtxVisualTokens, type EvtxVisualTokens } from "./evtx-visual-tokens";

/** Spec 8.11: markers are 14 px; the lane label column is 184 px. */
export const CORRELATION_MARKER_PX = 14;
export const CORRELATION_LANE_LABEL_PX = 184;
/** The clickable box around a marker: WCAG 2.5.8 asks for 24 px, the drawn marker stays 14. */
export const CORRELATION_MARKER_HIT_PX = 24;
/** Spec 8.11: the lane plot is 240 px tall. */
export const CORRELATION_PLOT_HEIGHT_PX = 240;
/** Spec 8.11: an exact connector is 2.5 px solid, a candidate one 1.5 px dashed `5 4`. */
export const CONNECTOR_STYLES = {
  exact: { width: 2.5, dash: undefined },
  candidate: { width: 1.5, dash: "5 4" },
} as const;
/** Spec 8.11: a pinned entry's fill is drawn at 55% opacity. Only the fill. */
export const PINNED_FILL_OPACITY = 0.55;

/**
 * The text sizes of the view, from the user's log list font size `f` (spec 7.1, 8.11). The only
 * floors are the spec's own: captions and badge text max(10, f - 3), axis ticks max(9, f - 4).
 * Secondary labels (the lane labels) are f - 2 with none; `f` is at least 11 in the app.
 */
export interface CorrelationSizes {
  f: number;
  /** f - 2: lane labels. */
  lane: number;
  /** max(10, f - 3): marker labels, captions. */
  label: number;
  /** max(9, f - 4): axis ticks. */
  tick: number;
}

export function correlationSizes(logListFontSize: number): CorrelationSizes {
  const f = getLogListMetrics(logListFontSize).fontSize;
  return {
    f,
    lane: f - 2,
    label: Math.max(10, f - 3),
    tick: Math.max(9, f - 4),
  };
}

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

function laneHeightFor(sizes: CorrelationSizes): number {
  return CORRELATION_MARKER_HIT_PX + sizes.label + 10;
}

const pct = (x: number) => `${x * 100}%`;

/** The glyph inside a marker's box: the ring, the fill and (for a log line) the rounded square. */
function MarkerGlyph({ marker, visuals }: { marker: PlotMarker; visuals: EvtxVisualTokens }) {
  const dot = visuals.levels[marker.level].dotColor;
  const radius = marker.kind === "event" ? "50%" : "3px";
  const size = `${CORRELATION_MARKER_PX}px`;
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

type CaptionBox = ReturnType<typeof labelBox> & { gutter: number };

interface MarkerCentre {
  x: number;
  y: number;
  box: CaptionBox;
  captionBottom: number;
}

// Allow 5 em per eight characters in the numeric font, as for HH:mm:ss.
const textWidth = (length: number, size: number) => length * size * 5 / 8;

function layoutLanes(plot: ChainPlot, width: number, rowHeight: number, labelSize: number) {
  // Reserve a same-lane connector's row up to its far endpoint. A shorter
  // branch must leave that row or its stroke would coincide with the longer one.
  const members = new Map(plot.members.map((marker) => [marker.id, marker]));
  const reservedFor = new Map<string, PlotMarker>();
  for (const { left, right } of plot.connectors) {
    const a = members.get(left);
    const b = members.get(right);
    if (!a || !b || a.laneKey !== b.laneKey || a.placement.x === b.placement.x) continue;
    const start = a.placement.x < b.placement.x ? a : b;
    const end = start === a ? b : a;
    const previous = reservedFor.get(start.id);
    if (!previous || end.placement.x > previous.placement.x) reservedFor.set(start.id, end);
  }
  // Reserve the gutter and up to “101 · System” for an ordinary caption.
  // Longer suffixes can ellipsize. Pins need the full direction and arrow.
  const caption = (marker: PlotMarker) => {
    if (marker.pinLabel === null) {
      return { required: 12 + textWidth(Math.min(marker.entry.length, 12), labelSize), lines: 1 };
    }
    // Log filenames can contain wide Latin or CJK glyphs. Match the character breaks in MarkerLabel.
    const narrow = textWidth(1, labelSize);
    let used = 12 + narrow; // arrow and space
    let required = 12 + used; // gutter
    let lines = 1;
    for (const glyph of marker.pinLabel) {
      const advance = marker.kind === "log" || glyph.charCodeAt(0) > 255 ? labelSize : narrow;
      if (width > 0 && used + advance > width - 12) {
        lines++;
        used = 0;
      }
      used += advance;
      required += advance;
    }
    return { required, lines };
  };

  const centres = new Map<string, MarkerCentre>();
  let trackHeight = 0;
  const lanes = plot.lanes.map((lane: PlotLane) => {
    const sorted = [...lane.markers].sort(
      (a, b) => a.placement.x - b.placement.x || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
    );
    // Spans end out of order. Prefer the reserved row, then the first free row.
    // Only the last marker of each row in this capped lane needs checking.
    type Row = { last: PlotMarker; lastWidth: number; top: number; bottom: number; row: PlotMarker[] };
    const rows: Row[] = [];
    let height = 0;
    const entries = sorted.map((marker) => {
      const x = marker.placement.x;
      const { required, lines } = caption(marker);
      let slot: Row | undefined;
      for (const candidate of rows) {
        const { last } = candidate;
        const from = last.placement.x;
        if (x <= from) continue;
        const end = reservedFor.get(last.id);
        if (end && x <= end.placement.x && end.id !== marker.id) continue;
        if (width > 0) {
          const gap = (x - from) * width;
          // Facing labels share the gap, as in labelBox.
          const space = from <= 0.5 && x > 0.5 ? gap / 2 : gap;
          if (gap < CORRELATION_MARKER_HIT_PX || space < Math.max(candidate.lastWidth, required)) continue;
        }
        if (end?.id === marker.id) {
          slot = candidate;
          break;
        }
        slot ??= candidate;
      }
      if (!slot) {
        const top = height;
        height += rowHeight + (lines - 1) * (labelSize + 2);
        slot = { last: marker, lastWidth: required, top, bottom: height, row: [] };
        rows.push(slot);
      } else {
        slot.last = marker;
        slot.lastWidth = required;
      }
      return { marker, slot, index: slot.row.push(marker) - 1 };
    }).map(({ marker, slot, index }) => {
      // The final row determines both the caption and the route around it.
      const { top, row, bottom } = slot;
      const stackedWidth = height > rowHeight || plot.lanes.length > 1 ? width : 0;
      const bounds = labelBox(marker, row, index, stackedWidth, labelSize);
      const box = { ...bounds, gutter: Math.min(CORRELATION_MARKER_HIT_PX / 2, stackedWidth * bounds.width / 2) };
      centres.set(marker.id, {
        x: marker.placement.x, y: trackHeight + top + CORRELATION_MARKER_HIT_PX / 2,
        box, captionBottom: trackHeight + bottom - 8,
      });
      return { marker, top, box };
    });
    const top = trackHeight;
    trackHeight += height;
    return { lane, top, height, entries };
  });
  // Plan in model order so later detours can clear earlier turns and vertical runs.
  const occupied: DetourRun[] = [];
  const routes = plot.connectors.map(({ left, right, strength }) => {
    const a = centres.get(left);
    const b = centres.get(right);
    return a && b ? connectorDetour(a, b, centres, width, strength, occupied) : undefined;
  });
  return { lanes, centres, routes, trackHeight: Math.max(rowHeight, trackHeight) };
}

/** Share the gap between facing labels and keep the centre of a stacked row free for branches. */
function labelBox(marker: PlotMarker, row: readonly PlotMarker[], index: number, width: number, labelSize: number) {
  const x = marker.placement.x;
  if (width > 0 && marker.pinLabel === null) {
    const minimum = 12 + textWidth(4, labelSize);
    if (row.length === 1 && Math.max(x, 1 - x) * width < minimum) {
      return { left: 0, width: 1, rightAligned: x > 0.5 };
    }
    if (row.length > 1 && index === 0 && x * width >= minimum) {
      return { left: 0, width: x, rightAligned: true };
    }
    if (row.length > 1 && index === row.length - 1 && (1 - x) * width >= minimum) {
      return { left: x, width: 1 - x, rightAligned: false };
    }
  }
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
  sizes,
  color,
}: {
  marker: PlotMarker;
  top: number;
  box: CaptionBox;
  sizes: CorrelationSizes;
  color: string;
}) {
  const { gutter } = box;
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
        whiteSpace: pinned === null ? "nowrap" : "normal",
        wordBreak: pinned !== null && marker.kind === "log" ? "break-all" : undefined,
        overflowWrap: "anywhere",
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

type DetourRun = { x: number; top: number; bottom: number; fromX: number; toX: number };

/** Keep a direct stroke whenever it clears the markers and captions. */
function connectorDetour(
  a: MarkerCentre, b: MarkerCentre, centres: ReadonlyMap<string, MarkerCentre>,
  width: number, strength: PlotConnector["strength"], occupied: DetourRun[],
) {
  if (!width || a.y === b.y) return;
  const x1 = a.x * width;
  const x2 = b.x * width;
  const dx = x2 - x1;
  const dy = b.y - a.y;
  const pad = CORRELATION_MARKER_HIT_PX / 2;
  const upper = dy > 0 ? a : b;
  const lower = dy > 0 ? b : a;
  const obstacles = [...centres.values()].filter((p) => p.y >= upper.y && p.y <= lower.y);
  const at = (y: number) => x1 + (y - a.y) * dx / dy;
  const strokeRadius = CONNECTOR_STYLES[strength].width / 2;
  const captionSpan = (box: CaptionBox, clearance: number) => ({
    left: box.left * width + (box.rightAligned ? 0 : box.gutter) - clearance,
    right: (box.left + box.width) * width - (box.rightAligned ? box.gutter : 0) + clearance,
  });
  const blocked = obstacles.some((p) => {
    const x = p.x * width - x1;
    const y = p.y - a.y;
    const t = (x * dx + y * dy) / (dx * dx + dy * dy);
    if (t > 0 && t < 1 && Math.hypot(x - t * dx, y - t * dy) < pad) return true;
    if (p.y === lower.y) return false;
    // A shallow stroke can clip a corner even when its centreline misses the text.
    const { left, right } = captionSpan(p.box, Math.max(2, strokeRadius));
    const from = at(p.y + pad - strokeRadius);
    const to = at(p.captionBottom + strokeRadius);
    return Math.max(from, to) > left && Math.min(from, to) < right;
  });
  if (!blocked) return;

  // Descend through the upper caption's gutter. Sweep outwards past intervening
  // rows, leaving a separate track for dashed links on the same side.
  const rightward = upper.box.rightAligned;
  const extra = strength === "candidate" ? 4 : 0;
  const gutter = (upper.box.left + (rightward ? upper.box.width : 0)) * width + (rightward ? extra : -extra);
  // Keep both strengths on the same track with the widest stroke above the caption.
  const upperTurn = upper.y + pad - CONNECTOR_STYLES.exact.width / 2;
  const arrival = lower.y - pad;
  const fromX = upper.x * width;
  const toX = lower.x * width;
  const spans = obstacles.filter((p) => p.y < lower.y).map(({ x, y, box }) => {
    // The vertical run starts below the departure glyphs but passes through their caption row.
    if (y === upper.y) return captionSpan(box, 2 + extra);
    return {
      left: Math.min(x * width - pad, box.left * width - 2) - extra,
      right: Math.max(x * width + pad, (box.left + box.width) * width + 2) + extra,
    };
  });
  for (const run of occupied) {
    if (run.top < arrival && run.bottom > upperTurn) spans.push({ left: run.x - 4, right: run.x + 4 });
  }
  const overlaps = (a1: number, a2: number, b1: number, b2: number) =>
    Math.max(Math.min(a1, a2), Math.min(b1, b2)) < Math.min(Math.max(a1, a2), Math.max(b1, b2));
  const margin = pad + 4;
  const sweep = (x: number, goRight: boolean) => {
    for (const span of spans.sort((u, v) => goRight ? u.left - v.left : v.right - u.right)) {
      if (x > span.left && x < span.right) x = goRight ? span.right : span.left;
    }
    const fits = x >= -margin && x <= width + margin;
    const merged = occupied.some((run) =>
      run.top === upperTurn && run.fromX !== fromX && overlaps(fromX, x, run.fromX, run.x),
    );
    // The gap between a member ring and its caption is too narrow for a solid stroke.
    const crossesMarker = obstacles.some((p) =>
      p !== upper && p.y === upper.y && overlaps(fromX, x, p.x * width - pad, p.x * width + pad),
    );
    if (!fits || merged || crossesMarker) return null;
    // The 8 px gap below the preceding captions has room for two turns 4 px apart.
    const bottom = [arrival - extra, arrival - (4 - extra)].find((y) =>
      !occupied.some((run) => run.bottom === y && overlaps(x, toX, run.x, run.toX)),
    );
    return bottom === undefined ? null : { x, bottom };
  };
  const route = sweep(gutter, rightward) ?? sweep(rightward ? -2 : width + 2, !rightward);
  // undefined draws a straight line. null omits a detour that would overlap on either side.
  if (route === null) return null;
  const { x: via, bottom: lowerTurn } = route;
  occupied.push({ x: via, top: upperTurn, bottom: lowerTurn, fromX, toX });
  const start = dy > 0 ? upperTurn : lowerTurn;
  const end = dy > 0 ? lowerTurn : upperTurn;
  return `${x1},${a.y} ${x1},${start} ${via},${start} ${via},${end} ${x2},${end} ${x2},${b.y}`;
}

function ConnectorLine({
  connector,
  centres,
  points,
  visuals,
}: {
  connector: PlotConnector;
  centres: ReadonlyMap<string, MarkerCentre>;
  points: string | null | undefined;
  visuals: EvtxVisualTokens;
}) {
  const left = centres.get(connector.left);
  const right = centres.get(connector.right);
  if (points === null || left === undefined || right === undefined) return null;
  const style = CONNECTOR_STYLES[connector.strength];
  const Shape = points ? "polyline" : "line";
  const geometry = points ? { points, fill: "none" } : { x1: pct(left.x), y1: left.y, x2: pct(right.x), y2: right.y };
  return (
    <Shape
      {...geometry}
      data-connector=""
      data-strength={connector.strength}
      strokeWidth={style.width}
      strokeDasharray={style.dash}
      strokeLinecap="butt"
      style={{
        stroke: visuals.strengths[connector.strength].border,
        vectorEffect: "non-scaling-stroke",
      }}
    />
  );
}

export interface EvtxCorrelationLanesProps {
  plot: ChainPlot;
  /** Session and revision that own a press on a marker button. */
  builtFor?: string | null;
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
  plot,
  builtFor,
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
  const rowHeight = laneHeightFor(sizes);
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
  const { lanes, centres, routes, trackHeight } = useMemo(
    () => layoutLanes(plot, axisWidth, rowHeight, sizes.label),
    [plot, axisWidth, rowHeight, sizes.label],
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

  // A retained button can move below the viewport without receiving another focus event.
  const previousCentres = useRef(centres);
  useLayoutEffect(() => {
    const before = previousCentres.current;
    previousCentres.current = centres;
    if (focusedId === null || before.get(focusedId)?.y === centres.get(focusedId)?.y) return;
    const button = buttons.current.get(focusedId);
    if (button && button.ownerDocument.activeElement === button && button.ownerDocument.hasFocus()) {
      button.scrollIntoView?.({ block: "nearest", inline: "nearest" });
    }
  }, [centres, focusedId]);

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
    // A held activation key can follow focus to a replacement marker.
    if (event.repeat && (event.key === " " || event.key === "Enter")) {
      event.preventDefault();
      return;
    }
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

  const hiddenLines = routes.filter((points) => points === null).length;
  const tickLast = plot.ticks.length - 1;
  const { startMs, endMs } = plot.window;
  const day = eventDateKey(startMs, timeZoneMode);
  const sameDay = eventDateKey(endMs, timeZoneMode) === day &&
    plot.ticks.every((tick) => eventDateKey(tick, timeZoneMode) === day);
  const showDate = !sameDay || timeRangeNeedsYear(startMs, endMs, timeZoneMode, Date.now());
  const subsecond = endMs - startMs < tickLast * 1_000;
  const offsetChanges = timeZoneLabel(timeZoneMode, startMs) !== timeZoneLabel(timeZoneMode, endMs);
  const clocks = plot.ticks.map((tick) => {
    const fraction = subsecond ? formatEventTime(tick, timeZoneMode).slice(-4) : "";
    const zone = offsetChanges ? ` ${timeZoneLabel(timeZoneMode, tick)}` : "";
    return formatClock(tick, timeZoneMode, true) + fraction + zone;
  });
  const fullLabels = plot.ticks.map((tick, index) => `${formatEventDay(tick, timeZoneMode, true)} ${clocks[index]}`);
  const widest = (labels: string[]) => textWidth(Math.max(8, ...labels.map((label) => label.length)), sizes.tick);
  // Endpoints face inward, so a centered neighbour needs another half label of clearance.
  const spacingFor = (width: number) => 1.5 * width + 8;
  const shareDate = showDate && sameDay && axisWidth > 0 && axisWidth < tickLast * spacingFor(widest(fullLabels));
  const sharedDate = shareDate ? formatEventDay(startMs, timeZoneMode, true) : undefined;
  const tickLabels = showDate && !shareDate ? fullLabels : clocks;
  const clockWidth = widest(tickLabels);
  const spacing = spacingFor(clockWidth);
  const showTick = (index: number) => {
    // Fractional tick positions can resolve to the same millisecond on the clock.
    if (index > 0 && tickLabels[index] === tickLabels[index - 1]) return false;
    if (axisWidth === 0 || index === 0) return true;
    if (index === tickLast) return axisWidth >= 2 * clockWidth + 8;
    if (index === tickLast / 2) return axisWidth >= 2 * spacing;
    return axisWidth >= tickLast * spacing;
  };

  return (
    <figure
      aria-label={label}
      data-testid="lane-plot"
      style={{
        margin: 0,
        border: `1px solid ${tokens.colorNeutralStroke2}`,
        borderRadius: "6px",
        padding: "6px 10px",
        backgroundColor: tokens.colorNeutralBackground1,
        maxHeight: `${CORRELATION_PLOT_HEIGHT_PX}px`,
        overflowY: "auto",
        overflowX: "hidden",
        boxSizing: "border-box",
      }}
    >
      <figcaption style={{ fontSize: `${sizes.label}px`, color: cardSecondary }}>
        {hiddenLines > 0 && `${hiddenLines} ${hiddenLines === 1 ? "line is" : "lines are"} hidden to avoid overlap at this width.`}
      </figcaption>
      <div style={{ display: "flex" }}>
        <div style={{ width: `${CORRELATION_LANE_LABEL_PX}px`, flexShrink: 0 }}>
          {lanes.map(({ lane, height }) => (
            <div
              key={lane.key}
              title={lane.detail}
              data-lane-label=""
              style={{
                height: `${height}px`,
                boxSizing: "border-box",
                paddingTop: `${CORRELATION_MARKER_HIT_PX / 2 - sizes.lane / 2 - 1}px`,
                paddingRight: "8px",
                fontSize: `${sizes.lane}px`,
                lineHeight: `${sizes.lane + 2}px`,
                color: tokens.colorNeutralForeground2,
                overflow: "hidden",
                whiteSpace: "nowrap",
                textOverflow: "ellipsis",
              }}
            >
              {lane.label}
            </div>
          ))}
          {shareDate && (
            <div aria-hidden="true" style={{
              marginTop: "2px", paddingRight: "8px", textAlign: "right",
              fontSize: `${sizes.tick}px`, fontFamily: tokens.fontFamilyNumeric, color: cardSecondary,
            }}>
              {sharedDate}
            </div>
          )}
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
            <svg
              aria-hidden="true"
              width="100%"
              height={trackHeight}
              style={{ position: "absolute", inset: 0, overflow: "visible" }}
            >
              {plot.connectors.map((connector, index) => (
                <ConnectorLine
                  key={`${connector.left}|${connector.right}|${connector.strength}`}
                  connector={connector}
                  centres={centres}
                  points={routes[index]}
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
                  {entries.map(({ marker, top, box }) => {
                    const orderIndex = orderById.get(marker.id);
                    if (orderIndex === undefined) throw new Error("Displayed marker missing from keyboard order");
                    return (
                      <Fragment key={marker.id}>
                        <button
                          key={builtFor}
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
                          title={markerName(marker)}
                          style={{
                            left: `calc(${pct(marker.placement.x)} - ${CORRELATION_MARKER_HIT_PX / 2}px)`,
                            top,
                          }}
                          onFocus={() => setFocusedId(marker.id)}
                          onClick={() => onActivate?.(marker)}
                          onKeyDown={(event) => onKeyDown(event, orderIndex)}
                        >
                          <MarkerGlyph marker={marker} visuals={visuals} />
                        </button>
                        <MarkerLabel
                          marker={marker}
                          top={top}
                          box={box}
                          sizes={sizes}
                          color={cardSecondary}
                        />
                      </Fragment>
                    );
                  })}
                </div>
              );
            })}
          </div>
          <div
            role={shareDate ? "group" : undefined}
            aria-label={sharedDate}
            ref={axisRef}
            data-axis=""
            style={{ position: "relative", height: `${sizes.tick + 6}px`, marginTop: "2px" }}
          >
            {tickLabels.map((tick, index) => showTick(index) && (
              <span
                key={index}
                title={fullLabels[index]}
                style={{
                  position: "absolute",
                  left: pct(tickLast <= 0 ? 0 : index / tickLast),
                  transform: index === 0 ? "none" : index === tickLast ? "translateX(-100%)" : "translateX(-50%)",
                  fontSize: `${sizes.tick}px`,
                  fontFamily: tokens.fontFamilyNumeric,
                  color: cardSecondary,
                  whiteSpace: "nowrap",
                  maxWidth: "100%",
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                }}
              >
                {tick}
              </span>
            ))}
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
