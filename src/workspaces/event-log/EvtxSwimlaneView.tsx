/**
 * The Event Logs Timeline view (spec section 8.9): one lane per provider, channel or event ID, a dot
 * for each event, drawn on a canvas.
 *
 * It charts the records it is given, which the workspace builds with the time range left out (the
 * histogram's input), so brushing never empties its own chart. The x axis is the histogram's
 * (`evtx-swimlanes.ts` builds the scene on `buildHistogram`), a count it cannot place is said so,
 * and while a load runs it draws nothing: unknown is never zero.
 *
 * Layers, in document order, which is paint order: the surface, the wash over the brushed range,
 * the canvas (lane baselines and the dots), then the range's edge borders. The wash is a DOM layer
 * behind a transparent canvas so that it is drawn BEHIND the dots (over them the Error dot measures
 * about 1.8:1 in every theme) and so that forced colors can drop it, as the histogram's does.
 *
 * Colors: the canvas takes resolved colors (`swimlaneColors`); everything else here is a token.
 * Lane-count and axis text use `colorNeutralForeground2`, not the spec's Foreground3 (spec 6.1),
 * which measures 3.37:1 on the solarized-dark surface and 3.03:1 on dracula; text needs 4.5:1.
 */
import {
  memo,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent as ReactKeyboardEvent,
} from "react";
import { Dropdown, Option, makeStyles, mergeClasses, tokens } from "@fluentui/react-components";
import { getLogListMetrics } from "../../lib/log-accessibility";
import { getThemeById } from "../../lib/themes";
import { useUiStore } from "../../stores/ui-store";
import { useCoverageEntries } from "./evtx-coverage-claims";
import {
  HISTOGRAM_LEVEL_LABELS,
  HISTOGRAM_STACK_ORDER,
  RANGE_OUTSIDE_NOTE,
  buildAxisTicks,
  describeCoverage,
  describeUntimed,
  fitAxisTicks,
} from "./evtx-histogram";
import { brushPaletteFor, solveBrushOpacity } from "./evtx-histogram-brush";
import {
  DOT_MARKS,
  PLOT_INSET_PX,
  canvasWidthFor,
  hitTest,
  paintSwimlanes,
  planPaint,
  swimlaneColors,
  type DotHit,
} from "./evtx-swimlane-canvas";
import {
  SWIMLANE_FIELDS,
  SWIMLANE_FIELD_LABELS,
  SWIMLANE_FIELD_NOUNS,
  buildSwimlanes,
  describeDot,
  describeFoldedLanes,
  describeLaneCell,
  describeLaneCount,
  describeSwimlaneFigure,
  findRecordInScene,
  isCurrentRecord,
  laneHeightFor,
  laneLabelFonts,
  laneLabelLineHeights,
  topEventInCell,
  type SwimlaneField,
  type SwimlaneScene,
} from "./evtx-swimlanes";
import { selectRecordAndShowDetails } from "./evtx-select-record";
import { useEvtxStore } from "./evtx-store";
import { DERIVATION_THROTTLE_MS, useThrottledRecords } from "./evtx-throttle";
import { formatTimeRange, timeRangeZoneLabel } from "./evtx-time";
import { useEvtxVisualTokens } from "./evtx-visual-tokens";
import { useTimeBrush } from "./useTimeBrush";
import type { EvtxLevel, EvtxRecord } from "./types";

/** The legend lists the levels from the most severe down. */
const LEGEND_ORDER: readonly EvtxLevel[] = [...HISTOGRAM_STACK_ORDER].reverse();

const FORCED_COLORS = "@media (forced-colors: active)";
const FORCED_COLORS_QUERY = "(forced-colors: active)";
const COLOR_SCHEME_QUERY = "(prefers-color-scheme: dark)";

/** The help text of spec 8.9, with "drag to zoom" corrected: the lanes do not rescale, the drag selects a range. */
export const SWIMLANE_HELP_TEXT =
  "each dot is one event · larger = more severe · drag to select a time range";

/** The label block of a lane: 172 px of text and 8 px of padding (spec 8.9). */
const LABEL_TEXT_WIDTH_PX = 172;
const LABEL_PAD_PX = 8;
export const LABEL_WIDTH_PX = LABEL_TEXT_WIDTH_PX + LABEL_PAD_PX;

/**
 * A press that moves this far across the plot (CSS pixels) is a brush; one that moves less is a
 * click. A click selects the dot under it and never sets or clears the time range: the histogram's
 * click toggles a bucket, but here a click is aimed at a dot, and a hand's jitter must not be able
 * to turn it into a range.
 */
export const DRAG_THRESHOLD_PX = 3;


/** The space a lane view without lanes (loading, empty) keeps, so the message has somewhere to be. */
const MESSAGE_MIN_HEIGHT_PX = 56;

const TEXT_COLOR = tokens.colorNeutralForeground2;

const useStyles = makeStyles({
  root: {
    margin: 0,
    flex: "1 1 auto",
    minHeight: 0,
    display: "flex",
    flexDirection: "column",
    boxSizing: "border-box",
    padding: "6px 12px 6px",
    overflow: "hidden",
    position: "relative",
    backgroundColor: tokens.colorNeutralBackground1,
  },
  header: {
    flexShrink: 0,
    display: "flex",
    flexWrap: "wrap",
    alignItems: "center",
    columnGap: "14px",
    rowGap: "4px",
    paddingBottom: "6px",
  },
  legend: {
    display: "flex",
    flexWrap: "wrap",
    alignItems: "center",
    columnGap: "10px",
    margin: 0,
    padding: 0,
    listStyleType: "none",
  },
  legendItem: { display: "flex", alignItems: "center", columnGap: "5px", whiteSpace: "nowrap" },
  // A mark's glyph in the legend: sized and shaped from the same table the canvas draws from. Under
  // forced colors it keeps its level colour, in a CanvasText ring, as the histogram's swatches do.
  swatch: {
    flexShrink: 0,
    display: "inline-block",
    boxSizing: "border-box",
    [FORCED_COLORS]: {
      forcedColorAdjust: "none",
      outlineStyle: "solid",
      outlineWidth: "1px",
      outlineColor: "CanvasText",
    },
  },
  lanesControl: { display: "flex", alignItems: "center", columnGap: "6px", marginLeft: "auto" },
  scroller: { flex: "1 1 auto", minHeight: 0, overflowX: "hidden", overflowY: "auto" },
  stack: { display: "flex", alignItems: "flex-start" },
  labels: { flexShrink: 0, margin: 0, padding: 0, listStyleType: "none", width: `${LABEL_WIDTH_PX}px` },
  label: {
    boxSizing: "border-box",
    display: "flex",
    flexDirection: "column",
    justifyContent: "center",
    paddingRight: `${LABEL_PAD_PX}px`,
    borderBottom: `1px solid ${tokens.colorNeutralStroke3}`,
    overflow: "hidden",
  },
  text: { whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" },
  channelStatusList: { margin: 0, padding: 0, listStyleType: "none" },
  unreadLane: {
    display: "grid",
    gridTemplateColumns: `${LABEL_WIDTH_PX}px minmax(0, 1fr)`,
    alignItems: "center",
    paddingBlock: "4px",
    borderBottom: `1px solid ${tokens.colorNeutralStroke3}`,
  },
  unreadName: { overflowWrap: "anywhere", paddingRight: `${LABEL_PAD_PX}px` },
  unreadReason: { overflowWrap: "anywhere", paddingInline: `${PLOT_INSET_PX}px` },
  plotArea: {
    flex: "1 1 auto",
    minWidth: 0,
    boxSizing: "border-box",
    padding: `0 ${PLOT_INSET_PX}px`,
  },
  plotBox: { position: "relative" },
  plot: {
    position: "relative",
    outlineStyle: "none",
    touchAction: "none",
    userSelect: "none",
    ":focus-visible": {
      outlineStyle: "solid",
      outlineWidth: "2px",
      outlineColor: tokens.colorStrokeFocus2,
      outlineOffset: "1px",
    },
  },
  interactive: { cursor: "crosshair" },
  overDot: { cursor: "pointer" },
  // One tooltip for the plot, for the pointer, drawn here rather than with Fluent's Tooltip: that
  // component handles Escape on the document and marks it handled, which would stop the workspace's
  // Escape from clearing the time range whenever a tooltip was showing.
  tooltip: {
    position: "absolute",
    zIndex: 10,
    cursor: "default",
    left: 0,
    top: 0,
    width: "max-content",
    maxWidth: "100%",
    boxSizing: "border-box",
    whiteSpace: "normal",
    overflowWrap: "anywhere",
    padding: "4px 8px",
    borderRadius: tokens.borderRadiusMedium,
    color: tokens.colorNeutralForeground1,
    backgroundColor: tokens.colorNeutralBackground1,
    border: `1px solid ${tokens.colorNeutralStroke1}`,
    boxShadow: tokens.shadow8,
    fontFamily: tokens.fontFamilyNumeric,
    fontVariantNumeric: "tabular-nums",
  },
  layer: { position: "absolute", top: 0, right: 0, bottom: 0, left: 0 },
  // Under forced colors the surface is forced to Canvas but the marks keep their own colours, so the
  // wash's 3:1 proof (made on the theme's surface) no longer holds. The wash is dropped there and the
  // edge borders, whose colour is forced to a system colour, carry the range.
  wash: {
    pointerEvents: "none",
    [FORCED_COLORS]: { display: "none" },
  },
  canvas: { position: "absolute", top: 0, display: "block" },
  message: { display: "flex", alignItems: "center", justifyContent: "center" },
  axisRow: { flexShrink: 0, display: "flex", alignItems: "flex-start" },
  zone: {
    flexShrink: 0,
    boxSizing: "border-box",
    width: `${LABEL_WIDTH_PX}px`,
    paddingRight: `${LABEL_PAD_PX}px`,
    textAlign: "right",
    overflowWrap: "anywhere",
    fontFamily: tokens.fontFamilyNumeric,
    fontVariantNumeric: "tabular-nums",
  },
  axis: { position: "relative" },
  tick: {
    position: "absolute",
    top: 0,
    whiteSpace: "nowrap",
    fontFamily: tokens.fontFamilyNumeric,
    fontVariantNumeric: "tabular-nums",
  },
  notes: { margin: "2px 0 0", flexShrink: 0 },
  visuallyHidden: {
    position: "absolute",
    width: "1px",
    height: "1px",
    overflow: "hidden",
    clipPath: "inset(50%)",
    whiteSpace: "nowrap",
  },
});

/** Whether a media query holds, kept current. False where `matchMedia` does not exist. */
function useMediaMatch(query: string): boolean {
  const read = () => (typeof window.matchMedia === "function" ? window.matchMedia(query).matches : false);
  const [matches, setMatches] = useState(read);
  useEffect(() => {
    if (typeof window.matchMedia !== "function") return;
    const list = window.matchMedia(query);
    const onChange = () => setMatches(list.matches);
    onChange();
    list.addEventListener?.("change", onChange);
    return () => list.removeEventListener?.("change", onChange);
  }, [query]);
  return matches;
}

/**
 * Device pixels per CSS pixel, kept current. It changes when the window moves to another screen or
 * the page is zoomed, and neither reflows the plot, so a resize observer cannot see it: the
 * resolution media query for the current ratio fires when it stops matching, and is then re-armed
 * for the new one. A window resize covers browsers that zoom without firing the query.
 */
function useDevicePixelRatio(): number {
  const read = () => window.devicePixelRatio || 1;
  const [dpr, setDpr] = useState(read);
  useEffect(() => {
    let list: MediaQueryList | null = null;
    const arm = () => {
      list?.removeEventListener?.("change", onChange);
      list =
        typeof window.matchMedia === "function"
          ? window.matchMedia(`(resolution: ${read()}dppx)`)
          : null;
      list?.addEventListener?.("change", onChange);
    };
    const onChange = () => {
      setDpr(read());
      arm();
    };
    arm();
    const onResize = () => setDpr(read());
    window.addEventListener("resize", onResize);
    return () => {
      list?.removeEventListener?.("change", onChange);
      window.removeEventListener("resize", onResize);
    };
  }, []);
  return dpr;
}

/**
 * The colour CanvasText resolves to here, read from a probe element's computed colour. A canvas is
 * not recoloured by forced colors, so its marks need the resolved system colour passed in.
 */
function resolveCanvasText(host: HTMLElement): string {
  const probe = document.createElement("span");
  probe.setAttribute("aria-hidden", "true");
  probe.dataset.evtxProbe = "canvas-text";
  probe.style.color = "CanvasText";
  probe.style.display = "none";
  host.appendChild(probe);
  const resolved = window.getComputedStyle(probe).color;
  host.removeChild(probe);
  return resolved || "CanvasText";
}

interface LegendProps {
  swatchClass: string;
  itemClass: string;
  listClass: string;
  colors: Readonly<Record<EvtxLevel, string>>;
  fontSize: number;
}

/** The legend: each level's mark as the canvas draws it (shape, size, opacity), from `DOT_MARKS`. */
const Legend = memo(function Legend({ swatchClass, itemClass, listClass, colors, fontSize }: LegendProps) {
  return (
    <ul aria-label="Levels" className={listClass} style={{ fontSize: `${fontSize}px`, color: TEXT_COLOR }}>
      {LEGEND_ORDER.map((level) => {
        const mark = DOT_MARKS[level];
        const color = colors[level];
        return (
          <li key={level} className={itemClass} data-evtx-legend-level={level}>
            <span
              aria-hidden="true"
              className={swatchClass}
              data-evtx-legend-shape={mark.shape}
              style={{
                width: `${mark.size}px`,
                height: `${mark.size}px`,
                opacity: mark.opacity,
                borderRadius: "50%",
                backgroundColor: mark.shape === "ring" ? "transparent" : color,
                border: mark.shape === "ring" ? `${mark.strokePx}px solid ${color}` : undefined,
              }}
            />
            {HISTOGRAM_LEVEL_LABELS[level]}
          </li>
        );
      })}
    </ul>
  );
});

interface EvtxSwimlaneViewProps {
  /**
   * The events the filters leave on screen, WITHOUT the time range (spec 8.5): the context a brush
   * selects from. Empty while a load runs.
   */
  records: readonly EvtxRecord[];
  /** A load is running: the records are being replaced and nothing can be said about them. */
  loading: boolean;
}

/** A ring around a dot: centred on a point of the plot, in a border that is a token. */
function ringStyle(left: string, top: number, size: number, border: string): CSSProperties {
  return {
    position: "absolute",
    left,
    top: `${top}px`,
    width: `${size}px`,
    height: `${size}px`,
    boxSizing: "border-box",
    transform: "translate(-50%, -50%)",
    borderRadius: "50%",
    border,
    pointerEvents: "none",
  };
}

function positionTooltip(tip: DotHit, plot: HTMLDivElement, tooltip: HTMLDivElement) {
  const scroller = plot.closest<HTMLElement>("[data-evtx-swimlane-scroller]");
  if (!scroller || scroller.clientHeight <= 0) return;
  const top = scroller.scrollTop;
  const bottom = top + scroller.clientHeight;
  const { width, height } = tooltip.getBoundingClientRect();
  const x = tip.x - PLOT_INSET_PX - width / 2;
  const above = tip.y - height - 12;
  const y = above >= top ? above : tip.y + 12;
  tooltip.style.left = `${Math.max(0, Math.min(x, plot.clientWidth - width))}px`;
  tooltip.style.top = `${Math.max(top, Math.min(y, bottom - height))}px`;
}

const EMPTY_FIELD_SCENE = (field: SwimlaneField): SwimlaneScene => buildSwimlanes([], field, "utc");

export function EvtxSwimlaneView({ records, loading }: EvtxSwimlaneViewProps) {
  const styles = useStyles();
  const visual = useEvtxVisualTokens();
  const listFontSize = useUiStore((s) => s.logListFontSize);
  const themeId = useUiStore((s) => s.themeId);
  const metrics = useMemo(() => getLogListMetrics(listFontSize), [listFontSize]);
  const timeZoneMode = useEvtxStore((s) => s.timeZoneMode);
  const coverageEntries = useCoverageEntries();
  const structuredGaps = useEvtxStore((s) => s.coverageDetails);
  const tailGaps = useEvtxStore((s) => s.tailCoverageGaps);
  const sourceMode = useEvtxStore((s) => s.sourceMode);
  const selectedChannels = useEvtxStore((s) => s.selectedChannels);

  // Component state, so it resets when the view is left (a view that is not kept alive unmounts):
  // spec 9 persists the view, panels, rail tab and sizes, and not this choice.
  const [field, setField] = useState<SwimlaneField>("provider");

  // Published at most once per 75 ms (spec section 11), so a live tail does not rebuild per batch.
  const brushRevision = useEvtxStore((s) => s.brushRevision);
  const resetKey = `${field}:${brushRevision}`;
  const shown = useThrottledRecords(records, DERIVATION_THROTTLE_MS, brushRevision);
  const catchingUp = records.length > 0 && shown.length === 0;
  const scene = useMemo(() => buildSwimlanes(shown, field, timeZoneMode), [shown, field, timeZoneMode]);
  const plotRef = useRef<HTMLDivElement>(null);
  const [hover, setHover] = useState<DotHit | null>(null);
  // Hold lane identity across live-tail re-ranking. Use the index if its lane disappears.
  const [cursorLane, setCursorLane] = useState<{ id: string | null; index: number }>({ id: null, index: 0 });
  const [seenKey, setSeenKey] = useState(resetKey);
  if (resetKey !== seenKey) {
    setSeenKey(resetKey);
    setCursorLane({ id: null, index: 0 });
  }

  const busy = loading || catchingUp;
  const {
    view, count, ready, cursor, focused, keyboardMode, dragging,
    timeRange, appliedOnPlot, draftRange, draftOnPlot, shownRange, plotHandlers,
  } = useTimeBrush({
    source: scene,
    axisOf: (plot) => plot.axis,
    busy,
    resetKey,
    click: { dragThresholdPx: DRAG_THRESHOLD_PX, select: selectDot },
    onPointerHover(event) {
      const hit = hitAt(event, view);
      const tooltip = tooltipRef.current;
      if (!hit && hover && tooltip) {
        // Cross the gap toward the positioned tooltip without widening the dot's click target.
        const plot = event.currentTarget.getBoundingClientRect();
        const dx = event.clientX - plot.left + PLOT_INSET_PX - hover.x;
        const dy = event.clientY - plot.top - hover.y;
        const top = parseFloat(tooltip.style.top);
        const edge = top < hover.y ? top + tooltip.getBoundingClientRect().height : top;
        const gap = edge - hover.y;
        if (dy * gap > 0 && Math.abs(dy) <= Math.abs(gap) && Math.abs(dx) <= 12) return;
      }
      setHover((previous) =>
        previous?.lane === hit?.lane && previous?.dot === hit?.dot && previous?.more === hit?.more ? previous : hit,
      );
    },
    clearHover: () => setHover(null),
    onPlotKey: onLaneKey,
  });

  const theme = useMemo(() => getThemeById(themeId), [themeId]);
  // Resolved again whenever the theme changes, with no reload and no remount: the canvas repaints.
  const colors = useMemo(() => swimlaneColors(theme), [theme]);
  // How opaque the wash over the brushed range is: the histogram's, from its solver, unchanged, so
  // the two figures show one wash and every non-exempt dot keeps 3:1 on it.
  const washOpacity = useMemo(() => solveBrushOpacity(brushPaletteFor(theme)), [theme]);
  const gapCount = useMemo(
    () => coverageEntries.filter((entry) => entry.group !== "polling").length,
    [coverageEntries],
  );

  const storeRecords = useEvtxStore((s) => s.records);
  const { unreadChannels, failedChannelReads, tailFailures } = useMemo(() => {
    const unreadChannels = new Map<string, Set<string>>();
    const failedChannelReads = new Map<string, Set<string>>();
    const tailFailures = new Map<string, Set<string>>();
    const channelReadStatus = { unreadChannels, failedChannelReads, tailFailures };
    if (field !== "channel" || sourceMode !== "live" || loading) return channelReadStatus;
    // A failed tail does not establish the result of the most recent channel query.
    for (const [gaps, destination] of [[structuredGaps, unreadChannels], [tailGaps, tailFailures]] as const) {
      for (const { unreadChannel, reason } of gaps) {
        if (unreadChannel === undefined || !selectedChannels.has(unreadChannel)) continue;
        const message = reason.trim();
        if (unreadChannels.get(unreadChannel)?.has(message)) continue;
        const reasons = destination.get(unreadChannel) ?? new Set<string>();
        reasons.add(message);
        destination.set(unreadChannel, reasons);
      }
    }
    if (unreadChannels.size === 0) return channelReadStatus;

    // Retained records still count as read when filters or the chart leave them out.
    for (const { channel } of storeRecords) {
      const reasons = unreadChannels.get(channel);
      if (reasons === undefined) continue;
      unreadChannels.delete(channel);
      failedChannelReads.set(channel, reasons);
      if (unreadChannels.size === 0) break;
    }
    return channelReadStatus;
  }, [field, loading, selectedChannels, sourceMode, storeRecords, structuredGaps, tailGaps]);

  const fontSize = metrics.fontSize;
  const laneHeight = laneHeightFor(fontSize);
  const { namePx, countPx } = laneLabelFonts(fontSize);
  const { nameLine, countLine } = laneLabelLineHeights(fontSize);
  const axisPx = Math.max(9, fontSize - 4);
  const smallPx = Math.max(10, fontSize - 3);
  const axisHeight = Math.max(16, Math.round(axisPx * 1.5));
  const captionLine = Math.round(smallPx * 1.4);
  const [plotWidth, setPlotWidth] = useState(0);
  const ticks = useMemo(
    () => fitAxisTicks(buildAxisTicks(view.axis, timeZoneMode), plotWidth, axisPx),
    [view.axis, timeZoneMode, plotWidth, axisPx],
  );

  const canvasRef = useRef<HTMLCanvasElement>(null);
  useLayoutEffect(() => setHover(null), [busy, view, plotWidth, laneHeight]);
  const dpr = useDevicePixelRatio();
  const forced = useMediaMatch(FORCED_COLORS_QUERY);
  // Switching from one contrast theme to another keeps forced colors on and flips the system colours
  // (Canvas, CanvasText) with the colour scheme, and nothing else this view reads changes. The scheme
  // query says so, so the marks are painted again, with the new ring colour. Unused otherwise.
  const prefersDark = useMediaMatch(COLOR_SCHEME_QUERY);
  const schemeWhileForced = forced ? prefersDark : null;

  useLayoutEffect(() => {
    const plot = plotRef.current;
    if (plot === null) return;
    const measure = () => setPlotWidth(Math.round(plot.getBoundingClientRect().width));
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(plot);
    return () => observer.disconnect();
  }, []);

  const plan = useMemo(
    () => (ready && plotWidth > 0 ? planPaint(view, { plotWidth, laneHeight, dpr }) : null),
    [ready, view, plotWidth, laneHeight, dpr],
  );
  useLayoutEffect(() => {
    const canvas = canvasRef.current;
    if (canvas === null || plan === null) return;
    canvas.width = Math.round(plan.width * plan.dpr);
    canvas.height = Math.round(plan.height * plan.dpr);
    const context = canvas.getContext("2d");
    if (context === null) return;
    // Read from the probe on every paint while forced colors are active (it is one element and one
    // computed style): a canvas is not recoloured with the page, so a ring colour kept from an earlier
    // paint would outlive a change of contrast theme.
    const ring = forced ? resolveCanvasText(canvas.parentElement ?? canvas) : null;
    paintSwimlanes(context, plan, colors, ring);
  }, [plan, colors, forced, schemeWhileForced]);

  const selectedRecordId = useEvtxStore((s) => s.selectedRecordId);
  const descriptionId = useId();
  const laneCount = view.lanes.length;
  const laneIndex = (() => {
    const held = cursorLane.id === null ? -1 : view.lanes.findIndex((candidate) => candidate.id === cursorLane.id);
    return held >= 0 ? held : Math.min(Math.max(0, laneCount - 1), cursorLane.index);
  })();
  // Bind the cursor to the lane it is on (and note where that is), so that from here on a re-rank
  // moves the cursor with its lane and not onto another one.
  useEffect(() => {
    const row = view.lanes[laneIndex];
    if (row === undefined) return;
    if (cursorLane.id !== row.id || cursorLane.index !== laneIndex) setCursorLane({ id: row.id, index: laneIndex });
  }, [view, laneIndex, cursorLane]);
  // Only a record of the store's current set is rung: a scene is published up to one throttle window
  // late, and after a reload inside it holds the previous set's objects, whose ids are other events'.
  const selectedAt = useMemo(
    () => (ready ? findRecordInScene(view, selectedRecordId, storeRecords) : null),
    [ready, view, selectedRecordId, storeRecords],
  );
  // The lane stack scrolls, and the keyboard cursor can move to a lane that is out of view: bring it in.
  useEffect(() => {
    if (!ready || !focused || !keyboardMode) return;
    const scroller = plotRef.current?.closest<HTMLElement>("[data-evtx-swimlane-scroller]");
    if (!scroller || scroller.clientHeight <= 0) return;
    const top = laneIndex * laneHeight;
    const bottom = top + laneHeight;
    if (top < scroller.scrollTop) scroller.scrollTop = top;
    else if (bottom > scroller.scrollTop + scroller.clientHeight) scroller.scrollTop = bottom - scroller.clientHeight;
  }, [ready, focused, keyboardMode, laneIndex, laneHeight]);

  const notes: string[] = [];
  if (!loading && !catchingUp) {
    if (view.untimed > 0) notes.push(describeUntimed(view.untimed));
    if (gapCount > 0) notes.push(describeCoverage(gapCount));
    if (ready && timeRange !== null && appliedOnPlot === null) notes.push(RANGE_OUTSIDE_NOTE);
  }
  const emptyMessage = unreadChannels.size > 0
    ? "No events available to chart."
    : "No events to chart.";
  const message =
    loading || catchingUp
      ? "Loading events..."
      : scene.axis.domain === null
        ? shown.length === 0
          ? emptyMessage
          : "No timestamped events to chart."
        : null;

  const zone = ready && view.axis.domain !== null
    ? timeRangeZoneLabel(view.axis.domain.startMs, view.axis.domain.endMs, timeZoneMode)
    : "";
  const legendColors = useMemo(
    () =>
      Object.fromEntries(HISTOGRAM_STACK_ORDER.map((level) => [level, visual.levels[level].dotColor])) as Record<
        EvtxLevel,
        string
      >,
    [visual],
  );
  const noun = SWIMLANE_FIELD_NOUNS[field];
  const stackHeight = ready ? view.lanes.length * laneHeight : MESSAGE_MIN_HEIGHT_PX;

  function hitAt(point: { clientX: number; clientY: number }, plot: SwimlaneScene): DotHit | null {
    const rect = plotRef.current?.getBoundingClientRect();
    if (!rect || rect.width <= 0) return null;
    // Dot hit-testing uses the same rounded width as the canvas.
    return hitTest(
      plot,
      { plotWidth: Math.round(rect.width), laneHeight },
      point.clientX - rect.left + PLOT_INSET_PX,
      point.clientY - rect.top,
    );
  }

  function selectDot(event: { clientX: number; clientY: number }, plot: SwimlaneScene) {
    const hit = hitAt(event, plot);
    // Read the current id from the record. A scene that survived a reload inside the throttle
    // window can hold ids that now refer to different events.
    if (hit === null || !records.includes(hit.record) || !isCurrentRecord(hit.record, useEvtxStore.getState().records)) return;
    selectRecordAndShowDetails(hit.record.id);
    setCursorLane({ id: plot.lanes[hit.lane].id, index: hit.lane });
  }

  function onLaneKey(event: ReactKeyboardEvent<HTMLDivElement>, bucketIndex: number) {
    if (event.key === "ArrowUp" || event.key === "ArrowDown") {
      event.preventDefault();
      const next = Math.min(Math.max(0, laneCount - 1), Math.max(0, laneIndex + (event.key === "ArrowDown" ? 1 : -1)));
      setCursorLane({ id: view.lanes[next]?.id ?? null, index: next });
    } else if (event.key === " ") {
      // The keyboard's click: the most severe event in the cell under the cursor, in Details.
      event.preventDefault();
      const current = useEvtxStore.getState();
      if (current.isLoading || current.brushRevision !== brushRevision) return;
      const row = view.lanes[laneIndex];
      const bucket = view.axis.buckets[bucketIndex];
      const record = row && bucket ? topEventInCell(row, bucket.startMs, bucket.endMs) : null;
      if (record !== null && records.includes(record) && isCurrentRecord(record, current.records)) {
        selectRecordAndShowDetails(record.id);
      }
    }
  }

  // The keyboard cursor's text stays inline. Escape dismisses pointer feedback without
  // consuming the key that cancels a brush draft or clears the applied range.
  const tip = ready && !dragging ? hover : null;
  const tooltipVisible = tip !== null;
  useEffect(() => {
    if (!tooltipVisible) return;
    const dismiss = (event: KeyboardEvent) => {
      if (event.key === "Escape") setHover(null);
    };
    window.addEventListener("keydown", dismiss, true);
    return () => window.removeEventListener("keydown", dismiss, true);
  }, [tooltipVisible]);
  const tooltipRef = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const plot = plotRef.current;
    const tooltip = tooltipRef.current;
    if (tip && plot && tooltip) positionTooltip(tip, plot, tooltip);
  }, [tip, plotWidth, fontSize, timeZoneMode]);
  const cellLane = view.lanes[laneIndex] ?? null;
  const cellBucket = ready && cursor < count ? view.axis.buckets[cursor] : null;
  // Counted from the lane's dots, so it is kept while only the pointer moves.
  const cellText = useMemo(
    () =>
      cellLane !== null && cellBucket !== null
        ? describeLaneCell(cellLane, cellBucket.startMs, cellBucket.endMs, timeZoneMode, view.axis.showYear)
        : null,
    [cellLane, cellBucket, timeZoneMode, view.axis.showYear],
  );
  const cursorText = focused && keyboardMode ? cellText : null;
  const valueText = (() => {
    if (!ready || cellText === null) return undefined;
    if (draftRange !== null) {
      return `${cellText}, selecting ${formatTimeRange(draftRange.startMs, draftRange.endMs, timeZoneMode, view.axis.showYear)}`;
    }
    if (timeRange !== null) {
      return `${cellText}, time range ${formatTimeRange(timeRange.startMs, timeRange.endMs, timeZoneMode, view.axis.showYear)} applied`;
    }
    return cellText;
  })();

  const edge = (fraction: number, dashed: boolean, side: string) => (
    <div
      key={side}
      aria-hidden="true"
      data-evtx-layer="edge"
      data-evtx-edge={side}
      style={{
        position: "absolute",
        top: 0,
        bottom: 0,
        left: `${fraction * 100}%`,
        marginLeft: "-1px",
        pointerEvents: "none",
        borderLeft: `2px ${dashed ? "dashed" : "solid"} ${tokens.colorNeutralStrokeAccessible}`,
      }}
    />
  );

  return (
    <figure
      data-evtx-region="swimlanes"
      className={styles.root}
      aria-label={describeSwimlaneFigure(ready ? view : EMPTY_FIELD_SCENE(field), timeZoneMode)}
      aria-busy={loading || catchingUp}
    >
      <div className={styles.header}>
        <span
          data-evtx-swimlane-title
          style={{ fontSize: `${fontSize}px`, fontWeight: 600, color: tokens.colorNeutralForeground1 }}
        >
          {`Swimlanes by ${noun}`}
        </span>
        <span
          data-evtx-swimlane-help
          style={{ fontSize: `${Math.max(10, fontSize - 2)}px`, color: TEXT_COLOR }}
        >
          {SWIMLANE_HELP_TEXT}
        </span>
        <Legend
          swatchClass={styles.swatch}
          itemClass={styles.legendItem}
          listClass={styles.legend}
          colors={legendColors}
          fontSize={smallPx}
        />
        <span className={styles.lanesControl}>
          <span style={{ fontSize: `${Math.max(10, fontSize - 2)}px`, color: TEXT_COLOR }}>Lanes:</span>
          <Dropdown
            button={{ style: { fontSize: `${Math.max(11, fontSize - 1)}px` } }}
            size="small"
            aria-label="Lanes"
            value={SWIMLANE_FIELD_LABELS[field]}
            selectedOptions={[field]}
            style={{ minWidth: "112px" }}
            onOptionSelect={(_, data) => {
              const next = SWIMLANE_FIELDS.find((candidate) => candidate === data.optionValue);
              if (next !== undefined) setField(next);
            }}
          >
            {SWIMLANE_FIELDS.map((candidate) => (
              <Option
                key={candidate}
                value={candidate}
                text={SWIMLANE_FIELD_LABELS[candidate]}
                style={{ fontSize: `${Math.max(11, fontSize - 1)}px` }}
              >
                {SWIMLANE_FIELD_LABELS[candidate]}
              </Option>
            ))}
          </Dropdown>
        </span>
      </div>

      <div className={styles.scroller} data-evtx-swimlane-scroller onScroll={() => setHover(null)}>
        <div className={styles.stack}>
          {ready && (
            <ul aria-label="Lanes" className={styles.labels}>
              {view.lanes.map((lane, index) => (
                <li
                  key={lane.id}
                  className={styles.label}
                  data-evtx-lane={index}
                  style={{ height: `${laneHeight}px` }}
                  title={lane.isOther ? describeFoldedLanes(lane, field) : lane.label}
                >
                  <span
                    className={styles.text}
                    style={{
                      fontSize: `${namePx}px`,
                      lineHeight: `${nameLine}px`,
                      color: tokens.colorNeutralForeground1,
                    }}
                  >
                    {lane.label}
                  </span>
                  <span
                    className={styles.text}
                    data-evtx-lane-count
                    style={{
                      fontSize: `${countPx}px`,
                      lineHeight: `${countLine}px`,
                      color: TEXT_COLOR,
                      fontFamily: tokens.fontFamilyNumeric,
                      fontVariantNumeric: "tabular-nums",
                    }}
                  >
                    {describeLaneCount(lane.count)}
                  </span>
                  {lane.isOther && (
                    <span className={styles.visuallyHidden}>{describeFoldedLanes(lane, field)}</span>
                  )}
                </li>
              ))}
            </ul>
          )}
          <div className={styles.plotArea}>
            <div className={styles.plotBox}>
              <div
                ref={plotRef}
                className={mergeClasses(styles.plot, ready && styles.interactive, tip !== null && styles.overDot)}
                style={{ height: `${stackHeight}px` }}
                {...(ready
                  ? {
                      role: "slider",
                      tabIndex: 0,
                      "aria-label": "Time range, by lane",
                      "aria-orientation": "horizontal" as const,
                      "aria-valuemin": 0,
                      "aria-valuemax": count - 1,
                      "aria-valuenow": cursor,
                      "aria-valuetext": valueText,
                      "aria-describedby": descriptionId,
                      "aria-keyshortcuts":
                        "ArrowLeft ArrowRight ArrowUp ArrowDown Shift+ArrowLeft Shift+ArrowRight Home End Enter Space Escape",
                    }
                  : loading || catchingUp
                    ? // The same element stays focusable while a load runs, so focus is not thrown to the body
                      // and is where it was when the load ends; it just says it cannot be used now.
                      {
                        role: "slider",
                        tabIndex: 0,
                        "aria-label": "Time range, by lane",
                        "aria-orientation": "horizontal" as const,
                        "aria-disabled": true,
                        "aria-valuemin": 0,
                        "aria-valuemax": 0,
                        "aria-valuenow": 0,
                        "aria-valuetext": "Loading events",
                      }
                    : {})}
                {...plotHandlers}
              >
                {ready && shownRange !== null && (
                  <div
                    aria-hidden="true"
                    data-evtx-layer="wash"
                    data-evtx-draft={draftOnPlot !== null}
                    className={mergeClasses(styles.layer, styles.wash)}
                    style={{
                      left: `${shownRange.left * 100}%`,
                      right: `${(1 - shownRange.right) * 100}%`,
                      backgroundColor: tokens.colorNeutralBackground1Selected,
                      opacity: washOpacity,
                    }}
                  />
                )}
                {ready && (
                  <canvas
                    ref={canvasRef}
                    aria-hidden="true"
                    data-evtx-layer="marks"
                    className={styles.canvas}
                    style={{
                      left: `-${PLOT_INSET_PX}px`,
                      width: `${canvasWidthFor(plotWidth)}px`,
                      height: `${stackHeight}px`,
                    }}
                  />
                )}
                {ready &&
                  shownRange !== null &&
                  !shownRange.clippedLeft &&
                  edge(shownRange.left, draftOnPlot !== null, "start")}
                {ready &&
                  shownRange !== null &&
                  !shownRange.clippedRight &&
                  edge(shownRange.right, draftOnPlot !== null, "end")}
                {selectedAt !== null && (
                  <div
                    aria-hidden="true"
                    data-evtx-layer="selected"
                    style={ringStyle(
                      `${view.lanes[selectedAt.lane].fractions[selectedAt.dot] * 100}%`,
                      selectedAt.lane * laneHeight + laneHeight / 2,
                      DOT_MARKS[HISTOGRAM_STACK_ORDER[view.lanes[selectedAt.lane].levels[selectedAt.dot]]].size + 6,
                      `2px solid ${visual.selection.foreground}`,
                    )}
                  />
                )}
                {tip !== null && (
                  <div
                    aria-hidden="true"
                    data-evtx-layer="hover"
                    style={ringStyle(
                      `${tip.x - PLOT_INSET_PX}px`,
                      tip.y,
                      DOT_MARKS[tip.level].size + 4,
                      `1px solid ${tokens.colorNeutralForeground1}`,
                    )}
                  />
                )}
                {ready && focused && cellBucket !== null && laneCount > 0 && (
                  <div
                    aria-hidden="true"
                    data-evtx-layer="cursor"
                    style={{
                      position: "absolute",
                      top: `${laneIndex * laneHeight}px`,
                      height: `${laneHeight}px`,
                      left: `${(cursor / count) * 100}%`,
                      width: `${100 / count}%`,
                      boxSizing: "border-box",
                      pointerEvents: "none",
                      outline: `2px solid ${tokens.colorNeutralForeground1}`,
                      outlineOffset: "-2px",
                    }}
                  />
                )}
                {tip !== null && (
                  <div
                    aria-hidden="true"
                    data-evtx-tooltip
                    onPointerMove={(event) => event.stopPropagation()}
                    onPointerDown={(event) => event.stopPropagation()}
                    ref={tooltipRef}
                    className={styles.tooltip}
                    style={{ fontSize: `${Math.max(10, fontSize - 2)}px` }}
                  >
                    {describeDot(tip.record, timeZoneMode, tip.more)}
                  </div>
                )}
              </div>
              {ready && (
                <span id={descriptionId} className={styles.visuallyHidden}>
                  Left and right arrow keys move between intervals, and up and down arrow keys move between
                  lanes. Hold Shift to select a range, or to move an end of the applied range from the interval
                  at that end. Home and End jump to the first and last interval. Enter applies the selection,
                  or clears the range when it is the one interval already applied. Space selects the most
                  severe event in the lane at that interval and shows it in Details. Escape cancels a pending
                  selection, then clears the time range. The Table view lists every event.
                </span>
              )}
              {message !== null && (
                <div
                  role="status"
                  className={mergeClasses(styles.layer, styles.message)}
                  style={{ fontSize: `${smallPx}px`, color: TEXT_COLOR, pointerEvents: "none" }}
                >
                  {message}
                </div>
              )}
            </div>
          </div>
        </div>
        {unreadChannels.size > 0 && (
          <ul aria-label="Unread channels" className={styles.channelStatusList}>
            {[...unreadChannels].map(([channel, reasons]) => (
              <li key={channel} className={styles.unreadLane} style={{ minHeight: `${laneHeight}px` }}>
                <span className={styles.unreadName} style={{ fontSize: `${namePx}px` }}>
                  {channel}
                </span>
                <span className={styles.unreadReason} style={{ fontSize: `${countPx}px`, color: TEXT_COLOR }}>
                  <strong>Not read</strong>{": "}{[...reasons].join(" ")}
                </span>
              </li>
            ))}
          </ul>
        )}
        {([["Channel read failures", failedChannelReads], ["Live Tail coverage", tailFailures]] as const)
          .map(([label, failures]) => failures.size > 0 && (
            <ul
              key={label}
              role="list"
              aria-label={label}
              className={styles.channelStatusList}
              style={{
                fontSize: `${smallPx}px`,
                lineHeight: `${captionLine}px`,
                color: TEXT_COLOR,
                overflowWrap: "anywhere",
              }}
            >
              {[...failures].map(([channel, reasons]) => (
                <li key={channel}>
                  {failures === tailFailures
                    ? `Live Tail gap for ${channel}. `
                    : `The latest read of ${channel} failed. Previously read events are still available. `}
                  {[...reasons].join(" ")}
                </li>
              ))}
            </ul>
          ))}
      </div>

      <div
        aria-hidden="true"
        className={styles.axisRow}
        style={{ minHeight: `${axisHeight}px`, fontSize: `${axisPx}px`, lineHeight: `${axisHeight}px`, color: TEXT_COLOR }}
      >
        <span className={styles.zone} data-evtx-zone>
          {zone}
        </span>
        <div className={styles.plotArea}>
          <div className={styles.axis} style={{ width: plotWidth }}>
            {ready &&
              ticks.map((tick) => (
                <span
                  key={tick.edgeIndex}
                  className={styles.tick}
                  data-evtx-tick={tick.edgeIndex}
                  style={{
                    left: `${tick.fraction * 100}%`,
                    transform:
                      tick.fraction === 0
                        ? undefined
                        : tick.fraction === 1
                          ? "translateX(-100%)"
                          : "translateX(-50%)",
                  }}
                >
                  {tick.label}
                </span>
              ))}
          </div>
        </div>
      </div>

      {/* A slot that is always here, so focus and blur never change the figure's height. The notes
          take a line of their own above it; the cursor line fills it only for the keyboard. */}
      <figcaption className={styles.notes} style={{ fontSize: `${smallPx}px`, color: TEXT_COLOR }}>
        {notes.length > 0 && (
          <div data-evtx-notes style={{ lineHeight: `${captionLine}px` }}>
            {notes.join(" ")}
          </div>
        )}
        <div
          data-evtx-cursor-slot
          style={{
            height: `${captionLine}px`,
            lineHeight: `${captionLine}px`,
            whiteSpace: "nowrap",
            overflow: "hidden",
            textOverflow: "ellipsis",
          }}
        >
          {cursorText !== null && (
            <span
              data-evtx-cursor-text={cursor}
              style={{ fontFamily: tokens.fontFamilyNumeric, fontVariantNumeric: "tabular-nums" }}
            >
              {cursorText}
            </span>
          )}
        </div>
      </figcaption>

      {ready && (
        <table className={styles.visuallyHidden}>
          <caption>{describeSwimlaneFigure(view, timeZoneMode)}</caption>
          <thead>
            <tr>
              <th scope="col">{SWIMLANE_FIELD_LABELS[field]}</th>
              {LEGEND_ORDER.map((level) => (
                <th key={level} scope="col">
                  {HISTOGRAM_LEVEL_LABELS[level]}
                </th>
              ))}
              <th scope="col">Total</th>
            </tr>
          </thead>
          <tbody>
            {view.lanes.map((lane) => (
              <tr key={lane.id}>
                <th scope="row">{lane.isOther ? `${lane.label}. ${describeFoldedLanes(lane, field)}` : lane.label}</th>
                {LEGEND_ORDER.map((level) => (
                  <td key={level}>{lane.levelCounts[level]}</td>
                ))}
                <td>{lane.count}</td>
              </tr>
            ))}
            {view.untimed > 0 && (
              <tr>
                <th scope="row">Not charted: no timestamp</th>
                <td colSpan={LEGEND_ORDER.length} />
                <td>{view.untimed}</td>
              </tr>
            )}
          </tbody>
        </table>
      )}
    </figure>
  );
}
