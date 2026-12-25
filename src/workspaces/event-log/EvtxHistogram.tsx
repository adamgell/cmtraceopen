/**
 * The Event Logs histogram (spec section 8.5): events per interval over the loaded events, stacked
 * by level, under the chip row.
 *
 * It charts the records it is given, which the workspace builds with the time range left out, so
 * brushing never empties its own chart. The x axis is the extent of the timed records (see
 * `evtx-histogram.ts`), a count it cannot place is said so, and while a load runs it draws nothing
 * rather than an empty chart: unknown is never zero.
 *
 * Colors: level marks come from the token map; the rest are Fluent neutral tokens. Axis and legend
 * text use `colorNeutralForeground2`, not the spec's Foreground3 (spec 6.1, axis labels), which
 * measures 3.37:1 on the solarized-dark surface and 3.03:1 on dracula; text needs 4.5:1.
 */
import {
  memo,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type PointerEvent as ReactPointerEvent,
} from "react";
import { makeStyles, mergeClasses, tokens } from "@fluentui/react-components";
import { getLogListMetrics } from "../../lib/log-accessibility";
import { getThemeById } from "../../lib/themes";
import { useUiStore } from "../../stores/ui-store";
import { useCoverageEntries } from "./evtx-coverage-claims";
import {
  HISTOGRAM_BAR_AREA_PX,
  HISTOGRAM_LEVEL_LABELS,
  HISTOGRAM_STACK_ORDER,
  bucketSegments,
  buildAxisTicks,
  buildHistogram,
  describeBucket,
  describeCoverage,
  describeFigure,
  describeUntimed,
  fitScale,
  rangeOnPlot,
  type EvtxHistogram as HistogramData,
  type RangeOnPlot,
} from "./evtx-histogram";
import {
  brushPaletteFor,
  bucketIndexFromFraction,
  clampBrushState,
  draftSpan,
  initialBrushCursor,
  rangeAfterActivate,
  rangeOfSpan,
  reduceBrushKey,
  solveBrushOpacity,
  spanOfIndices,
  spanOfRange,
  spanToApply,
  type BrushKey,
  type BrushKeyState,
  type BucketSpan,
} from "./evtx-histogram-brush";
import type { EvtxTimeRange } from "./evtx-filter";
import { sourceKeyOf, useEvtxStore } from "./evtx-store";
import { DERIVATION_THROTTLE_MS, useThrottledRecords } from "./evtx-throttle";
import { formatTimeRange, timeRangeZoneLabel } from "./evtx-time";
import { useEvtxVisualTokens } from "./evtx-visual-tokens";
import type { EvtxLevel, EvtxRecord } from "./types";

/** The legend lists the levels from the top of a bar down. */
const LEGEND_ORDER: readonly EvtxLevel[] = [...HISTOGRAM_STACK_ORDER].reverse();

const FORCED_COLORS = "@media (forced-colors: active)";
const RESIZE_EDGE_HIT_PX = 4;

type ResizeEdge = "start" | "end";
type ResizeDrag = {
  kind: "resize";
  edge: ResizeEdge;
  pressX: number;
  edgeFraction: number;
  limit: number;
  original: EvtxTimeRange;
  draft: EvtxTimeRange | null;
  moved: boolean;
};

type BrushDrag = { pointerId: number } & ({ kind: "select"; anchor: number; current: number } | ResizeDrag);

function resizeEdgeAt(
  event: ReactPointerEvent<HTMLDivElement>,
  range: RangeOnPlot | null,
): ResizeEdge | null {
  if (range === null) return null;
  const { left, width } = event.currentTarget.getBoundingClientRect();
  if (width <= 0) return null;
  const x = event.clientX - left;
  const startDistance = range.clippedLeft ? Infinity : Math.abs(x - range.left * width);
  const endDistance = range.clippedRight ? Infinity : Math.abs(x - range.right * width);
  // Converting a fractional edge back to pixels can round a four-pixel hit outward.
  if (Math.min(startDistance, endDistance) > RESIZE_EDGE_HIT_PX + Number.EPSILON * width) return null;
  return startDistance <= endDistance ? "start" : "end";
}

/**
 * Deviates from spec 6.1 (axis labels `colorNeutralForeground3`): that is text, and it measures
 * 3.37:1 on the solarized-dark surface and 3.03:1 on dracula, under the 4.5:1 text needs. Axis
 * labels, legend text and notes use `colorNeutralForeground2` (at least 5.61:1 in every theme).
 */
const TEXT_COLOR = tokens.colorNeutralForeground2;

/** The note when the applied range lies wholly off the charted events (a filter shrank them). */
const RANGE_OUTSIDE_NOTE = "The time range is outside the charted events.";

const BRUSH_KEYS: readonly string[] = ["ArrowLeft", "ArrowRight", "Home", "End"];

/** The figure's name before anything is charted. */
const EMPTY_HISTOGRAM = buildHistogram([], "utc");

const useStyles = makeStyles({
  root: {
    margin: 0,
    position: "relative",
    flexShrink: 0,
    boxSizing: "border-box",
    padding: "0 12px 6px",
    backgroundColor: tokens.colorNeutralBackground1,
    borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
  },
  row: { display: "flex", alignItems: "flex-start", columnGap: "8px" },
  main: { flex: "1 1 auto", minWidth: 0 },
  // The box the plot and the status message share. The message is a sibling of the plot, not a child:
  // a slider's children are presentational (ARIA 1.2), so a live region inside it may not be exposed.
  plotBox: { position: "relative" },
  plot: {
    position: "relative",
    height: `${HISTOGRAM_BAR_AREA_PX}px`,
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
  resizing: { cursor: "ew-resize" },
  // One tooltip for the plot, for the pointer, drawn here rather than with Fluent's Tooltip: that
  // component handles Escape on the document and marks it handled, which would stop the workspace's
  // Escape from clearing the time range whenever a tooltip was showing.
  tooltip: {
    position: "absolute",
    bottom: "calc(100% + 4px)",
    zIndex: 10,
    pointerEvents: "none",
    whiteSpace: "nowrap",
    padding: "4px 8px",
    borderRadius: tokens.borderRadiusMedium,
    color: tokens.colorNeutralForeground1,
    backgroundColor: tokens.colorNeutralBackground1,
    border: `1px solid ${tokens.colorNeutralStroke1}`,
    boxShadow: tokens.shadow8,
    fontFamily: tokens.fontFamilyNumeric,
    fontVariantNumeric: "tabular-nums",
  },
  // Under forced colors the surface is forced to Canvas but the bars keep their own colours, so the
  // wash's 3:1 proof (made on the theme's surface) no longer holds. The wash is dropped there and the
  // edge borders, whose colour is forced to a system colour, carry the range.
  wash: {
    pointerEvents: "none",
    [FORCED_COLORS]: { display: "none" },
  },
  layer: { position: "absolute", top: 0, right: 0, bottom: 0, left: 0 },
  // The level colors carry the meaning, so forced colors must not repaint them.
  bars: {
    display: "flex",
    alignItems: "flex-end",
    [FORCED_COLORS]: { forcedColorAdjust: "none" },
  },
  column: {
    flex: "1 1 0",
    minWidth: 0,
    height: "100%",
    boxSizing: "border-box",
    padding: "0 0.5px",
    display: "flex",
    flexDirection: "column-reverse",
  },
  // Every segment is outlined in CanvasText under forced colors (its separator included), so a bar
  // is told from Canvas whatever the contrast theme's background is.
  segment: {
    flexShrink: 0,
    boxSizing: "border-box",
    borderTop: `1px solid ${tokens.colorNeutralBackground1}`,
    [FORCED_COLORS]: {
      borderTopColor: "CanvasText",
      outlineStyle: "solid",
      outlineWidth: "1px",
      outlineColor: "CanvasText",
    },
  },
  message: {
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
  },
  axis: { position: "relative" },
  tick: {
    position: "absolute",
    top: 0,
    whiteSpace: "nowrap",
    fontFamily: tokens.fontFamilyNumeric,
    fontVariantNumeric: "tabular-nums",
  },
  legend: {
    minWidth: "84px",
    width: "6.5em",
    flexShrink: 0,
    boxSizing: "border-box",
    display: "flex",
    flexDirection: "column",
    justifyContent: "space-between",
    margin: 0,
    padding: 0,
    listStyleType: "none",
  },
  legendItem: { display: "flex", alignItems: "center", columnGap: "6px", whiteSpace: "nowrap" },
  swatch: {
    width: "8px",
    height: "8px",
    flexShrink: 0,
    borderRadius: "2px",
    // The swatch keeps its level colour, in a CanvasText ring, as the filter row's level dots do.
    [FORCED_COLORS]: {
      forcedColorAdjust: "none",
      outlineStyle: "solid",
      outlineWidth: "1px",
      outlineColor: "CanvasText",
    },
  },
  zone: { fontFamily: tokens.fontFamilyNumeric, whiteSpace: "normal" },
  notes: { margin: "2px 0 0" },
  visuallyHidden: {
    position: "absolute",
    width: "1px",
    height: "1px",
    overflow: "hidden",
    clipPath: "inset(50%)",
    whiteSpace: "nowrap",
  },
});

interface BarsProps {
  histogram: HistogramData;
  scale: number;
  colors: Readonly<Record<EvtxLevel, string>>;
  className: string;
  columnClass: string;
  segmentClass: string;
}

/** The bars alone, so a pointer move over the plot does not rebuild them. */
const Bars = memo(function Bars({ histogram, scale, colors, className, columnClass, segmentClass }: BarsProps) {
  return (
    <div aria-hidden="true" data-evtx-layer="bars" className={className}>
      {histogram.buckets.map((bucket, index) => (
        <div key={bucket.startMs} data-evtx-bucket={index} className={columnClass}>
          {bucketSegments(bucket, scale).map((segment) => (
            <div
              key={segment.level}
              data-evtx-level={segment.level}
              className={segmentClass}
              style={{ height: `${segment.heightPx}px`, backgroundColor: colors[segment.level] }}
            />
          ))}
        </div>
      ))}
    </div>
  );
});

interface EvtxHistogramProps {
  /**
   * The events the filters leave on screen, WITHOUT the time range (spec 8.5): the context a brush
   * selects from. Empty while a load runs.
   */
  records: readonly EvtxRecord[];
  /** A load is running: the records are being replaced and nothing can be said about them. */
  loading: boolean;
}

function fitAxisTicks(ticks: ReturnType<typeof buildAxisTicks>, width: number, fontSize: number) {
  if (width <= 0 || ticks.length === 0) return ticks;
  // Keep the bucket edges fixed. Endpoints face inward while interior labels are centered.
  const labelWidth = Math.max(...ticks.map((tick) => tick.label.length)) * fontSize * 0.625;
  if (width < labelWidth) return [];
  if (ticks.length === 1 || width < 2 * labelWidth + 8) return [ticks[0]];
  const last = ticks.length - 1;
  for (let step = 1; step < last; step++) {
    if (last % step !== 0) continue;
    const subset = ticks.filter((_, index) => index % step === 0);
    const fits = subset.every((tick, i) => {
      if (i === 0) return true;
      const gap = (tick.fraction - subset[i - 1].fraction) * width;
      return gap >= labelWidth * (i === 1 || i === subset.length - 1 ? 1.5 : 1) + 8;
    });
    if (fits) return subset;
  }
  return [ticks[0], ticks[last]];
}

export function EvtxHistogram({ records, loading }: EvtxHistogramProps) {
  const styles = useStyles();
  const visual = useEvtxVisualTokens();
  const listFontSize = useUiStore((s) => s.logListFontSize);
  const metrics = useMemo(() => getLogListMetrics(listFontSize), [listFontSize]);
  const timeZoneMode = useEvtxStore((s) => s.timeZoneMode);
  const coverageEntries = useCoverageEntries();

  // A load can start and finish between renders. Observe the same transitions that clear
  // transient criteria so a refused preflight or a live append leaves the gesture intact.
  const [resetGrid, setResetGrid] = useState(false);
  useLayoutEffect(() => useEvtxStore.subscribe((state, previous) => {
    if ((!previous.isLoading && state.isLoading) || sourceKeyOf(state) !== sourceKeyOf(previous)) {
      setResetGrid(true);
    }
  }), []);

  // Flush both published and pending bars before accepting the replacement grid. Keep the
  // slider mounted while the new records await the usual 75 ms publication (spec section 11).
  const shown = useThrottledRecords(resetGrid ? [] : records, DERIVATION_THROTTLE_MS);
  useLayoutEffect(() => {
    if (resetGrid) setResetGrid(false);
  }, [resetGrid]);
  // Only a nonempty arrival awaiting publication should show the loading state.
  const catchingUp = records.length > 0 && shown.length === 0;
  const histogram = useMemo(() => buildHistogram(shown, timeZoneMode), [shown, timeZoneMode]);
  const colors = useMemo(
    () =>
      Object.fromEntries(
        HISTOGRAM_STACK_ORDER.map((level) => [level, visual.levels[level].barColor]),
      ) as Record<EvtxLevel, string>,
    [visual],
  );
  const gapCount = useMemo(
    () => coverageEntries.filter((entry) => entry.group !== "polling").length,
    [coverageEntries],
  );

  const plotRef = useRef<HTMLDivElement>(null);
  const descriptionId = useId();
  const timeRange = useEvtxStore((s) => s.timeRange);
  const setTimeRange = useEvtxStore((s) => s.setTimeRange);
  const themeId = useUiStore((s) => s.themeId);
  // How opaque the wash over the brushed buckets is: solved from the resolved tokens (see
  // `solveBrushOpacity`), so every bar keeps 3:1 on it in every theme.
  const washOpacity = useMemo(
    () => solveBrushOpacity(brushPaletteFor(getThemeById(themeId))),
    [themeId],
  );
  const [hoverFraction, setHoverFraction] = useState<number | null>(null);
  const [hoverResizeEdge, setHoverResizeEdge] = useState(false);
  const [focused, setFocused] = useState(false);
  // Whether the plot is being used from the keyboard: set by Tab focus or a key, cleared by a press.
  // The cursor line in the caption is for the keyboard; a pointer press focuses the plot too, and
  // must not show it.
  const [keyboardMode, setKeyboardMode] = useState(false);
  const pressRef = useRef(false);
  const [keys, setKeys] = useState<BrushKeyState | null>(null);
  const [drag, setDrag] = useState<BrushDrag | null>(null);
  // The buckets a gesture started on. A live tail can regrid the chart under a pointer or a pending
  // keyboard selection; the gesture keeps the buckets it began with and commits their edges.
  const [frozen, setFrozen] = useState<HistogramData | null>(null);

  // A load or the loss of all timestamped events invalidates the gesture's grid.
  // Reset before painting so a later release cannot commit the obsolete range.
  const ready = !loading && !catchingUp && histogram.domain !== null;
  const [wasReady, setWasReady] = useState(ready);
  if (ready !== wasReady) {
    setWasReady(ready);
    if (!ready) {
      setDrag(null);
      setFrozen(null);
      setKeys(null);
      setHoverFraction(null);
      setHoverResizeEdge(false);
    }
  }

  const view = frozen ?? histogram;
  const count = view.buckets.length;
  const scale = useMemo(() => fitScale(view), [view]);
  const axisPx = Math.max(9, metrics.fontSize - 4);
  const smallPx = Math.max(10, metrics.fontSize - 3);
  const axisHeight = Math.max(16, Math.round(axisPx * 1.5));
  const captionLine = Math.round(smallPx * 1.4);
  const axisRef = useRef<HTMLDivElement>(null);
  const [axisWidth, setAxisWidth] = useState(0);
  useLayoutEffect(() => {
    const axis = axisRef.current;
    if (!axis) return;
    const measure = () => setAxisWidth(axis.clientWidth);
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(axis);
    return () => observer.disconnect();
  }, []);
  const ticks = useMemo(
    () => fitAxisTicks(buildAxisTicks(view, timeZoneMode), axisWidth, axisPx),
    [view, timeZoneMode, axisWidth, axisPx],
  );

  const appliedSpan = ready && timeRange !== null ? spanOfRange(view, timeRange) : null;
  const appliedOnPlot = ready && timeRange !== null ? rangeOnPlot(view, timeRange) : null;
  const key = keys === null ? null : clampBrushState(keys, count);
  const draftSpanOnGrid =
    drag?.kind === "select"
      ? spanOfIndices(drag.anchor, drag.current)
      : key === null ? null : draftSpan(key);
  const staleResize = drag?.kind === "resize" && drag.original !== timeRange;
  const draft = drag?.kind === "resize"
    ? staleResize ? null : drag.draft
    : draftSpanOnGrid === null ? null : rangeOfSpan(view, draftSpanOnGrid);
  const draftOnPlot = ready && draft !== null ? rangeOnPlot(view, draft) : null;
  // A gesture in progress shows its draft alone: the wash over an applied range as well would be
  // twice as opaque as the opacity that was solved.
  const shownRange = draftOnPlot ?? appliedOnPlot;
  const resizableRange = draftOnPlot === null ? appliedOnPlot : null;
  const cursor = key?.cursor ?? initialBrushCursor(count, appliedSpan);

  const notes: string[] = [];
  if (!loading && !catchingUp) {
    if (view.untimed > 0) notes.push(describeUntimed(view.untimed));
    if (gapCount > 0) notes.push(describeCoverage(gapCount));
    if (ready && timeRange !== null && appliedOnPlot === null) notes.push(RANGE_OUTSIDE_NOTE);
  }

  const message = loading || catchingUp
    ? "Loading events..."
    : histogram.domain === null
      ? shown.length === 0
        ? "No events to chart."
        : "No timestamped events to chart."
      : null;

  const fractionAt = (event: ReactPointerEvent<HTMLElement>): number => {
    const rect = plotRef.current?.getBoundingClientRect();
    if (!rect || rect.width <= 0) return 0;
    return (event.clientX - rect.left) / rect.width;
  };
  const indexAt = (event: ReactPointerEvent<HTMLElement>) =>
    bucketIndexFromFraction(fractionAt(event), count);

  const resizeAt = (resize: ResizeDrag, event: ReactPointerEvent<HTMLDivElement>) => {
    const { width } = event.currentTarget.getBoundingClientRect();
    if (width <= 0 || event.clientX === resize.pressX) return null;
    // Keep the press offset inside the handle. The moving edge snaps to an edge of the frozen grid.
    const offset = (event.clientX - resize.pressX) / width;
    const requested = Math.round((resize.edgeFraction + offset) * count);
    if (resize.edge === "start") {
      const startMs = view.edges[Math.max(0, Math.min(resize.limit, requested))];
      return startMs === resize.original.startMs ? null : { ...resize.original, startMs };
    }
    const endMs = view.edges[Math.min(count, Math.max(resize.limit, requested))];
    return endMs === resize.original.endMs ? null : { ...resize.original, endMs };
  };

  const endGesture = () => {
    setDrag(null);
    setFrozen(null);
  };

  // Sets the range from whole buckets. The store refuses while a load runs; the overlay is drawn
  // from the store's range, so a refused commit leaves nothing drawn.
  const commit = (span: BucketSpan) => {
    setTimeRange(rangeAfterActivate(view, timeRange, span));
  };

  const otherPointer = (event: ReactPointerEvent<HTMLDivElement>) =>
    drag !== null && drag.pointerId !== event.pointerId;

  const onPointerDown = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (drag !== null) return;
    // Any press, ready or not: the focus it causes is the pointer's, not the keyboard's, and the
    // browser focuses the plot itself while it is not ready (a disabled slider still has a tab stop).
    // onFocus reads `pressRef`; a press, a cancel, leaving the plot or a blur ends it.
    setKeyboardMode(false);
    pressRef.current = true;
    // Primary button only: a right-click opens the context menu and must not arm a drag.
    if (!ready || event.button !== 0 || !event.isPrimary) return;
    event.preventDefault();
    event.currentTarget.setPointerCapture?.(event.pointerId);
    const index = indexAt(event);
    // Freeze the grid the anchor was computed on: `view`, which is the one a pending keyboard
    // selection froze, not the live chart that a tail may have regridded since.
    setFrozen(view);
    const edge = resizeEdgeAt(event, resizableRange);
    if (edge !== null && appliedOnPlot !== null && appliedSpan !== null && timeRange !== null) {
      const limit = edge === "start"
        ? appliedOnPlot.clippedRight ? count : appliedSpan.last
        : appliedOnPlot.clippedLeft ? 0 : appliedSpan.first + 1;
      setDrag({
        kind: "resize",
        pointerId: event.pointerId,
        edge,
        pressX: event.clientX,
        edgeFraction: edge === "start" ? appliedOnPlot.left : appliedOnPlot.right,
        limit,
        original: timeRange,
        draft: null,
        moved: false,
      });
    } else {
      setDrag({ kind: "select", pointerId: event.pointerId, anchor: index, current: index });
    }
    setKeys({ cursor: index, anchor: null });
    event.currentTarget.focus({ preventScroll: true });
  };

  const onPointerMove = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!ready || otherPointer(event)) return;
    const fraction = fractionAt(event);
    const index = bucketIndexFromFraction(fraction, count);
    setHoverFraction(fraction);
    if (drag === null) {
      setHoverResizeEdge(resizeEdgeAt(event, appliedOnPlot) !== null);
      return;
    }
    // The button was released outside the page or the capture was lost: stop rather than follow a
    // pointer that is no longer dragging.
    if (event.buttons === 0) {
      endGesture();
      return;
    }
    if (drag.kind === "resize") {
      setDrag({
        ...drag,
        draft: resizeAt(drag, event),
        moved: drag.moved || event.clientX !== drag.pressX,
      });
    } else if (index !== drag.current) {
      setDrag({ ...drag, current: index });
    }
  };

  const onPointerUp = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (otherPointer(event)) return;
    pressRef.current = false;
    if (!ready || drag === null) return;
    const index = indexAt(event);
    event.currentTarget.releasePointerCapture?.(event.pointerId);
    endGesture();
    if (staleResize) return;
    setKeys({ cursor: index, anchor: null });
    if (drag.kind === "select") {
      commit(spanOfIndices(drag.anchor, index));
    } else if (!drag.moved && event.clientX === drag.pressX) {
      commit(spanOfIndices(index, index));
    } else {
      const range = resizeAt(drag, event);
      if (range !== null) setTimeRange(range);
    }
  };

  const onKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (!ready || event.ctrlKey || event.metaKey || event.altKey) return;
    setKeyboardMode(true);
    if (event.key === "Escape") {
      // A pending selection is cancelled and the key is spent, so the workspace's Escape (which
      // clears the applied range) steps aside. With nothing pending the key passes up to it.
      if (drag !== null || (key !== null && key.anchor !== null)) {
        event.preventDefault();
        endGesture();
        setKeys(key === null ? null : { cursor: key.cursor, anchor: null });
      }
      return;
    }
    if (drag !== null) return;
    if (event.key === "Enter") {
      event.preventDefault();
      const state = key ?? { cursor, anchor: null };
      const span = spanToApply(state);
      endGesture();
      setKeys({ cursor: state.cursor, anchor: null });
      commit(span);
      return;
    }
    if (BRUSH_KEYS.includes(event.key)) {
      event.preventDefault();
      const state = key ?? { cursor, anchor: null };
      const next = reduceBrushKey(state, event.key as BrushKey, event.shiftKey, count, appliedSpan);
      setKeys(next);
      if (next.anchor !== null && state.anchor === null) setFrozen(histogram);
      if (next.anchor === null) setFrozen(null);
    }
  };

  // The floating tooltip is for the pointer only: at the keyboard cursor it would sit over the chip
  // row for as long as focus stays on the plot, and nothing dismisses it (Escape clears the range).
  // The cursor bucket's text is shown inline in the caption line instead, which is persistent content,
  // and the slider's value text carries it for assistive technology.
  // A stationary pointer can span multiple grids as a live stream advances.
  const tipIndex = ready && hoverFraction !== null ? bucketIndexFromFraction(hoverFraction, count) : null;
  const cursorBucket =
    ready && focused && keyboardMode && cursor < count ? view.buckets[cursor] : null;
  const hovered = tipIndex !== null && tipIndex < count ? view.buckets[tipIndex] : null;
  const zone = view.domain === null
    ? null
    : timeRangeZoneLabel(view.domain.startMs, view.domain.endMs, timeZoneMode);

  const valueText = (() => {
    if (!ready || cursor >= count) return undefined;
    const bucket = describeBucket(view.buckets[cursor], timeZoneMode, view.showYear);
    if (draft !== null) {
      const gesture = drag?.kind === "resize" ? "resizing to" : "selecting";
      return `${bucket}, ${gesture} ${formatTimeRange(draft.startMs, draft.endMs, timeZoneMode, view.showYear)}`;
    }
    if (timeRange !== null) {
      return `${bucket}, time range ${formatTimeRange(timeRange.startMs, timeRange.endMs, timeZoneMode, view.showYear)} applied`;
    }
    return bucket;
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
      data-evtx-region="histogram"
      className={styles.root}
      aria-label={describeFigure(ready ? view : EMPTY_HISTOGRAM, timeZoneMode)}
      aria-busy={loading || catchingUp}
    >
      <div className={styles.row}>
        <div className={styles.main}>
          <div className={styles.plotBox}>
            <div
              ref={plotRef}
              className={mergeClasses(
                styles.plot,
                ready && styles.interactive,
                ready &&
                  (drag?.kind === "resize" || (drag === null && resizableRange !== null && hoverResizeEdge)) &&
                  styles.resizing,
              )}
              {...(ready
                ? {
                    role: "slider",
                    tabIndex: 0,
                    "aria-label": "Time range",
                    "aria-orientation": "horizontal" as const,
                    "aria-valuemin": 0,
                    "aria-valuemax": count - 1,
                    "aria-valuenow": cursor,
                    "aria-valuetext": valueText,
                    "aria-describedby": descriptionId,
                    "aria-keyshortcuts": "ArrowLeft ArrowRight Shift+ArrowLeft Shift+ArrowRight Home End Enter Escape",
                  }
                : loading || catchingUp
                  ? // The same element stays focusable while a load runs, so focus is not thrown to the body
                    // and is where it was when the load ends; it just says it cannot be used now.
                    {
                      role: "slider",
                      tabIndex: 0,
                      "aria-label": "Time range",
                      "aria-orientation": "horizontal" as const,
                      "aria-disabled": true,
                      "aria-valuemin": 0,
                      "aria-valuemax": 0,
                      "aria-valuenow": 0,
                      "aria-valuetext": "Loading events",
                    }
                  : {})}
              onPointerDown={onPointerDown}
              onPointerMove={onPointerMove}
              onPointerUp={onPointerUp}
              onPointerCancel={(event) => {
                if (otherPointer(event)) return;
                pressRef.current = false;
                endGesture();
              }}
              onLostPointerCapture={(event) => {
                if (drag !== null && !otherPointer(event)) endGesture();
              }}
              onPointerLeave={(event) => {
                if (otherPointer(event)) return;
                pressRef.current = false;
                setHoverFraction(null);
                setHoverResizeEdge(false);
              }}
              onKeyDown={onKeyDown}
              // The cursor is not stored on focus: with no keys held it is derived from the chart, so
              // focus that arrives during a load does not pin it to an empty chart's first bucket.
              onFocus={() => {
                setFocused(true);
                if (!pressRef.current) setKeyboardMode(true);
              }}
              onBlur={() => {
                pressRef.current = false;
                setFocused(false);
                setKeyboardMode(false);
                setKeys(null);
                if (drag === null) setFrozen(null);
              }}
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
                <Bars
                  histogram={view}
                  scale={scale}
                  colors={colors}
                  className={mergeClasses(styles.layer, styles.bars)}
                  columnClass={styles.column}
                  segmentClass={styles.segment}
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
              {ready && focused && cursor < count && (
                <div
                  aria-hidden="true"
                  data-evtx-layer="cursor"
                  style={{
                    position: "absolute",
                    top: 0,
                    bottom: 0,
                    left: `${(cursor / count) * 100}%`,
                    width: `${100 / count}%`,
                    boxSizing: "border-box",
                    pointerEvents: "none",
                    outline: `2px solid ${tokens.colorNeutralForeground1}`,
                    outlineOffset: "-2px",
                  }}
                />
              )}
              {hovered !== null && tipIndex !== null && (
                <div
                  aria-hidden="true"
                  data-evtx-tooltip={tipIndex}
                  className={styles.tooltip}
                  style={{
                    left: `${((tipIndex + 0.5) / count) * 100}%`,
                    transform:
                      tipIndex / count < 0.15
                        ? "translateX(-10px)"
                        : tipIndex / count > 0.85
                          ? "translateX(calc(-100% + 10px))"
                          : "translateX(-50%)",
                    fontSize: `${Math.max(10, metrics.fontSize - 2)}px`,
                  }}
                >
                  {describeBucket(hovered, timeZoneMode, view.showYear)}
                </div>
              )}
            </div>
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
          {ready && (
            <span id={descriptionId} className={styles.visuallyHidden}>
              Left and right arrow keys move between intervals. Hold Shift to select a range, or to move
              an end of the applied range from the interval at that end. Home and End jump to the first
              and last interval. Enter applies the selection, or clears the range when it is the one
              interval already applied. Escape cancels a pending selection, then clears the time range.
            </span>
          )}
          <div
            aria-hidden="true"
            ref={axisRef}
            className={styles.axis}
            style={{
              height: `${axisHeight}px`,
              fontSize: `${axisPx}px`,
              lineHeight: `${axisHeight}px`,
              color: TEXT_COLOR,
            }}
          >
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
        <ul
          aria-label="Levels"
          className={styles.legend}
          style={{
            fontSize: `${smallPx}px`,
            lineHeight: 1.2,
            color: TEXT_COLOR,
            minHeight: `${HISTOGRAM_BAR_AREA_PX + axisHeight}px`,
          }}
        >
          {LEGEND_ORDER.map((level) => (
            <li key={level} className={styles.legendItem}>
              <span className={styles.swatch} style={{ backgroundColor: visual.levels[level].barColor }} />
              {HISTOGRAM_LEVEL_LABELS[level]}
            </li>
          ))}
          <li className={mergeClasses(styles.legendItem, styles.zone)}>{ready ? zone : ""}</li>
        </ul>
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
          // A fixed height and one line: a long cursor text (counts, the zone, now years) is cut with an
          // ellipsis rather than wrapped, so focus and blur never change the figure's height. The
          // slider's value text carries the whole string.
          style={{
            height: `${captionLine}px`,
            lineHeight: `${captionLine}px`,
            whiteSpace: "nowrap",
            overflow: "hidden",
            textOverflow: "ellipsis",
          }}
        >
          {cursorBucket !== null && (
            <span
              data-evtx-cursor-text={cursor}
              style={{ fontFamily: tokens.fontFamilyNumeric, fontVariantNumeric: "tabular-nums" }}
            >
              {describeBucket(cursorBucket, timeZoneMode, view.showYear)}
            </span>
          )}
        </div>
      </figcaption>
      {ready && (
        <table className={styles.visuallyHidden}>
          <caption>{describeFigure(view, timeZoneMode)}</caption>
          <thead>
            <tr>
              <th scope="col">Interval</th>
              {LEGEND_ORDER.map((level) => (
                <th key={level} scope="col">
                  {HISTOGRAM_LEVEL_LABELS[level]}
                </th>
              ))}
              <th scope="col">Total</th>
            </tr>
          </thead>
          <tbody>
            {view.buckets.map((bucket) => (
              <tr key={bucket.startMs}>
                <th scope="row">{describeBucket(bucket, timeZoneMode, view.showYear)}</th>
                {LEGEND_ORDER.map((level) => (
                  <td key={level}>{bucket.counts[level]}</td>
                ))}
                <td>{bucket.total}</td>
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
