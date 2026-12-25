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
  RANGE_OUTSIDE_NOTE,
  bucketSegments,
  buildAxisTicks,
  buildHistogram,
  describeBucket,
  describeCoverage,
  describeFigure,
  describeUntimed,
  fitScale,
  type EvtxHistogram as HistogramData,
} from "./evtx-histogram";
import { brushPaletteFor, bucketIndexFromFraction, solveBrushOpacity } from "./evtx-histogram-brush";
import { useEvtxStore } from "./evtx-store";
import { DERIVATION_THROTTLE_MS, useThrottledRecords } from "./evtx-throttle";
import { formatTimeRange, timeRangeZoneLabel } from "./evtx-time";
import { useEvtxVisualTokens } from "./evtx-visual-tokens";
import { useTimeBrush } from "./useTimeBrush";
import type { EvtxLevel, EvtxRecord } from "./types";

/** The legend lists the levels from the top of a bar down. */
const LEGEND_ORDER: readonly EvtxLevel[] = [...HISTOGRAM_STACK_ORDER].reverse();

const FORCED_COLORS = "@media (forced-colors: active)";

/**
 * Deviates from spec 6.1 (axis labels `colorNeutralForeground3`): that is text, and it measures
 * 3.37:1 on the solarized-dark surface and 3.03:1 on dracula, under the 4.5:1 text needs. Axis
 * labels, legend text and notes use `colorNeutralForeground2` (at least 5.61:1 in every theme).
 */
const TEXT_COLOR = tokens.colorNeutralForeground2;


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

  // Published at most once per 75 ms (spec section 11), so a live tail does not rebucket per batch.
  const brushRevision = useEvtxStore((s) => s.brushRevision);
  const shown = useThrottledRecords(records, DERIVATION_THROTTLE_MS, brushRevision);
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

  const descriptionId = useId();
  const themeId = useUiStore((s) => s.themeId);
  // How opaque the wash over the brushed buckets is: solved from the resolved tokens (see
  // `solveBrushOpacity`), so every bar keeps 3:1 on it in every theme.
  const washOpacity = useMemo(
    () => solveBrushOpacity(brushPaletteFor(getThemeById(themeId))),
    [themeId],
  );
  const [hoverFraction, setHoverFraction] = useState<number | null>(null);
  const busy = loading || catchingUp;
  const hasDomain = histogram.domain !== null;
  useLayoutEffect(() => setHoverFraction(null), [busy, hasDomain, brushRevision]);
  const {
    view, count, ready, cursor, focused, keyboardMode, resizing, showResizeCursor,
    timeRange, appliedOnPlot, draftRange, draftOnPlot, shownRange, plotHandlers,
  } = useTimeBrush({
    source: histogram,
    axisOf: (chart) => chart,
    busy,
    resetKey: String(brushRevision),
    resizeAppliedRange: true,
    onPointerHover: (event) => {
      const { left, width } = event.currentTarget.getBoundingClientRect();
      setHoverFraction(width > 0 ? (event.clientX - left) / width : null);
    },
    clearHover: () => setHoverFraction(null),
  });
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
    if (draftRange !== null) {
      const gesture = resizing ? "resizing to" : "selecting";
      return `${bucket}, ${gesture} ${formatTimeRange(draftRange.startMs, draftRange.endMs, timeZoneMode, view.showYear)}`;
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
              className={mergeClasses(
                styles.plot,
                ready && styles.interactive,
                ready && showResizeCursor && styles.resizing,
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
