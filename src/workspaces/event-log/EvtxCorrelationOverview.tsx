/**
 * The Correlation view's overview strip (spec 8.11, "Overview strip"): every drawn chain's span as a
 * thin bar across the extent of the chains shown, and a draggable, resizable zoom band that sets the
 * lane plot's window.
 *
 * The band is view-local. It sets the lane window (the view passes it to `buildChainPlot`) and
 * nothing else: it never reads or writes the time-range criterion (6a), so it filters no table, no
 * histogram and no diagnosis. Escape is spent here with `preventDefault`, so the workspace's own
 * Escape handler, which clears that criterion, does not also run.
 *
 * Document order is wash, bars, then handles (`data-evtx-layer`, like the histogram's brush).
 * All bars paint above the handle strokes so even a 3 px span stays visible. The bars
 * ignore pointer events. The wash is behind the bars because over them a bar measures 1.80 to 3.38:1 in
 * every theme; its opacity is solved from the token map (`overviewBandOpacity`), so every bar keeps
 * 3:1 on it (Adam's criterion on #840). The selected chain's bar is solid; the others are drawn at
 * 40% in their FILL only, with a full-opacity 1 px outline, because a bar faded as a whole misses
 * 3:1 on the strip and under the wash in almost every theme (recorded deviation from spec 8.11).
 *
 * The strip is 48 px (bars and band); the caption sits above it and the five ticks below it. The
 * caption row wraps rather than clips, because it carries the note that the extent is only the chains
 * shown (spec 8.11), so its height, and the strip's total, are minimums that hold on one line. The
 * bars are not read by assistive technology: the chain list is their equivalent, and the band is a
 * slider whose value text names its two ends and its width. The handles are not tab stops: the
 * keyboard resizes with Shift+Left and Shift+Right.
 *
 * Text sizes come from the log list font size (`sizes`), and every color from the visual tokens.
 */
import { useLayoutEffect, useMemo, useRef, type KeyboardEvent, type PointerEvent, type Ref } from "react";
import { makeStyles, tokens } from "@fluentui/react-components";
import { getThemeById } from "../../lib/themes";
import { useUiStore } from "../../stores/ui-store";
import type { CorrelationSizes } from "./EvtxCorrelationLanes";
import type { CorrelationChain } from "./evtx-correlation-chains";
import {
  OVERVIEW_BAR_HEIGHT_PX,
  OVERVIEW_BOX_HEIGHT_PX,
  OVERVIEW_CAPTION,
  OVERVIEW_EXTENT_NOTE,
  OVERVIEW_HINT,
  OVERVIEW_UNSELECTED_FILL_OPACITY,
  bandFractions,
  bandValueText,
  clampWindow,
  dragBand,
  fractionToMs,
  overviewBandOpacity,
  overviewBars,
  overviewDomain,
  reduceBandKey,
  undrawnNote,
  type BandDrag,
} from "./evtx-correlation-overview";
import { CORRELATION_MIN_WINDOW_MS, axisTicks, tickLabels, type TimeWindow } from "./evtx-correlation-view-model";
import { useRailTextColors } from "./evtx-rail-text";
import { EvtxCorrelationTicks } from "./EvtxCorrelationTicks";
import type { EvtxTimeZoneMode } from "./evtx-time";
import { useEvtxVisualTokens } from "./evtx-visual-tokens";

const FORCED_COLORS = "@media (forced-colors: active)";
/** The drawn band is never narrower than this, so a 10 s band on a day-wide strip can be grabbed. */
const BAND_MIN_DRAWN_PX = 12;
// Each handle covers one third of the minimum band, leaving the middle third for panning.
const HANDLE_HIT_PX = 12;
const HANDLE_OUTSET_PX = HANDLE_HIT_PX - BAND_MIN_DRAWN_PX / 3;
const HANDLE_LINE_PX = 2;
const BAR_ROW_GAP_PX = 3;
const BAR_MIN_DRAWN_PX = 3;
const BOX_PADDING_PX = 7;
const CAPTION_GAP_PX = 4;
const AXIS_GAP_PX = 2;

const useStyles = makeStyles({
  box: {
    position: "relative",
    boxSizing: "border-box",
    overflow: "hidden",
    borderRadius: "6px",
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    backgroundColor: tokens.colorNeutralBackground1,
    userSelect: "none",
    outlineStyle: "none",
    ":focus-visible": {
      outlineStyle: "solid",
      outlineWidth: "2px",
      outlineColor: tokens.colorStrokeFocus2,
      outlineOffset: "1px",
    },
  },
  // Under forced colors the surface is Canvas but the bars keep their own colors, so the wash's 3:1
  // proof (made on the theme's surface) no longer holds: the wash is dropped there and the handles,
  // whose color is forced to a system color, carry the band.
  wash: {
    position: "absolute",
    top: 0,
    bottom: 0,
    cursor: "grab",
    [FORCED_COLORS]: { display: "none" },
  },
  bars: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    pointerEvents: "none",
    // The colors carry the strength, so forced colors must not repaint them.
    [FORCED_COLORS]: { forcedColorAdjust: "none" },
  },
  bar: {
    position: "absolute",
    boxSizing: "border-box",
    [FORCED_COLORS]: { outlineStyle: "solid", outlineWidth: "1px", outlineColor: "CanvasText" },
  },
  handles: { position: "absolute", top: 0, bottom: 0, pointerEvents: "auto", cursor: "grab" },
  handle: {
    position: "absolute",
    top: 0,
    bottom: 0,
    width: `${HANDLE_HIT_PX}px`,
    cursor: "ew-resize",
    pointerEvents: "auto",
  },
});

interface EvtxCorrelationOverviewProps {
  ref?: Ref<HTMLDivElement>;
  /** The chains the view lists (at most the 100-row cap), in the model's order. */
  chains: readonly CorrelationChain[];
  selectedId: string | null;
  /** Stable across revisions of the same analysis. */
  analysisKey?: string | undefined;
  /**
   * The window in effect for the selected chain: the one the operator set, else the chain's default.
   * Null when the selected chain has no loaded position, so there is no band to show.
   */
  window: TimeWindow | null;
  /** The initial Details interval stays on the scale while the operator moves the band. */
  detailWindow?: TimeWindow | null;
  /** The operator moved the band, or null to go back to the chain's default window (Home). */
  onWindowChange: (window: TimeWindow | null) => void;
  timeZoneMode: EvtxTimeZoneMode;
  sizes: CorrelationSizes;
}

// A refresh can leave focus on the inactive box. Escape still belongs to the overview.
function onInactiveKeyDown(event: KeyboardEvent<HTMLDivElement>) {
  if (event.key === "Escape" && !event.ctrlKey && !event.metaKey && !event.altKey && !event.shiftKey) {
    event.preventDefault();
  }
}

function partOf(target: EventTarget | null): BandDrag["part"] | null {
  if (!(target instanceof Element)) return null;
  const part = target.closest("[data-part]")?.getAttribute("data-part");
  return part === "start" || part === "end" || part === "body" ? part : null;
}

export function EvtxCorrelationOverview({
  ref,
  chains,
  selectedId,
  analysisKey,
  window: bandWindow,
  detailWindow,
  onWindowChange,
  timeZoneMode,
  sizes,
}: EvtxCorrelationOverviewProps) {
  const styles = useStyles();
  const visuals = useEvtxVisualTokens();
  const { cardSecondary } = useRailTextColors();
  const themeId = useUiStore((s) => s.themeId);
  const washOpacity = useMemo(() => overviewBandOpacity(getThemeById(themeId)), [themeId]);
  const domain = useMemo(() => {
    const extent = overviewDomain(chains);
    if (!extent || !detailWindow) return extent;
    return {
      startMs: Math.min(extent.startMs, detailWindow.startMs),
      endMs: Math.max(extent.endMs, detailWindow.endMs),
    };
  }, [chains, detailWindow]);
  const { bars, undrawn } = useMemo(
    () => overviewBars(chains, selectedId, domain),
    [chains, selectedId, domain],
  );
  const boxRef = useRef<HTMLDivElement>(null);
  // The gesture in progress, if any. A ref: it changes with every pointer event and nothing is drawn from it.
  const dragRef = useRef<{
    pointerId: number;
    lastMs: number;
    drag: BandDrag;
    restore: typeof onWindowChange;
    pending: TimeWindow[];
  } | null>(null);
  // What the effect below needs when the domain changes, without re-running when they change.
  const latest = useRef({ bandWindow, onWindowChange });
  latest.current = { bandWindow, onWindowChange };

  // A refresh can reset the window to a pending move even if the selected span and domain stay put.
  // Compare the capped rows by value so a render with equivalent chains keeps the drag alive.
  const coverageKey = useMemo(
    () => JSON.stringify(chains.map(({ id, startMs, endMs }) => [id, startMs, endMs])),
    [chains],
  );
  const domainStart = domain?.startMs;
  const domainEnd = domain?.endMs;
  const hasBand = bandWindow !== null;
  useLayoutEffect(() => {
    dragRef.current = null;
    const { bandWindow: current, onWindowChange: change } = latest.current;
    if (domainStart === undefined || domainEnd === undefined || current === null) return;
    const legal = clampWindow(current, { startMs: domainStart, endMs: domainEnd });
    if (legal.startMs !== current.startMs || legal.endMs !== current.endMs) change(legal);
  }, [analysisKey, domainStart, domainEnd, selectedId, coverageKey, hasBand]);

  const windowStart = bandWindow?.startMs;
  const windowEnd = bandWindow?.endMs;
  useLayoutEffect(() => {
    const current = dragRef.current;
    if (!current) return;
    // The parent can deliver moves late or coalesce several into one render.
    const index = current.pending.findIndex(
      (range) => range.startMs === windowStart && range.endMs === windowEnd,
    );
    if (index < 0) dragRef.current = null;
    else current.pending.splice(0, index + 1);
  }, [windowStart, windowEnd]);

  const canZoom = hasBand && domain !== null && domain.endMs - domain.startMs > CORRELATION_MIN_WINDOW_MS;
  const captionHeight = sizes.label + 4;
  const axisHeight = sizes.tick + 6;
  const caption = (
    <div
      data-testid="overview-caption"
      style={{
        // A minimum, not a height: at a large font size, or with the side panes open, the row wraps
        // to a second line instead of cutting off the extent note.
        minHeight: `${captionHeight}px`,
        marginBottom: `${CAPTION_GAP_PX}px`,
        display: "flex",
        alignItems: "baseline",
        flexWrap: "wrap",
        columnGap: "8px",
        fontSize: `${sizes.label}px`,
        lineHeight: `${captionHeight}px`,
        color: cardSecondary,
      }}
    >
      <span style={{ fontWeight: 600 }}>{OVERVIEW_CAPTION}</span>
      {/* The dot stays with the hint, so it never starts a wrapped line. */}
      {canZoom && <span style={{ whiteSpace: "nowrap" }}>{`${OVERVIEW_HINT} ·`}</span>}
      <span>{OVERVIEW_EXTENT_NOTE}</span>
    </div>
  );

  if (domain === null) {
    return (
      <div ref={ref} data-testid="correlation-overview">
        {caption}
        <div
          ref={boxRef}
          tabIndex={-1}
          onKeyDown={onInactiveKeyDown}
          data-testid="overview-box"
          className={styles.box}
          style={{
            minHeight: `${OVERVIEW_BOX_HEIGHT_PX}px`,
            whiteSpace: "normal",
            display: "flex",
            alignItems: "center",
            padding: "0 10px",
            fontSize: `${sizes.lane}px`,
            color: cardSecondary,
          }}
        >
          No row has a loaded timeline position, so there is nothing to show here.
        </div>
      </div>
    );
  }

  const fractions = canZoom ? bandFractions(bandWindow, domain) : null;
  const bandStyle =
    fractions === null
      ? null
      : {
          left: `${fractions.left * 100}%`,
          width: `${(fractions.right - fractions.left) * 100}%`,
          minWidth: `${BAND_MIN_DRAWN_PX}px`,
          marginLeft: `min(0px, calc(${100 - fractions.left * 100}% - ${BAND_MIN_DRAWN_PX}px))`,
        };

  const msAt = (clientX: number, drag?: BandDrag): number | null => {
    const rect = boxRef.current?.getBoundingClientRect();
    if (!rect || rect.width <= 0) return null;
    const fraction = (clientX - rect.left) / rect.width;
    const ms = fractionToMs(fraction, domain);
    if (!drag || (fraction >= 0 && fraction <= 1)) return ms;
    // Outside the strip, bring the moving edge to the boundary even when the
    // minimum drawn width put the grab point outside the actual time window.
    const start = drag.part === "start" || (drag.part === "body" && fraction < 0);
    const edge = start ? drag.origin.startMs : drag.origin.endMs;
    return drag.grabMs + (ms - edge);
  };

  const onPointerDown = (event: PointerEvent<HTMLDivElement>) => {
    // Primary button only: a right-click opens the context menu and must not arm a drag.
    if (dragRef.current !== null || event.button !== 0 || !event.isPrimary || bandWindow === null) return;
    const ms = msAt(event.clientX);
    if (ms === null) return;
    // A press that is not on the band or a handle does nothing (no click-to-recenter, spec 8.11).
    const part = partOf(event.target) ?? (ms >= bandWindow.startMs && ms <= bandWindow.endMs ? "body" : null);
    if (part === null) return;
    event.preventDefault();
    event.currentTarget.setPointerCapture?.(event.pointerId);
    dragRef.current = {
      pointerId: event.pointerId,
      lastMs: ms,
      drag: { part, origin: bandWindow, grabMs: ms },
      restore: onWindowChange,
      pending: [],
    };
    event.currentTarget.focus({ preventScroll: true });
  };

  const updateGesture = (event: PointerEvent<HTMLDivElement>) => {
    const current = dragRef.current;
    if (current === null || current.pointerId !== event.pointerId) return;
    const release = event.type === "pointerup";
    const primary = release ? event.button === 0 : (event.buttons & 1) !== 0;
    if (release || !primary) dragRef.current = null;
    if (!primary) return;
    const ms = msAt(event.clientX, current.drag);
    if (ms === null || ms === current.lastMs) return;
    current.lastMs = ms;
    const next = dragBand(current.drag, ms, domain);
    const previous = current.pending[current.pending.length - 1] ?? bandWindow;
    if (!release && (next.startMs !== previous?.startMs || next.endMs !== previous?.endMs)) {
      current.pending.push(next);
    }
    onWindowChange(next);
  };

  const cancelGesture = (event: PointerEvent<HTMLDivElement>) => {
    if (dragRef.current?.pointerId === event.pointerId) dragRef.current = null;
  };

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.key === "Escape") {
      // Always spent here, so the workspace's Escape (which clears the time range) steps aside. A
      // drag in progress is cancelled, and the band goes back to where it was pressed.
      event.preventDefault();
      const current = dragRef.current;
      if (current !== null) {
        dragRef.current = null;
        current.restore(current.drag.origin);
      }
      return;
    }
    if (dragRef.current !== null || bandWindow === null) return;
    const result = reduceBandKey(bandWindow, domain, event.key, event.shiftKey);
    if (result.kind === "ignore") return;
    event.preventDefault();
    onWindowChange(result.kind === "reset" ? null : result.window);
  };

  const ticks = axisTicks(domain);
  const labels = tickLabels(ticks, timeZoneMode);
  const rowTop = (row: number) => BOX_PADDING_PX + row * (OVERVIEW_BAR_HEIGHT_PX + BAR_ROW_GAP_PX);
  const note = undrawnNote(undrawn);

  const spans = bars.length === 1 ? "Span of 1 row" : `Spans of ${bars.length.toLocaleString()} rows`;
  const sliderProps =
    !canZoom
      ? ({
          role: "img",
          tabIndex: -1,
          onKeyDown: onInactiveKeyDown,
          "aria-label": bandWindow === null
            ? `${spans}. The selected row has no loaded timeline position, so there is no zoom window.`
            : `${spans}. The lane plot shows the full range.`,
        } as const)
      : ({
          role: "slider",
          tabIndex: 0,
          onPointerDown,
          onPointerMove: updateGesture,
          onPointerUp: updateGesture,
          onPointerCancel: cancelGesture,
          onLostPointerCapture: cancelGesture,
          onKeyDown,
          "aria-label": "Zoom window of the lane plot",
          "aria-orientation": "horizontal",
          "aria-valuemin": domain.startMs,
          "aria-valuemax": domain.endMs,
          "aria-valuenow": bandWindow.startMs,
          "aria-valuetext": bandValueText(bandWindow, timeZoneMode, undefined, domain),
          "aria-keyshortcuts": "ArrowLeft ArrowRight Shift+ArrowLeft Shift+ArrowRight Home",
        } as const);

  return (
    <div ref={ref} data-testid="correlation-overview">
      {caption}
      <div
        ref={boxRef}
        data-testid="overview-box"
        className={styles.box}
        style={{ height: `${OVERVIEW_BOX_HEIGHT_PX}px`, touchAction: canZoom ? "none" : undefined }}
        {...sliderProps}
      >
        {bandStyle !== null && (
          <div
            aria-hidden="true"
            data-evtx-layer="wash"
            className={styles.wash}
            style={{
              ...bandStyle,
              backgroundColor: tokens.colorNeutralBackground1Selected,
              opacity: washOpacity,
            }}
          />
        )}
        <div aria-hidden="true" data-evtx-layer="bars" className={styles.bars}>
          {bars.map((bar) => {
            const color = visuals.strengthBars[bar.strength];
            return (
              <div
                key={bar.chainId}
                data-bar={bar.chainId}
                data-strength={bar.strength}
                data-selected={bar.selected}
                className={styles.bar}
                style={{
                  left: `${bar.left * 100}%`,
                  width: `${bar.width * 100}%`,
                  minWidth: `${BAR_MIN_DRAWN_PX}px`,
                  marginLeft: `min(0px, calc(${100 - bar.left * 100}% - ${BAR_MIN_DRAWN_PX}px))`,
                  top: `${rowTop(bar.row)}px`,
                  height: `${OVERVIEW_BAR_HEIGHT_PX}px`,
                  border: `1px solid ${color}`,
                  zIndex: 1,
                }}
              >
                <span
                  data-bar-fill=""
                  style={{
                    position: "absolute",
                    top: 0,
                    right: 0,
                    bottom: 0,
                    left: 0,
                    backgroundColor: color,
                    opacity: bar.selected ? 1 : OVERVIEW_UNSELECTED_FILL_OPACITY,
                  }}
                />
              </div>
            );
          })}
        </div>
        {bandStyle !== null && (
          <div aria-hidden="true" data-part="body" className={styles.handles} style={bandStyle}>
            {(["start", "end"] as const).map((side) => (
              <div
                key={side}
                data-part={side}
                className={styles.handle}
                style={side === "start" ? { left: `-${HANDLE_OUTSET_PX}px` } : { right: `-${HANDLE_OUTSET_PX}px` }}
              >
                <span
                  data-evtx-layer="edge"
                  data-evtx-edge={side}
                  style={{
                    position: "absolute",
                    ...(side === "start" ? { left: `${HANDLE_OUTSET_PX}px` } : { right: `${HANDLE_OUTSET_PX}px` }),
                    height: "100%",
                    pointerEvents: "none",
                    borderLeft: `${HANDLE_LINE_PX}px solid ${tokens.colorNeutralStrokeAccessible}`,
                  }}
                />
              </div>
            ))}
          </div>
        )}
      </div>
      <div
        data-testid="overview-axis"
        style={{ position: "relative", height: `${axisHeight}px`, marginTop: `${AXIS_GAP_PX}px` }}
      >
        <EvtxCorrelationTicks labels={labels} size={sizes.tick} color={cardSecondary} />
      </div>
      {note !== null && (
        <div data-testid="overview-undrawn" style={{ fontSize: `${sizes.label}px`, color: cardSecondary }}>
          {note}
        </div>
      )}
    </div>
  );
}
