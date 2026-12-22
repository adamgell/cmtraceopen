import {
  useLayoutEffect,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type PointerEvent as ReactPointerEvent,
} from "react";
import type { EvtxTimeRange } from "./evtx-filter";
import { rangeOnPlot, type EvtxHistogram, type RangeOnPlot } from "./evtx-histogram";
import {
  bucketIndexFromFraction,
  clampBrushState,
  draftSpan,
  initialBrushCursor,
  rangeAfterActivate,
  rangeOfSpan,
  reduceBrushKey,
  spanOfIndices,
  spanOfRange,
  spanToApply,
  type BrushKey,
  type BrushKeyState,
  type BucketSpan,
} from "./evtx-histogram-brush";
import { useEvtxStore } from "./evtx-store";

type PlotPointerEvent = ReactPointerEvent<HTMLDivElement>;
type PlotKeyEvent = ReactKeyboardEvent<HTMLDivElement>;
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
type PointerGesture =
  | { kind: "pending"; startX: number }
  | { kind: "select"; anchor: number; current: number }
  | ResizeDrag;
type Capture = { target: HTMLDivElement; id: number };

interface TimeBrushOptions<Plot> {
  source: Plot;
  axisOf: (plot: Plot) => EvtxHistogram;
  busy: boolean;
  resetKey?: string;
  resizeAppliedRange?: boolean;
  click?: { dragThresholdPx: number; select: (event: PlotPointerEvent, view: Plot) => void };
  onPointerHover: (event: PlotPointerEvent, bucket: number) => void;
  clearHover: () => void;
  onPlotKey?: (event: PlotKeyEvent, cursor: number) => void;
}

const BRUSH_KEYS: readonly string[] = ["ArrowLeft", "ArrowRight", "Home", "End"];
const RESIZE_EDGE_HIT_PX = 4;

type PointerPosition = { x: number; width: number };

function positionOnPlot(event: PlotPointerEvent): PointerPosition {
  const { left, width } = event.currentTarget.getBoundingClientRect();
  return { x: event.clientX - left, width };
}

function resizeEdgeAt(
  position: PointerPosition | null,
  range: RangeOnPlot | null,
): ResizeEdge | null {
  if (position === null || position.width <= 0 || range === null) return null;
  const { x, width } = position;
  const startDistance = range.clippedLeft ? Infinity : Math.abs(x - range.left * width);
  const endDistance = range.clippedRight ? Infinity : Math.abs(x - range.right * width);
  // Converting a fractional edge back to pixels can round a four-pixel hit outward.
  if (Math.min(startDistance, endDistance) > RESIZE_EDGE_HIT_PX + Number.EPSILON * width) return null;
  return startDistance <= endDistance ? "start" : "end";
}

function resizeAt(drag: ResizeDrag, event: PlotPointerEvent, axis: EvtxHistogram): EvtxTimeRange | null {
  const { width } = event.currentTarget.getBoundingClientRect();
  if (width <= 0 || event.clientX === drag.pressX) return null;
  // Keep the press offset within the handle and snap to an edge of the frozen grid.
  const count = axis.buckets.length;
  const offset = (event.clientX - drag.pressX) / width;
  const requested = Math.round((drag.edgeFraction + offset) * count);
  if (drag.edge === "start") {
    const startMs = axis.edges[Math.max(0, Math.min(drag.limit, requested))];
    return startMs === drag.original.startMs ? null : { ...drag.original, startMs };
  }
  const endMs = axis.edges[Math.min(count, Math.max(drag.limit, requested))];
  return endMs === drag.original.endMs ? null : { ...drag.original, endMs };
}

/** Owns the time-range gesture and holds the whole rendered plot while its grid is in use. */
export function useTimeBrush<Plot>({
  source, axisOf, busy, resetKey, resizeAppliedRange, click, onPointerHover, clearHover, onPlotKey,
}: TimeBrushOptions<Plot>) {
  const timeRange = useEvtxStore((s) => s.timeRange);
  const brushRevision = useEvtxStore((s) => s.brushRevision);
  const setTimeRange = useEvtxStore((s) => s.setTimeRange);
  const [focused, setFocused] = useState(false);
  const [keyboardMode, setKeyboardMode] = useState(false);
  const [keys, setKeys] = useState<BrushKeyState | null>(null);
  const [pointer, setPointer] = useState<PointerGesture | null>(null);
  const [frozen, setFrozen] = useState<Plot | null>(null);
  const [hoverPosition, setHoverPosition] = useState<PointerPosition | null>(null);
  const pressRef = useRef(false);
  const captureRef = useRef<Capture | null>(null);
  const ready = !busy && axisOf(source).domain !== null;
  const [previous, setPrevious] = useState({ ready, resetKey });

  if (ready !== previous.ready || resetKey !== previous.resetKey) {
    setPrevious({ ready, resetKey });
    if (!ready || resetKey !== previous.resetKey) {
      setKeys(null);
      setPointer(null);
      setFrozen(null);
      setHoverPosition(null);
    }
  }

  const view = frozen ?? source;
  const axis = axisOf(view);
  const count = axis.buckets.length;
  const appliedSpan = ready && timeRange !== null ? spanOfRange(axis, timeRange) : null;
  const appliedOnPlot = ready && timeRange !== null ? rangeOnPlot(axis, timeRange) : null;
  const key = keys === null ? null : clampBrushState(keys, count);
  const cursor = key?.cursor ?? initialBrushCursor(count, appliedSpan);
  const dragging = pointer !== null && pointer.kind !== "pending";
  const resizing = pointer?.kind === "resize";
  const draft = pointer?.kind === "select"
    ? spanOfIndices(pointer.anchor, pointer.current)
    : key === null ? null : draftSpan(key);
  const draftRange = pointer?.kind === "resize"
    ? pointer.original === timeRange ? pointer.draft : null
    : draft === null ? null : rangeOfSpan(axis, draft);
  const draftOnPlot = ready && draftRange !== null ? rangeOnPlot(axis, draftRange) : null;
  const resizableRange = draftOnPlot === null ? appliedOnPlot : null;

  const hasPress = pointer !== null;
  useLayoutEffect(() => {
    if (!hasPress && captureRef.current !== null) {
      pressRef.current = false;
      releaseCapture(captureRef);
    }
  }, [hasPress]);

  const indexAt = (event: PlotPointerEvent, clientX = event.clientX): number => {
    const { left, width } = event.currentTarget.getBoundingClientRect();
    return width <= 0 ? 0 : bucketIndexFromFraction((clientX - left) / width, count);
  };

  const finishPointer = (keepKeyboardDraft = false) => {
    pressRef.current = false;
    releaseCapture(captureRef);
    setPointer(null);
    if (!keepKeyboardDraft) setFrozen(null);
  };

  const commit = (span: BucketSpan) => setTimeRange(rangeAfterActivate(axis, timeRange, span));

  const onPointerDown = (event: PlotPointerEvent) => {
    if (captureRef.current !== null) return;
    // A disabled slider still has a tab stop. Any press makes its resulting focus pointer focus.
    setKeyboardMode(false);
    pressRef.current = true;
    if (!ready || event.button !== 0 || !event.isPrimary) return;
    event.preventDefault();
    const target = event.currentTarget;
    target.setPointerCapture?.(event.pointerId);
    captureRef.current = { target, id: event.pointerId };
    setFrozen(view);
    const index = indexAt(event);
    const position = resizeAppliedRange ? positionOnPlot(event) : null;
    setHoverPosition(position);
    const edge = resizeEdgeAt(position, resizableRange);
    if (edge !== null && appliedOnPlot !== null && appliedSpan !== null && timeRange !== null) {
      setPointer({
        kind: "resize",
        edge,
        pressX: event.clientX,
        edgeFraction: edge === "start" ? appliedOnPlot.left : appliedOnPlot.right,
        limit: edge === "start"
          ? appliedOnPlot.clippedRight ? count : appliedSpan.last
          : appliedOnPlot.clippedLeft ? 0 : appliedSpan.first + 1,
        original: timeRange,
        draft: null,
        moved: false,
      });
    } else if (click) {
      setPointer({ kind: "pending", startX: event.clientX });
    } else {
      setPointer({ kind: "select", anchor: index, current: index });
    }
    if (!click) setKeys({ cursor: index, anchor: null });
    target.focus({ preventScroll: true });
  };

  const startsBrush = (event: PlotPointerEvent, startX: number) =>
    click !== undefined && Math.abs(event.clientX - startX) >= click.dragThresholdPx;

  const onPointerMove = (event: PlotPointerEvent) => {
    if (!ready || (captureRef.current !== null && captureRef.current.id !== event.pointerId)) return;
    const index = indexAt(event);
    if (pointer === null || !click) onPointerHover(event, index);
    if (resizeAppliedRange) setHoverPosition(positionOnPlot(event));
    // Capture can be lost just before this event, while React still shows the previous draft.
    if (pointer === null || captureRef.current === null) return;
    // A release outside the page may only be observable as a move with no buttons down.
    if (event.buttons === 0) {
      finishPointer(key?.anchor != null);
      return;
    }
    if (pointer.kind === "pending") {
      if (!startsBrush(event, pointer.startX)) return;
      const anchor = indexAt(event, pointer.startX);
      clearHover();
      setPointer({ kind: "select", anchor, current: index });
      setKeys({ cursor: index, anchor: null });
    } else if (pointer.kind === "resize") {
      setPointer({
        ...pointer,
        draft: resizeAt(pointer, event, axis),
        moved: pointer.moved || event.clientX !== pointer.pressX,
      });
    } else if (index !== pointer.current) {
      setPointer({ ...pointer, current: index });
    }
  };

  const onPointerUp = (event: PlotPointerEvent) => {
    if (captureRef.current === null) pressRef.current = false;
    if (captureRef.current?.id !== event.pointerId || pointer === null) return;
    const releaseBrush = pointer.kind === "pending" && startsBrush(event, pointer.startX);
    finishPointer(!releaseBrush && key?.anchor != null);
    const current = useEvtxStore.getState();
    if (!ready || current.isLoading || current.brushRevision !== brushRevision) return;
    if (pointer.kind === "resize" && pointer.original !== current.timeRange) return;
    if (pointer.kind === "pending" && !releaseBrush) {
      click?.select(event, view);
      return;
    }
    if (resizeAppliedRange) setHoverPosition(positionOnPlot(event));
    const index = indexAt(event);
    setKeys({ cursor: index, anchor: null });
    if (pointer.kind === "pending") {
      clearHover();
      commit(spanOfIndices(indexAt(event, pointer.startX), index));
    } else if (pointer.kind === "select") {
      commit(spanOfIndices(pointer.anchor, index));
    } else if (!pointer.moved && event.clientX === pointer.pressX) {
      commit(spanOfIndices(index, index));
    } else {
      const range = resizeAt(pointer, event, axis);
      if (range !== null) setTimeRange(range);
    }
  };

  const onPointerCancel = (event: PlotPointerEvent) => {
    if (captureRef.current === null) pressRef.current = false;
    if (captureRef.current?.id === event.pointerId) finishPointer(key?.anchor != null);
  };

  const onKeyDown = (event: PlotKeyEvent) => {
    if (!ready || event.ctrlKey || event.metaKey || event.altKey) return;
    setKeyboardMode(true);
    if (event.key === "Escape") {
      // Spend Escape on an owned press or keyboard draft. Otherwise the workspace can clear the applied range.
      if (hasPress || key?.anchor != null) {
        event.preventDefault();
        setKeys(key === null ? null : { cursor: key.cursor, anchor: null });
      }
      finishPointer();
      return;
    }
    if (dragging) return;
    const state = key ?? { cursor, anchor: null };
    if (event.key === "Enter") {
      event.preventDefault();
      finishPointer();
      const current = useEvtxStore.getState();
      if (current.isLoading || current.brushRevision !== brushRevision) return;
      setKeys({ cursor: state.cursor, anchor: null });
      commit(spanToApply(state));
    } else if (BRUSH_KEYS.includes(event.key)) {
      event.preventDefault();
      const next = reduceBrushKey(state, event.key as BrushKey, event.shiftKey, count, appliedSpan);
      setKeys(next);
      if (next.anchor !== null && state.anchor === null) setFrozen(view);
      if (next.anchor === null && pointer === null) setFrozen(null);
    } else {
      onPlotKey?.(event, cursor);
    }
  };

  return {
    timeRange, view, count, ready, cursor, focused, keyboardMode, dragging, resizing,
    showResizeCursor: resizing || (!dragging && resizeEdgeAt(hoverPosition, resizableRange) !== null),
    appliedOnPlot, draftRange, draftOnPlot,
    // A draft replaces the applied wash so the two do not add together.
    shownRange: draftOnPlot ?? appliedOnPlot,
    plotHandlers: {
      onPointerDown,
      onPointerMove,
      onPointerUp,
      onPointerCancel,
      onLostPointerCapture: onPointerCancel,
      onPointerLeave(event: PlotPointerEvent) {
        if (captureRef.current !== null && captureRef.current.id !== event.pointerId) return;
        pressRef.current = false;
        clearHover();
        setHoverPosition(null);
      },
      onKeyDown,
      onFocus() {
        setFocused(true);
        if (!pressRef.current) setKeyboardMode(true);
      },
      onBlur() {
        pressRef.current = false;
        setFocused(false);
        setKeyboardMode(false);
        setKeys(null);
        if (!hasPress) setFrozen(null);
      },
    },
  };
}

function releaseCapture(capture: { current: Capture | null }) {
  const owner = capture.current;
  if (owner === null) return;
  // Clear ownership before release so the resulting lostpointercapture cannot end another gesture.
  capture.current = null;
  if (owner.target.hasPointerCapture?.(owner.id)) owner.target.releasePointerCapture(owner.id);
}
