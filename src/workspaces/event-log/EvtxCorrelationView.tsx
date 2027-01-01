/**
 * The Correlation view (spec 8.11): the chains the engine's edges form, strongest first, with the
 * selected chain's lane plot, why it is (or is not) a link, and its entries in time order.
 *
 * The view is lazy and not kept alive, and it owns no correlation data. Everything it draws comes
 * from ONE snapshot of the shared data (`useEvtxCorrelationData`): the model, its items, origins,
 * coverage gaps, unplaced evidence and scan are all read from the same object, because they were
 * stored together by the run that built the model. The selected chain lives in a transient store so
 * it survives a switch to another view and can be set from outside ("Open in Correlation view").
 *
 * Evidence first (soul.md): a missing link is a coverage state, never "no link"; an unknown count is
 * never 0; a chain built from fewer events than were loaded says so; an entry with no loaded
 * position is called "not placed" only when the session proves it.
 */
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { Button, makeStyles, tokens } from "@fluentui/react-components";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { ExportPrivacyDialog } from "../../components/dialogs/ExportPrivacyDialog";
import { Copy16Regular, Filter16Regular } from "@fluentui/react-icons";
import { LOG_MONOSPACE_FONT_FAMILY, LOG_UI_FONT_FAMILY } from "../../lib/log-accessibility";
import { useLogStore } from "../../stores/log-store";
import { useUiStore } from "../../stores/ui-store";
import {
  CorrelationLegend,
  EvtxCorrelationLanes,
  correlationSizes,
  type CorrelationSizes,
} from "./EvtxCorrelationLanes";
import { EvtxCorrelationOverview } from "./EvtxCorrelationOverview";
import {
  STRENGTH_LABELS,
  chainCopyText,
  chainGapNotice,
  coverageGapNotice,
  edgeErrorNotice,
  edgeInputNotice,
  keyKindLabel,
  plotOmissionNotice,
  scanNotice,
  scopeDisclosure,
  unresolvedNotice,
  whyHeading,
  whyStatement,
} from "./evtx-correlation-copy";
import { chainKeyEvidence, LINK_DISPUTE_NOTICE, resolveOmittedChain, type CorrelationChain, type CorrelationChainStrength } from "./evtx-correlation-chains";
import { archivedIdentityMatches, resolveOriginRecords, soleRecordForOrigin } from "./evtx-origin-record";
import { chainListNotice, loadedOriginIndex, showChainInTable } from "./evtx-correlation-actions";
import { withSelectedChain } from "./evtx-correlation-selection";
import { zoomWindowFor, type ZoomState } from "./evtx-correlation-overview";
import { useEvtxCorrelationStore } from "./evtx-correlation-store";
import {
  CORRELATION_SEQUENCE_INITIAL,
  buildChainPlot,
  chainAccessibleName,
  chainSequence,
  chainTitle,
  defaultLaneWindow,
  entriesText,
  formatDelta,
  isPartialChain,
  keyHeader,
  memberLinkSummary,
  reconcileSelection,
  spanText,
  whyRows,
  type ChainPlot,
  type PlotMarker,
  type TimeWindow,
} from "./evtx-correlation-view-model";
import { useEvtxCorrelationData, type EvtxCorrelationData } from "./useEvtxCorrelation";
import { archiveRecordForEvidence } from "./evtx-insights-data";
import type { EvtxRecord } from "./types";
import type { LogEntry } from "../../types/log";
import { EvtxUnplacedList } from "./EvtxUnplacedList";
import { describeUnplaced, notPlacedCaption, notPlacedLabel, type UnplacedView } from "./evtx-unplaced";
import { useRailTextColors } from "./evtx-rail-text";
import { selectRecordAndShowDetails } from "./evtx-select-record";
import { useEvtxStore } from "./evtx-store";
import { formatEventTime, submittedEventTime, timeZoneLabel } from "./evtx-time";
import { useEvtxVisualTokens, type EvtxVisualTokens } from "./evtx-visual-tokens";
import { useThrottledValue } from "./evtx-throttle";
import { timelineOriginId, type TimelineItem } from "./unified-timeline";

/** Spec 10: a polite announcement at most once every 5 s. */
export const CORRELATION_ANNOUNCE_MS = 5_000;
const LIST_WIDTH_PX = 250;
const NO_ANALYSIS_TEXT = "No event analysis is available. Load events to see correlation.";
const READING_EDGES_TEXT = "Reading correlation edges...";
const SELECTION_LOST_TEXT = "Could not keep the previous selection";
const SELECTION_FALLBACK_TEXT = `${SELECTION_LOST_TEXT}. Another row was selected automatically`;

type SelectionLoss = {
  analysisKey: string | undefined;
  speech: "pending" | "published" | "done";
} & ({ kind: "unplaced" } | { kind: "chain"; lostId: string; replacementId: string | null });

/** A reply to something the operator did, or the failure of it (a failure is announced as an alert). */
interface ActionMessage {
  kind: "reply" | "failure";
  text: string;
  repeat?: string;
  chainCopy?: true;
}
/** Sequence and copied text share the same message preview limit. */
const MESSAGE_HEAD_CHARS = 140;
const NO_NEARBY: readonly TimelineItem[] = [];

export interface EvtxCorrelationViewProps {
  /**
   * Context entries drawn as "Not linked" markers on the plot (decision A on issue 838). There is no
   * producer yet, so the workspace passes none; the seam exists so that what a marker may say
   * ("Not linked" or "No loaded link") is wired and tested through the view, not only in the plot.
   */
  nearby?: readonly TimelineItem[];
  messageSource?: { key: string; records: readonly EvtxRecord[]; entries: readonly LogEntry[] };
}

const useStyles = makeStyles({
  visuallyHidden: {
    position: "absolute",
    width: "1px",
    height: "1px",
    overflow: "hidden",
    clipPath: "inset(50%)",
    whiteSpace: "nowrap",
  },
  option: {
    cursor: "pointer",
    ":hover": { filter: "brightness(0.97)" },
  },
});

function archiveRecordForMarker(marker: PlotMarker, item: TimelineItem, data: EvtxCorrelationData): EvtxRecord | null {
  const { origin, logInput } = item;
  if (marker.kind !== "log" || origin.kind !== "log" || logInput?.kind !== "record" ||
      data.stage !== "ready" || data.builtFor === null || data.error !== null ||
      data.origins?.get(marker.id) !== origin || data.duplicateOriginIds?.has(marker.id) ||
      !Number.isSafeInteger(marker.timestampMs) || item.timestampMs !== marker.timestampMs) return null;

  const record = archiveRecordForEvidence(
    { archiveRecordIndex: logInput.ordinal, entryId: origin.recordId, lineNumber: origin.line },
    data.inputRecords, data.currentDisputedOrdinals,
  );
  if (!record || record.timestampEpoch !== marker.timestampMs || !archivedIdentityMatches(origin, record) ||
      data.inputRecords.some((row, index) => row === record && index !== logInput.ordinal)) return null;

  // Grid IDs can be reassigned. Only the submitted object may own this ID at click time.
  const { records, isLoading } = useEvtxStore.getState();
  if (isLoading) return null;
  const matches = records.filter((row) => row.id === record.id);
  return matches.length === 1 && matches[0] === record ? record : null;
}

interface Palette {
  sizes: CorrelationSizes;
  visuals: EvtxVisualTokens;
  /** On the list's surface (Background2). */
  listPrimary: string;
  listSecondary: string;
  /** On the detail's surface (Background1). */
  caption: string;
}

function StrengthBadge({
  strength,
  selected,
  palette,
}: {
  strength: CorrelationChainStrength;
  selected: boolean;
  palette: Palette;
}) {
  const badge = palette.visuals.strengths[strength];
  // On a selected row the Exact badge's own fill IS the selection fill (1.00:1), so it is drawn on
  // the surface color with its border and its text; the other badges already differ from it.
  const background = selected && strength === "exact" ? tokens.colorNeutralBackground1 : badge.background;
  const Icon = badge.Icon;
  return (
    <span
      data-strength-badge={strength}
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: "3px",
        padding: "1px 6px",
        borderRadius: "8px",
        fontSize: `${palette.sizes.label}px`,
        fontWeight: 700,
        lineHeight: 1.3,
        backgroundColor: background,
        color: badge.foreground,
        border: `1px ${badge.borderStyle} ${badge.border}`,
        whiteSpace: "nowrap",
      }}
    >
      {Icon !== undefined && <Icon aria-hidden="true" style={{ width: "12px", height: "12px" }} />}
      {STRENGTH_LABELS[strength]}
    </span>
  );
}

function ChainRow({
  chain,
  id,
  selected,
  timeZoneMode,
  palette,
  onSelect,
}: {
  chain: CorrelationChain;
  id: string;
  selected: boolean;
  timeZoneMode: "local" | "utc";
  palette: Palette;
  onSelect: (chainId: string) => void;
}) {
  const styles = useStyles();
  const { sizes, visuals } = palette;
  const primary = selected ? visuals.selection.foreground : palette.listPrimary;
  const secondary = selected ? visuals.selection.foreground : palette.listSecondary;
  const span = spanText(chain.startMs, chain.endMs, timeZoneMode);
  const partial = isPartialChain(chain);
  return (
    <div
      role="option"
      id={id}
      // Named from the title, or from the id when there is none, so two untitled rows (the
      // counts-only stage, or members whose items were not read) are still told apart.
      aria-label={`${STRENGTH_LABELS[chain.strength]}, ${chainAccessibleName(chain)}, ${entriesText(chain.memberCount)}${partial ? ", partial" : ""}`}
      aria-selected={selected}
      data-chain-id={chain.id}
      className={styles.option}
      onClick={() => onSelect(chain.id)}
      style={{
        display: "grid",
        gap: "3px",
        padding: "8px 12px",
        borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
        backgroundColor: selected ? visuals.selection.background : "transparent",
        boxShadow: selected ? `inset 3px 0 0 ${visuals.selection.border}` : undefined,
        color: primary,
        fontFamily: LOG_UI_FONT_FAMILY,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px" }}>
        <StrengthBadge strength={chain.strength} selected={selected} palette={palette} />
        <span
          style={{
            fontSize: `${sizes.label}px`,
            fontFamily: tokens.fontFamilyNumeric,
            color: secondary,
            whiteSpace: "nowrap",
          }}
        >
          {entriesText(chain.memberCount)}
          {partial ? " (partial)" : ""}
        </span>
      </div>
      <div
        style={{
          fontSize: `${Math.max(10, sizes.f - 1)}px`,
          fontWeight: 600,
          overflow: "hidden",
          textOverflow: "ellipsis",
          whiteSpace: "nowrap",
        }}
        title={chainTitle(chain)}
      >
        {chainTitle(chain)}
      </div>
      <div
        style={{
          fontSize: `${sizes.label}px`,
          fontFamily: tokens.fontFamilyNumeric,
          fontVariantNumeric: "tabular-nums",
          color: secondary,
        }}
      >
        {span ?? "No loaded timeline position"}
      </div>
    </div>
  );
}

function NotPlacedRow({
  id,
  view,
  selected,
  palette,
  onSelect,
}: {
  id: string;
  view: UnplacedView;
  selected: boolean;
  palette: Palette;
  onSelect: () => void;
}) {
  const styles = useStyles();
  const { sizes, visuals } = palette;
  return (
    <div
      role="option"
      id={id}
      aria-label={`${notPlacedLabel(view)}. ${notPlacedCaption(view)}`}
      aria-selected={selected}
      data-unplaced-option=""
      className={styles.option}
      onClick={onSelect}
      style={{
        display: "grid",
        gap: "3px",
        padding: "8px 12px",
        borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
        backgroundColor: selected ? visuals.selection.background : "transparent",
        boxShadow: selected ? `inset 3px 0 0 ${visuals.selection.border}` : undefined,
        color: selected ? visuals.selection.foreground : palette.listPrimary,
        fontFamily: LOG_UI_FONT_FAMILY,
      }}
    >
      <div style={{ fontSize: `${Math.max(10, sizes.f - 1)}px`, fontWeight: 600 }}>{notPlacedLabel(view)}</div>
      <div style={{ fontSize: `${sizes.label}px`, color: selected ? visuals.selection.foreground : palette.listSecondary }}>
        {notPlacedCaption(view)}
      </div>
    </div>
  );
}

function CardHeading({ children, palette }: { children: string; palette: Palette }) {
  return (
    <h3
      style={{
        margin: 0,
        fontSize: `${Math.max(10, palette.sizes.f - 1)}px`,
        fontWeight: 600,
        color: tokens.colorNeutralForeground1,
        fontFamily: LOG_UI_FONT_FAMILY,
      }}
    >
      {children}
    </h3>
  );
}

/**
 * The detail column scrolls, and its rows are `max-content`, not `auto`. The lane plot is a scroll
 * container (a `maxHeight` and `overflowY: auto`), and a scroll container's automatic minimum size
 * is 0: as an `auto` row it is squeezed to a sliver when the column is taller than the window,
 * instead of the column scrolling. Whatever sits above or inside the column can make it taller (a
 * long Sequence, a large log font, a short window, the histogram above the views). A `max-content`
 * row is as tall as the item's own content up to the item's cap, so the plot keeps its height and
 * the column scrolls. When the column fits, `max-content` and `auto` rows measure the same
 * (`alignContent: start` stretches neither), so nothing else moves. A min-height on the plot
 * could not say "its content height, up to the cap" in CSS; this does, for every row at once.
 */
const DETAIL_COLUMN_STYLE = {
  flex: 1,
  minWidth: 0,
  overflowY: "auto",
  padding: "10px 14px",
  display: "grid",
  gridAutoRows: "max-content",
  gap: "10px",
  alignContent: "start",
} as const;

const cardStyle = {
  flex: "1 1 300px",
  minWidth: 0,
  border: `1px solid ${tokens.colorNeutralStroke2}`,
  borderRadius: "6px",
  padding: "10px 12px",
  display: "grid",
  gap: "8px",
  alignContent: "start",
  backgroundColor: tokens.colorNeutralBackground1,
} as const;

function head(text: string): string {
  const oneLine = text.replace(/\s+/g, " ").trim();
  if (oneLine.length <= MESSAGE_HEAD_CHARS) return oneLine;
  let count = 0;
  let prefixEnd = 0;
  for (const point of oneLine) {
    count += 1;
    if (count > MESSAGE_HEAD_CHARS) return `${oneLine.slice(0, prefixEnd)}…`;
    if (count < MESSAGE_HEAD_CHARS) prefixEnd += point.length;
  }
  return oneLine;
}

/** The phrase a marker's accessible name carries about how it is linked. */
function linkPhrase(chain: CorrelationChain, id: string, summary: ReturnType<typeof memberLinkSummary>): string {
  const partners = summary.get(id);
  const kinds = partners?.kinds.map(keyKindLabel) ?? [];
  const by = kinds.length === 0 ? "" : ` by ${kinds.join(", ")}`;
  if (partners !== undefined && partners.exact > 0 && partners.candidate > 0) {
    return `linked${by} (exact and candidate)`;
  }
  if (partners !== undefined && partners.exact > 0) return `linked${by} (exact)`;
  if (partners !== undefined && partners.candidate > 0) return `linked${by} (candidate)`;
  return chain.strength === "ambiguous"
    ? "part of an ambiguous group, no single link established"
    : chain.strength === "coverageBlocked"
      ? "link blocked by a coverage gap"
      : "no connector drawn";
}

function lanePlotLabel(chain: CorrelationChain, plot: ChainPlot, listed: number): string {
  const drawn = plot.members.length;
  const total = entriesText(chain.memberCount);
  const plotted = drawn === chain.memberCount ? total : `${drawn.toLocaleString()} of ${total} plotted`;
  const sources = plot.lanes.filter((lane) => lane.markers.some((marker) => marker.role === "member")).length;
  const across = sources === 0 ? "" : ` across ${sources.toLocaleString()} ${sources === 1 ? "source" : "sources"}`;
  const summary = `Lane plot for ${chainAccessibleName(chain)}: ${plotted}${across}.`;
  if (drawn === chain.memberCount && listed === drawn) return `${summary} Sequence lists the same entries in order.`;
  const positioned = drawn + plot.omittedMarkers;
  const rows = listed < positioned ? `the first ${listed.toLocaleString()} of ${entriesText(positioned)}` : entriesText(listed);
  return `${summary} Sequence lists ${rows}.`;
}

function sameList<T>(a: readonly T[], b: readonly T[], equal: (a: T, b: T) => boolean = Object.is) {
  return a === b || (a.length === b.length && a.every((value, i) => {
    const other = b[i];
    return other !== undefined && equal(value, other);
  }));
}

type ChainEdge = CorrelationChain["edges"][number];
const sameKey = (a: ChainEdge["keys"][number], b: ChainEdge["keys"][number]) =>
  a.kind === b.kind && a.value === b.value;
const sameRow = (a: ChainEdge["evidence"][number], b: ChainEdge["evidence"][number]) =>
  a.originId === b.originId && a.field === b.field && a.value === b.value;

// Counts have no placed items. Both reductions retain the same ordered edge evidence.
function sameCopyEvidence(a: CorrelationChain, b: CorrelationChain) {
  return a.strength === b.strength && a.memberCount === b.memberCount &&
    a.rejectedEvidence === b.rejectedEvidence &&
    sameList(a.coverageGaps, b.coverageGaps, (x, y) => x.source === y.source && x.reason === y.reason) &&
    sameList(a.edges, b.edges, (x, y) =>
      x.left === y.left && x.right === y.right && x.strength === y.strength &&
      sameList(x.candidateIds, y.candidateIds) && sameList(x.keys, y.keys, sameKey) &&
      sameList(x.supportedKeys ?? x.keys, y.supportedKeys ?? y.keys, sameKey) &&
      sameList(x.evidence, y.evidence, sameRow) &&
      sameList(x.observations ?? [], y.observations ?? [], (p, q) =>
        sameKey(p.key, q.key) && sameList(p.rows, q.rows, sameRow)));
}

function revealChainRow(list: HTMLDivElement | null, index: number): void {
  const row = list?.children[index];
  if (!list || !row) return;
  const { clientTop, clientHeight } = list;
  if (clientHeight === 0) return;

  const viewportTop = list.getBoundingClientRect().top + clientTop;
  const bounds = row.getBoundingClientRect();
  const topDelta = bounds.top - viewportTop;
  const bottomDelta = bounds.bottom - (viewportTop + clientHeight);
  // Move to the nearest edge only when both deltas point the same way.
  if (topDelta < 0 && bottomDelta < 0) {
    list.scrollTop += Math.max(topDelta, bottomDelta);
  } else if (topDelta > 0 && bottomDelta > 0) {
    list.scrollTop += Math.min(topDelta, bottomDelta);
  }
}

export default function EvtxCorrelationView({ nearby = NO_NEARBY, messageSource }: EvtxCorrelationViewProps = {}) {
  const styles = useStyles();
  const sourceData = useEvtxCorrelationData();
  const uid = useId();
  const logListFontSize = useUiStore((s) => s.logListFontSize);
  const sizes = useMemo(() => correlationSizes(logListFontSize), [logListFontSize]);
  const visuals = useEvtxVisualTokens();
  const railText = useRailTextColors();
  const timeZoneMode = useEvtxStore((s) => s.timeZoneMode);
  const selectedChainId = useEvtxCorrelationStore((s) => s.selectedChainId);
  const selectionSource = useEvtxCorrelationStore((s) => s.selectionSource);
  const data = useMemo(() => selectedChainId !== null
    ? withSelectedChain(sourceData, { chainId: selectedChainId }) : sourceData,
  [sourceData, selectedChainId]);
  const selectChain = useEvtxCorrelationStore((s) => s.selectChain);
  const listRef = useRef<HTMLDivElement>(null);
  const focusList = useCallback(() => listRef.current?.focus(), []);
  const viewRef = useRef<HTMLDivElement>(null);
  const retryRef = useRef<HTMLButtonElement>(null);
  const emptyResultRef = useRef<HTMLDivElement>(null);
  const firstNewWhy = useRef<HTMLTableRowElement>(null);
  const firstNewSequence = useRef<HTMLLIElement>(null);
  const detachedTarget = useRef<HTMLElement | null>(null);
  const focusedPortal = useRef<HTMLElement | null>(null);
  const unplacedOpen = useEvtxCorrelationStore((s) => s.unplacedOpen);
  const bindPane = useCallback((pane: HTMLElement | null, ownsCopy = false) => {
    if (!pane) return;
    return () => {
      const doc = pane.ownerDocument;
      const active = doc.activeElement;
      if (active instanceof HTMLElement && doc.hasFocus() &&
        (pane.contains(active) || (ownsCopy && active === focusedPortal.current))) {
        detachedTarget.current = active;
      }
    };
  }, []);
  const bindCopyPane = useCallback((pane: HTMLElement | null) => bindPane(pane, true), [bindPane]);
  // React clears each ref before the focused element leaves the document.
  const { bindList, bindRetry, bindEmpty, bindWhy, bindSequence } = useMemo(() => {
    const bind = <T extends HTMLElement,>(ref: { current: T | null }) => (node: T | null) => {
      const previous = ref.current;
      if (!node && previous && previous.ownerDocument.activeElement === previous && previous.ownerDocument.hasFocus()) {
        detachedTarget.current = previous;
      }
      ref.current = node;
    };
    return {
      bindList: bind(listRef),
      bindRetry: bind(retryRef),
      bindEmpty: bind(emptyResultRef),
      bindWhy: bind(firstNewWhy),
      bindSequence: bind(firstNewSequence),
    };
  }, []);
  const initialRetryOwner = useRef<typeof data | null>(null);
  const palette = useMemo<Palette>(
    () => ({
      sizes,
      visuals,
      listPrimary: railText.primary,
      listSecondary: railText.secondary,
      caption: railText.cardSecondary,
    }),
    [sizes, visuals, railText],
  );

  // One snapshot: all of these were stored together with the model.
  const { model, itemsById, origins, gaps, scan, unplaced, edges, hasItems } = data;
  useLayoutEffect(() => {
    const previous = detachedTarget.current;
    detachedTarget.current = null;
    const view = viewRef.current;
    if (!view || data.stage === "unavailable") {
      initialRetryOwner.current = null;
      return;
    }
    const doc = view.ownerDocument;
    // The copy trigger can disappear before the dialog's layout effect dismisses its portal.
    const detached = previous && (
      (!previous.isConnected && doc.activeElement === doc.body) ||
      (previous === focusedPortal.current && doc.activeElement === previous && doc.hasFocus())
    );
    if (!detached) {
      if (initialRetryOwner.current === null || initialRetryOwner.current === data) return;
      if (doc.activeElement !== view || !doc.hasFocus()) {
        initialRetryOwner.current = null;
        return;
      }
    }
    const target = model === null ? retryRef.current : listRef.current ?? emptyResultRef.current;
    if (target) {
      initialRetryOwner.current = null;
      target.focus();
    } else if (detached && data.stage === "pending") {
      view.focus({ preventScroll: true });
      initialRetryOwner.current = doc.activeElement === view ? data : null;
    }
  }, [data, model, unplacedOpen, selectedChainId]);
  const reconciled = useMemo(
    () => reconcileSelection(model?.chains ?? [], selectedChainId),
    [model, selectedChainId],
  );
  const showUnplaced = useEvtxCorrelationStore((s) => s.showUnplaced);
  const unplacedView = useMemo(() => describeUnplaced(data.unplacedList), [data.unplacedList]);
  const unplacedPresent = model !== null && unplacedView.present;
  const showPane = unplacedOpen && unplacedPresent;
  // Missing timestamps can temporarily push the saved chain below the row cap.
  const rankingIncomplete = (model?.omittedCount ?? 0) > 0 && (!hasItems || scan.state === "incomplete");
  const selectionPending = data.updating || model?.edgeInputComplete === false || rankingIncomplete;
  const awaitingSelection = reconciled.lost && selectionPending;
  const selectedChain = useMemo(
    () => awaitingSelection ? null : model?.chains.find((row) => row.id === reconciled.selectedId) ?? null,
    [awaitingSelection, model, reconciled.selectedId],
  );
  const chain = showPane ? null : selectedChain;
  // Revisions can change the counts before publication. A different analysis cannot inherit a loss.
  const analysisKey = data.builtFor?.slice(0, data.builtFor.lastIndexOf(":"));
  const [loss, setLoss] = useState<SelectionLoss | null>(null);
  const automaticSelection = selectionSource === "automatic" && !unplacedOpen;
  const lostId = loss?.kind === "chain" ? loss.lostId : null;
  const originalAvailable = useMemo(() => lostId !== null &&
    withSelectedChain(sourceData, { chainId: lostId }).model?.chains.some(row => row.id === lostId),
  [sourceData, lostId]);
  const lossApplies = automaticSelection && loss !== null && model !== null && loss.analysisKey === analysisKey &&
    (loss.kind === "unplaced" ? !unplacedPresent :
      selectedChainId === loss.replacementId && !originalAvailable);
  const selectionNotice = lossApplies && !selectionPending && loss.kind === "chain" &&
    (chain?.id ?? null) === loss.replacementId
    ? chain === null ? SELECTION_LOST_TEXT : SELECTION_FALLBACK_TEXT
    : null;
  useEffect(() => {
    const current = useEvtxCorrelationStore.getState();
    if (current.selectedChainId !== selectedChainId || current.unplacedOpen !== unplacedOpen ||
        current.selectionSource !== selectionSource) return;
    if (model === null || data.updating || showPane) return;
    if (awaitingSelection && (!unplacedOpen || unplacedView.total !== 0)) return;
    if (unplacedOpen) {
      setLoss({ kind: "unplaced", analysisKey, speech: "pending" });
    } else if (reconciled.selectedId === selectedChainId) {
      return;
    } else if (selectedChainId !== null) {
      const pendingPaneLoss = lossApplies && loss.kind === "unplaced" && loss.speech === "pending" && unplacedView.total === 0;
      if (!pendingPaneLoss) {
        setLoss({ kind: "chain", analysisKey, speech: "pending", lostId: selectedChainId, replacementId: reconciled.selectedId });
      }
    } else if (lossApplies && loss.kind === "chain") {
      // A later revision supplied the first replacement. Preserve any publication already recorded.
      setLoss((active) => active?.kind === "chain" && active.analysisKey === analysisKey &&
        active.lostId === loss.lostId && active.replacementId === null
        ? { ...active, replacementId: reconciled.selectedId }
        : active);
    }
    selectChain(awaitingSelection ? selectedChainId : reconciled.selectedId, "automatic");
  }, [model, data.updating, awaitingSelection, reconciled.selectedId, selectedChainId, selectionSource, selectChain, unplacedOpen, showPane, unplacedView.total, analysisKey, lossApplies, loss]);

  // The scope of the session the shown model was built from; it travels with the model, so it is
  // never a newer session's. A scope that is not known is disclosed as such and reads as narrowed:
  // "Not linked" is never said without it.
  const scope = scopeDisclosure(data.scope);
  const narrowed = scope !== null;

  // The zoom band's window is view-local and belongs to its chain: another chain starts from its own
  // default. It reaches the plot as `undefined` for that default (null would mean no window at all)
  // and is never the time-range criterion.
  const [zoom, setZoom] = useState<(ZoomState & { analysisKey: string | undefined }) | null>(null);
  const defaultWindow = selectedChain === null ? null : defaultLaneWindow(selectedChain.startMs, selectedChain.endMs);
  const zoomChainId = selectedChain !== null && defaultWindow !== null ? selectedChain.id : null;
  const zoomWindow = zoom?.analysisKey === analysisKey ? zoomWindowFor(zoom, zoomChainId) : null;
  const defaultStartMs = defaultWindow?.startMs;
  const defaultEndMs = defaultWindow?.endMs;
  const bandWindow: TimeWindow | null = zoomWindow ?? defaultWindow;
  const onBandChange = useCallback(
    (next: TimeWindow | null) => {
      if (zoomChainId === null) return;
      // A window equal to the chain's default IS the default, so it is stored as no override: a drag
      // cancelled with Escape, or a move that lands exactly on it, must not freeze the plot at a
      // concrete window and stop it following the default when a live rebuild changes it.
      const isDefault = next !== null && next.startMs === defaultStartMs && next.endMs === defaultEndMs;
      setZoom(next === null || isDefault ? null : { analysisKey, chainId: zoomChainId, window: next });
    },
    [analysisKey, zoomChainId, defaultStartMs, defaultEndMs],
  );
  const plot = useMemo(
    () =>
      chain !== null && model !== null && hasItems
        ? buildChainPlot({
            chain,
            itemsById,
            edgeInputComplete: model.edgeInputComplete,
            narrowed,
            gaps,
            nearby,
            window: zoomWindow ?? undefined,
          })
        : null,
    [chain, model, hasItems, itemsById, narrowed, gaps, nearby, zoomWindow],
  );
  // Keep the band only while the same chain retains a loaded position in this analysis.
  useEffect(() => {
    setZoom(null);
  }, [analysisKey, zoomChainId]);
  const detachedMarkerRef = useRef<HTMLButtonElement | null>(null);
  useLayoutEffect(() => {
    if (plot !== null) return;
    const previous = detachedMarkerRef.current;
    detachedMarkerRef.current = null;
    if (!previous || previous.isConnected) return;
    const doc = previous.ownerDocument;
    if (doc.activeElement !== null && doc.activeElement !== doc.body) return;
    (listRef.current ?? emptyResultRef.current ?? viewRef.current)?.focus();
  }, [plot]);
  const sequence = useMemo(
    () => (chain !== null && hasItems ? chainSequence(chain, itemsById) : null),
    [chain, hasItems, itemsById],
  );
  const why = useMemo(
    () => (chain !== null && hasItems ? whyRows(chain, itemsById, unplaced) : []),
    [chain, hasItems, itemsById, unplaced],
  );
  const keyEvidence = useMemo(() => (chain === null ? null : chainKeyEvidence(chain)), [chain]);
  const linkSummary = useMemo(
    () => (chain === null ? new Map() : memberLinkSummary(chain)),
    [chain],
  );

  const [showAllSequence, setShowAllSequence] = useState(false);
  const [showAllWhy, setShowAllWhy] = useState(false);
  const expansion = useRef<{ section: "why" | "sequence"; chainId: string | undefined } | null>(null);
  const expand = (button: HTMLElement, section: "why" | "sequence") => {
    expansion.current = button.ownerDocument.activeElement === button && button.ownerDocument.hasFocus()
      ? { section, chainId: chain?.id }
      : null;
    if (section === "why") setShowAllWhy(true);
    else setShowAllSequence(true);
  };
  useLayoutEffect(() => {
    const pending = expansion.current;
    expansion.current = null;
    if (!pending || pending.chainId !== chain?.id) return;
    // Explicit expansion hands focus to the first new entry.
    detachedTarget.current = null;
    const target = pending.section === "why" ? firstNewWhy.current : firstNewSequence.current;
    if (target && target.ownerDocument.activeElement === target.ownerDocument.body) target.focus();
  }, [chain?.id, showAllWhy, showAllSequence]);
  // What the last action said: a reply to something the operator did (a marker that selected
  // nothing, a copy that worked), or a failure of it (a table that was not filtered, a copy that
  // failed). It is shown under the plot and is never kept for another chain.
  const [actionMessage, setMessage] = useState<ActionMessage | null>(null);
  const copyRequest = useRef(0);
  const loadGeneration = useEvtxStore((s) => s.loadGeneration);
  const loadedRecords = useEvtxStore((s) => s.records);
  const usesOpenLog = useMemo(() => {
    if (!chain) return false;
    for (const id of chain.memberIds) {
      const item = itemsById.get(id);
      if (item?.origin.kind === "log" && item.logInput?.kind !== "record") return true;
    }
    if (!chain.unresolvedMemberIds.length) return false;
    // A stopped lookup can leave an open log endpoint outside the unplaced preview.
    if ((data.scope?.textLogCount ?? 0) > 0) return true;
    const preview = data.unplacedList?.items;
    if (!preview?.length) return false;
    const unresolved = new Set(chain.unresolvedMemberIds);
    return preview.some(({ origin, logInput }) => logInput?.kind === "entry" && unresolved.has(timelineOriginId(origin)));
  }, [chain, itemsById, data.scope?.textLogCount, data.unplacedList?.items]);
  const logEntries = useLogStore((s) => usesOpenLog ? s.entries : null);
  const logSource = useLogStore((s) => usesOpenLog ? s.activeSource : null);
  const logMode = useLogStore((s) => usesOpenLog ? s.sourceOpenMode : null);
  const logLoading = useLogStore((s) => usesOpenLog && s.isLoading);
  const isLoading = useEvtxStore((s) => s.isLoading) || logLoading;
  const disputed = data.currentDisputedOrdinals;
  const current = data.counts && !data.counts.updating && data.counts.builtFor === data.builtFor ? data.counts : null;
  const currentCounts = current?.edges.complete && current.model.edgeInputComplete ? current.model : null;
  const currentGaps = current?.gaps;
  const chainGap = chain && chainGapNotice(chain, gaps);
  const copyBlockReason = useMemo(() => {
    if (!chain) return null;
    if (currentGaps && currentGaps !== gaps &&
        (coverageGapNotice(currentGaps) !== coverageGapNotice(gaps) || chainGapNotice(chain, currentGaps) !== chainGap)) {
      return "Coverage changed. Wait for the chain to refresh.";
    }
    const conflict = "An entry in this chain has conflicting evidence.";
    if (currentCounts) {
      const current = currentCounts.chains.find(row => row.id === chain.id) ??
        resolveOmittedChain(currentCounts, { chainId: chain.id }, new Map<string, TimelineItem>());
      if (!current || !sameCopyEvidence(chain, current)) return conflict;
    }
    if (!disputed?.size) return null;
    // An incomplete preview can disprove a member even when the origin lookup is unavailable.
    const disputedPreview = new Set<string>();
    for (const { origin, logInput } of data.unplacedList?.items ?? []) {
      const ordinal = origin.kind === "event" ? origin.inputOrdinal
        : logInput?.kind === "record" ? logInput.ordinal : undefined;
      if (ordinal !== undefined && disputed.has(ordinal)) disputedPreview.add(timelineOriginId(origin));
    }
    const memberDisputed = (id: string) => {
      if (disputedPreview.has(id)) return true;
      const item = itemsById.get(id);
      if (item?.logInput?.kind === "record") return disputed.has(item.logInput.ordinal);
      const origin = item?.origin ?? origins?.get(id);
      return origin !== undefined && !Array.isArray(origin) && origin.kind === "event" &&
        origin.inputOrdinal !== undefined && disputed.has(origin.inputOrdinal);
    };
    return chain.memberIds.some(memberDisputed) || chain.unresolvedMemberIds.some(memberDisputed) ? conflict : null;
  }, [chain, currentCounts, currentGaps, gaps, chainGap, disputed, itemsById, origins, data.unplacedList?.items]);
  const copyDisputed = copyBlockReason !== null;
  const [copyTrigger, setCopyTrigger] = useState<{ element: HTMLElement; loadGeneration: number } | null>(null);
  const previousChain = useRef(chain);
  useLayoutEffect(() => {
    const prior = previousChain.current;
    previousChain.current = chain;
    if (!prior || !chain || prior === chain || prior.id !== chain.id) return;
    if (prior.title === chain.title && sameList(prior.memberIds, chain.memberIds) &&
        sameList(prior.unresolvedMemberIds, chain.unresolvedMemberIds) && sameCopyEvidence(prior, chain)) return;
    setCopyTrigger(null);
    copyRequest.current += 1;
    setMessage(null);
  }, [chain]);
  useLayoutEffect(() => {
    setCopyTrigger(null);
  }, [
    chain?.id, selectedChainId, unplacedOpen, model?.edgeInputComplete, model?.unloadedEdgeCount,
    itemsById, data.inputRecords, gaps, scan, unplaced,
    data.scope, data.builtFor, messageSource?.key, data.updating, hasItems, timeZoneMode,
    loadGeneration, loadedRecords, isLoading, copyDisputed, logEntries, logSource, logMode,
  ]);
  // The copied disclosure and timestamps can change without replacing the chain.
  useLayoutEffect(() => {
    copyRequest.current += 1;
    setMessage((current) => current?.chainCopy ? null : current);
  }, [
    scope?.strengthNote, scope?.textLogNote, timeZoneMode, itemsById, data.inputRecords, gaps, scan, unplaced,
    model?.edgeInputComplete, model?.unloadedEdgeCount, loadGeneration, loadedRecords, isLoading, copyDisputed,
    logEntries, logSource, logMode,
  ]);
  const setActionMessage = useCallback((next: ActionMessage | null) => {
    copyRequest.current += 1;
    setMessage((current) =>
      next && current?.kind === next.kind && current.text === next.text
        ? { kind: next.kind, text: "", repeat: next.text }
        : next,
    );
  }, []);
  const reply = useCallback((text: string) => setActionMessage({ kind: "reply", text }), [setActionMessage]);
  const fail = useCallback((text: string) => setActionMessage({ kind: "failure", text }), [setActionMessage]);
  // Let the mounted live region commit the removal before restoring identical text in a later task.
  useLayoutEffect(() => {
    if (!actionMessage?.repeat) return;
    const { kind, repeat } = actionMessage;
    const timer = window.setTimeout(() => {
      setMessage((current) => current === actionMessage ? { kind, text: repeat } : current);
    }, 0);
    return () => window.clearTimeout(timer);
  }, [actionMessage]);
  useLayoutEffect(() => {
    setShowAllSequence(false);
    setShowAllWhy(false);
  }, [chain?.id]);
  useLayoutEffect(() => {
    setMessage(null);
    return () => { copyRequest.current += 1; };
  }, [chain?.id, showPane, data.builtFor, data.updating]);
  const pickChain = useCallback(
    (chainId: string | null) => {
      setLoss(null);
      selectChain(chainId);
    },
    [selectChain],
  );

  const gapNotice = coverageGapNotice(gaps) ?? (
    model?.chains.length === 0 && gaps.originIds.size > 0
      ? "Coverage gaps mean some entries may not have been correlated."
      : null
  );
  const { exact = 0, candidate = 0, ambiguous = 0, coverageBlocked = 0 } = model?.counts ?? {};
  const chainCount = exact + candidate;
  const chainLabel = model?.linksWithheld && chainCount === 0
    ? "Chains" : `${chainCount.toLocaleString()} ${chainCount === 1 ? "chain" : "chains"}`;
  const groupLabels = [
    ambiguous > 0 ? `${ambiguous.toLocaleString()} ambiguous ${ambiguous === 1 ? "group" : "groups"}` : null,
    coverageBlocked > 0 ? `${coverageBlocked.toLocaleString()} coverage blocked ${coverageBlocked === 1 ? "group" : "groups"}` : null,
  ].filter(Boolean).join(". ");
  const announcement = useMemo(() => {
    if (model === null) {
      // Without a model the one polite status says where things stand; a failure is an alert.
      if (data.error !== null) return "";
      return data.stage === "unavailable" ? NO_ANALYSIS_TEXT : READING_EDGES_TEXT;
    }
    return [
      chainLabel,
      groupLabels || null,
      model.edgeInputComplete ? null : "Correlation edges are partial",
      data.updating ? "Updating" : null,
      model.chains.length === 0 ? gapNotice : null,
      model.linksWithheld ? LINK_DISPUTE_NOTICE : null,
    ]
      .filter((part): part is string => part !== null)
      .join(". ");
  }, [model, chainLabel, groupLabels, data.updating, data.error, data.stage, gapNotice]);
  const showingChain = chain?.strength === "exact" || chain?.strength === "candidate";
  const lossNotice = !lossApplies || loss.speech === "done" ? null
    : loss.kind === "chain" ? selectionNotice
    : data.updating || data.unplacedList?.total !== 0 ? null
    : `Nothing is listed under Not placed any more${showingChain ? ", showing a chain" : ""}`;
  const scopedAnnouncement = useMemo(
    () => ({
      builtFor: data.builtFor,
      text: lossNotice === null ? announcement : `${announcement}. ${lossNotice}`,
      hasLossNotice: lossNotice !== null,
    }),
    [data.builtFor, announcement, lossNotice],
  );
  const published = useThrottledValue(scopedAnnouncement, CORRELATION_ANNOUNCE_MS);
  // The throttle publishes the exact input object. Retire speech when that publication
  // changes, keeping a valid selection notice visible until the choice changes.
  const currentPublication = published === scopedAnnouncement;
  // A retry can temporarily release the model and its key before the same analysis returns.
  const lossSuspended = automaticSelection && model === null && data.stage === "pending" && data.builtFor === null &&
    (loss?.kind !== "chain" || selectedChainId === loss.replacementId);
  useLayoutEffect(() => {
    if (loss === null) return;
    if (!lossApplies && !lossSuspended) {
      setLoss(null);
    } else if (loss.speech === "pending" && lossNotice !== null && currentPublication) {
      setLoss({ ...loss, speech: "published" });
    } else if (loss.speech === "published" && !currentPublication) {
      setLoss({ ...loss, speech: "done" });
    }
  }, [loss, lossApplies, lossSuspended, lossNotice, currentPublication]);
  const spoken = published.builtFor === data.builtFor && (!published.hasLossNotice || currentPublication)
    ? published.text : "";

  const optionId = (index: number) => `${uid}-chain-${index}`;
  const selectedId = chain?.id;
  const chains = model?.chains ?? [];
  const selectedIndex = showPane ? chains.length : chains.findIndex((row) => row.id === selectedId);
  const selectedOptionId = selectedIndex >= 0 ? optionId(selectedIndex) : undefined;
  useLayoutEffect(() => {
    revealChainRow(listRef.current, selectedIndex);
  }, [selectedId, selectedIndex]);

  const onListKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const count = chains.length + (unplacedPresent ? 1 : 0);
    const go = (index: number) => {
      if (count === 0) return;
      const targetIndex = Math.min(Math.max(index, 0), count - 1);
      const target = chains[targetIndex];
      event.preventDefault();
      if (target === undefined) showUnplaced();
      else pickChain(target.id);
      if (targetIndex === selectedIndex) {
        revealChainRow(event.currentTarget, targetIndex);
      }
    };
    switch (event.key) {
      case "ArrowDown":
        go(selectedIndex + 1);
        return;
      case "ArrowUp":
        go(selectedIndex - 1);
        return;
      case "Home":
        go(0);
        return;
      case "End":
        go(count - 1);
        return;
      case "Escape":
        // Spent here: the workspace's own Escape handler would otherwise clear the time range.
        event.preventDefault();
        return;
    }
  };

  const instantLabel = useCallback((ms: number) => {
    const time = formatEventTime(ms, timeZoneMode);
    return timeZoneMode === "local" ? `${time} (${timeZoneLabel(timeZoneMode, ms)})` : time;
  }, [timeZoneMode]);

  const markerName = useCallback(
    (marker: PlotMarker) => {
      if (chain === null) return marker.entry;
      const lane = plot?.lanes.find((candidate) => candidate.key === marker.laneKey);
      const index = marker.sequenceIndex;
      const sequenceLabel = index !== null && (
        sequence?.entries[index]?.sameTimeAsPrevious || sequence?.entries[index + 1]?.sameTimeAsPrevious
      ) ? `Sequence entry ${index + 1}` : null;
      const phrase =
        marker.role === "nearby"
          ? (marker.linkLabel ?? "")
          : `${linkPhrase(chain, marker.id, linkSummary)}`;
      return [
        sequenceLabel,
        lane?.label ?? "",
        marker.entry,
        marker.level,
        instantLabel(marker.timestampMs),
        head(marker.message),
        marker.placement.pinned === null ? null : (marker.pinLabel ?? null),
        phrase,
      ]
        .filter((part): part is string => part !== null && part !== "")
        .join(", ");
    },
    [chain, plot, linkSummary, instantLabel, sequence],
  );

  const activateMarker = useCallback(
    (marker: PlotMarker) => {
      if (data.updating || !hasItems) return;
      const item = itemsById.get(marker.id);
      if (item === undefined) return;
      if (item.origin.kind === "log") {
        if (item.logInput?.kind === "entry" && data.scope !== null &&
            item.logInput.ordinal < data.scope.textLogCount && !data.duplicateOriginIds?.has(marker.id)) {
          reply("This standalone log line has no record in the grid, so no record is selected.");
          return;
        }
        const archive = archiveRecordForMarker(marker, item, data);
        if (!archive) {
          reply("The original log record could not be verified, so no record is selected.");
          return;
        }
        setActionMessage(null);
        selectRecordAndShowDetails(archive.id);
        return;
      }
      const origin = origins?.get(marker.id);
      if (item.logInput !== undefined || origin === undefined || Array.isArray(origin) || origin.kind !== "event" ||
          (origin.inputOrdinal !== undefined && data.currentDisputedOrdinals?.has(origin.inputOrdinal))) {
        reply("This entry cannot be matched to a unique origin, so no record is selected.");
        return;
      }
      const index = loadedOriginIndex(data.inputRecords);
      const record = soleRecordForOrigin(origin, index);
      if (record !== null && submittedEventTime(record) === marker.timestampMs) {
        setActionMessage(null);
        selectRecordAndShowDetails(record.id);
        return;
      }
      const resolution = resolveOriginRecords(origin, index);
      if (resolution.kind === "notEvent" || resolution.kind === "noUsableIdentity") {
        reply("This entry has no usable record identity, so no record is selected.");
      } else if (resolution.kind === "unresolvedInput" || resolution.records.length === 1) {
        reply("The original input record could not be verified, so no record is selected.");
      } else if (resolution.records.length === 0) {
        reply("No loaded event matches this entry, so no record is selected.");
      } else {
        reply(`${resolution.records.length.toLocaleString()} loaded events match this entry, so none is selected.`);
      }
    },
    [data, hasItems, itemsById, origins, reply, setActionMessage],
  );

  const filterToChain = () => {
    if (chain === null) return;
    const failure = showChainInTable(chain, data);
    if (failure !== null) fail(failure);
    else setActionMessage(null);
  };

  const copyChain = async () => {
    setCopyTrigger(null);
    if (!copyTrigger || chain === null || model === null || !hasItems || data.updating || copyDisputed) return;
    const current = useEvtxCorrelationStore.getState();
    const live = useEvtxStore.getState();
    if (current.selectedChainId !== selectedChainId || current.unplacedOpen !== unplacedOpen ||
        live.isLoading || live.records !== loadedRecords || live.loadGeneration !== copyTrigger.loadGeneration ||
        live.timeZoneMode !== timeZoneMode) return;
    if (logEntries !== null) {
      const log = useLogStore.getState();
      if (log.isLoading || log.entries !== logEntries || log.activeSource !== logSource ||
          log.sourceOpenMode !== logMode) return;
    }
    const text = chainCopyText({
      chain,
      itemsById,
      timeZoneMode,
      scope,
      edgeInput: { edgeInputComplete: model.edgeInputComplete, unloadedEdgeCount: model.unloadedEdgeCount },
      gaps,
      scan,
      unplaced,
    });
    const request = ++copyRequest.current;
    // Keep a previous failure's alert mounted so it can announce the same failure again.
    setMessage((current) => current?.chainCopy
      ? { kind: current.kind, text: "", chainCopy: true }
      : current?.repeat ? null : current);
    try {
      await writeText(text);
      if (request === copyRequest.current) {
        setActionMessage({ kind: "reply", text: "Copied the chain as text.", chainCopy: true });
      }
    } catch (error) {
      if (request !== copyRequest.current) return;
      const message = error instanceof Error ? error.message : String(error);
      setActionMessage({ kind: "failure", text: `Copy failed: ${message}`, chainCopy: true });
    }
  };

  const rootStyle = {
    flex: 1,
    minHeight: 0,
    display: "flex",
    overflow: "hidden",
    fontFamily: LOG_UI_FONT_FAMILY,
    backgroundColor: tokens.colorNeutralBackground1,
  } as const;
  // The two polite regions of the view (spec 10), mounted in every state so that text placed in
  // them is announced: the throttled announcer, which says everything unsolicited (data loaded,
  // updating, selection lost, edges partial), and one reply to the operator's own action, which
  // expects an answer at once. A failure of an action is an alert, not a status.
  const announcer = (
    <span role="status" aria-live="polite" data-testid="correlation-announcer" className={styles.visuallyHidden}>
      {spoken}
    </span>
  );
  const feedback = (
    <>
      <div
        role="status"
        aria-live="polite"
        data-testid="correlation-action-status"
        style={{ fontSize: `${sizes.lane}px`, color: tokens.colorNeutralForeground2 }}
      >
        {actionMessage?.kind === "reply" ? actionMessage.text : ""}
      </div>
      {actionMessage?.kind === "failure" && (
        <div
          role="alert"
          data-testid="correlation-action-alert"
          style={{ fontSize: `${sizes.lane}px`, color: tokens.colorNeutralForeground1 }}
        >
          {actionMessage.text}
        </div>
      )}
    </>
  );
  const retryFrom = (button: HTMLElement) => {
    if (button.ownerDocument.activeElement === button) {
      if (model === null) initialRetryOwner.current = data;
      viewRef.current?.focus({ preventScroll: true });
    }
    data.retry();
  };
  if (model === null) {
    const initialStatusId = `${uid}-initial-status`;
    return (
      <div
        ref={viewRef}
        tabIndex={-1}
        role="region"
        aria-label="Correlation"
        aria-describedby={initialStatusId}
        data-testid="correlation-view"
        style={rootStyle}
        onBlur={(event) => {
          if (event.target === event.currentTarget) initialRetryOwner.current = null;
        }}
      >
        {announcer}
        {data.error !== null ? (
          <div
            role="alert"
            style={{ padding: "12px", fontSize: `${sizes.lane}px`, color: tokens.colorNeutralForeground1 }}
          >
            <div id={initialStatusId} style={{ marginBottom: "8px" }}>{`Correlation could not be built: ${data.error}`}</div>
            <Button
              ref={bindRetry}
              size="small"
              appearance="secondary"
              onClick={(event) => retryFrom(event.currentTarget)}
            >
              Retry
            </Button>
          </div>
        ) : (
          <div id={initialStatusId} style={{ padding: "12px", fontSize: `${sizes.lane}px`, color: tokens.colorNeutralForeground2 }}>
            {data.stage === "unavailable" ? NO_ANALYSIS_TEXT : READING_EDGES_TEXT}
          </div>
        )}
        {feedback}
        <ExportPrivacyDialog key="chain-copy" request={null} />
      </div>
    );
  }

  const reading = data.nextScan?.state === "running" || data.stage === "scanning";
  const progress = data.nextScan?.progress ?? null;
  const notices = [
    edgeInputNotice({ edgeInputComplete: model.edgeInputComplete, unloadedEdgeCount: model.unloadedEdgeCount }),
    edgeErrorNotice(edges.error),
    gapNotice,
    model.linksWithheld ? LINK_DISPUTE_NOTICE : null,
    scanNotice(scan),
    selectionNotice === null ? null : `${selectionNotice}.`,
    ...(scope === null ? [] : [scope.strengthNote, scope.textLogNote]),
    chainListNotice(model),
  ].filter((text): text is string => text !== null);
  const header = keyEvidence === null ? null : keyHeader(keyEvidence.keys);
  const visibleSequence = sequence === null ? [] : showAllSequence ? sequence.entries : sequence.entries.slice(0, CORRELATION_SEQUENCE_INITIAL);
  const visibleWhy = showAllWhy ? why : why.slice(0, CORRELATION_SEQUENCE_INITIAL);
  const plotNotice = plot === null ? null : plotOmissionNotice(plot);
  const canAct = hasItems && !data.updating && chain !== null;
  const canCopy = canAct && !isLoading && !copyDisputed;
  const actReason = canAct
    ? undefined
    : data.updating
      ? "Wait for the update to finish."
      : "Wait for the entries of this chain to be read.";

  return (
    <div ref={viewRef} tabIndex={-1} role="region" aria-label="Correlation" data-testid="correlation-view" style={rootStyle}
      onFocusCapture={({ currentTarget, target }) => {
        focusedPortal.current = target instanceof HTMLElement && !currentTarget.contains(target) ? target : null;
      }}
    >
      {announcer}
      <div
        style={{
          width: `${LIST_WIDTH_PX}px`,
          flexShrink: 0,
          display: "flex",
          flexDirection: "column",
          minHeight: 0,
          backgroundColor: tokens.colorNeutralBackground2,
          borderRight: `1px solid ${tokens.colorNeutralStroke2}`,
        }}
      >
        <div
          style={{
            padding: "10px 12px 6px",
            fontSize: `${sizes.label}px`,
            fontWeight: 600,
            letterSpacing: "0.08em",
            textTransform: "uppercase",
            color: palette.listSecondary,
          }}
        >
          {chainLabel} · strongest first{groupLabels && `. ${groupLabels}`}
        </div>
        {model.chains.length === 0 ? (
          <div ref={bindEmpty} tabIndex={-1} style={{ padding: "8px 12px", fontSize: `${sizes.lane}px`, color: palette.listPrimary }}>
            {model.edgeInputComplete && gapNotice === null && !model.linksWithheld
              ? "No correlation chains were found in this session."
              : "No chains were found among the edges that were loaded."}
          </div>
        ) : null}
        {(model.chains.length > 0 || unplacedPresent) && (
          <div
            ref={bindList}
            role="listbox"
            aria-busy={data.updating || reading || undefined}
            tabIndex={0}
            aria-label={unplacedPresent
              ? "Correlation chains, strongest first, and items that are not placed"
              : "Correlation chains, strongest first"}
            aria-activedescendant={selectedOptionId}
            onKeyDown={onListKeyDown}
            style={{ overflowY: "auto", flex: 1, minHeight: 0 }}
          >
            {model.chains.map((row, index) => (
              <ChainRow
                key={row.id}
                chain={row}
                id={optionId(index)}
                selected={row.id === chain?.id}
                timeZoneMode={timeZoneMode}
                palette={palette}
                onSelect={pickChain}
              />
            ))}
            {unplacedPresent && (
              <NotPlacedRow
                id={optionId(model.chains.length)}
                view={unplacedView}
                selected={showPane}
                palette={palette}
                onSelect={showUnplaced}
              />
            )}
          </div>
        )}
      </div>

      <div data-testid="correlation-detail" style={DETAIL_COLUMN_STYLE}>
        {(data.updating || reading) && (
          // Not a live region: the lookup reports each reply, which would queue an announcement
          // per page. The announcer says "Updating" once, throttled.
          <div data-testid="correlation-updating" style={{ fontSize: `${sizes.lane}px`, color: palette.caption }}>
            {data.updating ? "Updating correlation... " : ""}
            {reading
              ? progress === null
                ? "Looking up timeline origins..."
                : `Looking up ${progress.checkedIds.toLocaleString()} of ${progress.totalIds.toLocaleString()} timeline origins...`
              : ""}
          </div>
        )}
        {notices.length > 0 && (
          <ul
            data-testid="correlation-notices"
            style={{ margin: 0, paddingLeft: "18px", fontSize: `${sizes.lane}px`, color: tokens.colorNeutralForeground2 }}
          >
            {notices.map((text) => (
              <li key={text}>{text}</li>
            ))}
          </ul>
        )}
        {!reading && (
          data.error !== null ||
          (!data.updating && (
            edges.error !== null ||
            scan.state === "incomplete" ||
            ((gaps.sourceLoadFailed || gaps.sourcePageRejected) && !gaps.global)
          ))
        ) && (
          <div>
            <Button ref={bindRetry} size="small" appearance="secondary" onClick={(event) => retryFrom(event.currentTarget)}>
              Retry
            </Button>
          </div>
        )}
        {data.error !== null && (
          <div role="alert" style={{ fontSize: `${sizes.lane}px`, color: tokens.colorNeutralForeground1 }}>
            {`Correlation could not be updated: ${data.error}`}
          </div>
        )}
        {showPane && (
          <EvtxUnplacedList
            key={data.builtFor}
            ref={bindCopyPane}
            list={data.unplacedList}
            updating={data.updating}
            messageSource={!data.updating && messageSource?.key === data.builtFor ? messageSource : undefined}
            sizes={sizes}
            onReply={reply}
            onFail={fail}
            onEscape={focusList}
          />
        )}
        {chain === null || keyEvidence === null ? null : (
          <>
            <div style={{ display: "grid", gap: "4px" }}>
              <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
                <h2
                  style={{
                    margin: 0,
                    fontSize: `${sizes.f + 1}px`,
                    fontWeight: 600,
                    color: tokens.colorNeutralForeground1,
                  }}
                >
                  {chainTitle(chain)}
                </h2>
                <StrengthBadge strength={chain.strength} selected={false} palette={palette} />
              </div>
              <div style={{ fontSize: `${sizes.lane}px`, color: palette.caption, display: "flex", gap: "6px", flexWrap: "wrap" }}>
                {header !== null && (
                  <span>
                    key {keyKindLabel(header.kind)}{" "}
                    <span title={header.value} style={{ fontFamily: LOG_MONOSPACE_FONT_FAMILY }}>
                      {header.shortValue}
                    </span>
                    {header.more > 0 ? ` and ${header.more.toLocaleString()} more` : ""}
                  </span>
                )}
                {spanText(chain.startMs, chain.endMs, timeZoneMode) !== null && (
                  <span style={{ fontFamily: tokens.fontFamilyNumeric, fontVariantNumeric: "tabular-nums" }}>
                    {header !== null ? "· " : ""}
                    {spanText(chain.startMs, chain.endMs, timeZoneMode, true)}
                  </span>
                )}
              </div>
              {chainGap && (
                <div style={{ fontSize: `${sizes.lane}px`, color: palette.caption }}>
                  {chainGap}
                </div>
              )}
              {isPartialChain(chain) && (
                <div data-testid="partial-notice" style={{ fontSize: `${sizes.lane}px`, color: tokens.colorNeutralForeground2 }}>
                  {unresolvedNotice(chain, unplaced)}
                </div>
              )}
              {plot !== null && <CorrelationLegend plot={plot} sizes={sizes} />}
            </div>

            {plot !== null ? (
              <>
                <EvtxCorrelationOverview
                  key={bandWindow === null ? "summary" : "slider"}
                  ref={bindPane}
                  chains={model.chains}
                  selectedId={chain.id}
                  analysisKey={analysisKey}
                  window={bandWindow}
                  onWindowChange={onBandChange}
                  timeZoneMode={timeZoneMode}
                  sizes={sizes}
                />
                <EvtxCorrelationLanes
                  plot={plot}
                  builtFor={data.builtFor}
                  timeZoneMode={timeZoneMode}
                  sizes={sizes}
                  label={lanePlotLabel(chain, plot, visibleSequence.length)}
                  markerName={markerName}
                  onActivate={activateMarker}
                  onEscape={() => listRef.current?.focus()}
                  detachedMarkerRef={detachedMarkerRef}
                />
                {plotNotice !== null && (
                  <div data-testid="plot-omission" style={{ fontSize: `${sizes.lane}px`, color: palette.caption }}>
                    {plotNotice}
                  </div>
                )}
              </>
            ) : (
              <div style={{ fontSize: `${sizes.lane}px`, color: tokens.colorNeutralForeground2 }}>
                {reading
                  ? "The entries of this chain are being read."
                  : "The entries of this chain were not read, so there is no plot or evidence table."}
              </div>
            )}
            {feedback}

            <div style={{ display: "flex", flexWrap: "wrap", gap: "10px" }}>
              <section aria-labelledby={`${uid}-why`} style={cardStyle}>
                <div id={`${uid}-why`}>
                  <CardHeading palette={palette}>{whyHeading(chain.strength, keyEvidence.partial !== null)}</CardHeading>
                </div>
                <p style={{ margin: 0, fontSize: `${sizes.lane}px`, color: tokens.colorNeutralForeground2 }}>
                  {whyStatement(chain, keyEvidence)}
                </p>
                {hasItems && (
                  <table style={{ borderCollapse: "collapse", width: "100%", fontSize: `${sizes.lane}px` }}>
                    <thead>
                      <tr>
                        {["Entry", "Where the key appears"].map((title) => (
                          <th
                            key={title}
                            scope="col"
                            style={{
                              textAlign: "left",
                              padding: "3px 6px",
                              fontSize: `${sizes.label}px`,
                              fontWeight: 600,
                              color: palette.caption,
                              borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
                            }}
                          >
                            {title}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {visibleWhy.map((row, index) => (
                        <tr
                          key={`${row.originId}|${row.field}|${row.value}`}
                          ref={index === CORRELATION_SEQUENCE_INITIAL ? bindWhy : undefined}
                          tabIndex={index === CORRELATION_SEQUENCE_INITIAL ? -1 : undefined}
                        >
                          <td style={{ padding: "3px 6px", color: tokens.colorNeutralForeground1, fontFamily: tokens.fontFamilyNumeric }}>
                            {row.entry}
                          </td>
                          <td style={{ padding: "3px 6px", color: tokens.colorNeutralForeground1 }}>
                            {row.field} ={" "}
                            <span style={{ fontFamily: LOG_MONOSPACE_FONT_FAMILY, overflowWrap: "anywhere" }}>{row.value}</span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
                {hasItems && why.length === 0 && (
                  <div style={{ fontSize: `${sizes.lane}px`, color: palette.caption }}>
                    No evidence row was loaded for this row.
                  </div>
                )}
                {why.length > CORRELATION_SEQUENCE_INITIAL && !showAllWhy && (
                  <div ref={bindPane} style={{ display: "contents" }}>
                    <Button size="small" appearance="subtle" onClick={(event) => expand(event.currentTarget, "why")}>
                      {`Show all ${why.length.toLocaleString()}`}
                    </Button>
                  </div>
                )}
              </section>

              <section aria-labelledby={`${uid}-sequence`} style={cardStyle}>
                <div id={`${uid}-sequence`}>
                  <CardHeading palette={palette}>Sequence</CardHeading>
                </div>
                <div style={{ fontSize: `${sizes.label}px`, color: palette.caption }}>
                  Ordered by recorded time. Order is not evidence of cause.
                </div>
                {sequence !== null && sequence.entries.length === 0 && (
                  <div style={{ fontSize: `${sizes.lane}px`, color: tokens.colorNeutralForeground2 }}>
                    No entry has a loaded timeline position.
                  </div>
                )}
                <ol style={{ margin: 0, paddingLeft: "22px", display: "grid", gap: "4px", fontSize: `${sizes.lane}px` }}>
                  {visibleSequence.map((entry) => {
                    const level = visuals.levels[entry.level];
                    const Icon = level.RailIcon;
                    return (
                      <li
                        key={entry.id}
                        data-sequence-entry={entry.id}
                        ref={entry.index === CORRELATION_SEQUENCE_INITIAL ? bindSequence : undefined}
                        tabIndex={entry.index === CORRELATION_SEQUENCE_INITIAL ? -1 : undefined}
                        style={{ color: tokens.colorNeutralForeground1, fontWeight: entry.highestSeverity ? 600 : 400 }}
                      >
                        <span style={{ fontFamily: tokens.fontFamilyNumeric, fontVariantNumeric: "tabular-nums" }}>
                          {entry.index === 0
                            ? instantLabel(entry.timestampMs)
                            : `+${formatDelta(entry.offsetMs)}`}
                        </span>{" "}
                        <span style={{ color: level.textColor }}>
                          <Icon aria-hidden="true" style={{ verticalAlign: "middle", color: level.railIconColor, width: "14px", height: "14px" }} />{" "}
                          {entry.level}
                        </span>{" "}
                        <span style={{ fontFamily: tokens.fontFamilyNumeric }}>{entry.entry}</span>{" "}
                        <span style={{ color: palette.caption }}>[{entry.laneLabel}]</span>{" "}
                        <span style={{ color: tokens.colorNeutralForeground2 }}>{head(entry.message)}</span>
                        {entry.sameTimeAsPrevious && (
                          <span style={{ color: palette.caption }}> (same timestamp as the entry above; their order is not established)</span>
                        )}
                      </li>
                    );
                  })}
                </ol>
                {sequence !== null && sequence.entries.length > CORRELATION_SEQUENCE_INITIAL && !showAllSequence && (
                  <div ref={bindPane} style={{ display: "contents" }}>
                    <Button size="small" appearance="subtle" onClick={(event) => expand(event.currentTarget, "sequence")}>
                      {`Show all ${sequence.entries.length.toLocaleString()}`}
                    </Button>
                  </div>
                )}
                {sequence !== null && sequence.itemlessIds.length > 0 && (
                  <div style={{ fontSize: `${sizes.lane}px`, color: tokens.colorNeutralForeground2 }}>
                    {unresolvedNotice(chain, unplaced)}
                  </div>
                )}
                <div ref={bindCopyPane} style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
                  <Button
                    appearance="primary"
                    size="small"
                    icon={<Filter16Regular />}
                    disabledFocusable={!canAct}
                    title={actReason}
                    onClick={canAct ? filterToChain : undefined}
                  >
                    Filter table to chain
                  </Button>
                  <Button
                    appearance="secondary"
                    size="small"
                    icon={<Copy16Regular />}
                    disabledFocusable={!canCopy}
                    title={copyBlockReason ?? (isLoading ? "Wait for the update to finish." : actReason)}
                    onClick={canCopy ? (event) => setCopyTrigger({ element: event.currentTarget, loadGeneration }) : undefined}
                  >
                    Copy as text
                  </Button>
                </div>
              </section>
            </div>
          </>
        )}
        {chain === null && feedback}
      </div>
      <ExportPrivacyDialog key="chain-copy" request={canCopy && copyTrigger ? {
        title: "Copy chain as text",
        returnFocusTo: copyTrigger.element,
        onCancel: () => setCopyTrigger(null),
        onConfirm: () => void copyChain(),
      } : null} />
    </div>
  );
}
