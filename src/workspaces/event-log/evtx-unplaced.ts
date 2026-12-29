/**
 * What the Correlation view says about items that carry no timestamp (spec 8.11a, "Not placed"):
 * the row, the pane's rows and header, the copy, the Insights card's line, and when "Open in Log
 * Viewer" may be offered. Pure: no React, no stores, no IO.
 *
 * Rules, all enforced here:
 * - An unplaced item is never given a position. Nothing in this module reads or produces a time,
 *   a window or a placement; it does not import the plot, the lanes or the overview, and a source
 *   guard in the test keeps it so.
 * - Every listed item is proven by the engine's own unplaced list (its only reason is a missing
 *   timestamp), so "carries no timestamp" is said per item without a scan. What needs a trusted
 *   count is HOW MANY: the list is a bounded preview with no pager, so the count is the same
 *   reply's own `totalUnplaced`, an untrusted count is unknown (never 0), and a count below the
 *   number of items listed is contradictory and also unknown.
 * - The cap says how much it left out: "first n of u; m omitted", from the count, never from the
 *   preview's length.
 * - The spec's row caption names text-log lines. Events with no parseable timestamp are on the same
 *   list, so that sentence is used only when the list is complete and every item is a log line.
 * - The pane displays the engine's bounded message. Clipboard rows contain origin metadata only.
 */
import { getBaseName } from "../../lib/file-paths";
import type { SourceOpenMode } from "../../lib/tab-snapshot-cache";
import { chipForOriginKind, type KindChip } from "./evtx-kind-chip-value";
import { EVENT_LOG_TIMELINE_PREVIEW_ITEM_LIMIT } from "./evtx-timeline-paging";
import {
  eventRecordLabel,
  isEventOrigin,
  originContext,
  originDetail,
  originLabel,
  timelineOriginId,
  unplacedSummary,
  type UnplacedItem,
} from "./unified-timeline";

/** The engine's unplaced list as the first reply gave it (`UnplacedListData` in useEvtxCorrelation). */
export interface UnplacedListInput {
  items: readonly UnplacedItem[];
  /** Untimed rows whose submitted record position is also claimed by a placed event. */
  disputedRows?: ReadonlySet<UnplacedItem>;
  /** The same reply's own count, or null when it was not a trusted count. */
  total: number | null;
}

export interface UnplacedRow {
  /** Unique within the list, for React. */
  key: string;
  originId: string;
  kind: "event" | "log";
  /** The kind chip the Chains tab uses (8.13): `EVT` or `LOG`. */
  chip: KindChip;
  /** `originLabel`: the file (with its component) or `channel leaf (event id)`. */
  label: string;
  /** `originContext`: machine and source. */
  context: string;
  /** The engine's bounded preview, shown only in the pane. */
  message: string;
  messageProjected: boolean;
  /** `originDetail`, for a tooltip. */
  detail: string;
  /** `line 7` for a log line, `record 88456` (or `no record ID`) for an event. Never a time. */
  position: string;
  /** The log file, for a log line; null for an event. */
  file: string | null;
  /** The 1-based line, for a log line; null for an event. */
  line: number | null;
}

export interface UnplacedView {
  rows: UnplacedRow[];
  /** The count the engine gave, or null when it is not known or contradicts the items listed. */
  total: number | null;
  /** The list holds every unplaced item: the count is known and equals the items listed. */
  complete: boolean;
  /** Items the count says exist that are not listed. Null when the count is not known. */
  omitted: number | null;
  /** Every listed item is a text-log line. */
  allLogLines: boolean;
  /** There is something to show: a known non-zero count, or at least one listed item. */
  present: boolean;
}

function toRow(item: UnplacedItem, index: number): UnplacedRow {
  const origin = item.origin;
  const originId = timelineOriginId(origin);
  const base = {
    key: `${originId}#${index}`,
    originId,
    chip: chipForOriginKind(origin.kind),
    label: originLabel(origin),
    context: originContext(origin),
    message: item.message,
    messageProjected: item.messageProjected === true,
    detail: originDetail(origin),
  };
  if (isEventOrigin(origin)) {
    const record = eventRecordLabel(origin);
    return {
      ...base,
      kind: "event",
      position: record === null ? "no record ID" : `record ${record}`,
      file: null,
      line: null,
    };
  }
  return {
    ...base,
    kind: "log",
    position: `line ${origin.line}`,
    file: origin.file,
    line: origin.line,
  };
}

const NO_RUN: UnplacedView = {
  rows: [],
  total: null,
  complete: false,
  omitted: null,
  allLogLines: false,
  present: false,
};

/**
 * The list as the pane shows it: capped rows, and what the count says about the rest.
 *
 * `null` is no run at all (no session, nothing published), which has nothing to show. It is NOT the
 * same as a run whose count is unknown, `{ items: [], total: null }`: that run may have unplaced
 * items nobody counted, so it is shown, as unknown. The two are told apart by type, not by a value.
 */
export function describeUnplaced(
  list: UnplacedListInput | null,
  limit: number = EVENT_LOG_TIMELINE_PREVIEW_ITEM_LIMIT,
): UnplacedView {
  if (list === null) return NO_RUN;
  const rows = list.items.slice(0, limit).map(toRow);
  // A count below the items listed contradicts them, so it is not a count that can be trusted.
  const total = list.total !== null && list.total >= list.items.length ? list.total : null;
  return {
    rows,
    total,
    complete: total !== null && total === list.items.length && list.items.length <= limit,
    omitted: total === null ? null : Math.max(0, total - rows.length),
    allLogLines: rows.length > 0 && rows.every((row) => row.kind === "log"),
    // Only a counted 0 with nothing listed has nothing to show. An unknown count is not 0.
    present: !(total === 0 && list.items.length === 0),
  };
}

function count(value: number): string {
  return value.toLocaleString();
}

/** The "Not placed (u)" row's label. An unknown count is said, never printed as 0. */
export function notPlacedLabel(view: UnplacedView): string {
  return view.total === null ? "Not placed (count unknown)" : `Not placed (${count(view.total)})`;
}

/** The row's caption. The spec's sentence names text-log lines, so it needs a complete list of them. */
export function notPlacedCaption(view: UnplacedView): string {
  return view.complete && view.allLogLines
    ? "Text-log lines without timestamps are listed, never guessed onto the timeline."
    : "Entries without timestamps are listed, never guessed onto the timeline.";
}

const NO_ORDER = "Placing them would invent an order the evidence does not support.";

/** The pane's header (8.11a). With an unknown count it says so instead of printing a number. */
export function unplacedHeader(view: UnplacedView): string {
  if (view.total === null) {
    return `The number of items that carry no timestamp is not known. ${NO_ORDER}`;
  }
  return view.total === 1
    ? "1 item carries no timestamp. Placing it would invent an order the evidence does not support."
    : `${count(view.total)} items carry no timestamp. ${NO_ORDER}`;
}

const PROJECTED_MESSAGE_NOTE = "The message preview is a placeholder.";

export function messagePreviewProps(row: Pick<UnplacedItem, "messageProjected">, title?: string) {
  if (row.messageProjected !== true) return { title };
  return {
    role: "note",
    "aria-description": PROJECTED_MESSAGE_NOTE,
    title: title ? `${PROJECTED_MESSAGE_NOTE}\n${title}` : PROJECTED_MESSAGE_NOTE,
  };
}

/** Count engine previews for listed rows, even when a local original is open. */
export function unplacedMessageNotice(
  rows: readonly Pick<UnplacedItem, "message" | "messageProjected">[],
): string | null {
  const previews = rows.filter((row) => row.message.length > 0);
  const projected = previews.filter((row) => row.messageProjected).length;
  if (projected === 0) return null;
  if (previews.length === 1) return "The engine supplied a placeholder for this message preview.";
  const noun = projected === 1 ? "a placeholder" : "placeholders";
  return `The engine supplied ${noun} for ${count(projected)} of ${count(previews.length)} message previews.`;
}

/** The line after the rows when the cap or the engine's preview left some out, or null when none. */
export function unplacedOmittedNotice(view: UnplacedView): string | null {
  const shown = view.rows.length;
  if (view.total === null) {
    return shown === 0
      ? null
      : `Showing the first ${count(shown)} unplaced entries; the number in this session is not known.`;
  }
  if (view.omitted === null || view.omitted === 0) return null;
  return `Showing the first ${count(shown)} of ${count(view.total)}; ${count(view.omitted)} omitted. The engine returns a bounded preview, so the others cannot be listed here.`;
}

/** One row as a line of text: kind, label, context, and where it is. No time. */
function unplacedRowText(row: UnplacedRow): string {
  return `${row.chip}  ${row.label}  ${row.context}  (${row.position})`;
}

/**
 * Copy the header, caption, source metadata and omission count. Leave message previews in the pane.
 */
export function unplacedCopyText(view: UnplacedView): string {
  const lines = [unplacedHeader(view), notPlacedCaption(view), ""];
  view.rows.forEach((row, index) => lines.push(`${index + 1}. ${unplacedRowText(row)}`));
  const omitted = unplacedOmittedNotice(view);
  if (omitted !== null) lines.push("", omitted);
  return lines.join("\n");
}

/**
 * The Insights card's line (8.13 item 6), or null when there is nothing to say (no run, or a
 * counted 0 with nothing listed).
 * - A complete list uses the existing `unplacedSummary` wording, with the kind split.
 * - A known count over a partial list is said from the count: the preview's length is not it.
 * - An unknown count with items listed says "at least" and that the total is not known.
 * - An unknown count with nothing listed says that the number is not known, in the words
 *   UnifiedTimelineView uses for the same case. It is not a zero.
 */
export function unplacedCardLine(list: UnplacedListInput | null): string | null {
  const view = describeUnplaced(list);
  if (list === null || !view.present) return null;
  if (view.complete) {
    return unplacedSummary({ items: [], unplaced: [...list.items], edges: [], coverageGaps: [] });
  }
  if (view.total !== null) {
    return `${count(view.total)} timeline ${view.total === 1 ? "item" : "items"} could not be placed: no timestamp`;
  }
  if (list.items.length === 0) {
    return "The number of timeline items that could not be placed is not known";
  }
  return `At least ${count(list.items.length)} timeline ${list.items.length === 1 ? "item" : "items"} could not be placed: no timestamp. The total is not known.`;
}

interface LineMatch {
  count: number;
  /** Compare by reference only after ruling out absent and ambiguous lines. */
  entry?: { timestamp: number | null };
}

interface LogViewerLines {
  openFilePath: string | null;
  sourceOpenMode: SourceOpenMode;
  lines: Map<string, Map<number, LineMatch>>;
}

/** Index only the preview's requested file and line pairs. Store entries already reflect merged file visibility. */
export function logViewerLines(
  openFilePath: string | null,
  sourceOpenMode: SourceOpenMode,
  entries: readonly { filePath: string; lineNumber: number; timestamp: number | null; retiredSource?: unknown }[],
  wanted: readonly Pick<UnplacedRow, "file" | "line">[],
): LogViewerLines {
  const lines = new Map<string, Map<number, LineMatch>>();
  for (const { file, line } of wanted) {
    if (file === null || line === null) continue;
    const byLine = lines.get(file) ?? new Map<number, LineMatch>();
    byLine.set(line, { count: 0 });
    lines.set(file, byLine);
  }
  if (lines.size > 0 && sourceOpenMode !== null && sourceOpenMode !== "diff") {
    for (const entry of entries) {
      if (entry.retiredSource) continue;
      const match = lines.get(entry.filePath)?.get(entry.lineNumber);
      if (!match) continue;
      match.count += 1;
      match.entry = entry;
    }
  }
  return { openFilePath, sourceOpenMode, lines };
}

interface OpenAtLine {
  enabled: boolean;
  reason: string | null;
  /** The visible label followed by the exact source and line (WCAG 2.5.3). */
  name: string;
}

/** The visible text of the button; the accessible name starts with it. */
export const OPEN_IN_LOG_VIEWER_LABEL = "Open in Log Viewer";

/**
 * Why an action that reads the model on show is disabled while the data is `updating`: that model
 * belongs to an earlier session than the one being built. The chain's actions give the same reason.
 */
export const WAIT_FOR_UPDATE_REASON = "Wait for the update to finish.";

const NO_SINGLE_FILE = "The Log Viewer has no single file open, so this line cannot be opened there.";

/** LogListView checks the exact active file and line against its final filtered display. */
export function openAtLineAvailability(
  viewer: LogViewerLines,
  file: string,
  line: number,
  updating: boolean,
): OpenAtLine {
  const name = `${OPEN_IN_LOG_VIEWER_LABEL}: ${getBaseName(file)}, line ${count(line)}`;
  const no = (reason: string): OpenAtLine => ({ enabled: false, reason, name });
  if (updating) {
    return no(
      "The correlation is being updated, so this list may belong to an earlier session. Try again when it has finished.",
    );
  }
  if (viewer.sourceOpenMode === null) return no(NO_SINGLE_FILE);
  if (viewer.sourceOpenMode === "diff") {
    return no("The Log Viewer is showing a comparison, not the file, so it cannot open this line there.");
  }
  if (viewer.sourceOpenMode === "single-file") {
    if (viewer.openFilePath === null) return no(NO_SINGLE_FILE);
    if (viewer.openFilePath !== file) {
      return no(`The Log Viewer has a different file open. Open ${getBaseName(file)} there first.`);
    }
  }
  const match = viewer.lines.get(file)?.get(line);
  if (!match?.count) {
    return no(`Line ${count(line)} is not among the lines the Log Viewer has loaded.`);
  }
  if (match.count > 1) {
    return no(`More than one active entry matches line ${count(line)} in ${getBaseName(file)}.`);
  }
  if (match.entry?.timestamp !== null) {
    return no(
      `Line ${count(line)} of this file now has a timestamp in the Log Viewer, so the list of lines without one is out of date.`,
    );
  }
  return { enabled: true, reason: null, name };
}
