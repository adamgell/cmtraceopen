/**
 * The words the Correlation view says about what it can and cannot show, and the "Copy as text"
 * block (spec 8.11). Pure: strings from the chain model and its view model, nothing else.
 *
 * Evidence first (soul.md): every sentence here is either a count the model holds or a statement
 * of what was NOT loaded, scoped or read. None says one entry caused, followed or explains another:
 * a sequence is ordered by recorded time and says so.
 *
 * No string says an entry is "not placed", "without a timeline position" or carries no timestamp
 * unless `isProvenUnplaced` proves it (the scan finished and the id is on a complete unplaced
 * list). Anything else says "no loaded position", which is true whatever the reason.
 */
import {
  chainKeyEvidence,
  type CorrelationChain,
  type CorrelationChainStrength,
} from "./evtx-correlation-chains";
import { gapsClearCompleteness, type CorrelationGaps } from "./evtx-correlation-gaps";
import {
  chainSequence,
  chainTitle,
  entriesText,
  formatDelta,
  isProvenUnplaced,
  partitionUnplaced,
  whyRows,
  type UnplacedEvidence,
} from "./evtx-correlation-view-model";
import { formatEventTime, timeZoneLabel, type EvtxTimeZoneMode } from "./evtx-time";
import type { TimelineItem } from "./unified-timeline";

export type { UnplacedEvidence };

/** The strength words. They equal `strengths.<s>.label` in evtx-visual-tokens.ts; a test pins that. */
export const STRENGTH_LABELS: Record<CorrelationChainStrength, string> = {
  exact: "Exact",
  candidate: "Candidate",
  ambiguous: "Ambiguous",
  coverageBlocked: "Coverage blocked",
};

const KEY_KIND_LABELS: Record<string, string> = {
  activityId: "ActivityId",
  relatedActivityId: "RelatedActivityId",
  providerChannelEventRecord: "provider, channel and record",
  processStart: "process start",
  sessionId: "SessionId",
  deviceId: "DeviceId",
  enrollmentId: "Enrollment ID",
  userId: "UserId",
  secondary: "secondary identifier",
};

export function keyKindLabel(kind: string): string {
  return KEY_KIND_LABELS[kind] ?? kind;
}

function count(value: number): string {
  return value.toLocaleString();
}

function events(value: number): string {
  return `${count(value)} ${value === 1 ? "event" : "events"}`;
}

// ---- scope and completeness ---------------------------------------------------------------------

export interface ScopeDisclosureInput {
  /** Visible Windows events, or null when no event count is available. */
  visibleCount: number | null;
  /** Archived text rows in the record grid, separate from open log entries. */
  visibleTextCount?: number;
  /** Filters other than the active time range excluded loaded archive text rows. */
  archivedTextScoped?: true;
  /** Events loaded. */
  loadedCount: number;
  /** Text-log entries in the session. */
  textLogCount: number;
  /** Present when a source query or time range scoped the session's open log entries. */
  textLogsScoped?: true;
  /** A source query excluded at least one open log entry before time filtering. */
  openLogsSourceClipped?: true;
  /** The active time range excluded at least one otherwise eligible log entry. */
  textLogsTimeClipped?: true;
}

export interface ScopeDisclosure {
  /** Always present when the view is narrowed. */
  strengthNote: string;
  /** Additional text-log scope information when the main note is about Windows events. */
  textLogNote: string | null;
}

/**
 * Said when the scope the model was built from is not known. Not knowing it is not the same as
 * nothing being narrowed, so the disclosure is shown, not left out.
 */
export const SCOPE_NOT_KNOWN_NOTICE =
  "The events this model was built from are not known here, so events outside them may make an Exact link ambiguous.";

function textExclusions(input: ScopeDisclosureInput | null) {
  const archived = input?.archivedTextScoped ? "The current filters excluded archived text log entries." : null;
  const clipped = [
    input?.openLogsSourceClipped && "The source filter excluded open text log entries.",
    input?.textLogsTimeClipped && "Text log entries were limited to the active time range.",
  ].filter(Boolean).join(" ") || null;
  return { archived, clipped };
}

export function textExclusionDisclosure(input: ScopeDisclosureInput): ScopeDisclosure | null {
  const { archived, clipped } = textExclusions(input);
  if (archived) return { strengthNote: archived, textLogNote: clipped };
  return clipped === null ? null : { strengthNote: clipped, textLogNote: null };
}

/**
 * Report the scope of the snapshot that supplied the links. A time range can exclude
 * every text line while leaving all Windows events visible.
 */
export function scopeDisclosure(input: ScopeDisclosureInput | null): ScopeDisclosure | null {
  if (input && input.visibleCount !== null && input.visibleCount >= input.loadedCount) {
    return textExclusionDisclosure(input);
  }
  const { archived, clipped } = textExclusions(input);
  if (input === null || input.visibleCount === null) {
    return { strengthNote: SCOPE_NOT_KNOWN_NOTICE, textLogNote: [archived, clipped].filter(Boolean).join(" ") || null };
  }
  const unscoped = input.textLogCount > 0 && !input.textLogsScoped
    ? archived ? "Open text logs are not scoped." : "Text logs are not scoped."
    : null;
  return {
    strengthNote: `Links and strengths are computed over the ${events(input.visibleCount)} visible. Events outside the view can make an Exact link ambiguous.`,
    textLogNote: [archived, clipped ?? unscoped].filter(Boolean).join(" ") || null,
  };
}

export interface EdgeInputState {
  edgeInputComplete: boolean;
  unloadedEdgeCount: number;
}

/**
 * The paged-and-bounded notice (spec 8.11). Null only when every edge is loaded. With a known
 * shortfall it says how many edges were left out; with an unknown total it says the total is not
 * known, and never "0 omitted".
 */
export function edgeInputNotice(state: EdgeInputState): string | null {
  if (state.edgeInputComplete) return null;
  return state.unloadedEdgeCount > 0
    ? `Correlation details are paged and bounded: ${count(state.unloadedEdgeCount)} correlation ${state.unloadedEdgeCount === 1 ? "edge was" : "edges were"} not loaded, so chains may be incomplete.`
    : "Correlation details are paged and bounded: the number of correlation edges in this session is not known, so chains may be incomplete.";
}

/**
 * The notice for the engine's correlation coverage gaps (`gapsClearCompleteness`), or null when
 * nothing about them stops the view from being whole. A missing link is a coverage state, not
 * proof of no link, so the notice says only that some entries may not have been correlated.
 */
export function coverageGapNotice(gaps: CorrelationGaps): string | null {
  if (!gapsClearCompleteness(gaps)) return null;
  const tail = "so some entries may not have been correlated and chains may be incomplete.";
  if (gaps.global && gaps.previewCut) {
    return `The engine limited correlation and may report more coverage gaps than are listed, ${tail}`;
  }
  if (gaps.global) return `The engine limited correlation, ${tail}`;
  if (gaps.sourceLoadFailed) return `Could not load all coverage gap sources after repeated attempts, ${tail}`;
  return `More coverage gaps may exist than are listed, ${tail}`;
}

export function chainGapNotice(chain: CorrelationChain, gaps: CorrelationGaps): string | null {
  if (!gaps.originIds.size) return null;
  const affected = (id: string) => gaps.originIds.has(id);
  return chain.memberIds.some(affected) || chain.unresolvedMemberIds.some(affected)
    ? "A coverage gap affects an entry in this chain, so some links may be missing."
    : null;
}

export interface ScanNoticeInput {
  state: "idle" | "running" | "complete" | "incomplete";
  stoppedBy: "budget" | "error" | null;
  error: string | null;
}

/** An interrupted scan alone cannot establish whether any positions are missing. */
export function scanNotice(scan: ScanNoticeInput): string | null {
  if (scan.state !== "incomplete") return null;
  const tail = "so some entries may have no loaded timeline position.";
  if (scan.stoppedBy === "budget") return `Reading the timeline stopped at its memory limit, ${tail}`;
  if (scan.stoppedBy === "error") {
    return `Reading the timeline stopped on an error${scan.error === null ? "" : ` (${scan.error})`}, ${tail}`;
  }
  return `Reading the timeline did not finish, ${tail}`;
}

/** The failure of an edge page, or null. Its consequence (fewer edges) is `edgeInputNotice`'s. */
export function edgeErrorNotice(error: string | null): string | null {
  return error === null ? null : `Loading correlation edges stopped on an error (${error}).`;
}

/** The 100-row cap line (spec 8.11), or null when no row was dropped by the cap. */
export function renderCapNotice(input: {
  shown: number;
  totalCount: number;
  omittedCount: number;
}): string | null {
  return input.omittedCount > 0
    ? `Showing the first ${count(input.shown)} of ${count(input.totalCount)}; ${count(input.omittedCount)} omitted.`
    : null;
}

/**
 * Why a chain has members that are not on the plot, or null when all are. "No timestamp" is said
 * only when it is PROVEN for every one of them (`isProvenUnplaced`). Otherwise the sentence says
 * only that no position was loaded, and that they are not drawn.
 */
export function unresolvedNotice(
  chain: Pick<CorrelationChain, "unresolvedMemberIds" | "memberCount">,
  evidence: UnplacedEvidence,
): string | null {
  const missing = chain.unresolvedMemberIds.length;
  if (missing === 0) return null;
  const proven = chain.unresolvedMemberIds.every((id) => isProvenUnplaced(id, evidence));
  const subject = `${count(missing)} of ${count(chain.memberCount)} entries`;
  if (missing === 1) {
    return proven
      ? `${subject} carries no timestamp, so it is not placed on the plot.`
      : `${subject} has no loaded timeline position, so it is not drawn on the plot.`;
  }
  return proven
    ? `${subject} carry no timestamp, so they are not placed on the plot.`
    : `${subject} have no loaded timeline position, so they are not drawn on the plot.`;
}

/** The line after the plot when a cap left entries or connectors undrawn. Null when none was. */
export function plotOmissionNotice(input: {
  omittedMarkers: number;
  omittedConnectors: number;
}): string | null {
  const parts: string[] = [];
  if (input.omittedMarkers > 0) {
    parts.push(
      `${count(input.omittedMarkers)} ${input.omittedMarkers === 1 ? "entry is" : "entries are"} listed in Sequence but not drawn`,
    );
  }
  if (input.omittedConnectors > 0) {
    parts.push(
      `${count(input.omittedConnectors)} ${input.omittedConnectors === 1 ? "connector is" : "connectors are"} not drawn`,
    );
  }
  return parts.length === 0 ? null : `${parts.join("; ")}.`;
}

// ---- why ----------------------------------------------------------------------------------------

/** An ambiguous or coverage blocked row is not a link, so it is never headed as one. */
export function whyHeading(strength: CorrelationChainStrength, partial = false): string {
  if (partial) return "Link evidence";
  return strength === "exact" || strength === "candidate"
    ? "Why these are linked"
    : "Why this is not a link";
}

const GAP_REASONS_SHOWN = 3;

/** One plain sentence generated from the row's keys, strength and gaps. */
export function whyStatement(
  chain: Pick<CorrelationChain, "strength" | "keys" | "memberCount" | "coverageGaps" | "edges">,
  { keys, partial } = chainKeyEvidence(chain),
): string {
  const entries = entriesText(chain.memberCount);
  if (partial !== null) {
    if (partial.backed === 0) {
      const link = chain.strength === "candidate" ? "a candidate link" : "an exact link";
      return `The loaded evidence does not establish ${link} between these ${entries}.`;
    }
    return `Loaded evidence supports ${count(partial.backed)} of ${count(partial.total)} pairs.`;
  }
  const only = keys.length === 1 ? keys[0] : undefined;
  switch (chain.strength) {
    case "exact":
      return only !== undefined
        ? `One ${keyKindLabel(only.kind)} value matches across ${entries} on one machine.`
        : `${count(keys.length)} identifier values link these ${entries}.`;
    case "candidate": {
      if (chain.memberCount !== 2) {
        return `At least one pair in this chain of ${entries} has a candidate link. The chain remains unconfirmed.`;
      }
      const identifier = only?.kind === "secondary" ? "A secondary identifier" : "An identifier";
      return `${identifier} matches across 2 entries. This is a candidate link, not a confirmed one.`;
    }
    case "ambiguous": {
      const group = only !== undefined
        ? `The ambiguous group of ${entries} includes ${keyKindLabel(only.kind)} ${only.value}.`
        : keys.length > 1
          ? `Different identifiers group these ${entries}.`
          : `The group of ${entries} is ambiguous.`;
      const gap = chain.coverageGaps.length > 0
        ? " A coverage gap indicates incomplete evidence for this group."
        : "";
      return `${group} No single link between two of them is established.${gap}`;
    }
    case "coverageBlocked": {
      const reasons = chain.coverageGaps.map((gap) => gap.reason);
      const shown = reasons.slice(0, GAP_REASONS_SHOWN).join("; ");
      const rest = reasons.length - GAP_REASONS_SHOWN;
      return `A coverage gap stops a link between these ${entries}${shown === "" ? "." : `: ${shown}${rest > 0 ? `; and ${count(rest)} more` : ""}.`}`;
    }
  }
}

// ---- copy as text -------------------------------------------------------------------------------

export interface ChainCopyInput {
  chain: CorrelationChain;
  itemsById: ReadonlyMap<string, TimelineItem>;
  timeZoneMode: EvtxTimeZoneMode;
  scope: ScopeDisclosure | null;
  edgeInput: EdgeInputState;
  gaps: CorrelationGaps;
  scan: ScanNoticeInput;
  unplaced: UnplacedEvidence;
}

const MESSAGE_HEAD_CHARS = 140;

/** Keep short multiline messages intact. Longer previews match the Sequence row. */
function copiedMessage(message: string): string {
  if (message.length <= MESSAGE_HEAD_CHARS) return message;
  const points: string[] = [];
  let space = false;
  for (const point of message) {
    if (/\s/.test(point)) {
      space = points.length > 0;
      continue;
    }
    if (space) points.push(" ");
    space = false;
    points.push(point);
    if (points.length > MESSAGE_HEAD_CHARS) {
      return points.slice(0, MESSAGE_HEAD_CHARS - 1).join("") + "…";
    }
  }
  return points.join("");
}

function indented(line: string): string {
  return line.replace(/\r\n|[\r\n\v\f\u0085\u2028\u2029]/g, "\n      ");
}

/**
 * The selected row as plain text: its title and strength, keys, span, what was left out, the
 * sequence with offsets from the first entry, and the evidence rows. The same data and the same
 * notices as the screen, so a pasted copy cannot read as more certain than the view.
 */
export function chainCopyText(input: ChainCopyInput): string {
  const { chain, itemsById, timeZoneMode } = input;
  const sequence = chainSequence(chain, itemsById);
  const lines = [`${STRENGTH_LABELS[chain.strength]}: ${chainTitle(chain)}`];
  const evidence = chainKeyEvidence(chain);
  if (evidence.keys.length > 0) {
    const label = chain.strength === "ambiguous" || chain.strength === "coverageBlocked"
      ? "Reported key (no link)"
      : "Key";
    lines.push(`${label}: ${evidence.keys.map((key) => `${key.kind} ${key.value}`).join("; ")}`);
  }
  const startMs = sequence.entries[0]?.timestampMs;
  const endMs = sequence.entries[sequence.entries.length - 1]?.timestampMs;
  const startZone = timeZoneLabel(timeZoneMode, startMs);
  const endZone = endMs === undefined ? startZone : timeZoneLabel(timeZoneMode, endMs);
  const changesZone = startZone !== endZone;
  const instant = (ms: number) => formatEventTime(ms, timeZoneMode) +
    (changesZone ? ` (${timeZoneLabel(timeZoneMode, ms)})` : "");
  lines.push(`Time zone: ${changesZone ? `${startZone} to ${endZone}` : startZone}`);
  lines.push(
    startMs === undefined || endMs === undefined
      ? "Span: not known, no entry of this chain has a loaded timeline position"
      : `Span: ${instant(startMs)} to ${instant(endMs)}`,
  );
  const parts = partitionUnplaced(sequence.itemlessIds, input.unplaced);
  lines.push(
    `Entries: ${count(chain.memberCount)} (${[
      `${count(sequence.entries.length)} placed`,
      ...(parts.proven.length > 0 ? [`${count(parts.proven.length)} not placed`] : []),
      ...(parts.unknown.length > 0
        ? [`${count(parts.unknown.length)} with no loaded position`]
        : []),
    ].join(", ")})`,
  );
  for (const note of [
    input.scope?.strengthNote ?? null,
    input.scope?.textLogNote ?? null,
    edgeInputNotice(input.edgeInput),
    coverageGapNotice(input.gaps),
    chainGapNotice(chain, input.gaps),
    // The warning belongs in the copy. Native error details can include local paths.
    scanNotice({ ...input.scan, error: null }),
    unresolvedNotice(chain, input.unplaced),
  ]) {
    if (note !== null) lines.push(note);
  }

  lines.push("", "Sequence (ordered by recorded time; order is not evidence of cause)");
  if (sequence.entries.length === 0) lines.push("  No entry has a loaded timeline position.");
  for (const entry of sequence.entries) {
    const when =
      entry.index === 0
        ? instant(entry.timestampMs)
        : `+${formatDelta(entry.offsetMs)}`;
    const projection = itemsById.get(entry.id)?.messageProjected ? "  [projected message]" : "";
    const message = copiedMessage(entry.message);
    lines.push(
      `  ${entry.index + 1}. ${when}  ${entry.level}${projection}  ${entry.entry}  [${entry.laneLabel}]  ${message}`,
    );
    if (entry.sameTimeAsPrevious) {
      // Four spaces distinguish this notice from the six-space indent on content continuations.
      lines.push("    same timestamp as the entry above; their order is not established");
    }
  }
  for (const [heading, ids] of [
    ["Entries without a timeline position:", parts.proven],
    ["Entries with no loaded timeline position:", parts.unknown],
  ] as const) {
    if (ids.length > 0) lines.push(`  ${heading} ${count(ids.length)}`);
  }

  lines.push("", whyHeading(chain.strength, evidence.partial !== null), whyStatement(chain, evidence));
  const rows = whyRows(chain, itemsById, input.unplaced);
  if (rows.length === 0) lines.push("  No evidence row was loaded for this row.");
  for (const row of rows) lines.push(`  ${row.entry}: ${row.field} = ${row.value}`);
  return lines.map(indented).join("\n");
}
