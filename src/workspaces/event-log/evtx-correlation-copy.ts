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
import type { ExportPrivacy } from "../../components/dialogs/ExportPrivacyDialog";
import { chainKeyEvidence, type CorrelationChain, type CorrelationChainStrength } from "./evtx-correlation-chains";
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
  /** Events loaded. */
  loadedCount: number;
  /** Text-log entries in the session. */
  textLogCount: number;
  /** Present when a source query or time range scoped the session's open log entries. */
  textLogsScoped?: true;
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

/**
 * Report the scope of the snapshot that supplied the links. A time range can exclude
 * every text line while leaving all Windows events visible.
 */
export function scopeDisclosure(input: ScopeDisclosureInput | null): ScopeDisclosure | null {
  const clipped = input?.textLogsTimeClipped ? "Text log entries were limited to the active time range." : null;
  if (input === null || input.visibleCount === null) return { strengthNote: SCOPE_NOT_KNOWN_NOTICE, textLogNote: clipped };
  if (input.visibleCount >= input.loadedCount) {
    return clipped === null ? null : { strengthNote: clipped, textLogNote: null };
  }
  return {
    strengthNote: `Links and strengths are computed over the ${events(input.visibleCount)} visible. Events outside the view can make an Exact link ambiguous.`,
    textLogNote: clipped ?? (input.textLogCount > 0 && !input.textLogsScoped ? "Text logs are not scoped." : null),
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
        : `Different identifiers group these ${entries}.`;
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
  privacy: ExportPrivacy;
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

function enrollmentRanges(
  text: string,
  enrollmentIds: ReadonlySet<string>,
  maskAllGuids: boolean,
  fallbackCuts?: ReadonlySet<number>,
) {
  const ranges: { start: number; end: number }[] = [];
  if (!maskAllGuids && enrollmentIds.size === 0) return ranges;
  // Native text and identity compaction can leave only a prefix before the digest.
  // Look ahead so a candidate never consumes another overlapping start.
  const candidates = /(?=([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})|([0-9a-f-]{1,35})(\.\.\.\[\d{1,20} bytes; digest=[0-9a-f]{16}\]|…\[truncated:[0-9a-f]{16}\]|\.\.\.))/gi;
  for (const match of text.matchAll(candidates)) {
    const guid = (match[1] ?? match[2])?.toLowerCase();
    if (!guid) continue;
    if (match[1]) {
      if (!maskAllGuids && !enrollmentIds.has(guid)) continue;
    } else {
      if (match[3] === "..." && !fallbackCuts?.has(match.index + guid.length)) continue;
      if (!"xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx".startsWith(guid.replace(/[0-9a-f]/g, "x"))) continue;
      if (!maskAllGuids && !Array.from(enrollmentIds).some((id) => id.startsWith(guid))) continue;
    }
    const start = match.index;
    const end = start + guid.length + (match[3]?.length ?? 0);
    const previous = ranges[ranges.length - 1];
    if (previous && start < previous.end) previous.end = Math.max(previous.end, end);
    else ranges.push({ start, end });
  }
  return ranges;
}

function maskRanges(text: string, ranges: readonly { start: number; end: number }[]): string {
  if (ranges.length === 0) return text;
  const parts: string[] = [];
  let cursor = 0;
  for (const { start, end } of ranges) {
    if (start >= text.length) break;
    parts.push(text.slice(cursor, start));
    // A preview ending inside a protected range stops before its first character.
    if (end > text.length) return parts.join("");
    parts.push("[redacted]");
    cursor = end;
  }
  parts.push(text.slice(cursor));
  return parts.join("");
}

function isFallbackCut(message: string, offset: number): boolean {
  if (!message.startsWith("...", offset)) return false;
  if (offset + 3 !== message.length && !message.startsWith("; ", offset + 3)) return false;
  // Native fallback fields retain 77 scalars after ': ', each at most two UTF-16 units.
  const scalars = Array.from(message.slice(Math.max(0, offset - (2 + 77 * 2)), offset));
  const valueStart = scalars.length - 77;
  return scalars[valueStart - 2] === ":" && scalars[valueStart - 1] === " ";
}

/** Keep short multiline messages intact. Longer previews match the Sequence row. */
function copiedMessage(message: string, enrollmentIds: ReadonlySet<string>, maskAllGuids: boolean): string {
  const fold = message.length > MESSAGE_HEAD_CHARS;
  const protect = maskAllGuids || enrollmentIds.size > 0;
  if (!fold && (!protect || !message.includes("..."))) return message;
  // Look past the cut by at most a GUID prefix and the longest native digest suffix.
  const limit = MESSAGE_HEAD_CHARS + (protect ? 35 + 56 : 1);
  const points: string[] = [];
  const fallbackCuts = new Set<number>();
  let original = 0;
  let displayed = 0;
  let space = false;
  for (const point of message) {
    const start = original;
    original += point.length;
    if (fold && /\s/.test(point)) {
      space = points.length > 0;
      continue;
    }
    if (space) {
      points.push(" ");
      displayed += 1;
    }
    space = false;
    if (protect && point === "." && isFallbackCut(message, start)) fallbackCuts.add(displayed);
    points.push(point);
    displayed += point.length;
    if (points.length >= limit) break;
  }
  const preview = points.join("");
  const clipped = points.length > MESSAGE_HEAD_CHARS;
  if (!clipped && fallbackCuts.size === 0) return preview;
  const ranges = enrollmentRanges(preview, enrollmentIds, maskAllGuids, fallbackCuts);
  const head = clipped ? points.slice(0, MESSAGE_HEAD_CHARS - 1).join("") : preview;
  return maskRanges(head, ranges) + (clipped ? "…" : "");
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
  const enrollmentIds = new Set<string>(input.privacy === "full" ? undefined : chain.revisionEnrollmentIds);
  const remember = (id: string) => enrollmentIds.add(id.trim().replace(/^\{|\}$/g, "").toLowerCase());
  const enrollmentConflicts = new Set<string>();
  let maskTitle = false;
  let maskAllGuids = false;
  if (input.privacy !== "full") {
    maskTitle = chain.titleEnrollmentSensitive === true;
    for (const key of chain.keys) {
      if (key.kind === "enrollmentId") remember(key.value);
    }
    for (const id of chain.copyEnrollment?.ids ?? []) remember(id);
    for (const entry of sequence.entries) {
      const origin = itemsById.get(entry.id)?.origin;
      if (origin?.kind !== "event") continue;
      if (origin.enrollmentId) remember(origin.enrollmentId);
      // Conflicting values are unavailable for individual masking.
      if (origin.identityConflicts?.includes("enrollmentId")) {
        enrollmentConflicts.add(entry.id);
        if (entry.highestSeverity) maskTitle = true;
      }
    }
    // A peer can repeat an enrollment value absent from the conflicting origin.
    maskAllGuids = enrollmentConflicts.size > 0 || chain.copyEnrollment?.conflicted === true;
  }
  const maskEnrollment = (text: string) => maskRanges(text, enrollmentRanges(text, enrollmentIds, maskAllGuids));

  const lines: string[] = [];
  // Check the original boundary so even one visible GUID character is protected.
  if (!maskTitle && chain.titleCut && (maskAllGuids || enrollmentIds.size > 0)) {
    const { id, offset } = chain.titleCut;
    const source = itemsById.get(id)?.message;
    // A duplicate can share the visible head but differ beyond the cut.
    if (source === undefined || chain.titleCut.ambiguous) {
      maskTitle = true;
    } else {
      // Include the longest native digest suffix as in the Sequence preview.
      const radius = 35 + 56;
      const from = Math.max(0, offset - radius);
      const window = source.slice(from, offset + radius);
      const cut = offset - from;
      const fallbackCuts = new Set<number>();
      for (let i = 0; i < window.length; i++) {
        if (window[i] === "." && isFallbackCut(source, from + i)) fallbackCuts.add(i);
      }
      maskTitle = enrollmentRanges(window, enrollmentIds, maskAllGuids, fallbackCuts)
        .some(({ start, end }) => start < cut && end > cut);
    }
  }
  const copiedTitle = maskTitle ? "[redacted]" : chainTitle(chain);
  lines.push(`${STRENGTH_LABELS[chain.strength]}: ${copiedTitle}`);
  const evidence = chainKeyEvidence(chain);
  if (evidence.keys.length > 0) {
    lines.push(`Key: ${evidence.keys.map((key) => `${key.kind} ${key.value}`).join("; ")}`);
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
    [...chain.memberIds, ...chain.unresolvedMemberIds].some((id) => input.gaps.originIds.has(id))
      ? "A coverage gap affects an entry in this chain, so some links may be missing."
      : null,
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
    const message = enrollmentConflicts.has(entry.id)
      ? "[redacted]"
      : copiedMessage(entry.message, enrollmentIds, maskAllGuids);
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
  // Keys can recur in the title, explanation and evidence rows.
  return maskEnrollment(lines.map(indented).join("\n"));
}
