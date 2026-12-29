/**
 * Correlation chain model for the Event Logs workbench (spec section 8.11, decision Q-4).
 *
 * Pure: no React, no stores, no IO. Turns the unified timeline's correlation edges into the rows
 * the Correlation view and the rail show, and nothing more than those edges support.
 *
 * Rules, all enforced here:
 * - Every timeline edge is one observation about an unordered pair of entries. Observations are
 *   reduced to ONE relation per pair, taking the WEAKEST label (exact > candidate > ambiguous >
 *   coverageBlocked). A non-linking observation (ambiguous or coverageBlocked) therefore vetoes a
 *   link, and the same link seen twice is still one edge.
 * - A chain is a connected component over pairs labeled `exact` or `candidate`. Its strength is
 *   its weakest relation.
 * - `ambiguous` and `coverageBlocked` relations never merge components. They are collapsed by the
 *   exact key (label, sorted member set): a backend ambiguous group of N ids arrives as N(N-1)/2
 *   pairwise edges that all share one member set and so become ONE row. Overlapping but unequal
 *   member sets are never merged.
 * - The backend produces no timestamp-only or not-causal edge, and the decoder rejects them (D7).
 *   Diagnosis correlations are a redacted, truncated projection of the same edges and are not an
 *   input here.
 */

import { getBaseName } from "../../lib/file-paths";
import type { DiagnosisFindingClass } from "./types";
import {
  TIMELINE_SEVERITY_RANK,
  timelineOriginId,
  type TimelineCorrelationEdge,
  type TimelineCorrelationKey,
  type TimelineCoverageGap,
  type TimelineItem,
} from "./unified-timeline";

/** Same bound as `UNPLACED_PREVIEW_LIMIT` in `UnifiedTimelineView`. */
export const CORRELATION_CHAIN_RENDER_LIMIT = 100;

const TITLE_HEAD_LIMIT = 80;

export type CorrelationChainStrength =
  | "exact"
  | "candidate"
  | "ambiguous"
  | "coverageBlocked";

/** Strongest first. A higher index is a weaker label and wins a contradiction. */
export const STRENGTH_ORDER: readonly CorrelationChainStrength[] = [
  "exact",
  "candidate",
  "ambiguous",
  "coverageBlocked",
];

export interface CorrelationEvidenceRow {
  originId: string;
  field: string;
  value: string;
}

/**
 * A diagnosis finding reduced to what the chain title needs.
 *
 * `originIds` must be EXACT timeline origin ids. They must never be rebuilt from redacted
 * diagnosis evidence, or from partial tuples such as event id + record id: that is weak identity
 * (ADR-002) and can attach a title to the wrong chain. Callers pass `[]` until the owner decides
 * how to restore that join.
 */
export interface ChainFindingCoverage {
  findingId: string;
  title: string;
  originIds: readonly string[];
  /**
   * Required, mirroring `DiagnosisFinding.class`: a caller that drops it gets a type error rather
   * than a finding that silently competes for titles. Only `TITLE_CONCLUSION_CLASSES` may title a
   * chain; any other value, including one this build does not know, is ignored for titles.
   *
   * When several findings cover a chain, a `confirmedFailure` wins over every other class, then
   * the lowest `findingId` wins.
   */
  findingClass: DiagnosisFindingClass;
}

export interface CorrelationChainInput {
  /** Placed timeline items, used for titles, spans and member order. */
  items: readonly TimelineItem[];
  /** All loaded occurrences for masking only, including rows without a verified position. */
  maskingInputs?: readonly Pick<TimelineItem, "origin">[];
  /** Masking evidence from validated lookups of this first page, including earlier attempts. */
  enrollmentMasks?: ReadonlyMap<string, string | null>;
  /**
   * The edges that were loaded. The backend reply carries a bounded preview (at most 100 edges
   * within a byte budget), so this can be a prefix of the session's edges.
   */
  timelineEdges: readonly TimelineCorrelationEdge[];
  /**
   * Every timeline edge the session holds (the backend `totalEdges`), loaded or not. Required so a
   * bounded preview cannot be mistaken for the whole set. Compared with `timelineEdges.length`
   * to fill `edgeInputComplete` and `unloadedEdgeCount`.
   */
  totalTimelineEdges: number;
  findings: readonly ChainFindingCoverage[];
}

export interface CorrelationChainEdge {
  /** Endpoints are ordered (`left` <= `right`); `right` is null only for a relation with candidates. */
  left: string;
  right: string | null;
  /** The reduced label of this pair, after every observation of it was combined. */
  strength: CorrelationChainStrength;
  /** Present when some linking observations contributed keys without evidence. */
  supportedKeys?: TimelineCorrelationKey[];
  keys: TimelineCorrelationKey[];
  candidateIds: string[];
  /** Rows validated against their own observation before pair reduction. */
  evidence: CorrelationEvidenceRow[];
}

export interface CorrelationChain {
  id: string;
  strength: CorrelationChainStrength;
  /**
   * Resolved members only (those present in `items`), in timestamp order, ties broken by id.
   * The view must mark a chain partial whenever `unresolvedMemberIds` is non-empty.
   */
  memberIds: string[];
  /** Members with no loaded timeline item, sorted by id. They are never given a position. */
  unresolvedMemberIds: string[];
  /** Total members, resolved and unresolved. Drives the "{n} entries" label and the row order. */
  memberCount: number;
  edges: CorrelationChainEdge[];
  keys: TimelineCorrelationKey[];
  evidence: CorrelationEvidenceRow[];
  /** De-duplicated, sorted union of the coverage gaps of this row's edges. */
  coverageGaps: TimelineCoverageGap[];
  /** From resolved members only. Null when none is resolved. */
  startMs: number | null;
  endMs: number | null;
  /** D19. From resolved members only. Null when none is resolved. */
  title: string | null;
  /** The original title came from an event with known or conflicting enrollment IDs. */
  titleEnrollmentSensitive?: true;
  /** Source and UTF-16 offset of a genuine message-head cut, excluding the added dots. */
  titleCut?: { id: string; offset: number; ambiguous?: true };
  /** Masking evidence from every occurrence, including duplicates omitted from the view. */
  copyEnrollment?: { ids: string[]; conflicted: boolean };
  /** Shared masking evidence only. Never contributes timeline keys or chain members. */
  revisionEnrollmentIds?: ReadonlySet<string>;
}

/** One reduced exact or candidate pair: the unit the links index counts partners from. */
export interface CorrelationLinkedPair {
  /** Endpoints are ordered (`left` < `right`). */
  left: string;
  right: string;
  /** The reduced label of this pair, after every observation of it was combined. */
  strength: "exact" | "candidate";
}

export interface CorrelationChainModel {
  /** Members affected by a directly observed enrollment conflict, before the display limit. */
  enrollmentConflictMembers?: ReadonlySet<string>;
  /** Ordered rows, capped at `CORRELATION_CHAIN_RENDER_LIMIT`. */
  chains: CorrelationChain[];
  /** Rows before the 100-row render cap. This is NOT about edges that were never loaded. */
  totalCount: number;
  /** Rows dropped by the 100-row render cap only. See `unloadedEdgeCount` for unloaded edges. */
  omittedCount: number;
  /**
   * True only when `totalTimelineEdges` is a non-negative safe integer equal to the number of
   * loaded edges. False when edges are missing (the chains were built from a bounded preview and
   * more may exist) and also when the total is contradictory (below the loaded count) or invalid
   * (NaN, infinite, negative, fractional): coverage states are not success evidence. Drives the
   * spec 8.11 "paged and bounded" copy.
   */
  edgeInputComplete: boolean;
  /**
   * Timeline edges the session holds that were not loaded into this model: never negative, and 0
   * when the total is contradictory or invalid (see `edgeInputComplete`, which is false then).
   */
  unloadedEdgeCount: number;
  /** Rows per strength before the cap, after collapsing. */
  counts: Record<CorrelationChainStrength, number>;
  /**
   * Every reduced exact or candidate pair, NOT capped by `CORRELATION_CHAIN_RENDER_LIMIT` (that cap
   * trims `chains` only), in the model's deterministic pair order. A pair that any observation
   * labelled ambiguous or coverage blocked is not here: the weakest label already vetoed it.
   */
  linkedPairs: CorrelationLinkedPair[];
  /**
   * Reduced pairs that cannot link two entries: fewer than 2 distinct member ids, or an exact or
   * candidate relation with a missing, blank or repeated endpoint. Counted once per reduced pair.
   */
  ignoredRelationCount: number;
}

/** Code-unit order, so a sort does not depend on the locale. The one comparator of the correlation modules. */
export function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareNullableNumber(a: number | null, b: number | null): number {
  if (a === b) return 0;
  if (a === null) return 1;
  if (b === null) return -1;
  return a - b;
}

// Same length-prefixed convention as `timelineKeyPart` in unified-timeline.ts, so a value that
// contains a separator can never collide with a different tuple.
const utf8Encoder = new TextEncoder();
function keyPart(value: string): string {
  return `${utf8Encoder.encode(value).length}:${value}`;
}

function keyOf(...parts: readonly string[]): string {
  return parts.map(keyPart).join("|");
}

function strengthIndex(strength: CorrelationChainStrength): number {
  return STRENGTH_ORDER.indexOf(strength);
}

function isLinking(
  strength: CorrelationChainStrength,
): strength is "exact" | "candidate" {
  return strength === "exact" || strength === "candidate";
}

/** One reduced relation: every observation of one ordered pair, combined. */
interface Relation extends CorrelationChainEdge {
  gaps: TimelineCoverageGap[];
}

type LinkedRelation = Relation & CorrelationLinkedPair;

function isLinkedRelation(relation: Relation): relation is LinkedRelation {
  const { left, right, strength } = relation;
  return (
    isLinking(strength) &&
    right !== null &&
    left !== right &&
    left.trim() !== "" &&
    right.trim() !== ""
  );
}

function orderEndpoints(
  left: string,
  right: string | null,
): { left: string; right: string | null } {
  return right !== null && right < left
    ? { left: right, right: left }
    : { left, right };
}

export function timelineEdgeStrength(edge: TimelineCorrelationEdge): CorrelationChainStrength {
  if (edge.strength === "ambiguous") {
    // Ambiguous stays ambiguous even when the edge also carries a coverage gap.
    return "ambiguous";
  }
  if (edge.coverage.state === "gap") return "coverageBlocked";
  if (edge.strength === "exact" && edge.key.kind === "secondary") {
    // A secondary key is a candidate identifier and can never be stronger than candidate.
    return "candidate";
  }
  return edge.strength;
}

function evidenceKey(kind: string, value: string): string {
  return keyOf(kind === "relatedActivityId" ? "activityId" : kind, value);
}

/** Validate each observation before reduction can combine distinct keys on one pair. */
export function evidenceForEdge(edge: CorrelationChainEdge): CorrelationEvidenceRow[] {
  const candidates = !isLinking(edge.strength) && edge.candidateIds.length
    ? new Set(edge.candidateIds) : undefined;
  if (edge.right === null && !candidates) return [];
  const keys = new Set(edge.keys.map(({ kind, value }) => evidenceKey(kind, value)));
  return edge.evidence.filter(({ originId, field, value }) =>
    (originId === edge.left || originId === edge.right || candidates?.has(originId)) &&
    keys.has(evidenceKey(field, value)),
  );
}

/** A reduced pair can carry keys from observations that supplied no matching evidence. */
export function supportedKeysForEdge(edge: CorrelationChainEdge): TimelineCorrelationKey[] {
  const supported = new Set(evidenceForEdge(edge).map(({ field, value }) => evidenceKey(field, value)));
  return (edge.supportedKeys ?? edge.keys).filter(({ kind, value }) => supported.has(evidenceKey(kind, value)));
}

/** Count each reduced pair once, even when several keys support that pair. */
export function chainKeyEvidence(
  chain: Pick<CorrelationChain, "strength" | "keys" | "edges">,
) {
  if (!isLinking(chain.strength)) return { keys: chain.keys, partial: null };
  const supported = new Set<string>();
  let backed = 0;
  for (const edge of chain.edges) {
    const keys = supportedKeysForEdge(edge);
    if (keys.length === 0) continue;
    backed += 1;
    for (const key of keys) supported.add(relationKeyId(key));
  }
  return {
    keys: chain.keys.filter((key) => supported.has(relationKeyId(key))),
    partial: backed > 0 && backed === chain.edges.length ? null : { backed, total: chain.edges.length },
  };
}

function classifyTimelineEdge(edge: TimelineCorrelationEdge): Relation {
  const gap = edge.coverage.gap;
  const relation: Relation = {
    ...orderEndpoints(edge.fromId, edge.toId),
    strength: timelineEdgeStrength(edge),
    // The backend omits fromId. Both endpoints already belong to the unordered pair.
    candidateIds: edge.candidateIds.filter((id) => id !== edge.fromId && id !== edge.toId),
    keys: [{ kind: edge.key.kind, value: edge.key.value }],
    evidence: edge.evidence.map(({ originId, field, value }) => ({
      originId,
      field,
      value,
    })),
    gaps:
      edge.coverage.state === "gap" && gap !== undefined && gap !== null
        ? [{ source: gap.source, reason: gap.reason }]
        : [],
  };
  relation.evidence = evidenceForEdge(relation);
  return relation;
}

function relationKeyId(key: TimelineCorrelationKey): string {
  return keyOf(key.kind, key.value);
}

export function evidenceId(row: CorrelationEvidenceRow): string {
  return keyOf(row.originId, row.field, row.value);
}

function gapId(gap: TimelineCoverageGap): string {
  return keyOf(gap.source, gap.reason);
}

function uniqueSorted<T>(values: readonly T[], id: (value: T) => string): T[] {
  const byId = new Map<string, T>();
  for (const value of values) byId.set(id(value), value);
  return [...byId.entries()]
    .sort(([a], [b]) => compareStrings(a, b))
    .map(([, value]) => value);
}

function uniqueSortedStrings(values: Iterable<string>): string[] {
  return [...new Set(values)].sort(compareStrings);
}

function combine(relations: readonly Relation[]): Relation {
  const first = relations[0] as Relation;
  let strength = first.strength;
  for (const relation of relations) {
    if (strengthIndex(relation.strength) > strengthIndex(strength)) {
      strength = relation.strength;
    }
  }
  return {
    left: first.left,
    right: first.right,
    strength,
    candidateIds: uniqueSortedStrings(relations.flatMap((r) => r.candidateIds)),
    // Each observation's evidence was validated against its own key before reduction.
    ...(isLinking(strength) && relations.some((r) => r.evidence.length === 0)
      ? { supportedKeys: uniqueSorted(relations.flatMap((r) => r.evidence.length ? r.keys : []), relationKeyId) }
      : {}),
    keys: uniqueSorted(
      relations.flatMap((r) => r.keys),
      relationKeyId,
    ),
    evidence: uniqueSorted(
      relations.flatMap((r) => r.evidence),
      evidenceId,
    ),
    gaps: uniqueSorted(
      relations.flatMap((r) => r.gaps),
      gapId,
    ),
  };
}

function pairKey({ left, right }: Pick<Relation, "left" | "right">): string {
  return right === null ? keyOf(left, "-") : keyOf(left, "+", right);
}

/** Reduces observations to one relation per ordered pair, taking the weakest label. */
function reduceByPair(observations: readonly Relation[]): Relation[] {
  const byPair = new Map<string, Relation[]>();
  for (const observation of observations) {
    const key = pairKey(observation);
    const group = byPair.get(key);
    if (group === undefined) byPair.set(key, [observation]);
    else group.push(observation);
  }
  return [...byPair.entries()]
    .sort(([a], [b]) => compareStrings(a, b))
    .map(([, group]) => combine(group));
}

function memberSet(relation: Relation): string[] {
  return uniqueSortedStrings([
    relation.left,
    ...(relation.right === null ? [] : [relation.right]),
    ...relation.candidateIds,
  ]);
}

class DisjointSet {
  private readonly parent = new Map<string, string>();

  find(id: string): string {
    let root = id;
    for (;;) {
      const next = this.parent.get(root);
      if (next === undefined || next === root) break;
      root = next;
    }
    this.parent.set(id, root);
    return root;
  }

  union(a: string, b: string): void {
    const rootA = this.find(a);
    const rootB = this.find(b);
    if (rootA !== rootB) this.parent.set(rootA, rootB);
  }
}

function messageHead(message: string): { head: string; cut?: number } {
  const line =
    message
      .split(/\r?\n/)
      .map((part) => part.trim())
      .find((part) => part !== "") ?? "";
  // Count code points, not UTF-16 units, so a cut never lands inside a surrogate pair.
  const points = Array.from(line);
  if (points.length <= TITLE_HEAD_LIMIT) return { head: line };
  const prefix = points.slice(0, TITLE_HEAD_LIMIT - 3).join("");
  return { head: `${prefix}...`, cut: message.indexOf(line) + prefix.length };
}

/**
 * A log line is named by its FILE, never by `origin.source`: for a CCM line `source` is the code
 * file that wrote it (`entry.source_file`), so two unrelated logs would read alike.
 */
function itemLabel(item: TimelineItem): string {
  return item.origin.kind === "event"
    ? item.origin.eventIdMissing ? "(no event ID)" : String(item.origin.eventId)
    : `${getBaseName(item.origin.file) || item.origin.file} · line ${item.origin.line}`;
}

/** D19: highest-severity member, ties broken by earliest timestamp, then by id. */
function derivedTitle(
  memberIds: readonly string[],
  itemsById: ReadonlyMap<string, TimelineItem>,
): Pick<CorrelationChain, "title" | "titleEnrollmentSensitive" | "titleCut"> {
  let bestId: string | null = null;
  let best: TimelineItem | null = null;
  for (const id of memberIds) {
    const item = itemsById.get(id);
    if (item === undefined) continue;
    if (best === null || bestId === null) {
      best = item;
      bestId = id;
      continue;
    }
    const rank =
      TIMELINE_SEVERITY_RANK[item.severity] -
      TIMELINE_SEVERITY_RANK[best.severity];
    if (
      rank > 0 ||
      (rank === 0 &&
        (item.timestampMs < best.timestampMs ||
          (item.timestampMs === best.timestampMs && id < bestId)))
    ) {
      best = item;
      bestId = id;
    }
  }
  if (best === null || bestId === null) return { title: null };
  const { head, cut } = messageHead(best.message);
  if (head === "") return { title: itemLabel(best) };
  const title = `${itemLabel(best)} · ${head}`;
  const { origin } = best;
  if (origin.kind === "event" && (origin.enrollmentId || origin.identityConflicts?.includes("enrollmentId"))) {
    return { title, titleEnrollmentSensitive: true };
  }
  return cut === undefined ? { title } : { title, titleCut: { id: bestId, offset: cut } };
}

/**
 * The finding classes that state a conclusion, and so may lend their title to a chain. This is an
 * allow-list over `DiagnosisFindingClass` (`types.ts`): `coverageGap`, `contradictoryEvidence` and
 * `unknown` describe the absence or contradiction of a conclusion and are left out, as is any
 * class added later, so a new class fails closed until someone lists it here.
 */
const TITLE_CONCLUSION_CLASSES: ReadonlySet<string> = new Set<DiagnosisFindingClass>([
  "confirmedFailure",
  "likelyContributor",
  "symptom",
  "recovered",
]);

/**
 * Picks the title of the finding that covers the whole chain.
 *
 * Covers ALL members, resolved or not: a finding must account for the whole chain.
 *
 * Only the allow-listed conclusion classes may title a chain: never `coverageGap`,
 * `contradictoryEvidence`, `unknown`, an unset class or a class this build does not know.
 * A `contradictoryEvidence` finding that covers the whole chain vetoes every title.
 * Callers pass `originIds: []` today, so this never fires in the app. When the owner restores
 * the finding join (decision B on #838), keep this restriction: a finding that says "we
 * could not see" or "the evidence conflicts" must not be shown as the name of a correlated chain.
 */
function coveringFindingTitle(
  allMemberIds: readonly string[],
  findings: readonly ChainFindingCoverage[],
): string | null {
  const classRank = (finding: ChainFindingCoverage) =>
    finding.findingClass === "confirmedFailure" ? 0 : 1;
  const coversChain = (finding: ChainFindingCoverage) => {
    const covered = new Set(finding.originIds);
    return allMemberIds.every((id) => covered.has(id));
  };
  // A covering conflict means no terminal conclusion is asserted (the backend overview ranks
  // contradictoryEvidence before confirmedFailure), so no conclusion may name the chain. A
  // conflict that covers only part of the chain does not veto yet: that is left to owner
  // decision B on #838, together with the rest of the finding join.
  if (
    findings.some(
      (finding) =>
        finding.findingClass === "contradictoryEvidence" && coversChain(finding),
    )
  ) {
    return null;
  }
  const covering = findings
    .filter(
      (finding) =>
        TITLE_CONCLUSION_CLASSES.has(finding.findingClass) &&
        coversChain(finding),
    )
    .sort(
      (a, b) =>
        classRank(a) - classRank(b) || compareStrings(a.findingId, b.findingId),
    );
  return covering[0]?.title ?? null;
}

function span(
  memberIds: readonly string[],
  itemsById: ReadonlyMap<string, TimelineItem>,
): { startMs: number | null; endMs: number | null } {
  let startMs: number | null = null;
  let endMs: number | null = null;
  for (const id of memberIds) {
    const timestamp = itemsById.get(id)?.timestampMs;
    if (timestamp === undefined) continue;
    startMs = startMs === null ? timestamp : Math.min(startMs, timestamp);
    endMs = endMs === null ? timestamp : Math.max(endMs, timestamp);
  }
  return { startMs, endMs };
}

/**
 * Keeps one item per origin id, independent of input order: earliest timestamp, then the
 * higher severity, then the message, then the serialized origin. The id is equal by construction,
 * so the lexicographic tie-break runs over the remaining content.
 */
function preferItem(a: TimelineItem, b: TimelineItem): TimelineItem {
  if (a.timestampMs !== b.timestampMs) {
    return a.timestampMs < b.timestampMs ? a : b;
  }
  const rank =
    TIMELINE_SEVERITY_RANK[a.severity] - TIMELINE_SEVERITY_RANK[b.severity];
  if (rank !== 0) return rank > 0 ? a : b;
  const byMessage = compareStrings(a.message, b.message);
  if (byMessage !== 0) return byMessage < 0 ? a : b;
  return compareStrings(JSON.stringify(a.origin), JSON.stringify(b.origin)) <= 0
    ? a
    : b;
}

function toRow(
  id: string,
  strength: CorrelationChainStrength,
  relations: readonly Relation[],
  memberIds: readonly string[],
  itemsById: ReadonlyMap<string, TimelineItem>,
  findings: readonly ChainFindingCoverage[],
): CorrelationChain {
  const all = uniqueSortedStrings(memberIds);
  const resolved = all
    .filter((member) => itemsById.has(member))
    .sort(
      (a, b) =>
        compareNullableNumber(
          itemsById.get(a)?.timestampMs ?? null,
          itemsById.get(b)?.timestampMs ?? null,
        ) || compareStrings(a, b),
    );
  const unresolved = all.filter((member) => !itemsById.has(member));
  const findingTitle = resolved.length > 0 && isLinking(strength)
    ? coveringFindingTitle(all, findings)
    : null;
  return {
    id,
    strength,
    memberIds: resolved,
    unresolvedMemberIds: unresolved,
    memberCount: all.length,
    edges: relations.map((relation) => ({
      left: relation.left,
      right: relation.right,
      strength: relation.strength,
      keys: relation.keys,
      ...(relation.supportedKeys && { supportedKeys: relation.supportedKeys }),
      candidateIds: relation.candidateIds,
      evidence: relation.evidence,
    })),
    keys: uniqueSorted(
      relations.flatMap((relation) => relation.keys),
      relationKeyId,
    ),
    evidence: uniqueSorted(
      relations.flatMap((relation) => relation.evidence),
      evidenceId,
    ),
    coverageGaps: uniqueSorted(
      relations.flatMap((relation) => relation.gaps),
      gapId,
    ),
    ...span(resolved, itemsById),
    ...(findingTitle === null ? derivedTitle(resolved, itemsById) : { title: findingTitle }),
  };
}

/** The grouped view needs only endpoints and strength while paging the edge set. */
export function timelineLinkObservation(edge: TimelineCorrelationEdge): Relation {
  return {
    ...orderEndpoints(edge.fromId, edge.toId), strength: timelineEdgeStrength(edge),
    candidateIds: [], keys: [], evidence: [], gaps: [],
  };
}

/** Keep endpoints paired so an ambiguous join vetoes only links touching that origin. */
export function linkedTimelinePairs(observations: readonly Relation[]): [string, string][] {
  const pairs: [string, string][] = [];
  for (const relation of reduceByPair(observations)) {
    if (isLinkedRelation(relation)) pairs.push([relation.left, relation.right]);
  }
  return pairs;
}

export function itemsByOriginId(
  items: readonly TimelineItem[],
  differingMessages?: Set<string>,
): Map<string, TimelineItem> {
  const itemsById = new Map<string, TimelineItem>();
  for (const item of items) {
    const id = timelineOriginId(item.origin);
    const existing = itemsById.get(id);
    if (existing !== undefined && existing.message !== item.message) differingMessages?.add(id);
    itemsById.set(id, existing === undefined ? item : preferItem(existing, item));
  }
  return itemsById;
}

function groupRelations(edges: readonly TimelineCorrelationEdge[], classify = classifyTimelineEdge) {
  const reduced = reduceByPair(edges.map(classify));

  const links: LinkedRelation[] = [];
  const nonLinking = new Map<string, Relation[]>();
  let ignoredRelationCount = 0;
  for (const relation of reduced) {
    if (isLinkedRelation(relation)) {
      links.push(relation);
      continue;
    }
    const members = memberSet(relation);
    if (isLinking(relation.strength) || members.length < 2) {
      ignoredRelationCount += 1;
    } else {
      // Collapse by the exact key (label, sorted member set). Unequal sets are never merged.
      const key = keyOf(relation.strength, ...members);
      const group = nonLinking.get(key);
      if (group === undefined) nonLinking.set(key, [relation]);
      else group.push(relation);
    }
  }

  // Only exact and candidate pairs are ever unioned. This is the Q-4 invariant.
  const sets = new DisjointSet();
  for (const relation of links) {
    sets.union(relation.left, relation.right);
  }
  const components = new Map<string, LinkedRelation[]>();
  for (const relation of links) {
    const root = sets.find(relation.left);
    const group = components.get(root);
    if (group === undefined) components.set(root, [relation]);
    else group.push(relation);
  }

  return { components, links, nonLinking, ignoredRelationCount };
}

function componentSummary(relations: readonly LinkedRelation[]) {
  const members = relations.flatMap(({ left, right }) => [left, right]);
  const strength: "exact" | "candidate" = relations.some((r) => r.strength === "candidate")
    ? "candidate"
    : "exact";
  return { members, strength };
}

/** Keep only member IDs for masking groups touched by the rejected page, before the render cap. */
export function budgetEnrollmentGroups(
  retained: readonly TimelineCorrelationEdge[], dropped: readonly TimelineCorrelationEdge[],
): string[][] {
  const pairs = new Set(dropped.map(({ fromId, toId }) => pairKey(orderEndpoints(fromId, toId))));
  const touched = (relation: Relation) => pairs.has(pairKey(relation));
  const { components, nonLinking } = groupRelations([...retained, ...dropped], (edge) => ({
    ...timelineLinkObservation(edge), candidateIds: [...edge.candidateIds],
  }));
  const groups: string[][] = [];
  for (const relations of components.values()) {
    if (relations.some(touched)) groups.push(uniqueSortedStrings(componentSummary(relations).members));
  }
  for (const relations of nonLinking.values()) {
    const first = relations[0];
    if (first && relations.some(touched)) groups.push(memberSet(first));
  }
  return groups;
}

/** Report every qualifying component before the screen's row cap. */
export function buildReportChains(edges: readonly TimelineCorrelationEdge[]) {
  const { components } = groupRelations(edges);
  const offsetsByPair = new Map<string, number[]>();
  const chains = Array.from(components.values(), (relations) => {
    const { members, strength } = componentSummary(relations);
    const edgeOffsets: number[] = [];
    for (const { left, right } of relations) offsetsByPair.set(keyOf(left, right), edgeOffsets);
    return { members: uniqueSortedStrings(members), strength, edgeOffsets };
  });
  // Revisit only the original input order so repeated observations keep their session offsets.
  edges.forEach(({ fromId, toId }, offset) => {
    const { left, right } = orderEndpoints(fromId, toId);
    if (right !== null) offsetsByPair.get(keyOf(left, right))?.push(offset);
  });
  return chains;
}

export function buildCorrelationChains(
  input: CorrelationChainInput,
): CorrelationChainModel {
  // A duplicate can replace either a known value or an unresolved conflict.
  const enrollmentByOrigin = new Map<string, (string | null)[]>();
  for (const [id, value] of input.enrollmentMasks ?? []) {
    enrollmentByOrigin.set(id, [value]);
  }
  for (const { origin } of input.maskingInputs ?? input.items) {
    if (origin.kind !== "event") continue;
    const conflicted = origin.identityConflicts?.includes("enrollmentId");
    if (!origin.enrollmentId && !conflicted) continue;
    const id = timelineOriginId(origin);
    const values = enrollmentByOrigin.get(id) ?? [];
    if (origin.enrollmentId) values.push(origin.enrollmentId);
    if (conflicted) values.push(null);
    enrollmentByOrigin.set(id, values);
  }
  const differingMessages = new Set<string>();
  const itemsById = itemsByOriginId(input.items, differingMessages);
  const { components, links, nonLinking, ignoredRelationCount } = groupRelations(input.timelineEdges);
  const rows: CorrelationChain[] = [];
  for (const componentRelations of components.values()) {
    const { members, strength } = componentSummary(componentRelations);
    const smallest = members.reduce((a, b) => (a < b ? a : b));
    rows.push(
      toRow(
        keyOf("chain", smallest),
        strength,
        componentRelations,
        members,
        itemsById,
        input.findings,
      ),
    );
  }
  for (const [key, group] of nonLinking) {
    const first = group[0] as Relation;
    rows.push(
      toRow(
        key,
        first.strength,
        group,
        group.flatMap(memberSet),
        itemsById,
        input.findings,
      ),
    );
  }

  rows.sort(
    (a, b) =>
      strengthIndex(a.strength) - strengthIndex(b.strength) ||
      b.memberCount - a.memberCount ||
      compareNullableNumber(a.startMs, b.startMs) ||
      compareStrings(a.id, b.id),
  );

  const counts: Record<CorrelationChainStrength, number> = {
    exact: 0,
    candidate: 0,
    ambiguous: 0,
    coverageBlocked: 0,
  };
  for (const row of rows) counts[row.strength] += 1;

  const chains = rows.slice(0, CORRELATION_CHAIN_RENDER_LIMIT);
  for (const chain of chains) {
    if (chain.titleCut && differingMessages.has(chain.titleCut.id)) chain.titleCut.ambiguous = true;
  }
  const affected = new Set<string>();
  if (enrollmentByOrigin.size > 0) {
    for (const [index, chain] of rows.entries()) {
      const members = [...chain.memberIds, ...chain.unresolvedMemberIds];
      const values = members.flatMap((id) => enrollmentByOrigin.get(id) ?? []);
      if (values.includes(null)) {
        for (const id of members) affected.add(id);
      }
      if (index >= chains.length) continue;
      if (values.length === 0) continue;
      chain.copyEnrollment = {
        ids: uniqueSortedStrings(values.filter((value): value is string => value !== null)),
        conflicted: values.includes(null),
      };
    }
  }
  const totalIsValid =
    Number.isSafeInteger(input.totalTimelineEdges) &&
    input.totalTimelineEdges >= 0;
  return {
    chains,
    ...(affected.size ? { enrollmentConflictMembers: affected } : {}),
    totalCount: rows.length,
    omittedCount: rows.length - chains.length,
    edgeInputComplete:
      totalIsValid && input.timelineEdges.length === input.totalTimelineEdges,
    unloadedEdgeCount: totalIsValid
      ? Math.max(0, input.totalTimelineEdges - input.timelineEdges.length)
      : 0,
    counts,
    // `links` is already one relation per pair and in pair-key order; this is the uncapped list.
    linkedPairs: links.map(({ left, right, strength }) => ({ left, right, strength })),
    ignoredRelationCount,
  };
}
