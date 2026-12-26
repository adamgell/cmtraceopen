
/**
 * Accumulating the report of what is missing from a loaded set of events.
 *
 * Lives outside the store because the store imports the Tauri IPC bridge at module scope, which a
 * unit test cannot load. The rule being tested is small but easy to get wrong in a way nobody
 * notices: gaps must accumulate across channels, and must not multiply when a channel is
 * re-queried.
 */

import type {
  EvtxArchiveMember,
  EvtxCoverageGap,
  EvtxCoverageGapKind,
  EventLogSourceCoverage,
} from "./types";

const COVERAGE_GAP_KINDS: Record<EvtxCoverageGapKind, true> = {
  unsupported: true,
  accessDenied: true,
  missing: true,
  unmatchedWildcard: true,
  wildcardUnsupported: true,
  wildcardAccessDenied: true,
  invalidPattern: true,
  limitReached: true,
  tailDelivery: true,
  tailReceiptMissing: true,
  tailStart: true,
  tailStop: true,
  tailPollingFallback: true,
  tailDiagnosticsCoalesced: true,
  empty: true,
  file: true,
  chunk: true,
  record: true,
  xml: true,
  provider: true,
  limit: true,
  cancelled: true,
};
const ARCHIVE_MEMBER_KINDS = ["evtx", "text", "registry", "binary", "directory"] as const;
const ARCHIVE_MEMBER_OUTCOMES = [
  "parsed",
  "inventoryOnly",
  "unsupported",
  "malformed",
  "duplicate",
  "limit",
] as const;
const MAX_U64 = 18_446_744_073_709_551_615n;
const MAX_U128_TEXT = "340282366920938463463374607431768211455";

export function parseU64Text(value: unknown): bigint | null {
  if (typeof value !== "string" || !/^\d+$/.test(value)) return null;
  try {
    const parsed = BigInt(value);
    return parsed <= MAX_U64 ? parsed : null;
  } catch {
    return null;
  }
}

export function isCanonicalRecordId(value: unknown, projection?: number): value is string {
  if (typeof value !== "string" || value.length > 20) return false;
  const parsed = parseU64Text(value);
  return parsed !== null && parsed.toString() === value &&
    (projection === undefined || Number(parsed) === projection);
}

function isArchiveMember(value: unknown): value is EvtxArchiveMember {
  if (typeof value !== "object" || value === null) return false;
  const member = value as Partial<EvtxArchiveMember>;
  return (
    typeof member.path === "string" &&
    member.path.length > 0 &&
    typeof member.kind === "string" &&
    ARCHIVE_MEMBER_KINDS.includes(member.kind as (typeof ARCHIVE_MEMBER_KINDS)[number]) &&
    typeof member.outcome === "string" &&
    ARCHIVE_MEMBER_OUTCOMES.includes(
      member.outcome as (typeof ARCHIVE_MEMBER_OUTCOMES)[number]
    ) &&
    (member.omittedCount === undefined ||
      (member.outcome === "limit" && member.kind === "binary" && member.sha256 === undefined &&
        Number.isSafeInteger(member.omittedCount) && member.omittedCount > 0 && member.omittedCount <= 0xffff_ffff)) &&
    (member.outcome !== "inventoryOnly" ||
      (member.kind === "directory" && member.sha256 === undefined) ||
      ((member.kind === "registry" || member.kind === "binary") && member.sha256 !== undefined)) &&
    (member.sha256 === undefined ||
      (typeof member.sha256 === "string" && /^[0-9a-fA-F]{64}$/.test(member.sha256)))
  );
}

function parseArchiveMembers(value: unknown): EvtxArchiveMember[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    throw new Error("the event log reader returned an invalid archive member list");
  }
  const invalidIndex = value.findIndex((member) => !isArchiveMember(member));
  if (invalidIndex >= 0) {
    throw new Error(
      `the event log reader returned an invalid archive member at index ${invalidIndex}`
    );
  }
  return value as EvtxArchiveMember[];
}

function parseOptionalArray<T>(
  value: unknown,
  fieldName: string,
  validator: (entry: unknown) => entry is T
): T[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    throw new Error(`the event log reader returned an invalid ${fieldName} list`);
  }
  const invalidIndex = value.findIndex((entry) => !validator(entry));
  if (invalidIndex >= 0) {
    throw new Error(
      `the event log reader returned an invalid ${fieldName} at index ${invalidIndex}`
    );
  }
  return value as T[];
}

export function isCoverageGap(value: unknown): value is EvtxCoverageGap {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const gap = value as Partial<EvtxCoverageGap>;
  if (
    typeof gap.source !== "string" ||
    typeof gap.reason !== "string" ||
    typeof gap.kind !== "string" ||
    COVERAGE_GAP_KINDS[gap.kind] !== true ||
    (gap.remoteMachine !== undefined &&
      (typeof gap.remoteMachine !== "string" || gap.remoteMachine.trim().length === 0))
  ) {
    return false;
  }
  const count = gap.coalescedCount;
  if (gap.kind === "tailDiagnosticsCoalesced") {
    return (
      typeof count === "string" &&
      count.length > 0 &&
      count.length <= MAX_U128_TEXT.length &&
      count[0] !== "0" &&
      !/[^0-9]/.test(count) &&
      (count.length < MAX_U128_TEXT.length || count <= MAX_U128_TEXT) &&
      Object.keys(gap).every((key) =>
        key === "source" || key === "kind" || key === "reason" || key === "coalescedCount" || key === "remoteMachine"
      )
    );
  }
  const delivery = gap.kind === "tailDelivery" || gap.kind === "tailReceiptMissing";
  const generation = gap.tailWatchGeneration;
  const first = gap.tailSequence;
  const last = gap.tailLastSequence;
  const excluded = gap.tailExcludedRecords;
  const recordIdText =
    gap.eventRecordIdText === undefined
      ? null
      : parseU64Text(gap.eventRecordIdText);
  const recordIdIsValid =
    gap.eventRecordId === undefined ||
    (typeof gap.eventRecordId === "number" &&
      Number.isFinite(gap.eventRecordId) &&
      Number.isInteger(gap.eventRecordId) &&
      gap.eventRecordId >= 0 &&
      (Number.isSafeInteger(gap.eventRecordId) || recordIdText !== null) &&
      (recordIdText === null || Number(recordIdText) === gap.eventRecordId));
  const providerMessage = gap.providerMessage;
  const providerMessageIsValid =
    providerMessage === undefined ||
    (gap.kind === "provider" &&
      typeof providerMessage === "object" &&
      providerMessage !== null &&
      typeof providerMessage.provider === "string" &&
      providerMessage.provider.trim().length > 0 &&
      (providerMessage.stage === "openPublisherMetadata" ||
        providerMessage.stage === "formatMessage") &&
      typeof providerMessage.errorCode === "number" &&
      Number.isSafeInteger(providerMessage.errorCode) &&
      providerMessage.errorCode >= 0);
  return (
    count === undefined &&
    (generation === undefined || (delivery && Number.isSafeInteger(generation) && generation > 0)) &&
    (first === undefined || (delivery && isSequence(first))) &&
    (last === undefined || (first !== undefined && isSequence(last) && last > first)) &&
    (excluded === undefined ||
      (gap.kind === "tailDelivery" && generation !== undefined && first !== undefined &&
        last === undefined && Number.isSafeInteger(excluded) && excluded > 0)) &&
    (gap.chunkId === undefined ||
      (typeof gap.chunkId === "number" && Number.isSafeInteger(gap.chunkId) && gap.chunkId >= 0)) &&
    recordIdIsValid &&
    (gap.eventRecordIdText === undefined || recordIdText !== null) &&
    (gap.unreadChannel === undefined ||
      (typeof gap.unreadChannel === "string" &&
        gap.unreadChannel.trim().length > 0 &&
        (gap.kind === "file" || gap.kind === "record" || gap.kind === "accessDenied") &&
        gap.chunkId === undefined &&
        gap.eventRecordId === undefined &&
        gap.eventRecordIdText === undefined)) &&
    providerMessageIsValid
  );
}

function isSequence(value: number): boolean {
  return Number.isSafeInteger(value) && value >= 0;
}

export function isNativeCoverageGap(value: unknown): value is EvtxCoverageGap {
  return isCoverageGap(value) && value.remoteMachine === undefined &&
    value.tailWatchGeneration === undefined && value.tailExcludedRecords === undefined &&
    value.kind !== "tailReceiptMissing";
}

/** Formats structured parser coverage for the existing operator-facing banner. */
export function formatCoverageGap(gap: EvtxCoverageGap): string {
  if (isTailOmissionSummary(gap)) {
    return `${gap.source}: ${tailOmissionReason(gap.coalescedCount)}`;
  }
  const location =
    gap.chunkId !== undefined
      ? ` chunk ${gap.chunkId}`
      : gap.eventRecordIdText !== undefined
        ? ` record ${gap.eventRecordIdText}`
        : gap.eventRecordId !== undefined
          ? ` record ${gap.eventRecordId}`
        : "";
  return `${gap.source}${location}: ${gap.reason}`;
}

function coverageGapKey(gap: EvtxCoverageGap): string {
  const textRecordIdentity = parseU64Text(gap.eventRecordIdText);
  const recordIdentity =
    textRecordIdentity !== null
      ? textRecordIdentity.toString()
      : gap.eventRecordId === undefined
        ? undefined
        : BigInt(gap.eventRecordId).toString();
  return JSON.stringify([
    gap.source,
    gap.remoteMachine,
    gap.kind,
    gap.reason,
    gap.unreadChannel,
    gap.coalescedCount,
    gap.tailWatchGeneration,
    gap.tailSequence,
    gap.tailLastSequence,
    gap.tailExcludedRecords,
    gap.chunkId,
    recordIdentity,
    gap.providerMessage?.provider,
    gap.providerMessage?.stage,
    gap.providerMessage?.errorCode,
  ]);
}

/** Accumulates structured gaps without duplicating a rejected region on refresh. */
export function mergeStructuredCoverageGaps(
  existing: readonly EvtxCoverageGap[],
  incoming: readonly EvtxCoverageGap[]
): EvtxCoverageGap[] {
  const merged = [...existing];
  const seen = new Set(existing.map(coverageGapKey));
  for (const gap of incoming) {
    const key = coverageGapKey(gap);
    if (!seen.has(key)) {
      seen.add(key);
      merged.push(gap);
    }
  }
  return merged;
}

const MAX_DIAGNOSIS_COVERAGE_GAPS = 256;
/** The source a legacy gap string without a "source: " prefix is filed under. */
const LEGACY_GAP_SOURCE = "event-log";

function tailOmissionReason(count: string): string {
  return `${count} additional live tail diagnostics were coalesced`;
}

export function isTailOmissionSummary(
  gap: EvtxCoverageGap,
): gap is EvtxCoverageGap & { coalescedCount: string } {
  return gap.kind === "tailDiagnosticsCoalesced" && gap.coalescedCount !== undefined;
}

/** Apply an accepted delivery, keeping exact omission totals for each live source. */
export function mergeTailCoverageDelivery(
  existing: readonly EvtxCoverageGap[],
  incoming: readonly EvtxCoverageGap[],
): EvtxCoverageGap[] {
  const scopeKey = (gap: EvtxCoverageGap) => JSON.stringify([gap.source, gap.remoteMachine]);
  const totals = new Map<string, { gap: EvtxCoverageGap; count: bigint }>();
  const details: EvtxCoverageGap[] = [];
  for (const gap of incoming) {
    if (isTailOmissionSummary(gap)) {
      const key = scopeKey(gap);
      totals.set(key, { gap, count: (totals.get(key)?.count ?? 0n) + BigInt(gap.coalescedCount) });
    } else {
      details.push(gap);
    }
  }
  if (totals.size === 0) return mergeStructuredCoverageGaps(existing, details);

  const retained = existing.filter((gap) => {
    if (!isTailOmissionSummary(gap)) return true;
    const received = totals.get(scopeKey(gap));
    if (received === undefined) return true;
    received.count += BigInt(gap.coalescedCount);
    return false;
  });
  const summaries = [...totals.values()].map(({ gap, count }) => {
    const coalescedCount = count.toString();
    return {
      ...gap,
      coalescedCount,
      reason: tailOmissionReason(coalescedCount),
    };
  });
  return mergeStructuredCoverageGaps(retained, [...details, ...summaries]);
}

function legacyCoverageGap(value: string, fallbackSource: string): EvtxCoverageGap {
  const message = value.trim();
  const separator = message.indexOf(": ");
  const source = separator > 0 ? message.slice(0, separator) : fallbackSource;
  const reason = separator > 0 ? message.slice(separator + 2) : message;
  return {
    source: source || fallbackSource,
    kind: "record",
    reason,
  };
}

export function retainDiagnosisCoverageGaps(gaps: EvtxCoverageGap[], limit: number): EvtxCoverageGap[] {
  if (gaps.length <= limit) return gaps;
  const priority = (gap: EvtxCoverageGap) => isTailOmissionSummary(gap) || gap.kind === "accessDenied";
  return [...gaps.filter(priority), ...gaps.filter((gap) => !priority(gap))].slice(0, limit);
}

/**
 * Builds the bounded coverage contract sent to operational diagnosis.
 *
 * Structured parser, manifest, and Live Tail gaps retain their exact kinds. The synthetic
 * final gap makes the frontend bound explicit before the backend applies its own limits.
 */
export function mergeDiagnosisCoverageGaps(
  coverageDetails: readonly EvtxCoverageGap[],
  manifestCoverage: readonly EventLogSourceCoverage[],
  legacyCoverageGaps: readonly string[],
  tailCoverageGaps: readonly EvtxCoverageGap[]
): EvtxCoverageGap[] {
  const typedManifestGaps: EvtxCoverageGap[] = manifestCoverage.map((gap) => ({
    source: gap.path,
    kind: gap.kind,
    reason: gap.reason,
  }));
  // Match display copies before excluding successful polling from diagnosis.
  const formattedCoverageGaps = new Set(
    [...coverageDetails, ...typedManifestGaps, ...tailCoverageGaps].map((gap) => formatCoverageGap(gap).trim())
  );
  const tailGaps = tailCoverageGaps.filter((gap) => gap.kind !== "tailPollingFallback");
  const legacyGaps = legacyCoverageGaps
    .filter((gap) => !formattedCoverageGaps.has(gap.trim()))
    .map((gap) => legacyCoverageGap(gap, LEGACY_GAP_SOURCE));
  const merged = mergeStructuredCoverageGaps(
    [],
    [
      ...tailGaps.filter(isTailOmissionSummary),
      ...coverageDetails,
      ...typedManifestGaps,
      ...tailGaps.filter((gap) => !isTailOmissionSummary(gap)),
      ...legacyGaps,
    ],
  );
  if (merged.length <= MAX_DIAGNOSIS_COVERAGE_GAPS) return merged;

  const retained = retainDiagnosisCoverageGaps(merged, MAX_DIAGNOSIS_COVERAGE_GAPS - 1);
  const omitted = merged.length - retained.length;
  return [
    ...retained,
    {
      source: "frontend-diagnosis",
      kind: "limitReached",
      reason:
        `frontend coverage bound omitted ${omitted} additional gaps; ` +
        "backend diagnosis also enforces an input cap",
    },
  ];
}

/** Tail diagnostics and remote sources can share a display line across distinct watches or machines. */
export function coverageDisclosureKey(gap: EvtxCoverageGap): string {
  return isTailOmissionSummary(gap) || gap.remoteMachine !== undefined ||
    gap.tailWatchGeneration !== undefined || gap.tailSequence !== undefined
    ? coverageGapKey(gap)
    : formatCoverageGap(gap);
}

/** Legacy lines use the same source default and trimming as diagnosis. */
export function legacyCoverageDisclosureKey(message: string): string {
  return formatCoverageGap(legacyCoverageGap(message, LEGACY_GAP_SOURCE));
}

/** Only retained originals have a store key. Their order matches the actual delivery. */
export function coverageInputKeys(retainedOriginals: readonly EvtxCoverageGap[]): readonly string[] {
  return retainedOriginals.map(coverageDisclosureKey);
}

/**
 * The store gap keys the listed rows name, joined through the ordinals the engine echoes on each
 * row (`inputIndices`). The join survives the engine's redacted display projection, which rewrites
 * a row's text. A row the surface only counts names no gap, so it is not passed here, and an
 * engine-found row has no ordinals.
 */
export function listedCoverageKeys(
  inputKeys: readonly string[],
  listedRows: readonly { inputIndices?: readonly number[] }[],
): Set<string> {
  const keys = new Set<string>();
  for (const row of listedRows) {
    for (const ordinal of row.inputIndices ?? []) {
      const key = inputKeys[ordinal];
      if (key !== undefined) keys.add(key);
    }
  }
  return keys;
}

/**
 * Merges newly reported gaps into the ones already on screen.
 *
 * Channels load one at a time and each reports its own gaps, so these accumulate rather than
 * replace. They are deduplicated because re-querying a channel reports the same gap again, and a
 * banner that grows every refresh trains an operator to stop reading it.
 *
 * Order is preserved so a gap does not move around the list as more channels finish.
 */
export function mergeCoverageGaps(
  existing: readonly string[],
  incoming: readonly string[]
): string[] {
  return [...new Set([...existing, ...incoming])];
}

/**
 * The gap kinds that leave no record out of the loaded set: a source that has no events, and a
 * provider whose message text could not be resolved (its records are loaded; only the description
 * is missing). Every other kind names records that were not loaded or may not have been: a file, a
 * chunk, a record or a rendered value that was rejected, a source that could not be opened, found,
 * read or parsed, a read that stopped at a limit, and a live read the operator cancelled.
 */
const KINDS_THAT_LOSE_NO_RECORD: ReadonlySet<EvtxCoverageGapKind> = new Set<EvtxCoverageGapKind>([
  "empty",
  "provider",
]);

/**
 * Whether any source's records were not (all) loaded, so a surface that reasons about what the
 * loaded events leave out (the correlation dock's "no other entries", its "time only, not linked")
 * must say the data may be incomplete. Archive members with the `inventoryOnly` outcome are
 * reported as provenance and do not enter this list. Genuine unsupported reads are typed gaps.
 * `gaps` is the merged, typed list (`mergeDiagnosisCoverageGaps`).
 * Not exported: on a list that is not the merged one it skips the manifest, legacy and live-tail gaps,
 * so every consumer goes through `unreadSourcesFrom` (or the `useUnreadSources` hook over it).
 * A gap is not evidence that an event did not occur, and the absence of one is not evidence that
 * every source was read: this says only that something is known to be missing.
 */
function hasUnreadSources(gaps: readonly EvtxCoverageGap[]): boolean {
  return gaps.some((gap) => !KINDS_THAT_LOSE_NO_RECORD.has(gap.kind));
}

/** The four coverage inputs the workspace keeps, merged as the diagnosis merges them. */
interface CoverageState {
  coverageDetails: readonly EvtxCoverageGap[];
  manifestCoverage: readonly EventLogSourceCoverage[];
  coverageGaps: readonly string[];
  tailCoverageGaps: readonly EvtxCoverageGap[];
}

/** `hasUnreadSources` over the store's coverage state, structured, manifest, legacy and live-tail. */
export function unreadSourcesFrom(state: CoverageState): boolean {
  return hasUnreadSources(
    mergeDiagnosisCoverageGaps(
      state.coverageDetails,
      state.manifestCoverage,
      state.coverageGaps,
      state.tailCoverageGaps,
    ),
  );
}

/** Remove display copies before applying any criterion-specific exclusions to typed gaps. */
export function unmatchedReadErrors(reply: {
  errorMessages: readonly string[];
  coverageGaps: readonly EvtxCoverageGap[];
}): string[] {
  const unmatched = new Set(reply.errorMessages);
  for (const gap of reply.coverageGaps) {
    if (unmatched.size === 0) break;
    unmatched.delete(formatCoverageGap(gap));
  }
  return [...unmatched];
}

/** Wording for the legacy string banner summary. */
export function summarizeCoverageGaps(gaps: readonly string[]): string {
  return gaps.length === 1 ? "1 gap in this view" : `${gaps.length} gaps in this view`;
}

/**
 * Converts typed source coverage into the stable operator-facing banner wording.
 *
 * The backend keeps coverage structured so source kind and path survive IPC. The banner remains
 * textual because it is a compact list, but this conversion is the only boundary where that
 * structure is flattened.
 */
export function sourceCoverageMessages(
  coverage: readonly EventLogSourceCoverage[],
): string[] {
  return coverage.map(({ path, reason }) => `${path}: ${reason}`);
}

/**
 * The parts of an event-log IPC reply the store reads, verified once.
 *
 * Not a schema validator, and deliberately not per-handler checks: it guards the fields the store
 * destructures and iterates. Optional arrays may be omitted by older readers, but a present
 * malformed array fails at the boundary with a message naming its field and invalid index. A
 * present totalRecords count must be a nonnegative safe integer.
 *
 * Throws rather than returning a default, because a reply the store cannot read is not a reply
 * with no events, and quietly showing an empty list is the failure this workspace exists to avoid.
 */
export function assertParseResultShape(value: unknown): {
  records: unknown[];
  channels: unknown[];
  errorMessages: string[];
  coverageGaps: EvtxCoverageGap[];
  coverage: EventLogSourceCoverage[];
  archiveMembers: EvtxArchiveMember[];
  totalRecords: number | null;
} {
  const reply = value as {
    records?: unknown;
    channels?: unknown;
    errorMessages?: unknown;
    coverageGaps?: unknown;
    coverage?: unknown;
    archiveMembers?: unknown;
    totalRecords?: unknown;
  };
  if (!Array.isArray(reply?.records) || !Array.isArray(reply?.channels)) {
    throw new Error("the event log reader returned a reply this build cannot read");
  }
  const errorMessages = parseOptionalArray(
    reply.errorMessages,
    "errorMessages",
    (entry): entry is string => typeof entry === "string"
  );
  const coverageGaps = parseOptionalArray(reply.coverageGaps, "coverageGaps", isNativeCoverageGap);
  const coverage = parseOptionalArray(reply.coverage, "coverage", isEventLogSourceCoverage);
  const totalRecords = reply.totalRecords;
  if (
    totalRecords !== undefined &&
    (typeof totalRecords !== "number" ||
      !Number.isSafeInteger(totalRecords) ||
      totalRecords < 0)
  ) {
    throw new Error("the event log reader returned an invalid totalRecords count");
  }
  return {
    records: reply.records,
    channels: reply.channels,
    // Absent means the reader reported no gaps, which is different from a malformed reply.
    errorMessages,
    coverageGaps,
    coverage,
    archiveMembers: parseArchiveMembers(reply.archiveMembers),
    // How many records the reader says it sent, counting any streamed separately from this reply.
    // `null` when the reader did not say, which must stay distinguishable from zero: treating an
    // absent count as zero would turn "I cannot check completeness" into "nothing was missing".
    totalRecords: totalRecords === undefined ? null : totalRecords,
  };
}

function isEventLogSourceCoverage(value: unknown): value is EventLogSourceCoverage {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Record<string, unknown>;
  return (
    (candidate.kind === "unsupported" ||
      candidate.kind === "accessDenied" ||
      candidate.kind === "missing" ||
      candidate.kind === "empty" ||
      candidate.kind === "unmatchedWildcard" ||
      candidate.kind === "wildcardUnsupported" ||
      candidate.kind === "wildcardAccessDenied" ||
      candidate.kind === "invalidPattern" ||
      candidate.kind === "limitReached") &&
    typeof candidate.path === "string" &&
    typeof candidate.reason === "string"
  );
}
