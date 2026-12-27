/**
 * What the engine's correlation coverage gaps say about completeness (soul.md rule 4, ADR-001).
 *
 * A missing edge is evidence of "no link" only for an origin the engine actually correlated. The
 * engine says when it did not, in `UnifiedTimeline.coverageGaps`: an exact group over the
 * 256-member limit gets no edges at all, the relation budget can leave an origin out, an origin
 * with no machine identity is restricted, the input limit drops origins from correlation, and the
 * edge-output and gap-limit budgets truncate. Reading an uncorrelated record as having no link is
 * a coverage state read as success.
 *
 * Pure. Gaps are discriminated by their `source` field alone, never by the reason text (the
 * wording is the engine's to change). A gap record carries exactly `{ source, reason }`
 * (`TimelineCoverageGap`, unified_timeline/mod.rs:252). What the `source` is:
 * - an ORIGIN ID, for a gap about one origin: the fan-out and relation-budget gaps, "machine
 *   identity unavailable", identity conflicts, process-start identity (unified_timeline/mod.rs
 *   :792-818, :1105-1119; event_log/timeline.rs observation gaps carry `stable_id`);
 * - `"correlation"`, for the reducer's own truncation: the candidate budget, the edge-output
 *   budget and the gap-limit marker (mod.rs:655, :997, :1073, :1136);
 * - `"timeline-correlation-projection"`, for the input limit that dropped origins from correlation
 *   altogether (event_log/timeline.rs:19, :541);
 * - `"timeline-transport-projection"`, for rows whose identity or derived fields were omitted by
 *   the transport budget, which "may limit correlation" (event_log/analysis_session.rs:51,
 *   :433-443);
 * - `"event-record-identity"`, for records with a malformed EventRecordID, which the engine
 *   strips of every identity field so they are never correlated (analysis_session.rs:444-451,
 *   :830-845);
 * - `"timeline-item-projection"` and `"timeline-message-projection"`, for list-view compaction.
 *   They are about display, not correlation (timeline.rs:25-26).
 *
 * Any other source is a CANDIDATE origin id. It still has to be found among the origins read
 * before it can be attributed to a record; one that cannot be found is unattributable.
 */
import type { EventLogAnalysisSessionStatus, EventLogAnalysisTimelinePage } from "../../lib/commands";
import type { TimelineCoverageGap } from "./unified-timeline";

/**
 * Sources of gaps about the whole correlation, not one origin. Each means origins went
 * uncorrelated. evtx-correlation-gaps-engine.test.ts reads the engine's Rust source, so a source
 * the engine adds fails there until it is classified here.
 */
export const GLOBAL_CORRELATION_GAP_SOURCES: ReadonlySet<string> = new Set([
  "correlation",
  "timeline-correlation-projection",
  "timeline-transport-projection",
  "event-record-identity",
  "timeline-record-id-collision",
]);

/** Sources of gaps about list-view compaction. They say nothing about correlation. */
export const DISPLAY_GAP_SOURCES: ReadonlySet<string> = new Set([
  "timeline-item-projection",
  "timeline-message-projection",
]);

export interface CorrelationGaps {
  /**
   * Candidate origin ids: the sources of the gaps that are neither global nor
   * about display. Each makes its origin's records unknown once the origin is found.
   */
  originIds: ReadonlySet<string>;
  /** A gap about the whole correlation exists (a limit or a truncation): some origins were never correlated. */
  global: boolean;
  /**
   * The bounded source list is missing, incomplete, or inconsistent. A missing source
   * could name another origin or describe a global limit.
   */
  previewCut: boolean;
  /** The continuation request exhausted its retries. The known prefix remains incomplete. */
  sourceLoadFailed?: boolean;
  /** The initial source list was usable, but a later reply was malformed. */
  sourcePageRejected?: boolean;
}

/**
 * Missing coverage evidence cannot establish that any origin is fully correlated.
 */
export const UNKNOWN_CORRELATION_GAPS: CorrelationGaps = {
  originIds: new Set(),
  global: false,
  previewCut: true,
};

/** Validate a distinct source list against the finalized session and its first-page gap preview. */
export function readCorrelationGaps(
  status: Pick<
    EventLogAnalysisSessionStatus,
    "sessionId" | "revision" | "totalCoverageGaps" | "finalized"
  >,
  page: Pick<
    EventLogAnalysisTimelinePage,
    "sessionId" | "revision" | "totalCoverageGaps" | "offset" | "coverageGapsPreview" | "coverageGapSources"
  >,
): CorrelationGaps {
  const evidence = page.coverageGapSources;
  const totalGaps = page.totalCoverageGaps;
  if (
    !status.finalized ||
    page.sessionId !== status.sessionId ||
    page.revision !== status.revision ||
    page.offset !== 0 ||
    !Number.isSafeInteger(totalGaps) ||
    totalGaps < 0 ||
    totalGaps !== status.totalCoverageGaps ||
    page.coverageGapsPreview.length > totalGaps ||
    evidence == null ||
    !Number.isSafeInteger(evidence.totalSources) ||
    evidence.totalSources < 0 ||
    evidence.totalSources > totalGaps ||
    (evidence.totalSources === 0 && totalGaps > 0)
  ) {
    return UNKNOWN_CORRELATION_GAPS;
  }

  const sources = new Set(evidence.sources.map(({ source }) => source));
  const previewSources = new Set(page.coverageGapsPreview.map(({ source }) => source));
  const unpreviewedGaps = totalGaps - page.coverageGapsPreview.length;
  if (
    sources.size !== evidence.sources.length ||
    [...sources].some((source) => typeof source !== "string" || source.length === 0) ||
    new Set([...sources, ...previewSources]).size > evidence.totalSources ||
    evidence.totalSources - previewSources.size > unpreviewedGaps
  ) {
    return UNKNOWN_CORRELATION_GAPS;
  }
  return classifyCoverageGaps(evidence.sources, evidence.totalSources);
}

/**
 * Classifies structural coverage gap sources. The total counts every source in the same reply,
 * including omitted sources, or is null when it is unknown.
 */
export function classifyCoverageGaps<T extends Pick<TimelineCoverageGap, "source">>(
  sources: readonly T[],
  totalSources: number | null,
): CorrelationGaps {
  const originIds = new Set<string>();
  let global = false;
  for (const gap of sources) {
    if (GLOBAL_CORRELATION_GAP_SOURCES.has(gap.source)) global = true;
    else if (!DISPLAY_GAP_SOURCES.has(gap.source)) originIds.add(gap.source);
  }
  return {
    originIds,
    global,
    // A count below what the preview holds is a contradiction, and a contradiction is not proof.
    previewCut: totalSources !== sources.length,
  };
}

/**
 * Whether the gaps alone make a "no link" claim impossible for EVERY origin: a limit or truncation
 * left origins uncorrelated, or gaps exist that were not shown.
 */
export function gapsClearCompleteness(gaps: CorrelationGaps): boolean {
  return gaps.global || gaps.previewCut;
}
