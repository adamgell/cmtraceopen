/**
 * The Insights tab of the Event Logs rail (spec section 8.13).
 *
 * Every piece of finding text shown here comes from the diagnosis summary the engine produced.
 * The panel only arranges it: it never writes a finding, a verdict or a recommendation of its own
 * (soul.md: evidence first). The counts come from `overview`, which is authoritative; the arrays
 * are bounded previews, so a preview is never presented as a total.
 *
 * Deferred, with the phase that owns each (that phase's change must touch this file):
 * - "Filter to {n} events" on a finding, and the Top event IDs click: the event-ID chip and the
 *   record-scope chip belong to Phase 5 (chip row) and Phase 6a (record-scope criterion).
 * - "Open correlation view": Phase 10 (Correlation view).
 * - "Review unplaced lines": Phase 10b (unplaced list).
 * - "{n} nearby, not linked": Phase 10c (Chains tab data).
 *
 * The coverage note (item 2) comes from the loaded sources rather than the diagnosis, so it shows
 * while a first build is pending and after one failed; `EvtxCoverageBanner` owns it. One keyed
 * mount point in both branches keeps it mounted when the first summary lands.
 *
 * Coverage claims (evtx-coverage-claims.tsx): while the panel is on screen and its coverage
 * disclosure renders, it claims the store gaps whose rows the disclosure lists, joined through the
 * input ordinals the engine echoes on each row (`inputIndices`) to the shown summary's input keys
 * (`coverageInput`). The join holds after the engine's redacted display projection rewrites a
 * row's text. It claims only what it names: a row past the render cap is counted, not listed, and
 * a gap that arrived after the summary has no row, so the grid banner names both.
 */
import { memo, useId, useMemo, useState, type ReactNode } from "react";
import { tokens } from "@fluentui/react-components";
import { LOG_MONOSPACE_FONT_FAMILY, getLogListMetrics } from "../../lib/log-accessibility";
import { useUiStore } from "../../stores/ui-store";
import { EvtxCoverageBanner } from "./EvtxCoverageBanner";
import { useCoverageClaim } from "./evtx-coverage-claims";
import { listedCoverageKeys } from "./evtx-coverage";
import { useEvtxVisualTokens, type EvtxVisualTokens } from "./evtx-visual-tokens";
import { useRailTextColors } from "./evtx-rail-text";
import {
  correlationBreakdown,
  eventEvidenceLabel,
  evidenceSpansSources,
  formatCount,
  summarizeRecords,
  type LevelMixEntry,
  type TopEventId,
} from "./evtx-insights-data";
import type {
  DiagnosisCorrelationEdge,
  DiagnosisCoverageGap,
  DiagnosisErrorToken,
  DiagnosisEvidence,
  DiagnosisFinding,
  DiagnosisFindingClass,
  DiagnosisFindingConfidence,
  DiagnosisFindingSeverity,
  DiagnosisOverview,
  DiagnosisSummary,
  EventDiagnosis,
  EvtxRecord,
} from "./types";

export const DETAIL_RENDER_CAP = 100;
const EVIDENCE_PREVIEW_COUNT = 3;
/** A rare level keeps a visible sliver of the level-mix bar. */
const MIN_LEVEL_SEGMENT_SHARE = 0.006;

const SEVERITY_RANK: Record<DiagnosisFindingSeverity, number> = {
  critical: 3,
  error: 2,
  warning: 1,
  info: 0,
};
const CONFIDENCE_RANK: Record<DiagnosisFindingConfidence, number> = {
  high: 3,
  medium: 2,
  low: 1,
  unknown: 0,
};
/** Labels for the finding class, mapped from the engine's enum; never invented text. */
const CLASS_LABELS: Record<DiagnosisFindingClass, string> = {
  confirmedFailure: "Confirmed failure",
  likelyContributor: "Likely contributor",
  symptom: "Symptom",
  recovered: "Recovered",
  contradictoryEvidence: "Contradictory evidence",
  coverageGap: "Coverage gap",
  unknown: "Unknown",
};

interface EventDiagnosisPanelProps {
  summary: DiagnosisSummary | null;
  /**
   * The records the summary was built from (the visible set). Feeds the level mix and the top
   * event IDs; without it those two cards are left out.
   */
  records?: readonly EvtxRecord[];
  /** The diagnosis is being rebuilt; `summary` is then the previous build, shown as such. */
  updating?: boolean;
  /** Why the last build failed, when it did. */
  error?: string | null;
  /**
   * How many visible events the shown summary was built from. While a rebuild is pending this is
   * the previous build's count, so the scope line never pairs a new count with old numbers.
   * A null event count means the source did not establish an event count.
   */
  scopeCount?: number | null;
  /** The panel is on screen (the rail is shown on its Insights panel). */
  visible?: boolean;
  /** The shared keys of the gaps `summary` was built from, by input ordinal. */
  coverageInput?: readonly string[] | null;
  /** Visible archived text rows in the same diagnosis build. */
  scopeTextCount?: number;
  /** Separately opened log entries included in the same diagnosis build. */
  scopeLogCount?: number;
}

/** The note's one mount point across the pending and summary branches. */
const COVERAGE_NOTE_KEY = "coverage-note";

interface GroupedCoverageGap {
  gap: DiagnosisCoverageGap;
  occurrences: number;
  /** The input ordinals of every row grouped here, so a listed group names all of them. */
  inputIndices: number[];
}

/** Actionable means every class except `coverageGap`, matching `actionableFindingCount`. */
export function actionableFindings(findings: DiagnosisFinding[]): DiagnosisFinding[] {
  return findings.filter((finding) => finding.class !== "coverageGap");
}

/** Severity first, then confidence, most significant first. Stable for equal pairs. */
export function sortFindings(findings: DiagnosisFinding[]): DiagnosisFinding[] {
  return [...findings].sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      CONFIDENCE_RANK[b.confidence] - CONFIDENCE_RANK[a.confidence],
  );
}

function groupCoverageGaps(gaps: DiagnosisCoverageGap[]): GroupedCoverageGap[] {
  const grouped = new Map<string, GroupedCoverageGap>();
  for (const gap of gaps) {
    const key = JSON.stringify([gap.source, gap.state, gap.detail]);
    const existing = grouped.get(key);
    if (existing) {
      existing.occurrences += 1;
      existing.inputIndices.push(...(gap.inputIndices ?? []));
    } else {
      grouped.set(key, { gap, occurrences: 1, inputIndices: [...(gap.inputIndices ?? [])] });
    }
  }
  return [...grouped.values()];
}

function capSection<T>(
  items: T[],
  authoritativeCount = items.length,
): { items: T[]; omitted: number } {
  const visibleItems = items.slice(0, DETAIL_RENDER_CAP);
  return {
    items: visibleItems,
    omitted: Math.max(authoritativeCount - visibleItems.length, 0),
  };
}

function capCoverageSection(
  gaps: DiagnosisCoverageGap[],
  authoritativeCount: number,
): { items: GroupedCoverageGap[]; omitted: number } {
  const items = groupCoverageGaps(gaps).slice(0, DETAIL_RENDER_CAP);
  const representedCount = items.reduce(
    (count, item) => count + item.occurrences,
    0,
  );
  return {
    items,
    omitted: Math.max(authoritativeCount - representedCount, 0),
  };
}

function countLabel(
  count: number,
  singular: string,
  plural = `${singular}s`,
): string {
  return `${formatCount(count)} ${count === 1 ? singular : plural}`;
}

function omittedLabel(count: number, singular: string): string {
  return `${countLabel(count, singular)} omitted.`;
}

function evidenceLabel(evidence: DiagnosisEvidence, includeOrigin = false): string {
  if (evidence.kind === "event") return eventEvidenceLabel(evidence.value, includeOrigin);
  const kind =
    typeof evidence.kind === "string" ? evidence.kind : "source reference";
  const value = evidence.value;
  if (typeof value === "string") return `${kind}: ${value}`;
  if (value && typeof value === "object") {
    const details = Object.entries(value)
      .filter(
        ([, field]) => typeof field === "string" || typeof field === "number",
      )
      .map(([field, fieldValue]) => `${field}=${String(fieldValue)}`)
      .join(", ");
    return `${kind}: ${details || "source reference"}`;
  }
  return kind;
}

function evidenceText(evidence: DiagnosisEvidence[]): string {
  return evidence.map((item) => evidenceLabel(item)).join("; ");
}

interface RailSizes {
  /** Base size: the user's log list font size. */
  f: number;
  small: number;
  caption: number;
}

function useRailSizes(): RailSizes {
  const logListFontSize = useUiStore((s) => s.logListFontSize);
  return useMemo(() => {
    const f = getLogListMetrics(logListFontSize).fontSize;
    return { f, small: Math.max(10, f - 2), caption: Math.max(10, f - 3) };
  }, [logListFontSize]);
}

function Count({ value }: { value: number }) {
  return <span style={{ fontFamily: tokens.fontFamilyNumeric }}>{formatCount(value)}</span>;
}

function CoverageGapRow({
  gap,
  occurrences,
  sizes,
}: {
  gap: DiagnosisCoverageGap;
  occurrences: number;
  sizes: RailSizes;
}) {
  const { cardSecondary } = useRailTextColors();
  return (
    <div style={{ display: "grid", gap: "2px", fontSize: `${sizes.small}px` }}>
      <span style={{ color: tokens.colorNeutralForeground2 }}>
        Coverage: {gap.source} ({gap.state}): {gap.detail} (
        {countLabel(occurrences, "occurrence")})
      </span>
      {gap.evidence.length > 0 && (
        <span style={{ color: cardSecondary }}>
          Coverage evidence: {evidenceText(gap.evidence)}
        </span>
      )}
    </div>
  );
}

const linkButtonStyle = {
  justifySelf: "start",
  padding: 0,
  border: "none",
  background: "none",
  cursor: "pointer",
  font: "inherit",
  color: tokens.colorBrandForeground1,
} as const;

function FindingCard({
  finding,
  includeOrigin,
  stale,
  sizes,
  visuals,
}: {
  finding: DiagnosisFinding;
  includeOrigin: boolean;
  stale: boolean;
  sizes: RailSizes;
  visuals: EvtxVisualTokens;
}) {
  const [checksExpanded, setChecksExpanded] = useState(false);
  const { cardSecondary } = useRailTextColors();
  const [evidenceExpanded, setEvidenceExpanded] = useState(false);
  const level = visuals.findingSeverityVisual(finding.severity);
  const shownEvidence = evidenceExpanded
    ? finding.evidence.slice(0, DETAIL_RENDER_CAP)
    : finding.evidence.slice(0, EVIDENCE_PREVIEW_COUNT);
  const omittedEvidence = finding.evidenceOmitted
    + (evidenceExpanded ? finding.evidence.length - shownEvidence.length : 0);
  const [firstCheck, ...otherChecks] = finding.recommendedChecks;
  return (
    <article
      aria-label={finding.title}
      aria-busy={stale || undefined}
      data-finding-id={finding.findingId}
      tabIndex={-1}
      style={{
        display: "grid",
        gap: "6px",
        padding: "10px 12px",
        borderRadius: "6px",
        backgroundColor: tokens.colorNeutralBackground1,
        border: `1px solid ${tokens.colorNeutralStroke2}`,
        borderTop: `3px solid ${level.barColor}`,
        opacity: stale ? 0.6 : 1,
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "baseline",
          gap: "8px",
        }}
      >
        <span
          style={{
            fontSize: `${sizes.caption}px`,
            fontWeight: 700,
            letterSpacing: "0.08em",
            textTransform: "uppercase",
            whiteSpace: "nowrap",
            color: level.textColor,
          }}
        >
          {finding.severity}
        </span>
        <span
          style={{
            fontSize: `${sizes.caption}px`,
            fontFamily: LOG_MONOSPACE_FONT_FAMILY,
            color: cardSecondary,
            textAlign: "right",
          }}
        >
          {CLASS_LABELS[finding.class]} {"·"} {finding.confidence} confidence
        </span>
      </div>
      <div
        style={{
          fontSize: `${sizes.f}px`,
          fontWeight: 600,
          color: tokens.colorNeutralForeground1,
        }}
      >
        {finding.title}
      </div>
      <div
        style={{
          fontSize: `${sizes.small}px`,
          lineHeight: 1.5,
          color: tokens.colorNeutralForeground2,
        }}
      >
        {finding.summary}
      </div>
      {(shownEvidence.length > 0 || omittedEvidence > 0) && (
        <div
          style={{
            display: "grid",
            gap: "2px",
            padding: "6px 8px",
            borderRadius: "4px",
            backgroundColor: tokens.colorNeutralBackground3,
            fontFamily: LOG_MONOSPACE_FONT_FAMILY,
            fontSize: `${sizes.small}px`,
            color: tokens.colorNeutralForeground2,
            wordBreak: "break-word",
          }}
        >
          {shownEvidence.map((item, index) => (
            <div key={index}>{evidenceLabel(item, includeOrigin)}</div>
          ))}
          {omittedEvidence > 0 && (
            <div style={{ color: cardSecondary }}>
              {omittedLabel(omittedEvidence, "evidence reference")}
            </div>
          )}
          {finding.evidence.length > EVIDENCE_PREVIEW_COUNT && (
            <button
              type="button"
              aria-expanded={evidenceExpanded}
              onClick={() => setEvidenceExpanded((value) => !value)}
              style={linkButtonStyle}
            >
              {evidenceExpanded
                ? "Show fewer"
                : `+${formatCount(finding.evidence.length - EVIDENCE_PREVIEW_COUNT)} more`}
            </button>
          )}
        </div>
      )}
      {firstCheck !== undefined && (
        <div
          style={{
            display: "grid",
            gap: "2px",
            fontSize: `${sizes.small}px`,
            color: tokens.colorNeutralForeground2,
          }}
        >
          <div>Next: {firstCheck}</div>
          {checksExpanded &&
            otherChecks.map((check, index) => <div key={index}>Next: {check}</div>)}
          {otherChecks.length > 0 && (
            <button
              type="button"
              aria-expanded={checksExpanded}
              onClick={() => setChecksExpanded((value) => !value)}
              style={linkButtonStyle}
            >
              {checksExpanded
                ? "Show fewer checks"
                : `+${otherChecks.length} more ${otherChecks.length === 1 ? "check" : "checks"}`}
            </button>
          )}
        </div>
      )}
      {finding.coverageGaps.map((gap) => (
        <CoverageGapRow key={gap.id} gap={gap} occurrences={1} sizes={sizes} />
      ))}
    </article>
  );
}

// Every outcome needs its own label. `insufficientEvidence` is a coverage gap,
// not a clean result: reporting it as "No issues detected" presents an incomplete
// conclusion as health, which the evidence contract forbids.
export const OUTCOME_LABELS: Record<DiagnosisOverview["outcome"], string> = {
  confirmedFailure: "Issues detected",
  contradictoryEvidence: "Conflicting evidence",
  symptomsOnly: "Potential issues detected",
  insufficientEvidence: "Insufficient evidence",
  noFindings: "No issues found",
};

function OverviewBlock({
  overview,
  scopeCount,
  scopeTextCount,
  scopeLogCount,
  updating,
  sizes,
}: {
  overview: DiagnosisOverview;
  scopeCount: number | null;
  scopeTextCount: number;
  scopeLogCount: number;
  updating: boolean;
  sizes: RailSizes;
}) {
  const railText = useRailTextColors();
  return (
    <div style={{ display: "grid", gap: "4px" }}>
      {updating && (
        <div
          role="status"
          style={{ fontSize: `${sizes.caption}px`, color: railText.secondary }}
        >
          Updating diagnosis...
        </div>
      )}
      {/* Everything below is the previous build while one is pending, so it is dimmed and marked
          busy like the finding cards, and its scope line states the scope it was built from. */}
      <div
        aria-busy={updating || undefined}
        style={{ display: "grid", gap: "4px", opacity: updating ? 0.6 : 1 }}
      >
        <div
          style={{
            fontSize: `${sizes.caption}px`,
            fontWeight: 700,
            letterSpacing: "0.08em",
            textTransform: "uppercase",
            color: railText.secondary,
          }}
        >
          {OUTCOME_LABELS[overview.outcome]}
        </div>
        <div style={{ fontSize: `${sizes.f}px`, fontWeight: 600, color: railText.primary }}>
          {overview.headline}
        </div>
        <div
          data-testid="overview-counts"
          style={{ fontSize: `${sizes.small}px`, color: railText.secondary }}
        >
          <Count value={overview.actionableFindingCount} />{" "}
          {overview.actionableFindingCount === 1 ? "actionable finding" : "actionable findings"},{" "}
          <Count value={overview.coverageGapCount} />{" "}
          {overview.coverageGapCount === 1 ? "source coverage gap" : "source coverage gaps"}
        </div>
        {scopeCount !== null || scopeTextCount > 0 || scopeLogCount > 0 ? (
          <div style={{ fontSize: `${sizes.caption}px`, color: railText.secondary }}>
            Scoped to{" "}
            {scopeCount !== null && (
              <>
                <Count value={scopeCount} /> visible {scopeCount === 1 ? "event" : "events"}
              </>
            )}
            {scopeCount !== null && scopeTextCount > 0 && ", "}
            {scopeTextCount > 0 && (
              <>
                <Count value={scopeTextCount} /> visible text {scopeTextCount === 1 ? "row" : "rows"}
              </>
            )}
            {(scopeCount !== null || scopeTextCount > 0) && scopeLogCount > 0 && ", "}
            {scopeLogCount > 0 && (
              <>
                <Count value={scopeLogCount} /> open log {scopeLogCount === 1 ? "entry" : "entries"}
              </>
            )}
          </div>
        ) : overview.coverageGapCount > 0 && (
          <div style={{ fontSize: `${sizes.caption}px`, color: railText.secondary }}>
            Event count unknown
          </div>
        )}
      </div>
    </div>
  );
}

function RailCard({
  title,
  sizes,
  stale = false,
  children,
}: {
  title: string;
  sizes: RailSizes;
  /** Its numbers are from the previous build: dimmed and marked busy. */
  stale?: boolean;
  children: ReactNode;
}) {
  const { cardSecondary } = useRailTextColors();
  return (
    <section
      aria-label={title}
      aria-busy={stale || undefined}
      style={{
        opacity: stale ? 0.6 : 1,
        display: "grid",
        gap: "8px",
        padding: "10px 12px",
        borderRadius: "6px",
        backgroundColor: tokens.colorNeutralBackground1,
        border: `1px solid ${tokens.colorNeutralStroke2}`,
      }}
    >
      <span
        style={{
          fontSize: `${sizes.caption}px`,
          fontWeight: 700,
          letterSpacing: "0.08em",
          textTransform: "uppercase",
          color: cardSecondary,
        }}
      >
        {title}
      </span>
      {children}
    </section>
  );
}

function LevelMixCard({
  levelMix,
  total,
  sizes,
  visuals,
}: {
  levelMix: LevelMixEntry[];
  total: number;
  sizes: RailSizes;
  visuals: EvtxVisualTokens;
}) {
  return (
    <RailCard title="Level mix" sizes={sizes}>
      <div
        role="img"
        aria-label={levelMix.map((entry) => `${entry.level} ${entry.count}`).join(", ")}
        style={{ display: "flex", gap: "2px", height: "12px" }}
      >
        {levelMix.map((entry) => (
          <div
            key={entry.level}
            data-level-segment={entry.level}
            style={{
              flex: Math.max(entry.count / total, MIN_LEVEL_SEGMENT_SHARE),
              borderRadius: "3px",
              backgroundColor: visuals.levels[entry.level].barColor,
            }}
          />
        ))}
      </div>
      <ul
        style={{
          display: "flex",
          flexWrap: "wrap",
          gap: "4px 12px",
          margin: 0,
          padding: 0,
          listStyle: "none",
          fontSize: `${sizes.caption}px`,
          color: tokens.colorNeutralForeground2,
        }}
      >
        {levelMix.map((entry) => (
          <li key={entry.level}>
            {entry.level} <Count value={entry.count} />
          </li>
        ))}
      </ul>
    </RailCard>
  );
}

function TopEventIdsCard({
  topEventIds,
  sizes,
  visuals,
}: {
  topEventIds: TopEventId[];
  sizes: RailSizes;
  visuals: EvtxVisualTokens;
}) {
  const max = topEventIds[0]?.count ?? 1;
  return (
    <RailCard title="Top event IDs" sizes={sizes}>
      <ul style={{ display: "grid", gap: "4px", margin: 0, padding: 0, listStyle: "none" }}>
        {topEventIds.map((entry) => (
          <li
            key={entry.eventId}
            data-event-id={entry.eventId}
            style={{
              display: "grid",
              gridTemplateColumns: "40px 1fr 30px",
              alignItems: "center",
              gap: "8px",
              fontSize: `${sizes.small}px`,
            }}
          >
            <span
              style={{
                fontFamily: tokens.fontFamilyNumeric,
                fontWeight: 700,
                color: tokens.colorNeutralForeground1,
              }}
            >
              {entry.eventId}
            </span>
            {/* Single-series bars (spec 6.3): only the bar is hidden; the ID and the count are text. */}
            <span
              aria-hidden="true"
              style={{
                height: "10px",
                width: `${Math.max((entry.count / max) * 100, 2)}%`,
                borderRadius: "2px",
                backgroundColor: visuals.singleSeries,
              }}
            />
            <span
              style={{
                fontFamily: tokens.fontFamilyNumeric,
                textAlign: "right",
                color: tokens.colorNeutralForeground2,
              }}
            >
              {formatCount(entry.count)}
            </span>
          </li>
        ))}
      </ul>
    </RailCard>
  );
}

function CorrelationSummaryCard({
  summary,
  sizes,
  stale,
}: {
  summary: DiagnosisSummary;
  sizes: RailSizes;
  stale: boolean;
}) {
  const { cardSecondary } = useRailTextColors();
  const breakdown = correlationBreakdown(summary);
  const total = summary.overview.correlationCount;
  const preview = summary.correlations.length;
  const lineStyle = { fontSize: `${sizes.small}px`, color: tokens.colorNeutralForeground2 };
  const mutedStyle = { fontSize: `${sizes.small}px`, color: cardSecondary };
  return (
    <RailCard title="Correlations" sizes={sizes} stale={stale}>
      {breakdown.complete ? (
        <div style={lineStyle}>
          <Count value={breakdown.correlations} />{" "}
          {breakdown.correlations === 1 ? "correlation" : "correlations"}
        </div>
      ) : (
        // The overview total counts relations of every status, so it is not a correlation count.
        <div style={mutedStyle}>
          Showing the first <Count value={preview} /> of <Count value={total} /> relations
        </div>
      )}
      {preview > 0 && (
        <div style={lineStyle}>
          <Count value={breakdown.exact} /> exact {"·"} <Count value={breakdown.candidate} />{" "}
          candidate {"·"} <Count value={breakdown.ambiguous} /> ambiguous
        </div>
      )}
      {breakdown.coverageBlocked > 0 && (
        <div style={mutedStyle}>
          <Count value={breakdown.coverageBlocked} /> coverage blocked
        </div>
      )}
    </RailCard>
  );
}

function CorrelationRow({
  edge,
  sizes,
}: {
  edge: DiagnosisCorrelationEdge;
  sizes: RailSizes;
}) {
  const { cardSecondary } = useRailTextColors();
  const target =
    edge.right ?? (edge.candidateIds.join(", ") || "no direct match");
  return (
    <div style={{ display: "grid", gap: "2px", fontSize: `${sizes.small}px` }}>
      <span>
        Correlation: {edge.status} ({edge.basis}) {edge.left} {"→"} {target}
      </span>
      {edge.evidence.length > 0 && (
        <span style={{ color: cardSecondary }}>
          Correlation evidence:{" "}
          {edge.evidence
            .map((item) => `${item.originId} ${item.field}=${item.value}`)
            .join("; ")}
        </span>
      )}
    </div>
  );
}

function errorTokenLabel(token: DiagnosisErrorToken): string {
  const details = [
    token.hex && token.hex !== token.raw ? `(${token.hex})` : null,
    token.description ? `— ${token.description}` : null,
    token.found ? null : "(unresolved)",
  ]
    .filter(Boolean)
    .join(" ");
  if (details) return `${token.raw} ${details}`;
  return token.raw;
}

function EventRow({ event, sizes }: { event: EventDiagnosis; sizes: RailSizes }) {
  return (
    <div style={{ display: "grid", gap: "2px", fontSize: `${sizes.small}px` }}>
      <span style={{ fontWeight: 600 }}>{event.family}</span>
      {event.evidence.length > 0 && (
        <span>Event evidence: {evidenceText(event.evidence)}</span>
      )}
      <span>Errors: {event.errorTokens.map(errorTokenLabel).join(", ")}</span>
    </div>
  );
}

function OmittedRows({
  count,
  singular,
  sizes,
  stale = false,
}: {
  count: number;
  singular: string;
  sizes: RailSizes;
  stale?: boolean;
}) {
  const railText = useRailTextColors();
  return count > 0 ? (
    <span
      aria-busy={stale || undefined}
      style={{ fontSize: `${sizes.small}px`, color: railText.secondary, opacity: stale ? 0.6 : undefined }}
    >
      {omittedLabel(count, singular)}
    </span>
  ) : null;
}

/**
 * A disclosure whose open state lives in the caller, so it survives the diagnosis being rebuilt.
 * The body is a bounded, focusable scroll region.
 */
function Disclosure({
  label,
  open,
  onOpenChange,
  sizes,
  stale = false,
  children,
}: {
  label: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  sizes: RailSizes;
  /** The label's count and the rows are from the previous build. The rows inherit the dimming. */
  stale?: boolean;
  children: ReactNode;
}) {
  const labelId = useId();
  return (
    <details
      open={open}
      aria-busy={stale || undefined}
      style={{
        opacity: stale ? 0.6 : 1,
        padding: "8px 12px",
        borderRadius: "6px",
        backgroundColor: tokens.colorNeutralBackground1,
        border: `1px solid ${tokens.colorNeutralStroke2}`,
      }}
    >
      <summary
        id={labelId}
        onClick={(event) => {
          event.preventDefault();
          onOpenChange(!open);
        }}
        style={{ cursor: "pointer", fontSize: `${sizes.small}px`, fontWeight: 600 }}
      >
        {label}
      </summary>
      <div
        aria-labelledby={labelId}
        role="region"
        tabIndex={0}
        style={{
          display: "grid",
          gap: "8px",
          marginTop: "8px",
          maxHeight: "min(420px, 50vh)",
          overflowY: "auto",
        }}
      >
        {children}
      </div>
    </details>
  );
}

export const EventDiagnosisPanel = memo(function EventDiagnosisPanel({
  summary,
  records,
  updating = false,
  error = null,
  scopeCount,
  visible = true,
  coverageInput = null,
  scopeTextCount,
  scopeLogCount = 0,
}: EventDiagnosisPanelProps) {
  // The coverage rows the disclosure lists (grouped, capped at DETAIL_RENDER_CAP).
  const coverageGaps = useMemo(
    () =>
      summary
        ? capCoverageSection(summary.coverageGaps, summary.overview.coverageGapCount)
        : null,
    [summary],
  );
  const disclosesCoverage =
    visible && summary !== null && summary.overview.coverageGapCount > 0;
  const coverageClaim = useMemo(
    () =>
      disclosesCoverage && coverageGaps && coverageInput !== null
        ? {
            keys: listedCoverageKeys(coverageInput, coverageGaps.items),
            archiveProvenance: false,
          }
        : null,
    [disclosesCoverage, coverageInput, coverageGaps],
  );
  useCoverageClaim(coverageClaim);
  const sizes = useRailSizes();
  const railText = useRailTextColors();
  const visuals = useEvtxVisualTokens();
  const [coverageOpen, setCoverageOpen] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const gridStyle = {
    display: "grid",
    gridTemplateColumns: "minmax(0, 1fr)",
    overflowWrap: "anywhere",
    gap: "12px",
    fontSize: `${sizes.f}px`,
  } as const;
  const recordSummary = useMemo(
    () => (records && records.length > 0 ? summarizeRecords(records) : null),
    [records],
  );

  const recordCards = recordSummary && (
    <>
      {recordSummary.levelMix.length > 0 && (
        <LevelMixCard
          levelMix={recordSummary.levelMix}
          total={recordSummary.total}
          sizes={sizes}
          visuals={visuals}
        />
      )}
      {recordSummary.topEventIds.length > 0 && (
        <TopEventIdsCard
          topEventIds={recordSummary.topEventIds}
          sizes={sizes}
          visuals={visuals}
        />
      )}
    </>
  );

  if (!summary) {
    // The workspace's alert banner carries the full error text; repeating it here would stack two
    // prefixes on one message.
    const message = error
      ? "Diagnosis could not be built."
      : updating
        ? "Updating diagnosis..."
        : "There are no events or text logs to diagnose.";
    return (
      <section
        aria-label="Operational diagnosis status"
        style={gridStyle}
      >
        <div
          role="status"
          style={{ fontSize: `${sizes.small}px`, color: railText.secondary }}
        >
          {message}
        </div>
        <EvtxCoverageBanner key={COVERAGE_NOTE_KEY} variant="rail" visible={visible} />
        {recordCards}
      </section>
    );
  }

  const actionable = sortFindings(actionableFindings(summary.findings));
  const findings = capSection(actionable, summary.overview.actionableFindingCount);
  const includeOrigin = evidenceSpansSources(findings.items);
  const correlations = summary.correlations.slice(0, DETAIL_RENDER_CAP);
  const events = capSection(
    summary.events.filter((event) => event.errorTokens.length > 0),
    summary.overview.errorTokenEventCount,
  );
  const hasDetails = correlations.length > 0 || events.items.length > 0;

  return (
    <section
      aria-label="Operational diagnosis"
      aria-busy={updating || undefined}
      style={gridStyle}
    >
      <OverviewBlock
        overview={summary.overview}
        scopeCount={scopeCount !== undefined ? scopeCount : recordSummary?.total || null}
        scopeTextCount={scopeTextCount ?? (records?.length ?? 0) - (recordSummary?.total ?? 0)}
        scopeLogCount={scopeLogCount}
        updating={updating}
        sizes={sizes}
      />

      {summary.overview.actionableFindingCount === 0 ? (
        <div
          aria-busy={updating || undefined}
          style={{
            fontSize: `${sizes.small}px`,
            color: tokens.colorNeutralForeground2,
            opacity: updating ? 0.6 : 1,
          }}
        >
          No actionable findings.
        </div>
      ) : (
        <>
          {findings.items.map((finding) => (
            <FindingCard
              key={finding.findingId}
              finding={finding}
              includeOrigin={includeOrigin}
              stale={updating}
              sizes={sizes}
              visuals={visuals}
            />
          ))}
          <OmittedRows
            count={findings.omitted}
            singular="actionable finding"
            sizes={sizes}
            stale={updating}
          />
        </>
      )}

      <EvtxCoverageBanner key={COVERAGE_NOTE_KEY} variant="rail" visible={visible} />

      {coverageGaps !== null && summary.overview.coverageGapCount > 0 && (
        <Disclosure
          label={`Coverage gaps (${formatCount(summary.overview.coverageGapCount)})`}
          open={coverageOpen}
          onOpenChange={setCoverageOpen}
          sizes={sizes}
          stale={updating}
        >
          {coverageGaps.items.map(({ gap, occurrences }) => (
            <CoverageGapRow
              key={`${gap.source}-${gap.state}-${gap.detail}`}
              gap={gap}
              occurrences={occurrences}
              sizes={sizes}
            />
          ))}
          <OmittedRows
            count={coverageGaps.omitted}
            singular="coverage gap"
            sizes={sizes}
          />
        </Disclosure>
      )}

      {recordCards}

      {(summary.overview.correlationCount > 0 || summary.correlations.length > 0) && (
        <CorrelationSummaryCard summary={summary} sizes={sizes} stale={updating} />
      )}

      {(hasDetails || events.omitted > 0) && (
        <Disclosure
          label="Show diagnosis details"
          open={detailsOpen}
          onOpenChange={setDetailsOpen}
          sizes={sizes}
          stale={updating}
        >
          {correlations.map((edge, index) => (
            <CorrelationRow
              key={`${edge.left}-${edge.right ?? "none"}-${index}`}
              edge={edge}
              sizes={sizes}
            />
          ))}
          {events.items.map((event, index) => (
            <EventRow key={`${event.family}-${index}`} event={event} sizes={sizes} />
          ))}
          <OmittedRows
            count={events.omitted}
            singular="error-token event detail"
            sizes={sizes}
          />
        </Disclosure>
      )}
    </section>
  );
});
