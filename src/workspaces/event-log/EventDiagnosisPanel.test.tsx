import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { OUTCOME_LABELS, EventDiagnosisPanel } from "./EventDiagnosisPanel";
import type { DiagnosisCoverageGap, DiagnosisSummary } from "./types";
import neutralSummaries from "../../../crates/cmtraceopen-parser/tests/fixtures/diagnosis/neutral-summaries.json";

function fixtureLiteral<T extends string>(value: string, expected: T): T {
  expect(value).toBe(expected);
  return expected;
}

function neutralSummary(outcome: keyof typeof neutralSummaries): DiagnosisSummary {
  const fixture = neutralSummaries[outcome];
  const coverageGap = (
    gap: (typeof neutralSummaries.insufficientEvidence.coverageGaps)[number],
  ): DiagnosisCoverageGap => ({
    ...gap,
    state: fixtureLiteral(gap.state, "skipped"),
  });
  return {
    ...fixture,
    coverageGaps: fixture.coverageGaps.map(coverageGap),
    findings: fixture.findings.map((finding) => ({
      ...finding,
      class: fixtureLiteral(finding.class, "coverageGap"),
      confidence: fixtureLiteral(finding.confidence, "unknown"),
      severity: fixtureLiteral(finding.severity, "info"),
      coverageGaps: finding.coverageGaps.map(coverageGap),
    })),
    overview: {
      ...fixture.overview,
      outcome: fixtureLiteral(fixture.overview.outcome, outcome),
    },
  };
}

const coverageGap: DiagnosisCoverageGap = {
  id: "ime-gap",
  source: "IntuneManagementExtension.log",
  state: "absent",
  detail: "The log was not captured.",
  evidence: [
    {
      kind: "textLog",
      value: {
        source: "IntuneManagementExtension.log",
        filePath: "C:\\IntuneManagementExtension.log",
        lineNumber: 42,
        entryId: 42,
      },
    },
  ],
};

const finding = {
  findingId: "event-1",
  class: "confirmedFailure" as const,
  severity: "error" as const,
  confidence: "high" as const,
  title: "MDM enrollment failed",
  summary: "The provider reported access denied.",
  evidence: [
    {
      kind: "event" as const,
      value: {
        source: "event.evtx",
        provider: "Provider",
        eventId: 75,
        recordId: 12,
      },
    },
  ],
  evidenceOmitted: 0,
  coverageGaps: [],
  recommendedChecks: ["Inspect the provider record."],
};

const summary: DiagnosisSummary = {
  findings: [
    finding,
    {
      findingId: "ime-gap-finding",
      class: "coverageGap",
      severity: "info",
      confidence: "unknown",
      title: "IME coverage gap",
      summary: "The log was not captured.",
      evidence: [],
      evidenceOmitted: 0,
      coverageGaps: [coverageGap],
      recommendedChecks: [],
    },
  ],
  evidence: [
    {
      kind: "event",
      value: {
        source: "summary.evtx",
        provider: "Summary",
        eventId: 99,
        recordId: 99,
      },
    },
  ],
  coverageGaps: [coverageGap],
  correlations: [
    {
      left: "event-1",
      right: "text-1",
      basis: "candidateIdentifier",
      status: "candidate",
      candidateIds: ["text-1"],
      evidence: [
        { originId: "event-1", field: "activityId", value: "activity-1" },
      ],
    },
  ],
  events: [
    {
      family: "mdmEnrollment",
      evidence: [
        {
          kind: "event",
          value: {
            source: "event.evtx",
            provider: "Provider",
            eventId: 75,
            recordId: 12,
          },
        },
      ],
      findings: [finding],
      errorTokens: [
        {
          raw: "0x80070005",
          decimal: -2147024891,
          hex: "0x80070005",
          malformed: false,
          found: true,
          description: "Access is denied",
          category: "authorization",
        },
        {
          raw: "0xDEADBEEF",
          decimal: null,
          hex: null,
          malformed: false,
          found: false,
          description: null,
          category: null,
        },
      ],
    },
    {
      family: "other",
      evidence: [
        {
          kind: "event",
          value: {
            source: "ordinary.evtx",
            provider: "Other",
            eventId: 1,
            recordId: 22,
          },
        },
      ],
      findings: [],
      errorTokens: [],
    },
  ],
  overview: {
    outcome: "confirmedFailure",
    headline: "Evidence contains confirmed operational failure(s).",
    findingCount: 2,
    actionableFindingCount: 1,
    coverageGapCount: 1,
    evidenceCount: 1,
    correlationCount: 1,
    errorTokenEventCount: 1,
  },
};

function expandDiagnosis(): HTMLDetailsElement {
  const details = document.querySelector("details");
  expect(details).not.toBeNull();
  fireEvent.click(screen.getByText("Show diagnosis details"));
  expect(details).toHaveProperty("open", true);
  return details as HTMLDetailsElement;
}

describe("EventDiagnosisPanel", () => {
  it("starts collapsed with an actionable-finding and source-coverage overview", () => {
    render(<EventDiagnosisPanel summary={summary} />);

    const details = document.querySelector("details");
    expect(details).not.toBeNull();
    expect(details).not.toHaveAttribute("open");
    const detailViewport = details?.querySelector("div");
    expect(detailViewport).toHaveStyle({ overflowY: "auto" });
    expect(detailViewport?.style.maxHeight).not.toBe("");
    expect(screen.getByText("1 actionable finding")).toBeTruthy();
    expect(screen.getByText("1 source coverage gap")).toBeTruthy();
    expect(
      screen.getByText(/1 actionable finding, 1 source coverage gap/),
    ).toBeTruthy();
    expect(screen.queryByText("1 correlation")).toBeNull();
    expect(screen.getByText("Issues detected")).toBeTruthy();
  });

  // The parser's neutral_summaries_match_the_rendered_contract test verifies
  // these serialized summaries against the real producer. Keep its headline:
  // replacing it with neutral mock text hid a clean-result claim beside the gap
  // badge even after the two badge labels became distinct.
  it.each([
    ["noFindings", "No issues found"],
    ["insufficientEvidence", "Insufficient evidence"],
  ] as const)(
    "labels the %s outcome with its own wording",
    (outcome, label) => {
      render(
        <EventDiagnosisPanel
          summary={neutralSummary(outcome)}
        />,
      );

      expect(screen.getByText(label)).toBeTruthy();
      // The raw enum name is still not shown to a reader.
      expect(screen.queryByText(outcome)).toBeNull();
      // The defect: a coverage gap rendered as the clean result's wording. A
      // panel that cannot conclude must not read as a panel that concluded.
      if (outcome === "insufficientEvidence") {
        expect(screen.queryByText(/no issues/i)).toBeNull();
      }
    },
  );

  it("exposes expanded details as a named keyboard-focusable region", () => {
    render(<EventDiagnosisPanel summary={summary} />);

    const details = document.querySelector("details");
    expect(details).not.toHaveAttribute("open");
    expandDiagnosis();

    const detailViewport = screen.getByRole("region", {
      name: "Show diagnosis details",
    });
    expect(detailViewport).toHaveAttribute("tabindex", "0");
    detailViewport.focus();
    expect(detailViewport).toHaveFocus();
  });

  it("does not render source-wide evidence or repeat findings in event details", () => {
    render(<EventDiagnosisPanel summary={summary} />);
    expandDiagnosis();

    expect(screen.queryByText(/summary\.evtx/)).toBeNull();
    expect(screen.getAllByText("MDM enrollment failed")).toHaveLength(1);
    expect(screen.getByText(/^Errors:/)).toHaveTextContent(
      "Errors: 0x80070005 — Access is denied, 0xDEADBEEF (unresolved)",
    );
  });

  it.each([
    [0, []],
    [1, ["1 evidence reference omitted."]],
    [7, ["7 evidence references omitted."]],
  ] as const)(
    "discloses %i omitted evidence references for a finding with four retained",
    (evidenceOmitted, expected) => {
      const source = finding.evidence[0];
      const evidence = [12, 13, 14, 15].map((recordId) => ({
        ...source,
        value: { ...source.value, recordId },
      }));
      const bounded = { ...finding, evidence, evidenceOmitted };
      render(
        <EventDiagnosisPanel
          summary={{ ...summary, findings: [bounded, summary.findings[1]] }}
        />,
      );
      expandDiagnosis();

      const references = screen.getByText(/^Evidence:/);
      const row = references.parentElement;
      expect(row).not.toBeNull();
      expect(references.textContent?.match(/recordId=\d+/g)).toEqual([
        "recordId=12", "recordId=13", "recordId=14", "recordId=15",
      ]);
      const disclosures = screen.queryAllByText(/evidence references? omitted/i);
      expect(disclosures.map((item) => item.textContent)).toEqual(expected);
      for (const item of disclosures) {
        expect(row).toContainElement(item);
        expect(item.closest("a, button, [role='button'], [role='link']")).toBeNull();
      }
    },
  );

  it("does not treat evidence-only events as event details", () => {
    render(<EventDiagnosisPanel summary={summary} />);
    expandDiagnosis();

    expect(screen.queryByText("other")).toBeNull();
    expect(screen.queryByText(/ordinary\.evtx/)).toBeNull();
  });

  it("groups identical coverage gaps and states their occurrence count", () => {
    const groupedSummary: DiagnosisSummary = {
      ...summary,
      coverageGaps: [coverageGap, { ...coverageGap, id: "ime-gap-repeat" }],
    };
    render(<EventDiagnosisPanel summary={groupedSummary} />);
    expandDiagnosis();

    expect(
      screen.getByText(
        "Coverage: IntuneManagementExtension.log (absent): The log was not captured. (2 occurrences)",
      ),
    ).toBeTruthy();
  });

  it("reports omitted rows when an expanded detailed section reaches its cap", () => {
    const cappedSummary: DiagnosisSummary = {
      ...summary,
      coverageGaps: Array.from({ length: 101 }, (_, index) => ({
        ...coverageGap,
        id: `gap-${index}`,
        source: `source-${index}`,
      })),
      overview: { ...summary.overview, coverageGapCount: 101 },
    };
    render(<EventDiagnosisPanel summary={cappedSummary} />);
    expandDiagnosis();

    expect(screen.getAllByText(/^Coverage:/)).toHaveLength(100);
    expect(screen.getByText("1 coverage gap omitted.")).toBeTruthy();
  });

  it("uses authoritative totals when the backend returns bounded previews", () => {
    const boundedSummary: DiagnosisSummary = {
      ...summary,
      overview: {
        ...summary.overview,
        findingCount: 812,
        actionableFindingCount: 712,
        coverageGapCount: 4_228,
        evidenceCount: 8_217,
        correlationCount: 849,
        errorTokenEventCount: 207,
      },
    };
    render(<EventDiagnosisPanel summary={boundedSummary} />);

    expect(screen.getByText("712 actionable findings")).toBeTruthy();
    expect(screen.getByText("4228 source coverage gaps")).toBeTruthy();
    expect(
      screen.getByText(/712 actionable findings, 4228 source coverage gaps/),
    ).toBeTruthy();

    expandDiagnosis();
    expect(screen.getByText("711 actionable findings omitted.")).toBeTruthy();
    expect(screen.getByText("4227 coverage gaps omitted.")).toBeTruthy();
    expect(screen.queryByText(/correlations? omitted/i)).toBeNull();
    expect(
      screen.getByText("Correlation evidence: event-1 activityId=activity-1"),
    ).toBeTruthy();
    expect(
      screen.getByText("206 error-token event details omitted."),
    ).toBeTruthy();
  });
});

describe("OUTCOME_LABELS", () => {
  it("gives every diagnosis outcome its own wording", () => {
    // A gap and a clean result must not read the same. insufficientEvidence
    // means the analysis could not conclude; noFindings means it concluded
    // nothing was wrong.
    const labels = Object.values(OUTCOME_LABELS);
    expect(new Set(labels).size).toBe(labels.length);
  });

  it("does not report insufficient evidence as a clean result", () => {
    expect(OUTCOME_LABELS.insufficientEvidence).not.toBe(
      OUTCOME_LABELS.noFindings,
    );
  });
});
