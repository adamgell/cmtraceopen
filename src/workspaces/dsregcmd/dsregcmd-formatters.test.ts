import { describe, expect, it } from "vitest";
import {
  buildTimelineItems,
  enrollmentGuidKey,
  getDisplayPhaseAssessment,
  getMdmVisibilityLabel,
  qualifyByCaptureConfidence,
  selectTopFindings,
  toneForMdmVisibility,
  toneForPrtState,
} from "./dsregcmd-formatters";
import type { DsregcmdAnalysisResult, DsregcmdSeverity } from "./types";

import {
  buildAnalysisResult,
  buildDerived,
  buildDiagnostic,
} from "./dsregcmd-test-builders";

it.each([
  ["MDM visibility: Present", "MDM visibility: Present"],
  ["NGC readiness: Configured", "NGC readiness: Configured"],
  ["Windows Hello for Business is already configured for the current user.",
    "Windows Hello for Business is already configured for the current user."],
  ["Primary Refresh Token presence was derived from SSO state.",
    "Primary Refresh Token presence was derived from SSO state."],
  ["Device auth status: SUCCESS", "device auth status: SUCCESS"],
  ["The SSO state reports no Primary Refresh Token for this sign-in.",
    "the SSO state reports no Primary Refresh Token for this sign-in."],
])("qualifyByCaptureConfidence preserves names and sentence case in %s", (text, clause) => {
  expect(qualifyByCaptureConfidence("high", text)).toBe(text);
  expect(qualifyByCaptureConfidence("low", text)).toBe(`Based on this capture, ${clause}`);
});

type MdmDerived = Pick<
  DsregcmdAnalysisResult["derived"],
  "mdmEnrolled" | "mdmUrlsPresent" | "missingMdm" | "missingComplianceUrl"
>;

const mdmDerived = (overrides: Partial<MdmDerived>) =>
  buildDerived({
    mdmEnrolled: null,
    mdmUrlsPresent: null,
    confirmedEnrollmentCount: null,
    missingMdm: false,
    missingComplianceUrl: false,
    ...overrides,
  });

/** The parser's warning for the registry negative on an Entra-joined device. */
const enrollmentMissingOnJoined = buildDiagnostic({
  id: "enrollment-missing-on-joined",
  severity: "Warning",
});

const mdmResult = (
  overrides: Partial<MdmDerived>,
  { joinedNegative = false } = {},
) =>
  buildAnalysisResult({
    derived: mdmDerived(overrides),
    diagnostics: joinedNegative ? [enrollmentMissingOnJoined] : [],
  });

/// The sidebar and the facts panel must tell the same story. URL presence reads
/// `mdmUrlsPresent`; `mdmEnrolled` is registry-confirmed. `false` is not
/// "Unknown": the enrollments registry was read and is empty, and it outranks
/// URL presence. It warns only where the chip does, on a joined device.
describe("MDM visibility", () => {
  it("reports Present and good when URLs are shown and enrollment is confirmed", () => {
    const result = mdmResult({ mdmEnrolled: true, mdmUrlsPresent: true });
    expect(getMdmVisibilityLabel(result.derived)).toBe("Present");
    expect(toneForMdmVisibility(result)).toBe("good");
  });

  it("reports Present and good when URLs are shown and the registry is unknown", () => {
    const result = mdmResult({ mdmUrlsPresent: true });
    expect(getMdmVisibilityLabel(result.derived)).toBe("Present");
    expect(toneForMdmVisibility(result)).toBe("good");
  });

  it("reports Partial and neutral when URLs are shown but one is missing", () => {
    const missingMdm = mdmResult({ mdmUrlsPresent: true, missingMdm: true });
    const missingCompliance = mdmResult({
      mdmUrlsPresent: true,
      missingComplianceUrl: true,
    });
    expect(getMdmVisibilityLabel(missingMdm.derived)).toBe("Partial");
    expect(toneForMdmVisibility(missingMdm)).toBe("neutral");
    expect(getMdmVisibilityLabel(missingCompliance.derived)).toBe("Partial");
    expect(toneForMdmVisibility(missingCompliance)).toBe("neutral");
  });

  it("reports Not enrolled and warn for the registry negative on a joined device, even with URLs", () => {
    for (const urls of [{ mdmUrlsPresent: true }, {}]) {
      const result = mdmResult(
        { mdmEnrolled: false, ...urls },
        { joinedNegative: true },
      );
      expect(getMdmVisibilityLabel(result.derived)).toBe("Not enrolled");
      expect(toneForMdmVisibility(result)).toBe("warn");
    }
  });

  it("reports Not enrolled but neutral for the registry negative on a device that is not joined", () => {
    for (const urls of [{ mdmUrlsPresent: true }, {}]) {
      const result = mdmResult({ mdmEnrolled: false, ...urls });
      expect(getMdmVisibilityLabel(result.derived)).toBe("Not enrolled");
      expect(toneForMdmVisibility(result)).toBe("neutral");
    }
  });

  it("reports Registry only and good when enrollment is confirmed without URLs", () => {
    const result = mdmResult({ mdmEnrolled: true });
    expect(getMdmVisibilityLabel(result.derived)).toBe("Registry only");
    expect(toneForMdmVisibility(result)).toBe("good");
  });

  it("keeps Unknown and neutral when neither URLs nor enrollment are known", () => {
    const result = mdmResult({});
    expect(getMdmVisibilityLabel(result.derived)).toBe("Unknown");
    expect(toneForMdmVisibility(result)).toBe("neutral");
  });
});

/// Enrollment GUID identity matches the parser's: braces and case never change
/// it, and a value that is not GUID-shaped matches nothing.
describe("enrollmentGuidKey", () => {
  it("ignores braces and letter case", () => {
    const key = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb";
    for (const guid of [
      "AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB",
      "{AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB}",
      "{aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb}",
      key,
    ]) {
      expect(enrollmentGuidKey(guid)).toBe(key);
    }
  });

  it.each([
    null,
    undefined,
    "",
    "Context",
    "{AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB",
    "AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB}",
    "{{AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB}}",
    "AAAAAAAA-1111-2222-3333-BBBBBBBBBBB",
  ])("is null for %s", (value) => {
    expect(enrollmentGuidKey(value)).toBeNull();
  });
});

/// The Top Findings list claims "Highest-priority diagnostics first". The
/// analysis returns its diagnostics grouped by rule family, so the claim only
/// holds if the list is ordered on the way to the screen.
describe("selectTopFindings", () => {
  const diagnostic = (id: string, severity: DsregcmdSeverity) => ({
    id,
    severity,
  });

  it("orders mixed severities Error, then Warning, then Info", () => {
    const source = [
      diagnostic("info-1", "Info"),
      diagnostic("warning-1", "Warning"),
      diagnostic("error-1", "Error"),
    ];

    expect(selectTopFindings(source, 8).map((item) => item.severity)).toEqual([
      "Error",
      "Warning",
      "Info",
    ]);
  });

  it("keeps the original order within one severity", () => {
    const source = [
      diagnostic("error-a", "Error"),
      diagnostic("warning-a", "Warning"),
      diagnostic("error-b", "Error"),
      diagnostic("warning-b", "Warning"),
    ];

    expect(selectTopFindings(source, 8).map((item) => item.id)).toEqual([
      "error-a",
      "error-b",
      "warning-a",
      "warning-b",
    ]);
  });

  it("finds an Error that sits beyond the unsorted limit", () => {
    // Three Warnings and then the only Error. Limiting before sorting would show
    // three Warnings and hide the Error entirely.
    const source = [
      diagnostic("warning-a", "Warning"),
      diagnostic("warning-b", "Warning"),
      diagnostic("warning-c", "Warning"),
      diagnostic("error-a", "Error"),
    ];

    expect(selectTopFindings(source, 2).map((item) => item.id)).toEqual([
      "error-a",
      "warning-a",
    ]);
  });

  it("leaves the source diagnostics untouched", () => {
    const source = [
      diagnostic("info-1", "Info"),
      diagnostic("error-1", "Error"),
    ];
    const before = source.map((item) => item.id);

    selectTopFindings(source, 8);

    expect(source.map((item) => item.id)).toEqual(before);
    expect(source[0].severity).toBe("Info");
  });

  it("is safe on an empty list", () => {
    expect(selectTopFindings([], 8)).toEqual([]);
  });
});

it.each([
  ["Unknown", "neutral"],
  ["NotJoined", "neutral"],
  ["EntraIdJoined", "good"],
  ["HybridEntraIdJoined", "good"],
] as const)("tones the Current phase flow for %s with no diagnostics", (joinType, tone) => {
  const result = buildAnalysisResult({ derived: buildDerived({ joinType }) });
  expect(getDisplayPhaseAssessment(result, 0, 0).tone).toBe(tone);
});

it.each([
  ["Warning", "post_join", "warn"],
  ["Error", "auth", "bad"],
] as const)("keeps the Current phase flow for a reported %s with unknown join state", (severity, dominantPhase, tone) => {
  const result = buildAnalysisResult({
    derived: buildDerived({ dominantPhase, phaseSummary: "Observed phase evidence" }),
    diagnostics: [buildDiagnostic({ id: "phase-evidence", severity })],
  });
  const phase = getDisplayPhaseAssessment(result, Number(severity === "Error"), Number(severity === "Warning"));
  expect(phase).toMatchObject({ phase: dominantPhase, summary: result.derived.phaseSummary, tone });
});

describe("buildTimelineItems", () => {
  it.each([null, "[ 2025-04-15 12:00:00.000 UTC --"])(
    "omits missing timestamps when certificate validity is %s",
    (validity) => {
      const result = buildAnalysisResult();
      result.facts.deviceDetails.deviceCertificateValidity = validity;
      expect(buildTimelineItems(result.facts, result)).toEqual([]);
    },
  );

  it.each([
    { present: false, stale: null, age: 6, tone: "neutral" },
    { present: null, stale: null, age: 6, tone: "neutral" },
    { present: true, stale: null, age: null, tone: "neutral" },
    { present: true, stale: false, age: 0, tone: "good" },
    { present: true, stale: true, age: 6, tone: "warn" },
  ])("tones the PRT update $tone for presence $present and freshness $stale", ({ present, stale, age, tone }) => {
    const update = "2026-01-01T04:30:00Z";
    const reference = age === null ? null : age === 0 ? update : "2026-01-01T10:30:00Z";
    const result = buildAnalysisResult({
      derived: buildDerived({
        azureAdPrtPresent: present,
        stalePrt: stale,
        prtAgeHours: age,
        prtLastUpdate: update,
        prtReferenceTime: reference,
      }),
    });
    result.facts.ssoState.azureAdPrt = present;
    result.facts.ssoState.azureAdPrtUpdateTime = update;
    result.facts.diagnostics.clientTime = reference;
    const item = buildTimelineItems(result.facts, result).find((row) => row.id === "prt-update");
    expect(item).toMatchObject({ value: expect.any(String), tone });
  });
});

describe("toneForPrtState", () => {
  it("is neutral when PRT presence is unknown", () => {
    expect(toneForPrtState(null, null)).toBe("neutral");
  });

  it("is bad when no PRT is present", () => {
    expect(toneForPrtState(false, null)).toBe("bad");
  });

  it("is warn when the PRT is stale", () => {
    expect(toneForPrtState(true, true)).toBe("warn");
  });

  it("is good when the PRT is present and fresh", () => {
    expect(toneForPrtState(true, false)).toBe("good");
  });

  it("is neutral when freshness is unknown instead of claiming health", () => {
    expect(toneForPrtState(true, null)).toBe("neutral");
    expect(toneForPrtState(true, undefined)).toBe("neutral");
  });
});
