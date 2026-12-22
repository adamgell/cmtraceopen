import { describe, expect, it } from "vitest";
import {
  buildTimelineItems,
  enrollmentGuidKey,
  getMdmVisibilityLabel,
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

describe("Timeline evidence", () => {
  it("does not invent midnight for truncated timestamps or roll an invalid date forward", () => {
    const result = buildAnalysisResult();
    result.facts.diagnostics.clientTime = "2025-03-09";
    result.facts.ssoState.azureAdPrtUpdateTime = "2025-02-30 08:00:00 UTC";
    result.facts.deviceDetails.deviceCertificateValidity = "[2025-03-09 -- 2026-03-09]";
    result.facts.diagnostics.previousPrtAttempt = "2025-03-09";
    expect(buildTimelineItems(result.facts, result)).toEqual([]);
    result.facts.diagnostics.previousPrtAttempt = "2025-03-10 08:30:00.000 UTC";
    expect(buildTimelineItems(result.facts, result)).toMatchObject([
      { id: "previous-prt", value: "2025-03-10 08:30:00.000 UTC" },
    ]);
  });

  it("omits absent timestamps and does not treat an unparsed range as two endpoints", () => {
    const result = buildAnalysisResult();
    result.facts.deviceDetails.deviceCertificateValidity = "unparsed range";
    expect(buildTimelineItems(result.facts, result)).toEqual([]);
    result.derived.certificateValidTo = "2026-09-01T12:00:00Z";
    expect(buildTimelineItems(result.facts, result).map(({ id }) => id)).toEqual(["cert-valid-to"]);
  });

  it.each([
    [null, "neutral"], [true, "warn"], [false, "good"],
  ] as const)("reports the PRT update with freshness %s", (stalePrt, tone) => {
    const result = buildAnalysisResult();
    result.facts.ssoState.azureAdPrtUpdateTime = "2026-01-15T06:00:00Z";
    result.derived.prtLastUpdate = "2026-01-15T06:00:00Z";
    result.derived.stalePrt = stalePrt;
    expect(buildTimelineItems(result.facts, result)).toMatchObject([{ id: "prt-update", tone }]);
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
