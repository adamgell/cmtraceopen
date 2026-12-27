import { describe, expect, it } from "vitest";
import {
  buildDiagnosticsGroup,
  buildEndpointConnectivityGroup,
  buildEnrollmentStatusGroup,
  buildEnterpriseMgmtTasksGroup,
  buildJoinStateGroup,
  buildManagementGroup,
  buildNgcRows,
  buildPhaseEvidenceGroup,
  buildProxyConfigGroup,
  buildScpConfigGroup,
  buildSsoGroup,
  buildTenantDeviceGroup,
} from "./fact-group-builders";
import { getDisplayConfidenceAssessment, getDisplayPhaseAssessment } from "./dsregcmd-formatters";
import { sourceContext } from "./dsregcmd-test-fixtures";
import {
  buildAnalysisResult,
  buildDerived,
  buildDiagnostic,
  buildEnrollmentEntry,
  buildFacts,
} from "./dsregcmd-test-builders";
import type { DsregcmdAnalysisResult, DsregcmdEnrollmentEntry } from "./types";

function resultWith(
  overrides: Partial<DsregcmdAnalysisResult>,
): DsregcmdAnalysisResult {
  return {
    facts: {} as unknown as DsregcmdAnalysisResult["facts"],
    derived: {} as unknown as DsregcmdAnalysisResult["derived"],
    diagnostics: [],
    policyEvidence: {} as unknown as DsregcmdAnalysisResult["policyEvidence"],
    osVersion: null,
    proxyEvidence: null,
    enrollmentEvidence: null,
    activeEvidence: null,
    scheduledTaskEvidence: null,
    eventLogAnalysis: null,
    ...overrides,
  };
}

describe("diagnostic evidence keys", () => {
  const result = buildAnalysisResult();
  const capture = buildPhaseEvidenceGroup(
    result,
    getDisplayPhaseAssessment(result, 0, 0),
    getDisplayConfidenceAssessment(result, sourceContext("file")),
  );
  const device = buildTenantDeviceGroup(result);
  const diagnostics = buildDiagnosticsGroup(result);
  const management = buildManagementGroup(result);
  const sso = buildSsoGroup(result);
  const join = buildJoinStateGroup(result);
  const ngc = { rows: buildNgcRows(result) };
  const [proxy] = buildProxyConfigGroup({
    ...result,
    proxyEvidence: {
      proxyEnabled: null, proxyServer: null, proxyOverride: null,
      autoConfigUrl: null, wpadDetected: false,
    },
  });

  it("marks uncited optional booleans missing when the capture omits them", () => {
    const rows = [...join.rows, ...sso.rows, ...ngc.rows];
    for (const label of [
      "Enterprise Joined", "Enterprise PRT", "Device Joined for NGC",
      "User Azure AD", "Device Eligible",
    ]) {
      expect.soft(rows.find((row) => row.label === label)).toMatchObject({
        value: "Not reported", isNotReported: true,
      });
    }
  });

  it.each([
    [join, "Azure AD Joined", "AzureAdJoined"],
    [join, "Domain Joined", "DomainJoined"],
    [join, "Workplace Joined", "WorkplaceJoined"],
    [sso, "Azure AD PRT", "AzureAdPrt"],
    [sso, "WAM Default Set", "WamDefaultSet"],
    [device, "TPM Protected", "TpmProtected"],
    [ngc, "NGC Set", "NgcSet"],
    [ngc, "Session Is Not Remote", "SessionIsNotRemote"],
    [proxy, "Proxy Enabled", "ProxyEnabled"],
    [device, "Tenant Id", "TenantId"],
    [device, "Device Id", "DeviceId"],
    [capture, "Client Error", "Client ErrorCode"],
    [diagnostics, "Client Error", "Client ErrorCode"],
    [diagnostics, "Server Error", "Server ErrorCode"],
    [diagnostics, "Server Message", "Server Message"],
    [management, "MDM URL", "MdmUrl"],
    [management, "Compliance URL", "MdmComplianceUrl"],
    [capture, "User Context", "User Context"],
    [sso, "User Context", "User Context"],
    [sso, "PRT Update Time", "AzureAdPrtUpdateTime"],
  ] as const)("keeps the exact citation key for %s / %s", (group, label, evidenceKey) => {
    expect(group.rows.find((row) => row.label === label)).toMatchObject({
      value: "Not reported",
      isNotReported: true,
      evidenceKey,
    });
  });
});

describe("reported fact values", () => {
  it.each([
    [undefined, "Not reported", true],
    [false, "No", false],
    [true, "Yes", false],
  ] as const)("preserves AzureAdPrt reporting for %s", (raw, value, isNotReported) => {
    const result = buildAnalysisResult();
    if (raw === undefined) Reflect.deleteProperty(result.facts.ssoState, "azureAdPrt");
    else result.facts.ssoState.azureAdPrt = raw;
    expect(buildSsoGroup(result).rows.find((row) => row.label === "Azure AD PRT"))
      .toMatchObject({ evidenceKey: "AzureAdPrt", value, isNotReported });
  });

  it.each([
    ["Unknown", "Unknown", "neutral"],
    ["NotJoined", "Not joined", "bad"],
    ["EntraIdJoined", "Entra ID Joined", "good"],
  ] as const)("keeps the derived %s join verdict visible", (joinType, joinTypeLabel, tone) => {
    const result = buildAnalysisResult({ derived: buildDerived({ joinType, joinTypeLabel }) });
    expect(buildJoinStateGroup(result).rows.find((row) => row.label === "Join Type"))
      .toMatchObject({ evidenceKey: "JoinType", value: joinTypeLabel, tone, isNotReported: false });
  });

  it.each([
    ["", true],
    ["Not reported", false],
  ] as const)("preserves KeySignTest reporting for %s", (raw, isNotReported) => {
    const result = buildAnalysisResult();
    result.facts.postJoinDiagnostics.keySignTest = raw;
    const row = buildNgcRows(result).find((item) => item.label === "Key Sign Test");
    expect(row).toMatchObject({ evidenceKey: "KeySignTest", value: "Not reported", isNotReported });
    if (isNotReported) expect(row?.tone ?? "neutral").toBe("neutral");
  });

  it("keeps an explicit negative recovery result visible and citable", () => {
    const result = buildAnalysisResult();
    result.facts.postJoinDiagnostics.aadRecoveryEnabled = false;
    expect(buildNgcRows(result).find((row) => row.label === "AAD Recovery Enabled"))
      .toMatchObject({ evidenceKey: "AadRecoveryEnabled", value: "No", isNotReported: false });
  });

  it.each([
    { raw: null, isNotReported: true },
    { raw: "", isNotReported: true },
    { raw: "Not reported", isNotReported: false },
  ])("preserves reporting status for $raw", ({ raw, isNotReported }) => {
    const result = buildAnalysisResult();
    result.facts.registration.serverMessage = raw;
    result.facts.tenantDetails.tenantId = raw;

    const expected = { value: "Not reported", isNotReported };
    expect.soft(buildDiagnosticsGroup(result).rows).toContainEqual(
      expect.objectContaining({ label: "Server Message", ...expected }),
    );
    expect.soft(buildTenantDeviceGroup(result).rows).toContainEqual(
      expect.objectContaining({ label: "Tenant Id", ...expected }),
    );
  });
});

describe("buildScpConfigGroup", () => {
  const failed = "Get-ADForest is not available on this device";
  const keywordless = "SCP object exists but has no keywords.";
  const notFound = buildDiagnostic({ id: "scp-not-found", severity: "Error" });
  const missing = { value: "Not reported", tone: "neutral", isNotReported: true };
  const absent = { value: "No", tone: "bad", isNotReported: false };

  it.each([
    ["failed lookup", true, false, failed, false, missing],
    ["failed lookup outside a domain", false, false, failed, false, missing],
    ["completed negative lookup", true, false, null, true, absent],
    ["completed negative outside a domain", false, false, null, false, { ...absent, tone: "neutral" }],
    ["present SCP", true, true, null, false, { value: "Yes", tone: "good", isNotReported: false }],
    ["diagnosed keywordless SCP", true, false, keywordless, true, absent],
    ["keywordless text without a diagnostic", true, false, keywordless, false, missing],
  ] as const)("reports the SCP result for %s", (_, domainJoined, scpFound, error, diagnosed, expected) => {
    const result = buildAnalysisResult({
      diagnostics: diagnosed ? [notFound] : [],
      activeEvidence: {
        connectivityTests: [],
        scpQuery: {
          scpFound, error, keywords: [], tenantDomain: null, azureadId: null, domainController: null,
        },
      },
    });
    result.facts.joinState.domainJoined = domainJoined;
    const [group] = buildScpConfigGroup(result);
    expect(group.rows.find((row) => row.label === "SCP Found")).toMatchObject(expected);
    if (error) {
      expect(group.rows.find((row) => row.label === "Error")).toMatchObject({ value: error });
    }
  });
});

describe("buildEndpointConnectivityGroup", () => {
  it("renders malformed endpoint strings without throwing", () => {
    const result = resultWith({
      activeEvidence: {
        connectivityTests: [
          {
            endpoint: "not a url",
            reachable: false,
            statusCode: null,
            latencyMs: null,
            errorMessage: "boom",
            timestamp: "2026-01-01T00:00:00.000Z",
          },
        ],
        scpQuery: null,
      },
    });

    const groups = buildEndpointConnectivityGroup(result);
    expect(groups).toHaveLength(1);
    expect(groups[0].rows[0].label).toBe("not a url");
  });
  it("falls back to the endpoint text when the parsed hostname is empty", () => {
    const result = resultWith({
      activeEvidence: {
        connectivityTests: [
          {
            endpoint: "file:///path",
            reachable: false,
            statusCode: null,
            latencyMs: null,
            errorMessage: "boom",
            timestamp: "2026-01-01T00:00:00.000Z",
          },
        ],
        scpQuery: null,
      },
    });

    const groups = buildEndpointConnectivityGroup(result);
    expect(groups[0].rows[0].label).toBe("file:///path");
  });
});

describe("buildProxyConfigGroup", () => {
  it("does not expose the binary WinHTTP row", () => {
    const result = resultWith({
      proxyEvidence: {
        proxyEnabled: true,
        proxyServer: "http://proxy.contoso.com:8080",
        proxyOverride: null,
        autoConfigUrl: null,
        wpadDetected: false,
      },
    });

    const groups = buildProxyConfigGroup(result);
    expect(groups).toHaveLength(1);
    expect(
      groups[0].rows.some((row) => row.label === "WinHTTP Proxy"),
    ).toBe(false);
  });
});

/// GUID identity ignores braces and case, as the parser compares it (ruling on
/// #924): Windows writes the Enrollments subkey unbraced, while a task GUID can
/// arrive braced. GUIDs are synthetic.
describe("enrollment and task GUID cross-reference", () => {
  const unbracedRegistryGuid = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb";
  const bracedTaskGuid = "{AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB}";
  const projectedUpn = "[upn:ecb5521e7522bf06]";
  const matchedEnrollment = buildEnrollmentEntry({
    guid: unbracedRegistryGuid,
    upn: projectedUpn,
    enrollmentState: 1,
  });
  const result = buildAnalysisResult({
    facts: buildFacts(),
    derived: buildDerived({ mdmEnrolled: true, confirmedEnrollmentCount: 1 }),
    enrollmentEvidence: {
      enrollmentCount: 1,
      enrollments: [matchedEnrollment],
    },
    scheduledTaskEvidence: { enterpriseMgmtGuids: [bracedTaskGuid] },
  });

  it("marks an unbraced registry enrollment as matched by a braced task GUID", () => {
    const [group] = buildEnrollmentStatusGroup(result);
    const row = group.rows.find((candidate) => candidate.label === "Registry entry 1");
    expect(row?.value).toContain("task-matched");
    expect(row?.tone ?? "neutral").toBe("neutral");
  });

  it("finds the registry match for a braced task GUID", () => {
    const [group] = buildEnterpriseMgmtTasksGroup(result);
    const row = group.rows.find((candidate) => candidate.label === bracedTaskGuid);
    expect(row?.value).toContain("Registry match");
    expect(row?.value).toContain(projectedUpn);
    expect(row?.tone ?? "neutral").toBe("neutral");
  });

  it.each([
    { enrollmentState: null, expected: "Not reported" },
    { enrollmentState: 0, expected: "0" },
  ])("keeps a matched task visible with state=$expected", ({ enrollmentState, expected }) => {
    const [group] = buildEnterpriseMgmtTasksGroup({
      ...result,
      enrollmentEvidence: {
        enrollmentCount: 1,
        enrollments: [{ ...matchedEnrollment, enrollmentState }],
      },
    });
    const row = group.rows.find((candidate) => candidate.label === bracedTaskGuid);
    expect(row).toMatchObject({
      value: `Registry match — ${projectedUpn} — state=${expected}`,
      isNotReported: false,
    });
  });

  it("keeps the task match unknown when the enrollment registry was unreadable", () => {
    const [group] = buildEnterpriseMgmtTasksGroup({
      ...result,
      enrollmentEvidence: null,
      derived: buildDerived(),
    });
    const row = group.rows.find((candidate) => candidate.label === bracedTaskGuid);
    expect(row?.value).toBe("Registry evidence unavailable");
    expect(row?.tone ?? "neutral").toBe("neutral");
  });

  it("links hidden tasks only to the registry entries identified by the analyzer", () => {
    const masked = {
      ...result,
      scheduledTaskEvidence: null,
      derived: buildDerived({ mdmEnrolled: null, confirmedEnrollmentCount: 0 }),
      maskedTaskMatches: [[1], []],
      enrollmentEvidence: {
        enrollmentCount: 2,
        enrollments: [1, 2].map(() => buildEnrollmentEntry({ guid: "[redacted]" })),
      },
    };
    const [tasks] = buildEnterpriseMgmtTasksGroup(masked);
    expect(tasks?.rows).toMatchObject([
      { label: "Task GUID Count", value: "2" },
      { label: "Task 1 (GUID hidden)", value: "Registry match — entry 2" },
      { label: "Task 2 (GUID hidden)", value: "No matching enrollment registry entry" },
    ]);
    const [registry] = buildEnrollmentStatusGroup(masked);
    expect(registry.rows[2].value).not.toContain("task-matched");
    expect(registry.rows[3].value).toContain("task-matched");
  });

  it("counts visible and hidden tasks and keeps both registry links", () => {
    const mixed = {
      ...result,
      maskedTaskMatches: [[1]],
      enrollmentEvidence: {
        enrollmentCount: 2,
        enrollments: [
          matchedEnrollment,
          buildEnrollmentEntry({ guid: "[redacted]" }),
        ],
      },
    };
    const [tasks] = buildEnterpriseMgmtTasksGroup(mixed);
    expect(tasks.rows).toMatchObject([
      { label: "Task GUID Count", value: "2" },
      { label: bracedTaskGuid, value: expect.stringContaining(projectedUpn) },
      { label: "Task 2 (GUID hidden)", value: "Registry match — entry 2" },
    ]);
    const [registry] = buildEnrollmentStatusGroup(mixed);
    expect(registry.rows[2].value).toContain("task-matched");
    expect(registry.rows[3].value).toContain("task-matched");
  });

  it("does not match a different GUID", () => {
    const other = buildAnalysisResult({
      ...result,
      derived: buildDerived({ mdmEnrolled: null, confirmedEnrollmentCount: 0 }),
      scheduledTaskEvidence: {
        enterpriseMgmtGuids: ["{99999999-8888-7777-6666-555555555555}"],
      },
    });
    const [enrollmentGroup] = buildEnrollmentStatusGroup(other);
    expect(
      enrollmentGroup.rows.find((row) => row.label === "Registry entry 1")?.value,
    ).not.toContain("task-matched");
    const [taskGroup] = buildEnterpriseMgmtTasksGroup(other);
    expect(taskGroup.rows[1]?.value).toBe("No matching enrollment registry entry");
  });
});

const KEY_ROW = "Distinct enrollment registry GUIDs";
const CONFIRMED_ROW = "Confirmed enrollments in this capture";
const MDM_GUID = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
const MDM_GUID_VARIANT = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}";
const GUID_B = "BBBBBBBB-2222-3333-4444-CCCCCCCCCCCC";

const keyed = (
  guid: string | null,
  enrollmentState: number | null,
  providerId: string | null = "MS DM Server",
): DsregcmdEnrollmentEntry => buildEnrollmentEntry({ guid, enrollmentState, providerId });

function enrollmentRows(result: DsregcmdAnalysisResult) {
  const [group] = buildEnrollmentStatusGroup(result);
  const row = (label: string) => group.rows.find((candidate) => candidate.label === label);
  return { group, keyRow: row(KEY_ROW), confirmedRow: row(CONFIRMED_ROW) };
}

describe("Confirmed enrollment Facts", () => {
  it.each([
    [null, "Not reported", "neutral"],
    [0, "0", "neutral"],
    [1, "1", "neutral"],
    [2, "2", "warn"],
  ] as const)("displays analyzer count %s and its associated tone", (count, label, tone) => {
    const { confirmedRow } = enrollmentRows(
      buildAnalysisResult({
        derived: buildDerived({ confirmedEnrollmentCount: count }),
        enrollmentEvidence: {
          enrollmentCount: 2,
          enrollments: [keyed(MDM_GUID, 1), keyed(GUID_B, 1)],
        },
        scheduledTaskEvidence: count === null
          ? null
          : { enterpriseMgmtGuids: [MDM_GUID_VARIANT, GUID_B].slice(0, count) },
      }),
    );
    expect(confirmedRow).toMatchObject({ value: label, tone });
  });
});

/// The registry-key row reads the parser's `enrollment-missing-on-joined`
/// diagnostic and never re-derives it: it warns exactly when the diagnostic is
/// raised.
describe("Enrollment Status rows", () => {
  const missingOnJoined = buildDiagnostic({
    id: "enrollment-missing-on-joined",
    severity: "Warning",
  });

  it("keeps registry keys informational when an observed task list is empty", () => {
    const enrollments = Array.from({ length: 33 }, (_, index) =>
      keyed("aaaaaaaa-1111-2222-3333-" + (index + 1).toString(16).padStart(12, "0"), 1, null),
    );
    const { keyRow, confirmedRow } = enrollmentRows(
      buildAnalysisResult({
        facts: buildFacts(),
        derived: buildDerived({ confirmedEnrollmentCount: 0 }),
        enrollmentEvidence: { enrollmentCount: enrollments.length, enrollments },
        scheduledTaskEvidence: { enterpriseMgmtGuids: [] },
      }),
    );
    expect(keyRow?.value).toBe("33");
    expect(confirmedRow?.value).toBe("0");
    expect(confirmedRow?.tone).toBe("neutral");
  });

  /** Analyses the parser produces, with registry evidence read. */
  function parserState(
    joined: boolean,
    state: "confirmed" | "unconfirmed" | "negative" | "case-a",
  ): DsregcmdAnalysisResult {
    const facts = buildFacts();
    facts.joinState.azureAdJoined = joined;
    facts.joinState.domainJoined = false;
    const enrollments =
      state === "confirmed"
        ? [keyed(MDM_GUID, 1)]
        : state === "unconfirmed"
          ? [keyed(MDM_GUID, 6)]
          : [];
    const mdmEnrolled =
      state === "confirmed" ? true : state === "negative" ? false : null;
    return buildAnalysisResult({
      facts,
      derived: buildDerived({
        joinType: joined ? "EntraIdJoined" : "NotJoined",
        mdmEnrolled,
        confirmedEnrollmentCount: state === "confirmed" ? 1 : state === "unconfirmed" ? null : 0,
      }),
      diagnostics: state === "negative" && joined ? [missingOnJoined] : [],
      enrollmentEvidence: { enrollmentCount: enrollments.length, enrollments },
      scheduledTaskEvidence:
        state === "confirmed" || state === "case-a"
          ? { enterpriseMgmtGuids: [MDM_GUID_VARIANT] }
          : state === "negative"
            ? { enterpriseMgmtGuids: [] }
            : null,
    });
  }

  it("uses observed empty tasks for a negative enrollment verdict", () => {
    const result = parserState(true, "negative");
    expect(result.scheduledTaskEvidence).toEqual({ enterpriseMgmtGuids: [] });
    expect(result.derived.confirmedEnrollmentCount).toBe(0);
  });

  const STATES = ["confirmed", "unconfirmed", "negative", "case-a"] as const;
  const CASES = [true, false].flatMap((joined) =>
    STATES.map((state) => ({ joined, state })),
  );

  it.each(CASES)(
    "joined=$joined $state: the key row warns exactly with the diagnostic",
    ({ joined, state }) => {
      const result = parserState(joined, state);
      const { keyRow } = enrollmentRows(result);
      const diagnosed = result.diagnostics.some(
        (item) => item.id === "enrollment-missing-on-joined",
      );
      expect(keyRow?.tone === "warn").toBe(diagnosed);
      expect(keyRow?.tone).toBe(
        joined && state === "negative" ? "warn" : "neutral",
      );
    },
  );

  /// Fixtures where the diagnostic and the raw fields disagree, which the
  /// parser never produces: the row follows the diagnostic, so rebuilding the
  /// predicate from `mdmEnrolled` and the join state fails here.
  it("follows the diagnostic, not the raw fields, when they disagree", () => {
    const rawNegativeWithoutDiagnostic = parserState(true, "negative");
    rawNegativeWithoutDiagnostic.diagnostics = [];
    expect(enrollmentRows(rawNegativeWithoutDiagnostic).keyRow?.tone).toBe("neutral");

    const diagnosticWithoutRawNegative = parserState(false, "case-a");
    diagnosticWithoutRawNegative.diagnostics = [missingOnJoined];
    expect(enrollmentRows(diagnosticWithoutRawNegative).keyRow?.tone).toBe("warn");
  });

  it("keeps the key row neutral for an empty registry beside a task GUID (case a)", () => {
    const { keyRow } = enrollmentRows(parserState(true, "case-a"));
    expect(keyRow?.value).toBe("0");
    expect(keyRow?.tone).toBe("neutral");
  });

  it("never marks a count row good", () => {
    const fixtures = CASES.map(({ joined, state }) => parserState(joined, state));
    for (const result of fixtures) {
      const { keyRow, confirmedRow } = enrollmentRows(result);
      expect(keyRow?.tone).not.toBe("good");
      expect(confirmedRow?.tone).not.toBe("good");
    }
  });

  it("shows one registry key and an unreported confirmation count without task evidence", () => {
    const { group, keyRow, confirmedRow } = enrollmentRows(
      buildAnalysisResult({
        facts: buildFacts(),
        enrollmentEvidence: {
          enrollmentCount: 1,
          enrollments: [buildEnrollmentEntry({ guid: MDM_GUID })],
        },
      }),
    );
    expect(keyRow?.value).toBe("1");
    expect(confirmedRow?.value).toBe("Not reported");
    expect(group.caption).not.toMatch(/MDM enrollment entries/);
  });

  it("renders no rows when the export was not read", () => {
    expect(buildEnrollmentStatusGroup(buildAnalysisResult({ facts: buildFacts() }))).toEqual([]);
  });
});
