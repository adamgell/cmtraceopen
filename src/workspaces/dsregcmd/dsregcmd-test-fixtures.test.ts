import { expect, it } from "vitest";
import { analysisResult, sourceContext } from "./dsregcmd-test-fixtures";

it("models collected WHfB policy as a machine policy export", () => {
  const { artifactPaths, ...policies } = analysisResult().policyEvidence;
  for (const [field, value] of Object.entries(policies)) {
    expect(value, field).toEqual({
      displayValue: field !== "pinRecoveryEnabled" && field !== "useCertificateForOnPremAuth",
      currentValue: null,
      providerValue: null,
      source: "windows_policy_machine",
      note: "Derived from the exported Windows machine policy hive.",
    });
  }
  expect(artifactPaths).toEqual([`${sourceContext().bundlePath}\\evidence\\registry\\hklm-policies.reg`]);
});

it.each([true, false])("matches native hybrid-join evidence with bundle details %s", (withBundleEvidence) => {
  const { derived, diagnostics } = analysisResult(withBundleEvidence);

  expect(derived).toMatchObject({
    joinType: "HybridEntraIdJoined",
    joinTypeLabel: "Hybrid Entra ID Joined",
  });
  expect(diagnostics).toEqual(expect.arrayContaining([
    expect.objectContaining({
      id: "onprem-domain-joined",
      severity: "Info",
      category: "configuration",
      evidence: ["DomainJoined: YES"],
    }),
    expect.objectContaining({
      id: "join-type-hybrid",
      severity: "Info",
      category: "configuration",
      evidence: ["JoinType: Hybrid Entra ID Joined"],
    }),
  ]));
});

it.each([true, false])("projects joined identities with bundle evidence %s", (withBundleEvidence) => {
  const { facts, diagnostics } = analysisResult(withBundleEvidence);
  expect.soft(facts.deviceDetails.deviceId).toMatch(/^\[device:[a-f0-9]{16}\]$/);
  expect.soft(facts.tenantDetails.tenantId).toMatch(/^\[tenant:[a-f0-9]{16}\]$/);
  expect(diagnostics.filter(({ id }) => id === "missing-deviceid" || id === "missing-tenant")).toEqual([]);
});

it("projects enrollment and SCP identities consistently", () => {
  const { facts, enrollmentEvidence, activeEvidence } = analysisResult();
  const scp = activeEvidence?.scpQuery;
  expect.soft(enrollmentEvidence?.enrollments[0]?.upn).toMatch(/^\[upn:[a-f0-9]{16}\]$/);
  expect.soft(scp?.tenantDomain).toMatch(/^\[tenant:[a-f0-9]{16}\]$/);
  expect.soft(scp?.azureadId).toBe(facts.tenantDetails.tenantId);
  expect(scp?.domainController).toBe(`dc01.${scp?.tenantDomain}`);
});

it("matches the live capture probes and redacted SCP keywords", () => {
  const { activeEvidence } = analysisResult();
  expect.soft(activeEvidence?.connectivityTests.map(({ endpoint }) => endpoint)).toEqual([
    "https://enterpriseregistration.windows.net",
    "https://login.microsoftonline.com",
    "https://device.login.microsoftonline.com",
    "https://autologon.microsoftazuread-sso.com",
  ]);
  const scp = activeEvidence?.scpQuery;
  expect(scp).toMatchObject({
    scpFound: true,
    error: null,
    keywords: expect.arrayContaining([
      `azureADName:${scp?.tenantDomain}`,
      `azureADId:${scp?.azureadId}`,
    ]),
  });
});

it("matches the live collector's normalized EnterpriseMgmt task GUID", () => {
  const { enrollmentEvidence, scheduledTaskEvidence } = analysisResult();
  const guid = enrollmentEvidence?.enrollments[0]?.guid;
  expect(scheduledTaskEvidence?.enterpriseMgmtGuids).toEqual([
    guid?.replace(/^\{|\}$/g, "").toLowerCase(),
  ]);
});

it("resolves live evidence to the staged command output", () => {
  const { bundlePath, evidenceFilePath, resolvedPath } = sourceContext();
  expect.soft(bundlePath).toMatch(
    /\\cmtraceopen-dsregcmd-capture-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
  );
  expect(evidenceFilePath).toBe(`${bundlePath}\\evidence\\command-output\\dsregcmd-status.txt`);
  expect(resolvedPath).toBe(evidenceFilePath);
});

it.each([true, false])("reports AAD event errors only with bundle evidence %s", (withBundleEvidence) => {
  const { eventLogAnalysis, diagnostics } = analysisResult(withBundleEvidence);
  const aadFinding = diagnostics.find((item) => item.id === "event-log-aad-errors");

  if (withBundleEvidence) {
    expect(eventLogAnalysis?.entries).toContainEqual(
      expect.objectContaining({
        channel: "AadOperational",
        severity: "Error",
        computer: expect.stringMatching(/^\[host:[a-f0-9]{16}\]$/),
      }),
    );
    expect(aadFinding).toMatchObject({
      severity: "Info",
      category: "authentication",
      evidence: ["AAD Operational error count: 1"],
    });
  } else {
    expect(eventLogAnalysis).toBeNull();
    expect(aadFinding).toBeUndefined();
  }
});
