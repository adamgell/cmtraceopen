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
