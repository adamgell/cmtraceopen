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
