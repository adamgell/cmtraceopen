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
