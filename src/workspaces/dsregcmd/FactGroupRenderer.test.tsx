import { tokens } from "@fluentui/react-components";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { useState } from "react";
import { afterEach, expect, it } from "vitest";
import { getThemeById } from "../../lib/themes";
import { useUiStore } from "../../stores/ui-store";
import { analysisResult } from "./dsregcmd-test-fixtures";
import { buildDiagnosticsGroup, buildManagementGroup, buildSsoGroup } from "./fact-group-builders";
import { FactsSection } from "./FactGroupRenderer";
import type { DsregcmdDiagnosticInsight } from "./types";

afterEach(cleanup);

function Fixture({ diagnostics }: { diagnostics: DsregcmdDiagnosticInsight[] }) {
  const result = analysisResult();
  result.facts.managementDetails.mdmComplianceUrl = null;
  result.facts.managementDetails.mdmUrl = null;
  result.facts.ssoState.azureAdPrtUpdateTime = null;
  const [show, setShow] = useState(false);
  return (
    <FactsSection
      groups={[buildManagementGroup(result), buildSsoGroup(result, null)]}
      diagnostics={diagnostics}
      showNotReported={show}
      setShowNotReported={setShow}
    />
  );
}

it("keeps reported server text visible even when it matches the missing-value label", () => {
  const result = analysisResult();
  result.facts.registration.clientErrorCode = "0x801c0002";
  result.facts.registration.serverMessage = "Not reported";
  render(
    <FactsSection
      groups={[buildDiagnosticsGroup(result)]}
      diagnostics={[{ ...result.diagnostics[0], severity: "Error", evidence: ["Server Message: Not reported"] }]}
      showNotReported={false}
      setShowNotReported={() => {}}
    />,
  );
  const row = screen.getByText("Server Message").parentElement!;
  expect(within(row).getByText("Not reported")).toBeVisible();
  expect(within(row).getByText("Not reported")).not.toHaveAccessibleDescription();
});

function missingValue(label: string) {
  return within(screen.getByText(label).parentElement!).getByText("Not reported");
}

it.each([
  ["Warning", "MdmComplianceUrl", true],
  ["Error", "MdmComplianceUrl", true],
  ["Info", "MdmComplianceUrl", false],
  ["Warning", "MdmComplianceUrlExtra", false],
  ["Error", "Detail: MdmComplianceUrl", false],
] as const)("matches %s evidence for %s only by exact key", (severity, key, cited) => {
  const issue = { ...analysisResult().diagnostics[0], severity, evidence: [` ${key} : (missing)`] };
  render(<Fixture diagnostics={[issue]} />);
  expect(screen.queryByText("Compliance URL")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Show not reported fields" }));
  const value = missingValue("Compliance URL");
  const warning = getThemeById(useUiStore.getState().themeId).severityPalette.warning;
  if (cited) {
    expect(value).toHaveStyle({ color: warning.text, backgroundColor: warning.background });
    expect(value).toHaveAccessibleDescription(new RegExp(severity, "i"));
  } else {
    expect(value.style.color).toBe(tokens.colorNeutralForeground3);
    expect(value).not.toHaveAccessibleDescription();
  }
  expect(missingValue("MDM URL").style.color).toBe(tokens.colorNeutralForeground3);
  expect(missingValue("PRT Update Time").style.color).toBe(tokens.colorNeutralForeground3);
  fireEvent.click(screen.getByRole("button", { name: "Hide not reported fields" }));
  expect(screen.queryByText("Compliance URL")).toBeNull();
});

it("prefers Error across repeated references and clears stale citations on a new result", () => {
  const issue = { ...analysisResult().diagnostics[0], evidence: ["AzureAdPrtUpdateTime: (missing)"] };
  const { rerender } = render(<Fixture diagnostics={[
    { ...issue, severity: "Error" }, { ...issue, severity: "Warning" },
  ]} />);
  fireEvent.click(screen.getByRole("button", { name: "Show not reported fields" }));
  expect(missingValue("PRT Update Time")).toHaveAccessibleDescription(/error/i);
  rerender(<Fixture diagnostics={[]} />);
  expect(missingValue("PRT Update Time")).not.toHaveAccessibleDescription();
});
