import { tokens } from "@fluentui/react-components";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { useState } from "react";
import { afterEach, assert, expect, it } from "vitest";
import { contrastRatio, readableOn } from "../../lib/color-contrast";
import { getAllThemes, getThemeById } from "../../lib/themes";
import { useUiStore } from "../../stores/ui-store";
import { analysisResult } from "./dsregcmd-test-fixtures";
import { buildDiagnosticsGroup, buildManagementGroup, buildSsoGroup } from "./fact-group-builders";
import { FactsSection } from "./FactGroupRenderer";
import type { DsregcmdDiagnosticInsight } from "./types";

afterEach(cleanup);

function getFactRow(label: string) {
  const row = screen.getByText(label).parentElement;
  assert.isNotNull(row, `Expected a Facts row for ${label}`);
  return row;
}

function Fixture({ diagnostics }: { diagnostics: DsregcmdDiagnosticInsight[] }) {
  const result = analysisResult();
  result.facts.managementDetails.mdmComplianceUrl = null;
  result.facts.managementDetails.mdmUrl = null;
  result.facts.ssoState.azureAdPrtUpdateTime = null;
  const [show, setShow] = useState(false);
  return (
    <FactsSection
      groups={[buildManagementGroup(result), buildSsoGroup(result)]}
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
  const row = getFactRow("Server Message");
  expect(within(row).getByText("Not reported")).toBeVisible();
  expect(within(row).getByText("Not reported")).not.toHaveAccessibleDescription();
});

it.each([
  ["Distinct enrollment registry GUIDs", "0", "warn", "Warn"],
  ["Confirmed enrollments in this capture", "0", "neutral", null],
  ["Azure AD Joined", "Yes", "good", "Pass"],
  ["Azure AD PRT", "No", "bad", "Bad"],
] as const)("shows the reported %s tone without relying on color", (label, value, tone, cue) => {
  render(
    <FactsSection
      groups={[{ id: "facts", title: "Reported values", caption: "", rows: [{ label, value, tone }] }]}
      diagnostics={[]}
      showNotReported={false}
      setShowNotReported={() => {}}
    />,
  );
  const row = within(getFactRow(label));
  expect(row.getByText(value)).toBeVisible();
  if (cue) {
    expect(row.getByRole("img", { name: cue })).toBeVisible();
  } else {
    expect(row.queryByRole("img")).toBeNull();
  }
});

it("keeps the Facts heading at 16px and the caption one pixel below the log font size", () => {
  render(<Fixture diagnostics={[]} />);
  expect(screen.getByRole("heading", { level: 2, name: "Facts" })).toHaveStyle({ fontSize: "16px" });
  expect(screen.getByText("raw dsregcmd values, grouped · reference only")).toHaveStyle({
    fontSize: `${useUiStore.getState().logListFontSize - 1}px`,
  });
});

function missingValue(label: string) {
  return within(getFactRow(label)).getByText("Not reported");
}

it.each(getAllThemes())("keeps uncited missing values readable in $id", ({ id, fluentTheme }) => {
  const previousTheme = useUiStore.getState().themeId;
  try {
    useUiStore.setState({ themeId: id });
    render(<Fixture diagnostics={[]} />);
    fireEvent.click(screen.getByRole("button", { name: "Show not reported fields" }));
    const value = missingValue("MDM URL");
    const card = fluentTheme.colorNeutralCardBackground;
    const fill = card === "transparent" ? fluentTheme.colorNeutralBackground1 : card;
    const preferred = fluentTheme.colorNeutralForeground3;
    const foreground = readableOn(fill, preferred, 4.5);
    expect(contrastRatio(foreground, fill)).toBeGreaterThanOrEqual(4.5);
    if (foreground === preferred) {
      expect(value.style.color).toBe(tokens.colorNeutralForeground3);
    } else {
      expect(value).toHaveStyle({ color: foreground });
    }
    expect(value).not.toHaveAccessibleDescription();
  } finally {
    cleanup();
    useUiStore.setState({ themeId: previousTheme });
  }
});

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
