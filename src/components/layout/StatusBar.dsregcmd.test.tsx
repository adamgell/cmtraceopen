import { tokens } from "@fluentui/react-components";
import { act, cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useUiStore } from "../../stores/ui-store";
import { useDsregcmdStore } from "../../workspaces/dsregcmd/dsregcmd-store";
import {
  buildAnalysisResult,
  buildDerived,
  buildDiagnostic,
} from "../../workspaces/dsregcmd/dsregcmd-test-builders";
import { analysisResult, sourceContext } from "../../workspaces/dsregcmd/dsregcmd-test-fixtures";
import { StatusBar } from "./StatusBar";

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));

const left = () => screen.getByTestId("status-bar-left");
const right = () => screen.getByTestId("status-bar-right");

describe("dsregcmd global status bar", () => {
  beforeEach(() => {
    useUiStore.setState({ activeView: "dsregcmd", activeWorkspace: "dsregcmd" });
  });

  afterEach(() => {
    cleanup();
    useDsregcmdStore.setState(useDsregcmdStore.getInitialState(), true);
    useUiStore.setState(useUiStore.getInitialState(), true);
  });

  it.each([
    ["capture", "Live capture", "Enrolled (registry)"],
    ["file", "dsregcmd.txt", "URLs present"],
  ] as const)("shows the source, join and MDM chip label for %s", (kind, label, mdm) => {
    useDsregcmdStore.getState().setResults("", analysisResult(kind === "capture"), sourceContext(kind));
    render(<StatusBar />);
    const expected = `dsregcmd · ${label} · Hybrid Entra ID Joined · MDM ${mdm}`;
    expect(left().textContent).toBe(expected);
    expect(left()).toHaveAttribute("title", expected);
  });

  it("requires the missing-enrollment diagnostic for a registry negative", () => {
    const result = buildAnalysisResult({
      derived: buildDerived({
        joinType: "HybridEntraIdJoined",
        joinTypeLabel: "Hybrid Entra ID Joined",
      }),
    });
    const { setResults } = useDsregcmdStore.getState();
    setResults("", result, sourceContext("file"));
    render(<StatusBar />);
    expect(left().textContent).toBe("dsregcmd · dsregcmd.txt · Hybrid Entra ID Joined · MDM No URLs");

    const missing = buildDiagnostic({ id: "enrollment-missing-on-joined", severity: "Warning" });
    act(() => setResults("", {
      ...result,
      derived: { ...result.derived, mdmEnrolled: false },
      diagnostics: [missing],
    }, sourceContext()));
    expect(left().textContent).toBe("dsregcmd · Live capture · Hybrid Entra ID Joined · MDM No enrollment (registry)");
  });

  it("shows only numeric error, warning and info totals, including zero", () => {
    const result = analysisResult();
    result.diagnostics.push(buildDiagnostic({ id: "second-warning", severity: "Warning" }));
    useDsregcmdStore.getState().setResults("", result, sourceContext());
    render(<StatusBar />);
    const expected = "0 errors | 2 warnings | 3 info";
    expect(right().textContent).toBe(expected);
    expect(right()).toHaveAttribute("title", expected);
    for (const count of ["0", "2", "3"]) {
      const number = within(right()).getByText(count);
      expect(number.style.fontFamily).toBe(tokens.fontFamilyNumeric);
      expect(number.style.fontVariantNumeric).toBe("tabular-nums");
    }
  });

  it("keeps the idle prompt, progress detail and failure message", () => {
    const { beginAnalysis, failAnalysis } = useDsregcmdStore.getState();
    render(<StatusBar />);
    expect(left().textContent).toBe("dsregcmd • No analysis");
    expect(right().textContent).toBe("Choose a dsregcmd source to analyze.");

    act(() => beginAnalysis({ kind: "capture" }, "Reading evidence"));
    expect(left().textContent).toBe("dsregcmd • Analyzing • Source Live capture");
    expect(right().textContent).toBe("Reading evidence");
    expect(screen.getByRole("img", { name: "In progress" })).toBeInTheDocument();

    act(() => failAnalysis("Access denied"));
    expect(left().textContent).toBe("dsregcmd • No analysis • Source Live capture");
    expect(right().textContent).toBe("dsregcmd analysis failed. | Access denied");
    expect(screen.getByRole("img", { name: "Error" })).toBeInTheDocument();
  });
});
