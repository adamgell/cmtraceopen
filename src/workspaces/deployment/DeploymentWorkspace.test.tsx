import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { loadPathAsLogSource } from "../../lib/log-source";
import { useLogStore } from "../../stores/log-store";
import { useUiStore } from "../../stores/ui-store";
import { DeploymentWorkspace } from "./DeploymentWorkspace";
import {
  useDeploymentStore,
  type DeploymentAnalysisResult,
  type DeploymentLogFile,
} from "./deployment-store";


vi.mock("../../lib/log-source", () => ({
  loadPathAsLogSource: vi.fn().mockResolvedValue(null),
}));
function file(overrides: Partial<DeploymentLogFile> = {}): DeploymentLogFile {
  return {
    path: "C:\\Windows\\Logs\\Software\\app.log",
    fileName: "app.log",
    format: "psadt-cmtrace",
    outcome: "success",
    exitCode: 0,
    errorSummary: null,
    errorLines: [],
    appName: "Contoso App",
    appVersion: "1.2.0",
    deployType: "Install",
    startTime: "2026-01-15T12:00:00",
    endTime: "2026-01-15T12:01:00",
    ...overrides,
  };
}

function readyResult(): DeploymentAnalysisResult {
  return {
    limitations: [],
    folderPath: "C:\\Windows\\Logs\\Software",
    files: [
      file({
        path: "C:\\Windows\\Logs\\Software\\fail.log",
        fileName: "fail.log",
        format: "psadt-cmtrace",
        outcome: "failure",
        exitCode: 1603,
        appName: "Broken App",
        errorSummary: "Installation failed with 1603",
        errorLines: [
          { lineNumber: 42, message: "CustomAction failed", severity: "Error" },
        ],
      }),
      file({
        path: "C:\\Windows\\Logs\\Software\\ok.msi.log",
        fileName: "ok.msi.log",
        format: "msi-verbose",
        outcome: "success",
        appName: "Good MSI",
      }),
      file({
        path: "C:\\Windows\\Logs\\Software\\later.log",
        fileName: "later.log",
        format: "burn",
        outcome: "deferred",
        appName: "Deferred Burn",
        exitCode: 1618,
      }),
      file({
        path: "C:\\Windows\\Logs\\Software\\mystery.log",
        fileName: "mystery.log",
        format: "unknown",
        outcome: "unknown",
        appName: null,
      }),
    ],
    totalFiles: 4,
    succeeded: 1,
    failed: 1,
    deferred: 1,
    unknown: 1,
  };
}

function seedReady() {
  useDeploymentStore.setState({
    phase: "ready",
    result: readyResult(),
    errorMessage: null,
    expandedErrorIndex: null,
  });
}

function seedReadyWith(overrides: Partial<DeploymentAnalysisResult>) {
  useDeploymentStore.setState({
    phase: "ready",
    result: { ...readyResult(), ...overrides },
    errorMessage: null,
    expandedErrorIndex: null,
  });
}

afterEach(() => {
  cleanup();
  useDeploymentStore.getState().reset();
  useLogStore.getState().setPendingScrollTarget(null);
  useUiStore
    .getState()
    .setActiveView(useUiStore.getInitialState().activeView);
});

beforeEach(() => {
  useDeploymentStore.getState().reset();
  vi.mocked(loadPathAsLogSource).mockReset().mockResolvedValue(null);
});

describe("DeploymentWorkspace fixtures", () => {
  it("DEP-006 does not report an empty folder when a bound is why it is empty", () => {
    useDeploymentStore.setState({
      phase: "empty",
      result: {
        ...readyResult(),
        files: [],
        totalFiles: 0,
        succeeded: 0,
        failed: 0,
        deferred: 0,
        unknown: 0,
        limitations: ["Symlinked directory was not scanned: C:\\Logs\\link"],
      },
      errorMessage: null,
      expandedErrorIndex: null,
    });
    render(<DeploymentWorkspace />);

    // "No logs found" would be false: logs exist, the walk did not reach them.
    expect(
      screen.getByText(
        "No deployment logs were found in the paths that were scanned.",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText("No deployment logs found in this folder.")).toBeNull();
    expect(
      screen.getByText("Symlinked directory was not scanned: C:\\Logs\\link"),
    ).toBeInTheDocument();
  });

  it("DEP-007 still reports a genuinely empty folder as empty", () => {
    useDeploymentStore.setState({
      phase: "empty",
      result: {
        ...readyResult(),
        files: [],
        totalFiles: 0,
        succeeded: 0,
        failed: 0,
        deferred: 0,
        unknown: 0,
        limitations: [],
      },
      errorMessage: null,
      expandedErrorIndex: null,
    });
    render(<DeploymentWorkspace />);

    expect(screen.getByText("No deployment logs found in this folder.")).toBeInTheDocument();
    expect(screen.queryByText("Scan incomplete")).toBeNull();
  });

  it("DEP-004 states the scan was bounded when the backend reports a limit", () => {
    seedReadyWith({
      limitations: ["Directory depth budget of 32 was exhausted."],
    });
    render(<DeploymentWorkspace />);

    // The existing fixture includes an unknown result; discovery does not
    // establish that every file was successfully read.
    expect(screen.getByText(
      "These counts cover logs discovered in the scanned paths, not every log in the folder.",
    )).toBeInTheDocument();
    expect(screen.getByText("Scan incomplete")).toBeInTheDocument();
    expect(
      screen.getByText("Directory depth budget of 32 was exhausted."),
    ).toBeInTheDocument();
  });

  it("DEP-005 does not claim a gap when the scan covered the folder", () => {
    seedReady();
    render(<DeploymentWorkspace />);

    // A banner that always shows would stop meaning anything.
    expect(screen.queryByText("Scan incomplete")).toBeNull();
  });

  it("DEP-001 shows folder analysis inventory and outcome counts", () => {
    seedReady();
    render(<DeploymentWorkspace />);

    expect(screen.getByText("Software Deployment Analysis")).toBeInTheDocument();
    expect(screen.getByText("C:\\Windows\\Logs\\Software")).toBeInTheDocument();
    expect(screen.getByText("1 PSADT")).toBeInTheDocument();
    expect(screen.getByText("1 MSI verbose")).toBeInTheDocument();
    expect(screen.getByText("1 WiX/Burn")).toBeInTheDocument();
    expect(screen.getByText("1 Other")).toBeInTheDocument();
    expect(screen.getByText("4 total")).toBeInTheDocument();
    expect(screen.getByText("1 failed")).toBeInTheDocument();
    expect(screen.getByText("1 succeeded")).toBeInTheDocument();
    expect(screen.getByText("1 deferred")).toBeInTheDocument();
    expect(screen.getByText("1 unknown")).toBeInTheDocument();
  });

  it("DEP-002 shows failed cards and succeeded/deferred/unclassified tables", () => {
    seedReady();
    render(<DeploymentWorkspace />);

    expect(screen.getByText("Failed Deployments")).toBeInTheDocument();
    expect(screen.getByText("Broken App")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Open in Log Viewer" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "1 error" })).toBeInTheDocument();
    expect(screen.getByText("Installation failed with 1603")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "1 error" }));
    expect(screen.getByText(/L42/)).toBeInTheDocument();
    expect(screen.getByText("CustomAction failed")).toBeInTheDocument();

    expect(screen.getByText("Succeeded / Deferred")).toBeInTheDocument();
    expect(screen.getByText("Good MSI")).toBeInTheDocument();
    expect(screen.getByText("Deferred Burn")).toBeInTheDocument();
    expect(screen.getByText("Other / Unclassified (1)")).toBeInTheDocument();
    expect(screen.getAllByText("Application").length).toBeGreaterThan(0);
  });
  it("DEP-003 opens the failing file at its first error line", async () => {
    seedReady();
    const filePath = "C:\\Windows\\Logs\\Software\\fail.log";
    const loadedPath = "C:\\Windows\\Logs\\Software\\Fail.log";
    vi.mocked(loadPathAsLogSource).mockImplementationOnce(async () => {
      useLogStore.setState({ openFilePath: loadedPath });
      return { source: { kind: "file", path: filePath }, entries: [], selectedFilePath: loadedPath, parseResult: null };
    });
    render(<DeploymentWorkspace />);

    fireEvent.click(screen.getByRole("button", { name: "Open in Log Viewer" }));

    expect(useUiStore.getState().activeView).toBe("log");
    expect(loadPathAsLogSource).toHaveBeenCalledWith(filePath);
    await waitFor(() => expect(useLogStore.getState().pendingScrollTarget).toMatchObject({
      filePath: loadedPath,
      lineNumber: 42,
    }));
  });

  it("does not leave a line request when the deployment file load is superseded", async () => {
    seedReady();
    render(<DeploymentWorkspace />);

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Open in Log Viewer" }));
    });

    expect(loadPathAsLogSource).toHaveBeenCalledOnce();
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
  });
});
