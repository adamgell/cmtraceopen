import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { MacosDiagWorkspace } from "./MacosDiagWorkspace";
import { useMacosDiagStore } from "./macos-diag-store";
import { openLogSourceFile, stopTail } from "../../lib/commands";
import { useLogStore } from "../../stores/log-store";
import type {
  MacosDefenderResult,
  MacosDiagEnvironment,
  MacosIntuneLogScanResult,
  MacosPackagesResult,
  MacosProfilesResult,
  MacosUnifiedLogResult,
} from "./types";
import { createTestVirtualizer } from "../../test-utils/virtualizer";

vi.mock("../../lib/commands", () => ({
  macosScanEnvironment: vi.fn(),
  macosScanIntuneLogs: vi.fn(),
  macosListProfiles: vi.fn(),
  macosInspectDefender: vi.fn(),
  macosListPackages: vi.fn(),
  macosGetPackageInfo: vi.fn(),
  macosGetPackageFiles: vi.fn(),
  macosQueryUnifiedLog: vi.fn(),
  openLogSourceFile: vi.fn(),
  stopTail: vi.fn(),
}));

vi.mock("@tanstack/react-virtual", () => ({
  useVirtualizer: (options: Parameters<typeof createTestVirtualizer>[0]) =>
    createTestVirtualizer(options),
}));

function environment(
  fullDiskAccess: MacosDiagEnvironment["fullDiskAccess"] = "granted",
): MacosDiagEnvironment {
  return {
    macosVersion: "15.3",
    macosBuild: "24D70",
    fullDiskAccess,
    tools: {
      profiles: true,
      mdatp: true,
      pkgutil: true,
      logCommand: true,
    },
    directories: {
      intuneSystemLogs: true,
      intuneUserLogs: true,
      companyPortalLogs: true,
      intuneScriptsLogs: true,
      defenderLogs: true,
      defenderDiag: true,
    },
    summary: "macOS diagnostics ready",
  };
}

function intuneLogs(): MacosIntuneLogScanResult {
  return {
    files: [
      {
        path: "/Library/Logs/Microsoft/Intune/IntuneMDMDaemon.log",
        fileName: "IntuneMDMDaemon.log",
        sizeBytes: 2048,
        modifiedUnixMs: Date.parse("2026-01-15T12:00:00.000Z"),
        sourceDirectory: "/Library/Logs/Microsoft/Intune",
      },
    ],
    scannedDirectories: ["/Library/Logs/Microsoft/Intune"],
    totalSizeBytes: 2048,
  };
}

function profiles(): MacosProfilesResult {
  return {
    profiles: [
      {
        profileIdentifier: "com.contoso.mdm",
        profileDisplayName: "Contoso MDM",
        profileOrganization: "Contoso",
        profileType: "Configuration",
        profileUuid: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        installDate: null,
        payloads: [],
        isManaged: true,
        verificationState: null,
        description: null,
        source: null,
        removalDisallowed: null,
      },
    ],
    enrollmentStatus: {
      enrolled: true,
      mdmServer: "https://manage.microsoft.com",
      enrollmentType: "Device",
      rawOutput: "",
    },
    rawOutput: "",
  };
}

function defender(): MacosDefenderResult {
  return {
    health: {
      healthy: true,
      healthIssues: [],
      realTimeProtectionEnabled: true,
      definitionsStatus: "Up to date",
      engineVersion: "1.1",
      appVersion: "101.25012.0",
      rawOutput: "",
    },
    logFiles: [],
    diagFiles: [],
  };
}

function packages(): MacosPackagesResult {
  return {
    packages: [
      {
        packageId: "com.microsoft.wdav",
        version: "101.25012.0",
        volume: "/",
        location: null,
        installTime: "1700000000",
      },
    ],
    totalCount: 1,
    microsoftCount: 1,
  };
}

function unifiedLog(): MacosUnifiedLogResult {
  return {
    entries: [
      {
        timestamp: "2026-01-15T12:00:00.000Z",
        process: "mdmclient",
        subsystem: "com.apple.ManagedClient",
        category: "mdm",
        level: "info",
        message: "MDM check-in completed",
        pid: 100,
        tid: 1,
      },
    ],
    totalMatched: 1,
    capped: false,
    resultCap: 5000,
    predicateUsed: "process == \"mdmclient\"",
    timeRange: null,
  };
}

function seedReadyEnvironment() {
  useMacosDiagStore.setState({
    environment: environment("granted"),
    environmentPhase: "ready",
    environmentError: null,
    intuneLogScan: intuneLogs(),
    intuneLogScanLoading: false,
    profilesResult: profiles(),
    profilesLoading: false,
    defenderResult: defender(),
    defenderLoading: false,
    packagesResult: packages(),
    packagesLoading: false,
    unifiedLogResult: unifiedLog(),
    unifiedLogLoading: false,
    activeTab: "intune-logs",
  });
}

it.each(["Intune Logs", "Defender"])("opens a %s file as the owned viewer source", async (tab) => {
  seedReadyEnvironment();
  const file = intuneLogs().files[0];
  if (tab === "Defender") {
    useMacosDiagStore.setState({ defenderResult: { ...defender(), logFiles: [file] } });
  }
  const previousPath = "/logs/retired.log";
  useLogStore.setState({ openFilePath: previousPath, sourceOpenMode: "single-file" });
  const previousEpoch = 1;
  useLogStore.getState().beginOrdinaryWatches(new Map([[previousPath, previousEpoch]]));
  vi.mocked(stopTail).mockResolvedValue(undefined);
  vi.mocked(openLogSourceFile).mockResolvedValue({
    filePath: file.path,
    formatDetected: "Plain",
    parserSelection: {
      parser: "plain",
      implementation: "plainText",
      provenance: "fallback",
      parseQuality: "textFallback",
      recordFraming: "physicalLine",
      dateOrder: null,
    },
    entries: [],
    totalLines: 0,
    parseErrors: 0,
    fileSize: 0,
    byteOffset: 0,
    modifiedUnixMs: null,
  });
  try {
    render(<MacosDiagWorkspace />);
    if (tab === "Defender") fireEvent.click(screen.getByRole("tab", { name: /Defender/ }));
    fireEvent.click(screen.getByRole("button", { name: /^Open( in log viewer)?$/ }));

    await waitFor(() => expect(useLogStore.getState().openFilePath).toBe(file.path));
    expect(useLogStore.getState().ordinaryWatchEpochs.has(previousPath)).toBe(false);
  } finally {
    useLogStore.getState().clear();
  }
});

it.each(["Intune Logs", "Defender"])("retains the current viewer when opening from %s fails", async (tab) => {
  seedReadyEnvironment();
  const file = intuneLogs().files[0];
  if (tab === "Defender") {
    useMacosDiagStore.setState({ defenderResult: { ...defender(), logFiles: [file] } });
  }
  const previousPath = "/logs/current.log";
  const activeSource = { kind: "file", path: previousPath } as const;
  const sourceStatus = { kind: "loaded", message: "Current log is open" } as const;
  useLogStore.setState({
    activeSource, openFilePath: previousPath, sourceOpenMode: "single-file", sourceStatus,
  });
  useLogStore.getState().beginOrdinaryWatches(new Map([[previousPath, 1]]));
  vi.mocked(stopTail).mockClear().mockResolvedValue(undefined);
  const openError = new Error("The diagnostics log disappeared");
  vi.mocked(openLogSourceFile).mockRejectedValueOnce(openError);
  const logError = vi.spyOn(console, "error").mockImplementation(() => {});
  try {
    render(<MacosDiagWorkspace />);
    if (tab === "Defender") fireEvent.click(screen.getByRole("tab", { name: /Defender/ }));
    fireEvent.click(screen.getByRole("button", { name: /^Open( in log viewer)?$/ }));

    await waitFor(() => expect(logError).toHaveBeenCalledWith(expect.stringMatching(/\[macos-diag\]/), openError));
    expect(useLogStore.getState()).toMatchObject({ activeSource, openFilePath: previousPath, sourceStatus });
    expect(useLogStore.getState().ordinaryWatchEpochs.get(previousPath)).toBe(1);
    expect(stopTail).not.toHaveBeenCalled();
  } finally {
    logError.mockRestore();
    useLogStore.getState().clear();
  }
});

afterEach(() => {
  cleanup();
  useMacosDiagStore.getState().clear();
});

beforeEach(() => {
  useMacosDiagStore.getState().clear();
});

describe("MacosDiagWorkspace fixtures", () => {
  it("MACDIAG-001 shows the FDA gate when Full Disk Access is not granted", () => {
    useMacosDiagStore.setState({
      environment: environment("notGranted"),
      environmentPhase: "ready",
      environmentError: null,
    });
    render(<MacosDiagWorkspace />);

    expect(screen.getByText("Full Disk Access Required")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Re-check FDA status" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Open System Settings..." }),
    ).toBeInTheDocument();
  });

  it("MACDIAG-001 shows the ready banner with version, FDA pill, tools, and Refresh all", () => {
    seedReadyEnvironment();
    render(<MacosDiagWorkspace />);

    expect(screen.getByText("macOS Diagnostics")).toBeInTheDocument();
    expect(screen.getByText("macOS 15.3 (24D70)")).toBeInTheDocument();
    expect(screen.getByText("Full Disk Access")).toBeInTheDocument();
    expect(screen.getByText("profiles")).toBeInTheDocument();
    expect(screen.getByText("mdatp")).toBeInTheDocument();
    expect(screen.getByText("pkgutil")).toBeInTheDocument();
    expect(screen.getByText("log")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Refresh all" })).toBeInTheDocument();
  });

  it("MACDIAG-002 shows Intune, Profiles, Defender, Packages, and Unified Log tabs", () => {
    seedReadyEnvironment();
    render(<MacosDiagWorkspace />);

    expect(screen.getByRole("tab", { name: /Intune Logs/ })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /Profiles & MDM/ })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /Defender/ })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /Packages/ })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /Unified Log/ })).toBeInTheDocument();

    expect(screen.getByText("Discovered Log Files")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Open in log viewer" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: /Profiles & MDM/ }));
    expect(screen.getByText(/Installed Configuration Profiles/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy all" })).toBeInTheDocument();
    expect(screen.getByText(/Enrolled via Device/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: /Defender/ }));
    expect(screen.getByText("Defender Health: OK")).toBeInTheDocument();
    expect(screen.getByText("Real-time Protection")).toBeInTheDocument();
    expect(screen.getByText("Definitions")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: /Packages/ }));
    expect(screen.getByText("Microsoft Packages")).toBeInTheDocument();
    expect(screen.getAllByText("com.microsoft.wdav").length).toBeGreaterThan(0);

    fireEvent.click(screen.getByRole("tab", { name: /Unified Log/ }));
    expect(screen.getByText("Hide NSURLSession noise")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Run Query" })).toBeInTheDocument();
    expect(screen.getByText("MDM Client (mdmclient)")).toBeInTheDocument();
  });
});
