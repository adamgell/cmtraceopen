import { beforeEach, describe, expect, it, vi } from "vitest";
import { invoke } from "@tauri-apps/api/core";
import {
  allocateTailWatchEpoch, startTail, stopTail, pauseTail, resumeTail,
  captureSccmDiagnostics,
  authorizeSccmAdvancedCapture,
  cancelSccmAdvancedCapture,
  captureSccmAdvancedDiagnostics,
  analyzeDsregcmd,
  analyzeIntuneLogs,
  discoverSccmEnvironment,
  exportDsregcmdShareableBundle,
  getSafeErrorMessage,
  graphGetAuthStatus,
  graphAuthenticate,
  graphCancelAuthentication,
  graphReserveInteractiveOperation,
  graphRequestMissingPermissions,
  graphSignOut,
  appendEventLogAnalysisChunk,
  appendEventLogExportChunk,
  clearEventLogChannel,
  exportEventLogSubset,
  isEventLogTailBatch,
  isInvalidEventLogTailResponse,
  startEventLogTail,
  stopEventLogTail,
  closeEventLogExportSession,
  createEventLogExportSession,
  openLogFile,
  parseEventLogManifest,
  expandEventLogSources,
  buildTimeline,
  listLogFolder,
  parseFilesBatch,
  revealInFileManager,
  inspectEvidenceArtifact,
  getFileAssociationPromptStatus,
  openWindowsDefaultApps,
  registerLogFileHandler,
  diagnoseEventLogAnalysisSession,
  renderEventLogAnalysisReport,
  writeEventLogMarkdownReport,
  EVENT_LOG_DIAGNOSIS_COVERAGE_FIELD_BYTE_LIMIT,
  createEventLogAnalysisSession,
  queryEventLogAnalysisTimeline,
  queryEventLogAnalysisTimelineOrigins,
  queryEventLogAnalysisTimelineWindow,
  InvalidCommandResponseError,
  queryEventLogAnalysisGapSources,
  queryEventLogAnalysisEdges,
  finalizeEventLogExportSession,
} from "./commands";
import type {
  EvtxCoverageGap,
  EvtxRecord,
} from "../workspaces/event-log/types";
import { analysisResult } from "../workspaces/dsregcmd/dsregcmd-test-fixtures";
import type { LogEntry } from "../types/log";

import { readAccessDenied } from "./source-error";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
}));

async function captureRejection<T>(promise: Promise<T>): Promise<unknown> {
  return promise.then(
    () => {
      throw new Error("Expected command to reject.");
    },
    (error: unknown) => error,
  );
}

function expectFreshCommandFallback(
  error: unknown,
  rejectedValue: unknown,
  message: string,
): void {
  expect(error).toBeInstanceOf(Error);
  expect(Object.is(error, rejectedValue)).toBe(false);
  expect((error as Error).message).toBe(message);
  expect(Object.prototype.hasOwnProperty.call(error, "body")).toBe(false);
  expect(Object.prototype.hasOwnProperty.call(error, "token")).toBe(false);
  expect(Object.getOwnPropertySymbols(error as object)).toEqual([]);
}

function makeHostileErrorProxy(secretPrefix: string): {
  rejection: object;
  getPrototypeOfReads: () => number;
} {
  const secretSymbol = Symbol(`${secretPrefix}-symbol`);
  const target = new Error(`${secretPrefix}-message-secret`);
  Object.defineProperties(target, {
    body: {
      enumerable: true,
      value: `${secretPrefix}-body-secret`,
    },
    token: {
      enumerable: true,
      value: `${secretPrefix}-token-secret`,
    },
    [secretSymbol]: {
      enumerable: true,
      value: `${secretPrefix}-symbol-secret`,
    },
  });

  let prototypeReads = 0;
  return {
    rejection: new Proxy(target, {
      getPrototypeOf() {
        prototypeReads += 1;
        throw new Error(`${secretPrefix}-prototype-trap-secret`);
      },
    }),
    getPrototypeOfReads: () => prototypeReads,
  };
}

beforeEach(() => {
  vi.mocked(invoke).mockReset();
});

describe("DsRegCmd shareable export IPC response validation", () => {
  const expected = {
    rawInput: "AzureAdJoined : YES\r\n",
    evidenceFilePath: "C:/capture/dsregcmd-status.txt",
    result: analysisResult(),
  };
  const exportBundle = () => exportDsregcmdShareableBundle("C:/capture", "C:/exports", expected);

  it("sends the analyzed source and result to the native exporter", async () => {
    vi.mocked(invoke).mockResolvedValueOnce({ bundlePath: "C:/exports/shareable", artifactCount: 1 });
    await exportBundle();
    const [command, payload] = vi.mocked(invoke).mock.calls[0];
    expect(command).toBe("export_dsregcmd_shareable_bundle");
    const args = payload as { bundlePath: string; destinationRoot: string; expected?: typeof expected };
    expect(args.bundlePath).toBe("C:/capture");
    expect(args.destinationRoot).toBe("C:/exports");
    expect(args.expected?.rawInput === expected.rawInput).toBe(true);
    expect(args.expected?.evidenceFilePath === expected.evidenceFilePath).toBe(true);
    expect(args.expected?.result === expected.result).toBe(true);
  });

  it.each([
    { bundlePath: "" },
    { bundlePath: "  \t " },
    { artifactCount: 0 },
    { artifactCount: -1 },
    { artifactCount: 1.5 },
    { artifactCount: Number.MAX_SAFE_INTEGER + 1 },
  ])("rejects an invalid shareable bundle reply %j", async (invalid) => {
    vi.mocked(invoke).mockResolvedValueOnce({ bundlePath: "C:/exports/shareable", artifactCount: 1, ...invalid });
    await expect(exportBundle()).rejects.toThrow(
      "Command 'export_dsregcmd_shareable_bundle' returned an invalid response.",
    );
  });

  it("accepts a finite artifact count and rejects nonfinite counts", async () => {
    const result = { bundlePath: "C:/exports/shareable", artifactCount: 1 };
    vi.mocked(invoke).mockResolvedValueOnce(result);
    await expect(exportBundle()).resolves.toEqual(result);

    for (const artifactCount of [NaN, Infinity]) {
      vi.mocked(invoke).mockResolvedValueOnce({ ...result, artifactCount });
      await expect(exportBundle()).rejects.toThrow(
        "Command 'export_dsregcmd_shareable_bundle' returned an invalid response.",
      );
    }
  });
});

describe("event export session IPC response validation", () => {
  it.each(["masked", "full"] as const)("sends %s privacy and decodes bounded export session status and final statistics", async (privacy) => {
    vi.mocked(invoke)
      .mockResolvedValueOnce({
        sessionId: "export-1",
        nextSequence: 0,
        receivedRecords: 0,
        receivedBytes: 0,
        expectedRecords: 2,
      })
      .mockResolvedValueOnce({
        sessionId: "export-1",
        nextSequence: 1,
        receivedRecords: 2,
        receivedBytes: 128,
        expectedRecords: 2,
      })
      .mockResolvedValueOnce({ sessionId: "export-1", records: 2, bytes: 4096 })
      .mockResolvedValueOnce(undefined);

    await expect(
      createEventLogExportSession(
        "json",
        "C:/exports/events.json",
        ["C:/logs/source.evtx"],
        2,
        privacy,
      ),
    ).resolves.toMatchObject({ sessionId: "export-1", expectedRecords: 2 });
    expect(invoke).toHaveBeenCalledWith("evtx_create_export_session", {
      format: "json",
      destination: "C:/exports/events.json",
      sourcePaths: ["C:/logs/source.evtx"],
      expectedRecords: 2,
      privacy,
    });
    await expect(
      appendEventLogExportChunk("export-1", 0, "e30K"),
    ).resolves.toMatchObject({ nextSequence: 1, receivedRecords: 2 });
    await expect(finalizeEventLogExportSession("export-1")).resolves.toEqual({
      sessionId: "export-1",
      records: 2,
      bytes: 4096,
    });
    await expect(closeEventLogExportSession("export-1")).resolves.toBeUndefined();
  });

  it.each([
    { sessionId: "", nextSequence: 0, receivedRecords: 0, receivedBytes: 0, expectedRecords: 0 },
    {
      sessionId: "export-1",
      nextSequence: -1,
      receivedRecords: 0,
      receivedBytes: 0,
      expectedRecords: 0,
    },
    {
      sessionId: "export-1",
      nextSequence: 0,
      receivedRecords: Number.MAX_SAFE_INTEGER + 1,
      receivedBytes: 0,
      expectedRecords: 0,
    },
  ])("rejects malformed export status %#", async (response) => {
    vi.mocked(invoke).mockResolvedValue(response);

    await expect(
      createEventLogExportSession("json", "C:/events.json", [], 0, "masked"),
    ).rejects.toThrow(
      "Command 'evtx_create_export_session' returned an invalid response.",
    );
  });

  it("rejects unsafe final byte counts", async () => {
    vi.mocked(invoke).mockResolvedValue({
      sessionId: "export-1",
      records: 1,
      bytes: Number.MAX_SAFE_INTEGER + 1,
    });

    await expect(finalizeEventLogExportSession("export-1")).rejects.toThrow(
      "Command 'evtx_finalize_export_session' returned an invalid response.",
    );
  });
});

describe("parse and folder IPC response validation", () => {
  it.each([null, 0, 1_700_000_000_000])("preserves modified time %s in valid parser and folder responses", async (modifiedUnixMs) => {
    const parseResult = {
      entries: [
        {
          id: 0,
          lineNumber: 1,
          message: "line",
          component: null,
          timestamp: null,
          timestampDisplay: null,
          severity: "Info",
          thread: null,
          threadDisplay: null,
          sourceFile: null,
          format: "Simple",
          filePath: "C:\\Logs\\App.log",
          timezoneOffset: null,
        },
      ],
      formatDetected: "Simple",
      parserSelection: {
        parser: "simple",
        implementation: "simple",
        provenance: "dedicated",
        parseQuality: "structured",
        recordFraming: "physicalLine",
        dateOrder: null,
        specialization: null,
      },
      totalLines: 0,
      parseErrors: 0,
      filePath: "C:\\Logs\\App.log",
      fileSize: 0,
      modifiedUnixMs,
      byteOffset: 0,
    };
    const folderListing = {
      sourceKind: "folder",
      source: { kind: "folder", path: "C:\\Logs" },
      entries: [],
      childErrors: [
        {
          path: "C:\\Logs\\protected.evtx",
          reason: "access denied",
        },
      ],
      bundleMetadata: null,
    };
    vi.mocked(invoke)
      .mockResolvedValueOnce([parseResult])
      .mockResolvedValueOnce(folderListing);

    await expect(parseFilesBatch(["C:\\Logs\\App.log"], 7, 0)).resolves.toEqual(
      [parseResult],
    );
    expect(invoke).toHaveBeenCalledWith("parse_files_batch", {
      paths: ["C:\\Logs\\App.log"],
      requestId: 7,
      completedOffset: 0,
    });
    await expect(listLogFolder("C:\\Logs")).resolves.toEqual(folderListing);

    for (const invalidTime of [undefined, "unknown", NaN, Infinity]) {
      vi.mocked(invoke).mockResolvedValueOnce({ ...parseResult, modifiedUnixMs: invalidTime });
      await expect(openLogFile("C:\\Logs\\App.log")).rejects.toThrow(
        "Command 'open_log_file' returned an invalid response.",
      );
    }
  });

  it("rejects malformed parser and folder responses", async () => {
    vi.mocked(invoke)
      .mockResolvedValueOnce({ filePath: "C:\\Logs\\App.log" })
      .mockResolvedValueOnce([{ filePath: "C:\\Logs\\App.log" }])
      .mockResolvedValueOnce({
        sourceKind: "folder",
        source: { kind: "folder", path: "C:\\Logs" },
        entries: [{ name: "App.log", path: "C:\\Logs\\App.log" }],
      });

    await expect(openLogFile("C:\\Logs\\App.log")).rejects.toThrow(
      "Command 'open_log_file' returned an invalid response.",
    );
    await expect(parseFilesBatch(["C:\\Logs\\App.log"], 7, 0)).rejects.toThrow(
      "Command 'parse_files_batch' returned an invalid response.",
    );
    await expect(listLogFolder("C:\\Logs")).rejects.toThrow(
      "Command 'list_log_folder' returned an invalid response.",
    );
  });

  it("accepts a folder listing when optional childErrors is absent", async () => {
    const folderListing = {
      sourceKind: "folder",
      source: { kind: "folder", path: "C:\\Logs" },
      entries: [],
      bundleMetadata: null,
    };
    vi.mocked(invoke).mockResolvedValueOnce(folderListing);

    await expect(listLogFolder("C:\\Logs")).resolves.toEqual(folderListing);
  });

  it.each([
    [
      "when it is not an array",
      { path: "C:\\Logs\\protected.evtx", reason: "access denied" },
    ],
    ["when it has a non-record member", ["access denied"]],
    [
      "when a member has a non-string path",
      [{ path: 7, reason: "access denied" }],
    ],
    [
      "when a member has a non-string reason",
      [{ path: "C:\\Logs\\protected.evtx", reason: { message: "denied" } }],
    ],
  ])("rejects folder childErrors %s", async (_label, childErrors) => {
    vi.mocked(invoke).mockResolvedValueOnce({
      sourceKind: "folder",
      source: { kind: "folder", path: "C:\\Logs" },
      entries: [],
      childErrors,
      bundleMetadata: null,
    });

    await expect(listLogFolder("C:\\Logs")).rejects.toThrow(
      "Command 'list_log_folder' returned an invalid response.",
    );
  });
});

describe("Windows file handler IPC boundary", () => {
  it("registers a candidate separately from opening the user-owned default picker", async () => {
    const registration = {
      supported: true,
      shouldPrompt: false,
      isRegistered: true,
    };
    vi.mocked(invoke)
      .mockResolvedValueOnce(registration)
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(undefined);

    await expect(getFileAssociationPromptStatus()).resolves.toEqual(
      registration,
    );
    await expect(registerLogFileHandler()).resolves.toBeUndefined();
    await expect(openWindowsDefaultApps()).resolves.toBeUndefined();

    expect(invoke).toHaveBeenNthCalledWith(
      1,
      "get_file_association_prompt_status",
      undefined,
    );
    expect(invoke).toHaveBeenNthCalledWith(
      2,
      "register_log_file_handler",
      undefined,
    );
    expect(invoke).toHaveBeenNthCalledWith(
      3,
      "open_windows_default_apps",
      undefined,
    );
  });

  it("rejects the obsolete default-association status shape", async () => {
    vi.mocked(invoke).mockResolvedValueOnce({
      supported: true,
      shouldPrompt: false,
      isAssociated: true,
    });

    await expect(getFileAssociationPromptStatus()).rejects.toThrow(
      "Command 'get_file_association_prompt_status' returned an invalid response.",
    );
  });

  it("surfaces unavailable native association commands instead of decoding a false unit success", async () => {
    vi.mocked(invoke)
      .mockRejectedValueOnce(
        new Error("register_log_file_handler is unavailable in browser mode"),
      )
      .mockRejectedValueOnce(
        new Error("open_windows_default_apps is unavailable in browser mode"),
      );

    await expect(registerLogFileHandler()).rejects.toThrow(
      "Command 'register_log_file_handler' failed.",
    );
    await expect(openWindowsDefaultApps()).rejects.toThrow(
      "Command 'open_windows_default_apps' failed.",
    );
  });
});

function validIntuneAnalysis() {
  return {
    events: [],
    downloads: [],
    summary: {},
    diagnostics: [],
    sourceFile: "C:\\Logs\\IntuneManagementExtension.log",
    sourceFiles: [],
    diagnosticsCoverage: {},
    diagnosticsConfidence: {},
    repeatedFailures: [],
    guidRegistry: {},
  };
}

describe("DSRegCmd maskedTaskMatches IPC response validation", () => {
  it("accepts omitted matches and zero-based registry rows", async () => {
    const result = analysisResult();
    for (const response of [result, { ...result, maskedTaskMatches: [[0]] }]) {
      vi.mocked(invoke).mockResolvedValueOnce(response);
      await expect(analyzeDsregcmd("")).resolves.toEqual(response);
    }
  });

  it.each([
    { maskedTaskMatches: null },
    { maskedTaskMatches: [0] },
    { maskedTaskMatches: [["0"]] },
    { maskedTaskMatches: [[0, -1]] },
    { maskedTaskMatches: [[0.5]] },
    { maskedTaskMatches: [[999]] },
  ])("rejects malformed matches %#", async (patch) => {
    vi.mocked(invoke).mockResolvedValueOnce({ ...analysisResult(), ...patch });
    await expect(analyzeDsregcmd("")).rejects.toThrow("invalid response");
  });
});

describe("Intune IPC response validation", () => {
  it("accepts structured diagnostics metadata", async () => {
    const result = validIntuneAnalysis();
    vi.mocked(invoke).mockResolvedValueOnce(result);

    await expect(analyzeIntuneLogs("C:\\Logs", "request-1")).resolves.toEqual(
      result,
    );
  });

  it("rejects malformed diagnostics metadata", async () => {
    const result = {
      ...validIntuneAnalysis(),
      diagnosticsCoverage: "complete",
      diagnosticsConfidence: "high",
    };
    vi.mocked(invoke).mockResolvedValueOnce(result);

    await expect(analyzeIntuneLogs("C:\\Logs", "request-1")).rejects.toThrow(
      "invalid response",
    );
  });
});

function validTimelineBundle() {
  return {
    id: "timeline-1",
    sources: [
      {
        idx: 0,
        kind: "intuneEvents",
        path: "C:\\Logs",
        displayName: "Logs",
        color: "#2563eb",
        entryCount: 1,
      },
      {
        idx: 1,
        kind: { logFile: { parserKind: "ccm" } },
        path: "C:\\Logs\\App.log",
        displayName: "App.log",
        color: "#16a34a",
        entryCount: 1,
      },
    ],
    timeRangeMs: [100, 200],
    totalEntries: 2,
    incidents: [
      {
        id: 0,
        tsStartMs: 100,
        tsEndMs: 200,
        signalCount: 2,
        sourceCount: 2,
        confidence: 0.5,
        anchorEventRef: null,
        anchorGuid: null,
        summary: "Overlapping failures",
      },
    ],
    deniedGuids: [],
    errors: [],
    tunables: {
      overlapWindowMs: 5_000,
      minSourceCount: 2,
      maxIncidentSpanMs: 60_000,
      enabledSignalKinds: ["errorSeverity"],
    },
  };
}

describe("timeline IPC response validation", () => {
  it("preserves a valid timeline bundle", async () => {
    const bundle = validTimelineBundle();
    vi.mocked(invoke).mockResolvedValue(bundle);

    await expect(
      buildTimeline([{ path: "C:\\Logs", displayName: "Logs" }]),
    ).resolves.toEqual(bundle);
    expect(invoke).toHaveBeenCalledWith("build_timeline_cmd", {
      sources: [{ path: "C:\\Logs", displayName: "Logs" }],
    });
  });

  it("rejects a timeline bundle with malformed nested source data", async () => {
    const bundle = validTimelineBundle();
    const malformedBundle = {
      ...bundle,
      sources: [
        {
          ...bundle.sources[0],
          kind: { logFile: { parserKind: "not-a-parser" } },
        },
      ],
    };
    vi.mocked(invoke).mockResolvedValue(malformedBundle);

    await expect(buildTimeline([{ path: "C:\\Logs" }])).rejects.toThrow(
      "Command 'build_timeline_cmd' returned an invalid response.",
    );
  });
});

function validEvidenceArtifactPreview() {
  return {
    path: "C:\\Logs\\snapshot.reg",
    intakeKind: "registrySnapshot",
    summary: "Parsed registry snapshot.",
    registrySnapshot: {
      keyCount: 1,
      valueCount: 1,
      keys: [
        {
          path: "HKLM\\Software\\Contoso",
          valueCount: 1,
          values: [
            {
              name: "Enabled",
              valueType: "dword",
              value: "0x00000001 (1)",
            },
          ],
        },
      ],
    },
    eventLogExport: null,
  };
}

describe("evidence artifact IPC response validation", () => {
  it("preserves validated nested preview metadata", async () => {
    const preview = validEvidenceArtifactPreview();
    vi.mocked(invoke).mockResolvedValue(preview);

    await expect(
      inspectEvidenceArtifact("C:\\Logs\\snapshot.reg", "registrySnapshot"),
    ).resolves.toEqual(preview);
  });

  it("rejects malformed nested preview metadata", async () => {
    const preview = validEvidenceArtifactPreview();
    vi.mocked(invoke).mockResolvedValue({
      ...preview,
      registrySnapshot: {
        ...preview.registrySnapshot,
        keys: [{ path: "HKLM\\Software\\Contoso", valueCount: 1 }],
      },
    });

    await expect(
      inspectEvidenceArtifact("C:\\Logs\\snapshot.reg", "registrySnapshot"),
    ).rejects.toThrow(
      "Command 'inspect_evidence_artifact' returned an invalid response.",
    );
  });
});

function validGraphStatus() {
  return {
    isAuthenticated: true,
    userPrincipalName: "admin@contoso.com",
    appRegistrationClientId: null,
    objectId: "00000000-0000-0000-0000-0000000000a1",
    tenantId: "tenant-1",
    grantedScopes: ["DeviceManagementManagedDevices.Read.All"],
    missingScopes: [],
    expiresAt: 1_800_000_000,
    capabilities: {
      managedDevices: true,
      serviceConfig: false,
      apps: false,
      configuration: false,
      scripts: false,
    },
  };
}

describe("SCCM product-path IPC boundary", () => {
  it("invokes discovery and capture without accepting frontend inputs", async () => {
    const discovery = {
      supported: true,
      configmgrVersion: null,
      siteVersion: "5.00.9141.1000",
      roles: [],
      sources: [],
      issues: [],
      advancedSources: [],
    };
    const capture = {
      bundleRoot: "C:\\capture",
      capturedAtUtc: "2026-08-04T14:30:00Z",
      roles: [],
      sources: [],
      artifactCount: 0,
      retainedBytes: 0,
    };
    vi.mocked(invoke)
      .mockResolvedValueOnce(discovery)
      .mockResolvedValueOnce(capture)
      .mockResolvedValueOnce(undefined);

    await expect(discoverSccmEnvironment()).resolves.toBe(discovery);
    await expect(captureSccmDiagnostics()).resolves.toBe(capture);
    await expect(
      revealInFileManager(capture.bundleRoot),
    ).resolves.toBeUndefined();

    expect(invoke).toHaveBeenNthCalledWith(
      1,
      "discover_sccm_environment",
      undefined,
    );
    expect(invoke).toHaveBeenNthCalledWith(
      2,
      "capture_sccm_diagnostics",
      undefined,
    );
    expect(invoke).toHaveBeenNthCalledWith(3, "reveal_in_file_manager", {
      path: capture.bundleRoot,
    });
  });

  it.each([
    ["missing", undefined],
    ["non-string", 9141],
  ])("rejects a %s discovery siteVersion", async (_label, siteVersion) => {
    const discovery: Record<string, unknown> = {
      supported: true,
      configmgrVersion: null,
      roles: [],
      sources: [],
      issues: [],
      advancedSources: [],
    };
    if (siteVersion !== undefined) {
      discovery.siteVersion = siteVersion;
    }
    vi.mocked(invoke).mockResolvedValueOnce(discovery);

    await expect(discoverSccmEnvironment()).rejects.toThrow(
      "Command 'discover_sccm_environment' returned an invalid response.",
    );
  });

  it("keeps advanced authorization closed and capability-only after authorize", async () => {
    const request = {
      cardId: "osd-pxe",
      cardVersion: "1.0.0",
      sourceId: "advanced-osd-pxe",
      roleScope: "distributionPointPxe",
      pathClass: "configuredRoleLogRoot",
      expectedSourceVersion: "5.00.9141.1000",
      selectedRoot: "C:\\private-root",
    };
    const capability = {
      capabilityHandle: `cmtraceopen.capture-capability.sha256.v1:${"a".repeat(64)}`,
      cardId: request.cardId,
      cardVersion: request.cardVersion,
      sourceId: request.sourceId,
      roleScope: request.roleScope,
      pathClass: request.pathClass,
      sourceVersion: request.expectedSourceVersion,
    };
    const result = {
      bundleRoot: "C:\\bundle",
      capturedAtUtc: "2026-08-04T14:30:00Z",
      roles: [],
      sources: [],
      artifactCount: 0,
      retainedBytes: 0,
    };
    vi.mocked(invoke)
      .mockResolvedValueOnce(capability)
      .mockResolvedValueOnce(result)
      .mockResolvedValueOnce(undefined);

    await expect(authorizeSccmAdvancedCapture(request)).resolves.toBe(
      capability,
    );
    await expect(
      captureSccmAdvancedDiagnostics(capability.capabilityHandle),
    ).resolves.toBe(result);
    await expect(
      cancelSccmAdvancedCapture(capability.capabilityHandle),
    ).resolves.toBeUndefined();

    expect(invoke).toHaveBeenNthCalledWith(
      1,
      "authorize_sccm_advanced_capture",
      {
        request,
      },
    );
    expect(invoke).toHaveBeenNthCalledWith(
      2,
      "capture_sccm_advanced_diagnostics",
      { capabilityHandle: capability.capabilityHandle },
    );
    expect(invoke).toHaveBeenNthCalledWith(3, "cancel_sccm_advanced_capture", {
      capabilityHandle: capability.capabilityHandle,
    });
    expect(invoke).not.toHaveBeenCalledWith(
      "capture_sccm_advanced_diagnostics",
      expect.objectContaining({ selectedRoot: expect.anything() }),
    );
  });
});

describe("Graph permission upgrade IPC boundary", () => {
  it("invokes the zero-argument native permission upgrade command", async () => {
    const result = {
      outcome: "upgraded",
      status: validGraphStatus(),
      message: null,
    };
    vi.mocked(invoke).mockResolvedValueOnce(result);

    await expect(
      graphRequestMissingPermissions("permission-request-1"),
    ).resolves.toBe(result);

    expect(invoke).toHaveBeenCalledTimes(1);
    expect(invoke).toHaveBeenNthCalledWith(
      1,
      "graph_request_missing_permissions",
      { attemptId: "permission-request-1" },
    );
  });
});

describe("Graph authentication IPC boundary", () => {
  it("accepts only native-issued UUID-shaped operation tickets", async () => {
    const ticket = {
      attemptId: "22d12752-4b6e-45e0-aac4-0bc351e91118",
    };
    vi.mocked(invoke).mockResolvedValueOnce(ticket).mockResolvedValueOnce({
      attemptId: "frontend-controlled",
    });

    await expect(
      graphReserveInteractiveOperation("authentication"),
    ).resolves.toBe(ticket);
    await expect(
      graphReserveInteractiveOperation("permissionConsent"),
    ).rejects.toThrow(
      "Command 'graph_reserve_interactive_operation' returned an invalid response.",
    );

    expect(invoke).toHaveBeenNthCalledWith(
      1,
      "graph_reserve_interactive_operation",
      { kind: "authentication" },
    );
    expect(invoke).toHaveBeenNthCalledWith(
      2,
      "graph_reserve_interactive_operation",
      { kind: "permissionConsent" },
    );
  });

  it("passes request ownership through authenticate and cancellation", async () => {
    const result = {
      outcome: "cancelled",
      status: validGraphStatus(),
      capability: { kind: "available" },
      message: "Microsoft Graph sign-in was cancelled.",
    };
    vi.mocked(invoke).mockResolvedValueOnce(result).mockResolvedValueOnce(true);

    await expect(graphAuthenticate("auth-request-1")).resolves.toBe(result);
    await expect(graphCancelAuthentication("auth-request-1")).resolves.toBe(
      true,
    );

    expect(invoke).toHaveBeenNthCalledWith(1, "graph_authenticate", {
      attemptId: "auth-request-1",
    });
    expect(invoke).toHaveBeenNthCalledWith(2, "graph_cancel_authentication", {
      attemptId: "auth-request-1",
    });
  });

  it.each([
    ["graph_authenticate", () => graphAuthenticate("auth-request-1"), null],
    [
      "graph_authenticate",
      () => graphAuthenticate("auth-request-1"),
      {
        outcome: "connected",
        status: { ...validGraphStatus(), capabilities: {} },
        capability: { kind: "available" },
        message: null,
      },
    ],
    [
      "graph_authenticate",
      () => graphAuthenticate("auth-request-1"),
      {
        outcome: "other",
        status: validGraphStatus(),
        capability: { kind: "available" },
        message: null,
      },
    ],
    [
      "graph_cancel_authentication",
      () => graphCancelAuthentication("auth-request-1"),
      "true",
    ],
    ["graph_sign_out", () => graphSignOut(), undefined],
    [
      "graph_request_missing_permissions",
      () => graphRequestMissingPermissions("permission-request-1"),
      {
        outcome: "other",
        status: validGraphStatus(),
        message: null,
      },
    ],
  ] as const)(
    "rejects malformed %s responses",
    async (commandName, call, malformedResponse) => {
      vi.mocked(invoke).mockResolvedValueOnce(malformedResponse);

      await expect(call()).rejects.toThrow(
        `Command '${commandName}' returned an invalid response.`,
      );
    },
  );
});

describe("command rejection sanitization", () => {
  it("contains a hostile Error Proxy rejected by a Graph command", async () => {
    const { rejection, getPrototypeOfReads } = makeHostileErrorProxy("graph");
    vi.mocked(invoke).mockRejectedValueOnce(rejection);

    const error = await captureRejection(graphGetAuthStatus());

    expectFreshCommandFallback(
      error,
      rejection,
      "Command 'graph_get_auth_status' failed.",
    );
    // A single prototype probe classifies the object; the throwing getPrototypeOf
    // trap is contained, no getter runs, and no secret escapes.
    expect(getPrototypeOfReads()).toBe(1);
    expect((error as Error).message).not.toContain("secret");
  });

  it("contains a hostile Error Proxy rejected by a non-Graph command", async () => {
    const { rejection, getPrototypeOfReads } =
      makeHostileErrorProxy("open-log");
    vi.mocked(invoke).mockRejectedValueOnce(rejection);

    const error = await captureRejection(openLogFile("C:\\Logs\\ime.log"));

    expectFreshCommandFallback(
      error,
      rejection,
      "Command 'open_log_file' failed.",
    );
    expect(getPrototypeOfReads()).toBe(1);
    expect((error as Error).message).not.toContain("secret");
  });

  it("does not surface a Proxy-forged descriptor value", async () => {
    let descriptorTrapReads = 0;
    let descriptorValueReads = 0;
    const maliciousDescriptor = {
      configurable: true,
      enumerable: true,
      writable: true,
    } as PropertyDescriptor;
    Object.defineProperty(maliciousDescriptor, "value", {
      enumerable: true,
      get() {
        descriptorValueReads += 1;
        return "descriptor-value-secret";
      },
    });
    const rejection = new Proxy(
      {},
      {
        getOwnPropertyDescriptor(_target, property) {
          descriptorTrapReads += 1;
          return property === "message" ? maliciousDescriptor : undefined;
        },
      },
    );
    vi.mocked(invoke).mockRejectedValueOnce(rejection);

    const error = await captureRejection(openLogFile("C:\\Logs\\ime.log"));

    expectFreshCommandFallback(
      error,
      rejection,
      "Command 'open_log_file' failed.",
    );
    // The plain-prototype Proxy is inspected, but the fabricated data descriptor
    // is rejected because a direct read of the same property disagrees — the
    // forged secret is never surfaced.
    expect((error as Error).message).not.toContain("secret");
    expect(descriptorTrapReads).toBeGreaterThan(0);
    expect(descriptorValueReads).toBeLessThanOrEqual(1);
  });

  it("contains a throwing getOwnPropertyDescriptor trap", () => {
    let descriptorTrapReads = 0;
    const rejection = new Proxy(
      {},
      {
        getOwnPropertyDescriptor() {
          descriptorTrapReads += 1;
          throw new Error("descriptor-trap-secret");
        },
      },
    );

    expect(() => getSafeErrorMessage(rejection, "safe fallback")).not.toThrow();
    expect(getSafeErrorMessage(rejection, "safe fallback")).toBe(
      "safe fallback",
    );
    // The throwing descriptor trap is contained and the safe fallback wins.
    expect(descriptorTrapReads).toBeGreaterThan(0);
  });
});

describe("getSafeErrorMessage", () => {
  it("preserves a trusted normalized message across repeated reads and message mutation", async () => {
    vi.mocked(invoke).mockRejectedValueOnce("  safe transport failure  ");

    const error = await captureRejection(graphGetAuthStatus());

    expect(error).toBeInstanceOf(Error);
    expect(getSafeErrorMessage(error, "safe fallback")).toBe(
      "safe transport failure",
    );
    expect(getSafeErrorMessage(error, "safe fallback")).toBe(
      "safe transport failure",
    );

    (error as Error).message = "mutated-message-secret";

    expect(getSafeErrorMessage(error, "safe fallback")).toBe(
      "safe transport failure",
    );
    expect(getSafeErrorMessage(error, "safe fallback")).not.toContain(
      "mutated-message-secret",
    );
  });

  it.each([
    ["ordinary Error", new Error("ordinary-error-secret")],
    ["non-string message", { message: { secret: "nested-secret" } }],
    ["function", function rejectedFunction() {}],
  ])("falls back without consuming a %s rejection", (_label, rejection) => {
    expect(getSafeErrorMessage(rejection, "safe fallback")).toBe(
      "safe fallback",
    );
  });

  it("does not invoke an object message accessor", () => {
    let messageReads = 0;
    const rejection = {};
    Object.defineProperty(rejection, "message", {
      get() {
        messageReads += 1;
        return "accessor-secret";
      },
    });

    expect(getSafeErrorMessage(rejection, "safe fallback")).toBe(
      "safe fallback",
    );
    expect(messageReads).toBe(0);
  });

  it("falls back for an arbitrary hostile Proxy, containing its prototype trap", () => {
    let trapReads = 0;
    const rejection = new Proxy(new Error("proxy-message-secret"), {
      get() {
        trapReads += 1;
        throw new Error("get-trap-secret");
      },
      getOwnPropertyDescriptor() {
        trapReads += 1;
        throw new Error("descriptor-trap-secret");
      },
      getPrototypeOf() {
        trapReads += 1;
        throw new Error("prototype-trap-secret");
      },
      ownKeys() {
        trapReads += 1;
        throw new Error("own-keys-trap-secret");
      },
    });

    expect(getSafeErrorMessage(rejection, "safe fallback")).toBe(
      "safe fallback",
    );
    // Only the prototype probe runs, and its throw is contained: the value,
    // descriptor, and own-keys traps are never reached.
    expect(trapReads).toBe(1);
  });

  it("does not trust a hostile Proxy that wraps a trusted normalized Error", async () => {
    vi.mocked(invoke).mockRejectedValueOnce("trusted transport failure");
    const trustedError = await captureRejection(graphGetAuthStatus());
    expect(trustedError).toBeInstanceOf(Error);

    let trapReads = 0;
    const wrapped = new Proxy(trustedError as Error, {
      get() {
        trapReads += 1;
        throw new Error("get-trap-secret");
      },
      getOwnPropertyDescriptor() {
        trapReads += 1;
        throw new Error("descriptor-trap-secret");
      },
      getPrototypeOf() {
        trapReads += 1;
        throw new Error("prototype-trap-secret");
      },
      ownKeys() {
        trapReads += 1;
        throw new Error("own-keys-trap-secret");
      },
    });

    expect(getSafeErrorMessage(wrapped, "safe fallback")).toBe("safe fallback");
    // The wrapped trusted Error is not reachable by identity through the Proxy,
    // so its message is not trusted; only the contained prototype probe runs.
    expect(trapReads).toBe(1);
  });

  it("preserves trimmed primitive strings only", () => {
    expect(getSafeErrorMessage("  safe transport failure  ")).toBe(
      "safe transport failure",
    );
    expect(getSafeErrorMessage("   ", "safe fallback")).toBe("safe fallback");

    for (const rejection of [
      42,
      true,
      1n,
      Symbol("symbol-secret"),
      null,
      undefined,
    ]) {
      expect(getSafeErrorMessage(rejection, "safe fallback")).toBe(
        "safe fallback",
      );
    }
  });

  it("surfaces the message from a plain-data-object rejection", () => {
    expect(
      getSafeErrorMessage(
        {
          kind: "sourceNotFound",
          path: "C:\\bundle",
          message: "manifest missing",
        },
        "safe fallback",
      ),
    ).toBe("manifest missing");
  });

  it("derives a readable message from `kind` when no message is present", () => {
    expect(
      getSafeErrorMessage({ kind: "sourceNotFound" }, "safe fallback"),
    ).toBe("Source not found");
  });

  it("falls back when a plain object's message is a throwing getter", () => {
    let messageReads = 0;
    const rejection = {} as Record<string, unknown>;
    Object.defineProperty(rejection, "message", {
      enumerable: true,
      get() {
        messageReads += 1;
        throw new Error("message-getter-secret");
      },
    });

    // The accessor `message` is ignored — never invoked — so the safe fallback
    // wins and no getter runs.
    expect(getSafeErrorMessage(rejection, "safe fallback")).toBe(
      "safe fallback",
    );
    expect(messageReads).toBe(0);
  });

  it("falls back for a class instance even when it carries a message", () => {
    class BackendFailure {
      message = "class-instance-secret";
    }

    expect(getSafeErrorMessage(new BackendFailure(), "safe fallback")).toBe(
      "safe fallback",
    );
  });
});

describe("Access Denied classification", () => {
  const invokeMock = vi.mocked(invoke);

  beforeEach(() => {
    vi.clearAllMocks();
  });

  /** The wire shape produced by `AppError::AccessDenied` in src-tauri/src/error.rs. */
  function accessDeniedPayload(overrides: Record<string, unknown> = {}) {
    return {
      kind: "accessDenied",
      operation: "readFile",
      path: "C:\\Windows\\Logs\\CBS.log",
      message: "Access to this file was denied by Windows.",
      ...overrides,
    };
  }

  it("records a well-formed verdict on the normalized error", async () => {
    invokeMock.mockRejectedValue(accessDeniedPayload());

    const error = await captureRejection(
      openLogFile("C:\\Windows\\Logs\\CBS.log"),
    );

    expect(readAccessDenied(error)).toEqual({
      kind: "accessDenied",
      operation: "readFile",
      path: "C:\\Windows\\Logs\\CBS.log",
      message: "Access to this file was denied by Windows.",
    });
  });

  it("keeps the displayed message identical to the payload message", async () => {
    // Existing consumers do `error.message`; the structured payload must not
    // change what they render.
    invokeMock.mockRejectedValue(accessDeniedPayload());

    const error = await captureRejection(openLogFile("x.log"));

    expect(error).toBeInstanceOf(Error);
    expect((error as Error).message).toBe(
      "Access to this file was denied by Windows.",
    );
  });

  it("records nothing for any other structured error", async () => {
    invokeMock.mockRejectedValue({
      kind: "sourceNotFound",
      message: "captured evidence source was not found",
    });

    const error = await captureRejection(openLogFile("gone.log"));

    expect(readAccessDenied(error)).toBeNull();
  });

  it("records nothing for a plain string rejection", async () => {
    invokeMock.mockRejectedValue("Access is denied. (os error 5)");

    const error = await captureRejection(openLogFile("x.log"));

    // Text that merely says "access is denied" is not a verdict.
    expect(readAccessDenied(error)).toBeNull();
  });

  it("rejects a payload whose operation is not in the allowlist", async () => {
    invokeMock.mockRejectedValue(
      accessDeniedPayload({ operation: "deleteEverything" }),
    );

    const error = await captureRejection(openLogFile("x.log"));

    expect(readAccessDenied(error)).toBeNull();
  });

  it("rejects a partially-formed payload rather than half-trusting it", async () => {
    invokeMock.mockRejectedValue(accessDeniedPayload({ message: undefined }));

    const error = await captureRejection(openLogFile("x.log"));

    expect(readAccessDenied(error)).toBeNull();
  });

  it("accepts a verdict with no path context", async () => {
    invokeMock.mockRejectedValue(accessDeniedPayload({ path: null }));

    const error = await captureRejection(openLogFile("x.log"));

    expect(readAccessDenied(error)?.path).toBeNull();
  });

  it("cannot be forged by a hostile Proxy", async () => {
    let getterCalls = 0;
    const rejection = new Proxy(
      {},
      {
        getPrototypeOf: () => Object.prototype,
        getOwnPropertyDescriptor: (_target, key) => {
          getterCalls += 1;
          const forged = accessDeniedPayload() as Record<string, unknown>;
          return {
            configurable: true,
            enumerable: true,
            writable: true,
            value: forged[key as string],
          };
        },
        get: () => undefined,
      },
    );
    invokeMock.mockRejectedValue(rejection);

    const error = await captureRejection(openLogFile("x.log"));

    // The descriptor value and the direct read disagree, so the forged fields
    // are discarded and no elevation offer can be manufactured.
    expect(readAccessDenied(error)).toBeNull();
    expect(getterCalls).toBeGreaterThan(0);
  });
});

describe("event-log manifest commands", () => {
  const invokeMock = vi.mocked(invoke);
  it("keeps expansion and parse commands on the event-log wire contract", async () => {
    const manifest = {
      entries: [
        {
          sourceId: "/logs/application.evtx",
          path: "/logs/Application.evtx",
          kind: "file" as const,
        },
      ],
      coverage: [],
    };
    const result = {
      records: [],
      channels: [],
      totalRecords: 0,
      parseErrors: 0,
      errorMessages: [],
    };
    invokeMock.mockResolvedValueOnce(manifest).mockResolvedValueOnce(result);

    const sources = [{ path: "/logs", kind: "file" as const }];
    await expect(expandEventLogSources(sources)).resolves.toEqual(manifest);
    await expect(parseEventLogManifest(manifest)).resolves.toEqual(result);
    expect(invokeMock).toHaveBeenNthCalledWith(1, "evtx_expand_sources", {
      sources,
    });
    expect(invokeMock).toHaveBeenNthCalledWith(2, "evtx_parse_manifest", {
      manifest,
    });
  });

  it("validates a channel-clear reply at the shared command boundary", async () => {
    const response = {
      channel: "Application",
      result: { status: "denied", detail: "administrator access is required" },
    };
    invokeMock.mockResolvedValueOnce(response);

    await expect(
      clearEventLogChannel("Application", true, "lab-host"),
    ).resolves.toEqual(response);
    expect(invokeMock).toHaveBeenCalledWith("evtx_clear_channel", {
      channel: "Application",
      confirmed: true,
      remoteMachine: "lab-host",
    });
  });

  it.each([
    [null],
    [{ channel: "Application" }],
    [{ channel: "Application", result: { status: "unknown" } }],
    [{ channel: "Application", result: { status: "denied" } }],
    [{ channel: "System", result: { status: "cleared" } }],
    [{ channel: 42, result: { status: "cleared" } }],
  ])("rejects malformed channel-clear replies (%s)", async (reply) => {
    invokeMock.mockResolvedValueOnce(reply);

    await expect(
      clearEventLogChannel("Application", true, null),
    ).rejects.toThrow(
      "Command 'evtx_clear_channel' returned an invalid response.",
    );
  });

  const subsetFile = {
    kind: "channel",
    sourcePath: "System",
    fileName: "System-subset.evtx",
    outputPath: "C:\\out\\System-subset.evtx",
    requestedRecords: 2,
    status: "exported",
    exportedRecords: 2,
    missing: { count: 0, sample: [] },
    unrequested: { count: 0, sample: [] },
    messagesArchived: true,
    error: null,
    warnings: [],
  };
  const subsetRecord = (recordId: string) => ({
    recordId, provider: "Provider", eventId: 1, timestamp: "2026-08-09T12:00:00Z",
  });
  const subsetSources = [
    {
      kind: "channel" as const,
      path: "System",
      recordGroups: [{ computer: "HOST-A", channel: "System", records: ["5", "6"].map(subsetRecord) }],
    },
  ];

  it("sends the folder and the record ids as text per computer, and returns the validated per-file results", async () => {
    const response = { folder: "C:\\out", files: [subsetFile] };
    invokeMock.mockResolvedValueOnce(response);

    await expect(exportEventLogSubset("C:\\out", subsetSources)).resolves.toEqual(response);
    expect(invokeMock).toHaveBeenCalledWith("evtx_export_subset", {
      folder: "C:\\out",
      sources: subsetSources,
    });
  });

  it("counts distinct subset identities across repeated groups and forwarded origins", async () => {
    const group = { computer: "HOST-A", channel: "System", records: ["5"].map(subsetRecord) };
    const sources = [{ ...subsetSources[0], recordGroups: [
      group, { ...group, records: ["5", "05"].map(subsetRecord) },
      { ...group, computer: "HOST-B" }, { ...group, channel: "Security" },
    ] }];
    const folder = "C:\\out";
    const file = {
      ...subsetFile,
      requestedRecords: 3,
      exportedRecords: 2,
      missing: { count: 2, sample: [] },
      unrequested: { count: 1, sample: [] },
    };
    const valid = { folder, files: [file] };
    invokeMock.mockResolvedValueOnce(valid);
    await expect(exportEventLogSubset(folder, sources)).resolves.toEqual(valid);
    invokeMock.mockResolvedValueOnce({ folder, files: [subsetFile] });
    await expect(exportEventLogSubset(folder, sources)).rejects.toThrow("invalid response");
  });

  it("accepts a failed file, and an exported one whose read-back could not be done", async () => {
    const response = {
      folder: "C:\\out",
      files: [
        {
          ...subsetFile,
          status: "failed",
          exportedRecords: null,
          missing: null,
          unrequested: null,
          error: "access denied",
        },
      ],
    };
    invokeMock.mockResolvedValueOnce(response);
    await expect(exportEventLogSubset("C:\\out", subsetSources)).resolves.toEqual(response);
    const unread = { ...subsetFile, exportedRecords: null, missing: null, unrequested: null };
    const unverified = { folder: "C:\\out", files: [unread] };
    invokeMock.mockResolvedValueOnce(unverified);
    await expect(exportEventLogSubset("C:\\out", subsetSources)).resolves.toEqual(unverified);
  });

  it.each([
    [null],
    [{ folder: "C:\\out" }],
    [{ files: [] }],
    [{ folder: "C:\\out", files: [{ ...subsetFile, status: "partial" }] }],
    [{ folder: "C:\\out", files: [{ ...subsetFile, exportedRecords: -1 }] }],
    [{ folder: "C:\\out", files: [{ ...subsetFile, warnings: "none" }] }],
    [{ folder: "C:\\out", files: [{ ...subsetFile, messagesArchived: "yes" }] }],
    // The read-back is all or nothing: a count without its comparisons would read as a clean file.
    [{ folder: "C:\\out", files: [{ ...subsetFile, missing: null }] }],
    [{ folder: "C:\\out", files: [{ ...subsetFile, unrequested: null }] }],
    [{ folder: "C:\\out", files: [{ ...subsetFile, missing: null, unrequested: null }] }],
    [{ folder: "C:\\out", files: [{ ...subsetFile, exportedRecords: null }] }],
    // A failed file was never read back, so it carries none of the three.
    [{ folder: "C:\\out", files: [{ ...subsetFile, status: "failed" }] }],
    [
      {
        folder: "C:\\out",
        files: [
          { ...subsetFile, status: "failed", exportedRecords: null, missing: null, unrequested: { count: 0, sample: [] } },
        ],
      },
    ],
    // The comparison with the request must be present and well formed: absent is not "none".
    [{ folder: "C:\\out", files: [{ ...subsetFile, missing: undefined }] }],
    [{ folder: "C:\\out", files: [{ ...subsetFile, unrequested: { count: -1, sample: [] } }] }],
    [{ folder: "C:\\out", files: [{ ...subsetFile, missing: { count: 1, sample: [5] } }] }],
    [{ folder: "C:\\other", files: [{ ...subsetFile, outputPath: "C:\\other\\System-subset.evtx" }] }],
    [{ folder: "C:\\out", files: [{ ...subsetFile, requestedRecords: 1, exportedRecords: 1 }] }],
    [{ folder: "C:\\out", files: [{ ...subsetFile, requestedRecords: 1, exportedRecords: null, missing: null, unrequested: null }] }],
    [{ folder: "C:\\out", files: [{ ...subsetFile, exportedRecords: 1 }] }],
    [{ folder: "C:\\out", files: [{ ...subsetFile, exportedRecords: 3 }] }],
    [{ folder: "C:\\out", files: [{ ...subsetFile, missing: { count: 3, sample: [] }, unrequested: { count: 3, sample: [] } }] }],
    [{ folder: "C:\\out", files: [{ ...subsetFile, missing: { count: 0, sample: ["EventRecordID 5"] } }] }],
    // A reply that does not describe the request: wrong source, wrong kind, extra file, or
    // missing file.
    [{ folder: "C:\\out", files: [{ ...subsetFile, sourcePath: "Application" }] }],
    [{ folder: "C:\\out", files: [{ ...subsetFile, kind: "file" }] }],
    [{ folder: "C:\\out", files: [subsetFile, subsetFile] }],
    [{ folder: "C:\\out", files: [] }],
  ])("rejects a malformed or mismatched subset reply (%#)", async (reply) => {
    invokeMock.mockResolvedValueOnce(reply);

    await expect(exportEventLogSubset("C:\\out", subsetSources)).rejects.toThrow(
      "Command 'evtx_export_subset' returned an invalid response.",
    );
  });

  it("passes a refused request's message through to the caller", async () => {
    invokeMock.mockRejectedValueOnce({ refused: "These files already exist in C:\\out and are never overwritten: System-subset.evtx." });
    await expect(exportEventLogSubset("C:\\out", subsetSources)).rejects.toThrow(
      "never overwritten: System-subset.evtx",
    );
  });

  const validEventRecord = {
    id: 1,
    eventRecordId: 42,
    timestamp: "2026-08-18T12:00:00Z",
    timestampEpoch: 1_755_523_200_000,
    provider: "Provider",
    channel: "Application",
    eventId: 75,
    level: "Information",
    computer: "WIN-TEST",
    message: "Enrollment failed",
    eventData: [],
    rawXml: "",
    sourceLabel: "Application.evtx",
  };

  it.each([42, "alpha", ["alpha", 3], {}].map(value => [value]))("rejects malformed insertionStrings %s", async (insertionStrings) => {
    vi.mocked(invoke).mockResolvedValueOnce({
      records: [{ ...validEventRecord, insertionStrings }],
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
      totalRecords: 1, parseErrors: 0, errorMessages: [],
    });
    await expect(parseEventLogManifest({ entries: [], coverage: [] })).rejects.toThrow();
  });

  it.each([undefined, null, [], ["alpha", "", "gamma"]].map(value => [value]))("preserves insertionStrings availability and positions (%s)", async (insertionStrings) => {
    const result = {
      records: [{ ...validEventRecord, insertionStrings }],
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
      totalRecords: 1, parseErrors: 0, errorMessages: [],
    };
    vi.mocked(invoke).mockResolvedValueOnce(result);
    await expect(parseEventLogManifest({ entries: [], coverage: [] })).resolves.toEqual(result);
  });

  describe("typed event log tail IPC", () => {
    const owner = { requestId: "fixture-tail", channel: "Application" };
    const startArgs = { ...owner, filter: {}, remoteMachine: null };
    const delivery = {
      source: owner.channel, kind: "tailDelivery", reason: "Batch send failed",
      tailSequence: 1, tailLastSequence: 2,
    };
    const notice = {
      source: owner.channel, kind: "tailDiagnosticsCoalesced", reason: "",
      coalescedCount: "340282366920938463463374607431768211455",
    };
    const unread = {
      source: owner.channel, kind: "accessDenied", reason: "Channel could not be read",
      unreadChannel: owner.channel,
    };
    const status = {
      ...owner, mode: "polling", active: false, nextSequence: Number.MAX_SAFE_INTEGER,
      coverageGaps: [delivery, notice, unread],
    };
    const batch = {
      ...owner, mode: "polling", sequence: 3,
      records: [validEventRecord], coverageGaps: [delivery, notice, unread],
    };

    it.each(["subscription", "polling"])("accepts an undated sibling in a %s batch", (mode) => {
      const records = [
        validEventRecord,
        { ...validEventRecord, eventRecordId: 43, timestamp: "", timestampEpoch: null },
        { ...validEventRecord, eventRecordId: 44, timestampEpoch: 0 },
        { ...validEventRecord, eventRecordId: 45, timestampEpoch: -1 },
      ];
      expect(isEventLogTailBatch({ ...batch, mode, records })).toBe(true);
    });

    it.each([undefined, "0", 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])(
      "rejects an invalid tail epoch %s",
      (timestampEpoch) => {
        const records = [{ ...validEventRecord, timestampEpoch }];
        expect(isEventLogTailBatch({ ...batch, records })).toBe(false);
      },
    );

    it("preserves structured diagnostics in a batch and in both status replies", async () => {
      const starting = { ...status, active: true, nextSequence: 0, coverageGaps: [notice, unread] };
      invokeMock.mockResolvedValueOnce(starting).mockResolvedValueOnce(status);

      expect(isEventLogTailBatch(batch)).toBe(true);
      await expect(startEventLogTail(startArgs)).resolves.toBe(starting);
      await expect(stopEventLogTail(owner.requestId, owner.channel)).resolves.toBe(status);
      expect(invokeMock).toHaveBeenNthCalledWith(1, "evtx_start_tail", startArgs);
      expect(invokeMock).toHaveBeenNthCalledWith(2, "evtx_stop_tail", owner);
    });

    it.each([
      undefined, "0", "01", "1\n", "+1", 1,
      "340282366920938463463374607431768211456",
    ])("rejects a missing or noncanonical omission count (%s)", (coalescedCount) => {
      expect(isEventLogTailBatch({ ...batch, coverageGaps: [{ ...notice, coalescedCount }] })).toBe(false);
    });

    it.each([
      "Application: old string diagnostic",
      { ...notice, unreadChannel: "Application" },
      { ...notice, remoteMachine: "foreign-owner" },
      { ...delivery, remoteMachine: "foreign-owner" },
      { ...delivery, tailWatchGeneration: 1 },
      { ...notice, eventRecordId: 0 },
      { ...notice, tailSequence: 0 },
      { ...delivery, coalescedCount: "1" },
      { ...delivery, unreadChannel: "Application" },
      { ...delivery, reason: "" },
      { ...delivery, reason: " \t" },
      { ...delivery, tailSequence: undefined },
      { ...delivery, tailSequence: -1 },
      { ...delivery, tailSequence: 0.5 },
      { ...delivery, tailLastSequence: 1 },
      { ...delivery, tailLastSequence: Number.MAX_SAFE_INTEGER + 1 },
      { ...delivery, kind: "tailStart" },
      { ...delivery, kind: "tailReceiptMissing" },
      { ...unread, unreadChannel: " " },
    ])("rejects diagnostics with invalid or unrelated provenance (%s)", (gap) => {
      expect(isEventLogTailBatch({ ...batch, coverageGaps: [gap] })).toBe(false);
    });

    it.each([
      { ...delivery, tailSequence: 3, tailLastSequence: undefined },
      { ...delivery, tailSequence: 4, tailLastSequence: undefined },
      { ...delivery, tailLastSequence: 3 },
      { ...delivery, tailLastSequence: 4 },
    ])("rejects an owned delivery crossing the carrying sequence or Stop boundary (%s)", async (gap) => {
      const coverageGaps = [gap];
      expect.soft(isEventLogTailBatch({ ...batch, coverageGaps })).toBe(false);
      invokeMock.mockResolvedValueOnce({ ...status, nextSequence: 3, coverageGaps });
      await expect(stopEventLogTail(owner.requestId, owner.channel)).rejects.toThrow("evtx_stop_tail");
    });

    it.each([true, false])("rejects a nonzero Start counter (active=%s)", async (active) => {
      invokeMock.mockResolvedValueOnce({ ...status, active, nextSequence: 1, coverageGaps: [] });
      await expect(startEventLogTail(startArgs)).rejects.toThrow("evtx_start_tail");
    });

    it.each([true, false])("rejects a delivery span on Start (active=%s)", async (active) => {
      invokeMock.mockResolvedValueOnce({ ...status, active, nextSequence: 0, coverageGaps: [delivery] });
      await expect(startEventLogTail(startArgs)).rejects.toThrow("evtx_start_tail");
    });

    it("keeps zero-counter Start replies, unsequenced callbacks and independent sibling diagnostics", async () => {
      const starting = { ...status, active: true, nextSequence: 0, coverageGaps: [] };
      const callback = { source: owner.channel, kind: "tailDelivery", reason: "Subscription callback failed" };
      const sibling = { ...delivery, source: "HOST-A/ForwardedEvents" };
      const stopped = { ...status, nextSequence: 0, coverageGaps: [callback] };
      invokeMock.mockResolvedValueOnce(starting).mockResolvedValueOnce(stopped);
      await expect(startEventLogTail(startArgs)).resolves.toBe(starting);
      expect(isEventLogTailBatch({ ...batch, sequence: 0, coverageGaps: [callback] })).toBe(true);
      expect(isEventLogTailBatch({ ...batch, sequence: 1, coverageGaps: [sibling] })).toBe(true);
      await expect(stopEventLogTail(owner.requestId, owner.channel)).resolves.toBe(stopped);
    });

    it("accepts native single-sequence delivery without a range end", async () => {
      const singleDelivery = {
        source: owner.channel, kind: "tailDelivery", reason: "Batch send failed", tailSequence: 1,
      };
      const singleStatus = { ...status, coverageGaps: [singleDelivery] };
      invokeMock.mockResolvedValueOnce(singleStatus);

      expect(isEventLogTailBatch({ ...batch, coverageGaps: [singleDelivery] })).toBe(true);
      await expect(stopEventLogTail(owner.requestId, owner.channel)).resolves.toBe(singleStatus);
    });

    it("rejects malformed records before the batch can count as received, and accepts their retry", () => {
      expect(isEventLogTailBatch({ ...batch, records: [{}] })).toBe(false);
      expect(isEventLogTailBatch({ ...batch, sequence: Number.MAX_SAFE_INTEGER })).toBe(false);
      expect(isEventLogTailBatch({ ...batch, records: [{ ...validEventRecord, eventRecordIdText: "0042" }] })).toBe(false);
      expect(isEventLogTailBatch({ ...batch, records: [{ ...validEventRecord, eventRecordIdText: "42" }] })).toBe(true);
    });

    it("rejects a mismatched Start owner and invalid or mismatched Stop receipts", async () => {
      invokeMock.mockResolvedValueOnce({ ...status, requestId: "another-tail" });
      await expect(startEventLogTail(startArgs)).rejects.toThrow("evtx_start_tail");
      for (const reply of [
        { ...status, channel: "System" },
        { ...status, active: true },
        { ...status, coverageGaps: ["old string diagnostic"] },
        { ...status, coverageGaps: [{ ...delivery, kind: "tailReceiptMissing" }] },
      ]) {
        invokeMock.mockResolvedValueOnce(reply);
        await expect(stopEventLogTail(owner.requestId, owner.channel)).rejects.toThrow("evtx_stop_tail");
      }
    });

    it("distinguishes an invalid Start reply from a native rejection with the same wording", async () => {
      const message = "Command 'evtx_start_tail' returned an invalid response.";
      invokeMock.mockResolvedValueOnce({ ...status, requestId: "another-tail" });
      const malformed = await captureRejection(startEventLogTail(startArgs));
      invokeMock.mockRejectedValueOnce(message);
      const rejected = await captureRejection(startEventLogTail(startArgs));

      expect(malformed).toHaveProperty("message", message);
      expect(rejected).toHaveProperty("message", message);
      expect(isInvalidEventLogTailResponse(malformed)).toBe(true);
      expect(isInvalidEventLogTailResponse(rejected)).toBe(false);
    });
  });

  it.each([
    ["absent", {}],
    ["null", { eventRecordIdText: null }],
    ["string", { eventRecordIdText: "42" }],
    ["independent file header", { eventRecordIdText: "42", fileHeaderRecordIdText: "18446744073709551615" }],
    ["missing XML ID", { eventRecordId: 0, fileHeaderRecordIdText: "7" }],
  ] as const)(
    "accepts %s eventRecordIdText values",
    async (_label, identity) => {
      const result = {
        records: [{ ...validEventRecord, ...identity }],
        channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
        totalRecords: 1,
        parseErrors: 0,
        errorMessages: [],
      };
      vi.mocked(invoke).mockResolvedValueOnce(result);

      await expect(
        parseEventLogManifest({ entries: [], coverage: [] }),
      ).resolves.toEqual(result);
    },
  );

  it.each([
    ["unsafe row ID", { id: Number.MAX_SAFE_INTEGER + 1 }],
    ["event ID above u32", { eventId: 0x1_0000_0000 }],
    ["unsafe record ID without exact text", { eventRecordId: Number.MAX_SAFE_INTEGER + 1 }],
    ["noncanonical record ID text", { eventRecordIdText: "0042" }],
    ["mismatched record ID text", { eventRecordIdText: "43" }],
    ["header substituted for missing XML ID", { fileHeaderRecordIdText: "42" }],
    ["numeric file header", { eventRecordIdText: "42", fileHeaderRecordIdText: 7 }],
    ["noncanonical file header", { eventRecordIdText: "42", fileHeaderRecordIdText: "007" }],
    ["file header above u64", { eventRecordIdText: "42", fileHeaderRecordIdText: "18446744073709551616" }],
    ["record ID above u64", {
      eventRecordId: Number("18446744073709551616"),
      eventRecordIdText: "18446744073709551616",
    }],
  ] as const)("rejects invalid parse event identity (%s)", async (_label, identity) => {
    invokeMock.mockResolvedValueOnce({
      records: [{ ...validEventRecord, ...identity }],
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
      totalRecords: 1,
      parseErrors: 0,
      errorMessages: [],
    });

    await expect(parseEventLogManifest({ entries: [], coverage: [] })).rejects.toThrow(
      "Command 'evtx_parse_manifest' returned an invalid response.",
    );
  });

  it("preserves distinct exact u64 parse event identities with the same numeric projection", async () => {
    const records = ["18446744073709551614", "18446744073709551615"].map(
      (eventRecordIdText, index) => ({
        ...validEventRecord,
        id: index + 1,
        eventRecordId: Number(eventRecordIdText),
        eventRecordIdText,
      }),
    );
    expect(new Set(records.map(({ eventRecordId }) => eventRecordId)).size).toBe(1);
    const result = {
      records,
      channels: [{ name: "Application", eventCount: 2, sourceType: "live" }],
      totalRecords: 2,
      parseErrors: 0,
      errorMessages: [],
    };
    invokeMock.mockResolvedValueOnce(result);

    await expect(parseEventLogManifest({ entries: [], coverage: [] })).resolves.toEqual(result);
  });

  it.each([[42], [true], [[]], [{ value: "42" }]])(
    "rejects malformed eventRecordIdText type %s",
    async (eventRecordIdText) => {
      vi.mocked(invoke).mockResolvedValueOnce({
        records: [{ ...validEventRecord, eventRecordIdText }],
        channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
        totalRecords: 1,
        parseErrors: 0,
        errorMessages: [],
      });

      await expect(
        parseEventLogManifest({ entries: [], coverage: [] }),
      ).rejects.toThrow(
        "Command 'evtx_parse_manifest' returned an invalid response.",
      );
    },
  );

  it.each([
    ["absent", {}],
    ["null", { eventChannel: null }],
    ["string", { eventChannel: "Security" }],
  ] as const)(
    "accepts %s eventChannel values",
    async (_label, identity) => {
      const result = {
        records: [{ ...validEventRecord, ...identity }],
        channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
        totalRecords: 1,
        parseErrors: 0,
        errorMessages: [],
      };
      vi.mocked(invoke).mockResolvedValueOnce(result);

      await expect(
        parseEventLogManifest({ entries: [], coverage: [] }),
      ).resolves.toEqual(result);
    },
  );

  it("rejects a malformed computerMissing flag", async () => {
    vi.mocked(invoke).mockResolvedValueOnce({
      records: [{ ...validEventRecord, computerMissing: "false" }],
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
      totalRecords: 1,
      parseErrors: 0,
      errorMessages: [],
    });
    await expect(parseEventLogManifest({ entries: [], coverage: [] })).rejects.toThrow(
      "Command 'evtx_parse_manifest' returned an invalid response.",
    );
  });

  it.each([[42], [true], [[]], [{ value: "Security" }]])(
    "rejects malformed eventChannel type %s",
    async (eventChannel) => {
      vi.mocked(invoke).mockResolvedValueOnce({
        records: [{ ...validEventRecord, eventChannel }],
        channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
        totalRecords: 1,
        parseErrors: 0,
        errorMessages: [],
      });

      await expect(
        parseEventLogManifest({ entries: [], coverage: [] }),
      ).rejects.toThrow(
        "Command 'evtx_parse_manifest' returned an invalid response.",
      );
    },
  );

  it.each([
    [null, "the event log reader returned an invalid source manifest"],
    [
      {
        entries: [
          { sourceId: "source", path: "Application.evtx", kind: "unknown" },
        ],
        coverage: [],
      },
      "the event log reader returned an invalid source manifest entry at index 0",
    ],
    [
      {
        entries: [],
        coverage: [
          { kind: "unknown", path: "Application.evtx", reason: "bad coverage" },
        ],
      },
      "the event log reader returned an invalid source manifest coverage at index 0",
    ],
  ] as const)(
    "rejects malformed expansion manifests at the command boundary (%s)",
    async (reply, message) => {
      vi.mocked(invoke).mockResolvedValueOnce(reply);

      await expect(
        expandEventLogSources([{ path: "/logs", kind: "file" }]),
      ).rejects.toThrow(message);
    },
  );
});

type DiagnosisSummaryFixture = {
  findings: Array<Record<string, unknown>>;
  evidence: Array<Record<string, unknown>>;
  coverageGaps: Array<Record<string, unknown>>;
  correlations: Array<Record<string, unknown>>;
  events: Array<Record<string, unknown>>;
  overview: Record<string, unknown>;
};

function makeValidDiagnosisSummary(): DiagnosisSummaryFixture {
  const coverageGap = {
    id: "gap-1",
    source: "Application.evtx",
    state: "unknown",
    detail: "The source was not available.",
    evidence: [{ kind: "dsregcmdRaw", value: "gap evidence" }],
  };
  return {
    findings: [
      {
        findingId: "finding-1",
        class: "confirmedFailure",
        severity: "error",
        confidence: "high",
        title: "Enrollment failed",
        summary: "The event reports a failed enrollment.",
        evidence: [{ kind: "dsregcmdRaw", value: "provider evidence" }],
        evidenceOmitted: 0,
        coverageGaps: [coverageGap],
        recommendedChecks: ["Check the source file."],
      },
    ],
    evidence: [
      { kind: "dsregcmdRaw", value: "summary evidence" },
      { kind: "dsregcmdRaw", value: "provider evidence" },
    ],
    coverageGaps: [coverageGap],
    correlations: [
      {
        left: "event-1",
        right: "event-2",
        basis: "candidateIdentifier",
        status: "candidate",
        candidateIds: ["event-2"],
        evidence: [
          { originId: "event-1", field: "provider", value: "Provider" },
        ],
      },
    ],
    events: [
      {
        evidence: [{ kind: "dsregcmdRaw", value: "event evidence" }],
        family: "mdmEnrollment",
        findings: [],
        errorTokens: [
          {
            raw: "0x80070005",
            decimal: null,
            hex: "0x80070005",
            malformed: false,
            found: true,
            description: "Access denied",
            category: "hresult",
          },
        ],
      },
    ],
    overview: {
      outcome: "confirmedFailure",
      headline: "Evidence contains confirmed operational failure(s).",
      findingCount: 1,
      actionableFindingCount: 1,
      coverageGapCount: 1,
      evidenceCount: 2,
      correlationCount: 1,
      errorTokenEventCount: 1,
    },
  };
}

function withDiagnosisRecordChange(
  summary: DiagnosisSummaryFixture,
  key: "coverageGaps" | "correlations",
  change: Record<string, unknown>,
): DiagnosisSummaryFixture {
  if (key === "coverageGaps") {
    return {
      ...summary,
      coverageGaps: [{ ...summary.coverageGaps[0], ...change }],
    };
  }
  return {
    ...summary,
    correlations: [{ ...summary.correlations[0], ...change }],
  };
}

function withDiagnosisFindingChange(
  summary: DiagnosisSummaryFixture,
  change: Record<string, unknown>,
): DiagnosisSummaryFixture {
  return { ...summary, findings: [{ ...summary.findings[0], ...change }] };
}

function withDiagnosisTokenChange(
  summary: DiagnosisSummaryFixture,
  change: Record<string, unknown>,
): DiagnosisSummaryFixture {
  const event = summary.events[0];
  const token = (event.errorTokens as Array<Record<string, unknown>>)[0];
  return {
    ...summary,
    events: [{ ...event, errorTokens: [{ ...token, ...change }] }],
  };
}
const malformedDiagnosisCases: Array<
  [string, (summary: DiagnosisSummaryFixture) => DiagnosisSummaryFixture]
> = [
  [
    "coverage gap state",
    (summary) =>
      withDiagnosisRecordChange(summary, "coverageGaps", { state: "invalid" }),
  ],
  [
    "coverage gap evidence",
    (summary) =>
      withDiagnosisRecordChange(summary, "coverageGaps", { evidence: [{}] }),
  ],
  [
    "correlation basis",
    (summary) =>
      withDiagnosisRecordChange(summary, "correlations", { basis: "invalid" }),
  ],
  [
    "correlation status",
    (summary) =>
      withDiagnosisRecordChange(summary, "correlations", { status: "invalid" }),
  ],
  [
    "correlation candidate",
    (summary) =>
      withDiagnosisRecordChange(summary, "correlations", {
        candidateIds: [42],
      }),
  ],
  [
    "correlation evidence",
    (summary) =>
      withDiagnosisRecordChange(summary, "correlations", { evidence: [{}] }),
  ],
  [
    "error token raw",
    (summary) => withDiagnosisTokenChange(summary, { raw: "" }),
  ],
  [
    "error token decimal fraction",
    (summary) => withDiagnosisTokenChange(summary, { decimal: 1.5 }),
  ],
  [
    "error token decimal unsafe integer",
    (summary) =>
      withDiagnosisTokenChange(summary, {
        decimal: Number.MAX_SAFE_INTEGER + 2,
      }),
  ],
  [
    "error token malformed",
    (summary) => withDiagnosisTokenChange(summary, { malformed: "false" }),
  ],
  [
    "error token found",
    (summary) => withDiagnosisTokenChange(summary, { found: "true" }),
  ],
  [
    "finding coverage gaps",
    (summary) => withDiagnosisFindingChange(summary, { coverageGaps: [{}] }),
  ],
  [
    "finding missing omitted evidence count",
    (summary) => withDiagnosisFindingChange(summary, { evidenceOmitted: undefined }),
  ],
  [
    "finding negative omitted evidence count",
    (summary) => withDiagnosisFindingChange(summary, { evidenceOmitted: -1 }),
  ],
  [
    "finding fractional omitted evidence count",
    (summary) => withDiagnosisFindingChange(summary, { evidenceOmitted: 1.5 }),
  ],
  [
    "finding unsafe omitted evidence count",
    (summary) =>
      withDiagnosisFindingChange(summary, { evidenceOmitted: Number.MAX_SAFE_INTEGER + 1 }),
  ],
  [
    "finding recommended checks",
    (summary) =>
      withDiagnosisFindingChange(summary, { recommendedChecks: [42] }),
  ],
];

describe("event-log analysis report IPC boundary", () => {
  const scope = {
    sourceMode: "live" as const,
    window: [0, 1000] as [number, number],
    filters: ["level" as const],
  };
  const request = {
    sessionId: "analysis-session",
    revision: 7,
    totalEdges: 0,
    inputOrdinals: [1, 101],
    scope,
    coverageGaps: [] as EvtxCoverageGap[],
  };

  it("sends the event lower bound and record scope without raw filter text", async () => {
    const input = {
      ...request,
      scope: { ...scope, eventSince: 250, filters: ["recordScope" as const, "search" as const],
        searchText: "private query", machine: "PRIVATEHOST" },
    };
    vi.mocked(invoke).mockResolvedValueOnce("# Event Logs report");
    await renderEventLogAnalysisReport(input);
    expect(vi.mocked(invoke).mock.calls).toStrictEqual([["evtx_render_analysis_report", {
      sessionId: request.sessionId, revision: request.revision, inputOrdinals: request.inputOrdinals,
      scope: { sourceMode: "live", window: [0, 1000], eventSince: 250,
        filters: ["recordScope", "search"], chains: [] },
      coverageGaps: [],
    }]]);
  });

  it("writes Markdown through the command protecting the loaded source paths", async () => {
    const path = "C:/logs/report.md";
    const contents = "# Event Logs report";
    const sourcePaths = ["C:/logs/source.evtx", "C:/Logs/protected.evtx"];
    vi.mocked(invoke).mockResolvedValueOnce(null);
    await expect(writeEventLogMarkdownReport(path, contents, sourcePaths)).resolves.toBeUndefined();
    expect(vi.mocked(invoke).mock.calls).toStrictEqual([[
      "evtx_write_markdown_report", { path, contents, sourcePaths },
    ]]);
  });

  it("rejects an invalid Markdown write acknowledgement", async () => {
    vi.mocked(invoke).mockResolvedValueOnce(false);
    await expect(writeEventLogMarkdownReport("C:/logs/report.md", "# Event Logs report", []))
      .rejects.toThrow("Command 'evtx_write_markdown_report' returned an invalid response.");
  });

  it("sends only explicit report fields and the same bounded coverage as diagnosis", async () => {
    const coverageGaps: EvtxCoverageGap[] = [{
      source: "Application",
      kind: "provider",
      reason: "x".repeat(EVENT_LOG_DIAGNOSIS_COVERAGE_FIELD_BYTE_LIMIT + 100),
    }];
    const input = {
      ...request,
      coverageGaps,
      findings: ["# forged"],
      scope: { ...scope, machine: "PRIVATEHOST", searchText: "private query", chains: [{ members: ["PRIVATE"] }] },
    };
    vi.mocked(invoke)
      .mockResolvedValueOnce(makeValidDiagnosisSummary())
      .mockResolvedValueOnce("# Event Logs report");
    await diagnoseEventLogAnalysisSession(request.sessionId, coverageGaps);
    const bounded = (vi.mocked(invoke).mock.calls[0][1] as {
      coverageGaps: EvtxCoverageGap[];
    }).coverageGaps;
    expect(bounded).not.toEqual(coverageGaps);
    await expect(renderEventLogAnalysisReport(input)).resolves.toBe("# Event Logs report");
    expect(vi.mocked(invoke).mock.calls[1]).toStrictEqual([
      "evtx_render_analysis_report",
      {
        sessionId: "analysis-session",
        revision: 7,
        inputOrdinals: [1, 101],
        scope: { sourceMode: "live", window: [0, 1000], filters: ["level"], chains: [] },
        coverageGaps: bounded,
      },
    ]);
  });

  it.each([null, 42, { markdown: "# forged" }])("rejects a non-string native report reply %j", async (reply) => {
    vi.mocked(invoke).mockResolvedValueOnce(reply);
    await expect(renderEventLogAnalysisReport(request)).rejects.toThrow(
      "Command 'evtx_render_analysis_report' returned an invalid response.",
    );
  });
});

describe("event-log analysis diagnosis IPC boundary", () => {
  it("passes ordinary coverage gaps through without changing them", async () => {
    const coverageGaps: EvtxCoverageGap[] = [
      {
        source: "Application",
        kind: "provider",
        reason: "The provider description was unavailable.",
      },
    ];
    vi.mocked(invoke).mockResolvedValueOnce(makeValidDiagnosisSummary());

    await diagnoseEventLogAnalysisSession("analysis-session", coverageGaps);

    const payload = vi.mocked(invoke).mock.calls[0][1] as {
      coverageGaps: EvtxCoverageGap[];
    };
    expect(payload.coverageGaps).toBe(coverageGaps);
    expect(payload.coverageGaps).toEqual([
      {
        source: "Application",
        kind: "provider",
        reason: "The provider description was unavailable.",
      },
    ]);
  });

  it("cuts before a qualified remote host rather than exposing part of it", async () => {
    const remoteMachine = "Lab-[A].example";
    const label = "LAB-[A].EXAMPLE";
    const suffix = /…\[truncated:[0-9a-f]{16}\]$/u;
    const limit = EVENT_LOG_DIAGNOSIS_COVERAGE_FIELD_BYTE_LIMIT;
    const earlier = "Earlier refusal from " + label + "; ";
    const retainedPrefix = earlier + "🙂".repeat(3);
    const padding = "x".repeat(limit - 31 - 4 - 2 - new TextEncoder().encode(retainedPrefix).byteLength);
    const prefix = retainedPrefix + padding + ": ";
    const reason = prefix + label + ". " + "y".repeat(100);
    const ordinary: EvtxCoverageGap = {
      source: remoteMachine + "/Application", kind: "tailStart", reason,
    };
    vi.mocked(invoke).mockResolvedValueOnce(makeValidDiagnosisSummary());

    const distinctHost = { ...ordinary, remoteMachine, reason: prefix + label + ".different-network" + "y".repeat(100) };
    await diagnoseEventLogAnalysisSession("analysis-session", [ordinary, { ...ordinary, remoteMachine }, distinctHost]);

    const { coverageGaps } = vi.mocked(invoke).mock.calls[0][1] as { coverageGaps: EvtxCoverageGap[] };
    expect(coverageGaps[0]?.reason.replace(suffix, "")).toBe(prefix + label.slice(0, 4));
    expect(coverageGaps[1]).toMatchObject({
      source: ordinary.source, remoteMachine, reason: prefix + coverageGaps[0]?.reason.match(suffix)?.[0],
    });
    expect(coverageGaps[1]?.reason).toContain(earlier);
    expect(coverageGaps[2]?.reason.replace(suffix, "").endsWith(label.slice(0, 4))).toBe(true);
    expect(new TextEncoder().encode(coverageGaps[1]?.reason).byteLength).toBeLessThanOrEqual(limit);
  });

  it("hides a clipped remote host even when the reported name omits the DNS root dot", async () => {
    const remoteMachine = "Lab-Tail-A.example.";
    const limit = EVENT_LOG_DIAGNOSIS_COVERAGE_FIELD_BYTE_LIMIT;
    const prefix = "x".repeat(limit - 31 - 10 - 2) + ": ";
    const reason = prefix + "LAB-TAIL-A.EXAMPLE: refused " + "y".repeat(100);
    vi.mocked(invoke).mockResolvedValueOnce(makeValidDiagnosisSummary());

    await diagnoseEventLogAnalysisSession("analysis-session", [
      { source: remoteMachine + "/Application", remoteMachine, kind: "tailStart", reason },
    ]);

    const { coverageGaps } = vi.mocked(invoke).mock.calls[0][1] as { coverageGaps: EvtxCoverageGap[] };
    expect(coverageGaps[0]?.remoteMachine).toBe(remoteMachine);
    expect(coverageGaps[0]?.reason.replace(/…\[truncated:[0-9a-f]{16}\]$/u, "")).toBe(prefix);
  });

  it.each(["delivery", "diagnosis", "overflow"])("keeps the Live Tail refusal and total when compacting a full %s", async (order) => {
    const { mergeTailCoverageDelivery, mergeDiagnosisCoverageGaps } = await import("../workspaces/event-log/evtx-coverage");
    const source = "Application";
    const providers: EvtxCoverageGap[] = Array.from({ length: order === "overflow" ? 255 : 254 }, (_, i) => ({
      source, kind: "provider", eventRecordId: i + 1,
      reason: i === 0 ? "x".repeat(4097) : "No provider message",
    }));
    const refusal: EvtxCoverageGap = {
      source, kind: "accessDenied", unreadChannel: source, reason: "Polling read was refused",
    };
    const total: EvtxCoverageGap = {
      source, kind: "tailDiagnosticsCoalesced", coalescedCount: "2",
      reason: "2 additional live tail diagnostics were coalesced",
    };
    const delivery = mergeTailCoverageDelivery([], [...providers, refusal, total]);
    const merged = order === "delivery" ? delivery : mergeDiagnosisCoverageGaps([], [], [], delivery);
    expect(merged).toHaveLength(256);
    vi.mocked(invoke).mockResolvedValueOnce(makeValidDiagnosisSummary());
    await diagnoseEventLogAnalysisSession("analysis-session", merged);
    const { coverageGaps } = vi.mocked(invoke).mock.calls[0][1] as { coverageGaps: EvtxCoverageGap[] };
    expect(coverageGaps).toHaveLength(256);
    expect(coverageGaps[255]).toMatchObject({
      source: "diagnosis-input-projection", kind: "limit",
      reason: expect.stringMatching(order === "overflow"
        ? /compacted 1 oversized text field .*omitted 2 additional gaps/
        : /compacted 1 oversized text field .*omitted 1 original coverage gap/),
    });
    expect(coverageGaps.filter((gap) => gap.kind === "accessDenied" || gap.kind === "tailDiagnosticsCoalesced"))
      .toEqual(expect.arrayContaining([refusal, total]));
  });

  it("bounds oversized coverage fields and reports exact projection accounting", async () => {
    const oversized = "🙂".repeat(100_000);
    const coverageGaps: EvtxCoverageGap[] = Array.from(
      { length: 256 },
      (_, index) => ({
        source: index === 0 ? oversized : `source-${index}`,
        kind: "limit" as const,
        reason: index === 0 ? oversized : `reason-${index}`,
      }),
    );
    vi.mocked(invoke).mockResolvedValueOnce(makeValidDiagnosisSummary());

    await diagnoseEventLogAnalysisSession("analysis-session", coverageGaps);

    const payload = vi.mocked(invoke).mock.calls[0][1] as {
      coverageGaps: EvtxCoverageGap[];
    };
    const transported = payload.coverageGaps;
    expect(transported).toHaveLength(256);
    expect(
      new TextEncoder().encode(JSON.stringify(transported)).byteLength,
    ).toBeLessThanOrEqual(32 * 1024);
    expect(
      new TextEncoder().encode(transported[0].source).byteLength,
    ).toBeLessThanOrEqual(EVENT_LOG_DIAGNOSIS_COVERAGE_FIELD_BYTE_LIMIT);
    expect(
      new TextEncoder().encode(transported[0].reason).byteLength,
    ).toBeLessThanOrEqual(EVENT_LOG_DIAGNOSIS_COVERAGE_FIELD_BYTE_LIMIT);
    expect(transported[0].source).toMatch(/…\[truncated:[0-9a-f]{16}\]$/);
    expect(transported[0].reason).toMatch(/…\[truncated:[0-9a-f]{16}\]$/);
    expect(transported[255]).toEqual({
      source: "diagnosis-input-projection",
      kind: "limit",
      reason:
        "Diagnosis coverage transport compacted 2 oversized text fields " +
        "to 4096 UTF-8 bytes and omitted 1 original coverage gap to reserve this projection notice.",
    });
    expect(transported.some((gap) => gap.source === "source-255")).toBe(false);
    expect(coverageGaps[0].source).toBe(oversized);
    expect(coverageGaps[0].reason).toBe(oversized);
    expect(coverageGaps).toHaveLength(256);
  });

  it("bounds every nested provider field and counts each compacted field", async () => {
    const oversizedProvider = "Provider🙂".repeat(20_000);
    const coverageGaps: EvtxCoverageGap[] = Array.from(
      { length: 256 },
      (_, index) => ({
        source: `Application-${index}`,
        kind: "provider" as const,
        reason: "The provider description was unavailable.",
        providerMessage: {
          provider: `${oversizedProvider}-${index}`,
          stage: "formatMessage" as const,
          errorCode: 31_729,
        },
      }),
    );
    vi.mocked(invoke).mockResolvedValueOnce(makeValidDiagnosisSummary());

    await diagnoseEventLogAnalysisSession("analysis-session", coverageGaps);

    const payload = vi.mocked(invoke).mock.calls[0][1] as {
      coverageGaps: EvtxCoverageGap[];
    };
    const transported = payload.coverageGaps;
    expect(transported).toHaveLength(256);
    expect(
      new TextEncoder().encode(JSON.stringify(transported)).byteLength,
    ).toBeLessThanOrEqual(2 * 1024 * 1024);
    for (const gap of transported.slice(0, -1)) {
      expect(
        new TextEncoder().encode(gap.providerMessage?.provider ?? "")
          .byteLength,
      ).toBeLessThanOrEqual(EVENT_LOG_DIAGNOSIS_COVERAGE_FIELD_BYTE_LIMIT);
      expect(gap.providerMessage).toMatchObject({
        stage: "formatMessage",
        errorCode: 31_729,
      });
    }
    expect(transported[255]).toEqual({
      source: "diagnosis-input-projection",
      kind: "limit",
      reason:
        "Diagnosis coverage transport compacted 256 oversized text fields " +
        "to 4096 UTF-8 bytes and omitted 1 original coverage gap to reserve this projection notice.",
    });
    expect(coverageGaps[0].providerMessage?.provider).toBe(
      `${oversizedProvider}-0`,
    );
  });

  it("canonicalizes zero-padded EventRecordID text without changing its value", async () => {
    const padded = `${"0".repeat(1_000_000)}42`;
    const coverageGaps: EvtxCoverageGap[] = [
      {
        source: "Application",
        kind: "record",
        reason: "Example record gap",
        eventRecordId: 42,
        eventRecordIdText: padded,
      },
    ];
    vi.mocked(invoke).mockResolvedValueOnce(makeValidDiagnosisSummary());

    await diagnoseEventLogAnalysisSession("analysis-session", coverageGaps);

    const payload = vi.mocked(invoke).mock.calls[0][1] as {
      coverageGaps: EvtxCoverageGap[];
    };
    expect(payload.coverageGaps).toEqual([
      {
        source: "Application",
        kind: "record",
        reason: "Example record gap",
        eventRecordId: 42,
        eventRecordIdText: "42",
      },
    ]);
    expect(payload.coverageGaps).not.toBe(coverageGaps);
    expect(coverageGaps[0].eventRecordIdText).toBe(padded);
  });

  it("accepts provider-description-unavailable coverage state", async () => {
    const summary = makeValidDiagnosisSummary();
    summary.coverageGaps = [
      {
        ...summary.coverageGaps[0],
        state: "providerDescriptionUnavailable",
      },
    ];
    vi.mocked(invoke).mockResolvedValueOnce(summary);

    await expect(
      diagnoseEventLogAnalysisSession("analysis-session"),
    ).resolves.toBe(summary);
  });

  it("accepts coverage rows that echo the ordinals of the inputs they report", async () => {
    const summary = makeValidDiagnosisSummary();
    summary.coverageGaps = [{ ...summary.coverageGaps[0], inputIndices: [0, 3] }];
    vi.mocked(invoke).mockResolvedValueOnce(summary);

    await expect(
      diagnoseEventLogAnalysisSession("analysis-session"),
    ).resolves.toBe(summary);
  });

  it.each([
    ["a negative ordinal", [-1]],
    ["a fractional ordinal", [1.5]],
    ["a string ordinal", ["0"]],
    ["an ordinal past u32", [2 ** 32]],
    ["a non-array value", 0],
  ])("rejects coverage input ordinals with %s", async (_caseName, inputIndices) => {
    const summary = makeValidDiagnosisSummary();
    summary.coverageGaps = [
      { ...summary.coverageGaps[0], inputIndices: inputIndices as never },
    ];
    vi.mocked(invoke).mockResolvedValueOnce(summary);

    await expect(
      diagnoseEventLogAnalysisSession("analysis-session"),
    ).rejects.toThrow(
      "Command 'evtx_diagnose_analysis_session' returned an invalid response.",
    );
  });

  it.each(malformedDiagnosisCases)(
    "rejects malformed diagnosis summary %s",
    async (_caseName, mutateSummary) => {
      vi.mocked(invoke).mockResolvedValueOnce(
        mutateSummary(makeValidDiagnosisSummary()),
      );

      await expect(
        diagnoseEventLogAnalysisSession("analysis-session"),
      ).rejects.toThrow(
        "Command 'evtx_diagnose_analysis_session' returned an invalid response.",
      );
      expect(invoke).toHaveBeenCalledWith("evtx_diagnose_analysis_session", {
        sessionId: "analysis-session",
        coverageGaps: [],
      });
    },
  );
  it.each([null, 0, 101, 0xffff_ffff])("accepts a native diagnosis position of %s", async (inputRecordIndex) => {
    const value = { source: "Application.evtx", provider: "Provider", eventId: 75, recordId: 42, inputRecordIndex };
    const summary = withDiagnosisFindingChange(makeValidDiagnosisSummary(), { evidence: [{ kind: "event", value }] });
    vi.mocked(invoke).mockResolvedValueOnce(summary);
    await expect(diagnoseEventLogAnalysisSession("analysis-session")).resolves.toBe(summary);
  });

  it.each([undefined, -1, 0.5, "0", 0x1_0000_0000, Number.MAX_SAFE_INTEGER + 1])(
    "rejects missing or malformed native diagnosis position %s",
    async (inputRecordIndex) => {
      const value = {
        source: "Application.evtx", provider: "Provider", eventId: 75, recordId: 42,
        ...(inputRecordIndex === undefined ? {} : { inputRecordIndex }),
      };
      const summary = withDiagnosisFindingChange(makeValidDiagnosisSummary(), { evidence: [{ kind: "event", value }] });
      vi.mocked(invoke).mockResolvedValueOnce(summary);
      await expect(diagnoseEventLogAnalysisSession("analysis-session")).rejects.toThrow(
        "Command 'evtx_diagnose_analysis_session' returned an invalid response.",
      );
    },
  );

  it.each([
    { recordId: 42, fallbackIdentity: "abcdef0123456789".repeat(4) },
    { recordId: 0, fallbackIdentity: "[host:7294d77db181ded2]" + "abcdef0123456789".repeat(3) },
  ])("retains display evidence when a fallback cannot support navigation %j", async (identity) => {
    const value = { source: "Application.evtx", provider: "Provider", eventId: 75, inputRecordIndex: 0, ...identity };
    const summary = withDiagnosisFindingChange(makeValidDiagnosisSummary(), { evidence: [{ kind: "event", value }] });
    vi.mocked(invoke).mockResolvedValueOnce(summary);
    await expect(diagnoseEventLogAnalysisSession("analysis-session")).resolves.toBe(summary);
  });

  it("rejects unsafe numeric event identity that conflicts with recordIdText", async () => {
    const summary = makeValidDiagnosisSummary();
    summary.evidence = [
      ...summary.evidence,
      {
        kind: "event",
        value: {
          source: "Application.evtx",
          provider: "Provider",
          eventId: 75,
          inputRecordIndex: 0,
          recordId: Number("9007199254740992"),
          recordIdText: "0",
          fallbackIdentity: "fallback",
        },
      },
    ];
    summary.overview.evidenceCount = summary.evidence.length;
    vi.mocked(invoke).mockResolvedValueOnce(summary);

    await expect(
      diagnoseEventLogAnalysisSession("analysis-session"),
    ).rejects.toThrow(
      "Command 'evtx_diagnose_analysis_session' returned an invalid response.",
    );
  });
  it("rejects unsafe numeric event identity paired with a safe-range text id", async () => {
    const summary = makeValidDiagnosisSummary();
    summary.evidence = [
      ...summary.evidence,
      {
        kind: "event",
        value: {
          source: "Application.evtx",
          provider: "Provider",
          eventId: 75,
          inputRecordIndex: 0,
          recordId: Number("9007199254740992"),
          recordIdText: "42",
          fallbackIdentity: "fallback",
        },
      },
    ];
    summary.overview.evidenceCount = summary.evidence.length;
    vi.mocked(invoke).mockResolvedValueOnce(summary);

    await expect(
      diagnoseEventLogAnalysisSession("analysis-session"),
    ).rejects.toThrow(
      "Command 'evtx_diagnose_analysis_session' returned an invalid response.",
    );
  });

  it("accepts unsafe numeric event identity when lossless text is present", async () => {
    const summary = makeValidDiagnosisSummary();
    summary.evidence = [
      ...summary.evidence,
      {
        kind: "event",
        value: {
          source: "Application.evtx",
          provider: "Provider",
          eventId: 75,
          inputRecordIndex: 0,
          recordId: Number("9007199254740992"),
          recordIdText: "9007199254740993",
          fallbackIdentity: null,
        },
      },
    ];
    summary.overview.evidenceCount = summary.evidence.length;
    vi.mocked(invoke).mockResolvedValueOnce(summary);

    await expect(
      diagnoseEventLogAnalysisSession("analysis-session"),
    ).resolves.toBe(summary);
  });
  it("rejects an unsafe numeric event identity with mismatched lossless text", async () => {
    const summary = makeValidDiagnosisSummary();
    summary.evidence = [
      ...summary.evidence,
      {
        kind: "event",
        value: {
          source: "Application.evtx",
          provider: "Provider",
          eventId: 75,
          inputRecordIndex: 0,
          recordId: Number("9007199254740994"),
          recordIdText: "9007199254740993",
          fallbackIdentity: null,
        },
      },
    ];
    summary.overview.evidenceCount = summary.evidence.length;
    vi.mocked(invoke).mockResolvedValueOnce(summary);

    await expect(
      diagnoseEventLogAnalysisSession("analysis-session"),
    ).rejects.toThrow(
      "Command 'evtx_diagnose_analysis_session' returned an invalid response.",
    );
  });

  it("accepts authoritative diagnosis totals larger than bounded preview arrays", async () => {
    const summary = makeValidDiagnosisSummary();
    summary.overview.findingCount = 99;
    summary.overview.actionableFindingCount = 87;
    summary.overview.coverageGapCount = 81;
    summary.overview.evidenceCount = 412;
    summary.overview.correlationCount = 55;
    summary.overview.errorTokenEventCount = 23;
    vi.mocked(invoke).mockResolvedValueOnce(summary);

    await expect(
      diagnoseEventLogAnalysisSession("analysis-session"),
    ).resolves.toBe(summary);
  });

  it("rejects diagnosis overview totals smaller than their preview arrays", async () => {
    const summary = makeValidDiagnosisSummary();
    summary.overview.findingCount = 0;
    vi.mocked(invoke).mockResolvedValueOnce(summary);

    await expect(
      diagnoseEventLogAnalysisSession("analysis-session"),
    ).rejects.toThrow(
      "Command 'evtx_diagnose_analysis_session' returned an invalid response.",
    );
  });
  it("rejects a malformed backend response instead of exposing it as a diagnosis", async () => {
    vi.mocked(invoke).mockResolvedValueOnce({
      findings: [],
      evidence: [],
      coverageGaps: [],
      correlations: [],
    });

    await expect(
      diagnoseEventLogAnalysisSession("analysis-session"),
    ).rejects.toThrow(
      "Command 'evtx_diagnose_analysis_session' returned an invalid response.",
    );
  });

  it("rejects event diagnostics without source evidence", async () => {
    vi.mocked(invoke).mockResolvedValueOnce({
      findings: [],
      evidence: [],
      coverageGaps: [],
      correlations: [],
      events: [
        {
          evidence: [],
          family: "mdmEnrollment",
          findings: [],
          errorTokens: [],
        },
      ],
    });

    await expect(
      diagnoseEventLogAnalysisSession("analysis-session"),
    ).rejects.toThrow(
      "Command 'evtx_diagnose_analysis_session' returned an invalid response.",
    );
  });
  it("rejects nested evidence references that omit required event identity", async () => {
    vi.mocked(invoke).mockResolvedValueOnce({
      findings: [
        {
          findingId: "finding-1",
          class: "confirmedFailure",
          severity: "error",
          confidence: "high",
          title: "Enrollment failed",
          summary: "The event reports a failed enrollment.",
          evidence: [
            {
              kind: "event",
              value: {
                source: "Application.evtx",
                provider: "Provider",
                eventId: 75,
                inputRecordIndex: 0,
              },
            },
          ],
          evidenceOmitted: 0,
          coverageGaps: [],
          recommendedChecks: [],
        },
      ],
      evidence: [],
      coverageGaps: [],
      correlations: [],
      events: [],
    });

    await expect(
      diagnoseEventLogAnalysisSession("analysis-session"),
    ).rejects.toThrow(
      "Command 'evtx_diagnose_analysis_session' returned an invalid response.",
    );
  });

  it("accepts valid findings whose source message is empty", async () => {
    vi.mocked(invoke).mockResolvedValueOnce({
      findings: [
        {
          findingId: "finding-empty-summary",
          class: "confirmedFailure",
          severity: "error",
          confidence: "medium",
          title: "Event reports a failure",
          summary: "",
          evidence: [{ kind: "dsregcmdRaw", value: "provider evidence" }],
          evidenceOmitted: 0,
          coverageGaps: [],
          recommendedChecks: [],
        },
      ],
      evidence: [],
      coverageGaps: [],
      correlations: [],
      events: [],
      overview: {
        outcome: "confirmedFailure",
        headline: "Failure evidence is available.",
        findingCount: 1,
        actionableFindingCount: 1,
        coverageGapCount: 0,
        evidenceCount: 0,
        correlationCount: 0,
        errorTokenEventCount: 0,
      },
    });

    await expect(
      diagnoseEventLogAnalysisSession("analysis-session"),
    ).resolves.toMatchObject({
      findings: [{ findingId: "finding-empty-summary", summary: "" }],
    });
  });

  it("rejects actionable findings without evidence or coverage", async () => {
    vi.mocked(invoke).mockResolvedValueOnce({
      findings: [
        {
          findingId: "uncited-finding",
          class: "confirmedFailure",
          severity: "error",
          confidence: "high",
          title: "Uncited failure",
          summary: "No source was supplied.",
          evidence: [],
          evidenceOmitted: 0,
          coverageGaps: [],
          recommendedChecks: [],
        },
      ],
      evidence: [],
      coverageGaps: [],
      correlations: [],
      events: [],
    });

    await expect(
      diagnoseEventLogAnalysisSession("analysis-session"),
    ).rejects.toThrow(
      "Command 'evtx_diagnose_analysis_session' returned an invalid response.",
    );
  });
});

describe("event-log analysis append transport", () => {
  const sessionStatus = {
    sessionId: "analysis-session",
    revision: 1,
    totalItems: 1,
    eventItems: 1,
    logItems: 0,
    totalUnplaced: 0,
    totalEdges: 0,
    totalCoverageGaps: 0,
    finalized: false,
  };

  const recordWithIdentity = (
    eventRecordId: number,
    eventRecordIdText: string,
  ): EvtxRecord => ({
    id: 1,
    eventRecordId,
    eventRecordIdText,
    timestamp: "2026-08-18T12:00:00Z",
    timestampEpoch: 1_755_523_200_000,
    provider: "Provider",
    channel: "Application",
    eventId: 75,
    level: "Information",
    computer: "WIN-TEST",
    message: "Enrollment failed",
    eventData: [],
    rawXml: "",
    sourceLabel: "Application.evtx",
    originKind: "event",
  });

  it.each([
    [
      "an unsafe exact identity",
      Number("9007199254740993"),
      "9007199254740993",
      null,
    ],
    [
      "a projected decimal above u64",
      Number("18446744073709551616"),
      "18446744073709551616",
      9_000_000,
    ],
  ])(
    "uses a bounded numeric transport for %s",
    async (_caseName, numericId, exactId, originalSerializedBytes) => {
      const record = recordWithIdentity(numericId, exactId);
      vi.mocked(invoke).mockResolvedValueOnce(sessionStatus);

      await expect(
        appendEventLogAnalysisChunk("analysis-session", [
          { record, originalSerializedBytes },
        ]),
      ).resolves.toEqual(sessionStatus);
      expect(invoke).toHaveBeenCalledWith("evtx_append_analysis_chunk", {
        sessionId: "analysis-session",
        records: [
          {
            record: {
              ...record,
              eventRecordId: Number.MAX_SAFE_INTEGER + 1,
            },
            originalSerializedBytes,
          },
        ],
        entries: [],
      });
    },
  );

  it("rejects unsafe numeric identity paired with safe-range text before IPC", async () => {
    const record = recordWithIdentity(Number("9007199254740992"), "42");

    await expect(
      appendEventLogAnalysisChunk("analysis-session", [
        { record, originalSerializedBytes: null },
      ]),
    ).rejects.toThrow(
      "EventRecordID text must preserve an unsafe numeric identity.",
    );
    expect(invoke).not.toHaveBeenCalled();
  });

  it("preserves malformed record identity text for backend coverage", async () => {
    const record = recordWithIdentity(42, "not-decimal");
    vi.mocked(invoke).mockResolvedValueOnce(sessionStatus);

    await expect(
      appendEventLogAnalysisChunk("analysis-session", [
        { record, originalSerializedBytes: null },
      ]),
    ).resolves.toEqual(sessionStatus);
    expect(invoke).toHaveBeenCalledWith("evtx_append_analysis_chunk", {
      sessionId: "analysis-session",
      records: [{ record, originalSerializedBytes: null }],
      entries: [],
    });
  });

  it("transports text-log projection markers without changing the entry", async () => {
    const entry: LogEntry = {
      id: 7,
      lineNumber: 19,
      message: "Bounded projected message",
      component: "Example component",
      timestamp: 1_755_523_200_000,
      timestampDisplay: "08-18-2026 12:00:00.000",
      severity: "Info",
      thread: 42,
      threadDisplay: "42 (0x002A)",
      sourceFile: "example.log",
      format: "Ccm",
      filePath: "C:\\Logs\\example.log",
      timezoneOffset: 0,
    };
    vi.mocked(invoke).mockResolvedValueOnce(sessionStatus);

    await expect(
      appendEventLogAnalysisChunk(
        "analysis-session",
        [],
        [{ entry, originalSerializedBytes: 9_000_000 }],
      ),
    ).resolves.toEqual(sessionStatus);
    expect(invoke).toHaveBeenCalledWith("evtx_append_analysis_chunk", {
      sessionId: "analysis-session",
      records: [],
      entries: [{ entry, originalSerializedBytes: 9_000_000 }],
    });
  });
});

describe("event-log analysis timeline IPC boundary", () => {
  const page = {
    sessionId: "analysis-session",
    revision: 4,
    offset: 1,
    nextOffset: 2,
    serializedBytes: 4_096,
    totalItems: 3,
    eventItems: 3,
    logItems: 0,
    totalUnplaced: 0,
    totalEdges: 0,
    totalCoverageGaps: 0,
    items: [
      {
        timestampMs: 2,
        severity: "info",
        message: "Variable byte page row",
        origin: {
          kind: "event",
          stableId: "source|Application|record-2",
          source: "Application",
          machine: null,
          bundle: null,
          channel: "Application",
          provider: "Provider",
          processId: null,
          eventId: 1,
          recordId: 2,
        },
      },
    ],
    unplacedPreview: [],
    edgesPreview: [],
    coverageGapsPreview: [],
    coverageGapSources: null,
  };

  const nearLimitSource = () => "é".repeat(256 * 1024 - 16);

  async function firstPageSources(
    totalCoverageGaps: number,
    sources: { source: string }[],
    totalSources: number,
    coverageGapsPreview: { source: string; reason: string }[] = [],
  ) {
    vi.mocked(invoke).mockResolvedValueOnce({
      ...page, offset: 0, nextOffset: 1, serializedBytes: 600_000,
      totalCoverageGaps, coverageGapsPreview, coverageGapSources: { sources, totalSources },
    });
    const decoded = await queryEventLogAnalysisTimeline(page.sessionId, 0, 100);
    expect(decoded.items).toEqual(page.items);
    return decoded.coverageGapSources;
  }

  it("discards a distinct source total above the gap count", async () => {
    expect(await firstPageSources(1, [{ source: "event-1" }], 2)).toBeNull();
  });

  it("discards a zero source total when gaps exist", async () => {
    expect(await firstPageSources(1, [], 0)).toBeNull();
  });

  it("allows multiple gaps for one distinct source", async () => {
    const sources = [{ source: "event-1" }];
    const gaps = ["first", "second"].map(reason => ({ source: "event-1", reason }));
    expect(await firstPageSources(2, sources, 1, gaps)).toEqual({ sources, totalSources: 1 });
  });

  it("bounds the first-page source array by serialized UTF-8 bytes", async () => {
    const source = nearLimitSource();
    const retained = await firstPageSources(1, [{ source }], 1);
    expect(retained?.sources[0]?.source.length).toBe(source.length);
    const oversized = await firstPageSources(1, [{ source: source + "é".repeat(16) }], 1);
    expect(oversized === null).toBe(true);
  });

  it("preserves an unplaced message at 8192 UTF-8 bytes and the total before omissions", async () => {
    const message = "山".repeat(2730) + "é";
    expect(new TextEncoder().encode(message)).toHaveLength(8192);
    const row = { origin: page.items[0].origin, reason: "missingTimestamp", message };
    vi.mocked(invoke).mockResolvedValueOnce({
      ...page, offset: 0, nextOffset: 1, serializedBytes: 9216, totalUnplaced: 2, unplacedPreview: [row],
    });
    await expect(queryEventLogAnalysisTimeline("analysis-session", 0, 1)).resolves.toMatchObject({
      totalUnplaced: 2, unplacedPreview: [row],
    });
  });

  it.each([undefined, 42, "山".repeat(2730) + "éx"])("rejects invalid unplaced message %#", async (message) => {
    vi.mocked(invoke).mockResolvedValueOnce({
      ...page, offset: 0, nextOffset: 1, serializedBytes: 9216, totalUnplaced: 1,
      unplacedPreview: [{ origin: page.items[0].origin, reason: "missingTimestamp", message }],
    });
    await expect(queryEventLogAnalysisTimeline("analysis-session", 0, 1)).rejects.toThrow("unplaced[0].message");
  });

  it.each(["unplaced", "edges", "gaps"])(
    "enforces the native preview byte budget through %s including JSON escapes",
    async (through) => {
      const encoder = new TextEncoder();
      const bytes = (value: unknown) => encoder.encode(JSON.stringify(value)).byteLength;
      const unplacedPreview = Array.from({ length: 51 }, (_, index) => ({
        origin: {
          ...page.items[0].origin, recordId: index + 3,
          stableId: `source|Application|record-${index + 3}`,
        },
        reason: "missingTimestamp",
        message: index === 50 ? "Z" : "山\n".repeat(2_020),
      }));
      const edgesPreview = through === "unplaced" ? [] : [{
        id: "edge-2", fromId: "source|Application|record-1", toId: page.items[0].origin.stableId,
        key: { kind: "activityId", value: "{00000001-0000-0000-0000-000000000000}" },
        strength: "exact", confidence: "high", candidateIds: [], evidence: [],
        coverage: { state: "covered" },
      }];
      const coverageGapsPreview = through === "gaps" ? [{ source: "event-1", reason: "first" }] : [];
      const rows = [...unplacedPreview, ...edgesPreview, ...coverageGapsPreview];
      // The producer reserves 4 KiB and charges the serialized row plus a separator.
      const budget = 512 * 1024 - 4_096;
      const charge = () => rows.reduce((sum, row) => sum + bytes(row) + 1, 0);
      const tail = unplacedPreview[50];
      tail.message += "Z".repeat(budget - charge());
      expect(encoder.encode(tail.message).byteLength).toBeLessThanOrEqual(8_192);
      expect(charge()).toBe(budget);

      const query = async () => {
        const reply = {
          ...page, offset: 0, nextOffset: 1, serializedBytes: 600_000,
          totalUnplaced: unplacedPreview.length, totalEdges: edgesPreview.length,
          totalCoverageGaps: coverageGapsPreview.length,
          unplacedPreview, edgesPreview, coverageGapsPreview,
          coverageGapSources: {
            sources: coverageGapsPreview.map(({ source }) => ({ source })),
            totalSources: coverageGapsPreview.length,
          },
        };
        reply.serializedBytes = bytes(reply);
        vi.mocked(invoke).mockResolvedValueOnce(reply);
        const decoded = await queryEventLogAnalysisTimeline(page.sessionId, 0, 1);
        return decoded.unplacedPreview.length;
      };
      await expect(query()).resolves.toBe(unplacedPreview.length);
      // A newline costs the same raw UTF-8 byte as Z and one more byte on the wire.
      tail.message = "\n" + tail.message.slice(1);
      expect(charge()).toBe(budget + 1);
      await expect(query()).rejects.toBeInstanceOf(InvalidCommandResponseError);
    },
  );

  describe("gap source continuation IPC", () => {
    const request = { sessionId: page.sessionId, revision: page.revision, offset: 2 };
    const reply = { ...request, totalSources: 4, sources: [{ source: "event-257" }] };
    const query = () => queryEventLogAnalysisGapSources(page.sessionId, page.revision, 2);

    it("includes the continuation envelope in the UTF-8 byte limit", async () => {
      const sources = [{ source: nearLimitSource() }];
      const oversized = { ...reply, sources };
      const bytes = (value: unknown) => new TextEncoder().encode(JSON.stringify(value)).byteLength;
      expect(bytes(sources)).toBeLessThan(512 * 1024);
      expect(bytes(oversized)).toBeGreaterThan(512 * 1024);
      vi.mocked(invoke).mockResolvedValueOnce(oversized);
      await expect(query().then(() => undefined)).rejects.toBeInstanceOf(InvalidCommandResponseError);
    });

    it("rejects a null continuation as an invalid command response", async () => {
      vi.mocked(invoke).mockResolvedValueOnce(null);
      await expect(query()).rejects.toBeInstanceOf(InvalidCommandResponseError);
    });

    it("sends the session revision and source offset and decodes a short page", async () => {
      vi.mocked(invoke).mockResolvedValueOnce(reply);
      await expect(query()).resolves.toEqual(reply);
      expect(invoke).toHaveBeenCalledWith("evtx_query_analysis_gap_sources", request);
    });

    it.each([
      { sessionId: "" },
      { revision: -1 },
      { offset: 1.5 },
      { sessionId: "another-session" },
      { revision: request.revision + 1 },
      { offset: request.offset - 1 },
      { totalSources: Number.MAX_SAFE_INTEGER + 1 },
      { totalSources: 2 },
      { sources: [] },
      { sources: [{ source: "" }] },
      { sources: [{ source: "event-257" }, { source: "event-257" }] },
    ])("rejects an invalid continuation (%j)", async (override) => {
      vi.mocked(invoke).mockResolvedValueOnce({ ...reply, ...override });
      const pending = query();
      await expect(pending).rejects.toBeInstanceOf(InvalidCommandResponseError);
      await expect(pending).rejects.toThrow("Invalid event-log analysis response: gapSourcePage");
    });
  });

  it("decodes the first timeline page's structural gap sources", async () => {
    const coverageGapSources = {
      sources: [{ source: "correlation" }, { source: "event-257" }],
      totalSources: 257,
    };
    vi.mocked(invoke).mockResolvedValueOnce({
      ...page,
      offset: 0,
      nextOffset: 1,
      totalCoverageGaps: 257,
      coverageGapSources,
    });

    await expect(queryEventLogAnalysisTimeline("analysis-session", 0, 100)).resolves.toMatchObject({
      coverageGapSources,
    });
  });

  it.each([
    undefined,
    { sources: [{ source: "" }], totalSources: 1 },
    { sources: [{ source: "event-257" }, { source: "event-257" }], totalSources: 2 },
    { sources: [], totalSources: -1 },
  ])("keeps the timeline usable when structural gap sources are missing or invalid (%j)", async (coverageGapSources) => {
    vi.mocked(invoke).mockResolvedValueOnce({
      ...page,
      offset: 0,
      nextOffset: 1,
      coverageGapSources,
    });

    await expect(queryEventLogAnalysisTimeline("analysis-session", 0, 100)).resolves.toMatchObject({
      items: page.items,
      coverageGapSources: null,
    });
  });

  it("accepts a variable-size page with an exact next offset", async () => {
    vi.mocked(invoke).mockResolvedValueOnce(page);

    await expect(
      queryEventLogAnalysisTimeline("analysis-session", 1, 1_000),
    ).resolves.toMatchObject({ offset: 1, nextOffset: 2, totalItems: 3 });
  });

  it("rejects a page that does not advance to the next unread row", async () => {
    vi.mocked(invoke).mockResolvedValueOnce({ ...page, nextOffset: 3 });

    await expect(
      queryEventLogAnalysisTimeline("analysis-session", 1, 1_000),
    ).rejects.toThrow("Invalid event-log analysis response: page.nextOffset");
  });

  it.each([undefined, 0, 8 * 1024 * 1024 + 1])(
    "rejects invalid authoritative serialized page bytes %s",
    async (serializedBytes) => {
      const response = { ...page, serializedBytes };
      vi.mocked(invoke).mockResolvedValueOnce(response);

      await expect(
        queryEventLogAnalysisTimeline("analysis-session", 1, 1_000),
      ).rejects.toThrow(
        "Invalid event-log analysis response: page.serializedBytes",
      );
    },
  );
});

describe("event-log analysis window and edge IPC boundary", () => {
  const eventItem = (timestampMs: number, recordId: number) => ({
    timestampMs,
    severity: "info",
    message: `Windowed row ${recordId}`,
    origin: {
      kind: "event",
      stableId: `source|Application|record-${recordId}`,
      source: "Application",
      machine: null,
      bundle: null,
      channel: "Application",
      provider: "Provider",
      processId: null,
      eventId: 1,
      recordId,
    },
  });
  describe("origin replies for the submitted ID list", () => {
    const item = eventItem(100, 11);
    const id = item.origin.stableId;
    const other = eventItem(200, 12);
    const otherId = other.origin.stableId;
    const reply = {
      sessionId: "analysis-session", revision: 4, offset: 0, occurrenceOffset: 0,
      nextOffset: null, nextOccurrenceOffset: 0, omittedBy: null,
      items: [item], notFoundIds: [], serializedBytes: 2_048,
    };

    it("decodes 10,000 mixed origin results and resumes the final duplicate group", async () => {
      const misses = Array.from({ length: 9_999 }, (_, i) => `absent-${i}`);
      const ids = [...misses, id];
      const first = {
        ...reply, notFoundIds: misses, nextOffset: 9_999, nextOccurrenceOffset: 1,
        omittedBy: "rows", serializedBytes: 8 * 1024 * 1024,
      };
      const last = { ...reply, offset: 9_999, occurrenceOffset: 1, items: [eventItem(101, 11)] };
      vi.mocked(invoke).mockResolvedValueOnce(first).mockResolvedValueOnce(last);
      await expect(queryEventLogAnalysisTimelineOrigins(
        reply.sessionId, reply.revision, ids, 0, 0,
      )).resolves.toMatchObject(first);
      await expect(queryEventLogAnalysisTimelineOrigins(
        reply.sessionId, reply.revision, ids, first.nextOffset, first.nextOccurrenceOffset,
      )).resolves.toMatchObject(last);
    });

    it("rejects 10,001 combined origin results even for two requested IDs", async () => {
      vi.mocked(invoke).mockResolvedValueOnce({
        ...reply, items: Array(10_000).fill(item), notFoundIds: ["absent"],
      });
      await expect(queryEventLogAnalysisTimelineOrigins(
        reply.sessionId, reply.revision, [id, "absent"], 0, 0,
      )).rejects.toThrow("originPage results");
    });

    it("rejects an origin request over 10,000 IDs even when all IDs repeat", async () => {
      vi.mocked(invoke).mockResolvedValueOnce(reply);
      await expect(queryEventLogAnalysisTimelineOrigins(
        reply.sessionId, reply.revision, Array(10_001).fill(id), 0, 0,
      )).rejects.toBeInstanceOf(InvalidCommandResponseError);
    });

    it("rejects an origin reply over 8 MiB", async () => {
      vi.mocked(invoke).mockResolvedValueOnce({ ...reply, serializedBytes: 8 * 1024 * 1024 + 1 });
      await expect(queryEventLogAnalysisTimelineOrigins(
        reply.sessionId, reply.revision, [id], 0, 0,
      )).rejects.toBeInstanceOf(InvalidCommandResponseError);
    });

    it("rejects a one-hit continuation beyond the native u32 occurrence range", async () => {
      vi.mocked(invoke).mockResolvedValueOnce({
        ...reply, occurrenceOffset: 0xffff_ffff, nextOffset: 0,
        nextOccurrenceOffset: 0x1_0000_0000, omittedBy: "bytes",
      });
      await expect(queryEventLogAnalysisTimelineOrigins(
        reply.sessionId, reply.revision, [id], 0, 0xffff_ffff,
      )).rejects.toBeInstanceOf(InvalidCommandResponseError);
    });

    it("rejects a hit matching only a later mutation of the caller's ID list", async () => {
      const ids = [id];
      vi.mocked(invoke).mockResolvedValueOnce({ ...reply, items: [other] });
      const pending = queryEventLogAnalysisTimelineOrigins(reply.sessionId, reply.revision, ids, 0, 0);
      ids[0] = otherId;
      await expect(pending).rejects.toBeInstanceOf(InvalidCommandResponseError);
    });

    it("rejects an empty terminal reply while one distinct ID remains", async () => {
      vi.mocked(invoke).mockResolvedValueOnce({ ...reply, offset: 1, items: [] });
      await expect(queryEventLogAnalysisTimelineOrigins(
        reply.sessionId, reply.revision, [otherId, id, otherId, id], 1, 0,
      )).rejects.toBeInstanceOf(InvalidCommandResponseError);
    });

    it("keeps both hits for the remaining ID and skips repetitions of the processed prefix", async () => {
      const matches = { ...reply, offset: 1, items: [item, eventItem(101, 11)] };
      vi.mocked(invoke).mockResolvedValueOnce(matches);
      await expect(queryEventLogAnalysisTimelineOrigins(
        reply.sessionId, reply.revision, [otherId, id, otherId, id], 1, 0,
      )).resolves.toMatchObject(matches);
    });
  });

  it("sends the revision and cursor and keeps explicit missing origin IDs", async () => {
    const item = eventItem(100, 11);
    const reply = {
      sessionId: "analysis-session",
      revision: 4,
      offset: 0,
      occurrenceOffset: 0,
      nextOffset: null,
      nextOccurrenceOffset: 0,
      omittedBy: null,
      items: [item],
      notFoundIds: ["absent"],
      serializedBytes: 2_048,
    };
    const originIds = [item.origin.stableId, "absent"];
    vi.mocked(invoke).mockResolvedValueOnce(reply);
    await expect(
      queryEventLogAnalysisTimelineOrigins("analysis-session", 4, originIds, 0, 0),
    ).resolves.toMatchObject(reply);
    expect(invoke).toHaveBeenCalledWith("evtx_query_analysis_timeline_origins", {
      sessionId: "analysis-session",
      revision: 4,
      originIds,
      offset: 0,
      occurrenceOffset: 0,
    });
  });

  it.each([
    ["results", { notFoundIds: [""] }],
    ["continuation", { nextOccurrenceOffset: 1 }],
  ] as const)("classifies invalid origin %s as a malformed reply", async (part, override) => {
    const item = eventItem(100, 11);
    vi.mocked(invoke).mockResolvedValueOnce({
      sessionId: "analysis-session", revision: 4, offset: 0, occurrenceOffset: 0,
      nextOffset: null, nextOccurrenceOffset: 0, omittedBy: null,
      items: [item], notFoundIds: [], serializedBytes: 2_048, ...override,
    });
    const pending = queryEventLogAnalysisTimelineOrigins("analysis-session", 4, [item.origin.stableId], 0, 0);
    await expect(pending).rejects.toThrow(`Invalid event-log analysis response: originPage ${part}`);
    await expect(pending).rejects.toBeInstanceOf(InvalidCommandResponseError);
  });

  it.each(["item", "byte count"])("does not treat a malformed origin %s as a transport error", async (part) => {
    const item = eventItem(100, 11);
    vi.mocked(invoke).mockResolvedValueOnce({
      sessionId: "analysis-session", revision: 4, offset: 0, occurrenceOffset: 0,
      nextOffset: null, nextOccurrenceOffset: 0, omittedBy: null, notFoundIds: [],
      items: part === "item" ? [{ ...item, severity: "invalid" }] : [item],
      serializedBytes: part === "byte count" ? 0 : 2_048,
    });
    await expect(queryEventLogAnalysisTimelineOrigins("analysis-session", 4, [item.origin.stableId], 0, 0))
      .rejects.toBeInstanceOf(InvalidCommandResponseError);
  });

  it.each([
    { sessionId: "another-session" },
    { revision: 5 },
    { offset: 0, notFoundIds: ["absent"] },
    { occurrenceOffset: 1 },
  ])("rejects an origin reply for a different request (%j)", async (override) => {
    const item = eventItem(100, 11);
    vi.mocked(invoke).mockResolvedValueOnce({
      sessionId: "analysis-session", revision: 4, offset: 1, occurrenceOffset: 0,
      nextOffset: null, nextOccurrenceOffset: 0, omittedBy: null,
      items: [item], notFoundIds: [], serializedBytes: 2_048, ...override,
    });
    await expect(queryEventLogAnalysisTimelineOrigins(
      "analysis-session", 4, ["absent", item.origin.stableId], 1, 0,
    )).rejects.toBeInstanceOf(InvalidCommandResponseError);
  });

  describe("origin lookup request coverage", () => {
    const first = eventItem(100, 11);
    const repeat = eventItem(101, 11);
    const last = eventItem(200, 12);
    const id = first.origin.stableId;
    const ids = ["prior", id, id, "absent", "prior", last.origin.stableId, id];
    const complete = { items: [first, last], notFoundIds: ["absent"] };
    const capped = { nextOffset: 5, omittedBy: "bytes" };

    function query(reply: object, offset = 1, occurrenceOffset = 0) {
      vi.mocked(invoke).mockResolvedValueOnce({
        sessionId: "analysis-session", revision: 4, offset, occurrenceOffset,
        nextOffset: null, nextOccurrenceOffset: 0, omittedBy: null,
        items: [], notFoundIds: [], serializedBytes: 2_048, ...reply,
      });
      return queryEventLogAnalysisTimelineOrigins("analysis-session", 4, ids, offset, occurrenceOffset);
    }

    it.each([
      ["stalled cursor", { ...capped, nextOffset: 1 }],
      ["backwards cursor", { ...capped, nextOffset: 0 }],
      ["cursor past the final ID", { ...complete, ...capped, nextOffset: ids.length }],
      ["cursor on a repeated ID", { ...capped, items: [first], nextOffset: 2 }],
      ["wrong partial occurrence count", { ...complete, ...capped, nextOccurrenceOffset: 2 }],
      ["row beyond the cursor", { ...complete, ...capped }],
      ["skipped ID before the cursor", { ...capped, items: [first] }],
      ["unaccounted terminal ID", { ...complete, items: [first] }],
      ["unrelated row", { ...complete, items: [first, last, eventItem(300, 13)] }],
      ["unrelated miss", { ...complete, notFoundIds: ["absent", "other"] }],
      ["already consumed miss", { ...complete, notFoundIds: ["absent", "prior"] }],
      ["found and missing ID", { ...complete, notFoundIds: ["absent", id] }],
      ["duplicate miss", { ...complete, notFoundIds: ["absent", "absent"] }],
    ] as const)("rejects a reply with a %s", async (_name, reply) => {
      await expect(query(reply)).rejects.toBeInstanceOf(InvalidCommandResponseError);
    });

    it("rejects a miss or a nonadvancing occurrence for a resumed ID", async () => {
      await expect(query({ items: [last], notFoundIds: [id, "absent"] }, 1, 2))
        .rejects.toBeInstanceOf(InvalidCommandResponseError);
      await expect(query({ ...capped, nextOffset: 1, nextOccurrenceOffset: 2 }, 1, 2))
        .rejects.toBeInstanceOf(InvalidCommandResponseError);
    });

    it("skips duplicate IDs from this page and the consumed prefix", async () => {
      const reply = { ...capped, items: [first], notFoundIds: ["absent"] };
      await expect(query(reply)).resolves.toMatchObject(reply);
      await expect(query({ items: [last] }, 5)).resolves.toMatchObject({ items: [last] });
    });

    it("counts occurrences only for the ID being continued", async () => {
      const resumed = { ...capped, items: [first, repeat], nextOffset: 1, nextOccurrenceOffset: 4 };
      await expect(query(resumed, 1, 2)).resolves.toMatchObject(resumed);
      const later = { ...complete, ...capped, nextOccurrenceOffset: 1 };
      await expect(query(later, 1, 2)).resolves.toMatchObject(later);
    });

    it("counts a miss as progress and accepts an exhausted suffix", async () => {
      const misses = { ...capped, notFoundIds: ["absent"] };
      await expect(query(misses, 3)).resolves.toMatchObject(misses);
      await expect(query({}, 6)).resolves.toMatchObject({ items: [], notFoundIds: [], nextOffset: null });
      await expect(query({}, ids.length)).resolves.toMatchObject({ nextOffset: null });
    });
  });

  const windowReply = {
    sessionId: "analysis-session",
    revision: 4,
    startMs: 100,
    endMs: 300,
    offset: 10,
    nextOffset: 12,
    totalItems: 50,
    windowItems: 5,
    windowItemsBeforeCenter: 1,
    omittedItems: 3,
    items: [eventItem(100, 11), eventItem(300, 12)],
    serializedBytes: 2_048,
  };
  const edge = (id: string) => ({
    id,
    fromId: "source|Application|record-1",
    toId: "source|Application|record-2",
    key: { kind: "activityId", value: "{00000001-0000-0000-0000-000000000000}" },
    strength: "exact",
    confidence: "high",
    candidateIds: [],
    evidence: [],
    coverage: { state: "covered" },
  });
  const edgeReply = {
    sessionId: "analysis-session",
    revision: 4,
    offset: 2,
    nextOffset: 4,
    totalEdges: 6,
    edges: [edge("edge-2"), edge("edge-3")],
    serializedBytes: 1_024,
  };

  const reportInput = {
    sessionId: edgeReply.sessionId,
    revision: 4,
    totalEdges: 2,
    inputOrdinals: [0, 1],
    scope: { sourceMode: "live" as const, window: null, filters: [] },
    coverageGaps: [],
  };
  const first = { ...edgeReply, offset: 0, nextOffset: 1, totalEdges: 2, edges: [edge("first")] };
  const last = {
    ...first, offset: 1, nextOffset: null,
    edges: [{ ...edge("veto"), strength: "ambiguous", confidence: "unknown" }],
  };

  it.each([0, 2])("skips every report command when already cancelled with %i edges", async (totalEdges) => {
    const controller = new AbortController();
    controller.abort();
    await expect(renderEventLogAnalysisReport({ ...reportInput, totalEdges }, controller.signal))
      .rejects.toMatchObject({ name: "AbortError" });
    expect(invoke).not.toHaveBeenCalled();
  });

  it.each([1, 2])("stops at the pending first report page when cancelled with %i edges", async (totalEdges) => {
    const controller = new AbortController();
    const page = { ...first, totalEdges, nextOffset: totalEdges === 1 ? null : 1 };
    let finish!: (value: typeof page) => void;
    const pending = new Promise<typeof page>((resolve) => { finish = resolve; });
    vi.mocked(invoke).mockResolvedValueOnce(pending);
    const report = renderEventLogAnalysisReport({ ...reportInput, totalEdges }, controller.signal);
    expect(invoke).toHaveBeenCalledTimes(1);
    controller.abort();
    finish(page);
    await expect(report).rejects.toMatchObject({ name: "AbortError" });
    expect(vi.mocked(invoke).mock.calls.map(([name]) => name)).toEqual([
      "evtx_query_analysis_edges",
    ]);
  });

  it("waits for the final veto before sending report chains", async () => {
    vi.mocked(invoke).mockResolvedValueOnce(first).mockResolvedValueOnce(last).mockResolvedValueOnce("report");
    await renderEventLogAnalysisReport(reportInput);
    expect(invoke).toHaveBeenNthCalledWith(3, "evtx_render_analysis_report",
      expect.objectContaining({ scope: { ...reportInput.scope, chains: [] } }));
  });

  it("sends the member IDs and both evidence references across report pages", async () => {
    vi.mocked(invoke).mockResolvedValueOnce(first)
      .mockResolvedValueOnce({ ...last, edges: [edge("second")] }).mockResolvedValueOnce("report");
    await renderEventLogAnalysisReport(reportInput);
    expect(invoke).toHaveBeenNthCalledWith(3, "evtx_render_analysis_report",
      expect.objectContaining({
        scope: { ...reportInput.scope, chains: [
          { strength: "exact", members: [edge("a").fromId, edge("a").toId], edgeOffsets: [0, 1] },
        ] },
      }));
  });

  it.each([
    { revision: 5 },
    { sessionId: "foreign" },
    { offset: 0, nextOffset: 1 },
    { totalEdges: 3, nextOffset: 2 },
  ])("rejects mismatched report edge pages %j", async (change) => {
    vi.mocked(invoke).mockResolvedValueOnce(first).mockResolvedValueOnce({ ...last, ...change });
    await expect(renderEventLogAnalysisReport(reportInput)).rejects.toThrow();
    expect(vi.mocked(invoke).mock.calls.map(([name]) => name)).toEqual([
      "evtx_query_analysis_edges", "evtx_query_analysis_edges",
    ]);
  });

  it("invokes the window command with camelCase arguments and accepts an inclusive-bound reply", async () => {
    vi.mocked(invoke).mockResolvedValueOnce(windowReply);

    await expect(
      queryEventLogAnalysisTimelineWindow("analysis-session", 100, 300, 500),
    ).resolves.toMatchObject({
      offset: 10,
      nextOffset: 12,
      windowItems: 5,
      omittedItems: 3,
    });
    expect(invoke).toHaveBeenCalledWith("evtx_query_analysis_timeline_window", {
      sessionId: "analysis-session",
      startMs: 100,
      endMs: 300,
      limit: 500,
    });
  });

  it("accepts an empty window and a fully returned window", async () => {
    vi.mocked(invoke).mockResolvedValueOnce({
      ...windowReply,
      items: [],
      windowItems: 0,
      windowItemsBeforeCenter: 0,
      omittedItems: 0,
      nextOffset: null,
    });
    await expect(
      queryEventLogAnalysisTimelineWindow("analysis-session", 100, 300, 10),
    ).resolves.toMatchObject({ items: [], nextOffset: null });

    vi.mocked(invoke).mockResolvedValueOnce({
      ...windowReply,
      windowItems: 2,
      omittedItems: 0,
      nextOffset: null,
    });
    await expect(
      queryEventLogAnalysisTimelineWindow("analysis-session", 100, 300, 10),
    ).resolves.toMatchObject({ omittedItems: 0, nextOffset: null });
  });

  it.each([
    ["includes omitted rows before the midpoint", 100, 150, 4],
    ["excludes rows tied at the midpoint", 200, 200, 0],
  ] as const)("preserves the window count that %s", async (_label, first, second, windowItemsBeforeCenter) => {
    vi.mocked(invoke).mockResolvedValueOnce({
      ...windowReply,
      items: [eventItem(first, 11), eventItem(second, 12)],
      windowItemsBeforeCenter,
    });

    await expect(
      queryEventLogAnalysisTimelineWindow("analysis-session", 100, 300, 2),
    ).resolves.toMatchObject({ windowItemsBeforeCenter });
  });

  it.each([
    ["midpoint count", { windowItemsBeforeCenter: 0 }],
    ["items array", { items: null }],
    ["item", { items: [{ ...eventItem(100, 11), severity: "invalid" }, eventItem(300, 12)] }],
  ] as const)("does not treat a malformed window %s as a transport error", async (_part, patch) => {
    vi.mocked(invoke).mockResolvedValueOnce({ ...windowReply, ...patch });

    await expect(
      queryEventLogAnalysisTimelineWindow("analysis-session", 100, 300, 500),
    ).rejects.toBeInstanceOf(InvalidCommandResponseError);
  });

  it.each([
    ["a missing midpoint count", { windowItemsBeforeCenter: undefined }],
    ["a fractional midpoint count", { windowItemsBeforeCenter: 1.5 }],
    ["a midpoint count larger than the window", { windowItemsBeforeCenter: 6 }],
    ["a midpoint count below the returned prefix count", { windowItemsBeforeCenter: 0 }],
    ["more pre-center rows than the prefix and omitted rows allow", { windowItemsBeforeCenter: 5 }],
    ["an omitted pre-center row after a midpoint tie", {
      items: [eventItem(100, 11), eventItem(200, 12)],
      windowItemsBeforeCenter: 2,
    }],
    ["an item outside the closed window", { items: [eventItem(301, 12)] }],
    ["a left-out count that does not add up", { omittedItems: 2 }],
    ["a continuation that skips rows", { nextOffset: 13 }],
    ["a continuation with nothing left out", { omittedItems: 0, windowItems: 2 }],
    ["an inverted window", { startMs: 400 }],
    ["a window past the end of the timeline", { totalItems: 12 }],
    ["omitted rows with no rows returned", { items: [], windowItems: 3, omittedItems: 3, nextOffset: 10 }],
  ])("rejects a window reply with %s", async (_label, patch) => {
    vi.mocked(invoke).mockResolvedValueOnce({ ...windowReply, ...patch });

    await expect(
      queryEventLogAnalysisTimelineWindow("analysis-session", 100, 300, 500),
    ).rejects.toThrow("Invalid event-log analysis response: window.");
  });

  it.each([
    ["window", ""],
    ["edge", ""],
  ])("rejects an empty sessionId on a %s reply", async (kind) => {
    if (kind === "window") {
      vi.mocked(invoke).mockResolvedValueOnce({ ...windowReply, sessionId: "" });
      await expect(
        queryEventLogAnalysisTimelineWindow("analysis-session", 100, 300, 500),
      ).rejects.toThrow("window.sessionId");
    } else {
      vi.mocked(invoke).mockResolvedValueOnce({ ...edgeReply, sessionId: "" });
      await expect(
        queryEventLogAnalysisEdges("analysis-session", 2, 1_000),
      ).rejects.toThrow("edgePage.sessionId");
    }
  });

  it.each([
    ["startMs", { startMs: 100.5 }],
    ["endMs", { endMs: 300.5 }],
  ])(
    "rejects a non-integer %s only through the integer check",
    async (field, patch) => {
      // Every other consistency rule still holds for these replies.
      vi.mocked(invoke).mockResolvedValueOnce({ ...windowReply, ...patch });

      await expect(
        queryEventLogAnalysisTimelineWindow("analysis-session", 100, 300, 500),
      ).rejects.toThrow(
        `Invalid event-log analysis response: window.${field}`,
      );
    },
  );

  it("rejects a window reply with a zero authoritative byte count", async () => {
    vi.mocked(invoke).mockResolvedValueOnce({ ...windowReply, serializedBytes: 0 });

    await expect(
      queryEventLogAnalysisTimelineWindow("analysis-session", 100, 300, 500),
    ).rejects.toThrow("serializedBytes");
  });

  it("accepts an empty edge page clamped to the end", async () => {
    vi.mocked(invoke).mockResolvedValueOnce({
      ...edgeReply,
      offset: 6,
      nextOffset: null,
      edges: [],
    });

    await expect(
      queryEventLogAnalysisEdges("analysis-session", 9, 2),
    ).resolves.toMatchObject({ offset: 6, totalEdges: 6, nextOffset: null, edges: [] });
  });

  it("rejects an edge page that starts before the requested offset", async () => {
    vi.mocked(invoke).mockResolvedValueOnce(edgeReply);

    await expect(
      queryEventLogAnalysisEdges("analysis-session", 4, 2),
    ).rejects.toThrow("Invalid event-log analysis response: edgePage.offset");
  });

  it("rejects a terminal edge page that skips the requested offset", async () => {
    vi.mocked(invoke).mockResolvedValueOnce({
      ...edgeReply,
      offset: 4,
      nextOffset: null,
      edges: [edge("edge-4"), edge("edge-5")],
    });

    await expect(
      queryEventLogAnalysisEdges("analysis-session", 2, 2),
    ).rejects.toThrow("Invalid event-log analysis response: edgePage.offset");
  });

  it("invokes the edge command and accepts an exact next offset", async () => {
    vi.mocked(invoke).mockResolvedValueOnce(edgeReply);

    await expect(
      queryEventLogAnalysisEdges("analysis-session", 2, 1_000),
    ).resolves.toMatchObject({ offset: 2, nextOffset: 4, totalEdges: 6 });
    expect(invoke).toHaveBeenCalledWith("evtx_query_analysis_edges", {
      sessionId: "analysis-session",
      offset: 2,
      limit: 1_000,
    });
  });

  it.each([
    ["a next offset that skips an edge", { nextOffset: 5 }],
    ["a missing next offset before the end", { nextOffset: null }],
    ["a next offset at the end", { totalEdges: 4, nextOffset: 4 }],
    ["an empty page before the end", { edges: [] }],
    ["an edge page past the total", { totalEdges: 3 }],
  ])("rejects an edge reply with %s", async (_label, patch) => {
    vi.mocked(invoke).mockResolvedValueOnce({ ...edgeReply, ...patch });

    await expect(
      queryEventLogAnalysisEdges("analysis-session", 2, 1_000),
    ).rejects.toThrow("Invalid event-log analysis response: edgePage.");
  });
});

describe("event-log session id rules shared with the backend", () => {
  const status = {
    revision: 0,
    totalItems: 0,
    eventItems: 0,
    logItems: 0,
    totalUnplaced: 0,
    totalEdges: 0,
    totalCoverageGaps: 0,
    finalized: false,
  };
  const accepted: Array<[string, string]> = [
    ["a 128-byte ASCII id", "a".repeat(128)],
    ["a 42-character id of 3-byte characters (126 bytes)", "\u20ac".repeat(42)],
  ];
  const rejected: Array<[string, string]> = [
    ["a 129-byte ASCII id", "a".repeat(129)],
    ["a 43-character id of 3-byte characters (129 bytes)", "\u20ac".repeat(43)],
    ["an id with a C0 control character", "abc\u0007def"],
    ["an id with DEL", "abc\u007fdef"],
    ["an id with a C1 control character", "abc\u0085def"],
    ["an empty id", ""],
  ];

  it("counts UTF-8 bytes, not UTF-16 units, in the fixtures", () => {
    expect("\u20ac".repeat(43).length).toBe(43);
    expect(new TextEncoder().encode("\u20ac".repeat(43)).length).toBe(129);
  });

  it.each(accepted)("analysis status decoder accepts %s", async (_l, sessionId) => {
    vi.mocked(invoke).mockResolvedValueOnce({ ...status, sessionId });
    await expect(createEventLogAnalysisSession()).resolves.toMatchObject({
      sessionId,
    });
  });

  it.each(rejected)("analysis status decoder rejects %s", async (_l, sessionId) => {
    vi.mocked(invoke).mockResolvedValueOnce({ ...status, sessionId });
    await expect(createEventLogAnalysisSession()).rejects.toThrow(
      "status.sessionId",
    );
  });

  it.each(rejected)("analysis window decoder rejects %s", async (_l, sessionId) => {
    vi.mocked(invoke).mockResolvedValueOnce({
      sessionId,
      revision: 1,
      startMs: 0,
      endMs: 1,
      offset: 0,
      nextOffset: null,
      totalItems: 0,
      windowItems: 0,
      windowItemsBeforeCenter: 0,
      omittedItems: 0,
      items: [],
      serializedBytes: 100,
    });
    await expect(
      queryEventLogAnalysisTimelineWindow("analysis-session", 0, 1, 10),
    ).rejects.toThrow("window.sessionId");
  });

  it.each(rejected)("analysis edge decoder rejects %s", async (_l, sessionId) => {
    vi.mocked(invoke).mockResolvedValueOnce({
      sessionId,
      revision: 1,
      offset: 0,
      nextOffset: null,
      totalEdges: 0,
      edges: [],
      serializedBytes: 100,
    });
    await expect(
      queryEventLogAnalysisEdges("analysis-session", 0, 10),
    ).rejects.toThrow("edgePage.sessionId");
  });

  it.each(accepted)("export decoder accepts %s", async (_l, sessionId) => {
    vi.mocked(invoke).mockResolvedValueOnce({ sessionId, records: 1, bytes: 10 });
    await expect(finalizeEventLogExportSession("export-1")).resolves.toEqual({
      sessionId,
      records: 1,
      bytes: 10,
    });
  });

  it.each(rejected)("export decoder rejects %s", async (_l, sessionId) => {
    vi.mocked(invoke).mockResolvedValueOnce({ sessionId, records: 1, bytes: 10 });
    await expect(finalizeEventLogExportSession("export-1")).rejects.toThrow();
  });
});

describe("tail watcher command tokens", () => {
  it("passes the same source token to all four controls", async () => {
    vi.mocked(invoke).mockResolvedValue(undefined);
    const token = { sourceSessionId: "synthetic-session", watchEpoch: 7 };
    await startTail("/synthetic/firewall.log", { firewallControl: token });
    await pauseTail("/synthetic/firewall.log", token);
    await resumeTail("/synthetic/firewall.log", token);
    await stopTail("/synthetic/firewall.log", token);
    for (const command of ["start_tail", "pause_tail", "resume_tail", "stop_tail"]) {
      expect(invoke).toHaveBeenCalledWith(command, expect.objectContaining({ firewallControl: token }));
    }
  });

  it("passes the captured ordinary epoch to all four controls", async () => {
    vi.mocked(invoke).mockResolvedValue(undefined);
    const path = "/logs/ordinary.log";
    const epoch = 7;
    const ordinaryTailSeed = "accepted-native-seed";
    await startTail(path, { ordinaryWatchEpoch: epoch, ordinaryTailSeed });
    await pauseTail(path, epoch);
    await resumeTail(path, epoch);
    await stopTail(path, epoch);
    expect(invoke).toHaveBeenCalledWith("start_tail", {
      path, ordinaryWatchEpoch: epoch, ordinaryTailSeed,
    });
    for (const command of ["pause_tail", "resume_tail", "stop_tail"]) {
      expect(invoke).toHaveBeenCalledWith(command, { path, ordinaryWatchEpoch: epoch });
    }
  });

  it("allocates watch epochs through native IPC and rejects invalid responses", async () => {
    vi.mocked(invoke).mockResolvedValueOnce(7).mockResolvedValueOnce(0);
    await expect(allocateTailWatchEpoch()).resolves.toBe(7);
    expect(invoke).toHaveBeenCalledWith("allocate_tail_watch_epoch", undefined);
    await expect(allocateTailWatchEpoch()).rejects.toThrow();
  });
});

describe("firewall timeline invoke boundary", () => {
  it.each(["sourceChanged", "generationUnverifiable", "readDecodeFailure", "invalidIndexContext"])("preserves %s before generic error normalization", async reason => {
    const error = { kind: "firewallSource", sourceIdx: 0, path: "/synthetic/firewall.log", reason };
    vi.mocked(invoke).mockRejectedValueOnce(error);
    await expect(buildTimeline([{ path: error.path }])).rejects.toEqual(error);
  });
});
