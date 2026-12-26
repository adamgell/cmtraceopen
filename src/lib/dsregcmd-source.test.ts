import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { deferred } from "../test-utils/deferred";
import { getMdmState } from "../workspaces/dsregcmd/dsregcmd-verdict";
import {
  analyzeDsregcmdPath,
  analyzeDsregcmdSource,
  analyzeDsregcmdText,
  refreshCurrentDsregcmdSource,
} from "./dsregcmd-source";
import { useDsregcmdStore } from "../workspaces/dsregcmd/dsregcmd-store";
import { analysisResult } from "../workspaces/dsregcmd/dsregcmd-test-fixtures";

const commands = vi.hoisted(() => ({
  analyzeDsregcmd: vi.fn(),
  captureDsregcmd: vi.fn(),
  loadDsregcmdSource: vi.fn(),
}));

vi.mock("./commands", () => commands);
vi.mock("../stores/ui-store", () => ({
  useUiStore: { getState: () => ({ ensureWorkspaceVisible: vi.fn() }) },
}));
vi.mock("@tauri-apps/plugin-clipboard-manager", () => ({
  readText: vi.fn().mockResolvedValue("AzureAdJoined : YES"),
}));

const CAPTURE_TIME = new Date("2026-07-13T09:12:00.000Z");

beforeEach(() => {
  vi.clearAllMocks();
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(CAPTURE_TIME);
  commands.analyzeDsregcmd.mockResolvedValue(analysisResult());
  commands.captureDsregcmd.mockResolvedValue({
    input: "AzureAdJoined : YES\nDomainJoined : NO",
    evidenceFilePath: "C:\\bundle\\evidence\\dsregcmd.txt",
    bundlePath: "C:\\bundle",
  });
  commands.loadDsregcmdSource.mockResolvedValue({
    input: "AzureAdJoined : YES",
    resolvedPath: "C:\\temp\\dsregcmd.txt",
    evidenceFilePath: "C:\\temp\\dsregcmd.txt",
    bundlePath: null,
  });
  useDsregcmdStore.getState().clear();
});

afterEach(() => {
  vi.useRealTimers();
  useDsregcmdStore.getState().clear();
});

it.each(["resolves", "rejects"])(
  "keeps the newer file verdict when an older bundle refresh %s",
  async (outcome) => {
    const bundle = {
      input: "AzureAdJoined : YES\nDomainJoined : NO",
      resolvedPath: "C:\\bundle\\evidence\\dsregcmd.txt",
      evidenceFilePath: "C:\\bundle\\evidence\\dsregcmd.txt",
      bundlePath: "C:\\bundle",
    };
    commands.loadDsregcmdSource.mockResolvedValueOnce(bundle).mockResolvedValueOnce(bundle);
    await analyzeDsregcmdSource({ kind: "folder", path: bundle.bundlePath });

    const started = deferred<void>();
    const late = deferred<ReturnType<typeof analysisResult>>();
    commands.analyzeDsregcmd.mockImplementationOnce(() => {
      started.resolve(undefined);
      return late.promise;
    }).mockResolvedValueOnce(analysisResult(false));
    const refresh = refreshCurrentDsregcmdSource();
    await started.promise;
    const path = "C:\\temp\\dsregcmd.txt";
    await analyzeDsregcmdPath(path);
    const revision = useDsregcmdStore.getState().resultRevision;

    if (outcome === "rejects") {
      late.reject(new Error("older refresh failed"));
      await expect(refresh).rejects.toThrow("older refresh failed");
    } else {
      late.resolve(analysisResult());
      expect(await refresh).toBe(false);
    }

    const state = useDsregcmdStore.getState();
    expect(state).toMatchObject({
      sourceContext: { source: { kind: "file", path }, resolvedPath: path, bundlePath: null },
      rawInput: "AzureAdJoined : YES",
      resultRevision: revision,
      analysisState: { phase: "ready", lastError: null },
      isAnalyzing: false,
      result: {
        scheduledTaskEvidence: null,
        derived: { mdmEnrolled: null, confirmedEnrollmentCount: null },
      },
    });
    if (!state.result) throw new Error("Expected the selected file analysis");
    expect(getMdmState(state.result).kind).toBe("urls-present");
  },
);

it("does not reopen a superseded path as a folder after a late failure", async () => {
  const late = deferred<never>();
  commands.loadDsregcmdSource.mockReturnValueOnce(late.promise);
  const old = analyzeDsregcmdPath("C:\\old");
  await analyzeDsregcmdText("DomainJoined : NO", "New paste");
  late.reject(new Error("old file read failed"));
  await expect(old).rejects.toThrow("old file read failed");
  expect(commands.loadDsregcmdSource).toHaveBeenCalledTimes(1);
  expect(useDsregcmdStore.getState().rawInput).toBe("DomainJoined : NO");
});

it("reports a superseded workspace open so it cannot be recorded as Recent", async () => {
  const { dsregcmdWorkspace } = await import("../workspaces/dsregcmd");
  const started = deferred<void>();
  const late = deferred<ReturnType<typeof analysisResult>>();
  commands.analyzeDsregcmd.mockImplementationOnce(() => {
    started.resolve(undefined);
    return late.promise;
  });
  if (!dsregcmdWorkspace.onOpenSource) throw new Error("Expected a source handler");
  const open = dsregcmdWorkspace.onOpenSource({ kind: "file", path: "C:\\old.txt" }, "test");
  await started.promise;
  await analyzeDsregcmdText("DomainJoined : NO");
  late.resolve(analysisResult());
  expect(await open).toBe(false);
});

it("keeps the workspace cleared after an old text analysis completes", async () => {
  const late = deferred<ReturnType<typeof analysisResult>>();
  commands.analyzeDsregcmd.mockReturnValueOnce(late.promise);
  const old = analyzeDsregcmdText("AzureAdJoined : YES");
  useDsregcmdStore.getState().clear();
  late.resolve(analysisResult());
  expect(await old).toBeNull();
  expect(useDsregcmdStore.getState().result).toBeNull();
});

it.each(["clear", "replacement capture"])("retires event filters and disclosure on %s", async (action) => {
  await analyzeDsregcmdSource({ kind: "capture" });
  const store = useDsregcmdStore.getState();
  store.setActiveTab("event-logs");
  store.setEventLogFilterChannel("AadOperational");
  store.setEventLogFilterSeverity("Error");
  store.selectEventLogEntry(0);
  store.navigateToSection("overview");
  store.setActiveTab("event-logs");
  expect(useDsregcmdStore.getState()).toMatchObject({
    eventLogFilterChannel: "AadOperational",
    eventLogFilterSeverity: "Error",
    selectedEventLogEntryId: 0,
  });

  if (action === "clear") {
    store.clear();
  } else {
    const next = analysisResult();
    const events = next.eventLogAnalysis;
    if (!events) {
      throw new Error("Expected the dsregcmd fixture to include event log analysis");
    }
    events.entries[0].severity = "Warning";
    events.errorEntryCount = events.channelSummaries[0].errorCount = 0;
    events.warningEntryCount = events.channelSummaries[0].warningCount = 1;
    commands.analyzeDsregcmd.mockResolvedValueOnce(next);
    vi.setSystemTime(new Date(CAPTURE_TIME.getTime() + 60_000));
    expect(await refreshCurrentDsregcmdSource()).toBe(true);
    expect(useDsregcmdStore.getState().result?.eventLogAnalysis?.entries[0]).toMatchObject({
      id: 0, severity: "Warning",
    });
  }
  expect(useDsregcmdStore.getState()).toMatchObject({
    eventLogFilterChannel: "All",
    eventLogFilterSeverity: "All",
    selectedEventLogEntryId: null,
  });
});

describe("dsregcmd source capturedAt (DD13)", () => {
  it("records the client clock when a live capture completes", async () => {
    await analyzeDsregcmdSource({ kind: "capture" });

    expect(useDsregcmdStore.getState().sourceContext.capturedAt).toBe(
      CAPTURE_TIME.toISOString(),
    );
  });

  it.each([
    { name: "file", source: { kind: "file", path: "C:\\temp\\dsregcmd.txt" } },
    { name: "folder", source: { kind: "folder", path: "C:\\bundle" } },
    { name: "clipboard", source: { kind: "clipboard" } },
  ] as const)("never records a time for a $name source", async ({ source }) => {
    await analyzeDsregcmdSource(source);

    expect(useDsregcmdStore.getState().sourceContext.capturedAt).toBeNull();
  });

  it("never records a time for pasted text", async () => {
    await analyzeDsregcmdText("AzureAdJoined : YES");

    expect(useDsregcmdStore.getState().sourceContext.capturedAt).toBeNull();
  });
});
