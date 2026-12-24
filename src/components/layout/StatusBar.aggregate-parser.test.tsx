import { act, cleanup, render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../workspaces/event-log/evtx-store", () => ({
  useEvtxStore: (selector: (state: {
    records: unknown[];
    sourceMode: string;
    isLoading: boolean;
    loadedChannels: Set<string>;
  }) => unknown) =>
    selector({
      records: [],
      sourceMode: "idle",
      isLoading: false,
      loadedChannels: new Set(),
    }),
}));

import { StatusBar } from "./StatusBar";
import { clearAllTabSnapshots, setCachedTabSnapshot, useLogStore } from "../../stores/log-store";
import { useUiStore } from "../../stores/ui-store";
import { useFilterStore } from "../../stores/filter-store";
import type {
  AggregateSourceFile,
  LogEntry,
  ParserSelectionInfo,
} from "../../types/log";

const DEDICATED_SEMI_STRUCTURED: ParserSelectionInfo = {
  parser: "cbs",
  implementation: "genericTimestamped",
  provenance: "dedicated",
  parseQuality: "semiStructured",
  recordFraming: "logicalRecord",
  dateOrder: null,
};

function aggregateFile(
  filePath: string,
  parserSelection: ParserSelectionInfo,
): AggregateSourceFile {
  return {
    filePath,
    totalLines: 1,
    parseErrors: 0,
    fileSize: 1,
    byteOffset: 1,
    formatDetected: "Timestamped",
    parserSelection,
  };
}

function entry(id: number): LogEntry {
  return {
    id,
    lineNumber: id,
    message: `message ${id}`,
    component: "CBS",
    timestamp: null,
    timestampDisplay: null,
    severity: "Error",
    thread: null,
    threadDisplay: null,
    sourceFile: null,
    format: "Timestamped",
    filePath: "/Windows/Logs/CBS/CBS.log",
    timezoneOffset: null,
  };
}

describe("StatusBar aggregate parser reporting", () => {
  beforeEach(() => {
    useLogStore.getState().clear();
    useFilterStore.setState(useFilterStore.getInitialState(), true);
    useUiStore.setState(useUiStore.getInitialState(), true);
    useUiStore.setState({ activeView: "log", activeWorkspace: "log" });
    useLogStore.setState({
      sourceOpenMode: "aggregate-folder",
      formatDetected: null,
      parserSelection: null,
      entries: [entry(0), entry(1)],
      totalLines: 2,
      aggregateFiles: [
        aggregateFile("/Windows/Logs/CBS/CBS.log", DEDICATED_SEMI_STRUCTURED),
        aggregateFile("/Windows/Logs/DISM/dism.log", {
          ...DEDICATED_SEMI_STRUCTURED,
          parser: "dism",
        }),
      ],
      sourceStatus: {
        kind: "loaded",
        message: "Loaded 2 files.",
      },
    });
  });

  afterEach(() => {
    cleanup();
  });

  it("shows the merged stream status after the previous Firewall watch ends", () => {
    const previous = "/logs/pfirewall.log";
    const paths = useLogStore.getState().aggregateFiles.map((file) => file.filePath);
    const state = useLogStore.getState();
    try {
      for (const filePath of paths) {
        setCachedTabSnapshot(filePath, {
          entries: [{ ...entry(0), filePath }], totalLines: 1, byteOffset: 1,
          formatDetected: "Timestamped", parserSelection: DEDICATED_SEMI_STRUCTURED,
          sourceOpenMode: "single-file", selectedSourceFilePath: filePath,
          activeColumns: ["message"], ordinaryTailSeed: filePath,
        });
      }
      useLogStore.setState({
        sourceOpenMode: "single-file", openFilePath: previous, aggregateFiles: [],
        ordinaryTailSeed: undefined, isPaused: false, isLoading: false,
      });
      state.registerFirewallSource({
        filePath: previous, firewallSessionId: "previous", entries: [], totalLines: 0,
        parseErrors: 0, fileSize: 0, modifiedUnixMs: null, byteOffset: 0,
        formatDetected: "Timestamped", parserSelection: DEDICATED_SEMI_STRUCTURED,
      });
      const control = state.beginFirewallWatch(previous, 1);
      if (!control) throw new Error("Expected a Firewall watch");
      state.createMergedTab(paths);
      state.endFirewallWatch(previous, control);
      expect(useLogStore.getState().sourceOpenMode).toBe("merged");
      const { container } = render(<StatusBar />);
      expect(container.textContent).toContain("Live");
      expect(container.textContent).not.toContain("Firewall live updates stopped");
      act(() => state.togglePause());
      expect(container.textContent).toContain("Paused");
    } finally {
      clearAllTabSnapshots();
    }
  });

  it("reports comparison position and elapsed time despite colliding live IDs", () => {
    const a = { filePath: entry(0).filePath, label: "CBS.log" };
    const b = { filePath: "/Windows/Logs/DISM/dism.log", label: "dism.log" };
    useLogStore.setState({ entries: [{ ...entry(0), timestamp: 1000 }, { ...entry(1), timestamp: 91000 }] });
    try {
      for (const source of [a, b]) {
        setCachedTabSnapshot(source.filePath, {
          entries: [0, 1].map((id) => ({ ...entry(id), filePath: source.filePath, timestamp: 1000 + id * 2000 })),
          totalLines: 2, byteOffset: 0, formatDetected: null, parserSelection: null,
          sourceOpenMode: "single-file", selectedSourceFilePath: source.filePath, activeColumns: ["message"],
        });
      }
      useLogStore.getState().createDiff(a, b);
      useLogStore.setState({
        selectedId: 1, findQuery: "message", openFilePath: "/logs/live-C.log",
        formatDetected: "Plain", parserSelection: DEDICATED_SEMI_STRUCTURED,
      });
      useLogStore.getState().recomputeFindMatches();
      const { container } = render(<StatusBar />);
      expect(container.textContent).toContain("Entry 2 of 4");
      expect(container.textContent).toContain("Elapsed 0h 0m 2s 0ms");
      expect(useLogStore.getState().findMatchIds).toEqual([0, 1, 2, 3]);

      act(() => useLogStore.getState().setDiffDisplayMode("unified"));
      expect.soft(useLogStore.getState()).toMatchObject({
        selectedId: 1, findMatchIds: [0, 2, 1, 3], findCurrentIndex: 2,
      });
      expect.soft(container.textContent).toContain("Entry 3 of 4");
      expect.soft(container.textContent).toContain(a.label);
      expect.soft(container.textContent).toContain(b.label);
      expect.soft(container.textContent).not.toMatch(/live-C\.log|Plain format|Parser |Dedicated|Semi-structured/);
    } finally {
      useLogStore.getState().clearFind();
      clearAllTabSnapshots();
    }
  });

  it("reports the parsers behind a merged folder instead of an unknown format", () => {
    // #657: the merged view named no format and no provenance even though every
    // file was read by its dedicated parser.
    const { container } = render(<StatusBar />);
    const text = container.textContent ?? "";

    expect(text).toContain("Timestamped format");
    expect(text).toContain("Dedicated");
    expect(text).toContain("Semi-structured");
    expect(text).toContain("2 parsers");
    expect(text).not.toContain("Unknown format");
  });

  it("names the single parser of a merged folder that holds one file", () => {
    useLogStore.setState({
      aggregateFiles: [
        aggregateFile("/Windows/Logs/CBS/CBS.log", DEDICATED_SEMI_STRUCTURED),
      ],
    });

    const { container } = render(<StatusBar />);

    expect(container.textContent ?? "").toContain("Parser CBS");
  });

  it("reports the merged composition when the files hold no entries", () => {
    // #657: the merged view must not hide its parsers behind a bare load
    // message when every file in it parsed to nothing.
    useLogStore.setState({
      entries: [],
      totalLines: 0,
      sourceStatus: { kind: "loaded", message: "Loaded 2 files." },
    });

    const { container } = render(<StatusBar />);
    const text = container.textContent ?? "";

    expect(text).toContain("Loaded 2 files.");
    expect(text).toContain("Timestamped format");
    expect(text).toContain("Dedicated");
    expect(text).toContain("Semi-structured");
  });
});
