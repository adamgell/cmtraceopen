import { firewallEntry, firewallSnapshot, firewallPayload, firewallCoverage } from "../test-utils/firewall";
import { describe, it, expect, beforeEach, vi } from "vitest";
import {
  useLogStore,
  getAggregateParserDisplay,
  getCachedTabSnapshot,
  setCachedTabSnapshot,
  clearAllTabSnapshots,
} from "./log-store";
import type {
  AggregateSourceFile,
  LogEntry,
  LogFormat,
  ParserSelectionInfo,
  TailEntryAmendment,
} from "../types/log";
const PLAIN_SELECTION: ParserSelectionInfo = {
  parser: "plain",
  implementation: "plainText",
  provenance: "fallback",
  parseQuality: "textFallback",
  recordFraming: "physicalLine",
  dateOrder: null,
};


function makeEntry(overrides: Partial<LogEntry> & { id: number }): LogEntry {
  return {
    lineNumber: overrides.id,
    message: `message ${overrides.id}`,
    component: null,
    timestamp: null,
    timestampDisplay: null,
    severity: "Info",
    thread: null,
    threadDisplay: null,
    sourceFile: null,
    format: "Plain",
    filePath: "/test.log",
    timezoneOffset: null,
    ...overrides,
  };
}

const CBS_SELECTION: ParserSelectionInfo = {
  parser: "cbs",
  implementation: "genericTimestamped",
  provenance: "dedicated",
  parseQuality: "semiStructured",
  recordFraming: "logicalRecord",
  dateOrder: null,
};

const DISM_SELECTION: ParserSelectionInfo = { ...CBS_SELECTION, parser: "dism" };

function aggregateSourceFile(
  filePath: string,
  formatDetected: LogFormat,
  parserSelection: ParserSelectionInfo,
): AggregateSourceFile {
  return {
    filePath,
    totalLines: 1,
    parseErrors: 0,
    fileSize: 1,
    byteOffset: 1,
    formatDetected,
    parserSelection,
  };
}

describe("getAggregateParserDisplay", () => {
  it("reports the dedicated provenance an aggregate of dedicated parsers shares", () => {
    const display = getAggregateParserDisplay([
      aggregateSourceFile("/Windows/Logs/CBS/CBS.log", "Timestamped", CBS_SELECTION),
      aggregateSourceFile("/Windows/Logs/DISM/dism.log", "Timestamped", DISM_SELECTION),
    ]);

    expect(display).toEqual({
      parserCount: 2,
      parserLabel: null,
      formatLabel: "Timestamped",
      provenanceLabel: "Dedicated",
      qualityLabel: "Semi-structured",
    });
  });

  it("says the stream is mixed rather than claiming one of its files' formats", () => {
    const display = getAggregateParserDisplay([
      aggregateSourceFile("/Windows/Logs/CBS/CBS.log", "Timestamped", CBS_SELECTION),
      aggregateSourceFile("/Windows/Logs/test.log", "Plain", PLAIN_SELECTION),
    ]);

    expect(display?.formatLabel).toBe("Mixed");
    expect(display?.parserCount).toBe(2);
  });

  it("names the single parser of a one-file stream", () => {
    const display = getAggregateParserDisplay([
      aggregateSourceFile("/Windows/Logs/CBS/CBS.log", "Timestamped", CBS_SELECTION),
    ]);

    expect(display?.parserLabel).toBe("CBS");
    expect(display?.formatLabel).toBe("Timestamped");
  });

  it("reports no display for a stream with no files", () => {
    expect(getAggregateParserDisplay([])).toBeNull();
  });
});

describe("log-store", () => {
  beforeEach(() => {
    useLogStore.getState().clear();
    clearAllTabSnapshots();
  });

  describe("setEntries / entries", () => {
    it("sets entries and reads them back", () => {
      const entries = [makeEntry({ id: 1 }), makeEntry({ id: 2 })];
      useLogStore.getState().setEntries(entries);
      expect(useLogStore.getState().entries).toHaveLength(2);
      expect(useLogStore.getState().entries[0].id).toBe(1);
    });

    it("clears selectedId if selected entry removed", () => {
      const entries = [makeEntry({ id: 1 }), makeEntry({ id: 2 })];
      useLogStore.getState().setEntries(entries);
      useLogStore.getState().selectEntry(2);
      expect(useLogStore.getState().selectedId).toBe(2);

      useLogStore.getState().setEntries([makeEntry({ id: 1 })]);
      expect(useLogStore.getState().selectedId).toBeNull();
    });

    it("preserves selectedId if selected entry still exists", () => {
      const entries = [makeEntry({ id: 1 }), makeEntry({ id: 2 })];
      useLogStore.getState().setEntries(entries);
      useLogStore.getState().selectEntry(1);

      useLogStore.getState().setEntries([makeEntry({ id: 1 }), makeEntry({ id: 3 })]);
      expect(useLogStore.getState().selectedId).toBe(1);
    });
  });

  describe("appendEntries", () => {
    it("appends to existing entries and increments totalLines", () => {
      useLogStore.getState().setEntries([makeEntry({ id: 1 })]);
      useLogStore.getState().setTotalLines(1);
      useLogStore.getState().appendEntries([makeEntry({ id: 2 }), makeEntry({ id: 3 })]);

      expect(useLogStore.getState().entries).toHaveLength(3);
      expect(useLogStore.getState().totalLines).toBe(3);
    });
  });

  describe("amendEntry", () => {
    const firstAmendment: TailEntryAmendment = {
      entryId: 0,
      entryLineNumber: 1,
      continuationStartLine: 2,
      continuationEndLine: 2,
      messageUtf16Start: 14,
      messageSuffix: "\nrequest failed with 0x80070005",
      errorCodeSpans: [
        {
          start: 35,
          end: 45,
          codeHex: "0x80070005",
          codeDecimal: "-2147024891",
          description: "Access is denied.",
          category: "Win32",
          outcome: "failure",
        },
      ],
    };

    const secondAmendment: TailEntryAmendment = {
      entryId: 0,
      entryLineNumber: 1,
      continuationStartLine: 3,
      continuationEndLine: 3,
      messageUtf16Start: 45,
      messageSuffix: "\nretry scheduled",
      errorCodeSpans: [],
    };

    it("amends every continuation-owned field without changing identity or selection", () => {
      useLogStore.getState().setEntries([
        makeEntry({
          id: 0,
          lineNumber: 1,
          message: "[Sync] started",
          errorCodeSpans: [],
        }),
      ]);
      useLogStore.getState().setTotalLines(1);
      useLogStore.getState().selectEntry(0);

      useLogStore.getState().amendEntry(firstAmendment);

      const state = useLogStore.getState();
      expect(state.entries).toHaveLength(1);
      expect(state.entries[0].id).toBe(0);
      expect(state.entries[0].lineNumber).toBe(1);
      expect(state.entries[0].message).toBe(
        "[Sync] started\nrequest failed with 0x80070005",
      );
      expect(state.entries[0].errorCodeSpans).toEqual(firstAmendment.errorCodeSpans);
      expect(state.selectedId).toBe(0);
      expect(state.totalLines).toBe(2);
    });

    it("ignores duplicate and stale reordered physical ranges", () => {
      useLogStore.getState().setEntries([
        makeEntry({ id: 0, lineNumber: 1, message: "[Sync] started" }),
      ]);
      useLogStore.getState().setTotalLines(1);

      useLogStore.getState().amendEntry(firstAmendment);
      useLogStore.getState().amendEntry(secondAmendment);
      useLogStore.getState().amendEntry(firstAmendment);

      expect(useLogStore.getState().entries[0].message).toBe(
        "[Sync] started\nrequest failed with 0x80070005\nretry scheduled",
      );
      expect(useLogStore.getState().totalLines).toBe(3);
    });

    it("rejects a future range until its expected predecessor is present", () => {
      useLogStore.getState().setEntries([
        makeEntry({ id: 0, lineNumber: 1, message: "[Sync] started" }),
      ]);
      useLogStore.getState().setTotalLines(1);

      useLogStore.getState().amendEntry({
        ...secondAmendment,
        messageUtf16Start: 14,
      });
      expect(useLogStore.getState().entries[0].message).toBe("[Sync] started");

      useLogStore.getState().amendEntry(firstAmendment);
      expect(useLogStore.getState().entries[0].message).toBe(
        "[Sync] started\nrequest failed with 0x80070005",
      );
      expect(useLogStore.getState().totalLines).toBe(2);
    });

    it("rejects suffixes that are not anchored to a new physical line", () => {
      useLogStore.getState().setEntries([
        makeEntry({ id: 0, lineNumber: 1, message: "[Sync] started" }),
      ]);
      useLogStore.getState().setTotalLines(1);

      useLogStore.getState().amendEntry({
        ...firstAmendment,
        messageSuffix: "request failed\n",
        errorCodeSpans: [],
      });

      expect(useLogStore.getState().entries[0].message).toBe("[Sync] started");
      expect(useLogStore.getState().totalLines).toBe(1);
    });

    it("rejects error spans outside the amended message", () => {
      useLogStore.getState().setEntries([
        makeEntry({ id: 0, lineNumber: 1, message: "[Sync] started" }),
      ]);
      useLogStore.getState().setTotalLines(1);

      useLogStore.getState().amendEntry({
        ...firstAmendment,
        errorCodeSpans: [
          {
            ...firstAmendment.errorCodeSpans[0],
            end: 4_096,
          },
        ],
      });

      expect(useLogStore.getState().entries[0].message).toBe("[Sync] started");
      expect(useLogStore.getState().totalLines).toBe(1);
    });

    it("accepts a suffix that spans its declared physical range", () => {
      useLogStore.getState().setEntries([
        makeEntry({ id: 0, lineNumber: 1, message: "[Sync] started" }),
      ]);
      useLogStore.getState().setTotalLines(1);

      useLogStore.getState().amendEntry({
        ...firstAmendment,
        continuationEndLine: 3,
        messageSuffix: "\nfirst\nsecond",
        errorCodeSpans: [],
      });

      expect(useLogStore.getState().entries[0].message).toBe(
        "[Sync] started\nfirst\nsecond",
      );
      expect(useLogStore.getState().totalLines).toBe(3);
    });

    it("rejects a suffix whose line count disagrees with its physical range", () => {
      useLogStore.getState().setEntries([
        makeEntry({ id: 0, lineNumber: 1, message: "[Sync] started" }),
      ]);
      useLogStore.getState().setTotalLines(1);

      useLogStore.getState().amendEntry({
        ...firstAmendment,
        continuationEndLine: 4,
        messageSuffix: "\nfirst\nsecond",
        errorCodeSpans: [],
      });

      expect(useLogStore.getState().entries[0].message).toBe("[Sync] started");
      expect(useLogStore.getState().totalLines).toBe(1);
    });

    it("ignores an amendment whose entry id is not present", () => {
      const entries = [
        makeEntry({ id: 0, lineNumber: 1, message: "[Sync] started" }),
      ];
      const aggregateFiles: AggregateSourceFile[] = [
        {
          filePath: "/test.log",
          totalLines: 1,
          parseErrors: 0,
          fileSize: 100,
          byteOffset: 100,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
      ];
      useLogStore.getState().setEntries(entries);
      useLogStore.getState().setAggregateFiles(aggregateFiles);
      useLogStore.getState().setTotalLines(1);
      const listener = vi.fn();
      const unsubscribe = useLogStore.subscribe(listener);

      useLogStore.getState().amendEntry({
        ...firstAmendment,
        entryId: 99,
      });

      unsubscribe();
      expect(listener).not.toHaveBeenCalled();
      expect(useLogStore.getState().entries).toBe(entries);
      expect(useLogStore.getState().aggregateFiles).toBe(aggregateFiles);
      expect(useLogStore.getState().totalLines).toBe(1);
    });
  });

  describe("resetEntries (tail truncation)", () => {
    it("replaces the whole view with the fresh read and resets totalLines", () => {
      useLogStore.getState().setEntries([makeEntry({ id: 1 }), makeEntry({ id: 2 })]);
      useLogStore.getState().setTotalLines(2);
      useLogStore.getState().appendEntries([makeEntry({ id: 3 })]);
      expect(useLogStore.getState().entries).toHaveLength(3);

      // The tailed file was truncated: the fresh read is a single new entry.
      useLogStore.getState().resetEntries([makeEntry({ id: 4, message: "rotated" })]);

      expect(useLogStore.getState().entries).toHaveLength(1);
      expect(useLogStore.getState().entries[0].message).toBe("rotated");
      expect(useLogStore.getState().totalLines).toBe(1);
    });

    it("clears selectedId when the selected entry is gone after reset", () => {
      useLogStore.getState().setEntries([makeEntry({ id: 1 }), makeEntry({ id: 2 })]);
      useLogStore.getState().selectEntry(2);
      useLogStore.getState().resetEntries([makeEntry({ id: 5 })]);
      expect(useLogStore.getState().selectedId).toBeNull();
    });

    it("handles an empty fresh read when the file is truncated to empty", () => {
      useLogStore.getState().setEntries([makeEntry({ id: 1 })]);
      useLogStore.getState().setTotalLines(1);
      useLogStore.getState().resetEntries([]);
      expect(useLogStore.getState().entries).toHaveLength(0);
      expect(useLogStore.getState().totalLines).toBe(0);
    });
  });

  describe("resetAggregateEntries (tail truncation)", () => {
    it("replaces only the truncated file's entries and preserves the others", () => {
      useLogStore.getState().setEntries([
        makeEntry({ id: 1, filePath: "/a.log", timestamp: 100 }),
        makeEntry({ id: 2, filePath: "/b.log", timestamp: 200 }),
      ]);

      useLogStore
        .getState()
        .resetAggregateEntries("/a.log", [
          makeEntry({ id: 99, filePath: "/a.log", message: "rotated-a", timestamp: 50 }),
        ]);

      const entries = useLogStore.getState().entries;
      const aEntries = entries.filter((e) => e.filePath === "/a.log");
      const bEntries = entries.filter((e) => e.filePath === "/b.log");

      expect(bEntries).toHaveLength(1);
      expect(aEntries).toHaveLength(1);
      expect(aEntries[0].message).toBe("rotated-a");
      expect(useLogStore.getState().totalLines).toBe(2);
    });

    it("seeds the reset file count from the highest fresh physical line", () => {
      useLogStore.getState().setEntries([
        makeEntry({ id: 1, filePath: "/a.log", lineNumber: 5 }),
        makeEntry({ id: 2, filePath: "/b.log", lineNumber: 1 }),
      ]);
      useLogStore.getState().setAggregateFiles([
        {
          filePath: "/a.log",
          totalLines: 5,
          parseErrors: 0,
          fileSize: 100,
          byteOffset: 100,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
        {
          filePath: "/b.log",
          totalLines: 1,
          parseErrors: 0,
          fileSize: 100,
          byteOffset: 100,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
      ]);
      useLogStore.getState().setTotalLines(6);

      useLogStore
        .getState()
        .resetAggregateEntries("/a.log", [
          makeEntry({ id: 99, filePath: "/a.log", lineNumber: 4 }),
        ]);

      expect(useLogStore.getState().aggregateFiles[0].totalLines).toBe(4);
      expect(useLogStore.getState().totalLines).toBe(5);
    });
  });

  describe("appendAggregateEntries", () => {
    it("derives aggregate counts from each file's highest observed entry line", () => {
      useLogStore.getState().setEntries([
        makeEntry({ id: 1, filePath: "/a.log", lineNumber: 1 }),
        makeEntry({ id: 2, filePath: "/b.log", lineNumber: 1 }),
      ]);
      useLogStore.getState().setAggregateFiles([
        {
          filePath: "/a.log",
          totalLines: 1,
          parseErrors: 0,
          fileSize: 100,
          byteOffset: 100,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
        {
          filePath: "/b.log",
          totalLines: 1,
          parseErrors: 0,
          fileSize: 100,
          byteOffset: 100,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
      ]);
      useLogStore.getState().setTotalLines(2);

      useLogStore
        .getState()
        .appendAggregateEntries("/a.log", [
          makeEntry({ id: 0, filePath: "/a.log", lineNumber: 3 }),
        ]);

      expect(useLogStore.getState().aggregateFiles[0].totalLines).toBe(3);
      expect(useLogStore.getState().totalLines).toBe(4);
    });

    it("ignores rows for an untracked file once aggregate metadata exists", () => {
      useLogStore.getState().setEntries([
        makeEntry({ id: 1, filePath: "/a.log", lineNumber: 1 }),
      ]);
      useLogStore.getState().setAggregateFiles([
        {
          filePath: "/a.log",
          totalLines: 1,
          parseErrors: 0,
          fileSize: 100,
          byteOffset: 100,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
      ]);
      useLogStore.getState().setTotalLines(1);
      const entries = useLogStore.getState().entries;
      const aggregateFiles = useLogStore.getState().aggregateFiles;

      useLogStore.getState().appendAggregateEntries("/missing.log", [
        makeEntry({ id: 0, filePath: "/missing.log", lineNumber: 2 }),
      ]);

      expect(useLogStore.getState().entries).toBe(entries);
      expect(useLogStore.getState().aggregateFiles).toBe(aggregateFiles);
      expect(useLogStore.getState().totalLines).toBe(1);
    });
  });

  describe("observeAggregateTailLine", () => {
    it("does not publish state for untracked or already-observed lines", () => {
      useLogStore.getState().setAggregateFiles([
        {
          filePath: "/a.log",
          totalLines: 3,
          parseErrors: 0,
          fileSize: 100,
          byteOffset: 100,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
      ]);
      useLogStore.getState().setTotalLines(3);
      const aggregateFiles = useLogStore.getState().aggregateFiles;
      const listener = vi.fn();
      const unsubscribe = useLogStore.subscribe(listener);

      useLogStore.getState().observeAggregateTailLine("/missing.log", 99);
      useLogStore.getState().observeAggregateTailLine("/a.log", 3);

      unsubscribe();
      expect(listener).not.toHaveBeenCalled();
      expect(useLogStore.getState().aggregateFiles).toBe(aggregateFiles);
      expect(useLogStore.getState().totalLines).toBe(3);
    });

    it("advances the tracked file total and the derived overall total", () => {
      useLogStore.getState().setAggregateFiles([
        {
          filePath: "/a.log",
          totalLines: 3,
          parseErrors: 0,
          fileSize: 100,
          byteOffset: 100,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
        {
          filePath: "/b.log",
          totalLines: 2,
          parseErrors: 0,
          fileSize: 100,
          byteOffset: 100,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
      ]);
      useLogStore.getState().setTotalLines(5);

      useLogStore.getState().observeAggregateTailLine("/a.log", 7);

      expect(useLogStore.getState().aggregateFiles).toMatchObject([
        { filePath: "/a.log", totalLines: 7 },
        { filePath: "/b.log", totalLines: 2 },
      ]);
      expect(useLogStore.getState().totalLines).toBe(9);
    });
  });

  describe("recordAggregateTailParseErrors", () => {
    it("adds new coverage gaps only to tracked aggregate files", () => {
      useLogStore.getState().setAggregateFiles([
        {
          filePath: "/a.log",
          totalLines: 3,
          parseErrors: 1,
          fileSize: 100,
          byteOffset: 100,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
        {
          filePath: "/b.log",
          totalLines: 2,
          parseErrors: 2,
          fileSize: 100,
          byteOffset: 100,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
      ]);

      useLogStore.getState().recordAggregateTailParseErrors("/a.log", 3);

      expect(useLogStore.getState().aggregateFiles).toMatchObject([
        { filePath: "/a.log", parseErrors: 4 },
        { filePath: "/b.log", parseErrors: 2 },
      ]);
      const aggregateFiles = useLogStore.getState().aggregateFiles;
      useLogStore.getState().recordAggregateTailParseErrors("/missing.log", 5);
      useLogStore.getState().recordAggregateTailParseErrors("/a.log", 0);
      expect(useLogStore.getState().aggregateFiles).toBe(aggregateFiles);
    });
  });

  describe("amendAggregateEntry", () => {
    it("amends the matching file and physical line while preserving its merged display id", () => {
      useLogStore.getState().setEntries([
        makeEntry({ id: 4, filePath: "/a.log", lineNumber: 1, message: "[Sync] started" }),
        makeEntry({ id: 5, filePath: "/b.log", lineNumber: 1, message: "unrelated" }),
      ]);
      useLogStore.getState().setAggregateFiles([
        {
          filePath: "/a.log",
          totalLines: 1,
          parseErrors: 0,
          fileSize: 100,
          byteOffset: 100,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
        {
          filePath: "/b.log",
          totalLines: 1,
          parseErrors: 0,
          fileSize: 100,
          byteOffset: 100,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
      ]);
      useLogStore.getState().setTotalLines(2);

      useLogStore.getState().amendAggregateEntry("/a.log", {
        entryId: 0,
        entryLineNumber: 1,
        continuationStartLine: 2,
        continuationEndLine: 2,
        messageUtf16Start: 14,
        messageSuffix: "\nrequest failed",
        errorCodeSpans: [],
      });
      useLogStore.getState().amendAggregateEntry("/a.log", {
        entryId: 0,
        entryLineNumber: 1,
        continuationStartLine: 2,
        continuationEndLine: 2,
        messageUtf16Start: 14,
        messageSuffix: "\nrequest failed",
        errorCodeSpans: [],
      });

      const entries = useLogStore.getState().entries;
      expect(entries.find((entry) => entry.filePath === "/a.log")).toMatchObject({
        id: 4,
        lineNumber: 1,
        message: "[Sync] started\nrequest failed",
      });
      expect(entries.find((entry) => entry.filePath === "/b.log")).toMatchObject({
        id: 5,
        message: "unrelated",
      });
      expect(useLogStore.getState().aggregateFiles[0].totalLines).toBe(2);
      expect(useLogStore.getState().totalLines).toBe(3);
    });

    it("keeps a physical total when aggregate file metadata is unavailable", () => {
      useLogStore.getState().setEntries([
        makeEntry({ id: 4, filePath: "/a.log", lineNumber: 1, message: "[Sync] started" }),
      ]);
      useLogStore.getState().setTotalLines(1);

      useLogStore.getState().amendAggregateEntry("/a.log", {
        entryId: 0,
        entryLineNumber: 1,
        continuationStartLine: 2,
        continuationEndLine: 2,
        messageUtf16Start: 14,
        messageSuffix: "\nrequest failed",
        errorCodeSpans: [],
      });

      expect(useLogStore.getState().entries[0].message).toBe(
        "[Sync] started\nrequest failed",
      );
      expect(useLogStore.getState().totalLines).toBe(2);
    });

    it("ignores an amendment whose file path has no matching entry", () => {
      const entries = [
        makeEntry({ id: 4, filePath: "/a.log", lineNumber: 1, message: "[Sync] started" }),
      ];
      const aggregateFiles: AggregateSourceFile[] = [
        {
          filePath: "/a.log",
          totalLines: 1,
          parseErrors: 0,
          fileSize: 100,
          byteOffset: 100,
          formatDetected: "Plain",
          parserSelection: PLAIN_SELECTION,
        },
      ];
      useLogStore.getState().setEntries(entries);
      useLogStore.getState().setAggregateFiles(aggregateFiles);
      useLogStore.getState().setTotalLines(1);
      const listener = vi.fn();
      const unsubscribe = useLogStore.subscribe(listener);

      useLogStore.getState().amendAggregateEntry("/missing.log", {
        entryId: 0,
        entryLineNumber: 1,
        continuationStartLine: 2,
        continuationEndLine: 2,
        messageUtf16Start: 14,
        messageSuffix: "\nrequest failed",
        errorCodeSpans: [],
      });

      unsubscribe();
      expect(listener).not.toHaveBeenCalled();
      expect(useLogStore.getState().entries).toBe(entries);
      expect(useLogStore.getState().aggregateFiles).toBe(aggregateFiles);
      expect(useLogStore.getState().totalLines).toBe(1);
    });
  });

  describe("selectEntry", () => {
    it("sets and clears selection", () => {
      useLogStore.getState().selectEntry(5);
      expect(useLogStore.getState().selectedId).toBe(5);

      useLogStore.getState().selectEntry(null);
      expect(useLogStore.getState().selectedId).toBeNull();
    });
  });

  describe("togglePause", () => {
    it("toggles isPaused state", () => {
      expect(useLogStore.getState().isPaused).toBe(false);
      useLogStore.getState().togglePause();
      expect(useLogStore.getState().isPaused).toBe(true);
      useLogStore.getState().togglePause();
      expect(useLogStore.getState().isPaused).toBe(false);
    });
  });

  describe("clear", () => {
    it("resets all state to defaults", () => {
      useLogStore.getState().setEntries([makeEntry({ id: 1 })]);
      useLogStore.getState().selectEntry(1);
      useLogStore.getState().setOpenFilePath("/test.log");

      useLogStore.getState().clear();

      const state = useLogStore.getState();
      expect(state.entries).toHaveLength(0);
      expect(state.selectedId).toBeNull();
      expect(state.openFilePath).toBeNull();
      expect(state.sourceStatus.kind).toBe("idle");
    });
  });

  describe("clearActiveFile", () => {
    it("clears file-specific state but keeps source context", () => {
      useLogStore.getState().setEntries([makeEntry({ id: 1 })]);
      useLogStore.getState().setActiveSource({ kind: "folder", path: "/logs" });

      useLogStore.getState().clearActiveFile();

      expect(useLogStore.getState().entries).toHaveLength(0);
      // activeSource should be preserved
      expect(useLogStore.getState().activeSource).not.toBeNull();
    });
  });

  describe("hasActiveSource", () => {
    it("returns false when no source or file", () => {
      expect(useLogStore.getState().hasActiveSource()).toBe(false);
    });

    it("returns true when file path set", () => {
      useLogStore.getState().setOpenFilePath("/test.log");
      expect(useLogStore.getState().hasActiveSource()).toBe(true);
    });

    it("returns true when active source set", () => {
      useLogStore.getState().setActiveSource({ kind: "file", path: "/test.log" });
      expect(useLogStore.getState().hasActiveSource()).toBe(true);
    });
  });

  describe("find functionality", () => {
    it.each(["single-file", "diff"] as const)("findNext cycles through matches in %s mode", (sourceOpenMode) => {
      const entries = [
        makeEntry({ id: 1, message: "error in module A" }),
        makeEntry({ id: 2, message: "info message" }),
        makeEntry({ id: 3, message: "error in module B" }),
      ];
      useLogStore.getState().setEntries(entries);
      useLogStore.getState().setFindQuery("error");

      // Wait for debounce to settle — use direct recompute
      useLogStore.getState().recomputeFindMatches();

      expect(useLogStore.getState().findMatchIds).toHaveLength(2);
      expect(useLogStore.getState().findMatchIds).toEqual([1, 3]);
      useLogStore.setState({ sourceOpenMode });

      useLogStore.getState().findNext("test");
      expect(useLogStore.getState().findCurrentIndex).toBe(1);
      expect(useLogStore.getState().selectedId).toBe(3);

      useLogStore.getState().findNext("test");
      expect(useLogStore.getState().findCurrentIndex).toBe(0);
      expect(useLogStore.getState().selectedId).toBe(1);
    });

    it.each(["single-file", "diff"] as const)("findPrevious cycles backwards in %s mode", (sourceOpenMode) => {
      const entries = [
        makeEntry({ id: 1, message: "error A" }),
        makeEntry({ id: 2, message: "error B" }),
      ];
      useLogStore.getState().setEntries(entries);
      useLogStore.getState().setFindQuery("error");
      useLogStore.getState().recomputeFindMatches();
      useLogStore.setState({ sourceOpenMode });

      useLogStore.getState().findPrevious("test");
      expect(useLogStore.getState().findCurrentIndex).toBe(1);
    });

    it("clearFind resets find state", () => {
      useLogStore.getState().setFindQuery("test");
      useLogStore.getState().clearFind();

      const state = useLogStore.getState();
      expect(state.findQuery).toBe("");
      expect(state.findMatchIds).toHaveLength(0);
      expect(state.findCurrentIndex).toBe(-1);
    });
  });

  describe("source status", () => {
    it("setSourceStatus and clearSourceStatus", () => {
      useLogStore.getState().setSourceStatus({ kind: "loading", message: "Loading..." });
      expect(useLogStore.getState().sourceStatus.kind).toBe("loading");

      useLogStore.getState().clearSourceStatus();
      expect(useLogStore.getState().sourceStatus.kind).toBe("idle");
      expect(useLogStore.getState().sourceStatus.message).toBe("Ready");
    });
  });

  describe("folder load progress", () => {
    it("sets and clears progress", () => {
      useLogStore.getState().setFolderLoadProgress({
        current: 3,
        total: 10,
        currentFile: "file3.log",
      });

      const state = useLogStore.getState();
      expect(state.folderLoadProgress).toBeCloseTo(0.3);
      expect(state.folderLoadCurrentFile).toBe("file3.log");
      expect(state.folderLoadTotalFiles).toBe(10);

      useLogStore.getState().setFolderLoadProgress(null);
      expect(useLogStore.getState().folderLoadProgress).toBeNull();
    });
  });
});

describe("tab entry cache", () => {
  beforeEach(() => {
    clearAllTabSnapshots();
  });

  it("stores and retrieves snapshots", () => {
    const snapshot = {
      entries: [makeEntry({ id: 1 })],
      formatDetected: null,
      parserSelection: null,
      totalLines: 1,
      byteOffset: 0,
      selectedSourceFilePath: null,
      sourceOpenMode: null as "single-file" | "aggregate-folder" | null,
      activeColumns: ["message" as const] as ("message")[],
    };

    setCachedTabSnapshot("/test.log", snapshot);
    expect(getCachedTabSnapshot("/test.log")).toBe(snapshot);
  });

  it("returns undefined for uncached paths", () => {
    expect(getCachedTabSnapshot("/nonexistent.log")).toBeUndefined();
  });
});

describe("merged IME record identity", () => {
  const filePath = "/logs/AgentExecutor.log";
  const sibling = "/logs/IntuneManagementExtension.log";
  const oldIdentity = "0000000000000001:00000000000000000000000000000000";
  const newIdentity = "0000000000000001:00000000000000000000000000000001";
  const first = makeEntry({
    filePath, id: 0, sourceRecordId: 0, lineNumber: 1, format: "Ccm",
    message: "Initial", component: "AgentExecutor", timestampDisplay: "11:16:37.309",
    thread: 7, threadDisplay: "7",
  });
  const second = {
    ...first, id: 1, sourceRecordId: 1, message: "Recovered",
    timestampDisplay: "11:16:39.000", thread: 8, threadDisplay: "8",
  };
  const rows = () => useLogStore.getState().entries.filter(row => row.filePath === filePath);

  beforeEach(() => {
    const state = useLogStore.getState();
    state.clear();
    clearAllTabSnapshots();
    for (const path of [filePath, sibling]) {
      const entries = path === filePath ? [] : [{ ...first, filePath: path }];
      setCachedTabSnapshot(path, {
        entries, totalLines: entries.length, byteOffset: 0, ordinaryTailSeed: path,
        formatDetected: "Ccm", parserSelection: null, sourceOpenMode: "single-file",
        selectedSourceFilePath: path, activeColumns: [],
      });
    }
    state.createMergedTab([filePath, sibling]);
  });

  it.each([false, true])("does not relabel cached rows after a missed first replacement (restart=%s)", restart => {
    const store = useLogStore.getState();
    const snapshot = getCachedTabSnapshot(filePath);
    if (!snapshot) throw new Error("Expected the cached AgentExecutor snapshot");
    setCachedTabSnapshot(filePath, { ...snapshot, entries: [first], totalLines: 1 });
    store.createMergedTab([filePath, sibling]);
    store.beginOrdinaryWatches(new Map([[filePath, 1]]));
    const append = (epoch: number, sequence: number, line: number) => store.admitMergedTail({
      filePath, reset: false, ordinaryWatchEpoch: epoch, ordinaryTailSequence: sequence,
      sourceIdentity: newIdentity, amendments: [], observedThroughLine: line, parseErrors: 0,
      entries: [{ ...second, lineNumber: line, id: line - 1, sourceRecordId: line - 1 }],
    });
    // Publication one replaced the cached file but never reached the store.
    expect(append(1, 2, 2)).toBeNull();
    expect(useLogStore.getState().mergedTabState?.partialArchiveSources?.has(filePath)).toBe(true);
    expect(append(1, 3, 3)).toBeNull();
    if (restart) {
      store.beginOrdinaryWatches(new Map([[filePath, 2]]));
      expect(append(2, 1, 4)).toBeNull();
    }
    expect(rows().map(row => row.message)).toEqual([first.message]);
    const freshIdentity = newIdentity.slice(0, -1) + "2";
    const replacement = {
      filePath, reset: true, ordinaryWatchEpoch: restart ? 2 : 1, ordinaryTailSequence: restart ? 2 : 4,
      replacedIdentity: newIdentity, sourceIdentity: freshIdentity, retiredSource: { path: "/logs/AgentExecutor.lo_" },
      entries: [{ ...second, id: 0, sourceRecordId: 0 }], amendments: [], observedThroughLine: 1, parseErrors: 0,
    };
    const update = store.admitMergedTail(replacement);
    expect(update?.reset).toBe(true);
    expect(update?.retiredSource).toBeUndefined();
    store.resetMergedEntries(filePath, replacement.entries, 1, update?.retiredSource);
    expect(rows().map(row => row.message)).toEqual([second.message]);
    const next = store.admitMergedTail({
      ...replacement, ordinaryTailSequence: replacement.ordinaryTailSequence + 1,
      replacedIdentity: freshIdentity, sourceIdentity: oldIdentity, entries: [first],
    });
    expect(next?.retiredSource?.identity).toBe(freshIdentity);
    expect(useLogStore.getState().mergedTabState?.partialArchiveSources?.has(filePath)).toBe(true);
  });

  it.each([1, 2])("requires the first watcher publication to retire cached rows (sequence %i)", sequence => {
    const store = useLogStore.getState();
    const snapshot = getCachedTabSnapshot(filePath);
    if (!snapshot) throw new Error("Expected the cached AgentExecutor snapshot");
    setCachedTabSnapshot(filePath, { ...snapshot, entries: [first], totalLines: 1 });
    store.createMergedTab([filePath, sibling]);
    store.beginOrdinaryWatches(new Map([[filePath, 1]]));
    const update = store.admitMergedTail({
      filePath, reset: true, ordinaryWatchEpoch: 1, ordinaryTailSequence: sequence,
      replacedIdentity: oldIdentity, sourceIdentity: newIdentity,
      retiredSource: { path: "/logs/AgentExecutor.lo_" },
      entries: [second], amendments: [], observedThroughLine: 1, parseErrors: 0,
    });
    expect(update?.reset).toBe(true);
    store.resetMergedEntries(filePath, [second], 1, update?.retiredSource);
    expect(rows().map(row => row.message)).toContain(second.message);
    if (sequence === 1) {
      expect(update?.retiredSource?.identity).toBe(oldIdentity);
      expect(rows().map(row => row.message)).toContain(first.message);
    } else {
      expect(update?.retiredSource).toBeUndefined();
      expect(rows().map(row => row.message)).not.toContain(first.message);
    }
    expect(useLogStore.getState().mergedTabState?.partialArchiveSources?.has(filePath) ?? false)
      .toBe(sequence > 1);
  });

  it.each(["adjacent", "missed event", "known identity gap", "restarted"])(
    "binds cached rows to a replacement only with continuous delivery (%s)", mode => {
      const store = useLogStore.getState();
      store.beginOrdinaryWatches(new Map([[filePath, 1], [sibling, 2]]));
      const common = { reset: true, amendments: [], observedThroughLine: 1, parseErrors: 0 };
      store.admitMergedTail({
        ...common, filePath: sibling, entries: [{ ...first, filePath: sibling }], reset: false,
        ordinaryWatchEpoch: 2, ordinaryTailSequence: 1, sourceIdentity: oldIdentity,
      });
      const unknown = store.admitMergedTail({
        ...common, filePath, entries: [first], ordinaryWatchEpoch: 1, ordinaryTailSequence: 1,
        sourceIdentity: mode === "known identity gap" ? oldIdentity : undefined,
      });
      expect(unknown?.reset).toBe(true);
      store.resetMergedEntries(filePath, [first], 1);
      const epoch = mode === "restarted" ? 3 : 1;
      if (epoch === 3) store.beginOrdinaryWatches(new Map([[filePath, epoch], [sibling, 2]]));
      const replacement = store.admitMergedTail({
        ...common, filePath, entries: [second], ordinaryWatchEpoch: epoch,
        ordinaryTailSequence: mode === "restarted" ? 1 : mode === "adjacent" ? 2 : 3,
        sourceIdentity: newIdentity, replacedIdentity: oldIdentity,
        retiredSource: { path: "/logs/AgentExecutor.lo_" },
      });
      expect(replacement?.reset).toBe(true);
      store.resetMergedEntries(filePath, [second], 1, replacement?.retiredSource);
      const tab = useLogStore.getState().mergedTabState;
      expect(rows().some(row => row.message === second.message)).toBe(true);
      if (mode === "adjacent") {
        expect(replacement?.retiredSource?.generation).toBe(1);
        expect(tab?.retainedGenerations?.get(oldIdentity)).toBe(1);
        expect(tab?.partialArchiveSources?.has(filePath)).toBeFalsy();
      } else {
        expect(replacement?.retiredSource).toBeUndefined();
        expect(tab?.retainedGenerations?.get(oldIdentity)).toBe(mode === "known identity gap" ? 1 : undefined);
        expect(tab?.partialArchiveSources?.has(filePath)).toBe(true);
      }
    },
  );

  it("appends a second complete IME record on the same line exactly once", () => {
    const store = useLogStore.getState();
    store.appendMergedEntries(filePath, [first], 1);
    const firstId = rows()[0].id;
    store.appendMergedEntries(filePath, [second], 1);
    expect(rows().map(row => row.sourceRecordId)).toEqual([0, 1]);
    const ids = rows().map(row => row.id);
    expect(ids[0]).toBe(firstId);
    expect(ids[1]).not.toBe(firstId);
    store.appendMergedEntries(filePath, [first, second], 1);
    expect(rows().map(row => row.id)).toEqual(ids);
    expect(useLogStore.getState().mergedTabState?.representedThrough?.[filePath]).toBe(1);
  });

  it("accepts the next IME record only at the end of a multiline record", () => {
    const store = useLogStore.getState();
    const multiline = { ...first, message: "Second line one\nSecond line two" };
    store.appendMergedEntries(filePath, [multiline], 2);
    store.appendMergedEntries(filePath, [second], 2);
    expect(rows().map(row => row.sourceRecordId)).toEqual([0]);
    store.appendMergedEntries(filePath, [{ ...second, lineNumber: 2 }], 2);
    expect(rows().map(row => row.sourceRecordId)).toEqual([0, 1]);
  });

  it.each([false, true])("keeps an IME row after wrapped attributes in a snapshot (retired=%s)", retired => {
    const store = useLogStore.getState();
    // The timestamp attributes wrap, but the rendered message occupies just line 1.
    const snapshot = getCachedTabSnapshot(filePath);
    if (!snapshot) throw new Error("Expected the cached AgentExecutor snapshot");
    setCachedTabSnapshot(filePath, { ...snapshot, entries: [first], totalLines: 2 });
    store.createMergedTab([filePath, sibling]);
    const entries = [{ ...second, lineNumber: 2 }];
    if (retired) {
      store.resetMergedEntries(filePath, [], 0, { path: "/logs/AgentExecutor.lo_", identity: oldIdentity }, {
        entries, amendments: [], observedThroughLine: 2, parseErrors: 0, readIncomplete: false,
      });
    } else {
      store.appendMergedEntries(filePath, entries, 2);
      store.appendMergedEntries(filePath, entries, 2);
    }
    expect(rows().map(row => row.sourceRecordId)).toEqual([0, 1]);
  });

  it("retains the second same-line IME record flushed from the retired handle", () => {
    const store = useLogStore.getState();
    store.appendMergedEntries(filePath, [first], 1);
    const firstId = rows()[0].id;
    const retired = { path: "/logs/AgentExecutor.lo_", identity: oldIdentity };
    store.resetMergedEntries(filePath, [first], 1, retired, {
      entries: [second], amendments: [], observedThroughLine: 1, parseErrors: 0, readIncomplete: false,
    });
    expect(rows().filter(row => row.retiredSource)).toMatchObject([
      { id: firstId, sourceRecordId: 0, message: first.message, retiredSource: retired },
      { sourceRecordId: 1, message: second.message, retiredSource: retired },
    ]);
    expect(rows().filter(row => !row.retiredSource).map(row => row.sourceRecordId)).toEqual([0]);
  });

  it("recognizes an identical replacement replay with two IME records on one line", () => {
    const store = useLogStore.getState();
    const reset = {
      filePath, reset: true, ordinaryWatchEpoch: 1, ordinaryTailSequence: 1,
      replacedIdentity: oldIdentity, sourceIdentity: newIdentity,
      entries: [first, second], amendments: [], observedThroughLine: 1, parseErrors: 0,
    };
    store.beginOrdinaryWatches(new Map([[filePath, 1]]));
    expect(store.admitMergedTail(reset)?.reset).toBe(true);
    store.resetMergedEntries(filePath, reset.entries, 1);
    store.beginOrdinaryWatches(new Map([[filePath, 2]]));
    expect(store.admitMergedTail({ ...reset, ordinaryWatchEpoch: 2 })?.reset).toBe(false);
    expect(store.admitMergedTail({
      ...reset, ordinaryWatchEpoch: 2, ordinaryTailSequence: 2, entries: [first, first],
    })?.reset).toBe(true);
  });
});

describe("merged watched archive", () => {
  it.each(["live first", "archive first", "different identity", "different content",
    "truncate live first", "truncate archive first",
    "round trip unchanged", "round trip empty truncate",
    "round trip lookup lost at truncate", "round trip lookup lost before truncate",
    "round trip lookup lost unchanged"] as const)(
    "only shows a proven physical row once when both paths rotate (%s)", (order) => {
      const live = "/logs/A.log";
      const archive = "/logs/A.lo_";
      const identity = (n: number) => "0000000000000001:" + n.toString(16).padStart(32, "0");
      const store = useLogStore.getState();
      store.clear();
      clearAllTabSnapshots();
      const original = makeEntry({
        filePath: live, lineNumber: 1, id: 0, sourceRecordId: 0, timestamp: 1000, message: "original",
      });
      for (const filePath of [live, archive]) {
        setCachedTabSnapshot(filePath, {
          entries: [filePath === live ? original : { ...original, filePath, message: "previous" }],
          formatDetected: "Plain", parserSelection: PLAIN_SELECTION, ordinaryTailSeed: filePath,
          totalLines: 1, byteOffset: 1, selectedSourceFilePath: filePath,
          sourceOpenMode: "single-file", activeColumns: [],
        });
      }
      store.createMergedTab([live, archive]);
      store.beginOrdinaryWatches(new Map([[live, 1], [archive, 2]]));
      const reset = (filePath: string) => {
        const rotating = filePath === live;
        const entries = [{ ...original, filePath, message: rotating ? "replacement" : "original",
          severity: !rotating && order === "different content" ? "Warning" as const : original.severity,
          timestamp: rotating ? 100_000 : original.timestamp }];
        const update = store.admitMergedTail({
          filePath, entries, reset: true, ordinaryWatchEpoch: rotating ? 1 : 2, ordinaryTailSequence: 1,
          sourceIdentity: identity(rotating ? 3 : order === "different identity" ? 4 : 1),
          replacedIdentity: identity(rotating ? 1 : 2),
          retiredSource: rotating ? { path: archive } : undefined,
          amendments: [], observedThroughLine: 1, parseErrors: 0,
        });
        expect(update?.reset).toBe(true);
        store.resetMergedEntries(filePath, entries, 1, update?.retiredSource);
      };
      const originals = () => useLogStore.getState().entries.filter(row => row.message === "original");
      const truncate = order.startsWith("truncate");
      const roundTrip = order.startsWith("round trip");
      const sameFile = roundTrip || truncate || order === "live first" || order === "archive first";
      const expected = sameFile ? 1 : 2;
      const selected = originals()[0].id;
      useLogStore.setState({ selectedId: selected });
      for (const path of order.endsWith("archive first") ? [archive, live] : [live, archive]) reset(path);
      const raw = useLogStore.getState().mergedTabState?.mergedEntries;
      expect(raw?.filter(row => row.message === "original")).toHaveLength(2);
      const active = originals().find(row => row.filePath === archive && !row.retiredSource);
      expect(active).toBeDefined();
      expect(useLogStore.getState().selectedId).toBe(sameFile ? active?.id : selected);
      const selectOriginal = () => {
        useLogStore.setState({ selectedId: originals()[0].id, autoCorrelate: true, correlationWindowMs: 100 });
        store.updateCorrelation();
        return useLogStore.getState().correlatedEntries;
      };
      expect(selectOriginal()).toHaveLength(expected - 1);
      expect(originals()).toHaveLength(expected);
      for (const hidden of [live, archive]) {
        store.setFileVisibility(hidden, false);
        expect(originals()).toHaveLength(1);
        expect(originals()[0].filePath).not.toBe(hidden);
        expect(selectOriginal()).toHaveLength(expected - 1);
        store.setFileVisibility(hidden, true);
        expect(originals()).toHaveLength(expected);
      }
      store.setAllFileVisibility(false);
      store.setAllFileVisibility(true);
      expect(originals()).toHaveLength(expected);

      if (!sameFile) return;
      if (roundTrip) {
        const emptied = order.endsWith("truncate");
        const lost = order.startsWith("round trip lookup lost");
        let sequence = 1;
        if (lost && order !== "round trip lookup lost at truncate") {
          const missing = store.admitMergedTail({
            filePath: archive, entries: [], reset: false, ordinaryWatchEpoch: 2, ordinaryTailSequence: ++sequence,
            sourceIdentity: undefined, amendments: [], observedThroughLine: 1, parseErrors: 0,
          });
          expect(missing?.reset).toBe(false);
          expect(originals()).toHaveLength(2);
        }
        if (emptied) {
          const empty = store.admitMergedTail({
            filePath: archive, entries: [], reset: true, ordinaryWatchEpoch: 2, ordinaryTailSequence: ++sequence,
            sourceIdentity: lost ? undefined : identity(1), amendments: [], observedThroughLine: null, parseErrors: 0,
          });
          expect(empty?.reset).toBe(true);
          store.resetMergedEntries(archive, [], null);
          expect(originals()).toHaveLength(1);
        }
        const replaceArchive = (from: number, to: number, entry: typeof original) => {
          const entries = [{ ...entry, filePath: archive }];
          const retire = !lost || from !== 1;
          const update = store.admitMergedTail({
            filePath: archive, entries, reset: true, ordinaryWatchEpoch: 2, ordinaryTailSequence: ++sequence,
            sourceIdentity: identity(to), replacedIdentity: identity(from),
            retiredSource: retire ? { path: `/logs/A.spare-${from}` } : undefined,
            amendments: [], observedThroughLine: 1, parseErrors: 0,
          });
          expect(update?.reset).toBe(true);
          if (retire) expect(update?.retiredSource?.identity).toBe(identity(from));
          else expect(update?.retiredSource).toBeUndefined();
          store.resetMergedEntries(archive, entries, 1, update?.retiredSource);
        };
        // Moving an empty file aside leaves no retired row to carry the rewrite boundary.
        replaceArchive(1, 5, { ...original, message: "later", timestamp: 200_000 });
        expect(originals()).toHaveLength(1);
        expect(useLogStore.getState().mergedTabState?.mergedEntries.filter(row =>
          row.filePath === archive && row.retiredSource?.identity === identity(1)
        )).toHaveLength(emptied || lost ? 0 : 1);
        replaceArchive(5, 1, original);
        expect(useLogStore.getState().mergedTabState?.mergedEntries.filter(row =>
          row.message === "original"
        )).toHaveLength(2);
        expect(originals()).toHaveLength(emptied ? 2 : 1);
        expect(selectOriginal()).toHaveLength(emptied ? 1 : 0);
        return;
      }
      let archiveEpoch = 2;
      if (truncate) {
        const rewritten = [{ ...original, filePath: archive }];
        const truncated = store.admitMergedTail({
          filePath: archive, entries: rewritten, reset: true, ordinaryWatchEpoch: 2, ordinaryTailSequence: 2,
          sourceIdentity: order === "truncate archive first" ? undefined : identity(1),
          amendments: [], observedThroughLine: 1, parseErrors: 0,
        });
        expect(truncated?.reset).toBe(true);
        store.resetMergedEntries(archive, rewritten, 1);
        expect(originals()).toHaveLength(2);
        expect(useLogStore.getState().selectedId).toBeNull();
        if (order === "truncate archive first") {
          // The watch restarts from its original seed after the identity gap.
          archiveEpoch = 3;
          store.beginOrdinaryWatches(new Map([[live, 1], [archive, archiveEpoch]]));
          const restart = store.admitMergedTail({
            filePath: archive, entries: rewritten, reset: true,
            ordinaryWatchEpoch: archiveEpoch, ordinaryTailSequence: 1,
            sourceIdentity: identity(1), replacedIdentity: identity(2),
            amendments: [], observedThroughLine: 1, parseErrors: 0,
          });
          expect(restart).not.toBeNull();
          if (restart?.reset) store.resetMergedEntries(archive, rewritten, 1, restart.retiredSource);
          else store.appendMergedEntries(archive, rewritten, 1);
          expect(originals()).toHaveLength(2);
        }
        for (const [index, sourceIdentity] of [undefined, identity(1)].entries()) {
          store.admitMergedTail({
            filePath: archive, entries: [], reset: false, ordinaryWatchEpoch: archiveEpoch,
            ordinaryTailSequence: (archiveEpoch === 3 ? 2 : 3) + index,
            sourceIdentity, amendments: [], observedThroughLine: 1, parseErrors: 0,
          });
          expect(originals()).toHaveLength(2);
        }
        store.setAllFileVisibility(false);
        store.setAllFileVisibility(true);
        expect(originals()).toHaveLength(2);
      }
      // Both are retired under distinct paths. Only an unchanged generation can be shared.
      const replacement = [{ ...original, filePath: archive, message: "later", timestamp: 200_000 }];
      const next = store.admitMergedTail({
        filePath: archive, entries: replacement, reset: true, ordinaryWatchEpoch: archiveEpoch,
        ordinaryTailSequence: archiveEpoch === 3 ? 4 : truncate ? 5 : 2,
        sourceIdentity: identity(5), replacedIdentity: identity(1), retiredSource: { path: "/logs/A.older" },
        amendments: [], observedThroughLine: 1, parseErrors: 0,
      });
      expect(next?.retiredSource?.identity).toBe(identity(1));
      const selectedArchive = originals()[0].id;
      useLogStore.setState({ selectedId: selectedArchive });
      store.resetMergedEntries(archive, replacement, 1, next?.retiredSource);
      expect(originals()).toHaveLength(truncate ? 2 : 1);
      expect(originals()[0].retiredSource?.identity).toBe(identity(1));
      expect(useLogStore.getState().selectedId).toBe(originals()[0].id);
      expect(selectOriginal()).toHaveLength(truncate ? 1 : 0);
      for (const hidden of [live, archive]) {
        store.setFileVisibility(hidden, false);
        expect(originals()).toHaveLength(1);
        expect(originals()[0].filePath).not.toBe(hidden);
        expect(selectOriginal()).toHaveLength(truncate ? 1 : 0);
        store.setFileVisibility(hidden, true);
      }
    },
  );
});

describe("merged navigation ownership", () => {
  it("carries a jump through appends and sibling rollover, then cancels it on target rollover", () => {
    const target = { filePath: "/merged/a.log", lineNumber: 1 };
    const sibling = "/merged/b.log";
    const state = useLogStore.getState();
    state.clear();
    clearAllTabSnapshots();
    for (const filePath of [target.filePath, sibling]) {
      setCachedTabSnapshot(filePath, {
        entries: [makeEntry({ id: 1, filePath })],
        formatDetected: "Plain",
        parserSelection: PLAIN_SELECTION,
        ordinaryTailSeed: "test-seed",
        totalLines: 1,
        byteOffset: 1,
        selectedSourceFilePath: filePath,
        sourceOpenMode: "single-file",
        activeColumns: [],
      });
    }
    state.createMergedTab([target.filePath, sibling]);
    state.setPendingScrollTarget(target);

    state.appendMergedEntries(sibling, [makeEntry({ id: 2, filePath: sibling })]);
    const updated = useLogStore.getState();
    expect(updated.pendingScrollTarget).toMatchObject(target);
    expect(updated.pendingScrollTarget?.entries).toBe(updated.entries);

    state.resetMergedEntries(sibling, [makeEntry({ id: 1, filePath: sibling })]);
    const siblingReset = useLogStore.getState();
    expect(siblingReset.pendingScrollTarget).toMatchObject(target);
    expect(siblingReset.pendingScrollTarget?.entries).toBe(siblingReset.entries);

    state.resetMergedEntries(target.filePath, [makeEntry({ id: 1, filePath: target.filePath })]);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
  });
});

describe("Windows Firewall source state", () => {
  beforeEach(() => useLogStore.getState().clear());
  function install(path = "/synthetic/firewall.log") {
    const snapshot = firewallSnapshot(path);
    useLogStore.getState().registerFirewallSource(snapshot);
    useLogStore.setState({ sourceOpenMode: "single-file", openFilePath: path, entries: snapshot.entries });
    return snapshot;
  }
  it("carries a pending navigation through an aggregate tail append and clears it on reset", () => {
    const snapshot = install();
    useLogStore.setState({ sourceOpenMode: "aggregate-folder", aggregateFiles: [snapshot] });
    const state = useLogStore.getState();
    const control = state.beginFirewallWatch(snapshot.filePath, 1);
    const target = { filePath: snapshot.filePath, lineNumber: 4 };
    state.setPendingScrollTarget(target);

    state.applyFirewallTail(firewallPayload({
      firewallControl: control,
      entries: [firewallEntry({ id: 1, lineNumber: 5 })],
      observedThroughLine: 5,
    }));

    const updated = useLogStore.getState();
    expect(updated.entries).toHaveLength(2);
    expect(updated.pendingScrollTarget).toMatchObject(target);
    expect(updated.pendingScrollTarget?.entries).toBe(updated.entries);

    state.applyFirewallTail(firewallPayload({
      firewallControl: control,
      reset: true,
      entries: [firewallEntry({ message: "first row after rotation" })],
    }));

    expect(useLogStore.getState().entries).toMatchObject([{ message: "first row after rotation" }]);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
  });
  it("preserves an ordinary file's aggregate navigation through Firewall rollover", () => {
    const snapshot = install();
    const target = makeEntry({ id: 7, filePath: "/synthetic/ordinary.log", lineNumber: 4 });
    const entries = [...snapshot.entries, target];
    useLogStore.setState({
      activeSource: { kind: "folder", path: "/synthetic" },
      sourceOpenMode: "aggregate-folder",
      openFilePath: null,
      entries,
      aggregateFiles: [snapshot, {
        ...aggregateSourceFile(target.filePath, "Plain", PLAIN_SELECTION),
        totalLines: target.lineNumber,
      }],
    });
    const state = useLogStore.getState();
    const control = state.beginFirewallWatch(snapshot.filePath, 1);
    const request = { filePath: target.filePath, lineNumber: target.lineNumber };
    state.setPendingScrollTarget(request);
    expect(useLogStore.getState().pendingScrollTarget?.entries).toBe(entries);

    const replacement = firewallEntry({ lineNumber: target.lineNumber, message: "first row after rotation" });
    state.applyFirewallTail(firewallPayload({
      firewallControl: control,
      reset: true,
      entries: [replacement],
    }));

    const updated = useLogStore.getState();
    expect(updated.entries).not.toBe(entries);
    expect(updated.entries.find((entry) => entry.filePath === snapshot.filePath)).toMatchObject({
      lineNumber: target.lineNumber,
      message: replacement.message,
    });
    expect(updated.pendingScrollTarget).toMatchObject(request);
    expect(updated.pendingScrollTarget?.entries).toBe(updated.entries);
  });
  it("keeps cached line coverage when a subscriber removes the aggregate file during publication", () => {
    const snapshot = install(); const state = useLogStore.getState();
    useLogStore.setState({ sourceOpenMode: "aggregate-folder", aggregateFiles: [snapshot] });
    setCachedTabSnapshot(snapshot.filePath, { entries: snapshot.entries, totalLines: 4, byteOffset: 256, formatDetected: snapshot.formatDetected, parserSelection: snapshot.parserSelection, sourceOpenMode: "single-file", selectedSourceFilePath: snapshot.filePath, activeColumns: ["message"] });
    const control = state.beginFirewallWatch(snapshot.filePath, 1);
    const unsubscribe = useLogStore.subscribe(current => {
      if (current.totalLines === 5 && current.aggregateFiles.length) useLogStore.setState({ aggregateFiles: [] });
    });
    try {
      expect(() => state.applyFirewallTail(firewallPayload({ firewallControl: control, observedThroughLine: 5 }))).not.toThrow();
      expect(getCachedTabSnapshot(snapshot.filePath)?.totalLines).toBe(4);
    } finally { unsubscribe(); }
  });
  it.each(["reopen", "removeOwner", "switchView"] as const)("does not overwrite a cached snapshot after synchronous %s", transition => {
    const snapshot = install(); const state = useLogStore.getState();
    const cached = { entries: snapshot.entries, totalLines: 4, byteOffset: 256, formatDetected: snapshot.formatDetected, parserSelection: snapshot.parserSelection, sourceOpenMode: "single-file" as const, selectedSourceFilePath: snapshot.filePath, activeColumns: ["message" as const] };
    setCachedTabSnapshot(snapshot.filePath, cached);
    const control = state.beginFirewallWatch(snapshot.filePath, 1);
    const replacement = { ...cached, entries: [firewallEntry({ id: 12, lineNumber: 10, message: "new generation" })], totalLines: 10, byteOffset: 900 };
    let transitioned = false;
    const unsubscribe = useLogStore.subscribe(current => {
      if (current.totalLines !== 5 || transitioned) return;
      transitioned = true;
      if (transition === "reopen") {
        state.registerFirewallSource({ ...snapshot, firewallSessionId: "replacement-session", entries: replacement.entries });
        setCachedTabSnapshot(snapshot.filePath, replacement);
      } else if (transition === "removeOwner") {
        state.registerFirewallSource({ ...snapshot, firewallSessionId: undefined });
      } else {
        useLogStore.setState({ openFilePath: "/synthetic/b.log", entries: [firewallEntry({ filePath: "/synthetic/b.log" })], totalLines: 99 });
      }
    });
    try {
      expect(() => state.applyFirewallTail(firewallPayload({ firewallControl: control, observedThroughLine: 5 }))).not.toThrow();
      expect(transitioned).toBe(true);
      expect(getCachedTabSnapshot(snapshot.filePath)).toEqual(transition === "reopen" ? replacement : cached);
    } finally { unsubscribe(); }
  });
  it("keeps epochs in source state and rejects stopped, stale and reopened sessions", () => {
    const snapshot = install(); const state = useLogStore.getState();
    const first = state.beginFirewallWatch(snapshot.filePath, 1)!;
    state.endFirewallWatch(snapshot.filePath, first);
    const second = state.beginFirewallWatch(snapshot.filePath, 2)!;
    expect(second.watchEpoch).toBe(first.watchEpoch + 1);
    state.applyFirewallTail(firewallPayload({ reset: true, entries: [], firewallControl: first }));
    expect(useLogStore.getState().entries).toHaveLength(1);
    state.registerFirewallSource({ ...snapshot, firewallSessionId: "reopened" });
    state.applyFirewallTail(firewallPayload({ reset: true, entries: [], firewallControl: second }));
    expect(useLogStore.getState().entries).toHaveLength(1);
  });
  it("replaces the whole provisional row idempotently and repairs coverage", () => {
    const snapshot = install(); const state = useLogStore.getState();
    state.registerFirewallSource({ ...snapshot, firewallSessionId: "provisional", firewallCoverage: firewallCoverage({ malformed: { count: "1", lines: [4] } }) });
    expect(useLogStore.getState().firewallSources[snapshot.filePath].parseErrors).toBe(1);
    const control = state.beginFirewallWatch(snapshot.filePath, 1)!;
    const repaired = firewallEntry({ message: "repaired", severity: "Warning" });
    const payload = firewallPayload({ firewallControl: control, firewallReplacements: [{ expectedId: 0, expectedLineNumber: 4, entry: repaired }], firewallCoverage: firewallCoverage() });
    state.applyFirewallTail(payload); state.applyFirewallTail(payload);
    expect(useLogStore.getState().entries).toEqual([repaired]);
    expect(useLogStore.getState().firewallSources[snapshot.filePath].parseErrors).toBe(0);
  });
  it("maps source-local IDs in aggregate rows and replaces cumulative coverage", () => {
    const a = firewallSnapshot("/synthetic/a.log"); const b = firewallSnapshot("/synthetic/b.log");
    const state = useLogStore.getState(); state.registerFirewallSource(a); state.registerFirewallSource(b);
    useLogStore.setState({ sourceOpenMode: "aggregate-folder", entries: [{ ...a.entries[0], id: 10 }, { ...b.entries[0], id: 11 }],
      aggregateFiles: [a, b].map(r => ({ filePath: r.filePath, totalLines: r.totalLines, parseErrors: 0, fileSize: r.fileSize, byteOffset: r.byteOffset, formatDetected: r.formatDetected, parserSelection: r.parserSelection })) });
    const control = state.beginFirewallWatch(a.filePath, 1)!; const untouched = useLogStore.getState().entries[1];
    state.beginFirewallWatch(b.filePath, 1);
    setCachedTabSnapshot(a.filePath, { entries: a.entries, totalLines: a.totalLines, byteOffset: a.byteOffset, formatDetected: a.formatDetected, parserSelection: a.parserSelection, sourceOpenMode: "single-file", selectedSourceFilePath: a.filePath, activeColumns: ["message"] });
    const coverage = firewallCoverage({ malformed: { count: "1", lines: [4] } });
    const payload = firewallPayload({ filePath: a.filePath, firewallControl: control, firewallCoverage: coverage,
      firewallReplacements: [{ expectedId: 0, expectedLineNumber: 4, entry: firewallEntry({ filePath: a.filePath, message: "A repaired" }) }] });
    state.applyFirewallTail(payload); state.applyFirewallTail(payload);
    expect(useLogStore.getState().entries.find(e => e.filePath === a.filePath)).toMatchObject({ id: 10, message: "A repaired" });
    expect(useLogStore.getState().entries.find(e => e.filePath === b.filePath)).toEqual(untouched);
    expect(useLogStore.getState().firewallSources[a.filePath].coverage).toEqual(coverage);
    expect(useLogStore.getState().aggregateFiles[0].parseErrors).toBe(1);
    expect(getCachedTabSnapshot(a.filePath)?.entries).toMatchObject([{ id: 0, message: "A repaired" }]);
    expect(useLogStore.getState().firewallSources[b.filePath].watchEpoch).toBe(1);
    state.applyFirewallTail(firewallPayload({ filePath: a.filePath, firewallControl: control, reset: true, observedThroughLine: 0 }));
    expect(useLogStore.getState().entries).toEqual([untouched]);
    expect(useLogStore.getState().aggregateFiles[0].parseErrors).toBe(0);
  });
});
