import { describe, expect, it } from "vitest";
import type { EventLogSourceCoverage, EvtxCoverageGap, EvtxCoverageGapKind } from "./types";
import { projectDiagnosisCoverageGaps } from "../../lib/diagnosis-coverage-transport";
import {
  assertParseResultShape,
  coverageInputKeys,
  formatCoverageGap,
  legacyCoverageDisclosureKey,
  listedCoverageKeys,
  mergeCoverageGaps,
  mergeDiagnosisCoverageGaps,
  mergeStructuredCoverageGaps,
  mergeTailCoverageDelivery,
  summarizeCoverageGaps,
  unreadSourcesFrom,
} from "./evtx-coverage";

describe("mergeCoverageGaps", () => {
  it("accumulates gaps across channels", () => {
    // Each channel loads separately and reports its own gaps. Replacing rather than accumulating
    // would leave only the last channel's gaps visible and silently drop the rest.
    const merged = mergeCoverageGaps(["Application: 3 records unreadable"], [
      "System: stopped at 100000 events",
    ]);
    expect(merged).toEqual([
      "Application: 3 records unreadable",
      "System: stopped at 100000 events",
    ]);
  });

  it("does not repeat a gap when a channel is re-queried", () => {
    // A banner that grows on every refresh trains an operator to stop reading it.
    const first = mergeCoverageGaps([], ["Application: 3 records unreadable"]);
    const second = mergeCoverageGaps(first, ["Application: 3 records unreadable"]);
    expect(second).toHaveLength(1);
  });

  it("keeps the order gaps were first reported in", () => {
    // A gap that moves around the list as later channels finish is hard to read past.
    const merged = mergeCoverageGaps(["first", "second"], ["third", "first"]);
    expect(merged).toEqual(["first", "second", "third"]);
  });

  it("reports nothing when nothing is missing", () => {
    expect(mergeCoverageGaps([], [])).toEqual([]);
  });
});

describe("summarizeCoverageGaps", () => {
  it("uses the singular for one gap", () => {
    expect(summarizeCoverageGaps(["only"])).toBe("1 gap in this view");
  });

  it("uses the plural otherwise", () => {
    expect(summarizeCoverageGaps(["a", "b"])).toBe("2 gaps in this view");
  });
});

describe("gaps across load paths", () => {
  it("a refresh replaces gaps rather than carrying stale ones forward", () => {
    // The refresh clears records, so the gaps describing them have to go too. Keeping them would
    // report a gap from a set no longer on screen while the new result's own gap went unsaid.
    const beforeRefresh = ["Application: 3 records unreadable"];
    const afterClear = mergeCoverageGaps([], ["System: stopped at 100000 events"]);
    expect(afterClear).not.toContain(beforeRefresh[0]);
    expect(afterClear).toEqual(["System: stopped at 100000 events"]);
  });

  it("an incremental channel load adds to what is already reported", () => {
    // Channels load one at a time, so replacing here would leave only the last channel's gaps.
    const first = mergeCoverageGaps([], ["Application: 3 records unreadable"]);
    const second = mergeCoverageGaps(first, ["Security: 1 record unreadable"]);
    expect(second).toHaveLength(2);
  });
});

describe("assertParseResultShape", () => {
  it("accepts a well formed reply", () => {
    const shape = assertParseResultShape({
      records: [],
      channels: [],
      errorMessages: ["Application: 3 records unreadable"],
    });
    expect(shape.errorMessages).toEqual(["Application: 3 records unreadable"]);
  });
  it("preserves an omitted or valid totalRecords count", () => {
    expect(
      assertParseResultShape({ records: [], channels: [], totalRecords: 0 }).totalRecords
    ).toBe(0);
    expect(assertParseResultShape({ records: [], channels: [] }).totalRecords).toBeNull();
  });

  it("rejects a malformed totalRecords count", () => {
    for (const totalRecords of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1, Infinity]) {
      expect(() =>
        assertParseResultShape({ records: [], channels: [], totalRecords })
      ).toThrow(/totalRecords/);
    }
  });
  it("preserves valid archive member provenance", () => {
    const sha256 = "a".repeat(64);
    const shape = assertParseResultShape({
      records: [],
      channels: [],
      archiveMembers: [
        {
          path: "bundle.zip::Application.evtx",
          kind: "evtx",
          sha256,
          outcome: "parsed",
        },
        { path: "bundle.zip::readme.txt", kind: "text", outcome: "unsupported" },
      ],
    });

    expect(shape.archiveMembers).toEqual([
      {
        path: "bundle.zip::Application.evtx",
        kind: "evtx",
        sha256,
        outcome: "parsed",
      },
      { path: "bundle.zip::readme.txt", kind: "text", outcome: "unsupported" },
    ]);
  });

  it.each([
    { path: "bundle.zip::Application.evtx", kind: "evtx", sha256: "a".repeat(64) },
    { path: "bundle.zip::readme.txt", kind: "text", sha256: "a".repeat(64) },
    { path: "bundle.zip::app.reg", kind: "registry" },
    { path: "bundle.zip::app.bin", kind: "binary" },
    { path: "bundle.zip::logs", kind: "directory", sha256: "a".repeat(64) },
  ])("rejects invalid inventoryOnly provenance for $kind", (member) => {
    expect(() =>
      assertParseResultShape({
        records: [],
        channels: [],
        archiveMembers: [{ ...member, outcome: "inventoryOnly" }],
      })
    ).toThrow(/invalid archive member at index 0/);
  });

  it.each([0, -1, 0.5, "2", Number.MAX_SAFE_INTEGER])("rejects invalid omitted count %s", (omittedCount) => {
    expect(() => assertParseResultShape({
      records: [], channels: [],
      archiveMembers: [{ path: "<metadata summary>", kind: "binary", outcome: "limit", omittedCount }],
    })).toThrow(/invalid archive member at index 0/);
  });

  it("preserves failed directory outcomes", () => {
    const archiveMembers = [
      { path: "bundle.zip::logs", kind: "directory", outcome: "malformed" },
      { path: "bundle.zip::link", kind: "directory", outcome: "unsupported" },
    ];
    const shape = assertParseResultShape({ records: [], channels: [], archiveMembers });
    expect(shape.archiveMembers).toEqual(archiveMembers);
  });

  it("rejects malformed archive member provenance instead of dropping it", () => {
    expect(() =>
      assertParseResultShape({
        records: [],
        channels: [],
        archiveMembers: [
          {
            path: "bundle.zip::Application.evtx",
            kind: "evtx",
            sha256: "abc123",
            outcome: "parsed",
          },
        ],
      })
    ).toThrow(/invalid archive member at index 0/);
  });

  it("treats omitted optional collections as empty", () => {
    const shape = assertParseResultShape({ records: [], channels: [] });
    expect(shape.errorMessages).toEqual([]);
    expect(shape.coverageGaps).toEqual([]);
    expect(shape.coverage).toEqual([]);
  });

  it("rejects a non-array errorMessages field", () => {
    expect(() =>
      assertParseResultShape({ records: [], channels: [], errorMessages: "not a list" })
    ).toThrow(/errorMessages/);
  });

  it("rejects malformed errorMessages entries with their field and index", () => {
    expect(() =>
      assertParseResultShape({
        records: [],
        channels: [],
        errorMessages: ["real", 42, null],
      })
    ).toThrow(/errorMessages at index 1/);
  });

  it("rejects a non-array coverageGaps field", () => {
    expect(() =>
      assertParseResultShape({ records: [], channels: [], coverageGaps: "not a list" })
    ).toThrow(/coverageGaps/);
  });

  it("rejects malformed coverageGaps entries with their field and index", () => {
    expect(() =>
      assertParseResultShape({
        records: [],
        channels: [],
        coverageGaps: [
          { source: "real.evtx", kind: "file", reason: "unreadable" },
          { source: "missing-kind", reason: "not a gap" },
          "legacy text",
        ],
      })
    ).toThrow(/coverageGaps at index 1/);
  });

  it("preserves typed native provider-message coverage", () => {
    const shape = assertParseResultShape({
      records: [],
      channels: [],
      coverageGaps: [
        {
          source: "remote-host/ForwardedEvents",
          kind: "provider",
          reason:
            "provider message for Example.Provider could not be rendered at EvtFormatMessage " +
            "(Windows error 15027); raw event data is shown instead",
          providerMessage: {
            provider: "Example.Provider",
            stage: "formatMessage",
            errorCode: 15027,
          },
        },
      ],
    });

    expect(shape.coverageGaps).toEqual([
      expect.objectContaining({
        source: "remote-host/ForwardedEvents",
        providerMessage: {
          provider: "Example.Provider",
          stage: "formatMessage",
          errorCode: 15027,
        },
      }),
    ]);
  });

  it.each([
    ["missing provider", { stage: "formatMessage", errorCode: 15027 }],
    ["blank provider", { provider: "   ", stage: "formatMessage", errorCode: 15027 }],
    ["missing stage", { provider: "Example.Provider", errorCode: 15027 }],
    ["unknown stage", { provider: "Example.Provider", stage: "lookup", errorCode: 15027 }],
    ["missing code", { provider: "Example.Provider", stage: "openPublisherMetadata" }],
    ["negative code", { provider: "Example.Provider", stage: "formatMessage", errorCode: -1 }],
    ["fractional code", { provider: "Example.Provider", stage: "formatMessage", errorCode: 2.5 }],
    [
      "unsafe code",
      {
        provider: "Example.Provider",
        stage: "formatMessage",
        errorCode: Number.MAX_SAFE_INTEGER + 1,
      },
    ],
    [
      "non-number code",
      { provider: "Example.Provider", stage: "formatMessage", errorCode: "15027" },
    ],
  ])("rejects providerMessage with %s", (_label, providerMessage) => {
    expect(() =>
      assertParseResultShape({
        records: [],
        channels: [],
        coverageGaps: [
          {
            source: "Application",
            kind: "provider",
            reason: "provider description unavailable",
            providerMessage,
          },
        ],
      })
    ).toThrow(/coverageGaps at index 0/);
  });

  it("rejects native provider context on a non-provider coverage gap", () => {
    expect(() =>
      assertParseResultShape({
        records: [],
        channels: [],
        coverageGaps: [
          {
            source: "Application",
            kind: "record",
            reason: "record was lost",
            providerMessage: {
              provider: "Example.Provider",
              stage: "formatMessage",
              errorCode: 15027,
            },
          },
        ],
      })
    ).toThrow(/coverageGaps at index 0/);
  });

  it("rejects coverageGaps locations outside the safe integer range", () => {
    expect(() =>
      assertParseResultShape({
        records: [],
        channels: [],
        coverageGaps: [
          {
            source: "oversized.evtx",
            kind: "chunk",
            reason: "incomplete chunk",
            chunkId: Number.MAX_SAFE_INTEGER + 1,
          },
        ],
      })
    ).toThrow(/coverageGaps at index 0/);
  });

  it("rejects a non-array coverage field", () => {
    expect(() =>
      assertParseResultShape({ records: [], channels: [], coverage: "not a list" })
    ).toThrow(/coverage/);
  });

  it("rejects malformed coverage entries with their field and index", () => {
    expect(() =>
      assertParseResultShape({
        records: [],
        channels: [],
        coverage: [
          { kind: "missing", path: "missing.evtx", reason: "not found" },
          { kind: "unknown", path: "unknown.evtx", reason: "invalid kind" },
        ],
      })
    ).toThrow(/coverage at index 1/);
  });

  it("rejects coverageGaps eventRecordId outside the safe integer range", () => {
    expect(() =>
      assertParseResultShape({
        records: [],
        channels: [],
        coverageGaps: [
          {
            source: "oversized.evtx",
            kind: "record",
            reason: "unreadable record",
            eventRecordId: Number.MAX_SAFE_INTEGER + 1,
          },
        ],
      })
    ).toThrow(/coverageGaps at index 0/);
  });

  it("preserves an unsafe coverage-gap record ID through its exact u64 text", () => {
    const eventRecordIdText = "18446744073709551615";
    const shape = assertParseResultShape({
      records: [],
      channels: [],
      coverageGaps: [
        {
          source: "oversized.evtx",
          kind: "record",
          reason: "unreadable record",
          eventRecordId: Number(eventRecordIdText),
          eventRecordIdText,
        },
      ],
    });

    expect(shape.coverageGaps).toEqual([
      expect.objectContaining({ eventRecordIdText }),
    ]);
    expect(formatCoverageGap(shape.coverageGaps[0])).toBe(
      `oversized.evtx record ${eventRecordIdText}: unreadable record`
    );
  });

  it.each([
    ["outside u64", "18446744073709551616", Number("18446744073709551616")],
    ["non-decimal", "record-42", 42],
    ["mismatched", "42", Number.MAX_SAFE_INTEGER + 1],
  ])("rejects %s coverage-gap record ID text", (_label, eventRecordIdText, eventRecordId) => {
    expect(() =>
      assertParseResultShape({
        records: [],
        channels: [],
        coverageGaps: [
          {
            source: "invalid.evtx",
            kind: "record",
            reason: "unreadable record",
            eventRecordId,
            eventRecordIdText,
          },
        ],
      })
    ).toThrow(/coverageGaps at index 0/);
  });

  it("preserves valid coverage entries", () => {
    const shape = assertParseResultShape({
      records: [],
      channels: [],
      coverage: [{ kind: "missing", path: "missing.evtx", reason: "not found" }],
    });
    expect(shape.coverage).toEqual([
      { kind: "missing", path: "missing.evtx", reason: "not found" },
    ]);
  });

  it("rejects a reply whose records are not a list", () => {
    // Spreading this would throw somewhere unrelated and surface as a confusing load error.
    expect(() => assertParseResultShape({ records: null, channels: [] })).toThrow(
      /cannot read/
    );
    expect(() => assertParseResultShape({ channels: [] })).toThrow(/cannot read/);
    expect(() => assertParseResultShape(undefined)).toThrow(/cannot read/);
  });
});

describe("structured recovery gaps", () => {
  it("deduplicates equivalent numeric and zero-padded textual record IDs", () => {
    const numeric = {
      source: "dirty.evtx",
      kind: "record" as const,
      reason: "unreadable record",
      eventRecordId: 42,
    };
    const textual = {
      ...numeric,
      eventRecordIdText: "00042",
    };

    expect(mergeStructuredCoverageGaps([numeric], [textual])).toEqual([
      numeric,
    ]);
  });

  it("keeps chunk and record provenance in the boundary shape", () => {
    const shape = assertParseResultShape({
      records: [],
      channels: [],
      coverageGaps: [
        {
          source: "dirty.evtx",
          kind: "chunk",
          reason: "incomplete chunk",
          chunkId: 9,
        },
        {
          source: "dirty.evtx",
          kind: "xml",
          reason: "malformed XML",
          eventRecordId: 42,
        },
      ],
    });

    expect(shape.coverageGaps).toEqual([
      {
        source: "dirty.evtx",
        kind: "chunk",
        reason: "incomplete chunk",
        chunkId: 9,
      },
      {
        source: "dirty.evtx",
        kind: "xml",
        reason: "malformed XML",
        eventRecordId: 42,
      },
    ]);
  });

  it("keeps distinct native provider stages in the merge key", () => {
    const base = {
      source: "Application",
      kind: "provider" as const,
      reason: "provider message unavailable",
      providerMessage: {
        provider: "Example.Provider",
        stage: "openPublisherMetadata" as const,
        errorCode: 2,
      },
    };
    const formatGap = {
      ...base,
      providerMessage: {
        provider: "Example.Provider",
        stage: "formatMessage" as const,
        errorCode: 2,
      },
    };

    expect(mergeStructuredCoverageGaps([base], [formatGap])).toEqual([base, formatGap]);
  });

});
describe("typed tail coverage", () => {
  const total = (source: string, coalescedCount: string) => ({
    kind: "tailDiagnosticsCoalesced" as const,
    source,
    reason: `${coalescedCount} additional live tail diagnostics were coalesced`,
    coalescedCount,
  });

  it("adds exact counts independently per delivered live source", () => {
    const system = total("System", "3");
    const unread = {
      kind: "accessDenied" as const,
      source: "Host/Security",
      reason: "Localized Event Log response",
      unreadChannel: "Security",
    };
    const combined = mergeTailCoverageDelivery(
      [total("Application", "9007199254740993"), system],
      [total("Application", "11"), unread],
    );
    expect(combined).toEqual([system, unread, total("Application", "9007199254741004")]);
    expect(formatCoverageGap(combined[2])).toBe(
      "Application: 9007199254741004 additional live tail diagnostics were coalesced",
    );
  });

  it("keeps qualified omission counts separate from the same unqualified label", () => {
    const source = "LAB-A/Application";
    const unqualified = total(source, "3");
    const qualified = { ...total(source, "9007199254740993"), remoteMachine: "LAB-A" };
    const combined = mergeTailCoverageDelivery(
      [unqualified, qualified],
      [{ ...total(source, "11"), remoteMachine: "LAB-A" }],
    );
    const remote = { ...total(source, "9007199254741004"), remoteMachine: "LAB-A" };
    expect(combined).toEqual([unqualified, remote]);
    expect(mergeDiagnosisCoverageGaps([total(source, "9007199254741004")], [], [], combined))
      .toEqual([unqualified, remote, total(source, "9007199254741004")]);
  });

  it("keeps identical Live Tail text distinct by machine and kind when claiming one ordinal", () => {
    const local = total("HOST-A/Security", "18");
    const remote = { ...local, remoteMachine: "HOST-A" };
    const literal = { source: local.source, kind: "limitReached" as const, reason: local.reason };
    const input = mergeDiagnosisCoverageGaps([literal], [], [formatCoverageGap(literal)], [local, remote]);
    expect(input).toEqual([local, remote, literal]);
    const keys = coverageInputKeys(input);
    expect(new Set(keys).size).toBe(3);
    for (const ordinal of [0, 1, 2]) {
      const claimed = listedCoverageKeys(keys, [{ inputIndices: [ordinal] }]);
      expect(keys.map((key) => claimed.has(key))).toEqual(keys.map((_, index) => index === ordinal));
    }
  });

  it("keeps local delivery losses from separate watch generations independently visible", () => {
    const first = {
      source: "Application",
      kind: "tailDelivery" as const,
      reason: "live tail batch 0 was not delivered",
      tailSequence: 0,
      tailWatchGeneration: 1,
    };
    const second = { ...first, tailWatchGeneration: 2 };
    expect(formatCoverageGap(first)).toBe(formatCoverageGap(second));
    const input = mergeDiagnosisCoverageGaps([first], [], [formatCoverageGap(first)], [second, { ...second }]);
    expect(input).toEqual([first, second]);
    const keys = coverageInputKeys(input);
    expect(coverageInputKeys([{ ...second }])).toEqual([keys[1]]);
    for (const ordinal of [0, 1]) {
      const claimed = listedCoverageKeys(keys, [{ inputIndices: [ordinal] }]);
      expect(input.filter((_, index) => !claimed.has(keys[index]))).toEqual([input[1 - ordinal]]);
    }
  });

  it("keeps a successful polling fallback and its mirrored line out of diagnosis gaps", () => {
    const polling = {
      kind: "tailPollingFallback" as const,
      source: "Application",
      reason: "using polling after subscription was unsupported",
    };
    expect(mergeDiagnosisCoverageGaps([], [], [], [polling])).toEqual([]);
    const mirror = `  ${formatCoverageGap(polling)}  `;
    expect(mergeDiagnosisCoverageGaps([], [], [mirror], [polling])).toEqual([]);
    expect(mergeDiagnosisCoverageGaps([], [], [mirror, "System: read failed"], [polling]))
      .toEqual(mergeDiagnosisCoverageGaps([], [], ["System: read failed"], []));
  });

  it("keeps typed refusals and prioritizes omission totals in bounded diagnosis", () => {
    const summary = total("Application", "17");
    const unread = {
      kind: "accessDenied" as const,
      source: "Host/Security",
      reason: "Localized Event Log response",
      unreadChannel: "Security",
    };
    const combined = mergeDiagnosisCoverageGaps(
      [],
      [],
      [formatCoverageGap(unread), ...Array.from({ length: 260 }, (_, i) => `source-${i}: unavailable`)],
      [unread, summary],
    );
    expect(combined.slice(0, 2)).toEqual([summary, unread]);
    expect(combined).toHaveLength(256);
    expect(combined.filter((gap) => gap.source === unread.source)).toEqual([unread]);
  });
});

describe("diagnosis coverage gaps", () => {
  it("keeps a CRLF-terminated remote refusal once alongside unrelated notices", () => {
    const refusal = {
      source: "LAB-A/Security",
      remoteMachine: "LAB-A",
      kind: "accessDenied" as const,
      reason: "Zugriff verweigert (1314)\r\n",
    };
    expect(mergeDiagnosisCoverageGaps(
      [refusal], [],
      [formatCoverageGap(refusal), "Application: live batch 1 was not delivered"], [],
    )).toEqual([
      refusal,
      { source: "Application", kind: "record", reason: "live batch 1 was not delivered" },
    ]);
  });

  it("does not infer a coverage kind from untyped reasons", () => {
    const refusal = { source: "Security", kind: "accessDenied" as const, reason: "Read refused" };
    expect(mergeDiagnosisCoverageGaps(
      [refusal], [],
      ["System: Could not verify whether access was denied", "Application: Not known whether there are no events"],
      [],
    )).toEqual([
      refusal,
      { source: "System", kind: "record", reason: "Could not verify whether access was denied" },
      { source: "Application", kind: "record", reason: "Not known whether there are no events" },
    ]);
  });

  it("merges typed, manifest, legacy, and tail gaps deterministically", () => {
    expect(
      mergeDiagnosisCoverageGaps(
        [{ source: "parser.evtx", kind: "chunk", reason: "incomplete chunk", chunkId: 4 }],
        [{ kind: "missing", path: "manifest.evtx", reason: "source path does not exist" }],
        [
          "Application: live batch 1 was not delivered",
          "Remote: remote source unavailable",
          "Parser: malformed XML",
          "Application: live batch 1 was not delivered",
        ],
        [{ source: "Tail", kind: "limitReached", reason: "2 records shortfall" }]
      )
    ).toEqual([
      { source: "parser.evtx", kind: "chunk", reason: "incomplete chunk", chunkId: 4 },
      { source: "manifest.evtx", kind: "missing", reason: "source path does not exist" },
      { source: "Tail", kind: "limitReached", reason: "2 records shortfall" },
      { source: "Application", kind: "record", reason: "live batch 1 was not delivered" },
      { source: "Remote", kind: "record", reason: "remote source unavailable" },
      { source: "Parser", kind: "record", reason: "malformed XML" },
    ]);
  });
  it("keeps one canonical typed gap when its formatted copy is also legacy coverage", () => {
    const typedGap = {
      source: "parser.evtx",
      kind: "limit" as const,
      reason: "reader stopped at 100 events; the source may contain more",
      eventRecordId: 99,
    };

    expect(
      mergeDiagnosisCoverageGaps(
        [typedGap],
        [],
        [
          "parser.evtx record 99: reader stopped at 100 events; the source may contain more",
          "Application: live batch 1 was not delivered",
        ],
        [{ source: "Tail", kind: "record", reason: "unrelated live gap" }]
      )
    ).toEqual([
      typedGap,
      { source: "Tail", kind: "record", reason: "unrelated live gap" },
      { source: "Application", kind: "record", reason: "live batch 1 was not delivered" },
    ]);
  });

  it.each([
    ["limit", "reader stopped at 100 events; the source may contain more"],
    ["limitReached", "stopped after 100 events, the channel could not be read further (EvtNext failed)"],
  ] as const)("preserves typed backend truncation as %s", (kind, reason) => {
    const gap = { source: "Application", kind, reason };
    expect(mergeDiagnosisCoverageGaps([gap], [], [formatCoverageGap(gap)], [])).toEqual([gap]);
  });

  it("makes the frontend bound explicit instead of silently dropping gaps", () => {
    const gaps = mergeDiagnosisCoverageGaps(
      [],
      [],
      Array.from({ length: 257 }, (_, index) => `source-${index}: unreadable record`),
      []
    );
    expect(gaps).toHaveLength(256);
    expect(gaps[gaps.length - 1]).toEqual({
      source: "frontend-diagnosis",
      kind: "limitReached",
      reason:
        "frontend coverage bound omitted 2 additional gaps; " +
        "backend diagnosis also enforces an input cap",
    });
  });
});

describe("unreadSourcesFrom, per gap kind: a source's records were not (all) loaded", () => {
  const gap = (kind: EvtxCoverageGapKind): EvtxCoverageGap => ({ source: "System", kind, reason: `a ${kind} gap` });
  const unread = (...gaps: EvtxCoverageGap[]) =>
    unreadSourcesFrom({ coverageDetails: gaps, manifestCoverage: [], coverageGaps: [], tailCoverageGaps: [] });

  it("is false with no gap at all", () => {
    expect(unread()).toBe(false);
  });

  it.each([
    ["unsupported", true],
    ["accessDenied", true],
    ["missing", true],
    ["invalidPattern", true],
    ["limitReached", true],
    ["file", true],
    ["chunk", true],
    ["record", true],
    ["xml", true],
    ["limit", true],
    ["cancelled", true],
    // Nothing is missing from a source that has no events, nor from a record whose provider text
    // could not be resolved: the records are loaded.
    ["empty", false],
    ["provider", false],
  ] as const)("says %s is %s", (kind, expected) => {
    expect(unread(gap(kind))).toBe(expected);
  });

  it("is true when any one gap loses records, whatever else is listed", () => {
    expect(unread(gap("empty"), gap("provider"), gap("chunk"))).toBe(true);
    expect(unread(gap("empty"), gap("provider"))).toBe(false);
  });
});

describe("unreadSourcesFrom: the store's coverage state, merged as the diagnosis merges it", () => {
  const none = { coverageDetails: [], manifestCoverage: [], coverageGaps: [], tailCoverageGaps: [] };
  const manifestGap = (kind: EventLogSourceCoverage["kind"]): EventLogSourceCoverage => ({
    path: "C:\\Evidence\\System.evtx",
    kind,
    reason: `manifest ${kind}`,
  });

  it("is false when nothing is missing", () => {
    expect(unreadSourcesFrom(none)).toBe(false);
  });

  it("distinguishes typed archive inventory from an unsupported read", () => {
    const archiveMembers = [
      { path: "bundle.zip::inventory", kind: "directory", outcome: "inventoryOnly" },
      { path: "bundle.zip::inventory/settings.reg", kind: "registry", outcome: "inventoryOnly", sha256: "a".repeat(64) },
      { path: "bundle.zip::inventory/cache.bin", kind: "binary", outcome: "inventoryOnly", sha256: "b".repeat(64) },
    ];
    const inventory = assertParseResultShape({ records: [], channels: [], archiveMembers });
    expect(inventory.archiveMembers).toEqual(archiveMembers);
    expect(unreadSourcesFrom({ ...none, coverageDetails: inventory.coverageGaps })).toBe(false);

    const unsupportedMember = { path: "bundle.zip::Security.evtx", kind: "evtx", outcome: "unsupported" };
    const unsupportedGap = {
      source: unsupportedMember.path,
      kind: "unsupported",
      reason: "symbolic-link archive members are not followed",
    };
    const mixed = assertParseResultShape({
      records: [],
      channels: [],
      archiveMembers: [...archiveMembers, unsupportedMember],
      coverageGaps: [unsupportedGap],
    });
    expect(mixed.archiveMembers).toEqual([...archiveMembers, unsupportedMember]);
    expect(mixed.coverageGaps).toEqual([unsupportedGap]);
    expect(unreadSourcesFrom({ ...none, coverageDetails: mixed.coverageGaps })).toBe(true);
  });

  it("reads the structured gaps", () => {
    expect(
      unreadSourcesFrom({ ...none, coverageDetails: [{ source: "Security", kind: "accessDenied", reason: "needs elevation" }] }),
    ).toBe(true);
    expect(
      unreadSourcesFrom({ ...none, coverageDetails: [{ source: "Setup", kind: "empty", reason: "no events" }] }),
    ).toBe(false);
  });

  it("reads the source manifest's coverage", () => {
    expect(unreadSourcesFrom({ ...none, manifestCoverage: [manifestGap("accessDenied")] })).toBe(true);
    expect(unreadSourcesFrom({ ...none, manifestCoverage: [manifestGap("empty")] })).toBe(false);
  });

  it("reads the legacy string gaps by what they say", () => {
    expect(unreadSourcesFrom({ ...none, coverageGaps: ["Security: access denied"] })).toBe(true);
    expect(unreadSourcesFrom({ ...none, coverageGaps: ["System: stopped at 100000 events"] })).toBe(true);
    expect(unreadSourcesFrom({ ...none, coverageGaps: ["Setup: no events"] })).toBe(true);
  });

  it.each([
    { kind: "tailPollingFallback", reason: "using polling after subscription was unsupported" },
    { kind: "provider", reason: "message text unavailable\r\n" },
  ] as const)("does not count a mirrored $kind notice as an unread source", ({ kind, reason }) => {
    const gap = { source: "System", kind, reason };
    const state = {
      ...none,
      ...(kind === "tailPollingFallback" ? { tailCoverageGaps: [gap] } : { coverageDetails: [gap] }),
      coverageGaps: [formatCoverageGap(gap)],
    };
    expect(unreadSourcesFrom(state)).toBe(false);
    expect(unreadSourcesFrom({ ...state, coverageGaps: [...state.coverageGaps, "System: read interrupted"] })).toBe(true);
  });

  it("reads the live-tail gaps", () => {
    expect(unreadSourcesFrom({ ...none, tailCoverageGaps: [
      { source: "Application", kind: "tailDelivery", reason: "not delivered" },
    ] })).toBe(true);
    expect(unreadSourcesFrom({ ...none, tailCoverageGaps: [
      { source: "Setup", kind: "empty", reason: "no events" },
    ] })).toBe(false);
  });

  it("is true when so many gaps were merged that the list was bounded, which is itself a gap", () => {
    const many = Array.from({ length: 300 }, (_, i) => ({
      source: `Channel${i}`, kind: "empty" as const, reason: "no events",
    }));
    expect(unreadSourcesFrom({ ...none, coverageDetails: many.slice(0, 1) })).toBe(false);
    expect(unreadSourcesFrom({ ...none, coverageDetails: many })).toBe(true);
  });
});

describe("the shared coverage key", () => {
  // The grid banner keys its lines with these and the rail claims a summary's input keys, so a gap
  // and the diagnosis input it became must share one key or it shows twice or nowhere.
  const keysOf = (...args: Parameters<typeof mergeDiagnosisCoverageGaps>) => {
    const input = mergeDiagnosisCoverageGaps(...args);
    return new Set(coverageInputKeys(input));
  };

  it("keys a legacy line with no source the way diagnosis files it", () => {
    expect(legacyCoverageDisclosureKey("  reader stalled  ")).toBe(
      "event-log: reader stalled",
    );
    const tail = { source: "live-tail", kind: "tailDelivery" as const, reason: "batch 4 was not received" };
    expect(keysOf([], [], ["  reader stalled  "], [tail])).toEqual(
      new Set(["event-log: reader stalled", "live-tail: batch 4 was not received"]),
    );
  });

  it("keys a manifest row and its mirrored legacy line as one", () => {
    const path = "C:\\Fixture\\EventLogs\\Security.evtx";
    const reason = "source metadata access was denied";
    const legacyKey = legacyCoverageDisclosureKey(`${path}: ${reason}`);
    expect(legacyKey).toBe(`${path}: ${reason}`);
    expect(
      keysOf([], [{ kind: "accessDenied", path, reason }], [`${path}: ${reason}`], []),
    ).toEqual(new Set([legacyKey]));
  });

  it("keys a located gap by its formatted line, legacy copy included", () => {
    const gap = { source: "C:\\x.evtx", kind: "chunk" as const, reason: "chunk rejected", chunkId: 3 };
    const line = formatCoverageGap(gap);
    expect(line).toBe("C:\\x.evtx chunk 3: chunk rejected");
    expect(legacyCoverageDisclosureKey(line)).toBe(line);
    expect(keysOf([gap], [], [line], [])).toEqual(new Set([line]));
  });

  it("leaves gaps beyond the frontend bound out of the input keys", () => {
    const gaps = Array.from({ length: 258 }, (_, index) => ({
      source: `source-${index}`,
      kind: "record" as const,
      reason: `gap ${index}`,
    }));
    const keys = keysOf(gaps, [], [], []);
    expect(keys.has("source-0: gap 0")).toBe(true);
    expect(keys.has("source-254: gap 254")).toBe(true);
    expect(keys.has("source-255: gap 255")).toBe(false);
    expect(keys.has("source-257: gap 257")).toBe(false);
  });
});

describe("claiming only the coverage rows a surface lists", () => {
  const SYSTEM = { source: "System", kind: "record" as const, reason: "record unavailable" };
  const PROFILE = {
    source: "C:\\Users\\alice\\Downloads\\System.evtx",
    kind: "chunk" as const,
    reason: "chunk 3 is missing or zero-filled",
    chunkId: 3,
  };

  it("keys the inputs that reach the engine at their own ordinal", () => {
    expect(coverageInputKeys([SYSTEM, PROFILE])).toEqual([
      formatCoverageGap(SYSTEM),
      formatCoverageGap(PROFILE),
    ]);
    // A bounded transport's notice takes the next ordinal; it names no store gap.
    expect(coverageInputKeys([SYSTEM])).toEqual([formatCoverageGap(SYSTEM)]);
  });

  it("joins a listed row to its gaps by ordinal, whatever the row's text says", () => {
    const keys = coverageInputKeys([SYSTEM, PROFILE]);
    // The engine's display projection rewrote the profile path; the ordinal still names it.
    const redactedRow = { source: "C:\\Users\\[user]\\Downloads\\System.evtx", inputIndices: [1] };
    expect(listedCoverageKeys(keys, [redactedRow])).toEqual(new Set([formatCoverageGap(PROFILE)]));
    // One row may report several inputs.
    expect(listedCoverageKeys(keys, [{ inputIndices: [0, 1] }])).toEqual(
      new Set([formatCoverageGap(SYSTEM), formatCoverageGap(PROFILE)]),
    );
  });

  it("names nothing through an engine-found row, an unknown ordinal, or an unlisted row", () => {
    const keys = coverageInputKeys([SYSTEM]);
    expect(listedCoverageKeys(keys, [{}, { inputIndices: [] }])).toEqual(new Set());
    expect(listedCoverageKeys(keys, [{ inputIndices: [5] }])).toEqual(new Set());
    expect(listedCoverageKeys(keys, [])).toEqual(new Set());
  });
});

describe("which input ordinals reach the engine", () => {
  const gap = (index: number) => ({
    source: `Channel-${index}`,
    kind: "record" as const,
    reason: `gap ${index}`,
  });
  const oversized = { ...gap(0), reason: "x".repeat(5_000) };

  it("is every gap when the transport carries them unchanged", () => {
    expect(projectDiagnosisCoverageGaps([gap(0), gap(1)]).retainedOriginals).toHaveLength(2);
  });

  it("is every gap when it only compacts a field: its notice follows them", () => {
    expect(projectDiagnosisCoverageGaps([oversized, gap(1)]).retainedOriginals).toHaveLength(2);
  });

  it("keeps original disclosure keys in wire order when a late refusal displaces a gap", () => {
    const refusal = { ...gap(255), kind: "accessDenied" as const };
    const ordinary = Array.from({ length: 254 }, (_, i) => gap(i + 1));
    const input = [oversized, ...ordinary, refusal];
    const projection = projectDiagnosisCoverageGaps(input);
    expect(projection.gaps[0]).toEqual(refusal);
    expect(projection.gaps[1].reason).toContain("…[truncated:");
    expect(projection.gaps[255].source).toBe("diagnosis-input-projection");
    expect(projection).toHaveProperty("retainedOriginals", [refusal, oversized, ...ordinary.slice(0, -1)]);
    const keys = coverageInputKeys(projection.retainedOriginals);
    expect(listedCoverageKeys(keys, [{ inputIndices: [0, 1, 255] }])).toEqual(
      new Set([formatCoverageGap(refusal), formatCoverageGap(oversized)]),
    );
    expect(input[0]).toBe(oversized);
    expect(input[255]).toBe(refusal);
  });

  it("stops one short at the transport bound: the notice takes the last ordinal", () => {
    const full = [oversized, ...Array.from({ length: 255 }, (_, index) => gap(index + 1))];
    expect(full).toHaveLength(256);
    expect(projectDiagnosisCoverageGaps(full).retainedOriginals).toHaveLength(255);
  });
});
