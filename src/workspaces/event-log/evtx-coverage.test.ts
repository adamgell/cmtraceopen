import { describe, expect, it } from "vitest";
import type { EventLogSourceCoverage, EvtxCoverageGap, EvtxCoverageGapKind } from "./types";
import {
  assertParseResultShape,
  coverageForDisplay,
  formatCoverageGap,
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

  it("keeps mirrored polling out of displayed gaps", () => {
    const polling = { source: "System", kind: "tailPollingFallback" as const, reason: "using polling" };
    const message = formatCoverageGap(polling);
    expect(coverageForDisplay([message], [], [polling])).toEqual({
      gaps: [], tailTotals: [], polling: [message], gapCount: 0,
    });
  });

  it("counts a mirrored tail omission summary once alongside an independent read error", () => {
    const summary = total("System", "3");
    const message = formatCoverageGap(summary);
    const error = "System: read interrupted";
    expect(coverageForDisplay([message, error], [], [summary])).toEqual({
      gaps: [error], tailTotals: [message], polling: [], gapCount: 2,
    });
  });

  it("keeps a successful polling fallback out of diagnosis gaps", () => {
    expect(mergeDiagnosisCoverageGaps([], [], [], [{
      kind: "tailPollingFallback",
      source: "Application",
      reason: "using polling after subscription was unsupported",
    }])).toEqual([]);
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
