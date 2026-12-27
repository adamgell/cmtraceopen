/**
 * The words the Correlation view says, and the copied text. The two things this file protects most
 * are that a narrowed or partial view says so, and that nothing here reads as cause.
 */
import { requireFixture } from "../../test-utils/require-fixture";
import { describe, expect, it, vi } from "vitest";
import dockSource from "./EvtxCorrelationDock.tsx?raw";
import viewSource from "./EvtxCorrelationView.tsx?raw";
import copySource from "./evtx-correlation-copy.ts?raw";
import fixtureDocument from "./__fixtures__/correlation-edges.json";
import {
  buildCorrelationChains,
  type CorrelationChain,
  type CorrelationChainStrength,
} from "./evtx-correlation-chains";
import {
  DOCK_SCOPE_NOTE,
  LINKS_LOADING_TEXT,
  NOT_IN_TIMELINE_NOTE,
  NOT_READ_NOTE,
  UNRESOLVED_INPUT_NOTE,
  ANALYSIS_BUILDING_TEXT,
  CHAIN_COUNT_NOT_KNOWN_TEXT,
  CHAIN_ENTRIES_BEING_READ_TEXT,
  CHAIN_STEPS_NOT_READ_TEXT,
  CONTAINS_SELECTED_ENTRY_SUFFIX,
  NO_ANALYSIS_TEXT,
  NO_CHAINS_QUALIFIED_TEXT,
  NO_ENTRY_POSITION_TEXT,
  NO_LINKED_EVENTS_TEXT,
  NO_POSITION_TEXT,
  NO_SELECTION_TEXT,
  NO_SESSION_TEXT,
  READING_EDGES_TEXT,
  READING_WINDOW_TEXT,
  SAME_TIME_NOTE,
  SCOPE_NOT_KNOWN_NOTICE,
  SEQUENCE_HEADING,
  SEQUENCE_ORDER_NOTE,
  STRENGTH_LABELS,
  UNREAD_SOURCES_CHAINS_NOTE,
  UNREAD_SOURCES_NOTE,
  WAIT_FOR_ENTRIES_REASON,
  UNTIMED_TEXT,
  UPDATING_CORRELATION_TEXT,
  ambiguousEventNote,
  chainActionAvailability,
  chainCopyText,
  chainRowName,
  correlationFailureText,
  correlationNotices,
  coverageGapNotice,
  dockOmissionNotice,
  dockSubtitle,
  edgeErrorNotice,
  edgeInputNotice,
  emptyWindowText,
  keyKindLabel,
  nearbyReason,
  nearbyHeading,
  nearbyReasonOfLabel,
  noChainsFoundText,
  noLinkedChainsText,
  noLinkingChainsLine,
  openDisabledText,
  moreText,
  notReadNote,
  outsideWindowNote,
  partialChainTitle,
  pastCapNotice,
  plotOmissionNotice,
  renderCapNotice,
  scanNotice,
  sharedOriginNote,
  scopeDisclosure,
  sourcesText,
  timelineReadingText,
  uncorrelatedOriginsNotice,
  unmatchableNote,
  unresolvedNotice,
  unresolvedStepsNotice,
  whyHeading,
  whyStatement,
  windowFailureText,
  windowNotice,
  windowWidthLabel,
  type ChainCopyInput,
  type UnplacedEvidence,
} from "./evtx-correlation-copy";
import { WAIT_FOR_UPDATE_REASON } from "./evtx-unplaced";
import * as copyExports from "./evtx-correlation-copy";
import { classifyCoverageGaps } from "./evtx-correlation-gaps";
import * as viewModelExports from "./evtx-correlation-view-model";
import { COMPLETE_VIEW } from "./evtx-correlation-test-fixtures";
import {
  IN_ANOTHER_CHAIN_LABEL,
  LINK_TO_EVENT_UNKNOWN_LABEL,
  NOT_IN_THIS_CHAIN_LABEL,
  NOT_LINKED_LABEL,
  NO_LOADED_LINK_LABEL,
  UNLOADED_ENTRY,
  UNTITLED_CHAIN,
  axisTicks,
  buildChainPlot,
  chainAccessibleName,
  chainSequence,
  chainTitle,
  describeLanes,
  entriesText,
  entryLabel,
  formatDelta,
  keyHeader,
  middleTruncate,
  shortEntryId,
  spanText,
  tickLabels,
  whyRows,
} from "./evtx-correlation-view-model";
import { buildEvtxVisualTokens } from "./evtx-visual-tokens";
import { getAllThemes } from "../../lib/themes";
import {
  assertUnifiedTimelineShape,
  timelineOriginId,
  type TimelineCorrelationEdge,
  type TimelineItem,
  type TimelineSeverity,
} from "./unified-timeline";

const rid = (n: number) => `source4:Live|machine10:DESKTOP-01|channel6:System|record${n}`;
const T0 = Date.UTC(2026, 9, 6, 10, 20, 0);

function fixtureEdges(name: string): TimelineCorrelationEdge[] {
  const scenarios = fixtureDocument.scenarios as unknown as Record<
    string,
    { edges: unknown[]; coverageGaps: unknown[] }
  >;
  const scenario = scenarios[name];
  if (scenario === undefined) throw new Error(`no fixture scenario ${name}`);
  return assertUnifiedTimelineShape({
    items: [],
    unplaced: [],
    edges: scenario.edges,
    coverageGaps: scenario.coverageGaps,
  }).edges;
}

function eventItem(
  n: number,
  timestampMs: number,
  severity: TimelineSeverity = "info",
  message = `message ${n}`,
  eventId = 100 + n,
): TimelineItem {
  return {
    timestampMs,
    severity,
    message,
    origin: {
      kind: "event",
      stableId: rid(n),
      source: "Live",
      machine: "DESKTOP-01",
      bundle: null,
      channel: "System",
      provider: "P",
      processId: null,
      eventId,
      recordId: n,
    },
  };
}

function chainFor(name: string, items: TimelineItem[]): CorrelationChain {
  const edges = fixtureEdges(name);
  const model = buildCorrelationChains({
    items,
    timelineEdges: edges,
    totalTimelineEdges: edges.length,
    findings: [],
  });
  return requireFixture(model.chains[0]);
}

const mapOf = (items: TimelineItem[]) =>
  new Map(items.map((item) => [timelineOriginId(item.origin), item]));

const COMPLETE = { edgeInputComplete: true, unloadedEdgeCount: 0 };
/** What no string may say unless the entry is proven unplaced (the scan finished, on a complete list). */
const NO_UNPROVEN_CLAIM = /not placed|no timeline position|without a timeline position|no timestamp/i;
const PROVEN = { scanComplete: true, unplacedListComplete: true, unplacedIds: new Set<string>() };

function copyInput(chain: CorrelationChain, items: TimelineItem[], overrides: Partial<ChainCopyInput> = {}): ChainCopyInput {
  return {
    chain,
    itemsById: mapOf(items),
    timeZoneMode: "utc",
    scope: null,
    edgeInput: COMPLETE,
    gaps: classifyCoverageGaps([], 0),
    scan: { state: "complete", stoppedBy: null, error: null },
    unplaced: PROVEN,
    ...overrides,
  };
}

describe("STRENGTH_LABELS", () => {
  it("equals the label the visual tokens give each strength, in every theme", () => {
    for (const theme of getAllThemes()) {
      const tokens = buildEvtxVisualTokens(theme);
      for (const strength of Object.keys(STRENGTH_LABELS) as CorrelationChainStrength[]) {
        expect(STRENGTH_LABELS[strength], `${theme.id} ${strength}`).toBe(tokens.strengths[strength].label);
      }
    }
  });
});

describe("scopeDisclosure with a scope that is not known (P5)", () => {
  it("keeps an unread event count distinct from a filtered count of zero", () => {
    const scope = { loadedCount: 2, textLogCount: 1 };
    expect(scopeDisclosure({ ...scope, visibleCount: null })).toEqual(scopeDisclosure(null));
    expect(scopeDisclosure({ ...scope, visibleCount: 0 })?.strengthNote).toContain("0 events visible");
  });
  it("says so, and never reads it as nothing narrowed", () => {
    const disclosure = scopeDisclosure(null);
    expect(disclosure).toEqual({ strengthNote: SCOPE_NOT_KNOWN_NOTICE, textLogNote: null });
    expect(SCOPE_NOT_KNOWN_NOTICE).toBe(
      "The events this model was built from are not known here, so events outside them may make an Exact link ambiguous.",
    );
  });

  it("goes into the copied text, so a paste cannot read as more certain than the view", () => {
    const items = [eventItem(1, T0, "info", "a", 101), eventItem(2, T0 + 1_000, "info", "b", 102)];
    const text = chainCopyText(copyInput(chainFor("exactPair", items), items, { scope: scopeDisclosure(null) }));
    expect(text).toContain(SCOPE_NOT_KNOWN_NOTICE);
  });
});

describe("scopeDisclosure (decision 10)", () => {
  it("is null while nothing is narrowed, because there is nothing events were left out of", () => {
    expect(scopeDisclosure({ visibleCount: 10, loadedCount: 10, textLogCount: 4 })).toBeNull();
    expect(scopeDisclosure({ visibleCount: 11, loadedCount: 10, textLogCount: 0 })).toBeNull();
  });

  it("says links and strengths are computed over the visible events and that others can make an Exact link ambiguous", () => {
    const disclosure = scopeDisclosure({ visibleCount: 12, loadedCount: 1_300, textLogCount: 0 });
    expect(disclosure?.strengthNote).toBe(
      "Links and strengths are computed over the 12 events visible. Events outside the view can make an Exact link ambiguous.",
    );
    expect(disclosure?.textLogNote).toBeNull();
  });

  it("uses the singular for one visible event", () => {
    expect(scopeDisclosure({ visibleCount: 1, loadedCount: 5, textLogCount: 0 })?.strengthNote).toContain(
      "the 1 event visible",
    );
  });

  it("adds the rail's sentence about text logs only when text logs were given to the session", () => {
    expect(scopeDisclosure({ visibleCount: 1, loadedCount: 5, textLogCount: 3 })?.textLogNote).toBe(
      "Text logs are not scoped.",
    );
    expect(scopeDisclosure({ visibleCount: 1, loadedCount: 5, textLogCount: 0 })?.textLogNote).toBeNull();
  });

  it("omits the unscoped log notice for a session built with a text log time range", () => {
    const disclosure = scopeDisclosure({
      visibleCount: 1, loadedCount: 5, textLogCount: 3, textLogsScoped: true,
    });
    expect(disclosure?.strengthNote).toContain("1 event visible");
    expect(disclosure?.textLogNote).toBeNull();
  });

  it("keeps archive and clipped text warnings together when every event is visible", () => {
    const disclosure = scopeDisclosure({
      visibleCount: 3, loadedCount: 3, textLogCount: 0,
      archivedTextScoped: true, textLogsScoped: true, textLogsTimeClipped: true,
    });
    const notes = [disclosure?.strengthNote, disclosure?.textLogNote].join(" ");
    expect(notes).toContain("This analysis excludes some archived text rows.");
    expect(notes).toContain("Text log entries were limited to the active time range.");
    expect(notes).not.toContain("Exact link ambiguous");
    expect(notes).not.toContain("not scoped");
  });

  it("explains a source or time filter even when every event is visible and no text entries remain", () => {
    const disclosure = scopeDisclosure({ visibleCount: 3, loadedCount: 3, textLogCount: 0, textLogsScoped: true });
    expect(disclosure?.strengthNote).toContain("Text logs are limited by the current source or time range.");
    expect(disclosure?.strengthNote).not.toContain("Exact link ambiguous");
    expect(disclosure?.textLogNote).toBeNull();
  });

  it("reports clipped text alongside a narrowed or unknown Windows event scope", () => {
    const textScope = { loadedCount: 4, textLogCount: 0, textLogsScoped: true, textLogsTimeClipped: true } as const;
    const note = "Text log entries were limited to the active time range.";
    const mixed = scopeDisclosure({ ...textScope, visibleCount: 2 });
    expect(mixed?.strengthNote).toContain("2 events visible");
    expect(mixed?.strengthNote).toContain("Events outside the view can make an Exact link ambiguous.");
    expect(mixed?.textLogNote).toBe(note);
    expect(scopeDisclosure({ ...textScope, visibleCount: null })).toEqual({
      strengthNote: SCOPE_NOT_KNOWN_NOTICE, textLogNote: note,
    });
  });

  it("is narrowed by even one event", () => {
    expect(scopeDisclosure({ visibleCount: 4, loadedCount: 5, textLogCount: 0 })).not.toBeNull();
  });
});

describe("edgeInputNotice", () => {
  it("is silent only when every edge was loaded", () => {
    expect(edgeInputNotice(COMPLETE)).toBeNull();
  });

  it("uses a singular edge when only one is missing", () => {
    expect(edgeInputNotice({ edgeInputComplete: false, unloadedEdgeCount: 1 })).toContain("1 correlation edge was not loaded");
  });

  it("says how many edges were left out when it knows", () => {
    expect(edgeInputNotice({ edgeInputComplete: false, unloadedEdgeCount: 40 })).toBe(
      "Correlation details are paged and bounded: 40 correlation edges were not loaded, so chains may be incomplete.",
    );
  });

  it("says the total is not known when it does not, and never claims zero were left out", () => {
    const notice = edgeInputNotice({ edgeInputComplete: false, unloadedEdgeCount: 0 });
    expect(notice).toContain("paged and bounded");
    expect(notice).toContain("not known");
    expect(notice).not.toMatch(/\b0\b/);
  });
});

describe("renderCapNotice", () => {
  it("uses the spec's sentence when rows were dropped", () => {
    expect(renderCapNotice({ shown: 100, totalCount: 120, omittedCount: 20 })).toBe(
      "Showing the first 100 of 120; 20 omitted.",
    );
  });

  it("is silent when nothing was dropped", () => {
    expect(renderCapNotice({ shown: 12, totalCount: 12, omittedCount: 0 })).toBeNull();
  });
});

describe("pastCapNotice", () => {
  it("says the selected row is listed after the rows the cap kept, with the number it kept", () => {
    expect(pastCapNotice(100)).toBe("The selected chain is past the first 100 rows, so it is listed after them.");
    expect(pastCapNotice(1_000)).toContain("first 1,000 rows");
  });

  it("is not the cap line and claims nothing about edges", () => {
    expect(pastCapNotice(100)).not.toMatch(/omitted|paged|bounded|edges/);
  });
});

describe("the render cap line and the paged-and-bounded notice are two different omissions", () => {
  it("never borrow each other's words, so edges never loaded are not read as rows dropped by the cap", () => {
    const cap = renderCapNotice({ shown: 100, totalCount: 120, omittedCount: 20 });
    expect(cap).not.toMatch(/paged|bounded|edges|loaded/);
    for (const state of [
      { edgeInputComplete: false, unloadedEdgeCount: 40 },
      { edgeInputComplete: false, unloadedEdgeCount: 0 },
    ]) {
      expect(edgeInputNotice(state)).not.toMatch(/Showing the first|omitted/);
    }
  });
});

describe("unresolvedNotice", () => {
  const chain = (ids: string[], memberCount = 5) => ({ unresolvedMemberIds: ids, memberCount });

  it("is silent when every member is placed", () => {
    expect(unresolvedNotice(chain([]), PROVEN)).toBeNull();
  });

  it("says no timestamp only when the scan finished, the unplaced list is complete, and every one is on it", () => {
    const evidence = { ...PROVEN, unplacedIds: new Set(["a", "b"]) };
    expect(unresolvedNotice(chain(["a", "b"]), evidence)).toBe(
      "2 of 5 entries carry no timestamp, so they are not placed on the plot.",
    );
  });

  it.each([
    ["the scan did not finish", { scanComplete: false, unplacedListComplete: true, unplacedIds: new Set(["a"]) }],
    ["the unplaced list is cut", { scanComplete: true, unplacedListComplete: false, unplacedIds: new Set(["a"]) }],
    ["one is not on the list", { scanComplete: true, unplacedListComplete: true, unplacedIds: new Set<string>() }],
  ])("only says no position was loaded when %s", (_why, evidence) => {
    const text = unresolvedNotice(chain(["a"]), evidence);
    expect(text).toBe("1 of 5 entries has no loaded timeline position, so it is not drawn on the plot.");
    expect(text).not.toContain("timestamp");
  });
});

describe("plotOmissionNotice", () => {
  it("is silent when no cap left anything out", () => {
    expect(plotOmissionNotice({ omittedMarkers: 0, omittedConnectors: 0 })).toBeNull();
  });

  it("names entries and connectors that were left out, singular and plural", () => {
    expect(plotOmissionNotice({ omittedMarkers: 1, omittedConnectors: 0 })).toBe(
      "1 entry is listed in Sequence but not drawn.",
    );
    expect(plotOmissionNotice({ omittedMarkers: 30, omittedConnectors: 3 })).toBe(
      "30 entries are listed in Sequence but not drawn; 3 connectors are not drawn.",
    );
  });
});

describe("coverageGapNotice", () => {
  const gaps = (global: boolean, previewCut: boolean) => ({ originIds: new Set<string>(), global, previewCut });

  it("says nothing when no gap stops the view from being whole", () => {
    expect(coverageGapNotice(gaps(false, false))).toBeNull();
    // A gap that names one origin is attributed to that origin, not to the whole view.
    expect(coverageGapNotice({ originIds: new Set(["a"]), global: false, previewCut: false })).toBeNull();
  });

  it("states each cause in its own words, and always as a coverage state, never as no link", () => {
    expect(coverageGapNotice(gaps(true, false))).toBe(
      "The engine limited correlation, so some entries may not have been correlated and chains may be incomplete.",
    );
    expect(coverageGapNotice(gaps(false, true))).toBe(
      "More coverage gaps may exist than are listed, so some entries may not have been correlated and chains may be incomplete.",
    );
    expect(coverageGapNotice(gaps(true, true))).toMatch(/limited correlation and may report more coverage gaps/);
    for (const [global, cut] of [[true, false], [false, true], [true, true]] as const) {
      expect(coverageGapNotice(gaps(global, cut))).not.toMatch(/no link|not linked/i);
    }
  });

  it("is on for the safe value of an unknown session", () => {
    expect(coverageGapNotice({ originIds: new Set(), global: false, previewCut: true })).not.toBeNull();
  });
});

describe("uncorrelatedOriginsNotice, what a gap that names an origin means for every claim of absence (#841, review M1)", () => {
  const origins = (preview: { source: string; reason: string }[], total: number | null = preview.length) =>
    classifyCoverageGaps(preview, total);
  const gapOf = (n: number, reason = "identity conflict") => ({ source: rid(n), reason });

  it("says nothing when the engine left no origin uncorrelated, whatever else is cut or limited", () => {
    expect(uncorrelatedOriginsNotice(origins([]))).toBeNull();
    expect(uncorrelatedOriginsNotice({ originIds: new Set(), global: true, previewCut: true })).toBeNull();
    // A display gap is list-view compaction, not an origin the engine left out.
    expect(uncorrelatedOriginsNotice(origins([{ source: "timeline-item-projection", reason: "compaction" }]))).toBeNull();
  });

  it("says how many events could not be fully correlated, in the singular and the plural", () => {
    expect(uncorrelatedOriginsNotice(origins([gapOf(1)]))).toBe(
      "1 event could not be fully correlated, so links involving it may be missing.",
    );
    expect(uncorrelatedOriginsNotice(origins([gapOf(1), gapOf(2)]))).toBe(
      "2 events could not be fully correlated, so links involving them may be missing.",
    );
  });

  it("says 'At least' when the gap preview is cut: the gaps that are not shown may name more origins", () => {
    expect(uncorrelatedOriginsNotice(origins([gapOf(1), gapOf(2)], 9))).toBe(
      "At least 2 events could not be fully correlated, so links involving them may be missing.",
    );
    expect(uncorrelatedOriginsNotice(origins([gapOf(1)], null))).toBe(
      "At least 1 event could not be fully correlated, so links involving it may be missing.",
    );
  });

  it("counts distinct origins: a gap stated twice, a global gap and a display gap are not more origins", () => {
    const gaps = origins([
      gapOf(1),
      gapOf(1, "process start identity"),
      gapOf(2, "machine identity unavailable"),
      { source: "correlation", reason: "limit" },
      { source: "timeline-item-projection", reason: "compaction" },
    ]);
    expect(uncorrelatedOriginsNotice(gaps)).toBe(
      "2 events could not be fully correlated, so links involving them may be missing.",
    );
  });

  it("is a coverage state, never a claim about links", () => {
    for (const text of [
      uncorrelatedOriginsNotice(origins([gapOf(1)])),
      uncorrelatedOriginsNotice(origins([gapOf(1), gapOf(2)], 9)),
    ]) {
      expect(text).not.toMatch(/no link|not linked|no linked/i);
    }
  });
});

describe("scanNotice and edgeErrorNotice", () => {
  it("say nothing unless reading the timeline stopped early", () => {
    for (const state of ["idle", "running", "complete"] as const) {
      expect(scanNotice({ state, stoppedBy: null, error: null }), state).toBeNull();
    }
    expect(edgeErrorNotice(null)).toBeNull();
  });

  it("name what stopped the read, and only claim that no position was loaded", () => {
    expect(scanNotice({ state: "incomplete", stoppedBy: "budget", error: null })).toBe(
      "Reading the timeline stopped at its memory limit, so some entries have no loaded timeline position.",
    );
    expect(scanNotice({ state: "incomplete", stoppedBy: "error", error: "timeline down" })).toBe(
      "Reading the timeline stopped on an error (timeline down), so some entries have no loaded timeline position.",
    );
    expect(scanNotice({ state: "incomplete", stoppedBy: "error", error: null })).toBe(
      "Reading the timeline stopped on an error, so some entries have no loaded timeline position.",
    );
    expect(scanNotice({ state: "incomplete", stoppedBy: null, error: null })).toBe(
      "Reading the timeline did not finish, so some entries have no loaded timeline position.",
    );
    expect(edgeErrorNotice("edges down")).toBe("Loading correlation edges stopped on an error (edges down).");
  });
});

describe("whyHeading and whyStatement", () => {
  const items = [eventItem(1, T0), eventItem(2, T0 + 6_000)];

  it("heads an exact or candidate row as a link and an ambiguous or blocked row as not one", () => {
    expect(whyHeading("exact")).toBe("Why these are linked");
    expect(whyHeading("candidate")).toBe("Why these are linked");
    expect(whyHeading("ambiguous")).toBe("Why this is not a link");
    expect(whyHeading("coverageBlocked")).toBe("Why this is not a link");
  });

  it("states the spec's sentence for a real exact pair", () => {
    expect(whyStatement(chainFor("exactPair", items))).toBe(
      "One ActivityId value matches across 2 entries on one machine.",
    );
  });

  it("calls a candidate link a candidate, not a confirmed one", () => {
    const statement = whyStatement(chainFor("secondaryPair", items));
    expect(statement).toContain("candidate link, not a confirmed one");
  });

  it("says an ambiguous group establishes no single link", () => {
    const statement = whyStatement(chainFor("group3", [...items, eventItem(3, T0 + 7_000)]));
    expect(statement).toBe(
      "The ambiguous group of 3 entries includes ActivityId x. No single link between two of them is established.",
    );
  });

  it("gives the engine's own gap reason for a coverage blocked row", () => {
    const statement = whyStatement(chainFor("gappedPair", items));
    expect(statement).toMatch(/^A coverage gap stops a link between these 2 entries: /);
    expect(statement.length).toBeGreaterThan(60);
  });

  it("caps the gap reasons it names and counts the rest", () => {
    const statement = whyStatement({
      strength: "coverageBlocked",
      keys: [],
      memberCount: 2,
      coverageGaps: ["a", "b", "c", "d", "e"].map((reason) => ({ source: "s", reason })),
    });
    expect(statement).toBe("A coverage gap stops a link between these 2 entries: a; b; c; and 2 more.");
  });

  it("describes several keys without naming one that is not the only one", () => {
    const statement = whyStatement({
      strength: "exact",
      keys: [
        { kind: "activityId", value: "x" },
        { kind: "sessionId", value: "y" },
      ],
      memberCount: 3,
      coverageGaps: [],
    });
    expect(statement).toBe("2 identifier values link these 3 entries; each connector is backed by the rows below.");
  });

  it("names every key kind in words, and an unknown kind as it is", () => {
    expect(keyKindLabel("providerChannelEventRecord")).toBe("provider, channel and record");
    expect(keyKindLabel("secondary")).toBe("secondary identifier");
    expect(keyKindLabel("somethingNew")).toBe("somethingNew");
  });
});

describe("chainCopyText", () => {
  const items = [
    eventItem(1, T0, "info", "Auto MDM Enroll: started", 72),
    eventItem(2, T0 + 6_000, "error", "Auto MDM Enroll: Failed\nstatus 0x80192ee7", 76),
  ];

  it("distinguishes the repeated local hour in correlation labels and copy while preserving UTC", () => {
    const start = Date.UTC(2026, 10, 1, 5, 30);
    const end = Date.UTC(2026, 10, 1, 6, 30);
    const pair = [eventItem(1, start), eventItem(2, end)];
    const chain = chainFor("exactPair", pair);
    const offset = vi.spyOn(Date.prototype, "getTimezoneOffset").mockImplementation(function (this: Date) {
      return this.getTime() < Date.UTC(2026, 10, 1, 6) ? 240 : 300;
    });
    const hour = vi.spyOn(Date.prototype, "getHours").mockReturnValue(1);
    const minute = vi.spyOn(Date.prototype, "getMinutes").mockReturnValue(30);
    const day = vi.spyOn(Date.prototype, "getDate").mockReturnValue(1);
    const month = vi.spyOn(Date.prototype, "getMonth").mockReturnValue(10);
    try {
      expect.soft(spanText(start, end, "local")).toBe("01:30:00 (UTC-04:00)\u201301:30:00 (UTC-05:00)");
      const local = chainCopyText(copyInput(chain, pair, { timeZoneMode: "local" }));
      expect.soft(local).toContain("Span: 2026-11-01 01:30:00.000 (UTC-04:00) to 2026-11-01 01:30:00.000 (UTC-05:00)");
      expect.soft(local).not.toContain("\nTime zone: UTC-04:00\n");
      expect.soft(spanText(start, end, "utc")).toBe("05:30:00\u201306:30:00");
      const utc = chainCopyText(copyInput(chain, pair));
      expect.soft(utc).toContain("\nTime zone: UTC\nSpan: 2026-11-01 05:30:00.000 to 2026-11-01 06:30:00.000\n");
    } finally {
      month.mockRestore();
      day.mockRestore();
      minute.mockRestore();
      hour.mockRestore();
      offset.mockRestore();
    }
  });

  it("copies the title, keys, span, counts, sequence with offsets, and the evidence rows", () => {
    const chain = chainFor("exactPair", items);
    const text = chainCopyText(copyInput(chain, items));
    expect(text).toContain("Exact: 76 · Auto MDM Enroll: Failed");
    expect(text).toContain("Key: activityId x");
    expect(text).toContain("Time zone: UTC");
    expect(text).toContain("Span: 2026-10-06 10:20:00.000 to 2026-10-06 10:20:06.000");
    expect(text).toContain("Entries: 2 (2 placed)");
    expect(text).toContain("1. 2026-10-06 10:20:00.000  Information  72 · System  [System]  Auto MDM Enroll: started");
    expect(text).toContain("2. +6 s  Error  76 · System  [System]  Auto MDM Enroll: Failed\n      status 0x80192ee7");
    expect(text).toContain("Why these are linked\nOne ActivityId value matches across 2 entries on one machine.");
    expect(text).toContain("  72 · System: activityId = x");
    expect(text).toContain("  76 · System: activityId = x");
  });

  it("says that order is by recorded time and never says one entry caused another", () => {
    const text = chainCopyText(copyInput(chainFor("exactPair", items), items));
    expect(text).toContain("ordered by recorded time; order is not evidence of cause");
    const withoutDisclaimer = text.replace("order is not evidence of cause", "");
    expect(withoutDisclaimer).not.toMatch(
      /\b(caused|causes|because|led to|leads to|triggered|resulted|due to|therefore|root cause)\b/i,
    );
  });

  it("carries the scope, text-log, paged-and-bounded and partial notices the screen shows", () => {
    const chain = chainFor("exactPair", [requireFixture(items[0])]);
    const text = chainCopyText(
      copyInput(chain, [requireFixture(items[0])], {
        scope: scopeDisclosure({ visibleCount: 2, loadedCount: 10, textLogCount: 1 }),
        edgeInput: { edgeInputComplete: false, unloadedEdgeCount: 7 },
        unplaced: { scanComplete: false, unplacedListComplete: false, unplacedIds: new Set() },
      }),
    );
    expect(text).toContain("Links and strengths are computed over the 2 events visible.");
    expect(text).toContain("Text logs are not scoped.");
    expect(text).toContain("Correlation details are paged and bounded: 7 correlation edges were not loaded");
    expect(text).toContain("1 of 2 entries has no loaded timeline position");
    // The scan did not finish, so nothing is proven unplaced: none of it may say so.
    expect(text).toContain("Entries: 2 (1 placed, 1 with no loaded position)");
    expect(text).toContain("Entries with no loaded timeline position:");
    expect(text).not.toMatch(NO_UNPROVEN_CLAIM);
    expect(text).toContain(rid(2));
  });

  it("lists at most 20 unplaced ids and counts the rest", () => {
    const edges = Array.from({ length: 24 }, (_, i) => ({
      ...requireFixture(fixtureEdges("exactPair")[0]),
      id: `e${i}`,
      fromId: rid(100),
      toId: rid(101 + i),
      evidence: [],
    }));
    const model = buildCorrelationChains({
      items: [],
      timelineEdges: edges,
      totalTimelineEdges: edges.length,
      findings: [],
    });
    const text = chainCopyText(copyInput(requireFixture(model.chains[0]), []));
    expect(text.match(/source4:Live/g)?.length).toBe(20);
    expect(text).toContain("and 5 more");
  });

  it("heads an ambiguous row as not a link and keeps its strength word", () => {
    const three = [...items, eventItem(3, T0 + 7_000, "info", "third")];
    const text = chainCopyText(copyInput(chainFor("group3", three), three));
    expect(text.startsWith("Ambiguous: ")).toBe(true);
    expect(text).toContain("Why this is not a link");
    expect(text).not.toContain("Why these are linked");
  });

  it("flags entries with the same timestamp, because their order is not established", () => {
    const same = [eventItem(1, T0), eventItem(2, T0)];
    const text = chainCopyText(copyInput(chainFor("exactPair", same), same));
    expect(text).toContain("same timestamp as the entry above; their order is not established");
  });

  it("says plainly when no entry has a position, without inventing a span", () => {
    const text = chainCopyText(copyInput(chainFor("exactPair", []), []));
    expect(text).toContain("Span: not known, no entry of this chain has a loaded timeline position");
    expect(text).toContain("No entry has a loaded timeline position.");
    expect(text).toContain("Entries: 2 (0 placed, 2 with no loaded position)");
    expect(text).not.toMatch(NO_UNPROVEN_CLAIM);
  });
});

/**
 * G2: no string may say an entry is not placed, has no timeline position or no timestamp unless the
 * scan finished and the id is on a complete unplaced list. Every string-producing export is run
 * over each way the proof can fail. The manifest below makes a new export fail this file until it
 * is named, by hand, as producing text or not; it does not show that a path inside an existing
 * export is reached by the audit, or that a name is in the right set.
 */
describe("no string claims an entry is unplaced without proof", () => {
  const STRING_EXPORTS = new Set([
    // evtx-correlation-copy.ts
    "CONFLICTING_ORIGINS_LIST_NOTE",
    "DOCK_SCOPE_NOTE",
    "LINKS_LOADING_TEXT",
    "NOT_IN_TIMELINE_NOTE",
    "NOT_READ_NOTE",
    "UNRESOLVED_INPUT_NOTE",
    "ANALYSIS_BUILDING_TEXT",
    "CHAIN_COUNT_NOT_KNOWN_TEXT",
    "CHAIN_ENTRIES_BEING_READ_TEXT",
    "CHAIN_STEPS_NOT_READ_TEXT",
    "CONTAINS_SELECTED_ENTRY_SUFFIX",
    "NO_ANALYSIS_TEXT",
    "NO_CHAINS_QUALIFIED_TEXT",
    "NO_ENTRY_POSITION_TEXT",
    "NO_LINKED_EVENTS_TEXT",
    "NO_POSITION_TEXT",
    "NO_SELECTION_TEXT",
    "NO_SESSION_TEXT",
    "READING_EDGES_TEXT",
    "READING_WINDOW_TEXT",
    "SAME_TIME_NOTE",
    "SCOPE_NOT_KNOWN_NOTICE",
    "SEQUENCE_HEADING",
    "SEQUENCE_ORDER_NOTE",
    "STRENGTH_LABELS",
    "UNREAD_SOURCES_CHAINS_NOTE",
    "UNREAD_SOURCES_NOTE",
    "UPDATING_CORRELATION_TEXT",
    "WAIT_FOR_ENTRIES_REASON",
    "ambiguousEventNote",
    "chainCopyText",
    "chainRowName",
    "correlationFailureText",
    "correlationNotices",
    "coverageGapNotice",
    "dockOmissionNotice",
    "dockSubtitle",
    "edgeErrorNotice",
    "edgeInputNotice",
    "emptyWindowText",
    "keyKindLabel",
    "nearbyHeading",
    "nearbyReason",
    "noChainsFoundText",
    "noLinkedChainsText",
    "noLinkingChainsLine",
    "openDisabledText",
    "moreText",
    "notReadNote",
    "outsideWindowNote",
    "partialChainTitle",
    "pastCapNotice",
    "plotOmissionNotice",
    "renderCapNotice",
    "scanNotice",
    "scopeDisclosure",
    "sharedOriginNote",
    "sourcesText",
    "timelineReadingText",
    "uncorrelatedOriginsNotice",
    "unmatchableNote",
    "unresolvedNotice",
    "unresolvedStepsNotice",
    "whyHeading",
    "whyStatement",
    "windowFailureText",
    "windowNotice",
    "windowWidthLabel",
    // evtx-correlation-view-model.ts
    "IN_ANOTHER_CHAIN_LABEL",
    "LINK_TO_EVENT_UNKNOWN_LABEL",
    "NOT_IN_THIS_CHAIN_LABEL",
    "NOT_LINKED_LABEL",
    "NO_LOADED_LINK_LABEL",
    "UNLOADED_ENTRY",
    "UNPLACED_ENTRY",
    "UNTITLED_CHAIN",
    "buildChainPlot",
    "chainAccessibleName",
    "chainSequence",
    "chainTitle",
    "entriesText",
    "entryLabel",
    "formatDelta",
    "keyHeader",
    "middleTruncate",
    "shortEntryId",
    "spanText",
    "tickLabels",
    "whyRows",
  ]);
  const NOT_STRINGS = new Set([
    // The dock's untimed sentence states a fact read from the SELECTED EVENT'S OWN timestamp field
    // (a record is untimed when its epoch is not a usable time). It says nothing about an entry of
    // the unplaced list, which is what this audit guards, so the audit does not print it.
    "UNTIMED_TEXT",
    "CORRELATION_AXIS_TICKS",
    "CORRELATION_CONNECTOR_CAP",
    "CORRELATION_MARKER_CAP",
    "CORRELATION_MIN_WINDOW_MS",
    "CORRELATION_SEQUENCE_INITIAL",
    "CORRELATION_WINDOW_PAD_RATIO",
    "KEY_VALUE_DISPLAY_CHARS",
    "axisTicks",
    "defaultLaneWindow",
    "describeLanes",
    "evidenceForEdge",
    "isPartialChain",
    "isProvenUnplaced",
    "isLinkingStrength",
    "laneKeyOf",
    "levelOfSeverity",
    "listedRows",
    "memberLinkSummary",
    // A rule that returns one of the two wait reasons, which the audit prints; it writes no text.
    "chainActionAvailability",
    // They pick one of the label constants above, which the audit prints; they write no text.
    "nearbyLinkLabel",
    "nearbyReasonOfLabel",
    "notLinkedLegendLabel",
    "partitionUnplaced",
    "placeInWindow",
    "reconcileSelection",
    // Predicates over the plot's inputs: they produce no text.
    "sessionSpeaksForAbsence",
    "sessionSpeaksForAbsenceOverall",
  ]);

  it("names every runtime export of both modules in one of the two sets", () => {
    const exported = [...Object.keys(copyExports), ...Object.keys(viewModelExports)];
    const unclassified = exported.filter((name) => !STRING_EXPORTS.has(name) && !NOT_STRINGS.has(name));
    expect(unclassified).toEqual([]);
  });

  const items = [eventItem(1, T0, "info", "started", 72), eventItem(2, T0 + 6_000, "error", "failed", 76)];
  const everyId = new Set([rid(1), rid(2), rid(3), "x"]);
  const weakEvidence: [string, UnplacedEvidence][] = [
    ["the scan did not finish", { scanComplete: false, unplacedListComplete: true, unplacedIds: everyId }],
    ["the unplaced list is cut", { scanComplete: true, unplacedListComplete: false, unplacedIds: everyId }],
    ["the id is not on the list", { scanComplete: true, unplacedListComplete: true, unplacedIds: new Set() }],
    ["neither is known", { scanComplete: false, unplacedListComplete: false, unplacedIds: new Set() }],
  ];
  const shapes: [string, CorrelationChain, TimelineItem[]][] = [
    ["a pair with one item read", chainFor("exactPair", [requireFixture(items[0])]), [requireFixture(items[0])]],
    ["a pair with no item read", chainFor("exactPair", []), []],
    ["an ambiguous group with one item read", chainFor("group3", [requireFixture(items[0])]), [requireFixture(items[0])]],
    ["a coverage blocked pair with no item read", chainFor("gappedPair", []), []],
  ];

  /** Every string the dock can say, over every state that changes its words. */
  function dockStrings(): string[] {
    const partial = { complete: false, windowItems: 40, omittedItems: 15, items: new Array(25), halfWidthMs: 75_000, error: null };
    return [
      UPDATING_CORRELATION_TEXT,
      DOCK_SCOPE_NOTE,
      LINKS_LOADING_TEXT,
      NOT_IN_TIMELINE_NOTE,
      NOT_READ_NOTE,
      UNRESOLVED_INPUT_NOTE,
      NO_SELECTION_TEXT,
      ANALYSIS_BUILDING_TEXT,
      NO_SESSION_TEXT,
      READING_WINDOW_TEXT,
      UNREAD_SOURCES_NOTE,
      ambiguousEventNote(2),
      ambiguousEventNote(5),
      unmatchableNote(0, 75_000),
      unmatchableNote(1, 75_000),
      unmatchableNote(2_500, 120_000),
      ...[30_000, 75_000, 120_000, 300_000, 90_000, 500].map((ms) => windowWidthLabel(ms)),
      sourcesText(3, true),
      sourcesText(1, false),
      dockSubtitle({ selectionLabel: "Event 7", timeText: "10:20:00", halfWidthMs: 75_000, sources: sourcesText(2, true) }),
      dockSubtitle({ selectionLabel: "Event 7", timeText: "10:20:00", halfWidthMs: 120_000, sources: null }),
      windowFailureText(null),
      windowFailureText("session was not found"),
      windowNotice({ ...partial, stoppedBy: "callLimit" }) ?? "",
      windowNotice({ ...partial, stoppedBy: "budget" }) ?? "",
      windowNotice({ ...partial, stoppedBy: "error", error: "timeline down" }) ?? "",
      windowNotice({ ...partial, windowItems: null, omittedItems: null, items: [], stoppedBy: "error", error: "x" }) ?? "",
      emptyWindowText({ halfWidthMs: 75_000, scopeNarrowed: false, unreadSources: false, updating: false, unplacedTotal: 0 }).text,
      emptyWindowText({ halfWidthMs: 75_000, scopeNarrowed: true, unreadSources: false, updating: false, unplacedTotal: 0 }).text,
      emptyWindowText({ halfWidthMs: 75_000, scopeNarrowed: false, unreadSources: true, updating: false, unplacedTotal: 0 }).text,
      emptyWindowText({ halfWidthMs: 75_000, scopeNarrowed: true, unreadSources: true, updating: false, unplacedTotal: 0 }).text,
      outsideWindowNote(1, 3) ?? "",
      outsideWindowNote(3, 5) ?? "",
      copyExports.CONFLICTING_ORIGINS_LIST_NOTE,
      sharedOriginNote(1) ?? "",
      sharedOriginNote(4) ?? "",
      notReadNote(1, 3) ?? "",
      notReadNote(3, 5) ?? "",
      partialChainTitle(5, 2, true),
      partialChainTitle(5, 2, false),
      moreText(3, true) ?? "",
      moreText(3, false) ?? "",
      emptyWindowText({ halfWidthMs: 75_000, scopeNarrowed: false, unreadSources: false, updating: true, unplacedTotal: 0 }).text,
      emptyWindowText({ halfWidthMs: 75_000, scopeNarrowed: false, unreadSources: false, updating: false, unplacedTotal: null }).text,
      emptyWindowText({ halfWidthMs: 75_000, scopeNarrowed: false, unreadSources: false, updating: false, unplacedTotal: 1 }).text,
      emptyWindowText({ halfWidthMs: 75_000, scopeNarrowed: false, unreadSources: false, updating: false, unplacedTotal: 12 }).text,
      ...(["notLinked", "noLoadedLink", "inAnotherChain", "linkUnknownToEvent", "ambiguousWithEvent", "coverageBlockedWithEvent"] as const).map((reason) => nearbyReason(reason)),
      dockOmissionNotice({ omittedMarkers: 2, omittedNearby: 3, omittedConnectors: 1, omittedSources: 2, omittedSourceEntries: 9, conflictingMarkers: 2 }) ?? "",
      dockOmissionNotice({ omittedMarkers: 1, omittedNearby: 1, omittedConnectors: 0, omittedSources: 1, omittedSourceEntries: 1, conflictingMarkers: 1 }) ?? "",
      ...(["loading", "notInTimeline", "notRead", "unresolvedInput", "unmatchable", "notInChain", "unverified", "ambiguous"] as const).map((reason) => openDisabledText(reason)),
    ];
  }

  /** Every string the Correlation view and the Chains tab share (#841), over the states that change their words. */
  function sharedStrings(chain: CorrelationChain): string[] {
    const gaps = classifyCoverageGaps([], 0);
    return [
      NO_ANALYSIS_TEXT,
      READING_EDGES_TEXT,
      NO_POSITION_TEXT,
      WAIT_FOR_ENTRIES_REASON,
      SEQUENCE_ORDER_NOTE,
      SAME_TIME_NOTE,
      correlationFailureText("edges down", "built"),
      correlationFailureText("edges down", "updated"),
      timelineReadingText(null),
      timelineReadingText({ checkedIds: 1_200, totalIds: 5_000, retainedItems: 10 }),
      noChainsFoundText(true),
      noChainsFoundText(false),
      chainRowName(chain),
      CHAIN_COUNT_NOT_KNOWN_TEXT,
      CHAIN_ENTRIES_BEING_READ_TEXT,
      CHAIN_STEPS_NOT_READ_TEXT,
      CONTAINS_SELECTED_ENTRY_SUFFIX,
      NO_CHAINS_QUALIFIED_TEXT,
      NO_ENTRY_POSITION_TEXT,
      NO_LINKED_EVENTS_TEXT,
      SEQUENCE_HEADING,
      UNREAD_SOURCES_CHAINS_NOTE,
      noLinkedChainsText({ speaks: true, edgeInputComplete: true }),
      noLinkedChainsText({ speaks: false, edgeInputComplete: true }),
      noLinkedChainsText({ speaks: false, edgeInputComplete: false }),
      noLinkingChainsLine(true),
      noLinkingChainsLine(false),
      nearbyHeading("Not linked", 3),
      nearbyHeading("No loaded link", 1),
      nearbyHeading("Not in this chain", 2),
      uncorrelatedOriginsNotice({ originIds: new Set([rid(1)]), global: false, previewCut: false }) ?? "",
      uncorrelatedOriginsNotice({ originIds: new Set([rid(1), rid(2)]), global: false, previewCut: false }) ?? "",
      uncorrelatedOriginsNotice({ originIds: new Set([rid(1), rid(2)]), global: false, previewCut: true }) ?? "",
      unresolvedStepsNotice(chain, PROVEN) ?? "",
      unresolvedStepsNotice(chain, { scanComplete: false, unplacedListComplete: false, unplacedIds: new Set() }) ?? "",
      ...correlationNotices({
        edgeInput: { edgeInputComplete: false, unloadedEdgeCount: 4 },
        edgeError: "edges down",
        gaps: { originIds: new Set([rid(1), rid(2)]), global: true, previewCut: true },
        scan: { state: "incomplete", stoppedBy: "budget", error: null },
        selectionLoss: null,
        scope: scopeDisclosure({ visibleCount: 2, loadedCount: 10, textLogCount: 3 }),
        cap: { shown: 100, totalCount: 120, omittedCount: 20 },
        pastCapShown: 100,
      }),
      ...correlationNotices({
        edgeInput: COMPLETE,
        edgeError: null,
        gaps,
        scan: { state: "complete", stoppedBy: null, error: null },
        selectionLoss: null,
        scope: null,
        cap: { shown: 3, totalCount: 3, omittedCount: 0 },
        pastCapShown: null,
      }),
    ];
  }

  function everyString(chain: CorrelationChain, read: TimelineItem[], evidence: UnplacedEvidence): string[] {
    const itemsById = mapOf(read);
    const narrowed = scopeDisclosure({ visibleCount: 2, loadedCount: 10, textLogCount: 3 });
    const incomplete = { edgeInputComplete: false, unloadedEdgeCount: 9 };
    const plot = buildChainPlot({ chain, itemsById, ...COMPLETE_VIEW });
    // An explicit window that leaves every member outside it, so the pinned labels are built.
    const pinned = buildChainPlot({ chain, itemsById, ...COMPLETE_VIEW, window: { startMs: T0 + 1, endMs: T0 + 2 } });
    const logLine: TimelineItem = {
      timestampMs: T0,
      severity: "warning",
      message: "line",
      origin: {
        kind: "log",
        file: "C:\\Logs\\AppEnforce.log",
        component: null,
        line: 9,
        source: "writer.cpp",
        machine: null,
        bundle: null,
        recordId: 9,
      },
    };
    const lane = describeLanes([logLine.origin, ...read.map((item) => item.origin)])[0];
    return [
      unresolvedNotice(chain, evidence) ?? "",
      chainCopyText(copyInput(chain, [...itemsById.values()], {
        scope: narrowed,
        edgeInput: incomplete,
        unplaced: evidence,
        scan: { state: evidence.scanComplete ? "complete" : "incomplete", error: null, stoppedBy: null },
      })),
      ...whyRows(chain, itemsById, evidence).map((row) => row.entry),
      ...whyRows(chain, itemsById).map((row) => row.entry),
      chainTitle(chain),
      chainAccessibleName(chain),
      UNTITLED_CHAIN,
      UNLOADED_ENTRY,
      NOT_LINKED_LABEL,
      NO_LOADED_LINK_LABEL,
      IN_ANOTHER_CHAIN_LABEL,
      LINK_TO_EVENT_UNKNOWN_LABEL,
      NOT_IN_THIS_CHAIN_LABEL,
      entriesText(chain.memberCount),
      whyHeading(chain.strength),
      whyStatement(chain),
      STRENGTH_LABELS[chain.strength],
      edgeInputNotice(incomplete) ?? "",
      edgeInputNotice({ edgeInputComplete: false, unloadedEdgeCount: 0 }) ?? "",
      renderCapNotice({ shown: 100, totalCount: 120, omittedCount: 20 }) ?? "",
      pastCapNotice(100),
      ...sharedStrings(chain),
      ...dockStrings(),
      plotOmissionNotice({ omittedMarkers: 4, omittedConnectors: 2 }) ?? "",
      coverageGapNotice({ originIds: new Set(), global: true, previewCut: true }) ?? "",
      coverageGapNotice({ originIds: new Set(), global: true, previewCut: false }) ?? "",
      coverageGapNotice({ originIds: new Set(), global: false, previewCut: true }) ?? "",
      scanNotice({ state: "incomplete", stoppedBy: "budget", error: null }) ?? "",
      scanNotice({ state: "incomplete", stoppedBy: "error", error: "timeline down" }) ?? "",
      scanNotice({ state: "incomplete", stoppedBy: null, error: null }) ?? "",
      edgeErrorNotice("edges down") ?? "",
      narrowed?.strengthNote ?? "",
      SCOPE_NOT_KNOWN_NOTICE,
      scopeDisclosure(null)?.strengthNote ?? "",
      narrowed?.textLogNote ?? "",
      keyKindLabel("activityId"),
      keyHeader(chain.keys)?.shortValue ?? "",
      ...plot.members.flatMap((marker) => [marker.entry, marker.pinLabel ?? ""]),
      ...pinned.members.flatMap((marker) => [marker.entry, marker.pinLabel ?? ""]),
      ...read.flatMap((item) => [shortEntryId(item, undefined), entryLabel(item, undefined)]),
      shortEntryId(logLine, lane),
      entryLabel(logLine, lane),
      spanText(chain.startMs, chain.endMs, "utc") ?? "",
      spanText(null, null, "utc") ?? "",
      spanText(null, null, "local") ?? "",
      ...[0, 1, 850, 3_300, 60_000, 125_000, 3_840_000, 97_200_000, -5_000].map((ms) => formatDelta(ms)),
      middleTruncate("{3b7e9c1a-5d24-4f8e-a0c6-1e2b3d4f5a6b}"),
      // The axis labels, a clock or a day and a clock: they name a time, never a position.
      ...tickLabels(axisTicks({ startMs: T0, endMs: T0 + 10_000 }), "utc", { nowMs: T0 }),
      ...tickLabels(axisTicks({ startMs: T0, endMs: T0 + 48 * 3_600_000 }), "utc", { nowMs: T0 }),
      ...chainSequence(chain, itemsById).entries.flatMap((entry) => [entry.entry, entry.laneLabel]),
    ];
  }

  it("builds pinned labels for the audit, so shortEntryId and the pin text are really run", () => {
    const chain = chainFor("exactPair", items);
    const pinned = buildChainPlot({
      chain,
      itemsById: mapOf(items),
      ...COMPLETE_VIEW,
      window: { startMs: T0 + 1, endMs: T0 + 2 },
    });
    expect(pinned.members.map((marker) => marker.pinLabel)).toEqual(["72 \u00b7 1 ms earlier", "76 \u00b7 6 s later"]);
  });

  it("calls every string-producing export, by name, in the helper", () => {
    // The manifest check shows each export is named in one of the two sets, not that it is named
    // in the right one. This reads the helper's source as text and fails unless every export named
    // as producing text is called (a function) or read (a constant) in it; a call in a branch that
    // never runs would also pass. The list is the manifest itself, so an export added to it and
    // never called here fails. Only UNPLACED_ENTRY is left out: it is the one string that may say
    // "not placed", and only with proof, so the audit cannot print it without defeating its own
    // purpose.
    const called = everyString.toString() + dockStrings.toString() + sharedStrings.toString();
    const producers = [...STRING_EXPORTS].filter((name) => name !== "UNPLACED_ENTRY");
    expect(producers.length).toBeGreaterThan(20);
    for (const name of producers) {
      // A function must be called, not merely named; a constant must be read. The test runner
      // rewrites an imported call to `(0, import.name)(...)`, hence the optional ")".
      const isConstant = /^[A-Z][A-Z0-9_]*$/.test(name);
      expect(called, name).toMatch(new RegExp(isConstant ? `\\b${name}\\b` : `\\b${name}\\)?\\(`));
    }
  });

  for (const [shapeName, chain, read] of shapes) {
    it.each(weakEvidence)(`says nothing unproven for ${shapeName} when %s`, (_why, evidence) => {
      for (const text of everyString(chain, read, evidence)) {
        expect(text).not.toMatch(NO_UNPROVEN_CLAIM);
      }
    });
  }

  it("still says it, in the places that may, once the proof holds", () => {
    const chain = chainFor("exactPair", [requireFixture(items[0])]);
    const proof: UnplacedEvidence = {
      scanComplete: true,
      unplacedListComplete: true,
      unplacedIds: new Set([rid(2)]),
    };
    expect(unresolvedNotice(chain, proof)).toBe(
      "1 of 2 entries carries no timestamp, so it is not placed on the plot.",
    );
    const text = chainCopyText(copyInput(chain, [requireFixture(items[0])], { unplaced: proof }));
    expect(text).toContain("Entries: 2 (1 placed, 1 not placed)");
    expect(text).toContain("Entries without a timeline position:");
    expect(text).toContain("Entry without a timeline position: activityId = x");
  });

  it("splits a chain's itemless entries into the proven and the unknown when only some are proven", () => {
    const edges = [rid(5), rid(6), rid(7)].map((to, i) => ({
      ...requireFixture(fixtureEdges("exactPair")[0]),
      id: `e${i}`,
      fromId: rid(4),
      toId: to,
      evidence: [],
    }));
    const model = buildCorrelationChains({
      items: [],
      timelineEdges: edges,
      totalTimelineEdges: edges.length,
      findings: [],
    });
    const chain = requireFixture(model.chains[0]);
    const text = chainCopyText(
      copyInput(chain, [], {
        unplaced: { scanComplete: true, unplacedListComplete: true, unplacedIds: new Set([rid(5), rid(6)]) },
      }),
    );
    expect(text).toContain("Entries: 4 (0 placed, 2 not placed, 2 with no loaded position)");
    expect(text).toMatch(/Entries without a timeline position:\n {4}.*record5\n {4}.*record6/);
    expect(text).toMatch(/Entries with no loaded timeline position:\n {4}.*record4\n {4}.*record7/);
  });
});

describe("the dock's words (spec 8.12, #842)", () => {
  describe("windowWidthLabel", () => {
    it.each([
      [30_000, "\u00b130 s"],
      [75_000, "\u00b175 s"],
      [120_000, "\u00b12 min"],
      [300_000, "\u00b15 min"],
      [60_000, "\u00b11 min"],
      [90_000, "\u00b190 s"],
      [500, "\u00b1500 ms"],
    ])("names %i ms as %s", (ms, label) => {
      expect(windowWidthLabel(ms)).toBe(label);
    });
  });

  describe("sourcesText", () => {
    it("counts sources, singular for one", () => {
      expect(sourcesText(3, true)).toBe("3 sources");
      expect(sourcesText(1, true)).toBe("1 source");
    });

    it("says at least when the window was not read whole", () => {
      expect(sourcesText(3, false)).toBe("at least 3 sources");
      expect(sourcesText(1, false)).toBe("at least 1 source");
    });
  });

  describe("dockSubtitle", () => {
    it("is the spec's header line", () => {
      expect(dockSubtitle({ selectionLabel: "Event 4624", timeText: "10:20:00.000", halfWidthMs: 75_000, sources: "3 sources" })).toBe(
        "around Event 4624 \u00b7 10:20:00.000 \u00b7 window \u00b175 s \u00b7 3 sources",
      );
    });

    it("leaves the source count out when the window was not read, never as 0", () => {
      const text = dockSubtitle({ selectionLabel: "Event 7", timeText: "10:20:00", halfWidthMs: 120_000, sources: null });
      expect(text).toBe("around Event 7 \u00b7 10:20:00 \u00b7 window \u00b12 min");
      expect(text).not.toMatch(/source|\b0\b/);
    });
  });

  describe("the sentences the selection and the session can leave", () => {
    it("says what the spec says for an event with no timestamp", () => {
      expect(UNTIMED_TEXT).toBe("This event has no timestamp; it cannot be placed.");
    });

    it("asks for a selection in plain words", () => {
      expect(NO_SELECTION_TEXT).toBe("Select an event to see what happened around it.");
    });

    it("claims no link while the links are not in", () => {
      expect(LINKS_LOADING_TEXT).toMatch(/still loading/);
      expect(LINKS_LOADING_TEXT).not.toMatch(/not linked|no link/i);
    });
  });

  describe("windowNotice", () => {
    const base = { complete: false, windowItems: 2_500, omittedItems: 1_900, items: new Array(600), halfWidthMs: 75_000, error: null };

    it("is silent for a window that was read whole", () => {
      expect(windowNotice({ ...base, complete: true, omittedItems: 0, stoppedBy: null })).toBeNull();
    });

    it("gives exact numbers and names the call limit", () => {
      expect(windowNotice({ ...base, stoppedBy: "callLimit" })).toBe(
        "Showing 600 of 2,500 entries within \u00b175 s; reading stopped at its call limit, so entries and sources may be missing.",
      );
    });

    it("names the memory limit and an error, with the error's own words", () => {
      expect(windowNotice({ ...base, stoppedBy: "budget" })).toContain("reading stopped at its memory limit");
      expect(windowNotice({ ...base, stoppedBy: "error", error: "timeline down" })).toContain(
        "reading stopped at an error (timeline down)",
      );
      expect(windowNotice({ ...base, stoppedBy: "error", error: null })).toContain("reading stopped at an error,");
    });

    it("says the read failed, with no count, when the first reply never came, never '0 entries'", () => {
      const text = windowNotice({ ...base, windowItems: null, omittedItems: null, items: [], stoppedBy: "error", error: "gone" });
      expect(text).toBe("The entries around this event could not be read (gone).");
      expect(text).not.toMatch(/\b0\b|showing/i);
      expect(windowFailureText(null)).toBe("The entries around this event could not be read.");
    });

    it("never says the unread entries do not exist", () => {
      for (const stoppedBy of ["callLimit", "budget", "error"] as const) {
        expect(windowNotice({ ...base, stoppedBy }) ?? "").not.toMatch(/no other|none|nothing|do not exist/i);
      }
    });
  });

  describe("emptyWindowText (an absence claim, so conditional)", () => {
    const width = 75_000;

    it("makes the spec's claim only when nothing is narrowed and no source went unread", () => {
      expect(emptyWindowText({ halfWidthMs: width, scopeNarrowed: false, unreadSources: false, updating: false, unplacedTotal: 0 })).toEqual({
        text: "No other sources have entries within \u00b175 s.",
        absolute: true,
      });
    });

    it("says what it looked in, and what it did not, when narrowed", () => {
      const { text, absolute } = emptyWindowText({ halfWidthMs: width, scopeNarrowed: true, unreadSources: false, updating: false, unplacedTotal: 0 });
      expect(absolute).toBe(false);
      expect(text).toBe(
        "No other visible sources have entries within \u00b175 s. Events hidden by the current filters or time range are not searched.",
      );
    });

    it("says it when a source went unread", () => {
      const { text, absolute } = emptyWindowText({ halfWidthMs: width, scopeNarrowed: false, unreadSources: true, updating: false, unplacedTotal: 0 });
      expect(absolute).toBe(false);
      expect(text).toBe(
        "No other visible sources have entries within \u00b175 s. Some sources were not fully read, so entries may be missing.",
      );
    });

    it("withdraws the claim while the pair is an earlier session's, and says the timeline is being rebuilt", () => {
      const { text, absolute } = emptyWindowText({ halfWidthMs: width, scopeNarrowed: false, unreadSources: false, updating: true, unplacedTotal: 0 });
      expect(absolute).toBe(false);
      expect(text).toBe("No other visible sources have entries within \u00b175 s. The timeline is being rebuilt, so this may change.");
    });

    describe("entries the engine could not place are in no window, so a window cannot speak for them (#842, review A1)", () => {
      const clear = { halfWidthMs: width, scopeNarrowed: false, unreadSources: false, updating: false };

      it("makes the claim only for a KNOWN count of zero", () => {
        expect(emptyWindowText({ ...clear, unplacedTotal: 0 }).absolute).toBe(true);
      });

      it("withdraws the claim for an unknown count, and says it is not known, never reading it as zero", () => {
        const { text, absolute } = emptyWindowText({ ...clear, unplacedTotal: null });
        expect(absolute).toBe(false);
        expect(text).toBe(
          "No other visible sources have entries within \u00b175 s. How many entries have no usable time is not known, and such entries are in no window.",
        );
      });

      it("withdraws the claim for a positive count and names it", () => {
        expect(emptyWindowText({ ...clear, unplacedTotal: 1 })).toEqual({
          text: "No other visible sources have entries within \u00b175 s. 1 entry has no usable time and appears in no window.",
          absolute: false,
        });
        expect(emptyWindowText({ ...clear, unplacedTotal: 1_200 }).text).toContain("1,200 entries have no usable time and appear in no window.");
      });

      it("says nothing about unplaced entries when the claim is made, and adds it to the other qualifiers when it is not", () => {
        expect(emptyWindowText({ ...clear, unplacedTotal: 0 }).text).not.toMatch(/usable time/);
        const all = emptyWindowText({ halfWidthMs: width, scopeNarrowed: true, unreadSources: true, updating: true, unplacedTotal: 3 }).text;
        expect(all).toMatch(/not searched\..*not fully read.*being rebuilt.*3 entries have no usable time/);
      });
    });

    it("says both when both hold, and follows the chosen width", () => {
      const { text } = emptyWindowText({ halfWidthMs: 300_000, scopeNarrowed: true, unreadSources: true, updating: false, unplacedTotal: 0 });
      expect(text).toContain("within \u00b15 min.");
      expect(text).toContain("not searched.");
      expect(text).toContain("not fully read");
    });
  });

  describe("outsideWindowNote and partialChainTitle", () => {
    it("is silent when every entry of the row is in the window", () => {
      expect(outsideWindowNote(0, 4)).toBeNull();
    });

    it("counts the entries the window does not hold, and never places them", () => {
      expect(outsideWindowNote(1, 3)).toBe("1 of 3 entries of this chain is outside this window, so it is not shown here.");
      expect(outsideWindowNote(3, 5)).toBe("3 of 5 entries of this chain are outside this window, so they are not shown here.");
    });

    it("claims no title for a row the window holds only part of", () => {
      expect(partialChainTitle(5, 2, true)).toBe("Chain of 5 entries (2 in this window)");
    });
  });

  describe("a window that was not read whole never says an entry is outside it (#842, review A1)", () => {
    it("counts the entries of the row that are not among those read, exactly, and says nothing of where they are", () => {
      expect(notReadNote(0, 3)).toBeNull();
      expect(notReadNote(1, 2)).toBe("1 of 2 entries of this chain is not among the entries read, so it is not shown here.");
      expect(notReadNote(3, 5)).toBe("3 of 5 entries of this chain are not among the entries read, so they are not shown here.");
      expect(notReadNote(3, 5)).not.toMatch(/outside/);
    });

    it("titles a row by how many entries were READ when the window was not read whole, and in the window when it was", () => {
      expect(partialChainTitle(2, 1, false)).toBe("Chain of 2 entries (1 read)");
      expect(partialChainTitle(2, 1, false)).not.toMatch(/in this window/);
      expect(partialChainTitle(2, 1, true)).toBe("Chain of 2 entries (1 in this window)");
    });

    it("says 'at least' for a count taken from the entries read, and '+n' only for an exact one", () => {
      expect(moreText(0, true)).toBeNull();
      expect(moreText(0, false)).toBeNull();
      expect(moreText(6, true)).toBe("+6 more");
      expect(moreText(6, false)).toBe("at least 6 more");
      expect(moreText(1_200, false)).toBe("at least 1,200 more");
    });
  });

  describe("nearbyReason (evidence first: by time, never a link)", () => {
    const reasons = ["notLinked", "noLoadedLink", "inAnotherChain", "linkUnknownToEvent", "ambiguousWithEvent", "coverageBlockedWithEvent"] as const;

    it("says time only in the three ruled reasons", () => {
      for (const reason of ["notLinked", "noLoadedLink", "inAnotherChain"] as const) {
        expect(nearbyReason(reason)).toMatch(/^time only/);
      }
    });

    it("does not call an entry time only when the engine reported a shared key with the event (additions awaiting a ruling)", () => {
      expect(nearbyReason("ambiguousWithEvent")).toBe("ambiguous with this event");
      expect(nearbyReason("coverageBlockedWithEvent")).toBe("coverage blocked with this event");
      for (const reason of ["ambiguousWithEvent", "coverageBlockedWithEvent"] as const) {
        expect(nearbyReason(reason)).not.toMatch(/time only|not linked|no link/);
      }
    });

    it("says 'not linked' only for the entry the session can speak for", () => {
      expect(nearbyReason("notLinked")).toBe("time only, not linked");
      for (const reason of reasons.filter((r) => r !== "notLinked")) {
        expect(nearbyReason(reason)).not.toMatch(/not linked/);
      }
      expect(nearbyReason("noLoadedLink")).toBe("time only, no loaded link");
      expect(nearbyReason("inAnotherChain")).toBe("time only; in another chain");
    });

    it("says an entry is linked but not known to be linked to THIS event, when the event could not be identified", () => {
      expect(nearbyReason("linkUnknownToEvent")).toBe("linked, but its link to this event is not known");
      expect(nearbyReason("linkUnknownToEvent")).not.toMatch(/time only|in another chain|not linked/);
    });

    it("keeps the six reasons apart", () => {
      expect(new Set(reasons.map((reason) => nearbyReason(reason))).size).toBe(6);
    });
  });

  describe("dockOmissionNotice", () => {
    const none = { omittedMarkers: 0, omittedNearby: 0, omittedConnectors: 0, omittedSources: 0, omittedSourceEntries: 0, conflictingMarkers: 0 };

    it("counts markers withheld for conflicting event identities separately from caps", () => {
      expect(dockOmissionNotice({ ...none, conflictingMarkers: 1 })).toBe("1 marker not drawn because distinct events share its ID.");
      expect(dockOmissionNotice({ ...none, conflictingMarkers: 1_200 })).toBe("1,200 markers not drawn because distinct events share their IDs.");
    });

    it("is silent when nothing was left out", () => {
      expect(dockOmissionNotice(none)).toBeNull();
    });

    it("says how many sources and entries each cap left out", () => {
      expect(dockOmissionNotice({ ...none, omittedSources: 2, omittedSourceEntries: 9 })).toBe(
        "2 more sources not drawn (9 entries).",
      );
      expect(dockOmissionNotice({ ...none, omittedSources: 1, omittedSourceEntries: 1 })).toBe(
        "1 more source not drawn (1 entry).",
      );
      expect(dockOmissionNotice({ ...none, omittedMarkers: 2 })).toBe("2 entries of this chain not drawn.");
      expect(dockOmissionNotice({ ...none, omittedNearby: 1 })).toBe("1 more nearby entry not drawn.");
      expect(dockOmissionNotice({ ...none, omittedConnectors: 3 })).toBe("3 connectors are not drawn.");
    });

    it("joins what several caps left out", () => {
      expect(dockOmissionNotice({ ...none, omittedSources: 1, omittedSourceEntries: 4, omittedNearby: 2 })).toBe(
        "1 more source not drawn (4 entries); 2 more nearby entries not drawn.",
      );
    });
  });

  describe("what is said when the selected event cannot be identified (#842, review A1)", () => {
    it("gives the absence claim its own words and the unread case its own, never the same", () => {
      expect(NOT_IN_TIMELINE_NOTE).toMatch(/not among the entries this timeline was built from/);
      expect(NOT_READ_NOTE).toBe(
        "Only part of this window was read. The timeline cannot confirm a match for the selected event or show its links.",
      );
      expect(NOT_READ_NOTE).not.toMatch(/not among|filters|stopped before|did not reach|missing/i);
    });

    it("counts ambiguous entries without claiming every provider matches the selected record", () => {
      expect(ambiguousEventNote(2)).toBe(
        "The timeline cannot identify a unique entry for this event among 2 entries in this window. They are not drawn as context, and no link is shown.",
      );
      expect(ambiguousEventNote(1_200)).toContain("1,200 entries");
      expect(openDisabledText("ambiguous")).toBe("The timeline entry for this event is ambiguous.");
    });

    it("says an event with no record identity cannot be found among the entries, with the exact count", () => {
      expect(unmatchableNote(2_500, 75_000)).toBe(
        "This event has no record identity the timeline can match, so which of the 2,500 entries within \u00b175 s it is cannot be told. They are not drawn, and no link is shown.",
      );
      expect(unmatchableNote(1, 120_000)).toContain("which of the 1 entry within \u00b12 min it is");
      expect(unmatchableNote(0, 75_000)).toBe(
        "This event has no record identity the timeline can match, so it cannot be found among the entries within \u00b175 s. No link is shown.",
      );
      for (const entries of [0, 1, 2_500]) expect(unmatchableNote(entries, 75_000)).not.toMatch(/not among|filters/);
    });
  });

  describe("openDisabledText", () => {
    it("gives each reason its own visible words", () => {
      const reasons = (["loading", "notInTimeline", "notRead", "unresolvedInput", "unmatchable", "notInChain", "unverified", "ambiguous"] as const).map((r) => openDisabledText(r));
      expect(new Set(reasons).size).toBe(8);
      expect(openDisabledText("notRead")).toBe("The partial read cannot confirm a match for this event.");
      expect(openDisabledText("unresolvedInput")).toBe("The timeline entry for this record cannot be verified.");
      expect(openDisabledText("notInChain")).toBe("Not in a loaded chain.");
    });
  });

  it("says nothing in the dock reads as cause or consequence", () => {
    const causal = /caused|because of|as a result|led to|results? in|follows from|explains|due to/i;
    const strings = [
      ambiguousEventNote(3),
      unmatchableNote(40, 75_000),
      NOT_READ_NOTE,
      UNRESOLVED_INPUT_NOTE,
      DOCK_SCOPE_NOTE,
      LINKS_LOADING_TEXT,
      NOT_IN_TIMELINE_NOTE,
      NO_SELECTION_TEXT,
      ANALYSIS_BUILDING_TEXT,
      NO_SESSION_TEXT,
      READING_WINDOW_TEXT,
      UNREAD_SOURCES_NOTE,
      emptyWindowText({ halfWidthMs: 75_000, scopeNarrowed: true, unreadSources: true, updating: false, unplacedTotal: 0 }).text,
      emptyWindowText({ halfWidthMs: 75_000, scopeNarrowed: false, unreadSources: false, updating: false, unplacedTotal: 0 }).text,
      ...(["notLinked", "noLoadedLink", "inAnotherChain", "linkUnknownToEvent", "ambiguousWithEvent", "coverageBlockedWithEvent"] as const).map((r) => nearbyReason(r)),
    ];
    for (const text of strings) expect(text).not.toMatch(causal);
  });
});

/**
 * The Details context list says "entries" where the dock says "sources" and "listed" where the dock
 * says "drawn" (#843). Same facts, same conditions, so the same functions with a different noun; the
 * dock's own words are untouched.
 */
describe("the notes shared by the dock and the Details context list", () => {
  const WIDTH = 300_000;
  const whole = { halfWidthMs: WIDTH, scopeNarrowed: false, unreadSources: false, updating: false, unplacedTotal: 0 };

  describe("emptyWindowText with a subject", () => {
    it("says 'sources' by default and when asked, exactly as before", () => {
      expect(emptyWindowText(whole)).toEqual({ text: "No other sources have entries within \u00b15 min.", absolute: true });
      expect(emptyWindowText({ ...whole, subject: "sources" })).toEqual(emptyWindowText(whole));
    });

    it("says 'entries' for the list, and makes the absolute claim only under the same five inputs", () => {
      const list = { ...whole, subject: "entries" as const };
      expect(emptyWindowText(list)).toEqual({ text: "No other entries within \u00b15 min.", absolute: true });
      for (const [why, change] of [
        ["a narrowed scope", { scopeNarrowed: true }],
        ["an unread source", { unreadSources: true }],
        ["an earlier session's pair", { updating: true }],
        ["an unknown unplaced count", { unplacedTotal: null }],
        ["entries that have no usable time", { unplacedTotal: 3 }],
      ] as const) {
        const said = emptyWindowText({ ...list, ...change });
        expect(said.absolute, why).toBe(false);
        expect(said.text, why).toMatch(/^No other visible entries within \u00b15 min\./);
      }
    });

    it("keeps the qualifiers of the dock's sentence for either subject", () => {
      const dock = emptyWindowText({ ...whole, scopeNarrowed: true, unreadSources: true, updating: true, unplacedTotal: 2 });
      const list = emptyWindowText({ ...whole, scopeNarrowed: true, unreadSources: true, updating: true, unplacedTotal: 2, subject: "entries" });
      const tail = (text: string) => text.slice(text.indexOf("\u00b15 min.") + "\u00b15 min.".length);
      expect(tail(list.text)).toBe(tail(dock.text));
      expect(list.text).not.toMatch(NO_UNPROVEN_CLAIM);
    });
  });

  describe("the notes about the event that cannot be told from the entries", () => {
    it("say 'not drawn' for the dock by default and for 'dock'", () => {
      expect(ambiguousEventNote(2)).toContain("They are not drawn as context");
      expect(ambiguousEventNote(2, "dock")).toBe(ambiguousEventNote(2));
      expect(unmatchableNote(3, 75_000)).toContain("They are not drawn");
      expect(unmatchableNote(3, 75_000, "dock")).toBe(unmatchableNote(3, 75_000));
    });

    it("say 'not listed' for the list, and never 'drawn'", () => {
      expect(ambiguousEventNote(2, "list")).toBe(
        "The timeline cannot identify a unique entry for this event among 2 entries in this window. They are not listed, and no link is shown.",
      );
      expect(unmatchableNote(3, WIDTH, "list")).toBe(
        "This event has no record identity the timeline can match, so which of the 3 entries within \u00b15 min it is cannot be told. They are not listed, and no link is shown.",
      );
      for (const text of [ambiguousEventNote(5, "list"), unmatchableNote(1, WIDTH, "list"), unmatchableNote(0, WIDTH, "list")]) {
        expect(text).not.toMatch(/drawn/);
      }
    });

    it("count the same entries for either surface", () => {
      expect(unmatchableNote(0, WIDTH, "list")).toBe(unmatchableNote(0, WIDTH));
      expect(ambiguousEventNote(7, "list")).toContain("7 entries");
      expect(unmatchableNote(1, WIDTH, "list")).toContain("which of the 1 entry within");
    });
  });
});

describe("the note about entries read from an origin more than once (#843)", () => {
  it("is said for one entry and for several, and claims only what the count proves", () => {
    expect(sharedOriginNote(1)).toBe("1 entry read repeats another entry's origin and is counted once.");
    expect(sharedOriginNote(3)).toBe("3 entries read repeat another entry's origin and are counted once.");
    expect(sharedOriginNote(1500)).toBe("1,500 entries read repeat another entry's origin and are counted once.");
  });

  it("says nothing about a list or about the window, which it cannot know", () => {
    for (const text of [sharedOriginNote(1), sharedOriginNote(5)]) {
      expect(text).not.toMatch(/listed|window|shown|drawn/i);
      expect(text).not.toMatch(NO_UNPROVEN_CLAIM);
    }
  });

  it("is not said when there is nothing to say, and never for a negative count", () => {
    expect(sharedOriginNote(0)).toBeNull();
    expect(sharedOriginNote(-2)).toBeNull();
  });
});

describe("the two session states a surface that reads the analysis session can be in", () => {
  it("says to wait while the analysis is on the way, and does not tell anyone to load events they have loaded", () => {
    expect(ANALYSIS_BUILDING_TEXT).toBe(
      "The event analysis is being built, so the entries around this event are not available yet.",
    );
    expect(ANALYSIS_BUILDING_TEXT).not.toMatch(/\bload\b/i);
    expect(ANALYSIS_BUILDING_TEXT).toMatch(/\bbeing built\b/);
  });

  it("says there is nothing to wait for when no analysis is on the way, in other words", () => {
    expect(NO_SESSION_TEXT).toBe("No event analysis is available. Load events to see what is around an event.");
    expect(NO_SESSION_TEXT).not.toBe(ANALYSIS_BUILDING_TEXT);
    expect(NO_SESSION_TEXT).not.toMatch(/being built|yet\b/);
  });
});

describe("the words for a correlation that is being rebuilt (#843)", () => {
  it("are one constant", () => {
    expect(UPDATING_CORRELATION_TEXT).toBe("Updating correlation...");
  });

  it("are not spelled out again by the dock or the Correlation view, which say them from the constant", () => {
    for (const source of [dockSource, viewSource]) {
      expect(source).toContain("UPDATING_CORRELATION_TEXT");
      expect(source).not.toMatch(/Updating correlation/);
    }
  });
});

describe("the words the Correlation view and the Chains tab share (#841)", () => {
  const items = [eventItem(1, T0, "error", "first failed", 72), eventItem(2, T0 + 6_000, "info", "second ok", 76)];

  it("keeps the two no-model sentences the view said, word for word", () => {
    expect(NO_ANALYSIS_TEXT).toBe("No event analysis is available. Load events to see correlation.");
    expect(READING_EDGES_TEXT).toBe("Reading correlation edges...");
  });

  it("says a failure of the build and of the update in their own words, with the error", () => {
    expect(correlationFailureText("boom", "built")).toBe("Correlation could not be built: boom");
    expect(correlationFailureText("boom", "updated")).toBe("Correlation could not be updated: boom");
  });

  it("reports checked origin ids and omits counts until progress is known", () => {
    expect(timelineReadingText(null)).toBe("Looking up timeline origins...");
    expect(timelineReadingText({ checkedIds: 1_200, totalIds: 5_000, retainedItems: 10 })).toBe(
      "Looking up 1,200 of 5,000 timeline origins...",
    );
    expect(timelineReadingText(null)).not.toMatch(/\d/);
  });

  it("says no chain was found in the session only when every edge was loaded", () => {
    expect(noChainsFoundText(true)).toBe("No correlation chains were found in this session.");
    expect(noChainsFoundText(false)).toBe("No chains were found among the edges that were loaded.");
  });

  it("keeps the fixed sentences of the view's rows and Sequence", () => {
    expect(NO_POSITION_TEXT).toBe("No loaded timeline position");
    expect(WAIT_FOR_ENTRIES_REASON).toBe("Wait for the entries of this chain to be read.");
    expect(SEQUENCE_ORDER_NOTE).toBe("Ordered by recorded time. Order is not evidence of cause.");
    expect(SAME_TIME_NOTE).toBe("(same timestamp as the entry above; their order is not established)");
  });

  describe("chainRowName", () => {
    it("names a titled row by strength, title and entry count", () => {
      const chain = chainFor("exactPair", items);
      expect(chainRowName(chain)).toBe("Exact, 72 \u00b7 first failed, 2 entries");
    });

    it("keeps the id of an untitled row, so two of them are told apart, and says when it is partial", () => {
      const chain = chainFor("exactPair", []);
      expect(chain.title).toBeNull();
      expect(chainRowName(chain)).toBe(`Exact, Untitled chain ${chain.id}, 2 entries, partial`);
    });

    it("names an ambiguous row by its own strength word", () => {
      expect(chainRowName(chainFor("group3", items))).toMatch(/^Ambiguous, /);
    });
  });

  describe("correlationNotices", () => {
    const base = {
      edgeInput: { edgeInputComplete: false, unloadedEdgeCount: 4 },
      edgeError: "edges down",
      gaps: { originIds: new Set<string>(), global: true, previewCut: false },
      scan: { state: "incomplete", stoppedBy: "budget", error: null } as const,
      selectionLoss: "The chain that was selected is no longer present.",
      scope: scopeDisclosure({ visibleCount: 2, loadedCount: 10, textLogCount: 3 }),
      cap: { shown: 100, totalCount: 120, omittedCount: 20 },
      pastCapShown: 100,
    };

    it("lists the notices in the view's order, with the lost selection after the scan and before the scope", () => {
      const scope = scopeDisclosure({ visibleCount: 2, loadedCount: 10, textLogCount: 3 })!;
      expect(correlationNotices(base)).toEqual([
        edgeInputNotice(base.edgeInput),
        edgeErrorNotice("edges down"),
        coverageGapNotice(base.gaps),
        scanNotice(base.scan),
        "The chain that was selected is no longer present.",
        scope.strengthNote,
        scope.textLogNote,
        renderCapNotice(base.cap),
        pastCapNotice(100),
      ]);
    });

    it("drops what has nothing to say, and the lost-selection slot of a surface that holds no selection", () => {
      expect(
        correlationNotices({
          edgeInput: COMPLETE,
          edgeError: null,
          gaps: classifyCoverageGaps([], 0),
          scan: { state: "complete", stoppedBy: null, error: null },
          selectionLoss: null,
          scope: null,
          cap: { shown: 3, totalCount: 3, omittedCount: 0 },
          pastCapShown: null,
        }),
      ).toEqual([]);
    });

    it("says the origins the engine left uncorrelated after the coverage note, even when no gap is global (#841, review M1)", () => {
      const originOnly = classifyCoverageGaps([{ source: rid(1), reason: "identity conflict" }], 1);
      const complete = {
        edgeInput: COMPLETE,
        edgeError: null,
        scan: { state: "complete", stoppedBy: null, error: null } as const,
        selectionLoss: null,
        scope: null,
        cap: { shown: 3, totalCount: 3, omittedCount: 0 },
        pastCapShown: null,
      };
      // coverageGapNotice has nothing to say for a gap that names an origin: this note is what does.
      expect(coverageGapNotice(originOnly)).toBeNull();
      expect(correlationNotices({ ...complete, gaps: originOnly })).toEqual([uncorrelatedOriginsNotice(originOnly)]);
      const both = classifyCoverageGaps(
        [
          { source: "correlation", reason: "limit" },
          { source: rid(1), reason: "identity conflict" },
        ],
        2,
      );
      const notices = correlationNotices({ ...complete, gaps: both });
      expect(notices).toEqual([coverageGapNotice(both), uncorrelatedOriginsNotice(both)]);
    });

    it("says the past-cap line only when the selected row is listed past the rows the cap kept", () => {
      expect(correlationNotices({ ...base, pastCapShown: null })).not.toContain(pastCapNotice(100));
      expect(correlationNotices({ ...base, pastCapShown: 100 })).toContain(pastCapNotice(100));
    });
  });

  describe("are said by this module alone", () => {
    /** Every source of the workspace that is not a test, a test helper or a fixture. */
    const workspaceSources = Object.fromEntries(
      Object.entries(
        import.meta.glob("./**/*.{ts,tsx}", { query: "?raw", import: "default", eager: true }) as Record<string, string>,
      )
        .filter(([path]) => !/\.test\.tsx?$|-test-helpers\.|-test-fixtures\.|\/__fixtures__\//.test(path))
        .map(([path, source]) => [path.replace(/^\.\//, ""), source]),
    );

    const PHRASES = [
      "No event analysis is available",
      "Reading correlation edges",
      "Correlation could not be",
      "No loaded timeline position",
      "Wait for the entries of this chain",
      "Order is not evidence of cause",
      "their order is not established",
      "No correlation chains were found",
      "No chains were found",
      "Reading the timeline",
      "Looking up timeline origins",
      "timeline origins...",
      "The entries of this chain are being read",
      "No entry has a loaded timeline position",
      "same timestamp as the entry above",
      "The chain count is not known",
    ];

    /**
     * A file that holds a phrase for a reason of its own: a comment, not a sentence anything says. A
     * generic phrase would force entries for other sentences ("Diagnosis could not be built.") that
     * hide a real re-spelling in those files, which is why the failure phrase is the distinctive
     * "Correlation could not be" and not "could not be built".
     */
    const ALLOWED: Record<string, Record<string, string>> = {
      "evtx-correlation-view-model.ts": {
        "their order is not established": "a doc comment on SequenceEntry.sameTimeAsPrevious, not a sentence anything says",
      },
    };

    it("is read from every source of the workspace, including the view and this module", () => {
      expect(Object.keys(workspaceSources).length).toBeGreaterThan(50);
      expect(workspaceSources["EvtxCorrelationView.tsx"]).toBeDefined();
      expect(workspaceSources["evtx-correlation-copy.ts"]).toContain("Reading correlation edges");
    });

    it("is spelled by no other source of the workspace than this module, the allow-list apart", () => {
      const spelled = Object.entries(workspaceSources)
        .filter(([file]) => file !== "evtx-correlation-copy.ts")
        .flatMap(([file, source]) =>
          PHRASES.filter((phrase) => source.includes(phrase) && ALLOWED[file]?.[phrase] === undefined).map(
            (phrase) => `${file}: ${phrase}`,
          ),
        );
      expect(spelled).toEqual([]);
    });

    it("lists only phrases this module holds, so a phrase that is reworded cannot leave the guard empty", () => {
      for (const phrase of PHRASES) expect(workspaceSources["evtx-correlation-copy.ts"], phrase).toContain(phrase);
    });

    it("keeps its allow-list live: every entry still holds its phrase", () => {
      for (const [file, phrases] of Object.entries(ALLOWED)) {
        for (const phrase of Object.keys(phrases)) expect(workspaceSources[file], `${file}: ${phrase}`).toContain(phrase);
      }
    });

    it("says each shared sentence once inside this module too, for the list and the copied text alike", () => {
      for (const phrase of [
        "their order is not established",
        "No entry has a loaded timeline position",
        "The entries of this chain are being read",
        "No loaded timeline position",
        "Reading correlation edges",
        "No event analysis is available. Load events to see correlation",
      ]) {
        expect(workspaceSources["evtx-correlation-copy.ts"]!.split(phrase), phrase).toHaveLength(2);
      }
    });
  });
});

describe("nearbyReasonOfLabel, the reason beside a context entry for the label the plot gave it (#841)", () => {
  it.each([
    [NOT_LINKED_LABEL, "notLinked", "time only, not linked"],
    [IN_ANOTHER_CHAIN_LABEL, "inAnotherChain", "time only; in another chain"],
    [LINK_TO_EVENT_UNKNOWN_LABEL, "linkUnknownToEvent", "linked, but its link to this event is not known"],
    [NO_LOADED_LINK_LABEL, "noLoadedLink", "time only, no loaded link"],
  ] as const)("reads %s as %s", (label, reason, text) => {
    expect(nearbyReasonOfLabel(label)).toBe(reason);
    expect(nearbyReason(nearbyReasonOfLabel(label))).toBe(text);
  });

  it("reads a label it does not know, and no label, as the weakest claim: no loaded link", () => {
    expect(nearbyReasonOfLabel(null)).toBe("noLoadedLink");
    expect(nearbyReasonOfLabel(NOT_IN_THIS_CHAIN_LABEL)).toBe("noLoadedLink");
    expect(nearbyReasonOfLabel("anything else")).toBe("noLoadedLink");
  });

  it("never reads 'No loaded link' as 'not linked'", () => {
    expect(nearbyReason(nearbyReasonOfLabel(NO_LOADED_LINK_LABEL))).not.toMatch(/not linked/);
  });
});

describe("the words of the rail's Chains tab (#841)", () => {
  const items = [eventItem(1, T0, "error", "first failed", 72), eventItem(2, T0 + 6_000, "info", "second ok", 76)];

  it("says the spec's empty state only when the session can speak for an absence of links", () => {
    expect(NO_LINKED_EVENTS_TEXT).toBe(
      "No linked events. Correlation requires a shared identifier; time proximity alone is not a link.",
    );
    expect(noLinkedChainsText({ speaks: true, edgeInputComplete: true })).toBe(NO_LINKED_EVENTS_TEXT);
  });

  it("says only what was looked at when the session cannot speak, in the view's words for missing edges", () => {
    expect(noLinkedChainsText({ speaks: false, edgeInputComplete: false })).toBe(noChainsFoundText(false));
    expect(noLinkedChainsText({ speaks: false, edgeInputComplete: true })).toBe(NO_CHAINS_QUALIFIED_TEXT);
    expect(NO_CHAINS_QUALIFIED_TEXT).toBe(
      "No chains were found, but the notes above say what was not covered, so this does not show that none exist.",
    );
    for (const text of [NO_CHAINS_QUALIFIED_TEXT, noChainsFoundText(false)]) {
      expect(text).not.toMatch(/no linked events/i);
    }
  });

  it("qualifies the line above rows that are not links the same way", () => {
    expect(noLinkingChainsLine(true)).toBe("No exact or candidate chains were found.");
    expect(noLinkingChainsLine(false)).toBe("No exact or candidate chains were found among what was loaded.");
  });

  it("names the nearby group by the one word its entries may carry, with the number of entries", () => {
    expect(nearbyHeading("Not linked", 3)).toBe("Nearby, not linked (3)");
    expect(nearbyHeading("No loaded link", 1)).toBe("Nearby, no loaded link (1)");
    expect(nearbyHeading("Not in this chain", 1_204)).toBe("Nearby, not in this chain (1,204)");
  });

  it("explains a chain whose entries are not listed, and says no more", () => {
    expect(CHAIN_ENTRIES_BEING_READ_TEXT).toBe("The entries of this chain are being read.");
    // Said in place of a chain number the engine's gaps leave unproven: it states no number, never a 0.
    expect(CHAIN_COUNT_NOT_KNOWN_TEXT).toBe("The chain count is not known");
    expect(CHAIN_COUNT_NOT_KNOWN_TEXT).not.toMatch(/\d/);
    expect(CHAIN_STEPS_NOT_READ_TEXT).toBe("The entries of this chain were not read, so there are no steps to show.");
    expect(NO_ENTRY_POSITION_TEXT).toBe("No entry has a loaded timeline position.");
  });

  it("says that sources not fully read may hide entries and links", () => {
    expect(UNREAD_SOURCES_CHAINS_NOTE).toBe(
      "Some sources were not fully read, so entries and links may be missing from these chains.",
    );
    expect(UNREAD_SOURCES_CHAINS_NOTE).not.toBe(UNREAD_SOURCES_NOTE);
  });

  it("names the selected entry's chain in its accessible name", () => {
    expect(CONTAINS_SELECTED_ENTRY_SUFFIX).toBe(", contains the selected entry");
  });

  describe("unresolvedStepsNotice", () => {
    const two = chainFor("exactPair", [eventItem(1, T0)]);
    const proof = { scanComplete: true, unplacedListComplete: true, unplacedIds: new Set([rid(2)]) };

    it("says no timestamp only when the engine's complete unplaced list proves it, and then of steps", () => {
      expect(unresolvedStepsNotice(two, proof)).toBe("1 of 2 entries carry no timestamp, so they are not listed as steps.");
    });

    it("otherwise says only that no position was loaded", () => {
      for (const weak of [
        { ...proof, scanComplete: false },
        { ...proof, unplacedListComplete: false },
        { ...proof, unplacedIds: new Set<string>() },
      ]) {
        expect(unresolvedStepsNotice(two, weak)).toBe(
          "1 of 2 entries have no loaded timeline position, so they are not listed as steps.",
        );
      }
    });

    it("is silent for a chain whose members all have an item, and never mentions a plot", () => {
      expect(unresolvedStepsNotice(chainFor("exactPair", items), proof)).toBeNull();
      expect(unresolvedStepsNotice(two, proof)).not.toMatch(/plot/);
    });
  });

  describe("the copied Sequence heading", () => {
    it("is the order note's two sentences, joined, and says them nowhere else", () => {
      expect(SEQUENCE_HEADING).toBe("Sequence (ordered by recorded time; order is not evidence of cause)");
      expect(SEQUENCE_HEADING).toBe(
        `Sequence (${SEQUENCE_ORDER_NOTE.replace(/\.$/, "").split(". ").map((part) => part[0]!.toLowerCase() + part.slice(1)).join("; ")})`,
      );
      expect(copySource.split("evidence of cause")).toHaveLength(2);
    });

    it("heads the copied text", () => {
      const chain = chainFor("exactPair", items);
      expect(chainCopyText(copyInput(chain, items))).toContain(`\n${SEQUENCE_HEADING}\n`);
    });
  });
});

describe("chainActionAvailability, whether an action on the model on show may act", () => {
  it("allows the actions only on a chain whose entries were read, in a model that is not being rebuilt", () => {
    expect(chainActionAvailability({ hasItems: true, updating: false, hasChain: true })).toEqual({
      canAct: true,
      reason: undefined,
    });
  });

  it("waits for the update first, then for the entries", () => {
    expect(chainActionAvailability({ hasItems: true, updating: true, hasChain: true })).toEqual({
      canAct: false,
      reason: WAIT_FOR_UPDATE_REASON,
    });
    expect(chainActionAvailability({ hasItems: false, updating: true, hasChain: true }).reason).toBe(
      WAIT_FOR_UPDATE_REASON,
    );
    expect(chainActionAvailability({ hasItems: false, updating: false, hasChain: true })).toEqual({
      canAct: false,
      reason: WAIT_FOR_ENTRIES_REASON,
    });
  });

  it("cannot act on no chain, and says to wait for the entries", () => {
    expect(chainActionAvailability({ hasItems: true, updating: false, hasChain: false })).toEqual({
      canAct: false,
      reason: WAIT_FOR_ENTRIES_REASON,
    });
  });
});
