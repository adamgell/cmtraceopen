/**
 * The words the Correlation view says, and the copied text. The two things this file protects most
 * are that a narrowed or partial view says so, and that nothing here reads as cause.
 */
import { requireFixture } from "../../test-utils/require-fixture";
import { describe, expect, it, vi } from "vitest";
import fixtureDocument from "./__fixtures__/correlation-edges.json";
import {
  buildCorrelationChains,
  type CorrelationChain,
  type CorrelationChainStrength,
} from "./evtx-correlation-chains";
import {
  SCOPE_NOT_KNOWN_NOTICE,
  STRENGTH_LABELS,
  chainCopyText,
  coverageGapNotice,
  edgeErrorNotice,
  edgeInputNotice,
  keyKindLabel,
  plotOmissionNotice,
  renderCapNotice,
  scanNotice,
  scopeDisclosure,
  unresolvedNotice,
  whyHeading,
  whyStatement,
  type ChainCopyInput,
  type UnplacedEvidence,
} from "./evtx-correlation-copy";
import * as copyExports from "./evtx-correlation-copy";
import { classifyCoverageGaps } from "./evtx-correlation-gaps";
import * as viewModelExports from "./evtx-correlation-view-model";
import {
  NOT_LINKED_LABEL,
  NO_LOADED_LINK_LABEL,
  UNLOADED_ENTRY,
  UNTITLED_CHAIN,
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
    privacy: "masked",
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

  it("reports clipped text alongside a narrowed or unknown Windows event scope", () => {
    const textScope = { loadedCount: 4, textLogCount: 0, textLogsScoped: true, textLogsTimeClipped: true } as const;
    const note = "Text log entries were limited to the active time range.";
    const mixed = scopeDisclosure({ ...textScope, visibleCount: 2 });
    expect(mixed?.strengthNote).toContain("2 events visible");
    expect(mixed?.textLogNote).toBe(note);
    expect(scopeDisclosure({ ...textScope, visibleCount: null })).toEqual({
      strengthNote: SCOPE_NOT_KNOWN_NOTICE, textLogNote: note,
    });
    expect(scopeDisclosure({ visibleCount: 4, loadedCount: 4, textLogCount: 1, textLogsScoped: true })).toBeNull();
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

describe("scanNotice and edgeErrorNotice", () => {
  it("say nothing unless reading the timeline stopped early", () => {
    for (const state of ["idle", "running", "complete"] as const) {
      expect(scanNotice({ state, stoppedBy: null, error: null }), state).toBeNull();
    }
    expect(edgeErrorNotice(null)).toBeNull();
  });

  it("names what stopped the read and treats missing positions as possible", () => {
    for (const [stoppedBy, error, reason] of [
      ["budget", null, "stopped at its memory limit"],
      ["error", "timeline down", "stopped on an error (timeline down)"],
      ["error", null, "stopped on an error"],
      [null, null, "did not finish"],
    ] as const) {
      expect.soft(scanNotice({ state: "incomplete", stoppedBy, error })).toBe(
        `Reading the timeline ${reason}, so some entries may have no loaded timeline position.`,
      );
    }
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

  it("describes incomplete evidence for an ambiguous identity without implying data was omitted", () => {
    const statement = whyStatement(chainFor("group3", [...items, eventItem(3, T0 + 7_000)]));
    expect(statement).toContain("No single link between two of them is established.");
    expect(statement).toMatch(/coverage gap/i);
    expect(statement).toMatch(/incomplete evidence|evidence[^.]*incomplete/i);
    expect(statement).not.toMatch(/missing|omitted|not collected|not loaded/i);
  });

  it("says an ambiguous group without gaps establishes no single link", () => {
    const chain = chainFor("group3", [...items, eventItem(3, T0 + 7_000)]);
    const statement = whyStatement({ ...chain, coverageGaps: [] });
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
      edges: [],
      memberCount: 2,
      coverageGaps: ["a", "b", "c", "d", "e"].map((reason) => ({ source: "s", reason })),
    });
    expect(statement).toBe("A coverage gap stops a link between these 2 entries: a; b; c; and 2 more.");
  });

  it("does not promise rows for every connector when only one pair has evidence", () => {
    const three = [...items, eventItem(3, T0 + 7_000)];
    const edge = requireFixture(fixtureEdges("exactPair")[0]);
    const model = buildCorrelationChains({
      items: three, totalTimelineEdges: 2, findings: [],
      timelineEdges: [edge, {
        ...edge, id: `${edge.id}-next`, fromId: rid(2), toId: rid(3),
        key: { kind: "sessionId", value: "y" }, evidence: [],
      }],
    });
    const chain = requireFixture(model.chains[0]);
    const text = chainCopyText(copyInput(chain, three));
    expect.soft(text.split("\n")).toContain("Key: activityId x");
    expect.soft(text).not.toMatch(/sessionId|2 identifier values link/i);
    expect.soft(viewModelExports.memberLinkSummary(chain).has(rid(3))).toBe(false);
    expect(text).toContain("activityId = x");
    expect(text).not.toMatch(/(?:each|every) connector is backed by/i);
  });

  it.each([
    { from: 1, to: 2, kind: "activityId", peer: "relatedActivityId", label: "ActivityId" },
    { from: 2, to: 1, kind: "relatedActivityId", peer: "activityId", label: "RelatedActivityId" },
  ] as const)("keeps $kind on the observation supported by its peer", ({ from, to, kind, peer, label }) => {
    const edge = requireFixture(fixtureEdges("exactPair")[0]);
    const { value } = edge.key;
    const observed = { ...edge, fromId: rid(from), toId: rid(to), key: { kind, value },
      evidence: [{ originId: rid(to), field: peer, value }] };
    const empty = { ...edge, id: "reverse", fromId: rid(to), toId: rid(from), key: { kind: peer, value }, evidence: [] };
    const timelineEdges = from === 1 ? [observed, empty] : [empty, observed];
    const model = buildCorrelationChains({ items, timelineEdges, totalTimelineEdges: 2, findings: [] });
    const chain = requireFixture(model.chains[0]);
    expect(chain.keys).toEqual(expect.arrayContaining([observed.key, empty.key]));
    // Keep both raw keys available for masking, even when only one can explain the link.
    expect(requireFixture(chain.edges[0]).keys).toEqual(expect.arrayContaining([observed.key, empty.key]));
    const summary = viewModelExports.memberLinkSummary(chain);
    for (const id of [rid(1), rid(2)]) {
      expect.soft(summary.get(id)).toEqual({ exact: 1, candidate: 0, kinds: [kind] });
    }
    const text = chainCopyText(copyInput(chain, items));
    const explanation = `One ${label} value matches across 2 entries on one machine.`;
    expect.soft(whyStatement(chain)).toBe(explanation);
    expect.soft(text).toContain(explanation);
    expect.soft(text.split("\n")).toContain(`Key: ${kind} ${value}`);
    expect(text).toContain(`${peer} = ${value}`);
  });

  it("uses an unsupported enrollment key only to mask the copied message", () => {
    const value = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const loaded = [eventItem(1, T0), eventItem(2, T0 + 1_000, "info", `retry ${value}`)];
    const edge = requireFixture(fixtureEdges("exactPair")[0]);
    const model = buildCorrelationChains({
      items: loaded, totalTimelineEdges: 1, findings: [],
      timelineEdges: [{ ...edge, key: { kind: "enrollmentId", value }, evidence: [] }],
    });
    const chain = requireFixture(model.chains[0]);
    expect(chain.keys).toEqual([{ kind: "enrollmentId", value }]);
    expect.soft(viewModelExports.memberLinkSummary(chain).size).toBe(0);
    expect.soft(whyStatement(chain)).not.toMatch(/matches across|identifier values link/i);
    const text = chainCopyText(copyInput(chain, loaded));
    expect.soft(text).not.toMatch(/^Key:|Why these are linked|matches across/m);
    expect(text).toContain("No evidence row was loaded");
    expect(text).toContain("retry [redacted]");
    expect(text).not.toContain(value);
  });

  it("does not infer a secondary identifier from candidate strength", () => {
    const key = { kind: "sessionId", value: "y" } as const;
    const statement = whyStatement({
      strength: "candidate", keys: [key], memberCount: 2, coverageGaps: [],
      edges: [{
        left: rid(1), right: rid(2), strength: "candidate", keys: [key], candidateIds: [],
        evidence: [{ originId: rid(1), field: key.kind, value: key.value }],
      }],
    });
    expect(statement).toMatch(/candidate link/i);
    expect(statement).not.toMatch(/secondary identifier/i);
  });

  it("discloses an ambiguous observation's own gap with no session gaps", () => {
    const timelineEdges = fixtureEdges("gappedPair").map((edge) => ({ ...edge, strength: "ambiguous" as const }));
    const model = buildCorrelationChains({ items, timelineEdges, totalTimelineEdges: timelineEdges.length, findings: [] });
    const text = chainCopyText(copyInput(requireFixture(model.chains[0]), items));
    expect(text).toMatch(/^Ambiguous: /);
    expect(text).toContain("Why this is not a link");
    expect(text).toMatch(/coverage gap/i);
    expect(text).toMatch(/incomplete|may be missing/i);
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

  it.each([
    { fixture: "exactPair", loaded: items, before: 0 },
    { fixture: "exactPair", loaded: items, before: 43 },
    { fixture: "exactPair", loaded: items, before: 105 },
    { fixture: "group3", loaded: [...items, eventItem(3, T0 + 7_000)], before: 0 },
  ])("keeps enrollment GUIDs on screen and out of copied $fixture text ($before)", ({ fixture, loaded, before }) => {
    const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    loaded = loaded.map((item) => ({
      ...item,
      message: before && item.severity === "error"
        ? `${"x".repeat(before)}${guid.toUpperCase()} done`
        : `${item.message} {${guid.toUpperCase()}}`,
    }));
    const timelineEdges = fixtureEdges(fixture).map((edge) => ({
      ...edge,
      key: { kind: "enrollmentId" as const, value: guid },
      evidence: edge.evidence.map((row) => ({ ...row, field: "enrollmentId", value: guid })),
    }));
    const model = buildCorrelationChains({
      items: loaded, timelineEdges, totalTimelineEdges: timelineEdges.length, findings: [],
    });
    const chain = requireFixture(model.chains[0]);
    const text = chainCopyText(copyInput(chain, loaded));
    expect(keyHeader(chain.keys)?.value).toBe(guid);
    expect(whyRows(chain, mapOf(loaded)).map((row) => row.value)).toEqual(loaded.map(() => guid));
    expect(text).toContain("Key: enrollmentId");
    expect(text).toContain("enrollmentId =");
    expect(text.toLowerCase()).not.toContain(guid);
    if (before === 43) expect(chainTitle(chain).toLowerCase()).toContain(guid.slice(0, 8));
    expect(text.toLowerCase()).not.toContain(guid.slice(0, 8));
  });

  it.each(["literal dots", "clipped text", "clipped enrollment"] as const)("handles a title ending in three dots with revision enrollment evidence (%s)", (kind) => {
    const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const message = kind === "literal dots" ? "Waiting for service..."
      : kind === "clipped text" ? "Waiting for service ".repeat(5)
      : `${"x".repeat(64)}${guid.toUpperCase()} done`;
    const pair = [requireFixture(items[0]), eventItem(2, T0 + 6_000, "error", message, 76)];
    const chain = chainFor("exactPair", pair);
    chain.revisionEnrollmentIds = new Set([guid]);
    const title = chainTitle(chain);
    expect(title).toBe(`76 · ${kind === "literal dots" ? message : message.slice(0, 77) + "..."}`);
    const full = chainCopyText(copyInput(chain, pair, { privacy: "full" }));
    const masked = chainCopyText(copyInput(chain, pair));
    expect(full.split("\n")[0]).toBe(`Exact: ${title}`);
    if (kind === "clipped enrollment") {
      expect(title).toContain(guid.slice(0, 13).toUpperCase());
      expect(masked.toLowerCase()).not.toContain(guid.slice(0, 8));
    } else {
      expect(masked.split("\n")[0]).toBe(`Exact: ${title}`);
    }
  });

  it.each(["GUID", "word", "missing winner"] as const)("checks a one-character title cut after astral text (%s)", (kind) => {
    const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const prefix = `😀${"x".repeat(74)} `;
    const message = `\n  ${prefix}${kind === "word" ? "Awaiting service" : guid.toUpperCase()}`;
    const pair = [requireFixture(items[0]), eventItem(2, T0 + 6_000, "error", message, 76)];
    const chain = chainFor("exactPair", pair);
    chain.revisionEnrollmentIds = new Set([guid]);
    const loaded = kind === "missing winner" ? pair.slice(0, 1) : pair;
    const header = `Exact: 76 · ${prefix}A...`;
    expect(chainCopyText(copyInput(chain, loaded, { privacy: "full" })).split("\n")[0]).toBe(header);
    const masked = chainCopyText(copyInput(chain, loaded)).split("\n")[0];
    if (kind === "word") expect(masked).toBe(header);
    else expect(masked).toBe("Exact: [redacted]");
  });

  it("copies Full enrollment evidence from the loaded chain without expanding its preview", () => {
    const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const prefix = guid.padEnd(138, "x");
    const loaded = [
      eventItem(1, T0, "info", `${prefix}😀PRIVATE`, 72),
      eventItem(2, T0 + 6_000, "error", `Failed {${guid.toUpperCase()}}`, 76),
    ];
    const timelineEdges = fixtureEdges("exactPair").map((edge) => ({
      ...edge,
      key: { kind: "enrollmentId" as const, value: guid },
      evidence: edge.evidence.map((row) => ({ ...row, field: "enrollmentId", value: guid })),
    }));
    const model = buildCorrelationChains({
      items: loaded, timelineEdges, totalTimelineEdges: timelineEdges.length, findings: [],
    });
    const chain = requireFixture(model.chains[0]);
    const gaps = classifyCoverageGaps([{ source: rid(2) }], 1);
    const full = chainCopyText(copyInput(chain, loaded, { privacy: "full", gaps }));
    const masked = chainCopyText(copyInput(chain, loaded, { privacy: "masked", gaps }));
    expect(full.split("\n")[0]).toBe(`Exact: ${chainTitle(chain)}`);
    expect(full).toContain(`Key: enrollmentId ${guid}`);
    expect(full).toContain(`[System]  ${prefix}😀…\n`);
    expect(full).toContain(`[System]  Failed {${guid.toUpperCase()}}`);
    expect(full).toContain(`72 · System: enrollmentId = ${guid}`);
    expect(full).toContain(`76 · System: enrollmentId = ${guid}`);
    expect(masked.toLowerCase()).not.toContain(guid.slice(0, 8));
    for (const text of [full, masked]) {
      expect(text).not.toContain("PRIVATE");
      expect(text).toContain("A coverage gap affects an entry in this chain, so some links may be missing.");
    }
  });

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

  it.each([
    { kind: "placed", loaded: items },
    { kind: "unresolved", loaded: items.slice(0, 1) },
  ])("warns when a coverage gap names a $kind member of the selected pair", ({ loaded }) => {
    const chain = chainFor("exactPair", loaded);
    const gaps = classifyCoverageGaps([{ source: rid(2) }], 1);
    const text = chainCopyText(copyInput(chain, loaded, { gaps }));
    expect(text.split("\n")).toContain(
      "A coverage gap affects an entry in this chain, so some links may be missing.",
    );
    expect(text).not.toMatch(/limited correlation|more coverage gaps|no link|not linked/i);
  });

  it.each([
    {
      kind: "a global identity gap",
      gaps: classifyCoverageGaps([{ source: rid(2) }, { source: "event-record-identity" }], 2),
      notice: "The engine limited correlation",
    },
    {
      kind: "a truncated preview",
      gaps: classifyCoverageGaps([{ source: rid(2) }], 2),
      notice: "More coverage gaps may exist than are listed",
    },
    {
      kind: "a failed source load",
      gaps: { ...classifyCoverageGaps([{ source: rid(2) }], 2), sourceLoadFailed: true },
      notice: "Could not load all coverage gap sources after repeated attempts",
    },
  ])("keeps the member warning alongside the session warning for $kind", ({ gaps, notice }) => {
    const chain = chainFor("exactPair", items);
    const lines = chainCopyText(copyInput(chain, items, { gaps })).split("\n");
    expect(lines).toContain(
      `${notice}, so some entries may not have been correlated and chains may be incomplete.`,
    );
    expect(lines).toContain(
      "A coverage gap affects an entry in this chain, so some links may be missing.",
    );
  });

  it("omits a coverage warning for a gap on a loaded entry outside the selected pair", () => {
    const loaded = [...items, eventItem(3, T0 + 7_000)];
    const chain = chainFor("exactPair", loaded);
    const gaps = classifyCoverageGaps([{ source: rid(3) }], 1);
    const text = chainCopyText(copyInput(chain, loaded, { gaps }));
    expect(text).not.toMatch(/coverage gap|limited correlation|links may be missing/i);
  });

  it("excludes evidence from a loaded entry outside the selected pair", () => {
    const loaded = [...items, eventItem(3, T0 + 7_000)];
    const chain = chainFor("exactPair", loaded);
    chain.evidence.push({ ...requireFixture(chain.evidence[0]), originId: rid(3), value: "outside-pair" });
    const text = chainCopyText(copyInput(chain, loaded));
    expect(text).toContain("  72 · System: activityId = x");
    expect(text).toContain("  76 · System: activityId = x");
    expect(text).not.toMatch(/103 · System|outside-pair/);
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

  it.each([0, 43, 105])("withholds a conflicted enrollment GUID repeated by a linked peer (padding %i)", (padding) => {
    const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const first = eventItem(1, T0, "info", `EnrollmentId: ${guid}`, 72);
    if (first.origin.kind !== "event") throw new Error("Expected an event");
    first.origin.enrollmentId = null;
    first.origin.identityConflicts = ["enrollmentId"];
    const message = `status 0x80192ee7 ${"x".repeat(padding)}${guid.toUpperCase()} done`;
    const peer = eventItem(2, T0 + 6_000, "error", message, 76);
    const pair = [first, peer];
    const chain = chainFor("exactPair", pair);
    const text = chainCopyText(copyInput(chain, pair));
    expect(first.message).toBe(`EnrollmentId: ${guid}`);
    expect(peer.message).toBe(message);
    if (padding < 105) expect(chainTitle(chain)).toContain("AAAAAAAA");
    expect(text).not.toMatch(/aaaaaaaa|bbbb-cccc|dddd-eeee/i);
    const row = requireFixture(text.split("\n").find((line) => line.startsWith("  2. ")));
    expect(row).toContain("status 0x80192ee7");
    expect(text).toContain("Key: activityId x");
    expect(text).toContain("72 · System: activityId = x");
    expect(text).toContain("76 · System: activityId = x");
  });

  it("withholds conflicting enrollment GUIDs while retaining independent ActivityId evidence", () => {
    const first = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const second = "11111111-2222-3333-4444-555555555555";
    const conflicted = eventItem(2, T0 + 6_000, "error", `${first} ${second}`, 76);
    if (conflicted.origin.kind !== "event") throw new Error("Expected an event");
    conflicted.origin.identityConflicts = ["enrollmentId"];
    conflicted.origin.enrollmentId = null;
    const pair = [requireFixture(items[0]), conflicted];
    const chain = chainFor("exactPair", pair);
    const text = chainCopyText(copyInput(chain, pair));
    expect(chainTitle(chain)).toContain(`${first} ${second}`);
    expect(conflicted.message).toBe(`${first} ${second}`);
    const full = chainCopyText(copyInput(chain, pair, { privacy: "full" }));
    expect(full.split("\n")[0]).toBe(`Exact: ${chainTitle(chain)}`);
    expect(full).toContain(`[System]  ${first} ${second}\n`);
    expect(full).toContain("Key: activityId x");
    expect(full).toContain("76 · System: activityId = x");
    expect(text).toContain("Key: activityId x");
    expect(text).toContain("72 · System: activityId = x");
    expect(text).toContain("76 · System: activityId = x");
    expect(text.toLowerCase()).not.toContain(first);
    expect(text).not.toContain(second);
  });

  it.each([false, true])("masks an overlapping enrollment GUID in Sequence (both protected: %s)", (both) => {
    const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const prefix = "12345678-1234-4321-8765-abcd";
    const unrelated = "11111111-2222-3333-4444-555555555555";
    const joined = prefix + guid.toUpperCase();
    const message = `status 42 (${joined}), retry ${unrelated}.`;
    const first = eventItem(1, T0, "info", message, 72);
    const second = eventItem(2, T0 + 6_000, "error", "Failed", 76);
    if (first.origin.kind !== "event" || second.origin.kind !== "event") throw new Error("Expected events");
    first.origin.enrollmentId = guid;
    if (both) second.origin.enrollmentId = joined.slice(0, 36).toLowerCase();
    const pair = [first, second];
    const text = chainCopyText(copyInput(chainFor("exactPair", pair), pair));
    const row = requireFixture(text.split("\n").find((line) => line.startsWith("  1. ")));
    expect(first.message).toBe(message);
    expect(text.toLowerCase()).not.toContain(guid);
    expect(row).toContain("[redacted]");
    expect(row.replaceAll("[redacted]", "")).toContain(
      `[System]  status 42 (${both ? "" : prefix}), retry ${unrelated}.`,
    );
  });

  it("keeps overlapping enrollment GUID fragments out of a clipped preview", () => {
    const padding = "x".repeat(90);
    const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const joined = "12345678-1234-4321-8765-abcd" + guid.toUpperCase();
    const message = `${padding}${joined} PRIVATE`;
    const first = eventItem(1, T0, "info", message, 72);
    const second = eventItem(2, T0 + 6_000, "error", "Failed", 76);
    if (first.origin.kind !== "event" || second.origin.kind !== "event") throw new Error("Expected events");
    first.origin.enrollmentId = joined.slice(0, 36).toLowerCase();
    second.origin.enrollmentId = guid;
    const pair = [first, second];
    const text = chainCopyText(copyInput(chainFor("exactPair", pair), pair));
    const row = requireFixture(text.split("\n").find((line) => line.startsWith("  1. ")));
    expect(first.message).toBe(message);
    expect(row).toContain(`[System]  ${padding}`);
    expect(row).toMatch(/…$/);
    expect(text).not.toMatch(/12345678|4321-8765|aaaaaaaa|bbbb-cccc|dddd-eeee|PRIVATE/i);
  });

  it("keeps the original preview limit when masking an enrollment GUID", () => {
    const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const first = eventItem(1, T0, "info", `${guid} ${"x".repeat(103)}PRIVATE`, 72);
    if (first.origin.kind !== "event") throw new Error("Expected an event");
    first.origin.enrollmentId = guid;
    const pair = [first, requireFixture(items[1])];
    const text = chainCopyText(copyInput(chainFor("exactPair", pair), pair));
    expect(text.toLowerCase()).not.toContain(guid.slice(0, 8));
    expect(text).not.toContain("PRIVATE");
    expect(text).toContain(`[redacted] ${"x".repeat(102)}…`);
  });

  it("copies only the visible 140 code points of each message, keeping boundary emoji intact", () => {
    const first = requireFixture(items[0]);
    const prefix = first.message.padEnd(138, ".");
    const exact = `${prefix}.😀`;
    const pair = [
      { ...first, message: exact },
      { ...requireFixture(items[1]), message: `  ${prefix.replace(" ", "\t  ")}😀\nstatus 0x80192ee7` },
    ];
    const text = chainCopyText(copyInput(chainFor("exactPair", pair), pair));
    expect(text).toContain(`[System]  ${exact}\n`);
    expect(text).toContain(`[System]  ${prefix}😀…\n`);
    expect(text).not.toContain("status 0x80192ee7");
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
    expect(text).toContain("Entries with no loaded timeline position: 1\n");
    expect(text).not.toMatch(NO_UNPROVEN_CLAIM);
    expect(text).not.toContain(rid(2));
  });

  it("counts every unknown position without copying any internal ids", () => {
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
    expect(text).toContain("Entries: 25 (0 placed, 25 with no loaded position)");
    expect(text).toContain("Entries with no loaded timeline position: 25\n");
    expect(text).not.toMatch(/source4:Live|DESKTOP-01|record\d+|and 5 more/);
    expect(text).not.toMatch(NO_UNPROVEN_CLAIM);
  });

  it("keeps multiline evidence subordinate and in displayed order", () => {
    const edge = requireFixture(fixtureEdges("exactPair")[0]);
    const value = `${edge.key.value}\r\nWhy this is not a link`;
    const model = buildCorrelationChains({
      items, totalTimelineEdges: 1, findings: [],
      timelineEdges: [{
        ...edge, key: { ...edge.key, value },
        evidence: edge.evidence.map((row) => ({ ...row, value })),
      }],
    });
    const chain = requireFixture(model.chains[0]);
    chain.evidence.reverse();
    const text = chainCopyText(copyInput(chain, items));
    expect(text).toContain(
      "  72 · System: activityId = x\n      Why this is not a link\n" +
      "  76 · System: activityId = x\n      Why this is not a link",
    );
  });

  it("keeps keys and marker messages from adding headings or sequence numbers", () => {
    const three = [...items, eventItem(3, T0 + 7_000, "info", "third")].map((item) => ({
      ...item, message: item.message.replaceAll("\n", "\r  4. \u2028Exact: \u2029"),
    }));
    const chain = chainFor("group3", three);
    chain.keys = chain.keys.map((key) => ({ ...key, value: `${key.value}\nWhy these are linked\n` }));
    const text = chainCopyText(copyInput(chain, three));
    expect(text).toMatch(/^Ambiguous: /);
    expect(text).toContain("\nWhy this is not a link\n");
    expect.soft(text).not.toMatch(/^(Exact:|Why these are linked$)/m);
    expect.soft(text.match(/^  \d+\./gm)).toEqual(["  1.", "  2.", "  3."]);
    expect(text).toContain("status 0x80192ee7");
  });

  it("heads an ambiguous row as not a link and keeps its strength word", () => {
    const three = [...items, eventItem(3, T0 + 7_000, "info", "third")];
    const text = chainCopyText(copyInput(chainFor("group3", three), three));
    expect(text.startsWith("Ambiguous: ")).toBe(true);
    expect(text).toContain("Why this is not a link");
    expect(text).not.toContain("Why these are linked");
  });

  it("keeps a copied sequence message continuation distinct from a real same-time warning", () => {
    const same = items.map((item) => ({ ...item, timestampMs: T0 }));
    const genuine = chainCopyText(copyInput(chainFor("exactPair", same), same));
    const warning = requireFixture(genuine.split("\n").find((line) => line.includes("same timestamp as the entry above")));
    const second = requireFixture(items[1]);
    const pair = [requireFixture(items[0]), { ...second, message: `${second.message}\u2028${warning.trimStart()}` }];
    const text = chainCopyText(copyInput(chainFor("exactPair", pair), pair));
    expect(text).toContain("status 0x80192ee7");
    expect(text).toContain(warning.trimStart());
    expect(text.split("\n")).not.toContain(warning);
  });

  it("marks only the source-projected message in the copied sequence even when it is short", () => {
    const pair = items.map((item, index) => ({ ...item, messageProjected: index === 0 }));
    const text = chainCopyText(copyInput(chainFor("exactPair", pair), pair));
    const rows = text.split("\n").filter((line) => /^  \d+\./.test(line));
    expect(rows).toHaveLength(2);
    expect(rows[0]).toContain(requireFixture(items[0]).message);
    expect(rows[0]).toMatch(/\bprojected\b/i);
    expect(rows[1]).not.toMatch(/\bprojected\b/i);
  });

  it.each([false, true])("protects a clipped enrollment title when a later duplicate replaces its source (same visible head: %s)", (sameHead) => {
    const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const peer = eventItem(1, T0, "info", "Auto MDM Enroll: started", 72);
    if (peer.origin.kind !== "event") throw new Error("Expected an event");
    peer.origin.enrollmentId = guid;
    const original = eventItem(2, T0 + 6_000, "error", `${"x".repeat(64)}${guid.toUpperCase()}`, 76);
    const head = original.message.slice(0, 77);
    const later = eventItem(2, T0 + 9_000, "error", sameHead ? head.padEnd(original.message.length, "x") : "Later observation", 76);
    const loaded = [peer, original, later];
    const input = copyInput(chainFor("exactPair", loaded), loaded);
    expect(input.itemsById.get(rid(2))).toBe(later);
    expect(chainTitle(input.chain)).toBe(`76 · ${head}...`);
    const full = chainCopyText({ ...input, privacy: "full" });
    expect(full.split("\n")[0]).toBe(`Exact: 76 · ${head}...`);
    expect(full).toContain(later.message);
    expect(chainCopyText(input).split("\n")[0]).toBe("Exact: [redacted]");
  });

  it.each([true, false])("withholds the original enrollment title when a duplicate retains the conflict: %s", (retainsConflict) => {
    const first = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const second = "11111111-2222-3333-4444-555555555555";
    const original = eventItem(2, T0 + 6_000, "error", `${first} ${second}`, 76);
    const later = eventItem(2, T0 + 9_000, retainsConflict ? "info" : "error", "Later observation", 76);
    if (original.origin.kind !== "event" || later.origin.kind !== "event") throw new Error("Expected events");
    original.origin.identityConflicts = ["enrollmentId"];
    if (retainsConflict) later.origin.identityConflicts = ["enrollmentId"];
    const loaded = [requireFixture(items[0]), original, later];
    const chain = chainFor("exactPair", loaded);
    const input = copyInput(chain, loaded);
    expect(input.itemsById.get(rid(2))).toBe(later);
    const winner = chainSequence(chain, input.itemsById).entries.find((entry) => entry.highestSeverity);
    expect(winner?.id).toBe(rid(retainsConflict ? 1 : 2));
    const text = chainCopyText(input);
    expect(chainTitle(chain)).toContain(`${first} ${second}`);
    expect(text).toContain("Key: activityId x");
    expect(text).toContain("72 · System: activityId = x");
    expect(text).toContain("76 · System: activityId = x");
    expect(text.toLowerCase()).not.toContain(first);
    expect(text).not.toContain(second);
  });

  it("protects a peer when a duplicate replaces an enrollment conflict with a different valid ID", () => {
    const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const peer = eventItem(1, T0, "info", `Retry ${guid.toUpperCase()}`, 72);
    const original = eventItem(2, T0 + 6_000, "error", `EnrollmentId: ${guid}`, 76);
    const later = eventItem(2, T0 + 9_000, "error", "Later observation", 76);
    if (original.origin.kind !== "event" || later.origin.kind !== "event") throw new Error("Expected events");
    original.origin.enrollmentId = null;
    original.origin.identityConflicts = ["enrollmentId"];
    later.origin.enrollmentId = "11111111-2222-3333-4444-555555555555";
    const control = [peer, later];
    expect(chainCopyText(copyInput(chainFor("exactPair", control), control))).toContain(peer.message);
    const loaded = [peer, original, later];
    const input = copyInput(chainFor("exactPair", loaded), loaded);
    expect(input.itemsById.get(rid(2))).toBe(later);
    expect(chainTitle(input.chain)).toContain(guid);
    expect(chainCopyText(input).toLowerCase()).not.toContain(guid);
    expect(peer.message).toBe(`Retry ${guid.toUpperCase()}`);
  });

  it.each([
    { conflict: false, folded: false },
    { conflict: true, folded: false },
    { conflict: false, folded: true },
    { conflict: true, folded: true },
  ])("masks a peer fallback enrollment prefix (conflict: $conflict, folded: $folded)", ({ conflict, folded }) => {
    const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const padding = folded ? `${"x".repeat(58)}😀 \t  x` : "x".repeat(64);
    expect(Array.from(padding)).toHaveLength(64);
    // Native fallback fields over 80 scalars retain 77 followed by three plain dots.
    const payload = Array.from(padding + guid.toUpperCase()).slice(0, 77).join("");
    const diagnostic = "ErrorCode: 0x80070005; Status: Loading data...";
    const message = `Payload: ${payload}...; ${diagnostic}${folded ? "; Retry: pending" : ""}`;
    expect(message.length > 140).toBe(folded);
    const peer = eventItem(1, T0, "info", message, 72);
    const source = eventItem(2, T0 + 6_000, "error", "Auto MDM Enroll: Failed", 76);
    if (source.origin.kind !== "event") throw new Error("Expected an event");
    source.origin.enrollmentId = conflict ? null : guid;
    if (conflict) source.origin.identityConflicts = ["enrollmentId"];
    const pair = [peer, source];
    const text = chainCopyText(copyInput(chainFor("exactPair", pair), pair));
    const row = requireFixture(text.split("\n").find((line) => line.startsWith("  1. ")));
    expect(peer.message).toBe(message);
    expect(payload).toBe(`${padding}AAAAAAAA-BBBB`);
    expect(text).not.toMatch(/aaaaaaaa|bbbb/i);
    const displayedPadding = folded ? padding.replace(/\s+/g, " ") : padding;
    expect(row).toContain(`Payload: ${displayedPadding}[redacted]`);
    expect(row).toContain(`; ${diagnostic}`);
    if (folded) {
      expect(row).toMatch(/…$/);
      expect(row).not.toContain("pending");
    }
    expect(text).toContain("Key: activityId x");
  });

  it.each(["message", "channel"])("protects a peer enrollment fragment in a natively compacted %s", (field) => {
    const guid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
    const peer = eventItem(1, T0, "info", "status 0x80192ee7", 72);
    const conflicted = eventItem(2, T0 + 6_000, "error", `EnrollmentId: ${guid}`, 76);
    if (peer.origin.kind !== "event" || conflicted.origin.kind !== "event") throw new Error("Expected events");
    conflicted.origin.enrollmentId = null;
    conflicted.origin.identityConflicts = ["enrollmentId"];
    // Native timeline.rs compacts messages and channel identities with different suffixes.
    if (field === "message") {
      const original = `${peer.message.padEnd(8139)}${guid}. continued with diagnostics`;
      peer.message = `${original.slice(0, 8152)}...[8203 bytes; digest=6754ed212b5bff3b]`;
    } else {
      const channel = `${"Channel/".padEnd(212, "x")}${guid}/Operational`;
      const stableId = rid(1).replace("channel6:System", `channel${channel.length}:${channel}`);
      peer.origin.channel = `${channel.slice(0, 225)}…[truncated:efaaaeae8618dc9f]`;
      peer.origin.stableId = `${stableId.slice(0, 185)}...[313 bytes; digest=ebb58f8c7e1c18e4]`;
    }
    const preview = field === "message" ? peer.message : peer.origin.channel;
    expect(new TextEncoder().encode(preview)).toHaveLength(field === "message" ? 8192 : 256);
    expect(preview).toContain(guid.slice(0, 13));
    const fromId = peer.origin.stableId;
    const edge = requireFixture(fixtureEdges("exactPair")[0]);
    const timelineEdges = [{
      ...edge, fromId,
      id: edge.id.replace(`${rid(1).length}:${rid(1)}`, `${fromId.length}:${fromId}`),
      evidence: edge.evidence.map((row) => row.originId === rid(1) ? { ...row, originId: fromId } : row),
    }];
    const pair = [peer, conflicted];
    const model = buildCorrelationChains({ items: pair, timelineEdges, totalTimelineEdges: 1, findings: [] });
    const chain = requireFixture(model.chains[0]);
    expect(chain.memberIds).toContain(fromId);
    expect(chainCopyText(copyInput(chain, pair))).not.toMatch(/aaaaaaaa|bbbb-cccc/i);
    expect(field === "message" ? peer.message : peer.origin.channel).toBe(preview);
  });

  it("copies the loaded span when a duplicate origin moves past the last member", () => {
    const loaded = [...items, { ...requireFixture(items[0]), timestampMs: T0 + 9_000 }];
    const text = chainCopyText(copyInput(chainFor("exactPair", loaded), loaded));
    expect(text.split("\n").filter((line) => line.startsWith("Span:"))).toEqual([
      "Span: 2026-10-06 10:20:06.000 to 2026-10-06 10:20:09.000",
    ]);
  });

  function movedMemberInput() {
    const first = requireFixture(items[0]);
    const loaded = [
      first,
      { ...requireFixture(items[1]), timestampMs: T0 },
      eventItem(3, T0 + 6_000),
      { ...first, timestampMs: T0 + 3_000 },
    ];
    // The chain keeps the earliest duplicate. The supplied lookup has the later one.
    return copyInput(chainFor("group3", loaded), loaded);
  }

  it("keeps plot markers aligned with the sequence when a duplicate origin moves a member", () => {
    const { chain, itemsById, gaps } = movedMemberInput();
    const { entries } = chainSequence(chain, itemsById);
    const plot = buildChainPlot({ chain, itemsById, gaps, edgeInputComplete: true, narrowed: false });
    expect(plot.members.map(({ id, sequenceIndex }) => [id, sequenceIndex])).toEqual(
      entries.map(({ id, index }) => [id, index]),
    );
  });

  it("orders the copied sequence by the loaded timestamps when a duplicate origin moves a member", () => {
    const text = chainCopyText(movedMemberInput());
    const rows = text.split("\n").filter((line) => /^  \d+\./.test(line));
    expect(rows).toHaveLength(3);
    expect(rows[0]).toContain("1. 2026-10-06 10:20:00.000  Error  76 · System");
    expect(rows[1]).toContain("2. +3 s  Information  72 · System");
    expect(rows[2]).toContain("3. +6 s  Information  103 · System");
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
    "SCOPE_NOT_KNOWN_NOTICE",
    "STRENGTH_LABELS",
    "chainCopyText",
    "coverageGapNotice",
    "edgeErrorNotice",
    "edgeInputNotice",
    "keyKindLabel",
    "plotOmissionNotice",
    "renderCapNotice",
    "scanNotice",
    "scopeDisclosure",
    "unresolvedNotice",
    "whyHeading",
    "whyStatement",
    // evtx-correlation-view-model.ts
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
    "laneKeyOf",
    "levelOfSeverity",
    "memberLinkSummary",
    "partitionUnplaced",
    "placeInWindow",
    "reconcileSelection",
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

  function everyString(chain: CorrelationChain, read: TimelineItem[], evidence: UnplacedEvidence): string[] {
    const itemsById = mapOf(read);
    const narrowed = scopeDisclosure({ visibleCount: 2, loadedCount: 10, textLogCount: 3 });
    const incomplete = { edgeInputComplete: false, unloadedEdgeCount: 9 };
    const view = { edgeInputComplete: true, narrowed: false, gaps: classifyCoverageGaps([], 0) };
    const plot = buildChainPlot({ chain, itemsById, ...view });
    // An explicit window that leaves every member outside it, so the pinned labels are built.
    const pinned = buildChainPlot({ chain, itemsById, ...view, window: { startMs: T0 + 1, endMs: T0 + 2 } });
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
      entriesText(chain.memberCount),
      whyHeading(chain.strength),
      whyStatement(chain),
      STRENGTH_LABELS[chain.strength],
      edgeInputNotice(incomplete) ?? "",
      edgeInputNotice({ edgeInputComplete: false, unloadedEdgeCount: 0 }) ?? "",
      renderCapNotice({ shown: 100, totalCount: 120, omittedCount: 20 }) ?? "",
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
      ...tickLabels(plot.ticks, "utc", { nowMs: T0 }),
      ...tickLabels(pinned.ticks, "local", { nowMs: T0 }),
      spanText(chain.startMs, chain.endMs, "utc") ?? "",
      spanText(null, null, "utc") ?? "",
      spanText(null, null, "local") ?? "",
      ...[0, 1, 850, 3_300, 60_000, 125_000, 3_840_000, 97_200_000, -5_000].map((ms) => formatDelta(ms)),
      middleTruncate("{3b7e9c1a-5d24-4f8e-a0c6-1e2b3d4f5a6b}"),
      ...chainSequence(chain, itemsById).entries.flatMap((entry) => [entry.entry, entry.laneLabel]),
    ];
  }

  it("builds pinned labels for the audit, so shortEntryId and the pin text are really run", () => {
    const view = { edgeInputComplete: true, narrowed: false, gaps: classifyCoverageGaps([], 0) };
    const chain = chainFor("exactPair", items);
    const pinned = buildChainPlot({
      chain,
      itemsById: mapOf(items),
      ...view,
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
    const called = everyString.toString();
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
    expect(text).toContain("Entries without a timeline position: 1\n");
    expect(text).not.toContain(rid(2));
    expect(text).toContain("Entry without a timeline position: activityId = x");
  });

  it("splits a chain's itemless entries into the proven and the unknown when only some are proven", () => {
    const logId = (line: number) => timelineOriginId({
      kind: "log", file: "C:\\Logs\\AppEnforce.log", component: null, line,
      source: "writer.cpp", machine: null, bundle: null, recordId: line,
    });
    const edges = [rid(5), rid(6), logId(9), logId(10)].map((to, i) => ({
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
        unplaced: { ...PROVEN, unplacedIds: new Set([rid(5), logId(9)]) },
      }),
    );
    expect(text).toContain("Entries: 5 (0 placed, 2 not placed, 3 with no loaded position)");
    expect(text).toContain("Entries without a timeline position: 2\n");
    expect(text).toContain("Entries with no loaded timeline position: 3\n");
    expect(text).not.toMatch(/source4:Live|DESKTOP-01|record\d+|writer\.cpp|AppEnforce\.log/);
  });
});
