/**
 * Drift guard: every coverage-gap source this text scan finds in the engine is classified here
 * (L1). The limits of the scan are listed below.
 *
 * `classifyCoverageGaps` files any source it does not know as a candidate ORIGIN ID. That is safe
 * for the links index (an unfound origin clears completeness) but not for the chain plot, which
 * has no origin lookup: a session-level source mistaken for an origin never withdraws "Not
 * linked". So a fixed source the engine adds, in a place the scan reads, must be classified as
 * global or display before this file passes, not discovered later.
 *
 * The engine's Rust sources are read as text (`?raw`, like evtx-correlation-store.test.ts does for
 * a TypeScript module) and scanned for the three ways a gap gets its `source`: a `*_SOURCE: &str`
 * constant, a string literal, or an expression naming an origin id. Two paths are scanned:
 * - every `TimelineCoverageGap { source ... }` construction in the three files;
 * - tuple inserts into `fanout_gaps` and `gap_set`, including the record reuse helper.
 *   The two extend paths and the final pair conversion are pinned separately.
 * Only the code above each file's `#[cfg(test)] mod` is read, so test fixtures never count.
 *
 * What the scan does not prove, as text-scan limits:
 * - the per-origin expressions below are pinned by name, not followed; their file:line pins say
 *   where the engine computes the origin id;
 * - a construction written reason-first (`{ reason, source }`) is not matched;
 * - production code placed after a file's first `#[cfg(test)] mod` is cut;
 * - a gap built in a file other than the three above is not scanned (a grep of src-tauri and
 *   crates finds none today);
 * - a `*_SOURCE` constant declared `&'static str` is not extracted. One used by a construction or
 *   a tuple fails the lookup; one used some other way is not seen;
 * - the gap sets are followed by name. What the last test checks is that every `insert` into them
 *   is one of the scanned `insert((` tuples (a tuple built first and inserted whole fails), that
 *   the two extends match their pinned forms, and that one cloned pair conversion emits gaps.
 *   This scan cannot follow arbitrary aliases or a new set built from an iterator.
 */
import { describe, expect, it } from "vitest";
import analysisSessionRaw from "../../../src-tauri/src/event_log/analysis_session.rs?raw";
import timelineRaw from "../../../src-tauri/src/event_log/timeline.rs?raw";
import reducerRaw from "../../../crates/cmtraceopen-parser/src/unified_timeline/mod.rs?raw";
import {
  DISPLAY_GAP_SOURCES,
  GLOBAL_CORRELATION_GAP_SOURCES,
  classifyCoverageGaps,
} from "./evtx-correlation-gaps";
import { normalizeLineEndings } from "./rust-source-test-helpers";

// A checkout with CRLF line endings reads the same as one with LF: the scans below search for "\n".
const analysisSessionSource = normalizeLineEndings(analysisSessionRaw);
const timelineSource = normalizeLineEndings(timelineRaw);
const reducerSource = normalizeLineEndings(reducerRaw);

const ENGINE_FILES = {
  "src-tauri/src/event_log/analysis_session.rs": analysisSessionSource,
  "src-tauri/src/event_log/timeline.rs": timelineSource,
  "crates/cmtraceopen-parser/src/unified_timeline/mod.rs": reducerSource,
} as const;

/**
 * `*_SOURCE` constants that name a DIAGNOSIS source, not a timeline one. They label findings
 * built by `finding_for_coverage` and travel in `DiagnosisSummary.coverage_gaps`, a different
 * list from `UnifiedTimeline.coverage_gaps` (analysis_session.rs:703, :713, :806, :1127, :1244).
 * Each is checked below never to be the source of a `TimelineCoverageGap`.
 */
const DIAGNOSIS_ONLY_CONSTANTS = [
  "DIAGNOSIS_INPUT_PROJECTION_SOURCE",
  "DIAGNOSIS_RESPONSE_PROJECTION_SOURCE",
  "TEXT_DIAGNOSIS_PROJECTION_SOURCE",
];

/** Origin, surviving copy, omitted or skipped endpoint, and the opposite endpoint. */
const PER_ORIGIN_EXPRESSIONS = [
  "stable_id.clone()", "origin_id", "origin_id(best)", "left.clone()",
  "source.to_owned()", "source.to_string()", "other.clone()",
  // Mixed stream checked at the writes and pinned to one conversion below.
  "source.clone()",
];
const PER_ORIGIN_TUPLE_SOURCES = ["id.clone()", "id", "observation.origin_id.clone()"];
const PINNED_EXTEND = /gap_set\s*\.extend\(\s*observation\s*\.coverage_gaps\s*\.iter\(\)\s*\.cloned\(\)\s*\.map\(\|gap\|\s*\(gap\.source,\s*gap\.reason\)\)\s*,?\s*\)/g;
const OMITTED_EXTEND = /gap_set\s*\.extend\(\s*origins_with_omitted_peers\s*\.into_iter\(\)\s*\.map\(\|\(id,\s*reason\)\|\s*\(id\.to_string\(\),\s*reason\.reason\(\)\.to_owned\(\)\)\)\s*,?\s*\)/g;
const REUSE_HELPER = /fn\s+event_record_reuse_gap\(\)\s*->\s*TimelineCoverageGap\s*\{\s*TimelineCoverageGap\s*\{\s*source:\s*([^,}]+),/;
const REUSE_INSERT = /let\s+gap\s*=\s*event_record_reuse_gap\(\);\s*gap_set\.insert\(\(gap\.source,\s*gap\.reason\)\);/g;
const GAP_SET_METHODS = ["insert", "extend", "len", "iter"];

/** The code above the first `#[cfg(test)] mod`: test fixtures are not engine behaviour. */
function productionCode(text: string): string {
  const testModule = text.search(/^#\[cfg\(test\)\]\s*\nmod\s/m);
  return testModule === -1 ? text : text.slice(0, testModule);
}

interface SourceConstant {
  file: string;
  name: string;
  value: string;
}

function sourceConstants(): SourceConstant[] {
  const found: SourceConstant[] = [];
  for (const [file, text] of Object.entries(ENGINE_FILES)) {
    const pattern = /\bconst\s+([A-Z][A-Z0-9_]*_SOURCE)\s*:\s*&str\s*=\s*"([^"]*)"\s*;/g;
    for (const match of productionCode(text).matchAll(pattern)) {
      found.push({ file, name: match[1] ?? "", value: match[2] ?? "" });
    }
  }
  return found;
}

interface GapConstruction {
  file: string;
  expression: string;
}

/** The `source:` expression of every `TimelineCoverageGap { ... }` the engine builds. */
function gapConstructions(): GapConstruction[] {
  const found: GapConstruction[] = [];
  for (const [file, text] of Object.entries(ENGINE_FILES)) {
    const pattern = /TimelineCoverageGap\s*\{\s*source\s*(?::\s*([^,}]+?))?\s*[,}]/g;
    for (const match of productionCode(text).matchAll(pattern)) {
      found.push({ file, expression: (match[1] ?? "source").trim() });
    }
  }
  return found;
}

interface TupleInsert {
  file: string;
  expression: string;
}

const REDUCER_FILE = "crates/cmtraceopen-parser/src/unified_timeline/mod.rs";
const GAP_SET_CALL = /\b(?:fanout_gaps|gap_set)\s*\.(\w+)\(/g;

/** The first element of every `.insert((source, reason))` into the reducer's two gap sets. */
function tupleInserts(): TupleInsert[] {
  const pattern = /\b(?:fanout_gaps|gap_set)\s*\.insert\(\s*\(\s*([^,]+?)\s*,/g;
  const code = productionCode(reducerSource);
  const reuseSource = REUSE_HELPER.exec(code)?.[1]?.trim();
  const resolved = reuseSource === undefined ? code : code.replace(REUSE_INSERT, () => `gap_set.insert((${reuseSource}, gap.reason));`);
  return [...resolved.matchAll(pattern)].map((match) => ({
    file: REDUCER_FILE,
    expression: (match[1] ?? "").trim(),
  }));
}

const NAMED = /^([A-Z][A-Z0-9_]*)(?:\.to_string\(\)|\.into\(\))$/;
const LITERAL = /^"([^"]*)"(?:\.to_string\(\)|\.into\(\))$/;

function classify(source: string) {
  return classifyCoverageGaps([{ source, reason: "engine reason" }], 1);
}

describe("the engine's coverage-gap sources (drift guard)", () => {
  const constants = sourceConstants();
  const constructions = gapConstructions();
  const tuples = tupleInserts();
  /** Every place the engine gives a gap its source: a construction, or a tuple into a gap set. */
  const written = [
    ...constructions.map(({ file, expression }) => ({ file, expression, path: "construction" as const })),
    ...tuples.map(({ file, expression }) => ({ file, expression, path: "insert" as const })),
  ];
  const PINNED_ORIGIN_EXPRESSIONS = {
    construction: PER_ORIGIN_EXPRESSIONS,
    insert: PER_ORIGIN_TUPLE_SOURCES,
  };

  it("finds the engine's source constants and gap constructions, so the scan is not vacuous", () => {
    expect(constants.map((entry) => entry.name).sort()).toEqual([
      "CORRELATION_GAP_TRUNCATION_SOURCE",
      "DIAGNOSIS_INPUT_PROJECTION_SOURCE",
      "DIAGNOSIS_RESPONSE_PROJECTION_SOURCE",
      "TEXT_DIAGNOSIS_PROJECTION_SOURCE",
      "TIMELINE_CORRELATION_PROJECTION_SOURCE",
      "TIMELINE_ITEM_PROJECTION_SOURCE",
      "TIMELINE_MESSAGE_PROJECTION_SOURCE",
      "TIMELINE_TRANSPORT_PROJECTION_SOURCE",
    ]);
    expect(constructions.length).toBeGreaterThanOrEqual(18);
    expect(constructions.map((entry) => entry.file)).toEqual(
      expect.arrayContaining(Object.keys(ENGINE_FILES)),
    );
    // Four member, two truncation, one record reuse and two observation inserts.
    expect(tuples.length).toBeGreaterThanOrEqual(9);
    expect([...productionCode(reducerSource).matchAll(REUSE_INSERT)]).toHaveLength(1);
    expect(tuples.map((entry) => entry.expression)).toEqual(
      expect.arrayContaining(["id.clone()", "CORRELATION_GAP_TRUNCATION_SOURCE.to_string()", "observation.origin_id.clone()"]),
    );
  });

  it("classifies every fixed source a timeline gap can carry as global or display, never as an origin", () => {
    const fixedSources: string[] = [];
    for (const { file, expression, path } of written) {
      const named = NAMED.exec(expression);
      const literal = LITERAL.exec(expression);
      if (named !== null) {
        const constant = constants.find((entry) => entry.name === named[1]);
        expect(constant, `${file}: ${expression} names no *_SOURCE constant`).toBeDefined();
        fixedSources.push(constant?.value ?? "");
      } else if (literal !== null) {
        fixedSources.push(literal[1] ?? "");
      } else {
        expect(
          PINNED_ORIGIN_EXPRESSIONS[path],
          `${file}: a gap source of "${expression}" (${path}) is not classified. Pin it if it is an origin id, or give it a *_SOURCE constant and classify that.`,
        ).toContain(expression);
      }
    }
    for (const source of fixedSources) {
      const classified = classify(source);
      expect(
        classified.originIds.size,
        `"${source}" is a fixed engine source but is read as an origin id; classify it in evtx-correlation-gaps.ts`,
      ).toBe(0);
      expect(
        classified.global || DISPLAY_GAP_SOURCES.has(source),
        `"${source}" is neither global nor display`,
      ).toBe(true);
    }
    expect([...new Set(fixedSources)].sort()).toEqual([
      "correlation",
      "event-record-identity",
      "timeline-correlation-projection",
      "timeline-item-projection",
      "timeline-message-projection",
      "timeline-record-id-collision",
      "timeline-transport-projection",
    ]);
  });

  it("lists exactly the fixed sources the engine writes, with nothing stale", () => {
    const fixed = new Set<string>();
    for (const { expression } of written) {
      const named = NAMED.exec(expression);
      const literal = LITERAL.exec(expression);
      if (named !== null) fixed.add(constants.find((entry) => entry.name === named[1])?.value ?? "");
      if (literal !== null) fixed.add(literal[1] ?? "");
    }
    for (const source of [...GLOBAL_CORRELATION_GAP_SOURCES, ...DISPLAY_GAP_SOURCES]) {
      expect(fixed.has(source), `"${source}" is classified but no engine gap writes it`).toBe(true);
    }
  });

  it("keeps the diagnosis constants out of the timeline's gap list", () => {
    const diagnosis = constants.filter((entry) => DIAGNOSIS_ONLY_CONSTANTS.includes(entry.name));
    expect(diagnosis.map((entry) => entry.name).sort()).toEqual([...DIAGNOSIS_ONLY_CONSTANTS].sort());
    for (const { expression } of written) {
      const named = NAMED.exec(expression)?.[1];
      expect(
        DIAGNOSIS_ONLY_CONSTANTS,
        `${named ?? expression} is a diagnosis source but a timeline gap now uses it`,
      ).not.toContain(named);
    }
    // Every constant is either a timeline gap source (classified above) or listed as diagnosis-only.
    const timelineConstants = written
      .map((entry) => NAMED.exec(entry.expression)?.[1])
      .filter((name): name is string => name !== undefined);
    for (const { name } of constants) {
      expect(
        timelineConstants.includes(name) || DIAGNOSIS_ONLY_CONSTANTS.includes(name),
        `${name} is a *_SOURCE constant that is neither a timeline gap source nor listed as diagnosis-only`,
      ).toBe(true);
    }
  });

  it("classifies the first element of every tuple the reducer inserts into its gap sets (M1)", () => {
    // The tuple path is how the reducer adds both per-origin gaps and the fixed truncation source,
    // so a source added here is not a `TimelineCoverageGap {` construction and no constant need
    // change. Each first element must be a classified constant or a pinned origin variable.
    const fixed: string[] = [];
    for (const { expression } of tuples) {
      const named = NAMED.exec(expression);
      const literal = LITERAL.exec(expression);
      if (named !== null) {
        const constant = constants.find((entry) => entry.name === named[1]);
        expect(constant, `a tuple insert's source ${expression} names no *_SOURCE constant`).toBeDefined();
        fixed.push(constant?.value ?? "");
      } else if (literal !== null) {
        fixed.push(literal[1] ?? "");
      } else {
        expect(
          PER_ORIGIN_TUPLE_SOURCES,
          `a tuple insert's source "${expression}" is not classified. Pin it in PER_ORIGIN_TUPLE_SOURCES if it is an origin id, or give it a *_SOURCE constant and classify that.`,
        ).toContain(expression);
      }
    }
    for (const source of fixed) {
      const classified = classify(source);
      expect(
        classified.originIds.size,
        `"${source}" is a fixed source in a tuple insert but is read as an origin id; classify it in evtx-correlation-gaps.ts`,
      ).toBe(0);
      expect(classified.global || DISPLAY_GAP_SOURCES.has(source), `"${source}" is neither global nor display`).toBe(true);
    }
    expect([...new Set(fixed)].sort()).toEqual(["correlation", "timeline-record-id-collision"]);
  });

  it("feeds the reducer's gap sets only by tuple insert and the two pinned extends", () => {
    // Without this, a third way in (another extend, a merge) would add sources the scans above
    // never see.
    const code = productionCode(reducerSource);
    const methods = [...code.matchAll(GAP_SET_CALL)].map((match) => match[1] ?? "");
    expect(methods.filter((method) => !GAP_SET_METHODS.includes(method))).toEqual([]);
    const extended = methods.filter((method) => method === "extend").length;
    expect([...code.matchAll(PINNED_EXTEND)].length, "the observations' gaps no longer enter gap_set by the pinned extend").toBe(1);
    expect([...code.matchAll(OMITTED_EXTEND)]).toHaveLength(1);
    expect(extended, "gap_set or fanout_gaps is extended some other way").toBe(2);
    // Every insert is a tuple whose first element was classified above: one built first and
    // inserted whole (`insert(pair)`) is a source nothing has classified.
    expect(
      methods.filter((method) => method === "insert").length,
      "an insert into a gap set is not a scanned `insert((source, reason))` tuple",
    ).toBe(tuples.length);
    const pairOutput = /\.map\(\|\(source,\s*reason\)\|\s*TimelineCoverageGap\s*\{\s*source:\s*source\.clone\(\),\s*reason:\s*reason\.clone\(\),?\s*\}\)/g;
    expect([...code.matchAll(pairOutput)]).toHaveLength(1);
    expect(constructions.filter((entry) => entry.expression === "source.clone()")).toHaveLength(1);
  });

  it("pins the global and display sets against the engine's constants and literals", () => {
    const byName = new Map(constants.map((entry) => [entry.name, entry.value]));
    expect([...GLOBAL_CORRELATION_GAP_SOURCES].sort()).toEqual(
      [
        byName.get("CORRELATION_GAP_TRUNCATION_SOURCE"),
        byName.get("TIMELINE_CORRELATION_PROJECTION_SOURCE"),
        byName.get("TIMELINE_TRANSPORT_PROJECTION_SOURCE"),
        // Literals in analysis_session.rs and unified_timeline/mod.rs.
        "event-record-identity",
        "timeline-record-id-collision",
      ].sort(),
    );
    expect([...DISPLAY_GAP_SOURCES].sort()).toEqual(
      [
        byName.get("TIMELINE_ITEM_PROJECTION_SOURCE"),
        byName.get("TIMELINE_MESSAGE_PROJECTION_SOURCE"),
      ].sort(),
    );
  });
});
