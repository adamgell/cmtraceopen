/**
 * The lane plot draws what `buildChainPlot` decided, and nothing it did not: a connector only for
 * a backed exact or candidate edge, styled by ITS strength; a "Not linked" marker with no
 * connector; a pinned entry with a faded fill and a full-strength ring and label. Real engine
 * output (`__fixtures__/correlation-edges.json`) drives the shapes; synthetic edges cover the
 * mixed chain the engine cannot yet produce.
 */
import { requireFixture } from "../../test-utils/require-fixture";
import { act, cleanup, fireEvent, isInaccessible, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import { tokens } from "@fluentui/react-components";
import fixtureDocument from "./__fixtures__/correlation-edges.json";
import { contrastRatio } from "../../lib/color-contrast";
import { getAllThemes } from "../../lib/themes";
import { useUiStore } from "../../stores/ui-store";
import { CONNECTOR_STYLES } from "./EvtxCorrelationLegendParts";
import {
  CORRELATION_LANE_LABEL_PX,
  CORRELATION_MARKER_HIT_PX,
  CORRELATION_MARKER_PX,
  CorrelationLegend,
  EvtxCorrelationLanes,
  PINNED_FILL_OPACITY,
  correlationSizes,
} from "./EvtxCorrelationLanes";
import { buildCorrelationChains, type CorrelationChain } from "./evtx-correlation-chains";
import { classifyCoverageGaps } from "./evtx-correlation-gaps";
import { pickRailTextColors } from "./evtx-rail-text";
import { buildChainPlot, type ChainPlot, type PlotMarker } from "./evtx-correlation-view-model";
import { formatClock } from "./evtx-time";
import { buildEvtxVisualTokens, resolveToken } from "./evtx-visual-tokens";
import lanesSource from "./EvtxCorrelationLanes.tsx?raw";
import {
  assertUnifiedTimelineShape,
  timelineOriginId,
  type TimelineCorrelationEdge,
  type TimelineItem,
  type TimelineSeverity,
} from "./unified-timeline";

const rid = (n: number) => `source4:Live|machine10:DESKTOP-01|channel6:System|record${n}`;
const T0 = Date.UTC(2026, 9, 6, 10, 20, 0);

function pinAxisClock(now = T0) {
  vi.useFakeTimers({ toFake: ["Date"] });
  onTestFinished(() => { vi.useRealTimers(); });
  vi.setSystemTime(now);
}

const VIEW = { edgeInputComplete: true, narrowed: false, gaps: classifyCoverageGaps([], 0) };
const SIZES = correlationSizes(14);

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
  channel = "System",
): TimelineItem {
  return {
    timestampMs,
    severity,
    message: `message ${n}`,
    origin: {
      kind: "event",
      stableId: rid(n),
      source: "Live",
      machine: "DESKTOP-01",
      bundle: null,
      channel,
      provider: "P",
      processId: null,
      eventId: 100 + n,
      recordId: n,
    },
  };
}

function logItem(file: string, line: number, timestampMs: number): TimelineItem {
  return {
    timestampMs,
    severity: "info",
    message: `log line ${line}`,
    origin: {
      kind: "log",
      file,
      component: null,
      line,
      source: "writer.cpp",
      machine: null,
      bundle: null,
      recordId: line,
    },
  };
}

const mapOf = (items: TimelineItem[]) =>
  new Map(items.map((item) => [timelineOriginId(item.origin), item]));

function synthetic(
  id: string,
  fromId: string,
  toId: string,
  strength: TimelineCorrelationEdge["strength"] = "exact",
): TimelineCorrelationEdge {
  return {
    id,
    fromId,
    toId,
    key: { kind: "activityId", value: `key-${id}` },
    strength,
    confidence: "high",
    candidateIds: [],
    evidence: [
      { originId: fromId, field: "activityId", value: `key-${id}` },
      { originId: toId, field: "activityId", value: `key-${id}` },
    ],
    coverage: { state: "covered" },
  };
}

function chainOf(edges: TimelineCorrelationEdge[], items: TimelineItem[]): CorrelationChain {
  const model = buildCorrelationChains({
    items,
    timelineEdges: edges,
    totalTimelineEdges: edges.length,
    findings: [],
  });
  const chain = model.chains[0];
  if (chain === undefined) throw new Error("no chain");
  return chain;
}

const markerName = (marker: PlotMarker) =>
  `${marker.entry}, ${marker.level}${marker.linkLabel === null ? "" : `, ${marker.linkLabel}`}`;

function draw(plot: ChainPlot, extra: Partial<Parameters<typeof EvtxCorrelationLanes>[0]> = {}) {
  return render(
    <EvtxCorrelationLanes
      plot={plot}
      timeZoneMode="utc"
      sizes={SIZES}
      label="Lane plot for test chain"
      markerName={markerName}
      {...extra}
    />,
  );
}

const pair = () => [eventItem(1, T0), eventItem(2, T0 + 6_000)];
const exactPlot = (extra: { nearby?: TimelineItem[]; window?: { startMs: number; endMs: number } } = {}) =>
  buildChainPlot({
    chain: chainOf(fixtureEdges("exactPair"), pair()),
    itemsById: mapOf(pair()),
    ...VIEW,
    ...extra,
  });

beforeEach(() => {
  useUiStore.setState({ themeId: "light" });
});
afterEach(cleanup);

describe("the lanes and markers", () => {
  it.each([false, true])("keeps the plot scroll cap only in the main view (compact: %s)", compact => {
    draw(exactPlot(), { compact });
    const style = getComputedStyle(screen.getByRole("figure", { name: "Lane plot for test chain" }));
    if (compact) {
      expect.soft(["", "none"]).toContain(style.maxHeight);
      expect(["", "visible"]).toContain(style.overflowY);
      expect(["", "visible", "clip"]).toContain(style.overflowX);
    } else {
      expect(style.maxHeight).toBe("240px");
      expect(style.overflowY).toBe("auto");
    }
  });

  it("names the figure and draws one lane per source with a marker per drawn entry", () => {
    const logs = [logItem("C:\\Logs\\AppEnforce.log", 3, T0 + 1_000)];
    const items = [...pair(), ...logs, eventItem(4, T0 + 2_000, "info", "Application")];
    const plot = buildChainPlot({
      chain: chainOf(fixtureEdges("exactPair"), pair()),
      itemsById: mapOf(items),
      ...VIEW,
      nearby: [...logs, requireFixture(items[3])],
    });
    draw(plot);
    expect(screen.getByRole("figure", { name: "Lane plot for test chain" })).toBeInTheDocument();
    expect(Array.from(document.querySelectorAll("[data-lane-label]")).map((n) => n.textContent)).toEqual([
      "Application",
      "System",
      "AppEnforce.log",
    ]);
    expect(Array.from(document.querySelectorAll("[data-marker]")).map((n) => n.getAttribute("data-marker"))).toHaveLength(4);
    expect(document.querySelectorAll('[data-kind="event"]')).toHaveLength(3);
    expect(document.querySelectorAll('[data-kind="log"]')).toHaveLength(1);
  });

  it("says plainly that nothing can be plotted when no entry has a loaded position", () => {
    const plot = buildChainPlot({
      chain: chainOf(fixtureEdges("exactPair"), []),
      itemsById: new Map(),
      ...VIEW,
    });
    draw(plot);
    expect(screen.getByRole("figure")).toHaveTextContent(
      "No entry of this chain has a loaded timeline position, so there is nothing to plot.",
    );
    expect(document.querySelectorAll("[data-marker]")).toHaveLength(0);
    expect(screen.getByRole("figure").textContent).not.toMatch(/not placed|no timestamp/i);
  });

  it("gives every marker its accessible name and a 24 px box around a 14 px glyph", () => {
    draw(exactPlot());
    const first = screen.getByRole("button", { name: "101 · System, Information" });
    expect(first).toBeInTheDocument();
    expect(CORRELATION_MARKER_PX).toBe(14);
    expect(first.className).toBeTruthy();
    expect(CORRELATION_MARKER_HIT_PX).toBeGreaterThanOrEqual(24);
    const glyph = first.firstElementChild as HTMLElement;
    expect(glyph.style.width).toBe("14px");
    expect(glyph.style.height).toBe("14px");
  });

  it.each([0, 400])("separates targets %i ms apart on a 400 px track without shifting time", (delta) => {
    // The 10 s window puts the centres either together or 16 px apart.
    const items = [eventItem(1, T0), eventItem(2, T0 + delta)];
    const chain = chainOf(fixtureEdges("exactPair"), items);
    const plot = buildChainPlot({ chain, itemsById: mapOf(items), ...VIEW });
    const measured = vi.spyOn(Element.prototype, "clientWidth", "get").mockReturnValue(400);
    try {
      draw(plot);
    } finally {
      measured.mockRestore();
    }

    expect(document.querySelectorAll("[data-lane-label]")).toHaveLength(1);
    const line = requireFixture(document.querySelector("line[data-connector]"));
    const edge = requireFixture(plot.connectors[0]);
    const tops = [edge.left, edge.right].map((id, index) => {
      const button = requireFixture(document.querySelector<HTMLElement>(`button[data-marker="${id}"]`));
      const marker = requireFixture(plot.members.find((entry) => entry.id === id));
      const x = delta === 0 ? "50%" : id === rid(1) ? "48%" : "52%";
      expect(button.style.left).toBe(`calc(${x} - 12px)`);
      const top = parseFloat(button.style.top);
      expect(line.getAttribute(`x${index + 1}`)).toBe(x);
      expect(line.getAttribute(`y${index + 1}`)).toBe(String(top + 12));
      const label = screen.getByText(marker.entry, { selector: "[data-marker-label]" });
      expect(parseFloat(label.style.width)).toBeGreaterThan(0);
      expect(parseFloat(label.style.top)).toBe(top + 24);
      const gutter = x === "52%" ? label.style.paddingInlineEnd : label.style.paddingInlineStart;
      expect(["8px", "12px"]).toContain(gutter);
      expect(label.style.boxSizing).toBe("border-box");
      return top;
    });
    expect(Math.abs(requireFixture(tops[1]) - requireFixture(tops[0]))).toBeGreaterThanOrEqual(24 + SIZES.label + 2);
  });

  it("draws an event as a circle and a log line as a 3 px rounded square", () => {
    const items = [eventItem(1, T0), logItem("C:\\Logs\\A.log", 1, T0 + 1_000)];
    const plot = buildChainPlot({
      chain: chainOf(fixtureEdges("exactPair"), pair()),
      itemsById: mapOf([...pair(), requireFixture(items[1])]),
      ...VIEW,
      nearby: [requireFixture(items[1])],
    });
    draw(plot);
    const glyph = (selector: string) =>
      (document.querySelector(selector) as HTMLElement).firstElementChild as HTMLElement;
    expect(glyph('[data-kind="event"]').style.borderRadius).toBe("50%");
    expect(glyph('[data-kind="log"]').style.borderRadius).toBe("3px");
  });

  it("sizes the text by spec 7.1 from the log list font size: literal numbers at the default 13 px, and at both ends", () => {
    // f - 2 for lane labels, max(10, f - 3) for captions, max(9, f - 4) for axis ticks.
    expect(correlationSizes(13)).toEqual({ f: 13, lane: 11, label: 10, tick: 9 });
    expect(correlationSizes(11)).toEqual({ f: 11, lane: 9, label: 10, tick: 9 });
    expect(correlationSizes(20)).toEqual({ f: 20, lane: 18, label: 17, tick: 16 });
  });

  it("paints the lane label, marker label and axis tick at those sizes at the default 13 px", () => {
    draw(exactPlot({ window: { startMs: T0 + 2_000, endMs: T0 + 3_000 } }), { sizes: correlationSizes(13) });
    expect((document.querySelector("[data-lane-label]") as HTMLElement).style.fontSize).toBe("11px");
    expect((document.querySelector("[data-marker-label]") as HTMLElement).style.fontSize).toBe("10px");
    expect(((document.querySelector("[data-axis]") as HTMLElement).firstElementChild as HTMLElement).style.fontSize).toBe(
      "9px",
    );
  });

  it("follows the font size when it is raised, and labels the lane column at 184 px", () => {
    draw(exactPlot(), { sizes: correlationSizes(20) });
    expect((document.querySelector("[data-lane-label]") as HTMLElement).style.fontSize).toBe("18px");
    expect(((document.querySelector("[data-axis]") as HTMLElement).firstElementChild as HTMLElement).style.fontSize).toBe(
      "16px",
    );
    expect(CORRELATION_LANE_LABEL_PX).toBe(184);
  });

  it.each([
    [70, [0]],
    [180, [0, 4]],
    [300, [0, 2, 4]],
    [640, [0, 1, 2, 3, 4]],
  ] as const)("fits large clocks on a %i px lane axis without moving ticks", (width, indices) => {
    pinAxisClock();
    const measured = vi.spyOn(Element.prototype, "clientWidth", "get").mockReturnValue(width);
    try {
      const plot = exactPlot();
      draw(plot, { sizes: correlationSizes(20) });
      const clocks = Array.from(document.querySelectorAll("[data-axis] > span"), (node) => node.textContent);
      expect(clocks).toEqual(indices.map((index) => formatClock(requireFixture(plot.ticks[index]), "utc", true)));
    } finally {
      measured.mockRestore();
    }
  });

  it("draws five axis ticks in the chosen time zone", () => {
    pinAxisClock();
    const plot = exactPlot();
    draw(plot);
    const ticks = Array.from((document.querySelector("[data-axis]") as HTMLElement).children).map((n) => n.textContent);
    expect(ticks).toEqual(plot.ticks.map((tick) => formatClock(tick, "utc", true)));
    expect(ticks).toHaveLength(5);
  });
});

describe("connectors (acceptance 3 and 4)", () => {
  it("draws an exact connector 2.5 px solid with a non-scaling stroke in the exact color", () => {
    const visuals = buildEvtxVisualTokens(requireFixture(getAllThemes()[0]));
    draw(exactPlot());
    const lines = document.querySelectorAll<SVGLineElement>("line[data-connector]");
    expect(lines).toHaveLength(1);
    const line = requireFixture(lines[0]);
    expect(line.getAttribute("data-strength")).toBe("exact");
    expect(line.getAttribute("stroke-width")).toBe("2.5");
    expect(line.getAttribute("stroke-dasharray")).toBeNull();
    expect(line.style.vectorEffect).toBe("non-scaling-stroke");
    expect(line.style.stroke).toBe(visuals.strengths.exact.border);
    expect(line.closest("svg")?.getAttribute("aria-hidden")).toBe("true");
  });

  it("styles each connector by ITS edge, so a candidate chain with an exact edge draws both", () => {
    const items = [eventItem(1, T0), eventItem(2, T0 + 2_000), eventItem(3, T0 + 4_000)];
    const edges = [
      synthetic("e1", rid(1), rid(2), "exact"),
      synthetic("e2", rid(2), rid(3), "candidate"),
    ];
    const chain = chainOf(edges, items);
    expect(chain.strength).toBe("candidate");
    draw(buildChainPlot({ chain, itemsById: mapOf(items), ...VIEW }));
    const lines = Array.from(document.querySelectorAll<SVGLineElement>("line[data-connector]"));
    expect(lines.map((line) => line.getAttribute("data-strength")).sort()).toEqual(["candidate", "exact"]);
    const candidate = requireFixture(lines.find((line) => line.getAttribute("data-strength") === "candidate"));
    expect(candidate.getAttribute("stroke-width")).toBe("1.5");
    expect(candidate.getAttribute("stroke-dasharray")).toBe("5 4");
    const exact = requireFixture(lines.find((line) => line.getAttribute("data-strength") === "exact"));
    expect(exact.getAttribute("stroke-width")).toBe("2.5");
    expect(exact.getAttribute("stroke-dasharray")).toBeNull();
    expect(exact.style.stroke).not.toBe(candidate.style.stroke);
    expect(CONNECTOR_STYLES.exact.width).toBe(2.5);
    expect(CONNECTOR_STYLES.candidate.dash).toBe("5 4");
  });

  it.each([
    ["an ambiguous group", "group3"],
    ["a coverage blocked pair", "gappedPair"],
  ])("draws no connector for %s, only unconnected markers", (_why, scenario) => {
    const edges = fixtureEdges(scenario);
    const ids = [...new Set(edges.flatMap((edge) => [edge.fromId, edge.toId].filter((id): id is string => typeof id === "string")))];
    const items = ids.map((id, index) => {
      const n = Number(/record(\d+)$/.exec(id)?.[1] ?? index + 1);
      return eventItem(n, T0 + index * 1_000);
    });
    const chain = chainOf(edges, items);
    expect(["ambiguous", "coverageBlocked"]).toContain(chain.strength);
    draw(buildChainPlot({ chain, itemsById: mapOf(items), ...VIEW }));
    expect(document.querySelectorAll("line[data-connector]")).toHaveLength(0);
    expect(document.querySelectorAll('[data-role="member"]').length).toBeGreaterThan(0);
  });

  it("draws no connector for an edge whose evidence is missing", () => {
    const items = pair();
    const edge = { ...synthetic("e1", rid(1), rid(2)), evidence: [] };
    draw(buildChainPlot({ chain: chainOf([edge], items), itemsById: mapOf(items), ...VIEW }));
    expect(document.querySelectorAll("line[data-connector]")).toHaveLength(0);
  });
});

const stray = () => eventItem(9, T0 + 3_000, "warning");
const withStray = (gaps = VIEW.gaps) =>
  buildChainPlot({
    chain: chainOf(fixtureEdges("exactPair"), pair()),
    itemsById: mapOf([...pair(), stray()]),
    ...VIEW,
    gaps,
    nearby: [stray()],
  });

describe("lane geometry at a measured width", () => {
  function drawAt(plot: ChainPlot, width: number, sizes = SIZES) {
    const measured = vi.spyOn(Element.prototype, "clientWidth", "get").mockReturnValue(width);
    try {
      draw(plot, { sizes });
    } finally {
      measured.mockRestore();
    }
  }

  // SVG stores x as a percentage and y in px. Sample the line between its endpoints.
  function connectorY(strength: "exact" | "candidate", x: number) {
    const line = requireFixture(document.querySelector(`line[data-connector][data-strength="${strength}"]`));
    const value = (key: string) => parseFloat(requireFixture(line.getAttribute(key)));
    const fraction = (x - value("x1")) / (value("x2") - value("x1"));
    expect(fraction).toBeGreaterThan(0);
    expect(fraction).toBeLessThan(1);
    return value("y1") + fraction * (value("y2") - value("y1"));
  }

  it("keeps the exact line clear of the unlinked 109 halfway between its endpoints", () => {
    drawAt(withStray(), 400);
    const nearby = screen.getByRole("button", { name: "109 · System, Warning, Not linked" });
    expect(nearby.style.left).toBe("calc(50% - 12px)");
    const y = parseFloat(nearby.style.top) + CORRELATION_MARKER_HIT_PX / 2;
    expect(Math.abs(connectorY("exact", 50) - y)).toBeGreaterThan(
      (CORRELATION_MARKER_PX + CONNECTOR_STYLES.exact.width) / 2,
    );
  });

  it("keeps the dashed A–B visible alongside a longer solid A–C on the same lane", () => {
    const items = [eventItem(1, T0), eventItem(2, T0 + 3_000), eventItem(3, T0 + 6_000)];
    const chain = chainOf([
      synthetic("e1", rid(1), rid(2), "candidate"),
      synthetic("e2", rid(1), rid(3), "exact"),
    ], items);
    drawAt(buildChainPlot({ chain, itemsById: mapOf(items), ...VIEW }), 400);
    // A, B and C are at 20%, 50% and 80%. Compare the strokes halfway from A to B.
    expect(Math.abs(connectorY("candidate", 35) - connectorY("exact", 35))).toBeGreaterThan(
      (CONNECTOR_STYLES.candidate.width + CONNECTOR_STYLES.exact.width) / 2,
    );
  });

  type Point = { x: number; y: number };

  // Include the lane offset as well as the marker's row.
  function centre(id: string, width = 400): Point {
    const button = requireFixture(document.querySelector<HTMLElement>(`button[data-marker="${id}"]`));
    const lane = requireFixture(button.closest<HTMLElement>("[data-lane]"));
    return {
      x: parseFloat(button.style.left.slice(5)) * width / 100,
      y: parseFloat(lane.style.top) + parseFloat(button.style.top) + CORRELATION_MARKER_HIT_PX / 2,
    };
  }

  function stroke(plot: ChainPlot, strength: "exact" | "candidate", width = 400, index = 0): Point[] {
    const edge = requireFixture(plot.connectors.filter((link) => link.strength === strength)[index]);
    const node = requireFixture(document.querySelectorAll(`[data-connector][data-strength="${strength}"]`)[index]);
    expect(node.getAttribute("stroke-dasharray")).toBe(strength === "candidate" ? "5 4" : null);
    const points = node.getAttribute("points");
    const value = (key: string) => parseFloat(requireFixture(node.getAttribute(key)));
    const coords = points === null
      ? [value("x1") * width / 100, value("y1"), value("x2") * width / 100, value("y2")]
      : points.trim().split(/[\s,]+/).map(Number);
    const path = Array.from({ length: coords.length / 2 }, (_, i) => ({
      x: requireFixture(coords[2 * i]), y: requireFixture(coords[2 * i + 1]),
    }));
    expect(path[0]).toEqual(centre(edge.left, width));
    expect(path[path.length - 1]).toEqual(centre(edge.right, width));
    return path;
  }

  function clearance(path: Point[], point: Point) {
    return Math.min(...path.slice(1).map((end, i) => {
      const start = requireFixture(path[i]);
      const dx = end.x - start.x;
      const dy = end.y - start.y;
      const x = point.x - start.x;
      const y = point.y - start.y;
      const t = Math.max(0, Math.min(1, (x * dx + y * dy) / (dx * dx + dy * dy || 1)));
      return Math.hypot(x - t * dx, y - t * dy);
    }));
  }

  it.each(["stacked", "cross-lane", "candidate branch"])("keeps the middle marker clear of the exact stroke (%s)", (mode) => {
    const across = mode === "cross-lane";
    const branch = mode === "candidate branch";
    const a = eventItem(1, T0, "info", across ? "Application" : "System");
    const b = eventItem(9, T0 + 100, "warning", across ? "Security" : "System");
    const c = eventItem(2, T0 + 200);
    const edges = branch
      ? [synthetic("e1", rid(1), rid(9), "candidate"), synthetic("e2", rid(1), rid(2))]
      : fixtureEdges("exactPair");
    const chain = chainOf(edges, branch ? [a, b, c] : [a, c]);
    const plot = buildChainPlot({ chain, itemsById: mapOf([a, b, c]), nearby: branch ? [] : [b], ...VIEW });
    drawAt(plot, 400);
    expect(plot.connectors).toHaveLength(branch ? 2 : 1);
    expect(document.querySelectorAll("[data-connector]")).toHaveLength(plot.connectors.length);
    const exact = stroke(plot, "exact");
    if (branch) {
      const candidate = stroke(plot, "candidate");
      const gaps = candidate.slice(1).map((end, i) => {
        const start = requireFixture(candidate[i]);
        return clearance(exact, { x: (start.x + end.x) / 2, y: (start.y + end.y) / 2 });
      });
      expect(Math.max(...gaps)).toBeGreaterThan((CONNECTOR_STYLES.candidate.width + CONNECTOR_STYLES.exact.width) / 2);
    }
    expect(clearance(exact, centre(rid(9)))).toBeGreaterThan((CORRELATION_MARKER_PX + CONNECTOR_STYLES.exact.width) / 2);
  });

  it("draws distinguishable solid routes when the last two tied partners are swapped", () => {
    const items = [1, 2, 3, 4, 5].map((n) => eventItem(n, T0));
    function drawing(first: number, second: number) {
      const chain = chainOf([
        synthetic("e1", rid(1), rid(2)), synthetic("e2", rid(2), rid(3)),
        synthetic("e3", rid(1), rid(first)), synthetic("e4", rid(2), rid(second)),
      ], items);
      const plot = buildChainPlot({ chain, itemsById: mapOf(items), ...VIEW });
      drawAt(plot, 400);
      expect(plot.connectors).toHaveLength(4);
      expect(document.querySelectorAll("[data-connector]")).toHaveLength(4);
      const paths = plot.connectors.map((_, i) => stroke(plot, "exact", 400, i));
      cleanup();
      return paths;
    }
    // Compare the union of the strokes. Different endpoints in the DOM can paint identical lines.
    function exposed(paths: Point[][], others: Point[][]) {
      let gap = 0;
      for (const path of paths) {
        path.slice(1).forEach((end, i) => {
          const start = requireFixture(path[i]);
          const dx = end.x - start.x;
          const dy = end.y - start.y;
          const steps = Math.ceil(Math.hypot(dx, dy));
          for (let step = 0; step < steps; step++) {
            const point = { x: start.x + dx * step / steps, y: start.y + dy * step / steps };
            gap = Math.max(gap, Math.min(...others.map((other) => clearance(other, point))));
          }
        });
      }
      return gap;
    }
    const a = drawing(4, 5);
    const b = drawing(5, 4);
    expect(Math.max(exposed(a, b), exposed(b, a))).toBeGreaterThan(CONNECTOR_STYLES.exact.width);
  });

  it.each([
    {
      width: 1_000,
      items: [
        eventItem(1, T0, "info", "Application"),
        eventItem(2, T0 + 1_300, "info", "Application"),
        eventItem(3, T0 + 3_400),
        eventItem(4, T0 + 6_000),
      ],
      fixedTargets: [2], first: 3, second: 4,
    },
    {
      width: 70,
      items: [1, 2, 3, 4, 5, 6, 7].map((n) => eventItem(n, T0)),
      fixedTargets: [2, 3, 4, 5], first: 6, second: 7,
    },
  ])("distinguishes swapped exact partners on a $width px track", ({ width, items, fixedTargets, first, second }) => {
    function drawing(fromOne: number, fromTwo: number) {
      const edges = [...fixedTargets, fromOne].map((n, i) => synthetic(`e${i + 1}`, rid(1), rid(n)));
      edges.push(synthetic(`e${edges.length + 1}`, rid(2), rid(fromTwo)));
      const plot = buildChainPlot({ chain: chainOf(edges, items), itemsById: mapOf(items), ...VIEW });
      drawAt(plot, width);
      expect(plot.connectors).toHaveLength(edges.length);
      expect(document.querySelectorAll("[data-connector]")).toHaveLength(edges.length);
      const paths = plot.connectors.map((_, i) => stroke(plot, "exact", width, i));
      cleanup();
      return paths;
    }

    const original = drawing(first, second);
    const swapped = drawing(second, first);
    expect(hasDistinctStroke(original, swapped) || hasDistinctStroke(swapped, original)).toBe(true);
  });

  // Sample each segment at most a pixel apart against the entire other drawing.
  function hasDistinctStroke(paths: Point[][], others: Point[][]) {
    return paths.some((path) => path.slice(1).some((end, i) => {
      const start = requireFixture(path[i]);
      const dx = end.x - start.x;
      const dy = end.y - start.y;
      const steps = Math.ceil(Math.hypot(dx, dy));
      for (let step = 0; step < steps; step++) {
        const point = { x: start.x + dx * step / steps, y: start.y + dy * step / steps };
        if (others.every((other) => clearance(other, point) > CONNECTOR_STYLES.exact.width)) return true;
      }
      return false;
    }));
  }

  it("distinguishes swapped exact partners or discloses hidden lines on an overfull 70 px track", () => {
    const items = Array.from({ length: 12 }, (_, i) => eventItem(10 + i, T0));
    const fixed = Array.from({ length: 9 }, (_, i) => synthetic(`e${i}`, rid(10), rid(11 + i)));
    function drawing(first: number, second: number) {
      const edges = [...fixed, synthetic("a", rid(10), rid(first)), synthetic("b", rid(11), rid(second))];
      const plot = buildChainPlot({ chain: chainOf(edges, items), itemsById: mapOf(items), ...VIEW });
      expect(plot.connectors).toHaveLength(11);
      drawAt(plot, 70);
      expect(document.querySelectorAll("[data-marker]")).toHaveLength(12);
      const hidden = edges.length - document.querySelectorAll("[data-connector]").length;
      if (hidden > 0) {
        const disclosure = new RegExp(
          `(?:^|[^0-9])${hidden} (?:of 11 )?(?:exact )?(?:lines?|connectors?|links?).*(?:hidden|omitted|not (?:shown|drawn))`, "i",
        );
        expect(within(screen.getByRole("figure")).getByText(disclosure)).toBeVisible();
        cleanup();
        return null;
      }
      expect(hidden).toBe(0);
      const paths = plot.connectors.map((_, i) => stroke(plot, "exact", 70, i));
      cleanup();
      return paths;
    }

    const original = drawing(20, 21);
    const swapped = drawing(21, 20);
    if (original && swapped) {
      expect(hasDistinctStroke(original, swapped) || hasDistinctStroke(swapped, original)).toBe(true);
    }
  });

  it.each([[5, 6], [6, 5]])("omits conflicting exact lines when both turns are occupied (3–%i, 4–%i)", (third, fourth) => {
    const items = [0, 1, 2, 3, 5, 6, 7, 8].map((seconds, i) =>
      eventItem(i + 1, T0 + seconds * 1_000, "info", i < 4 ? "Application" : "System"),
    );
    const chain = chainOf([
      synthetic("e1", rid(1), rid(2)), synthetic("e2", rid(2), rid(3)), synthetic("e3", rid(3), rid(4)),
      synthetic("e4", rid(1), rid(8)), synthetic("e5", rid(2), rid(7)),
      synthetic("e6", rid(3), rid(third)), synthetic("e7", rid(4), rid(fourth)),
    ], items);
    const plot = buildChainPlot({ chain, itemsById: mapOf(items), ...VIEW });
    expect(plot.connectors).toHaveLength(7);
    drawAt(plot, 1_200, correlationSizes(14));
    const figure = screen.getByRole("figure");
    for (const n of [1, 2, 3, 4, 5, 6, 7, 8]) {
      expect(figure.querySelector(`button[data-role="member"][data-marker="${rid(n)}"]`)).toBeVisible();
    }
    expect(figure.querySelectorAll("[data-connector]")).toHaveLength(5);
    // The two clear horizontal runs already occupy both turns into System.
    const turns = Array.from(figure.querySelectorAll('polyline[data-strength="exact"]'), (line) =>
      requireFixture(line.getAttribute("points")).trim().split(/[\s,]+/).slice(-6, -2).map(Number).map(Math.round),
    );
    expect(turns).toEqual([[200, 45, 1_000, 45], [300, 41, 900, 41]]);
    expect(within(figure).getByText("2 lines are hidden to avoid overlap at this width.")).toBeVisible();
  });

  it("keeps a dashed branch distinct when several links bypass the same tied markers", () => {
    const items = [1, 2, 3, 4, 5].map((n) => eventItem(n, T0));
    const chain = chainOf([
      synthetic("e1", rid(1), rid(4), "candidate"),
      synthetic("e2", rid(1), rid(5)),
      synthetic("e3", rid(2), rid(4)),
      synthetic("e4", rid(3), rid(4)),
    ], items);
    const plot = buildChainPlot({ chain, itemsById: mapOf(items), ...VIEW });
    expect(plot.connectors.map((edge) => edge.strength).sort()).toEqual(["candidate", "exact", "exact", "exact"]);
    drawAt(plot, 400);
    expect(document.querySelectorAll("[data-connector]")).toHaveLength(4);
    const candidate = stroke(plot, "candidate");
    const solids = [0, 1, 2].map((i) => stroke(plot, "exact", 400, i));
    // Check the dashed run between each successive pair of marker rows.
    for (const n of [1, 2, 3]) {
      const y = (centre(rid(n)).y + centre(rid(n + 1)).y) / 2;
      const i = candidate.findIndex((point) => point.y >= y);
      const a = requireFixture(candidate[i - 1]);
      const b = requireFixture(candidate[i]);
      const x = a.x + (b.x - a.x) * (y - a.y) / (b.y - a.y);
      expect(Math.min(...solids.map((path) => clearance(path, { x, y })))).toBeGreaterThan(
        (CONNECTOR_STYLES.candidate.width + CONNECTOR_STYLES.exact.width) / 2,
      );
    }
  });

  const channel = "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin";
  function devicePair(delta: number) {
    const items = pair().map((item, index) => item.origin.kind === "event"
      ? { ...item, timestampMs: T0 + index * delta, origin: { ...item.origin, channel, eventId: index === 0 ? 72 : 76 } }
      : item);
    const chain = chainOf(fixtureEdges("exactPair"), items);
    return buildChainPlot({ chain, itemsById: mapOf(items), ...VIEW });
  }

  function captionBox(label: HTMLElement, width: number) {
    const { style } = label;
    const size = parseFloat(style.width) * width / 100;
    const x = style.left ? parseFloat(style.left) * width / 100 : width - parseFloat(style.right) * width / 100 - size;
    const top = parseFloat(style.top);
    return {
      left: x + (parseFloat(style.paddingInlineStart) || 0),
      right: x + size - (parseFloat(style.paddingInlineEnd) || 0),
      top, bottom: top + parseFloat(style.lineHeight),
    };
  }

  it("keeps a shallow exact stroke clear of the adjacent caption corner", () => {
    const items = [
      eventItem(1, T0 + 1_000, "info", "Application"), eventItem(2, T0 + 8_500),
      eventItem(3, T0 + 5_000, "info", "Application"),
    ];
    const chain = chainOf([synthetic("e1", rid(1), rid(2)), synthetic("e2", rid(2), rid(3), "candidate")], items);
    const plot = buildChainPlot({
      chain, itemsById: mapOf(items), ...VIEW, window: { startMs: T0, endMs: T0 + 10_000 },
    });
    drawAt(plot, 600, correlationSizes(14));
    expect(document.querySelectorAll("[data-connector]")).toHaveLength(2);
    const label = screen.getByText("103 · Application", { selector: "[data-marker-label]" });
    const { left, bottom } = captionBox(label, 600);
    const path = stroke(plot, "exact", 600);
    expect(clearance(path, { x: left, y: bottom })).toBeGreaterThanOrEqual(CONNECTOR_STYLES.exact.width / 2);
  });

  it("keeps the swept candidate clear of the adjacent departure caption", () => {
    const members = [eventItem(1, T0 + 2_000, "info", "Application"), eventItem(2, T0 + 8_500)];
    const nearby = [
      eventItem(3, T0 + 8_000, "info", "Application"),
      eventItem(4, T0 + 8_500, "info", "Application"),
    ];
    const plot = buildChainPlot({
      chain: chainOf([synthetic("e1", rid(1), rid(2), "candidate")], members),
      itemsById: mapOf([...members, ...nearby]), nearby, ...VIEW,
      window: { startMs: T0, endMs: T0 + 10_000 },
    });
    drawAt(plot, 400);
    expect(centre(rid(3))).toEqual({ x: 320, y: centre(rid(1)).y });
    expect(centre(rid(4)).y).toBeGreaterThan(centre(rid(3)).y);
    expect(document.querySelectorAll("[data-connector]")).toHaveLength(1);
    const path = stroke(plot, "candidate");
    for (const marker of plot.nearby) {
      expect(clearance(path, centre(marker.id))).toBeGreaterThan(
        (CORRELATION_MARKER_PX + CONNECTOR_STYLES.candidate.width) / 2,
      );
    }
    // Sweeping past 104 can put the vertical run at x=356, inside 103's caption.
    expectCaptionClearance(path, [requireFixture(plot.members[0]), ...plot.nearby], CONNECTOR_STYLES.candidate.width);
  });

  it("keeps the swept exact link clear of the adjacent member ring and captions", () => {
    const items = [
      eventItem(1, T0 + 2_000, "info", "Application"), eventItem(2, T0 + 8_500),
      eventItem(3, T0 + 8_000, "info", "Application"), eventItem(4, T0 + 8_500, "info", "Application"),
    ];
    const chain = chainOf([
      synthetic("e1", rid(1), rid(2)), synthetic("e2", rid(2), rid(4)),
      synthetic("e3", rid(2), rid(3), "candidate"),
    ], items);
    const plot = buildChainPlot({
      chain, itemsById: mapOf(items), ...VIEW, window: { startMs: T0, endMs: T0 + 10_000 },
    });
    drawAt(plot, 400);
    const path = stroke(plot, "exact");
    expect(path[0]).toEqual(centre(rid(1)));
    expect(path[path.length - 1]).toEqual(centre(rid(2)));
    const neighbour = centre(rid(3));
    expect(neighbour).toEqual({ x: 320, y: centre(rid(1)).y });
    expect(centre(rid(4)).y).toBeGreaterThan(neighbour.y);
    const ring = requireFixture(document.querySelector<HTMLElement>(`button[data-marker="${rid(3)}"][data-role="member"] > span`));
    expect([ring.style.width, ring.style.height, ring.style.borderRadius]).toEqual(["14px", "14px", "50%"]);
    expect(ring.style.boxShadow).toContain("0 0 0 3px");
    const radius = parseFloat(ring.style.width) / 2 + 3;
    expectCaptionClearance(path, plot.members.filter((marker) => marker.id !== rid(2)), CONNECTOR_STYLES.exact.width);
    expect(clearance(path, neighbour)).toBeGreaterThan(radius + CONNECTOR_STYLES.exact.width / 2);
  });

  function expectCaptionClearance(path: Point[], markers: PlotMarker[], strokeWidth: number) {
    for (const marker of markers) {
      const label = screen.getByText(marker.entry, { selector: "[data-marker-label]" });
      const { left, right, top, bottom } = captionBox(label, 400);
      path.slice(1).forEach((b, i) => {
        const a = requireFixture(path[i]);
        // A horizontal turn on the caption boundary still paints half its stroke inside.
        const gap = Math.max(
          left - Math.max(a.x, b.x), Math.min(a.x, b.x) - right,
          top - Math.max(a.y, b.y), Math.min(a.y, b.y) - bottom,
        );
        expect(gap, marker.entry).toBeGreaterThanOrEqual(strokeWidth / 2);
      });
    }
  }

  it("exposes the dashed branch between Application and System beside the longer exact route", () => {
    const items = [eventItem(1, T0, "info", "Application"), eventItem(2, T0 + 3_000), eventItem(3, T0 + 6_000)];
    const chain = chainOf([synthetic("e1", rid(1), rid(2), "candidate"), synthetic("e2", rid(1), rid(3))], items);
    const plot = buildChainPlot({ chain, itemsById: mapOf(items), ...VIEW });
    drawAt(plot, 810);
    const candidate = stroke(plot, "candidate", 810);
    const exact = stroke(plot, "exact", 810);
    const middle = (centre(rid(1), 810).x + centre(rid(2), 810).x) / 2;
    // Sample a full 5 px dash and 4 px gap away from the endpoint glyphs.
    for (let x = middle - 4; x <= middle + 5; x++) {
      const i = candidate.findIndex((point) => point.x >= x);
      const a = requireFixture(candidate[i - 1]);
      const b = requireFixture(candidate[i]);
      const y = a.y + (b.y - a.y) * (x - a.x) / (b.x - a.x);
      expect(clearance(exact, { x, y })).toBeGreaterThan((CONNECTOR_STYLES.candidate.width + CONNECTOR_STYLES.exact.width) / 2);
    }
  });

  it.each([
    [756, () => devicePair(625)],
    [70, () => exactPlot({ window: { startMs: T0 + 2_000, endMs: T0 + 3_000 } })],
    [400, () => {
      const items = [eventItem(1, T0, "info", "Application"), eventItem(2, T0 + 300)];
      const chain = chainOf(fixtureEdges("exactPair"), items);
      return buildChainPlot({ chain, itemsById: mapOf(items), ...VIEW });
    }],
  ] as const)("keeps the stroke outside the first caption on a %i px track", (width, makePlot) => {
    const plot = makePlot();
    drawAt(plot, width);
    const path = stroke(plot, "exact", width);
    const first = requireFixture(plot.members[0]);
    const label = screen.getByText(first.pinLabel ?? first.entry, { selector: "[data-marker-label]" });
    const { left, right, top, bottom } = captionBox(label, width);
    // Clip each segment to the first text line's height and compare its horizontal extent.
    path.slice(1).forEach((b, i) => {
      const a = requireFixture(path[i]);
      if (Math.max(a.y, b.y) <= top || Math.min(a.y, b.y) >= bottom) return;
      const at = (y: number) => a.x + (b.x - a.x) * Math.max(0, Math.min(1, (y - a.y) / (b.y - a.y)));
      const xs = a.y === b.y ? [a.x, b.x] : [at(top), at(bottom)];
      expect(Math.min(Math.max(...xs) - left, right - Math.min(...xs))).toBeLessThanOrEqual(0);
    });
  });

  it("leaves both three-digit IDs readable on a 70 px track at the largest font", () => {
    const items = [eventItem(1, T0), eventItem(2, T0)];
    const chain = chainOf(fixtureEdges("exactPair"), items);
    const sizes = correlationSizes(20);
    drawAt(buildChainPlot({ chain, itemsById: mapOf(items), ...VIEW }), 70, sizes);
    for (const id of ["101", "102"]) {
      const label = screen.getByText((text) => text.startsWith(id), { selector: "[data-marker-label]" });
      const { left, right } = captionBox(label, 70);
      expect(right - left).toBeGreaterThanOrEqual(id.length * sizes.label * 5 / 8);
    }
  });

  it("keeps 72 and 76 level when only their shared channel needs ellipsis", () => {
    drawAt(devicePair(6_000), 756);
    const line = requireFixture(document.querySelector("line[data-connector]"));
    expect([line.getAttribute("x1"), line.getAttribute("x2")].sort()).toEqual(["20%", "80%"]);
    expect(line.getAttribute("y1")).toBe(line.getAttribute("y2"));
    for (const id of ["72", "76"]) {
      const { style } = screen.getByText(`${id} · ${channel}`, { selector: "[data-marker-label]" });
      expect(parseFloat(style.width) * 756 / 100).toBeGreaterThanOrEqual((id.length + 1) * SIZES.label);
    }
  });

  it("keeps ordinary captions readable when the targets are 25 px apart", () => {
    const items = [eventItem(1, T0), eventItem(2, T0 + 625)];
    const chain = chainOf(fixtureEdges("exactPair"), items);
    const plot = buildChainPlot({ chain, itemsById: mapOf(items), ...VIEW });
    drawAt(plot, 400);
    for (const { entry } of plot.members) {
      const { style } = screen.getByText(entry, { selector: "[data-marker-label]" });
      const padding = parseFloat(style.paddingInlineStart || style.paddingInlineEnd) || 0;
      expect(parseFloat(style.width) * 4 - padding).toBeGreaterThanOrEqual(entry.length * SIZES.label / 2);
    }
  });

  it("reserves room for a pinned full-width log filename before the next marker", () => {
    const wide = "界".repeat(96);
    const file = String.raw`C:\Logs\AppEnforce-${wide}.log`;
    const before = logItem(file, 3, T0);
    const next = logItem(file, 4, T0 + 1_000);
    const items = [before, next];
    const edge = synthetic("e1", timelineOriginId(before.origin), timelineOriginId(next.origin));
    const plot = buildChainPlot({
      chain: chainOf([edge], items), itemsById: mapOf(items), ...VIEW,
      window: { startMs: next.timestampMs, endMs: T0 + 2_000 },
    });
    const sizes = correlationSizes(20);
    drawAt(plot, 70, sizes);
    const pin = requireFixture(requireFixture(plot.members[0]).pinLabel);
    expect(pin).toContain(wide);
    const label = screen.getByText(pin, { selector: "[data-marker-label]" });
    const button = screen.getByRole("button", { name: markerName(requireFixture(plot.members[1])) });
    const { left, right, top, bottom } = captionBox(label, 70);
    // Budget one em per full-width character, ignoring the arrow and the rest of the caption.
    const perLine = Math.max(1, Math.floor((right - left) / sizes.label));
    const required = Math.ceil(wide.length / perLine) * (bottom - top);
    expect(parseFloat(button.style.top) - top).toBeGreaterThanOrEqual(required);
  });

  it("bounds both wide Latin pin captions before the next row or lane end", () => {
    const file = "WWWWW ".repeat(30) + "x.log";
    const a = logItem(file, 3, T0);
    const b = logItem(file, 4, T0 + 1_000);
    const edge = synthetic("e1", timelineOriginId(a.origin), timelineOriginId(b.origin));
    const plot = buildChainPlot({
      chain: chainOf([edge], [a, b]), itemsById: mapOf([a, b]), ...VIEW,
      window: { startMs: T0 + 2_000, endMs: T0 + 3_000 },
    });
    const sizes = correlationSizes(20);
    drawAt(plot, 112, sizes);
    const lane = requireFixture(document.querySelector<HTMLElement>("[data-lane]"));
    const labels = lane.querySelectorAll<HTMLElement>("[data-marker-label]");
    expect(labels).toHaveLength(2);
    labels.forEach((label, i) => {
      const tail = `x.log · line ${3 + i} · ${2 - i} s earlier`;
      expect(label).toHaveTextContent(tail);
      expect(label.querySelector("svg")).toBeInTheDocument();
      expect(label.style.whiteSpace).not.toBe("nowrap");
      const { left, right, top, bottom } = captionBox(label, 112);
      const next = label.nextElementSibling as HTMLElement | null;
      const room = parseFloat(next?.style.top ?? lane.style.height) - top;
      // jsdom has no font layout. Budget one em per W and half an em per suffix character.
      const perLine = Math.max(1, Math.floor((right - left) / sizes.label));
      const lineHeight = bottom - top;
      expect(room).toBeGreaterThanOrEqual(Math.ceil((150 + tail.length / 2) / perLine) * lineHeight);
      // Even a full em for every character plus the arrow and a row gap gives a finite ceiling.
      const full = requireFixture(requireFixture(plot.members[i]).pinLabel);
      expect(room).toBeLessThanOrEqual((Math.ceil((full.length + 2) / perLine) + 1) * lineHeight);
    });
  });

  it("allows both pinned directions to wrap on a 70 px track without running into the next row", () => {
    drawAt(exactPlot({ window: { startMs: T0 + 2_000, endMs: T0 + 3_000 } }), 70);
    for (const text of ["101 · 2 s earlier", "102 · 3 s later"]) {
      const label = screen.getByText(text, { selector: "[data-marker-label]" });
      expect(label.querySelector("svg")).toBeInTheDocument();
      expect(label.style.whiteSpace).not.toBe("nowrap");
      const lane = requireFixture(label.closest<HTMLElement>("[data-lane]"));
      const next = label.nextElementSibling as HTMLElement | null;
      const bottom = parseFloat(next?.style.top ?? lane.style.height);
      expect(bottom - parseFloat(label.style.top)).toBeGreaterThanOrEqual(2 * (SIZES.label + 2));
    }
  });

  it.each(["24 hours", "250 ms"])("distinguishes five UTC ticks %s apart", (interval) => {
    const items = [eventItem(1, T0), eventItem(2, T0 + 64 * 3_600_000)];
    const plot = interval === "24 hours"
      ? buildChainPlot({ chain: chainOf(fixtureEdges("exactPair"), items), itemsById: mapOf(items), ...VIEW })
      : exactPlot({ window: { startMs: T0, endMs: T0 + 1_000 } });
    drawAt(plot, 1_200);
    const labels = Array.from(document.querySelectorAll("[data-axis] > span"), (tick) => tick.textContent);
    expect(labels).toHaveLength(5);
    expect(new Set(labels).size).toBe(5);
  });

  it("names the full date and seconds on each prior-year tick within one UTC day", () => {
    pinAxisClock(Date.UTC(2027, 1, 1, 12));
    drawAt(exactPlot({ window: { startMs: T0, endMs: T0 + 4 * 60_000 } }), 1_200);
    const labels = Array.from(document.querySelectorAll("[data-axis] > span"), (tick) => tick.textContent);
    expect(labels).toEqual([20, 21, 22, 23, 24].map((minute) => `Oct 6 2026 10:${minute}:00`));
  });

  it("keeps the prior-year date and three UTC clocks at their original positions on a 200 px axis", () => {
    pinAxisClock(Date.UTC(2027, 1, 1, 12));
    drawAt(exactPlot({ window: { startMs: T0, endMs: T0 + 4 * 60_000 } }), 200);
    const figure = within(screen.getByRole("figure"));
    expect(figure.getByText(/Oct 6 2026/)).toBeVisible();
    for (const [left, clock] of [["0%", "10:20:00"], ["50%", "10:22:00"], ["100%", "10:24:00"]] as const) {
      const tick = figure.getByText(clock, { selector: "[data-axis] > span" });
      expect(tick).toBeVisible();
      expect(tick.style.left).toBe(left);
    }
  });

  it.each([
    [32, [20]],
    [200, [20, 22, 24]],
    [1_200, [20, 21, 22, 23, 24]],
  ] as const)("exposes each displayed tick and its full hover timestamp on a %i px axis", (width, minutes) => {
    pinAxisClock(Date.UTC(2027, 1, 1, 12));
    drawAt(exactPlot({ window: { startMs: T0, endMs: T0 + 4 * 60_000 } }), width);
    const ticks = document.querySelectorAll<HTMLElement>("[data-axis] > span");
    expect(ticks).toHaveLength(minutes.length);
    minutes.forEach((minute, index) => {
      const tick = requireFixture(ticks[index]);
      expect.soft(isInaccessible(tick)).toBe(false);
      expect.soft(tick).toHaveAttribute("title", `Oct 6 2026 10:${minute}:00`);
    });
  });

  it("keeps same-year labels compact but gives each clock its full hover timestamp", () => {
    pinAxisClock();
    drawAt(exactPlot({ window: { startMs: T0, endMs: T0 + 4 * 60_000 } }), 1_200);
    const ticks = document.querySelectorAll<HTMLElement>("[data-axis] > span");
    expect(ticks).toHaveLength(5);
    ticks.forEach((tick, index) => {
      const clock = `10:${20 + index}:00`;
      expect(tick).toHaveTextContent(new RegExp(`^${clock}$`));
      expect.soft(tick).toHaveAttribute("title", `Oct 6 2026 ${clock}`);
    });
  });

  it("shows each distinct UTC clock once at the endpoints of a 1 ms window", () => {
    pinAxisClock();
    drawAt(exactPlot({ window: { startMs: T0, endMs: T0 + 1 } }), 1_200);
    const ticks = Array.from(document.querySelectorAll<HTMLElement>("[data-axis] > span"), (tick) =>
      [tick.style.left, tick.textContent],
    );
    expect(ticks).toEqual([["0%", "10:20:00.000"], ["100%", "10:20:00.001"]]);
  });

  it("leaves room for the pinned arrow and distance when the next target is 25 px away", () => {
    drawAt(exactPlot({ window: { startMs: T0 + 5_875, endMs: T0 + 7_875 } }), 400);
    const text = "101 · 5.9 s earlier";
    const label = screen.getByText(text, { selector: "[data-marker-label]" });
    expect(label.querySelector("svg")).toBeInTheDocument();
    // jsdom has no text layout. Require space for the 12 px arrow and half an em per character.
    const width = parseFloat(label.style.width) * 400 / 100;
    const padding = parseFloat(label.style.paddingInlineStart) || 0;
    expect(width - padding).toBeGreaterThanOrEqual(12 + text.length * SIZES.label / 2);
  });
});

describe("a 'Not linked' marker (acceptance 2, decision A on #838)", () => {

  it("is drawn with a dotted outline, no fill and no connector, labelled by the plot", () => {
    draw(withStray());
    const marker = requireFixture(document.querySelector<HTMLElement>('[data-role="nearby"]'));
    expect(marker).not.toBeNull();
    expect(marker.getAttribute("aria-label")).toBe("109 · System, Warning, Not linked");
    const glyph = marker.firstElementChild as HTMLElement;
    // Spec 6.3: a 1 px dotted outline.
    expect(glyph.style.border).toContain("1px dotted");
    expect(glyph.style.backgroundColor).toBe("transparent");
    expect(glyph.querySelector("[data-marker-fill]")).toBeNull();
    // The chain's own connector is the only line: the context marker has none.
    expect(document.querySelectorAll("line[data-connector]")).toHaveLength(1);
  });

  it("draws nothing when there is no context entry, which is what production passes", () => {
    draw(exactPlot());
    expect(document.querySelectorAll('[data-role="nearby"]')).toHaveLength(0);
  });

  it("shows its legend entry only when such a marker is drawn, in the plot's own words", () => {
    const { rerender } = render(<CorrelationLegend plot={exactPlot()} sizes={SIZES} />);
    let legend = screen.getByRole("group", { name: "Legend" });
    expect(legend.textContent).not.toMatch(/not linked|no loaded link/i);
    rerender(<CorrelationLegend plot={withStray()} sizes={SIZES} />);
    legend = screen.getByRole("group", { name: "Legend" });
    expect(legend).toHaveTextContent("not linked (no line)");
    rerender(<CorrelationLegend plot={withStray(classifyCoverageGaps([], null))} sizes={SIZES} />);
    legend = screen.getByRole("group", { name: "Legend" });
    expect(legend).toHaveTextContent("no loaded link (no line)");
    expect(legend.textContent).not.toMatch(/not linked/i);
  });

  it("lists exact, candidate and the two marker shapes in the legend", () => {
    render(<CorrelationLegend plot={exactPlot()} sizes={SIZES} />);
    const legend = screen.getByRole("group", { name: "Legend" });
    for (const word of ["exact", "candidate", "Event", "Log line"]) {
      expect(within(legend).getByText(word)).toBeInTheDocument();
    }
    expect(legend.querySelectorAll("line")).toHaveLength(2);
  });

  it("draws the not-linked entry as a 1 px dotted outline, like the marker (spec 6.3)", () => {
    render(<CorrelationLegend plot={withStray()} sizes={SIZES} />);
    const swatch = Array.from(screen.getByRole("group", { name: "Legend" }).querySelectorAll<HTMLElement>("span[aria-hidden='true']")).find(
      (node) => node.style.border.includes("dotted"),
    );
    expect(swatch).toBeDefined();
    expect(requireFixture(swatch).style.border).toContain("1px dotted");
  });
});

describe("a pinned entry (acceptance 14, ruling 15)", () => {
  // A window that leaves 101 outside to the left and 102 outside to the right.
  const window = { startMs: T0 + 2_000, endMs: T0 + 3_000 };

  it("is pinned at the edge with an arrow and how far outside the window it is", () => {
    draw(exactPlot({ window }));
    const before = requireFixture(document.querySelector<HTMLElement>(`[data-marker="${rid(1)}"]`));
    const after = requireFixture(document.querySelector<HTMLElement>(`[data-marker="${rid(2)}"]`));
    expect(before.getAttribute("data-pinned")).toBe("before");
    expect(after.getAttribute("data-pinned")).toBe("after");
    const labels = Array.from(document.querySelectorAll("[data-marker-label]"));
    expect(labels.map((n) => n.textContent?.trim())).toEqual(["101 · 2 s earlier", "102 · 3 s later"]);
    expect(labels[0]?.querySelector("svg")).not.toBeNull();
    expect(labels[1]?.querySelector("svg")).not.toBeNull();
    // The arrow is a decoration; the words carry the direction.
    expect(labels[0]?.querySelector("svg")?.getAttribute("aria-hidden")).toBe("true");
  });

  it("fades the fill alone: the ring and the label stay at full strength", () => {
    draw(exactPlot({ window }));
    const pinned = requireFixture(document.querySelector<HTMLElement>(`[data-marker="${rid(1)}"]`));
    const ring = pinned.firstElementChild as HTMLElement;
    const fill = requireFixture(pinned.querySelector<HTMLElement>("[data-marker-fill]"));
    expect(fill.style.opacity).toBe(String(PINNED_FILL_OPACITY));
    expect(ring.style.opacity).toBe("");
    expect(ring.style.boxShadow).toContain("0 0 0 3px");
    expect(pinned.style.opacity).toBe("");
    for (const label of document.querySelectorAll<HTMLElement>("[data-marker-label]")) {
      expect(label.style.opacity).toBe("");
    }
  });

  it("draws an entry inside the window with a fully opaque fill", () => {
    draw(exactPlot());
    for (const fill of document.querySelectorAll<HTMLElement>("[data-marker-fill]")) {
      expect(fill.style.opacity).toBe("1");
    }
    expect(document.querySelector("[data-pinned]")).toBeNull();
  });
});

describe("keyboard", () => {
  const three = () => {
    const items = [eventItem(1, T0), eventItem(2, T0 + 2_000), eventItem(3, T0 + 4_000)];
    const edges = [synthetic("e1", rid(1), rid(2)), synthetic("e2", rid(2), rid(3))];
    return buildChainPlot({ chain: chainOf(edges, items), itemsById: mapOf(items), ...VIEW });
  };
  const buttons = () => Array.from(document.querySelectorAll<HTMLButtonElement>("button[data-marker]"));

  it("reports a displayed marker missing from keyboard order", () => {
    const plot = exactPlot();
    expect(() => draw({ ...plot, members: plot.members.slice(1) })).toThrow(/marker.*keyboard order/i);
  });

  it.each(["remaining", "empty", "outside"] as const)("preserves reader focus when a marker disappears (%s)", (mode) => {
    const onActivate = vi.fn();
    render(<button type="button">Outside the plot</button>);
    const outside = screen.getByRole("button", { name: "Outside the plot" });
    const onEscape = vi.fn(() => outside.focus());
    const view = (plot: ChainPlot) => (
      <EvtxCorrelationLanes plot={plot} timeZoneMode="utc" sizes={SIZES} label="Lane plot for test chain"
        markerName={markerName} onActivate={onActivate} onEscape={onEscape} />
    );
    const { rerender } = render(view(three()));
    const first = requireFixture(buttons()[0]);
    act(() => first.focus());
    fireEvent.keyDown(first, { key: "End" });
    const removed = requireFixture(buttons()[2]);
    expect(removed).toHaveFocus();
    if (mode === "outside") outside.focus();
    rerender(view(mode === "empty"
      ? buildChainPlot({ chain: chainOf(fixtureEdges("exactPair"), []), itemsById: new Map(), ...VIEW })
      : exactPlot()));
    expect(removed).not.toBeInTheDocument();
    expect(onActivate).not.toHaveBeenCalled();
    expect(onEscape).toHaveBeenCalledTimes(mode === "empty" ? 1 : 0);
    if (mode !== "remaining") expect(outside).toHaveFocus();
    else {
      const stops = buttons().filter((button) => button.tabIndex === 0);
      expect(stops).toHaveLength(1);
      expect(stops[0]).toHaveFocus();
    }
  });

  it.each([true, false])("restores a removed nearby marker only in the active document (active=%s)", (active) => {
    const onEscape = vi.fn();
    const onActivate = vi.fn();
    const view = (plot: ChainPlot) => (
      <EvtxCorrelationLanes plot={plot} timeZoneMode="utc" sizes={SIZES} label="Lane plot for test chain"
        markerName={markerName} onActivate={onActivate} onEscape={onEscape} />
    );
    const { rerender } = render(view(exactPlot({ nearby: [eventItem(9, T0 + 3_000)] })));
    const nearby = requireFixture(document.querySelector<HTMLButtonElement>('[data-role="nearby"][data-marker]'));
    act(() => nearby.focus());
    expect(nearby).toHaveFocus();
    const focus = vi.spyOn(requireFixture(buttons()[0]), "focus");
    const hasFocus = vi.spyOn(document, "hasFocus").mockReturnValue(active);
    try {
      rerender(view(exactPlot()));
      expect(nearby).not.toBeInTheDocument();
      expect(onEscape).not.toHaveBeenCalled();
      expect(onActivate).not.toHaveBeenCalled();
      const stops = buttons().filter((button) => button.tabIndex === 0);
      expect(stops).toHaveLength(1);
      if (active) {
        expect(stops[0]).toHaveFocus();
        expect(focus).toHaveBeenCalledExactlyOnceWith();
      } else {
        expect(document.activeElement).toBe(document.body);
        expect(focus).not.toHaveBeenCalled();
      }
    } finally {
      focus.mockRestore();
      hasFocus.mockRestore();
    }
  });

  it("reveals the retained focus after a resize stacks the last marker below the plot", () => {
    const items = Array.from({ length: 7 }, (_, i) => eventItem(i + 1, T0 + i * 1_000));
    const edges = items.slice(1).map((_, i) => synthetic(`e${i}`, rid(i + 1), rid(i + 2)));
    const plot = buildChainPlot({ chain: chainOf(edges, items), itemsById: mapOf(items), ...VIEW });
    const measured = vi.spyOn(Element.prototype, "clientWidth", "get").mockReturnValue(1_200);
    let resize: () => void;
    vi.stubGlobal("ResizeObserver", class {
      constructor(notify: () => void) { resize = notify; }
      observe() {}
      disconnect() {}
    });
    try {
      draw(plot);
      const figure = screen.getByRole("figure");
      const height = parseFloat(figure.style.maxHeight);
      expect(height).toBe(240);
      const first = requireFixture(buttons()[0]);
      const last = requireFixture(buttons()[6]);
      const reveal = vi.fn();
      Object.defineProperty(last, "scrollIntoView", { value: reveal });
      act(() => first.focus());
      fireEvent.keyDown(first, { key: "End" });
      expect(last).toHaveFocus();
      expect(parseFloat(last.style.top) + CORRELATION_MARKER_HIT_PX).toBeLessThanOrEqual(height);
      reveal.mockClear();
      measured.mockReturnValue(70);
      act(() => resize());
      expect(last).toHaveFocus();
      expect(last).toHaveAttribute("data-marker", rid(7));
      expect(parseFloat(last.style.top)).toBeGreaterThanOrEqual(height);
      expect(reveal).toHaveBeenCalledWith(expect.objectContaining({ block: "nearest" }));
    } finally {
      measured.mockRestore();
      vi.unstubAllGlobals();
    }
  });

  it("is one tab stop: the first marker, then whichever has focus", () => {
    draw(three());
    expect(buttons().map((b) => b.tabIndex)).toEqual([0, -1, -1]);
    fireEvent.focus(requireFixture(buttons()[2]));
    expect(buttons().map((b) => b.tabIndex)).toEqual([-1, -1, 0]);
  });

  it("moves between markers in sequence order with the arrow keys, Home and End", () => {
    draw(three());
    const [a, b, c] = buttons() as [HTMLButtonElement, HTMLButtonElement, HTMLButtonElement];
    act(() => a.focus());
    fireEvent.keyDown(a, { key: "ArrowRight" });
    expect(b).toHaveFocus();
    fireEvent.keyDown(b, { key: "ArrowRight" });
    expect(c).toHaveFocus();
    fireEvent.keyDown(c, { key: "ArrowRight" });
    expect(c).toHaveFocus();
    fireEvent.keyDown(c, { key: "ArrowLeft" });
    expect(b).toHaveFocus();
    fireEvent.keyDown(b, { key: "Home" });
    expect(a).toHaveFocus();
    fireEvent.keyDown(a, { key: "End" });
    expect(c).toHaveFocus();
  });

  it("activates a marker on click, and lets Enter and Space through to the button's own activation", () => {
    const onActivate = vi.fn();
    draw(three(), { onActivate });
    const [a] = buttons();
    // A browser turns Enter (on keydown) and Space (on keyup) on a button into this click; jsdom
    // does not, so the click is what it dispatches.
    fireEvent.click(requireFixture(a));
    expect(onActivate).toHaveBeenCalledTimes(1);
    expect(onActivate.mock.calls[0]?.[0].id).toBe(rid(1));
    // The component must not swallow the keys that make the browser dispatch it.
    expect(fireEvent.keyDown(requireFixture(a), { key: "Enter" })).toBe(true);
    expect(fireEvent.keyDown(requireFixture(a), { key: " " })).toBe(true);
    expect(fireEvent.keyUp(requireFixture(a), { key: " " })).toBe(true);
    expect(fireEvent.keyUp(requireFixture(a), { key: "Enter" })).toBe(true);
    expect(requireFixture(a).tagName).toBe("BUTTON");
    expect(requireFixture(a).getAttribute("type")).toBe("button");
  });

  it("hands Escape to the view and prevents the default, so the workspace does not clear the time range", () => {
    const onEscape = vi.fn();
    draw(three(), { onEscape });
    const workspaceEscape = vi.fn();
    window.addEventListener("keydown", workspaceEscape);
    const notCancelled = fireEvent.keyDown(requireFixture(buttons()[0]), { key: "Escape" });
    window.removeEventListener("keydown", workspaceEscape);
    expect(onEscape).toHaveBeenCalledTimes(1);
    expect(notCancelled).toBe(false);
    expect(workspaceEscape.mock.calls[0]?.[0].defaultPrevented).toBe(true);
  });

  it("prevents the default of the keys it handles so the page does not scroll", () => {
    draw(three());
    for (const key of ["ArrowRight", "ArrowLeft", "Home", "End"]) {
      expect(fireEvent.keyDown(requireFixture(buttons()[1]), { key }), key).toBe(false);
    }
    expect(fireEvent.keyDown(requireFixture(buttons()[1]), { key: "a" })).toBe(true);
  });
});

describe("colors are tokens, never literals", () => {
  it("has no color literal in the component source", () => {
    expect(lanesSource).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
    expect(lanesSource).not.toMatch(/\brgba?\(/);
    expect(lanesSource).not.toMatch(/\bhsla?\(/);
  });
});

/**
 * Contrast in all seven themes (spec 10). Each pair is measured on resolved theme colors; the DOM
 * half compares the painted element's own color (stroke, ring, outline, label text) with the same
 * token. The surface the pair sits on (the plot's background) is not read back from the DOM, so a
 * change to that token alone would not fail here. The 55% fill is not measured: it is the one
 * thing that fades, and the full-strength ring beside it is what is measured (this is the
 * deviation from the spec's whole-marker fade).
 */
describe.each(getAllThemes().map((theme) => [theme.id, theme] as const))(
  "lane plot contrast in the %s theme",
  (id, theme) => {
    const r = (token: string) => resolveToken(token, theme);
    const atLeast = (label: string, a: string, b: string, minimum: number) => {
      expect(contrastRatio(r(a), r(b)), `${id}: ${label}`).toBeGreaterThanOrEqual(minimum);
    };

    beforeEach(() => {
      useUiStore.setState({ themeId: theme.id });
    });

    it("keeps the connectors, the level rings and the not-linked outline at 3:1 on the plot", () => {
      const visuals = buildEvtxVisualTokens(theme);
      atLeast("exact connector", visuals.strengths.exact.border, tokens.colorNeutralBackground1, 3);
      atLeast("candidate connector", visuals.strengths.candidate.border, tokens.colorNeutralBackground1, 3);
      atLeast("not-linked outline", visuals.strengths.notCausal.border, tokens.colorNeutralBackground1, 3);
      for (const level of ["Critical", "Error", "Warning", "Information", "Verbose"] as const) {
        atLeast(`${level} ring`, visuals.levels[level].dotColor, tokens.colorNeutralBackground1, 3);
      }
    });

    it("paints the connectors, rings and outline with exactly those tokens", () => {
      const visuals = buildEvtxVisualTokens(theme);
      const items = [eventItem(1, T0, "error"), eventItem(2, T0 + 2_000), eventItem(3, T0 + 4_000)];
      const chain = chainOf(
        [synthetic("e1", rid(1), rid(2), "exact"), synthetic("e2", rid(2), rid(3), "candidate")],
        items,
      );
      draw(
        buildChainPlot({
          chain,
          itemsById: mapOf([...items, eventItem(9, T0 + 3_000)]),
          ...VIEW,
          nearby: [eventItem(9, T0 + 3_000)],
        }),
      );
      const strokes = Object.fromEntries(
        Array.from(document.querySelectorAll<SVGLineElement>("line[data-connector]")).map((line) => [
          line.getAttribute("data-strength"),
          line.style.stroke,
        ]),
      );
      expect(strokes).toEqual({
        exact: visuals.strengths.exact.border,
        candidate: visuals.strengths.candidate.border,
      });
      const error = requireFixture(document.querySelector<HTMLElement>(`[data-marker="${rid(1)}"]`));
      expect(error.firstElementChild?.getAttribute("style")).toContain(visuals.levels.Error.dotColor);
      const nearby = requireFixture(document.querySelector<HTMLElement>('[data-role="nearby"]'));
      expect((nearby.firstElementChild as HTMLElement).style.border).toContain(visuals.strengths.notCausal.border);
    });

    it("reads the lane labels, marker labels and axis at 4.5:1 on the plot", () => {
      const rail = pickRailTextColors(theme);
      atLeast("lane label", tokens.colorNeutralForeground2, tokens.colorNeutralBackground1, 4.5);
      atLeast("caption text", rail.cardSecondary, tokens.colorNeutralBackground1, 4.5);
      draw(exactPlot({ window: { startMs: T0 + 2_000, endMs: T0 + 3_000 } }));
      expect((document.querySelector("[data-lane-label]") as HTMLElement).style.color).toBe(
        tokens.colorNeutralForeground2,
      );
      for (const label of document.querySelectorAll<HTMLElement>("[data-marker-label]")) {
        expect(label.style.color).toBe(rail.cardSecondary);
      }
      expect(((document.querySelector("[data-axis]") as HTMLElement).firstElementChild as HTMLElement).style.color).toBe(
        rail.cardSecondary,
      );
    });
  },
);
