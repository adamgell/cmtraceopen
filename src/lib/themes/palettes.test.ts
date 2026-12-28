import { parseSync, Visitor, type ESTree } from "vite";
import { describe, expect, it } from "vitest";

import { readableOn } from "../color-contrast";
import { getAllThemes } from "../themes";
import { themeSeverityPalettes } from "./palettes";
import type { ThemeId } from "./types";

const WCAG_AA_TEXT = 4.5;

// Use Vite's TSX parser so a border or an adjacent style can't stand in for
// the background of the element that actually paints this text.
function unpairedReads(sources: Record<string, string>): string[] {
  const violations: string[] = [];
  for (const [path, source] of Object.entries(sources)) {
    if (!/\b(?:severityPalette|LogSeverityPalette|themeSeverityPalettes)\b/.test(source)) continue;
    const { program, errors } = parseSync(path, source);
    expect(errors).toEqual([]);
    const code = (node: ESTree.Node) => source.slice(node.start, node.end);
    const paired = new Set<number>();
    function staticName(key: ESTree.Node, computed = false): string | undefined {
      if (key.type === "Identifier" && !computed) return key.name;
      if (key.type === "Literal" && typeof key.value === "string") return key.value;
      return undefined;
    }
    function pair(fg?: ESTree.Node, bg?: ESTree.Node) {
      if (fg?.type !== "MemberExpression" || bg?.type !== "MemberExpression") return;
      if (staticName(bg.property, bg.computed) === "background" && code(fg.object) === code(bg.object)) {
        paired.add(fg.start);
      }
    }
    const logRow = path.endsWith("/log-view/LogRow.tsx");
    const eventLog = path.endsWith("/event-log/evtx-visual-tokens.ts");
    const isInk = (key: ESTree.Node) => /^(?:text|foreground)$/.test(staticName(key) ?? "");
    new Visitor({
      ObjectExpression(node) {
        const fields = new Map<string, ESTree.Node>();
        for (const p of node.properties) {
          const name = p.type === "Property" ? staticName(p.key, p.computed) : undefined;
          if (p.type !== "Property" || name === undefined) {
            // A spread or dynamic key may replace any earlier field.
            fields.clear();
            continue;
          }
          if (name === "background") fields.delete("backgroundColor");
          fields.set(name, p.value);
        }
        pair(fields.get("color"), fields.get("backgroundColor"));
        pair(fields.get("rowText"), fields.get("rowBackground"));
        pair(fields.get("foreground"), fields.get("background"));
        const stroke = fields.get("border");
        if (eventLog && stroke && code(stroke) === "palette.warning.text") paired.add(stroke.start);
        const dot = fields.get("backgroundColor");
        if (logRow && dot && code(dot) === "pair.text" && fields.has("boxShadow")) paired.add(dot.start);
      },
      JSXOpeningElement(node) {
        if (code(node.name) !== "StatCard") return;
        const attrs = new Map<string, ESTree.Node>();
        for (const attr of node.attributes) {
          if (attr.type === "JSXSpreadAttribute") {
            attrs.clear();
          } else if (attr.value?.type === "JSXExpressionContainer") {
            attrs.set(code(attr.name), attr.value.expression);
          } else {
            attrs.delete(code(attr.name));
          }
        }
        pair(attrs.get("color"), attrs.get("bgColor"));
      },
      CallExpression(node) {
        if (code(node.callee) === "readableOn") pair(node.arguments[1], node.arguments[0]);
      },
      VariableDeclarator(node) {
        const expr = node.init;
        if (logRow && code(node.id) === "preferred" && expr?.type === "ConditionalExpression" &&
            code(expr.alternate) === "pair.text") paired.add(expr.alternate.start);
      },
      ObjectPattern(node) {
        for (const p of node.properties) {
          if (p.type === "Property" && isInk(p.key)) violations.push(path + " " + code(p));
        }
      },
      MemberExpression(node) {
        if (!isInk(node.property) || paired.has(node.start)) return;
        // Event Log words and selections have separate surface contrast tests.
        if (eventLog && ["eventLog.text", "selection.foreground"].includes(code(node))) return;
        violations.push(path + " " + code(node));
      },
    }).visit(program);
  }
  return violations;
}

it.each([
  "const style = { color: severityPalette[kind].text, backgroundColor: severityPalette[kind].background };",
  `const style = { color: severityPalette[kind]["text"], backgroundColor: severityPalette[kind]["background"] };`,
  `const style = { "color": severityPalette.error.text, 'backgroundColor': severityPalette.error.background };`,
  `const style = { ...defaults, ["color"]: severityPalette.error.text, ['backgroundColor']: severityPalette.error.background };`,
  "const style = { ...defaults, color: severityPalette.error.text, backgroundColor: severityPalette.error.background };",
  "const card = <StatCard {...defaults} color={severityPalette.warning.text} bgColor={severityPalette.warning.background} />;",
])("allows a paired indexed severity style in %s", (source) => {
  expect(unpairedReads({ "/src/example.tsx": source })).toEqual([]);
});

it.each([
  `...{ backgroundColor: "#ffffff" }`,
  "...overrides",
  `[key]: "#ffffff"`,
  `["backgroundColor"]: "#ffffff"`,
  `background: "#ffffff"`,
])("rejects a severity fill followed by %s", (override) => {
  const source = `const style = { color: severityPalette.error.text, backgroundColor: severityPalette.error.background, ${override} };`;
  expect(unpairedReads({ "/src/example.tsx": source })).toEqual(["/src/example.tsx severityPalette.error.text"]);
});

it.each([
  "const card = <StatCard color={severityPalette.warning.text} bgColor={severityPalette.warning.background} {...overrides} />;",
  "const card = <StatCard color={severityPalette.warning.text} {...overrides} bgColor={severityPalette.warning.background} />;",
  'const card = <StatCard color={severityPalette.warning.text} bgColor={severityPalette.warning.background} bgColor="#ffffff" />;',
  "const style = { color: severityPalette.error.text, [backgroundColor]: severityPalette.error.background };",
  "const style = { color: severityPalette.error.text, backgroundColor: severityPalette.error[background] };",
  "const { text } = severityPalette.error; const style = { color: text };",
  "const { foreground: ink } = severityPalette.status.warning; const style = { color: ink };",
  "const style = { color: severityPalette.error.text, borderColor: severityPalette.error.background };",
  "const style = { color: severityPalette[kind]['text'] };",
  "const style = { color: severityPalette.error.text }; const other = { backgroundColor: severityPalette.error.background };",
])("rejects standalone severity reads in %s", (source) => {
  expect(unpairedReads({ "/src/example.tsx": source })).not.toEqual([]);
});

it("keeps severity foreground and background on the same surface", () => {
  const sources = import.meta.glob<string>(["/src/**/*.{ts,tsx}", "!/src/**/*.test.*"], {
    query: "?raw", import: "default", eager: true,
  });
  expect(unpairedReads(sources)).toEqual([]);
});

function relativeLuminance(hex: string): number {
  const match = /^#([0-9a-f]{6})$/i.exec(hex);
  if (!match) throw new Error(`Expected #RRGGBB, got ${hex}`);
  const channels = [0, 2, 4].map((offset) => {
    const value = parseInt(match[1].slice(offset, offset + 2), 16) / 255;
    return value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}

function contrastRatio(foreground: string, background: string): number {
  const a = relativeLuminance(foreground);
  const b = relativeLuminance(background);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

// CIE L*a*b* (D65) so "reads red" and "visibly different" are perceptual checks.
function hexToLab(hex: string): { l: number; a: number; b: number } {
  const match = /^#([0-9a-f]{6})$/i.exec(hex);
  if (!match) throw new Error(`Expected #RRGGBB, got ${hex}`);
  const [r, g, b] = [0, 2, 4].map((offset) => {
    const value = parseInt(match[1].slice(offset, offset + 2), 16) / 255;
    return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
  });
  const x = (0.4124564 * r + 0.3575761 * g + 0.1804375 * b) / 0.95047;
  const y = 0.2126729 * r + 0.7151522 * g + 0.072175 * b;
  const z = (0.0193339 * r + 0.119192 * g + 0.9503041 * b) / 1.08883;
  const f = (t: number) => (t > 216 / 24389 ? Math.cbrt(t) : (24389 / 27 * t + 16) / 116);
  const [fx, fy, fz] = [f(x), f(y), f(z)];
  return { l: 116 * fy - 16, a: 500 * (fx - fy), b: 200 * (fy - fz) };
}

function chroma(hex: string): number {
  const { a, b } = hexToLab(hex);
  return Math.hypot(a, b);
}

function hue(hex: string): number {
  const { a, b } = hexToLab(hex);
  return ((Math.atan2(b, a) * 180) / Math.PI + 360) % 360;
}

function deltaE76(first: string, second: string): number {
  const x = hexToLab(first);
  const y = hexToLab(second);
  return Math.hypot(x.l - y.l, x.a - y.a, x.b - y.b);
}

/** Red family in Lab hue degrees: [345, 360] or [0, 50]. */
function isRed(hex: string): boolean {
  const h = hue(hex);
  return (h >= 345 || h <= 50) && chroma(hex) >= MIN_RED_CHROMA;
}

const MIN_RED_CHROMA = 30;
const MIN_ROW_DELTA_E = 10;

const themeIds = Object.keys(themeSeverityPalettes) as ThemeId[];
// Every kind LogRow.tsx renders from the palette (rowStyle and the dot color).
const rowKinds = ["error", "warning", "info", "success"] as const;

// Every unordered pair of row kinds must be distinguishable at a glance.
const rowKindPairs = rowKinds.flatMap((first, index) =>
  rowKinds.slice(index + 1).map((second) => [first, second] as const),
);

it.each(getAllThemes())("$id has seven distinct sequential fills with readable labels", (theme) => {
  const steps = theme.severityPalette.sequential;
  expect(steps).toEqual(expect.any(Array));
  expect(steps).toHaveLength(7);
  const direction = theme.colorScheme === "light" ? -1 : 1;
  for (const [index, fill] of steps.entries()) {
    const label = readableOn(fill, theme.fluentTheme.colorNeutralForeground1);
    expect(contrastRatio(label, fill), fill).toBeGreaterThanOrEqual(WCAG_AA_TEXT);
    if (index === 0) continue;
    const previous = steps[index - 1];
    const pair = `${previous} to ${fill}`;
    expect(direction * (hexToLab(fill).l - hexToLab(previous).l), pair).toBeGreaterThan(0);
    expect(deltaE76(previous, fill), pair).toBeGreaterThanOrEqual(MIN_ROW_DELTA_E);
  }
});

describe("theme severity row palettes", () => {
  describe.each(themeIds)("%s", (themeId) => {
    const palette = themeSeverityPalettes[themeId];

    it.each(rowKinds)("%s row text meets WCAG AA against its row background", (kind) => {
      const { text, background } = palette[kind];
      expect(contrastRatio(text, background)).toBeGreaterThanOrEqual(WCAG_AA_TEXT);
    });

    it.each(rowKindPairs)("%s and %s rows are visually distinct", (first, second) => {
      expect(palette[first]).not.toEqual(palette[second]);
      const look = Math.max(
        deltaE76(palette[first].text, palette[second].text),
        deltaE76(palette[first].background, palette[second].background),
      );
      expect(look).toBeGreaterThanOrEqual(MIN_ROW_DELTA_E);
    });

    it("error row reads red (text or background in the red family)", () => {
      const { text, background } = palette.error;
      expect(isRed(text) || isRed(background)).toBe(true);
    });
  });
});
