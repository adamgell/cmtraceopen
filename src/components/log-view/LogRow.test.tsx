import { render } from "@testing-library/react";
import type { ComponentProps } from "react";
import { describe, it, expect, vi } from "vitest";
import { LogRow } from "./LogRow";
import { getColumnDef } from "../../lib/column-config";
import { getAllThemes, lightTheme } from "../../lib/themes";
import { contrastRatio } from "../../lib/color-contrast";
import type { LogEntry, Severity } from "../../types/log";

function makeEntry(severity: Severity, id = 1): LogEntry {
  return {
    id,
    lineNumber: id,
    message: `message ${id}`,
    component: null,
    timestamp: null,
    timestampDisplay: null,
    severity,
    thread: null,
    threadDisplay: null,
    sourceFile: null,
    format: "Ccm",
    filePath: "/test.log",
    timezoneOffset: null,
  };
}

const visibleColumns = [getColumnDef("severity")!, getColumnDef("message")!];

function renderRow(
  severity: Severity,
  overrides: Partial<LogEntry> = {},
  options: Partial<Pick<
    ComponentProps<typeof LogRow>,
    "isFindMatch" | "isSelected" | "theme" | "isMultiSelected" | "marker"
    | "isCorrelated" | "correlationColor" | "mergeFileColor"
  >> = {},
) {
  const { container } = render(
    <LogRow
      entry={{ ...makeEntry(severity), ...overrides }}
      rowDomId="row-1"
      isSelected={false}
      isFindMatch={false}
      visibleColumns={visibleColumns}
      gridTemplateColumns="40px 1fr"
      listFontSize={13}
      rowLineHeight={18}
      logTextLineLimit={1}
      theme={lightTheme}
      highlightText=""
      highlightCaseSensitive={false}
      onClick={vi.fn()}
      onContextMenu={vi.fn()}
      {...options}
    />
  );
  return container.querySelector('[role="option"]') as HTMLElement;
}

function cssColorChannels(color: string): number[] {
  const channels = color.match(/^rgba?\(([\d.,\s]+)\)$/)?.[1];
  if (!channels) throw new Error(`Expected an rgb() or rgba() color, got ${color}`);
  return channels.split(",").map(Number);
}

function toHex(channels: number[]): string {
  return `#${channels.map((channel) => Math.round(channel).toString(16).padStart(2, "0")).join("")}`;
}

function rowFillHex(row: HTMLElement): string {
  let fill = cssColorChannels(row.style.backgroundColor);
  const layers = row.style.backgroundImage;
  if (!layers || layers === "none") return toHex(fill);
  for (const layer of layers.split(/,\s*(?=linear-gradient\()/).reverse()) {
    const stop = /^linear-gradient\((.+),\s*\1\)$/.exec(layer)?.[1];
    if (!stop) throw new Error("Unexpected row fill " + layer);
    const sample = document.createElement("span");
    sample.style.color = stop;
    const tint = cssColorChannels(sample.style.color);
    const alpha = tint[3] ?? 1;
    fill = fill.map((channel, i) => channel * (1 - alpha) + tint[i] * alpha);
  }
  return toHex(fill);
}

describe("Solarized Dark Warning overlays", () => {
  const theme = getAllThemes().find(({ id }) => id === "solarized-dark");
  if (!theme) throw new Error("Expected the Solarized Dark theme");
  const marker = { lineId: 1, category: "confirmed", color: "#4ade80", added: "2026-01-01T00:00:00Z" };
  const mergeFileColor = theme.severityPalette.mergeColors[0];
  const correlation = { isCorrelated: true, correlationColor: mergeFileColor, mergeFileColor };

  it.each([
    ["Confirmed marker", { marker }],
    ["correlation", correlation],
    ["multi-selection", { isMultiSelected: true }],
    ["Confirmed marker and multi-selection", { marker, isMultiSelected: true }],
    ["correlation and multi-selection", { ...correlation, isMultiSelected: true }],
  ] as const)("keeps the message and severity dot readable with %s", (_, options) => {
    const row = renderRow("Warning", {}, { theme, ...options });
    const fill = rowFillHex(row);
    expect(fill.toLowerCase()).not.toBe(theme.severityPalette.warning.background.toLowerCase());
    const message = row.querySelector<HTMLElement>(".col-message");
    const dot = row.querySelector<HTMLElement>('[aria-label="Warning"] > span');
    if (!message) throw new Error("Expected the Warning row message");
    if (!dot) throw new Error("Expected the Warning severity dot");
    const dotStyle = getComputedStyle(dot);
    const dotColor = dotStyle.backgroundColor.toLowerCase() === "currentcolor"
      ? dotStyle.color : dotStyle.backgroundColor;
    expect.soft(contrastRatio(toHex(cssColorChannels(getComputedStyle(message).color)), fill)).toBeGreaterThanOrEqual(4.5);
    expect.soft(contrastRatio(toHex(cssColorChannels(dotColor)), fill)).toBeGreaterThanOrEqual(3);
  });
});

describe.each(getAllThemes())("Log row contrast in $id", (theme) => {
  it.each([false, true])("keeps the selected text and dot visible with Find match %s", (isFindMatch) => {
    const row = renderRow("Info", {}, { theme, isSelected: true, isFindMatch });
    const foreground = toHex(cssColorChannels(row.style.color));
    expect(contrastRatio(foreground, theme.fluentTheme.colorBrandBackground)).toBeGreaterThanOrEqual(4.5);
    const dot = row.querySelector<HTMLElement>('[aria-label="Info"] > span');
    if (!dot) throw new Error("Expected the Info severity dot");
    expect(dot.style.backgroundColor.toLowerCase()).toBe("currentcolor");
  });

  it.each(["Error", "Warning", "Info", "Success"] as const)(
    "keeps %s row text at a 4.5:1 contrast ratio",
    (severity) => {
      const plain = renderRow(severity, {}, { theme });
      const match = renderRow(severity, {}, { isFindMatch: true, theme });
      const background = rowFillHex(match);
      expect(contrastRatio(toHex(cssColorChannels(match.style.color)), background)).toBeGreaterThanOrEqual(4.5);
      expect(background).toBe(rowFillHex(plain));
      expect(match.style.color).toBe(plain.style.color);
      expect(match.style.boxShadow).not.toBe(plain.style.boxShadow);
    },
  );
});

it("shows the Find match alongside the marker and multi-selection treatments", () => {
  const marker = { lineId: 1, category: "bug", color: "#ef4444", added: "2026-01-01T00:00:00Z" };
  const plain = renderRow("Error", {}, { marker, isMultiSelected: true });
  const match = renderRow("Error", {}, { marker, isMultiSelected: true, isFindMatch: true });

  expect(match.style.boxShadow).toContain(plain.style.boxShadow);
  expect(match.style.boxShadow).not.toBe(plain.style.boxShadow);
  expect(match.style.backgroundImage).toBe(plain.style.backgroundImage);
  expect(match.style.outline).toBe(plain.style.outline);
});

it("keeps the active selection's styling when the row is a Find match", () => {
  const plain = renderRow("Error", {}, { isSelected: true });
  const match = renderRow("Error", {}, { isSelected: true, isFindMatch: true });
  expect(match.style.cssText).toBe(plain.style.cssText);
});

describe("LogRow severity rendering", () => {
  it("renders a Success row with the theme's green background and text", () => {
    const row = renderRow("Success");
    // light palette success = { background: "#DCFCE7", text: "#14532D" }
    expect(row.style.backgroundColor).toBe("rgb(220, 252, 231)");
    expect(row.style.color).toBe("rgb(20, 83, 45)");
  });

  it("labels the severity cell as Success for accessibility", () => {
    const row = renderRow("Success");
    expect(row.querySelector('[aria-label="Success"]')).not.toBeNull();
  });

  it("keeps Info rows on the neutral info background (not green)", () => {
    const row = renderRow("Info");
    // light palette info = { background: "#FFFFFF", text: "#111827" }
    expect(row.style.backgroundColor).toBe("rgb(255, 255, 255)");
  });
});

 it("identifies incomplete records without changing their raw message", () => {
   // Sanitized IME orphan suffix shape; values and payload are synthetic.
   const raw = '  suffix]LOG]!><component="Synthetic">  ';
   const row = renderRow("Info", { tags: ["cmtrace:unparsed-ime-record"], format: "Plain", message: raw });
   expect(row.querySelector('[aria-label="Unparsed"]')).not.toBeNull();
   expect(row.textContent).toContain("[Unparsed record]");
   expect(row.querySelector(".col-message")?.textContent).toContain(raw);
 });

it("does not treat arbitrary structured-log tags as IME framing diagnostics", () => {
  const row = renderRow("Info", { tags: ["cmtrace:unparsed-ime-record"], format: "CmtLog" });
  expect(row.textContent).not.toContain("[Unparsed record]");
});
