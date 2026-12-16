import { render } from "@testing-library/react";
import type { ComponentProps } from "react";
import { describe, it, expect, vi } from "vitest";
import { LogRow } from "./LogRow";
import { getColumnDef } from "../../lib/column-config";
import { themeSeverityPalettes } from "../../lib/themes/palettes";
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
    "isFindMatch" | "isSelected" | "severityPalette" | "isMultiSelected" | "marker"
  >> = {},
) {
  const palette = themeSeverityPalettes.light;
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
      severityPalette={palette}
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
  const background = cssColorChannels(row.style.backgroundColor);
  if (!row.style.backgroundImage) return toHex(background);

  // The previous highlight painted a flat color as a gradient with two identical stops.
  const overlay = row.style.backgroundImage.match(/^linear-gradient\((rgba\([^)]+\)), \1\)$/)?.[1];
  if (!overlay) throw new Error(`Unexpected row fill: ${row.style.backgroundImage}`);
  const [red, green, blue, alpha] = cssColorChannels(overlay);
  const tint = [red, green, blue];
  return toHex(background.map((channel, index) => channel * (1 - alpha) + tint[index] * alpha));
}

describe.each(Object.entries(themeSeverityPalettes))("Find match contrast in %s", (_theme, palette) => {
  it.each(["Error", "Warning", "Info", "Success"] as const)(
    "keeps %s row text at a 4.5:1 contrast ratio",
    (severity) => {
      const plain = renderRow(severity, {}, { severityPalette: palette });
      const match = renderRow(severity, {}, { isFindMatch: true, severityPalette: palette });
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
