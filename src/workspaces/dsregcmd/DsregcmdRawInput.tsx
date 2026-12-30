import { tokens } from "@fluentui/react-components";
import { memo, useLayoutEffect, useRef, type CSSProperties } from "react";
import { LOG_MONOSPACE_FONT_FAMILY } from "../../lib/log-accessibility";

function rawKey(line: string): string {
  const colon = line.indexOf(":");
  return colon < 0 ? "" : line.slice(0, colon).trim();
}

export function indexRawInput(input: string) {
  const lines = input.split(/\r\n?|\n/);
  const keys = new Set<string>();
  for (const line of lines) {
    const key = rawKey(line);
    if (key) keys.add(key);
  }

  return {
    lines,
    hasMatch(evidence: readonly string[]) {
      return evidence.some((item) => keys.has(rawKey(item)));
    },
    matchingLines(evidence: readonly string[]) {
      const wanted = new Set(evidence.map(rawKey).filter(Boolean));
      const matches = new Set<number>();
      // Insertion order gives the first source line even when evidence is reordered.
      lines.forEach((line, index) => {
        if (wanted.has(rawKey(line))) matches.add(index);
      });
      return matches;
    },
  };
}

const rowStyle: CSSProperties = {
  display: "flex",
  gap: 12,
  padding: "2px 12px",
  color: tokens.colorNeutralForeground1,
};

const selectedStyle: CSSProperties = {
  ...rowStyle,
  backgroundColor: tokens.colorPaletteBlueBackground2,
  boxShadow: `inset 3px 0 ${tokens.colorPaletteBlueBorderActive}`,
  color: tokens.colorPaletteBlueForeground2,
  outlineOffset: -2,
};

const contentStyle: CSSProperties = {
  minWidth: 0,
  whiteSpace: "pre-wrap",
  overflowWrap: "anywhere",
  backgroundColor: "transparent",
  color: "inherit",
};

interface DsregcmdRawInputProps {
  lines: readonly string[];
  highlighted?: ReadonlySet<number>;
  fontSize: number;
}

export const DsregcmdRawInput = memo(function DsregcmdRawInput({
  lines, highlighted, fontSize,
}: DsregcmdRawInputProps) {
  const firstMatch = useRef<HTMLLIElement>(null);
  const firstIndex = highlighted?.values().next().value;
  useLayoutEffect(() => {
    const row = firstMatch.current;
    if (!row) return;
    row.focus({ preventScroll: true });
    row.scrollIntoView?.({ block: "center", inline: "nearest" });
  }, [highlighted]);

  const numberStyle: CSSProperties = {
    flexShrink: 0,
    width: `${String(lines.length).length + 1}ch`,
    textAlign: "right",
    fontFamily: tokens.fontFamilyNumeric,
    fontVariantNumeric: "tabular-nums",
    color: tokens.colorNeutralForeground3,
    userSelect: "none",
  };

  return (
    <section
      aria-label="Raw input"
      tabIndex={0}
      style={{
        marginTop: 12,
        height: "clamp(220px, 45vh, 400px)",
        minHeight: 220,
        resize: "vertical",
        overflow: "auto",
        border: `1px solid ${tokens.colorNeutralStroke2}`,
        borderRadius: tokens.borderRadiusMedium,
        backgroundColor: tokens.colorNeutralBackground2,
        userSelect: "text",
      }}
    >
      <ol
        role="list"
        style={{
          margin: 0,
          padding: 0,
          listStyle: "none",
          fontFamily: LOG_MONOSPACE_FONT_FAMILY,
          fontSize,
          lineHeight: 1.5,
        }}
      >
        {lines.map((line, index) => {
          const selected = highlighted?.has(index);
          const first = index === firstIndex;
          const Content = selected ? "mark" : "span";
          return (
            <li
              key={index}
              ref={first ? firstMatch : undefined}
              tabIndex={first ? -1 : undefined}
              style={selected ? selectedStyle : rowStyle}
            >
              <span aria-hidden="true" style={numberStyle}>{index + 1}</span>
              <Content style={contentStyle}>{line}</Content>
            </li>
          );
        })}
      </ol>
    </section>
  );
});
