import { tokens } from "@fluentui/react-components";
import { useLayoutEffect, useRef } from "react";
import { LOG_MONOSPACE_FONT_FAMILY } from "../../lib/log-accessibility";

export function rawKey(line: string): string {
  const colon = line.indexOf(":");
  return colon < 0 ? "" : line.slice(0, colon).trim();
}

export function indexRawLines(input: string) {
  const lines = input.split(/\r\n?|\n/);
  const byKey = new Map<string, number[]>();
  lines.forEach((line, index) => {
    const key = rawKey(line);
    if (!key) return;
    const existing = byKey.get(key);
    if (existing) existing.push(index);
    else byKey.set(key, [index]);
  });
  return { lines, byKey };
}

interface DsregcmdRawInputProps {
  lines: readonly string[];
  highlighted: ReadonlySet<number>;
}

export function DsregcmdRawInput({ lines, highlighted }: DsregcmdRawInputProps) {
  const firstMatch = useRef<HTMLLIElement>(null);
  const firstIndex = highlighted.size ? lines.findIndex((_, index) => highlighted.has(index)) : -1;

  useLayoutEffect(() => {
    const row = firstMatch.current;
    if (!row) return;
    row.focus({ preventScroll: true });
    row.scrollIntoView?.({ block: "center" });
  }, [highlighted, firstIndex]);

  return (
    <section
      aria-label="Raw input"
      tabIndex={0}
      style={{
        marginTop: 12,
        maxHeight: 400,
        overflow: "auto",
        border: `1px solid ${tokens.colorNeutralStroke2}`,
        borderRadius: tokens.borderRadiusMedium,
        backgroundColor: tokens.colorNeutralBackground2,
      }}
    >
      <ol
        role="list"
        style={{
          listStyle: "none",
          margin: 0,
          padding: 0,
          fontFamily: LOG_MONOSPACE_FONT_FAMILY,
          fontSize: tokens.fontSizeBase200,
          lineHeight: "20px",
        }}
      >
        {lines.map((line, index) => {
          const selected = highlighted.has(index);
          const first = index === firstIndex;
          return (
            <li
              key={index}
              ref={first ? firstMatch : undefined}
              tabIndex={first ? -1 : undefined}
              style={{
                display: "flex",
                gap: 12,
                padding: "2px 12px",
                backgroundColor: selected ? tokens.colorPaletteBlueBackground2 : undefined,
                boxShadow: selected ? `inset 3px 0 ${tokens.colorPaletteBlueBorderActive}` : undefined,
                color: selected ? tokens.colorPaletteBlueForeground2 : tokens.colorNeutralForeground1,
              }}
            >
              <span
                aria-hidden="true"
                style={{
                  flexShrink: 0,
                  width: `${String(lines.length).length + 1}ch`,
                  textAlign: "right",
                  fontFamily: tokens.fontFamilyNumeric,
                  fontVariantNumeric: "tabular-nums",
                  color: tokens.colorNeutralForeground3,
                  userSelect: "none",
                }}
              >
                {index + 1}
              </span>
              <span style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", minWidth: 0 }}>
                {selected ? <mark style={{ background: "transparent", color: "inherit" }}>{line}</mark> : line}
              </span>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
