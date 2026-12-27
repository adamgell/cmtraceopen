import { Button, tokens } from "@fluentui/react-components";
import {
  CheckmarkCircle12Regular,
  DismissCircle12Regular,
  Warning12Regular,
  Warning16Regular,
} from "@fluentui/react-icons";
import { readableOn } from "../../lib/color-contrast";
import { getLogListMetrics, LOG_MONOSPACE_FONT_FAMILY } from "../../lib/log-accessibility";
import { getThemeById } from "../../lib/themes";
import { useUiStore } from "../../stores/ui-store";
import type { FactGroup } from "./dsregcmd-formatters";
import type { DsregcmdDiagnosticInsight } from "./types";

/** The rows of a group the page shows; the navigation's Facts count uses the same rule. */
export function getVisibleFactRows(group: FactGroup, showNotReported: boolean) {
  return showNotReported
    ? group.rows
    : group.rows.filter((row) => row.isNotReported !== true);
}

type Citation = "Warning" | "Error";

function rawKey(line: string): string {
  const colon = line.indexOf(":");
  return colon < 0 ? "" : line.slice(0, colon).trim();
}

function citedKeys(diagnostics: DsregcmdDiagnosticInsight[]) {
  const keys = new Map<string, Citation>();
  for (const { severity, evidence } of diagnostics) {
    if (severity !== "Warning" && severity !== "Error") continue;
    for (const line of evidence) {
      const key = rawKey(line);
      if (key && keys.get(key) !== "Error") keys.set(key, severity);
    }
  }
  return keys;
}

export function FactsSection({
  groups, diagnostics, showNotReported, setShowNotReported,
}: {
  groups: FactGroup[];
  diagnostics: DsregcmdDiagnosticInsight[];
  showNotReported: boolean;
  setShowNotReported: (show: boolean) => void;
}) {
  const fontSize = useUiStore((s) => getLogListMetrics(s.logListFontSize).fontSize);
  const citations = citedKeys(diagnostics);
  return (
    <section style={{ fontSize }}>
      <div style={{
        display: "flex", alignItems: "center", justifyContent: "space-between",
        gap: 8, flexWrap: "wrap", marginBottom: 12,
      }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 16, fontWeight: 600 }}>Facts</h2>
          <div style={{ color: tokens.colorNeutralForeground3, fontSize: fontSize - 1 }}>
            raw dsregcmd values, grouped · reference only
          </div>
        </div>
        <Button
          appearance={showNotReported ? "primary" : "secondary"}
          onClick={() => setShowNotReported(!showNotReported)}
        >
          {showNotReported ? "Hide not reported fields" : "Show not reported fields"}
        </Button>
      </div>
      <div style={{
        display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(min(100%, 300px), 1fr))",
        gap: 12, alignItems: "start",
      }}>
        {groups.map((group) => (
          <FactsTable key={group.id} group={group} citations={citations} showNotReported={showNotReported} />
        ))}
      </div>
    </section>
  );
}

const iconStyle = { verticalAlign: "middle", marginRight: 4 };
const toneIcons = {
  neutral: null,
  good: <CheckmarkCircle12Regular role="img" aria-label="Pass" style={iconStyle} />,
  warn: <Warning12Regular role="img" aria-label="Warn" style={iconStyle} />,
  bad: <DismissCircle12Regular role="img" aria-label="Bad" style={iconStyle} />,
};

const tones = {
  neutral: { color: tokens.colorNeutralForeground1, backgroundColor: tokens.colorNeutralCardBackground },
  good: { color: tokens.colorPaletteGreenForeground1, backgroundColor: tokens.colorPaletteGreenBackground1 },
  warn: { color: tokens.colorPaletteMarigoldForeground2, backgroundColor: tokens.colorPaletteYellowBackground1 },
  bad: { color: tokens.colorPaletteRedForeground1, backgroundColor: tokens.colorPaletteRedBackground1 },
};

function FactsTable({
  group, citations, showNotReported,
}: {
  group: FactGroup;
  citations: ReadonlyMap<string, Citation>;
  showNotReported: boolean;
}) {
  const { fluentTheme, severityPalette: { warning } } = useUiStore((s) => getThemeById(s.themeId));
  const card = fluentTheme.colorNeutralCardBackground;
  const fill = card === "transparent" ? fluentTheme.colorNeutralBackground1 : card;
  const preferred = fluentTheme.colorNeutralForeground3;
  const foreground = readableOn(fill, preferred, 4.5);
  const missingColor = foreground === preferred ? tokens.colorNeutralForeground3 : foreground;
  const visibleRows = getVisibleFactRows(group, showNotReported);
  const hiddenCount = group.rows.length - visibleRows.length;
  const border = `1px solid ${tokens.colorNeutralStroke2}`;
  const caption = { color: tokens.colorNeutralForeground3, fontSize: "max(9px, 1em - 2px)" };
  return (
    <section style={{
      border, backgroundColor: tokens.colorNeutralCardBackground,
      borderRadius: 6, overflow: "hidden", overflowWrap: "anywhere",
    }}>
      <div style={{ padding: "8px 12px", backgroundColor: tokens.colorNeutralBackground2, borderBottom: border }}>
        <h3 style={{ margin: 0, fontSize: "max(10px, 1em - 1px)", fontWeight: 600 }}>{group.title}</h3>
        <div style={caption}>{group.caption}</div>
      </div>
      {visibleRows.length === 0 ? (
        <div style={{ ...caption, padding: "8px 12px" }}>
          All fields in this group were not reported by dsregcmd for this capture.
        </div>
      ) : (
        <dl style={{ margin: 0, fontFamily: LOG_MONOSPACE_FONT_FAMILY, fontSize: "max(9px, 1em - 2px)" }}>
          {visibleRows.map((row) => {
            const citation = row.isNotReported && row.evidenceKey ? citations.get(row.evidenceKey) : undefined;
            const colors = citation
              ? { color: warning.text, backgroundColor: warning.background }
              : row.isNotReported
                ? { color: missingColor, backgroundColor: tokens.colorNeutralCardBackground }
                : tones[row.tone ?? "neutral"];
            return (
              <div key={row.label} style={{
                display: "grid", gridTemplateColumns: "minmax(0, 2fr) minmax(0, 3fr)",
                gap: 8, padding: "6px 12px", borderBottom: `1px solid ${tokens.colorNeutralStroke3}`,
              }}>
                <dt style={{ color: tokens.colorNeutralForeground2 }}>{row.label}</dt>
                <dd
                  aria-description={citation ? `Cited as evidence (${citation})` : undefined}
                  style={{
                    ...colors, margin: 0, textAlign: "right", justifySelf: "end", maxWidth: "100%",
                    fontWeight: 600, whiteSpace: "pre-wrap", borderRadius: 2,
                  }}
                >
                  {citation && <Warning16Regular aria-hidden style={iconStyle} />}
                  {!row.isNotReported && toneIcons[row.tone ?? "neutral"]}
                  {row.value}
                </dd>
              </div>
            );
          })}
        </dl>
      )}
      {hiddenCount > 0 && (
        <div style={{ ...caption, padding: "8px 12px" }}>
          {hiddenCount} not reported {hiddenCount === 1 ? "field" : "fields"} hidden.
        </div>
      )}
    </section>
  );
}
