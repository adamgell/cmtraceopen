import { getThemeById } from "../../lib/themes";
import { useUiStore } from "../../stores/ui-store";
import type { ReactNode } from "react";
import { tokens } from "@fluentui/react-components";
import type { FactRow } from "./dsregcmd-formatters";

export function StatCard({
  title,
  value,
  caption,
  tone = "neutral",
}: {
  title: string;
  value: string;
  caption: string;
  tone?: "neutral" | "good" | "warn" | "bad";
}) {
  const tones = {
    neutral: { border: tokens.colorNeutralStroke2, background: tokens.colorNeutralCardBackground, value: tokens.colorNeutralForeground1 },
    good: { border: tokens.colorPaletteGreenBorder2, background: tokens.colorPaletteGreenBackground1, value: tokens.colorPaletteGreenForeground1 },
    warn: { border: tokens.colorPaletteYellowBorder2, background: tokens.colorPaletteYellowBackground1, value: tokens.colorPaletteMarigoldForeground2 },
    bad: { border: tokens.colorPaletteRedBorder2, background: tokens.colorPaletteRedBackground1, value: tokens.colorPaletteRedForeground1 },
  } as const;

  const colors = tones[tone];

  return (
    <div
      style={{
        border: `1px solid ${colors.border}`,
        backgroundColor: colors.background,
        padding: "12px",
        minWidth: 0,
        borderRadius: "8px",
      }}
    >
      <div
        style={{
          fontSize: "11px",
          color: tokens.colorNeutralForeground3,
          textTransform: "uppercase",
          letterSpacing: "0.04em",
        }}
      >
        {title}
      </div>
      <div
        style={{
          marginTop: "6px",
          fontSize: "20px",
          fontWeight: 700,
          color: colors.value,
          lineHeight: 1.2,
        }}
      >
        {value}
      </div>
      <div
        style={{
          marginTop: "6px",
          fontSize: "12px",
          color: tokens.colorNeutralForeground2,
          lineHeight: 1.45,
        }}
      >
        {caption}
      </div>
    </div>
  );
}

export function SectionFrame({
  title,
  caption,
  children,
}: {
  title: string;
  caption: string;
  children: ReactNode;
}) {
  return (
    <section
      style={{
        border: `1px solid ${tokens.colorNeutralStroke2}`,
        backgroundColor: tokens.colorNeutralCardBackground,
        borderRadius: "8px",
        overflow: "hidden",
        flexShrink: 0,
      }}
    >
      <div style={{ padding: "12px 12px", backgroundColor: tokens.colorNeutralBackground3 }}>
        <h2 style={{ margin: 0, fontSize: "14px", fontWeight: 700, color: tokens.colorNeutralForeground1 }}>
          {title}
        </h2>
        <div style={{ marginTop: "4px", fontSize: "12px", color: tokens.colorNeutralForeground3 }}>
          {caption}
        </div>
      </div>
      <div style={{ borderTop: `1px solid ${tokens.colorNeutralStroke2}` }} />
      <div style={{ padding: "12px" }}>{children}</div>
    </section>
  );
}

export function EmptyWorkspace({ title, body }: { title: string; body: string }) {
  return (
    <div
      style={{
        margin: "20px",
        border: `1px dashed ${tokens.colorNeutralStroke2}`,
        backgroundColor: tokens.colorNeutralBackground3,
        padding: "24px",
        color: tokens.colorNeutralForeground2,
        borderRadius: "8px",
      }}
    >
      <div style={{ fontSize: "18px", fontWeight: 700, color: tokens.colorNeutralForeground1 }}>
        {title}
      </div>
      <div style={{ marginTop: "8px", fontSize: "13px", lineHeight: 1.6 }}>
        {body}
      </div>
    </div>
  );
}

export function useEvidenceColors() {
  const severity = useUiStore((s) => getThemeById(s.themeId).severityPalette);
  return {
    neutral: {
      border: tokens.colorNeutralStroke1,
      color: tokens.colorNeutralForeground2,
      backgroundColor: tokens.colorNeutralBackground3,
    },
    good: {
      border: tokens.colorPaletteGreenBackground3,
      color: tokens.colorPaletteGreenForeground1,
      backgroundColor: tokens.colorPaletteGreenBackground1,
    },
    warn: {
      border: tokens.colorPaletteMarigoldForeground2,
      color: severity.warning.text,
      backgroundColor: severity.warning.background,
    },
    bad: {
      border: tokens.colorPaletteRedBorder2,
      color: severity.error.text,
      backgroundColor: severity.error.background,
    },
  };
}

export function FlowBox({
  title,
  detail,
  tone = "neutral",
}: {
  title: string;
  detail: string;
  tone?: FactRow["tone"];
}) {
  const palette = useEvidenceColors()[tone];
  return (
    <div
      data-tone={tone}
      style={{
        backgroundColor: tokens.colorNeutralCardBackground,
        border: `1px solid ${tokens.colorNeutralStroke2}`,
        borderLeft: `3px solid ${palette.border}`,
        borderRadius: 6,
        padding: "12px 14px",
        overflowWrap: "anywhere",
      }}
    >
      <h3 style={{ margin: 0, fontSize: 13, fontWeight: 600, color: tokens.colorNeutralForeground1 }}>
        {title}
      </h3>
      <div style={{ marginTop: 6, fontSize: 12, color: tokens.colorNeutralForeground2, lineHeight: 1.5 }}>
        {detail}
      </div>
    </div>
  );
}
