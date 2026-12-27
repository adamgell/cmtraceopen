import type { ReactNode } from "react";
import { tokens } from "@fluentui/react-components";
import type { FactRow } from "./dsregcmd-formatters";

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
        <div style={{ fontSize: "14px", fontWeight: 700, color: tokens.colorNeutralForeground1 }}>
          {title}
        </div>
        <div style={{ marginTop: "4px", fontSize: "12px", color: tokens.colorNeutralForeground3 }}>
          {caption}
        </div>
      </div>
      <div style={{ borderTop: `1px solid ${tokens.colorNeutralStroke2}` }} />
      <div style={{ padding: "12px" }}>{children}</div>
    </section>
  );
}

export function EmptyWorkspace({
  title,
  body,
  children,
}: {
  title: string;
  body: string;
  children?: ReactNode;
}) {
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
      {children}
    </div>
  );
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
  const colors = {
    neutral: { border: tokens.colorNeutralStroke2, background: tokens.colorNeutralCardBackground, text: tokens.colorNeutralForeground1 },
    good: { border: tokens.colorPaletteGreenBorder2, background: tokens.colorPaletteGreenBackground1, text: tokens.colorPaletteGreenForeground1 },
    warn: { border: tokens.colorPaletteYellowBorder2, background: tokens.colorPaletteYellowBackground1, text: tokens.colorPaletteMarigoldForeground2 },
    bad: { border: tokens.colorPaletteRedBorder2, background: tokens.colorPaletteRedBackground1, text: tokens.colorPaletteRedForeground1 },
  } as const;
  const palette = colors[tone ?? "neutral"];

  return (
    <div
      style={{
        flex: 1,
        minWidth: "180px",
        border: `1px solid ${palette.border}`,
        backgroundColor: palette.background,
        padding: "12px",
        borderRadius: "8px",
      }}
    >
      <div style={{ fontSize: "12px", fontWeight: 700, color: palette.text }}>
        {title}
      </div>
      <div
        style={{
          marginTop: "6px",
          fontSize: "12px",
          color: tokens.colorNeutralForeground2,
          lineHeight: 1.5,
        }}
      >
        {detail}
      </div>
    </div>
  );
}
