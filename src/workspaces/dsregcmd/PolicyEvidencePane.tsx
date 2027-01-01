import type { ReactNode } from "react";
import { tokens } from "@fluentui/react-components";
import type { FactRow } from "./dsregcmd-formatters";
import { useDsregcmdPalette } from "./use-dsregcmd-palette";

export function SectionFrame({
  title,
  caption,
  children,
}: {
  title: string;
  caption: string;
  children: ReactNode;
}) {
  const { neutralHeading } = useDsregcmdPalette();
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
        <div style={{ fontSize: "14px", fontWeight: 700, color: neutralHeading }}>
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
  const { chipStyles, neutralHeading } = useDsregcmdPalette();
  const palette = chipStyles[tone];
  const headingColor = tone === "neutral" ? neutralHeading : palette.color;
  const frame = `1px solid ${tokens.colorNeutralStroke2}`;

  return (
    <div
      style={{
        flex: 1,
        minWidth: "min(180px, 100%)",
        boxSizing: "border-box",
        overflowWrap: "anywhere",
        borderTop: frame,
        borderRight: frame,
        borderBottom: frame,
        borderLeftStyle: "solid",
        borderLeftWidth: "3px",
        borderLeftColor: palette.borderColor,
        backgroundColor: palette.backgroundColor,
        color: palette.color,
        padding: "12px 14px",
        borderRadius: "6px",
      }}
    >
      <div style={{ fontSize: "12px", fontWeight: 700, color: headingColor }}>
        {title}
      </div>
      <div
        style={{
          marginTop: "6px",
          fontSize: "12px",
          lineHeight: 1.5,
        }}
      >
        {detail}
      </div>
    </div>
  );
}
