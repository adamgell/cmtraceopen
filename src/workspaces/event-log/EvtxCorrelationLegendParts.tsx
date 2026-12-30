import type { ReactNode } from "react";
import { useEvtxVisualTokens } from "./evtx-visual-tokens";

/** Spec 8.11: an exact connector is 2.5 px solid, a candidate one 1.5 px dashed `5 4`. */
export const CONNECTOR_STYLES = {
  exact: { width: 2.5, dash: undefined },
  candidate: { width: 1.5, dash: "5 4" },
} as const;

export function ConnectorSwatch({ strength }: { strength: keyof typeof CONNECTOR_STYLES }) {
  const { strengths } = useEvtxVisualTokens();
  return (
    <svg aria-hidden="true" width="28" height="6" style={{ flexShrink: 0 }}>
      <line
        x1="0"
        x2="28"
        y1="3"
        y2="3"
        strokeWidth={CONNECTOR_STYLES[strength].width}
        strokeDasharray={CONNECTOR_STYLES[strength].dash}
        style={{ stroke: strengths[strength].border, vectorEffect: "non-scaling-stroke" }}
      />
    </svg>
  );
}

export function LegendItem({ children, label, color, size }: {
  children: ReactNode;
  label: string;
  color: string;
  size: number;
}) {
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: "6px", fontSize: `${size}px`, color }}>
      {children}
      {label}
    </span>
  );
}
