import { tokens } from "@fluentui/react-components";

export function EvtxCorrelationTicks({ labels, size, color }: {
  labels: readonly string[];
  size: number;
  color: string;
}) {
  const last = labels.length - 1;
  // An endpoint and half its centered neighbor share one interval. Leave 4% clear.
  const maxWidth = last > 0 ? `${64 / last}%` : "100%";
  return labels.map((text, index) => (
    <span
      key={index}
      title={text}
      style={{
        position: "absolute",
        left: `${last > 0 ? index / last * 100 : 0}%`,
        transform: index === 0 ? "none" : index === last ? "translateX(-100%)" : "translateX(-50%)",
        maxWidth,
        overflow: "hidden",
        whiteSpace: "nowrap",
        textOverflow: "ellipsis",
        direction: "rtl",
        fontSize: `${size}px`,
        fontFamily: tokens.fontFamilyNumeric,
        fontVariantNumeric: "tabular-nums",
        color,
      }}
    ><bdi dir="ltr">{text}</bdi></span>
  ));
}
