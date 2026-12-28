/**
 * Unified Timeline and Not placed use this chip to identify Windows events and text log lines.
 * The accessible name and tooltip spell out each abbreviation.
 *
 * EVT uses the selection fill and text. Its `markOutline("selected")` outline keeps the edge
 * visible against that same fill. LOG uses colorNeutralForeground2 on colorNeutralBackground3
 * to maintain 4.5:1 text contrast across themes.
 */
import { tokens } from "@fluentui/react-components";
import { LOG_MONOSPACE_FONT_FAMILY } from "../../lib/log-accessibility";
import { useUiStore } from "../../stores/ui-store";
import { correlationSizes } from "./EvtxCorrelationLanes";
import type { KindChip } from "./evtx-kind-chip-value";
import { useEvtxVisualTokens } from "./evtx-visual-tokens";

interface EvtxKindChipProps {
  chip: KindChip;
}

const NAMES = { EVT: "Windows event", LOG: "Text log line" } as const satisfies Record<KindChip, string>;

/**
 * The chip owns its size: the spec's mono f - 4, with the 10 px floor it puts on text. A caller
 * cannot pass one, so no surface can draw the chip a different size from the others.
 */
export function EvtxKindChip({ chip }: EvtxKindChipProps) {
  const visuals = useEvtxVisualTokens();
  const fontSize = Math.max(10, correlationSizes(useUiStore((s) => s.logListFontSize)).tick);
  const colors =
    chip === "EVT"
      ? {
          backgroundColor: visuals.selection.background,
          color: visuals.selection.foreground,
          outlineColor: visuals.markOutline("selected"),
          outlineStyle: "solid" as const,
          outlineWidth: "1px",
          outlineOffset: "-1px",
        }
      : { backgroundColor: tokens.colorNeutralBackground3, color: tokens.colorNeutralForeground2 };
  return (
    <span
      role="img"
      aria-label={NAMES[chip]}
      title={NAMES[chip]}
      data-chip={chip}
      style={{
        ...colors,
        fontFamily: LOG_MONOSPACE_FONT_FAMILY,
        fontSize: `${fontSize}px`,
        fontWeight: 700,
        lineHeight: 1.2,
        padding: "1px 6px",
        borderRadius: "4px",
        whiteSpace: "nowrap",
        flexShrink: 0,
      }}
    >
      {chip}
    </span>
  );
}
