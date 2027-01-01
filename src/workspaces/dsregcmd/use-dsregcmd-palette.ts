import { tokens } from "@fluentui/react-components";
import { readableOn } from "../../lib/color-contrast";
import { getThemeById } from "../../lib/themes";
import { useUiStore } from "../../stores/ui-store";

export function useDsregcmdPalette() {
  const themeId = useUiStore((s) => s.themeId);
  const { fluentTheme, severityPalette } = getThemeById(themeId);
  const warning = { ...severityPalette.status.warning, ...severityPalette.warning };
  const yellow = fluentTheme.colorPaletteYellowBackground1;
  const chipStyles = {
    good: {
      backgroundColor: tokens.colorPaletteGreenBackground1,
      borderColor: tokens.colorPaletteGreenBackground3,
      color: readableOn(fluentTheme.colorPaletteGreenBackground1, severityPalette.status.success.foreground, 4.5),
    },
    bad: {
      backgroundColor: severityPalette.error.background,
      borderColor: tokens.colorPaletteRedBorder2,
      color: severityPalette.error.text,
    },
    warn: {
      backgroundColor: tokens.colorPaletteYellowBackground1,
      borderColor: readableOn(yellow, warning.foreground, 3),
      color: readableOn(yellow, warning.text, 4.5),
    },
    neutral: {
      backgroundColor: tokens.colorNeutralBackground3,
      borderColor: tokens.colorNeutralStroke1,
      color: tokens.colorNeutralForeground2,
    },
  };
  const preferred = fluentTheme.colorNeutralForeground1;
  const readable = readableOn(fluentTheme.colorNeutralBackground3, preferred, 4.5);
  const neutralHeading = readable === preferred ? tokens.colorNeutralForeground1 : readable;
  return { chipStyles, fluentTheme, neutralHeading };
}
