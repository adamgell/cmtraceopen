export interface LogSeverityPalette {
  error: {
    background: string;
    text: string;
  };
  warning: {
    background: string;
    text: string;
  };
  info: {
    background: string;
    text: string;
  };
  /** Row/dot colors for CCM type="0" successful operations. */
  success: {
    background: string;
    text: string;
  };
  highlightDefault: string;

  /** Nonempty heat-map fills from lowest to highest count, faintest first (OQ-6). */
  sequential: readonly [string, string, string, string, string, string, string];

  /** Fixed 8-color palette for merge tab / section identification (OQ-2). */
  mergeColors: [string, string, string, string, string, string, string, string];

  /** Event Logs level marks (bars, dots, icons) and channel colors, tuned per theme. */
  eventLog: {
    critical: string;
    error: string;
    warning: string;
    information: string;
    verbose: string;
    /** Level words and counts drawn as text off the row tint (4.5:1). */
    text: {
      critical: string;
      error: string;
      warning: string;
      information: string;
      verbose: string;
    };
    /** 8.1 live source pill label and dot (green; global status.success is unchanged). */
    live: string;
    channels: readonly [string, string, string, string, string, string];
  };

  /** Semi-transparent overlay color for WhatIf badge background (OQ-3). */
  whatifOverlay: string;
  /** Opaque text color for WhatIf badges (OQ-3). */
  whatifText: string;

  /** Status indicator colors for collection dialogs and similar (OQ-4). */
  status: {
    success: { foreground: string; background: string };
    warning: { foreground: string; background: string };
    error: { foreground: string; background: string };
  };
}

/** Default update interval in ms (minimum 500, from string table ID=37) */
export const DEFAULT_UPDATE_INTERVAL_MS = 500;
