/**
 * Unified Timeline and the Not placed row model share this mapping from origin kind to chip text.
 * The row model can also use it for copied summaries without importing the React component.
 */
import type { TimelineOrigin } from "./unified-timeline";

export type KindChip = "EVT" | "LOG";

/** Keyed by every origin kind, so a new kind is a compile error here and not a silent LOG. */
const CHIPS = { event: "EVT", log: "LOG" } as const satisfies Record<TimelineOrigin["kind"], KindChip>;

/** A Windows event is EVT; a text-log line is LOG. */
export function chipForOriginKind(kind: TimelineOrigin["kind"]): KindChip {
  return CHIPS[kind];
}
