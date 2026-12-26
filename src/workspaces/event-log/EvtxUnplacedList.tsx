/**
 * The "Not placed" pane of the Correlation view (spec 8.11a): the items the engine could not place
 * because they carry no timestamp, listed and never given a position on any timeline.
 *
 * The list is the engine's own unplaced preview (at most 100, no pager) with the count from the same
 * reply. Everything it says about how many, and what it left out, comes from `evtx-unplaced.ts`.
 * It draws no time, no window and no placement, and imports nothing that could (a source guard in
 * the pure module's test keeps the pure layer so).
 *
 * Replies go through the view's two existing action regions (`onReply`, `onFail`): the pane adds no
 * live region of its own, so the view still has exactly two `role="status"` regions.
 *
 * "Open in Log Viewer" is for log lines, and is offered only when the Log Viewer can show that line
 * for what it is. Availability is judged twice from the log store: at render, to enable or disable
 * the button with its reason, and again at CLICK TIME from `useLogStore.getState()`, because the
 * store can change between the two and a target that cannot be consumed would stay armed for a later
 * load. It arms the target and switches to the Log view with no reload.
 */
import { useLayoutEffect, useMemo, useRef, type KeyboardEvent } from "react";
import { Button, tokens } from "@fluentui/react-components";
import { Copy16Regular, Open16Regular } from "@fluentui/react-icons";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { LOG_UI_FONT_FAMILY } from "../../lib/log-accessibility";
import { useLogStore } from "../../stores/log-store";
import { useUiStore } from "../../stores/ui-store";
import { EvtxArchiveRecordAction } from "./EvtxArchiveRecordAction";
import { timelineTextMatches } from "./evtx-insights-data";
import { showArchiveRecord } from "./evtx-select-record";
import { useEvtxStore } from "./evtx-store";
import type { CorrelationSizes } from "./evtx-correlation-sizes";
import type { EvtxRecord } from "./types";
import {
  OPEN_IN_LOG_VIEWER_LABEL,
  WAIT_FOR_UPDATE_REASON,
  describeUnplaced,
  logViewerLines,
  notPlacedCaption,
  openAtLineAvailability,
  unplacedCopyText,
  unplacedHeader,
  unplacedOmittedNotice,
  unplacedMessageNotice,
  type UnplacedListInput,
  type UnplacedRow,
} from "./evtx-unplaced";
import { EvtxKindChip } from "./EvtxKindChip";
import { useRailTextColors } from "./evtx-rail-text";

interface EvtxUnplacedListProps {
  /** The engine's unplaced list and its count, from the model on show. Null is no run: nothing to show. */
  list: UnplacedListInput | null;
  inputRecords: readonly EvtxRecord[];
  /** The correlation data is being rebuilt, so this list belongs to an earlier session. */
  updating: boolean;
  sizes: CorrelationSizes;
  /** A reply to something the operator did (the view says it in its action region). */
  onReply: (text: string) => void;
  /** The failure of something the operator did (the view says it as an alert). */
  onFail: (text: string) => void;
  /** Escape on the pane: the view moves focus back to its list. */
  onEscape: () => void;
}

function archiveSourceMatcher({ records, archiveMembers }: Pick<ReturnType<typeof useEvtxStore.getState>, "records" | "archiveMembers">) {
  const paths = new Set(archiveMembers.filter((member) => member.kind === "text").map((member) => member.path));
  for (const record of records) {
    if (record.originKind === "log") paths.add(record.sourceLabel);
  }
  return (file: string) => {
    if (paths.has(file)) return true;
    for (const path of paths) {
      if (timelineTextMatches(file, path)) return true;
    }
    return false;
  };
}
export function EvtxUnplacedList({ list, inputRecords, updating, sizes, onReply, onFail, onEscape }: EvtxUnplacedListProps) {
  const { cardSecondary } = useRailTextColors();
  const view = useMemo(() => describeUnplaced(list), [list]);
  const copyRequest = useRef(0);
  useLayoutEffect(() => () => {
    copyRequest.current += 1;
  }, [list, updating]);
  const openFilePath = useLogStore((s) => s.openFilePath);
  const sourceOpenMode = useLogStore((s) => s.sourceOpenMode);
  const entries = useLogStore((s) => s.entries);
  const records = useEvtxStore((s) => s.records);
  const archiveMembers = useEvtxStore((s) => s.archiveMembers);
  const isArchiveSource = useMemo(
    () => archiveSourceMatcher({ records, archiveMembers }),
    [records, archiveMembers],
  );

  const viewer = useMemo(
    () => logViewerLines(openFilePath, sourceOpenMode, entries, view.rows),
    [openFilePath, sourceOpenMode, entries, view.rows],
  );

  if (!view.present) return null;

  const open = (row: UnplacedRow) => {
    if (row.file === null || row.line === null) return;
    // Judged again from the store as it is NOW, never from the render's copy or a derived list.
    // `updating` is the committed render's: a button drawn for stale data is disabled, and a disabled
    // button does not click.
    const latest = useEvtxStore.getState();
    const isArchiveNow = latest.records === records && latest.archiveMembers === archiveMembers
      ? isArchiveSource
      : archiveSourceMatcher(latest);
    if (isArchiveNow(row.file)) {
      onFail("Not opened: this line belongs to an archive. Use Show in table.");
      return;
    }
    const state = useLogStore.getState();
    const now = logViewerLines(state.openFilePath, state.sourceOpenMode, state.entries, [row]);
    const result = openAtLineAvailability(now, row.file, row.line, updating);
    if (!result.enabled) {
      onFail(`Not opened: ${result.reason ?? "the Log Viewer cannot show this line."}`);
      return;
    }
    state.setPendingScrollTarget({ filePath: row.file, lineNumber: row.line });
    useUiStore.getState().setActiveView("log");
    // The Log view is always built in (the backend's workspace list starts with it), but the switch
    // refuses a workspace that is not available, and a target armed with no Log view to consume it
    // would scroll a later load. So an armed target is never left behind by a switch that did not happen.
    if (useUiStore.getState().activeView !== "log") {
      state.setPendingScrollTarget(null);
      onFail("Not opened: the Log Viewer is not available here.");
    }
  };

  const copy = async () => {
    const request = ++copyRequest.current;
    try {
      await writeText(unplacedCopyText(view));
      if (request === copyRequest.current) onReply("Copied the unplaced list as text.");
    } catch (error) {
      if (request !== copyRequest.current) return;
      onFail(`Copy failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  };

  const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    if (event.key !== "Escape") return;
    // Spent here, so the workspace's own Escape handler does not also clear the time range.
    event.preventDefault();
    onEscape();
  };

  const omitted = unplacedOmittedNotice(view);
  const messageNotice = unplacedMessageNotice(view.rows);
  const buttonFont = { fontSize: `${sizes.lane}px` };
  return (
    <section
      aria-label="Items without a timestamp"
      data-testid="unplaced-pane"
      onKeyDown={onKeyDown}
      style={{ display: "grid", gap: "8px", alignContent: "start", fontFamily: LOG_UI_FONT_FAMILY }}
    >
      <h2 style={{ margin: 0, fontSize: `${sizes.f}px`, fontWeight: 600, color: tokens.colorNeutralForeground1 }}>
        {unplacedHeader(view)}
      </h2>
      <div style={{ fontSize: `${sizes.label}px`, color: cardSecondary }}>{notPlacedCaption(view)}</div>
      <div>
        <Button
          appearance="secondary"
          size="small"
          icon={<Copy16Regular />}
          style={buttonFont}
          // The list on show belongs to an earlier session while the data is updating, and the copy
          // carries no mark of that, so it waits (as the chain's Copy does).
          disabledFocusable={updating}
          title={updating ? WAIT_FOR_UPDATE_REASON : undefined}
          aria-description={updating ? WAIT_FOR_UPDATE_REASON : undefined}
          onClick={updating ? undefined : () => void copy()}
        >
          Copy as text
        </Button>
      </div>
      <ul
        aria-label="Unplaced entries"
        style={{ listStyle: "none", margin: 0, padding: 0, display: "grid", fontSize: `${sizes.lane}px` }}
      >
        {view.rows.map((row) => {
          const logOrigin = row.logOrigin;
          const isArchiveLog = logOrigin !== null && isArchiveSource(logOrigin.file);
          const availability =
            row.file === null || row.line === null
              ? null
              : openAtLineAvailability(viewer, row.file, row.line, updating);
          return (
            <li
              key={row.key}
              title={row.detail}
              style={{
                display: "flex",
                alignItems: "center",
                flexWrap: "wrap",
                gap: "4px 10px",
                padding: "6px 4px",
                borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
                color: tokens.colorNeutralForeground1,
              }}
            >
              <EvtxKindChip chip={row.chip} />
              <span style={{ fontFamily: tokens.fontFamilyNumeric }}>{row.label}</span>
              <span style={{ color: cardSecondary }}>{row.context}</span>
              <span style={{ fontFamily: tokens.fontFamilyNumeric, color: tokens.colorNeutralForeground2 }}>
                {row.position}
              </span>
              {isArchiveLog && (
                <EvtxArchiveRecordAction
                  origin={logOrigin}
                  label={`${row.label}, ${row.position}`}
                  updating={updating}
                  fontSize={sizes.lane}
                  navigation={{ records, inputRecords, show: showArchiveRecord, untimedOnly: true }}
                />
              )}
              {!isArchiveLog && availability !== null && (
                <Button
                  appearance="subtle"
                  size="small"
                  icon={<Open16Regular />}
                  style={buttonFont}
                  aria-label={availability.name}
                  aria-description={availability.reason ?? undefined}
                  title={availability.reason ?? availability.name}
                  disabledFocusable={!availability.enabled}
                  onClick={() => open(row)}
                >
                  {OPEN_IN_LOG_VIEWER_LABEL}
                </Button>
              )}
              {row.message && (
                <span style={{ flexBasis: "100%", minWidth: 0, whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
                  {row.message}
                </span>
              )}
            </li>
          );
        })}
      </ul>
      {messageNotice && (
        <div style={{ fontSize: `${sizes.lane}px`, color: tokens.colorNeutralForeground2 }}>
          {messageNotice}
        </div>
      )}
      {omitted !== null && (
        <div data-testid="unplaced-omitted" style={{ fontSize: `${sizes.lane}px`, color: tokens.colorNeutralForeground2 }}>
          {omitted}
        </div>
      )}
    </section>
  );
}
