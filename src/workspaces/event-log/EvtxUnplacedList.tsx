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
import { useCallback, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type Ref } from "react";
import { ExportPrivacyDialog } from "../../components/dialogs/ExportPrivacyDialog";
import { Button, tokens } from "@fluentui/react-components";
import { Copy16Regular, Open16Regular } from "@fluentui/react-icons";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { LOG_UI_FONT_FAMILY } from "../../lib/log-accessibility";
import { useLogStore } from "../../stores/log-store";
import { useUiStore } from "../../stores/ui-store";
import type { LogEntry } from "../../types/log";
import type { CorrelationSizes } from "./EvtxCorrelationLanes";
import { conflictingUnplacedInputs, FullMessage, standaloneLogEntry } from "./EvtxFullMessage";
import { buildOriginIndex } from "./evtx-origin-record";
import { showArchiveRecord } from "./evtx-select-record";
import { useArchiveActionKey, ARCHIVE_NO_MATCH, ARCHIVE_OPEN_FAILED } from "./useArchiveAction";
import type { EvtxRecord } from "./types";
import {
  OPEN_IN_LOG_VIEWER_LABEL,
  WAIT_FOR_UPDATE_REASON,
  describeUnplaced,
  logViewerLines,
  messagePreviewProps,
  notPlacedCaption,
  openAtLineAvailability,
  unplacedCopyText,
  unplacedHeader,
  unplacedOmittedNotice,
  unplacedMessageNotice,
  type UnplacedListInput,
  type UnplacedRow,
} from "./evtx-unplaced";
import { useRailTextColors } from "./evtx-rail-text";
import { EvtxKindChip } from "./EvtxKindChip";

interface EvtxUnplacedListProps {
  ref?: Ref<HTMLElement>;
  /** The engine's unplaced list and its count, from the model on show. Null is no run: nothing to show. */
  list: UnplacedListInput | null;
  /** Only for the current list's verified session and revision. */
  messageSource?: { key: string; records: readonly EvtxRecord[]; entries: readonly LogEntry[] };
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

function ArchiveAction({ target, row, buttonFont, updating, onFail, onEscape }: Pick<
  EvtxUnplacedListProps, "updating" | "onFail" | "onEscape"
> & { target: EvtxRecord | null; row: UnplacedRow; buttonFont: { fontSize: string } }) {
  const key = useArchiveActionKey(target, updating);
  const button = useRef<HTMLElement | null>(null);
  const escape = useRef(onEscape);
  useLayoutEffect(() => { escape.current = onEscape; }, [onEscape]);
  const bindButton = useCallback((node: HTMLElement | null) => {
    const previous = button.current;
    button.current = node;
    if (!node && previous && previous.ownerDocument.hasFocus() && previous.ownerDocument.activeElement === previous) {
      escape.current();
    }
  }, []);

  if (!updating && !target) return null;
  return (
    <Button
      key={key}
      ref={bindButton}
      appearance="subtle"
      size="small"
      style={buttonFont}
      aria-label={`Show in table: ${row.label}, ${row.position}`}
      aria-description={updating ? WAIT_FOR_UPDATE_REASON : undefined}
      disabledFocusable={updating}
      onClick={!updating && target ? () => {
        if (!showArchiveRecord(target)) onFail(ARCHIVE_OPEN_FAILED);
      } : undefined}
    >
      Show in table
    </Button>
  );
}

export function EvtxUnplacedList({ ref, list, updating, messageSource, sizes, onReply, onFail, onEscape }: EvtxUnplacedListProps) {
  const source = updating ? undefined : messageSource;
  const inputRecords = source?.records;
  const records = useMemo(() => inputRecords && buildOriginIndex(inputRecords, inputRecords), [inputRecords]);
  const { cardSecondary } = useRailTextColors();
  const conflicts = useMemo(() => conflictingUnplacedInputs(list?.items ?? []), [list]);
  const view = useMemo(() => describeUnplaced(list), [list]);
  const copyRequest = useRef(0);
  const [copyTrigger, setCopyTrigger] = useState<HTMLElement | null>(null);
  useLayoutEffect(() => {
    setCopyTrigger(null);
    return () => { copyRequest.current += 1; };
  }, [list?.items, list?.total, updating, messageSource?.key]);
  const openFilePath = useLogStore((s) => s.openFilePath);
  const sourceOpenMode = useLogStore((s) => s.sourceOpenMode);
  const entries = useLogStore((s) => s.entries);

  const isLoading = useLogStore((s) => s.isLoading);
  const inputEntries = source?.entries;
  const viewerRows = useMemo(() => view.rows.map((row, index) => {
    const item = list?.items[index];
    const input = item && !conflicts.has(item) && standaloneLogEntry(item, inputEntries);
    // The engine may compact the path. Only the verified active input supplies its full spelling.
    return input && !input.retiredSource && input.filePath !== row.file
      ? { ...row, file: input.filePath }
      : row;
  }), [view.rows, list, inputEntries, conflicts]);
  const viewer = useMemo(
    () => logViewerLines(openFilePath, sourceOpenMode, entries, viewerRows),
    [openFilePath, sourceOpenMode, entries, viewerRows],
  );

  if (!view.present) return null;

  const availabilityFor = (current: typeof viewer, file: string, line: number, index: number, loading: boolean) => {
    const result = openAtLineAvailability(current, file, line, updating);
    const item = list?.items[index];
    if (!updating && item?.origin.kind === "log" && item.logInput?.kind === "record") {
      return {
        ...result,
        enabled: false,
        reason: "The standalone Log Viewer cannot open archived log records.",
      };
    }
    if (!result.enabled) return result;
    const input = item && !conflicts.has(item) && standaloneLogEntry(item, source?.entries);
    if (input && current.lines.get(file)?.get(line)?.entry === input) {
      return loading
        ? { ...result, enabled: false, reason: "Wait until the Log Viewer finishes loading." }
        : result;
    }
    return {
      ...result,
      enabled: false,
      reason: "The active line could not be verified against the standalone log entry used for this analysis.",
    };
  };

  const open = (row: UnplacedRow, index: number) => {
    if (row.file === null || row.line === null) return;
    // Judged again from the store as it is NOW, never from the render's copy or a derived list.
    // `updating` is the committed render's: a button drawn for stale data is disabled, and a disabled
    // button does not click.
    const state = useLogStore.getState();
    const now = logViewerLines(state.openFilePath, state.sourceOpenMode, state.entries, [row]);
    const result = availabilityFor(now, row.file, row.line, index, state.isLoading);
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
    if (!copyTrigger || updating) return;
    setCopyTrigger(null);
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
    if (copyTrigger) {
      event.stopPropagation();
      setCopyTrigger(null);
      return;
    }
    onEscape();
  };

  const omitted = unplacedOmittedNotice(view);
  const messageNotice = unplacedMessageNotice(view.rows);
  const buttonFont = { fontSize: `${sizes.lane}px` };
  return (
    <section
      ref={ref}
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
          onClick={updating ? undefined : (event) => setCopyTrigger(event.currentTarget)}
        >
          Copy as text
        </Button>
        <ExportPrivacyDialog request={!updating && copyTrigger ? {
          title: "Copy unplaced list as text",
          returnFocusTo: copyTrigger,
          onCancel: () => setCopyTrigger(null),
          onConfirm: () => void copy(),
        } : null} />
      </div>
      <ul
        aria-label="Unplaced entries"
        style={{ listStyle: "none", margin: 0, padding: 0, display: "grid", fontSize: `${sizes.lane}px` }}
      >
        {viewerRows.map((row, index) => {
          const item = list?.items[index];
          const preview = row.message && (
            <span {...messagePreviewProps(row)} style={{ flexBasis: "100%", minWidth: 0, whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
              {row.message}
            </span>
          );
          const archive = item?.origin.kind === "log" && item.logInput?.kind !== "entry";
          const availability =
            row.file === null || row.line === null
              ? null
              : availabilityFor(viewer, row.file, row.line, index, isLoading);
          const renderActions = (target: EvtxRecord | null) => {
            const archiveReason = updating ? WAIT_FOR_UPDATE_REASON : target ? undefined : ARCHIVE_NO_MATCH;
            return (
              <>
                {archive && (
                  <>
                    <ArchiveAction
                      target={target}
                      row={row}
                      buttonFont={buttonFont}
                      updating={updating}
                      onFail={onFail}
                      onEscape={onEscape}
                    />
                    {archiveReason && <span style={{ color: cardSecondary }}>{archiveReason}</span>}
                  </>
                )}
                {availability !== null && (
                  <Button
                    appearance="subtle"
                    size="small"
                    icon={<Open16Regular />}
                    style={buttonFont}
                    aria-label={availability.name}
                    aria-description={availability.reason ?? undefined}
                    title={availability.reason ?? availability.name}
                    disabledFocusable={!availability.enabled}
                    onClick={() => open(row, index)}
                  >
                    {OPEN_IN_LOG_VIEWER_LABEL}
                  </Button>
                )}
              </>
            );
          };
          return (
            <li
              key={row.key}
              title={row.detail}
              style={{
                display: "flex",
                alignItems: "center",
                flexWrap: "wrap",
                overflowWrap: "anywhere",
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
              {item ? (
                <FullMessage
                  sourceKey={source?.key}
                  row={item}
                  records={conflicts.has(item) || list?.disputedRows?.has(item) ? undefined : records}
                  entries={conflicts.has(item) ? undefined : inputEntries}
                  renderActions={renderActions}
                  preview={preview}
                  onFocusedUnmount={onEscape}
                />
              ) : <>{renderActions(null)}{preview}</>}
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
