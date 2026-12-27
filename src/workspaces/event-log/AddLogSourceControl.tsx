/**
 * The "Add log source..." link that ends the channel pane's "Also correlating" section (spec 8.19),
 * and the report of how the last add went.
 *
 * The link opens a two-item menu, a file or a folder, because the text-log open flow takes either.
 * `addLogSource` does the work; this only runs it once at a time and says what it reported.
 *
 * Both live regions start empty so screen readers can detect the report when it arrives.
 * Only the failure message interrupts. The polite status region carries any coverage notice
 * and the current count, including after a failed add. Dismiss stays outside both regions.
 *
 * The count has its own node so later changes can be announced without repeating the message.
 * While the store loads, keep the last settled count because a folder load moves the active
 * source before parsing finishes.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { Link, Menu, MenuItem, MenuList, MenuPopover, MenuTrigger } from "@fluentui/react-components";
import { useLogStore } from "../../stores/log-store";
import { addLogSource, type AddLogSourceKind } from "./add-log-source";
import { describeCorrelatedState } from "./evtx-channel-stats";

/** U+2026, the glyph the spec writes in all three labels. */
const ELLIPSIS = "…";

interface Report {
  /** A notice about what was not covered does not interrupt; an add that did not take does. */
  kind: "notice" | "failure";
  message: string;
}

export function AddLogSourceControl({
  primaryText,
  groupFontSize,
  captionFontSize,
  correlatedCount,
  logStoreLoading,
}: {
  primaryText: string;
  /** The pane's group-header size (f - 2): the link and the menu items. */
  groupFontSize: number;
  /** The pane's caption size (f - 3): the report and Dismiss. */
  captionFontSize: number;
  /** How many text logs the pane lists as correlated right now. */
  correlatedCount: number;
  /** The log store is loading, so `correlatedCount` may be a value no load has settled on. */
  logStoreLoading: boolean;
}) {
  // The count shown is the last one the log store settled on. Adjusted during render, as the pane's
  // throttle is, so the first value shown after a load is the settled one and not a stale one.
  const [settledCount, setSettledCount] = useState(correlatedCount);
  if (!logStoreLoading && settledCount !== correlatedCount) setSettledCount(correlatedCount);
  const shownCount = logStoreLoading ? settledCount : correlatedCount;

  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<Report | null>(null);
  const watchNotice = useLogStore((state) => state.watchStartNotice);
  const showWatch = watchNotice !== null;
  const hasReport = report !== null || showWatch;
  const linkRef = useRef<HTMLButtonElement>(null);
  const returnFocus = useRef(false);

  // The native dialog and the menu item that started the add are both gone when it finishes, so
  // focus would otherwise fall to the page. Put it back on the link, whatever the outcome, unless
  // the user has moved it somewhere since: a folder add can take seconds, and finishing must not
  // pull focus out of the table they went to.
  useEffect(() => {
    if (!busy && returnFocus.current) {
      returnFocus.current = false;
      const active = document.activeElement;
      if (active === null || active === document.body) linkRef.current?.focus();
    }
  }, [busy]);

  const run = useCallback(
    async (kind: AddLogSourceKind) => {
      if (busy) return;
      setBusy(true);
      setReport(null);
      returnFocus.current = true;
      try {
        const outcome = await addLogSource(kind);
        if (
          outcome.status === "failed" ||
          outcome.status === "rejected" ||
          outcome.status === "notAdded"
        ) {
          setReport({ kind: "failure", message: outcome.message });
        } else if (outcome.status === "added" && outcome.notice !== null) {
          setReport({ kind: "notice", message: outcome.notice });
        }
      } finally {
        setBusy(false);
      }
    },
    [busy],
  );

  const regionStyle = (shown: boolean) => ({
    marginTop: shown ? "6px" : 0,
    fontSize: `${captionFontSize}px`,
    color: primaryText,
    overflowWrap: "anywhere" as const,
  });

  const itemStyle = { fontSize: `${groupFontSize}px` };
  return (
    <div style={{ padding: "4px 12px 0" }}>
      <Menu>
        <MenuTrigger disableButtonEnhancement>
          <Link
            ref={linkRef}
            as="button"
            // Focusable while it works, so keyboard focus is not dropped when the add starts.
            disabledFocusable={busy}
            style={{ fontSize: `${groupFontSize}px`, fontWeight: 600 }}
          >
            {`Add log source${ELLIPSIS}`}
          </Link>
        </MenuTrigger>
        <MenuPopover>
          <MenuList>
            <MenuItem style={itemStyle} onClick={() => void run("file")}>
              {`Add log file${ELLIPSIS}`}
            </MenuItem>
            <MenuItem style={itemStyle} onClick={() => void run("folder")}>
              {`Add log folder${ELLIPSIS}`}
            </MenuItem>
          </MenuList>
        </MenuPopover>
      </Menu>
      <div role="alert" aria-atomic="false" style={regionStyle(report?.kind === "failure")}>
        {report?.kind === "failure" && <span>{report.message}</span>}
      </div>
      <div role="status" aria-atomic="false" style={regionStyle(report?.kind === "notice" || showWatch)}>
        {report?.kind === "notice" && <><span>{report.message}</span>{" "}</>}
        {showWatch && <><span>{watchNotice.message}</span>{" "}</>}
        {hasReport && <span>{describeCorrelatedState(shownCount)}</span>}
      </div>
      {hasReport && (
        <Link
          as="button"
          onClick={() => {
            setReport(null);
            if (watchNotice) {
              useLogStore.setState((state) =>
                state.watchStartNotice === watchNotice ? { watchStartNotice: null } : state,
              );
            }
            linkRef.current?.focus();
          }}
          style={{ fontSize: `${captionFontSize}px` }}
        >
          Dismiss
        </Link>
      )}
    </div>
  );
}
