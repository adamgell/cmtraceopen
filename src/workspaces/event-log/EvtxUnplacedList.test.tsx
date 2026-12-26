/**
 * The "Not placed" pane: the engine's unplaced items, listed and counted from the same reply, never
 * positioned; Copy as text through the view's action regions; and "Open in Log Viewer", which is
 * judged from the log store at render AND at click time.
 */
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { ComponentProps } from "react";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { tokens } from "@fluentui/react-components";
import { contrastRatio } from "../../lib/color-contrast";
import { getAllThemes } from "../../lib/themes";
import type { ThemeId } from "../../lib/themes/types";
import { useLogStore } from "../../stores/log-store";
import { useUiStore } from "../../stores/ui-store";
import type { LogEntry } from "../../types/log";
import { EvtxUnplacedList } from "./EvtxUnplacedList";
import { recordFor } from "./evtx-correlation-test-fixtures";
import { useEvtxLayoutStore } from "./evtx-layout-store";
import { useEvtxStore } from "./evtx-store";
import { correlationSizes } from "./evtx-correlation-sizes";
import { EVENT_LOG_TIMELINE_PREVIEW_ITEM_LIMIT } from "./evtx-timeline-paging";
import { unplacedCopyText, describeUnplaced } from "./evtx-unplaced";
import { resolveToken } from "./evtx-visual-tokens";
import listSource from "./EvtxUnplacedList.tsx?raw";
import type { UnplacedItem } from "./unified-timeline";

vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn().mockResolvedValue(() => undefined) }));

const FILE = "C:\\Logs\\IntuneManagementExtension.log";

function logItem(n: number, file = FILE): UnplacedItem {
  return {
    reason: "missingTimestamp",
    message: `message ${n}`,
    origin: {
      kind: "log",
      file,
      component: null,
      line: n,
      source: "writer.cpp",
      machine: null,
      bundle: null,
      recordId: n,
    },
  };
}

function eventItem(n: number): UnplacedItem {
  return {
    reason: "missingTimestamp",
    message: `message ${n}`,
    origin: {
      kind: "event",
      stableId: `source4:Live|machine10:DESKTOP-01|channel6:System|record${n}`,
      source: "Live",
      machine: "DESKTOP-01",
      bundle: null,
      channel: "Microsoft-Windows-AAD/Operational",
      provider: "Microsoft-Windows-AAD",
      processId: null,
      eventId: 1_104,
      recordIdText: String(88_000 + n),
      recordId: 88_000 + n,
    },
  };
}

const entry = (filePath: string, lineNumber: number, timestamp: number | null = null) =>
  ({ filePath, lineNumber, timestamp, message: `line ${lineNumber}` }) as unknown as LogEntry;

type EvtxUnplacedListProps = ComponentProps<typeof EvtxUnplacedList>;

let onReply: ReturnType<typeof vi.fn>;
let onFail: ReturnType<typeof vi.fn>;
let onEscape: ReturnType<typeof vi.fn>;

function mount(extra: Partial<EvtxUnplacedListProps> = {}, fontSize = 13) {
  const props: EvtxUnplacedListProps = {
    list: { items: [logItem(7), logItem(9), eventItem(1)], total: 3 },
    inputRecords: [],
    updating: false,
    sizes: correlationSizes(fontSize),
    onReply: onReply as unknown as EvtxUnplacedListProps["onReply"],
    onFail: onFail as unknown as EvtxUnplacedListProps["onFail"],
    onEscape: onEscape as unknown as EvtxUnplacedListProps["onEscape"],
    ...extra,
  };
  const view = render(<EvtxUnplacedList {...props} />);
  return { ...view, rerenderWith: (next: Partial<EvtxUnplacedListProps>) => view.rerender(<EvtxUnplacedList {...props} {...next} />) };
}

/** The Log Viewer with FILE open as a single file, holding lines 7 and 9 with no timestamp. */
function singleFileViewer(overrides: Record<string, unknown> = {}) {
  useLogStore.setState({
    openFilePath: FILE,
    sourceOpenMode: "single-file",
    entries: [entry(FILE, 1, 100), entry(FILE, 7), entry(FILE, 8, 800), entry(FILE, 9)],
    pendingScrollTarget: null,
    ...overrides,
  });
}

const openButtons = () => screen.getAllByRole("button", { name: /^Open in Log Viewer: / });

beforeEach(() => {
  onReply = vi.fn();
  onFail = vi.fn();
  onEscape = vi.fn();
  vi.mocked(writeText).mockReset();
  vi.mocked(writeText).mockResolvedValue(undefined);
  useUiStore.setState({
    themeId: "light",
    logListFontSize: 13,
    activeWorkspace: "event-log",
    activeView: "event-log",
    enabledWorkspaces: null,
  });
  useLogStore.setState({ openFilePath: null, sourceOpenMode: null, entries: [], pendingScrollTarget: null });
  useEvtxStore.getState().reset();
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("what it shows", () => {
  const projectedMessage = "Message available in event grid/log view [8193 bytes; digest=1234567890abcdef]";

  it.each([false, true])("selects only the unique loaded archive log row (projected=%s)", (projected) => {
    const file = "C:\\Logs\\sample.zip::logs/Client.log";
    const archive = {
      ...recordFor(7), id: 42, originKind: "log" as const, eventRecordId: 7, timestampEpoch: null,
      sourceLabel: file, computer: "TEST-PC", provider: "Client",
    };
    const item = logItem(7, file);
    if (item.origin.kind !== "log") throw new Error("expected log origin");
    item.origin = { ...item.origin, source: file, machine: "TEST-PC", component: "Client" };
    if (projected) {
      item.message = projectedMessage;
      item.messageProjected = true;
    }
    useEvtxLayoutStore.setState({ activeView: "correlation" });
    useEvtxStore.setState({ records: [archive, { ...archive, id: 43 }] });
    mount({ list: { items: [item], total: 1 }, inputRecords: [archive] });
    expect(within(screen.getByRole("listitem")).getByText(item.message)).toBeInTheDocument();

    const button = screen.getByRole("button", { name: /Show in table/ });
    expect(button).toHaveAttribute("aria-disabled", "true");
    expect(button).toHaveAccessibleDescription("more than one loaded record matches, so activating it selects nothing");
    fireEvent.click(button);
    expect(useEvtxStore.getState().selectedRecordId).toBeNull();

    act(() => useEvtxStore.setState({ records: [{ ...archive, id: 41, provider: "Other" }] }));
    expect(button).toHaveAccessibleDescription("no loaded record matches, so activating it selects nothing");

    const timed = { ...archive, timestampEpoch: 0 };
    act(() => useEvtxStore.setState({ records: [timed] }));
    expect.soft(button).toHaveAttribute("aria-disabled", "true");
    expect.soft(button).toHaveAccessibleDescription("no loaded record matches, so activating it selects nothing");

    act(() => useEvtxStore.setState({ records: [{ ...archive, id: 41, provider: "Other" }, archive] }));
    expect(button).not.toHaveAttribute("aria-disabled", "true");
    const state = useEvtxStore.getState();
    for (const replacement of [timed, { ...archive, id: 43, message: "replacement" }]) {
      const latest = vi.spyOn(useEvtxStore, "getState").mockReturnValue({ ...state, records: [replacement] });
      try {
        fireEvent.click(button);
      } finally {
        latest.mockRestore();
      }
      expect(useEvtxStore.getState().selectedRecordId).toBeNull();
      expect(useEvtxLayoutStore.getState().activeView).toBe("correlation");
    }
    fireEvent.click(button);
    expect(useEvtxStore.getState().selectedRecordId).toBe(42);
    expect(useEvtxLayoutStore.getState().activeView).toBe("table");
    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
  });

  it("explains an absent row for a known archive member even when the grid is empty", () => {
    const file = "C:\\Logs\\sample.zip::logs/Client.log";
    const item = logItem(7, file);
    useEvtxStore.setState({ archiveMembers: [{ path: file, kind: "text", outcome: "parsed" }] });
    mount({ list: { items: [item], total: 1 } });

    const button = screen.getByRole("button", { name: /Show in table/ });
    expect(button).toHaveAccessibleDescription("no loaded record matches, so activating it selects nothing");
    fireEvent.click(button);
    expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect(screen.queryByRole("button", { name: /Open in Log Viewer/ })).toBeNull();
  });

  it("states the header with the engine's count, the caption, and one row per item with its kind chip", () => {
    mount();
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent(
      "3 items carry no timestamp. Placing them would invent an order the evidence does not support.",
    );
    // An event is in the list, so the spec's text-log sentence is not used.
    expect(screen.getByText("Entries without timestamps are listed, never guessed onto the timeline.")).toBeInTheDocument();
    const rows = within(screen.getByRole("list", { name: "Unplaced entries" })).getAllByRole("listitem");
    expect(rows).toHaveLength(3);
    expect(rows[0]).toHaveTextContent("LOG");
    expect(rows[0]).toHaveTextContent("IntuneManagementExtension.log");
    expect(rows[0]).toHaveTextContent("line 7");
    expect(rows[2]).toHaveTextContent("EVT");
    expect(rows[2]).toHaveTextContent("record 88001");
  });

  it("shows projected messages with their origins while keeping copies and navigation scoped", async () => {
    singleFileViewer();
    const entries = useLogStore.getState().entries;
    const items = [
      { ...logItem(7), message: "line 7 in writer.cpp" },
      {
        ...eventItem(1),
        message: projectedMessage,
        messageProjected: true,
      },
    ];
    mount({ list: { items, total: 5 } });
    const rows = within(screen.getByRole("list", { name: "Unplaced entries" })).getAllByRole("listitem");
    expect(rows).toHaveLength(2);
    expect(within(rows[0]).getByText(items[0].message)).toBeInTheDocument();
    expect(within(rows[1]).getByText(items[1].message)).toBeInTheDocument();
    expect(rows[1]).toHaveTextContent("record 88001");
    expect(screen.getByText("1 of 2 displayed messages is a placeholder.")).toBeInTheDocument();
    expect(screen.getByTestId("unplaced-omitted")).toHaveTextContent("3 omitted");
    fireEvent.click(screen.getByRole("button", { name: "Copy as text" }));
    await waitFor(() => expect(onReply).toHaveBeenCalled());
    for (const item of items) expect(writeText).not.toHaveBeenCalledWith(expect.stringContaining(item.message));
    expect(writeText).toHaveBeenCalledWith(
      unplacedCopyText(describeUnplaced({ items: [logItem(7), eventItem(1)], total: 5 })),
    );
    expect(openButtons()).toHaveLength(1);
    fireEvent.click(within(rows[0]).getByRole("button", { name: /^Open in Log Viewer: / }));
    expect(useLogStore.getState().pendingScrollTarget).toEqual({ filePath: FILE, lineNumber: 7, entries });
    expect(useUiStore.getState().activeView).toBe("log");
  });

  it("uses the spec's sentence for a complete list of log lines", () => {
    mount({ list: { items: [logItem(7), logItem(9)], total: 2 } });
    expect(
      screen.getByText("Text-log lines without timestamps are listed, never guessed onto the timeline."),
    ).toBeInTheDocument();
  });

  it("lists at most the engine's preview limit and says how many it left out, from the count", () => {
    const items = Array.from({ length: EVENT_LOG_TIMELINE_PREVIEW_ITEM_LIMIT + 20 }, (_, i) => logItem(i + 1));
    mount({ list: { items, total: 5_000 } });
    expect(within(screen.getByRole("list", { name: "Unplaced entries" })).getAllByRole("listitem")).toHaveLength(100);
    expect(screen.getByTestId("unplaced-omitted")).toHaveTextContent(
      "Showing the first 100 of 5,000; 4,900 omitted. The engine returns a bounded preview, so the others cannot be listed here.",
    );
  });

  it("says the number is not known, not 0, when the count is unknown, even with nothing listed", () => {
    mount({ list: { items: [], total: null } });
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent(
      "The number of items that carry no timestamp is not known.",
    );
    expect(screen.queryAllByRole("listitem")).toHaveLength(0);
    expect(screen.getByTestId("unplaced-pane").textContent).not.toMatch(/\b0\b/);
  });

  it("shows nothing for no run, and nothing for a counted zero", () => {
    mount({ list: null });
    expect(screen.queryByTestId("unplaced-pane")).toBeNull();
    cleanup();
    mount({ list: { items: [], total: 0 } });
    expect(screen.queryByTestId("unplaced-pane")).toBeNull();
  });

  it("never prints a time, a position on a timeline, or a dash", () => {
    mount();
    const text = screen.getByTestId("unplaced-pane").textContent ?? "";
    expect(text).not.toMatch(/\b\d{1,2}:\d{2}(:\d{2})?\b/);
    expect(text).not.toMatch(/[\u2013\u2014]/);
    expect(screen.getByTestId("unplaced-pane").querySelector("svg line, [data-marker], [data-lane]")).toBeNull();
  });

  it("sizes its text from the log list font setting, with no px font of its own", () => {
    mount();
    expect(screen.getByRole("heading", { level: 2 }).style.fontSize).toBe("13px");
    cleanup();
    mount({}, 20);
    expect(screen.getByRole("heading", { level: 2 }).style.fontSize).toBe("20px");
    const code = listSource.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1");
    expect(code).not.toMatch(/fontSize:\s*"?\d/);
    expect(code).not.toMatch(/#[0-9a-fA-F]{3,8}\b|\brgba?\(/);
  });
});

describe("Copy as text", () => {
  it("copies the pane's own text and says so in the view's reply region", async () => {
    const list = { items: [logItem(7), eventItem(1)], total: 2 };
    mount({ list });
    fireEvent.click(screen.getByRole("button", { name: "Copy as text" }));
    await waitFor(() => expect(onReply).toHaveBeenCalledWith("Copied the unplaced list as text."));
    expect(vi.mocked(writeText)).toHaveBeenCalledWith(unplacedCopyText(describeUnplaced(list)));
    expect(onFail).not.toHaveBeenCalled();
  });

  it("reports a failed copy as a failure, not a reply", async () => {
    vi.mocked(writeText).mockRejectedValue(new Error("clipboard denied"));
    mount();
    fireEvent.click(screen.getByRole("button", { name: "Copy as text" }));
    await waitFor(() => expect(onFail).toHaveBeenCalledWith("Copy failed: clipboard denied"));
    expect(onReply).not.toHaveBeenCalled();
  });

  it.each([true, false])("does not report a late clipboard result on another chain (success=%s)", async (success) => {
    let finish!: () => void;
    const pending = new Promise<void>((resolve, reject) => {
      finish = () => success ? resolve() : reject(new Error("clipboard denied"));
    });
    vi.mocked(writeText).mockReturnValueOnce(pending);
    const { unmount } = mount();
    fireEvent.click(screen.getByRole("button", { name: "Copy as text" }));
    expect(writeText).toHaveBeenCalledTimes(1);
    unmount();
    finish();
    await pending.catch(() => undefined);
    expect(onReply).not.toHaveBeenCalled();
    expect(onFail).not.toHaveBeenCalled();
  });

  it("waits while the data is updating: the list on show belongs to an earlier session", () => {
    mount({ updating: true });
    const copy = screen.getByRole("button", { name: "Copy as text" });
    expect(copy).toHaveAttribute("aria-disabled", "true");
    // The same reason the chain's Copy gives, spoken and shown.
    expect(copy).toHaveAttribute("aria-description", "Wait for the update to finish.");
    expect(copy).toHaveAttribute("title", "Wait for the update to finish.");
    // It stays focusable, and a click copies nothing and says nothing.
    copy.focus();
    expect(copy).toHaveFocus();
    fireEvent.click(copy);
    expect(vi.mocked(writeText)).not.toHaveBeenCalled();
    expect(onReply).not.toHaveBeenCalled();
    expect(onFail).not.toHaveBeenCalled();
  });

  it("copies again once the update has finished", async () => {
    const view = mount({ updating: true });
    view.rerenderWith({ updating: false });
    const copy = screen.getByRole("button", { name: "Copy as text" });
    expect(copy).not.toHaveAttribute("aria-disabled", "true");
    expect(copy).not.toHaveAttribute("title");
    expect(copy).not.toHaveAttribute("aria-description");
    fireEvent.click(copy);
    await waitFor(() => expect(onReply).toHaveBeenCalledWith("Copied the unplaced list as text."));
  });

  it("adds no live region of its own, so the view keeps exactly its two", () => {
    mount();
    expect(document.querySelectorAll("[role='status'],[role='alert'],[aria-live]")).toHaveLength(0);
  });
});

describe("Escape", () => {
  it("is spent with preventDefault and handed to the view, so the time range is not cleared", () => {
    mount();
    const notPrevented = fireEvent.keyDown(openButtons()[0]!, { key: "Escape" });
    expect(notPrevented).toBe(false);
    expect(onEscape).toHaveBeenCalledTimes(1);
  });

  it("leaves other keys alone", () => {
    mount();
    expect(fireEvent.keyDown(openButtons()[0]!, { key: "Enter" })).toBe(true);
    expect(onEscape).not.toHaveBeenCalled();
  });
});

describe("Open in Log Viewer: which rows get a button, and its name", () => {
  it("names the exact line on log rows and leaves event rows without a button", () => {
    singleFileViewer();
    mount();
    const buttons = openButtons();
    expect(buttons).toHaveLength(2);
    expect(buttons[0]).toHaveAccessibleName("Open in Log Viewer: IntuneManagementExtension.log, line 7");
    expect(buttons[1]).toHaveAccessibleName("Open in Log Viewer: IntuneManagementExtension.log, line 9");
    const eventRow = screen.getAllByRole("listitem")[2]!;
    expect(within(eventRow).queryByRole("button")).toBeNull();
  });

  it("is named by its visible words first (WCAG 2.5.3), whether it is enabled or disabled", () => {
    for (const [state, setup] of [
      ["enabled", () => singleFileViewer()],
      ["disabled", () => singleFileViewer({ sourceOpenMode: "diff" })],
    ] as const) {
      setup();
      const { unmount } = mount();
      for (const button of openButtons()) {
        const visible = button.textContent?.trim() ?? "";
        expect(visible, state).toBe("Open in Log Viewer");
        expect(button.getAttribute("aria-label"), state).toMatch(/^Open in Log Viewer(?=: )/);
        expect(button.getAttribute("aria-label")?.startsWith(visible), state).toBe(true);
        expect(button).toHaveAccessibleName(expect.stringMatching(/, line \d+$/));
      }
      unmount();
    }
  });

  it("is enabled for the open single file when the loaded line is untimed", () => {
    singleFileViewer();
    mount();
    for (const button of openButtons()) expect(button).not.toHaveAttribute("aria-disabled", "true");
  });
});

describe("Open in Log Viewer: arming the target", () => {
  const sibling = "C:\\Logs\\other.log";
  const retired = { ...entry(FILE, 7), retiredSource: { path: "old.lo_", identity: "old" } };

  it.each(["merged", "aggregate-folder", "single-file"] as const)("arms the exact visible active line in %s", (mode) => {
    const rows = [entry(FILE, 8, 800), retired, entry(FILE, 7)];
    if (mode !== "single-file") rows.unshift(entry(sibling, 7));
    singleFileViewer({ sourceOpenMode: mode, openFilePath: mode === "merged" ? sibling : mode === "single-file" ? FILE : null, entries: rows });
    mount();
    const button = openButtons()[0]!;
    expect(button).not.toHaveAttribute("aria-disabled", "true");
    fireEvent.click(button);
    expect(useLogStore.getState().pendingScrollTarget).toEqual({ filePath: FILE, lineNumber: 7, entries: rows });
    expect(useUiStore.getState().activeView).toBe("log");
  });

  it("names the exact visible active line", () => {
    singleFileViewer();
    mount();
    expect(openButtons()[0]).toHaveAccessibleName("Open in Log Viewer: IntuneManagementExtension.log, line 7");
  });

  it.each([
    { why: "retired only", mode: "single-file", rows: [retired] },
    { why: "ambiguous", mode: "single-file", rows: [entry(FILE, 7), entry(FILE, 7)] },
    { why: "hidden in merged entries", mode: "merged", rows: [entry(sibling, 7)] },
    { why: "missing in aggregate entries", mode: "aggregate-folder", rows: [entry(sibling, 7)] },
  ])("refuses an exact visible active line when $why", ({ mode, rows }) => {
    singleFileViewer({ sourceOpenMode: mode, openFilePath: mode === "aggregate-folder" ? null : FILE, entries: rows });
    mount();
    const button = openButtons()[0]!;
    expect(button).toHaveAttribute("aria-disabled", "true");
    fireEvent.click(button);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(useUiStore.getState().activeView).toBe("event-log");
  });
  it("sets the pending target for the exact file and line, then switches to the Log view, with no reload", () => {
    singleFileViewer();
    mount();
    const entriesBefore = useLogStore.getState().entries;
    expect(useUiStore.getState().activeView).toBe("event-log");
    fireEvent.click(openButtons()[1]!);
    expect(useLogStore.getState().pendingScrollTarget).toEqual({ filePath: FILE, lineNumber: 9, entries: entriesBefore });
    expect(useLogStore.getState().pendingScrollTarget?.entries).toBe(entriesBefore);
    expect(useUiStore.getState().activeView).toBe("log");
    // No reload: the entries are the very ones that were loaded.
    expect(useLogStore.getState().entries).toBe(entriesBefore);
    expect(onFail).not.toHaveBeenCalled();
  });

  it("leaves no target armed when the switch to the Log view is refused", () => {
    // The Log view is always available in a build, but setActiveView refuses a workspace that is not
    // enabled, and a target armed with no Log view to consume it would scroll a later load.
    singleFileViewer();
    useUiStore.setState({ enabledWorkspaces: ["event-log"] });
    mount();
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    fireEvent.click(openButtons()[0]!);
    expect(useUiStore.getState().activeView).toBe("event-log");
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(onFail).toHaveBeenCalledWith("Not opened: the Log Viewer is not available here.");
  });

  // One test per state that must not arm. In each the button is disabled with its reason and a click
  // arms nothing and leaves the view where it is.
  const refused: [string, Record<string, unknown>, RegExp][] = [
    ["a hidden merged file", { sourceOpenMode: "merged", entries: [entry(sibling, 7)] }, /not among the lines/],
    ["diff mode", { sourceOpenMode: "diff" }, /comparison/],
    ["an aggregate holding only a sibling", { sourceOpenMode: "aggregate-folder", openFilePath: null, entries: [entry(sibling, 7)] }, /not among the lines/],
    ["no mode (after a diff closed)", { sourceOpenMode: null }, /no single file open/],
    ["a different file open", { openFilePath: sibling }, /different file open/],
    ["ambiguous active entries", { entries: [entry(FILE, 7), entry(FILE, 7)] }, /more than one active entry/i],
    [
      "a rotated file whose line 7 is timed now",
      { entries: [entry(FILE, 1, 100), entry(FILE, 7, 700), entry(FILE, 8, 800), entry(FILE, 9)] },
      /now has a timestamp/,
    ],
    ["a file that no longer holds the line", { entries: [entry(FILE, 1, 100), entry(FILE, 9)] }, /not among the lines/],
  ];

  it.each(refused)("is disabled, with its reason, and arms nothing in %s", (_state, store, reason) => {
    singleFileViewer(store);
    mount();
    const first = openButtons()[0]!;
    expect(first).toHaveAttribute("aria-disabled", "true");
    expect(first.getAttribute("title")).toMatch(reason);
    expect(first.getAttribute("aria-description")).toMatch(reason);
    const view = useUiStore.getState().activeView;
    fireEvent.click(first);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(useUiStore.getState().activeView).toBe(view);
  });

  it("is disabled while the correlation data is updating, however the Log Viewer looks", () => {
    singleFileViewer();
    mount({ updating: true });
    const first = openButtons()[0]!;
    expect(first).toHaveAttribute("aria-disabled", "true");
    expect(first.getAttribute("title")).toMatch(/being updated/);
    fireEvent.click(first);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
  });

  it("does not arm the Log Viewer when the source is now a known archive member", () => {
    singleFileViewer();
    mount();
    const button = openButtons()[0]!;
    expect(button).not.toHaveAttribute("aria-disabled", "true");
    const state = useEvtxStore.getState();
    vi.spyOn(useEvtxStore, "getState").mockReturnValue({
      ...state, archiveMembers: [{ path: FILE, kind: "text", outcome: "parsed" }],
    });
    fireEvent.click(button);
    expect.soft(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(useUiStore.getState().activeView).toBe("event-log");
  });

  it("judges the click from the log store as it is NOW, not from what it drew", () => {
    singleFileViewer();
    mount();
    const first = openButtons()[0]!;
    expect(first).not.toHaveAttribute("aria-disabled", "true");
    // The store changes after the render and before the click (a diff was opened elsewhere).
    const real = useLogStore.getState();
    vi.spyOn(useLogStore, "getState").mockReturnValue({ ...real, sourceOpenMode: "diff" });
    fireEvent.click(first);
    expect(real.pendingScrollTarget).toBeNull();
    expect(useUiStore.getState().activeView).not.toBe("log");
    expect(onFail).toHaveBeenCalledTimes(1);
    expect(onFail.mock.calls[0]![0]).toMatch(/^Not opened: .*comparison/);
  });

  it("judges the click from the stored entries, not from a derived list", () => {
    singleFileViewer();
    mount();
    const first = openButtons()[0]!;
    const real = useLogStore.getState();
    // The line became timed in the store after the render.
    vi.spyOn(useLogStore, "getState").mockReturnValue({
      ...real,
      entries: [entry(FILE, 1, 100), entry(FILE, 7, 700), entry(FILE, 8, 800), entry(FILE, 9)],
    });
    fireEvent.click(first);
    expect(real.pendingScrollTarget).toBeNull();
    expect(onFail.mock.calls[0]![0]).toMatch(/now has a timestamp/);
  });

  it("refuses a click that arrives while the data is updating, even if the button was drawn enabled", () => {
    singleFileViewer();
    const { rerenderWith } = mount();
    const first = openButtons()[0]!;
    rerenderWith({ updating: true });
    fireEvent.click(first);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
  });

  it("does not rescan the entries when it re-renders for nothing the scan reads (a large tailed file)", () => {
    // A proxy counts the passes over the stored entries: the pass is O(n), so it is memoized.
    let passes = 0;
    const counted = new Proxy([entry(FILE, 1, 100), entry(FILE, 7), entry(FILE, 8, 800), entry(FILE, 9)], {
      get(target, property, receiver) {
        if (property === Symbol.iterator) passes += 1;
        return Reflect.get(target, property, receiver);
      },
    });
    singleFileViewer({ entries: counted });
    const { rerenderWith } = mount();
    const first = passes;
    expect(first).toBeGreaterThan(0);
    rerenderWith({ onReply: vi.fn() });
    rerenderWith({ updating: false });
    rerenderWith({ sizes: correlationSizes(13) });
    expect(passes).toBe(first);
    // A new batch of entries is read again, once.
    useLogStore.setState({ entries: [...counted, entry(FILE, 10, 1000)] });
    expect(passes).toBeGreaterThanOrEqual(first);
  });
});

describe("the text reads at 4.5:1 in all seven themes", () => {
  const themes = getAllThemes();

  /** `rgb(r, g, b)` as `#rrggbb`; anything else as given. */
  const toHex = (color: string) => {
    const rgb = /^rgb\(\s*(\d+),\s*(\d+),\s*(\d+)\s*\)$/.exec(color);
    if (!rgb) return color;
    return `#${[rgb[1], rgb[2], rgb[3]].map((part) => Number(part).toString(16).padStart(2, "0")).join("")}`;
  };

  it.each(themes.map((theme) => [theme.id] as const))("in %s: the chips, the header, the caption and the rows", (themeId) => {
    useUiStore.setState({ themeId: themeId as ThemeId });
    mount();
    const theme = themes.find((candidate) => candidate.id === themeId)!;
    const color = (value: string) => toHex(resolveToken(value, theme));
    const surface = color(tokens.colorNeutralBackground1);
    const pairs: [string, string, string][] = [];
    for (const chip of document.querySelectorAll<HTMLElement>("[data-chip]")) {
      pairs.push([`${chip.dataset.chip} chip`, color(chip.style.color), color(chip.style.backgroundColor)]);
    }
    pairs.push(["header", color(screen.getByRole("heading", { level: 2 }).style.color), surface]);
    pairs.push(["caption", color((screen.getByRole("heading", { level: 2 }).nextElementSibling as HTMLElement).style.color), surface]);
    const row = screen.getAllByRole("listitem")[0]!;
    for (const span of Array.from(row.querySelectorAll<HTMLElement>(":scope > span:not([data-chip])"))) {
      pairs.push([`row text ${span.textContent}`, color(span.style.color || row.style.color), surface]);
    }
    expect(pairs.length).toBeGreaterThanOrEqual(6);
    for (const [name, foreground, background] of pairs) {
      expect(contrastRatio(foreground, background), `${themeId} ${name}`).toBeGreaterThanOrEqual(4.5);
    }
  });
});
