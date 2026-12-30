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
import { boundUtf8WithDigest } from "../../lib/bounded-utf8";
import { contrastRatio } from "../../lib/color-contrast";
import { EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT } from "./event-analysis-session";
import { getAllThemes } from "../../lib/themes";
import type { ThemeId } from "../../lib/themes/types";
import { useLogStore } from "../../stores/log-store";
import { useUiStore } from "../../stores/ui-store";
import type { LogEntry } from "../../types/log";
import { EvtxUnplacedList } from "./EvtxUnplacedList";
import { evtxViewTabId, sanitizeLayout, useEvtxLayoutStore } from "./evtx-layout-store";
import { useEvtxStore } from "./evtx-store";
import { correlationSizes } from "./EvtxCorrelationLanes";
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
  ({
    filePath, lineNumber, timestamp, id: lineNumber, component: null, sourceFile: "writer.cpp",
    message: `line ${lineNumber} in writer.cpp`,
  }) as unknown as LogEntry;

function requireFixture<T>(value: T | null | undefined, label: string): T {
  if (value == null) throw new Error(`Missing ${label}`);
  return value;
}

type EvtxUnplacedListProps = ComponentProps<typeof EvtxUnplacedList>;

let onReply: ReturnType<typeof vi.fn>;
let onFail: ReturnType<typeof vi.fn>;
let onEscape: ReturnType<typeof vi.fn>;

function mount(extra: Partial<EvtxUnplacedListProps> = {}, fontSize = 13) {
  const entries = useLogStore.getState().entries;
  const viewerItem = (line: number): UnplacedItem => {
    const ordinal = entries.findIndex((candidate) =>
      !candidate.retiredSource && candidate.filePath === FILE && candidate.lineNumber === line,
    );
    if (ordinal < 0) return logItem(line);
    return { ...logItem(line), message: requireFixture(entries[ordinal], `log entry ${ordinal}`).message, logInput: { kind: "entry", ordinal } };
  };
  const props: EvtxUnplacedListProps = {
    list: { items: [viewerItem(7), viewerItem(9), eventItem(1)], total: 3 },
    messageSource: { key: "session:1", records: [], entries },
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
const openButton = (index: number) => requireFixture(openButtons()[index], `Open in Log Viewer button ${index}`);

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
  useLogStore.setState({ openFilePath: null, sourceOpenMode: null, entries: [], pendingScrollTarget: null, isLoading: false });
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("what it shows", () => {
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

  it("wraps long source metadata without changing the text or breaking ordinary words", () => {
    const path = boundUtf8WithDigest(FILE.replace("Intune", "W".repeat(256) + "Intune"), EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT);
    const item = logItem(7, path);
    item.origin.source = path;
    const list = { items: [item], total: 1 };
    const [row] = describeUnplaced(list).rows;
    if (!row) throw new Error("Expected the compacted log row");
    mount({ list });
    const rendered = within(screen.getByRole("listitem"));
    for (const text of [row.context, row.label, row.position]) {
      const field = rendered.getByText(text);
      expect(field.textContent).toBe(text);
      const style = getComputedStyle(field);
      expect.soft(style.overflowWrap, text).toBe("anywhere");
      expect.soft(style.wordBreak, text).not.toBe("break-all");
      expect.soft(style.whiteSpace, text).not.toBe("nowrap");
    }
  });

  it("distinguishes an individual placeholder from identical genuine unplaced text", async () => {
    const message = "Message omitted by the preview limit";
    const items = [
      { ...eventItem(1), message, messageProjected: false },
      { ...eventItem(2), message, messageProjected: true },
      { ...logItem(7), message },
    ];
    mount({ list: { items, total: 3 } });
    const rows = within(screen.getByRole("list", { name: "Unplaced entries" })).getAllByRole("listitem");
    expect(rows).toHaveLength(3);
    expect(screen.getByText("The engine supplied a placeholder for 1 of 3 message previews.")).toBeInTheDocument();
    rows.forEach((row, index) => {
      const text = within(row).getByText(message);
      expect(text.textContent).toBe(message);
      expect.soft(text.getAttribute("aria-description") ?? "").toMatch(index === 1 ? /placeholder/i : /^$/);
      expect.soft(/placeholder/i.test(text.title)).toBe(index === 1);
      expect(text.getAttribute("role")).toBe(index === 1 ? "note" : null);
      expect(text).not.toHaveAttribute("tabindex");
    });
    await copyFull();
    await waitFor(() => expect(onReply).toHaveBeenCalled());
    expect(writeText).toHaveBeenCalledWith(unplacedCopyText(describeUnplaced({ items: [eventItem(1), eventItem(2), logItem(7)], total: 3 })));
  });

  it("shows projected messages with their origins while keeping copies and navigation scoped", async () => {
    singleFileViewer();
    const entries = useLogStore.getState().entries;
    const items = [
      { ...logItem(7), message: "line 7 in writer.cpp", logInput: { kind: "entry" as const, ordinal: 1 } },
      {
        ...eventItem(1),
        message: "Message available in event grid/log view [8193 bytes; digest=1234567890abcdef]",
        messageProjected: true,
      },
    ];
    mount({ list: { items, total: 5 } });
    const rows = within(screen.getByRole("list", { name: "Unplaced entries" })).getAllByRole("listitem");
    expect(rows).toHaveLength(2);
    expect(within(rows[0]).getByText(items[0].message)).toBeInTheDocument();
    expect(within(rows[1]).getByText(items[1].message)).toBeInTheDocument();
    expect(rows[1]).toHaveTextContent("record 88001");
    expect(screen.getByText("The engine supplied a placeholder for 1 of 2 message previews.")).toBeInTheDocument();
    expect(screen.getByTestId("unplaced-omitted")).toHaveTextContent("3 omitted");
    await copyFull();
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

  it("expands shuffled standalone previews by their submitted log ordinal", () => {
    const prefix = "x".repeat(9 * 1024);
    const entries = [1, 2, 3].map((n) => ({
      ...entry(FILE, 7), message: prefix + logItem(n).message,
    }));
    const ordinals = [2, 0, 1];
    const items = ordinals.map((ordinal): UnplacedItem => ({
      ...logItem(7), logInput: { kind: "entry", ordinal },
      message: "Message omitted by the preview limit", messageProjected: true,
    }));
    mount({ list: { items, total: items.length }, messageSource: { key: "session:1", records: [], entries } });
    const rows = screen.getAllByRole("listitem");
    for (const [index, ordinal] of ordinals.entries()) {
      const row = within(requireFixture(rows[index], `preview row ${index}`));
      const original = requireFixture(entries[ordinal], `submitted entry ${ordinal}`);
      fireEvent.click(row.getByRole("button", { name: "Show full message" }));
      const full = row.getByRole("region", { name: "Full message" });
      expect(full.textContent?.slice(prefix.length)).toBe(original.message.slice(prefix.length));
    }
  });

  it("opens the exact local message over 8 MiB, keeps it out of copies and withdraws it on refresh", async () => {
    const row: UnplacedItem = {
      ...logItem(7), logInput: { kind: "entry", ordinal: 0 },
      message: "Message omitted by the preview limit", messageProjected: true,
    };
    const original = {
      ...entry(FILE, 7), id: 7, component: null, sourceFile: "writer.cpp",
      message: "x".repeat(8 * 1024 * 1024) + logItem(7).message,
    };
    const list = { items: [row], total: 1 };
    const messageSource = { key: "session:1", records: [], entries: [original] };
    const { container, rerenderWith } = mount({ list, messageSource });
    const show = { name: "Show full message" };
    expect(screen.getByText(row.message)).toBeVisible();
    expect(container.innerHTML.length).toBeLessThan(64 * 1024);
    fireEvent.click(screen.getByRole("button", show));
    expect(screen.getByRole("region", { name: "Full message" }).textContent === original.message).toBe(true);
    expect(container.textContent?.includes(row.message)).toBe(false);
    expect(container.textContent?.includes("The engine supplied a placeholder for this message preview.")).toBe(true);

    await copyFull();
    await waitFor(() => expect(onReply).toHaveBeenCalled());
    expect(writeText).toHaveBeenCalledWith(unplacedCopyText(describeUnplaced({ items: [logItem(7)], total: 1 })));

    rerenderWith({ messageSource: { ...messageSource, key: "session:2" } });
    expect(screen.queryByRole("region", { name: "Full message" })).toBeNull();
    fireEvent.click(screen.getByRole("button", show));
    rerenderWith({ updating: true, messageSource: { ...messageSource, key: "session:2" } });
    expect(screen.getByText(row.message)).toBeVisible();
    expect(container.textContent?.includes(original.message)).toBe(false);
    expect(screen.queryByRole("button", show)).toBeNull();
  });

  it("reuses an expanded native Message on unrelated renders and closes it on revision change", () => {
    const item = eventItem(1);
    const { origin } = item;
    if (origin.kind !== "event") throw new Error("Expected the Windows event fixture");
    const value = "x".repeat(100) + item.message;
    const message = `Message: ${value.slice(0, 77)}...`;
    let reads = 0;
    const record = {
      id: 1, eventRecordId: origin.recordId, eventRecordIdText: origin.recordIdText,
      timestamp: "", timestampEpoch: null, provider: origin.provider, channel: origin.channel,
      eventId: origin.eventId, level: "Information" as const, computer: origin.machine ?? "",
      sourceLabel: origin.source, message, rawXml: "",
      eventData: [{ name: "Message", get value() { reads += 1; return value; } }],
    };
    const preview = { ...item, origin: { ...origin, inputOrdinal: 0 }, message };
    const messageSource = { key: "session:1", records: [record], entries: [] };
    const { container, rerenderWith } = mount({ list: { items: [preview], total: 1 }, messageSource });
    reads = 0;
    fireEvent.click(screen.getByRole("button", { name: "Show full message" }));
    const full = screen.getByRole("region", { name: "Full message" });
    expect(full.textContent).toBe(`Message: ${value}`);
    expect(reads).toBeGreaterThan(0);

    reads = 0;
    rerenderWith({ onReply: vi.fn() });
    expect(screen.getByRole("region", { name: "Full message" })).toBe(full);
    expect.soft(reads).toBe(0);

    rerenderWith({ messageSource: { ...messageSource, key: "session:2" } });
    expect(screen.queryByRole("region", { name: "Full message" })).toBeNull();
    expect(screen.getByText(message)).toBeVisible();
    expect(container.textContent).not.toContain(value);
  });

  it("expands the exact projected event over 8 MiB only for a verified session occurrence", () => {
    const { origin } = eventItem(1);
    if (origin.kind !== "event") throw new Error("Expected the Windows event fixture");
    const first = {
      id: 1, eventRecordId: origin.recordId, eventRecordIdText: origin.recordIdText,
      timestamp: "", timestampEpoch: null, provider: origin.provider, channel: origin.channel,
      eventId: origin.eventId, level: "Information" as const, computer: origin.machine ?? "",
      sourceLabel: origin.source, message: "Enrollment failed", eventData: [], rawXml: "",
    };
    // Three UTF-8 bytes per scalar put the success beyond the transport limit.
    const message = `${first.message}\n${"\u754c".repeat(3 * 1024 * 1024)}\nEnrollment succeeded`;
    const records = [first, { ...first, id: 2, message }];
    const messageSource = { key: "session:1", records, entries: [] };
    const preview: UnplacedItem = {
      ...eventItem(1), message: "Message omitted by the analysis transport limit", messageProjected: true,
    };
    const items = [1, 0].map((inputOrdinal) => ({ ...preview, origin: { ...origin, inputOrdinal } }));
    const { container, rerenderWith } = mount({ list: { items, total: 2 }, messageSource });
    const show = { name: "Show full message" };
    const full = { name: "Full message" };
    const rows = screen.getAllByRole("listitem");
    const secondSubmitted = requireFixture(rows[0], "second submitted event");
    const firstSubmitted = requireFixture(rows[1], "first submitted event");
    expect(container.innerHTML.length).toBeLessThan(64 * 1024);
    fireEvent.click(within(firstSubmitted).getByRole("button", show));
    fireEvent.click(within(secondSubmitted).getByRole("button", show));
    expect(screen.queryAllByRole("region", full).length).toBe(2);
    expect(within(firstSubmitted).queryByRole("region", full)?.textContent === first.message).toBe(true);
    expect(within(secondSubmitted).queryByRole("region", full)?.textContent === message).toBe(true);

    rerenderWith({ messageSource: { ...messageSource, key: "session:2" } });
    expect(screen.queryAllByRole("region", full).length).toBe(0);
    expect(container.textContent?.includes("Enrollment succeeded")).toBe(false);
    const duplicate = [0, 0].map((inputOrdinal) => ({ ...preview, origin: { ...origin, inputOrdinal } }));
    rerenderWith({ list: { items: duplicate, total: 2 } });
    expect(screen.getAllByText(preview.message)).toHaveLength(2);
    expect(screen.queryAllByRole("button", show)).toHaveLength(0);
    expect(screen.queryAllByRole("region", full)).toHaveLength(0);
    expect(container.textContent?.includes(first.message)).toBe(false);
    rerenderWith({ list: { items: [preview], total: 1 } });
    expect(screen.queryByRole("button", show)).toBeNull();
    expect(container.textContent?.includes(first.message)).toBe(false);
    rerenderWith({ updating: true });
    expect(screen.queryByRole("button", show)).toBeNull();
    expect(container.textContent?.includes(first.message)).toBe(false);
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

function openCopyChoice(trigger = screen.getByRole("button", { name: "Copy as text" })) {
  const writes = vi.mocked(writeText).mock.calls.length;
  fireEvent.click(trigger);
  expect(writeText).toHaveBeenCalledTimes(writes);
  return screen.getByRole("dialog", { name: /copy/i });
}

async function copyFull(trigger?: HTMLElement) {
  const dialog = openCopyChoice(trigger);
  await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Full" })); });
  await waitFor(() => expect(dialog).not.toBeInTheDocument());
}

describe("Copy as text", () => {
  it.each(["Cancel", "Escape"])("cancels the privacy choice without writing unplaced metadata (%s)", async (action) => {
    mount();
    const trigger = screen.getByRole("button", { name: "Copy as text" });
    const dialog = openCopyChoice(trigger);
    expect(dialog).toHaveAccessibleDescription(/Full includes unmasked identifiers.*secrets/i);
    const cancel = within(dialog).getByRole("button", { name: "Cancel" });
    await waitFor(() => expect(cancel).toHaveFocus());
    if (action === "Escape") fireEvent.keyDown(cancel, { key: "Escape" });
    else fireEvent.click(cancel);
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    expect(trigger).toHaveFocus();
    expect(onEscape).not.toHaveBeenCalled();
    expect(writeText).not.toHaveBeenCalled();
    expect(onReply).not.toHaveBeenCalled();
    expect(onFail).not.toHaveBeenCalled();
  });

  it("keeps the privacy choice open when the same disputed rows are republished", async () => {
    const row: UnplacedItem = { ...logItem(7), logInput: { kind: "record", ordinal: 0 } };
    const list = { items: [row] as const, total: 1, disputedRows: new Set([row]) };
    const { rerenderWith } = mount({ list });
    const dialog = openCopyChoice();
    rerenderWith({ list: { ...list, disputedRows: new Set(list.disputedRows) } });
    expect(screen.getByRole("dialog", { name: /copy/i })).toBe(dialog);
    expect(within(dialog).getByRole("button", { name: "Full" })).toBeVisible();
    expect(writeText).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    expect(writeText).not.toHaveBeenCalled();
  });

  it.each(["items", "total", "revision", "update"])("retires the privacy choice on a %s change", async (change) => {
    const list = { items: [eventItem(1)], total: 1 };
    const { rerenderWith } = mount({ list });
    const dialog = openCopyChoice();
    const full = within(dialog).getByRole("button", { name: "Full" });
    if (change === "items") rerenderWith({ list: { ...list, items: [eventItem(2)] } });
    else if (change === "total") rerenderWith({ list: { ...list, total: 2 } });
    else if (change === "revision") rerenderWith({ messageSource: { key: "session:2", records: [], entries: [] } });
    else rerenderWith({ updating: true });
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    fireEvent.click(full);
    expect(writeText).not.toHaveBeenCalled();
  });

  it("copies the pane's own text and says so in the view's reply region", async () => {
    const list = { items: [logItem(7), eventItem(1)], total: 2 };
    mount({ list });
    const rows = screen.getByRole("list", { name: "Unplaced entries" });
    expect(rows).toHaveTextContent("DESKTOP-01");
    await copyFull();
    expect(writeText).toHaveBeenCalledTimes(1);
    expect(writeText).toHaveBeenCalledWith(expect.stringContaining("DESKTOP-01"));
    expect(rows).toHaveTextContent("DESKTOP-01");
    await waitFor(() => expect(onReply).toHaveBeenCalledWith("Copied the unplaced list as text."));
    expect(vi.mocked(writeText)).toHaveBeenCalledWith(unplacedCopyText(describeUnplaced(list)));
    const second = openCopyChoice();
    fireEvent.click(within(second).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(second).not.toBeInTheDocument());
    expect(writeText).toHaveBeenCalledTimes(1);
    expect(onReply).toHaveBeenCalledTimes(1);
    expect(onFail).not.toHaveBeenCalled();
  });

  it("reports a failed copy as a failure, not a reply", async () => {
    vi.mocked(writeText).mockRejectedValue(new Error("clipboard denied"));
    mount();
    await copyFull();
    await waitFor(() => expect(onFail).toHaveBeenCalledWith("Copy failed: clipboard denied"));
    expect(onReply).not.toHaveBeenCalled();
  });

  it.each([true, false])("does not report a late clipboard result on another chain (success=%s)", async (success) => {
    let finish: (() => void) | undefined;
    const pending = new Promise<void>((resolve, reject) => {
      finish = () => success ? resolve() : reject(new Error("clipboard denied"));
    });
    vi.mocked(writeText).mockReturnValueOnce(pending);
    const { unmount } = mount();
    await copyFull();
    expect(writeText).toHaveBeenCalledTimes(1);
    unmount();
    requireFixture(finish, "clipboard completion")();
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
    await copyFull(copy);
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
    const notPrevented = fireEvent.keyDown(openButton(0), { key: "Escape" });
    expect(notPrevented).toBe(false);
    expect(onEscape).toHaveBeenCalledTimes(1);
  });

  it("leaves other keys alone", () => {
    mount();
    expect(fireEvent.keyDown(openButton(0), { key: "Enter" })).toBe(true);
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
    const eventRow = requireFixture(screen.getAllByRole("listitem")[2], "event row");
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

describe("Open in Log Viewer: verified input identity", () => {
  const unlinked = logItem(7);
  delete unlinked.logInput;
  unlinked.origin.source = FILE;
  const linked: UnplacedItem = { ...unlinked, logInput: { kind: "entry", ordinal: 0 } };
  const archived: UnplacedItem = { ...unlinked, logInput: { kind: "record", ordinal: 0 } };
  const original = {
    ...entry(FILE, 7), id: 7, component: null, sourceFile: FILE, message: unlinked.message,
  };
  const replacement = { ...original, message: entry(FILE, 7).message };
  const source = {
    key: "session:1", entries: [original],
    records: [{
      id: 7, eventRecordId: 7, originKind: "log" as const, sourceLabel: FILE,
      timestamp: "", timestampEpoch: null, provider: "", computer: "", channel: "",
      eventId: 0, level: "Information" as const, message: unlinked.message, eventData: [], rawXml: "",
    }],
  };
  const list = (item: UnplacedItem) => ({ items: [item], total: 1 });

  describe("Show in table for an archived log", () => {
    const target = { ...requireFixture(source.records[0], "archive row"), id: 42, channel: FILE };
    const other = { ...target, id: 41, provider: "Other" };
    const messageSource = { ...source, records: [other, target] };
    const cited: UnplacedItem = { ...archived, logInput: { kind: "record", ordinal: 1 } };
    const show = { name: /^Show in table\b/ };

    beforeEach(() => {
      singleFileViewer({ entries: source.entries });
      useEvtxStore.getState().reset();
      useEvtxStore.setState({
        records: [target, other], selectedRecordId: other.id, sourceMode: "files",
        selectedChannels: new Set([target.channel]), timeWindow: "all",
      });
      useEvtxLayoutStore.setState(sanitizeLayout({ activeView: "correlation", panels: { insights: false } }));
      render(<button role="tab" id={evtxViewTabId("table")}>Table</button>);
    });

    afterEach(() => {
      cleanup();
      useEvtxStore.getState().reset();
      useEvtxLayoutStore.setState(sanitizeLayout(undefined));
    });

    it("withholds archive navigation and expansion when an event claims its record position", () => {
      const event = eventItem(1);
      const { origin } = event;
      if (origin.kind !== "event") throw new Error("Expected the Windows event fixture");
      const input = {
        ...target, id: other.id, originKind: "event" as const, eventRecordId: origin.recordId,
        eventRecordIdText: origin.recordIdText, eventId: origin.eventId, provider: origin.provider,
        channel: origin.channel, computer: origin.machine ?? "", sourceLabel: origin.source, message: "Event original",
      };
      const preview = { message: "Message omitted by the analysis transport limit", messageProjected: true };
      const items = [
        { ...cited, ...preview },
        { ...event, ...preview, origin: { ...origin, inputOrdinal: 1 } },
      ];
      const records = [input, target];
      useEvtxStore.setState({ records });
      const { container } = mount({
        list: { items, total: 2 }, messageSource: { key: "session:1", records, entries: [] },
      });
      expect(screen.getAllByText(preview.message)).toHaveLength(2);
      expect.soft(screen.queryAllByRole("button", show)).toHaveLength(0);
      expect.soft(screen.queryAllByRole("button", { name: "Show full message" })).toHaveLength(0);
      expect(screen.queryByRole("region", { name: "Full message" })).toBeNull();
      expect(container.textContent).not.toContain(target.message);
      expect(container.textContent).not.toContain(input.message);
    });

    it("withdraws only the expanded archive row disputed by Links outside the list", () => {
      const prefix = "m".repeat(8189);
      const first = { ...target, id: other.id, message: `${prefix} first original` };
      const second = { ...target, message: `${prefix} second original` };
      const disputed = { ...cited, message: `${prefix}…` };
      const independent = { ...archived, message: `${prefix}…` };
      const initial = { items: [disputed, independent], total: 2 };
      const expand = { name: "Show full message" };
      const full = { name: "Full message" };
      useEvtxStore.setState({ records: [second, first] });
      const { rerenderWith } = mount({
        list: initial, messageSource: { ...messageSource, records: [first, second] },
      });
      const row = (index: number) => within(requireFixture(screen.getAllByRole("listitem")[index], `archive row ${index}`));
      expect(row(0).getByRole("button", show)).toBeEnabled();
      fireEvent.click(row(0).getByRole("button", expand));
      expect(row(0).getByRole("region", full).textContent === second.message).toBe(true);

      rerenderWith({ list: { ...initial, disputedRows: new Set([disputed]) } });
      expect.soft(row(0).queryByRole("button", show)).toBeNull();
      expect.soft(row(0).queryByRole("button", { name: /^(Show|Hide) full message$/ })).toBeNull();
      expect.soft(row(0).queryByRole("region", full)).toBeNull();
      expect.soft(row(0).queryByText(disputed.message)).toBeVisible();
      fireEvent.click(row(1).getByRole("button", expand));
      expect(row(1).getByRole("region", full).textContent === first.message).toBe(true);
      fireEvent.click(row(1).getByRole("button", show));
      expect(useEvtxStore.getState().selectedRecordId).toBe(first.id);
    });

    it("withdraws archive actions for a duplicate ordinal and restores distinct same-line inputs", () => {
      const prefix = "m".repeat(8189);
      const first = { ...target, id: other.id, message: `${prefix} first original` };
      const second = { ...target, message: `${prefix} second original` };
      const preview = (ordinal: number): UnplacedItem => ({
        ...cited, origin: { ...cited.origin }, logInput: { kind: "record", ordinal }, message: `${prefix}…`,
      });
      const distinct = { items: [preview(1), preview(0)], total: 2 };
      const expand = { name: "Show full message" };
      const full = { name: "Full message" };
      useEvtxStore.setState({ records: [second, first] });
      const { rerenderWith } = mount({
        list: distinct, messageSource: { ...messageSource, records: [first, second] },
      });
      fireEvent.click(requireFixture(screen.getAllByRole("button", expand)[0], "second archive expansion"));
      expect(screen.getByRole("region", full).textContent === second.message).toBe(true);

      rerenderWith({ list: { items: [preview(1), preview(1)], total: 2 } });
      expect(screen.getAllByRole("listitem")).toHaveLength(2);
      expect({
        navigation: screen.queryAllByRole("button", show).length,
        expansion: screen.queryAllByRole("button", { name: /^(Show|Hide) full message$/ }).length,
        originals: screen.queryAllByRole("region", full).length,
      }).toEqual({ navigation: 0, expansion: 0, originals: 0 });

      rerenderWith({ list: distinct });
      const rows = screen.getAllByRole("listitem");
      for (const [index, record] of [second, first].entries()) {
        const row = within(requireFixture(rows[index], `restored archive row ${index}`));
        fireEvent.click(row.getByRole("button", expand));
        expect(row.getByRole("region", full).textContent === record.message).toBe(true);
        fireEvent.click(row.getByRole("button", show));
        expect(useEvtxStore.getState().selectedRecordId).toBe(record.id);
      }
    });

    it("opens the exact submitted row in Details even when the preview equals the full message", () => {
      mount({ list: list(cited), messageSource });
      expect(screen.queryByRole("button", { name: "Show full message" })).toBeNull();
      const viewer = openButton(0);
      expect(viewer).toHaveAttribute("aria-disabled", "true");
      fireEvent.click(viewer);
      expect(useLogStore.getState().pendingScrollTarget).toBeNull();
      expect(useUiStore.getState().activeView).toBe("event-log");

      const button = screen.getByRole("button", show);
      expect(button).not.toHaveAttribute("aria-disabled", "true");
      const tab = screen.getByRole("tab", { name: "Table" });
      button.focus();
      const state = useEvtxStore.getState();
      const latest = vi.spyOn(useEvtxStore, "getState").mockReturnValue({ ...state, records: [{ ...target }, other] });
      try {
        fireEvent.click(button);
      } finally {
        latest.mockRestore();
      }
      expect(useEvtxStore.getState().selectedRecordId).toBe(other.id);
      expect(useEvtxLayoutStore.getState()).toMatchObject({
        activeView: "correlation", railTab: "insights", panels: { insights: false },
      });
      expect(tab).not.toHaveFocus();

      fireEvent.click(button);
      expect(useEvtxStore.getState().selectedRecordId).toBe(target.id);
      expect(useEvtxLayoutStore.getState()).toMatchObject({
        activeView: "table", railTab: "details", panels: { insights: true },
      });
      expect(tab).toHaveFocus();
      expect(useLogStore.getState().pendingScrollTarget).toBeNull();
      expect(useUiStore.getState().activeView).toBe("event-log");
    });

    it("does not transfer a held archive click to an identically labelled replacement", () => {
      const { rerenderWith } = mount({ list: list(cited), messageSource });
      const held = screen.getByRole("button", show);
      const pointer = { pointerId: 1, pointerType: "mouse", isPrimary: true, button: 0 };
      fireEvent.pointerDown(held, { ...pointer, buttons: 1 });
      held.focus();
      rerenderWith({ updating: true, messageSource: undefined });
      const pending = screen.getByRole("button", show);
      expect(pending).toHaveAttribute("aria-disabled", "true");
      expect(pending).toBe(held);
      expect(pending).toHaveFocus();
      expect(document.hasFocus()).toBe(true);
      expect(onEscape).not.toHaveBeenCalled();

      const next = { ...target, id: 43 };
      act(() => useEvtxStore.setState({ records: [next, other] }));
      rerenderWith({
        list: list({ ...cited }),
        messageSource: { ...messageSource, key: "fresh-session:2", records: [other, next] },
      });
      const current = screen.getByRole("button", show);
      expect(current).not.toHaveAttribute("aria-disabled", "true");
      expect.soft(held.isConnected).toBe(false);
      expect.soft(onEscape).toHaveBeenCalledTimes(1);
      fireEvent.pointerUp(held, { ...pointer, buttons: 0 });
      fireEvent.click(held, { detail: 1 });
      expect.soft(useEvtxStore.getState().selectedRecordId).toBe(other.id);
      expect.soft(useEvtxLayoutStore.getState()).toMatchObject({
        activeView: "correlation", railTab: "insights", panels: { insights: false },
      });
      expect.soft(screen.getByRole("tab", { name: "Table" })).not.toHaveFocus();

      fireEvent.pointerDown(current, { ...pointer, buttons: 1 });
      fireEvent.pointerUp(current, { ...pointer, buttons: 0 });
      fireEvent.click(current, { detail: 1 });
      expect(useEvtxStore.getState().selectedRecordId).toBe(next.id);
      expect(useEvtxLayoutStore.getState()).toMatchObject({
        activeView: "table", railTab: "details", panels: { insights: true },
      });
    });

    it("retains archive action focus when the same record returns after pending", () => {
      const { rerenderWith } = mount({ list: list(cited), messageSource });
      const button = screen.getByRole("button", show);
      button.focus();
      rerenderWith({ updating: true, messageSource: undefined });
      expect(button).toHaveFocus();
      expect(button).toHaveAttribute("aria-disabled", "true");
      rerenderWith({
        list: list({ ...cited }),
        messageSource: { ...messageSource, key: "fresh-session:2", records: [other, target] },
      });
      expect(screen.getByRole("button", show)).toBe(button);
      expect(button).not.toHaveAttribute("aria-disabled", "true");
      expect(button).toHaveFocus();
      expect(onEscape).not.toHaveBeenCalled();
    });

    it("does not request archive action focus when an unrelated tab owns focus on replacement", () => {
      const { rerenderWith } = mount({ list: list(cited), messageSource });
      const button = screen.getByRole("button", show);
      const tab = screen.getByRole("tab", { name: "Table" });
      tab.focus();
      expect(tab).toHaveFocus();
      const next = { ...target, id: 43 };
      act(() => useEvtxStore.setState({ records: [next, other] }));
      rerenderWith({
        list: list({ ...cited }),
        messageSource: { ...messageSource, key: "fresh-session:2", records: [other, next] },
      });
      expect.soft(button.isConnected).toBe(false);
      expect(screen.getByRole("button", show)).not.toHaveAttribute("aria-disabled", "true");
      expect(tab).toHaveFocus();
      expect(onEscape).not.toHaveBeenCalled();
    });

    it.each([
      { text: "not-decimal", valid: false },
      { text: "7.0", valid: false },
      { text: "8", valid: false },
      { text: "0007", valid: true },
      { text: undefined, valid: true },
    ])("checks archive decimal identity before expansion and navigation ($text)", ({ text, valid }) => {
      const prefix = "m".repeat(8189);
      const item = { ...cited, message: `${prefix}…` };
      const input = {
        ...target, message: `${prefix} original archive message`,
        ...(text === undefined ? {} : { eventRecordIdText: text }),
      };
      useEvtxStore.setState({ records: [input, other] });
      const { container } = mount({
        list: list(item), messageSource: { ...messageSource, records: [other, input] },
      });
      const expand = { name: "Show full message" };
      if (valid) {
        fireEvent.click(screen.getByRole("button", expand));
        expect(screen.getByRole("region", { name: "Full message" }).textContent === input.message).toBe(true);
        fireEvent.click(screen.getByRole("button", show));
        expect(useEvtxStore.getState().selectedRecordId).toBe(input.id);
        expect(useEvtxLayoutStore.getState().activeView).toBe("table");
        return;
      }

      const button = screen.queryByRole("button", show);
      const reveal = screen.queryByRole("button", expand);
      expect.soft(button).toBeNull();
      expect.soft(reveal).toBeNull();
      if (reveal) fireEvent.click(reveal);
      expect.soft(container.textContent?.includes(input.message)).toBe(false);
      if (button) fireEvent.click(button);
      expect.soft(useEvtxStore.getState().selectedRecordId).toBe(other.id);
      expect.soft(useEvtxLayoutStore.getState().activeView).toBe("correlation");
      expect(openButton(0)).toHaveAttribute("aria-disabled", "true");
    });

    it("checks archive projection once for expansion and navigation until the submitted input changes", async () => {
      const projected = vi.spyOn(await import("./event-analysis-session"), "isAnalysisRecordProjected");
      const provider = "x".repeat(EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT) + "A";
      const component = boundUtf8WithDigest(provider, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT);
      expect(component).not.toBe(boundUtf8WithDigest(provider, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT, true));
      const prefix = "m".repeat(8189);
      const item = { ...cited, origin: { ...cited.origin, component }, message: `${prefix}…` };
      const first = { ...target, provider, message: `${prefix} first` };
      const next = { ...first, message: `${prefix} replacement` };
      const expand = { name: "Show full message" };
      useEvtxStore.setState({ records: [first, other] });
      const { rerenderWith } = mount({
        list: list(item), messageSource: { ...messageSource, records: [other, first] },
      });
      expect(screen.getByRole("button", show)).not.toHaveAttribute("aria-disabled", "true");
      expect(screen.getByRole("button", expand)).toBeVisible();
      expect.soft(projected).toHaveBeenCalledTimes(1);
      rerenderWith({ onReply: vi.fn() });
      rerenderWith({ sizes: correlationSizes(16) });
      expect.soft(projected).toHaveBeenCalledTimes(1);

      act(() => useEvtxStore.setState({ records: [next, other] }));
      rerenderWith({ messageSource: { ...messageSource, records: [other, next] } });
      fireEvent.click(screen.getByRole("button", expand));
      expect(screen.getByRole("region", { name: "Full message" }).textContent === next.message).toBe(true);
      fireEvent.click(screen.getByRole("button", show));
      expect(useEvtxStore.getState().selectedRecordId).toBe(next.id);
      expect(projected).toHaveBeenCalledTimes(2);
    });

    it.each([
      { name: "Open in Log Viewer", item: linked },
      { name: "Show in table", item: cited },
    ])("keeps focus on $name when an update disables the action", ({ name, item }) => {
      const { rerenderWith } = mount({ list: list(item), messageSource });
      const action = () => screen.getByRole("button", { name: (label) => label.startsWith(`${name}:`) });
      const enabled = action();
      expect(enabled).not.toHaveAttribute("aria-disabled", "true");
      enabled.focus();
      expect(enabled).toHaveFocus();

      rerenderWith({ updating: true });
      const disabled = action();
      expect(disabled).toHaveAttribute("aria-disabled", "true");
      expect.soft(disabled).toHaveFocus();
      fireEvent.click(disabled);
      expect(useLogStore.getState().pendingScrollTarget).toBeNull();
      expect(useUiStore.getState().activeView).toBe("event-log");
      expect(useEvtxStore.getState().selectedRecordId).toBe(other.id);
      expect(useEvtxLayoutStore.getState()).toMatchObject({
        activeView: "correlation", railTab: "insights", panels: { insights: false },
      });
    });

    it("reports a hidden duplicate ID without claiming the visible row disappeared", () => {
      mount({ list: list(cited), messageSource });
      const button = screen.getByRole("button", show);
      button.focus();
      act(() => useEvtxStore.setState({ records: [target, other, { ...target, channel: "Hidden.log" }] }));
      const before = useEvtxStore.getState();
      const layout = useEvtxLayoutStore.getState();
      fireEvent.click(button);
      expect(button).toHaveFocus();
      expect(useEvtxStore.getState()).toBe(before);
      expect(useEvtxLayoutStore.getState()).toBe(layout);
      expect(useLogStore.getState().pendingScrollTarget).toBeNull();
      expect(onFail).toHaveBeenCalledWith("Could not verify a single visible table row when you tried to open it.");
    });

    it("keeps an identical standalone line in the Log Viewer", () => {
      mount({ list: list(linked), messageSource });
      expect(screen.queryByRole("button", show)).toBeNull();
      fireEvent.click(openButton(0));
      expect(useLogStore.getState().pendingScrollTarget).toEqual({ filePath: FILE, lineNumber: 7, entries: source.entries });
      expect(useUiStore.getState().activeView).toBe("log");
      expect(useEvtxStore.getState().selectedRecordId).toBe(other.id);
    });

    it.each(["wrong ordinal", "missing input", "conflicting bundle", "updating"])("withdraws the action on %s", (reason) => {
      const { rerenderWith } = mount({ list: list(cited), messageSource });
      expect(screen.getByRole("button", show)).not.toHaveAttribute("aria-disabled", "true");
      const conflict = { ...cited, origin: { ...cited.origin, bundle: "another capture" } };
      const item = reason === "missing input" ? unlinked : reason === "wrong ordinal" ? archived : conflict;
      rerenderWith(reason === "updating" ? { updating: true } : { list: list(item) });
      if (reason === "updating") {
        const button = screen.getByRole("button", show);
        expect(button).toHaveAttribute("aria-disabled", "true");
        fireEvent.click(button);
      } else {
        expect.soft(screen.queryByRole("button", show)).toBeNull();
        expect(screen.getByText("This log entry could not be matched to a single table row.")).toBeVisible();
      }
      expect(openButton(0)).toHaveAttribute("aria-disabled", "true");
      expect(useEvtxStore.getState().selectedRecordId).toBe(other.id);
      expect(useEvtxLayoutStore.getState()).toMatchObject({
        activeView: "correlation", railTab: "insights", panels: { insights: false },
      });
      expect(screen.getByRole("tab", { name: "Table" })).not.toHaveFocus();
      expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    });
  });

  const rawPath = FILE.replace("Intune", "診断".repeat(42) + "Intune");
  function mountLongPath() {
    const compact = boundUtf8WithDigest(rawPath, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT);
    expect(compact).not.toBe(rawPath);
    const input = entry(rawPath, 7);
    const item: UnplacedItem = {
      ...logItem(7, compact), message: input.message, logInput: { kind: "entry", ordinal: 0 },
    };
    singleFileViewer({ openFilePath: rawPath, entries: [input] });
    mount({ list: list(item) });
    const button = openButton(0);
    expect(button).not.toHaveAttribute("aria-disabled", "true");
    return button;
  }

  it.each([false, true])("checks the standalone bundle for both actions when transport projected=%s", (projected) => {
    const sourceBundle = "CMTRACE-20260822-120000-HOST-0123456789abcdef0123456789abcdef";
    const fileBundle = "CMTRACE-20260822-120000-HOST-abcdef0123456789abcdef0123456789";
    const sourceFile = `C:/${"Cases/".repeat(44)}${sourceBundle}/evidence/dhcp.log`;
    const filePath = `C:/ProgramData/CmtraceOpen/Evidence/${fileBundle}/evidence/ccm.log`;
    const message = "x".repeat(projected ? EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT : 9 * 1024) + original.message;
    const input: LogEntry = { ...original, filePath, sourceFile, message, timestampDisplay: null,
      severity: "Info", thread: null, threadDisplay: null, format: "Ccm", timezoneOffset: null };
    const item = logItem(7, filePath);
    const compact = boundUtf8WithDigest(sourceFile, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT);
    const withBundle = (bundle: string) => list({ ...item, logInput: { kind: "entry", ordinal: 0 },
      message: "Message omitted by the preview limit", messageProjected: true,
      origin: { ...item.origin, source: compact, bundle } });
    singleFileViewer({ openFilePath: filePath, entries: [input] });
    // Only transport projection removes the source directory before Rust derives the bundle.
    const { container, rerenderWith } = mount({ list: withBundle(projected ? sourceBundle : fileBundle) });
    const show = { name: "Show full message" };
    const viewer = { name: /^Open in Log Viewer: / };
    expect.soft(screen.queryByRole("button", show)).toBeNull();
    const blocked = screen.getByRole("button", viewer);
    expect.soft(blocked.getAttribute("aria-disabled")).toBe("true");
    fireEvent.click(blocked);
    expect(useLogStore.getState().pendingScrollTarget === null).toBe(true);
    expect(useUiStore.getState().activeView).toBe("event-log");

    rerenderWith({ list: withBundle(projected ? fileBundle : sourceBundle) });
    const open = screen.getByRole("button", viewer);
    expect(open).not.toHaveAttribute("aria-disabled", "true");
    fireEvent.click(screen.getByRole("button", show));
    const full = container.querySelector('[role="region"][aria-label="Full message"]');
    expect(full?.textContent === message).toBe(true);
    fireEvent.click(open);
    const target = useLogStore.getState().pendingScrollTarget;
    expect(target?.filePath).toBe(filePath);
    expect(target?.lineNumber).toBe(7);
    expect(useUiStore.getState().activeView).toBe("log");
  });

  it("opens the raw viewer path and line for a compacted standalone origin", () => {
    const button = mountLongPath();
    const entries = useLogStore.getState().entries;
    fireEvent.click(button);
    expect(useLogStore.getState().pendingScrollTarget).toEqual({ filePath: rawPath, lineNumber: 7, entries });
    expect(useUiStore.getState().activeView).toBe("log");
  });

  it.each([
    ["another file with the same prefix", rawPath.replace("Intune", "Other")],
    ["a replacement at the same path", rawPath],
  ])("refuses a compacted origin after a switch to %s before click", (_why, file) => {
    const button = mountLongPath();
    const state = useLogStore.getState();
    const read = vi.spyOn(useLogStore, "getState").mockReturnValue({
      ...state, openFilePath: file, entries: [entry(file, 7)],
    });
    fireEvent.click(button);
    read.mockRestore();
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(useUiStore.getState().activeView).toBe("event-log");
    expect(onFail).toHaveBeenCalledWith(expect.stringMatching(/^Not opened: /));
  });

  it.each(["file", "source"] as const)("refuses a folded standalone %s digest for both actions", (field) => {
    const path = `c:/${"cases/".repeat(44)}IntuneManagementExtension.log`;
    const compact = boundUtf8WithDigest(path, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT);
    const folded = boundUtf8WithDigest(path, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT, true);
    expect(folded).not.toBe(compact);
    expect(folded).toBe(boundUtf8WithDigest(path.toLowerCase(), EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT));
    const filePath = field === "file" ? path : FILE;
    const sourceFile = field === "source" ? path : "writer.cpp";
    const input: LogEntry = { ...original, filePath, sourceFile, timestampDisplay: null,
      severity: "Info", thread: null, threadDisplay: null, format: "Ccm", timezoneOffset: null,
      message: "x".repeat(9 * 1024) + original.message };
    const withDigest = (digest: string) => {
      const item = logItem(7, field === "file" ? digest : filePath);
      item.origin.source = field === "source" ? digest : sourceFile;
      return list({ ...item, logInput: { kind: "entry", ordinal: 0 },
        message: "Message omitted by the preview limit", messageProjected: true });
    };
    singleFileViewer({ openFilePath: filePath, entries: [input] });
    const { rerenderWith } = mount({ list: withDigest(folded) });
    const show = { name: "Show full message" };
    const viewer = { name: /^Open in Log Viewer: / };
    expect.soft(screen.queryByRole("button", show)).toBeNull();
    const blocked = screen.getByRole("button", viewer);
    expect.soft(blocked.getAttribute("aria-disabled")).toBe("true");
    fireEvent.click(blocked);
    expect(useLogStore.getState().pendingScrollTarget === null).toBe(true);
    expect(useUiStore.getState().activeView).toBe("event-log");

    rerenderWith({ list: withDigest(compact) });
    expect(screen.getByRole("button", show)).toBeVisible();
    expect(screen.getByRole("button", viewer)).not.toHaveAttribute("aria-disabled", "true");
  });

  it("blocks duplicate entry claims while allowing a separately verified viewer line", () => {
    const entries = [original, entry(FILE, 9)];
    singleFileViewer({ entries });
    const duplicate: UnplacedItem = {
      ...linked, origin: { ...linked.origin }, logInput: { kind: "entry", ordinal: 0 },
    };
    const valid: UnplacedItem = { ...logItem(9), logInput: { kind: "entry", ordinal: 1 } };
    mount({ list: { items: [linked, duplicate, valid], total: 3 } });
    expect(openButtons()).toHaveLength(3);
    for (const index of [0, 1]) {
      const button = openButton(index);
      expect.soft(button.getAttribute("aria-disabled")).toBe("true");
      fireEvent.click(button);
      expect.soft(useLogStore.getState().pendingScrollTarget).toBeNull();
      expect.soft(useUiStore.getState().activeView).toBe("event-log");
    }
    const separate = openButton(2);
    expect(separate).not.toHaveAttribute("aria-disabled", "true");
    fireEvent.click(separate);
    expect(useLogStore.getState().pendingScrollTarget).toEqual({ filePath: FILE, lineNumber: 9, entries });
    expect(useUiStore.getState().activeView).toBe("log");
  });

  it("opens the verified entry when its input ordinal differs from its viewer index", () => {
    const entries = [entry(FILE, 1, 100), original];
    singleFileViewer({ entries });
    mount({ list: list(linked), messageSource: source });
    const button = openButton(0);
    expect(button).not.toHaveAttribute("aria-disabled", "true");
    fireEvent.click(button);
    expect(useLogStore.getState().pendingScrollTarget).toEqual({ filePath: FILE, lineNumber: 7, entries });
    expect(useUiStore.getState().activeView).toBe("log");
  });

  it.each([
    { why: "archived record at the same path and line", item: archived, messageSource: source, current: original },
    { why: "missing log input", item: unlinked, messageSource: source, current: original },
    { why: "missing session source", item: linked, messageSource: undefined, current: original },
    { why: "wrong input ordinal", item: linked, messageSource: { ...source, entries: [entry(FILE, 9), original] }, current: original },
    { why: "replaced untimed entry", item: linked, messageSource: source, current: replacement },
  ])("refuses an uncertain link for $why", ({ item, messageSource, current }) => {
    singleFileViewer({ entries: [current] });
    mount({ list: list(item), messageSource });
    const button = openButton(0);
    expect(button).toHaveAttribute("aria-disabled", "true");
    expect(button).toHaveAttribute("aria-description", expect.stringMatching(/\S/));
    fireEvent.click(button);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(useUiStore.getState().activeView).toBe("event-log");
  });

  it.each([true, false])("explains why an archived record cannot open (same viewer path=%s)", (samePath) => {
    const file = samePath ? FILE : FILE.replace("IntuneManagementExtension.log", "other.log");
    if (!samePath) expect(file).not.toBe(FILE);
    singleFileViewer({ openFilePath: file, entries: [entry(file, 7, 700)] });
    const { rerenderWith } = mount({ list: list(archived), messageSource: source });
    const [button] = openButtons();
    if (!button) throw new Error("Missing archived record button");
    const reason = "The standalone Log Viewer cannot open archived log records.";
    expect(button).toHaveAttribute("aria-disabled", "true");
    expect(button).toHaveAttribute("title", reason);
    expect(button).toHaveAttribute("aria-description", reason);
    fireEvent.click(button);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(useUiStore.getState().activeView).toBe("event-log");

    rerenderWith({ updating: true });
    const [stale] = openButtons();
    if (!stale) throw new Error("Missing archived record button during update");
    expect(stale).toHaveAttribute("aria-disabled", "true");
    expect(stale.getAttribute("title")).toMatch(/being updated.*earlier session/);
    expect(stale.getAttribute("aria-description")).toBe(stale.title);
  });

  it("disables the outgoing entry while the Log Viewer is loading", () => {
    singleFileViewer({ entries: [original], isLoading: true });
    mount({ list: list(linked), messageSource: source });
    const button = openButton(0);
    expect(button).toHaveAttribute("aria-disabled", "true");
    expect(button).toHaveAttribute("aria-description", expect.stringMatching(/loading/i));
    fireEvent.click(button);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(useUiStore.getState().activeView).toBe("event-log");
  });

  it("refuses the same outgoing entry when loading starts before click", () => {
    singleFileViewer({ entries: [original] });
    mount({ list: list(linked), messageSource: source });
    const button = openButton(0);
    expect(button).not.toHaveAttribute("aria-disabled", "true");
    const state = useLogStore.getState();
    const read = vi.spyOn(useLogStore, "getState").mockReturnValue({ ...state, isLoading: true });
    fireEvent.click(button);
    read.mockRestore();
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(useUiStore.getState().activeView).toBe("event-log");
    expect(onFail).toHaveBeenCalledWith(expect.stringMatching(/^Not opened: .*loading/i));
  });

  it("rechecks the exact untimed entry when the file and line are reused before click", () => {
    singleFileViewer({ entries: [original] });
    mount({ list: list(linked), messageSource: source });
    const button = openButton(0);
    expect(button).not.toHaveAttribute("aria-disabled", "true");
    const state = useLogStore.getState();
    const read = vi.spyOn(useLogStore, "getState").mockReturnValue({ ...state, entries: [replacement] });
    fireEvent.click(button);
    read.mockRestore();
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(useUiStore.getState().activeView).toBe("event-log");
    expect(onFail).toHaveBeenCalledWith(expect.stringMatching(/^Not opened: /));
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
    const button = openButton(0);
    expect(button).not.toHaveAttribute("aria-disabled", "true");
    fireEvent.click(button);
    expect(useLogStore.getState().pendingScrollTarget).toEqual({ filePath: FILE, lineNumber: 7, entries: rows });
    expect(useUiStore.getState().activeView).toBe("log");
  });

  it("names the exact visible active line", () => {
    singleFileViewer();
    mount();
    expect(openButton(0)).toHaveAccessibleName("Open in Log Viewer: IntuneManagementExtension.log, line 7");
  });

  it.each([
    { why: "retired only", mode: "single-file", rows: [retired] },
    { why: "ambiguous", mode: "single-file", rows: [entry(FILE, 7), entry(FILE, 7)] },
    { why: "hidden in merged entries", mode: "merged", rows: [entry(sibling, 7)] },
    { why: "missing in aggregate entries", mode: "aggregate-folder", rows: [entry(sibling, 7)] },
  ])("refuses an exact visible active line when $why", ({ mode, rows }) => {
    singleFileViewer({ sourceOpenMode: mode, openFilePath: mode === "aggregate-folder" ? null : FILE, entries: rows });
    mount();
    const button = openButton(0);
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
    fireEvent.click(openButton(1));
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
    fireEvent.click(openButton(0));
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
    const first = openButton(0);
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
    const first = openButton(0);
    expect(first).toHaveAttribute("aria-disabled", "true");
    expect(first.getAttribute("title")).toMatch(/being updated/);
    fireEvent.click(first);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
  });

  it("judges the click from the log store as it is NOW, not from what it drew", () => {
    singleFileViewer();
    mount();
    const first = openButton(0);
    expect(first).not.toHaveAttribute("aria-disabled", "true");
    // The store changes after the render and before the click (a diff was opened elsewhere).
    const real = useLogStore.getState();
    const read = vi.spyOn(useLogStore, "getState").mockReturnValue({ ...real, sourceOpenMode: "diff" });
    try {
      fireEvent.click(first);
    } finally {
      read.mockRestore();
    }
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(useUiStore.getState().activeView).not.toBe("log");
    expect(onFail).toHaveBeenCalledTimes(1);
    expect(requireFixture(onFail.mock.calls[0]?.[0], "first onFail message")).toMatch(/^Not opened: .*comparison/);
  });

  it("judges the click from the stored entries, not from a derived list", () => {
    singleFileViewer();
    mount();
    const first = openButton(0);
    const real = useLogStore.getState();
    // The line became timed in the store after the render.
    const read = vi.spyOn(useLogStore, "getState").mockReturnValue({
      ...real,
      entries: [entry(FILE, 1, 100), entry(FILE, 7, 700), entry(FILE, 8, 800), entry(FILE, 9)],
    });
    try {
      fireEvent.click(first);
    } finally {
      read.mockRestore();
    }
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(requireFixture(onFail.mock.calls[0]?.[0], "first onFail message")).toMatch(/now has a timestamp/);
  });

  it("refuses a click that arrives while the data is updating, even if the button was drawn enabled", () => {
    singleFileViewer();
    const { rerenderWith } = mount();
    const first = openButton(0);
    rerenderWith({ updating: true });
    fireEvent.click(first);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
  });

  it("scans a replacement batch once and updates stale viewer actions without rescanning on unrelated renders", () => {
    function countedBatch(rows: LogEntry[]) {
      let scans = 0;
      const entries = new Proxy(rows, {
        get(target, property, receiver) {
          if (property === Symbol.iterator) scans += 1;
          return Reflect.get(target, property, receiver);
        },
      });
      return { entries, passes: () => scans };
    }
    const unchanged = entry(FILE, 9);
    const initial = countedBatch([entry(FILE, 7), unchanged]);
    const replacement = countedBatch([entry(FILE, 7, 700), unchanged, entry(FILE, 10, 1000)]);
    const passes = () => [initial.passes(), replacement.passes()];
    const line7 = () => screen.getByRole("button", { name: /^Open in Log Viewer: .*line 7$/ });
    singleFileViewer({ entries: initial.entries });
    const { rerenderWith } = mount();
    expect(line7()).not.toHaveAttribute("aria-disabled", "true");
    expect(passes()).toEqual([1, 0]);
    rerenderWith({ onReply: vi.fn() });
    rerenderWith({ updating: false });
    expect(passes()).toEqual([1, 0]);

    act(() => {
      useLogStore.setState({ entries: replacement.entries });
    });
    expect.soft(passes()).toEqual([1, 1]);
    expect(line7()).toHaveAttribute("aria-disabled", "true");
    expect(line7()).toHaveAttribute("aria-description", expect.stringMatching(/now has a timestamp/));
    expect(screen.getByRole("button", { name: /^Open in Log Viewer: .*line 9$/ }))
      .not.toHaveAttribute("aria-disabled", "true");
    rerenderWith({ sizes: correlationSizes(13) });
    expect(passes()).toEqual([1, 1]);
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
    const theme = requireFixture(themes.find((candidate) => candidate.id === themeId), `theme ${themeId}`);
    const color = (value: string) => toHex(resolveToken(value, theme));
    const surface = color(tokens.colorNeutralBackground1);
    const list = within(screen.getByRole("list", { name: "Unplaced entries" }));
    const event = list.getByRole("img", { name: "Windows event" });
    expect(event).toBeVisible();
    expect(event).toHaveTextContent("EVT");
    expect(event.style.outlineStyle).toBe("solid");
    expect(event.style.outlineWidth).toBe("1px");
    const selected = color(tokens.colorPaletteBlueBackground2);
    expect(color(event.style.backgroundColor)).toBe(selected);
    expect(contrastRatio(color(event.style.outlineColor), selected)).toBeGreaterThanOrEqual(3);
    expect(list.getAllByRole("img", { name: "Text log line" })).toHaveLength(2);
    const pairs: [string, string, string][] = [];
    for (const chip of document.querySelectorAll<HTMLElement>("[data-chip]")) {
      pairs.push([`${chip.dataset.chip} chip`, color(chip.style.color), color(chip.style.backgroundColor)]);
    }
    pairs.push(["header", color(screen.getByRole("heading", { level: 2 }).style.color), surface]);
    pairs.push(["caption", color((screen.getByRole("heading", { level: 2 }).nextElementSibling as HTMLElement).style.color), surface]);
    const row = requireFixture(screen.getAllByRole("listitem")[0], "first unplaced row");
    for (const span of Array.from(row.querySelectorAll<HTMLElement>(":scope > span:not([data-chip])"))) {
      pairs.push([`row text ${span.textContent}`, color(span.style.color || row.style.color), surface]);
    }
    expect(pairs.length).toBeGreaterThanOrEqual(6);
    for (const [name, foreground, background] of pairs) {
      expect(contrastRatio(foreground, background), `${themeId} ${name}`).toBeGreaterThanOrEqual(4.5);
    }
  });
});
