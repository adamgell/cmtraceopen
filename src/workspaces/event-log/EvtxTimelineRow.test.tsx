import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { Marker } from "../../types/markers";
import { defaultColumnConfig, visibleColumns } from "./evtx-columns";
import { EvtxTimelineRow, resolveEvtxRowVisualState } from "./EvtxTimelineRow";
import type { EvtxRecord } from "./types";

function record(): EvtxRecord {
  return {
    id: 4,
    eventRecordId: 42,
    timestamp: "2026-08-18 12:00:00",
    timestampEpoch: 1_000,
    provider: "Provider",
    channel: "Application",
    eventId: 100,
    level: "Error",
    computer: "PC01",
    message: "setup failure happened",
    eventData: [],
    rawXml: "<Event />",
    sourceLabel: "Application.evtx",
  };
}

function renderRow(overrides: Partial<React.ComponentProps<typeof EvtxTimelineRow>> = {}) {
  return render(
    <EvtxTimelineRow
      record={record()}
      dataIndex={0}
      isSelected={false}
      fontSize={13}
      smallFontSize={10}
      monoFontSize={12}
      lineHeight="18px"
      columnConfig={defaultColumnConfig()}
      columns={visibleColumns(defaultColumnConfig())}
      timeZoneMode="local"
      onSelect={vi.fn()}
      {...overrides}
    />
  );
}

const tagged: Marker = {
  lineId: 5,
  category: "investigate",
  color: "#60a5fa",
  added: "2026-08-18T12:00:00Z",
};

describe("EvtxTimelineRow triage state", () => {
  it("applies selected, marker, severity, match, and default precedence deterministically", () => {
    expect(resolveEvtxRowVisualState({
      isSelected: true,
      marker: tagged,
      level: "Error",
      quickFilterMatch: true,
    })).toBe("selected");
    expect(resolveEvtxRowVisualState({
      isSelected: false,
      marker: tagged,
      level: "Error",
      quickFilterMatch: true,
    })).toBe("marker");
    expect(resolveEvtxRowVisualState({
      isSelected: false,
      marker: null,
      level: "Error",
      quickFilterMatch: true,
    })).toBe("severity");
    expect(resolveEvtxRowVisualState({
      isSelected: false,
      marker: null,
      level: null,
      quickFilterMatch: true,
    })).toBe("match");
    expect(resolveEvtxRowVisualState({
      isSelected: false,
      marker: null,
      level: null,
      quickFilterMatch: false,
    })).toBe("default");
  });
  it("renders text and ARIA metadata when the quick-filter match is enabled", () => {
    renderRow({
      quickFilter: {
        mode: "oneString",
        query: "failure",
        scope: "allColumns",
        action: "show",
        caseSensitive: false,
        highlight: true,
      },
      quickFilterMatch: true,
    });

    expect(screen.getAllByLabelText("Quick-filter match").length).toBeGreaterThan(0);
    expect(screen.getByRole("row")).toHaveAttribute("data-quick-filter-match", "true");
    expect(screen.getByRole("row")).toHaveAttribute(
      "aria-description",
      expect.stringContaining("Quick-filter match"),
    );
    expect(screen.getByText("Match")).toBeInTheDocument();
  });

  it("keeps selected state ahead of marker state and exposes tag/bookmark actions", () => {
    const onTag = vi.fn();
    const onBookmark = vi.fn();
    renderRow({ marker: tagged, isSelected: true, onTag, onBookmark });

    const row = screen.getByRole("row");
    expect(row).toHaveAttribute("aria-selected", "true");
    expect(row).toHaveAttribute("aria-rowindex", "1");
    expect(row).toHaveAttribute("data-marker-category", "investigate");
    const tagButton = screen.getByRole("button", { name: "Remove event tag" });
    const bookmarkButton = screen.getByRole("button", { name: "Bookmark event" });
    const cells = screen.getAllByRole("gridcell");
    const columns = visibleColumns(defaultColumnConfig());
    expect(cells).toHaveLength(columns.length + 1);
    cells.forEach((cell, index) => {
      expect(cell).toHaveAttribute("aria-colindex", String(index + 1));
    });
    expect(cells[0]).toHaveAccessibleName("Event markers");
    columns.forEach((column, index) => {
      expect(cells[index + 1]).toHaveAccessibleName(
        new RegExp(`^${column.label}: `),
      );
    });
    expect(cells[0]).toContainElement(tagButton);
    expect(cells[0]).toContainElement(bookmarkButton);
    expect(tagButton).toHaveAttribute("aria-pressed", "true");
    expect(bookmarkButton).toHaveAttribute("aria-pressed", "false");
    fireEvent.click(tagButton);
    expect(onTag).toHaveBeenCalledWith(expect.objectContaining({ eventRecordId: 42 }));
    fireEvent.keyDown(row, { key: "b" });
    expect(onBookmark).toHaveBeenCalledWith(expect.objectContaining({ eventRecordId: 42 }));
  });

  it("disables marker controls when EventRecordID is unavailable", () => {
    const onTag = vi.fn();
    const onBookmark = vi.fn();
    renderRow({
      record: {
        ...record(),
        eventRecordId: 0,
        eventRecordIdText: "0",
      },
      onTag,
      onBookmark,
    });

    const row = screen.getByRole("row");
    expect(row).toHaveAttribute(
      "aria-description",
      expect.stringContaining("Markers unavailable: EventRecordID is missing")
    );
    const tag = screen.getByRole("button", {
      name: "EventRecordID unavailable; tagging is disabled",
    });
    const bookmark = screen.getByRole("button", {
      name: "EventRecordID unavailable; bookmarking is disabled",
    });
    expect(tag).toBeDisabled();
    expect(bookmark).toBeDisabled();
    fireEvent.click(tag);
    fireEvent.click(bookmark);
    expect(onTag).not.toHaveBeenCalled();
    expect(onBookmark).not.toHaveBeenCalled();
  });

  it("keeps marker shortcuts on the roving row when grouped", () => {
    const onTag = vi.fn();
    const onBookmark = vi.fn();
    renderRow({ grouped: true, onTag, onBookmark, tabIndex: 0 });

    const row = screen.getByRole("row");
    expect(row).toHaveAttribute("aria-level", "1");
    expect(screen.getByRole("button", { name: "Bookmark event" })).toHaveAttribute("tabindex", "-1");
    row.focus();
    fireEvent.keyDown(row, { key: "t" });
    fireEvent.keyDown(row, { key: "b" });

    expect(onTag).toHaveBeenCalledWith(expect.objectContaining({ eventRecordId: 42 }));
    expect(onBookmark).toHaveBeenCalledWith(expect.objectContaining({ eventRecordId: 42 }));
    expect(row).toHaveFocus();
  });

  it.each([
    ["Control", { ctrlKey: true }],
    ["Alt", { altKey: true }],
    ["Shift", { shiftKey: true }],
    ["Meta", { metaKey: true }],
  ])("does not run marker shortcuts when the %s modifier is held", (_label, modifier) => {
    const onTag = vi.fn();
    const onBookmark = vi.fn();
    renderRow({ onTag, onBookmark });

    const row = screen.getByRole("row");
    fireEvent.keyDown(row, { key: "t", ...modifier });
    fireEvent.keyDown(row, { key: "b", ...modifier });

    expect(onTag).not.toHaveBeenCalled();
    expect(onBookmark).not.toHaveBeenCalled();
  });

  it("keeps ungrouped marker controls out of the nested tab order", () => {
    const onTag = vi.fn();
    const onBookmark = vi.fn();
    renderRow({ onTag, onBookmark, tabIndex: 0 });

    const row = screen.getByRole("row");
    expect(row).toHaveAttribute("tabindex", "0");
    expect(row).not.toHaveAttribute("aria-level");
    expect(screen.getByRole("button", { name: "Tag event" })).toHaveAttribute("tabindex", "-1");
    expect(screen.getByRole("button", { name: "Bookmark event" })).toHaveAttribute("tabindex", "-1");

    row.focus();
    expect(row).toHaveFocus();
    fireEvent.keyDown(row, { key: "t" });
    fireEvent.keyDown(row, { key: "b" });
    expect(onTag).toHaveBeenCalledWith(expect.objectContaining({ eventRecordId: 42 }));
    expect(onBookmark).toHaveBeenCalledWith(expect.objectContaining({ eventRecordId: 42 }));
  });

  it("does not render highlight markup when the control is off", () => {
    renderRow({
      quickFilter: {
        mode: "oneString",
        query: "failure",
        scope: "allColumns",
        action: "show",
        caseSensitive: false,
        highlight: false,
      },
      quickFilterMatch: true,
    });

    expect(screen.queryByLabelText("Quick-filter match")).not.toBeInTheDocument();
    expect(screen.getByRole("row")).toHaveAttribute("data-quick-filter-match", "false");
    expect(screen.getByRole("row")).toHaveAttribute("data-evtx-filter-match", "true");
    expect(screen.getByText("Match")).toBeInTheDocument();
  });

  it("highlights only substrings matched by the quick-filter regular expression", () => {
    renderRow({
      record: {
        ...record(),
        provider: "é",
        channel: "Å",
        message: "é",
      },
      quickFilter: {
        mode: "oneString",
        query: "e",
        scope: "allColumns",
        action: "show",
        caseSensitive: false,
        highlight: true,
      },
      quickFilterMatch: true,
    });

    expect(screen.queryByLabelText("Quick-filter match")).not.toBeInTheDocument();
  });
});

describe("EvtxTimelineRow field-query marks (spec 8.3, #833)", () => {
  const aadRecord = (): EvtxRecord => ({
    ...record(),
    provider: "Microsoft-Windows-AAD",
    channel: "Microsoft-Windows-AAD/Operational",
    message: "AAD token broker error on the PCI bus",
    computer: "PC01",
  });
  const fieldFilter = (query: string, caseSensitive = false) => ({
    mode: "fieldQuery" as const,
    query,
    scope: "allColumns" as const,
    action: "show" as const,
    caseSensitive,
    highlight: true,
  });
  const withComputer = {
    ...defaultColumnConfig(),
    order: [...defaultColumnConfig().order, "computer" as const],
  };
  const marks = (root: ParentNode) =>
    Array.from(root.querySelectorAll('mark[aria-label="Quick-filter match"]')).map(
      (mark) => mark.textContent,
    );
  const cell = (label: string) =>
    screen
      .getAllByRole("gridcell")
      .find((candidate) => candidate.getAttribute("aria-label")?.startsWith(`${label}:`))!;

  it("marks a provider: value in the Provider cell only, not in the Channel cell or the message", () => {
    const { container } = renderRow({
      record: aadRecord(),
      quickFilter: fieldFilter("provider:AAD"),
      quickFilterMatch: true,
    });
    expect(marks(container)).toEqual(["AAD"]);
    expect(marks(cell("Provider"))).toEqual(["AAD"]);
    expect(marks(cell("Channel"))).toEqual([]);
    expect(marks(cell("Description"))).toEqual([]);
  });

  it("marks a field value in any case, with Case on, as field values match", () => {
    const { container } = renderRow({
      record: aadRecord(),
      quickFilter: fieldFilter("provider:aad", true),
      quickFilterMatch: true,
    });
    expect(marks(container)).toEqual(["AAD"]);
    expect(marks(cell("Provider"))).toEqual(["AAD"]);
  });

  it("marks a computer: value only in a rendered Computer cell, never in the message", () => {
    const hidden = renderRow({
      record: aadRecord(),
      quickFilter: fieldFilter("computer:PC"),
      quickFilterMatch: true,
    });
    // No Computer column by default, so nothing is marked: not "PC" inside "PCI" in the message.
    expect(marks(hidden.container)).toEqual([]);
    hidden.unmount();

    const shown = renderRow({
      record: aadRecord(),
      columnConfig: withComputer,
      columns: visibleColumns(withComputer),
      quickFilter: fieldFilter("computer:PC"),
      quickFilterMatch: true,
    });
    expect(marks(shown.container)).toEqual(["PC"]);
    expect(marks(cell("Computer"))).toEqual(["PC"]);
    expect(marks(cell("Description"))).toEqual([]);
  });

  it("marks a real zero in an archived description without showing or marking an Event ID", () => {
    const columnConfig = { order: ["eventId" as const, "message" as const], widths: {} };
    renderRow({
      record: { ...record(), originKind: "log", eventId: 0, message: "Exit code 0" },
      columnConfig,
      columns: visibleColumns(columnConfig),
      quickFilter: { ...fieldFilter("0"), scope: "visibleColumns" },
      quickFilterMatch: true,
    });
    expect(marks(cell("Description"))).toEqual(["0"]);
    expect.soft(cell("Event ID").textContent).toBe("");
    expect(marks(cell("Event ID"))).toEqual([]);
  });

  it("keeps marking free text in every cell, beside the field marks", () => {
    const { container } = renderRow({
      record: aadRecord(),
      quickFilter: fieldFilter("token provider:AAD"),
      quickFilterMatch: true,
    });
    expect(marks(container)).toEqual(["AAD", "token"]);
    expect(marks(cell("Description"))).toEqual(["token"]);

    const free = renderRow({
      record: aadRecord(),
      quickFilter: fieldFilter("aad"),
      quickFilterMatch: true,
    });
    // Free text marks wherever it appears, as before: Channel, Provider and the message.
    expect(marks(free.container)).toEqual(["AAD", "AAD", "AAD"]);
  });

  it("marks nothing for negated, source:, data.<Name>:, id: or level: terms", () => {
    const { container } = renderRow({
      record: { ...aadRecord(), eventData: [{ name: "Error", value: "AAD" }] },
      quickFilter: fieldFilter(
        "-provider:Kernel source:Application.evtx data.Error:AAD id:100 level:error",
      ),
      quickFilterMatch: true,
    });
    expect(marks(container)).toEqual([]);
  });

  it.each([
    "provider:Micro provider:crosoft",
    "provider:crosoft provider:Micro",
  ])("merges overlapping provider terms in either order: %s", (query) => {
    const event = aadRecord();
    renderRow({ record: event, quickFilter: fieldFilter(query), quickFilterMatch: true });
    expect(cell("Provider").textContent).toBe(event.provider);
    expect(marks(cell("Provider"))).toEqual(["Microsoft"]);
    expect(marks(cell("Channel"))).toEqual([]);
  });

  it("merges a free-text range and a field range that overlap or contain each other in one cell", () => {
    // Provider "Microsoft-Windows-AAD": Microsoft [0,9), Windows [10,17), AAD [18,21).
    const provider = "Microsoft-Windows-AAD";
    for (const [query, expected] of [
      // The text range [18,21) lies inside the field range [10,21): one mark, no repeated text.
      ["AAD provider:Windows-AAD", ["Windows-AAD"]],
      // The text range comes first from matchRanges but sits after the field range [0,9).
      ["AAD provider:Microsoft", ["Microsoft", "AAD"]],
      // The text range [5,9) lies inside the field range [0,17): the mark keeps the longer end.
      ["soft provider:Microsoft-Windows", ["Microsoft-Windows"]],
    ] as const) {
      const { unmount } = renderRow({
        record: aadRecord(),
        quickFilter: fieldFilter(query),
        quickFilterMatch: true,
      });
      expect(cell("Provider").textContent, query).toBe(provider);
      expect(marks(cell("Provider")), query).toEqual(expected);
      unmount();
    }
  });

  it("marks free text with the Case setting in the text modes", () => {
    renderRow({
      record: { ...record(), message: "Token broker failed: token expired" },
      quickFilter: {
        mode: "oneString",
        query: "Token",
        scope: "allColumns",
        action: "show",
        caseSensitive: true,
        highlight: true,
      },
      quickFilterMatch: true,
    });
    expect(marks(cell("Description"))).toEqual(["Token"]);
    expect(cell("Description").textContent).toBe("Token broker failed: token expired");
  });

  it("keeps every character of a highlighted cell, with marks at the start, middle and end", () => {
    const message = "alpha then mid then omega";
    const provider = "the mid provider";
    renderRow({
      record: { ...record(), message, provider },
      quickFilter: {
        mode: "multipleWords",
        query: "alpha mid omega",
        scope: "allColumns",
        action: "show",
        caseSensitive: false,
        highlight: true,
      },
      quickFilterMatch: true,
    });
    expect(marks(cell("Description"))).toEqual(["alpha", "mid", "omega"]);
    expect(cell("Description").textContent).toBe(message);
    // Text before and after a single mark in the middle.
    expect(marks(cell("Provider"))).toEqual(["mid"]);
    expect(cell("Provider").textContent).toBe(provider);
  });

  it("renders two adjacent matches as two marks, as one regular expression always did", () => {
    renderRow({
      record: { ...record(), message: "baab" },
      quickFilter: {
        mode: "oneString",
        query: "a",
        scope: "allColumns",
        action: "show",
        caseSensitive: false,
        highlight: true,
      },
      quickFilterMatch: true,
    });
    expect(marks(cell("Description"))).toEqual(["a", "a"]);
    expect(cell("Description").textContent).toBe("baab");
  });

  it.each([undefined, null])("keeps unavailable string positions unmarked when other fields match (%s)", (insertionStrings) => {
    const columnConfig = { order: ["provider" as const, "message" as const, "string:3" as const], widths: {} };
    renderRow({
      record: { ...aadRecord(), message: "Unavailable", insertionStrings },
      columnConfig,
      columns: visibleColumns(columnConfig),
      quickFilter: fieldFilter("provider:AAD Unavailable"),
      quickFilterMatch: true,
    });
    expect(marks(cell("Provider"))).toEqual(["AAD"]);
    expect(marks(cell("Description"))).toEqual(["Unavailable"]);
    const unknown = screen.getByRole("gridcell", { name: "String 3: Unavailable" });
    expect(unknown).toHaveTextContent(/^Unavailable$/);
    expect(marks(unknown)).toEqual([]);
  });
});

describe("insertion-string availability", () => {
  it.each([undefined, null])("labels unknown positions without inventing values (%s)", (insertionStrings) => {
    const columnConfig = { order: ["string:3"] as const, widths: {} };
    const mutableConfig = { ...columnConfig, order: [...columnConfig.order] };
    renderRow({ record: { ...record(), insertionStrings }, columnConfig: mutableConfig, columns: visibleColumns(mutableConfig) });
    expect(screen.getByRole("gridcell", { name: "String 3: Unavailable" })).toHaveTextContent("Unavailable");
    expect(screen.getByTitle("Insertion-string positions are unavailable for this record.")).toHaveAttribute(
      "aria-description", "Insertion-string positions are unavailable for this record.",
    );
  });

  it("keeps observed short records blank", () => {
    const columnConfig = { order: ["string:3" as const], widths: {} };
    renderRow({ record: { ...record(), insertionStrings: ["alpha"] }, columnConfig, columns: visibleColumns(columnConfig) });
    expect(screen.getByRole("gridcell", { name: "String 3: Empty" })).toBeEmptyDOMElement();
    expect(screen.queryByText("Unavailable")).toBeNull();
  });
});
