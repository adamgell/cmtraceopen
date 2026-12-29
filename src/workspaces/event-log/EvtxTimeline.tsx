import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { tokens } from "@fluentui/react-components";
import {
  LOG_UI_FONT_FAMILY,
  getLogListMetrics,
} from "../../lib/log-accessibility";
import { useUiStore } from "../../stores/ui-store";
import { useMarkerStore } from "../../stores/marker-store";
import {
  evtxMarkerKey,
  getEvtxMarker,
  loadEvtxMarkers,
  toggleEvtxBookmark,
  toggleEvtxTag,
} from "./evtx-marker-adapter";
import { useEvtxLayoutStore } from "./evtx-layout-store";
import { useEvtxStore } from "./evtx-store";
import {
  selectVisibleRecords,
  buildGroupedRows,
  matchesQuickFilter,
  type EvtxRow,
} from "./evtx-filter";
import type { EvtxRecord } from "./types";
import { EVTX_COLUMNS, visibleColumns } from "./evtx-columns";
import { channelColorIndices, textLogChannelNames } from "./evtx-channel-order";
import { evtxRowMinWidth, EvtxTimelineHeader, EvtxTimelineRow } from "./EvtxTimelineRow";
import { selectRecordAndShowDetails } from "./evtx-select-record";
import { sortForGrid } from "./evtx-row-order";
import { recordLinkStatus, type RecordLinkCounts } from "./evtx-origin-links";

function evtxRecordKeys(records: readonly EvtxRecord[]): Map<number, string> {
  const keys = new Map<number, string>();
  const occurrencesByFingerprint = new Map<string, number>();
  for (const record of records) {
    const key = `event:${evtxMarkerKey(record)}`;
    // Identical copies share a bookmark but each needs its own keyboard stop.
    const occurrence = occurrencesByFingerprint.get(key) ?? 0;
    occurrencesByFingerprint.set(key, occurrence + 1);
    keys.set(record.id, `${key}:occurrence:${occurrence}`);
  }
  return keys;
}
export function EvtxTimeline({
  nowEpoch,
  selectionRecords,
  linkCounts,
}: {
  nowEpoch?: number;
  selectionRecords?: readonly EvtxRecord[];
  linkCounts?: RecordLinkCounts;
} = {}) {
  const [liveNowEpoch, setLiveNowEpoch] = useState(() => Date.now());
  useEffect(() => {
    if (nowEpoch !== undefined) return;
    setLiveNowEpoch(Date.now());
    const timer = window.setInterval(() => setLiveNowEpoch(Date.now()), 30_000);
    return () => window.clearInterval(timer);
  }, [nowEpoch]);
  const records = useEvtxStore((s) => s.records);
  const channels = useEvtxStore((s) => s.channels);
  const archiveMembers = useEvtxStore((s) => s.archiveMembers);
  // Live batches contain only events. Their arrival does not change the channel order.
  const fileRecords = useEvtxStore((s) => s.sourceMode) === "live" ? null : records;
  const channelIndices = useMemo(() => {
    const names = channels.map((channel) => channel.name);
    if (fileRecords === null) return channelColorIndices(names);
    const textLogs = textLogChannelNames(fileRecords, { channels: names, archiveMembers });
    return channelColorIndices(names.filter((name) => !textLogs.has(name)));
  }, [channels, fileRecords, archiveMembers]);
  const selectedChannels = useEvtxStore((s) => s.selectedChannels);
  const filterLevels = useEvtxStore((s) => s.filterLevels);
  const filterEventIds = useEvtxStore((s) => s.filterEventIds);
  const filterSearch = useEvtxStore((s) => s.filterSearch);
  const quickFilter = useEvtxStore((s) => s.quickFilter);
  const sortField = useEvtxStore((s) => s.sortField);
  const sortDirection = useEvtxStore((s) => s.sortDirection);
  const groupBy = useEvtxStore((s) => s.groupBy);
  const collapsedGroups = useEvtxStore((s) => s.collapsedGroups);
  const timeZoneMode = useEvtxStore((s) => s.timeZoneMode);
  const timeWindow = useEvtxStore((s) => s.timeWindow);
  const timeRange = useEvtxStore((s) => s.timeRange);
  const recordScope = useEvtxStore((s) => s.recordScope);
  const toggleGroup = useEvtxStore((s) => s.toggleGroup);
  const columnConfig = useEvtxStore((s) => s.columnConfig);
  const isTableActive = useEvtxLayoutStore((s) => s.activeView === "table");
  const showLinks = isTableActive && columnConfig.order.includes("links");
  const selectedRecordId = useEvtxStore((s) => s.selectedRecordId);
  const revealSequence = useEvtxStore((s) => s.revealSequence);
  const setSelectedRecordId = useEvtxStore((s) => s.setSelectedRecordId);
  const markersByFile = useMarkerStore((s) => s.markersByFile);
  const logListFontSize = useUiStore((s) => s.logListFontSize);

  const currentNowEpoch = nowEpoch ?? liveNowEpoch;
  const metrics = useMemo(
    () => getLogListMetrics(logListFontSize),
    [logListFontSize]
  );

  const filteredRecords = useMemo(
    () =>
      selectVisibleRecords({
        records,
        selectedChannels,
        filterLevels,
        filterEventIds,
        filterSearch,
        quickFilter,
        visibleColumns: columnConfig.order,
        timeZoneMode,
        timeWindow,
        timeRange,
        scopeRecords: recordScope?.records ?? null,
        nowEpoch: currentNowEpoch,
      }),
    [
      records,
      selectedChannels,
      filterLevels,
      filterEventIds,
      filterSearch,
      quickFilter,
      columnConfig.order,
      timeZoneMode,
      timeWindow,
      timeRange,
      recordScope,
      currentNowEpoch,
    ]
  );

  const sortedRecords = useMemo(() => {
    return sortForGrid(filteredRecords, sortField, sortDirection);
  }, [filteredRecords, sortField, sortDirection]);

  const hasMatches = sortedRecords.length > 0;
  const parentRef = useRef<HTMLDivElement>(null);
  const headerRef = useRef<HTMLDivElement>(null);
  const rowElementsRef = useRef(new Set<HTMLElement>());
  const previousUiRowKeysRef = useRef<readonly string[]>([]);

  // Grouping produces header rows interleaved with records, so the virtualizer indexes rows rather
  // than records. With no grouping the row list is the record list and nothing changes.
  // Computed once rather than per row: columnConfig is stable between renders, and the row
  // renderer was rebuilding the spec array and re-synthesizing every map column spec for each of
  // potentially a hundred thousand rows.
  const columns = useMemo(() => visibleColumns(columnConfig), [columnConfig]);
  const sortDescriptionId = useId();
  const sortColumn = sortField === "time" ? "timestamp" : sortField;
  const hiddenSort = columns.some((column) => column.id === sortColumn)
    ? undefined
    : EVTX_COLUMNS.find((column) => column.id === sortColumn);

  const rows: EvtxRow[] = useMemo(
    () => buildGroupedRows(sortedRecords, groupBy, collapsedGroups, timeZoneMode),
    [sortedRecords, groupBy, collapsedGroups, timeZoneMode]
  );
  // Collapsing a group hides rows but keeps its records. A time brush removes them from the grid.
  const recordKeys = useMemo(() => evtxRecordKeys(filteredRecords), [filteredRecords]);
  const uiRowKeys = useMemo(
    () =>
      rows.map((row) => {
        if (row.kind === "group") return `group:${row.key}`;
        const key = recordKeys.get(row.record.id);
        if (key === undefined) {
          throw new Error(`Missing timeline row key for visible record ${row.record.id}`);
        }
        return key;
      }),
    [rows, recordKeys]
  );
  const uiRowIndexByKey = useMemo(
    () => new Map(uiRowKeys.map((key, index) => [key, index])),
    [uiRowKeys]
  );
  const [activeRowKey, setActiveRowKey] = useState<string | null>(null);
  const activeRowIndex = useMemo(() => {
    if (rows.length === 0) return -1;
    if (activeRowKey === null) return 0;
    const index = uiRowIndexByKey.get(activeRowKey);
    return index === undefined ? 0 : index;
  }, [activeRowKey, rows.length, uiRowIndexByKey]);
  const setActiveRowIndex = useCallback(
    (index: number) => {
      const key = uiRowKeys[index];
      if (key) setActiveRowKey(key);
    },
    [uiRowKeys]
  );
  const selectedRowKey = selectedRecordId === null ? undefined : recordKeys.get(selectedRecordId);
  const selectedRowIndex = selectedRowKey === undefined ? undefined : uiRowIndexByKey.get(selectedRowKey);
  const hasActiveRow = activeRowKey !== null && uiRowIndexByKey.has(activeRowKey);
  const firstRowKey = uiRowKeys[0] ?? null;
  const lastSelectionRef = useRef<string | undefined>(undefined);
  useEffect(() => {
    const changed = lastSelectionRef.current !== selectedRowKey;
    if (selectedRowKey !== undefined && selectedRowIndex !== undefined) {
      lastSelectionRef.current = selectedRowKey;
      if (!hasActiveRow || changed) setActiveRowKey(selectedRowKey);
      return;
    }
    // Keep the header active only if the same selected child is still in the grid.
    if (changed) lastSelectionRef.current = undefined;
    if (!hasActiveRow) setActiveRowKey(firstRowKey);
  }, [firstRowKey, hasActiveRow, selectedRowIndex, selectedRowKey]);
  const sourceLabels = useMemo(
    () => [...new Set(records.map((record) => record.sourceLabel).filter(Boolean))],
    [records]
  );

  useEffect(() => {
    loadEvtxMarkers(sourceLabels);
  }, [sourceLabels]);

  const handleTag = useCallback((record: EvtxRecord) => {
    toggleEvtxTag(record);
  }, []);
  const handleBookmark = useCallback((record: EvtxRecord) => {
    toggleEvtxBookmark(record);
  }, []);


  // Selection follows the active view's records, including collapsed groups. Timeline keeps
  // unbrushed events selectable while this grid stays mounted with its brushed rows.
  const selectionScope = selectionRecords ?? filteredRecords;
  useEffect(() => {
    if (selectedRecordId === null) return;
    if (!selectionScope.some((record) => record.id === selectedRecordId)) {
      setSelectedRecordId(null);
    }
  }, [selectionScope, selectedRecordId, setSelectedRecordId]);
  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => parentRef.current,
    // Every row, record or group, is `getLogListMetrics(...).rowHeight` tall (spec D1).
    estimateSize: () => metrics.rowHeight,
    getItemKey: (index) => uiRowKeys[index] ?? "row:empty",
    overscan: 10,
  });
  const measureRow = useCallback(
    (node: HTMLElement | null) => {
      if (!node) return;
      const elements = rowElementsRef.current;
      elements.add(node);
      virtualizer.measureElement(node);
      return () => {
        elements.delete(node);
        virtualizer.measureElement(null);
      };
    },
    [virtualizer.measureElement]
  );


  // Persisted font-size and row-shape changes alter rendered row heights. Estimates remain correct
  // for offscreen rows, while connected rows must use their actual border-box height because
  // TanStack's no-entry measurement path may return the existing cache.
  const measureConnectedRow = useCallback(
    (element: HTMLElement) => {
      const height = element.getBoundingClientRect().height;
      if (height > 0) {
        virtualizer.resizeItem(Number(element.dataset.index), height);
      } else {
        virtualizer.measureElement(element);
      }
    },
    [virtualizer.measureElement, virtualizer.resizeItem]
  );

  useEffect(() => {
    virtualizer.measure();
    for (const element of rowElementsRef.current) {
      if (element.isConnected) measureConnectedRow(element);
    }
  }, [metrics.rowHeight, measureConnectedRow, virtualizer.measure]);

  // Row filtering and the rolling time-window clock may create a new rows array without changing
  // any rendered identity or dimension. Preserve TanStack's keyed cache in that case. When rows
  // really move, only the connected DOM rows whose index now owns a different key need a fresh
  // measurement; offscreen sizes remain keyed to the row identity.
  useEffect(() => {
    const previousKeys = previousUiRowKeysRef.current;
    for (const element of rowElementsRef.current) {
      if (!element.isConnected) continue;
      const index = Number(element.dataset.index);
      if (previousKeys[index] !== uiRowKeys[index]) measureConnectedRow(element);
    }
    previousUiRowKeysRef.current = uiRowKeys;
  }, [measureConnectedRow, uiRowKeys]);

  // A selection made outside the grid (Details previous and next, spec section 9) keeps its row in
  // view. `align: "auto"` leaves a row that is already visible where it is. The effect is keyed on
  // the record's identity, not its id: a merge renumbers every id, and a live-tail batch must not
  // scroll the grid when only the numbering changed.
  const lastScrolledRowKeyRef = useRef<string | null>(null);
  const lastRevealRef = useRef(revealSequence);
  useEffect(() => {
    if (selectedRowIndex === undefined || selectedRowKey === undefined) {
      // Keep the focused header in view when the same selected child reappears.
      if (lastScrolledRowKeyRef.current !== selectedRowKey) {
        lastScrolledRowKeyRef.current = null;
      }
      return;
    }
    // Table stays mounted in other views. Defer the scroll until its viewport is visible.
    if (!isTableActive) return;
    if (lastScrolledRowKeyRef.current === selectedRowKey && lastRevealRef.current === revealSequence) return;
    lastScrolledRowKeyRef.current = selectedRowKey;
    lastRevealRef.current = revealSequence;
    virtualizer.scrollToIndex(selectedRowIndex, { align: "auto" });
  }, [isTableActive, revealSequence, selectedRowIndex, selectedRowKey, virtualizer]);

  const virtualRows = virtualizer.getVirtualItems();
  // Focusing an overscan row on Tab would scroll it into view.
  const { range } = virtualizer;
  const tabStopIndex =
    range && (activeRowIndex < range.startIndex || activeRowIndex > range.endIndex)
      ? range.startIndex
      : activeRowIndex;

  const fontSize = metrics.fontSize;
  const smallFontSize = Math.max(9, fontSize - 3);
  const monoFontSize = Math.max(10, fontSize - 1);
  const lineHeight = `${metrics.rowLineHeight}px`;

  const focusRow = useCallback(
    (index: number) => {
      setActiveRowIndex(index);
      virtualizer.scrollToIndex(index, { align: "auto" });
      const element = [...rowElementsRef.current].find(
        (candidate) => Number(candidate.dataset.index) === index
      );
      if (element) {
        element.focus();
        return;
      }
      const focus = () => {
        [...rowElementsRef.current]
          .find((candidate) => Number(candidate.dataset.index) === index)
          ?.focus();
      };
      if (typeof requestAnimationFrame === "function") requestAnimationFrame(focus);
    },
    [setActiveRowIndex, virtualizer.scrollToIndex]
  );

  const handleKeyDown = useCallback(
    (e: React.KeyboardEvent) => {
      const focusedElement =
        e.target instanceof HTMLElement
          ? e.target.closest<HTMLElement>("[data-index]")
          : null;
      const focusedIndex = focusedElement ? Number(focusedElement.dataset.index) : NaN;
      const targetIndex =
        Number.isInteger(focusedIndex) &&
        focusedIndex >= 0 &&
        focusedIndex < rows.length
          ? focusedIndex
          : activeRowIndex;
      const currentRow = rows[targetIndex];
      if (
        groupBy.length > 0 &&
        currentRow?.kind === "group" &&
        (e.key === "ArrowLeft" || e.key === "ArrowRight")
      ) {
        e.preventDefault();
        e.stopPropagation();
        if (e.key === "ArrowRight" && currentRow.collapsed) toggleGroup(currentRow.key);
        if (e.key === "ArrowLeft" && !currentRow.collapsed) toggleGroup(currentRow.key);
        return;
      }
      if (e.key !== "ArrowUp" && e.key !== "ArrowDown" && e.key !== "Home" && e.key !== "End") return;
      e.preventDefault();
      e.stopPropagation();
      if (rows.length === 0) return;

      const currentIndex = Math.min(targetIndex, rows.length - 1);
      let nextIndex = currentIndex;
      if (e.key === "ArrowDown") nextIndex = Math.min(rows.length - 1, currentIndex + 1);
      if (e.key === "ArrowUp") nextIndex = Math.max(0, currentIndex - 1);
      if (e.key === "Home") nextIndex = 0;
      if (e.key === "End") nextIndex = rows.length - 1;

      setActiveRowIndex(nextIndex);
      const row = rows[nextIndex];
      // A selection move, not a row click: Details follows if it is the active tab, but the rail
      // is neither switched nor reopened (spec section 9).
      if (row?.kind === "record") setSelectedRecordId(row.record.id);
      focusRow(nextIndex);
    },
    [activeRowIndex, focusRow, groupBy.length, rows, setSelectedRecordId, toggleGroup]
  );

  if (records.length === 0) {
    return (
      <div
        style={{
          padding: "20px",
          color: tokens.colorNeutralForeground3,
          textAlign: "center",
          fontSize: `${fontSize}px`,
          fontFamily: LOG_UI_FONT_FAMILY,
        }}
      >
        No event log records loaded.
      </div>
    );
  }

  const scroller = (
    <div
      ref={parentRef}
      role="rowgroup"
      tabIndex={hasMatches ? undefined : 0}
      // Classic scrollbars can give a clipped header a smaller scroll range than the body.
      // Offset its cells directly so they follow the body's full horizontal range.
      onScroll={(event) => {
        headerRef.current?.style.setProperty(
          "--evtx-header-offset",
          `${-event.currentTarget.scrollLeft}px`
        );
      }}
      style={{
        // Keep the same horizontal scroll range when the last row disappears, even with
        // classic scrollbars. A reserved gutter alone can still shrink that range.
        overflowY: "scroll",
        scrollbarGutter: "stable",
        flex: "1 1 auto",
        minHeight: 0,
        padding: "0",
        fontFamily: LOG_UI_FONT_FAMILY,
        outline: hasMatches ? "none" : undefined,
        outlineOffset: -2,
      }}
    >
      <div
        style={{
          height: `${virtualizer.getTotalSize()}px`,
          width: "100%",
          // Keep the full horizontal scroll range even when no rows are rendered.
          minWidth: evtxRowMinWidth(columnConfig, columns),
          position: "relative",
        }}
      >
        <div
          style={{
            position: "absolute",
            top: 0,
            left: 0,
            width: "100%",
            transform: `translateY(${virtualRows[0]?.start ?? 0}px)`,
          }}
        >
          {virtualRows.map((virtualRow) => {
            const row = rows[virtualRow.index];
            if (!row) return null;

            if (row.kind === "group") {
              return (
                <div
                  key={uiRowKeys[virtualRow.index] ?? virtualRow.key}
                  ref={measureRow}
                  data-index={virtualRow.index}
                  role="row"
                  aria-rowindex={virtualRow.index + 2}
                  aria-level={row.depth + 1}
                  // Focusable and activated by keyboard. It was reachable only by pointer, so a
                  // keyboard user could not expand or collapse a group at all.
                  tabIndex={tabStopIndex === virtualRow.index ? 0 : -1}
                  aria-expanded={!row.collapsed}
                  onFocus={() => setActiveRowIndex(virtualRow.index)}
                  onClick={() => {
                    setActiveRowIndex(virtualRow.index);
                    toggleGroup(row.key);
                  }}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" || event.key === " ") {
                      event.preventDefault();
                      toggleGroup(row.key);
                    }
                  }}
                  style={{
                    // Normal flow, matching the record rows. The wrapper above is already
                    // translated to the first visible row's offset and its children stack inside
                    // it, so positioning a header absolutely applied that offset a second time and
                    // took it out of flow, letting the rows beneath slide up into its place.
                    width: "100%",
                    // As wide as the record rows, so the band spans every column when the grid
                    // is narrower than they are and scrolls sideways.
                    minWidth: `${evtxRowMinWidth(columnConfig, columns)}px`,
                    display: "flex",
                    alignItems: "center",
                    paddingLeft: `${8 + row.depth * 16}px`,
                    height: `${metrics.rowHeight}px`,
                    boxSizing: "border-box",
                    fontSize: `${smallFontSize}px`,
                    fontWeight: 600,
                    cursor: "pointer",
                    backgroundColor: tokens.colorNeutralBackground3,
                    borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
                    color: tokens.colorNeutralForeground2,
                  }}
                  title={`${row.count} ${row.count === 1 ? "record" : "records"}`}
                >
                  <div
                    role="gridcell"
                    aria-colindex={1}
                    aria-colspan={columns.length}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "6px",
                      width: "100%",
                      minWidth: 0,
                    }}
                  >
                    <span style={{ width: "10px" }}>{row.collapsed ? "\u25B8" : "\u25BE"}</span>
                    <span>{row.label}</span>
                    <span style={{ color: tokens.colorNeutralForeground4 }}>({row.count})</span>
                  </div>
                </div>
              );
            }

            const record = row.record;
            const marker = getEvtxMarker(record, markersByFile);
            const quickFilterMatch =
              Boolean(quickFilter.query.trim()) &&
              matchesQuickFilter(record, quickFilter, columnConfig.order, timeZoneMode);
            return (
              <EvtxTimelineRow
                key={uiRowKeys[virtualRow.index] ?? virtualRow.key}
                ref={measureRow}
                record={record}
                linkStatus={showLinks && record.originKind !== "log"
                  ? (linkCounts ? recordLinkStatus(linkCounts, record) : { kind: "unknown" })
                  : undefined}
                channelIndex={record.originKind === "log" ? undefined : channelIndices.get(record.channel)}
                dataIndex={virtualRow.index}
                isSelected={selectedRecordId === record.id}
                fontSize={fontSize}
                monoFontSize={monoFontSize}
                lineHeight={lineHeight}
                rowHeight={metrics.rowHeight}
                columnConfig={columnConfig}
                columns={columns}
                timeZoneMode={timeZoneMode}
                onSelect={selectRecordAndShowDetails}
                marker={marker}
                quickFilter={quickFilter}
                quickFilterMatch={quickFilterMatch}
                grouped={groupBy.length > 0}
                depth={row.depth}
                tabIndex={tabStopIndex === virtualRow.index ? 0 : -1}
                onFocus={() => setActiveRowIndex(virtualRow.index)}
                onTag={handleTag}
                onBookmark={handleBookmark}
              />
            );
          })}
        </div>
      </div>
    </div>
  );

  return (
    <div style={{ height: "100%", position: "relative" }}>
      <div
        // One tab stop roves across the data rows. The fixed header and the
        // scrolling rows are part of the same grid for assistive technology.
        role={groupBy.length > 0 ? "treegrid" : "grid"}
        tabIndex={-1}
        onKeyDown={handleKeyDown}
        aria-label={`Event log timeline - ${sortedRecords.length} records`}
        aria-describedby={hiddenSort ? sortDescriptionId : undefined}
        aria-rowcount={rows.length + 1}
        aria-colcount={columns.length}
        style={{
          display: "flex",
          flexDirection: "column",
          height: "100%",
          fontFamily: LOG_UI_FONT_FAMILY,
        }}
      >
        <EvtxTimelineHeader
          ref={headerRef}
          columns={columns}
          columnConfig={columnConfig}
          fontSize={fontSize}
          headerLineHeight={metrics.headerLineHeight}
          sortField={sortField}
          sortDirection={sortDirection}
        />
        {scroller}
      </div>
      {hiddenSort && (
        <span id={sortDescriptionId} hidden>
          {`Sorted by ${hiddenSort.label}, ${sortDirection === "asc" ? "ascending" : "descending"}.`}
        </span>
      )}
      {!hasMatches && (
        <div
          style={{
            position: "absolute",
            top: metrics.headerLineHeight + 2,
            insetInline: 0,
            pointerEvents: "none",
            padding: "20px",
            fontSize: `${fontSize}px`,
            fontFamily: LOG_UI_FONT_FAMILY,
          }}
        >
          No records match the current filters.
        </div>
      )}
    </div>
  );
}
