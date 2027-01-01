import { useMemo } from "react";
import { useLogStore } from "../../stores/log-store";
import { useUiStore } from "../../stores/ui-store";
import { selectAnalysisLogEntries } from "./evtx-filter";
import { useEvtxStore } from "./evtx-store";
import { clipLogEntriesToTimeRange, scopeLogEntries } from "./unified-timeline";

/** Keep the loaded sources separate from the entries submitted for analysis. */
export function useAnalysisLogEntries() {
  const logEntries = useLogStore((s) => s.entries);
  const activeLogSource = useLogStore((s) => s.activeSource);
  const logSourceOpenMode = useLogStore((s) => s.sourceOpenMode);
  // A folder load moves the active source before its entries settle.
  const logStoreLoading = useLogStore((s) => s.isLoading);
  const currentPlatform = useUiStore((s) => s.currentPlatform);
  const filterSearch = useEvtxStore((s) => s.filterSearch);
  const quickFilter = useEvtxStore((s) => s.quickFilter);
  const timeRange = useEvtxStore((s) => s.timeRange);
  const timeZoneMode = useEvtxStore((s) => s.timeZoneMode);
  const columnOrder = useEvtxStore((s) => s.columnConfig.order);

  const scopedLogEntries = useMemo(
    () => scopeLogEntries(logEntries, activeLogSource, logSourceOpenMode, currentPlatform),
    [logEntries, activeLogSource, logSourceOpenMode, currentPlatform],
  );
  const { entries: filteredEntries, sourceScoped } = useMemo(
    () => selectAnalysisLogEntries(scopedLogEntries, filterSearch, quickFilter, columnOrder, timeZoneMode),
    [scopedLogEntries, filterSearch, quickFilter, columnOrder, timeZoneMode],
  );
  const { entries: analysisLogEntries, untimedCount: untimedLogCount } = useMemo(
    () => clipLogEntriesToTimeRange(filteredEntries, timeRange),
    [filteredEntries, timeRange],
  );

  return {
    scopedLogEntries, analysisLogEntries, sourceScoped, untimedLogCount, logSourceOpenMode, logStoreLoading,
    openLogsSourceClipped: filteredEntries.length < scopedLogEntries.length,
    openLogsTimeClipped: analysisLogEntries.length < filteredEntries.length,
    filterSearch, quickFilter, timeRange, timeZoneMode, columnOrder,
  };
}
