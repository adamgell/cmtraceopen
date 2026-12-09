import type { LogFormat } from "../types/log";
import { sameFirewallControl } from "../stores/firewall-state";
import { useEffect } from "react";
import { listen } from "@tauri-apps/api/event";
import { getTailSourceOpenMode, useLogStore } from "../stores/log-store";
import { startTail, stopTail, pauseTail, resumeTail, type TailWatchControl } from "../lib/commands";
import { parseTailPayload } from "../lib/tail-payload-validation";

function currentWatchControl(path: string): TailWatchControl | undefined {
  const state = useLogStore.getState();
  const source = state.firewallSources[path];
  if (!source) return state.ordinaryWatchEpochs.get(path);
  return source.active
    ? { sourceSessionId: source.sessionId, watchEpoch: source.watchEpoch }
    : undefined;
}

function startSourceWatch(path: string, format: LogFormat, offset: number, nextId: number, nextLine: number): () => void {
  const state = useLogStore.getState();
  const control = state.firewallSources[path]
    ? state.beginFirewallWatch(path)
    : state.beginOrdinaryWatch(path);
  if (control === undefined) return () => {};

  startTail(path, format, offset, nextId, nextLine, control).then(async () => {
    const current = useLogStore.getState();
    const firewall = current.firewallSources[path];
    const stillActive = typeof control === "number"
      ? !firewall && current.ordinaryWatchEpochs.get(path) === control
      : firewall?.active && sameFirewallControl(firewall, control);
    if (!stillActive) return;
    // The first pause may arrive before the native worker is ready.
    await (current.isPaused ? pauseTail : resumeTail)(path, control);
  }).catch(err => console.error("Failed to start tail:", err));

  return () => {
    const current = useLogStore.getState();
    if (typeof control === "number") current.endOrdinaryWatch(path, control);
    else current.endFirewallWatch(path, control);
    stopTail(path, control).catch(err => console.error("Failed to stop tail:", err));
  };
}

/**
 * Hook that manages the file-tail lifecycle:
 * - Starts tailing after a file is opened
 * - Appends new entries as they arrive via Tauri events
 * - Handles pause/resume
 * - Cleans up on unmount or file change
 */
export function useFileWatcher() {
  const openFilePath = useLogStore((s) => s.openFilePath);
  const sourceOpenMode = useLogStore(getTailSourceOpenMode);
  const aggregateFiles = useLogStore((s) => s.aggregateFiles);
  const aggregateTailGeneration = useLogStore(
    (s) => s.aggregateTailGeneration,
  );
  const formatDetected = useLogStore((s) => s.formatDetected);
  const mergedSourceTails = useLogStore((s) => s.mergedTabState?.sourceTails);
  const isPaused = useLogStore((s) => s.isPaused);
  const appendEntries = useLogStore((s) => s.appendEntries);
  const amendEntry = useLogStore((s) => s.amendEntry);
  const appendAggregateEntries = useLogStore((s) => s.appendAggregateEntries);
  const amendAggregateEntry = useLogStore((s) => s.amendAggregateEntry);
  const observeAggregateTailLine = useLogStore((s) => s.observeAggregateTailLine);
  const recordAggregateTailParseErrors = useLogStore(
    (s) => s.recordAggregateTailParseErrors,
  );
  const resetEntries = useLogStore((s) => s.resetEntries);
  const resetAggregateEntries = useLogStore((s) => s.resetAggregateEntries);
  const appendMergedEntries = useLogStore((s) => s.appendMergedEntries);
  const amendMergedEntry = useLogStore((s) => s.amendMergedEntry);
  const resetMergedEntries = useLogStore((s) => s.resetMergedEntries);
  const setParserSelection = useLogStore((s) => s.setParserSelection);
  const setTotalLines = useLogStore((s) => s.setTotalLines);
  const firewallSessionKey = useLogStore(s => getTailSourceOpenMode(s) === "aggregate-folder"
    ? JSON.stringify(s.aggregateFiles.map(file => [file.filePath, s.firewallSources[file.filePath]?.sessionId]))
    : s.firewallSources[s.openFilePath ?? ""]?.sessionId ?? "");
  const aggregateTailKey = JSON.stringify(
    aggregateFiles.map(({ filePath, byteOffset }) => [filePath, byteOffset]),
  );

  // Start/stop tailing when file changes
  useEffect(() => {
    const live = useLogStore.getState();
    if (
      live.aggregateTailGeneration !== aggregateTailGeneration ||
      getTailSourceOpenMode(live) !== sourceOpenMode
    ) return;

    if (sourceOpenMode === "aggregate-folder") {
      const tailFormat = live.formatDetected ?? "Plain";
      const cleanups = live.aggregateFiles.map(file => startSourceWatch(file.filePath, tailFormat, file.byteOffset, 0, file.totalLines + 1));
      return () => cleanups.forEach(cleanup => cleanup());
    }

    if (sourceOpenMode === "merged") {
      // Tail every source of the merged tab from where its tab snapshot left
      // off. `sourceTails` is fixed when the merged tab is created, so tail
      // batches do not restart these watches.
      if (!mergedSourceTails || live.mergedTabState?.sourceTails !== mergedSourceTails) return;
      const cleanups = Object.entries(mergedSourceTails).map(([path, tail]) =>
        startSourceWatch(
          path,
          tail.formatDetected,
          tail.byteOffset,
          tail.nextRecordId,
          tail.totalLines + 1,
        ),
      );
      return () => cleanups.forEach(cleanup => cleanup());
    }

    // Only a single-file view owns `openFilePath`'s tail. Closing a merged
    // view leaves the path, but must not restart a tail in the emptied view.
    if (
      sourceOpenMode !== "single-file" ||
      !openFilePath ||
      live.openFilePath !== openFilePath ||
      !formatDetected ||
      live.formatDetected !== formatDetected ||
      live.parserSelection?.parser === "registry"
    ) return;

    const { byteOffset, totalLines, entries: currentEntries } = live;
    const nextId =
      currentEntries.length > 0
        ? currentEntries[currentEntries.length - 1].id + 1
        : 0;
    const nextLine = totalLines + 1;

    return startSourceWatch(openFilePath, formatDetected, byteOffset, nextId, nextLine);
  }, [aggregateTailGeneration, aggregateTailKey, firewallSessionKey, formatDetected, mergedSourceTails, openFilePath, sourceOpenMode]);

  // Handle pause/resume
  useEffect(() => {
    if (sourceOpenMode === "aggregate-folder") {
      if (aggregateFiles.length === 0) {
        return;
      }

      for (const file of aggregateFiles) {
        const action = isPaused ? pauseTail : resumeTail;
        const control = currentWatchControl(file.filePath);
        if (control === undefined) continue;
        action(file.filePath, control).catch((err) =>
          console.error(`Failed to ${isPaused ? "pause" : "resume"} aggregate tail:`, err)
        );
      }
      return;
    }

    if (sourceOpenMode === "merged") {
      for (const path of Object.keys(mergedSourceTails ?? {})) {
        const action = isPaused ? pauseTail : resumeTail;
        const control = currentWatchControl(path);
        if (control === undefined) continue;
        action(path, control).catch((err) =>
          console.error(`Failed to ${isPaused ? "pause" : "resume"} merged tail:`, err)
        );
      }
      return;
    }

    if (sourceOpenMode !== "single-file" || !openFilePath) return;

    const control = currentWatchControl(openFilePath);
    if (control === undefined) return;
    (isPaused ? pauseTail : resumeTail)(openFilePath, control).catch((err) =>
      console.error("Failed to toggle tail pause:", err)
    );
  }, [aggregateFiles, firewallSessionKey, isPaused, mergedSourceTails, openFilePath, sourceOpenMode]);

  // Listen for new tail entries from the Rust backend
  useEffect(() => {
    const unlisten = listen<unknown>("tail-new-entries", (event) => {
      const payload = parseTailPayload(event.payload);
      if (!payload) {
        console.error("Ignored invalid tail payload from the backend");
        return;
      }
      const {
        amendments,
        entries: newEntries,
        filePath,
        observedThroughLine,
        parseErrors,
        parserSelection,
        reset,
      } = payload;
      const state = useLogStore.getState();
      const mode = getTailSourceOpenMode(state);
      // Merged tabs do not tail firewall sources (see createMergedTab). A late
      // firewall event must not reconcile its rows into the merged view.
      if (mode === "merged" && (payload.firewallControl || state.firewallSources[filePath])) {
        return;
      }
      if (payload.firewallControl || state.firewallSources[filePath]) {
        state.applyFirewallTail(payload);
        return;
      }

      const epoch = payload.ordinaryWatchEpoch;
      if (epoch === undefined || state.ordinaryWatchEpochs.get(filePath) !== epoch) return;
      // A store subscriber can replace the source during an update.
      const applyWhileCurrent = (update: () => void) => {
        if (useLogStore.getState().ordinaryWatchEpochs.get(filePath) === epoch) update();
      };

      if (mode === "aggregate-folder") {
        const isTrackedFile = state.aggregateFiles.some((file) => file.filePath === filePath);

        if (!isTrackedFile) {
          return;
        }

        if (parseErrors > 0) {
          applyWhileCurrent(() => recordAggregateTailParseErrors(filePath, parseErrors));
          console.warn(
            `Tail parsing reported ${parseErrors} coverage gap(s) for ${filePath}`,
          );
        }

        // A truncation reset must clear stale entries even when the fresh read
        // is empty, so it cannot be gated behind the empty-batch guard below.
        if (reset) {
          applyWhileCurrent(() => resetAggregateEntries(filePath, newEntries));
          if (observedThroughLine !== null) {
            applyWhileCurrent(() => observeAggregateTailLine(filePath, observedThroughLine));
          }
          return;
        }

        for (const amendment of amendments) {
          applyWhileCurrent(() => amendAggregateEntry(filePath, amendment));
        }

        if (newEntries.length > 0) {
          applyWhileCurrent(() => appendAggregateEntries(filePath, newEntries));
        }

        if (observedThroughLine !== null) {
          applyWhileCurrent(() => observeAggregateTailLine(filePath, observedThroughLine));
        }
        return;
      }

      if (mode === "merged") {
        if (!state.mergedTabState?.sourceFilePaths.includes(filePath)) {
          return;
        }

        if (parseErrors > 0) {
          console.warn(
            `Tail parsing reported ${parseErrors} coverage gap(s) for ${filePath}`,
          );
        }

        if (reset) {
          resetMergedEntries(filePath, newEntries, observedThroughLine);
          return;
        }

        for (const amendment of amendments) {
          applyWhileCurrent(() => amendMergedEntry(filePath, amendment));
        }

        // Also called for an empty batch, so the replay cursor still advances.
        applyWhileCurrent(() => appendMergedEntries(filePath, newEntries, observedThroughLine));
        return;
      }

      const currentPath = state.openFilePath;

      if (mode !== "single-file" || !currentPath || currentPath !== filePath) {
        return;
      }

      if (parseErrors > 0) {
        console.warn(
          `Tail parsing reported ${parseErrors} coverage gap(s) for ${filePath}`,
        );
      }

      if (parserSelection) {
        applyWhileCurrent(() => setParserSelection(parserSelection));
      }

      if (reset) {
        applyWhileCurrent(() => resetEntries(newEntries));
        if (observedThroughLine !== null) {
          applyWhileCurrent(() => setTotalLines(observedThroughLine));
        }
        return;
      }

      for (const amendment of amendments) {
        applyWhileCurrent(() => amendEntry(amendment));
      }

      if (newEntries.length > 0) {
        applyWhileCurrent(() => appendEntries(newEntries));
      }

      if (observedThroughLine !== null) {
        applyWhileCurrent(() => setTotalLines(
          Math.max(useLogStore.getState().totalLines, observedThroughLine),
        ));
      }
    });

    return () => {
      unlisten.then((fn) => fn());
    };
  }, [
    amendAggregateEntry,
    amendEntry,
    amendMergedEntry,
    appendAggregateEntries,
    appendEntries,
    appendMergedEntries,
    observeAggregateTailLine,
    recordAggregateTailParseErrors,
    resetAggregateEntries,
    resetEntries,
    resetMergedEntries,
    setParserSelection,
    setTotalLines,
  ]);
}
