import { getBaseName } from "../lib/file-paths";
import { sameFirewallControl } from "../stores/firewall-state";
import { useEffect, useRef } from "react";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { getTailSourceOpenMode, useLogStore, withoutWatchStartFailure } from "../stores/log-store";
import {
  allocateTailWatchEpoch,
  startTail, stopTail, pauseTail, resumeTail, type TailWatchControl, type TailWatchStart,
} from "../lib/commands";
import { parseTailPayload } from "../lib/tail-payload-validation";
import { getCachedTabSnapshot, setCachedTabSnapshot } from "../lib/tab-snapshot-cache";

function currentWatchControl(path: string, expectsOrdinary: boolean): TailWatchControl | undefined {
  const state = useLogStore.getState();
  const epoch = state.ordinaryWatchEpochs.get(path);
  if (expectsOrdinary || epoch !== undefined) return epoch;
  const source = state.firewallSources[path];
  return source?.active
    ? { sourceSessionId: source.sessionId, watchEpoch: source.watchEpoch }
    : undefined;
}

interface SourceWatch {
  path: string;
  ordinaryTailSeed?: string;
}

function launchSourceWatch(
  path: string,
  start: TailWatchStart,
  onFailure: () => void,
  onStarted?: () => void,
) {
  const control = "ordinaryWatchEpoch" in start ? start.ordinaryWatchEpoch : start.firewallControl;
  // A combined source can outlive its tab snapshot. Keep the current lease stable
  // and use the most recent replacement checkpoint only when starting a watch.
  if ("ordinaryWatchEpoch" in start) {
    const state = useLogStore.getState();
    if (getTailSourceOpenMode(state) === "merged") {
      const receipt = state.mergedTabState?.tailEvents?.[path];
      if (receipt?.ordinaryTailSeed) {
        start = { ...start, ordinaryTailSeed: receipt.ordinaryTailSeed };
      } else if (receipt) {
        // A file can shrink back to its opening checkpoint while the view is away.
        // A full replay reports that shorter generation even with no suffix to emit.
        start = { ...start, replayFromStart: true };
      }
    }
  }
  startTail(path, start).then(() => {
    const current = useLogStore.getState();
    const firewall = current.firewallSources[path];
    const stillActive = typeof control === "number"
      ? current.ordinaryWatchEpochs.get(path) === control
      : firewall?.active && sameFirewallControl(firewall, control);
    if (!stillActive) return;
    // The first pause may arrive before the native worker is ready.
    void (current.isPaused ? pauseTail : resumeTail)(path, control)
      .catch(err => console.error("Failed to synchronize tail pause state:", err));
    onStarted?.();
  }, onFailure);
}

function startSourceWatches(watches: SourceWatch[], generation: number, listener: Promise<UnlistenFn>): () => void {
  const firewallWatches = new Map<string, Exclude<TailWatchControl, number>>();
  const ordinarySources = new Map<string, string>();
  const firewallSourceIds = new Map<string, string>();
  let ordinaryWatches: ReadonlyMap<string, number> = new Map();
  let disposed = false;
  const isCurrent = () =>
    !disposed && useLogStore.getState().aggregateTailGeneration === generation;
  const stopWatch = (path: string, control: TailWatchControl) => {
    stopTail(path, control).catch(err => console.error("Failed to stop tail:", err));
  };

  const failedNames: string[] = [];
  let failedCount = 0;

  function failureReport(state: ReturnType<typeof useLogStore.getState>, paths: Iterable<string>, listenerFailed = false) {
    for (const path of paths) {
      failedCount++;
      if (failedNames.length < 3) failedNames.push(getBaseName(path).slice(0, 120));
    }
    const more = failedCount > 3 ? ` and ${failedCount - 3} more` : "";
    const { sourceStatus: original } = withoutWatchStartFailure(state);
    const logs = failedCount === 1 ? "the log" : "the affected logs";
    const recovery = listenerFailed
      ? `Restart CMTrace Open, then reopen ${logs}.`
      : `Reopen ${logs} to resume.`;
    const message = `Live updates did not start for ${failedNames.join(", ")}${more}. ${recovery}`;
    const issued = { ...original, detail: original.detail ? `${original.detail} ${message}` : message };
    return { watchStartNotice: { message }, watchStartStatus: { original, issued }, sourceStatus: issued };
  }

  function startFailed(path: string, control: TailWatchControl) {
    useLogStore.setState(state => {
      if (disposed || state.aggregateTailGeneration !== generation) return state;
      const mode = getTailSourceOpenMode(state);
      const displayed = mode === "aggregate-folder"
        ? state.aggregateFiles.some(file => file.filePath === path)
        : mode === "single-file" && state.openFilePath === path;
      if (!displayed) return state;

      let { ordinaryWatchEpochs, firewallSources } = state;
      if (typeof control === "number") {
        if (ordinaryWatchEpochs.get(path) !== control) return state;
        const remaining = new Map(ordinaryWatchEpochs);
        remaining.delete(path);
        ordinaryWatchEpochs = remaining;
      } else {
        const owner = firewallSources[path];
        if (!owner?.active || !sameFirewallControl(owner, control)) return state;
        firewallSources = { ...firewallSources, [path]: { ...owner, active: false } };
      }

      return { ordinaryWatchEpochs, firewallSources, ...failureReport(state, [path]) };
    });
  }

  const retries = new Set<ReturnType<typeof setTimeout>>();
  const mergedTails = useLogStore.getState().mergedTabState?.sourceTails;
  function startMerged(path: string, ordinaryTailSeed: string, epoch: number, retry = true) {
    const owns = () => {
      const state = useLogStore.getState();
      return isCurrent() && getTailSourceOpenMode(state) === "merged" &&
        state.mergedTabState?.sourceTails === mergedTails && state.ordinaryWatchEpochs.get(path) === epoch;
    };
    const publish = (failed: boolean) => {
      if (!owns()) return;
      useLogStore.setState(state => {
        const merged = state.mergedTabState;
        if (!merged || (!failed && !merged.unavailableTails?.has(path))) return state;
        const unavailableTails = new Set(merged.unavailableTails);
        const ordinaryWatchEpochs = new Map(state.ordinaryWatchEpochs);
        if (failed) {
          unavailableTails.add(path);
          ordinaryWatchEpochs.delete(path);
        } else {
          unavailableTails.delete(path);
        }
        return { ordinaryWatchEpochs, mergedTabState: { ...merged, unavailableTails } };
      });
    };
    const failed = () => {
      if (!owns()) return;
      if (!retry) return publish(true);
      const timer = setTimeout(() => {
        retries.delete(timer);
        if (!owns()) return;
        // Use a fresh epoch for this path so late callbacks cannot win the retry.
        void allocateTailWatchEpoch().then(nextEpoch => {
          if (!owns()) return;
          ordinaryWatches = new Map(ordinaryWatches).set(path, nextEpoch);
          const state = useLogStore.getState();
          state.beginOrdinaryWatches(new Map(state.ordinaryWatchEpochs).set(path, nextEpoch));
          startMerged(path, ordinaryTailSeed, nextEpoch, false);
        }, () => publish(true));
      }, 250);
      retries.add(timer);
    };
    if (owns()) launchSourceWatch(path, { ordinaryWatchEpoch: epoch, ordinaryTailSeed }, failed, () => publish(false));
  }

  for (const watch of watches) {
    if (!isCurrent()) break;
    if (watch.ordinaryTailSeed !== undefined) {
      ordinarySources.set(watch.path, watch.ordinaryTailSeed);
      continue;
    }
    const sessionId = useLogStore.getState().firewallSources[watch.path]?.sessionId;
    if (sessionId !== undefined) firewallSourceIds.set(watch.path, sessionId);
  }

  if ((ordinarySources.size > 0 || firewallSourceIds.size > 0) && isCurrent()) {
    const previous = useLogStore.getState().watchStartStatus;

    // Native IDs survive WebView reloads. Each source in this view shares
    // an epoch and is still addressed by its own path.
    // Reopening retries allocation but reuses the listener. Its failure takes precedence.
    const allocation = allocateTailWatchEpoch().catch((error: unknown) => ({ error }));
    Promise.all([allocation, listener]).then(([epoch]) => {
      if (typeof epoch !== "number") return initializationFailed(epoch.error, false);
      if (!isCurrent()) return;
      // Retire only the previous batch's report before any new start can fail.
      if (previous) {
        useLogStore.setState(state => state.watchStartStatus === previous && getTailSourceOpenMode(state) !== "merged"
          ? withoutWatchStartFailure(state) : state);
        if (!isCurrent()) return;
      }
      ordinaryWatches = new Map(Array.from(ordinarySources.keys(), path => [path, epoch]));
      if (ordinaryWatches.size > 0) useLogStore.getState().beginOrdinaryWatches(ordinaryWatches);
      for (const [path, ordinaryTailSeed] of ordinarySources) {
        if (!isCurrent()) break;
        if (currentWatchControl(path, true) === epoch) {
          if (mergedTails && getTailSourceOpenMode(useLogStore.getState()) === "merged") {
            startMerged(path, ordinaryTailSeed, epoch);
          } else {
            launchSourceWatch(path, { ordinaryWatchEpoch: epoch, ordinaryTailSeed }, () => startFailed(path, epoch));
          }
        }
      }
      for (const [path, sessionId] of firewallSourceIds) {
        if (!isCurrent()) break;
        const state = useLogStore.getState();
        if (state.firewallSources[path]?.sessionId !== sessionId) continue;
        const control = state.beginFirewallWatch(path, epoch);
        if (control === undefined) continue;
        firewallWatches.set(path, control);
        if (isCurrent()) launchSourceWatch(path, { firewallControl: control }, () => startFailed(path, control));
      }
    }, err => initializationFailed(err, true));

    function initializationFailed(err: unknown, listenerFailed: boolean) {
      if (!isCurrent()) return;
      console.error("Failed to initialize tail watcher:", err);
      useLogStore.setState(state => {
        if (disposed || state.aggregateTailGeneration !== generation) return state;
        const mode = getTailSourceOpenMode(state);
        if (mode !== "merged") {
          // Neither prerequisite assigned a control. A newer watch may already own a path.
          const unavailable = new Set<string>();
          const collect = (path: string, seed?: string) => {
            const owner = state.firewallSources[path];
            if (state.ordinaryWatchEpochs.has(path)) return;
            if (seed !== undefined) {
              if (ordinarySources.get(path) === seed) unavailable.add(path);
            } else if (owner && !owner.active && !owner.displaced && firewallSourceIds.get(path) === owner.sessionId) {
              unavailable.add(path);
            }
          };
          if (mode === "aggregate-folder") {
            for (const file of state.aggregateFiles) collect(file.filePath, file.ordinaryTailSeed);
          } else if (mode === "single-file" && state.openFilePath) {
            collect(state.openFilePath, state.ordinaryTailSeed);
          }
          return unavailable.size ? failureReport(state, unavailable, listenerFailed) : state;
        }
        const merged = state.mergedTabState;
        if (!mergedTails || ordinarySources.size === 0 || merged?.sourceTails !== mergedTails) return state;
        const unavailableTails = new Set(merged.unavailableTails);
        for (const path of ordinarySources.keys()) {
          if (!state.ordinaryWatchEpochs.has(path)) unavailableTails.add(path);
        }
        return { mergedTabState: { ...merged, unavailableTails } };
      });
    }
  }

  return () => {
    disposed = true;
    retries.forEach(timer => clearTimeout(timer));
    useLogStore.getState().endOrdinaryWatches(ordinaryWatches);
    ordinaryWatches.forEach((epoch, path) => stopWatch(path, epoch));
    firewallWatches.forEach((control, path) => {
      useLogStore.getState().endFirewallWatch(path, control);
      stopWatch(path, control);
    });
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
  const listener = useTailListener();
  const firewallSessionKey = useLogStore(s => {
    const mode = getTailSourceOpenMode(s);
    if (mode === "aggregate-folder") {
      return JSON.stringify(s.aggregateFiles.map(file => [
        file.filePath,
        file.ordinaryTailSeed === undefined ? s.firewallSources[file.filePath]?.sessionId : undefined,
      ]));
    }
    return mode === "single-file" && s.ordinaryTailSeed === undefined
      ? s.firewallSources[s.openFilePath ?? ""]?.sessionId ?? ""
      : "";
  });
  const aggregateTailKey = JSON.stringify(
    aggregateFiles.map(({ filePath, byteOffset }) => [filePath, byteOffset]),
  );

  // Start/stop tailing when file changes
  useEffect(() => {
    const ready = listener.current;
    if (!ready) return;
    const live = useLogStore.getState();
    if (
      live.aggregateTailGeneration !== aggregateTailGeneration ||
      getTailSourceOpenMode(live) !== sourceOpenMode
    ) return;

    if (sourceOpenMode === "aggregate-folder") {
      return startSourceWatches(live.aggregateFiles.map(file => ({
        path: file.filePath,
        ordinaryTailSeed: file.ordinaryTailSeed,
      })), aggregateTailGeneration, ready);
    }

    if (sourceOpenMode === "merged") {
      // Tail every source of the merged tab from where its tab snapshot left
      // off. `sourceTails` is fixed when the merged tab is created, so tail
      // batches do not restart these watches.
      if (!mergedSourceTails || live.mergedTabState?.sourceTails !== mergedSourceTails) return;
      return startSourceWatches(
        Object.entries(mergedSourceTails).map(([path, ordinaryTailSeed]) => ({ path, ordinaryTailSeed })),
        aggregateTailGeneration,
        ready,
      );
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

    return startSourceWatches([{
      path: openFilePath, ordinaryTailSeed: live.ordinaryTailSeed,
    }], aggregateTailGeneration, ready);
  }, [aggregateTailGeneration, aggregateTailKey, firewallSessionKey, formatDetected, listener, mergedSourceTails, openFilePath, sourceOpenMode]);

  // Handle pause/resume
  useEffect(() => {
    if (sourceOpenMode === "aggregate-folder") {
      if (aggregateFiles.length === 0) {
        return;
      }

      for (const file of aggregateFiles) {
        const action = isPaused ? pauseTail : resumeTail;
        const control = currentWatchControl(file.filePath, file.ordinaryTailSeed !== undefined);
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
        const control = currentWatchControl(path, true);
        if (control === undefined) continue;
        action(path, control).catch((err) =>
          console.error(`Failed to ${isPaused ? "pause" : "resume"} merged tail:`, err)
        );
      }
      return;
    }

    if (sourceOpenMode !== "single-file" || !openFilePath) return;

    const control = currentWatchControl(openFilePath, useLogStore.getState().ordinaryTailSeed !== undefined);
    if (control === undefined) return;
    (isPaused ? pauseTail : resumeTail)(openFilePath, control).catch((err) =>
      console.error("Failed to toggle tail pause:", err)
    );
  }, [aggregateFiles, firewallSessionKey, isPaused, mergedSourceTails, openFilePath, sourceOpenMode]);

}

function useTailListener() {
  const registration = useRef<Promise<UnlistenFn> | null>(null);
  useEffect(() => {
    let disposed = false;
    const ready = listen<unknown>("tail-new-entries", (event) => {
      if (disposed) return;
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
      const {
        amendAggregateEntry, amendEntry, amendMergedEntry,
        appendAggregateEntries, appendEntries, appendMergedEntries,
        observeAggregateTailLine, recordAggregateTailParseErrors,
        resetAggregateEntries, resetEntries, resetMergedEntries,
        setParserSelection, setTotalLines,
      } = state;
      const mode = getTailSourceOpenMode(state);
      // Merged tabs do not tail firewall sources (see createMergedTab). A late
      // firewall event must not reconcile its rows into the merged view.
      if (payload.firewallControl) {
        const expectsOrdinary = mode === "aggregate-folder"
          ? state.aggregateFiles.some(file => file.filePath === filePath && file.ordinaryTailSeed !== undefined)
          : filePath === state.openFilePath && state.ordinaryTailSeed !== undefined;
        if (mode !== "merged" && !expectsOrdinary && !state.ordinaryWatchEpochs.has(filePath)) {
          state.applyFirewallTail(payload);
        }
        return;
      }

      const epoch = payload.ordinaryWatchEpoch;
      if (epoch === undefined || state.ordinaryWatchEpochs.get(filePath) !== epoch) return;
      // A store subscriber can replace the source during an update.
      const applyWhileCurrent = (update: () => void) => {
        if (useLogStore.getState().ordinaryWatchEpochs.get(filePath) === epoch) update();
      };

      // Preserve native row IDs when copying a reset source out of a combined view.
      const cacheSource = () => {
        const cached = getCachedTabSnapshot(filePath);
        if (!cached || (!payload.ordinaryTailSeed && !cached.resetReceipt)) return;
        const live = useLogStore.getState();
        const merged = mode === "merged" ? live.mergedTabState : null;
        const totalLines = merged ? merged.tailCursors?.[filePath]
          : live.aggregateFiles.find(file => file.filePath === filePath)?.totalLines;
        if (totalLines === undefined) return;
        let entries = newEntries;
        if (!reset) {
          const nativeIds = new Map(cached.entries.map(row => [row.sourceRecordId, row.id]));
          for (const row of newEntries) nativeIds.set(row.sourceRecordId, row.id);
          entries = [];
          for (const row of merged?.mergedEntries ?? live.entries) {
            if (row.filePath !== filePath || row.retiredSource) continue;
            const id = nativeIds.get(row.sourceRecordId);
            if (id === undefined || row.sourceRecordId === undefined) return;
            const { mergeTimestamp: _time, ...entry } = row;
            entries.push({ ...entry, id });
          }
          entries.sort((a, b) => a.id - b.id);
        }
        setCachedTabSnapshot(filePath, {
          ...cached, entries, totalLines, byteOffset: 0,
          ordinaryTailSeed: payload.ordinaryTailSeed ?? cached.ordinaryTailSeed,
          resetReceipt: { epoch, sequence: payload.ordinaryTailSequence ?? 0, sourceIdentity: payload.sourceIdentity },
        });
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
          applyWhileCurrent(() => resetAggregateEntries(filePath, newEntries, payload.ordinaryTailSeed));
          if (observedThroughLine !== null) {
            applyWhileCurrent(() => observeAggregateTailLine(filePath, observedThroughLine));
          }
          applyWhileCurrent(cacheSource);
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
        applyWhileCurrent(cacheSource);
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

        const admitted = state.admitMergedTail(payload);
        if (!admitted) return;
        const applyMergedTail = (update: () => void) => {
          applyWhileCurrent(() => {
            const applied = useLogStore.getState().mergedTabState?.tailEvents?.[filePath];
            if (payload.ordinaryTailSequence === undefined || applied?.sequence === payload.ordinaryTailSequence) {
              update();
            }
          });
        };
        if (admitted.reset) {
          applyMergedTail(() => {
            const { retiredSource, retiredFinalBatch } = admitted;
            resetMergedEntries(filePath, newEntries, observedThroughLine, retiredSource, retiredFinalBatch, admitted.replayAmendment);
          });
          applyMergedTail(cacheSource);
          return;
        }

        const { replayAmendment } = admitted;
        if (replayAmendment) {
          applyMergedTail(() => amendMergedEntry(filePath, replayAmendment, replayAmendment.severity));
        }
        for (const amendment of amendments) {
          applyMergedTail(() => amendMergedEntry(filePath, amendment));
        }

        // Read coverage can advance before an open record is emitted.
        applyMergedTail(() => appendMergedEntries(filePath, newEntries, observedThroughLine));
        applyMergedTail(cacheSource);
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
        applyWhileCurrent(() => resetEntries(newEntries, payload.ordinaryTailSeed));
        if (observedThroughLine !== null) {
          applyWhileCurrent(() => setTotalLines(observedThroughLine));
        }
      } else {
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
      }

      // The opening parse remains a valid checkpoint only until the file resets.
      // Retain the replacement rows even if the user switches tabs before merging.
      applyWhileCurrent(() => {
        const snapshot = getCachedTabSnapshot(filePath);
        if (!snapshot || (!payload.ordinaryTailSeed && !snapshot.resetReceipt)) return;
        const live = useLogStore.getState();
        setCachedTabSnapshot(filePath, {
          ...snapshot,
          entries: live.entries,
          totalLines: live.totalLines,
          byteOffset: live.byteOffset,
          ordinaryTailSeed: live.ordinaryTailSeed,
          resetReceipt: { epoch, sequence: payload.ordinaryTailSequence ?? 0, sourceIdentity: payload.sourceIdentity },
        });
      });
    });

    registration.current = ready;
    let unlisten: UnlistenFn | undefined;
    void ready.then(fn => {
      if (disposed) fn();
      else unlisten = fn;
    }, () => {
      // Active sources report registration failures during startup.
    });
    return () => {
      disposed = true;
      registration.current = null;
      unlisten?.();
    };
  }, []);
  return registration;
}
