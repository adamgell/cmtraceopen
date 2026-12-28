import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));

import { sanitizeLayout, useEvtxLayoutStore } from "./evtx-layout-store";
import { selectRecordAndShowDetails, showArchiveRecord } from "./evtx-select-record";
import { archiveLogOrigin } from "./evtx-correlation-origin-index";
import { recordFor } from "./evtx-correlation-test-fixtures";
import { allGroupKeys } from "./evtx-filter";
import { useEvtxStore } from "./evtx-store";
import type { EvtxRecord } from "./types";

describe("selectRecordAndShowDetails", () => {
  beforeEach(() => {
    localStorage.clear();
    useEvtxLayoutStore.setState(sanitizeLayout(undefined));
    useEvtxStore.getState().reset();
  });

  it("selects the record, switches to Details and shows a hidden rail", () => {
    useEvtxLayoutStore.getState().setPanel("insights", false);

    selectRecordAndShowDetails(7);

    expect(useEvtxStore.getState().selectedRecordId).toBe(7);
    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
    expect(useEvtxLayoutStore.getState().panels.insights).toBe(true);
  });

  it("brings Details back when the already-selected record is chosen again, never toggling it off", () => {
    selectRecordAndShowDetails(7);
    useEvtxLayoutStore.getState().setRailTab("insights");
    useEvtxLayoutStore.getState().setPanel("insights", false);

    selectRecordAndShowDetails(7);

    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
    expect(useEvtxLayoutStore.getState().panels.insights).toBe(true);
    expect(useEvtxStore.getState().selectedRecordId).toBe(7);
  });

  const archive = (id: number, file = "App.log") => ({
    ...recordFor(7), id, originKind: "log" as const, eventId: 0, sourceLabel: file, channel: file,
  });

  function loadArchive(records: EvtxRecord[], selectedRecordId: number | null = null) {
    useEvtxStore.setState({ records, selectedRecordId, sourceMode: "files", timeWindow: "all",
      selectedChannels: new Set(records.map((row) => row.channel)) });
  }

  it.each(["time range", "record scope", "hidden competitor", "visible"])(
    "rechecks the committed filter before opening an untimed archive citation (%s)", (scenario) => {
      const previous = recordFor(1);
      const cited = { ...archive(70), timestampEpoch: null };
      const origin = archiveLogOrigin(cited);
      if (!origin) throw new Error("Expected an archive origin");
      const records: EvtxRecord[] = [previous, cited];
      if (scenario === "hidden competitor") records.push({ ...cited, id: 71 });
      loadArchive(records, previous.id);
      const groups = allGroupKeys([cited], ["channel"]);
      useEvtxStore.setState({ groupBy: ["channel"], collapsedGroups: new Set(groups) });
      const layout = useEvtxLayoutStore.getState();
      layout.setActiveView("correlation");
      layout.setRailTab("insights");
      layout.setPanel("insights", false);

      const store = useEvtxStore.getState();
      if (scenario === "time range") {
        const startMs = previous.timestampEpoch;
        expect(store.setTimeRange({ startMs, endMs: startMs + 1 })).toBe(true);
      } else {
        expect(store.setRecordScope({
          kind: "chain", title: cited.channel,
          records: new Set<EvtxRecord>(scenario === "record scope" ? [previous] : [previous, cited]),
          counts: { notLoaded: 0, noUsableIdentity: 0, ambiguous: 0, bounded: false },
        })).toBe(true);
      }
      showArchiveRecord(origin, cited, true);

      const opens = scenario === "visible";
      expect.soft(useEvtxStore.getState().selectedRecordId).toBe(opens ? cited.id : previous.id);
      expect.soft(useEvtxStore.getState().collapsedGroups).toEqual(opens ? new Set() : groups);
      expect(useEvtxLayoutStore.getState()).toMatchObject({
        activeView: opens ? "table" : "correlation", railTab: opens ? "details" : "insights",
        panels: { insights: opens },
      });
    },
  );

  it("opens the unique archive row through the strict compacted identity", () => {
    const file = `C:\\Logs\\${"X".repeat(300)}.log`;
    const cited = { ...archive(70, file), provider: "C".repeat(300) };
    const peer = { ...cited, id: 71, provider: "C".repeat(299) + "D" };
    loadArchive([peer, cited]);
    useEvtxLayoutStore.getState().setActiveView("correlation");
    useEvtxLayoutStore.getState().setPanel("insights", false);
    showArchiveRecord(archiveLogOrigin(cited)!, cited);
    expect(useEvtxStore.getState().selectedRecordId).toBe(70);
    expect(useEvtxLayoutStore.getState().activeView).toBe("table");
    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
    expect(useEvtxLayoutStore.getState().panels.insights).toBe(true);
  });

  it.each(["none", "several", "replaced", "wrong citation"])("leaves archive navigation untouched for %s", (scenario) => {
    const cited = archive(70);
    const other = archive(71, "Other.log");
    const rows = scenario === "none" ? [other] : scenario === "several" ? [cited, archive(72)]
      : scenario === "replaced" ? [{ ...cited }] : [cited, other];
    loadArchive([recordFor(1), ...rows], 1);
    useEvtxLayoutStore.getState().setActiveView("correlation");
    useEvtxLayoutStore.getState().setRailTab("insights");
    useEvtxLayoutStore.getState().setPanel("insights", false);
    showArchiveRecord(archiveLogOrigin(cited)!, scenario === "none" ? undefined : scenario === "wrong citation" ? other : cited);
    expect(useEvtxStore.getState().selectedRecordId).toBe(1);
    expect(useEvtxLayoutStore.getState().activeView).toBe("correlation");
    expect(useEvtxLayoutStore.getState().railTab).toBe("insights");
    expect(useEvtxLayoutStore.getState().panels.insights).toBe(false);
  });
});
