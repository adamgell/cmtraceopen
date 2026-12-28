import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));

import { sanitizeLayout, useEvtxLayoutStore } from "./evtx-layout-store";
import { allGroupKeys, type EvtxGroupField } from "./evtx-filter";
import { selectRecordAndShowDetails, showArchiveRecord } from "./evtx-select-record";
import type { EvtxRecord } from "./types";
import { useEvtxStore } from "./evtx-store";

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

  it.each([
    "visible", "loading", "replacement", "hidden duplicate ID", "unsafe ID", "negative ID",
    "channel filter", "time range", "record scope",
  ])("showArchiveRecord opens only the exact visible archive object (%s)", (scenario) => {
    const target: EvtxRecord = {
      id: 0, eventRecordId: 7, originKind: "log", sourceLabel: "App.log", channel: "App.log",
      timestamp: "", timestampEpoch: null, provider: "Writer", computer: "", eventId: 0,
      level: "Information", message: "line 7", eventData: [], rawXml: "",
    };
    if (scenario === "unsafe ID") target.id = Number.MAX_SAFE_INTEGER + 1;
    if (scenario === "negative ID") target.id = -1;
    const previous = { ...target, id: 1, channel: "Other.log", sourceLabel: "Other.log", timestampEpoch: 1000 };
    const records = [scenario === "replacement" ? { ...target } : target, previous];
    if (scenario === "hidden duplicate ID") records.push({ ...target, channel: "Hidden.log" });
    const groupBy: EvtxGroupField[] = ["channel", "provider"];
    const groups = allGroupKeys(records, groupBy);
    const channels = scenario === "channel filter" ? [previous.channel] : [previous.channel, target.channel];
    useEvtxStore.setState({
      records, selectedRecordId: previous.id, sourceMode: "files", timeWindow: "all",
      isLoading: scenario === "loading",
      selectedChannels: new Set(channels), groupBy, collapsedGroups: new Set(groups),
    });
    const store = useEvtxStore.getState();
    if (scenario === "time range") {
      expect(store.setTimeRange({ startMs: 1000, endMs: 1001 })).toBe(true);
    }
    if (scenario === "record scope") {
      expect(store.setRecordScope({
        kind: "chain", title: previous.channel, records: new Set<EvtxRecord>([previous]),
        counts: { notLoaded: 0, noUsableIdentity: 0, ambiguous: 0, bounded: false },
      })).toBe(true);
    }
    const layout = useEvtxLayoutStore.getState();
    layout.setActiveView("correlation");
    layout.setRailTab("insights");
    layout.setPanel("insights", false);
    const before = useEvtxStore.getState();
    const opens = scenario === "visible";

    expect(showArchiveRecord(target)).toBe(opens);
    const after = useEvtxStore.getState();
    expect(after.selectedRecordId).toBe(opens ? target.id : previous.id);
    expect(after.collapsedGroups).toEqual(opens ? allGroupKeys([previous], groupBy) : groups);
    expect(after.selectedChannels).toEqual(new Set(channels));
    expect(after.timeRange).toEqual(before.timeRange);
    expect(after.recordScope).toEqual(before.recordScope);
    expect(useEvtxLayoutStore.getState()).toMatchObject({
      activeView: opens ? "table" : "correlation", railTab: opens ? "details" : "insights",
      panels: { insights: opens },
    });
  });
});
