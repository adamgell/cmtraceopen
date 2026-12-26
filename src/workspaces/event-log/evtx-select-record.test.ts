import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));

import { sanitizeLayout, useEvtxLayoutStore } from "./evtx-layout-store";
import { selectRecordAndShowDetails, showArchiveRecord } from "./evtx-select-record";
import { archiveLogOrigin } from "./evtx-correlation-origin-index";
import { recordFor } from "./evtx-correlation-test-fixtures";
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

  const archive = (id: number, file = "App.log") => ({
    ...recordFor(7), id, originKind: "log" as const, eventId: 0, sourceLabel: file, channel: file,
  });

  it("opens the unique archive row through the strict compacted identity", () => {
    const file = `C:\\Logs\\${"X".repeat(300)}.log`;
    const cited = { ...archive(70, file), provider: "C".repeat(300) };
    const peer = { ...cited, id: 71, provider: "C".repeat(299) + "D" };
    useEvtxStore.setState({ records: [peer, cited] });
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
    useEvtxStore.setState({ records: [recordFor(1), ...rows], selectedRecordId: 1 });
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
