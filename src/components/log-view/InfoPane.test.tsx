import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { clearAllTabSnapshots, setCachedTabSnapshot, useLogStore } from "../../stores/log-store";
import { firewallSnapshot } from "../../test-utils/firewall";
import { InfoPane } from "./InfoPane";

afterEach(() => {
  cleanup();
  clearAllTabSnapshots();
  useLogStore.getState().clear();
});

it("prompts for a selection when comparison rows exist but the live log is empty", () => {
  const a = { filePath: "/logs/a.log", label: "a.log" };
  const b = { filePath: "/logs/b.log", label: "b.log" };
  for (const { filePath } of [a, b]) {
    setCachedTabSnapshot(filePath, {
      ...firewallSnapshot(filePath), selectedSourceFilePath: filePath,
      sourceOpenMode: "single-file", activeColumns: ["message"],
    });
  }
  useLogStore.getState().createDiff(a, b);
  render(<InfoPane />);
  expect(screen.getByText(/Select a log entry to view details/)).toBeVisible();
});
