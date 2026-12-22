import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { DsregcmdWorkspace } from "./DsregcmdWorkspace";
import { useDsregcmdStore } from "./dsregcmd-store";
import { analysisResult, sourceContext } from "./dsregcmd-test-fixtures";

afterEach(() => {
  cleanup();
  useDsregcmdStore.getState().clear();
});

it("spotlights a warning ahead of info and keeps tied findings in engine order", () => {
  const result = analysisResult(false);
  const [warning, firstInfo, secondInfo] = result.diagnostics;
  result.diagnostics = [firstInfo, warning, secondInfo];
  useDsregcmdStore.getState().setResults("AzureAdJoined : YES", result, sourceContext());
  render(<DsregcmdWorkspace />);

  expect.soft(screen.getByText("Issue spotlight").parentElement).toHaveTextContent(warning.title);
  const cards = screen.getAllByRole("article");
  expect.soft(cards[0]).toHaveTextContent(warning.title);
  expect.soft(cards[1]).toHaveTextContent(firstInfo.title);
  expect.soft(cards[2]).toHaveTextContent(secondInfo.title);
});
