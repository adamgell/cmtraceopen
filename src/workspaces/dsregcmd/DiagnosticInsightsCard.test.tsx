import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { IssueCard } from "./DiagnosticInsightsCard";
import type { DsregcmdDiagnosticInsight } from "./types";

const issue: DsregcmdDiagnosticInsight = {
  id: "stale-prt", severity: "Warning", category: "authentication",
  title: "Refresh overdue", summary: "The refresh time has passed.",
  evidence: ["AzureAdPrt: YES", "AzureAdPrt: YES", "DomainJoined: YES"],
  nextChecks: ["Check the clock", "Check connectivity", "Check sign-in"],
  suggestedFixes: ["Correct the clock", "Retry sign-in"], relatedErrorCodes: [],
};

afterEach(cleanup);

it("keeps the rule, ordered evidence and first check visible beside the raw action", () => {
  const onViewRaw = vi.fn();
  render(<IssueCard issue={issue} onViewRaw={onViewRaw} />);
  const card = screen.getByRole("article");
  expect(screen.getByText(/^warning$/i)).toBeVisible();
  expect(card).toHaveTextContent(`rule: ${issue.id}`);
  expect(card).toHaveTextContent(issue.title);
  expect(card).toHaveTextContent(issue.summary);
  expect(card).toHaveTextContent(issue.evidence.join(" · "));
  expect(card).toHaveTextContent("Next: Check the clock");
  fireEvent.click(screen.getByRole("button", { name: "View raw lines" }));
  expect(onViewRaw).toHaveBeenCalledTimes(1);
});

it("reveals additional checks and suggested fixes independently", () => {
  render(<IssueCard issue={issue} />);
  const checks = screen.getByRole("button", { name: "+2 more checks", expanded: false });
  const fixes = screen.getByRole("button", { name: "Suggested fixes (2)", expanded: false });
  expect(screen.queryAllByRole("listitem")).toHaveLength(0);
  fireEvent.click(checks);
  expect(checks).toHaveAttribute("aria-expanded", "true");
  expect(screen.getAllByRole("listitem").map((item) => item.textContent)).toEqual(issue.nextChecks.slice(1));
  expect(fixes).toHaveAttribute("aria-expanded", "false");
  fireEvent.click(fixes);
  expect(fixes).toHaveAttribute("aria-expanded", "true");
  for (const fix of issue.suggestedFixes) expect(screen.getByText(fix)).toBeVisible();
  fireEvent.click(checks);
  expect(checks).toHaveAttribute("aria-expanded", "false");
  expect(screen.getAllByRole("listitem").map((item) => item.textContent)).toEqual(issue.suggestedFixes);
});

it("omits empty sections and unavailable actions", () => {
  render(<IssueCard issue={{ ...issue, evidence: [], nextChecks: [], suggestedFixes: [] }} />);
  expect(screen.queryByRole("button")).toBeNull();
  expect(screen.getByRole("article")).not.toHaveTextContent(/evidence|next:|suggested fixes/i);
});
