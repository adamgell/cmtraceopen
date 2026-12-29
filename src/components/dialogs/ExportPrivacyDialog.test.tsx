import { useState } from "react";
import { FluentProvider, webLightTheme } from "@fluentui/react-components";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { ExportPrivacyDialog } from "./ExportPrivacyDialog";

function CopyHost() {
  const [trigger, setTrigger] = useState<HTMLElement | null>(null);
  const close = () => setTrigger(null);
  return (
    <FluentProvider theme={webLightTheme}>
      <button type="button" aria-describedby="copy-scope" onClick={(event) => setTrigger(event.currentTarget)}>
        Copy as text
      </button>
      <span id="copy-scope">Selected chain</span>
      <ExportPrivacyDialog request={trigger ? {
        title: "Copy chain as text",
        returnFocusTo: trigger,
        onCancel: close,
        onConfirm: close,
      } : null} />
    </FluentProvider>
  );
}

afterEach(cleanup);

it("requires explicit Full confirmation and warns about identifiers and secrets", async () => {
  render(<CopyHost />);
  const trigger = screen.getByRole("button", { name: "Copy as text" });
  fireEvent.click(trigger);
  const dialog = await screen.findByRole("dialog", { name: "Copy chain as text" });
  expect(dialog).toHaveAccessibleDescription(/unmasked identifiers.*secrets/i);
  const actions = within(dialog);
  await waitFor(() => expect(actions.getByRole("button", { name: "Cancel" })).toHaveFocus());
  expect.soft(actions.getAllByRole("button")).toHaveLength(2);
  expect.soft(actions.queryByRole("button", { name: /masked/i })).toBeNull();
  expect.soft(dialog).not.toHaveTextContent(/\bMasked\b/i);
  fireEvent.click(actions.getByRole("button", { name: "Full" }));
  await waitFor(() => expect(trigger).toHaveFocus());
});

it.each(["Escape", "Cancel", "Full"])("restores background accessibility after %s", async (action) => {
  const { container: unrelated } = render(<span>Decoration</span>);
  unrelated.setAttribute("aria-hidden", "true");
  render(<CopyHost />);
  const trigger = screen.getByRole("button", { name: "Copy as text" });
  trigger.focus();
  fireEvent.click(trigger);

  const dialog = await screen.findByRole("dialog", { name: "Copy chain as text" });
  expect(dialog).toHaveAttribute("aria-modal", "true");
  const cancel = within(dialog).getByRole("button", { name: "Cancel" });
  // Let the real modalizer hide the background before testing its cleanup.
  await waitFor(() => {
    expect(cancel).toHaveFocus();
    expect(trigger.closest('[aria-hidden="true"]')).not.toBeNull();
    expect(screen.queryByRole("button", { name: "Copy as text" })).toBeNull();
  });

  if (action === "Escape") fireEvent.keyDown(cancel, { key: "Escape", code: "Escape" });
  else fireEvent.click(within(dialog).getByRole("button", { name: action }));

  await waitFor(() => {
    expect(dialog).not.toBeInTheDocument();
    expect(trigger).toHaveFocus();
    expect(trigger.closest('[aria-hidden="true"]')).toBeNull();
    expect(screen.getByRole("button", { name: "Copy as text" })).toBe(trigger);
  });
  expect(trigger).toHaveAttribute("aria-describedby", "copy-scope");
  expect(unrelated).toHaveAttribute("aria-hidden", "true");
});
