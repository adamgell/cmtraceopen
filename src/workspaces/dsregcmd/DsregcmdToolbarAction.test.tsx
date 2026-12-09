import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  FluentProvider,
  tokens,
  webLightTheme,
} from "@fluentui/react-components";
import { WorkspaceToolbarAction } from "../../components/layout/Toolbar";
import { DsregcmdToolbarAction } from "./DsregcmdToolbarAction";
import { dsregcmdWorkspace } from "./index";
import { useDsregcmdStore } from "./dsregcmd-store";

const commandState = vi.hoisted(() => ({ canOpenSources: true }));

const actions = vi.hoisted(() => ({
  openSourceFileDialog: vi.fn().mockResolvedValue(undefined),
  openSourceFolderDialog: vi.fn().mockResolvedValue(undefined),
  pasteDsregcmdSource: vi.fn().mockResolvedValue(undefined),
  captureDsregcmdSource: vi.fn().mockResolvedValue(undefined),
}));

vi.mock("../../hooks/use-app-actions", () => ({
  useAppActions: () => ({
    ...actions,
    commandState: { canRefresh: false, canOpenSources: commandState.canOpenSources },
    refreshActiveSource: vi.fn(),
  }),
}));

beforeEach(() => {
  vi.clearAllMocks();
  commandState.canOpenSources = true;
  useDsregcmdStore.getState().clear();
});

afterEach(() => {
  cleanup();
  useDsregcmdStore.getState().clear();
});

describe("DsregcmdToolbarAction", () => {
  it("is registered as the dsregcmd workspace toolbar action", async () => {
    render(<WorkspaceToolbarAction workspace={dsregcmdWorkspace} />);
    expect(
      await screen.findByRole("button", { name: "Capture now" }),
    ).toBeInTheDocument();
  });

  it("runs a live capture from the primary 'Capture now' button", () => {
    render(<DsregcmdToolbarAction />);
    fireEvent.click(screen.getByRole("button", { name: "Capture now" }));
    expect(actions.captureDsregcmdSource).toHaveBeenCalledTimes(1);
  });

  it("offers Paste, Open text file... and Open evidence folder... in the split menu", async () => {
    render(<DsregcmdToolbarAction />);
    fireEvent.click(screen.getByRole("button", { name: "More capture options" }));

    fireEvent.click(await screen.findByRole("menuitem", { name: "Paste" }));
    expect(actions.pasteDsregcmdSource).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: "More capture options" }));
    fireEvent.click(
      await screen.findByRole("menuitem", { name: "Open text file..." }),
    );
    expect(actions.openSourceFileDialog).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: "More capture options" }));
    fireEvent.click(
      await screen.findByRole("menuitem", { name: "Open evidence folder..." }),
    );
    expect(actions.openSourceFolderDialog).toHaveBeenCalledTimes(1);
  });

  it("routes the inline links to the same handlers", () => {
    render(<DsregcmdToolbarAction />);
    fireEvent.click(screen.getByRole("button", { name: "Paste" }));
    fireEvent.click(screen.getByRole("button", { name: "Open file..." }));
    fireEvent.click(screen.getByRole("button", { name: "Open folder..." }));
    expect(actions.pasteDsregcmdSource).toHaveBeenCalledTimes(1);
    expect(actions.openSourceFileDialog).toHaveBeenCalledTimes(1);
    expect(actions.openSourceFolderDialog).toHaveBeenCalledTimes(1);
  });

  it("disables every control when the command state blocks sources", () => {
    commandState.canOpenSources = false;
    render(<DsregcmdToolbarAction />);
    for (const name of [
      "Capture now",
      "More capture options",
      "Paste",
      "Open file...",
      "Open folder...",
    ]) {
      expect(screen.getByRole("button", { name })).toBeDisabled();
    }
    fireEvent.click(screen.getByRole("button", { name: "Capture now" }));
    expect(actions.captureDsregcmdSource).not.toHaveBeenCalled();
  });

  const linkNames = ["Paste", "Open file...", "Open folder..."];

  function renderToolbarWithColorReference(color: string) {
    render(
      <FluentProvider theme={webLightTheme}>
        <DsregcmdToolbarAction />
        <span data-testid="link-color-reference" style={{ color }} />
      </FluentProvider>,
    );
    return getComputedStyle(screen.getByTestId("link-color-reference")).color;
  }

  it("renders disabled inline links in the Fluent disabled color", () => {
    commandState.canOpenSources = false;
    const expectedColor = renderToolbarWithColorReference(tokens.colorNeutralForegroundDisabled);
    for (const name of linkNames) {
      const link = screen.getByRole("button", { name });
      expect(link).toBeDisabled();
      expect(getComputedStyle(link).color).toBe(expectedColor);
    }
  });

  it("renders enabled inline links in the fg3 color", () => {
    const expectedColor = renderToolbarWithColorReference(tokens.colorNeutralForeground3);
    for (const name of linkNames) {
      const link = screen.getByRole("button", { name });
      expect(link).toBeEnabled();
      expect(getComputedStyle(link).color).toBe(expectedColor);
    }
  });
});
