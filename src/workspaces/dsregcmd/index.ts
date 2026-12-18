// src/workspaces/dsregcmd/index.ts
import { lazy } from "react";
import type { WorkspaceDefinition } from "../types";
import { useUiStore } from "../../stores/ui-store";

export const dsregcmdWorkspace: WorkspaceDefinition = {
  id: "dsregcmd",
  label: "dsregcmd",
  platforms: ["windows"],
  component: lazy(() =>
    import("./DsregcmdWorkspace").then((m) => ({
      default: m.DsregcmdWorkspace,
    }))
  ),
  sidebar: lazy(() =>
    import("./DsregcmdSidebar").then((m) => ({
      default: m.DsregcmdSidebar,
    }))
  ),
  toolbarAction: lazy(() =>
    import("./DsregcmdToolbarAction").then((m) => ({
      default: m.DsregcmdToolbarAction,
    }))
  ),
  capabilities: {
    knownSources: false,
  },
  fileFilters: [
    { name: "Text Files", extensions: ["txt"] },
    { name: "Log Files", extensions: ["log"] },
    { name: "All Files", extensions: ["*"] },
  ],
  actionLabels: {
    file: "Open text file...",
    folder: "Open evidence folder...",
    placeholder: "Open dsregcmd source...",
  },
  onOpenSource: async (source, trigger) => {
    const { analyzeDsregcmdSource } = await import("../../lib/dsregcmd-source");

    useUiStore.getState().ensureWorkspaceVisible("dsregcmd", trigger);

    if (source.kind === "known") {
      throw new Error("Known log presets are not supported in the dsregcmd workspace.");
    }

    if (await analyzeDsregcmdSource(source) === null) return false;
  },
};
