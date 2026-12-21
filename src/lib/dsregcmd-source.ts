import { readText } from "@tauri-apps/plugin-clipboard-manager";
import type {
  DsregcmdAnalysisResult,
  DsregcmdSourceContext,
  DsregcmdSourceDescriptor,
} from "../workspaces/dsregcmd/types";
import { analyzeDsregcmd, captureDsregcmd, loadDsregcmdSource } from "./commands";
import { getBaseName } from "./file-paths";
import { useDsregcmdStore } from "../workspaces/dsregcmd/dsregcmd-store";

function buildSourceContext(
  source: DsregcmdSourceDescriptor,
  rawInput: string,
  resolvedPath: string | null,
  evidenceFilePath: string | null,
  bundlePath: string | null,
  capturedAt: string | null = null
): DsregcmdSourceContext {
  const displayLabel =
    source.kind === "clipboard"
      ? "Clipboard"
      : source.kind === "capture"
        ? "Live capture"
        : source.kind === "text"
          ? source.label
          : getBaseName(resolvedPath ?? source.path) || resolvedPath || source.path;

  return {
    source,
    requestedPath: "path" in source ? source.path : null,
    resolvedPath,
    bundlePath,
    evidenceFilePath,
    displayLabel,
    rawLineCount: rawInput.length === 0 ? 0 : rawInput.split(/\r?\n/).length,
    rawCharCount: rawInput.length,
    capturedAt: source.kind === "capture" ? capturedAt : null,
  };
}

async function readDsregcmdSource(source: DsregcmdSourceDescriptor): Promise<{
  rawInput: string;
  resolvedPath: string | null;
  evidenceFilePath: string | null;
  bundleRootPath: string | null;
  capturedAt: string | null;
}> {
  switch (source.kind) {
    case "file": {
      const loadedSource = await loadDsregcmdSource("file", source.path);
      return {
        rawInput: loadedSource.input,
        resolvedPath: loadedSource.resolvedPath,
        evidenceFilePath: loadedSource.evidenceFilePath,
        bundleRootPath: loadedSource.bundlePath,
        capturedAt: null,
      };
    }
    case "folder": {
      const loadedSource = await loadDsregcmdSource("folder", source.path);
      return {
        rawInput: loadedSource.input,
        resolvedPath: loadedSource.resolvedPath,
        evidenceFilePath: loadedSource.evidenceFilePath,
        bundleRootPath: loadedSource.bundlePath,
        capturedAt: null,
      };
    }
    case "clipboard": {
      const rawInput = await readText();
      return {
        rawInput,
        resolvedPath: null,
        evidenceFilePath: null,
        bundleRootPath: null,
        capturedAt: null,
      };
    }
    case "capture": {
      const captureResult = await captureDsregcmd();
      // The only source whose capture moment we witnessed: client clock, taken
      // as the capture completes.
      const capturedAt = new Date().toISOString();
      return {
        rawInput: captureResult.input,
        resolvedPath: captureResult.evidenceFilePath,
        evidenceFilePath: captureResult.evidenceFilePath,
        bundleRootPath: captureResult.bundlePath,
        capturedAt,
      };
    }
    case "text": {
      throw new Error("Text sources must be analyzed with analyzeDsregcmdText().");
    }
  }
}

export async function analyzeDsregcmdText(
  input: string,
  label = "Manual dsregcmd text"
): Promise<DsregcmdAnalysisResult | null> {
  const source: DsregcmdSourceDescriptor = { kind: "text", label };
  const store = useDsregcmdStore.getState();
  store.beginAnalysis(source, label);
  const request = useDsregcmdStore.getState().analysisState;

  try {
    if (!input.trim()) {
      throw new Error("dsregcmd input was empty.");
    }

    const result = await analyzeDsregcmd(input, null);
    const context = buildSourceContext(source, input, null, null, null);
    if (useDsregcmdStore.getState().analysisState !== request) return null;
    store.setResults(input, result, context);
    return result;
  } catch (error) {
    if (useDsregcmdStore.getState().analysisState === request) {
      store.failAnalysis(error);
    }
    throw error;
  }
}

export async function analyzeDsregcmdSource(
  source: DsregcmdSourceDescriptor,
  fallbackToFolder = false
): Promise<DsregcmdAnalysisResult | null> {
  const store = useDsregcmdStore.getState();
  store.beginAnalysis(source, "path" in source ? source.path : null);
  // Each beginAnalysis creates a distinct state, even for the same path.
  // A new request or a workspace clear retires that state.
  const request = useDsregcmdStore.getState().analysisState;

  try {
    const { rawInput, resolvedPath, evidenceFilePath, bundleRootPath, capturedAt } =
      await readDsregcmdSource(source);

    if (!rawInput.trim()) {
      throw new Error("The selected dsregcmd source did not contain any text.");
    }

    const result = await analyzeDsregcmd(
      rawInput,
      bundleRootPath
    );
    const context = buildSourceContext(
      source,
      rawInput,
      resolvedPath,
      evidenceFilePath,
      bundleRootPath,
      capturedAt
    );
    if (useDsregcmdStore.getState().analysisState !== request) return null;
    store.setResults(rawInput, result, context);
    return result;
  } catch (error) {
    if (useDsregcmdStore.getState().analysisState !== request) throw error;
    if (fallbackToFolder && source.kind === "file") {
      return analyzeDsregcmdSource({ kind: "folder", path: source.path });
    }
    store.failAnalysis(error);
    throw error;
  }
}

export async function analyzeDsregcmdPath(
  path: string,
  options: { fallbackToFolder?: boolean } = {}
): Promise<DsregcmdAnalysisResult | null> {
  return analyzeDsregcmdSource({ kind: "file", path }, options.fallbackToFolder !== false);
}

export function canRefreshDsregcmdSource(source: DsregcmdSourceDescriptor | null): boolean {
  return source !== null;
}

export async function refreshCurrentDsregcmdSource(): Promise<boolean> {
  const state = useDsregcmdStore.getState();
  const { source } = state.sourceContext;
  const { rawInput } = state;

  if (!source) {
    return false;
  }

  if (source.kind === "text") {
    return (await analyzeDsregcmdText(rawInput, source.label)) !== null;
  }

  return (await analyzeDsregcmdSource(source)) !== null;
}
