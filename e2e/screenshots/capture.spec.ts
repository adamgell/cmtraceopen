/**
 * Repository screenshot harness.
 *
 * Captures the flagship workspaces into `screenshots/*.png` for the README and
 * wiki. Run it with `npm run screenshots` (see playwright.screenshots.config.ts).
 *
 * How data gets in
 * ----------------
 * The app runs in a plain browser at :1420 with the Tauri IPC shim
 * (e2e/fixtures/tauri-shim.ts). Every capture is fully mocked, never live:
 * requests to the IPC bridge (127.0.0.1:1422) are blocked, so a bridge started
 * by `npm run app:dev` anywhere on the machine cannot change what is captured.
 *
 *  - Log Viewer  -> the real open-file flow. `get_initial_file_paths` returns a
 *    synthetic Windows path and `open_log_file` returns a mock ParseResult, so
 *    the sidebar shows the synthetic path and the grid shows parsed rows. The
 *    readiness wait requires a parsed grid row, so an error state (for example
 *    "Source path is missing or inaccessible") can never be captured.
 *
 *  - Intune / DSRegCmd -> curated synthetic data injected straight into the live
 *    Vite store singletons (`await import("/src/...")` resolves to the same
 *    module instances the app uses). A real dsregcmd capture would bake the
 *    host's device + tenant identifiers into a committed public screenshot.
 *
 * Before every capture, `assertNoHostPaths` fails the run if the page text
 * shows the home directory, user name, host name or repo path.
 */
import { captureScreenshot, dismissSplash, expect, test } from "./helpers";
import {
  DEMO_LOG_DISPLAY_PATH,
  MOCK_LOG_PARSE_RESULT,
  MOCK_INTUNE,
  dsregcmdScreenshotData,
} from "../fixtures/screenshot-data";
import {
  buildBaseEspSnapshot,
  buildDevicePreparationSnapshot,
  buildElevatedEspSnapshot,
} from "../fixtures/esp-diagnostics-data";
import type { EspDiagnosticsSnapshot } from "../../src/workspaces/esp-diagnostics/types";
import { assertNoHostPaths } from "../fixtures/host-path-guard";

async function showEspCapture(
  page: import("@playwright/test").Page,
  snapshot: EspDiagnosticsSnapshot,
  viewMode: "collapsed" | "docked" | "full",
  phase: "live" | "ready" = "live",
): Promise<void> {
  await page.evaluate(
    async ({ snapshotJson, mode, workspacePhase }) => {
      const value: EspDiagnosticsSnapshot = JSON.parse(snapshotJson);
      const { useUiStore } = await import("/src/stores/ui-store.ts");
      const { useEspDiagnosticsStore } =
        await import("/src/workspaces/esp-diagnostics/esp-diagnostics-store.ts");
      useUiStore.getState().setActiveWorkspace("esp-diagnostics");
      useEspDiagnosticsStore.setState({
        phase: workspacePhase,
        requestId: "screenshot-esp",
        sessionId: workspacePhase === "live" ? "screenshot-session" : null,
        sequence: 1,
        snapshot: value,
        error: null,
        graphPhase: "disabled",
        graphUnavailableReason: "graphDisabled",
        graphError: null,
        evidenceViewMode: mode,
        unreadEvidenceCount:
          mode === "collapsed" ? value.rawEvidence.length : 0,
        evidenceBoundaryMarkers: [],
        evidenceRecordRows: new Map(),
        nextEvidenceOrder: 0,
      });
    },
    { snapshotJson: JSON.stringify(snapshot), mode: viewMode, workspacePhase: phase },
  );
  await expect(
    page.getByRole("heading", { name: "ESP Diagnostics" }),
  ).toBeVisible({ timeout: 15_000 });
  const evidence = page.getByRole("region", { name: "Live evidence and logs" });
  if (viewMode === "collapsed") {
    await expect(evidence).toHaveCount(0);
  } else {
    await expect(evidence).toHaveAttribute("data-view-mode", viewMode);
  }
}

/** One row of a status-bar composite: a label and the bar captured as PNG. */
interface StatusBarStrip {
  label: string;
  png: Buffer;
}

/**
 * Puts the active workspace's global status bar into a given state and
 * captures just the 24px bar.
 */
async function captureStatusBar(
  page: import("@playwright/test").Page,
  state: {
    workspaceId: string;
    platform: string;
    /** The workspace renders lazy `statusBarContent` instead of the default. */
    hasStatusContent?: boolean;
    graphApiStatus?: string;
    filterError?: string;
    /** Text that proves the requested state has rendered. */
    expectText?: string;
  },
): Promise<Buffer> {
  await page.evaluate(async (next) => {
    const { useUiStore } = await import("/src/stores/ui-store.ts");
    const { useFilterStore } = await import("/src/stores/filter-store.ts");
    useUiStore.setState({
      currentPlatform: next.platform as never,
      enabledWorkspaces: null,
      activeWorkspace: next.workspaceId as never,
      activeView: next.workspaceId as never,
      graphApiStatus: (next.graphApiStatus ?? "disconnected") as never,
    });
    useFilterStore.setState({ filterError: next.filterError ?? null });
  }, state);
  const bar = page.getByTestId("global-status-bar");
  await expect(bar).toHaveAttribute("data-workspace", state.workspaceId, {
    timeout: 15_000,
  });
  if (state.hasStatusContent) {
    // The Suspense fallback shows the default bar until the lazy content loads.
    await expect(
      bar.locator(`[data-status-content="${state.workspaceId}"]`),
    ).toBeVisible({ timeout: 15_000 });
  }
  if (state.expectText) {
    await expect(bar.getByText(state.expectText)).toBeVisible();
  }
  await assertNoHostPaths(page, "status bar");
  return bar.screenshot({ animations: "disabled" });
}

/** Stacks labelled status-bar strips into one PNG for side-by-side review. */
async function writeStatusBarComposite(
  page: import("@playwright/test").Page,
  themeLabel: string,
  strips: StatusBarStrip[],
  fileName: string,
): Promise<void> {
  const rows = strips
    .map(
      (strip) => `
        <div class="row">
          <div class="label">${strip.label}</div>
          <img src="data:image/png;base64,${strip.png.toString("base64")}" />
        </div>`,
    )
    .join("");
  const html = `
    <html>
      <body style="margin:0;padding:16px;background:#d0d0d0;font:13px 'Segoe UI',sans-serif;color:#000000">
        <h1 style="font-size:15px;margin:0 0 12px">Global status bar: ${themeLabel}</h1>
        <style>
          .row { display:flex; align-items:center; gap:12px; margin-bottom:8px; }
          .label { width:220px; flex-shrink:0; }
          img { width:1440px; height:24px; display:block; outline:1px solid #606060; }
        </style>
        ${rows}
      </body>
    </html>`;
  const sheet = await page.context().newPage();
  try {
    await sheet.setContent(html);
    const images = sheet.getByRole("img");
    await images.evaluateAll((elements) =>
      Promise.all(elements.map((element) => (element as HTMLImageElement).decode())),
    );
    await captureScreenshot(sheet, fileName, {
      ready: images.last(),
      fullPage: true,
    });
  } finally {
    await sheet.close();
  }
}

test("missing fixture readiness prevents screenshot output", async ({ page }) => {
  const originalScreenshot = page.screenshot;
  let screenshotRequested = false;
  page.screenshot = async () => {
    screenshotRequested = true;
    return Buffer.alloc(0);
  };

  try {
    await expect(
      captureScreenshot(page, "never-written.png", {
        ready: page.getByTestId("fixture-ready-for-capture"),
      }),
    ).rejects.toThrow(/fixture-ready-for-capture/);
    expect(screenshotRequested).toBe(false);
  } finally {
    page.screenshot = originalScreenshot;
  }
});

test.describe("repo screenshots", () => {
  test("log-viewer", async ({ page }) => {
    // Applied before the app boots; useFileAssociation() reads get_initial_file_paths
    // on mount and auto-opens the returned path through the real load pipeline.
    await page.addInitScript(
      ({ displayPath, mockResult }) => {
        const overrides =
          window.__e2e_ipc_overrides__ ?? (window.__e2e_ipc_overrides__ = {});
        overrides["get_initial_file_paths"] = () => [displayPath];
        overrides["open_log_file"] = () => mockResult;
      },
      {
        displayPath: DEMO_LOG_DISPLAY_PATH,
        mockResult: MOCK_LOG_PARSE_RESULT,
      },
    );

    await page.goto("/");
    await dismissSplash(page);

    const errorCode = "0x80070643";
    const errorEntry = MOCK_LOG_PARSE_RESULT.entries.find((entry) =>
      entry.message.includes(errorCode),
    );
    if (!errorEntry) {
      throw new Error(`Screenshot fixture is missing the ${errorCode} entry`);
    }

    const errorRow = page.getByRole("option").filter({ hasText: errorCode });
    await expect(errorRow).toBeVisible({ timeout: 15_000 });
    // Click the component cell so the nested error-code button does not intercept selection.
    await errorRow.getByText("AppEnforce", { exact: true }).click();
    await expect(errorRow).toHaveAttribute("aria-selected", "true");
    await captureScreenshot(page, "log-viewer.png", {
      ready: page.getByText(
        new RegExp(`^Line ${errorEntry.lineNumber} \\| Error \\| AppEnforce`),
      ),
    });
  });

  test("intune-diagnostics", async ({ page }) => {
    await page.goto("/");
    await dismissSplash(page);

    await page.evaluate(async (mock) => {
      const { useUiStore } = await import("/src/stores/ui-store.ts");
      const { useIntuneStore } =
        await import("/src/workspaces/intune/intune-store.ts");
      useUiStore.getState().setActiveWorkspace("intune");
      useIntuneStore
        .getState()
        .setResults(
          mock.events as never,
          mock.downloads as never,
          mock.summary as never,
          mock.diagnostics as never,
          mock.sourceFile,
          mock.sourceFiles,
        );
    }, MOCK_INTUNE);

    // Timeline tab nav button appears once the populated dashboard renders.
    await expect(
      page.getByRole("button", { name: /Timeline/ }).first(),
    ).toBeVisible({
      timeout: 15_000,
    });

    await captureScreenshot(page, "intune-diagnostics.png", {
      ready: page.getByText("Company Portal", { exact: true }).first(),
    });
  });

  for (const state of ["healthy", "empty", "analyzing", "warning", "error"] as const) {
    test(`dsregcmd ${state}`, async ({ page }) => {
      await page.goto("/");
      await dismissSplash(page);

      const sample = state === "empty" || state === "analyzing"
        ? null
        : dsregcmdScreenshotData(state);
      await page.evaluate(async ({ state, sample }) => {
        const { useUiStore } = await import("/src/stores/ui-store.ts");
        const { useDsregcmdStore } =
          await import("/src/workspaces/dsregcmd/dsregcmd-store.ts");
        useUiStore.getState().setActiveWorkspace("dsregcmd");
        const store = useDsregcmdStore.getState();
        store.clear();
        if (sample) {
          store.setResults(sample.rawInput, sample.result, sample.context);
        } else if (state === "analyzing") {
          store.beginAnalysis({ kind: "text", label: "Synthetic dsregcmd sample" });
        }
      }, { state, sample });

      const ready = sample
        ? page.getByRole("region", { name: "Verdict", exact: true }).getByRole("img", {
            name: state === "error" ? "Error" : state === "warning" ? "Warning" : "Healthy",
            exact: true,
          })
        : page.getByText(state === "empty" ? "No dsregcmd source loaded" : "Analyzing dsregcmd source", { exact: true });
      await expect(ready).toBeVisible({ timeout: 15_000 });
      // FileSidebar loads independently of the workspace.
      const sidebar = page.getByRole("navigation", { name: "Source and sections", exact: true });
      const sidebarText = sample
        ? sample.context.displayLabel
        : state === "empty" ? "No source loaded" : "Analyzing dsregcmd source...";
      await expect(sidebar.getByText(sidebarText, { exact: true })).toBeVisible({ timeout: 15_000 });
      await captureScreenshot(page, state === "healthy" ? "dsregcmd.png" : `dsregcmd-${state}.png`, { ready });
    });
  }

  for (const viewport of [
    { width: 1200, height: 800 },
    { width: 1440, height: 900 },
  ]) {
    test(`ESP Diagnostics ${viewport.width}x${viewport.height}`, async ({
      page,
    }) => {
      await page.setViewportSize(viewport);
      await page.goto("/");
      await dismissSplash(page);

      const elevated = buildElevatedEspSnapshot();
      const summary = page.getByLabel("ESP session summary");
      const evidenceRow = page
        .getByRole("region", { name: "Live evidence and logs" })
        .getByTestId("live-evidence-row")
        .first();
      await showEspCapture(page, elevated, "collapsed");
      await expect(summary).toContainText("3 / 3 sources");
      await expect(
        page.getByRole("region", {
          name: "Administrator coverage recommendation",
        }),
      ).toHaveCount(0);
      await captureScreenshot(
        page,
        `esp-diagnostics-${viewport.width}x${viewport.height}-collapsed.png`,
        { ready: summary },
      );

      await showEspCapture(page, elevated, "docked");
      await captureScreenshot(
        page,
        `esp-diagnostics-${viewport.width}x${viewport.height}-docked.png`,
        { ready: evidenceRow },
      );

      await showEspCapture(page, elevated, "full");
      await captureScreenshot(
        page,
        `esp-diagnostics-${viewport.width}x${viewport.height}-full-logs.png`,
        { ready: evidenceRow },
      );

      await showEspCapture(page, buildBaseEspSnapshot(), "collapsed", "ready");
      const recommendation = page.getByRole("region", {
        name: "Administrator coverage recommendation",
      });
      await expect(recommendation).toContainText(
        "2 restricted evidence sources are unavailable",
      );
      await expect(recommendation).not.toContainText(
        "MDM diagnostic event logs",
      );
      await captureScreenshot(
        page,
        `esp-diagnostics-${viewport.width}x${viewport.height}-non-elevated.png`,
        { ready: recommendation },
      );

      const devicePreparation = buildDevicePreparationSnapshot();
      expect(devicePreparation.profile?.devicePreparation).not.toBeNull();
      expect(
        devicePreparation.workloads.map((workload) => workload.kind),
      ).toEqual([
        "devicePreparationWorkload",
        "platformScript",
        "scepCertificate",
      ]);
      expect(
        devicePreparation.activity.map((entry) => entry.title),
      ).not.toEqual(
        expect.arrayContaining([
          "VPN installer started",
          "Endpoint Security failed",
        ]),
      );
      expect(
        devicePreparation.rawEvidence.every(
          (record) =>
            record.provenance.sourceArtifactId === "device-preparation-v2",
        ),
      ).toBe(true);
      await showEspCapture(page, devicePreparation, "collapsed");
      await captureScreenshot(
        page,
        `esp-diagnostics-${viewport.width}x${viewport.height}-device-preparation.png`,
        {
          ready: summary.getByText("Autopilot Device Preparation", { exact: true }),
        },
      );
    });
  }

  // Phase 0b (#826, spec section 8.18): every workspace's status bar in the
  // three themes the acceptance names. One composite per theme keeps the
  // review to three files instead of one strip per workspace and theme.
  for (const theme of [
    { id: "light", label: "Light" },
    { id: "dark", label: "Dark" },
    { id: "high-contrast", label: "High contrast" },
  ]) {
    test(`status bar ${theme.id}`, async ({ page }) => {
      await page.goto("/");
      await dismissSplash(page);

      const workspaces = await page.evaluate(async (themeId) => {
        const { useUiStore } = await import("/src/stores/ui-store.ts");
        const { workspaceRegistry } =
          await import("/src/workspaces/registry.ts");
        useUiStore.getState().setThemeId(themeId as never);
        return Array.from(workspaceRegistry.values()).map((ws) => {
          if (ws.platforms !== "all" && ws.platforms.length === 0) {
            throw new Error(`Workspace "${ws.id}" declares no platforms`);
          }
          return {
            id: ws.id,
            label: ws.label,
            hasStatusContent: Boolean(ws.statusBarContent),
            platform:
              ws.platforms === "all" ? "windows" : (ws.platforms[0] as string),
          };
        });
      }, theme.id);

      const strips: StatusBarStrip[] = [];
      for (const ws of workspaces) {
        strips.push({
          label: ws.label,
          png: await captureStatusBar(page, {
            workspaceId: ws.id,
            platform: ws.platform,
            hasStatusContent: ws.hasStatusContent,
          }),
        });
      }

      // States that only exist with data: the Graph API ring and a tone icon.
      strips.push({
        label: "Log, Graph API connected",
        png: await captureStatusBar(page, {
          workspaceId: "log",
          platform: "windows",
          graphApiStatus: "connected",
          expectText: "Graph API: Connected",
        }),
      });
      strips.push({
        label: "Log, filter error",
        png: await captureStatusBar(page, {
          workspaceId: "log",
          platform: "windows",
          filterError: "Invalid clause",
          expectText: "Filter error: Invalid clause",
        }),
      });

      await writeStatusBarComposite(
        page,
        theme.label,
        strips,
        `status-bar-${theme.id}.png`,
      );
    });
  }
});
