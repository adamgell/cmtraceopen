import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Page, PageScreenshotOptions } from "@playwright/test";
import { test as base } from "../fixtures";
import { assertNoHostPaths } from "../fixtures/host-path-guard";

const outputDirectory = fileURLToPath(new URL("../../screenshots/", import.meta.url));

export const test = base.extend({
  page: async ({ context, page }, use) => {
    await context.route("http://127.0.0.1:1422/**", (route) =>
      route.abort("connectionrefused"),
    );
    await use(page);
  },
});

export { expect } from "../fixtures";

export async function dismissSplash(page: Page): Promise<void> {
  await page.waitForSelector("#splash", { state: "detached", timeout: 15_000 });
}

/** Let virtual-scroll rows, fonts, and mount transitions settle. */
export async function settle(page: Page): Promise<void> {
  await page.waitForTimeout(500);
}

export async function captureScreenshot(
  page: Page,
  name: string,
  options?: Omit<PageScreenshotOptions, "path">,
): Promise<void> {
  await assertNoHostPaths(page, name);
  await page.screenshot({ ...options, path: path.join(outputDirectory, name) });
}
