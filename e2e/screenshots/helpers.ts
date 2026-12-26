import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Locator, Page, PageScreenshotOptions } from "@playwright/test";
import { expect, test as base } from "../fixtures";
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

export { expect };

export async function dismissSplash(page: Page): Promise<void> {
  await page.waitForSelector("#splash", { state: "detached", timeout: 15_000 });
}

export async function captureElementScreenshot(page: Page, name: string, element: Locator): Promise<void> {
  await expect(element).toBeVisible();
  await assertNoHostPaths(page, name);
  await element.screenshot({ animations: "disabled", path: path.join(outputDirectory, name) });
}

export async function captureScreenshot(
  page: Page,
  name: string,
  { ready, ...options }: Omit<PageScreenshotOptions, "path" | "animations"> & {
    ready: Locator;
  },
): Promise<void> {
  await expect(ready).toBeVisible();
  await assertNoHostPaths(page, name);
  await page.screenshot({
    ...options,
    animations: "disabled",
    path: path.join(outputDirectory, name),
  });
}
