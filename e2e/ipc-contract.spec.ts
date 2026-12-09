import { test, expect } from "./fixtures";

test("browser IPC rejects native-only and unknown commands", async ({
  page,
}) => {
  await page.goto("/");
  await page.waitForSelector("#splash", { state: "detached", timeout: 10_000 });

  const knownErrors = await page.evaluate(async () => {
    const { registerLogFileHandler, openWindowsDefaultApps } =
      await import("/src/lib/commands.ts");
    const capture = async (operation: () => Promise<void>) => {
      try {
        await operation();
        return null;
      } catch (error) {
        return error instanceof Error ? error.message : String(error);
      }
    };
    return Promise.all([
      capture(registerLogFileHandler),
      capture(openWindowsDefaultApps),
    ]);
  });
  expect(knownErrors).toEqual([
    "Command 'register_log_file_handler' failed.",
    "Command 'open_windows_default_apps' failed.",
  ]);

  const unknownError = await page.evaluate(async () => {
    try {
      await window.__TAURI_INTERNALS__.invoke("definitely_not_a_command");
      return null;
    } catch (error) {
      return error instanceof Error ? error.message : String(error);
    }
  });
  expect(unknownError).toContain("definitely_not_a_command");
});

test("app registration credentials stay out of the browser IPC bridge", async ({ page }) => {
  const forwarded: string[] = [];
  await page.route("http://127.0.0.1:1422/**", async (route) => {
    const headers = {
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, POST",
      "access-control-allow-headers": "content-type",
    };
    if (route.request().method() === "GET") {
      await route.fulfill({ status: 200, headers });
      return;
    }
    if (route.request().method() === "OPTIONS") {
      await route.fulfill({ status: 204, headers });
      return;
    }
    if (route.request().method() === "POST") {
      forwarded.push(route.request().postDataJSON().cmd);
    }
    await route.abort();
  });
  const bridgeConnected = page.waitForEvent("console", {
    predicate: (message) => message.text().includes("IPC bridge connected at"),
  });
  await page.goto("/");
  await bridgeConnected;

  const error = await page.evaluate(async () => {
    const { graphAuthenticateAppRegistration } = await import("/src/lib/commands.ts");
    try {
      await graphAuthenticateAppRegistration("synthetic-attempt", {
        tenantId: "11111111-1111-4111-8111-111111111111",
        clientId: "22222222-2222-4222-8222-222222222222",
        clientSecret: "synthetic-secret",
      });
      return null;
    } catch (failure) {
      return failure instanceof Error ? failure.message : String(failure);
    }
  });

  expect(error).toBe("Command 'graph_authenticate_app_registration' failed.");
  expect(forwarded).not.toContain("graph_authenticate_app_registration");
});
