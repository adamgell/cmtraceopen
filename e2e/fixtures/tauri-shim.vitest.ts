import { runInNewContext } from "node:vm";
import { expect, it, vi } from "vitest";
import { TAURI_SHIM_SCRIPT } from "./tauri-shim";

it("preserves responses registered before the shim starts", async () => {
  const reply = { records: [] };
  const fixtureWindow = {
    __e2e_ipc_overrides__: { evtx_parse_manifest: () => reply },
    __TAURI_INTERNALS__: undefined as { invoke: (command: string) => Promise<unknown> } | undefined,
  };

  runInNewContext(TAURI_SHIM_SCRIPT, {
    window: fixtureWindow,
    fetch: vi.fn().mockResolvedValue({ ok: false }),
    AbortSignal,
  });

  await expect(fixtureWindow.__TAURI_INTERNALS__?.invoke("evtx_parse_manifest")).resolves.toBe(reply);
});
