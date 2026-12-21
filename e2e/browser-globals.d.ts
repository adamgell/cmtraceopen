interface Window {
  __TAURI_INTERNALS__: {
    invoke: typeof import("@tauri-apps/api/core").invoke;
  };
  // Tests register command-specific handlers. The injected browser shim invokes them.
  __e2e_ipc_overrides__: Record<string, (args: never) => unknown>;
  __e2e_emit__: (event: string, payload: unknown) => void;
}
