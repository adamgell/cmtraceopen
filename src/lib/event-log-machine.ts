// Match native remote_host_key. Keep the requested spelling for display and IPC.
export function remoteHostKey(machine: string): string {
  return /[\p{Alphabetic}\p{Number}_-]\.$/u.test(machine) ? machine.slice(0, -1) : machine;
}
