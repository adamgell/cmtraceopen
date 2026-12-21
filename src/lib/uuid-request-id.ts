/** Create a version 4 UUID accepted by the native ESP request boundary. */
export function createUuidRequestId(): string {
  return crypto.randomUUID();
}
