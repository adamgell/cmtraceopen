/** Fail at the first missing fixture while preserving values such as zero and false. */
export function requireFixture<T>(value: T | null | undefined): T {
  if (value == null) throw new Error("Expected a fixture value at this point in the test");
  return value;
}
