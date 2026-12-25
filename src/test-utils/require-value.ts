import { assert } from "vitest";

export function requireValue<T>(value: T): NonNullable<T> {
  assert(value !== null && value !== undefined, "Expected a value to be present");
  return value;
}
