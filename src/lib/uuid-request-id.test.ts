import { afterEach, describe, expect, it, vi } from "vitest";
import { createUuidRequestId } from "./uuid-request-id";

const UUID_V4 =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("createUuidRequestId", () => {
  it("uses the platform UUID generator when available", () => {
    const requestId = "11111111-2222-4333-8444-555555555555";
    const randomUUID = vi.fn(() => requestId);
    vi.stubGlobal("crypto", { randomUUID });

    expect(createUuidRequestId()).toBe(requestId);
    expect(randomUUID).toHaveBeenCalledOnce();
  });

  it("returns a native-compatible version 4 UUID", () => {
    expect(createUuidRequestId()).toMatch(UUID_V4);
  });

  it("does not construct a request ID from random bytes when randomUUID is missing", () => {
    const getRandomValues = vi.fn();
    vi.stubGlobal("crypto", { getRandomValues });

    expect(() => createUuidRequestId()).toThrow();
    expect(getRandomValues).not.toHaveBeenCalled();
  });

  it("does not manufacture a request ID without Web Crypto", () => {
    vi.stubGlobal("crypto", undefined);
    const random = vi.spyOn(Math, "random").mockReturnValue(0);

    expect(() => createUuidRequestId()).toThrow();
    expect(random).not.toHaveBeenCalled();
  });
});
