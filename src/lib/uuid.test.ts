import { afterEach, describe, expect, it, vi } from "vitest";
import { createUuidV4 } from "./uuid";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("createUuidV4", () => {
  it("formats getRandomValues bytes as an RFC 4122 version 4 UUID", () => {
    const getRandomValues = vi.fn((bytes: Uint8Array) => {
      bytes.set(Array.from({ length: 16 }, (_, index) => index));
      return bytes;
    });
    vi.stubGlobal("crypto", { getRandomValues });

    expect(createUuidV4()).toBe("00010203-0405-4607-8809-0a0b0c0d0e0f");
    expect(getRandomValues).toHaveBeenCalledOnce();
  });

  it("requires Web Crypto to issue a UUID", () => {
    vi.stubGlobal("crypto", undefined);

    expect(() => createUuidV4()).toThrow();
  });
});
