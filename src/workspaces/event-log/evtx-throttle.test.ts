/**
 * `useThrottledValue` publishes a changing value at most once per interval. The Correlation view
 * announces through it (at most once every 5 s, spec 10) and the Insights rail throttles its card
 * data with it (`DERIVATION_THROTTLE_MS`, spec 11).
 */
import { act, cleanup, renderHook } from "@testing-library/react";
import { startTransition, useLayoutEffect, useState } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { recordFor } from "./evtx-correlation-test-fixtures";
import { DERIVATION_THROTTLE_MS, useThrottledRecords, useThrottledValue } from "./evtx-throttle";
import type { EvtxRecord } from "./types";

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

it("never commits the previous source's published or pending records under a new revision", () => {
  const initial = [recordFor(1)];
  const replacement = [{ ...recordFor(1), sourceLabel: "Archive.evtx" }];
  const commits: (readonly EvtxRecord[])[] = [];
  const { result, rerender } = renderHook(
    ({ records, revision }) => {
      const visible = useThrottledRecords(records, DERIVATION_THROTTLE_MS, revision);
      useLayoutEffect(() => {
        if (revision === 2) commits.push(visible);
      });
      return visible;
    },
    { initialProps: { records: initial, revision: 1 } },
  );

  rerender({ records: [...initial, recordFor(2)], revision: 1 });
  expect(result.current).toEqual(initial);
  rerender({ records: replacement, revision: 2 });
  act(() => { vi.advanceTimersByTime(DERIVATION_THROTTLE_MS); });

  expect(commits.length).toBeGreaterThan(0);
  for (const snapshot of commits) expect(snapshot).toEqual(replacement);
});

describe("DERIVATION_THROTTLE_MS", () => {
  it("is the 75 ms of spec 11 that the rail's cards and the histogram share", () => {
    expect(DERIVATION_THROTTLE_MS).toBe(75);
  });
});

describe("useThrottledValue", () => {
  it("publishes the first value at once", () => {
    const { result } = renderHook(() => useThrottledValue("first", 5_000));
    expect(result.current).toBe("first");
  });

  it("holds a change until the interval ends, then publishes the latest value", () => {
    const { result, rerender } = renderHook(({ value }) => useThrottledValue(value, 5_000), {
      initialProps: { value: "a" },
    });
    rerender({ value: "b" });
    rerender({ value: "c" });
    expect(result.current).toBe("a");
    act(() => {
      vi.advanceTimersByTime(4_999);
    });
    expect(result.current).toBe("a");
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(result.current).toBe("c");
  });

  it("does not restart the interval on every change, so a value that never goes quiet is still published", () => {
    const { result, rerender } = renderHook(({ value }) => useThrottledValue(value, 5_000), {
      initialProps: { value: 0 },
    });
    for (let i = 1; i <= 4; i += 1) {
      rerender({ value: i });
      act(() => {
        vi.advanceTimersByTime(1_000);
      });
    }
    expect(result.current).toBe(0);
    act(() => {
      vi.advanceTimersByTime(1_000);
    });
    expect(result.current).toBe(4);
  });

  it("publishes only committed values when a later render suspends", async () => {
    const suspended = new Promise<never>(() => {});
    const attempted = vi.fn();
    const { result, unmount } = renderHook(() => {
      const [value, setValue] = useState("first");
      const published = useThrottledValue(value, 5_000);
      if (value === "abandoned") {
        attempted();
        throw suspended;
      }
      return { value, setValue, published };
    });
    act(() => { result.current.setValue("committed"); });
    await act(async () => {
      startTransition(() => result.current.setValue("abandoned"));
    });
    expect(attempted).toHaveBeenCalled();
    expect(result.current.value).toBe("committed");
    expect(result.current.published).toBe("first");
    act(() => { vi.advanceTimersByTime(5_000); });
    expect(result.current.published).toBe("committed");
    unmount();
  });

  it("publishes nothing after it unmounts", () => {
    const { result, rerender, unmount } = renderHook(({ value }) => useThrottledValue(value, 5_000), {
      initialProps: { value: "a" },
    });
    rerender({ value: "b" });
    unmount();
    act(() => {
      vi.advanceTimersByTime(10_000);
    });
    expect(result.current).toBe("a");
  });
});
