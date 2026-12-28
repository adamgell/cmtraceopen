import { useState } from "react";
import type { EvtxRecord } from "./types";

export const ARCHIVE_NO_MATCH = "This log entry could not be matched to a single table row.";
export const ARCHIVE_OPEN_FAILED = "Could not verify a single visible table row when you tried to open it.";

/** Preserve focus during updates. A pointer press must stay with its original record object. */
export function useArchiveActionKey(target: EvtxRecord | null, updating: boolean): number {
  const [binding, setBinding] = useState({ target, key: 0 });
  if (!updating && binding.target !== target) {
    setBinding({ target, key: binding.key + 1 });
  }
  return binding.key;
}
