import type { Marker } from "../../types/markers";
import { useMarkerStore } from "../../stores/marker-store";
import {
  EVTX_STRING_QUERY_SEPARATOR,
  type EvtxQuickFilter,
} from "./evtx-filter";
import type { EvtxRecord } from "./types";
import { eventContent } from "./evtx-record-identity";

export const DEFAULT_EVTX_QUICK_FILTER: EvtxQuickFilter = {
  mode: "oneString",
  query: "",
  scope: "allColumns",
  action: "show",
  caseSensitive: false,
  highlight: true,
};

/**
 * Marker files are still persisted by the existing line-marker store. This prefix keeps EVTX
 * markers out of a text-log file's namespace while retaining the established load/save seam.
 */
export function evtxMarkerFileKey(sourceLabel: string): string {
  return `event-log:${sourceLabel}`;
}

/**
 * Resolve the producer-backed identity used for marker persistence. `id` is deliberately absent:
 * the store reassigns it while merging streamed channels and sorting/refetching rows.
 *
 * EventRecordID is transported as text when it exceeds JavaScript's safe integer range. A missing,
 * zero, or malformed EventRecordID has no stable producer discriminator, so it is not addressable
 * by the marker store.
 */
function evtxMarkerRecordIdentity(record: EvtxRecord): string | null {
  const textId = record.eventRecordIdText?.trim() ?? "";
  if (textId !== "") {
    const canonicalTextId = textId.replace(/^0+(?=\d)/, "");
    if (!/^\d+$/.test(canonicalTextId) || /^0+$/.test(canonicalTextId)) {
      return null;
    }
    const textNumber = Number(canonicalTextId);
    return Number.isSafeInteger(textNumber) &&
      String(textNumber) === canonicalTextId
      ? `record-number:${textNumber}`
      : `record-text:${canonicalTextId}`;
  }
  return Number.isSafeInteger(record.eventRecordId) && record.eventRecordId > 0
    ? `record-number:${record.eventRecordId}`
    : null;
}

export function isEvtxMarkerAddressable(record: EvtxRecord): boolean {
  return evtxMarkerRecordIdentity(record) !== null;
}

const markerKeys = new WeakMap<EvtxRecord, string>();

/** Cache the bounded projection for each immutable record, never its full event payload. */
export function evtxMarkerKey(record: EvtxRecord): string {
  const cached = markerKeys.get(record);
  if (cached !== undefined) return cached;

  const producer = evtxMarkerRecordIdentity(record) ?? "unaddressable";
  const content = eventContent(record);
  const first = hashEvtxMarkerKey(content, hashEvtxMarkerKey(producer));
  const second = hashEvtxMarkerKey(content, hashEvtxMarkerKey(producer, 2166136261 ^ 0x9e3779b9));
  const key = first.toString(16).padStart(8, "0") + second.toString(16).padStart(8, "0");
  markerKeys.set(record, key);
  return key;
}

function hashEvtxMarkerKey(key: string, seed = 2166136261): number {
  let hash = seed;
  for (let index = 0; index < key.length; index += 1) {
    hash ^= key.charCodeAt(index);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

/** A deterministic non-positional ID for the existing numeric marker persistence format. */
export function evtxMarkerLineId(record: EvtxRecord): number {
  return hashEvtxMarkerKey(evtxMarkerKey(record));
}

interface EvtxMarkerMatch {
  lineId: number;
  marker: Marker;
}
const markerIdentityIndexes = new WeakMap<
  object,
  Map<string, Map<string, EvtxMarkerMatch>>
>();

function getMarkerIdentityIndex(
  markersByFile: ReadonlyMap<string, ReadonlyMap<number, Marker>>,
): Map<string, Map<string, EvtxMarkerMatch>> {
  const cacheKey = markersByFile as object;
  const cached = markerIdentityIndexes.get(cacheKey);
  if (cached) return cached;

  const index = new Map<string, Map<string, EvtxMarkerMatch>>();
  for (const [fileKey, fileMap] of markersByFile) {
    const fileIndex = new Map<string, EvtxMarkerMatch>();
    for (const [lineId, marker] of fileMap) {
      if (marker.identity !== undefined) {
        fileIndex.set(marker.identity, { lineId, marker });
      }
    }
    if (fileIndex.size > 0) index.set(fileKey, fileIndex);
  }
  markerIdentityIndexes.set(cacheKey, index);
  return index;
}

function findEvtxMarker(
  record: EvtxRecord,
  markersByFile: ReadonlyMap<string, ReadonlyMap<number, Marker>>,
): EvtxMarkerMatch | null {
  if (!isEvtxMarkerAddressable(record)) return null;
  const identity = evtxMarkerKey(record);
  return (
    getMarkerIdentityIndex(markersByFile)
      .get(evtxMarkerFileKey(record.sourceLabel))
      ?.get(identity) ?? null
  );
}

function evtxMarkerStorageLineId(
  record: EvtxRecord,
  markersByFile: ReadonlyMap<string, ReadonlyMap<number, Marker>>,
): number {
  const fileMap = markersByFile.get(evtxMarkerFileKey(record.sourceLabel));
  const identity = evtxMarkerKey(record);
  let lineId = evtxMarkerLineId(record);
  while (true) {
    const existing = fileMap?.get(lineId);
    if (!existing || existing.identity === identity) {
      return lineId;
    }
    lineId = (lineId + 1) >>> 0;
  }
}

export function getEvtxMarker(
  record: EvtxRecord,
  markersByFile: ReadonlyMap<string, ReadonlyMap<number, Marker>>,
): Marker | null {
  return findEvtxMarker(record, markersByFile)?.marker ?? null;
}
export function isEvtxBookmark(marker: Marker | null | undefined): boolean {
  return marker?.category === "bookmark";
}

export function loadEvtxMarkers(sourceLabels: readonly string[]): void {
  for (const sourceLabel of sourceLabels) {
    void useMarkerStore.getState().loadMarkers(evtxMarkerFileKey(sourceLabel));
  }
}

function persistEvtxMarkers(sourceLabel: string): void {
  void useMarkerStore.getState().saveMarkers(evtxMarkerFileKey(sourceLabel));
}
interface EvtxMarkerMutation {
  fileKey: string;
  lineId: number;
  existing: Marker | undefined;
  mutationIdentity: string;
}

function resolveEvtxMarkerMutation(
  record: EvtxRecord,
  markersByFile: ReadonlyMap<string, ReadonlyMap<number, Marker>>,
): EvtxMarkerMutation | null {
  if (!isEvtxMarkerAddressable(record)) return null;
  const existingMatch = findEvtxMarker(record, markersByFile);
  const fileKey = evtxMarkerFileKey(record.sourceLabel);
  const lineId =
    existingMatch?.lineId ?? evtxMarkerStorageLineId(record, markersByFile);
  const existing = existingMatch?.marker;
  const mutationIdentity = evtxMarkerKey(record);
  return { fileKey, lineId, existing, mutationIdentity };
}

export function toggleEvtxTag(record: EvtxRecord): void {
  const store = useMarkerStore.getState();
  const mutation = resolveEvtxMarkerMutation(record, store.markersByFile);
  if (!mutation) return;
  const { fileKey, lineId, existing, mutationIdentity } = mutation;
  const tagCategory =
    store.activeCategory === "bookmark"
      ? (store.categories.find((category) => category.id !== "bookmark")?.id ??
        "bug")
      : store.activeCategory;
  if (store.activeCategory === "bookmark") store.setActiveCategory(tagCategory);
  if (existing?.category === "bookmark") {
    store.setMarkerCategory(fileKey, lineId, tagCategory, mutationIdentity);
  } else {
    store.toggleMarker(fileKey, lineId, mutationIdentity);
  }
  persistEvtxMarkers(record.sourceLabel);
}

export function toggleEvtxBookmark(record: EvtxRecord): void {
  const store = useMarkerStore.getState();
  const mutation = resolveEvtxMarkerMutation(record, store.markersByFile);
  if (!mutation) return;
  const { fileKey, lineId, existing, mutationIdentity } = mutation;

  if (!store.categories.some((category) => category.id === "bookmark")) {
    store.addCategory({ id: "bookmark", label: "Bookmark", color: "#8b5cf6" });
  }
  if (existing?.category === "bookmark") {
    store.removeMarker(fileKey, lineId, mutationIdentity);
  } else if (existing) {
    store.setMarkerCategory(fileKey, lineId, "bookmark", mutationIdentity);
  } else {
    store.setActiveCategory("bookmark");
    store.toggleMarker(fileKey, lineId, mutationIdentity);
  }
  persistEvtxMarkers(record.sourceLabel);
}

/** Select the terms rendered as <mark> nodes; row visibility still comes from the centralized matcher. */
export function evtxQuickFilterTerms(
  quickFilter: EvtxQuickFilter,
): string[] {
  const query = quickFilter.query.trim();
  if (!query || quickFilter.mode === "eventIds") {
    return query ? query.split(/[\s,;]+/).filter(Boolean) : [];
  }
  if (
    quickFilter.mode === "multipleStrings" ||
    quickFilter.mode === "allStrings"
  ) {
    return query
      .split(EVTX_STRING_QUERY_SEPARATOR)
      .map((part) => part.trim())
      .filter(Boolean);
  }
  if (quickFilter.mode === "multipleWords" || quickFilter.mode === "allWords") {
    return query
      .split(/\s+/)
      .map((part) => part.trim())
      .filter(Boolean);
  }
  return [query];
}
