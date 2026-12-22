import type { DsregcmdAnalysisResult, DsregcmdSeverity } from "./types";

/**
 * The parser's `enrollment-missing-on-joined` warning: the registry negative
 * (`mdmEnrolled === false`) on an Entra-joined device. The verdict summary
 * (`getMdmState`) and the MDM Signals card share this warning.
 */
export function hasEnrollmentMissingOnJoined(
  result: DsregcmdAnalysisResult,
): boolean {
  return result.diagnostics.some(
    (item) => item.id === "enrollment-missing-on-joined",
  );
}

const SEVERITY_RANK: Record<DsregcmdSeverity, number> = {
  Error: 0,
  Warning: 1,
  Info: 2,
};

/** Rank before limiting, preserving engine order within ties and the original input. */
export function selectTopFindings<T extends { severity: DsregcmdSeverity }>(
  diagnostics: readonly T[],
  limit: number,
): T[] {
  return diagnostics
    .map((diagnostic, index) => ({ diagnostic, index }))
    .sort((left, right) => {
      const bySeverity =
        SEVERITY_RANK[left.diagnostic.severity] -
        SEVERITY_RANK[right.diagnostic.severity];
      return bySeverity !== 0 ? bySeverity : left.index - right.index;
    })
    .slice(0, limit)
    .map((entry) => entry.diagnostic);
}
