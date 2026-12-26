// Files that could be read but failed parsing remain in the machine path list.
import type { RunDiagnostic } from "./types.ts";

/**
 * Count successful reads without counting the same parse failure twice.
 * @param scanned - Readable paths in discovery order.
 * @param diagnostics - File failures and run-level diagnostics.
 * @returns Count of paths with no invalidating read or parse error.
 */
export function checkedFiles(scanned: string[], diagnostics: RunDiagnostic[]): number {
  const failed = new Set(diagnostics
    .filter((issue) => issue.invalidatesRun !== false && ["parse-error", "read-error"].includes(issue.diagnosticType))
    .map((issue) => issue.filePath));
  return scanned.filter((path) => !failed.has(path)).length;
}

/**
 * Preserve the existing denominator for mixed scans. A wholly failed scan has no grade.
 * @param scanned - Readable paths, including text assets.
 * @param evaluated - Script paths that reached analysis.
 * @param diagnostics - Run diagnostics including parser failures.
 * @returns Number of scripts for the score, or zero when none could be parsed.
 */
export function evaluatedScriptCount(scanned: string[], evaluated: Set<string>, diagnostics: RunDiagnostic[]): number {
  const scripts = scanned.filter((path) => evaluated.has(path));
  return checkedFiles(scripts, diagnostics) ? scripts.length : 0;
}
