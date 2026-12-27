// Files that could be read but failed parsing remain in the machine path list.
import type { RunDiagnostic } from "./types.ts";

/**
 * Count successful reads without counting the same parse failure twice.
 * @param scanned - Readable paths in discovery order.
 * @param diagnostics - File failures and run-level diagnostics.
 * @returns Count of paths with no invalidating read or parse error.
 */
export function checkedFiles(scanned: string[], diagnostics: RunDiagnostic[]): number {
  const failed = failedSourcePaths(diagnostics);
  return scanned.filter((path) => !failed.has(path)).length;
}

/**
 * Identify incomplete inputs consistently for the grade and the checked-file count.
 * @param diagnostics - Run diagnostics including read and parser failures.
 * @returns Paths that could not be read or parsed.
 */
export function failedSourcePaths(diagnostics: RunDiagnostic[]): Set<string | undefined> {
  return new Set(diagnostics
    .filter((issue) => issue.invalidatesRun !== false && ["parse-error", "read-error"].includes(issue.diagnosticType))
    .map((issue) => issue.filePath));
}
