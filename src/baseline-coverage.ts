// Compare only the reviews whose occurrence count falls in a proposed replacement.
import { existsSync, realpathSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { BaselineFileError, readBaselineDocument, sameInode, type BaselineEntry } from "./baseline-file.ts";
import { loadConfig, ruleEnabled } from "./config.ts";
import type { SourceDiscoveryResult } from "./discovery.ts";
import type { AnalysisOptions, AnalysisReport, Config, Finding, RunDiagnostic } from "./types.ts";

/** Scan evidence and the read-only comparison used when a config override or CLI profile may hide reviewed occurrences. */
export interface BaselineCoverage {
  projectRoot: string;
  config: Config;
  discovery: SourceDiscoveryResult;
  diagnostics: RunDiagnostic[];
  unreadablePaths: Set<string>;
  analyse: (options: AnalysisOptions) => AnalysisReport;
}

/**
 * Stop an incomplete replacement before it reaches the writer.
 * @param path - resolved destination
 * @param options - requested paths and temporary overrides
 * @param rows - the occurrences the normal or migration writer would persist
 * @param coverage - discovery and settings of this run
 * @returns Nothing. Checks the previous baseline without changing it.
 * @throws {BaselineFileError} If the run would discard unchecked reviews.
 */
export function checkReplacement(path: string, options: AnalysisOptions, rows: BaselineEntry[], coverage: BaselineCoverage): void {
  if (!existsSync(path)) return;
  const previous = readBaselineDocument(path);
  const current = new Map(rows.map((row) => [row.identity, row.count]));
  const lost = previous.occurrences.filter((row) => row.count > (current.get(row.identity) ?? 0));
  if (lost.length === 0) return;

  const { projectRoot, discovery, diagnostics, unreadablePaths } = coverage;
  const scanned = new Set(discovery.files.map((file) => file.displayPath));
  for (const file of unreadablePaths) scanned.delete(file);
  for (const diagnostic of diagnostics) {
    if (diagnostic.diagnosticType === "bounded-deep-scan" && diagnostic.filePath) scanned.delete(diagnostic.filePath);
  }
  const { execution: _filters, profile: _profile, ...configured } = options;
  const overridden = options.config !== undefined || options.shouldSkipConfig;
  const normal = overridden || options.profile !== undefined ? projectCounts(options, coverage.analyse) : undefined;
  const settings = { ...coverage, path, scanned, configured: loadConfig(projectRoot, configured), overridden };
  let unchecked = 0;
  for (const row of lost) {
    const retainedCount = current.get(row.identity) ?? 0;
    const loss = row.count - retainedCount;
    // A skipped file or rule protects the full decrease. Otherwise protect only occurrences the project still reports above the retained count.
    unchecked += unverified(row, settings) ? loss : Math.min(loss, Math.max(0, (normal?.get(row.identity) ?? 0) - retainedCount));
  }
  if (unchecked > 0) {
    throw new BaselineFileError(`Refusing to drop ${unchecked} unchecked reviews from ${path}. Rerun the full scan or use --force.`);
  }
}

/**
 * Decide whether the run actually checked a disappearing review.
 * @param row - saved rule and file
 * @param run - project settings before and after filters, plus paths checked in full
 * @returns true for unresolved coverage, including a parent review outside a nested project
 */
function unverified(row: BaselineEntry, run: BaselineCoverage & { path: string; configured: Config; overridden: boolean; scanned: Set<string> }): boolean {
  const { path, ruleId } = row;
  if (!path || !ruleId) return true;
  const projectRule = ruleId === "docs.missing-readme";
  if (!projectRule && ancestorCopy(run.projectRoot, run.path, path)) return true;
  if (!projectRule && !existsSync(join(run.projectRoot, path))) return false;
  const active = ruleEnabled(run.config, ruleId);
  if (!run.overridden) {
    if (!active && !ruleEnabled(run.configured, ruleId)) return false;
    if (run.discovery.ignoredPaths.some((dir) => path === dir || path.startsWith(dir.replace(/\/$/, "") + "/"))) return false;
  }
  return !active || (!projectRule && !run.scanned.has(path));
}

/**
 * Look for a parent review when a nested project writes an external file.
 * @param root - scanned project root
 * @param destination - existing baseline
 * @param path - saved project-relative source
 * @returns true if an enclosing project through the checkout root contains a different file at the saved path
 */
function ancestorCopy(root: string, destination: string, path: string): boolean {
  if (!relative(root, realpathSync(destination)).startsWith(`..${sep}`)) return false;
  let dir = root;
  while (dirname(dir) !== dir && !existsSync(join(dir, ".git"))) {
    dir = dirname(dir);
    const candidate = join(dir, path);
    if (existsSync(candidate) && !sameInode(candidate, join(root, path))) return true;
  }
  return false;
}

/**
 * Compare a settings override to a scan with the project's normal thresholds.
 * @param options - original target paths
 * @param analyse - scan function called with no writes or baseline application
 * @returns counts from the ordinary scan
 * @throws {BaselineFileError} If the ordinary scan failed.
 */
function projectCounts(options: AnalysisOptions, analyse: BaselineCoverage["analyse"]): Map<string, number> {
  const report = analyse({
    paths: options.paths, shouldSkipConfig: false, shouldSkipBaseline: true, shouldIncludeIgnored: options.shouldIncludeIgnored,
    format: options.format, failOn: options.failOn, changedScope: options.changedScope,
  });
  if (report.diagnostics.some((d) => d.invalidatesRun !== false)) {
    throw new BaselineFileError("Cannot compare baseline reviews with the project settings.");
  }
  return counts(report.findings);
}

/**
 * Count reviewed occurrences without renumbering declarations.
 * @param findings - named findings after suppressions
 * @returns the occurrence count of each eligible identity
 */
function counts(findings: Finding[]): Map<string, number> {
  const result = new Map<string, number>();
  for (const { baselineIdentity: id } of findings) {
    if (id) result.set(id, (result.get(id) ?? 0) + 1);
  }
  return result;
}
