// File overview: Builds the analysis report used by the CLI, dashboard, and coding-agent hook.
//
// A command such as `gruff-ts analyse src --diff staged` still reads project context before selecting findings from staged changes.
// This module also applies reviewed findings from a baseline and records history after a valid full scan.
import { Buffer, isUtf8 } from "node:buffer";
import { readFileSync, statSync } from "node:fs";
import { cwd } from "node:process";
import { dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { recordHistory, sortedUniqueFindings } from "./baseline.ts";
import { classFieldSpans, declarationPositionFromSpans, findingIdentities, type DeclarationSpan } from "./baseline-identity.ts";
import { scanFilesWithWorkers, type FileScanMessage } from "./file-scan-workers.ts";
import { applyBaselineOptions, type BaselineApplication } from "./baseline-options.ts";
import { CHANGED_REGION_DIAGNOSTIC_TYPE, ChangedRegionError, changedRegionScope, filterChangedFindings, filterScopedDiagnostics, refuseLinksLeavingProject, type ChangedRegionScope } from "./changed-regions.ts";
import { defaultConfigPath, loadConfig, optionBoolean, ruleEnabled, ruleSeverity, threshold } from "./config.ts";
import { applyInlineSuppressions, isInlineSuppressionRelevantRule, unknownGruffSuppressions } from "./inline-suppressions.ts";
import { applyBuiltInTestPathSkip, partitionSensitiveExclusions } from "./sensitive-exclusions.ts";
import { VERSION } from "./constants.ts";
import { absolutize, classifyPathIgnore, discoverSources, displayPath, isScriptFile, sourceFileLookup, type SourceFile } from "./discovery.ts";
import { makeFinding } from "./findings.ts";
import { applyConfiguredSeverity, parameterNames } from "./findings-helpers.ts";
import { commentRecords, type CommentRecord } from "./comment-scanner.ts";
import { catalogueConfidence } from "./rules.ts";
import { analyseArchitectureRules, analyseCircularImportRule, analyseLargeModuleConcentration, buildProjectIndex, CIRCULAR_IMPORT_RULE_ID, importEdgesForSource, isProductionScript, isProductionSourcePath, isTestPath, LARGE_MODULE_CONCENTRATION_RULE_ID, projectSource, shouldRetainProjectSource, type ProjectSource } from "./project-rules.ts";
import { analyseBlockMeasures, analyseBlockRules, type BlockRuleContext, blockRuleContext, type FunctionBlock, functionBlocks, measuredOnlyFunctionBlocks } from "./blocks.ts";
import { bandedFields, LOWER_BAND_FILE, SPLIT_FILE } from "./limit-band.ts";
import { analyseClassRules } from "./class-rules.ts";
import { analyseDeadCode, analyseUnreachable, analyseUnusedImports } from "./dead-code-rules.ts";
import { analyseCommentQualityRules } from "./comment-rules.ts";
import { analyseDocRules, analyseFileOverviewDoc, analyseInterfaceDocs } from "./doc-rules.ts";
import { analysePromiseExecutors } from "./async-promise-executor.ts";
import { analyseLineRules } from "./line-rules.ts";
import { analyseSecurityFlow } from "./security-flow-rules.ts";
import { analyseJwtVerifyBypass } from "./security-jwt-rule.ts";
import { analysePlaintextTransport } from "./security-plaintext-rule.ts";
import { analyseTimingSafeComparison } from "./security-timing-rule.ts";
import { pushIdentifierQualityAt, pushShortVariableAt } from "./naming-pushers.ts";
import { analyseTestBlock, analyseVitestRegistrations } from "./test-block-rules.ts";
import { analyseDuplicateTestGroups } from "./duplicate-test-group-rules.ts";
import { analyseGithubActionsRules } from "./github-actions-rules.ts";
import { analyseProjectConfigRules } from "./project-config-rules.ts";
import { BUILT_IN_PROFILES } from "./profiles.ts";
import { ruleDescriptors } from "./rules.ts";
import { failedSourcePaths } from "./scan-coverage.ts";
import { scoreReport, summarize } from "./scoring.ts";
import { isExecutionRequested } from "./selectors.ts";
import { analyseSensitiveData } from "./sensitive-data-rules.ts";
import { maskDecorators, parseScript, type ParsedScript } from "./parsed-script.ts";
import { maskNonCode } from "./source-text.ts";
import type { AnalysisOptions, AnalysisReport, Config, Finding, HookAnalysisReports, OutputFormat, Pillar, RunDiagnostic, ScanSurfaceNote, SkippedPath, SuppressedFinding, SuppressionSummary } from "./types.ts";

/**
 * Build a report for an `analyse`, `summary`, or `report` request.
 * Invariant: an invalid scan or any changed-region scan is excluded from the user's full-scan score history.
 *
 * @param requestedOptions - paths, rules, and scan scope. An empty path list scans the launch directory. Omit history to skip writing it.
 * @returns A report ready for the caller's formatter. An unreadable changed scope returns a diagnostic and an empty findings list.
 * @throws ConfigLoadError for invalid configuration. Unexpected scope errors propagate to the caller.
 */
export function analyse(requestedOptions: AnalysisOptions): AnalysisReport {
  const options = targetsFromLaunchDirectory(requestedOptions);
  const projectRoot = projectRootFromTargets(options.paths);
  if (options.generateBaseline && [options.diff, options.diffPatch, options.since, options.changedRanges].some((value) => value !== undefined)) {
    return failedRunReport(projectRoot, options.format, CHANGED_REGION_DIAGNOSTIC_TYPE, "--generate-baseline cannot be used with a changed-line run. Run a full scan to save reviews.");
  }
  const config = loadConfig(projectRoot, options);
  let changedScope: ChangedRegionScope | undefined;
  let preparation: AnalysisPreparation;
  try {
    changedScope = changedRegionScope(options, projectRoot, config.ignoredPaths);
    preparation = prepareAnalysis(options, projectRoot, config, changedScope);
    refuseLinksLeavingProject(preparation.discovery.files, options, projectRoot, changedScope);
  } catch (error) {
    // A typo in `--changed-ranges` or a missing Git ref can be reported as an invalid scan before writing a baseline.
    if (!(error instanceof ChangedRegionError)) throw error;
    return failedRunReport(projectRoot, options.format, CHANGED_REGION_DIAGNOSTIC_TYPE, error.message);
  }
  const scoped = narrowPreparationForDiff(preparation, changedScope);
  const run = completeAnalysis(scoped.preparation, options, "diagnose", changedScope, true, scoped.narrowed);
  const changedResult = filterChangedFindings(run.baselineResult.findings, changedScope, run.scanned.sources);

  const diagnostics = filterScopedDiagnostics(run.diagnostics, changedScope);
  const suppressedFindings = filterChangedSuppressedFindings(run.suppressedFindings, changedScope, run.scanned.sources);
  const baseline = run.baselineResult.baseline;
  // When a baseline was applied, `--fail-on-new` counts only unreviewed findings that remain in the requested scope.
  const scopedBaseline = {
    ...run.baselineResult,
    findings: changedResult.findings,
    ...(changedScope !== undefined && baseline && !baseline.generated
      ? { baseline: { ...baseline, newFindings: changedResult.findings.length } }
      : {}),
  };
  const report = reportFromRun({ ...run, discovery: scoped.preparation.discovery, diagnostics, suppressedFindings }, options, scopedBaseline, changedResult.suppressedCount);
  // An invalid baseline, a changed-region scan, or a partial-catalogue scan cannot add a point to the user's full-scan trend history.
  if (
    options.historyFile
    && changedScope === undefined
    && !(options.execution && isExecutionRequested(options.execution))
    && !diagnostics.some((diagnostic) => diagnostic.invalidatesRun !== false)
  ) {
    recordHistory(run.projectRoot, options.historyFile, report.score, report.findings.length, diagnostics);
  }
  return report;
}

/**
 * Filters inline-suppressed SARIF records to the active changed-region scope while keeping whole-scan suppression audit rows untouched.
 * Invariant: preserves the input order and returns the original list unchanged when unscoped or empty.
 *
 * @param suppressedFindings - full-scan inline/duplicate suppressed findings retained for SARIF output
 * @param scope - active changed-region scope, or undefined for a full scan
 * @param sources - retained source/AST snapshots used to evaluate symbol-level changed-region membership
 * @returns Suppressed findings inside `scope`, or the original list unchanged when unscoped or empty.
 */
function filterChangedSuppressedFindings(
  suppressedFindings: SuppressedFinding[],
  scope: ChangedRegionScope | undefined,
  sources: Map<string, { file: SourceFile; source: string; parsed?: ParsedScript }>,
): SuppressedFinding[] {
  if (scope === undefined || suppressedFindings.length === 0) {
    return suppressedFindings;
  }
  const kept = new Set(filterChangedFindings(suppressedFindings.map((entry) => entry.finding), scope, sources).findings);
  return suppressedFindings.filter((entry) => kept.has(entry.finding));
}

/**
 * Build the hook's comparison and display reports from the same scan. A diff with no matching files skips the primary file reads.
 * Project rules may read unchanged files for context, but the scoped report must count only readable files in its selection.
 *
 * @param currentOptions - paths, rules and baseline settings before applying the change selector
 * @param scopedOptions - change-scoped options providing the diff or range selector and formatting choices
 * @param hasChangedRegion - true when scopedOptions selects a changed region; false skips scope resolution
 * @param hasPriorBase - whether the hook can compare whole-file findings against Git or an explicit review file
 * @returns The comparison and scoped reports. Without a change selector, both fields refer to the same report.
 */
export function analyseHookReports(currentOptions: AnalysisOptions, scopedOptions: AnalysisOptions, hasChangedRegion: boolean, hasPriorBase = false): HookAnalysisReports {
  currentOptions = targetsFromLaunchDirectory(currentOptions);
  scopedOptions = targetsFromLaunchDirectory(scopedOptions);
  // Resolve paths and ignore rules once so both reports start with the same set of eligible files.
  const projectRoot = projectRootFromTargets(currentOptions.paths);
  const config = loadConfig(projectRoot, currentOptions);
  const changedScope = hasChangedRegion ? changedRegionScope(scopedOptions, projectRoot, config.ignoredPaths) : undefined;
  const preparation = prepareAnalysis(currentOptions, projectRoot, config, changedScope);
  refuseLinksLeavingProject(preparation.discovery.files, scopedOptions, projectRoot, changedScope);
  const diffScoped = narrowPreparationForDiff(preparation, changedScope);
  // A named analysis baseline needs occurrence counts outside the edit unless the diff matched no files.
  const useDiffScopedScan = diffScoped.narrowed && (!currentOptions.baseline || !diffScoped.preparation.discovery.files.length);
  const scanPreparation = useDiffScopedScan ? diffScoped.preparation : preparation;
  // A peer can shrink or disappear, making an untouched module dominant. Only that rule needs the other candidates.
  const removedPaths = hasPriorBase ? removedProductionPaths(diffScoped.preparation, currentOptions, changedScope) : [];
  if (hasPriorBase && diffScoped.narrowed && (removedPaths.length || scanPreparation.discovery.files.some(isProductionScript))) {
    scanPreparation.concentrationTargets = preparation.discovery.files;
  }
  const run = completeAnalysis(scanPreparation, currentOptions, "throw", changedScope, false, useDiffScopedScan);
  const currentReport = reportFromRun(run, currentOptions, run.baselineResult);
  // An unscoped hook presents the same findings it uses for baseline comparison.
  if (!hasChangedRegion) {
    return { currentReport, scopedReport: currentReport, declarationSpans: run.scanned.declarationSpans };
  }
  const scopedChangedResult = filterChangedFindings(run.baselineResult.findings, changedScope, run.scanned.sources);
  const scopedSuppressedFindings = filterChangedSuppressedFindings(run.suppressedFindings, changedScope, run.scanned.sources);
  // Same file-scoped diagnostics policy as diff-scoped analyse, so both surfaces agree.
  const scopedReport = reportFromRun(
    {
      ...run,
      discovery: diffScoped.preparation.discovery,
      diagnostics: filterScopedDiagnostics(run.diagnostics, changedScope),
      suppressedFindings: scopedSuppressedFindings,
    },
    scopedOptions,
    { ...run.baselineResult, findings: scopedChangedResult.findings },
    scopedChangedResult.suppressedCount,
  );
  const views: HookAnalysisReports = { currentReport, scopedReport, declarationSpans: run.scanned.declarationSpans, introducedFiles: changedScope?.introducedFiles };
  if (hasPriorBase && currentReport.findings.some((finding) => finding.ruleId === LARGE_MODULE_CONCENTRATION_RULE_ID)) {
    // Reconstructing a module's prior share requires the line counts of its peers, including files with no findings.
    const projectDiscovery = diffScoped.narrowed && currentOptions.paths.length
      ? discoverSources(projectRoot, { ...currentOptions, paths: [] }, config, changedScope?.changedFiles)
      : preparation.discovery;
    views.concentrationPaths = [...projectDiscovery.files.filter(isProductionScript).map((file) => file.displayPath), ...removedPaths];
  }
  return views;
}

/**
 * Select former production files that belonged to the requested scan before deletion or rename.
 *
 * @param preparation - diff-selected files and the project's ignore policy
 * @param options - operands and ignore overrides
 * @param scope - prior paths recorded while parsing a diff
 * @returns Eligible paths for the historical project total. Missing files never enter the live scan.
 */
function removedProductionPaths(preparation: AnalysisPreparation, options: AnalysisOptions, scope?: ChangedRegionScope): string[] {
  // A deleted peer can change module shares, but it cannot turn an empty selection into a project scan.
  if (!preparation.discovery.files.length) return [];
  const { projectRoot, config } = preparation;
  return [...scope?.removedFiles ?? []].filter((path) => isScriptFile(path) && isProductionSourcePath(path)
    && !classifyPathIgnore(projectRoot, path, options, config).isIgnored);
}

/**
 * Keep only requested files that survive the diff. With no matches, the scan skips parsing and reports zero analysed files.
 * Explicit line ranges apply within each requested file, so they leave the file list intact.
 *
 * @param preparation - Prepared project root, config, diagnostics, and full discovery result.
 * @param changedScope - Resolved changed-region scope, or undefined when running an unscoped scan.
 * @returns The original or diff-narrowed preparation and whether any discovered file was filtered out before scanning.
 */
function narrowPreparationForDiff(
  preparation: AnalysisPreparation,
  changedScope: ChangedRegionScope | undefined,
): { preparation: AnalysisPreparation; narrowed: boolean } {
  if (!changedScope || changedScope.explicitRanges !== undefined) {
    return { preparation, narrowed: false };
  }
  const files = preparation.discovery.files.filter(
    (file) => changedScope.changedFiles.has(file.displayPath) || changedScope.wholeFiles.has(file.displayPath),
  );
  return {
    preparation: { ...preparation, discovery: { ...preparation.discovery, files } },
    narrowed: files.length < preparation.discovery.files.length,
  };
}

/**
 * Choose the directory that owns the user's scan configuration, Git diff, and report paths.
 * Project markers keep the same files relative to the same directory across launches.
 * In an unmarked tree, local targets use the launch directory and external targets use their common directory.
 *
 * @param paths - Scan targets resolved from the launch directory. An empty list scans that directory.
 * @returns The launch project's root for local targets, or the target project's root for external targets.
 * @throws When targets cannot share a filesystem root.
 */
export function projectRootFromTargets(paths: string[]): string {
  const launchDirectory = cwd();

  let common: string | null = null;
  // A later usable target can widen the common directory because the root must contain every usable target.
  for (const path of paths.length === 0 ? ["."] : paths) {
    const absolute = resolve(launchDirectory, path);
    let directory = absolute;
    try {
      // A file contributes its containing directory because reported paths need a directory anchor.
      if (!statSync(absolute).isDirectory()) {
        directory = dirname(absolute);
      }
    } catch {
      // A typo such as `analyse ../app/mising.ts` keeps a project-relative diagnostic. A missing file in a list cannot move its root.
      if (paths.length !== 1) {
        continue;
      }
      directory = dirname(absolute);
    }

    // The first target sets the starting answer; later ones can only widen it.
    if (common === null) {
      common = directory;
      continue;
    }
    // Expand the root until all usable targets can share one project-relative report.
    while (!isSameOrDescendant(directory, common)) {
      const parent = dirname(common);
      // Reaching a filesystem root without containing this target means no single root can anchor both paths.
      if (parent === common) {
        throw new Error("scan targets do not share a filesystem root");
      }
      common = parent;
    }
  }

  if (common === null) {
    return launchDirectory;
  }
  const launchRoot = nearestMarkedDirectory(launchDirectory);
  // Targets inside the launch project share its exclusions, even when a nested package has its own markers.
  if (launchRoot && isSameOrDescendant(common, launchRoot)) return launchRoot;
  return nearestMarkedDirectory(common) ?? (isSameOrDescendant(common, launchDirectory) ? launchDirectory : common);
}

/**
 * Finds the directory owning configuration for a launch or a set of external targets.
 * @param start - Directory whose ancestors are searched for project markers.
 * @returns The nearest marked directory, or undefined in an unmarked tree.
 */
function nearestMarkedDirectory(start: string): string | undefined {
  // Walk out from the requested directory so the nearest project supplies the policy.
  for (let directory = start; ; directory = dirname(directory)) {
    // A project marker establishes which directory owns relative paths.
    if (hasProjectMarker(directory)) return directory;
    // Reaching the filesystem root leaves this target without a marked project.
    if (directory === dirname(directory)) return undefined;
  }
}

/**
 * Check a directory for Gruff configuration, package metadata, a TypeScript project or a Git worktree.
 *
 * @param directory - Candidate directory on the way from the scan targets to the filesystem root.
 * @returns True when a regular marker file identifies the project, including a linked worktree's .git file.
 */
function hasProjectMarker(directory: string): boolean {
  const markers = ["package.json", "tsconfig.json", ".git", ".git/HEAD"];
  const config = defaultConfigPath(directory);
  if (config !== undefined) markers.push(config);
  return markers.some((marker) => {
    try {
      return statSync(resolve(directory, marker), { throwIfNoEntry: false })?.isFile() === true;
    } catch {
      // An inaccessible ancestor cannot supply a usable marker.
      return false;
    }
  });
}

/**
 * Invariant: explicit paths keep their launch-directory meaning when a target selects a different project root.
 * For example, `analyse ../app --baseline reviewed.json` still reads `reviewed.json` from the launch directory.
 *
 * @param options - Scan options with paths from the command line. Omitted baseline and history options stay omitted.
 * @returns The original options for a local scan, or a copy with absolute targets and baseline and history paths pointing to the same files.
 */
export function targetsFromLaunchDirectory(options: AnalysisOptions): AnalysisOptions {
  const launchDirectory = cwd();
  const projectRoot = projectRootFromTargets(options.paths);
  // At the project root, relative options and operands already name the intended files.
  if (projectRoot === launchDirectory) {
    return options;
  }
  /**
   * Re-anchor a launch-directory path option against projectRoot while keeping absolute paths untouched.
   *
   * @param path - file path supplied relative to launchDirectory or as an absolute path
   * @returns Path unchanged when absolute, or relative to projectRoot when resolved from launchDirectory.
   */
  const fromRoot = (path: string): string => (isAbsolute(path) ? path : relative(projectRoot, resolve(launchDirectory, path)));
  // Keep a relative CLI `--profile` file path anchored to the launch directory, while leaving built-in profile names untouched.
  const anchoredProfile = options.profile !== undefined && !BUILT_IN_PROFILES.has(options.profile) && !BUILT_IN_PROFILES.has(`gruff.${options.profile}`)
    ? fromRoot(options.profile)
    : options.profile;
  return {
    ...options,
    paths: options.paths.length === 0 ? [launchDirectory] : options.paths.map((path) => resolve(launchDirectory, path)),
    ...(anchoredProfile !== undefined ? { profile: anchoredProfile } : {}),
    ...(options.baseline ? { baseline: fromRoot(options.baseline) } : {}),
    ...(options.generateBaseline && !options.isDefaultBaselineDestination ? { generateBaseline: fromRoot(options.generateBaseline) } : {}),
    ...(options.migrateBaseline ? { migrateBaseline: fromRoot(options.migrateBaseline) } : {}),
    ...(options.historyFile ? { historyFile: fromRoot(options.historyFile) } : {}),
  };
}

/**
 * Check whether a target is inside a launch or scan directory using native path separators.
 * Use this before accepting multiple targets so `/work/apidocs` is treated as a sibling of `/work/api`.
 *
 * @param candidate - Directory being tested.
 * @param ancestor - Directory that may contain it.
 * @returns True when candidate is the ancestor or sits inside it.
 */
function isSameOrDescendant(candidate: string, ancestor: string): boolean {
  const fromAncestor = relative(ancestor, candidate);
  return !isAbsolute(fromAncestor) && fromAncestor !== ".." && !fromAncestor.startsWith(`..${sep}`);
}

/**
 * Discover project inputs after resolving the diff, retaining portable peers for project rules.
 *
 * @param options - scan options specifying target paths, config overrides, and discovery settings
 * @param projectRoot - directory used to interpret both operands and changed paths
 * @param config - effective project configuration
 * @param scope - diff destinations or explicit line ranges. Omit it to validate every requested path, including during baseline generation.
 * @returns The root, configuration and discovered inputs with an empty list for diagnostics from the scan.
 */
function prepareAnalysis(options: AnalysisOptions, projectRoot: string, config: Config, scope?: ChangedRegionScope): AnalysisPreparation {
  const diagnostics: RunDiagnostic[] = [];
  const pathsRequiringValidation = scope && scope.explicitRanges === undefined ? scope.changedFiles : undefined;
  const discovery = discoverSources(projectRoot, options, config, pathsRequiringValidation);
  return { projectRoot, config, diagnostics, discovery };
}

/**
 * Give a finding its rule's catalogue confidence, so list-rules, the hook gate and the score read one value. A rule helper's
 * default must not override the catalogue. The fingerprint and stable identity do not include confidence, so both stay unchanged.
 *
 * @param finding - scanner result for a rule the catalogue normally lists
 * @returns the same finding when its confidence already matches, a copy carrying the catalogue confidence otherwise, or the
 *   finding unchanged for a rule id the catalogue does not list
 */
function withCatalogueConfidence(finding: Finding): Finding {
  const confidence = catalogueConfidence(finding.ruleId);
  return confidence === undefined || confidence === finding.confidence ? finding : { ...finding, confidence };
}

/**
 * Run the checks for the user's resolved project and apply its exclusions and baseline.
 * Invariant: assign baseline identities before filtering so the hook and SARIF can refer to the same finding.
 *
 * @param preparation - project scope, discovery and config, with the caller's diagnostic array to append to
 * @param options - scope and baseline choices. An unset baseline path lets the scan use the project's default when enabled.
 * @param unusableBaseline - `throw` lets the hook report a refusal. `diagnose` keeps findings and adds a fatal baseline diagnostic.
 * @param changedScope - optional changed-region scope indicating which files need retained source and AST snapshots for symbol expansion
 * @param mayUseWorkers - true lets an unscoped scan use worker threads; the hook leaves it false and scans on the main thread
 * @param isDiffNarrowed - true when discovery was pre-filtered to a subset of project files by an active diff
 * @returns Findings, diagnostics, and suppression counts for rendering. An empty findings list can still have diagnostics.
 * @throws {BaselineFileError} - a baseline file failure in throw mode.
 */
function completeAnalysis(
  preparation: AnalysisPreparation,
  options: AnalysisOptions,
  unusableBaseline: "throw" | "diagnose" = "throw",
  changedScope?: ChangedRegionScope,
  mayUseWorkers = false,
  isDiffNarrowed = false,
): AnalysisRun {
  const { projectRoot, config, diagnostics, discovery } = preparation;
  pushMissingPathDiagnostics(discovery.missingPaths, diagnostics);

  const scanned = scanDiscoveredSources(discovery.files, config, diagnostics, changedScope, mayUseWorkers);
  const allFindings = sortedUniqueFindings([
    ...scanned.findings,
    ...analyseProjectIndex(preparation, options, scanned.projectSources, isDiffNarrowed).filter((finding) => ruleEnabled(config, finding.ruleId)),
  ].map((finding) => applyConfiguredSeverity(config, withCatalogueConfidence(finding))));
  // An approved sensitive exclusion removes the finding from the report and gate, but its audit count still covers the full scan.
  const excluded = partitionSensitiveExclusions(allFindings, config.sensitiveExclusions);
  // A configured entry claims its findings first, so its count stays what the user wrote it for.
  const testPathSkipped = applyBuiltInTestPathSkip(excluded.findings, excluded.suppressions);
  // Assign baseline identities before filtering so hiding one declaration cannot renumber another in SARIF or the hook.
  const spans = scanned.declarationSpans;
  const namedFindings = withBaselineIdentities(testPathSkipped.findings, spans);
  // Apply inline suppressions to findings with identities so SARIF can still identify a suppressed result.
  const inline = applyInlineSuppressions(namedFindings, testPathSkipped.suppressions, scanned.sources);
  // A missing file or parse error makes `--generate-baseline` unsafe because it would save a partial review.
  const scanInvalid = diagnostics.some((diagnostic) => diagnostic.invalidatesRun !== false);
  // A partial scan can miss a reviewed finding that still exists. Only a complete project scan can mark it resolved.
  const hasExecutionFilters = options.execution && isExecutionRequested(options.execution);
  const sourcesComplete = !hasExecutionFilters && !isDiffNarrowed && !scanInvalid && !diagnostics.some((diagnostic) => diagnostic.diagnosticType === "bounded-deep-scan")
    && !scanned.notes.some((note) => note.noteType === "non-text-file");
  const baselineResult = options.generateBaseline && scanInvalid
    ? { findings: inline.findings, diagnostics: [] }
    : applyBaselineOptions(projectRoot, options, inline.findings, spans, unusableBaseline, sourcesComplete, { ...preparation, unreadablePaths: scanned.unreadablePaths, analyse });
  // A baseline collision records a non-fatal diagnostic and leaves every finding with that identity visible.
  diagnostics.push(...baselineResult.diagnostics);
  const notes = [...discovery.notes, ...scanned.notes];
  // A selective scan scores only pillars backed by enabled rules. Omitting selectors keeps the normal score denominator.
  const evaluatedPillars = hasExecutionFilters
    ? ruleDescriptors().filter((rule) => ruleEnabled(config, rule.ruleId)).map((rule) => rule.pillar)
    : undefined;
  return { projectRoot, discovery, diagnostics, scanned, baselineResult, notes, evaluatedPillars, suppressions: inline.suppressions, suppressedFindings: inline.suppressed };
}

/**
 * Builds the analysis report from the findings selected for this command.
 * Invariant: suppression audit counts cover the full scan, even when the report shows only the requested changes.
 *
 * @param run - completed scan supplying discovery totals, diagnostics, notes and suppression records
 * @param options - request inputs and threshold. No explicit inputs are shown as "." for a project scan.
 * @param baselineResult - the selected findings and any baseline details. No baseline leaves out the review section.
 * @param suppressedCount - number of findings omitted by changed-region filtering. Omit it to leave the field out of the report.
 * @returns Native report state with the supplied findings, scan totals, and any baseline or changed-region count supplied.
 */
function reportFromRun(run: AnalysisRun, options: AnalysisOptions, baselineResult: BaselineApplication, suppressedCount?: number): AnalysisReport {
  const findings = baselineResult.findings;
  const scanned = run.discovery.files.map((file) => file.displayPath).filter((path) => !run.scanned.unreadablePaths.has(path));
  const failed = failedSourcePaths(run.diagnostics);
  const gradedScripts = scanned.filter((path) => run.scanned.evaluatedPaths.has(path) && !failed.has(path));
  return {
    schemaVersion: "gruff.analysis.v3",
    tool: { name: "gruff-ts", version: VERSION },
    run: {
      projectRoot: run.projectRoot,
      format: options.format,
      failOn: options.failOn,
      generatedAt: new Date().toISOString(),
      // Record explicit inputs as absolute paths so they keep their launch-directory meaning if the project root differs.
      // With no explicit input, a single dot denotes the default project scan.
      inputs: options.paths.length === 0 ? ["."] : options.paths.map((path) => resolve(cwd(), path)),
      ...(options.config === undefined ? {} : { config: resolve(cwd(), options.config) }),
      ...(options.shouldIncludeIgnored ? { includeIgnored: true as const } : {}),
    },
    summary: summarize(findings),
    paths: {
      // Files skipped as non-text, or that could not be read, were discovered but never analysed.
      analysedFiles: scanned.length,
      scanned,
      ignoredPaths: run.discovery.ignoredPaths,
      skipped: run.discovery.skipped,
      missingPaths: run.discovery.missingPaths,
    },
    diagnostics: run.diagnostics,
    ...(run.notes.length === 0 ? {} : { notes: run.notes }),
    suppressions: run.suppressions,
    suppressedFindings: run.suppressedFindings,
    findings,
    ...(suppressedCount === undefined ? {} : { suppressedCount }),
    // Score uses evaluated script files. The analysed file count also includes text assets that received raw-text checks.
    score: scoreReport(findings.filter((finding) => !failed.has(finding.filePath)), gradedScripts.length, run.evaluatedPillars),
    ...(baselineResult.baseline ? { baseline: baselineResult.baseline } : {}),
  };
}

// The type every port publishes when it cannot load the configuration it was given.
export const CONFIG_ERROR_DIAGNOSTIC_TYPE = "config-error";

// The type every port publishes when it refuses the targets it was given, such as several outside the launch directory.
export const TARGET_ERROR_DIAGNOSTIC_TYPE = "target-error";

/**
 * Identify a multi-target request that violates the launch-directory boundary so the caller can refuse it before reporting.
 * A single external target is allowed; every target in a multi-target request must stay inside the launch directory.
 *
 * @param paths - Scan targets resolved from the launch directory for this boundary check.
 * @returns The first outside target in a multi-target request, or null when no request boundary is violated.
 */
export function targetOutsideLaunchDirectory(paths: string[]): string | null {
  // A single target, or none, always has a root the run can report against.
  if (paths.length < 2) {
    return null;
  }
  const launchDirectory = cwd();
  // Multi-target requests are refused as soon as any operand lies outside the launch directory.
  return paths.find((path) => !isSameOrDescendant(resolve(launchDirectory, path), launchDirectory)) ?? null;
}

/**
 * Build a stable gruff.analysis.v3 report for a run refused before discovery so machine consumers can read the failure.
 *
 * @param projectRoot - project path to record for the refused run
 * @param format - requested output format to record in run metadata
 * @param diagnosticType - category that identifies why the run was refused
 * @param message - explanation to include in the diagnostic
 * @returns A report with one run diagnostic, zero analysed files and no findings.
 */
export function failedRunReport(projectRoot: string, format: OutputFormat, diagnosticType: string, message: string): AnalysisReport {
  return {
    schemaVersion: "gruff.analysis.v3",
    tool: { name: "gruff-ts", version: VERSION },
    // Use the analyse default threshold because the caller handles the refusal status separately.
    run: { projectRoot, format, failOn: "advisory", generatedAt: new Date().toISOString() },
    summary: summarize([]),
    paths: { analysedFiles: 0, scanned: [], ignoredPaths: [], skipped: [], missingPaths: [] },
    diagnostics: [{ diagnosticType, message }],
    suppressions: [],
    findings: [],
    score: scoreReport([], 0),
  };
}

// Subset of discovery output that survives diff filtering. Held as its own type so the diff
// filter can mutate `files` in place without exposing the whole `SourceDiscoveryResult` shape.
interface DiscoverySummary {
  files: SourceFile[];
  ignoredPaths: string[];
  skipped: SkippedPath[];
  missingPaths: string[];
  notes: ScanSurfaceNote[];
}

// Everything the run keeps from one file, in the order the per-file steps produced it.
// Invariant: apart from a parsed tree, which only a changed-region scan keeps and which never leaves its thread, it holds
// plain data, because a worker thread sends it to the main thread by structured clone.
export interface FileScan {
  diagnostics: RunDiagnostic[];
  notes: ScanSurfaceNote[];
  findings: Finding[];
  // True when the file is skipped as non-text, or could not be read or finish its analysis.
  isUnreadable: boolean;
  // True when a script finished its scan and counts toward the analysed-file total.
  isEvaluated: boolean;
  // True when a caught error ended the scan; a worker's scan of such a file is repeated on the main thread.
  isInterrupted: boolean;
  projectSource?: ProjectSource;
  declarationSpans?: DeclarationSpan[];
  // Source kept for inline suppression, with the parsed tree only when changed-region expansion needs it.
  retained?: { source: string; parsed?: ParsedScript };
}

// Output of the per-file scan pass - both the findings produced and the cached source bodies that
// later project-level rules need to operate against the deterministic stable shape used by baselines.
// Contract invariant: `notes` records non-text scan-surface changes without changing finding order.
interface SourceScanResult {
  findings: Finding[];
  evaluatedPaths: Set<string>;
  // Files skipped as non-text, or that could not be read; the report leaves them out of its analysed-file count.
  unreadablePaths: Set<string>;
  projectSources: ProjectSource[];
  sources: Map<string, { file: SourceFile; source: string; parsed?: ParsedScript }>;
  declarationSpans: Map<string, DeclarationSpan[]>;
  notes: ScanSurfaceNote[];
}

// The hook can narrow the discovered files for a diff, but both reports must use the same project root and configuration.
interface AnalysisPreparation {
  projectRoot: string;
  config: Config;
  diagnostics: RunDiagnostic[];
  discovery: DiscoverySummary;
  /** Files eligible for a concentration finding. By default only files selected for the primary scan qualify. */
  concentrationTargets?: SourceFile[];
}

// Completed scan state before final report rendering. Stable contract: the baseline result is
// carried separately so changed-region filtering can project findings without losing baseline
// metadata, and the suppression rows stay whole-scan counts rather than a projection of them.
interface AnalysisRun {
  projectRoot: string;
  discovery: DiscoverySummary;
  diagnostics: RunDiagnostic[];
  scanned: SourceScanResult;
  evaluatedPillars: Pillar[] | undefined;
  baselineResult: BaselineApplication;
  notes: ScanSurfaceNote[];
  // Configured sensitive-exclusion rows, then built-in test-path and section 13c rows, counted over the full scan
  // so a changed-region projection cannot understate what a suppression actually hid.
  suppressions: SuppressionSummary[];
  // Findings section 13c removed, kept so SARIF can show each as suppressed.
  suppressedFindings: SuppressedFinding[];
}

/**
 * Record a run-invalidating diagnostic for every unresolved target path so callers report missing inputs.
 *
 * @param missingPaths - requested target paths that discovery could not resolve
 * @param diagnostics - caller's diagnostic array mutated by appending one missing-path entry per item
 * @returns Nothing. Appends one diagnostic per missing path to diagnostics, forcing exit 2; an empty list adds nothing.
 */
function pushMissingPathDiagnostics(missingPaths: string[], diagnostics: RunDiagnostic[]): void {
  for (const missingPath of missingPaths) {
    diagnostics.push({
      diagnosticType: "missing-path",
      message: `Input path does not exist: ${missingPath}`,
      filePath: missingPath,
    });
  }
}

/**
 * Read and scan inputs in stable discovery order so that project-index snapshots keep their graph anchors.
 *
 * Per-file failures become diagnostics so the remaining files can still be scanned.
 * Declaration spans keep baseline matching independent of retained syntax trees. Worker results merge in discovery order.
 *
 * @param files - discovered inputs in a stable order. An empty list leaves the scan with no files to score.
 * @param config - scan budget, rule settings and project-source selection settings
 * @param diagnostics - caller's array for budget, parser, NUL-byte, unknown-suppression and caught file-scan diagnostics
 * @param changedScope - optional changed-region scope naming files that must retain source and parsed ASTs after per-file analysis
 * @param mayUseWorkers - true lets a scan with no changed-region scope use worker threads; false keeps every file on the main thread
 * @returns Findings, evaluated and unreadable file counts, project snapshots, minimal retained sources, declaration spans, and non-text skip notes.
 */
function scanDiscoveredSources(
  files: SourceFile[],
  config: Config,
  diagnostics: RunDiagnostic[],
  changedScope?: ChangedRegionScope,
  mayUseWorkers = false,
): SourceScanResult {
  const result: SourceScanResult = {
    findings: [],
    evaluatedPaths: new Set(),
    unreadablePaths: new Set(),
    projectSources: [],
    sources: new Map(),
    declarationSpans: new Map(),
    notes: [],
  };
  // A changed-region scan keeps parsed trees, which cannot leave the thread that built them.
  const workerScans = mayUseWorkers && changedScope === undefined ? scanFilesWithWorkers(files, config, (file) => scanSourceFile(file, config)) : [];
  for (const [index, file] of files.entries()) {
    // A file a worker did not finish, or whose worker scan stopped on an error, is scanned here, so the main thread decides its diagnostic.
    mergeFileScan(result, diagnostics, file, workerScans[index] ?? scanSourceFile(file, config, changedScope));
  }
  return result;
}

/**
 * Build the message a worker thread sends for one file: its scan, or only its index when the scan stopped on an error.
 * A worker's stack is a third of the main thread's, so a scan that ran out of stack there is left for the main thread to repeat.
 *
 * @param index - the file's position in the run's input order
 * @param file - the discovered file to scan
 * @param config - the run's scan budget, rule settings and project-source selection settings
 * @returns The index with the file's scan, or the index alone when the main thread must scan the file itself.
 */
export function workerFileScanMessage(index: number, file: SourceFile, config: Config): FileScanMessage {
  const scan = scanSourceFile(file, config);
  return scan.isInterrupted ? { index } : { index, scan };
}

/**
 * Append one file's scan to the run's result in the order the per-file steps produced it.
 * Invariant: merging a file does not depend on the runtime's function argument limit.
 *
 * @param result - the run's accumulated scan result, extended in place
 * @param diagnostics - caller's diagnostic array, extended with the file's diagnostics in their original order
 * @param file - the discovered file the scan belongs to; retained records and project snapshots point at this object
 * @param scan - the file's scan from the main thread or a worker
 * @returns Nothing. Extends result and diagnostics with the file's contributions.
 */
function mergeFileScan(result: SourceScanResult, diagnostics: RunDiagnostic[], file: SourceFile, scan: FileScan): void {
  for (const diagnostic of scan.diagnostics) {
    diagnostics.push(diagnostic);
  }
  result.notes.push(...scan.notes);
  for (const finding of scan.findings) {
    result.findings.push(finding);
  }
  if (scan.isUnreadable) {
    result.unreadablePaths.add(file.displayPath);
  }
  if (scan.projectSource) {
    result.projectSources.push({ ...scan.projectSource, file });
  }
  if (scan.declarationSpans) {
    result.declarationSpans.set(file.displayPath, scan.declarationSpans);
  }
  if (scan.retained) {
    result.sources.set(file.displayPath, { file, ...scan.retained });
  }
  if (scan.isEvaluated) {
    result.evaluatedPaths.add(file.displayPath);
  }
}

/**
 * Read, parse and analyse one discovered file, collecting everything the run keeps from it.
 * A caught failure ends the file's scan with a diagnostic, and the parts produced before it stay in the result.
 *
 * @param file - discovered input to scan
 * @param config - scan budget, rule settings and project-source selection settings
 * @param changedScope - optional changed-region scope; a file it names keeps its source and parsed tree
 * @returns The file's diagnostics, notes, findings, project snapshot, declaration spans, retained source and counts.
 */
export function scanSourceFile(file: SourceFile, config: Config, changedScope?: ChangedRegionScope): FileScan {
  const scan: FileScan = { diagnostics: [], notes: [], findings: [], isUnreadable: false, isEvaluated: false, isInterrupted: false };
  let phase: "read" | "parse" | "analyse" = "read";
  try {
    const fileBytes = readFileSync(file.absolutePath);
    if (unreadableSource(file, fileBytes, scan.diagnostics, scan.notes)) {
      scan.isUnreadable = true;
      return scan;
    }
    const source = fileBytes.toString("utf8");
    const budgetDiagnostic = deepScanBudgetDiagnostic(file, source, config);
    // Warn about misspelled suppression IDs even when the file exceeds the structural scan budget.
    for (const diagnostic of unknownGruffSuppressions(file, source)) scan.diagnostics.push(diagnostic);
    // Over-budget scripts skip parsing and project snapshots but still get enabled text checks. Other scripts share one parse.
    phase = "parse";
    const parsed = budgetDiagnostic ? undefined : parseScript(file, source);
    phase = "analyse";
    // The user can still see text findings from a script that exceeds the deep-scan budget.
    if (budgetDiagnostic) {
      scan.diagnostics.push(budgetDiagnostic);
    } else {
      // Retain files that can contribute to cross-file findings such as import cycles.
      if (shouldRetainProjectSource(file, source)) {
        scan.projectSource = projectSource(file, source, parsed);
      }
      if (parsed) {
        scan.declarationSpans = fileDeclarationSpans(source, parsed);
      }
      scan.diagnostics.push(...(parsed?.diagnostics ?? []));
    }
    scan.findings = analyseSource(file, source, config, budgetDiagnostic === undefined, parsed);
    // Retain full AST snapshots only for files needed by changed-region symbol expansion, and raw text only when inline suppression applies.
    if (shouldRetainParsedForChangedScope(file.displayPath, changedScope)) {
      scan.retained = { source, ...(parsed ? { parsed } : {}) };
    } else if (scan.findings.some((entry) => isInlineSuppressionRelevantRule(entry.ruleId))) {
      scan.retained = { source };
    }
    // Text assets can produce findings, but only evaluated scripts contribute to the file count used for scoring.
    scan.isEvaluated = file.isScript;
  } catch (error) {
    // For example, deeply nested source can exhaust the parser stack. Report the file and the phase that failed.
    const diagnostic = interruptedScanDiagnostic(file, phase, error);
    scan.diagnostics.push(diagnostic);
    // Count files the scan could not read or finish analysing separately from syntax errors.
    scan.isUnreadable = diagnostic.diagnosticType === "read-error";
    scan.isInterrupted = true;
  }
  return scan;
}

/**
 * Keeps syntax-depth diagnostics in band while a file whose rules did not finish blocks the hook.
 * @param file - Input whose scan was interrupted.
 * @param phase - Operation in progress when the exception occurred.
 * @param error - Exception raised by the reader, parser or analyser.
 * @returns The existing file diagnostic with its appropriate gate behavior.
 */
function interruptedScanDiagnostic(file: SourceFile, phase: "read" | "parse" | "analyse", error: unknown): RunDiagnostic {
  const location = { filePath: file.displayPath, line: 1 };
  // Only a stack failure during parsing supports telling the caller that the source nests too deeply.
  if (phase === "parse" && error instanceof RangeError && error.message.includes("Maximum call stack size exceeded")) {
    return { ...location, diagnosticType: "parse-error", message: "Source nests too deeply to analyse: " + String(error) };
  }
  const action = phase === "analyse" ? "analyse" : "read";
  return { ...location, diagnosticType: "read-error", message: "Unable to " + action + " file: " + String(error) };
}

/**
 * Runs once per discovered file, before decoding, to decide whether its bytes can be scanned at all.
 * A script with a NUL byte gets a read-error diagnostic at that line; other invalid UTF-8 or NUL input gets a non-text-file note.
 *
 * @param file - Discovered file and whether it is an analyzable script
 * @param bytes - File contents before text decoding
 * @param diagnostics - Receives the fatal read diagnostic for a NUL in a script
 * @param notes - Receives the skip note for other non-text inputs
 * @returns True when the file must be left out of the scanner and the report's analysed-file count
 */
function unreadableSource(file: SourceFile, bytes: Buffer, diagnostics: RunDiagnostic[], notes: ScanSurfaceNote[]): boolean {
  const nulOffset = bytes.indexOf(0);
  if (nulOffset !== -1 && file.isScript) {
    diagnostics.push({
      diagnosticType: "read-error",
      message: "Script source contains a NUL byte.",
      filePath: file.displayPath,
      line: bytes.subarray(0, nulOffset).toString("latin1").split("\n").length,
    });
    return true;
  }
  if (nulOffset === -1 && isUtf8(bytes)) {
    return false;
  }
  notes.push({
    noteType: "non-text-file",
    path: file.displayPath,
    message: "File was skipped before parsing because it contains invalid UTF-8 or NUL bytes.",
  });
  return true;
}

/**
 * Reports whether a file's source and parsed syntax tree must stay cached after per-file analysis for changed-region symbol expansion.
 *
 * @param filePath - project-relative display path of the scanned file
 * @param changedScope - optional changed-region scope active for this run
 * @returns True when `changedScope` uses explicit ranges or lists `filePath` as a changed file; false for full scans and untouched files.
 */
function shouldRetainParsedForChangedScope(filePath: string, changedScope: ChangedRegionScope | undefined): boolean {
  if (changedScope === undefined) {
    return false;
  }
  return changedScope.explicitRanges !== undefined || changedScope.changedFiles.has(filePath);
}

/**
 * Attach baseline identities and subjects before filtering so that SARIF and baseline matching share the same stable fingerprint identity.
 *
 * @param findings - findings to name together before any reporting view narrows the list
 * @param spansByFile - parsed declaration spans used to assign positions and ordinals
 * @returns A new array in input order. Findings with identities gain native identity and subject fields, and unnamed findings stay unchanged.
 */
function withBaselineIdentities(findings: Finding[], spansByFile: Map<string, DeclarationSpan[]>): Finding[] {
  const identities = findingIdentities(findings, declarationPositionFromSpans(spansByFile));
  return findings.map((finding, index) => {
    const named = identities[index];
    // Publishing the subject beside the identity is what lets the hook state the ordinal instead of re-deriving it.
    return named === undefined ? finding : { ...finding, baselineIdentity: named.identity, baselineSubject: named.subject, baselineRankMoved: named.rankMoved };
  });
}

/**
 * Collects declaration spans for one parsed script so a baseline can distinguish same-named functions in one file
 * without keeping the full TypeScript AST alive across the entire repository scan.
 *
 * @param source - raw UTF-8 source text of the script
 * @param parsed - shared parsed syntax tree for the script
 * @returns Declaration spans covering named functions, methods, callable bindings, class-field functions, and measured-only inline callables.
 */
function fileDeclarationSpans(source: string, parsed: ParsedScript): DeclarationSpan[] {
  // With a parse, names and line bounds come from the syntax tree and the raw lines, so the rule pass's masked scan serves here too.
  const codeSource = maskNonCode(source);
  const blocks = functionBlocks(source, codeSource, parsed);
  // Keep positions for measured inline functions too, so two functions named `<iife>` can have separate baseline entries.
  const measuredOnly = measuredOnlyFunctionBlocks(source, codeSource, parsed);
  return keepColumnsOnSharedLines([...blocks, ...measuredOnly].map((block) => blockDeclarationSpan(block, parsed)).concat(classFieldSpans(parsed.sourceFile, parsed)));
}

/**
 * Drops column bounds from every span that shares no line with a same-named span, so ordinary declarations keep line-only baseline positions.
 * Only two functions with one name on one line, such as `[{ run: () => 1 }, { run: () => 2 }]`, need columns to keep separate entries.
 *
 * @param spans - every declaration span found in one file, possibly carrying start and end columns
 * @returns The same spans in order; columns survive only where a same-named span starts or ends on a shared line
 */
function keepColumnsOnSharedLines(spans: DeclarationSpan[]): DeclarationSpan[] {
  const spansByName = new Map<string, DeclarationSpan[]>();
  for (const span of spans) {
    spansByName.set(span.name, [...(spansByName.get(span.name) ?? []), span]);
  }
  return spans.map((span) => {
    const spanLines = [span.startLine, span.endLine];
    const sharesLine = (spansByName.get(span.name) ?? []).some((other) => other !== span
      && (spanLines.includes(other.startLine) || spanLines.includes(other.endLine)));
    // Two same-named declarations sharing a line keep their columns so each gets its own baseline entry.
    if (sharesLine) {
      return span;
    }
    // A declaration alone on its lines is told apart by line alone, so dropping columns keeps existing baseline entries stable.
    const { startColumn: _startColumn, endColumn: _endColumn, ...lineOnly } = span;
    return lineOnly;
  });
}

/**
 * Builds the baseline span for one function, adding 1-based start and end columns when the syntax tree has them.
 * Columns keep two same-named functions on one line apart, so each keeps its own baseline entry.
 *
 * @param block - discovered function or callable block; when `callableNode` is absent, only line bounds are returned
 * @param parsed - shared parsed syntax tree owning the block's AST offsets
 * @returns Declaration span with line bounds, plus 1-based start/end columns and any name line when `callableNode` is present.
 */
function blockDeclarationSpan(block: FunctionBlock, parsed: ParsedScript): DeclarationSpan {
  const endLine = block.startLine + block.lineCount - 1;
  const span: DeclarationSpan = { name: block.name, startLine: block.startLine, endLine };
  // A block found without a syntax node keeps line-only bounds, so its baseline entry is ranked by line alone.
  if (block.callableNode === undefined) {
    return span;
  }
  const anchorNode = declarationAnchorNode(block.callableNode);
  const startPos = parsed.sourceFile.getLineAndCharacterOfPosition(anchorNode.getStart(parsed.sourceFile));
  const endPos = parsed.sourceFile.getLineAndCharacterOfPosition(block.callableNode.getEnd());
  // Record the name's line so a comment written below a decorator still counts as this function's comment.
  const nameNode = (anchorNode as { name?: import("typescript").Node }).name;
  if (nameNode) span.nameLine = parsed.sourceFile.getLineAndCharacterOfPosition(nameNode.getStart(parsed.sourceFile)).line + 1;
  // Preserve column precision when the declaration starts on the span's own opening line; leading JSDoc/decorators begin at column 1.
  span.startColumn = startPos.line + 1 === block.startLine ? startPos.character + 1 : 1;
  // Record the end column only when the syntax node ends on the block's last line, so a mismatch never narrows the span.
  if (endPos.line + 1 === endLine) {
    // The syntax node's end is just past its last character, so that offset is already the last character's 1-based column.
    span.endColumn = endPos.character;
  }
  return span;
}

/**
 * Widens an arrow or function expression to the variable or property it is assigned to.
 * Findings reported on that name then still fall inside the function's span.
 *
 * @param callableNode - parsed AST node for the callable body
 * @returns The owning variable/property declaration node when it directly wraps `callableNode`, otherwise `callableNode`.
 */
function declarationAnchorNode(callableNode: import("typescript").Node): import("typescript").Node {
  const parent = callableNode.parent;
  // A function assigned to a variable or property starts at its name, which is where findings about it are reported.
  if (parent !== undefined && "initializer" in parent && parent.initializer === callableNode) {
    return parent;
  }
  return callableNode;
}

/**
 * Check whether a script exceeds the configured line or byte limits for deep syntax analysis.
 *
 * @param file - candidate input whose script classification and display path guide budget enforcement
 * @param source - UTF-8 source text measured for line count and byte length
 * @param config - scan configuration supplying deepScanBudget thresholds and enabled state
 * @returns A non-fatal diagnostic requesting skipped deep checks, or undefined for non-scripts,
 *   a disabled budget, or sources within both limits.
 */
function deepScanBudgetDiagnostic(file: SourceFile, source: string, config: Config): RunDiagnostic | undefined {
  const budget = config.deepScanBudget;
  if (!file.isScript || !budget.enabled) {
    return undefined;
  }
  const lines = lineCount(source);
  const bytes = Buffer.byteLength(source, "utf8");
  if (lines <= budget.maxLines && bytes <= budget.maxBytes) {
    return undefined;
  }
  return {
    diagnosticType: "bounded-deep-scan",
    filePath: file.displayPath,
    line: 1,
    invalidatesRun: false,
    message: `path=${file.displayPath}; lines=${lines}; bytes=${bytes}; maxLines=${budget.maxLines}; maxBytes=${budget.maxBytes}; override=${budget.override}. Text-level rules (size, sensitive-data, config) still ran; masking, block parsing, AST walking, and other deep script analysis were skipped.`,
  };
}

/**
 * Run the text pass first and preserve stable rule order. Generated sources skip documentation and naming findings to avoid noise.
 *
 * @param file - input path and script classification used by the rule passes
 * @param source - original file text to check and inspect for generated markers
 * @param config - selects rules and supplies their settings
 * @param isWithinDeepScanBudget - allows deeper rules for scripts small enough to scan
 * @param parsed - shared script parse when available for syntax-backed checks
 * @returns Enabled findings in emission order. Generated input retains eligible safety findings under the same filtering contract.
 */
function analyseSource(file: SourceFile, source: string, config: Config, isWithinDeepScanBudget: boolean, parsed?: ParsedScript): Finding[] {
  const findings: Finding[] = [];
  // Size and documentation rules share one comment scan so code-only line counts do not add a second pass.
  const needsDocLinks = ruleEnabled(config, "waste.unused-import") && (source.includes("{@link") || source.includes("@see"));
  const needsSafetyComments = isWithinDeepScanBudget && isAnyRuleEnabled(config, ["modernisation.double-cast", "modernisation.ts-comment-without-rationale"]);
  const comments = file.isScript && (needsSafetyComments || needsDocLinks || ruleEnabled(config, "size.file-length") || isAnyRuleEnabled(config, COMMENT_QUALITY_RULE_IDS)) ? commentRecords(source) : [];
  analyseTextRules(file, source, comments, config, findings, parsed);
  if (file.isScript && isWithinDeepScanBudget) {
    analyseTypeScriptRules(file, source, comments, config, findings, parsed);
  }
  const isGenerated = isGeneratedSource(source);
  return findings.filter((finding) => ruleEnabled(config, finding.ruleId) && !(isGenerated && GENERATED_SKIPPED_PILLARS.has(finding.pillar)));
}

// D6 generated-surface policy: docs/naming findings are skipped for generated files because no
// maintainer authors that text; every other pillar (security, sensitive-data, size, complexity,
// test-quality...) still applies - a generated file can leak a real credential.
const GENERATED_SKIPPED_PILLARS = new Set<Pillar>(["documentation", "naming"]);

/**
 * Marker-based generated or copied classification over the file's opening lines. Deliberately requires an
 * explicit marker rather than path hints so a `fixtures/` path alone must never change rule behaviour,
 * and `classifyIgnore` in discovery.ts stays the only directory-level exclusion surface.
 *
 * @param source - file text whose first 10 lines are tested for generated or copied markers
 * @returns True when any opening line matches a generated or copied header marker; false otherwise.
 */
function isGeneratedSource(source: string): boolean {
  return source.split(/\r?\n/, 10).some((line) => /AUTO-?GENERATED|@generated\b|GENERATED FILE|Code generated|Generated by|DO NOT EDIT|Copied from/i.test(line));
}

/**
 * Run cross-file checks after per-file analysis. Root graph context keeps cycles through requested files visible while preserving report scope.
 * Unreadable files encountered while gathering root graph context are skipped so a scoped scan can continue.
 *
 * @param preparation - scope, project root and configuration for project rules
 * @param options - requested scope and discovery settings for root context
 * @param projectSources - scanned source snapshots for the scoped project index
 * @param isDiffNarrowed - true when an active diff narrowed discovery before scanning so root circular-import context stays available
 * @returns Cross-file findings under the scoped reporting contract, or an empty list if no pass runs or produces a finding.
 */
function analyseProjectIndex(preparation: AnalysisPreparation, options: AnalysisOptions, projectSources: ProjectSource[], isDiffNarrowed = false): Finding[] {
  const { projectRoot, config, discovery: { files: scopedFiles }, concentrationTargets = scopedFiles } = preparation;
  const shouldUseRootCircularContext = ruleEnabled(config, CIRCULAR_IMPORT_RULE_ID) && shouldBuildRootCircularContext(projectRoot, options, scopedFiles, isDiffNarrowed);
  // A file's share depends on all production code. Counting only the diff could make the sole edited file look like the entire project.
  const shouldUseRootConcentrationContext = isDiffNarrowed && concentrationTargets.some(isProductionScript) && ruleEnabled(config, LARGE_MODULE_CONCENTRATION_RULE_ID);
  const shouldUseScopedIndex = (!isDiffNarrowed && ruleEnabled(config, LARGE_MODULE_CONCENTRATION_RULE_ID))
    || (ruleEnabled(config, CIRCULAR_IMPORT_RULE_ID) && !shouldUseRootCircularContext);
  if (!shouldUseScopedIndex && !shouldUseRootCircularContext && !shouldUseRootConcentrationContext) return [];
  const findings: Finding[] = [];
  if (shouldUseScopedIndex) analyseArchitectureRules(buildProjectIndex(projectSources), config, findings, { shouldSkipCircularImports: shouldUseRootCircularContext });
  if (shouldUseRootCircularContext) findings.push(...rootCircularImportFindings(projectRoot, options, scopedFiles, config));
  if (shouldUseRootConcentrationContext) findings.push(...rootLargeModuleConcentrationFindings(preparation, options, projectSources));
  return findings;
}

/**
 * Evaluates `design.large-module-concentration` against full-project production scripts during a diff-narrowed scan.
 * Invariant: supplemental reads never inflate `analysedFiles`, add unread diagnostics or bump the cycle-read counter.
 *
 * @param preparation - Scan inputs and eligible files, including unchanged operands during hook comparison.
 * @param options - Discovery settings to preserve while clearing narrowed path operands.
 * @param projectSources - Snapshots already measured by the primary scan.
 * @returns Findings for eligible files, or an empty list when no eligible file dominates the project.
 */
function rootLargeModuleConcentrationFindings(preparation: AnalysisPreparation, options: AnalysisOptions, projectSources: ProjectSource[]): Finding[] {
  const { projectRoot, config, discovery, concentrationTargets = discovery.files } = preparation;
  const eligiblePaths = new Set(concentrationTargets.map((file) => file.displayPath));
  const primaryPaths = new Set(discovery.files.map((file) => file.displayPath));
  const rootDiscovery = discoverSources(projectRoot, { ...options, paths: [] }, config, primaryPaths);
  const peers = rootDiscovery.files
    .filter((file) => isProductionScript(file) && !primaryPaths.has(file.displayPath))
    .flatMap((file) => readSupplementalProjectSource(file, config, true) ?? []);
  const findings: Finding[] = [];
  analyseLargeModuleConcentration(buildProjectIndex([...projectSources, ...peers]), config, findings);
  return findings.filter((finding) => eligiblePaths.has(finding.filePath));
}

const PROJECT_INDEX_RULE_IDS = [CIRCULAR_IMPORT_RULE_ID, LARGE_MODULE_CONCENTRATION_RULE_ID] as const;

/**
 * Determine whether a scoped scan needs extra graph context rooted at projectRoot to find cycles through scopedFiles.
 *
 * @param projectRoot - project root directory used to resolve requested target paths
 * @param options - scan options whose explicit path operands determine if the scan is already root-wide
 * @param scopedFiles - files discovered for the requested targets
 * @param isDiffNarrowed - true when an active diff narrowed discovery to a subset of files
 * @returns True when scopedFiles is non-empty and either diff-narrowed or explicit paths stay below projectRoot; false otherwise.
 */
function shouldBuildRootCircularContext(projectRoot: string, options: AnalysisOptions, scopedFiles: SourceFile[], isDiffNarrowed = false): boolean {
  if (scopedFiles.length === 0) {
    return false;
  }
  if (isDiffNarrowed) {
    return true;
  }
  if (options.paths.length === 0) {
    return false;
  }
  return options.paths.every((input) => displayPath(projectRoot, absolutize(projectRoot, input)) !== ".");
}

/**
 * Read root graph context so that a scoped scan can detect a cycle passing through files outside the request.
 *
 * @param projectRoot - root directory for graph discovery
 * @param options - ignore settings for the project-wide lookup
 * @param scopedFiles - requested files whose display paths qualify a cycle for the report
 * @param config - discovery and project-source settings for the root scan
 * @returns Stable circular-import findings touching a requested file, or an empty list if no cycle qualifies.
 */
function rootCircularImportFindings(projectRoot: string, options: AnalysisOptions, scopedFiles: SourceFile[], config: Config): Finding[] {
  const requestedFiles = new Set(scopedFiles.map((file) => file.displayPath));
  const rootProjectSources = reachableGraphProjectSources(sourceFileLookup(projectRoot, options, config), requestedFiles, config);
  const findings: Finding[] = [];
  analyseCircularImportRule(buildProjectIndex(rootProjectSources), findings);
  return findings.filter((finding) => circularImportFindingTouchesRequestedFile(finding, requestedFiles));
}

// The project walk's answer for one path, and cached candidate lookups keyed by display path.
// An undefined cache entry means a path was checked and supplied no usable project snapshot.
interface GraphSourceReader {
  sourceFile: (path: string) => SourceFile | undefined;
  retained: Map<string, ProjectSource | undefined>;
  config: Config;
}

/**
 * Build the runtime import graph reachable from the requested files. Only that portion can contain cycles through those files.
 * Probe candidates in the full project's resolution order, so a narrow scan resolves competing imports the same way.
 *
 * @param sourceFile - admits a path exactly when a root discovery would; only scripts are read
 * @param requestedFiles - display paths of the scoped request, where the walk starts
 * @param config - scan configuration supplying deep-scan budget limits
 * @returns Retained project-index snapshots for the requested scripts and every script their runtime imports reach.
 */
function reachableGraphProjectSources(sourceFile: GraphSourceReader["sourceFile"], requestedFiles: Set<string>, config: Config): ProjectSource[] {
  const reader: GraphSourceReader = {
    sourceFile,
    retained: new Map(),
    config,
  };
  const retainedPaths = { has: (path: string): boolean => readGraphSource(reader, path) !== undefined };
  const reached = [...requestedFiles].filter((path) => retainedPaths.has(path));
  const reachedPaths = new Set(reached);
  // New runtime dependencies extend the queue. Each path is visited once, even when its imports lead back to the request.
  for (let next = 0; next < reached.length; next += 1) {
    const source = readGraphSource(reader, reached[next] ?? "");
    for (const edge of source ? importEdgesForSource(source, retainedPaths) : []) {
      // Type-only imports are erased at compile time, so the cycle rule never follows them either.
      if (!edge.isTypeOnly && edge.targetPath !== undefined && !reachedPaths.has(edge.targetPath)) {
        reachedPaths.add(edge.targetPath);
        reached.push(edge.targetPath);
      }
    }
  }
  return reached.flatMap((path) => reader.retained.get(path) ?? []);
}

/**
 * Read one root script for the graph walk on first request and remember the result for every later import that names it.
 * Unreadable or unprocessable scripts count as not retained; the primary scoped scan owns requested-file diagnostics.
 *
 * @param reader - project file lookup and cached results of earlier reads
 * @param path - display path an import or the request names
 * @returns The script's project-index snapshot when it is a readable, within-budget script the index retains; otherwise undefined.
 */
function readGraphSource(reader: GraphSourceReader, path: string): ProjectSource | undefined {
  if (!reader.retained.has(path)) {
    const file = reader.sourceFile(path);
    reader.retained.set(path, file?.isScript ? graphProjectSource(file, reader.config) : undefined);
  }
  return reader.retained.get(path);
}

/**
 * Read one root script and keep its project-index snapshot when it is within the deep-scan budget and the index retains it.
 *
 * @param file - discovered root script to read from disk
 * @param config - scan configuration supplying deep-scan budget limits
 * @returns The script's snapshot, or undefined when it cannot be read, exceeds the budget, or the index does not retain it.
 */
function graphProjectSource(file: SourceFile, config: Config): ProjectSource | undefined {
  rootGraphSourceReads += 1;
  return readSupplementalProjectSource(file, config);
}

/**
 * Read one supplemental root script into a project-index snapshot without recording primary-scan diagnostics.
 *
 * @param file - Discovered script to read from disk.
 * @param config - Scan configuration supplying deep-scan budget limits.
 * @param excludeDecoratorLines - Exclude decorator-only lines when computing module shares. Import graphs need only the edges.
 * @returns The script snapshot when readable, within budget, and retained; otherwise undefined.
 */
function readSupplementalProjectSource(file: SourceFile, config: Config, excludeDecoratorLines = false): ProjectSource | undefined {
  try {
    const bytes = readFileSync(file.absolutePath);
    if (unreadableSource(file, bytes, [], [])) return undefined;
    const source = bytes.toString("utf8");
    if (deepScanBudgetDiagnostic(file, source, config) || !shouldRetainProjectSource(file, source)) return undefined;
    // Only decorators need a syntax tree to exclude their lines from the project totals.
    return projectSource(file, source, excludeDecoratorLines && source.includes("@") ? parseScript(file, source) : undefined);
  } catch {
    // A peer can disappear after discovery. Skip it here and leave read diagnostics for selected files to the primary scan.
    return undefined;
  }
}

// Test-visible read counter backing the reachable-files assertion; never drives behavior.
let rootGraphSourceReads = 0;

/**
 * Reads how many root scripts the cycle-context walk has read in this process; tests subtract before/after
 * snapshots to assert that a narrow run reads only the scripts its requested files reach.
 *
 * @returns Total number of files read by the root graph walk in this process.
 */
export function rootGraphSourceReadCount(): number {
  return rootGraphSourceReads;
}

/**
 * Check whether a circular-import finding lists a requested display path among its cycle members.
 * The scope contract falls back to the finding's path for a missing or non-array list; empty arrays and non-string members never match.
 *
 * @param finding - circular-import finding whose `metadata.files` or `filePath` is inspected
 * @param requestedFiles - set of display paths belonging to the scoped request
 * @returns True when at least one cycle member path is in requestedFiles; false otherwise.
 */
function circularImportFindingTouchesRequestedFile(finding: Finding, requestedFiles: Set<string>): boolean {
  const files = Array.isArray(finding.metadata.files) ? finding.metadata.files : [finding.filePath];
  return files.some((file) => typeof file === "string" && requestedFiles.has(file));
}

const RULE_IDS_BY_PILLAR = ruleIdsByPillar();
const COMPLEXITY_RULE_IDS = ruleIdsForPillar("complexity");
const DEAD_CODE_RULE_IDS = ruleIdsForPillar("dead-code");
const DOCUMENTATION_RULE_IDS = ruleIdsForPillar("documentation");
const MAINTAINABILITY_RULE_IDS = ruleIdsForPillar("maintainability");
const MODERNISATION_RULE_IDS = ruleIdsForPillar("modernisation");
const NAMING_RULE_IDS = ruleIdsForPillar("naming");
const SECURITY_RULE_IDS = ruleIdsForPillar("security");
const SENSITIVE_DATA_RULE_IDS = ruleIdsForPillar("sensitive-data");
const SIZE_RULE_IDS = ruleIdsForPillar("size");
const TEST_QUALITY_RULE_IDS = ruleIdsForPillar("test-quality");

const GITHUB_ACTIONS_RULE_IDS = [
  "security.github-actions-pull-request-target",
  "security.github-actions-remote-shell",
  "security.github-actions-secrets-in-pr",
  "security.github-actions-unpinned-action",
] as const;

const PROJECT_CONFIG_RULE_IDS = [
  "security.remote-install-script",
  "security.url-dependency",
  "waste.broad-runtime-version",
  "design.package-bin-missing",
  "design.package-bin-not-executable",
] as const;

// The size and complexity block rules, the only rules that also run on the measure-only callable forms.
const BLOCK_MEASURE_RULE_IDS = [
  "size.function-length",
  "size.parameter-count",
  "complexity.cyclomatic",
] as const;

const BLOCK_RULE_IDS = [
  ...BLOCK_MEASURE_RULE_IDS,
  "docs.missing-exported-function-doc",
  "docs.missing-internal-function-doc",
  "waste.useless-return",
] as const;

const PARAMETER_NAMING_RULE_IDS = [
  "naming.identifier-quality",
  "naming.short-variable",
] as const;

const DOCBLOCK_RULE_IDS = [
  "docs.missing-param-tag",
  "docs.missing-return-tag",
  "docs.stale-param-tag",
] as const;

// Every rule id `analyseCommentQualityRules` can emit - including `docs.fixture-purpose-missing`
// via `pushFixturePurposeFindings` - so the group gate never silences an enabled rule.
const COMMENT_QUALITY_RULE_IDS = [
  "docs.fixture-purpose-missing",
  "docs.missing-error-behavior-doc",
  "docs.missing-invariant-doc",
  "docs.missing-side-effect-doc",
  "docs.missing-why-for-complex-code",
  "docs.suppression-without-rationale",
  "docs.todo-without-tracking",
] as const;

const CLASS_RULE_IDS = [
  "docs.missing-public-doc",
  "naming.class-file-mismatch",
  "modernisation.readonly-property-candidate",
] as const;

const SECURITY_FLOW_RULE_IDS = [
  "security.dynamic-regexp",
  "security.open-redirect-candidate",
  "security.path-traversal-candidate",
  "security.ssrf-candidate",
  "security.unsafe-deserialization",
  "security.xxe-candidate",
] as const;

const LINE_RULE_IDS = [
  ...SECURITY_RULE_IDS,
  ...MAINTAINABILITY_RULE_IDS,
  ...MODERNISATION_RULE_IDS,
  ...NAMING_RULE_IDS,
];

const BLOCK_DEPENDENT_RULE_IDS = [
  ...BLOCK_RULE_IDS,
  ...PARAMETER_NAMING_RULE_IDS,
  ...TEST_QUALITY_RULE_IDS,
  ...COMMENT_QUALITY_RULE_IDS,
];

const TYPESCRIPT_RULE_IDS = [
  ...COMPLEXITY_RULE_IDS,
  ...DEAD_CODE_RULE_IDS,
  ...DOCUMENTATION_RULE_IDS,
  ...MAINTAINABILITY_RULE_IDS,
  ...MODERNISATION_RULE_IDS,
  ...NAMING_RULE_IDS,
  ...SECURITY_RULE_IDS,
  ...SIZE_RULE_IDS,
  ...TEST_QUALITY_RULE_IDS,
];

/**
 * Group rule ids from the public catalogue once so broad pass gates stay aligned with profiles.
 *
 * @returns Read-only map from each pillar to its catalogue rule ids.
 */
function ruleIdsByPillar(): ReadonlyMap<Pillar, readonly string[]> {
  const byPillar = new Map<Pillar, string[]>();
  for (const descriptor of ruleDescriptors()) {
    const ruleIds = byPillar.get(descriptor.pillar) ?? [];
    ruleIds.push(descriptor.ruleId);
    byPillar.set(descriptor.pillar, ruleIds);
  }
  return byPillar;
}

/**
 * Look up a precomputed pillar group from the catalogue index; missing groups are empty so callers stay branch-free.
 *
 * @param pillar - quality pillar whose registered rule ids are requested
 * @returns Array of rule ids for pillar, or an empty array when the pillar has none.
 */
function ruleIdsForPillar(pillar: Pillar): readonly string[] {
  return RULE_IDS_BY_PILLAR.get(pillar) ?? [];
}

/**
 * Check whether at least one rule in a group is active under the resolved configuration.
 *
 * @param config - scan configuration including profile defaults and explicit rule overrides
 * @param ruleIds - candidate rule identifiers to test
 * @returns True when any id in ruleIds is enabled by config; false when none are enabled or ruleIds is empty.
 */
function isAnyRuleEnabled(config: Config, ruleIds: readonly string[]): boolean {
  return ruleIds.some((ruleId) => ruleEnabled(config, ruleId));
}

/**
 * Check source text before deeper script passes so that text inputs are covered too. Keep the rule order stable for tied findings.
 *
 * @param file - input path for findings and script classification for the size check
 * @param source - raw text to measure or check for sensitive data, workflow and configuration issues
 * @param comments - comment records used to count substantive script lines
 * @param config - enables checks and supplies the size threshold and severity
 * @param findings - caller's array to append results to
 * @param parsed - shared script parse used to exclude decorator text. Without it, decorator-only lines count.
 * @returns Nothing. Appends size findings when enabled and text findings from each group with at least one enabled rule.
 */
function analyseTextRules(file: SourceFile, source: string, comments: readonly CommentRecord[], config: Config, findings: Finding[], parsed?: ParsedScript): void {
  // The file-length threshold applies to scripts because it measures code size. Other inputs still receive enabled text checks.
  // The size bands follow FAMILY-CONTRACT.md section 12 under Size and complexity findings in two bands.
  if (file.isScript && ruleEnabled(config, "size.file-length")) {
    const lines = substantiveLineCount(source, comments, parsed);
    const fileLengthThreshold = threshold(config, "size.file-length", 1000);
    if (lines > fileLengthThreshold) {
      const band = bandedFields(lines, fileLengthThreshold, ruleSeverity(config, "size.file-length", "error"), LOWER_BAND_FILE, SPLIT_FILE);
      findings.push(
        makeFinding({
          ruleId: "size.file-length",
          message: `File has ${lines} substantive lines, above the threshold of ${fileLengthThreshold}.`,
          filePath: file.displayPath,
          line: 1,
          severity: band.severity,
          pillar: "size",
          confidence: "high",
          remediation: band.remediation,
          metadata: { lines, threshold: fileLengthThreshold, limitBand: band.limitBand },
        }),
      );
    }
  }

  if (isAnyRuleEnabled(config, SENSITIVE_DATA_RULE_IDS)) {
    analyseSensitiveData(file, source, findings);
  }
  if (isAnyRuleEnabled(config, GITHUB_ACTIONS_RULE_IDS)) {
    analyseGithubActionsRules(file, source, findings);
  }
  if (isAnyRuleEnabled(config, PROJECT_CONFIG_RULE_IDS)) {
    analyseProjectConfigRules(file, source, findings);
  }
}

/**
 * Count nonblank lines after masking recorded comments and, when available, decorators, while skipping `#!` lines.
 * String text otherwise counts.
 *
 * @param source - raw script text to measure
 * @param comments - recorded comment spans replaced with spaces before counting
 * @param parsed - optional script parse enabling decorator masking; without it, decorator-only lines count
 * @returns Count of substantive lines, or 0 for empty source.
 */
function substantiveLineCount(source: string, comments: readonly CommentRecord[], parsed?: ParsedScript): number {
  const withoutComments = maskRecordedComments(source, comments);
  // Mask only the decorator spans so code sharing a line with a decorator still counts.
  // See FAMILY-CONTRACT.md section 12 under Code lines in every line count.
  const withoutDecorators = parsed ? maskDecorators(withoutComments, parsed) : withoutComments;
  return withoutDecorators
    .split(/\r?\n/)
    .filter((line) => isSubstantiveLine(line))
    .length;
}

/**
 * Replace comment text with spaces while retaining newlines and UTF-16 offsets from CommentRecord.
 *
 * @param source - original script text
 * @param comments - ordered comment spans whose non-newline characters are masked
 * @returns Source text with recorded comments blanked out and line structure preserved.
 */
function maskRecordedComments(source: string, comments: readonly CommentRecord[]): string {
  let cursor = 0;
  let masked = "";
  for (const comment of comments) {
    const end = comment.kind === "block" ? Math.min(source.length, comment.endIndex + 1) : comment.endIndex;
    masked += source.slice(cursor, comment.startIndex);
    masked += source.slice(comment.startIndex, end).replace(/[^\r\n]/g, " ");
    cursor = end;
  }
  return masked + source.slice(cursor);
}

/**
 * Test whether a line contributes to substantive code length.
 * A blank line and a `#!` interpreter line are free; a TypeScript private field such as `#count = 0;` still counts.
 *
 * @param line - single comment-masked and decorator-masked source line
 * @returns True when the trimmed line is non-empty and does not start with `#!`; false otherwise.
 */
function isSubstantiveLine(line: string): boolean {
  const trimmed = line.trim();
  return trimmed !== "" && !trimmed.startsWith("#!");
}

/**
 * Count logical lines in source without allocating a split array.
 *
 * @param source - text whose newline characters are counted
 * @returns Logical line count, where empty source is 1 and each trailing newline adds 1.
 */
function lineCount(source: string): number {
  let count = 1;
  for (let index = 0; index < source.length; index += 1) {
    if (source.charCodeAt(index) === 10) {
      count += 1;
    }
  }
  return count;
}

/**
 * Run enabled script checks in a stable order so that reports remain reproducible. Skip passes that require a parse when it is unavailable.
 *
 * @param file - script being checked and the path used in its findings
 * @param source - original script text used by lexical and text checks
 * @param comments - comment locations and text available to comment quality checks
 * @param config - selects rule passes and their settings
 * @param findings - caller's array to append script findings to
 * @param parsed - shared script parse when available for syntax-backed checks
 * @returns Nothing. Appends findings from enabled passes to the caller's array.
 */
function analyseTypeScriptRules(file: SourceFile, source: string, comments: readonly CommentRecord[], config: Config, findings: Finding[], parsed?: ParsedScript): void {
  if (!isAnyRuleEnabled(config, TYPESCRIPT_RULE_IDS)) {
    return;
  }
  const codeSource = maskNonCode(source);
  const blocks = isAnyRuleEnabled(config, BLOCK_DEPENDENT_RULE_IDS) ? functionBlocks(source, codeSource, parsed) : [];
  runRulePass(config, "docs.missing-file-overview", () => analyseFileOverviewDoc(file, source, findings, parsed));
  analyseBlocks(file, source, codeSource, blocks, config, findings, parsed);
  if (parsed && ruleEnabled(config, "test-quality.duplicate-test-body")) {
    analyseDuplicateTestGroups(file, parsed, findings);
  }
  // Callables only the size and complexity rules measure; the documentation and naming rules never see them.
  runRuleGroupPass(config, BLOCK_MEASURE_RULE_IDS, () => {
    if (parsed) {
      for (const block of measuredOnlyFunctionBlocks(source, codeSource, parsed)) {
        analyseBlockMeasures(blockRuleContext(file, block, config, findings));
      }
    }
  });
  runRulePass(config, "waste.unused-import", () => analyseUnusedImports(file, codeSource, source, findings, parsed, comments));
  runRuleGroupPass(config, LINE_RULE_IDS, () => analyseLineRules(file, source, codeSource, config, findings, comments, parsed));
  runRuleGroupPass(config, SECURITY_FLOW_RULE_IDS, () => analyseSecurityFlow(file, source, findings, parsed?.sourceFile));
  // The rubric rules need reliable AST positions. Errors on a clean parse reach the file scan so workers can retry.
  if (parsed && parsed.diagnostics.length === 0) {
    runRulePass(config, "waste.async-promise-executor", () => analysePromiseExecutors(file, parsed.sourceFile, findings));
    runRulePass(config, "security.jwt-verify-bypass", () => analyseJwtVerifyBypass(file, parsed.sourceFile, findings));
    runRulePass(config, "security.plaintext-transport-literal", () => analysePlaintextTransport(file, parsed.sourceFile, findings));
    runRulePass(config, "security.timing-safe-comparison", () => analyseTimingSafeComparison(file, parsed.sourceFile, findings));
  }
  runRulePass(config, "waste.unreachable-code", () => analyseUnreachable(file, findings, parsed));
  // Without a parse, skip docblock checks because they need reliable callable signatures.
  runRuleGroupPass(config, DOCBLOCK_RULE_IDS, () => {
    if (parsed) {
      const severities = ["advisory", "warning", "error"];
      const paramSeverity = ruleSeverity(config, "docs.missing-param-tag", "advisory");
      const returnSeverity = ruleSeverity(config, "docs.missing-return-tag", "advisory");
      analyseDocRules(file, findings, parsed, {
        paramTagEnabled: ruleEnabled(config, "docs.missing-param-tag"),
        paramTagFiltered: config.paramTagFiltered === true,
        returnTagEnabled: ruleEnabled(config, "docs.missing-return-tag"),
        returnTagStricter: severities.indexOf(returnSeverity) > severities.indexOf(paramSeverity),
        isParamTagEveryCallable: optionBoolean(config, "docs.missing-param-tag", "everyCallable", true),
        isReturnTagEveryCallable: optionBoolean(config, "docs.missing-return-tag", "everyCallable", true),
      });
    }
  });
  runRulePass(config, "docs.missing-interface-doc", () => analyseInterfaceDocs(file, source, codeSource, findings));
  runRuleGroupPass(config, COMMENT_QUALITY_RULE_IDS, () => analyseCommentQualityRules({ file, source, codeSource, blocks, comments, config, findings }));
  runRuleGroupPass(config, CLASS_RULE_IDS, () => analyseClassRules(file, source, codeSource, config, findings, parsed));
  runRulePass(config, "dead-code.unused-private-method", () => analyseDeadCode(file, codeSource, findings, parsed));
}

/**
 * Gate a single-rule pass on its enablement in config so disabled rules incur no execution cost.
 *
 * @param config - resolved scan configuration tested for rule enablement
 * @param ruleId - identifier of the rule guarded by this pass
 * @param action - callback executed only when config enables ruleId
 * @returns Nothing. Invokes action when ruleId is enabled; otherwise does nothing.
 */
function runRulePass(config: Config, ruleId: string, action: () => void): void {
  if (ruleEnabled(config, ruleId)) {
    action();
  }
}

/**
 * Gate a multi-rule pass so it runs only when at least one rule in the group is enabled.
 *
 * @param config - resolved scan configuration tested against the rule group
 * @param ruleIds - rule identifiers belonging to the pass
 * @param action - callback executed only when at least one id in ruleIds is enabled
 * @returns Nothing. Invokes action if any rule in ruleIds is enabled; otherwise does nothing.
 */
function runRuleGroupPass(config: Config, ruleIds: readonly string[], action: () => void): void {
  if (isAnyRuleEnabled(config, ruleIds)) {
    action();
  }
}

/**
 * Dispatch enabled rules for each parsed callable. Keep emission order stable because the report sort can preserve it for tied findings.
 *
 * @param file - source file whose path identifies the findings
 * @param source - original source text for test checks
 * @param codeSource - source with comments and literals masked for test checks
 * @param blocks - parsed callables to check
 * @param config - selects enabled rule groups and their settings
 * @param findings - caller's array to append rule results to
 * @param parsed - shared parse for resolving Vitest imports and local bindings
 * @returns Nothing. Appends enabled block, parameter naming and test findings to the caller's array.
 */
function analyseBlocks(file: SourceFile, source: string, codeSource: string, blocks: FunctionBlock[], config: Config, findings: Finding[], parsed?: ParsedScript): void {
  const shouldAnalyseBlockRules = isAnyRuleEnabled(config, BLOCK_RULE_IDS);
  const shouldAnalyseParameterNaming = isAnyRuleEnabled(config, PARAMETER_NAMING_RULE_IDS);
  const shouldAnalyseTestQuality = isAnyRuleEnabled(config, TEST_QUALITY_RULE_IDS);
  const variantFindings: Finding[] = [];
  const checkDiscarded = ruleEnabled(config, "test-quality.discarded-check");
  const assertions = parsed && source.includes("vitest") && (checkDiscarded || isAnyRuleEnabled(config, ["test-quality.loop-in-test", "test-quality.trivial-assertion"]))
    ? analyseVitestRegistrations(file, parsed.sourceFile, codeSource, variantFindings, blocks, checkDiscarded)
    : undefined;
  for (const block of blocks) {
    let context: BlockRuleContext | undefined;
    if (shouldAnalyseBlockRules) {
      context = blockRuleContext(file, block, config, findings);
      analyseBlockRules(context);
    }
    if (shouldAnalyseParameterNaming) {
      context ??= blockRuleContext(file, block, config, findings);
      pushParameterNamingFindings(context);
    }
    if (shouldAnalyseTestQuality && block.isTest) {
      analyseTestBlock(file, block, findings, { source, codeSource, startLine: 1 }, assertions?.get(block));
    }
  }
  findings.push(...variantFindings);
}

/**
 * The naming contract exempts local bindings, tests, recognized comparator pairs, and `TestContext` `t` parameters from short-name checks.
 * Placeholder checks still cover every parameter.
 *
 * @param context - callable and location to check, configured rules, and destination findings array
 * @returns Nothing. Appends applicable parameter-name findings to the caller's array.
 */
function pushParameterNamingFindings(context: BlockRuleContext): void {
  const line = context.block.declarationLine;
  const params = parameterNames(context.block.params);
  const hasLocallyBoundParameters = isLocallyBoundParameterOwner(context.block);
  const isTestSourceFile = isTestPath(context.file.displayPath);
  for (const parameter of params) {
    if (!hasLocallyBoundParameters && !isComparatorShortParameter(context, params, parameter.name) && !isTestContextShortParameter(parameter, isTestSourceFile)) {
      pushShortVariableAt(context.file, line, parameter.name, context.config, context.findings, "parameter");
    }
    pushIdentifierQualityAt(context.file, line, parameter.name, context.config, context.findings, "parameter");
  }
}

/**
 * Recognizes the standard `node:test` context parameter `t` so test helpers are not flagged as too short.
 * Matches when the parameter is named `t` and either lives in a test file or carries a `TestContext` type annotation.
 *
 * @param parameter - parsed parameter name and raw declaration text from the callable signature
 * @param isTestSourceFile - true when the enclosing file matches `isTestPath`
 * @returns True when parameter `t` qualifies for the test-context exemption; false for every other parameter.
 */
function isTestContextShortParameter(parameter: { name: string; raw: string }, isTestSourceFile: boolean): boolean {
  if (parameter.name !== "t") {
    return false;
  }
  return isTestSourceFile || /:\s*(?:import\([^)]+\)\.)?(?:[A-Za-z_$][A-Za-z0-9_$]*\.)?TestContext\b/.test(parameter.raw);
}

/**
 * Determine whether a callable's parameters are exempt from short-name checks as a test callback or local binding.
 * Exported bindings, declarations, methods, and unrecognized binding syntax remain covered.
 *
 * @param block - parsed function or callback block inspected for test status, export flag, and const/let binding
 * @returns True when block is a test callback or non-exported const/let-bound callable; false otherwise.
 */
function isLocallyBoundParameterOwner(block: FunctionBlock): boolean {
  if (block.isTest) {
    return true;
  }
  // An exported binding is the cross-file API this exemption exists to keep covered, so
  // `export const transform = (x) => ...` is judged like `export function transform(x)`.
  if (block.isExported) {
    return false;
  }
  const declarationOffset = block.declarationLine - block.startLine;
  const declarationLine = block.codeBody.split(/\r?\n/)[declarationOffset] ?? "";
  const bindingName = declarationLine.match(/\b(?:const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=/)?.[1];
  return bindingName === block.name;
}

/**
 * Check whether a parameter name qualifies for the conventional comparator exemption for the callable in context.
 * params must contain exactly `a` then `b`, and the callable's name or body must match comparator heuristics.
 *
 * @param context - callable block rule context supplying the enclosing callable's name and body
 * @param params - ordered parameter descriptors parsed from the callable signature
 * @param name - parameter name being evaluated for exemption
 * @returns True when name is `a` or `b` in an `(a, b)` comparator callable; false otherwise.
 */
function isComparatorShortParameter(context: BlockRuleContext, params: Array<{ name: string; raw: string }>, name: string): boolean {
  const names = params.map((parameter) => parameter.name);
  if (names.length !== 2 || names[0] !== "a" || names[1] !== "b" || (name !== "a" && name !== "b")) {
    return false;
  }
  return isComparatorCallable(context.block.name, context.block.codeBody);
}

/**
 * Test whether a callable's name or body matches comparator heuristics permitting conventional `(a, b)` parameters.
 * A dotted localeCompare matches with or without whitespace before the opening parenthesis, regardless of receiver or arguments.
 *
 * @param name - callable identifier tested against compare/Comparator/by naming prefixes
 * @param codeBody - comment-masked callable body tested for localeCompare or subtraction/comparison returns
 * @returns True when name or codeBody matches comparator heuristics; false otherwise.
 */
function isComparatorCallable(name: string, codeBody: string): boolean {
  return (
    /^(?:compare[A-Z0-9_]?|.*Comparator$|by[A-Z])/.test(name) ||
    /\.localeCompare\s*\(/.test(codeBody) ||
    /\breturn\s+a\b[\s\S]*?(?:-\s*b\b|[<>]=?\s*b\b)/.test(codeBody) ||
    /\breturn\s+b\b[\s\S]*?(?:-\s*a\b|[<>]=?\s*a\b)/.test(codeBody)
  );
}
