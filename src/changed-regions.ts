// Selects the findings that belong to a user's Git changes, patch, or explicit line ranges.
//
// Use `analyse --diff staged` to review the next commit, or `--changed-ranges` for specific lines.
// The analyser can read unchanged files for project context without counting them as changed.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, isAbsolute, join, relative, sep } from "node:path";
import { cwd } from "node:process";
import { functionBlocks } from "./blocks.ts";
import {
  consumeBinaryBlocks,
  decodeGitPath,
  diffPath,
  INVALID_PATCH_MESSAGE,
  isBinaryMarker,
  isMnemonicPrefixGitHeader,
  reversedGitHeaderPaths,
  isSafeRelativePatchPath,
  isValidGitMode,
  parseGitHeaderPaths,
  sameGitHeaderPath,
  stepMetadataHeader,
} from "./changed-regions-binary.ts";
import { displayPath, linkedFileNames, pathLeavingProject, pathMatches, requestedFiles, type SourceFile } from "./discovery.ts";
import { conflictedFiles, hasGitHead, pathsWithout } from "./findings-helpers.ts";
import type { ParsedScript } from "./parsed-script.ts";
import { maskNonCode } from "./source-text.ts";
import type { AnalysisOptions, ChangedScopeMode, Finding, RunDiagnostic } from "./types.ts";

const syntax = createRequire(import.meta.url)("typescript") as typeof import("typescript");

/**
 * Signals that Gruff could not read the lines the user asked to review.
 *
 * For example, a mistyped revision makes `analyse --since` fail with a `changed-region` diagnostic.
 * Hooks can show the same diagnostic when an edit could not be reviewed.
 */
export class ChangedRegionError extends Error {}

// The diagnostic type both the hook and `analyse` give a ChangedRegionError.
export const CHANGED_REGION_DIAGNOSTIC_TYPE = "changed-region";

// Inclusive line range from a changed hunk or explicit `--changed-ranges` input.
export interface ChangedRange {
  start: number;
  end: number;
}

// The analyser uses this selection to narrow the files it reads and then filter findings by file, symbol or line.
export interface ChangedRegionScope {
  mode: ChangedScopeMode;
  rangesByFile: Map<string, ChangedRange[]>;
  wholeFiles: Set<string>;
  // A file that only lost lines still belongs in file scope even though it has no new lines to match.
  // A deleted file has no destination and contributes only its prior path to removedFiles.
  changedFiles: Set<string>;
  /** Prior paths of deletions and renames, used only to reconstruct project-level comparisons. */
  removedFiles?: Set<string>;
  /** New files and rename or copy destinations. A piped patch has no earlier version, so only these can show a whole-file finding. */
  introducedFiles?: Set<string>;
  explicitRanges?: ChangedRange[];
}

// Source text paired with discovery metadata so findings can be expanded to symbols.
interface SourceSnapshot {
  file: SourceFile;
  source: string;
  parsed?: ParsedScript;
}

// Named source span used to keep symbol-scope findings when their declaration overlaps a hunk.
interface DeclarationRegion {
  name: string;
  start: number;
  end: number;
  typeDeclaration?: boolean;
}

// Mutable state for the current file while walking a unified diff line by line.
interface DiffParseState {
  currentFile: string | undefined;
  wholeFile: boolean;
  sectionDeleted: boolean;
  renameTarget: string | undefined;
  targetLine: number | undefined;
  prefix: string;
  prependPrefix: string;
  oldLinesRemaining: number;
  newLinesRemaining: number;
  gitHeader: string | undefined;
  filePair: boolean;
  // Hold the source path between the --- and +++ headers in case the destination is /dev/null.
  oldPath: string | undefined;
  // A section can still need a path or hunk even when no earlier metadata promised a content change.
  pending: boolean;
  // Only an addition or deletion can finish with an empty blob ID. An edit still needs a hunk or binary marker.
  pendingContent: "addition" | "deletion" | "edit" | undefined;
  change: boolean;
}

const FILE_WIDE_RULE_IDS = new Set(["design.large-module-concentration", "docs.missing-file-overview", "size.file-length"]);

// Project-relationship rules anchor one canonical file but relate every member in `metadata.files`,
// so changed-region attribution must consult the member list, not only the anchor `filePath`.
const PROJECT_RELATIONSHIP_RULE_IDS = new Set(["design.circular-import"]);

/**
 * Resolves the changed lines requested for `analyse` or a hook.
 * Explicit ranges take priority, then supplied patch text, then `--since` or `--diff`.
 *
 * @param options - Analysis options carrying changed-range, patch, `--since`, `--diff`, and scope selectors.
 * @param projectRoot - Working directory used when running Git comparisons; defaults to the current working directory.
 * @param ignoredPaths - Config exclusions that also apply to disk reads for nested patch resolution.
 * @returns Scope describing the requested changes, or undefined when the user asks for a full scan.
 * @throws {ChangedRegionError} When a range, patch input, or Git comparison cannot be read.
 */
export function changedRegionScope(options: AnalysisOptions, projectRoot = cwd(), ignoredPaths: string[] = []): ChangedRegionScope | undefined {
  // Editor integrations can specify the exact line ranges the user edited.
  if (options.changedRanges !== undefined) {
    return { mode: options.changedScope, rangesByFile: new Map(), wholeFiles: new Set(), changedFiles: new Set(), explicitRanges: parseChangedRanges(options.changedRanges) };
  }
  // An empty supplied patch means nothing changed and still takes priority over Git selectors; text that is not a patch is refused.
  if (options.diffPatch !== undefined) {
    const trimmed = options.diffPatch.trim();
    if (trimmed) {
      assertStdinPatchPathsSafe(options.diffPatch);
    }
    const mapping = trimmed ? resolveStdinPathMapping(options.diffPatch, projectRoot, ignoredPaths) : { prefix: "", prependPrefix: "" };
    return nameLinkedFilesAsTyped(parseUnifiedDiff(options.diffPatch, options.changedScope, mapping), options.paths, projectRoot);
  }
  // A commit range lets a user see findings introduced since a known revision; `--since` always names a Git ref, never a diff mode keyword.
  if (options.since) {
    return nameLinkedFilesAsTyped(gitDiffScope(options.since, options, projectRoot, false), options.paths, projectRoot);
  }
  // A named diff compares the requested part of the checkout, unless `--diff-base` explicitly named a Git ref.
  if (options.diff) {
    // A lone dash expects patch text from stdin, supplied by the CLI before the scan.
    if (options.diff === "-") {
      throw new ChangedRegionError("--diff - requires diffPatch input; the CLI reads stdin before analysis.");
    }
    return nameLinkedFilesAsTyped(gitDiffScope(options.diff, options, projectRoot, options.isDiffExplicitRef !== true), options.paths, projectRoot);
  }
  return undefined;
}

/**
 * Gives each changed file that a requested path reaches through a link the name the scan reports it under.
 * Git and patches list only real names, so without this a linked file would pass with its changes unchecked.
 *
 * @param scope - Changes read from Git or a patch. Mutated to add the linked names beside the real ones.
 * @param paths - Requested scan paths, which may name a link or go through one.
 * @param projectRoot - Scan root that both kinds of name are relative to.
 * @returns The same scope.
 */
function nameLinkedFilesAsTyped(scope: ChangedRegionScope, paths: string[], projectRoot: string): ChangedRegionScope {
  for (const [linkedName, file] of linkedFileNames(projectRoot, paths, [...scope.changedFiles])) {
    const ranges = scope.rangesByFile.get(file);
    scope.changedFiles.add(linkedName);
    if (scope.wholeFiles.has(file)) scope.wholeFiles.add(linkedName);
    if (scope.introducedFiles?.has(file)) scope.introducedFiles.add(linkedName);
    if (ranges) scope.rangesByFile.set(linkedName, ranges);
  }
  return scope;
}

/**
 * Refuses a diff scan that would read a file through a link leaving the project. Neither Git nor a patch lists its changes under a project name,
 * so the scan would pass a changed file that nobody checked. An ignored or unsupported file is never scanned and leaves no such gap.
 *
 * @param files - Discovered files before the diff narrows them.
 * @param options - Scan options holding the requested paths and any supplied patch.
 * @param projectRoot - Scan root that requested paths are relative to.
 * @param scope - Resolved changes. An unscoped scan, explicit ranges and a patch that changes no files need no refusal.
 * @returns Nothing. Returns cleanly when every scanned path stays inside the project.
 * @throws {ChangedRegionError} When a requested path named inside the project leads to a scanned file outside it.
 */
export function refuseLinksLeavingProject(files: SourceFile[], options: AnalysisOptions, projectRoot: string, scope: ChangedRegionScope | undefined): void {
  if (!scope || scope.explicitRanges !== undefined || (options.diffPatch !== undefined && scope.changedFiles.size === 0)) return;
  const path = pathLeavingProject(projectRoot, options.paths, files);
  if (path !== undefined) throw new ChangedRegionError(`${path} links outside the project, so its changes cannot be read; pass its real path.`);
}

// Diagnostic types about one analysed file's content or readability, including a suppression comment that names an unknown rule.
//
// Under diff filtering these are kept only for changed target files.
// Operational diagnostics such as missing paths or history errors always stay, because they describe the request rather than an unchanged file.
const FILE_CONTENT_DIAGNOSTIC_TYPES = new Set(["bounded-deep-scan", "parse-error", "read-error", "suppression-unknown-rule"]);

/**
 * Filters run diagnostics to changed target files when a diff scope is active.
 * Operational diagnostics and diagnostics without a file path always remain.
 *
 * @param diagnostics - Run diagnostics emitted during analysis.
 * @param scope - Active changed-region scope, or undefined for an unscoped run.
 * @returns Input diagnostics unchanged for unscoped or explicit-range runs, or diff-filtered diagnostics keeping changed-file content errors.
 */
export function filterScopedDiagnostics(diagnostics: RunDiagnostic[], scope: ChangedRegionScope | undefined): RunDiagnostic[] {
  if (!scope || scope.explicitRanges !== undefined) {
    return diagnostics;
  }
  return diagnostics.filter((diagnostic) => {
    // Operational diagnostics (missing-path, history-error) describe the request, not file content.
    if (!diagnostic.filePath || !FILE_CONTENT_DIAGNOSTIC_TYPES.has(diagnostic.diagnosticType)) {
      return true;
    }
    return scope.changedFiles.has(diagnostic.filePath) || scope.wholeFiles.has(diagnostic.filePath);
  });
}

/**
 * Filters findings against the active changed-region scope, using sources to resolve declarations for symbol scope.
 * The invariant is that kept plus suppressed equals the input total when a scope is provided.
 *
 * @param findings - Candidate findings from the full analysis pass.
 * @param scope - Active changed-region scope, or undefined when no filtering is requested.
 * @param sources - Snapshot lookup by file path used to resolve enclosing declarations in symbol scope.
 * @returns Kept findings with suppressedCount when scoped, or the original findings with suppressedCount absent when unscoped.
 */
export function filterChangedFindings(
  findings: Finding[],
  scope: ChangedRegionScope | undefined,
  sources: Map<string, SourceSnapshot>,
): { findings: Finding[]; suppressedCount?: number } {
  if (!scope) {
    return { findings };
  }
  const declarationsByFile = new Map<string, DeclarationRegion[]>();
  const kept: Finding[] = [];
  let suppressedCount = 0;
  for (const finding of findings) {
    if (isFindingInChangedScope(finding, scope, sources, declarationsByFile)) {
      kept.push(finding);
    } else {
      suppressedCount += 1;
    }
  }
  return { findings: kept, suppressedCount };
}

/**
 * Determines whether scope keeps a finding by relationship member, whole file, hunk overlap, or enclosing declaration under the gate contract.
 * Hunk checks use line 1 for an absent start and the start for an absent end; empty ranges disable hunk and symbol matches.
 *
 * @param finding - Finding to evaluate against the active scope.
 * @param scope - Active changed-region selection rules and file ranges.
 * @param sources - Snapshot lookup used to read script sources on declaration cache misses.
 * @param declarationsByFile - Mutates this per-file declaration cache on misses to avoid rebuilding spans during symbol widening.
 * @returns True when the finding belongs in the changed scope under the gate contract; otherwise false.
 */
function isFindingInChangedScope(
  finding: Finding,
  scope: ChangedRegionScope,
  sources: Map<string, SourceSnapshot>,
  declarationsByFile: Map<string, DeclarationRegion[]>,
): boolean {
  if (PROJECT_RELATIONSHIP_RULE_IDS.has(finding.ruleId)) {
    return projectRelationshipTouchesChange(finding, scope);
  }
  if (scope.wholeFiles.has(finding.filePath)) {
    return true;
  }
  // File scope runs before line checks so deletion-only edits still count. Explicit ranges make every selected file eligible.
  if (scope.mode === "file") {
    return scope.explicitRanges !== undefined || scope.changedFiles.has(finding.filePath);
  }
  const changedRanges = rangesForFindingFile(scope, finding.filePath);
  if (changedRanges.length === 0) {
    return false;
  }
  const findingRange = { start: finding.line ?? 1, end: finding.endLine ?? finding.line ?? 1 };
  if (overlapsAny(findingRange, changedRanges)) {
    return true;
  }
  return symbolScopeWidensFinding(finding, scope, sources, declarationsByFile, changedRanges);
}

/**
 * Checks whether symbol scope widens to keep a finding because its enclosing declaration overlaps changedRanges.
 * The invariant is that file-wide findings and findings without a resolvable declaration never widen.
 *
 * @param finding - Finding outside direct hunk ranges to test for declaration-level widening.
 * @param scope - Active changed-region scope whose mode must be `symbol` for widening to apply.
 * @param sources - Snapshot lookup used to load scripts when resolving declarations.
 * @param declarationsByFile - Mutates this per-file declaration cache on misses while resolving the enclosing declaration.
 * @param changedRanges - Changed line ranges for the finding's file.
 * @returns True when symbol scope keeps the finding because its enclosing declaration overlaps changedRanges; otherwise false.
 */
function symbolScopeWidensFinding(
  finding: Finding,
  scope: ChangedRegionScope,
  sources: Map<string, SourceSnapshot>,
  declarationsByFile: Map<string, DeclarationRegion[]>,
  changedRanges: ChangedRange[],
): boolean {
  if (scope.mode !== "symbol" || isFileWideFinding(finding)) {
    return false;
  }
  const declaration = enclosingDeclaration(finding, sources, declarationsByFile);
  return declaration !== undefined && overlapsAny(declaration, changedRanges);
}

/**
 * Checks whether a finding is a file-wide rule anchored at explicit line 1 so the symbol-scope invariant prevents widening.
 * An absent line leaves the finding eligible for ordinary symbol-scope checks.
 *
 * @param finding - Finding whose rule ID and line anchor are checked.
 * @returns True when a `FILE_WIDE_RULE_IDS` finding has an explicit line 1 anchor; otherwise false.
 */
function isFileWideFinding(finding: Finding): boolean {
  return FILE_WIDE_RULE_IDS.has(finding.ruleId) && finding.line === 1;
}

/**
 * Applies the project-relationship scope contract using the files that participate in the change.
 *
 * @param finding - relationship to check. Uses its path if no member array exists. An empty member array matches neither file set.
 * @param scope - selection whose whole-file and changed-file sets identify participating members
 * @returns True for explicit ranges because they apply to every selected file, or if a member is in either file set. Otherwise false.
 */
function projectRelationshipTouchesChange(finding: Finding, scope: ChangedRegionScope): boolean {
  if (scope.explicitRanges !== undefined) {
    return true;
  }
  const files = Array.isArray(finding.metadata.files) ? finding.metadata.files : [finding.filePath];
  return files.some((file) => typeof file === "string" && (scope.wholeFiles.has(file) || scope.changedFiles.has(file)));
}

/**
 * Resolves the changed line ranges applicable to a finding's file under the scope contract.
 * Explicit ranges take precedence because they apply to every selected file; an empty list leaves range checks with no target span.
 *
 * @param scope - Active changed-region scope holding explicit ranges and per-file hunk ranges.
 * @param filePath - Path of the finding's file to look up when explicit ranges are absent.
 * @returns Explicit ranges if configured, otherwise the hunk ranges for filePath or an empty list.
 */
function rangesForFindingFile(scope: ChangedRegionScope, filePath: string): ChangedRange[] {
  return scope.explicitRanges ?? scope.rangesByFile.get(filePath) ?? [];
}

/**
 * Finds the narrowest declaration around the finding's line, preferring matching symbols for a stable choice.
 * An absent line means line 1; fills declarationsByFile on a cache miss to avoid rebuilding declaration spans.
 *
 * @param finding - Finding whose file, symbol name, and line anchor locate the enclosing declaration.
 * @param sources - Snapshot lookup used to verify script status and retrieve source text on cache misses.
 * @param declarationsByFile - Mutates this per-file declaration cache on misses.
 * @returns Narrowest enclosing declaration region, or undefined when no script or enclosing declaration is available.
 */
function enclosingDeclaration(
  finding: Finding,
  sources: Map<string, SourceSnapshot>,
  declarationsByFile: Map<string, DeclarationRegion[]>,
): DeclarationRegion | undefined {
  const source = sources.get(finding.filePath);
  if (!source?.file.isScript) {
    return undefined;
  }
  let declarations = declarationsByFile.get(finding.filePath);
  if (!declarations) {
    declarations = declarationRegions(source.source, source.parsed);
    declarationsByFile.set(finding.filePath, declarations);
  }
  const line = finding.line ?? 1;
  // Over-budget files have no member tree. Only a finding anchored on the type header can safely claim its full body.
  const enclosing = declarations.filter(region => line >= region.start && line <= region.end
    && (source.parsed || !region.typeDeclaration || line === region.start));
  const named = enclosing.filter(region => region.name === finding.symbol && (!region.typeDeclaration || line === region.start));
  const candidates = named.length > 0 ? named : enclosing;
  return candidates.sort((left, right) => (left.end - left.start) - (right.end - right.start))[0];
}

/**
 * Collects callable, type and member declarations for symbol scoping.
 * Without the optional shared parse, function spans come from the text-based block scan instead of syntax nodes.
 *
 * @param source - Full file text to scan for function, class, and interface declarations.
 * @param parsed - Optional shared parse supplying syntax for function spans when available.
 * @returns Combined declaration regions across functions, classes, and interfaces.
 */
function declarationRegions(source: string, parsed?: ParsedScript): DeclarationRegion[] {
  const codeSource = maskNonCode(source);
  return [
    ...functionBlocks(source, codeSource, parsed).map((block) => ({
      name: block.name,
      start: block.startLine,
      end: block.startLine + block.lineCount - 1,
    })),
    ...classLikeRegions(codeSource),
    ...memberRegions(parsed),
  ];
}

/**
 * Read field initializers and complete interface signatures from the tree shared with analysis.
 * @param parsed - syntax for this file when it was within the structural scan budget
 * @returns one inclusive line range for each class field and interface member
 */
function memberRegions(parsed?: ParsedScript): DeclarationRegion[] {
  const regions: DeclarationRegion[] = [];
  if (!parsed) return regions;
  const file = parsed.sourceFile;
  /**
   * Record the full member span, including unnamed index and call signatures.
   * @param node - current node in the shared syntax tree
   * @returns Nothing. Adds member ranges encountered below this node.
   */
  function visit(node: import("typescript").Node): void {
    if (syntax.isPropertyDeclaration(node) || (node.parent && syntax.isInterfaceDeclaration(node.parent) && syntax.isTypeElement(node))) {
      regions.push({
        name: node.name?.getText(file) ?? "",
        start: file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1,
        end: file.getLineAndCharacterOfPosition(node.getEnd() - 1).line + 1,
      });
    }
    node.forEachChild(visit);
  }
  file.forEachChild(visit);
  return regions;
}

/**
 * Extracts named class and interface line spans from masked source text, covering declarations outside the function-block scan.
 *
 * @param codeSource - Source text with comments and non-code literals masked out.
 * @returns Named declaration regions for matched class and interface declarations.
 */
function classLikeRegions(codeSource: string): DeclarationRegion[] {
  const lines = codeSource.split(/\r?\n/);
  const regions: DeclarationRegion[] = [];
  lines.forEach((line, index) => {
    const match = line.match(/^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?(?:class|interface)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b/);
    if (!match?.[1]) {
      return;
    }
    regions.push({ name: match[1], start: index + 1, end: bracedRegionEnd(lines, index), typeDeclaration: true });
  });
  return regions;
}

/**
 * Estimates a class or interface's one-based closing line by counting braces from the zero-based declaration startIndex.
 * If no closing brace balances the declaration, returns its one-based starting line.
 *
 * @param lines - Masked source lines split at line breaks.
 * @param startIndex - Zero-based line index where the class or interface declaration starts.
 * @returns One-based closing line number, or the starting line when braces never balance.
 */
function bracedRegionEnd(lines: string[], startIndex: number): number {
  let depth = 0;
  let hasSeenOpen = false;
  for (let index = startIndex; index < lines.length; index += 1) {
    for (const character of lines[index] ?? "") {
      if (character === "{") {
        depth += 1;
        hasSeenOpen = true;
      } else if (character === "}") {
        depth -= 1;
      }
    }
    if (hasSeenOpen && depth <= 0) {
      return index + 1;
    }
  }
  return startIndex + 1;
}

/**
 * Checks whether a finding or declaration span intersects any changed hunk.
 *
 * @param range - Inclusive one-based line span to test.
 * @param changedRanges - Changed line ranges for the target file.
 * @returns True when range overlaps at least one entry in changedRanges; otherwise false.
 */
function overlapsAny(range: ChangedRange, changedRanges: ChangedRange[]): boolean {
  return changedRanges.some((changedRange) => rangesOverlap(range, changedRange));
}

/**
 * Performs an inclusive range overlap test for one-based source line numbers.
 *
 * @param left - First inclusive line range.
 * @param right - Second inclusive line range.
 * @returns True when left and right share at least one line; otherwise false.
 */
function rangesOverlap(left: ChangedRange, right: ChangedRange): boolean {
  return left.start <= right.end && right.start <= left.end;
}

/**
 * Parses sorted, merged line ranges from comma-separated CLI text, skipping blank entries.
 *
 * @param rawRanges - Comma-separated `--changed-ranges` input text.
 * @returns Sorted, merged inclusive line ranges.
 * @throws {ChangedRegionError} When no ranges remain or a nonblank entry is outside the valid N or N-M syntax or bounds.
 */
function parseChangedRanges(rawRanges: string): ChangedRange[] {
  const ranges = rawRanges
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean)
    .map(parseChangedRange);
  if (ranges.length === 0) {
    throw new ChangedRegionError("--changed-ranges must include at least one range such as 3-3 or 8-10");
  }
  return mergeRanges(ranges);
}

/**
 * Parses inclusive line bounds for one `--changed-ranges` entry, using a single number for both bounds.
 *
 * @param rawRange - Trimmed single range token in N or N-M form.
 * @returns Inclusive start and end line numbers for the entry.
 * @throws {ChangedRegionError} When the entry is not N or N-M digits, starts below 1, or ends before it starts.
 */
function parseChangedRange(rawRange: string): ChangedRange {
  const match = rawRange.match(/^(\d+)(?:-(\d+))?$/);
  if (!match?.[1]) {
    throw new ChangedRegionError(`invalid --changed-ranges entry: ${rawRange}`);
  }
  const start = Number(match[1]);
  const end = Number(match[2] ?? match[1]);
  if (start < 1 || end < start) {
    throw new ChangedRegionError(`invalid --changed-ranges entry: ${rawRange}`);
  }
  return { start, end };
}

/**
 * Builds a changed-region scope from Git diff output, reading paths relative to the scan directory so nested scans match findings.
 * Working-tree mode combines staged, unstaged, and non-ignored untracked changes for a review of all local edits.
 *
 * @param mode - Diff selector: `staged`, `unstaged`, `working-tree` (when `allowDiffModes` is true), or a Git revision expression.
 * @param options - Analysis options that supply the settings below.
 * @param options.changedScope - Attribution mode carried onto the resulting scope for downstream filtering.
 * @param options.paths - Requested files and folders. Only a conflict in one of them stops `staged`.
 * @param options.workingTreeCommit - Pinned HEAD for a size comparison, omitted for ordinary working-tree diffs.
 * @param projectRoot - Directory passed to Git so reported paths remain relative to the scan root.
 * @param allowDiffModes - true lets `staged`, `unstaged` and `working-tree` pick a mode; false (`--since`, `--diff-base`) reads them as Git refs
 * @returns Scope populated with changed files, whole files, and per-file hunk ranges.
 * @throws {ChangedRegionError} When Git cannot read the changes, or `staged` is asked for while a requested file has a merge conflict.
 */
function gitDiffScope(mode: string, { changedScope, paths, workingTreeCommit }: AnalysisOptions, projectRoot: string, allowDiffModes: boolean): ChangedRegionScope {
  /**
   * Runs `git diff` with paths relative to the selected project so a scan launched from a parent directory sees the right edits.
   * The user's Git config must not change the patch: a textconv driver diffs converted text, which can hide an edit or move its lines,
   * and `diff.mnemonicPrefix` or `diff.noprefix` replaces the `a/` and `b/` prefixes that the path reader strips.
   *
   * @param extra - Additional Git diff flags or revision arguments appended to the base command.
   * @returns Parsed changed-region scope from the resulting unified diff output.
   */
  const readDiff = (extra: string[]) => parseUnifiedDiff(
    gitOutput(["-c", "core.quotepath=false", "diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", "--relative", ...extra], projectRoot),
    changedScope,
  );
  // Mode keywords apply only to --diff; --since and --diff-base treat the value as a Git ref, even a branch named staged.
  if (allowDiffModes) {
    // Staged mode reviews the contents selected for the next commit.
    // Without HEAD every staged file is new, so whole-file coverage needs no renumbering.
    if (mode === "staged") {
      const conflicted = conflictedFiles(projectRoot);
      const requested = requestedFiles(conflicted, paths, projectRoot);
      // The index holds two or three versions of a conflicted file, so there is no staged version to check.
      if (requested.length) throw new ChangedRegionError(`staged changes cannot be checked while merge conflicts remain in ${requested.join(", ")}; resolve and stage them, or use --diff unstaged`);
      // Naming the folder stops Git 2.43 from crashing on `--cached --relative` while a file outside it has a merge conflict.
      const others = pathsWithout(conflicted);
      const staged = readDiff(["--cached", ...others]);
      return hasGitHead(projectRoot) ? stagedInWorkingTreeLines(staged, readDiff(["HEAD", ...others]), readDiff(others)) : staged;
    }
    // Unstaged mode reviews changes made since the last staging operation.
    if (mode === "unstaged") {
      const conflicted = conflictedFiles(projectRoot);
      // Git describes a conflicted file against both sides at once, which is not a line patch, so check that file whole.
      const edited = readDiff(pathsWithout(conflicted));
      return conflicted.size ? mergeScopes([edited, { ...edited, wholeFiles: conflicted, changedFiles: conflicted }], changedScope) : edited;
    }
    // Size comparisons reuse the commit pinned before scanning. Other working-tree reviews compare tracked files with HEAD.
    // Before the first commit, Git reports staged and unstaged edits separately. Untracked files always need their own lookup.
    if (mode === "working-tree") {
      const trackedScopes = workingTreeCommit || hasGitHead(projectRoot)
        ? [readDiff([workingTreeCommit ?? "HEAD", "--"])]
        : [readDiff(["--cached"]), readDiff([])];
      return mergeScopes([...trackedScopes, untrackedFileScope(changedScope, projectRoot)], changedScope);
    }
  }
  // Trailing `--` forces Git to interpret `mode` strictly as a revision expression rather than a path when the ref is missing.
  return readDiff(["--end-of-options", mode, "--"]);
}

/**
 * Renumbers staged ranges in working-tree lines, because the scan reads the working tree while `git diff --cached` numbers the index.
 * For example, two unstaged lines inserted above a staged line 20 move it to line 22, which an index range would miss.
 * A staged line counts when it is new since HEAD and the unstaged edit did not add it; one an unstaged edit rewrote drops out.
 *
 * @param staged - `git diff --cached` scope, which decides the changed files and whole files a staged review covers
 * @param sinceHead - `git diff HEAD` scope: lines new since HEAD, numbered in the working tree
 * @param unstaged - `git diff` scope: lines the unstaged edit added, numbered in the working tree
 * @returns The staged scope in working-tree lines, newly staged files with unstaged edits included; a file with no surviving line gets no ranges.
 */
function stagedInWorkingTreeLines(staged: ChangedRegionScope, sinceHead: ChangedRegionScope, unstaged: ChangedRegionScope): ChangedRegionScope {
  const rangesByFile = new Map<string, ChangedRange[]>();
  const wholeFiles = new Set<string>();
  for (const file of staged.wholeFiles) {
    const unstagedRanges = unstaged.rangesByFile.get(file);
    if (!unstagedRanges || unstagedRanges.length === 0) {
      wholeFiles.add(file);
      continue;
    }
    const ranges = subtractRanges([{ start: 1, end: Number.MAX_SAFE_INTEGER }], unstagedRanges);
    if (ranges.length > 0) {
      rangesByFile.set(file, ranges);
    }
  }
  for (const file of staged.rangesByFile.keys()) {
    // A staged rename that unstaged edits pushed past Git's rename threshold reads as a new file since HEAD, so every line is new.
    const newSinceHead = sinceHead.wholeFiles.has(file) ? [{ start: 1, end: Number.MAX_SAFE_INTEGER }] : sinceHead.rangesByFile.get(file) ?? [];
    const ranges = subtractRanges(newSinceHead, unstaged.rangesByFile.get(file) ?? []);
    // A staged hunk whose lines an unstaged edit replaced leaves nothing staged in the working tree to review.
    if (ranges.length > 0) {
      rangesByFile.set(file, ranges);
    }
  }
  return { ...staged, wholeFiles, rangesByFile };
}

/**
 * Removes every line covered by `removed` from `ranges`, splitting a range when a removed block falls inside it.
 *
 * @param ranges - sorted, merged inclusive ranges to keep lines from
 * @param removed - sorted, merged inclusive ranges whose lines are taken out
 * @returns Sorted inclusive ranges holding the lines of `ranges` outside `removed`; empty when every line is removed.
 */
function subtractRanges(ranges: ChangedRange[], removed: ChangedRange[]): ChangedRange[] {
  const kept: ChangedRange[] = [];
  for (const range of ranges) {
    let start = range.start;
    for (const cut of removed) {
      // A removed block entirely before the remaining span, or after the range, leaves it whole.
      if (cut.end < start || cut.start > range.end) {
        continue;
      }
      if (cut.start > start) {
        kept.push({ start, end: cut.start - 1 });
      }
      start = cut.end + 1;
    }
    if (start <= range.end) {
      kept.push({ start, end: range.end });
    }
  }
  return kept;
}

// Git header lines that record a change without a text hunk: a new, deleted or mode-changed file, a rename or copy, or a binary file.
const GIT_METADATA_PREFIXES = ["new file mode ", "deleted file mode ", "new mode ", "rename to ", "copy to "];
// Git can abbreviate the empty blob ID in either repository object format.
const EMPTY_BLOBS = ["sha1", "sha256"].map(algorithm => createHash(algorithm).update("blob 0\0").digest("hex"));

/**
 * Spawns Git in the selected scan directory to interpret repository-relative stdin headers.
 * @param projectRoot - Directory passed to git rev-parse.
 * @returns The repository-relative directory prefix, or an empty string for a standalone patch.
 */
function gitPrefix(projectRoot: string): string {
  try {
    return execFileSync("git", ["rev-parse", "--show-prefix"], { cwd: projectRoot, stdio: ["ignore", "pipe", "ignore"], encoding: "utf8" }).replace(/\r?\n$/, "");
  } catch {
    // A standalone patch can be checked outside a Git checkout. Its paths then start at the scan directory.
    return "";
  }
}

/**
 * Spawns Git in the selected scan directory to locate the repository root directory.
 *
 * @param projectRoot - Directory passed to git rev-parse.
 * @returns Absolute repository root directory, or an empty string outside a Git checkout.
 */
function gitTopLevel(projectRoot: string): string {
  try {
    return execFileSync("git", ["rev-parse", "--show-toplevel"], { cwd: projectRoot, stdio: ["ignore", "pipe", "ignore"], encoding: "utf8" }).replace(/\r?\n$/, "");
  } catch {
    return "";
  }
}

/**
 * Fails closed when a non-empty stdin patch is reversed, names an escaping/absolute path or has unmapped `diff.mnemonicPrefix` headers.
 *
 * @param diffText - Non-empty unified diff text supplied on stdin.
 * @returns Nothing. Returns cleanly when all header paths stay inside the root and avoid mnemonic prefixes.
 * @throws {ChangedRegionError} When a header path escapes the project root or uses mnemonic or reversed prefixes.
 */
function assertStdinPatchPathsSafe(diffText: string): void {
  const evidence = extractStdinRootEvidence(diffText);
  if (evidence.sawReversedPrefix) {
    throw new ChangedRegionError("stdin patch is reversed; pipe git diff --src-prefix=a/ --dst-prefix=b/ without -R, or swap the two revisions.");
  }
  if (evidence.sawMnemonicPrefix) {
    throw new ChangedRegionError(
      "stdin patch uses Git's mnemonic path prefixes (diff.mnemonicPrefix); pipe the output of git diff --src-prefix=a/ --dst-prefix=b/ instead.",
    );
  }
  for (const path of evidence.allPaths) {
    if (!isSafeRelativePatchPath(path)) {
      throw new ChangedRegionError(`stdin patch contains a path outside the project: ${path}`);
    }
  }
}

/**
 * Returns the launch directory relative to `projectRoot` (ending in `/` when nested), empty string at `projectRoot`, or undefined if outside.
 *
 * @param projectRoot - Resolved analysis project root directory.
 * @returns Slash-terminated relative prefix from `projectRoot` to `cwd()`, `""` when equal, or undefined when `cwd()` is outside `projectRoot`.
 */
function launchDirectoryPrefix(projectRoot: string): string | undefined {
  try {
    const resolvedRoot = realpathSync(projectRoot);
    const resolvedLaunch = realpathSync(cwd());
    if (resolvedLaunch === resolvedRoot) {
      return "";
    }
    const rel = relative(resolvedRoot, resolvedLaunch);
    // Running from outside projectRoot (for example passing an external directory operand) leaves no subdirectory prefix to prepend.
    if (!rel || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
      return undefined;
    }
    return `${rel.split(sep).join("/")}/`;
  } catch {
    // A deleted working directory or unreadable symlink falls back to resolving paths directly from projectRoot.
    return undefined;
  }
}

/**
 * Check whether the candidate is a regular file reached without a symlink in the path.
 *
 * @param targetPath - Candidate filesystem path to test.
 * @returns False for missing or inaccessible paths, symlinks, and files below a symlinked directory.
 */
function isRegularFileOnDisk(targetPath: string): boolean {
  try {
    // Git supplies a physical root. A different parent realpath means the probe would pass through a symlink.
    const parent = dirname(targetPath);
    return realpathSync(parent) === parent && lstatSync(targetPath, { throwIfNoEntry: false })?.isFile() === true;
  } catch {
    // A deleted file's parent directory may already be gone. That path gives no evidence for this root.
    return false;
  }
}

// Metadata extracted outside hunk bodies to decide whether a nested stdin patch is launch-dir-relative or repo-root-relative.
interface StdinRootEvidence {
  allPaths: Set<string>;
  survivingDestinations: Set<string>;
  blobByDest: Map<string, string>;
  sawMnemonicPrefix: boolean;
  sawReversedPrefix: boolean;
}

/**
 * Align a patch read from stdin with the project being scanned. Plain unified patches already use project paths.
 * From a subdirectory, compare Git blob matches under the launch directory and repository root.
 * If neither matches, count surviving destinations on disk. Ties favour the repository root.
 *
 * @param diffText - Non-empty unified diff text read from stdin.
 * @param projectRoot - Resolved project root directory owning the scan.
 * @param ignoredPaths - Config exclusions to check before reading candidate content.
 * @returns `{ prefix, prependPrefix }` describing which repository prefix to strip or launch-subdir prefix to prepend.
 */
function resolveStdinPathMapping(diffText: string, projectRoot: string, ignoredPaths: string[]): { prefix: string; prependPrefix: string } {
  // Plain non-Git unified patches (without `diff --git` headers) already name paths relative to the scan directory.
  if (!/^diff --git /mu.test(diffText)) {
    return { prefix: "", prependPrefix: "" };
  }
  const repoRoot = gitTopLevel(projectRoot);
  if (!repoRoot) {
    return { prefix: "", prependPrefix: "" };
  }
  const repoPrefix = gitPrefix(projectRoot);
  const launchFromRepo = launchDirectoryPrefix(repoRoot);
  const candidatePrefix = launchFromRepo || repoPrefix;
  if (!candidatePrefix) {
    return { prefix: repoPrefix, prependPrefix: "" };
  }
  const launchRoot = join(repoRoot, candidatePrefix);
  const evidence = extractStdinRootEvidence(diffText);
  const safeAllPaths = [...evidence.allPaths].filter(isSafeRelativePatchPath);
  const presentBelow = safeAllPaths.filter((rel) => isRegularFileOnDisk(join(launchRoot, rel))).length;
  // With no files to match under the launch directory, keep Git's default repository-relative paths.
  if (presentBelow === 0) {
    return { prefix: repoPrefix, prependPrefix: "" };
  }
  // A staged patch can still match the index after a subsequent edit changes the copy on disk.
  if (evidence.blobByDest.size > 0) {
    const { below, atRoot } = countStdinBlobMatches(evidence.blobByDest, launchRoot, repoRoot, candidatePrefix, projectRoot, ignoredPaths);
    if (below > 0 || atRoot > 0) {
      return below > atRoot ? { prefix: repoPrefix, prependPrefix: candidatePrefix } : { prefix: repoPrefix, prependPrefix: "" };
    }
  }
  // Without a content match, only surviving destinations can show which root the patch used.
  const safeDestinations = [...evidence.survivingDestinations].filter(isSafeRelativePatchPath);
  const destBelow = safeDestinations.filter((rel) => isRegularFileOnDisk(join(launchRoot, rel))).length;
  const destAtRoot = safeDestinations.filter((rel) => isRegularFileOnDisk(join(repoRoot, rel))).length;
  return destBelow > destAtRoot ? { prefix: repoPrefix, prependPrefix: candidatePrefix } : { prefix: repoPrefix, prependPrefix: "" };
}

// Mutable scanner state while walking unified diff headers outside hunk bodies for nested-root resolution.
interface EvidenceScanState {
  oldRem: number;
  newRem: number;
  sectionBlob: string | undefined;
  sectionDest: string | undefined;
  sectionHeaderDest: string | undefined;
  sectionDeleted: boolean;
  // Paths from a header that looks reversed, until rename or copy metadata proves a real move between those folders.
  sectionReversedPaths: string | undefined;
}

/**
 * Scans unified diff headers outside hunk bodies to collect candidate paths, surviving destinations, and new-side blob prefixes.
 *
 * @param diffText - Unified diff text to inspect.
 * @returns Sets of named paths and surviving destinations plus a map of surviving destination paths to expected new-side blob prefixes.
 */
function extractStdinRootEvidence(diffText: string): StdinRootEvidence {
  const evidence: StdinRootEvidence = { allPaths: new Set(), survivingDestinations: new Set(), blobByDest: new Map(), sawMnemonicPrefix: false, sawReversedPrefix: false };
  const state: EvidenceScanState = { oldRem: 0, newRem: 0, sectionBlob: undefined, sectionDest: undefined, sectionHeaderDest: undefined, sectionDeleted: false, sectionReversedPaths: undefined };
  for (const line of diffText.replace(/\r?\n$/u, "").split(/\r?\n/)) {
    if (line === "\\ No newline at end of file") continue;
    if (state.oldRem || state.newRem) {
      advanceHunkCounter(state, line);
      continue;
    }
    applyEvidenceHeaderLine(evidence, state, line);
  }
  flushEvidenceSection(evidence, state);
  return evidence;
}

/**
 * Consumes one hunk body line so added source lines beginning with `+++` or `index` are skipped during root detection.
 *
 * @param state - Active hunk line counters mutated in place.
 * @param line - Current hunk body line.
 * @returns Nothing. Resets counters when the line ends or violates the hunk.
 */
function advanceHunkCounter(state: EvidenceScanState, line: string): void {
  const marker = line[0] ?? " ";
  if (marker === " " || marker === "-") state.oldRem -= 1;
  if (marker === " " || marker === "+") state.newRem -= 1;
  if (state.oldRem < 0 || state.newRem < 0 || ![" ", "-", "+"].includes(marker)) {
    state.oldRem = 0;
    state.newRem = 0;
  }
}

/**
 * Flushes one completed section's destination and new-side blob ID into `evidence`.
 *
 * @param evidence - Accumulated path and blob evidence mutated in place.
 * @param state - Section state reset after flushing.
 * @returns Nothing. Updates `evidence` and clears per-section fields on `state`.
 */
function flushEvidenceSection(evidence: StdinRootEvidence, state: EvidenceScanState): void {
  const dest = state.sectionDeleted ? undefined : (state.sectionDest ?? state.sectionHeaderDest);
  if (dest) {
    evidence.survivingDestinations.add(dest);
    if (state.sectionBlob) evidence.blobByDest.set(dest, state.sectionBlob);
  }
  if (state.sectionReversedPaths) evidence.sawReversedPrefix = true;
  state.sectionReversedPaths = undefined;
  state.sectionBlob = undefined;
  state.sectionDest = undefined;
  state.sectionHeaderDest = undefined;
  state.sectionDeleted = false;
}

/**
 * Applies one non-hunk header line to `evidence` and `state` for nested-root disambiguation.
 *
 * @param evidence - Accumulated candidate paths, surviving destinations, and blob prefixes.
 * @param state - Active section state and hunk counters.
 * @param line - Non-hunk patch line.
 * @returns Nothing. Updates `evidence` and `state` in place.
 */
function applyEvidenceHeaderLine(evidence: StdinRootEvidence, state: EvidenceScanState, line: string): void {
  if (line.startsWith("@@")) {
    const hunk = /^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
    if (hunk) {
      state.oldRem = Number(hunk[1] ?? 1);
      state.newRem = Number(hunk[3] ?? 1);
    }
    return;
  }
  if (line.startsWith("diff --git ")) {
    flushEvidenceSection(evidence, state);
    if (isMnemonicPrefixGitHeader(line)) {
      evidence.sawMnemonicPrefix = true;
    }
    state.sectionReversedPaths = reversedGitHeaderPaths(line);
    const pair = parseGitHeaderPaths(line);
    if (pair.oldPath) evidence.allPaths.add(pair.oldPath);
    if (pair.newPath) {
      evidence.allPaths.add(pair.newPath);
      state.sectionHeaderDest = pair.newPath;
    }
    return;
  }
  applyEvidenceFileOrMetadataLine(evidence, state, line);
}

/**
 * Records `---`, `+++`, rename/copy, deletion, and `index` lines for the active diff section.
 *
 * @param evidence - Accumulated path and blob evidence mutated in place.
 * @param state - Active section state mutated in place.
 * @param line - Non-hunk header or metadata line.
 * @returns Nothing. Updates `evidence` and `state` in place.
 */
function applyEvidenceFileOrMetadataLine(evidence: StdinRootEvidence, state: EvidenceScanState, line: string): void {
  if (applyEvidencePathPairLine(evidence, state, line)) {
    return;
  }
  applyEvidenceGitMetadataLine(evidence, state, line);
}

/**
 * Records `--- ` and `+++ ` path headers into `evidence` and tracks deleted-section flags on `state`.
 *
 * @param evidence - Accumulated path and destination evidence mutated in place.
 * @param state - Active section state mutated in place.
 * @param line - Non-hunk header line.
 * @returns True when `line` was a `--- ` or `+++ ` header; otherwise false.
 */
function applyEvidencePathPairLine(evidence: StdinRootEvidence, state: EvidenceScanState, line: string): boolean {
  if (line.startsWith("--- ")) {
    const oldPath = diffPath(line.slice(4));
    if (oldPath && oldPath !== "/dev/null") evidence.allPaths.add(oldPath);
    return true;
  }
  if (!line.startsWith("+++ ")) {
    return false;
  }
  const newPath = diffPath(line.slice(4));
  if (newPath === "/dev/null") {
    state.sectionDeleted = true;
  } else if (newPath) {
    evidence.allPaths.add(newPath);
    state.sectionDest = newPath;
    evidence.survivingDestinations.add(newPath);
  }
  return true;
}

/**
 * Records Git deletion, rename/copy, and `index` new-blob metadata lines for nested-root disambiguation.
 *
 * @param evidence - Accumulated path evidence mutated in place.
 * @param state - Active section state mutated in place.
 * @param line - Non-hunk Git metadata line.
 * @returns Nothing. Updates `evidence` and `state` in place.
 */
function applyEvidenceGitMetadataLine(evidence: StdinRootEvidence, state: EvidenceScanState, line: string): void {
  if (line.startsWith("deleted file mode ")) {
    state.sectionDeleted = true;
    return;
  }
  if (line.startsWith("rename from ") || line.startsWith("copy from ")) {
    const fromPath = decodeGitPath(line.slice(line.indexOf("from ") + 5));
    if (fromPath) evidence.allPaths.add(fromPath);
    return;
  }
  if (line.startsWith("rename to ") || line.startsWith("copy to ")) {
    const destination = line.slice(line.indexOf("to ") + 3);
    // A real move from b/ to a/ repeats its full destination here. Git never writes its own prefixes on this line.
    if (state.sectionReversedPaths?.endsWith(` ${destination}`)) state.sectionReversedPaths = undefined;
    const toPath = decodeGitPath(destination);
    if (toPath) {
      evidence.allPaths.add(toPath);
      state.sectionDest = toPath;
    }
    return;
  }
  const indexMatch = /^index [0-9a-f]+\.\.([0-9a-f]{4,})(?: [0-7]+)?$/u.exec(line);
  if (indexMatch?.[1] && !/^0+$/u.test(indexMatch[1])) {
    state.sectionBlob = indexMatch[1].toLowerCase();
  }
}

/**
 * Reports whether `candidatePath` lies inside `projectRoot` and matches any configured ignore pattern.
 *
 * @param projectRoot - Scan root directory owning the ignore list.
 * @param ignoredPaths - Configured ignore globs relative to `projectRoot`.
 * @param candidatePath - Absolute path being probed for stdin root disambiguation.
 * @returns True when `candidatePath` is inside `projectRoot` and ignored; otherwise false.
 */
function isIgnoredCandidatePath(projectRoot: string, ignoredPaths: string[], candidatePath: string): boolean {
  const rel = displayPath(projectRoot, candidatePath);
  return rel !== ".." && !rel.startsWith("../") && ignoredPaths.some((pattern) => pathMatches(pattern, rel));
}

/**
 * Count matching destination blobs under launchRoot and repoRoot to identify the base of a relative patch.
 * Only retry with LF if neither disk nor index matches, because a possible conversion must not override an exact match.
 *
 * @param blobByDest - Map of patch destination paths to expected lowercase new-side blob hex prefixes.
 * @param launchRoot - Nested launch directory.
 * @param repoRoot - Git repository root directory.
 * @param prefix - Slash-terminated relative prefix from repoRoot to launchRoot.
 * @param projectRoot - Scan project root owning `ignoredPaths`.
 * @param ignoredPaths - Config exclusions to check before reading candidate content.
 * @returns Counts of matching files under the launch directory (`below`) and under the repository root (`atRoot`).
 */
function countStdinBlobMatches(
  blobByDest: Map<string, string>,
  launchRoot: string,
  repoRoot: string,
  prefix: string,
  projectRoot: string,
  ignoredPaths: string[],
): { below: number; atRoot: number } {
  const entries = [...blobByDest.entries()].filter(([rel]) => isSafeRelativePatchPath(rel));
  if (entries.length === 0) {
    return { below: 0, atRoot: 0 };
  }
  const belowDiskPaths = entries.map(([rel]) => join(launchRoot, rel));
  const rootDiskPaths = entries.map(([rel]) => join(repoRoot, rel));
  const eligibleBelow = belowDiskPaths.map((candidatePath) => !isIgnoredCandidatePath(projectRoot, ignoredPaths, candidatePath));
  const eligibleRoot = rootDiskPaths.map((candidatePath) => !isIgnoredCandidatePath(projectRoot, ignoredPaths, candidatePath));
  const diskPathsToHash = [
    ...belowDiskPaths.filter((_, idx) => eligibleBelow[idx]),
    ...rootDiskPaths.filter((_, idx) => eligibleRoot[idx]),
  ];
  const diskBlobs = hashExistingFiles(repoRoot, diskPathsToHash);
  const belowIndexSpecs = entries.map(([rel]) => `:${prefix}${rel}`);
  const rootIndexSpecs = entries.map(([rel]) => `:${rel}`);
  const indexSpecsToLookup = [
    ...belowIndexSpecs.filter((_, idx) => eligibleBelow[idx]),
    ...rootIndexSpecs.filter((_, idx) => eligibleRoot[idx]),
  ];
  const indexBlobs = lookupGitIndexBlobs(repoRoot, indexSpecsToLookup);
  return tallyBlobMatches({
    entries,
    repoRoot,
    belowDiskPaths,
    rootDiskPaths,
    belowIndexSpecs,
    rootIndexSpecs,
    eligibleBelow,
    eligibleRoot,
    diskBlobs,
    indexBlobs,
  });
}

// Inputs for counting exact and CRLF-normalized blob matches across candidate roots.
interface BlobTallyContext {
  entries: [string, string][];
  repoRoot: string;
  belowDiskPaths: string[];
  rootDiskPaths: string[];
  belowIndexSpecs: string[];
  rootIndexSpecs: string[];
  eligibleBelow: boolean[];
  eligibleRoot: boolean[];
  diskBlobs: Map<string, string>;
  indexBlobs: Map<string, string>;
}

/**
 * Evaluates exact disk/index matches for one candidate root at entry `index`.
 *
 * @param diskId - Pre-hashed disk blob ID for the candidate, if eligible and readable.
 * @param indexId - Pre-fetched Git index blob ID for the candidate, if eligible and present.
 * @param expected - Lowercase blob prefix advertised in the patch.
 * @returns True when either the disk or index blob starts with `expected`.
 */
function matchesExactBlob(diskId: string | undefined, indexId: string | undefined, expected: string): boolean {
  return Boolean(diskId?.startsWith(expected) || indexId?.startsWith(expected));
}

/**
 * Tallies exact disk/index matches first, and only falls back to CRLF text conversion when neither root matched exactly
 * so an inferred text conversion can never override an exact byte-for-byte match at the other candidate root.
 *
 * @param context - Pre-computed disk hashes, index hashes, and ignore eligibility masks.
 * @returns Match counts for the launch directory (`below`) and repository root (`atRoot`).
 */
function tallyBlobMatches(context: BlobTallyContext): { below: number; atRoot: number } {
  let below = 0;
  let atRoot = 0;
  for (const [index, [, expected]] of context.entries.entries()) {
    const belowPath = context.belowDiskPaths[index] ?? "";
    const rootPath = context.rootDiskPaths[index] ?? "";
    const belowDisk = context.eligibleBelow[index] ? context.diskBlobs.get(belowPath) : undefined;
    const rootDisk = context.eligibleRoot[index] ? context.diskBlobs.get(rootPath) : undefined;
    const exactBelow = matchesExactBlob(belowDisk, context.eligibleBelow[index] ? context.indexBlobs.get(context.belowIndexSpecs[index] ?? "") : undefined, expected);
    const exactRoot = matchesExactBlob(rootDisk, context.eligibleRoot[index] ? context.indexBlobs.get(context.rootIndexSpecs[index] ?? "") : undefined, expected);
    if (exactBelow || exactRoot) {
      below += exactBelow ? 1 : 0;
      atRoot += exactRoot ? 1 : 0;
      continue;
    }
    if (belowDisk && matchesTextBlob(context.repoRoot, belowPath, belowDisk, expected)) below += 1;
    if (rootDisk && matchesTextBlob(context.repoRoot, rootPath, rootDisk, expected)) atRoot += 1;
  }
  return { below, atRoot };
}

/**
 * Git can store LF while checking out CRLF. Compare only line endings, without invoking a repository's clean filter.
 * Side effect: reads the candidate file and runs read-only Git commands for its line-ending policy.
 *
 * @param repoRoot - Git worktree root.
 * @param path - Regular file whose disk and index entries did not match.
 * @param diskId - Full disk ID identifying Git's object format.
 * @param expected - New blob ID or prefix from the patch.
 * @returns Whether Git's text conversion accounts for the mismatch.
 */
function matchesTextBlob(repoRoot: string, path: string, diskId: string, expected: string): boolean {
  const options = { cwd: repoRoot, encoding: "utf8", stdio: "pipe" } as const;
  try {
    const eol = execFileSync("git", ["--literal-pathspecs", "ls-files", "--cached", "--others", "--eol", "-z", "--", relative(repoRoot, path)], options);
    const info = eol.split("\t", 1)[0] ?? "";
    if (!/w\/(crlf|mixed)/u.test(info) || info.includes("attr/-text")) return false;
    // Unlike forced text/eol, text=auto and core.autocrlf leave existing CRLF in the index alone.
    const hasText = info.includes("attr/text") || info.includes("attr/eol=lf") || info.includes("attr/eol=crlf");
    const automatic = !hasText || info.includes("attr/text=auto");
    if (automatic && /^i\/(crlf|mixed)/u.test(info)) return false;
    if (!hasText) {
      const mode = execFileSync("git", ["config", "--get", "core.autocrlf"], options).trim();
      if (!/^(true|input|yes|on|1)$/iu.test(mode)) return false;
    }
    if (!isRegularFileOnDisk(path)) return false;
    const bytes = readFileSync(path);
    if (bytes.includes(0)) return false;
    // Latin-1 maps each byte to one character so conversion preserves non-UTF-8 bytes and the Git byte count.
    const text = bytes.toString("latin1").replaceAll("\r\n", "\n");
    return createHash(diskId.length === 64 ? "sha256" : "sha1")
      .update(`blob ${text.length}\0`).update(text, "latin1").digest("hex").startsWith(expected);
  } catch {
    // A vanished file or unavailable Git metadata gives no additional evidence for either root.
    return false;
  }
}

/**
 * Spawns `git hash-object --stdin-paths` once to compute Git blob object IDs for existing regular files on disk.
 * Side effect: executes a read-only `git` child process in `repoRoot`.
 *
 * @param repoRoot - Repository directory passed to Git.
 * @param paths - Candidate absolute paths; missing or non-regular paths are skipped.
 * @returns Map from absolute path to Git blob object ID in the repository's object format.
 */
function hashExistingFiles(repoRoot: string, paths: string[]): Map<string, string> {
  const existing = [...new Set(paths)].filter(isRegularFileOnDisk);
  const hashes = new Map<string, string>();
  if (existing.length === 0) {
    return hashes;
  }
  try {
    const output = execFileSync("git", ["hash-object", "--no-filters", "--stdin-paths"], {
      cwd: repoRoot,
      // Git accepts C-quoted paths. An embedded line break must stay inside one input record.
      input: existing.map((path) => /[\r\n]/u.test(path) ? JSON.stringify(path) : path).join("\n") + "\n",
      encoding: "utf8",
      stdio: ["pipe", "pipe", "ignore"],
    });
    const lines = output.replace(/\r?\n$/u, "").split(/\r?\n/);
    if (lines.length === existing.length) {
      existing.forEach((filePath, idx) => {
        const oid = lines[idx]?.trim().toLowerCase();
        if (oid) hashes.set(filePath, oid);
      });
    }
  } catch {
    // Unhashable paths fall back to Git index checks or surviving-destination counts.
  }
  return hashes;
}

/**
 * Spawns `git cat-file --batch-check=%(objectname)` once to resolve Git index blob object IDs for `:path` specs.
 * Side effect: executes a read-only `git` child process in `repoRoot`.
 *
 * @param repoRoot - Repository directory passed to Git.
 * @param specs - Git object specs such as `:pkg/app.ts`.
 * @returns Map from spec to lowercase blob object ID for entries present in Git's index.
 */
function lookupGitIndexBlobs(repoRoot: string, specs: string[]): Map<string, string> {
  const unique = [...new Set(specs)];
  const hashes = new Map<string, string>();
  if (unique.length === 0) {
    return hashes;
  }
  try {
    // A filename can contain a newline. In that case Git must separate both requests and replies with NUL bytes.
    const delimiter = unique.some((spec) => /[\r\n]/u.test(spec)) ? "\0" : "\n";
    const output = execFileSync("git", ["cat-file", "--batch-check=%(objectname)", ...(delimiter === "\0" ? ["-Z"] : [])], {
      cwd: repoRoot,
      input: unique.join(delimiter) + delimiter,
      encoding: "utf8",
      stdio: ["pipe", "pipe", "ignore"],
    });
    const lines = output.slice(0, -1).split(delimiter);
    if (lines.length === unique.length) {
      unique.forEach((spec, idx) => {
        const line = lines[idx]?.trim().toLowerCase() ?? "";
        if (/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u.test(line)) {
          hashes.set(spec, line);
        }
      });
    }
  } catch {
    // If Git rejects the batch, disk hashes or the number of existing destinations can still identify the root.
  }
  return hashes;
}

const INVALID_PATCH = INVALID_PATCH_MESSAGE;

/**
 * Advances Git metadata-pair validation and throws `ChangedRegionError` when an unpaired or malformed header appears.
 *
 * @param line - Non-hunk patch line inside a Git file section.
 * @param expected - Required second header from the preceding line, if any.
 * @returns The next required metadata prefix, or undefined when no follow-up header is pending.
 * @throws {ChangedRegionError} When the line breaks a mode/rename/copy pair or carries a non-octal mode.
 */
function requireNextMetadataHeader(line: string, expected: string | undefined): string | undefined {
  const next = stepMetadataHeader(line, expected);
  if (next === null) throw new ChangedRegionError(INVALID_PATCH);
  return next;
}

/**
 * Consumes up to two Git binary blocks after `GIT binary patch`, throwing `ChangedRegionError` if outside a section or malformed.
 *
 * @param lines - Patch lines without terminators.
 * @param markerIndex - Index of the `GIT binary patch` line.
 * @param hasGitHeader - Whether the parser is inside a `diff --git` section.
 * @returns Index of the blank line ending the final binary block.
 * @throws {ChangedRegionError} When no Git section is open or the binary payload is malformed or has >2 blocks.
 */
function requireBinaryPatchEnd(lines: string[], markerIndex: number, hasGitHeader: boolean): number {
  if (!hasGitHeader) throw new ChangedRegionError(INVALID_PATCH);
  const end = consumeBinaryBlocks(lines, markerIndex + 1);
  if (end === undefined) throw new ChangedRegionError(INVALID_PATCH);
  return end;
}

/**
 * Reports whether stdin patch parsing ended with unfinished state or non-empty non-diff text.
 *
 * @param expected - Pending second line of a Git metadata pair, if any.
 * @param state - Final parser state after consuming all lines.
 * @param diffText - Original patch text supplied on stdin.
 * @returns True when the stdin patch is incomplete or contained no valid diff sections.
 */
function isIncompleteStdinPatch(expected: string | undefined, state: DiffParseState, diffText: string): boolean {
  return Boolean(expected || state.oldLinesRemaining || state.newLinesRemaining || state.pending || (!state.change && diffText.trim()));
}

/**
 * Consumes the advertised line counts before recognizing another header because added source can start with +++.
 * @param diffText - Complete patch produced by Git or supplied on stdin.
 * @param changedScope - Requested attribution of changed lines.
 * @param stdin - Present for supplied patches, with the scan directory's repository prefix.
 * @returns Changed target files and added line ranges relative to the scan directory.
 * @throws {ChangedRegionError} When a file section or hunk is incomplete.
 */
function parseUnifiedDiff(diffText: string, changedScope: ChangedScopeMode, stdin?: { prefix: string; prependPrefix: string }): ChangedRegionScope {
  const scope: ChangedRegionScope = { mode: changedScope, rangesByFile: new Map(), wholeFiles: new Set(), changedFiles: new Set() };
  const state: DiffParseState = { currentFile: undefined, wholeFile: false, sectionDeleted: false, renameTarget: undefined, targetLine: undefined, prefix: stdin?.prefix ?? "",
    prependPrefix: stdin?.prependPrefix ?? "",
    oldLinesRemaining: 0, newLinesRemaining: 0, gitHeader: undefined, filePair: false, oldPath: undefined, pending: false, pendingContent: undefined, change: false };
  // A final newline terminates the preceding record. Only another newline represents an empty context record.
  const lines = diffText.replace(/\r?\n$/u, "").split(/\r?\n/);
  let expected: string | undefined;
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index]!;
    // Git’s end-of-file marker belongs to the preceding source line and uses no hunk lines.
    if (line === "\\ No newline at end of file") continue;
    // While either side still has lines, a line beginning with +++ or --- can be changed source text.
    if (state.oldLinesRemaining || state.newLinesRemaining) {
      consumeHunkBody(scope, state, line);
    } else {
      if (state.gitHeader) expected = requireNextMetadataHeader(line, expected);
      readDiffHeader(scope, state, line);
      if (line === "GIT binary patch") {
        index = requireBinaryPatchEnd(lines, index, Boolean(state.gitHeader));
      }
    }
  }
  finishPureRenameSection(scope, state);
  // A piped patch with unfinished ranges or headers cannot safely select changed lines. Empty input is a clean diff.
  if (stdin && isIncompleteStdinPatch(expected, state, diffText)) {
    throw new ChangedRegionError(INVALID_PATCH);
  }
  return scope;
}

/**
 * Promotes a pure rename or copy section (no `---`/`+++` text hunks) to whole-file coverage per FAMILY-CONTRACT.md section 7.
 *
 * @param scope - Scope whose `wholeFiles` receives the surviving rename destination when no text diff followed.
 * @param state - Active parse state carrying `renameTarget` and `currentFile`.
 * @returns Nothing. Clears `state.renameTarget` after checking it.
 */
function finishPureRenameSection(scope: ChangedRegionScope, state: DiffParseState): void {
  if (state.renameTarget !== undefined && state.currentFile !== undefined) {
    scope.wholeFiles.add(state.currentFile);
  }
  state.renameTarget = undefined;
}

/**
 * Counts both sides of a hunk and records the target-side position.
 * @param scope - Output to receive added ranges.
 * @param state - Remaining line counts and current target location.
 * @param line - A source line with its unified diff prefix.
 * @returns Nothing. Updates the remaining counts and target cursor.
 * @throws {ChangedRegionError} When a required body line is missing or either side overruns its count.
 */
function consumeHunkBody(scope: ChangedRegionScope, state: DiffParseState, line: string): void {
  const marker = line[0] ?? " ";
  // Context and deletions consume lines from the previous revision.
  if (marker === " " || marker === "-") state.oldLinesRemaining--;
  // Context and additions consume lines from the version being scanned.
  if (marker === " " || marker === "+") state.newLinesRemaining--;
  // Refuse a malformed hunk before recording findings against the wrong lines.
  if (![" ", "-", "+"].includes(marker) || state.oldLinesRemaining < 0 || state.newLinesRemaining < 0) throw new ChangedRegionError(INVALID_PATCH);
  applyHunkBodyLine(scope, state, marker);
}

/**
 * Reads file headers outside hunks so header-shaped source edits cannot change the selected path.
 *
 * @param scope - Destination for files appearing in this patch.
 * @param state - Current file section and hunk cursor.
 * @param line - A possible header from the patch.
 * @returns Nothing. Advances the file section or starts a new hunk.
 * @throws {ChangedRegionError} When a header interrupts an incomplete file section.
 */
function readDiffHeader(scope: ChangedRegionScope, state: DiffParseState, line: string): void {
  // After an old path, Git must name the new path before metadata or another file can begin.
  if (state.oldPath !== undefined) {
    if (!line.startsWith("+++ ")) throw new ChangedRegionError(INVALID_PATCH);
    const destination = validatedPlusPath(line.slice(4));
    if (destination === "/dev/null") recordRemovedFile(scope, state, state.oldPath);
    state.oldPath = undefined;
    state.filePair = true;
    // Only a missing old side marks the file whole here, so it is new.
    selectDiffFile(scope, state, destination, state.wholeFile);
    return;
  }
  // Each Git file section must supply its own change or metadata.
  if (line.startsWith("diff --git ")) {
    finishPureRenameSection(scope, state);
    // A new section cannot complete an unfinished one for a different file.
    if (state.pending) throw new ChangedRegionError(INVALID_PATCH);
    state.gitHeader = line;
    state.filePair = state.wholeFile = state.sectionDeleted = false;
    state.pendingContent = undefined;
    state.currentFile = undefined;
    state.pending = true;
  } else if (line.startsWith("--- ")) {
    // Another old-path header means the previous file lacks its new path or its hunk.
    if (!line.slice(4).trim() || (state.filePair && state.pending)) throw new ChangedRegionError(INVALID_PATCH);
    state.oldPath = diffPath(line.slice(4));
    // Text headers end the metadata section. This file now needs a new path and a hunk, so it is no longer a pure rename.
    state.gitHeader = undefined;
    state.renameTarget = undefined;
    state.wholeFile = state.oldPath === "/dev/null";
    state.filePair = false;
    state.pending = true;
  } else if (state.gitHeader && line.startsWith("rename from ")) {
    recordRemovedFile(scope, state, decodeGitPath(line.slice("rename from ".length)));
  } else if (state.gitHeader && similarityNeedsContentDiff(line)) {
    state.pendingContent = "edit";
    state.pending = true;
  } else {
    readDiffChange(scope, state, line);
  }
}

/**
 * Decodes a `+++ ` destination path and refuses blank or root-only headers such as `+++ b/` or `+++ ./`.
 * A drive-like name such as `a:b.ts` can only come from Git here, because `assertStdinPatchPathsSafe` refuses it in a piped patch.
 * Discovery then decides whether the scan needs that file.
 *
 * @param rawPath - Raw path text following `"+++ "`.
 * @returns Normalized destination path or `"/dev/null"`.
 * @throws {ChangedRegionError} When the decoded destination is empty or not a safe relative path.
 */
function validatedPlusPath(rawPath: string): string {
  const dest = diffPath(rawPath);
  if (!dest.trim() || (dest !== "/dev/null" && !/^[A-Za-z]:/u.test(dest) && !isSafeRelativePatchPath(dest))) {
    throw new ChangedRegionError(INVALID_PATCH);
  }
  return dest;
}

/**
 * Reports whether a Git similarity (<100%) or dissimilarity header implies a following content diff.
 *
 * @param line - Non-hunk metadata line inside a Git file section.
 * @returns True for `dissimilarity index` or `similarity index <N>%` below 100%; otherwise false.
 */
function similarityNeedsContentDiff(line: string): boolean {
  if (line.startsWith("dissimilarity index ")) {
    return true;
  }
  if (!line.startsWith("similarity index ")) {
    return false;
  }
  const pctText = line.slice("similarity index ".length).trim().replace(/%$/u, "");
  return !/^\d+$/u.test(pctText) || Number(pctText) < 100;
}

/**
 * Parses and validates one unified-diff hunk header (`@@ -old +new @@`) into `state`.
 *
 * @param state - Active parse state updated with hunk line counters and target cursor.
 * @param line - Hunk header line starting with `@@`.
 * @returns Nothing. Mutates `state` in place when valid.
 * @throws {ChangedRegionError} When no file pair is open or the hunk coordinates are malformed.
 */
function openDiffHunk(state: DiffParseState, line: string): void {
  const hunk = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
  // A missing path pair or invalid range leaves no reliable location for a finding.
  if (!state.filePair || !hunk) throw new ChangedRegionError(INVALID_PATCH);
  state.oldLinesRemaining = Number(hunk[2] ?? 1);
  state.newLinesRemaining = Number(hunk[4] ?? 1);
  state.targetLine = Number(hunk[3]);
  if ((Number(hunk[1]) === 0 && state.oldLinesRemaining) || (state.targetLine === 0 && state.newLinesRemaining)) {
    throw new ChangedRegionError(INVALID_PATCH);
  }
  state.pendingContent = undefined;
}

/**
 * Opens a counted hunk or records a metadata-only change because both occur in ordinary Git output.
 * @param scope - Changed files receiving surviving rename and copy destinations.
 * @param state - File headers and remaining line counts.
 * @param line - Patch line after file-header detection.
 * @returns Nothing. Records a completed change or the length of the next hunk.
 * @throws {ChangedRegionError} When a hunk has no file pair or a file has unexpected body lines.
 */
function readDiffChange(scope: ChangedRegionScope, state: DiffParseState, line: string): void {
  // An index can prove an empty file change or leave the section waiting for content.
  if (state.gitHeader && line.startsWith("index ")) return readIndexHeader(state, line);
  // A hunk identifies changed lines within the file named by the preceding headers.
  if (line.startsWith("@@")) {
    openDiffHunk(state, line);
  } else if (state.gitHeader && (isBinaryMarker(line) || GIT_METADATA_PREFIXES.some(prefix => line.startsWith(prefix)))) {
    applyGitMetadataChange(scope, state, line);
  } else {
    if (state.gitHeader && line.startsWith("Binary files ")) throw new ChangedRegionError(INVALID_PATCH);
    // Trailing body lines overrun the advertised range. Git's email footer is allowed after a complete hunk.
    if (state.filePair && /^[ +\-]/u.test(line) && line !== "-- ") throw new ChangedRegionError(INVALID_PATCH);
    return;
  }
  state.change = true;
  state.pending = state.pendingContent !== undefined;
}

/**
 * Records the content required by an addition or deletion after checking its mode.
 *
 * @param state - Git section being read. A second mode cannot cancel outstanding content.
 * @param line - Candidate Git metadata header line.
 * @returns Nothing. Leaves other metadata unchanged.
 * @throws {ChangedRegionError} When a file-mode header carries a non-octal value.
 */
function readFileModeHeader(state: DiffParseState, line: string): void {
  for (const [prefix, change] of [["new file mode ", "addition"], ["deleted file mode ", "deletion"]] as const) {
    if (!line.startsWith(prefix)) continue;
    if (!isValidGitMode(line.slice(prefix.length))) throw new ChangedRegionError(INVALID_PATCH);
    state.pendingContent = state.pendingContent ? "edit" : change;
  }
}

/**
 * Records a Git metadata-only change (mode, empty new file, rename/copy, or binary marker) against `scope` and `state`.
 *
 * @param scope - Selection receiving surviving destinations and prior paths for deletions.
 * @param state - Active parse state updated in place.
 * @param line - Validated Git metadata change line.
 * @returns Nothing. Updates `scope` and `state` in place.
 * @throws {ChangedRegionError} When a file-mode header carries a non-octal value.
 */
function applyGitMetadataChange(scope: ChangedRegionScope, state: DiffParseState, line: string): void {
  readFileModeHeader(state, line);
  if (state.gitHeader && line.startsWith("deleted file mode ")) {
    state.sectionDeleted = true;
    const oldPath = parseGitHeaderPaths(state.gitHeader).oldPath;
    if (oldPath) recordRemovedFile(scope, state, oldPath);
  }
  const binary = isBinaryMarker(line);
  if (binary) state.pendingContent = undefined;
  // Binary edits have no text hunks. The surviving file still needs parsing so a NUL byte can invalidate the scan.
  if (state.gitHeader && !state.sectionDeleted && (binary || line.startsWith("new mode ") || line.startsWith("new file mode "))) {
    const target = sameGitHeaderPath(state.gitHeader);
    if (target) {
      state.wholeFile = binary || line.startsWith("new file mode ");
      selectDiffFile(scope, state, target, line.startsWith("new file mode "));
    }
  }
  // A rename or copy can select a destination even when none of its lines changed.
  if (line.startsWith("rename to ") || line.startsWith("copy to ")) {
    const target = decodeGitPath(line.slice(line.indexOf("to ") + 3));
    state.renameTarget = target;
    selectDiffFile(scope, state, target, true);
  }
}

/**
 * Check whether an index header proves that an added or deleted file was empty.
 * For an addition, Git writes zeros on the old side and the empty blob ID on the new side. A deletion reverses them.
 * A second index cannot replace content promised by the first.
 *
 * @param state - Current section and any change announced by its metadata.
 * @param line - Git index header before the text headers.
 * @returns Nothing. Updates the section's pending content requirement.
 */
function readIndexHeader(state: DiffParseState, line: string): void {
  const blobs = /^index ([0-9a-f]{4,})\.\.([0-9a-f]{4,})(?: [0-7]{6})?$/u.exec(line);
  const oldBlob = blobs?.[1] ?? "";
  const newBlob = blobs?.[2] ?? "";
  let presentBlobId: string | undefined;
  if (state.pendingContent === "addition" && /^0+$/u.test(oldBlob)) presentBlobId = newBlob;
  if (state.pendingContent === "deletion" && /^0+$/u.test(newBlob)) presentBlobId = oldBlob;
  if (presentBlobId && EMPTY_BLOBS.some(id => id.startsWith(presentBlobId))) {
    state.pendingContent = undefined;
    state.pending = false;
  } else if (state.pendingContent || !blobs || oldBlob !== newBlob) {
    // A header cut off part way, such as `index 1234567..89abcde 100`, also promises content.
    state.pendingContent = "edit";
    state.pending = true;
  }
}

/**
 * Registers a surviving target inside the scan root with its project-relative display path.
 * @param scope - Sets of changed and newly created files.
 * @param state - Selected directory prefix and current file cursor.
 * @param path - Target path relative to the patch root.
 * @param isIntroduced - Whether the patch creates, renames or copies a file to this path.
 * @returns Nothing. Adds the project-relative target when it falls inside the scan.
 */
function selectDiffFile(scope: ChangedRegionScope, state: DiffParseState, path: string, isIntroduced = false): void {
  state.currentFile = mappedDiffPath(state, path);
  // Keep only surviving files inside the selected project when Git reports repository-relative paths.
  if (state.currentFile) {
    scope.changedFiles.add(state.currentFile);
    if (state.wholeFile) scope.wholeFiles.add(state.currentFile);
    if (isIntroduced) (scope.introducedFiles ??= new Set()).add(state.currentFile);
  }
}

/**
 * Remember a removed source for Git replay without adding a missing file to the live scan.
 *
 * @param scope - change selection that owns the prior path
 * @param state - prefixes selected for this patch
 * @param path - decoded old name
 * @returns Nothing. Paths outside the project are skipped.
 */
function recordRemovedFile(scope: ChangedRegionScope, state: DiffParseState, path: string): void {
  const file = mappedDiffPath(state, path);
  if (file && isSafeRelativePatchPath(file)) (scope.removedFiles ??= new Set()).add(file);
}

/**
 * Map an old or new Git name into the selected project.
 *
 * @param state - prefixes selected for this patch
 * @param path - decoded path without a Git side prefix
 * @returns A project-relative name, or undefined for the missing side of a change (`/dev/null`) or a path outside the project.
 */
function mappedDiffPath(state: DiffParseState, path: string): string | undefined {
  if (path === "/dev/null") return undefined;
  const full = state.prependPrefix + path;
  return full.startsWith(state.prefix) ? full.slice(state.prefix.length) : undefined;
}

/**
 * Reads one hunk body line using state's current file and target cursor, recording additions and advancing the cursor on context lines.
 * Line tracking is skipped when no target file or cursor is active, or for whole-file coverage because the scope already includes every line.
 *
 * @param scope - Mutates rangesByFile on added lines unless whole-file coverage already applies.
 * @param state - Mutates targetLine as added or context lines advance through the hunk.
 * @param line - Hunk body marker, one of `+`, space, or `-`.
 * @returns Nothing. Updates scope ranges and state's targetLine cursor in place.
 */
function applyHunkBodyLine(scope: ChangedRegionScope, state: DiffParseState, line: string): void {
  if (!state.currentFile || state.targetLine === undefined || scope.wholeFiles.has(state.currentFile)) {
    return;
  }
  if (line.startsWith("+")) {
    addRange(scope.rangesByFile, state.currentFile, { start: state.targetLine, end: state.targetLine });
    state.targetLine += 1;
    return;
  }
  if (line.startsWith(" ")) {
    state.targetLine += 1;
  }
}

/**
 * Collects new, non-ignored files for a working-tree review because Git has no hunks yet for these files.
 * Reads NUL-separated paths from `git ls-files` to keep filenames with spaces or newlines intact.
 *
 * @param changedScope - Attribution mode assigned to the resulting scope.
 * @param projectRoot - Directory passed to Git when listing untracked files.
 * @returns Scope marking all untracked non-ignored files as whole-file changes, or empty sets if none exist.
 */
function untrackedFileScope(changedScope: ChangedScopeMode, projectRoot: string): ChangedRegionScope {
  const untracked = new Set(gitOutput(["ls-files", "-z", "--others", "--exclude-standard"], projectRoot).split("\0").filter(Boolean));
  return { mode: changedScope, rangesByFile: new Map(), wholeFiles: untracked, changedFiles: new Set(untracked) };
}

/**
 * Combines staged, unstaged, and untracked input scopes into a single scope under changedScope mode.
 * Whole-file coverage takes precedence over hunk ranges for the same file.
 *
 * @param scopes - Input scopes whose changed files, whole files, and hunk ranges are merged.
 * @param changedScope - Attribution mode assigned to the combined scope.
 * @returns New merged scope combining all input changes.
 */
function mergeScopes(scopes: ChangedRegionScope[], changedScope: ChangedScopeMode): ChangedRegionScope {
  const merged: ChangedRegionScope = { mode: changedScope, rangesByFile: new Map(), wholeFiles: new Set(), changedFiles: new Set() };
  for (const scope of scopes) {
    for (const file of scope.removedFiles ?? []) (merged.removedFiles ??= new Set()).add(file);
    for (const file of scope.changedFiles) {
      merged.changedFiles.add(file);
    }
    for (const file of scope.wholeFiles) {
      merged.wholeFiles.add(file);
      merged.rangesByFile.delete(file);
    }
    for (const [file, ranges] of scope.rangesByFile) {
      if (merged.wholeFiles.has(file)) {
        continue;
      }
      for (const range of ranges) {
        addRange(merged.rangesByFile, file, range);
      }
    }
  }
  return merged;
}

/**
 * Adds a changed line range to the entry for filePath, creating it if absent and merging overlaps or adjacent ranges.
 *
 * @param rangesByFile - Mutates the per-file range list for filePath in place.
 * @param filePath - Target file path whose changed ranges are being updated.
 * @param range - Inclusive line range to insert and merge.
 * @returns Nothing. Mutates rangesByFile in place with the sorted, merged ranges for filePath.
 */
function addRange(rangesByFile: Map<string, ChangedRange[]>, filePath: string, range: ChangedRange): void {
  rangesByFile.set(filePath, mergeRanges([...(rangesByFile.get(filePath) ?? []), range]));
}

/**
 * Builds a sorted list of line ranges, merging overlaps and adjacency so downstream checks stay deterministic.
 *
 * @param ranges - Unsorted or potentially overlapping inclusive line ranges.
 * @returns New sorted, non-overlapping, non-adjacent inclusive line ranges.
 */
function mergeRanges(ranges: ChangedRange[]): ChangedRange[] {
  const sorted = [...ranges].sort((left, right) => left.start - right.start || left.end - right.end);
  const merged: ChangedRange[] = [];
  for (const range of sorted) {
    const previous = merged[merged.length - 1];
    if (!previous || range.start > previous.end + 1) {
      merged.push({ ...range });
      continue;
    }
    previous.end = Math.max(previous.end, range.end);
  }
  return merged;
}

/**
 * Spawns git with the caller's argument array and returns UTF-8 stdout, which can be empty when git has no changes to report.
 *
 * @param args - Git CLI flags and arguments passed directly to the executable.
 * @param projectRoot - Working directory used for the Git subprocess.
 * @returns UTF-8 standard output produced by Git.
 * @throws {ChangedRegionError} If Git cannot read the changes from projectRoot.
 */
function gitOutput(args: string[], projectRoot: string): string {
  try {
    // One lockfile change can pass Node's default limit of 1 MiB, which would refuse the whole scan.
    return execFileSync("git", args, { cwd: projectRoot, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: Infinity });
  } catch (error) {
    // For example, `--since main` can fail in a shallow checkout where that branch is missing.
    // When Git supplies no detail, the user still sees that the change selection failed.
    const detail = error instanceof Error && "stderr" in error && typeof error.stderr === "string"
      ? error.stderr.split(/\r?\n/u)[0]
      : undefined;
    throw new ChangedRegionError(`Unable to read the requested Git changes${detail ? `: ${detail}` : "."}`);
  }
}
