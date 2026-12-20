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
import { displayPath, pathMatches, type SourceFile } from "./discovery.ts";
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
  pending: boolean;
  needsContentDiff: boolean;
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
    return parseUnifiedDiff(options.diffPatch, options.changedScope, mapping);
  }
  // A commit range lets a user see findings introduced since a known revision; `--since` always names a Git ref, never a diff mode keyword.
  if (options.since) {
    return gitDiffScope(options.since, options.changedScope, projectRoot, false);
  }
  // A named diff compares the requested part of the checkout, unless `--diff-base` explicitly named a Git ref.
  if (options.diff) {
    // A lone dash expects patch text from stdin, supplied by the CLI before the scan.
    if (options.diff === "-") {
      throw new ChangedRegionError("--diff - requires diffPatch input; the CLI reads stdin before analysis.");
    }
    return gitDiffScope(options.diff, options.changedScope, projectRoot, options.isDiffExplicitRef !== true, options.workingTreeCommit);
  }
  return undefined;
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
 * @param changedScope - Attribution mode carried onto the resulting scope for downstream filtering.
 * @param projectRoot - Directory passed to Git so reported paths remain relative to the scan root.
 * @param allowDiffModes - true lets `staged`, `unstaged` and `working-tree` pick a mode; false (`--since`, `--diff-base`) reads them as Git refs
 * @param workingTreeCommit - Pinned HEAD for a size comparison, omitted for ordinary working-tree diffs.
 * @returns Scope populated with changed files, whole files, and per-file hunk ranges.
 */
function gitDiffScope(mode: string, changedScope: ChangedScopeMode, projectRoot: string, allowDiffModes = true, workingTreeCommit?: string): ChangedRegionScope {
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
      const staged = readDiff(["--cached"]);
      return hasGitHead(projectRoot) ? stagedInWorkingTreeLines(staged, readDiff(["HEAD", "--"]), readDiff([])) : staged;
    }
    // Unstaged mode reviews changes made since the last staging operation.
    if (mode === "unstaged") {
      return readDiff([]);
    }
    // Size comparisons reuse the commit pinned before scanning. Other working-tree reviews compare tracked files with HEAD.
    // Before the first commit, Git reports staged and unstaged edits separately. Untracked files always need their own lookup.
    if (mode === "working-tree") {
      const trackedScopes = workingTreeCommit || hasGitHead(projectRoot)
        ? [readDiff([workingTreeCommit ?? "HEAD", "--"])]
        : [readDiff(["--cached"]), readDiff([])];
      return mergeScopes(
        [...trackedScopes, untrackedFileScope(changedScope, projectRoot)],
        changedScope,
      );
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

/**
 * Spawns `git rev-parse` to check whether `HEAD` exists so `working-tree` can diff against `HEAD` instead of merging index coordinates.
 *
 * @param projectRoot - Directory passed to Git when verifying `HEAD`.
 * @returns True when `HEAD` resolves to a commit; false in a freshly initialized repository with an unborn `HEAD` or outside a repo.
 */
function hasGitHead(projectRoot: string): boolean {
  try {
    execFileSync("git", ["rev-parse", "--verify", "--quiet", "HEAD"], { cwd: projectRoot, stdio: ["ignore", "ignore", "ignore"] });
    return true;
  } catch {
    // For example, a brand-new repository after `git init` has staged files but no initial commit yet, so `HEAD` does not exist.
    return false;
  }
}

// Git header lines that record a change without a text hunk: a new, deleted or mode-changed file, a rename or copy, or a binary file.
const GIT_METADATA_PREFIXES = ["new file mode ", "deleted file mode ", "new mode ", "rename to ", "copy to ", "Binary files "];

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

// Reject Git's mnemonic prefixes in either direction so a label such as i/ for the index cannot be mistaken for a directory.
const MNEMONIC_PREFIX_PAIRS = new Set(["c:i", "i:c", "i:w", "w:i", "c:w", "w:c", "o:w", "w:o", "1:2", "2:1"]);
const ONE_FILE_GIT_HEADER = /^diff --git ("?)(\w)\/(.+)\1 \1(\w)\/\3\1$/u;

/**
 * Reports whether `rel` is a safe project-relative patch path without parent traversal, NUL bytes, or absolute/drive prefixes.
 *
 * @param rel - Normalised path extracted from a unified diff header.
 * @returns True when `rel` stays beneath a candidate root; otherwise false.
 */
function isSafeRelativePatchPath(rel: string): boolean {
  const trimmed = rel.replace(/\\/gu, "/").replace(/\/+$/u, "");
  if (!trimmed || trimmed === "." || trimmed.includes("\0") || trimmed.startsWith("/") || /^[A-Za-z]:/u.test(trimmed)) {
    return false;
  }
  return !trimmed.split("/").includes("..");
}

/**
 * Checks whether a `diff --git` line uses a `diff.mnemonicPrefix` letter pair such as `i/` and `w/`.
 *
 * @param line - Full `diff --git ...` header line outside hunk bodies.
 * @returns True when the source and destination start with a recognised pair, including reversed pairs.
 */
function isMnemonicPrefixGitHeader(line: string): boolean {
  const sameFile = ONE_FILE_GIT_HEADER.exec(line);
  if (sameFile?.[2] && sameFile[4]) {
    return MNEMONIC_PREFIX_PAIRS.has(`${sameFile[2]}:${sameFile[4]}`);
  }
  const rest = line.slice("diff --git ".length).trim();
  const first = readGitHeaderToken(rest, 0);
  const second = first ? readGitHeaderToken(rest, first.nextCursor) : undefined;
  if (!first || !second) {
    return false;
  }
  const oldToken = decodeGitPath(first.token);
  const newToken = decodeGitPath(second.token);
  if (oldToken.length < 3 || newToken.length < 3 || oldToken[1] !== "/" || newToken[1] !== "/") {
    return false;
  }
  return MNEMONIC_PREFIX_PAIRS.has(`${oldToken[0]}:${newToken[0]}`);
}

/**
 * Fails closed when a non-empty stdin patch names an escaping/absolute path or unmapped `diff.mnemonicPrefix` headers.
 *
 * @param diffText - Non-empty unified diff text supplied on stdin.
 * @returns Nothing. Returns cleanly when all header paths stay inside the root and avoid mnemonic prefixes.
 * @throws {ChangedRegionError} When a header path escapes the project root or uses mnemonic prefixes.
 */
function assertStdinPatchPathsSafe(diffText: string): void {
  const evidence = extractStdinRootEvidence(diffText);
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
  const launchSubdir = launchDirectoryPrefix(projectRoot) ?? "";
  const launchFromRepo = `${repoPrefix}${launchSubdir}`;
  if (!launchFromRepo) {
    return { prefix: "", prependPrefix: "" };
  }
  const launchRoot = join(repoRoot, launchFromRepo);
  const evidence = extractStdinRootEvidence(diffText);
  const safeAllPaths = [...evidence.allPaths].filter(isSafeRelativePatchPath);
  const presentBelow = safeAllPaths.filter((rel) => isRegularFileOnDisk(join(launchRoot, rel))).length;
  // With no files to match under the launch directory, keep Git's default repository-relative paths.
  if (presentBelow === 0) {
    return { prefix: repoPrefix, prependPrefix: "" };
  }
  // A staged patch can still match the index after a subsequent edit changes the copy on disk.
  if (evidence.blobByDest.size > 0) {
    // Until the root is known, skip content checks if either path is ignored. The file can still count as an existing destination.
    const eligibleBlobs = new Map([...evidence.blobByDest].filter(([rel]) => !ignoredPaths.some((pattern) =>
      pathMatches(pattern, displayPath(projectRoot, join(launchRoot, rel))) || pathMatches(pattern, displayPath(projectRoot, join(repoRoot, rel))))));
    const { below, atRoot } = countStdinBlobMatches(eligibleBlobs, launchRoot, repoRoot, launchFromRepo);
    if (below > 0 || atRoot > 0) {
      return below > atRoot ? { prefix: "", prependPrefix: launchSubdir } : { prefix: repoPrefix, prependPrefix: "" };
    }
  }
  // Without a content match, only surviving destinations can show which root the patch used.
  const safeDestinations = [...evidence.survivingDestinations].filter(isSafeRelativePatchPath);
  const destBelow = safeDestinations.filter((rel) => isRegularFileOnDisk(join(launchRoot, rel))).length;
  const destAtRoot = safeDestinations.filter((rel) => isRegularFileOnDisk(join(repoRoot, rel))).length;
  return destBelow > destAtRoot ? { prefix: "", prependPrefix: launchSubdir } : { prefix: repoPrefix, prependPrefix: "" };
}

// Mutable scanner state while walking unified diff headers outside hunk bodies for nested-root resolution.
interface EvidenceScanState {
  oldRem: number;
  newRem: number;
  sectionBlob: string | undefined;
  sectionDest: string | undefined;
  sectionHeaderDest: string | undefined;
  sectionDeleted: boolean;
}

/**
 * Scans unified diff headers outside hunk bodies to collect candidate paths, surviving destinations, and new-side blob prefixes.
 *
 * @param diffText - Unified diff text to inspect.
 * @returns Sets of named paths and surviving destinations plus a map of surviving destination paths to expected new-side blob prefixes.
 */
function extractStdinRootEvidence(diffText: string): StdinRootEvidence {
  const evidence: StdinRootEvidence = { allPaths: new Set(), survivingDestinations: new Set(), blobByDest: new Map(), sawMnemonicPrefix: false };
  const state: EvidenceScanState = { oldRem: 0, newRem: 0, sectionBlob: undefined, sectionDest: undefined, sectionHeaderDest: undefined, sectionDeleted: false };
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
    const toPath = decodeGitPath(line.slice(line.indexOf("to ") + 3));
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
 * Match both copies of an unchanged pathname because Git leaves spaces unquoted.
 * @param line - Full Git file header, with or without the usual a/ and b/ prefixes.
 * @returns The decoded path, or undefined when the two names differ.
 */
function sameGitHeaderPath(line: string): string | undefined {
  const target = /^diff --git ("?)a\/(.+)\1 (\1b\/\2\1)$/u.exec(line)?.[3];
  if (target) return diffPath(target);
  // With --no-prefix a leading a/ or b/ belongs to the actual filename.
  const literal = /^diff --git (.+) \1$/u.exec(line)?.[1];
  return literal ? decodeGitPath(literal) : undefined;
}

/**
 * Extracts normalized old and new paths from a `diff --git` header line.
 * Same-path matching runs first because Git leaves spaces unquoted in ordinary filenames, and an unquoted rename fallback splits on ` b/`
 * so path-safety checks still inspect destinations after spaces instead of truncating at the first whitespace boundary.
 *
 * @param line - Full `diff --git ...` header line.
 * @returns Object containing optional normalized `oldPath` and `newPath`.
 */
function parseGitHeaderPaths(line: string): { oldPath?: string; newPath?: string } {
  const same = sameGitHeaderPath(line);
  if (same !== undefined) {
    return { oldPath: same, newPath: same };
  }
  const rest = line.slice("diff --git ".length).trim();
  const first = readGitHeaderToken(rest, 0);
  const second = first ? readGitHeaderToken(rest, first.nextCursor) : undefined;
  if (second && rest.slice(second.nextCursor).trim()) {
    const split = rest.lastIndexOf(" b/");
    if (split !== -1) {
      return optionalHeaderPathPair(diffPath(rest.slice(0, split)), diffPath(rest.slice(split + 1)));
    }
  }
  return optionalHeaderPathPair(first ? diffPath(first.token) : undefined, second ? diffPath(second.token) : undefined);
}

/**
 * Packs non-empty, non-`/dev/null` source and destination paths into an optional header pair object.
 *
 * @param oldPath - Normalized source path, or undefined when missing.
 * @param newPath - Normalized destination path, or undefined when missing.
 * @returns Object containing `oldPath` and/or `newPath` when present and not `/dev/null`.
 */
function optionalHeaderPathPair(oldPath?: string, newPath?: string): { oldPath?: string; newPath?: string } {
  return {
    ...(oldPath && oldPath !== "/dev/null" ? { oldPath } : {}),
    ...(newPath && newPath !== "/dev/null" ? { newPath } : {}),
  };
}

/**
 * Reads one C-quoted or whitespace-delimited path token starting at or after `startCursor`.
 *
 * @param text - Tail of a `diff --git` line.
 * @param startCursor - Character offset to begin scanning.
 * @returns Extracted raw token and next offset, or undefined when no token remains.
 */
function readGitHeaderToken(text: string, startCursor: number): { token: string; nextCursor: number } | undefined {
  let cursor = startCursor;
  while (cursor < text.length && text[cursor] === " ") cursor += 1;
  if (cursor >= text.length) return undefined;
  if (text[cursor] !== '"') {
    const space = text.indexOf(" ", cursor);
    const end = space === -1 ? text.length : space;
    return { token: text.slice(cursor, end), nextCursor: end };
  }
  const start = cursor;
  cursor += 1;
  while (cursor < text.length) {
    if (text[cursor] === "\\") {
      cursor += 2;
      continue;
    }
    if (text[cursor] === '"') {
      return { token: text.slice(start, cursor + 1), nextCursor: cursor + 1 };
    }
    cursor += 1;
  }
  return { token: text.slice(start), nextCursor: text.length };
}

/**
 * Count matching destination blobs under projectRoot and repoRoot to identify the base of a relative patch.
 * Only retry with LF if neither disk nor index matches, because a possible conversion must not override an exact match.
 *
 * @param blobByDest - Map of patch destination paths to expected lowercase new-side blob hex prefixes.
 * @param projectRoot - Nested launch directory.
 * @param repoRoot - Git repository root directory.
 * @param prefix - Slash-terminated relative prefix from repoRoot to projectRoot.
 * @returns Counts of matching files under the launch directory (`below`) and under the repository root (`atRoot`).
 */
function countStdinBlobMatches(
  blobByDest: Map<string, string>,
  projectRoot: string,
  repoRoot: string,
  prefix: string,
): { below: number; atRoot: number } {
  const entries = [...blobByDest.entries()].filter(([rel]) => isSafeRelativePatchPath(rel));
  if (entries.length === 0) {
    return { below: 0, atRoot: 0 };
  }
  const belowDiskPaths = entries.map(([rel]) => join(projectRoot, rel));
  const rootDiskPaths = entries.map(([rel]) => join(repoRoot, rel));
  const diskBlobs = hashExistingFiles(repoRoot, [...belowDiskPaths, ...rootDiskPaths]);
  const belowIndexSpecs = entries.map(([rel]) => `:${prefix}${rel}`);
  const rootIndexSpecs = entries.map(([rel]) => `:${rel}`);
  const indexBlobs = lookupGitIndexBlobs(repoRoot, [...belowIndexSpecs, ...rootIndexSpecs]);

  let below = 0;
  let atRoot = 0;
  for (const [index, [, expected]] of entries.entries()) {
    const belowPath = belowDiskPaths[index] ?? "";
    const rootPath = rootDiskPaths[index] ?? "";
    const belowDisk = diskBlobs.get(belowPath);
    const belowIdx = indexBlobs.get(belowIndexSpecs[index] ?? "");
    const rootDisk = diskBlobs.get(rootPath);
    const rootIdx = indexBlobs.get(rootIndexSpecs[index] ?? "");
    const matchesBelow = belowDisk?.startsWith(expected) || belowIdx?.startsWith(expected);
    const matchesRoot = rootDisk?.startsWith(expected) || rootIdx?.startsWith(expected);
    if (matchesBelow || matchesRoot) {
      if (matchesBelow) below += 1;
      if (matchesRoot) atRoot += 1;
      continue;
    }
    if (belowDisk && matchesTextBlob(repoRoot, belowPath, belowDisk, expected)) below += 1;
    if (rootDisk && matchesTextBlob(repoRoot, rootPath, rootDisk, expected)) atRoot += 1;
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
    const eol = execFileSync("git", ["--literal-pathspecs", "ls-files", "--eol", "-z", "--", relative(repoRoot, path)], options);
    const info = eol.split("\t", 1)[0] ?? "";
    if (!/w\/(crlf|mixed)/u.test(info) || info.includes("attr/-text")) return false;
    // Unlike forced text, text=auto and core.autocrlf leave existing CRLF in the index alone.
    const hasText = info.includes("attr/text");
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

const INVALID_PATCH = "stdin did not contain a unified diff with complete file headers and hunks; pipe the output of git diff, or nothing when there is no change.";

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
    oldLinesRemaining: 0, newLinesRemaining: 0, gitHeader: undefined, filePair: false, oldPath: undefined, pending: false, needsContentDiff: false, change: false };
  // A final newline terminates the preceding record. Only another newline represents an empty context record.
  for (const line of diffText.replace(/\r?\n$/u, "").split(/\r?\n/)) {
    // Git’s end-of-file marker belongs to the preceding source line and uses no hunk lines.
    if (line === "\\ No newline at end of file") continue;
    // While either side still has lines, a line beginning with +++ or --- can be changed source text.
    if (state.oldLinesRemaining || state.newLinesRemaining) {
      consumeHunkBody(scope, state, line);
    } else {
      readDiffHeader(scope, state, line);
    }
  }
  finishPureRenameSection(scope, state);
  // A piped patch with unfinished ranges or headers cannot safely select changed lines. Empty input is a clean diff.
  if (stdin && (state.oldLinesRemaining || state.newLinesRemaining || state.pending || (!state.change && diffText.trim()))) {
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
    selectDiffFile(scope, state, destination);
    return;
  }
  // Each Git file section must supply its own change or metadata.
  if (line.startsWith("diff --git ")) {
    finishPureRenameSection(scope, state);
    // A new section cannot complete an unfinished one for a different file.
    if (state.pending) throw new ChangedRegionError(INVALID_PATCH);
    state.gitHeader = line;
    state.filePair = state.wholeFile = state.sectionDeleted = state.needsContentDiff = false;
    state.currentFile = undefined;
    state.pending = true;
  } else if (line.startsWith("--- ")) {
    // Another old-path header means the previous file lacks its new path or its hunk.
    if (!line.slice(4).trim() || (state.filePair && state.pending)) throw new ChangedRegionError(INVALID_PATCH);
    state.oldPath = diffPath(line.slice(4));
    // Text headers end the metadata section. This file now needs a new path and a hunk, so it is no longer a pure rename.
    state.gitHeader = undefined;
    state.renameTarget = undefined;
    state.wholeFile = line === "--- /dev/null";
    state.filePair = false;
    state.pending = true;
  } else if (state.gitHeader && line.startsWith("rename from ")) {
    recordRemovedFile(scope, state, decodeGitPath(line.slice("rename from ".length)));
  } else if (state.gitHeader && (indexNamesChangedContent(line) || similarityNeedsContentDiff(line))) {
    // Distinct index blobs or similarity below 100% promise a content diff or binary marker before the section ends.
    state.needsContentDiff = true;
    state.pending = true;
  } else {
    readDiffChange(scope, state, line);
  }
}

/**
 * Decodes a `+++ ` destination path and refuses blank or root-only headers such as `+++ b/` or `+++ ./`.
 *
 * @param rawPath - Raw path text following `"+++ "`.
 * @returns Normalized destination path or `"/dev/null"`.
 * @throws {ChangedRegionError} When the decoded destination is empty or not a safe relative path.
 */
function validatedPlusPath(rawPath: string): string {
  const dest = diffPath(rawPath);
  if (!dest.trim() || (dest !== "/dev/null" && !isSafeRelativePatchPath(dest))) {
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
 * Opens a counted hunk or records a metadata-only change because both occur in ordinary Git output.
 * @param scope - Changed files receiving surviving rename and copy destinations.
 * @param state - File headers and remaining line counts.
 * @param line - Patch line after file-header detection.
 * @returns Nothing. Records a completed change or the length of the next hunk.
 * @throws {ChangedRegionError} When a hunk has no file pair or a file has unexpected body lines.
 */
function readDiffChange(scope: ChangedRegionScope, state: DiffParseState, line: string): void {
  // A hunk identifies changed lines within the file named by the preceding headers.
  if (line.startsWith("@@")) {
    const hunk = /^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
    // A missing path pair or invalid range leaves no reliable location for a finding.
    if (!state.filePair || !hunk) throw new ChangedRegionError(INVALID_PATCH);
    state.oldLinesRemaining = Number(hunk[1] ?? 1);
    state.newLinesRemaining = Number(hunk[3] ?? 1);
    state.targetLine = Number(hunk[2]);
    state.needsContentDiff = false;
  } else if (state.gitHeader && (line === "GIT binary patch" || GIT_METADATA_PREFIXES.some(prefix => line.startsWith(prefix)))) {
    applyGitMetadataChange(scope, state, line);
  } else {
    // Trailing body lines overrun the advertised range. Git's email footer is allowed after a complete hunk.
    if (state.filePair && /^[ +\-]/u.test(line) && line !== "-- ") throw new ChangedRegionError(INVALID_PATCH);
    return;
  }
  state.change = true;
  state.pending = state.needsContentDiff;
}

/**
 * Records a Git metadata-only change (mode, empty new file, rename/copy, or binary marker) against `scope` and `state`.
 *
 * @param scope - Selection receiving surviving destinations and prior paths for deletions.
 * @param state - Active parse state updated in place.
 * @param line - Validated Git metadata change line.
 * @returns Nothing. Updates `scope` and `state` in place.
 */
function applyGitMetadataChange(scope: ChangedRegionScope, state: DiffParseState, line: string): void {
  if (state.gitHeader && line.startsWith("deleted file mode ")) {
    state.sectionDeleted = true;
    const oldPath = parseGitHeaderPaths(state.gitHeader).oldPath;
    if (oldPath) recordRemovedFile(scope, state, oldPath);
  }
  const binary = line === "GIT binary patch" || line.startsWith("Binary files ");
  if (binary) state.needsContentDiff = false;
  // Binary edits have no text hunks. The surviving file still needs parsing so a NUL byte can invalidate the scan.
  if (state.gitHeader && !state.sectionDeleted && (binary || line.startsWith("new mode ") || line.startsWith("new file mode "))) {
    const target = sameGitHeaderPath(state.gitHeader);
    if (target) {
      state.wholeFile = binary || line.startsWith("new file mode ");
      selectDiffFile(scope, state, target);
    }
  }
  // A rename or copy can select a destination even when none of its lines changed.
  if (line.startsWith("rename to ") || line.startsWith("copy to ")) {
    const target = decodeGitPath(line.slice(line.indexOf("to ") + 3));
    state.renameTarget = target;
    selectDiffFile(scope, state, target);
  }
}

/**
 * Decides whether a Git `index` line promises a text hunk or binary marker for an existing file.
 * An all-zero blob ID makes no promise: an added file is scanned whole and a deleted file has no lines to scan, and Git prints
 * that header alone for an empty file, or when an option such as `-I` hides every line.
 * Options such as `-w` can hide every line of a mode change or rename and print the same header alone; that output is refused,
 * because it matches a patch cut off after this line.
 * @param line - Patch line inside a Git file section, before its text headers.
 * @returns True when both blob IDs are nonzero and different, or when the line stops before it can show them equal.
 */
function indexNamesChangedContent(line: string): boolean {
  const blobs = /^index ([0-9a-f]+)\.\.([0-9a-f]+)(?: [0-7]+)?$/u.exec(line);
  // A line cut off inside its blob IDs, or before its mode, cannot show that the content is unchanged.
  if (!blobs) return /^index [0-9a-f]*\.{0,2}[0-9a-f]* ?$/u.test(line);
  return blobs[1] !== blobs[2] && !/^0+$/u.test(blobs[1] ?? "") && !/^0+$/u.test(blobs[2] ?? "");
}

/**
 * Registers a surviving target inside the scan root with its project-relative display path.
 * @param scope - Sets of changed and newly created files.
 * @param state - Selected directory prefix and current file cursor.
 * @param path - Target path relative to the patch root.
 * @returns Nothing. Adds the project-relative target when it falls inside the scan.
 */
function selectDiffFile(scope: ChangedRegionScope, state: DiffParseState, path: string): void {
  state.currentFile = mappedDiffPath(state, path);
  // Keep only surviving files inside the selected project when Git reports repository-relative paths.
  if (state.currentFile) {
    scope.changedFiles.add(state.currentFile);
    if (state.wholeFile) scope.wholeFiles.add(state.currentFile);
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
  if (path === "/dev/null" || !path.startsWith(state.prefix)) return undefined;
  return state.prependPrefix + path.slice(state.prefix.length);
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
 * Normalizes a unified-diff target-header path for finding lookup while preserving `/dev/null` as the deleted-target marker.
 *
 * @param rawPath - Raw path suffix extracted after the `+++ ` header prefix.
 * @returns Normalized forward-slash path relative to the diff root, or `/dev/null` for deleted targets.
 */
function diffPath(rawPath: string): string {
  // Git separates an optional timestamp with a tab. Spaces before the tab belong to the filename.
  const path = rawPath.replace(/\t.*$/u, "");
  return decodeGitPath(path).replace(/^(?:a|b)\//u, "");
}

// Git quotes non-ASCII bytes in octal and uses named escapes for control characters, quotation marks and literal backslashes.
const GIT_PATH_ESCAPES: Record<string, string> = { a: "\x07", b: "\b", t: "\t", n: "\n", v: "\v", f: "\f", r: "\r", '"': '"', "\\": "\\" };

/**
 * Decode the pathname Git prints in patch headers or rename metadata so it matches the file discovered on disk.
 *
 * @param path - A pathname from the patch, optionally enclosed in double quotes.
 * @returns The decoded Git pathname, including any directory prefix supplied by the caller.
 */
function decodeGitPath(path: string): string {
  // Git leaves ordinary names unquoted, including any spaces in the filename.
  if (!path.startsWith('"') || !path.endsWith('"')) return path;
  return path.slice(1, -1).replace(/(?:\\[0-7]{3})+|\\([abtnvfr"\\])/gu, (escaped: string, named: string | undefined) => {
    // Named escapes represent literal characters in the filename, such as a tab or quotation mark.
    if (named !== undefined) return GIT_PATH_ESCAPES[named] ?? named;
    // A UTF-8 character can span several octal-escaped bytes. Decode each run together.
    const octets = escaped.split("\\").slice(1).map(digits => Number.parseInt(digits, 8));
    return Buffer.from(octets).toString("utf8");
  });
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
    return execFileSync("git", args, { cwd: projectRoot, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  } catch (error) {
    // For example, `--since main` can fail in a shallow checkout where that branch is missing.
    // When Git supplies no detail, the user still sees that the change selection failed.
    const detail = error instanceof Error && "stderr" in error && typeof error.stderr === "string"
      ? error.stderr.split(/\r?\n/u)[0]
      : undefined;
    throw new ChangedRegionError(`Unable to read the requested Git changes${detail ? `: ${detail}` : "."}`);
  }
}
