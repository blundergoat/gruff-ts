// The one line-free identity a baseline stores for a finding, ratified for the family in
// `contracts/core/finding-identity.v1.json`.
//
// When a user runs `gruff-ts analyse --generate-baseline`, every ordinary finding is named by this identity and
// nothing positional. On the next `analyse --baseline` a finding that moved lines still matches, while a new
// sibling of the same rule never inherits the review.
//
// Three decisions live here:
// - a symbol-bearing finding is named by its symbol plus a declaration ordinal, so two same-named functions stay apart;
// - a finding naming no symbol falls back to its message with measured values normalised, so a grown file keeps its review;
// - a sensitive finding receives no identity at all, because a stored identity is what would let a review hide a secret.
import { createHash } from "node:crypto";
import type { ParsedScript } from "./parsed-script.ts";
import type { Finding } from "./types.ts";

// Token gruff-ts contributes to every identity, so the same rule on the same path never collides with another port's finding.
export const TOOL_LANGUAGE = "ts";

// Joins a symbol to its declaration ordinal; a symbol carrying it could forge another symbol's ordinal, so it gets no identity.
const ORDINAL_SEPARATOR = "#";

// Every number a message can state: a length, a count, a percentage, or a version, including groups such as 1,234 or 12.5.
const MEASURED_VALUE_PATTERN = /[0-9]+(?:[.,][0-9]+)*/gu;

// What every measured value becomes in a subject, so a file that grew from 1010 to 1200 lines keeps its reviewed identity.
const MEASURED_VALUE_PLACEHOLDER = "#";

// The pillar that marks a secret; the rule-id prefix is checked alongside it so a mis-tagged rule still cannot be baselined.
const SENSITIVE_PILLAR = "sensitive-data";

/*
 * One finding's durable name, plus the two facts matching needs alongside it.
 *
 * `declarationKey` is equal for two findings on one declaration; two different keys under one identity are a
 * collision, which the run reports by name and never hides.
 */
export interface FindingIdentity {
  identity: string;
  subject: string;
  declarationKey: string;
  rankMoved: boolean;
}

// One parsed declaration and the lines (plus optional 1-based columns) it covers, used to rank same-named declarations in one file.
// `nameLine` can be later than `startLine`, because a decorator or an earlier doc block opens the span.
export interface DeclarationSpan {
  name: string;
  startLine: number;
  endLine: number;
  startColumn?: number;
  endColumn?: number;
  nameLine?: number;
  isClassField?: boolean;
}

// Columns are stored as the fraction after the line number, capped so a long line never reaches the next line's position.
const COLUMN_POSITION_SCALE = 1_000_000;
const MAX_COLUMN_OFFSET = 999_999;

/*
 * Maps a finding to the line its declaration starts on and, when the parse is available, lists the start line of
 * every same-named declaration in its file.
 *
 * The list is what makes the ordinal count declarations rather than findings. Without it a clean earlier
 * declaration takes no slot, so the day it first warns it takes the later declaration's ordinal and stored review.
 * Stable contract: with the list present, a function's ordinal does not depend on which findings this run emitted.
 * A variable or type is numbered after the functions, and only while it has a finding.
 */
export interface DeclarationPositionResolver {
  (finding: Finding): number;
  sameNamedPositions?: (finding: Finding) => readonly number[];
  // Whether a function in a class field has this name. Those had no position in v3.
  namesClassField?: (finding: Finding) => boolean;
}

/**
 * Lists functions stored in class fields, such as `load = () => {}`. No size or complexity rule measures them, so
 * they have no block, but the documentation rules do report them.
 *
 * @param root - syntax node searched with everything below it
 * @param parsed - shared parsed syntax tree for the script
 * @returns One span for each class field whose value is a function, in no particular order.
 */
export function classFieldSpans(root: import("typescript").Node, parsed: ParsedScript): DeclarationSpan[] {
  const spans: DeclarationSpan[] = [];
  const members: import("typescript").PropertyDeclaration[] = [];
  // A loop, because a function that calls itself runs out of stack on long generated call chains.
  const pending = [root];
  for (let node = pending.pop(); node; node = pending.pop()) {
    for (const member of (node as { members?: Iterable<import("typescript").PropertyDeclaration> }).members ?? []) members.push(member);
    node.forEachChild((child) => {
      pending.push(child);
    });
  }
  for (const member of members) {
    const name = (member.name as { text?: string } | undefined)?.text;
    // An enum member or a plain field also has an initializer, but only a function has both parameters and a body.
    const callable = member.initializer as { parameters?: unknown; body?: unknown } | undefined;
    if (name && callable?.parameters && callable.body) {
      const start = parsed.sourceFile.getLineAndCharacterOfPosition(member.getStart(parsed.sourceFile));
      const end = parsed.sourceFile.getLineAndCharacterOfPosition(member.getEnd());
      const nameLine = parsed.sourceFile.getLineAndCharacterOfPosition(member.name.getStart(parsed.sourceFile)).line + 1;
      spans.push({ name, startLine: start.line + 1, startColumn: start.character + 1, endLine: end.line + 1, endColumn: end.character, nameLine, isClassField: true });
    }
  }
  return spans;
}

/** Raised when a finding cannot be given a durable name, so the run reports a baseline failure instead of guessing. */
export class BaselineIdentityError extends Error {}

/**
 * Check baseline eligibility. Stable contract: sensitive findings receive no baseline identity, so a stored review cannot suppress them.
 * A matching sensitiveExclusions entry with a written reason can remove a finding before baseline application.
 *
 * @param finding - finding whose pillar and rule ID are checked against sensitive-data
 * @returns False for findings in the sensitive-data pillar or with a rule ID starting with sensitive-data followed by a dot; otherwise true.
 */
export function isBaselineEligible(finding: Finding): boolean {
  return finding.pillar !== SENSITIVE_PILLAR && !finding.ruleId.startsWith(`${SENSITIVE_PILLAR}.`);
}

/**
 * Normalise numeric sequences in a finding message to keep a symbol-less finding's subject stable as measurements change.
 * Changes to the surrounding text still affect the subject.
 *
 * @param message - finding message text whose numeric sequences are replaced
 * @returns The message with numeric sequences, including digits joined by periods or commas, replaced by #.
 */
export function normaliseMeasuredValues(message: string): string {
  return message.replace(MEASURED_VALUE_PATTERN, MEASURED_VALUE_PLACEHOLDER);
}

/**
 * Build a stable baseline subject. An ordinal distinguishes declarations with the same symbol so each can be reviewed independently.
 *
 * @param finding - supplies the symbol or, when there is no symbol, the message used for matching
 * @param ordinal - one-based declaration rank used when the symbol can be named
 * @returns The symbol with its ordinal or the normalised message. Undefined means a reserved separator or empty message prevents naming.
 * @throws {BaselineIdentityError} - a symbol without the reserved separator was given an ordinal that is not a positive integer.
 */
export function baselineSubject(finding: Finding, ordinal: number): string | undefined {
  const symbol = finding.symbol && finding.symbol.length > 0 ? finding.symbol : undefined;
  // Normalise measured values so changes to the measurement can preserve the file-level subject.
  if (symbol === undefined) {
    return finding.message.length === 0 ? undefined : normaliseMeasuredValues(finding.message);
  }
  // A symbol carrying the separator could pose as another symbol's ordinal, so it is left unnamed rather than hashed ambiguously.
  if (symbol.includes(ORDINAL_SEPARATOR)) {
    return undefined;
  }
  // Defaulting a missing ordinal to 1 would merge namesakes back together, the collision the ordinal exists to prevent.
  if (!Number.isInteger(ordinal) || ordinal < 1) {
    throw new BaselineIdentityError(`finding ${finding.ruleId} in ${finding.filePath} has symbol "${symbol}" without a declaration ordinal`);
  }
  return `${symbol}${ORDINAL_SEPARATOR}${ordinal}`;
}

/**
 * Compute the stable 16-character baseline digest for a finding identity.
 * The explicit language lets conformance tests compare the calculation with pinned identities for other ports.
 *
 * @param toolLanguage - writer language token included in the hash input
 * @param ruleId - finding rule identifier included in the digest input
 * @param path - finding file path included in the digest input
 * @param subject - finding identity subject included in the digest input
 * @returns The 16-character lowercase hex prefix of the SHA-256 digest over the null-joined inputs.
 */
export function computeIdentityFor(toolLanguage: string, ruleId: string, path: string, subject: string): string {
  return createHash("sha256").update([toolLanguage, ruleId, path, subject].join("\0")).digest("hex").slice(0, 16);
}

/**
 * Assign stable baseline identities through the same path for generation and matching, preserving names already assigned to the full scan.
 *
 * @param findings - findings to rank together or whose stored identities and subjects to reuse
 * @param declarationPosition - resolver for declaration ranking. Defaults to the finding's line position.
 * @returns One identity record per input finding in order. Ineligible findings and findings with no usable subject receive undefined.
 */
export function findingIdentities(findings: Finding[], declarationPosition: DeclarationPositionResolver = declarationPositionByLine): Array<FindingIdentity | undefined> {
  const slots = symbolSlots(findings, declarationPosition);
  return findings.map((finding) => {
    // Findings classified as sensitive get no baseline identity, so a stored review cannot suppress them.
    if (!isBaselineEligible(finding)) {
      return undefined;
    }
    // Reuse a name assigned across the full scan so a filtered consumer preserves the declaration's original ordinal.
    if (finding.baselineIdentity !== undefined && finding.baselineSubject !== undefined) {
      return { identity: finding.baselineIdentity, subject: finding.baselineSubject, declarationKey: storedDeclarationKey(finding, finding.baselineSubject), rankMoved: finding.baselineRankMoved === true };
    }
    const named = slots.get(symbolKey(finding) ?? "");
    const subject = baselineSubject(finding, (named?.positions.indexOf(declarationPosition(finding)) ?? -1) + 1);
    // An unusable subject leaves the finding without a stable match key, so baseline matching cannot hide it.
    if (subject === undefined) {
      return undefined;
    }
    return {
      identity: computeIdentityFor(TOOL_LANGUAGE, finding.ruleId, finding.filePath, subject),
      subject,
      declarationKey: declarationKey(finding, declarationPosition),
      rankMoved: named?.isMoved ?? false,
    };
  });
}

// The numbering order for one name in one file: functions first, then variables and types with a finding.
interface SymbolSlots {
  positions: number[];
  isMoved: boolean;
}

/**
 * Identify the numbering group a finding belongs to.
 *
 * @param finding - finding whose file and symbol name the group
 * @returns The file and symbol joined, or undefined for a finding with no eligible symbol.
 */
function symbolKey(finding: Finding): string | undefined {
  const symbol = namedSymbol(finding);
  return symbol === undefined ? undefined : `${finding.filePath}\0${symbol}`;
}

/**
 * Order same-named declarations within each file so stable baseline identities distinguish namesakes.
 * Functions come first because every one is listed. A variable or type is listed only while it has a finding, so
 * numbering it among them moved a saved review to the next function as soon as someone fixed the variable.
 *
 * @param findings - current findings whose file and symbol define each group
 * @param declarationPosition - resolves declaration positions and can supply the positions of every same-named function
 * @returns Positions in numbering order for each group, and whether v3 could have numbered that group differently.
 */
function symbolSlots(findings: Finding[], declarationPosition: DeclarationPositionResolver): Map<string, SymbolSlots> {
  const groups = new Map<string, { functions: Set<number>; reported: Set<number>; isMoved: boolean }>();
  for (const finding of findings) {
    const key = symbolKey(finding);
    if (key === undefined) {
      continue;
    }
    const group = groups.get(key) ?? { functions: new Set<number>(), reported: new Set<number>(), isMoved: false };
    group.reported.add(declarationPosition(finding));
    for (const position of declarationPosition.sameNamedPositions?.(finding) ?? []) {
      group.functions.add(position);
    }
    group.isMoved ||= declarationPosition.namesClassField?.(finding) ?? false;
    groups.set(key, group);
  }
  return new Map([...groups].map(([key, { functions, reported, isMoved }]) => {
    const others = [...reported].filter((position) => !functions.has(position));
    const positions = [functions, others].flatMap((group) => [...group].sort((left, right) => left - right));
    return [key, { positions, isMoved: isMoved || (functions.size > 0 && others.length > 0) }];
  }));
}

/**
 * Build a stable collision key for the current finding, where distinct keys under the same baseline identity mark a collision.
 * Findings without an eligible symbol share a file-level key so repeated measurements can be matched by count.
 *
 * @param finding - finding whose symbol eligibility and position determine the collision key
 * @param declarationPosition - resolver returning the declaration position for a named finding
 * @returns The file-level key for findings without an eligible symbol, or a declaration key using the resolved position.
 */
function declarationKey(finding: Finding, declarationPosition: DeclarationPositionResolver): string {
  return namedSymbol(finding) === undefined ? "declaration:file" : `declaration:${declarationPosition(finding)}`;
}

/**
 * Build the stable collision key for a finding reusing its baseline identity to preserve grouping.
 *
 * @param finding - finding checked for an eligible symbol
 * @param subject - stored baseline subject used in the key for a named finding
 * @returns The file-level key when there is no eligible symbol, or a subject-scoped declaration key for a named finding.
 */
function storedDeclarationKey(finding: Finding, subject: string): string {
  return namedSymbol(finding) === undefined ? "declaration:file" : `declaration:subject:${subject}`;
}

/**
 * Extract the symbol used for stable declaration grouping, excluding findings ineligible for baseline matching.
 *
 * @param finding - finding checked for baseline eligibility and a non-empty symbol
 * @returns The non-empty symbol, or undefined when missing, empty, or ineligible (even when carrying a symbol) so it gets no rank.
 */
function namedSymbol(finding: Finding): string | undefined {
  if (!isBaselineEligible(finding)) {
    return undefined;
  }
  return finding.symbol && finding.symbol.length > 0 ? finding.symbol : undefined;
}

// Baseline v3 ranked these rules by the comment's own line, so one function could count as two declarations.
// v4 ranks them with their function. Their v3 reviews need checking again, because a saved rank can name another function.
export const COMMENT_RANKED_IN_V3_RULES: ReadonlySet<string> = new Set([
  "docs.missing-error-behavior-doc",
  "docs.missing-invariant-doc",
  "docs.missing-side-effect-doc",
  "docs.missing-why-for-complex-code",
]);

// Rules whose finding line anchors on a leading comment or tag above the callable declaration rather than inside its body span.
const DOCBLOCK_COMMENT_ANCHORED_RULES = new Set([
  "docs.missing-param-tag",
  "docs.missing-return-tag",
  "docs.stale-param-tag",
  ...COMMENT_RANKED_IN_V3_RULES,
]);

/**
 * Build a stable position resolver so moving a finding within a matched declaration preserves its position for ranking.
 * When spans carry column bounds, same-line same-named declarations receive distinct monotonic positions so each gets its own ordinal.
 *
 * @param spansByFile - parsed spans grouped by path for matching declarations and collecting same-name positions; empty map ranks by line alone
 * @returns Resolver with same-name positions. Uses the matching span's position or the finding's line, defaulting to 1 when unlocated.
 */
export function declarationPositionFromSpans(spansByFile: Map<string, DeclarationSpan[]>): DeclarationPositionResolver {
  /**
   * Resolve a stable declaration position for identity ranking, using the parsed span when it matches the finding.
   *
   * @param finding - occurrence whose path, line, optional column, and final symbol segment locate its declaration
   * @returns The matching declaration's position, or the finding's line when no span encloses it. A missing finding line is treated as 1.
   */
  const resolver: DeclarationPositionResolver = (finding: Finding) => {
    const line = finding.line ?? 1;
    const symbol = namedSymbol(finding);
    // Without an eligible symbol there is no declaration to rank, so use the finding's line position.
    if (symbol === undefined) {
      return line;
    }
    const wanted = symbol.split(".").at(-1) ?? symbol;
    const fileSpans = spansByFile.get(finding.filePath) ?? [];
    // Docblock findings anchor on the leading comment above the declaration, so map them to the nearest same-named span at or after that location.
    if (DOCBLOCK_COMMENT_ANCHORED_RULES.has(finding.ruleId)) {
      const following = nearestSpanAtOrAfter(fileSpans, wanted, line, finding.column);
      if (following !== undefined) {
        return spanPosition(following);
      }
    }
    // Choose the innermost enclosing span so nested or same-line same-named declarations each keep their own position.
    const enclosing = innermostEnclosingSpan(fileSpans, wanted, line, finding.endLine, finding.column);
    // A finding outside every span ranks by line alone, so two rules reporting one symbol on one line share an ordinal.
    return enclosing !== undefined ? spanPosition(enclosing) : line;
  };
  resolver.sameNamedPositions = (finding: Finding) => {
    const symbol = namedSymbol(finding);
    // With no eligible symbol there are no positions to add to ranking.
    // Qualified names rank from their findings alone because span names lack the class qualifier and could merge distinct methods.
    if (symbol === undefined || symbol.includes(".")) {
      return [];
    }
    return (spansByFile.get(finding.filePath) ?? []).filter((span) => span.name === symbol).map(spanPosition);
  };
  resolver.namesClassField = (finding: Finding) =>
    (spansByFile.get(finding.filePath) ?? []).some((span) => span.isClassField === true && span.name === namedSymbol(finding));
  return resolver;
}

/**
 * Encodes a 1-based line and optional 1-based column into one monotonic numeric position for declaration ranking.
 * Column 1 and absent columns produce the exact integer line number so single-column callers keep integer positions.
 *
 * @param line - one-based source line number
 * @param column - optional one-based source column number; omitted or 1 keeps the exact integer line number
 * @returns Monotonic numeric coordinate strictly less than `line + 1`.
 */
function positionForLineColumn(line: number, column?: number): number {
  return column !== undefined && column > 1
    ? line + Math.min(column - 1, MAX_COLUMN_OFFSET) / COLUMN_POSITION_SCALE
    : line;
}

/**
 * Returns the monotonic ranking position of a parsed declaration span from its start line and optional start column.
 *
 * @param span - parsed declaration span to position
 * @returns Monotonic numeric position preserving source order across lines and same-line columns.
 */
function spanPosition(span: DeclarationSpan): number {
  return positionForLineColumn(span.startLine, span.startColumn);
}

/**
 * Checks whether `span` encloses a finding's `(line, endLine, column)`, applying end-line and column bounds when available.
 *
 * @param span - candidate declaration span to test
 * @param line - one-based finding start line
 * @param endLine - optional one-based finding end line that must not extend past `span.endLine`
 * @param column - optional one-based finding column
 * @returns True when the finding location falls within `span`; otherwise false.
 */
function spanEnclosesLocation(span: DeclarationSpan, line: number, endLine: number | undefined, column: number | undefined): boolean {
  // A finding outside the declaration's lines belongs to some other declaration.
  if (span.startLine > line || line > span.endLine) {
    return false;
  }
  // A finding that runs past the declaration's last line is not inside it.
  if (endLine !== undefined && endLine > span.endLine) {
    return false;
  }
  // Without a finding column, the line bounds alone decide.
  if (column === undefined) {
    return true;
  }
  // On the declaration's first line, a finding left of its start column belongs to an earlier declaration on that line.
  if (span.startLine === line && span.startColumn !== undefined && column < span.startColumn) {
    return false;
  }
  // On the declaration's last line, a finding right of its end column belongs to a later declaration on that line.
  if (span.endLine === line && span.endColumn !== undefined && column > span.endColumn) {
    return false;
  }
  return true;
}

/**
 * Picks the tightest same-named declaration that contains the finding's line, end line and column.
 * Nested functions and same-line functions with one name then keep separate baseline positions.
 *
 * @param spans - parsed declaration spans for the finding's file
 * @param wantedName - unqualified declaration symbol name being matched
 * @param line - one-based finding line that must lie within `[startLine, endLine]`
 * @param endLine - optional one-based finding end line used to distinguish same-start-line declarations of different lengths
 * @param column - optional one-based finding column used to disambiguate same-line declarations
 * @returns The matching enclosing span with the smallest span (tie-broken by latest start position), or undefined if none encloses the location.
 */
function innermostEnclosingSpan(spans: readonly DeclarationSpan[], wantedName: string, line: number, endLine?: number, column?: number): DeclarationSpan | undefined {
  let best: DeclarationSpan | undefined;
  const hasColumn = column !== undefined;
  for (const span of spans) {
    // Skip declarations with another name and those that do not contain the finding.
    if (span.name !== wantedName || !spanEnclosesLocation(span, line, endLine, column)) {
      continue;
    }
    // Keep the tightest match, so a nested same-named function wins over the one around it.
    if (best === undefined || isTighterEnclosingSpan(span, best, hasColumn)) {
      best = span;
    }
  }
  return best;
}

/**
 * Compares two enclosing spans by line length, optional same-line column width, and latest start position.
 *
 * @param candidate - newly considered enclosing span
 * @param currentBest - tightest enclosing span selected so far
 * @param hasColumn - true when the finding supplied a column so same-line width can disambiguate nested spans
 * @returns True when `candidate` is strictly tighter than `currentBest` (or tied in size with a later start position).
 */
function isTighterEnclosingSpan(candidate: DeclarationSpan, currentBest: DeclarationSpan, hasColumn: boolean): boolean {
  const candidateLines = candidate.endLine - candidate.startLine;
  const bestLines = currentBest.endLine - currentBest.startLine;
  // Fewer lines means the more deeply nested declaration.
  if (candidateLines !== bestLines) {
    return candidateLines < bestLines;
  }
  const candidateWidth = singleLineSpanWidth(candidate, hasColumn);
  const bestWidth = singleLineSpanWidth(currentBest, hasColumn);
  // With equal line counts on one line, the narrower span is the inner declaration.
  if (candidateWidth !== bestWidth) {
    return candidateWidth < bestWidth;
  }
  return spanPosition(candidate) > spanPosition(currentBest);
}

/**
 * Computes the column width of a single-line span when column disambiguation is active, or `Infinity` otherwise.
 *
 * @param span - declaration span to measure
 * @param hasColumn - true when the finding carries a column coordinate
 * @returns Column width for a column-bounded single-line span, or `Infinity` when width comparison does not apply.
 */
function singleLineSpanWidth(span: DeclarationSpan, hasColumn: boolean): number {
  // Width breaks ties only for one-line spans with both columns known; every other span compares as equal.
  if (!hasColumn || span.startLine !== span.endLine || span.startColumn === undefined || span.endColumn === undefined) {
    return Number.POSITIVE_INFINITY;
  }
  return span.endColumn - span.startColumn;
}

/**
 * Checks whether a span starts before a doc comment's location; on a shared line only a real start column can put it earlier.
 * A span whose leading JSDoc starts its first line has no column, so an indented `/**` on that line still belongs to it.
 * A comment between the span's first line and its name, such as one below a decorator, belongs to it too.
 *
 * @param span - candidate declaration span
 * @param line - one-based line of the doc comment the finding points at
 * @param column - optional one-based column of that doc comment; absent means only lines are compared
 * @returns True when the span starts and is named on earlier lines, or starts earlier on the same line by a known column
 */
function startsBeforeLocation(span: DeclarationSpan, line: number, column: number | undefined): boolean {
  // Different lines settle order immediately without needing column coordinates.
  if (span.startLine !== line) {
    return span.startLine < line && (span.nameLine === undefined || span.nameLine < line);
  }
  // Columns compare only when both are known, which is the case for two same-named declarations on one line.
  return column !== undefined && span.startColumn !== undefined && span.startColumn < column;
}

/**
 * Finds the nearest same-named declaration span starting at or after a leading-comment finding location.
 *
 * @param spans - parsed declaration spans for the finding's file
 * @param wantedName - unqualified declaration symbol name being matched
 * @param line - one-based comment or tag line where the docblock finding is anchored
 * @param column - optional one-based finding column used to disambiguate same-line declarations
 * @returns The matching span with the smallest start position at or after `(line, column)`, or undefined when none follows.
 */
function nearestSpanAtOrAfter(spans: readonly DeclarationSpan[], wantedName: string, line: number, column?: number): DeclarationSpan | undefined {
  let nearest: DeclarationSpan | undefined;
  let nearestPosition = Number.POSITIVE_INFINITY;
  for (const span of spans) {
    const candidatePosition = spanPosition(span);
    // Skip other names and declarations that start before the doc comment the finding points at.
    if (span.name !== wantedName || startsBeforeLocation(span, line, column)) {
      continue;
    }
    // Keep the closest following declaration, which is the one the doc comment sits above.
    if (nearest === undefined || candidatePosition < nearestPosition) {
      nearest = span;
      nearestPosition = candidatePosition;
    }
  }
  return nearest;
}

/**
 * Resolve a stable declaration position from the finding's own line when parsed declarations are unavailable.
 *
 * @param finding - finding whose line property supplies the fallback position
 * @returns The finding's line number, or 1 for unlocated findings.
 */
export function declarationPositionByLine(finding: Finding): number {
  return finding.line ?? 1;
}
