// Shared syntax-only parse boundary (ADR-012): parses each analysed script at most once per run.
//
// Feeds parse diagnostics, security-flow analysis, docblock rules, and AST callable discovery from one syntax tree:
// - prevents triple parser overhead and drift between rule modules;
// - owns script-kind mapping, decorator masking, and callable enumeration consumed by block, complexity, and naming rules.
import { createRequire } from "node:module";
import { commentRecords, isDividerComment, isFileOverviewComment } from "./comment-scanner.ts";
import type { RunDiagnostic } from "./types.ts";

// Loaded via createRequire because typescript ships as CommonJS; usage stays bounded to syntax
// walking - no type checker, program, language service, or emit (ADR-012).
const require = createRequire(import.meta.url);
const typescriptSyntax = require("typescript") as typeof import("typescript");

type TsSourceFile = import("typescript").SourceFile;
type TsNode = import("typescript").Node;
type TsDiagnostic = import("typescript").DiagnosticWithLocation;

// Minimal file identity the parser needs: the display path picks the grammar and labels
// diagnostics; the script flag keeps config/text inputs from ever paying parser cost.
export interface ParsedScriptInput {
  displayPath: string;
  isScript: boolean;
}

// One parse result shared by every downstream consumer within a single analysis run.
export interface ParsedScript {
  sourceFile: TsSourceFile;
  diagnostics: RunDiagnostic[];
}

/*
 * One cached projection of the shared syntax tree. Every block rule reads this same result, so no
 * rule walks or parses the user's file twice.
 */
interface ParsedSyntaxIndex {
  callablePoints: CallableMatchPoint[];
  decoratedPrivateModifiers: Set<number>;
  // Callables only the size and complexity rules measure; every other block rule reads `callablePoints` alone.
  measuredOnlyPoints: CallableMatchPoint[];
}

const parsedSyntaxIndexes = new WeakMap<ParsedScript, ParsedSyntaxIndex>();

/**
 * Locates decorated methods by their private modifier so an identically named sibling cannot inherit the exemption.
 * @param parsed - shared syntax tree for the file containing decorator syntax
 * @returns Source offsets of private modifiers on methods carrying a decorator.
 */
export function decoratedPrivateModifiers(parsed: ParsedScript): Set<number> {
  return parsedSyntaxIndex(parsed).decoratedPrivateModifiers;
}

/**
 * Distinguishes interface and object type members from class methods and function overloads.
 * @param node - callable from the shared parse, absent in a text-only scan
 * @returns True only for a method signature in a type.
 */
export function isTypeOnlyMethod(node: TsNode | undefined): boolean {
  return node !== undefined && typescriptSyntax.isMethodSignature(node);
}

const overloadGroups = new WeakMap<TsNode, Set<TsNode>>();

/**
 * Groups consecutive function declarations once per module so only the first overload owns the documentation finding.
 * @param node - callable whose preceding declaration may be a signature for the same function
 * @returns True for later signatures and the implementation in a contiguous overload group.
 */
export function isOverloadContinuation(node: TsNode | undefined): boolean {
  if (!node || !typescriptSyntax.isFunctionDeclaration(node)) return false;
  const parent = node.parent;
  if (!typescriptSyntax.isSourceFile(parent) && !typescriptSyntax.isModuleBlock(parent)) return false;
  let continuations = overloadGroups.get(parent);
  if (!continuations) {
    continuations = new Set();
    let previousName: string | undefined;
    for (const statement of parent.statements) {
      const declaration = typescriptSyntax.isFunctionDeclaration(statement) ? statement : undefined;
      if (previousName && declaration?.name?.text === previousName) continuations.add(statement);
      previousName = declaration && !declaration.body ? declaration.name?.text : undefined;
    }
    overloadGroups.set(parent, continuations);
  }
  return continuations.has(node);
}

// `createSourceFile` recovers from syntax errors and records them on an internal field; this
// narrow extension types that field without widening the public TypeScript surface.
interface ParsedSourceFileWithDiagnostics extends TsSourceFile {
  parseDiagnostics: TsDiagnostic[];
}

// Test-visible parse counter backing the one-parse-per-script assertion; never drives behavior.
let parseCount = 0;

/**
 * Reads how many times the shared parser has run in this process; tests subtract before/after
 * snapshots to assert one parse per analysed script.
 *
 * @returns Total number of scripts parsed by `parseScript` in this process.
 */
export function parsedScriptParseCount(): number {
  return parseCount;
}

/**
 * Parses one script into the shared boundary result. Non-script inputs return undefined so a
 * config or text file never parses; diagnostics always cover the whole file (never range-filtered).
 * Each script input increments the process-wide parse count exposed by parsedScriptParseCount.
 *
 * @param file - display path plus the script flag from discovery; a false script flag skips parsing
 * @param source - decoded file text; empty script text produces a source file with no diagnostics
 * @returns - shared parse result. No diagnostics means a clean parse. Undefined means the script flag was false.
 */
export function parseScript(file: ParsedScriptInput, source: string): ParsedScript | undefined {
  // Config and text inputs do not enter the script parser, so callers receive no parse result.
  if (!file.isScript) {
    return undefined;
  }
  parseCount += 1;
  // A `.mts` file is marked as an ES module and a `.cts` file as CommonJS, matching how Node loads them; other extensions leave the format unset.
  const path = file.displayPath.toLowerCase();
  const options: import("typescript").CreateSourceFileOptions = {
    languageVersion: typescriptSyntax.ScriptTarget.Latest,
    ...(path.endsWith(".mts") ? { impliedNodeFormat: typescriptSyntax.ModuleKind.ESNext }
      : path.endsWith(".cts") ? { impliedNodeFormat: typescriptSyntax.ModuleKind.CommonJS } : {}),
  };
  const parsedSourceFile = typescriptSyntax.createSourceFile(file.displayPath, source, options, true, scriptKindFor(file.displayPath)) as ParsedSourceFileWithDiagnostics;
  const firstParseError = parsedSourceFile.parseDiagnostics[0];
  return {
    sourceFile: parsedSourceFile,
    // One report entry per malformed file keeps diagnostics proportional to affected files.
    diagnostics: firstParseError
      ? [summarizeParseErrors(file, parsedSourceFile, firstParseError, parsedSourceFile.parseDiagnostics.length)]
      : [],
  };
}

/**
 * Masks decorators with spaces while preserving line breaks and offsets, so decorator-only lines read as blank.
 *
 * @param text - the parsed source text, or a same-length masking of it such as the source with its comments blanked
 * @param parsed - the shared parse of that source
 * @returns Text with decorator characters replaced by spaces except for CR and LF.
 */
export function maskDecorators(text: string, parsed: ParsedScript): string {
  return blankRanges(text, decoratorRanges(parsed));
}

// A half-open span of source offsets to blank, from `start` up to but not including `end`.
interface BlankRange {
  start: number;
  end: number;
}

/**
 * Collects the span of every decorator in the parse, nested decorators included.
 *
 * @param parsed - the shared parse whose decorators are collected
 * @returns One span per decorator in visit order; spans may overlap when a decorator's arguments hold another decorator.
 */
function decoratorRanges(parsed: ParsedScript): BlankRange[] {
  const ranges: BlankRange[] = [];
  /**
   * Visits a syntax node and its descendants, recording each decorator's span.
   *
   * @param node - syntax node inspected for a decorator and traversed recursively
   * @returns Nothing. Appends decorator spans to the shared list.
   */
  const visit = (node: TsNode): void => {
    // A decorator's span runs from its at sign to the end of its expression, arguments included.
    if (node.kind === typescriptSyntax.SyntaxKind.Decorator) {
      ranges.push({ start: node.getStart(parsed.sourceFile), end: node.end });
    }
    node.forEachChild(visit);
  };
  parsed.sourceFile.forEachChild(visit);
  return ranges;
}

/**
 * Flags lines for the function-block, for-of body and module counts in FAMILY-CONTRACT section 12.
 * Blank lines and comment-only lines do not count. With a parse, decorator-only lines do not count either.
 * Nonblank string and template text outside those masked spans counts as code.
 *
 * @param source - decoded file text whose comment ranges and line boundaries determine the flags
 * @param parsed - the shared parse of source; without it decorators are not recognised and count as code
 * @returns - one flag per LF- or CRLF-delimited line in source order. Empty source returns one false flag.
 */
export function codeLineFlags(source: string, parsed?: ParsedScript): readonly boolean[] {
  const cached = parsed ? codeLineFlagsByParse.get(parsed) : undefined;
  if (cached?.source === source) {
    return cached.flags;
  }
  const ranges: BlankRange[] = commentRecords(source).map((comment) => ({
    start: comment.startIndex,
    end: comment.kind === "block" ? Math.min(source.length, comment.endIndex + 1) : comment.endIndex,
  }));
  if (parsed) {
    ranges.push(...decoratorRanges(parsed));
  }
  const flags = blankRanges(source, ranges).split(/\r?\n/).map((line) => line.trim() !== "");
  if (parsed) {
    codeLineFlagsByParse.set(parsed, { source, flags });
  }
  return flags;
}

// The block scans, the line rules and the project index all read one file's flags, so each parse keeps them.
// Other text under the same parse is computed afresh and replaces them.
const codeLineFlagsByParse = new WeakMap<ParsedScript, { source: string; flags: readonly boolean[] }>();

/**
 * Replaces every character inside the ranges with a space, except CR and LF, so offsets and line numbers stay fixed.
 * Overlapping ranges blank their union, and the parts of a range past the end of text are ignored.
 * The result is deterministic: it depends on the union of the ranges, not their order, and the caller's list keeps its order.
 *
 * @param text - text to mask
 * @param ranges - half-open spans of offsets into text, in any order
 * @returns Text of the same length with the ranges blanked.
 */
function blankRanges(text: string, ranges: BlankRange[]): string {
  const pieces: string[] = [];
  let cursor = 0;
  for (const range of [...ranges].sort((left, right) => left.start - right.start)) {
    // An earlier comment or decorator may already cover part of this range. Copy each source position only once.
    const start = Math.max(range.start, cursor);
    const end = Math.min(range.end, text.length);
    if (end > start) {
      pieces.push(text.slice(cursor, start), text.slice(start, end).replace(/[^\r\n]/g, " "));
      cursor = end;
    }
  }
  pieces.push(text.slice(cursor));
  return pieces.join("");
}

/**
 * Selects the TypeScript parser mode from `path`'s case-sensitive extension so JSX and TSX are parsed correctly.
 * Recognises `.tsx`, `.jsx`, `.js`, `.mjs`, and `.cjs`; all other paths use TS mode.
 *
 * @param path - file path whose trailing extension selects the grammar mode
 * @returns TypeScript `ScriptKind` (`TSX`, `JSX`, `JS`, or `TS`) matching the extension.
 */
export function scriptKindFor(path: string): import("typescript").ScriptKind {
  if (path.endsWith(".tsx")) {
    return typescriptSyntax.ScriptKind.TSX;
  }
  if (path.endsWith(".jsx")) {
    return typescriptSyntax.ScriptKind.JSX;
  }
  if (path.endsWith(".js") || path.endsWith(".mjs") || path.endsWith(".cjs")) {
    return typescriptSyntax.ScriptKind.JS;
  }
  return typescriptSyntax.ScriptKind.TS;
}

/**
 * Builds the single parse-error entry reported for a source file.
 * Multiple parser errors retain their count and first location so one malformed file cannot flood the report.
 *
 * @param file - discovered source metadata used for the reported path
 * @param sourceFile - parser output used to translate the first error offset into a source line
 * @param firstParseError - first parser error; a missing offset falls back to line 1
 * @param parseErrorCount - total errors in this file; callers provide at least one
 * @returns one diagnostic for the file; reports parser errors without throwing
 */
function summarizeParseErrors(file: ParsedScriptInput, sourceFile: TsSourceFile, firstParseError: TsDiagnostic, parseErrorCount: number): RunDiagnostic {
  // TypeScript can omit an offset for malformed input; line 1 remains a usable report anchor.
  const firstErrorLine = firstParseError.start === undefined
    ? 1
    : sourceFile.getLineAndCharacterOfPosition(firstParseError.start).line + 1;
  const firstErrorMessage = typescriptSyntax.flattenDiagnosticMessageText(firstParseError.messageText, " ");
  // A single error keeps the established wording; larger sets expose their count without repeated entries.
  const parseErrorMessage = parseErrorCount === 1
    ? `TypeScript syntax error: ${firstErrorMessage}`
    : `TypeScript syntax errors: ${parseErrorCount} diagnostics in this file; first: ${firstErrorMessage}`;
  return {
    diagnosticType: "parse-error",
    message: parseErrorMessage,
    filePath: file.displayPath,
    line: firstErrorLine,
  };
}

/*
 * One discovered callable match point projected from the shared syntax tree for block rules.
 *
 * Invariant: preserves the exact line anchor and slicing rules the block parser expects so existing finding fingerprints never move.
 */
export interface CallableMatchPoint {
  lineIndex: number;
  // Zero-based first line of the declaration (modifiers included, docs excluded) so split headers keep doc lookup intact.
  declarationLineIndex: number;
  // Zero-based first line after the previous code, where this declaration's docs and decorators can begin.
  // Zero when the callable is a value inside an expression, whose docs sit above the whole expression.
  leadingLineIndex: number;
  // Zero-based line of the callable's final token, preferred over brace walking so `{}` in defaults cannot truncate bodies.
  endLineIndex: number;
  name: string;
  params: string;
  parameterCount: number;
  isTestCallable: boolean;
  // Syntax-backed visibility keeps split-line modifiers and file-level re-exports scoped to the
  // declaration that owns them without moving the legacy name-line finding anchor.
  isDirectlyExported: boolean;
  isExplicitlyPublic: boolean;
  isModuleScoped: boolean;
  // False for signature-only declarations: interface and type-literal methods, overload
  // signatures, and abstract or ambient members. The block rules use this instead of guessing
  // from text, because a multi-line signature reads like an implementation on its first line.
  hasBody: boolean;
  // True only for a declaration carrying the `override` modifier: its base class chose the name.
  isOverride: boolean;
  // Shared-parse node whose parameters and body belong to this stable analysed block.
  callableNode: TsNode;
}

/**
 * Returns cached callable points, building the shared syntax index on first access. Ties go to the first point recorded on the line.
 * Covers named functions, identifier-named methods and signatures, constructors, and identifier-bound const or let function values.
 * Bare test and it calls need a literal title and a function callback. These callbacks take priority over other points on the same line.
 *
 * @param parsed - script parse whose syntax tree is indexed
 * @returns - cached points sorted by zero-based source line; empty when no supported callable is found
 */
export function callableMatchPoints(parsed: ParsedScript): CallableMatchPoint[] {
  return parsedSyntaxIndex(parsed).callablePoints;
}

/**
 * List the four callable forms reserved for size and complexity checks in FAMILY-CONTRACT.md section 12.
 * Covers function or arrow expressions in non-computed properties, member assignments, identifier-bound var initializers and immediate calls.
 * Uses the shared syntax index and caches it on first access for this parse.
 *
 * @param parsed - script parse whose syntax index supplies the callable locations
 * @returns the cached match points in source order, empty when the script uses none of those forms
 */
export function measuredOnlyCallablePoints(parsed: ParsedScript): CallableMatchPoint[] {
  return parsedSyntaxIndex(parsed).measuredOnlyPoints;
}

/**
 * Builds or retrieves the cached syntax index for `parsed` so that block rules share one walk.
 * Caches the index by parse identity and reuses it on later calls.
 *
 * @param parsed - shared script parse whose syntax tree is indexed
 * @returns The stable index holding ordinary callable points sorted by line and measured-only points in traversal order.
 */
function parsedSyntaxIndex(parsed: ParsedScript): ParsedSyntaxIndex {
  const cachedIndex = parsedSyntaxIndexes.get(parsed);
  // Multiple rule consumers reach the same file, so a completed projection is reused verbatim.
  if (cachedIndex) {
    return cachedIndex;
  }
  const callablePointsByLine = new Map<number, CallableMatchPoint>();
  const decoratedPrivateModifiers = new Set<number>();
  const measuredOnlyPoints: CallableMatchPoint[] = [];
  /**
   * Visits a syntax node and its descendants to populate the shared callable map and list of measured-only points.
   *
   * @param node - AST node inspected for callable match points and traversed recursively
   * @returns Nothing. Records any matching declaration and measured-only points in the enclosing collections.
   */
  const visitSyntaxNode = (node: TsNode): void => {
    if (node.kind === typescriptSyntax.SyntaxKind.PrivateKeyword && typescriptSyntax.isMethodDeclaration(node.parent) && typescriptSyntax.getDecorators(node.parent)?.length) {
      decoratedPrivateModifiers.add(node.getStart(parsed.sourceFile));
    }
    recordCallablePoint(callablePointsByLine, matchPointFor(parsed.sourceFile, node));
    const measuredOnlyPoint = measuredOnlyPointFor(parsed.sourceFile, node);
    if (measuredOnlyPoint) {
      measuredOnlyPoints.push(measuredOnlyPoint);
    }
    node.forEachChild(visitSyntaxNode);
  };
  parsed.sourceFile.forEachChild(visitSyntaxNode);
  const syntaxIndex: ParsedSyntaxIndex = {
    decoratedPrivateModifiers,
    callablePoints: [...callablePointsByLine.values()].sort((left, right) => left.lineIndex - right.lineIndex),
    measuredOnlyPoints,
  };
  parsedSyntaxIndexes.set(parsed, syntaxIndex);
  return syntaxIndex;
}

/**
 * Updates `callablePointsByLine` with `callablePoint` under the one-block-per-line policy.
 *
 * @param callablePointsByLine - map keyed by zero-based `lineIndex` holding the winning point per line
 * @param callablePoint - candidate callable point, or undefined when the visited node is not a callable declaration
 * @returns Nothing. Inserts `callablePoint` or replaces a non-test point with a test callback; undefined leaves the map unchanged.
 */
function recordCallablePoint(callablePointsByLine: Map<number, CallableMatchPoint>, callablePoint: CallableMatchPoint | undefined): void {
  // Most syntax nodes are not callable declarations, so they add no report block.
  if (!callablePoint) {
    return;
  }
  const existingPoint = callablePointsByLine.get(callablePoint.lineIndex);
  // A test callback replaces a non-test point on the same line. Otherwise the first recorded point stays.
  if (!existingPoint || (callablePoint.isTestCallable && !existingPoint.isTestCallable)) {
    callablePointsByLine.set(callablePoint.lineIndex, callablePoint);
  }
}

/**
 * Builds a match point for named functions, identifier-named methods or signatures, constructors,
 * identifier-bound const/let function values, and bare test or it calls with a literal title and callback.
 *
 * @param sourceFile - parsed TypeScript source file used for positions and parameter text
 * @param node - AST node inspected for a supported callable form
 * @returns Match point for supported declarations, or undefined for unsupported shapes including accessors and anonymous declarations.
 */
function matchPointFor(sourceFile: TsSourceFile, node: TsNode): CallableMatchPoint | undefined {
  if (typescriptSyntax.isFunctionDeclaration(node) && node.name) {
    return declarationPoint(sourceFile, node.name.getStart(sourceFile), node, node.name.text, node.parameters);
  }
  if ((typescriptSyntax.isMethodDeclaration(node) || typescriptSyntax.isMethodSignature(node)) && typescriptSyntax.isIdentifier(node.name)) {
    return declarationPoint(sourceFile, node.name.getStart(sourceFile), node, node.name.text, node.parameters);
  }
  if (typescriptSyntax.isConstructorDeclaration(node)) {
    // Constructors have no name node, so the match point uses the parameter-list position as its anchor.
    return declarationPoint(sourceFile, node.parameters.pos, node, "constructor", node.parameters);
  }
  if (typescriptSyntax.isVariableDeclaration(node)) {
    return variableInitializerPoint(sourceFile, node);
  }
  if (typescriptSyntax.isCallExpression(node)) {
    return testCallbackPoint(sourceFile, node);
  }
  return undefined;
}

/**
 * Projects `node` into a size/complexity-only match point for a var binding, object key, member assignment, or immediate invocation.
 *
 * @param sourceFile - parsed TypeScript source file used for positions and parameter text
 * @param node - AST node inspected against the four measured-only function-value forms
 * @returns Match point for the first matching form, or undefined when no supported function-value form matches.
 */
function measuredOnlyPointFor(sourceFile: TsSourceFile, node: TsNode): CallableMatchPoint | undefined {
  return varFunctionPoint(sourceFile, node) ?? keyFunctionPoint(sourceFile, node) ?? memberFunctionPoint(sourceFile, node) ?? invokedFunctionPoint(sourceFile, node);
}

/**
 * Extracts a match point for an identifier-named `var` binding initialized with a function expression or arrow, naming it after the variable.
 *
 * @param sourceFile - parsed TypeScript source file used for positions and parameter text
 * @param node - AST node checked for a `var` declaration with a function or arrow initializer
 * @returns Callable match point anchored at the variable identifier, or undefined for other shapes.
 */
function varFunctionPoint(sourceFile: TsSourceFile, node: TsNode): CallableMatchPoint | undefined {
  if (!typescriptSyntax.isVariableDeclaration(node) || !typescriptSyntax.isIdentifier(node.name) || !isVarList(node.parent)) {
    return undefined;
  }
  const initializer = node.initializer ? withoutParentheses(node.initializer) : undefined;
  if (!isFunctionValue(initializer)) {
    return undefined;
  }
  return declarationPoint(sourceFile, node.name.getStart(sourceFile), initializer, node.name.text, initializer.parameters);
}

/**
 * Projects a non-computed object property assigned a function expression or arrow into a match point.
 * Prefixes the key with the object's variable or assignment target when known, keeping the bare key without an owner name.
 *
 * @param sourceFile - parsed TypeScript source file used for positions and parameter text
 * @param node - AST node checked for a non-computed property assignment with a function-value initializer
 * @returns Callable match point for the property function, or undefined when `node` does not match.
 */
function keyFunctionPoint(sourceFile: TsSourceFile, node: TsNode): CallableMatchPoint | undefined {
  if (!typescriptSyntax.isPropertyAssignment(node) || typescriptSyntax.isComputedPropertyName(node.name)) {
    return undefined;
  }
  const initializer = withoutParentheses(node.initializer);
  if (!isFunctionValue(initializer)) {
    return undefined;
  }
  const objectName = objectLiteralName(sourceFile, node.parent);
  const name = objectName ? `${objectName}.${node.name.text}` : node.name.text;
  return declarationPoint(sourceFile, node.name.getStart(sourceFile), initializer, name, initializer.parameters);
}

/**
 * Extracts a match point when `node` assigns a function expression or arrow to a property or element access.
 *
 * @param sourceFile - parsed TypeScript source file used for positions, parameter text, and compact target naming
 * @param node - AST node checked for a simple `=` assignment onto a member access expression
 * @returns Callable match point named after the target expression, or undefined for other node shapes.
 */
function memberFunctionPoint(sourceFile: TsSourceFile, node: TsNode): CallableMatchPoint | undefined {
  if (!typescriptSyntax.isBinaryExpression(node) || node.operatorToken.kind !== typescriptSyntax.SyntaxKind.EqualsToken || !isMember(node.left)) {
    return undefined;
  }
  const right = withoutParentheses(node.right);
  if (!isFunctionValue(right)) {
    return undefined;
  }
  return declarationPoint(sourceFile, node.left.getStart(sourceFile), right, compactText(sourceFile, node.left), right.parameters);
}

/**
 * Extracts a match point when `node` directly invokes a function expression or arrow, using the function's name or `<iife>` when unnamed.
 *
 * @param sourceFile - parsed TypeScript source file used for positions and parameter text
 * @param node - AST node checked for a call expression whose unparenthesized callee is a function or arrow
 * @returns Callable match point for the invoked function, or undefined for all other nodes.
 */
function invokedFunctionPoint(sourceFile: TsSourceFile, node: TsNode): CallableMatchPoint | undefined {
  const callee = typescriptSyntax.isCallExpression(node) ? withoutParentheses(node.expression) : undefined;
  if (!isFunctionValue(callee)) {
    return undefined;
  }
  const name = typescriptSyntax.isFunctionExpression(callee) && callee.name ? callee.name.text : "<iife>";
  return declarationPoint(sourceFile, callee.getStart(sourceFile), callee, name, callee.parameters);
}

/**
 * Type guard checking whether `node` is a function expression or arrow function.
 *
 * @param node - AST node or undefined to inspect
 * @returns True and narrows `node` for a function expression or arrow function; undefined and all other node kinds return false.
 */
function isFunctionValue(node: TsNode | undefined): node is import("typescript").FunctionExpression | import("typescript").ArrowFunction {
  return node !== undefined && (typescriptSyntax.isFunctionExpression(node) || typescriptSyntax.isArrowFunction(node));
}

/**
 * Checks whether `node` is a `var` declaration list; `const` and `let` lists are excluded because `variableInitializerPoint` already handles them.
 *
 * @param node - AST node tested for a non-block-scoped variable declaration list
 * @returns True when `node` is a `VariableDeclarationList` without `BlockScoped` flags; otherwise false.
 */
function isVarList(node: TsNode): boolean {
  return typescriptSyntax.isVariableDeclarationList(node) && (node.flags & typescriptSyntax.NodeFlags.BlockScoped) === 0;
}

/**
 * Checks whether `node` is a property or element access, the member targets accepted for function assignments.
 *
 * @param node - AST node tested as an assignment target
 * @returns True when `node` is a `PropertyAccessExpression` or `ElementAccessExpression`; otherwise false.
 */
function isMember(node: TsNode): boolean {
  return typescriptSyntax.isPropertyAccessExpression(node) || typescriptSyntax.isElementAccessExpression(node);
}

/**
 * Derives an owner label for `objectLiteral` from its enclosing identifier binding or simple `=` assignment target.
 *
 * @param sourceFile - parsed TypeScript source file used to read and compact the assignment target text
 * @param objectLiteral - object literal node whose parent binding or assignment is inspected
 * @returns Identifier name or whitespace-free target label, or undefined when `objectLiteral` has no qualifying owner.
 */
function objectLiteralName(sourceFile: TsSourceFile, objectLiteral: TsNode): string | undefined {
  const owner = objectLiteral.parent;
  if (typescriptSyntax.isVariableDeclaration(owner) && typescriptSyntax.isIdentifier(owner.name)) {
    return owner.name.text;
  }
  if (typescriptSyntax.isBinaryExpression(owner) && owner.operatorToken.kind === typescriptSyntax.SyntaxKind.EqualsToken && owner.right === objectLiteral) {
    return compactText(sourceFile, owner.left);
  }
  return undefined;
}

/**
 * Reads `node`'s text from `sourceFile` with all whitespace removed, keeping multiline member names on one line.
 *
 * @param sourceFile - parsed TypeScript source file supplying source text
 * @param node - AST node whose text is compacted
 * @returns Source text of `node` with all whitespace stripped.
 */
function compactText(sourceFile: TsSourceFile, node: TsNode): string {
  return node.getText(sourceFile).replace(/\s+/g, "");
}

/**
 * Unwraps all outer parenthesized expressions from `node`, exposing an immediate call's callee.
 *
 * @param node - AST node to unwrap
 * @returns Inner non-parenthesized node, or `node` itself when it is not parenthesized.
 */
function withoutParentheses(node: TsNode): TsNode {
  let inner = node;
  while (typescriptSyntax.isParenthesizedExpression(inner)) {
    inner = inner.expression;
  }
  return inner;
}

/**
 * Builds a callable match point with zero-based name, declaration, and end line indexes plus visibility and body flags.
 *
 * @param sourceFile - parsed TypeScript source file used for line lookups and parameter text
 * @param position - zero-based character offset anchoring the reported name line
 * @param callableNode - AST node whose enclosing visibility, final-token line, and body presence are recorded
 * @param name - reported block label for the callable
 * @param parameters - parameter nodes supplying displayed parameter text and count
 * @returns Populated `CallableMatchPoint` with clamped declaration start line and zero-based line indexes.
 */
function declarationPoint(sourceFile: TsSourceFile, position: number, callableNode: TsNode, name: string, parameters: readonly TsNode[]): CallableMatchPoint {
  const visibilityNode = callableVisibilityNode(callableNode);
  const isDirectlyExported = hasNodeModifier(visibilityNode, typescriptSyntax.SyntaxKind.ExportKeyword);
  const lineIndex = sourceFile.getLineAndCharacterOfPosition(position).line;
  // getStart skips leading documentation, so this finds the start of the declaration syntax.
  // Clamp the declaration anchor because a callable expression can start on a later line than its reported label.
  const declarationStartLine = sourceFile.getLineAndCharacterOfPosition(visibilityNode.getStart(sourceFile)).line;
  const hasOwnLeadingLines = visibilityNode.pos > 0 && !isFunctionValue(visibilityNode);
  return {
    lineIndex,
    declarationLineIndex: Math.min(declarationStartLine, lineIndex),
    leadingLineIndex: hasOwnLeadingLines ? sourceFile.getLineAndCharacterOfPosition(visibilityNode.pos).line + 1 : 0,
    endLineIndex: sourceFile.getLineAndCharacterOfPosition(callableNode.getEnd()).line,
    name,
    params: parametersText(sourceFile, parameters),
    parameterCount: parameters.length,
    isTestCallable: false,
    isDirectlyExported,
    isExplicitlyPublic: isDirectlyExported || hasNodeModifier(visibilityNode, typescriptSyntax.SyntaxKind.PublicKeyword),
    isModuleScoped: visibilityNode.parent === sourceFile,
    hasBody: callableNodeHasBody(callableNode),
    isOverride: hasNodeModifier(visibilityNode, typescriptSyntax.SyntaxKind.OverrideKeyword),
    callableNode,
  };
}

/**
 * Resolves the enclosing variable statement for a variable-backed `callableNode` so visibility checks see its export and module scope.
 *
 * @param callableNode - callable AST node whose parent chain is inspected
 * @returns Enclosing `VariableStatement` for variable-backed callables, or `callableNode` itself for declarations or missing ancestry.
 */
function callableVisibilityNode(callableNode: TsNode): TsNode {
  const declaration = callableNode.parent;
  if (!typescriptSyntax.isVariableDeclaration(declaration)) {
    return callableNode;
  }
  const declarationList = declaration.parent;
  if (!typescriptSyntax.isVariableDeclarationList(declarationList)) {
    return callableNode;
  }
  const statement = declarationList.parent;
  return typescriptSyntax.isVariableStatement(statement) ? statement : callableNode;
}

/**
 * Checks whether `node` carries a modifier matching `modifierKind`.
 *
 * @param node - AST node whose modifiers are inspected when supported
 * @param modifierKind - TypeScript `SyntaxKind` modifier flag to match
 * @returns True when `node` can hold modifiers and includes `modifierKind`; otherwise false.
 */
function hasNodeModifier(node: TsNode, modifierKind: import("typescript").SyntaxKind): boolean {
  const modifiers = typescriptSyntax.canHaveModifiers(node) ? typescriptSyntax.getModifiers(node) : undefined;
  return modifiers?.some((modifier) => modifier.kind === modifierKind) === true;
}

/**
 * Checks whether `callableNode` has an implementation body. Arrow functions and function expressions always carry a body,
 * whereas method signatures, overloads, and abstract members lack one or leave it undefined.
 *
 * @param callableNode - callable AST node checked for a defined `body` property
 * @returns True when `callableNode` has a defined body; false for signatures, overloads, and abstract members.
 */
function callableNodeHasBody(callableNode: TsNode): boolean {
  return (callableNode as { body?: unknown }).body !== undefined;
}

/**
 * Extracts a variable-named match point for a `const` or `let` declaration initialized with a function expression or arrow.
 *
 * @param sourceFile - parsed TypeScript source file used for positions and parameter text
 * @param node - variable declaration checked for an identifier binding, block-scoped list, and callable initializer
 * @returns Match point named after the variable, or undefined for `var` declarations, destructured bindings, and other initializers.
 */
function variableInitializerPoint(sourceFile: TsSourceFile, node: import("typescript").VariableDeclaration): CallableMatchPoint | undefined {
  if (!typescriptSyntax.isIdentifier(node.name) || !node.initializer) {
    return undefined;
  }
  if (!typescriptSyntax.isArrowFunction(node.initializer) && !typescriptSyntax.isFunctionExpression(node.initializer)) {
    return undefined;
  }
  const declarationList = node.parent;
  if (!typescriptSyntax.isVariableDeclarationList(declarationList) || (declarationList.flags & typescriptSyntax.NodeFlags.Const) === 0 && (declarationList.flags & typescriptSyntax.NodeFlags.Let) === 0) {
    return undefined;
  }
  return declarationPoint(sourceFile, node.name.getStart(sourceFile), node.initializer, node.name.text, node.initializer.parameters);
}

/**
 * Extracts a match point for a bare `test` or `it` call with a literal string or substitution-free template title and a function or arrow callback.
 * Anchors the point at the call line so `recordCallablePoint` gives it priority over other declarations on that line.
 *
 * @param sourceFile - parsed TypeScript source file used for positions and parameter text
 * @param node - call expression inspected for a `test`/`it` identifier, literal title, and callback argument
 * @returns Test-callable match point named after the title, or undefined when the call shape does not match.
 */
function testCallbackPoint(sourceFile: TsSourceFile, node: import("typescript").CallExpression): CallableMatchPoint | undefined {
  if (!typescriptSyntax.isIdentifier(node.expression) || (node.expression.text !== "test" && node.expression.text !== "it")) {
    return undefined;
  }
  const [title, callback] = node.arguments;
  if (!title || !typescriptSyntax.isStringLiteralLike(title) || !callback) {
    return undefined;
  }
  if (!typescriptSyntax.isArrowFunction(callback) && !typescriptSyntax.isFunctionExpression(callback)) {
    return undefined;
  }
  const lineIndex = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line;
  return {
    lineIndex,
    // Keep the declaration anchor at the call start when the callback begins on a later line.
    declarationLineIndex: lineIndex,
    leadingLineIndex: 0,
    endLineIndex: sourceFile.getLineAndCharacterOfPosition(node.getEnd()).line,
    name: title.text,
    params: parametersText(sourceFile, callback.parameters),
    parameterCount: callback.parameters.length,
    isTestCallable: true,
    isDirectlyExported: false,
    isExplicitlyPublic: false,
    isModuleScoped: false,
    hasBody: true,
    isOverride: false,
    callableNode: callback,
  };
}

/**
 * Formats parameter slices from `sourceFile` joined by comma-space with newlines flattened.
 * Omits inter-parameter trivia so a line comment between parameters cannot swallow the next name after flattening.
 *
 * @param sourceFile - parsed TypeScript source file supplying raw parameter spans
 * @param parameters - AST parameter nodes whose trimmed spans are formatted
 * @returns Comma-space joined parameter text with newlines replaced by spaces, or an empty string when `parameters` is empty.
 */
function parametersText(sourceFile: TsSourceFile, parameters: readonly TsNode[]): string {
  return parameters
    .map((parameter) => sourceFile.text.slice(parameter.getStart(sourceFile), parameter.getEnd()))
    .join(", ")
    .replace(/\r?\n/g, " ");
}

/**
 * One named import binding extracted from the shared syntax tree for unused-import checks.
 * Preserves the import declaration's one-based start line so finding fingerprints stay stable.
 */
export interface NamedImportBinding {
  /** Local identifier bound by the specifier (the alias when `as` is used, otherwise the imported name). */
  name: string;
  /** One-based line where the enclosing `import` statement starts. */
  line: number;
}

/**
 * Lists every named import binding in the shared syntax tree, including inline `type` specifiers and aliases.
 * Skips default-only, namespace, and side-effect imports because they bind no `{ ... }` specifier list.
 *
 * @param parsed - shared syntax tree whose top-level statements are inspected for named imports
 * @returns Named import bindings in source order; empty when the script has no named import specifiers.
 */
export function namedImportBindings(parsed: ParsedScript): NamedImportBinding[] {
  const bindings: NamedImportBinding[] = [];
  for (const statement of parsed.sourceFile.statements) {
    if (!typescriptSyntax.isImportDeclaration(statement)) {
      continue;
    }
    const namedBindings = statement.importClause?.namedBindings;
    if (!namedBindings || !typescriptSyntax.isNamedImports(namedBindings)) {
      continue;
    }
    const line = parsed.sourceFile.getLineAndCharacterOfPosition(statement.getStart(parsed.sourceFile)).line + 1;
    for (const element of namedBindings.elements) {
      bindings.push({ name: element.name.text, line });
    }
  }
  return bindings;
}

/**
 * Strongest way a file uses a module it imports. TypeScript leaves out an import used only as a `type`.
 * A `callback` belongs to a decorator and runs after loading. A `value` may be read while the file loads.
 */
export type ImportUse = "type" | "callback" | "value";

/**
 * Reads how a TypeScript file uses each module it imports, which the import text alone cannot show.
 * `@ManyToOne(() => User)` names the other entity in a function that runs after both files have loaded, so that is a `callback` use.
 *
 * @param parsed - syntax tree of the importing file
 * @param isEsModule - whether Node loads the file as an ES module
 * @returns strongest use for each specifier as written; empty for JavaScript, which keeps every import
 */
export function importUses({ sourceFile }: ParsedScript, isEsModule: boolean): Map<string, ImportUse> {
  const uses = new Map<string, ImportUse>();
  if (!/\.[cm]?tsx?$/i.test(sourceFile.fileName)) return uses;
  const moduleByName = new Map<string, string>();
  for (const statement of sourceFile.statements) {
    if (!typescriptSyntax.isImportDeclaration(statement) && !typescriptSyntax.isExportDeclaration(statement)) continue;
    if (!statement.moduleSpecifier || !typescriptSyntax.isStringLiteral(statement.moduleSpecifier)) continue;
    const specifier = statement.moduleSpecifier.text;
    const names = typescriptSyntax.isImportDeclaration(statement) ? importedNames(statement) : undefined;
    names?.forEach((name) => moduleByName.set(name, specifier));
    uses.set(specifier, names ? uses.get(specifier) ?? "type" : "value");
  }
  /**
   * Records the modules whose names a syntax subtree reads.
   *
   * @param node - syntax node to check
   * @param use - `callback` inside a decorator callback, otherwise `value`
   * @returns Nothing. Raises entries of `uses`.
   */
  const visit = (node: import("typescript").Node, use: ImportUse): void => {
    if (typescriptSyntax.isImportDeclaration(node) || isTypeOnlySyntax(node, isEsModule)) return;
    const specifier = typescriptSyntax.isIdentifier(node) && !namesMemberOrParameter(node) ? moduleByName.get(node.text) : undefined;
    if (specifier !== undefined && uses.get(specifier) !== "value") uses.set(specifier, use);
    node.forEachChild((child) => visit(child, isDecoratorCallback(child) ? "callback" : use));
  };
  if (!sourceFile.isDeclarationFile) visit(sourceFile, "value");
  return uses;
}

/**
 * Collects the local names one import introduces for use as values.
 *
 * @param statement - import declaration to read
 * @returns local names without inline `type` specifiers, or `undefined` for an import that names nothing and so runs the module for its effects
 */
function importedNames(statement: import("typescript").ImportDeclaration): string[] | undefined {
  const clause = statement.importClause;
  const bindings = clause?.namedBindings;
  if (!clause || (bindings && typescriptSyntax.isNamedImports(bindings) && bindings.elements.length === 0)) return undefined;
  if (clause.isTypeOnly) return [];
  const named = bindings && typescriptSyntax.isNamedImports(bindings) ? bindings.elements.filter((element) => !element.isTypeOnly) : bindings ? [bindings] : [];
  return [...(clause.name ? [clause.name] : []), ...named.map((binding) => binding.name)].map((name) => name.text);
}

/**
 * Recognises a name that a member or parameter introduces, which never reads an outer binding.
 *
 * @param node - identifier with the same name as a named import
 * @returns True for a property, method or parameter name, including one in a method signature of an interface.
 */
export function namesMemberOrParameter(node: import("typescript").Identifier): boolean {
  const parent = node.parent;
  return (typescriptSyntax.isPropertyAccessExpression(parent) || typescriptSyntax.isPropertyAssignment(parent) || typescriptSyntax.isClassElement(parent)
    || typescriptSyntax.isTypeElement(parent) || typescriptSyntax.isMethodDeclaration(parent) || typescriptSyntax.isParameter(parent)) && parent.name === node;
}

/**
 * Recognises syntax TypeScript leaves out of its output.
 * An annotation a decorator reads stays in, because dependency injection looks the class up at runtime.
 *
 * @param node - syntax node to classify
 * @param isEsModule - whether Node loads the file as an ES module
 * @returns True for interfaces, type aliases, `implements` clauses and annotations that no decorator reads.
 */
function isTypeOnlySyntax(node: import("typescript").Node, isEsModule: boolean): boolean {
  if (typescriptSyntax.isHeritageClause(node)) return node.token === typescriptSyntax.SyntaxKind.ImplementsKeyword;
  if (typescriptSyntax.isInterfaceDeclaration(node) || typescriptSyntax.isTypeAliasDeclaration(node)) return true;
  return typescriptSyntax.isTypeNode(node) && !typescriptSyntax.isExpressionWithTypeArguments(node) && !isReadByDecorator(node, isEsModule);
}

/**
 * Checks whether dependency injection or decorator metadata reads an annotation, as in `@Injectable() class Cart { constructor(users: Users) {} }`.
 * In CommonJS, a callback on the same property replaces that lookup: `@ManyToOne(() => User) user: User`.
 *
 * @param annotation - outermost type written on a property, parameter or method
 * @param isEsModule - whether Node loads the file as an ES module
 * @returns True when a decorator on the declaration, or for a parameter on its class, method or a sibling parameter, reads the type.
 */
function isReadByDecorator(annotation: import("typescript").Node, isEsModule: boolean): boolean {
  let declaration = annotation.parent;
  while (typescriptSyntax.isUnionTypeNode(declaration)) declaration = declaration.parent;
  const ownDecorators = decoratorsOf(declaration);
  // CommonJS reads a class that has not loaded yet as `undefined`, and the callback supplies it later. An ES module throws a ReferenceError instead.
  if (!isEsModule && ownDecorators.some(({ expression }) => typescriptSyntax.isCallExpression(expression) && expression.arguments.some(isDecoratorCallback))) return false;
  if (!typescriptSyntax.isParameter(declaration)) return ownDecorators.length > 0;
  const callable = declaration.parent;
  const owner = typescriptSyntax.isConstructorDeclaration(callable) ? callable.parent : callable;
  return [owner, ...callable.parameters].some((node) => decoratorsOf(node).length > 0);
}

/**
 * Reads the decorators a syntax node carries.
 *
 * @param node - any syntax node
 * @returns its decorators, or an empty list for undecorated nodes and nodes that cannot take one
 */
function decoratorsOf(node: import("typescript").Node): readonly import("typescript").Decorator[] {
  return typescriptSyntax.canHaveDecorators(node) ? typescriptSyntax.getDecorators(node) ?? [] : [];
}

/**
 * Recognises a function passed straight to a decorator. Nest's `forwardRef(() => Users)` wraps its function in another call and does not match.
 *
 * @param node - syntax node to classify
 * @returns True for `() => User` in `@ManyToOne(() => User)`.
 */
function isDecoratorCallback(node: import("typescript").Node): boolean {
  return (typescriptSyntax.isArrowFunction(node) || typescriptSyntax.isFunctionExpression(node))
    && typescriptSyntax.isCallExpression(node.parent) && typescriptSyntax.isDecorator(node.parent.parent);
}

/**
 * Metadata for one destructured parameter slot so `docs.stale-param-tag` can validate JSDoc object and dotted property tags.
 */
export interface DestructuredParameterSlot {
  /** Top-level object keys explicitly named in the destructuring pattern; empty for array or rest-only patterns. */
  keys: string[];
  /** True when a rest element, computed property, or array pattern prevents enumerating all valid sub-keys statically. */
  hasOpenKeys: boolean;
}

/*
 * One documented callable projected for docblock tag rules (`docs.missing-param-tag`, `docs.missing-return-tag`, `docs.stale-param-tag`).
 *
 * Covers exported declarations plus constants, methods, and private callables when `everyCallable` is enabled:
 * - `docText` holds the JSDoc body or the original plain comment, including its delimiters.
 * - `parameterNames` lists identifier parameters while `destructuredParameters` tracks object/array binding patterns separately;
 * - `overloadParameterNames` lists what the callable's other overloads declare, because one docblock often describes them all;
 * - `line` anchors findings on the comment's one-based start line for stable fingerprints.
 */
export interface DocumentedExportFunction {
  docText: string;
  hasJsDoc: boolean;
  name: string;
  parameterNames: string[];
  overloadParameterNames: string[];
  destructuredParameters: DestructuredParameterSlot[];
  line: number;
}

/**
 * Lists the lines of `export` keywords whose class, type or enum has its own JSDoc.
 * The parser attaches the block above a multi-line decorator or a `//` line, where climbing the lines above `export` stops early.
 *
 * @param parsed - shared syntax tree whose top-level and namespaced declarations are checked
 * @returns One-based lines of documented exports, or empty when the file uses non-LF line breaks; file overviews and section dividers document no declaration.
 */
export function documentedExportLines(parsed: ParsedScript): Set<number> {
  const { sourceFile } = parsed;
  const lines = new Set<number>();
  // The parser counts these characters as line breaks and findings do not, so a line could name the next declaration.
  if (/\r(?!\n)|[\u2028\u2029]/.test(sourceFile.text)) {
    return lines;
  }
  /**
   * Records one statement's `export` line and continues into the statements of a namespace.
   *
   * @param node - statement or namespace body to check
   * @returns Nothing. Adds to `lines` when the statement is a documented export.
   */
  const visit = (node: TsNode): void => {
    if (typescriptSyntax.isModuleDeclaration(node) || typescriptSyntax.isModuleBlock(node)) {
      node.forEachChild(visit);
      return;
    }
    const exportKeyword = typescriptSyntax.canHaveModifiers(node)
      ? typescriptSyntax.getModifiers(node)?.find((modifier) => modifier.kind === typescriptSyntax.SyntaxKind.ExportKeyword) : undefined;
    const jsDoc = (node as { jsDoc?: readonly import("typescript").JSDoc[] }).jsDoc?.at(-1);
    if (exportKeyword && jsDoc && !isOverviewOrDividerJsDoc(sourceFile, node, jsDoc)) {
      lines.add(sourceFile.getLineAndCharacterOfPosition(exportKeyword.getStart(sourceFile)).line + 1);
    }
  };
  sourceFile.statements.forEach(visit);
  return lines;
}

/**
 * Lists named, non-default exported function declarations with callable JSDoc in the shared syntax tree.
 * Recognises async, generic and multiline declarations without treating comment text as declarations.
 *
 * @param parsed - shared syntax tree searched for qualifying function declarations
 * @returns Documented exported functions in source order; empty when the file has none.
 */
export function documentedExportFunctions(parsed: ParsedScript): DocumentedExportFunction[] {
  return collectDocumented(parsed, documentedExportFunction);
}

/**
 * Lists exported statements with the parser's const flag and one identifier bound to an arrow or function expression for everyCallable tag checks.
 * The statement supplies its final callable JSDoc. The initializer supplies the parameters and return type.
 *
 * @param parsed - shared syntax tree searched for documented exported callable constants
 * @returns Documented exported callable constants in source order; empty when the file has none.
 */
export function documentedExportConstants(parsed: ParsedScript): DocumentedExportFunction[] {
  return collectDocumented(parsed, documentedExportConstant);
}

/**
 * Walks the parsed syntax tree at every depth so that namespaced exports keep their docblock coverage.
 *
 * @param parsed - shared script parse whose syntax tree is traversed in source order
 * @param project - callback receiving `(sourceFile, node)` and returning a documentation record to include or undefined to skip
 * @returns Collected documentation records in source order, or an empty array when `project` accepts no nodes.
 */
function collectDocumented(parsed: ParsedScript, project: (sourceFile: TsSourceFile, node: TsNode) => DocumentedExportFunction | undefined): DocumentedExportFunction[] {
  const results: DocumentedExportFunction[] = [];
  /**
   * Projects `node` and recurses into its children so that nested namespace exports are covered.
   *
   * @param node - AST node evaluated with `project` and traversed recursively
   * @returns Nothing. Appends any non-undefined documentation record to `results` in traversal order.
   */
  const visit = (node: TsNode): void => {
    const documented = project(parsed.sourceFile, node);
    if (documented) {
      results.push(documented);
    }
    node.forEachChild(visit);
  };
  parsed.sourceFile.forEachChild(visit);
  return results;
}

/**
 * Projects `node` into a documentation record for a named, non-default exported function declaration with a leading comment.
 * Default exports stay excluded here; `everyCallable` covers them through `documentedDefaultAndLaterExports`.
 *
 * @param sourceFile - parsed TypeScript source file used for documentation text and locations
 * @param node - AST node checked for a named non-default exported function declaration
 * @returns Documentation record for the exported function, or undefined when `node` fails these conditions.
 */
function documentedExportFunction(sourceFile: TsSourceFile, node: TsNode): DocumentedExportFunction | undefined {
  if (!typescriptSyntax.isFunctionDeclaration(node) || !node.name) {
    return undefined;
  }
  const flags = typescriptSyntax.getCombinedModifierFlags(node);
  if ((flags & typescriptSyntax.ModifierFlags.Export) === 0 || (flags & typescriptSyntax.ModifierFlags.Default) !== 0) {
    return undefined;
  }
  return documentedCallable(sourceFile, node, node.name.text, node);
}

/**
 * Extracts a documentation record for an exported `const` statement with one identifier bound to an arrow or function expression.
 *
 * @param sourceFile - parsed TypeScript source file used for the statement's comment text and positions
 * @param node - AST node inspected as a single-binding exported `const` statement
 * @returns Documentation record for the constant callable, or undefined for other shapes or missing usable comments.
 */
function documentedExportConstant(sourceFile: TsSourceFile, node: TsNode): DocumentedExportFunction | undefined {
  const declaration = soleConstDeclaration(node);
  return declaration && hasExportFlag(declaration) ? documentedConstantCallable(sourceFile, node, declaration) : undefined;
}

/**
 * Builds a documentation row for `declaration`'s identifier-bound arrow or function initializer, using `statement` as the comment host.
 * Callers supply the sole `const` binding for the statement.
 *
 * @param sourceFile - parsed TypeScript source file supplying comment text and positions
 * @param statement - enclosing variable statement hosting the leading comment
 * @param declaration - sole variable declaration whose identifier name and callable initializer are inspected
 * @returns Documentation record for the initializer callable, or undefined for missing callable shape or unusable comments.
 */
function documentedConstantCallable(sourceFile: TsSourceFile, statement: TsNode, declaration: import("typescript").VariableDeclaration): DocumentedExportFunction | undefined {
  const initializer = declaration.initializer;
  if (!initializer || !typescriptSyntax.isIdentifier(declaration.name)) {
    return undefined;
  }
  if (!typescriptSyntax.isArrowFunction(initializer) && !typescriptSyntax.isFunctionExpression(initializer)) {
    return undefined;
  }
  return documentedCallable(sourceFile, statement, declaration.name.text, initializer);
}

/**
 * Extracts the single variable declaration from a `const` statement; a shared docblock cannot distinguish several declarations.
 *
 * @param node - AST node inspected for a `VariableStatement` with the `Const` flag and exactly one declarator
 * @returns Sole `VariableDeclaration`, or undefined for non-`const` nodes or multi-declarator statements.
 */
function soleConstDeclaration(node: TsNode): import("typescript").VariableDeclaration | undefined {
  if (!typescriptSyntax.isVariableStatement(node) || (node.declarationList.flags & typescriptSyntax.NodeFlags.Const) === 0) {
    return undefined;
  }
  const [declaration, ...others] = node.declarationList.declarations;
  return declaration && others.length === 0 ? declaration : undefined;
}

/**
 * Checks whether `declaration` carries its own `export` modifier, directly or through its statement.
 *
 * @param declaration - TypeScript declaration node whose combined modifier flags are checked
 * @returns True when `ModifierFlags.Export` is set on `declaration`; otherwise false.
 */
function hasExportFlag(declaration: import("typescript").Declaration): boolean {
  return (typescriptSyntax.getCombinedModifierFlags(declaration) & typescriptSyntax.ModifierFlags.Export) !== 0;
}

/**
 * Returns documented default function declarations, bare default arrows and qualifying top-level local callables named by separate exports.
 * Anonymous default functions and default arrows are named default; separately exported bindings keep their local names.
 * Separate exports match named functions or single const-flagged callable bindings. An export modifier rules out this match.
 *
 * @param parsed - script tree whose module-level statements and exports are inspected
 * @returns - documentation rows in source order; empty when no eligible callable has usable JSDoc
 */
export function documentedDefaultAndLaterExports(parsed: ParsedScript): DocumentedExportFunction[] {
  const laterExportedNames = laterExportedLocalNames(parsed.sourceFile);
  const results: DocumentedExportFunction[] = [];
  // Default exports and export lists are module-level syntax, so only top-level statements count.
  for (const statement of parsed.sourceFile.statements) {
    const documented = documentedDefaultExport(parsed.sourceFile, statement) ?? documentedLaterExport(parsed.sourceFile, statement, laterExportedNames);
    if (documented) {
      results.push(documented);
    }
  }
  return results;
}

/**
 * Extracts a documentation record when `statement` is a default function declaration or bare default arrow export.
 *
 * @param sourceFile - parsed TypeScript source file supplying comment text and positions
 * @param statement - top-level statement inspected for a default function or non-parenthesised arrow export assignment
 * @returns Documentation record named after the function or `"default"`, or undefined for other shapes or missing usable comments.
 */
function documentedDefaultExport(sourceFile: TsSourceFile, statement: TsNode): DocumentedExportFunction | undefined {
  if (typescriptSyntax.isFunctionDeclaration(statement)) {
    const isDefault = (typescriptSyntax.getCombinedModifierFlags(statement) & typescriptSyntax.ModifierFlags.Default) !== 0;
    return isDefault ? documentedCallable(sourceFile, statement, statement.name?.text ?? "default", statement) : undefined;
  }
  if (!typescriptSyntax.isExportAssignment(statement) || statement.isExportEquals || !typescriptSyntax.isArrowFunction(statement.expression)) {
    return undefined;
  }
  return documentedCallable(sourceFile, statement, "default", statement.expression);
}

/**
 * Projects a top-level `statement` into a documentation record for a function or single-binding `const` callable named in `laterExportedNames`.
 * Declarations with their own `export` modifiers are excluded because the exported-callable passes handle them.
 *
 * @param sourceFile - parsed TypeScript source file supplying text and locations
 * @param statement - top-level statement checked for a non-exported function or single-binding `const` declaration
 * @param laterExportedNames - local binding names exported later by default, export-equals, or `export { ... }` statements
 * @returns Documentation record for the separately exported callable, or undefined when ineligible or missing a usable comment.
 */
function documentedLaterExport(sourceFile: TsSourceFile, statement: TsNode, laterExportedNames: ReadonlySet<string>): DocumentedExportFunction | undefined {
  if (typescriptSyntax.isFunctionDeclaration(statement)) {
    const name = statement.name?.text;
    return name !== undefined && laterExportedNames.has(name) && !hasExportFlag(statement) ? documentedCallable(sourceFile, statement, name, statement) : undefined;
  }
  const declaration = soleConstDeclaration(statement);
  if (!declaration || hasExportFlag(declaration) || !typescriptSyntax.isIdentifier(declaration.name) || !laterExportedNames.has(declaration.name.text)) {
    return undefined;
  }
  return documentedConstantCallable(sourceFile, statement, declaration);
}

/**
 * Collects local names exposed by `sourceFile`'s top-level identifier default exports, export-equals assignments, and value export lists.
 * Reads exports before matching declarations so statement order does not hide a binding.
 *
 * @param sourceFile - parsed TypeScript source file whose top-level statements are scanned
 * @returns Set of locally bound names exported via separate export statements; empty when none qualify.
 */
function laterExportedLocalNames(sourceFile: TsSourceFile): Set<string> {
  const names = new Set<string>();
  for (const statement of sourceFile.statements) {
    if (typescriptSyntax.isExportAssignment(statement) && typescriptSyntax.isIdentifier(statement.expression)) {
      names.add(statement.expression.text);
    }
    for (const name of localExportListNames(statement)) {
      names.add(name);
    }
  }
  return names;
}

/**
 * Extracts original local names from a value `export { ... }` statement, using the local binding name for each alias.
 * Type-only lists, type-only specifiers, re-exports, and other statement forms contribute no names.
 *
 * @param statement - AST statement inspected for a local named export declaration
 * @returns Array of local value binding names from `statement`, or an empty array when none apply.
 */
function localExportListNames(statement: TsNode): string[] {
  if (!typescriptSyntax.isExportDeclaration(statement) || statement.moduleSpecifier || statement.isTypeOnly || !statement.exportClause || !typescriptSyntax.isNamedExports(statement.exportClause)) {
    return [];
  }
  return statement.exportClause.elements.filter((element) => !element.isTypeOnly).map((element) => (element.propertyName ?? element.name).text);
}

/**
 * Lists private and nested functions and single-binding const arrow or function-expression callables with JSDoc for everyCallable checks.
 * Excludes direct exports and top-level names from local value export lists or bare-identifier export assignments.
 * Exported forms belong to the exported-callable passes so each declaration is documented once.
 *
 * @param parsed - shared syntax tree searched for eligible declarations
 * @returns Documented private and nested callables in source order; empty when the file has none.
 */
export function documentedPrivateCallables(parsed: ParsedScript): DocumentedExportFunction[] {
  const laterExportedNames = laterExportedLocalNames(parsed.sourceFile);
  return collectDocumented(parsed, (sourceFile, node) => documentedPrivateCallable(sourceFile, node, laterExportedNames));
}

/**
 * Extracts a documentation record for a private function declaration or single-binding `const` callable with a usable leading comment.
 * A nested binding can reuse a top-level export's name while remaining private.
 *
 * @param sourceFile - parsed TypeScript source file supplying text and identifying top-level parents
 * @param node - AST node inspected as a non-exported function or single-binding `const` callable
 * @param laterExportedNames - top-level binding names already handled by `documentedLaterExport`
 * @returns Documentation record for the private or nested callable, or undefined for ineligible nodes or missing usable comments.
 */
function documentedPrivateCallable(sourceFile: TsSourceFile, node: TsNode, laterExportedNames: ReadonlySet<string>): DocumentedExportFunction | undefined {
  /**
   * Checks whether `name` refers to a top-level binding handled by a separate export; nested names are independent bindings for private checks.
   *
   * @param name - declared identifier name to test against top-level separate exports
   * @returns True when `node` is top-level in `sourceFile` and `name` is in `laterExportedNames`; otherwise false.
   */
  const isLaterExported = (name: string): boolean => node.parent === sourceFile && laterExportedNames.has(name);
  if (typescriptSyntax.isFunctionDeclaration(node)) {
    const name = node.name?.text;
    return name !== undefined && !hasExportFlag(node) && !isLaterExported(name) ? documentedCallable(sourceFile, node, name, node) : undefined;
  }
  const declaration = soleConstDeclaration(node);
  if (!declaration || hasExportFlag(declaration) || !typescriptSyntax.isIdentifier(declaration.name) || isLaterExported(declaration.name.text)) {
    return undefined;
  }
  return documentedConstantCallable(sourceFile, node, declaration);
}

/**
 * Lists class and object-literal methods with identifier or private-identifier names and callable JSDoc for everyCallable tag checks.
 * Includes static and private methods and arrow-valued class fields. Computed and literal names are excluded.
 * Bare method names use the declaration ordinal to distinguish same-named methods in one file.
 *
 * @param parsed - shared syntax tree searched for qualifying methods
 * @returns Documented methods in source order; empty when the file has none.
 */
export function documentedMethods(parsed: ParsedScript): DocumentedExportFunction[] {
  return collectDocumented(parsed, documentedMethod);
}

/**
 * Recognizes methods on class declarations with their own export modifier, excluding private, protected and private-identifier methods.
 * The missing-function-documentation check uses this classification to apply exported severity when either everyCallable tag switch is enabled.
 *
 * @param callableNode - shared-parse node inspected for public exported-method status
 * @returns True when the method qualifies for exported severity under these syntax checks.
 */
export function isPublicExportedClassMethod(callableNode: TsNode): boolean {
  if (!typescriptSyntax.isMethodDeclaration(callableNode) || typescriptSyntax.isPrivateIdentifier(callableNode.name)) {
    return false;
  }
  if (hasNodeModifier(callableNode, typescriptSyntax.SyntaxKind.PrivateKeyword) || hasNodeModifier(callableNode, typescriptSyntax.SyntaxKind.ProtectedKeyword)) {
    return false;
  }
  return typescriptSyntax.isClassDeclaration(callableNode.parent) && hasNodeModifier(callableNode.parent, typescriptSyntax.SyntaxKind.ExportKeyword);
}

/**
 * Projects `node` into a documentation record for an identifier-named or private-identifier method with a usable leading comment.
 *
 * @param sourceFile - parsed TypeScript source file used for comment text and locations
 * @param node - AST node checked for a `MethodDeclaration` with an identifier or private-identifier name
 * @returns Documentation record for the method, or undefined for other nodes, computed or literal names, or missing usable comments.
 */
function documentedMethod(sourceFile: TsSourceFile, node: TsNode): DocumentedExportFunction | undefined {
  if (typescriptSyntax.isPropertyDeclaration(node) && node.initializer && typescriptSyntax.isArrowFunction(node.initializer)) {
    return typescriptSyntax.isIdentifier(node.name) || typescriptSyntax.isPrivateIdentifier(node.name)
      ? documentedCallable(sourceFile, node, node.name.text, node.initializer) : undefined;
  }
  if (!typescriptSyntax.isMethodDeclaration(node) || (!typescriptSyntax.isIdentifier(node.name) && !typescriptSyntax.isPrivateIdentifier(node.name))) {
    return undefined;
  }
  // Use the unqualified name so identifier-named methods match the names used by the size and missing-doc rules.
  // The finding fingerprint uses the JSDoc line to distinguish same-named methods documented on different lines.
  return documentedCallable(sourceFile, node, node.name.text, node);
}

/**
 * Builds a documentation row from `docHost`'s leading comment and `callable`'s signature.
 * Prefers a usable `/** ... *\/` JSDoc block (`hasJsDoc: true`), falling back to leading `//` or `/* *\/` comments (`hasJsDoc: false`)
 * so tag rules can enforce JSDoc contracts instead of letting slash or block comments bypass them.
 *
 * @param sourceFile - parsed TypeScript source file supplying comment text and line numbers
 * @param docHost - AST declaration or statement hosting the leading comment
 * @param name - callable display name recorded in the returned row
 * @param callable - signature node supplying identifier and destructured parameters
 * @returns Documentation record for `docHost`, or undefined when it has no leading comment or only a file overview or section divider.
 */
function documentedCallable(sourceFile: TsSourceFile, docHost: TsNode, name: string, callable: import("typescript").SignatureDeclarationBase): DocumentedExportFunction | undefined {
  const jsDocs = (docHost as { jsDoc?: readonly import("typescript").JSDoc[] }).jsDoc;
  const jsDoc = jsDocs?.[jsDocs.length - 1];
  if (jsDoc && !isOverviewOrDividerJsDoc(sourceFile, docHost, jsDoc)) {
    return buildDocumentedCallableRecord(sourceFile, name, callable, sourceFile.text.slice(jsDoc.getStart(sourceFile) + 3, jsDoc.getEnd() - 2), true, jsDoc.getStart(sourceFile));
  }
  const nonJsDocStart = leadingNonJsDocCommentStart(sourceFile, docHost);
  if (nonJsDocStart === undefined) {
    return undefined;
  }
  const comment = sourceFile.text.slice(nonJsDocStart, docHost.getStart(sourceFile)).trimEnd();
  return buildDocumentedCallableRecord(sourceFile, name, callable, comment, false, nonJsDocStart);
}

/**
 * Builds one `DocumentedExportFunction` record from an already-resolved leading comment anchor and callable signature.
 *
 * @param sourceFile - parsed TypeScript source file supplying text and line numbers
 * @param name - callable display name used in finding messages and fingerprints
 * @param callable - signature node supplying declared and destructured parameters
 * @param docText - JSDoc body text between markers or the full plain comment
 * @param hasJsDoc - true when the comment is a `/** ... *\/` JSDoc block; false for `//` or `/* *\/` comments
 * @param commentStartPos - zero-based character offset where the leading comment begins
 * @returns Populated `DocumentedExportFunction` record ready for doc-rule evaluation.
 */
function buildDocumentedCallableRecord(
  sourceFile: TsSourceFile,
  name: string,
  callable: import("typescript").SignatureDeclarationBase,
  docText: string,
  hasJsDoc: boolean,
  commentStartPos: number,
): DocumentedExportFunction {
  return {
    docText,
    hasJsDoc,
    name,
    parameterNames: identifierParameterNames(callable),
    overloadParameterNames: hasJsDoc && docText.includes("@param") ? siblingOverloadParameterNames(callable) : [],
    destructuredParameters: callable.parameters
      .map((parameter) => destructuredParameterSlot(parameter.name))
      .filter((slot): slot is DestructuredParameterSlot => slot !== undefined),
    line: sourceFile.getLineAndCharacterOfPosition(commentStartPos).line + 1,
  };
}

/**
 * Lists the parameters a signature names directly, leaving out destructured ones.
 *
 * @param callable - signature whose parameters are read
 * @returns Parameter names in signature order, including TypeScript's `this` when it is declared.
 */
function identifierParameterNames(callable: import("typescript").SignatureDeclarationBase): string[] {
  return callable.parameters.flatMap((parameter) => (typescriptSyntax.isIdentifier(parameter.name) ? [parameter.name.text] : []));
}

/**
 * Lists the parameters named by the overloads written directly before and after a function or method.
 *
 * @param callable - documented signature whose neighbours are checked
 * @returns Parameter names from adjacent declarations of the same kind and name, or an empty array when it has no overloads.
 */
function siblingOverloadParameterNames(callable: import("typescript").SignatureDeclarationBase): string[] {
  const container = callable.parent;
  const siblings: readonly TsNode[] = typescriptSyntax.isClassLike(container) ? container.members
    : typescriptSyntax.isSourceFile(container) || typescriptSyntax.isBlock(container) || typescriptSyntax.isModuleBlock(container) ? container.statements : [];
  const position = siblings.indexOf(callable);
  const names: string[] = [];
  for (const step of [-1, 1]) {
    for (let index = position + step; ; index += step) {
      const sibling = siblings[index] as import("typescript").SignatureDeclarationBase | undefined;
      if (!sibling || sibling.kind !== callable.kind || sibling.name?.getText() !== callable.name?.getText()) {
        break;
      }
      names.push(...identifierParameterNames(sibling));
    }
  }
  return names;
}

/**
 * Finds the start offset of a leading `//` or `/* *\/` comment attached to `docHost` when no usable JSDoc block is present.
 * Ignores file overviews, section dividers, empty comments, and rejected `/** *\/` blocks so missing-doc rules own those declarations.
 *
 * @param sourceFile - parsed TypeScript source file supplying text and statement order
 * @param docHost - declaration or statement carrying the leading trivia
 * @returns Zero-based character offset where the non-JSDoc comment block starts, or undefined if none qualifies.
 */
function leadingNonJsDocCommentStart(sourceFile: TsSourceFile, docHost: TsNode): number | undefined {
  const ranges = typescriptSyntax.getLeadingCommentRanges(sourceFile.text, docHost.getFullStart());
  if (!ranges || ranges.length === 0) {
    return undefined;
  }
  const lastRange = ranges[ranges.length - 1];
  if (!lastRange) {
    return undefined;
  }
  const lastText = sourceFile.text.slice(lastRange.pos, lastRange.end);
  if (lastText.startsWith("/**") || isDividerComment(lastText)) {
    return undefined;
  }
  const blockStartPos = contiguousCommentBlockStart(sourceFile.text, ranges, ranges.length - 1);
  const rawComment = sourceFile.text.slice(blockStartPos, lastRange.end);
  if (rawComment.replace(/\/\/|\/\*|\*\/|\*/g, "").trim() === "" || isDividerComment(rawComment)) {
    return undefined;
  }
  const gapLines = sourceFile.text.slice(lastRange.end, docHost.getStart(sourceFile)).split(/\r?\n/).slice(1, -1);
  if (sourceFile.statements[0] === docHost && isFileOverviewComment(rawComment, gapLines)) {
    return undefined;
  }
  return blockStartPos;
}

/**
 * Walks backward through contiguous `//` line comments ending at `lastIndex` so multi-line slash blocks anchor on their first line.
 *
 * @param text - full script text
 * @param ranges - leading comment trivia ranges returned by TypeScript
 * @param lastIndex - index of the final leading comment range before the declaration
 * @returns Zero-based start offset of the contiguous comment block.
 */
function contiguousCommentBlockStart(text: string, ranges: readonly import("typescript").CommentRange[], lastIndex: number): number {
  const lastRange = ranges[lastIndex];
  if (!lastRange || lastRange.kind !== typescriptSyntax.SyntaxKind.SingleLineCommentTrivia) {
    return lastRange?.pos ?? 0;
  }
  let startIndex = lastIndex;
  while (startIndex > 0) {
    const previous = ranges[startIndex - 1];
    const current = ranges[startIndex];
    if (!previous || !current || previous.kind !== typescriptSyntax.SyntaxKind.SingleLineCommentTrivia) {
      break;
    }
    const between = text.slice(previous.end, current.pos);
    if (/\r?\n\s*\r?\n/.test(between)) {
      break;
    }
    startIndex -= 1;
  }
  return ranges[startIndex]?.pos ?? lastRange.pos;
}

/**
 * Extracts destructured parameter metadata for one object or array binding pattern so stale-tag checks accept standard JSDoc object tags.
 *
 * @param parameterName - binding name node from one callable parameter declaration
 * @returns Destructured slot metadata for object or array patterns, or undefined for ordinary identifier parameters.
 */
function destructuredParameterSlot(parameterName: import("typescript").BindingName): DestructuredParameterSlot | undefined {
  if (typescriptSyntax.isIdentifier(parameterName)) {
    return undefined;
  }
  if (typescriptSyntax.isArrayBindingPattern(parameterName)) {
    return { keys: [], hasOpenKeys: true };
  }
  const keys: string[] = [];
  let hasOpenKeys = false;
  for (const element of parameterName.elements) {
    if (element.dotDotDotToken) {
      hasOpenKeys = true;
      continue;
    }
    const keyName = destructuredElementKey(element);
    if (keyName === undefined) {
      hasOpenKeys = true;
    } else {
      keys.push(keyName);
    }
  }
  return { keys, hasOpenKeys };
}

/**
 * Reads the static property key bound by one object destructuring element.
 *
 * @param element - object binding element whose property name or shorthand identifier is inspected
 * @returns The static key string when known syntactically, or undefined for computed property keys.
 */
function destructuredElementKey(element: import("typescript").BindingElement): string | undefined {
  if (element.propertyName) {
    if (typescriptSyntax.isIdentifier(element.propertyName) || typescriptSyntax.isStringLiteral(element.propertyName) || typescriptSyntax.isNumericLiteral(element.propertyName)) {
      return element.propertyName.text;
    }
    return undefined;
  }
  return typescriptSyntax.isIdentifier(element.name) ? element.name.text : undefined;
}

/**
 * Checks whether `jsDoc` is a section divider or a file overview attached to the first statement, excluding it as callable documentation.
 *
 * @param sourceFile - parsed TypeScript source file used for comment text, intervening lines, and first-statement identity
 * @param docHost - declaration or statement carrying `jsDoc`
 * @param jsDoc - TypeScript JSDoc node attached to `docHost`
 * @returns True when `jsDoc` is a divider comment or the file's leading overview block; otherwise false.
 */
function isOverviewOrDividerJsDoc(sourceFile: TsSourceFile, docHost: TsNode, jsDoc: import("typescript").JSDoc): boolean {
  const commentText = sourceFile.text.slice(jsDoc.getStart(sourceFile), jsDoc.getEnd());
  if (isDividerComment(commentText)) {
    return true;
  }
  const gapLines = sourceFile.text.slice(jsDoc.getEnd(), docHost.getStart(sourceFile)).split(/\r?\n/).slice(1, -1);
  return sourceFile.statements[0] === docHost && isFileOverviewComment(commentText, gapLines);
}

/**
 * Reports whether `callableNode` requires a return description in missing-doc hints.
 * Every function-like declaration other than constructors and `set` accessors requires an explicit `@returns` contract, including `void`.
 *
 * @param callableNode - AST node inspected by the missing-function-documentation message builder
 * @returns True for functions, methods, arrows, and getters; false for non-callables, constructors, and setters.
 */
export function isCallableReturningValue(callableNode: TsNode): boolean {
  return (
    typescriptSyntax.isFunctionLike(callableNode) &&
    !typescriptSyntax.isConstructorDeclaration(callableNode) &&
    !typescriptSyntax.isSetAccessorDeclaration(callableNode)
  );
}

/**
 * Finds where the leading string directives of a script, such as `"use strict"`, end.
 * Runs when a script is checked for a file overview comment.
 *
 * @param parsed - Shared parse of the source being checked for a file overview.
 * @returns End offset of the last directive, or zero when there is no prologue.
 */
export function directivePrologueEnd(parsed: ParsedScript): number {
  let end = 0;
  for (const statement of parsed.sourceFile.statements) {
    if (!typescriptSyntax.isExpressionStatement(statement) || !typescriptSyntax.isStringLiteral(statement.expression)) {
      break;
    }
    end = statement.end;
  }
  return end;
}

/**
 * Reports whether an explicit throw can reach the caller. A nested function owns its own errors.
 * Without a syntax node it falls back to a `throw` keyword search of the masked body, which also matches nested throws.
 *
 * @param callableNode - Shared syntax node when available.
 * @param codeBody - Masked fallback used without the shared parse.
 * @returns True when a throw has no enclosing handler in the callable or the fallback finds a throw keyword.
 */
export function callableHasOwnThrow(callableNode: TsNode | undefined, codeBody: string): boolean {
  if (!callableNode) {
    return /\bthrow\b/.test(codeBody);
  }

  /**
   * Searches a child for throws that can escape this part of the callable.
   *
   * @param node - Child syntax to inspect or traverse.
   * @returns True at the first escaping throw, or undefined to continue the walk.
   */
  const findThrow = (node: TsNode): true | undefined => {
    if (typescriptSyntax.isThrowStatement(node)) {
      return true;
    }
    // The catch handles every throw from its try block. A rethrow or a cleanup failure can still reach an outer handler.
    if (typescriptSyntax.isTryStatement(node) && node.catchClause) {
      return findThrow(node.catchClause) ?? (node.finallyBlock && findThrow(node.finallyBlock));
    }
    return typescriptSyntax.isFunctionLike(node) ? undefined : node.forEachChild(findThrow);
  };
  return callableNode.forEachChild(findThrow) === true;
}

/**
 * Reads the body of a callable, which is an expression for a short arrow function.
 *
 * @param callableNode - Shared syntax node when available.
 * @returns The body, or undefined for a signature without one or a missing node.
 */
function callableBody(callableNode: TsNode | undefined): TsNode | undefined {
  return callableNode && typescriptSyntax.isFunctionLike(callableNode) && "body" in callableNode ? callableNode.body : undefined;
}

/**
 * Checks whether a line above a callable's name is part of the callable: a decorator, a modifier, or an earlier overload signature.
 *
 * @param callableNode - Shared syntax node when available.
 * @param line - One-based file line to check.
 * @returns True when the callable or its overload group has already started on that line.
 */
export function isOwnDeclarationLine(callableNode: TsNode | undefined, line: number): boolean {
  if (!callableNode) {
    return false;
  }
  const sourceFile = callableNode.getSourceFile();
  const declaration = callableVisibilityNode(callableNode);
  const start = (precedingOverload(declaration) ?? declaration).getStart(sourceFile);
  return sourceFile.getLineAndCharacterOfPosition(start).line < line;
}

/**
 * Finds the signature directly before a function, method or constructor when both belong to one overload group.
 *
 * @param declaration - Declaration whose neighbour is checked.
 * @returns The preceding signature, or undefined when the neighbour is anything else.
 */
function precedingOverload(declaration: TsNode): TsNode | undefined {
  const { parent } = declaration;
  const siblings: readonly TsNode[] = "members" in parent ? parent.members as readonly TsNode[] : "statements" in parent ? parent.statements as readonly TsNode[] : [];
  const previous = siblings[siblings.indexOf(declaration) - 1];
  if (!previous || previous.kind !== declaration.kind || !typescriptSyntax.isFunctionLike(previous) || !typescriptSyntax.isFunctionLike(declaration)) {
    return undefined;
  }
  return !callableBody(previous) && previous.name?.getText() === declaration.name?.getText() ? previous : undefined;
}

/**
 * Lists what a callable's body calls and assigns, as the source text in front of each `(` or `=`.
 * Syntax keeps a method that is only defined there, or a name in a type, from looking like a call.
 *
 * @param callableNode - Shared syntax node when available.
 * @returns Entries such as `fs.writeFileSync(` and `process.env.CI =`, nested functions included. Empty when there is no body.
 */
export function bodyCallsAndAssignments(callableNode: TsNode | undefined): string[] {
  const actions: string[] = [];

  /**
   * Records the call or assignment at a node, then does the same for everything inside it.
   *
   * @param node - Syntax to record and traverse.
   * @returns Nothing. Appends to `actions` in source order.
   */
  const collect = (node: TsNode): void => {
    if (typescriptSyntax.isCallExpression(node)) {
      // Only the end of a long call chain names the call, and repeating the whole chain for every link would be slow.
      actions.push(`${node.expression.getText().slice(-80)}(`);
    } else if (typescriptSyntax.isBinaryExpression(node) && node.operatorToken.kind === typescriptSyntax.SyntaxKind.EqualsToken) {
      actions.push(`${node.left.getText()} =`);
    }
    node.forEachChild(collect);
  };
  const body = callableBody(callableNode);
  // The body of a short arrow function can itself be the call, so start with it rather than with its children.
  if (body) {
    collect(body);
  }
  return actions;
}

/**
 * Checks whether a callable's body reads or writes a field with one of the given names.
 * A local variable or parameter of the same name is not a field.
 *
 * @param callableNode - Shared syntax node when available.
 * @param fieldNames - Property names to look for.
 * @returns True when the body, nested functions included, uses such a field.
 */
export function bodyUsesField(callableNode: TsNode | undefined, fieldNames: ReadonlySet<string>): boolean {
  /**
   * Searches a node and everything inside it for one of the fields.
   *
   * @param node - Syntax to inspect or traverse.
   * @returns True at the first match, or undefined to continue the walk.
   */
  const usesField = (node: TsNode): true | undefined => {
    const fieldName = usedFieldName(node);
    return fieldName !== undefined && typescriptSyntax.isIdentifier(fieldName) && fieldNames.has(fieldName.text) || node.forEachChild(usesField);
  };
  const body = callableBody(callableNode);
  return body !== undefined && usesField(body) === true;
}

/**
 * Reads the field name from code that gets, sets or unpacks an object field.
 *
 * @param node - Syntax such as `row.id`, `{ id: 1 }`, `{ id }` or the `id` in `const { id: key } = row`.
 * @returns The field's name node, or undefined for any other syntax.
 */
function usedFieldName(node: TsNode): TsNode | undefined {
  if (typescriptSyntax.isBindingElement(node)) {
    return typescriptSyntax.isObjectBindingPattern(node.parent) ? node.propertyName ?? node.name : undefined;
  }
  const isField = typescriptSyntax.isPropertyAccessExpression(node) || typescriptSyntax.isPropertyAssignment(node) || typescriptSyntax.isShorthandPropertyAssignment(node);
  return isField ? node.name : undefined;
}

/**
 * Checks whether a callable hands its caller a sorted list, either directly or through a local variable that it sorts first.
 * A list sorted only for use inside the callable does not count.
 *
 * @param callableNode - Shared syntax node when available.
 * @returns True when the order is part of what the caller receives.
 */
export function returnsSortedList(callableNode: TsNode | undefined): boolean {
  const body = callableBody(callableNode);
  if (!body) {
    return false;
  }
  const sortedNames = new Set<string>();

  /**
   * Checks whether an expression is a sort call or a variable that was sorted earlier.
   *
   * @param node - Expression to check, or undefined when a statement has none.
   * @returns True when its value is a sorted list.
   */
  const isSorted = (node: TsNode | undefined): boolean => node !== undefined && (sortedListReceiver(node) !== undefined || typescriptSyntax.isIdentifier(node) && sortedNames.has(node.text));

  /**
   * Searches for a return that hands over a sorted list, noting each variable once the statement that sorts it has passed.
   *
   * @param node - Syntax to inspect or traverse. Nested functions are left out because their returns are their own.
   * @returns True at the first such return, or undefined to continue the walk.
   */
  const findSortedReturn = (node: TsNode): true | undefined => {
    const receiver = typescriptSyntax.isExpressionStatement(node) ? sortedListReceiver(node.expression) : undefined;
    if (receiver && typescriptSyntax.isIdentifier(receiver)) {
      sortedNames.add(receiver.text);
    }
    if (typescriptSyntax.isVariableDeclaration(node) && typescriptSyntax.isIdentifier(node.name) && isSorted(node.initializer)) {
      sortedNames.add(node.name.text);
    }
    if (typescriptSyntax.isFunctionLike(node)) {
      return undefined;
    }
    return typescriptSyntax.isReturnStatement(node) && isSorted(node.expression) || node.forEachChild(findSortedReturn);
  };
  return isSorted(body) || findSortedReturn(body) === true;
}

/**
 * Reads the list that a sort call orders.
 *
 * @param node - Expression that may be a call such as `rows.sort()` or `rows.toSorted()`.
 * @returns The expression before the call, or undefined when `node` is anything else.
 */
function sortedListReceiver(node: TsNode): TsNode | undefined {
  const callee = typescriptSyntax.isCallExpression(node) ? node.expression : undefined;
  return callee && typescriptSyntax.isPropertyAccessExpression(callee) && /^(?:sort|toSorted)$/.test(callee.name.text) ? callee.expression : undefined;
}

/**
 * Finds a bare return that is the last statement of the callable's own body, the only place where removing it changes nothing.
 * A callable that returns a value on another path needs the statement, because `noImplicitReturns` rejects the code without it.
 *
 * @param callableNode - Shared syntax node when available.
 * @returns One-based file line of that return, or undefined for any other ending, a value-returning callable, or a missing node.
 */
export function trailingBareReturnLine(callableNode: TsNode | undefined): number | undefined {
  const body = callableBody(callableNode);
  const last = body && typescriptSyntax.isBlock(body) ? body.statements.at(-1) : undefined;
  if (!last || !typescriptSyntax.isReturnStatement(last) || last.expression || returnsValue(last.parent)) {
    return undefined;
  }
  const sourceFile = last.getSourceFile();
  return sourceFile.getLineAndCharacterOfPosition(last.getStart(sourceFile)).line + 1;
}

/**
 * Looks for a return with a value, leaving out the returns that belong to nested functions.
 *
 * @param node - Syntax to search, starting from a callable's body.
 * @returns True when some path hands a value to the caller.
 */
function returnsValue(node: TsNode): boolean {
  if (typescriptSyntax.isReturnStatement(node)) {
    return node.expression !== undefined;
  }
  return !typescriptSyntax.isFunctionLike(node) && node.forEachChild((child) => returnsValue(child) || undefined) === true;
}
