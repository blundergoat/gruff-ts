// Dead-code rules: unused private methods, statements that can never run, unused
// named imports. Invoked from the analyseTypeScriptRules orchestrator alongside the line-rules
// pass; they share the same `codeSource` mask and emit findings on a stable per-file order.
import { createRequire } from "node:module";
import type { Identifier, Node, SourceFile as TsSourceFile, Statement } from "typescript";
import { type SourceFile } from "./discovery.ts";
import { commentRecords, type CommentRecord } from "./comment-scanner.ts";
import { makeFinding } from "./findings.ts";
import { escapeRegex, finding } from "./findings-helpers.ts";
import { decoratedPrivateModifiers, namedImportBindings, namesMemberOrParameter, type ParsedScript } from "./parsed-script.ts";
import { isImportedCalleeShadowed } from "./security-flow-rules.ts";
import { byteLine, countMatches } from "./text-scans.ts";
import type { Finding } from "./types.ts";

const syntax = createRequire(import.meta.url)("typescript") as typeof import("typescript");

/**
 * Scans for likely unused private methods. The declaration counts as one call-shaped match.
 * Another call-shaped match or a matching this.name or this?.name reference suppresses the finding because even a bare reference may be used.
 * The advisory contract allows for real uses that the scan can miss.
 *
 * @param file - supplies the display path for each finding
 * @param source - masked source used to count call-shaped matches and references
 * @param findings - accumulator that receives the low-confidence advisories
 * @param parsed - shared parse used to identify framework-decorated methods
 * @returns Nothing. Appends an advisory finding for each private method that appears unused.
 */
export function analyseDeadCode(file: SourceFile, source: string, findings: Finding[], parsed?: ParsedScript): void {
  const decorated = parsed && source.includes("@") && source.includes("private") ? decoratedPrivateModifiers(parsed) : undefined;
  for (const match of source.matchAll(/\bprivate\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g)) {
    const name = match[1] ?? "";
    // A `private constructor()` is invoked through `new`, never by name, so it would always look unused; it is never reported.
    if (name === "constructor" || decorated?.has(match.index)) {
      continue;
    }
    const escaped = escapeRegex(name);
    if (countMatches(source, new RegExp(`${escaped}\\s*\\(`, "g")) <= 1 && countMatches(source, new RegExp(`\\bthis\\??\\.${escaped}\\b`, "g")) === 0) {
      findings.push(
        makeFinding({
          ruleId: "dead-code.unused-private-method",
          message: `Private method \`${name}\` appears to be unused in this file.`,
          filePath: file.displayPath,
          line: byteLine(source, match.index ?? 0),
          severity: "advisory",
          pillar: "dead-code",
          confidence: "low",
          symbol: name,
          remediation: "Remove the method or add a real call site.",
        }),
      );
    }
  }
}

/**
 * Flags the first statement that can never run because an earlier one in the same list always leaves it.
 * Reads parsed statements, so a guard without braces never counts as leaving, however many lines it spans.
 *
 * @param file - supplies the display path for each finding
 * @param findings - accumulator that receives the findings
 * @param parsed - shared parse; without a clean one the order of statements is unknown and nothing is reported
 * @returns Nothing. Appends at most one `waste.unreachable-code` finding per statement list.
 */
export function analyseUnreachable(file: SourceFile, findings: Finding[], parsed?: ParsedScript): void {
  if (!parsed || parsed.diagnostics.length > 0) {
    return;
  }
  const { sourceFile } = parsed;
  /**
   * Checks the statement list a node holds, then the node's children.
   *
   * @param node - syntax node to inspect
   * @returns Nothing. Appends a finding for the first statement that cannot run.
   */
  const visit = (node: Node): void => {
    if (syntax.isBlock(node) || syntax.isSourceFile(node) || syntax.isModuleBlock(node) || syntax.isCaseOrDefaultClause(node)) {
      const exit = node.statements.findIndex(alwaysLeaves);
      const unreachable = exit < 0 ? undefined : node.statements.slice(exit + 1).find((statement) => !isHoisted(statement));
      if (unreachable) {
        const line = byteLine(sourceFile.text, unreachable.getStart(sourceFile));
        findings.push(finding({ ruleId: "waste.unreachable-code", message: "Statement appears after a terminating statement.", file, line, severity: "warning", pillar: "maintainability" }));
      }
    }
    node.forEachChild(visit);
  };
  visit(sourceFile);
}

/**
 * Checks whether control can never pass from a statement to the next one in its list.
 *
 * @param statement - statement to classify
 * @returns True for a jump, a `process.exit()` call, a block that holds one of them, or an `if` whose two branches both do.
 */
function alwaysLeaves(statement: Statement): boolean {
  if (syntax.isBlock(statement)) {
    return statement.statements.some(alwaysLeaves);
  }
  if (syntax.isIfStatement(statement)) {
    return statement.elseStatement !== undefined && alwaysLeaves(statement.thenStatement) && alwaysLeaves(statement.elseStatement);
  }
  if (syntax.isExpressionStatement(statement)) {
    return syntax.isCallExpression(statement.expression) && statement.expression.expression.getText() === "process.exit";
  }
  return syntax.isReturnStatement(statement) || syntax.isThrowStatement(statement) || syntax.isBreakStatement(statement) || syntax.isContinueStatement(statement);
}

/**
 * Checks for declarations that take effect before the code around them runs, so writing them below a `return` is harmless.
 *
 * @param statement - statement found after one that always leaves
 * @returns True for function declarations, types, imports, stray semicolons and a `var` without a value.
 */
function isHoisted(statement: Statement): boolean {
  if (syntax.isVariableStatement(statement)) {
    return (statement.declarationList.flags & syntax.NodeFlags.BlockScoped) === 0 && statement.declarationList.declarations.every((entry) => !entry.initializer);
  }
  return syntax.isImportDeclaration(statement) || syntax.isFunctionDeclaration(statement) || syntax.isInterfaceDeclaration(statement) || syntax.isTypeAliasDeclaration(statement) || syntax.isEmptyStatement(statement);
}

/**
 * Reports named imports with no visible use in this file. The shared parse distinguishes local bindings and sees template expressions.
 * If syntax errors make the scope unclear, keep the text check so an incomplete tree cannot hide a use.
 *
 * @param file - provides the file path metadata for emitted findings
 * @param source - masked code used for fallback import scanning and identifier reference counts
 * @param rawSource - unmasked source inspected for template-literal `${...}` interpolations
 * @param findings - accumulator that receives `waste.unused-import` findings
 * @param parsed - optional shared TypeScript AST that resolves inline `type` modifiers, aliases, and multiline lists
 * @param comments - optional precomputed comments from the same source snapshot
 * @returns Nothing. Writes `waste.unused-import` findings to `findings` in stable order.
 */
export function analyseUnusedImports(file: SourceFile, source: string, rawSource: string, findings: Finding[], parsed?: ParsedScript, comments?: readonly CommentRecord[]): void {
  const linked = jsDocLinkTargets(rawSource, comments);
  if (parsed) {
    const bindings = namedImportBindings(parsed).filter((binding) => !linked.has(binding.name));
    const unused = new Set(bindings.map((binding) => binding.name));
    if (parsed.diagnostics.length === 0) {
      removeReferencedImports(parsed.sourceFile, unused);
      removeJsxFactories(parsed.sourceFile, unused);
    }
    for (const binding of bindings) {
      if (unused.has(binding.name) && (parsed.diagnostics.length === 0 || isUnusedImportBinding(source, rawSource, binding.name))) {
        findings.push(unusedImportFinding(file, binding.name, binding.line));
      }
    }
    return;
  }
  for (const statement of namedImportStatements(source)) {
    for (const specifier of namedImportSpecifiers(statement.source)) {
      const name = localImportName(specifier);
      if (!name || linked.has(name) || !isUnusedImportBinding(source, rawSource, name)) {
        continue;
      }
      findings.push(unusedImportFinding(file, name, statement.line));
    }
  }
}

/**
 * Removes names as soon as the file uses their imported bindings. The import list itself supplies no uses.
 *
 * @param node - syntax subtree to search
 * @param unused - local names that still need a reference
 * @returns Nothing. Leaves only unreferenced names in unused.
 */
function removeReferencedImports(node: Node, unused: Set<string>): void {
  if (unused.size === 0 || syntax.isImportDeclaration(node)) return;
  if (syntax.isIdentifier(node) && unused.has(node.text) && referencesImport(node)) {
    unused.delete(node.text);
  }
  node.forEachChild((child) => removeReferencedImports(child, unused));
}

/**
 * Removes imports that JSX calls without naming them.
 * An element compiles to a call of `h` or of the function an `@jsx` comment names. A fragment also uses `Fragment` or the `@jsxFrag` name.
 *
 * @param sourceFile - clean syntax tree of a file that may contain JSX
 * @param unused - local names that still need a reference
 * @returns Nothing. Leaves the factory names in unused when the file has no JSX that uses them.
 */
function removeJsxFactories(sourceFile: TsSourceFile, unused: Set<string>): void {
  if (unused.size === 0 || sourceFile.languageVariant !== syntax.LanguageVariant.JSX) return;
  const elementFactories = ["h", /@jsx\s+([\w$]+)/.exec(sourceFile.text)?.[1] ?? ""];
  const fragmentFactories = ["Fragment", /@jsxFrag\s+([\w$]+)/.exec(sourceFile.text)?.[1] ?? ""];
  /**
   * Credits the factories one JSX node uses and continues through its children.
   *
   * @param node - syntax node to check
   * @returns Nothing. Removes used factory names from `unused`.
   */
  const visit = (node: Node): void => {
    const isFragment = syntax.isJsxFragment(node);
    if (isFragment || syntax.isJsxOpeningLikeElement(node)) elementFactories.forEach((name) => unused.delete(name));
    if (isFragment) fragmentFactories.forEach((name) => unused.delete(name));
    node.forEachChild(visit);
  };
  visit(sourceFile);
}

/**
 * Distinguishes the imported name from a property key, a parameter or a local variable with the same spelling.
 *
 * @param node - identifier with the same name as a named import
 * @returns True when the identifier can refer to that import.
 */
function referencesImport(node: Identifier): boolean {
  const parent = node.parent;
  if (syntax.isQualifiedName(parent)) return parent.left === node;
  if (syntax.isBindingElement(parent) && parent.propertyName === node) return false;
  if (syntax.isExportSpecifier(parent) && parent.propertyName && parent.name === node) return false;
  if (namesMemberOrParameter(node)) return false;
  // In `price: price`, the parameter hides a value, but its annotation can still use the imported type.
  if (syntax.isTypeReferenceNode(parent)) return true;
  // Interfaces and implements clauses use types. A class's extends expression reads a runtime value.
  if (isTypeHeritageReference(parent)) return true;
  return !isImportedCalleeShadowed(node, node.text);
}

/**
 * Distinguish type heritage from the constructor expression a class extends at runtime.
 *
 * @param node - parent of the potential type name
 * @returns True for a class's `implements` clause or an interface's `extends` clause, where a value parameter cannot hide the imported type.
 */
function isTypeHeritageReference(node: Node): boolean {
  // A qualified type such as Models.Shape reads the imported namespace at the left edge.
  while (syntax.isPropertyAccessExpression(node)) node = node.parent;
  return syntax.isExpressionWithTypeArguments(node) && syntax.isHeritageClause(node.parent)
    && (node.parent.token === syntax.SyntaxKind.ImplementsKeyword || syntax.isInterfaceDeclaration(node.parent.parent));
}

/**
 * Reads only the root of a JSDoc link target. Labels, prose and strings cannot keep a dead import alive.
 * @param source - original text retaining JSDoc delimiters and line breaks
 * @param comments - comment spans already collected by the analyser when available
 * @returns Local names targeted by inline links or see tags.
 */
function jsDocLinkTargets(source: string, comments?: readonly CommentRecord[]): Set<string> {
  const names = new Set<string>();
  if (!source.includes("{@link") && !source.includes("@see")) return names;
  for (const record of comments ?? commentRecords(source)) {
    if (record.kind !== "block" || !source.startsWith("/**", record.startIndex)) continue;
    const body = source.slice(record.startIndex + 3, record.endIndex - 1);
    // Credit imports that a JSDoc link actually names, including Unicode identifiers and qualified targets.
    for (const match of body.matchAll(/(?:\{@link(?:code|plain)?\s+(?=[^{}]*\})|^\s*\*?\s*@see\s+)([$_\p{ID_Start}][$\u200c\u200d\p{ID_Continue}]*)(?=[.#|}\s]|$)/gmu)) {
      names.add(match[1]!);
    }
  }
  return names;
}

// One complete named-import declaration, including multiline `{ ... }` bodies, plus the anchor
// line where the `import` keyword began. Keeping the original source preserves alias parsing.
interface NamedImportStatement {
  source: string;
  line: number;
}

/**
 * Extracts named-import declarations and their starting line numbers from masked source text.
 * Matches `import { ... } from "..."` and `import type { ... } from "..."` statements, including multiline lists.
 *
 * @param source - comment- and literal-masked script text to scan for named imports
 * @returns Matched statement fragments with 1-based starting line numbers, or an empty array if none match.
 */
function namedImportStatements(source: string): NamedImportStatement[] {
  return [...source.matchAll(/\bimport\s+(?:type\s+)?\{[\s\S]*?\}\s+from\s*["'][^"']+["']/g)].map((match) => ({ source: match[0] ?? "", line: byteLine(source, match.index ?? 0) }));
}

/**
 * Splits the brace-enclosed list of a masked named-import statement into comma-separated specifier fragments.
 * Braces with no specifiers yield one fragment, preserving whitespace; masking keeps string commas from splitting specifiers.
 *
 * @param source - masked import statement text containing the named specifier list
 * @returns Raw comma-separated specifier fragments, or an empty array when no complete brace pair is found.
 */
function namedImportSpecifiers(source: string): string[] {
  const trimmed = source.trim();
  const openBrace = trimmed.indexOf(String.fromCharCode(123));
  const closeBrace = trimmed.indexOf(String.fromCharCode(125), openBrace + 1);
  if (!hasNamedImportBraces(openBrace, closeBrace)) {
    return [];
  }
  return trimmed.slice(openBrace + 1, closeBrace).split(",");
}

/**
 * Validates `indexOf` brace positions before slicing a named-import specifier list.
 *
 * @param openBrace - zero-based index of `{`, or `-1` when absent
 * @param closeBrace - zero-based index of `}` after `openBrace`, or `-1` when absent
 * @returns True when both braces exist and `closeBrace` follows `openBrace`; false otherwise.
 */
function hasNamedImportBraces(openBrace: number, closeBrace: number): boolean {
  return openBrace !== -1 && closeBrace !== -1 && closeBrace > openBrace;
}

/**
 * Checks whether a local import binding appears only at its declaration site across masked code and raw template interpolations.
 * Uses JavaScript identifier boundaries for Unicode names and `$`-bearing imports. A template’s opening `${`
 * counts only when its expression references the binding.
 *
 * @param source - comment- and literal-masked script source for identifier reference counts
 * @param rawSource - unmasked script source inspected for `${...}` template interpolations
 * @param bindingName - local identifier bound by one named import specifier
 * @returns True when no usage outside the import declaration is found; false when at least one reference exists.
 */
function isUnusedImportBinding(source: string, rawSource: string, bindingName: string): boolean {
  const escaped = escapeRegex(bindingName);
  const identifierPart = /[$\u200c\u200d\p{ID_Continue}]/u.source;
  const templateBrace = bindingName.endsWith("$") ? "|\\{" : "";
  const boundaryPattern = `(?<!${identifierPart})${escaped}(?!${identifierPart}${templateBrace})`;
  if (countMatches(source, new RegExp(boundaryPattern, "gu")) > 1) {
    return false;
  }
  if (new RegExp(`\\$\\{[^}]*${boundaryPattern}[^}]*\\}`, "u").test(rawSource)) {
    return false;
  }
  return true;
}

/**
 * Builds a `waste.unused-import` advisory finding for an unused local import binding.
 * Places `name` in the message, `symbol`, and `metadata.importName` for grouping; its fingerprint uses rule ID, file path, line, and symbol.
 *
 * @param file - source file providing `displayPath` for the finding location and fingerprint
 * @param name - unused local identifier bound by the import specifier
 * @param line - 1-based line number of the import declaration or binding
 * @returns Structured `Finding` object with rule ID `waste.unused-import`.
 */
function unusedImportFinding(file: SourceFile, name: string, line: number): Finding {
  return makeFinding({
    ruleId: "waste.unused-import",
    message: `Imported symbol \`${name}\` does not appear to be used.`,
    filePath: file.displayPath,
    line,
    severity: "advisory",
    pillar: "maintainability",
    confidence: "medium",
    symbol: name,
    remediation: "Check for type uses and preserve any module side effects with a bare import. Remove the unused import.",
    metadata: { importName: name },
  });
}

/**
 * Resolves the local identifier bound by one named-import specifier fragment.
 * Returns the right-hand side of `as` when aliased, or the specifier without any leading inline `type` modifier; used only by the fallback path.
 *
 * @param specifier - raw specifier fragment extracted from inside import braces
 * @returns Local identifier string, or `undefined` when no valid identifier is present.
 */
function localImportName(specifier: string): string | undefined {
  const stripped = specifier.trim().replace(/^type\s+/, "");
  const parts = stripped.split(/\s+as\s+/);
  const candidate = parts[1] ?? parts[0] ?? "";
  const match = candidate.trim().match(/^[A-Za-z_$][A-Za-z0-9_$]*/);
  return match?.[0];
}
