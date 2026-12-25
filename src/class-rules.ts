// Evaluates class-level documentation, class/file naming alignment, and `readonly` property candidates.
//
// Walks the shared syntax tree (ADR-012) to verify whether private instance fields are written outside the constructor.
// Invoked by `analyser.ts` per script when any class-level rule is enabled.
import { exportedDeclarations, pushMissingPublicDocFinding } from "./doc-rules.ts";
import { type SourceFile } from "./discovery.ts";
import { makeFinding } from "./findings.ts";
import { fileBaseName, normalizedIdentifier } from "./findings-helpers.ts";
import { documentedExportLines, type ParsedScript } from "./parsed-script.ts";
import { isTestPath } from "./project-rules.ts";
import { publicExportDeclarations, type PublicExportDeclaration } from "./public-exports.ts";
import { byteLine } from "./text-scans.ts";
import type { Config, Finding } from "./types.ts";
import { createRequire } from "node:module";

// Syntax-only TypeScript parser (ADR-012): node guards for walking the shared parse - no type
// checker, program, language service, or emit. Loaded via createRequire because typescript ships
// as CommonJS.
const require = createRequire(import.meta.url);
const typescriptSyntax = require("typescript") as typeof import("typescript");

type TsSourceFile = import("typescript").SourceFile;
type TsNode = import("typescript").Node;
type TsExpression = import("typescript").Expression;
type TsClassLike = import("typescript").ClassLikeDeclaration;

/**
 * Runs class rules in stable order, checking export documentation and file naming before readonly candidates.
 *
 * @param file - source file used for finding anchors and class/file name comparisons
 * @param source - original text used for source lines and documentation checks
 * @param codeSource - masked text searched for declarations and fields
 * @param config - naming configuration, including accepted class/file pairs
 * @param findings - shared collector that receives the class rule findings
 * @param parsed - shared syntax tree. Without it, naming uses direct exports and the readonly check is skipped.
 * @returns Nothing. It appends any findings from the class rules.
 */
export function analyseClassRules(file: SourceFile, source: string, codeSource: string, config: Config, findings: Finding[], parsed?: ParsedScript): void {
  analyseExportedDeclarations(file, source, codeSource, config, findings, parsed);
  analyseReadonlyCandidates(file, source, codeSource, findings, parsed);
}

/**
 * Checks documentation on direct exports, then uses the syntax inventory when available to cover default exports and re-exports in naming checks.
 * This preserves the direct-export documentation contract.
 *
 * @param file - source file used for finding anchors and the class/file name comparison
 * @param source - original text used to locate declarations and leading documentation
 * @param codeSource - masked text searched for direct exports
 * @param config - naming configuration, including accepted class/file pairs
 * @param findings - shared collector for documentation and naming findings
 * @param parsed - shared export syntax. When absent, the naming check uses the direct-export inventory.
 * @returns Nothing. It appends any documentation and class/file naming findings to the collector.
 */
function analyseExportedDeclarations(file: SourceFile, source: string, codeSource: string, config: Config, findings: Finding[], parsed?: ParsedScript): void {
  const directlyExportedDeclarations = exportedDeclarations(source, codeSource);
  const documentedLines = parsed ? documentedExportLines(parsed) : new Set<number>();
  // Public-doc findings retain their existing direct-export policy and deterministic source order.
  for (const declaration of directlyExportedDeclarations) {
    pushMissingPublicDocFinding(file, source, declaration, findings, documentedLines);
  }
  // Direct internal callers without a parse retain the legacy five-kind inventory; normal scans use syntax.
  const modulePublicDeclarations = parsed
    ? publicExportDeclarations(parsed)
    : directlyExportedDeclarations.map((declaration) => ({ ...declaration, kind: declaration.kind as PublicExportDeclaration["kind"] }));
  pushClassFileMismatchFinding(file, modulePublicDeclarations, config, findings);
}

/**
 * Reports a class/file mismatch for a sole named public class, using normalized names to avoid warnings for equivalent spellings.
 *
 * @param file - file whose base name is compared and whose path anchors a stable finding
 * @param publicDeclarations - module exports used to decide whether one class represents the file and whether its alias matches
 * @param config - configured class/file pairs that are accepted even when the names differ
 * @param findings - collector that receives the mismatch when the class and its alias differ from the file name
 * @returns Nothing. It appends at most one class/file mismatch finding.
 */
function pushClassFileMismatchFinding(file: SourceFile, publicDeclarations: PublicExportDeclaration[], config: Config, findings: Finding[]): void {
  // Feature modules with a second public declaration do not claim one primary class-to-file convention.
  if (publicDeclarations.length !== 1) {
    return;
  }
  const declaration = publicDeclarations[0];
  // Anonymous defaults and non-class exports have no named class for a user to align with the file.
  if (!declaration || declaration.kind !== "class" || declaration.name === "default") {
    return;
  }
  const fileName = fileBaseName(file.displayPath);
  const acceptedPair = `${fileName}:${declaration.name}`.toLowerCase();
  // Pair-level configuration preserves an intentional feature-file/class-role convention narrowly.
  if (config.acceptedClassFilePairs.has(acceptedPair)) {
    return;
  }
  // A loader finds `index` and `main` by name, and a test file takes the name of its subject, so neither can follow the class.
  if (isTestPath(file.displayPath) || /^(?:index|main)$|[._-](?:spec|test)$/.test(fileName)) {
    return;
  }
  // A matching path already lets a report user locate the class. An alias counts too: `export { Foo as Bar }`
  // in `bar.ts` already advertises the matching name, so telling the reader to rename would undo an alignment they have made.
  const publicNames = declaration.exportedName === undefined ? [declaration.name] : [declaration.name, declaration.exportedName];
  if (publicNames.some((publicName) => pathNamesClass(file.displayPath, publicName))) {
    return;
  }
  findings.push(
    makeFinding({
      ruleId: "naming.class-file-mismatch",
      message: `Exported class \`${declaration.name}\` does not match file name \`${fileName}\`.`,
      filePath: file.displayPath,
      line: declaration.line,
      severity: "advisory",
      pillar: "naming",
      confidence: "medium",
      symbol: declaration.name,
      remediation: "Rename the class or file, or add the exact fileBase:ClassName pair to allowlists.acceptedClassFilePairs.",
      metadata: {
        className: declaration.name,
        fileName,
        candidatePrimaryExport: true,
        publicExports: publicDeclarations.map((publicDeclaration) => `${publicDeclaration.kind}:${publicDeclaration.name}`).sort(),
      },
    }),
  );
}

/**
 * Decides whether a file's path already leads a reader to the class.
 * The file may name it whole, name it before a role as `photo.entity.ts` does, or leave one word to a folder as `db2/src/query.ts` does for `Db2Query`.
 *
 * @param path - display path of the file that exports the class
 * @param className - public class name to find in the path
 * @returns True when the file name, alone or with one folder name, spells the class name in any case style.
 */
function pathNamesClass(path: string, className: string): boolean {
  const target = classNameKey(className);
  // A number between dots, as in `highlight.directive.1.ts`, tells copies of one file apart.
  const segments = fileBaseName(path).split(".").filter((segment) => !/^\d+$/.test(segment));
  const fileKeys = [classNameKey(segments[0] ?? ""), classNameKey(segments.join(""))].filter((key) => key !== "" && target.includes(key));
  const folders = path.split("/").slice(0, -1).map(normalizedIdentifier);
  return fileKeys.some((key) => {
    const missingPart = target.replace(key, "");
    return missingPart === "" || folders.some((folder) => folder === missingPart || folder === `${missingPart}s`);
  });
}

/**
 * Normalizes a class or file name for comparison.
 * TypeORM writes a migration's timestamp before the file name and after the class name, so the timestamp is dropped from both.
 *
 * @param name - class name or part of a file name
 * @returns lowercase letters and digits of the name without a timestamp of ten or more digits
 */
function classNameKey(name: string): string {
  return normalizedIdentifier(name.replace(/\d{10,}/, ""));
}

/**
 * Suggests readonly for typed private instance fields without an initializer when the syntax scan detects no writes outside construction.
 * Restricts candidates to private fields because writes to public or protected fields can occur outside the scanned file.
 *
 * @param file - source file whose display path anchors any finding
 * @param source - original text used to retain stable finding lines
 * @param codeSource - masked text searched for field declarations
 * @param findings - collector that receives readonly candidate findings
 * @param parsed - shared syntax tree used to check writes. A missing parse or syntax diagnostics skip the rule.
 * @returns Nothing. It appends findings for qualifying fields.
 */
function analyseReadonlyCandidates(file: SourceFile, source: string, codeSource: string, findings: Finding[], parsed?: ParsedScript): void {
  const syntax = parsed?.diagnostics.length === 0 ? parsed.sourceFile : undefined;
  if (syntax === undefined) {
    return;
  }
  const constructionOnlyNames = constructionOnlyFieldNameStarts(syntax);
  const readonlyCandidate = /\bprivate\s+(?!readonly\b)([A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*[^;=\n]+;/g;
  for (const match of codeSource.matchAll(readonlyCandidate)) {
    const name = match[1] ?? "";
    const nameStart = (match.index ?? 0) + match[0].indexOf(name, "private".length);
    // A match that is not a field declaration, or a field written after construction, is no candidate.
    if (!constructionOnlyNames.has(nameStart)) {
      continue;
    }
    findings.push(
      makeFinding({
        ruleId: "modernisation.readonly-property-candidate",
        message: `Property \`${name}\` can be marked readonly if it is only assigned during construction.`,
        filePath: file.displayPath,
        line: byteLine(source, match.index ?? 0),
        severity: "advisory",
        pillar: "modernisation",
        confidence: "medium",
        symbol: name,
        remediation: "Mark the property readonly when mutation is not part of the type contract.",
      }),
    );
  }
}

/**
 * Scans the AST for mutable private instance fields that can proceed to the readonly check.
 * Skips classes with bracket writes on this or Object.assign calls targeting this because the scan treats their targets as uncertain.
 *
 * @param sourceFile - parsed syntax tree whose class declarations and expressions are inspected
 * @returns Name start offsets for fields without disqualifying writes, allowing direct `this.name` writes in the class's own constructor.
 */
function constructionOnlyFieldNameStarts(sourceFile: TsSourceFile): Set<number> {
  const starts = new Set<number>();
  /**
   * Visits a syntax subtree and collects readonly candidate field offsets for any class-like declarations or expressions.
   *
   * @param node - syntax node whose subtree is traversed for class-like nodes
   * @returns Nothing. Adds candidate field name offsets to `starts` for classes and class expressions in the subtree rooted at `node`.
   */
  const visit = (node: TsNode): void => {
    if (typescriptSyntax.isClassLike(node)) {
      addConstructionOnlyFields(sourceFile, node, starts);
    }
    node.forEachChild(visit);
  };
  sourceFile.forEachChild(visit);
  return starts;
}

/**
 * Collects the source start offsets of mutable private instance fields in a class that have no disqualifying writes.
 *
 * @param sourceFile - syntax tree used to resolve each candidate property name's start offset
 * @param classNode - class declaration or expression whose members are checked for writes
 * @param starts - set receiving the name start offsets of qualifying readonly candidate fields
 * @returns Nothing. Adds the `sourceFile` name offsets of `classNode`'s readonly candidates to `starts`.
 */
function addConstructionOnlyFields(sourceFile: TsSourceFile, classNode: TsClassLike, starts: Set<number>): void {
  const written = writtenMemberNames(classNode);
  // Skip readonly suggestions for this class when a bracket write on this or Object.assign(this, ...) leaves the target members uncertain.
  if (written === undefined) {
    return;
  }
  for (const member of classNode.members) {
    if (typescriptSyntax.isPropertyDeclaration(member) && typescriptSyntax.isIdentifier(member.name)
      && isMutablePrivateInstanceField(member) && !written.has(member.name.text)) {
      starts.add(member.name.getStart(sourceFile));
    }
  }
}

/**
 * Checks whether a property declaration is a `private` instance field that is neither `static` nor already `readonly`.
 *
 * @param member - property declaration whose modifiers are inspected
 * @returns True when `member` has the `private` modifier and lacks both `readonly` and `static`.
 */
function isMutablePrivateInstanceField(member: import("typescript").PropertyDeclaration): boolean {
  const kinds = new Set((member.modifiers ?? []).map((modifier) => modifier.kind));
  return kinds.has(typescriptSyntax.SyntaxKind.PrivateKeyword)
    && !kinds.has(typescriptSyntax.SyntaxKind.ReadonlyKeyword)
    && !kinds.has(typescriptSyntax.SyntaxKind.StaticKeyword);
}

/**
 * Scans `classNode` for identifiable member writes, including writes on other receivers and inside nested functions.
 * Excludes direct `this.name` writes in the class's own constructor. An empty set rules out no fields.
 *
 * @param classNode - class declaration or expression whose subtree is scanned for member writes
 * @returns Written member names, or `undefined` on bracket writes to `this` or `Object.assign` targeting `this` so the caller skips the class.
 */
function writtenMemberNames(classNode: TsClassLike): Set<string> | undefined {
  const written = new Set<string>();
  let writesDynamically = false;
  /**
   * Updates `written` for property targets in `target`, excluding direct `this.name` writes in `classNode`'s own constructor.
   * Sets `writesDynamically` instead on `this[...]` targets, recurses into destructuring, and records static string keys on other receivers.
   *
   * @param target - left-hand expression or destructuring pattern being written to
   * @param write - enclosing write AST node used to check whether the write occurs in `classNode`'s own constructor
   * @returns Nothing. Updates `written` or `writesDynamically` based on the resolved targets.
   */
  const record = (target: TsExpression, write: TsNode): void => {
    const inner = withoutWrappers(target);
    if (typescriptSyntax.isPropertyAccessExpression(inner)) {
      if (!(isThisKeyword(inner.expression) && isInOwnConstructor(write, classNode))) {
        written.add(inner.name.text);
      }
    } else if (typescriptSyntax.isElementAccessExpression(inner)) {
      const keyExpression = withoutWrappers(inner.argumentExpression);
      if (isThisKeyword(inner.expression)) {
        writesDynamically = true;
      } else if (typescriptSyntax.isStringLiteralLike(keyExpression)) {
        // A quoted key such as `other["label"] = value` writes that named property.
        written.add(keyExpression.text);
      } else if (typescriptSyntax.isIdentifier(keyExpression)) {
        // A key held in a local constant, such as `other[key] = value`, writes the property that constant names.
        const resolvedKey = resolvedConstStringLiteral(keyExpression);
        // A key that is not a known string constant could be anything, so no property is recorded as written.
        if (resolvedKey !== undefined) {
          written.add(resolvedKey);
        }
      }
    } else if (typescriptSyntax.isObjectLiteralExpression(inner) || typescriptSyntax.isArrayLiteralExpression(inner)) {
      for (const element of destructuringTargets(inner)) {
        record(element, write);
      }
    }
  };
  /**
   * Scans `node` and its descendants for writes, updating `written` and `writesDynamically` through `record`.
   * Marks `Object.assign(this, ...)` as dynamic writes because its sources may supply keys known only at runtime.
   *
   * @param node - syntax node whose subtree is inspected for assignments, updates, deletions, loop targets, and `Object.assign`
   * @returns Nothing. Records member writes into `written` or sets `writesDynamically`.
   */
  const visit = (node: TsNode): void => {
    if (typescriptSyntax.isBinaryExpression(node) && isAssignmentOperator(node.operatorToken.kind)) {
      record(node.left, node);
    } else if ((typescriptSyntax.isPrefixUnaryExpression(node) || typescriptSyntax.isPostfixUnaryExpression(node))
      && (node.operator === typescriptSyntax.SyntaxKind.PlusPlusToken || node.operator === typescriptSyntax.SyntaxKind.MinusMinusToken)) {
      record(node.operand, node);
    } else if (typescriptSyntax.isDeleteExpression(node)) {
      record(node.expression, node);
    } else if ((typescriptSyntax.isForOfStatement(node) || typescriptSyntax.isForInStatement(node))
      && !typescriptSyntax.isVariableDeclarationList(node.initializer)) {
      record(node.initializer, node);
    } else if (isObjectAssignToThis(node)) {
      writesDynamically = true;
    }
    node.forEachChild(visit);
  };
  classNode.forEachChild(visit);
  return writesDynamically ? undefined : written;
}

/**
 * Extracts explicit property-value, array, and rest targets from a destructuring pattern for the member-write scan.
 * Defaults contribute only the assigned target; array holes and shorthand object properties contribute no member target.
 *
 * @param pattern - object or array literal representing a destructuring assignment target
 * @returns Target expressions extracted from `pattern` without default value expressions.
 */
function destructuringTargets(pattern: import("typescript").ObjectLiteralExpression | import("typescript").ArrayLiteralExpression): TsExpression[] {
  /**
   * Unwraps a destructuring default assignment to return only its target expression.
   *
   * @param element - destructuring element expression that may be a `target = default` binary expression
   * @returns The assigned side of `element`: the left of `target = default`, otherwise `element` itself.
   */
  const withoutDefault = (element: TsExpression): TsExpression =>
    typescriptSyntax.isBinaryExpression(element) && element.operatorToken.kind === typescriptSyntax.SyntaxKind.EqualsToken ? element.left : element;
  if (typescriptSyntax.isArrayLiteralExpression(pattern)) {
    return pattern.elements.filter((element) => !typescriptSyntax.isOmittedExpression(element))
      .map((element) => withoutDefault(typescriptSyntax.isSpreadElement(element) ? element.expression : element));
  }
  return pattern.properties.flatMap((property) => {
    if (typescriptSyntax.isPropertyAssignment(property)) {
      return [withoutDefault(property.initializer)];
    }
    return typescriptSyntax.isSpreadAssignment(property) ? [property.expression] : [];
  });
}

/**
 * Checks whether a write node belongs directly to `classNode`'s own constructor rather than a nested scope.
 * This ancestry check also includes writes in constructor parameter initializers.
 *
 * @param write - syntax node representing the member write expression
 * @param classNode - owning class declaration or expression to match against the enclosing constructor
 * @returns True when `write` reaches a constructor owned by `classNode` before crossing another function, class, field, or static block.
 */
function isInOwnConstructor(write: TsNode, classNode: TsClassLike): boolean {
  for (let current = write.parent; current !== undefined; current = current.parent) {
    if (typescriptSyntax.isConstructorDeclaration(current)) {
      return current.parent === classNode;
    }
    if (typescriptSyntax.isFunctionLike(current) || typescriptSyntax.isClassLike(current)
      || typescriptSyntax.isPropertyDeclaration(current) || typescriptSyntax.isClassStaticBlockDeclaration(current)) {
      return false;
    }
  }
  return false;
}

/**
 * Detects a call spelled `Object.assign` with `this` as its first argument so the caller can treat member writes as uncertain.
 *
 * @param node - syntax node tested for an `Object.assign(this, ...)` call expression
 * @returns True when `node` calls `Object.assign` with a wrapped or bare `this` as its first argument.
 */
function isObjectAssignToThis(node: TsNode): boolean {
  if (!typescriptSyntax.isCallExpression(node) || !typescriptSyntax.isPropertyAccessExpression(node.expression)) {
    return false;
  }
  const callee = node.expression;
  const firstArgument = node.arguments[0];
  return typescriptSyntax.isIdentifier(callee.expression) && callee.expression.text === "Object" && callee.name.text === "assign"
    && firstArgument !== undefined && isThisKeyword(firstArgument);
}

/**
 * Checks whether an expression resolves to the `this` keyword once type and grouping wrappers are stripped.
 *
 * @param expression - syntax expression to unwrap and inspect
 * @returns True when `expression` is `this` after looking through parentheses, non-null assertions, type assertions, and satisfies expressions.
 */
function isThisKeyword(expression: TsExpression): boolean {
  return withoutWrappers(expression).kind === typescriptSyntax.SyntaxKind.ThisKeyword;
}

/**
 * Checks whether a syntax token kind represents an assignment operator.
 *
 * @param kind - TypeScript syntax token kind to test against the assignment operator range
 * @returns True when `kind` is `=` or a compound assignment such as `+=` or `??=`.
 */
function isAssignmentOperator(kind: import("typescript").SyntaxKind): boolean {
  return kind >= typescriptSyntax.SyntaxKind.FirstAssignment && kind <= typescriptSyntax.SyntaxKind.LastAssignment;
}

/**
 * Resolves a lexically visible `const` string-literal binding for an identifier key (such as `const key = "label" as const; other[key] = ...`)
 * so computed bracket writes on sibling instances mark that property written without treating arbitrary dynamic map writes as uncertain.
 *
 * @param identifier - identifier node used as a bracket access key
 * @returns The bound string literal text when the nearest lexical declaration is a `const` initialized to a string literal; otherwise undefined.
 */
function resolvedConstStringLiteral(identifier: import("typescript").Identifier): string | undefined {
  const targetName = identifier.text;
  // Walk outward from the key to the nearest declaration of its name.
  for (let current = identifier.parent; current !== undefined; current = current.parent) {
    // A parameter with the same name hides any outer constant, so the key's value is unknown.
    if (typescriptSyntax.isFunctionLike(current) && hasNamedParameter(current, targetName)) {
      return undefined;
    }
    // A loop or catch variable with the same name, as in `for (const key of keys)`, hides an outer constant the same way.
    if (declaresHeaderBinding(current, targetName)) {
      return undefined;
    }
    const statements = scopedStatements(current);
    // Only blocks, files and switch cases hold declarations; other ancestors are passed through.
    if (statements === undefined) {
      continue;
    }
    const lookup = constStringInStatements(statements, targetName);
    // The nearest declaration decides: a string constant gives the key, anything else gives no key.
    if (lookup.found) {
      return lookup.value;
    }
  }
  return undefined;
}

/**
 * Checks whether a function-like node declares a parameter with `targetName`, shadowing any outer `const` string binding.
 *
 * @param callable - enclosing function, method, constructor, or accessor node
 * @param targetName - identifier name to match against parameter bindings
 * @returns True when any parameter binds `targetName`, including inside a destructured parameter such as `{ key }`; otherwise false.
 */
function hasNamedParameter(callable: import("typescript").SignatureDeclarationBase, targetName: string): boolean {
  return callable.parameters.some((parameter) => bindingNameIncludes(parameter.name, targetName));
}

/**
 * Checks whether a `for`, `for...of`, `for...in` or `catch` header declares `targetName`, shadowing any outer `const` key.
 *
 * @param node - ancestor node of the bracket key being resolved
 * @param targetName - identifier name to match against the header's bindings
 * @returns True when the node is a loop or catch clause whose header binds `targetName`; false for every other node.
 */
function declaresHeaderBinding(node: TsNode, targetName: string): boolean {
  // A catch clause binds its error variable, which may be destructured as in `catch ({ key })`.
  if (typescriptSyntax.isCatchClause(node)) {
    return node.variableDeclaration !== undefined && bindingNameIncludes(node.variableDeclaration.name, targetName);
  }
  const isLoop = typescriptSyntax.isForStatement(node) || typescriptSyntax.isForOfStatement(node) || typescriptSyntax.isForInStatement(node);
  const initializer = isLoop ? node.initializer : undefined;
  // Only a loop header that declares variables, as in `for (const key of keys)`, can hide the outer name.
  if (initializer === undefined || !typescriptSyntax.isVariableDeclarationList(initializer)) {
    return false;
  }
  return initializer.declarations.some((declaration) => bindingNameIncludes(declaration.name, targetName));
}

/**
 * Checks whether a binding name, or any name inside a destructuring pattern, is `targetName`.
 *
 * @param name - identifier or object/array binding pattern from a parameter, variable or catch clause
 * @param targetName - identifier name being looked for
 * @returns True when the binding introduces `targetName` anywhere in the pattern; otherwise false.
 */
function bindingNameIncludes(name: import("typescript").BindingName, targetName: string): boolean {
  // A plain name, as in `(key) => ...`, matches by its text.
  if (typescriptSyntax.isIdentifier(name)) {
    return name.text === targetName;
  }
  // Destructured names, as in `({ key }) => ...` or `([key]) => ...`, are checked element by element; array holes bind nothing.
  return name.elements.some((element) => typescriptSyntax.isBindingElement(element) && bindingNameIncludes(element.name, targetName));
}

/**
 * Extracts direct statement lists from block, source-file, or switch-clause lexical containers.
 *
 * @param node - candidate ancestor AST node
 * @returns The node's direct `statements` list when it introduces a statement list, or undefined otherwise.
 */
function scopedStatements(node: TsNode): import("typescript").NodeArray<import("typescript").Statement> | undefined {
  // These nodes own the statement lists where a constant key can be declared.
  if (typescriptSyntax.isBlock(node) || typescriptSyntax.isSourceFile(node)
    || typescriptSyntax.isCaseClause(node) || typescriptSyntax.isDefaultClause(node)) {
    return node.statements;
  }
  return undefined;
}

/**
 * Searches direct variable statements in one lexical block for `targetName` so computed bracket keys resolve to the nearest declaration.
 * Destructured declarations such as `const { key } = opts` still shadow outer constants and stop the outward search with no known value.
 *
 * @param statements - statements belonging to one lexical scope; an empty list reports `{ found: false }`
 * @param targetName - variable identifier being resolved
 * @returns `{ found: true, value }` for a `const` string literal, `{ found: true }` for any other shadowing declaration, or `{ found: false }`.
 */
function constStringInStatements(
  statements: import("typescript").NodeArray<import("typescript").Statement>,
  targetName: string,
): { found: boolean; value?: string } {
  // Look through this scope's statements for a declaration of the key's name.
  for (const statement of statements) {
    // Only variable statements can declare the key's name.
    if (!typescriptSyntax.isVariableStatement(statement)) {
      continue;
    }
    const isConst = (statement.declarationList.flags & typescriptSyntax.NodeFlags.Const) !== 0;
    // One statement can declare several names, as in `const first = "a", second = "b"`.
    for (const declaration of statement.declarationList.declarations) {
      // A destructured binding such as `const { key } = opts` shadows an outer constant with an unknown runtime value.
      if (!typescriptSyntax.isIdentifier(declaration.name)) {
        if (bindingNameIncludes(declaration.name, targetName)) {
          return { found: true };
        }
        continue;
      }
      // Skip declarations that bind a different variable name.
      if (declaration.name.text !== targetName) {
        continue;
      }
      const unwrapped = declaration.initializer === undefined ? undefined : withoutWrappers(declaration.initializer);
      // Only a `const` set to a string literal keeps the same value until the write.
      if (isConst && unwrapped !== undefined && typescriptSyntax.isStringLiteralLike(unwrapped)) {
        return { found: true, value: unwrapped.text };
      }
      return { found: true };
    }
  }
  return { found: false };
}

/**
 * Unwraps transparent grouping and type-level expressions around a write target or receiver.
 *
 * @param expression - expression potentially wrapped in parentheses, non-null assertions, type assertions, or satisfies expressions
 * @returns The underlying write target or receiver after stripping all wrapper expressions.
 */
function withoutWrappers(expression: TsExpression): TsExpression {
  let current = expression;
  while (typescriptSyntax.isParenthesizedExpression(current) || typescriptSyntax.isNonNullExpression(current)
    || typescriptSyntax.isAsExpression(current) || typescriptSyntax.isTypeAssertionExpression(current)
    || typescriptSyntax.isSatisfiesExpression(current)) {
    current = current.expression;
  }
  return current;
}
