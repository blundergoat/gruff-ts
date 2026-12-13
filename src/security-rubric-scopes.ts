// Shared syntax reading for the timing-comparison, JWT verify-bypass and plaintext-transport rules.
//
// Rules visit each function or module once. Lookup also follows the blocks inside each visit, so a nested
// declaration can hide an outer one without changing which calls or returns belong to the function.
import { createRequire } from "node:module";

// Syntax-only TypeScript/JavaScript parser (ADR-012): the rules walk the shared parse and never type-check.
const require = createRequire(import.meta.url);
const typescriptSyntax = require("typescript") as typeof import("typescript");

/** A parsed file, as the shared syntax-only parse returns it. */
export type TsSourceFile = import("typescript").SourceFile;
/** Any node of a parsed file. */
export type TsNode = import("typescript").Node;
/** Any expression node of a parsed file. */
export type TsExpression = import("typescript").Expression;
/** A call expression node of a parsed file. */
export type TsCallExpression = import("typescript").CallExpression;

// Splits an identifier into words at underscores, case changes and digit runs, as every port does.
const NAME_WORD = /[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+/g;

// How many names a rule follows from a use back to the value that names it.
export const MAX_NAME_HOPS = 3;

// An ambiguous declaration still occupies its name and stops lookup from falling through to an outer binding.
type ScopeTable = Map<string, TsNode | undefined>;

/**
 * Give the TypeScript syntax API the rules share, loaded once through the module's CommonJS entry.
 *
 * @returns The `typescript` module, used only for syntax walking.
 */
export function syntax(): typeof import("typescript") {
  return typescriptSyntax;
}

/**
 * Say whether a node starts its own scope: the module, a function, method, constructor, accessor or arrow function.
 *
 * @param node - any syntax node
 * @returns True for the source file and every function-like node.
 */
export function isScopeNode(node: TsNode): boolean {
  return (
    typescriptSyntax.isSourceFile(node) ||
    typescriptSyntax.isFunctionDeclaration(node) ||
    typescriptSyntax.isFunctionExpression(node) ||
    typescriptSyntax.isArrowFunction(node) ||
    typescriptSyntax.isMethodDeclaration(node) ||
    typescriptSyntax.isConstructorDeclaration(node) ||
    typescriptSyntax.isGetAccessorDeclaration(node) ||
    typescriptSyntax.isSetAccessorDeclaration(node)
  );
}

/**
 * List the module and every function-like node in a file, each a scope the rules read once.
 *
 * @param sourceFile - parsed file
 * @returns The source file first, then each nested scope in source order.
 */
export function scopeRoots(sourceFile: TsSourceFile): TsNode[] {
  const roots: TsNode[] = [sourceFile];
  /**
   * Add a node to the roots when it starts a scope, then read its children.
   *
   * @param node - a node below the source file
   * @returns Nothing.
   */
  const visit = (node: TsNode): void => {
    if (isScopeNode(node)) {
      roots.push(node);
    }
    typescriptSyntax.forEachChild(node, visit);
  };
  typescriptSyntax.forEachChild(sourceFile, visit);
  return roots;
}

/**
 * Visit every node a scope owns, depth-first, without entering nested scopes.
 * A nested scope node itself is visited, so a caller can see the name a nested function declares.
 *
 * @param scope - a node `isScopeNode` accepts
 * @param visit - called for each owned node before its children
 * @returns Nothing.
 */
export function walkScope(scope: TsNode, visit: (node: TsNode) => void): void {
  /**
   * Visit one owned node, then its children unless it starts a nested scope.
   *
   * @param node - a node the scope owns
   * @returns Nothing.
   */
  const step = (node: TsNode): void => {
    visit(node);
    if (!isScopeNode(node)) {
      typescriptSyntax.forEachChild(node, step);
    }
  };
  typescriptSyntax.forEachChild(scope, step);
}

/**
 * Find the owner of a `var` declaration. A static block or namespace keeps its own variables even inside a function.
 *
 * @param node - any node below the source file
 * @returns The nearest function, static block, module block or source file, or undefined at the root.
 */
export function enclosingScope(node: TsNode): TsNode | undefined {
  let current = node.parent as TsNode | undefined;
  while (current && !isScopeNode(current) && !typescriptSyntax.isClassStaticBlockDeclaration(current) && !typescriptSyntax.isModuleBlock(current)) {
    current = current.parent;
  }
  return current;
}

/**
 * Look through parentheses, type assertions, `satisfies` and non-null marks, which leave a value unchanged.
 *
 * @param expr - any expression
 * @returns The innermost expression those wrappers hold.
 */
export function unwrap(expr: TsNode): TsNode {
  let current = expr;
  while (
    typescriptSyntax.isParenthesizedExpression(current) ||
    typescriptSyntax.isAsExpression(current) ||
    typescriptSyntax.isNonNullExpression(current) ||
    typescriptSyntax.isTypeAssertionExpression(current) ||
    typescriptSyntax.isSatisfiesExpression(current)
  ) {
    current = current.expression;
  }
  return current;
}

/**
 * Give the one-based location of a node's first token.
 *
 * @param sourceFile - parsed file that owns the node
 * @param node - any node in that file
 * @returns The line and column of the node's first token. The column distinguishes findings on the same line.
 */
export function findingLocation(sourceFile: TsSourceFile, node: TsNode): { line: number; column: number } {
  const { line, character } = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
  return { line: line + 1, column: character + 1 };
}

/**
 * Split an identifier into lower-case words, such as `expectedSignature` into `expected` and `signature`.
 *
 * @param name - an identifier
 * @returns The words in order; an empty name gives none.
 */
export function nameWords(name: string): string[] {
  return (name.match(NAME_WORD) ?? []).map((word) => word.toLowerCase());
}

/**
 * Map each module-level import and `require` binding to the module path it names.
 * `import jwt from "jsonwebtoken"` maps `jwt` to `jsonwebtoken`, `import { get } from "node:http"` maps `get` to
 * `http.get`, and `const { request } = require("undici")` maps `request` to `undici.request`.
 *
 * @param sourceFile - parsed file
 * @returns Local name to qualified module path, with any `node:` prefix removed.
 */
export function importAliases(sourceFile: TsSourceFile): Map<string, string> {
  const aliases = new Map<string, string>();
  for (const statement of sourceFile.statements) {
    if (typescriptSyntax.isImportDeclaration(statement) && typescriptSyntax.isStringLiteral(statement.moduleSpecifier)) {
      recordImportClause(statement.importClause, moduleName(statement.moduleSpecifier.text), aliases);
    } else if (typescriptSyntax.isImportEqualsDeclaration(statement) && typescriptSyntax.isExternalModuleReference(statement.moduleReference)) {
      const reference = statement.moduleReference.expression;
      if (typescriptSyntax.isStringLiteral(reference)) {
        aliases.set(statement.name.text, moduleName(reference.text));
      }
    } else if (typescriptSyntax.isVariableStatement(statement)) {
      for (const declaration of statement.declarationList.declarations) {
        recordRequire(declaration, aliases);
      }
    }
  }
  return aliases;
}

/**
 * Drop the `node:` prefix so `node:crypto` and `crypto` read the same.
 *
 * @param specifier - an import or `require` module specifier
 * @returns The specifier without a leading `node:`.
 */
function moduleName(specifier: string): string {
  return specifier.startsWith("node:") ? specifier.slice("node:".length) : specifier;
}

/**
 * Record the names one import clause binds.
 *
 * @param clause - the import's clause, absent for a side-effect import
 * @param module - the normalised module specifier
 * @param aliases - map that receives each binding
 * @returns Nothing.
 */
function recordImportClause(clause: import("typescript").ImportClause | undefined, module: string, aliases: Map<string, string>): void {
  if (!clause) {
    return;
  }
  if (clause.name) {
    aliases.set(clause.name.text, module);
  }
  const bindings = clause.namedBindings;
  if (bindings && typescriptSyntax.isNamespaceImport(bindings)) {
    aliases.set(bindings.name.text, module);
  } else if (bindings) {
    for (const element of bindings.elements) {
      const imported = (element.propertyName ?? element.name).text;
      aliases.set(element.name.text, imported === "default" ? module : `${module}.${imported}`);
    }
  }
}

/**
 * Record the names a `require` declaration binds: the module, one of its exports, or each destructured export.
 *
 * @param declaration - one module-level variable declaration
 * @param aliases - map that receives each binding
 * @returns Nothing.
 */
function recordRequire(declaration: import("typescript").VariableDeclaration, aliases: Map<string, string>): void {
  const loaded = declaration.initializer ? requiredPath(unwrap(declaration.initializer)) : undefined;
  if (loaded === undefined) {
    return;
  }
  if (typescriptSyntax.isIdentifier(declaration.name)) {
    aliases.set(declaration.name.text, loaded);
  } else if (typescriptSyntax.isObjectBindingPattern(declaration.name)) {
    for (const element of declaration.name.elements) {
      const property = element.propertyName ?? element.name;
      if (typescriptSyntax.isIdentifier(element.name) && typescriptSyntax.isIdentifier(property)) {
        aliases.set(element.name.text, `${loaded}.${property.text}`);
      }
    }
  }
}

/**
 * Name the module path a `require("m")` or `require("m").member` expression loads.
 *
 * @param expr - an initializer with wrappers removed
 * @returns `m` or `m.member` (`.default` dropped), or undefined for any other expression.
 */
function requiredPath(expr: TsNode): string | undefined {
  if (typescriptSyntax.isPropertyAccessExpression(expr)) {
    const loaded = requiredPath(unwrap(expr.expression));
    if (loaded === undefined) {
      return undefined;
    }
    return expr.name.text === "default" ? loaded : `${loaded}.${expr.name.text}`;
  }
  if (
    typescriptSyntax.isCallExpression(expr) &&
    typescriptSyntax.isIdentifier(expr.expression) &&
    expr.expression.text === "require" &&
    expr.arguments.length === 1
  ) {
    const argument = expr.arguments[0];
    return argument && typescriptSyntax.isStringLiteral(argument) ? moduleName(argument.text) : undefined;
  }
  return undefined;
}

/**
 * Resolves the names used by the security rules from one shared syntax tree.
 * Index declarations before resolving writes so a closure can reassign a variable declared later in the file.
 * Local bindings hide outer values even when the rule cannot determine their initializers.
 */
export class ScopeReader {
  private readonly tables = new Map<TsNode, ScopeTable>();
  private readonly aliases: Map<string, string>;
  private readonly reassigned = new Set<string>();
  private readonly writtenDeclarations = new Set<TsNode>();

  /**
   * Index each binding and direct write in the shared parse.
   *
   * @param sourceFile - module whose declarations, imports and writes share node identity
   */
  public constructor(private readonly sourceFile: TsSourceFile) {
    this.aliases = importAliases(sourceFile);
    const writes: import("typescript").Identifier[] = [];
    /**
     * Defer writes until all declarations are known.
     *
     * @param node - syntax node in this file
     * @returns Nothing. Updates the binding tables and collects write targets.
     */
    const visit = (node: TsNode): void => {
      this.recordBinding(node);
      const target = reassignedIdentifier(node);
      if (target) writes.push(target);
      typescriptSyntax.forEachChild(node, visit);
    };
    typescriptSyntax.forEachChild(sourceFile, visit);
    for (const target of writes) {
      this.reassigned.add(target.text);
      const declaration = this.declarationOf(target.text, target);
      if (declaration) this.writtenDeclarations.add(declaration);
    }
  }

  /**
   * Check for writes to the binding visible at a use. Unresolved names keep the conservative file-wide check.
   *
   * @param name - local spelling of the binding
   * @param reader - use that selects a declaration, omitted for a file-wide check
   * @returns True if the binding can change through a direct assignment, increment or decrement.
   */
  public isReassigned(name: string, reader?: TsNode): boolean {
    if (!this.reassigned.has(name)) return false;
    const declaration = reader && this.declarationOf(name, reader);
    return !declaration || this.writtenDeclarations.has(declaration);
  }

  /**
   * Find the nearest declaration visible at a use, including parameters and bindings without initializers.
   *
   * @param name - local spelling at the use
   * @param reader - node whose ancestors determine which bindings are visible
   * @returns The declaration node, or undefined for an absent or ambiguous binding.
   */
  public declarationOf(name: string, reader: TsNode): TsNode | undefined {
    for (let owner = reader.parent; owner; owner = owner.parent) {
      const table = this.tables.get(owner);
      if (table?.has(name)) return table.get(name);
    }
    return undefined;
  }

  /**
   * Read a simple variable's initializer when the binding keeps that value.
   *
   * @param name - local spelling at the use
   * @param reader - node that reads the variable
   * @returns The initializer, or undefined for an unknown, destructured or reassigned value.
   */
  public valueOf(name: string, reader: TsNode): TsExpression | undefined {
    const declaration = this.declarationOf(name, reader);
    if (!declaration || !typescriptSyntax.isVariableDeclaration(declaration) || !typescriptSyntax.isIdentifier(declaration.name)) {
      return undefined;
    }
    const initializer = declaration.initializer;
    return initializer && (isConstInitializer(initializer) || !this.writtenDeclarations.has(declaration)) ? initializer : undefined;
  }

  /**
   * Spell the module path a callee or receiver names, such as `jsonwebtoken.decode` for `jwt.decode`.
   * A shadowed import has no module path. Its local spelling can itself be a recognised module name.
   *
   * @param expr - a callee, receiver or constructor expression
   * @returns The dotted path, or undefined for a shadowed import or an expression that is not a chain of names.
   */
  public qualifiedName(expr: TsNode): string | undefined {
    const node = unwrap(expr);
    if (typescriptSyntax.isIdentifier(node)) {
      const alias = this.aliases.get(node.text);
      if (!alias) return node.text;
      const declaration = this.declarationOf(node.text, node);
      return declaration && declaration === this.tables.get(this.sourceFile)?.get(node.text) ? alias : undefined;
    }
    if (typescriptSyntax.isPropertyAccessExpression(node)) {
      const head = this.qualifiedName(node.expression);
      return head === undefined ? undefined : `${head}.${node.name.text}`;
    }
    if (typescriptSyntax.isElementAccessExpression(node) && typescriptSyntax.isStringLiteralLike(node.argumentExpression)) {
      const head = this.qualifiedName(node.expression);
      return head === undefined ? undefined : `${head}.${node.argumentExpression.text}`;
    }
    return undefined;
  }

  /**
   * Record each name in its lexical owner, keeping duplicate declarations ambiguous.
   *
   * @param node - candidate declaration in the file
   * @returns Nothing. Nodes without bindings leave the tables unchanged.
   */
  private recordBinding(node: TsNode): void {
    const names = declaredNames(node);
    if (!names) return;
    const owner = bindingOwner(node);
    if (!owner) return;
    const table = this.tables.get(owner) ?? new Map<string, TsNode | undefined>();
    this.tables.set(owner, table);
    for (const name of names) {
      const previous = table.get(name);
      // Overload signatures describe the implementation that follows them.
      const overload = previous && typescriptSyntax.isFunctionDeclaration(previous) && !previous.body && typescriptSyntax.isFunctionDeclaration(node);
      table.set(name, table.has(name) && !overload ? undefined : node);
    }
  }
}

/**
 * Locate the scope where a declaration is visible. A loop owns its header and a switch shares one case block.
 *
 * @param node - declaration with at least one bound name
 * @returns The owner for lexical lookup, or undefined outside a parsed file.
 */
function bindingOwner(node: TsNode): TsNode | undefined {
  if (typescriptSyntax.isParameter(node)) return node.parent;
  if (typescriptSyntax.isFunctionExpression(node) || typescriptSyntax.isClassExpression(node)) return node;
  if (typescriptSyntax.isVariableDeclaration(node) && typescriptSyntax.isVariableDeclarationList(node.parent)
    && (node.parent.flags & typescriptSyntax.NodeFlags.BlockScoped) === 0) {
    return enclosingScope(node);
  }
  return typescriptSyntax.findAncestor(node.parent, (owner) =>
    isScopeNode(owner) || typescriptSyntax.isBlock(owner) || typescriptSyntax.isModuleBlock(owner) ||
    typescriptSyntax.isCaseBlock(owner) || typescriptSyntax.isCatchClause(owner) ||
    typescriptSyntax.isForStatement(owner) || typescriptSyntax.isForInStatement(owner) || typescriptSyntax.isForOfStatement(owner));
}

/**
 * Include names that hide an outer declaration even when the rule cannot read their values.
 *
 * @param node - possible declaration or parameter
 * @returns Local names, or undefined when the node introduces no binding.
 */
function declaredNames(node: TsNode): string[] | undefined {
  if (typescriptSyntax.isVariableDeclaration(node) || typescriptSyntax.isParameter(node)) {
    if (typescriptSyntax.isIdentifier(node.name)) return [node.name.text];
    const names = new Set<string>();
    boundNames(node.name, names);
    return [...names];
  }
  const declares =
    typescriptSyntax.isFunctionDeclaration(node) || typescriptSyntax.isFunctionExpression(node) ||
    typescriptSyntax.isClassDeclaration(node) || typescriptSyntax.isClassExpression(node) ||
    typescriptSyntax.isImportClause(node) || typescriptSyntax.isNamespaceImport(node) ||
    typescriptSyntax.isImportSpecifier(node) || typescriptSyntax.isImportEqualsDeclaration(node);
  return declares && node.name ? [node.name.text] : undefined;
}

/**
 * Name the identifier an assignment, compound assignment, increment or decrement changes.
 *
 * @param node - any node of the file
 * @returns The write target with its lexical context, or undefined for any other node.
 */
function reassignedIdentifier(node: TsNode): import("typescript").Identifier | undefined {
  if (typescriptSyntax.isBinaryExpression(node) && isAssignment(node.operatorToken.kind)) {
    const target = unwrap(node.left);
    return typescriptSyntax.isIdentifier(target) ? target : undefined;
  }
  // Only `++` and `--` change their operand; a guard such as `!url` or a negation such as `-delta` only reads it.
  if ((typescriptSyntax.isPrefixUnaryExpression(node) || typescriptSyntax.isPostfixUnaryExpression(node)) && typescriptSyntax.isIdentifier(node.operand)
    && (node.operator === typescriptSyntax.SyntaxKind.PlusPlusToken || node.operator === typescriptSyntax.SyntaxKind.MinusMinusToken)) {
    return node.operand;
  }
  return undefined;
}

/**
 * Say whether an initializer belongs to a `const` declaration, which no assignment can replace.
 *
 * @param initializer - value assigned by a variable declaration
 * @returns True when the declaration list that gives the initializer is `const`.
 */
function isConstInitializer(initializer: TsExpression): boolean {
  const list = initializer.parent.parent;
  return typescriptSyntax.isVariableDeclarationList(list) && (list.flags & typescriptSyntax.NodeFlags.Const) !== 0;
}

/**
 * Say whether an operator assigns to its left side.
 *
 * @param kind - the binary operator's token kind
 * @returns True for `=` and every compound assignment such as `+=`.
 */
function isAssignment(kind: import("typescript").SyntaxKind): boolean {
  return kind >= typescriptSyntax.SyntaxKind.FirstAssignment && kind <= typescriptSyntax.SyntaxKind.LastAssignment;
}

/**
 * Collect every identifier a binding name declares, destructuring patterns included.
 *
 * @param name - a parameter or variable binding name
 * @param names - set that receives each declared identifier
 * @returns Nothing.
 */
export function boundNames(name: import("typescript").BindingName, names: Set<string>): void {
  if (typescriptSyntax.isIdentifier(name)) {
    names.add(name.text);
    return;
  }
  for (const element of name.elements) {
    if (!typescriptSyntax.isOmittedExpression(element)) {
      boundNames(element.name, names);
    }
  }
}
