// Shared syntax reading for the timing-comparison, JWT verify-bypass and plaintext-transport rules.
//
// The three rules read one function body, or the module's top level, at a time. A name resolves to the one value the
// code gives it: a `const`, or a `let` or `var` that nothing in the file assigns again, declared in the function that
// reads it or in an enclosing one. Import and `require` bindings resolve to the module they load, so `jwt.decode` after
// `import jwt from "jsonwebtoken"` reads as `jsonwebtoken.decode`.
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

// The names one scope declares, and how often each is declared.
interface ScopeTable {
  bindings: Map<string, { count: number; value: TsExpression | undefined }>;
  parameters: Set<string>;
}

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
 * Find the scope a node belongs to.
 *
 * @param node - any node below the source file
 * @returns The nearest enclosing function-like node or the source file; undefined for the source file itself.
 */
export function enclosingScope(node: TsNode): TsNode | undefined {
  let current = node.parent as TsNode | undefined;
  while (current && !isScopeNode(current)) {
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
 * Import aliases and reassigned names are indexed up front. Parameter and declaration tables are cached when a scope is first queried.
 * A local binding can hide an import or outer value even when its own value is unknown.
 */
export class ScopeReader {
  private readonly tables = new Map<TsNode, ScopeTable>();
  private readonly aliases: Map<string, string>;
  private readonly reassigned: Set<string>;

  /**
   * Prepare to read one file.
   *
   * @param sourceFile - parsed file whose imports and scopes are read
   */
  public constructor(private readonly sourceFile: TsSourceFile) {
    this.aliases = importAliases(sourceFile);
    this.reassigned = reassignedNames(sourceFile);
  }

  /**
   * Checks whether the file writes to a name after its declaration.
   *
   * @param name - Name whose stability a rule needs to establish.
   * @returns True if the file assigns to the name or changes it with an increment or decrement.
   */
  public isReassigned(name: string): boolean {
    return this.reassigned.has(name);
  }

  /**
   * Give the one value a name holds where `reader` reads it.
   *
   * @param name - the identifier's text
   * @param reader - the node that reads the name, which selects the scopes searched
   * @returns The value of a `const`, or of a `let` or `var` that nothing in the file assigns; undefined for a parameter,
   * an import, a name declared twice in one scope, or a name no enclosing scope declares.
   */
  public valueOf(name: string, reader: TsNode): TsExpression | undefined {
    for (let scope = enclosingScope(reader); scope; scope = enclosingScope(scope)) {
      const table = this.table(scope);
      if (table.parameters.has(name)) {
        // A parameter hides any value of the same name outside this function.
        return undefined;
      }
      const binding = table.bindings.get(name);
      if (binding) {
        const initializer = binding.value;
        return initializer && (isConstInitializer(initializer) || !this.reassigned.has(name)) ? initializer : undefined;
      }
    }
    return undefined;
  }

  /**
   * Spell the module path a callee or receiver names, such as `jsonwebtoken.decode` for `jwt.decode`.
   * A name a function declares or takes as a parameter shadows an import of the same name and keeps its own spelling.
   *
   * @param expr - a callee, receiver or constructor expression
   * @returns The dotted path, or undefined when the expression is not a chain of names.
   */
  public qualifiedName(expr: TsNode): string | undefined {
    const node = unwrap(expr);
    if (typescriptSyntax.isIdentifier(node)) {
      return this.isFunctionLocal(node.text, node) ? node.text : (this.aliases.get(node.text) ?? node.text);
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
   * Say whether a function between `reader` and the module declares the name or takes it as a parameter.
   *
   * @param name - the identifier's text
   * @param reader - the node that reads the name
   * @returns True when a function-level declaration hides any module-level binding of the name.
   */
  private isFunctionLocal(name: string, reader: TsNode): boolean {
    for (let scope = enclosingScope(reader); scope && scope !== this.sourceFile; scope = enclosingScope(scope)) {
      const table = this.table(scope);
      if (table.parameters.has(name) || table.bindings.has(name)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Build, once per scope, the names the scope declares and the parameters it takes.
   *
   * @param scope - a node `isScopeNode` accepts
   * @returns The scope's table.
   */
  private table(scope: TsNode): ScopeTable {
    const cached = this.tables.get(scope);
    if (cached) {
      return cached;
    }
    const table: ScopeTable = { bindings: new Map(), parameters: new Set() };
    if (!typescriptSyntax.isSourceFile(scope)) {
      for (const parameter of (scope as import("typescript").SignatureDeclarationBase).parameters) {
        boundNames(parameter.name, table.parameters);
      }
    }
    walkScope(scope, (node) => recordBinding(node, table));
    this.tables.set(scope, table);
    return table;
  }
}

/**
 * Note each name one owned node declares, and the value it gives when there is one.
 *
 * @param node - a node the scope owns
 * @param table - the scope's table, which receives the bindings
 * @returns Nothing.
 */
function recordBinding(node: TsNode, table: ScopeTable): void {
  for (const [name, assigned] of givenValues(node)) {
    const binding = table.bindings.get(name) ?? { count: 0, value: undefined };
    binding.count += 1;
    // A second declaration makes the value depend on which one ran, so the name holds no one value.
    binding.value = binding.count === 1 ? assigned : undefined;
    table.bindings.set(name, binding);
  }
}

/**
 * List the names one node declares. Assignments are collected file-wide by `reassignedNames`.
 *
 * @param node - a node a scope owns
 * @returns Name and value pairs: a plain `let`, `var` or `const` gives its initializer, and a destructuring declaration,
 * nested function, class or import gives undefined, which the rules never follow.
 */
function givenValues(node: TsNode): Array<[string, TsExpression | undefined]> {
  if (typescriptSyntax.isVariableDeclaration(node)) {
    if (typescriptSyntax.isIdentifier(node.name)) {
      return [[node.name.text, node.initializer]];
    }
    const names = new Set<string>();
    boundNames(node.name, names);
    return [...names].map((name) => [name, undefined]);
  }
  const declared = declaredName(node);
  return declared === undefined ? [] : [[declared, undefined]];
}

/**
 * Name the identifier an assignment, compound assignment, increment or decrement changes.
 *
 * @param node - any node of the file
 * @returns The changed identifier's text, or undefined for any other node.
 */
function reassignedName(node: TsNode): string | undefined {
  if (typescriptSyntax.isBinaryExpression(node) && isAssignment(node.operatorToken.kind)) {
    const target = unwrap(node.left);
    return typescriptSyntax.isIdentifier(target) ? target.text : undefined;
  }
  // Only `++` and `--` change their operand; a guard such as `!url` or a negation such as `-delta` only reads it.
  if ((typescriptSyntax.isPrefixUnaryExpression(node) || typescriptSyntax.isPostfixUnaryExpression(node)) && typescriptSyntax.isIdentifier(node.operand)
    && (node.operator === typescriptSyntax.SyntaxKind.PlusPlusToken || node.operator === typescriptSyntax.SyntaxKind.MinusMinusToken)) {
    return node.operand.text;
  }
  return undefined;
}

/**
 * Name the identifier a nested function, class or import declares.
 *
 * @param node - a node a scope owns
 * @returns The declared name, or undefined for any other node.
 */
function declaredName(node: TsNode): string | undefined {
  const declares =
    typescriptSyntax.isFunctionDeclaration(node) ||
    typescriptSyntax.isClassDeclaration(node) ||
    typescriptSyntax.isImportClause(node) ||
    typescriptSyntax.isNamespaceImport(node) ||
    typescriptSyntax.isImportSpecifier(node) ||
    typescriptSyntax.isImportEqualsDeclaration(node);
  return declares ? node.name?.text : undefined;
}

/**
 * Collect every name an assignment, compound assignment, increment or decrement changes anywhere in a file.
 * A function can assign a name an enclosing scope declares, so the names are matched by text, whichever binding they
 * change. `valueOf` still follows a `const` whose name is here, because nothing can assign a `const`.
 *
 * @param sourceFile - parsed file
 * @returns The changed names, whichever scope changes them.
 */
function reassignedNames(sourceFile: TsSourceFile): Set<string> {
  const names = new Set<string>();
  /**
   * Note the name a node changes, then read its children.
   *
   * @param node - any node of the file
   * @returns Nothing.
   */
  const visit = (node: TsNode): void => {
    const changed = reassignedName(node);
    if (changed !== undefined) {
      names.add(changed);
    }
    typescriptSyntax.forEachChild(node, visit);
  };
  typescriptSyntax.forEachChild(sourceFile, visit);
  return names;
}

/**
 * Say whether an initializer belongs to a `const` declaration, which no assignment can replace.
 *
 * @param initializer - an initializer `givenValues` recorded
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
function boundNames(name: import("typescript").BindingName, names: Set<string>): void {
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
