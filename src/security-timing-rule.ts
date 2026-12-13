// `security.timing-safe-comparison` reports a secret digest compared with `===`, `==`, `!==` or `!=`.
//
// Equality operators offer no constant-time guarantee. The rule follows computed MACs and password-derived keys.
// A plain hash can represent public content, so it reports only when a compared name points to a secret, such as a signature.
//
// Digest evidence comes from the current or enclosing scope, or a top-level helper in the same file.
// Comparisons with recognized constants stay quiet. The rule checks operators, so timingSafeEqual() calls stay quiet too.
import type { SourceFile } from "./discovery.ts";
import { makeFinding } from "./findings.ts";
import { findingLocation, MAX_NAME_HOPS, nameWords, ScopeReader, scopeRoots, syntax, unwrap, walkScope } from "./security-rubric-scopes.ts";
import type { TsExpression, TsNode, TsSourceFile } from "./security-rubric-scopes.ts";
import type { Finding } from "./types.ts";

const typescriptSyntax = syntax();

// A plain hash identifies content; a MAC or password-derived key is secret, so it outranks a hash when both meet.
const HASH = 1;
const MAC = 2;
type DigestKind = typeof HASH | typeof MAC;

// Name words that make a plain-hash comparison a secret comparison, as in every port. `key` and `token` are left out:
// they name cache keys and pagination tokens far more often than secrets.
const SECRET_WORDS = new Set(["auth", "credential", "csrf", "mac", "nonce", "otp", "password", "secret", "session", "sign", "signature"]);
// Calls that return a password-derived key, which is as secret as a MAC.
const KEY_DERIVATION_CALLS = new Set(["crypto.pbkdf2Sync", "crypto.scryptSync"]);
// Calls that return a hash in one step.
const ONE_SHOT_HASH_CALLS = new Set(["crypto.hash"]);
// Calls that build the object whose `digest()` gives a MAC or a hash.
const OBJECT_CALLS = new Map<string, DigestKind>([
  ["crypto.createHash", HASH],
  ["crypto.createHmac", MAC],
]);
// Methods that return the same MAC or hash object while feeding it input.
const OBJECT_METHODS = new Set(["copy", "update"]);
// Methods whose result carries the same digest in another spelling or a part of it.
const RECODING_METHODS = new Set(["slice", "substring", "toLowerCase", "toString", "toUpperCase", "trim"]);
// Functions whose result carries their first argument's digest.
const RECODING_CALLS = new Set(["Buffer.from", "String"]);
// What the finding tells the user to do instead.
const REMEDIATION =
  "Compare with `crypto.timingSafeEqual()` on two Buffers of equal length, so the time taken does not reveal how many bytes matched.";

/**
 * Report each equality comparison in a file that compares a computed MAC, or a computed hash beside a secret name.
 * Invariant: the caller supplies a clean parse and owns recovery when a rule traversal fails.
 *
 * @param file - discovered file whose display path the findings carry
 * @param sourceFile - the run's shared parse of the file
 * @param findings - accumulator that receives one finding per reported comparison
 * @returns Nothing. Appends one finding per matching comparison.
 */
export function analyseTimingSafeComparison(file: SourceFile, sourceFile: TsSourceFile, findings: Finding[]): void {
  if (!/createHmac|createHash|pbkdf2Sync|scryptSync|hash\(/.test(sourceFile.text)) {
    return;
  }
  const scopes = new ScopeReader(sourceFile);
  const reader = new DigestReader(scopes, helperDigests(sourceFile, scopes));
  for (const scope of scopeRoots(sourceFile)) {
    walkScope(scope, (node) => {
      const operator = equalityOperator(node);
      const kind = operator === undefined ? undefined : reader.reportable(node as import("typescript").BinaryExpression);
      if (operator !== undefined && kind !== undefined) {
        findings.push(timingFinding(file, findingLocation(sourceFile, node), operator, kind));
      }
    });
  }
}

/**
 * Spell the equality operator a binary expression uses.
 *
 * @param node - any node a scope owns
 * @returns `===`, `==`, `!==` or `!=`, or undefined for any other node.
 */
function equalityOperator(node: TsNode): string | undefined {
  if (!typescriptSyntax.isBinaryExpression(node)) {
    return undefined;
  }
  const kind = node.operatorToken.kind;
  const operators = typescriptSyntax.SyntaxKind;
  const isEquality =
    kind === operators.EqualsEqualsEqualsToken ||
    kind === operators.EqualsEqualsToken ||
    kind === operators.ExclamationEqualsEqualsToken ||
    kind === operators.ExclamationEqualsToken;
  return isEquality ? typescriptSyntax.tokenToString(kind) : undefined;
}

/**
 * Find the digest each top-level function returns, so a call to it counts as computing that digest.
 *
 * @param sourceFile - parsed file containing the module's helper declarations
 * @param scopes - name reader for the file
 * @returns The strongest digest by declaration, so a local name cannot inherit a module helper's result.
 */
function helperDigests(sourceFile: TsSourceFile, scopes: ScopeReader): Map<TsNode, DigestKind> {
  const reader = new DigestReader(scopes, undefined);
  const helpers = new Map<TsNode, DigestKind>();
  for (const [declaration, body] of topLevelFunctions(sourceFile)) {
    const kinds = returnedValues(body).map((returned) => reader.digest(returned, MAX_NAME_HOPS));
    const strongest = kinds.reduce<DigestKind | undefined>((best, kind) => strongerDigest(best, kind), undefined);
    if (strongest !== undefined) {
      helpers.set(declaration, strongest);
    }
  }
  return helpers;
}

/**
 * Pair each helper with its declaration because a call resolves to the variable that holds an arrow or function expression.
 * Skip overload signatures because only the implementation has returns to inspect.
 *
 * @param sourceFile - parsed file
 * @returns Declaration and function pairs in source order, excluding overload signatures.
 */
function topLevelFunctions(sourceFile: TsSourceFile): Array<[TsNode, TsNode]> {
  const functions: Array<[TsNode, TsNode]> = [];
  for (const statement of sourceFile.statements) {
    if (typescriptSyntax.isFunctionDeclaration(statement) && statement.name && statement.body) {
      functions.push([statement, statement]);
    } else if (typescriptSyntax.isVariableStatement(statement)) {
      for (const declaration of statement.declarationList.declarations) {
        const initializer = declaration.initializer ? unwrap(declaration.initializer) : undefined;
        if (typescriptSyntax.isIdentifier(declaration.name) && initializer && (typescriptSyntax.isArrowFunction(initializer) || typescriptSyntax.isFunctionExpression(initializer))) {
          functions.push([declaration, initializer]);
        }
      }
    }
  }
  return functions;
}

/**
 * List the values a function returns: each `return` it owns and an arrow function's expression body.
 *
 * @param fn - a function declaration, function expression or arrow function
 * @returns The returned expressions; nested functions' returns are not the function's and are left out.
 */
function returnedValues(fn: TsNode): TsExpression[] {
  const values: TsExpression[] = [];
  if (typescriptSyntax.isArrowFunction(fn) && !typescriptSyntax.isBlock(fn.body)) {
    values.push(fn.body);
  }
  walkScope(fn, (node) => {
    if (typescriptSyntax.isReturnStatement(node) && node.expression) {
      values.push(node.expression);
    }
  });
  return values;
}

/**
 * Pick the stronger of two digest kinds.
 *
 * @param first - a digest kind, or undefined for none
 * @param second - a digest kind, or undefined for none
 * @returns The larger kind, or undefined when neither is a digest.
 */
function strongerDigest(first: DigestKind | undefined, second: DigestKind | undefined): DigestKind | undefined {
  if (first === undefined) {
    return second;
  }
  return second === undefined ? first : (Math.max(first, second) as DigestKind);
}

/**
 * Traces comparison operands to computed digests and recognizes constant operands.
 * A plain hash needs a secret-related name on one side of the comparison before the rule can report it.
 */
class DigestReader {
  /**
   * Prepare to read digests.
   *
   * @param scopes - name reader for the file
   * @param helpers - digest each same-file helper function returns, or undefined while those helpers are being read
   */
  public constructor(
    private readonly scopes: ScopeReader,
    private readonly helpers: ReadonlyMap<TsNode, DigestKind> | undefined,
  ) {}

  /**
   * Say whether an equality comparison reveals a secret digest through its timing.
   *
   * @param comparison - an `===`, `==`, `!==` or `!=` expression
   * @returns The digest kind to report, or undefined when no side carries a digest, a side is constant, or a plain hash
   * sits beside no secret name.
   */
  public reportable(comparison: import("typescript").BinaryExpression): DigestKind | undefined {
    const kind = strongerDigest(this.digest(comparison.left, MAX_NAME_HOPS), this.digest(comparison.right, MAX_NAME_HOPS));
    if (kind === undefined || this.isConstant(comparison.left, MAX_NAME_HOPS) || this.isConstant(comparison.right, MAX_NAME_HOPS)) {
      return undefined;
    }
    return kind === MAC || namesSecret(comparison.left) || namesSecret(comparison.right) ? kind : undefined;
  }

  /**
   * Say which digest an expression carries.
   *
   * @param expr - one side of a comparison or a value it came from
   * @param hops - how many more names may be followed
   * @returns The digest kind, or undefined when the expression carries no digest computed in the file.
   */
  public digest(expr: TsNode, hops: number): DigestKind | undefined {
    const node = unwrap(expr);
    if (typescriptSyntax.isAwaitExpression(node)) {
      return this.digest(node.expression, hops);
    }
    if (typescriptSyntax.isCallExpression(node)) {
      return this.callDigest(node, hops);
    }
    if (typescriptSyntax.isTemplateExpression(node)) {
      return node.templateSpans.reduce<DigestKind | undefined>((best, span) => strongerDigest(best, this.digest(span.expression, hops)), undefined);
    }
    if (typescriptSyntax.isBinaryExpression(node) && node.operatorToken.kind === typescriptSyntax.SyntaxKind.PlusToken) {
      return strongerDigest(this.digest(node.left, hops), this.digest(node.right, hops));
    }
    if (typescriptSyntax.isIdentifier(node) && hops > 0) {
      const assigned = this.scopes.valueOf(node.text, node);
      return assigned ? this.digest(assigned, hops - 1) : undefined;
    }
    return undefined;
  }

  /**
   * Say which digest a call's result carries.
   *
   * @param call - the call expression
   * @param hops - how many more names may be followed
   * @returns The kind of a `digest()` on a MAC or hash object, of a key-derivation or one-shot hash call, of a same-file
   * helper, or of the digest a recoding method or function keeps; undefined for any other call.
   */
  private callDigest(call: import("typescript").CallExpression, hops: number): DigestKind | undefined {
    const callee = unwrap(call.expression);
    if (typescriptSyntax.isPropertyAccessExpression(callee)) {
      const method = callee.name.text;
      if (method === "digest") {
        return this.objectKind(callee.expression, hops);
      }
      if (RECODING_METHODS.has(method)) {
        return this.digest(callee.expression, hops);
      }
    }
    const name = this.scopes.qualifiedName(callee) ?? "";
    if (KEY_DERIVATION_CALLS.has(name)) {
      return MAC;
    }
    if (ONE_SHOT_HASH_CALLS.has(name)) {
      return HASH;
    }
    const firstArgument = call.arguments[0];
    if (RECODING_CALLS.has(name) && firstArgument) {
      return this.digest(firstArgument, hops);
    }
    if (!this.helpers || !typescriptSyntax.isIdentifier(callee) || this.scopes.isReassigned(callee.text, callee)) return undefined;
    const declaration = this.scopes.declarationOf(callee.text, callee);
    return declaration && this.helpers.get(declaration);
  }

  /**
   * Say whether an expression is a MAC or hash object, such as `crypto.createHmac("sha256", key).update(body)`.
   *
   * @param expr - the receiver of a `digest()` call or a value it came from
   * @param hops - how many more names may be followed
   * @returns The object's digest kind, or undefined when the expression is not a recognised MAC or hash object.
   */
  private objectKind(expr: TsNode, hops: number): DigestKind | undefined {
    const node = unwrap(expr);
    if (typescriptSyntax.isCallExpression(node)) {
      const callee = unwrap(node.expression);
      if (typescriptSyntax.isPropertyAccessExpression(callee) && OBJECT_METHODS.has(callee.name.text)) {
        return this.objectKind(callee.expression, hops);
      }
      return OBJECT_CALLS.get(this.scopes.qualifiedName(callee) ?? "");
    }
    if (typescriptSyntax.isIdentifier(node) && hops > 0) {
      const assigned = this.scopes.valueOf(node.text, node);
      return assigned ? this.objectKind(assigned, hops - 1) : undefined;
    }
    return undefined;
  }

  /**
   * Recognize literal values and conventional constant names so the rule can exclude fixed comparisons.
   * An available runtime property read, such as process.env.ADMIN_HASH, takes precedence over the uppercase naming convention.
   *
   * @param expr - one side of a comparison or a value it came from
   * @param hops - how many more names may be followed
   * @returns True for literals, booleans, null, undefined, constant arrays, names traced to constants, and unresolved uppercase names.
   */
  private isConstant(expr: TsNode, hops: number): boolean {
    const node = unwrap(expr);
    if (typescriptSyntax.isLiteralExpression(node) || isKeywordConstant(node)) {
      return true;
    }
    if (typescriptSyntax.isArrayLiteralExpression(node)) {
      return node.elements.every((element) => this.isConstant(element, hops));
    }
    if (!typescriptSyntax.isIdentifier(node)) {
      return false;
    }
    if (node.text === "undefined") {
      return true;
    }
    const assigned = hops > 0 ? this.scopes.valueOf(node.text, node) : undefined;
    return assigned === undefined ? isConstantName(node.text) : this.isConstant(assigned, hops - 1);
  }
}

/**
 * Say whether a node is `true`, `false` or `null`.
 *
 * @param node - an expression with wrappers removed
 * @returns True for those three keywords.
 */
function isKeywordConstant(node: TsNode): boolean {
  const kinds = typescriptSyntax.SyntaxKind;
  return node.kind === kinds.TrueKeyword || node.kind === kinds.FalseKeyword || node.kind === kinds.NullKeyword;
}

/**
 * Say whether a name follows constant naming, such as `EXPECTED_DIGEST`.
 *
 * @param name - an identifier
 * @returns True when it has an upper-case letter and no lower-case one.
 */
function isConstantName(name: string): boolean {
  return /[A-Z]/.test(name) && !/[a-z]/.test(name);
}

/**
 * Say whether a name in a comparison side carries a secret word; string literal text does not count.
 *
 * @param expr - one side of a comparison
 * @returns True when an identifier in it, split into words, holds a word in `SECRET_WORDS`.
 */
function namesSecret(expr: TsNode): boolean {
  if (typescriptSyntax.isIdentifier(expr) || typescriptSyntax.isPrivateIdentifier(expr)) {
    return nameWords(expr.text).some((word) => SECRET_WORDS.has(word));
  }
  return typescriptSyntax.forEachChild(expr, (child) => (namesSecret(child) ? true : undefined)) ?? false;
}

/**
 * Build the finding for one digest compared without constant time.
 * The fingerprint identifies the line, while the column preserves separate comparisons on that line.
 *
 * @param file - discovered file whose display path the finding carries
 * @param location - one-based line and column where the comparison starts
 * @param operator - the equality operator used
 * @param kind - whether the digest is a MAC or a hash
 * @returns The `security.timing-safe-comparison` finding with the operator and digest kind in its metadata.
 */
function timingFinding(file: SourceFile, location: { line: number; column: number }, operator: string, kind: DigestKind): Finding {
  const [label, display] = kind === MAC ? ["hmac", "HMAC"] : ["hash", "hash"];
  return makeFinding({
    ruleId: "security.timing-safe-comparison",
    message: `Computed ${display} compared with \`${operator}\` instead of a constant-time comparison.`,
    filePath: file.displayPath,
    ...location,
    severity: "warning",
    pillar: "security",
    confidence: "medium",
    remediation: REMEDIATION,
    metadata: { comparison: operator, digest: label },
  });
}
