// `security.jwt-verify-bypass` reports unsigned verification options and uses of unverified claims.
//
// The rule reads jsonwebtoken and jose calls. It also reports jose's explicit unsigned decode.
// Reading an issuer claim solely to select the verification key for the same token is allowed, as is logging.
//
// Header-only reads and calls from the browser-oriented jwt-decode package are outside this rule.
import type { SourceFile } from "./discovery.ts";
import { makeFinding } from "./findings.ts";
import { findingLocation, MAX_NAME_HOPS, nameWords, ScopeReader, scopeRoots, syntax, unwrap, walkScope } from "./security-rubric-scopes.ts";
import type { TsCallExpression, TsNode, TsSourceFile } from "./security-rubric-scopes.ts";
import type { Finding } from "./types.ts";

const typescriptSyntax = syntax();

// How a call treats a token's signature.
const VERIFIED = "verified";
const UNSIGNED = "unsigned";
const UNVERIFIED = "unverified";

// One call that reads a token, with what it does to the signature and how the finding names it.
interface TokenRead {
  call: TsCallExpression;
  kind: typeof VERIFIED | typeof UNSIGNED | typeof UNVERIFIED;
  target: string;
  api: string;
}

// Calls that check a token's signature before returning its claims.
const VERIFYING_CALLS = new Set(["jose.compactVerify", "jose.flattenedVerify", "jose.generalVerify", "jose.jwtDecrypt", "jose.jwtVerify"]);
// Calls that return a token's claims without checking its signature.
const UNVERIFIED_CALLS = new Set(["jose.decodeJwt", "jsonwebtoken.decode"]);
// The call whose `algorithms` option can admit the unsigned `none` algorithm.
const OPTION_VERIFY_CALL = "jsonwebtoken.verify";
// Position of `jsonwebtoken.verify()`'s options argument.
const OPTIONS_POSITION = 2;
// The call that accepts only unsigned tokens.
const UNSECURED_DECODE_CALL = "jose.UnsecuredJWT.decode";
// First words of a called name that make it a logging call, as in the Python port.
const LOG_WORDS = new Set(["critical", "debug", "error", "exception", "fatal", "info", "log", "print", "trace", "warn", "warning"]);
// What the finding tells the user to do instead.
const REMEDIATION =
  'Verify with the issuer\'s key and an explicit list of signing algorithms, such as `jwt.verify(token, key, { algorithms: ["RS256"] })` or jose\'s `jwtVerify()`; read unverified claims only to choose that key or to log them.';

/**
 * Report each JWT call in a file that accepts unsigned tokens, or reads claims without a check and uses them.
 * Invariant: the caller supplies a clean parse and owns recovery when a rule traversal fails.
 *
 * @param file - discovered file whose display path the findings carry
 * @param sourceFile - the run's shared parse of the file
 * @param findings - accumulator that receives one finding per reported call
 * @returns Nothing. A file that never names `jsonwebtoken` or `jose` adds no findings.
 */
export function analyseJwtVerifyBypass(file: SourceFile, sourceFile: TsSourceFile, findings: Finding[]): void {
  if (!/jsonwebtoken|["']jose["']/.test(sourceFile.text)) {
    return;
  }
  const scopes = new ScopeReader(sourceFile);
  for (const scope of scopeRoots(sourceFile)) {
    const reads = tokenReads(scope, scopes);
    for (const read of reads) {
      if (read.kind === UNSIGNED || (read.kind === UNVERIFIED && !claimsStayInLogOrKeyLookup(read.call, scope, reads, scopes))) {
        findings.push(jwtFinding(file, sourceFile, read));
      }
    }
  }
}

/**
 * List the calls one scope makes that read a token.
 *
 * @param scope - a function or the module
 * @param scopes - name reader for the file
 * @returns Each token-reading call the scope owns, in source order; nested functions' calls are left to their own scope.
 */
function tokenReads(scope: TsNode, scopes: ScopeReader): TokenRead[] {
  const reads: TokenRead[] = [];
  walkScope(scope, (node) => {
    const read = typescriptSyntax.isCallExpression(node) ? classifyCall(node, scopes) : undefined;
    if (read) {
      reads.push(read);
    }
  });
  return reads;
}

/**
 * Say what one call does to a token's signature.
 *
 * @param call - any call expression
 * @param scopes - name reader for the file
 * @returns The token read, or undefined for a call that reads no token's claims.
 */
function classifyCall(call: TsCallExpression, scopes: ScopeReader): TokenRead | undefined {
  const target = scopes.qualifiedName(call.expression);
  if (target === UNSECURED_DECODE_CALL) {
    return { call, kind: UNSIGNED, target, api: "UnsecuredJWT.decode()" };
  }
  if (target !== undefined && UNVERIFIED_CALLS.has(target)) {
    return { call, kind: UNVERIFIED, target, api: `${target.slice(target.lastIndexOf(".") + 1)}()` };
  }
  if (target !== undefined && VERIFYING_CALLS.has(target)) {
    return { call, kind: VERIFIED, target, api: `${target.slice(target.lastIndexOf(".") + 1)}()` };
  }
  if (target !== OPTION_VERIFY_CALL) {
    return undefined;
  }
  const options = call.arguments[OPTIONS_POSITION];
  if (options && allowsNoneAlgorithm(algorithmsOption(options, scopes, MAX_NAME_HOPS), scopes, MAX_NAME_HOPS)) {
    return { call, kind: UNSIGNED, target, api: "algorithms: ['none']" };
  }
  return { call, kind: VERIFIED, target, api: "verify()" };
}

/**
 * Find the `algorithms` value an options object gives.
 *
 * @param options - the options argument or a value it came from
 * @param scopes - name reader for the file
 * @param hops - how many more names may be followed
 * @returns The `algorithms` value of an object literal, or undefined when none is written there.
 */
function algorithmsOption(options: TsNode, scopes: ScopeReader, hops: number): TsNode | undefined {
  const node = unwrap(options);
  if (typescriptSyntax.isIdentifier(node)) {
    const assigned = hops > 0 ? scopes.valueOf(node.text, node) : undefined;
    return assigned ? algorithmsOption(assigned, scopes, hops - 1) : undefined;
  }
  if (!typescriptSyntax.isObjectLiteralExpression(node)) {
    return undefined;
  }
  for (const property of node.properties) {
    const name = property.name && (typescriptSyntax.isIdentifier(property.name) || typescriptSyntax.isStringLiteral(property.name)) ? property.name.text : "";
    if (name === "algorithms" && typescriptSyntax.isPropertyAssignment(property)) {
      return property.initializer;
    }
    if (name === "algorithms" && typescriptSyntax.isShorthandPropertyAssignment(property)) {
      return property.name;
    }
  }
  return undefined;
}

/**
 * Say whether an `algorithms` value admits the unsigned `none` algorithm.
 *
 * @param algorithms - the option's value, or undefined when there is none
 * @param scopes - name reader for the file
 * @param hops - how many more names may be followed
 * @returns True for the literal `"none"`, in any case, alone or in an array literal.
 */
function allowsNoneAlgorithm(algorithms: TsNode | undefined, scopes: ScopeReader, hops: number): boolean {
  const node = algorithms ? unwrap(algorithms) : undefined;
  if (!node) {
    return false;
  }
  if (typescriptSyntax.isStringLiteralLike(node)) {
    return node.text.toLowerCase() === "none";
  }
  if (typescriptSyntax.isArrayLiteralExpression(node)) {
    return node.elements.some((element) => allowsNoneAlgorithm(element, scopes, hops));
  }
  const assigned = typescriptSyntax.isIdentifier(node) && hops > 0 ? scopes.valueOf(node.text, node) : undefined;
  return assigned !== undefined && allowsNoneAlgorithm(assigned, scopes, hops - 1);
}

/**
 * Checks where claims from an unverified decode are read. A separate signature check cannot justify using these
 * claims. A key argument for verification of the same token can use them to select the key.
 *
 * @param call - the unverified decode
 * @param scope - the function or module that makes the call
 * @param reads - token calls owned by the scope
 * @param scopes - name reader for checking whether the token is reassigned
 * @returns True if the claims are never read, logged, or used only in a matching verification key argument.
 */
function claimsStayInLogOrKeyLookup(call: TsCallExpression, scope: TsNode, reads: TokenRead[], scopes: ScopeReader): boolean {
  if (isLoggedValue(call, scope)) return true;
  const keys = verificationKeys(call, reads, scopes);
  if (keys.some((key) => isWithin(call, key))) return true;
  const declaration = bindingDeclaration(call);
  // With no bound result and no recognized use above, the rule cannot show that the claims stay in logging or key lookup.
  if (!declaration) return false;
  const names = new Set<string>();
  collectBoundNames(declaration.name, names);
  return namedReads(scope, names, declaration).every((read) => isLoggedValue(read, scope) || keys.some((key) => isWithin(read, key)));
}

/**
 * Finds key arguments for verification of the decoded token. Restrict the match to an unchanged identifier in the
 * same block because a matching expression in a different block could refer to a different binding.
 *
 * @param decode - the unverified decode and its token argument
 * @param reads - other JWT calls in the same function or module
 * @param scopes - name reader used to exclude reassigned token names
 * @returns Key argument nodes for matching verification calls.
 */
function verificationKeys(decode: TsCallExpression, reads: TokenRead[], scopes: ScopeReader): TsNode[] {
  const token = decode.arguments[0] && unwrap(decode.arguments[0]);
  if (!token || !typescriptSyntax.isIdentifier(token) || scopes.isReassigned(token.text)) return [];
  const block = typescriptSyntax.findAncestor(decode, typescriptSyntax.isBlock);
  return reads.flatMap(({ call, kind, target }) => {
    if (kind !== VERIFIED || (target !== OPTION_VERIFY_CALL && target !== "jose.jwtVerify")) return [];
    const [input, key] = call.arguments;
    const verifiedToken = input && unwrap(input);
    return key && verifiedToken && typescriptSyntax.isIdentifier(verifiedToken) && verifiedToken.text === token.text
      && typescriptSyntax.findAncestor(call, typescriptSyntax.isBlock) === block ? [key] : [];
  });
}

/**
 * Find the declaration that binds a call's value, looking through `await`, wrappers and property reads.
 *
 * @param call - the unverified decode
 * @returns The variable declaration whose initializer holds the call's value, or undefined when no declaration does.
 */
function bindingDeclaration(call: TsCallExpression): import("typescript").VariableDeclaration | undefined {
  let current: TsNode = call;
  let parent = current.parent as TsNode | undefined;
  while (parent && (unwrap(parent) !== parent || typescriptSyntax.isAwaitExpression(parent) || isPropertyReadOf(parent, current))) {
    current = parent;
    parent = current.parent;
  }
  return parent && typescriptSyntax.isVariableDeclaration(parent) && parent.initializer === current ? parent : undefined;
}

/**
 * Say whether a node reads a property of another, as `decoded.sub` reads `decoded`.
 *
 * @param node - a possible property read
 * @param receiver - the node it may read from
 * @returns True when the node is a property or element access whose receiver is `receiver`.
 */
function isPropertyReadOf(node: TsNode, receiver: TsNode): boolean {
  return (typescriptSyntax.isPropertyAccessExpression(node) || typescriptSyntax.isElementAccessExpression(node)) && node.expression === receiver;
}

/**
 * Collect every identifier a binding name declares, destructuring patterns included.
 *
 * @param name - a variable binding name
 * @param names - set that receives each declared identifier
 * @returns Nothing.
 */
function collectBoundNames(name: import("typescript").BindingName, names: Set<string>): void {
  if (typescriptSyntax.isIdentifier(name)) {
    names.add(name.text);
    return;
  }
  for (const element of name.elements) {
    if (!typescriptSyntax.isOmittedExpression(element)) {
      collectBoundNames(element.name, names);
    }
  }
}

/**
 * List every read of the bound names in a scope, nested functions included, apart from the binding itself.
 *
 * @param scope - the function or module that binds the names
 * @param names - names the declaration binds
 * @param declaration - the binding declaration, whose own names are not reads
 * @returns Identifier nodes that read one of the names.
 */
function namedReads(scope: TsNode, names: Set<string>, declaration: TsNode): TsNode[] {
  const reads: TsNode[] = [];
  /**
   * Keep a node that reads one of the names, then read its children.
   *
   * @param node - a node below the scope
   * @returns Nothing.
   */
  const visit = (node: TsNode): void => {
    if (typescriptSyntax.isIdentifier(node) && names.has(node.text) && isReference(node) && !isWithin(node, declaration)) {
      reads.push(node);
    }
    typescriptSyntax.forEachChild(node, visit);
  };
  typescriptSyntax.forEachChild(scope, visit);
  return reads;
}

/**
 * Say whether an identifier refers to a value rather than naming a property, parameter or declaration.
 *
 * @param identifier - an identifier node
 * @returns False when it names a property, a declared binding or a destructured property; true otherwise.
 */
function isReference(identifier: TsNode): boolean {
  const parent = identifier.parent;
  if (typescriptSyntax.isPropertyAccessExpression(parent) || typescriptSyntax.isPropertyAssignment(parent) || typescriptSyntax.isBindingElement(parent)) {
    return parent.name !== identifier && !(typescriptSyntax.isBindingElement(parent) && parent.propertyName === identifier);
  }
  const declares =
    typescriptSyntax.isVariableDeclaration(parent) ||
    typescriptSyntax.isParameter(parent) ||
    typescriptSyntax.isFunctionDeclaration(parent) ||
    typescriptSyntax.isMethodDeclaration(parent) ||
    typescriptSyntax.isPropertyDeclaration(parent);
  return !(declares && parent.name === identifier);
}

/**
 * Say whether a node lies inside another.
 *
 * @param node - the inner candidate
 * @param container - the outer candidate
 * @returns True when `container` is `node` or one of its ancestors.
 */
function isWithin(node: TsNode, container: TsNode): boolean {
  for (let current: TsNode | undefined = node; current; current = current.parent) {
    if (current === container) {
      return true;
    }
  }
  return false;
}

/**
 * Say whether a claims value sits inside a logging call's arguments.
 *
 * @param claims - a decode call or a read of a name bound to its claims
 * @param scope - the binding scope, where the search for a logging call stops
 * @returns True when an ancestor below `scope` is a logging call that takes the claims inside one of its arguments.
 */
function isLoggedValue(claims: TsNode, scope: TsNode): boolean {
  let current = claims;
  for (let parent = current.parent as TsNode | undefined; parent && parent !== scope; parent = parent.parent) {
    if (typescriptSyntax.isCallExpression(parent) && parent.expression !== current && isLogCall(parent)) {
      return true;
    }
    current = parent;
  }
  return false;
}

/**
 * Say whether a call's own name starts with a logging word, as `console.log`, `logger.info` and `logEvent` do.
 *
 * @param call - call to judge
 * @returns True when the first word of the called name or method is a logging word.
 */
function isLogCall(call: TsCallExpression): boolean {
  const callee = unwrap(call.expression);
  const name = typescriptSyntax.isIdentifier(callee) ? callee.text : typescriptSyntax.isPropertyAccessExpression(callee) ? callee.name.text : "";
  const [first] = nameWords(name);
  return first !== undefined && LOG_WORDS.has(first);
}

/**
 * Build the finding for one unsigned or unverified token read.
 * The fingerprint identifies the line, while the column keeps separate calls on that line visible to report deduplication.
 *
 * @param file - discovered file whose display path the finding carries
 * @param sourceFile - parsed file that owns the call
 * @param read - the reported call and its kind
 * @returns The `security.jwt-verify-bypass` finding with the API spelling in its metadata.
 */
function jwtFinding(file: SourceFile, sourceFile: TsSourceFile, read: TokenRead): Finding {
  const message =
    read.kind === UNSIGNED
      ? `\`${read.target}(...)\` accepts the unsigned \`none\` algorithm, so a token with no signature passes.`
      : `\`${read.target}(...)\` reads JWT claims without verifying the signature, and this code uses them beyond logging.`;
  return makeFinding({
    ruleId: "security.jwt-verify-bypass",
    message,
    filePath: file.displayPath,
    ...findingLocation(sourceFile, read.call),
    severity: "warning",
    pillar: "security",
    confidence: "medium",
    remediation: REMEDIATION,
    metadata: { api: read.api },
  });
}
