// The Promise constructor ignores the promise an async executor returns. Follow its first exposed await
// on each supported path, including arguments evaluated before a resolver can settle the outer promise.
import type { AwaitExpression, CallExpression, NewExpression, Node } from "typescript";
import type { SourceFile } from "./discovery.ts";
import { makeFinding } from "./findings.ts";
import { globalBindingScope } from "./line-rules.ts";
import { PROMISE_ADVICE } from "./rules.ts";
import { findingLocation, syntax, unwrap, type TsSourceFile } from "./security-rubric-scopes.ts";
import type { Finding } from "./types.ts";

const typescriptSyntax = syntax();

// Undefined continues the current path. Stop means it has ended or settlement is uncertain.
type Exposure = AwaitExpression | "stop" | undefined;

/**
 * Report at most one exposed await per inline async executor on the shared syntax tree.
 * @param file - Scanned script whose display path appears in each finding.
 * @param source - Clean syntax tree with parent links.
 * @param findings - Destination for the warnings in source order.
 * @returns Nothing. Appends only when a rejection can leave the outer promise pending.
 */
export function analysePromiseExecutors(file: SourceFile, source: TsSourceFile, findings: Finding[]): void {
  const constructors: NewExpression[] = [];
  const shadows = new Set<Node>();
  /**
   * Gather declarations first because a later binding can hide the global throughout its scope.
   * @param node - Current node in the shared parse.
   * @returns Nothing. Records direct constructors and scopes that bind Promise.
   */
  function visit(node: Node): void {
    if (typescriptSyntax.isNewExpression(node) && typescriptSyntax.isIdentifier(node.expression) && node.expression.text === "Promise") {
      constructors.push(node);
    }
    if (typescriptSyntax.isIdentifier(node) && node.text === "Promise" && "name" in node.parent && node.parent.name === node) {
      const scope = globalBindingScope(node.parent);
      if (scope) shadows.add(scope);
    }
    typescriptSyntax.forEachChild(node, visit);
  }
  visit(source);
  for (const constructor of constructors) {
    if (typescriptSyntax.findAncestor(constructor.parent, (owner) => shadows.has(owner))) continue;
    const exposed = executorAwait(constructor);
    if (!exposed) continue;
    findings.push(makeFinding({
      ruleId: "waste.async-promise-executor", filePath: file.displayPath, ...findingLocation(source, exposed),
      pillar: "maintainability", severity: "warning", confidence: "medium",
      message: `If ${operation(exposed.expression)} rejects here, the outer Promise can stay pending.`,
      remediation: PROMISE_ADVICE,
    }));
  }
}

/**
 * Read only inline async executors with simple resolver names.
 * @param constructor - Direct construction of the global Promise.
 * @returns The first exposed await in execution order, or undefined on an unsupported or guarded path.
 */
function executorAwait(constructor: NewExpression): AwaitExpression | undefined {
  const executor = constructor.arguments?.[0];
  if (!executor || (!typescriptSyntax.isArrowFunction(executor) && !typescriptSyntax.isFunctionExpression(executor))) return undefined;
  if (executor.asteriskToken || !executor.modifiers?.some((modifier) => modifier.kind === typescriptSyntax.SyntaxKind.AsyncKeyword)) return undefined;
  const callbacks = new Set<string>();
  for (const parameter of executor.parameters) {
    if (!typescriptSyntax.isIdentifier(parameter.name) || parameter.dotDotDotToken || parameter.initializer) return undefined;
    callbacks.add(parameter.name.text);
  }
  const result = inspect(executor.body, callbacks);
  return result === "stop" ? undefined : result;
}

/**
 * Inspect children before their enclosing await because the inner operation can fail first.
 * A nested function can settle the promise, but an await in its body belongs to a separate path.
 * @param node - Statement or expression being evaluated by the executor.
 * @param callbacks - Names of the resolve and reject parameters.
 * @returns The exposed operation, a stop signal, or undefined to continue.
 */
function inspect(node: Node, callbacks: Set<string>): Exposure {
  if (typescriptSyntax.isTypeNode(node) || typescriptSyntax.isFunctionDeclaration(node)) return undefined;
  if (typescriptSyntax.isFunctionLike(node)) return callbackExposure(node, callbacks);
  if (uncertainFlow(node)) return "stop";
  if (typescriptSyntax.isIfStatement(node)) return alternatives(node.expression, node.thenStatement, node.elseStatement, callbacks);
  if (typescriptSyntax.isConditionalExpression(node)) return alternatives(node.condition, node.whenTrue, node.whenFalse, callbacks);
  if (typescriptSyntax.isCallExpression(node)) return inspectCall(node, callbacks);
  // Passing a resolver elsewhere, aliasing it or changing its value makes subsequent settlement uncertain.
  if (typescriptSyntax.isIdentifier(node) && callbacks.has(node.text)) return "stop";
  return inspectChildren(node, callbacks);
}

/**
 * Function declarations are available before a timer schedules them, even when their text comes later.
 * @param node - An ordinary expression or statement on this path.
 * @param callbacks - Resolvers and local functions that can call them.
 * @returns The earliest exposed await, a stopped path, or undefined when evaluation can continue.
 */
function inspectChildren(node: Node, callbacks: Set<string>): Exposure {
  if (typescriptSyntax.isBlock(node)) {
    // A hoisted helper may call a second helper declared further down the block.
    const declarations = node.statements.filter(typescriptSyntax.isFunctionDeclaration);
    let previousSize: number;
    do {
      previousSize = callbacks.size;
      for (const declaration of declarations) callbackExposure(declaration, callbacks);
    } while (callbacks.size > previousSize);
  }
  const nested = typescriptSyntax.forEachChild(node, (child) => inspect(child, callbacks));
  if (nested) return nested;
  if (typescriptSyntax.isReturnStatement(node) || typescriptSyntax.isThrowStatement(node)) return "stop";
  if (!typescriptSyntax.isAwaitExpression(node)) return undefined;
  // A yield such as await 0 resumes on the next microtask without awaiting a rejecting operation.
  const operand = unwrap(node.expression);
  if (typescriptSyntax.isLiteralExpression(operand) || operand.kind === typescriptSyntax.SyntaxKind.NullKeyword
      || operand.kind === typescriptSyntax.SyntaxKind.TrueKeyword || operand.kind === typescriptSyntax.SyntaxKind.FalseKeyword) return undefined;
  return node;
}

/**
 * Recognize statements whose order or exception handling the path walk cannot prove.
 * @param node - Statement under consideration.
 * @returns True when continuing would require reasoning across guards, iterations or class initialization.
 */
function uncertainFlow(node: Node): boolean {
  return typescriptSyntax.isTryStatement(node) || typescriptSyntax.isIterationStatement(node, false) || typescriptSyntax.isSwitchStatement(node) || typescriptSyntax.isClassLike(node);
}

/**
 * A queued callback may settle the promise even if the next await rejects, as a timeout can do.
 * Keep named callbacks dormant until use because a transaction can register its listener after awaiting the connection.
 * @param node - Nested function, never evaluated as part of the executor body.
 * @param callbacks - Names that can settle this promise, including local helpers discovered here.
 * @returns A stop signal if a callback can escape now, or undefined for a declaration or unrelated function.
 */
function callbackExposure(node: Node, callbacks: Set<string>): Exposure {
  if (!mentionsCallback(node, callbacks)) return undefined;
  const declaration = typescriptSyntax.isFunctionDeclaration(node) ? node : node.parent;
  if ((typescriptSyntax.isVariableDeclaration(declaration) || typescriptSyntax.isFunctionDeclaration(declaration))
      && declaration.name && typescriptSyntax.isIdentifier(declaration.name)) {
    callbacks.add(declaration.name.text);
    return undefined;
  }
  return "stop";
}

/**
 * Check for a captured resolver without following awaits in the callback.
 * @param node - Subtree of the nested function.
 * @param callbacks - Names that may settle the outer promise.
 * @returns True for any possible reference, including ambiguous local spellings.
 */
function mentionsCallback(node: Node, callbacks: ReadonlySet<string>): boolean {
  if (typescriptSyntax.isIdentifier(node)) return callbacks.has(node.text);
  return typescriptSyntax.forEachChild(node, (child) => mentionsCallback(child, callbacks) || undefined) === true;
}

/**
 * Evaluate a condition once, then consider both paths before joining them.
 * @param condition - Expression evaluated before either arm.
 * @param whenTrue - True branch.
 * @param whenFalse - False branch, if present.
 * @param callbacks - Resolver names in this executor.
 * @returns An exposed await on either path. Uncertain settlement on either arm stops the joined path.
 */
function alternatives(condition: Node, whenTrue: Node, whenFalse: Node | undefined, callbacks: Set<string>): Exposure {
  const first = inspect(condition, callbacks);
  if (first) return first;
  const left = inspect(whenTrue, callbacks);
  if (left && left !== "stop") return left;
  const right = whenFalse && inspect(whenFalse, callbacks);
  return right ?? left;
}

/**
 * A resolver call settles only after its arguments have finished. A rejection handler can guard the awaited value.
 * @param call - Call on the current evaluation path.
 * @param callbacks - Names of the executor's resolver parameters.
 * @returns The first exposed await or the path state after the call.
 */
function inspectCall(call: CallExpression, callbacks: Set<string>): Exposure {
  const callee = unwrap(call.expression);
  const settles = typescriptSyntax.isIdentifier(callee) && callbacks.has(callee.text);
  if (!settles) {
    const receiver = inspect(callee, callbacks);
    if (receiver) return receiver;
  }
  for (const argument of call.arguments) {
    const result = inspect(argument, callbacks);
    if (result) return result;
  }
  // A handler protects the returned promise only after its receiver and arguments finish evaluating.
  const guarded = typescriptSyntax.isPropertyAccessExpression(callee)
    && (callee.name.text === "catch" || (callee.name.text === "then" && call.arguments.length > 1));
  return settles || guarded ? "stop" : undefined;
}

/**
 * Name the operation without printing arguments, literals or arbitrary source text.
 * @param expression - Operand of the exposed await.
 * @returns A call name, a pair of branch names or a location-based description.
 */
function operation(expression: Node): string {
  const operand = unwrap(expression);
  if (typescriptSyntax.isConditionalExpression(operand)) {
    return `${operation(operand.whenTrue)} or ${operation(operand.whenFalse)}`;
  }
  if (typescriptSyntax.isCallExpression(operand)) {
    const callee = operand.expression;
    if (typescriptSyntax.isIdentifier(callee)) return `${callee.text}()`;
    if (typescriptSyntax.isPropertyAccessExpression(callee)) return `${callee.name.text}()`;
  }
  return "the awaited operation";
}
