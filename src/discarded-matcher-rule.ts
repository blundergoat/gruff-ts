// Locates discarded Vitest method matchers in an individual registered test callback.
import { createRequire } from "node:module";
import type { Node, PropertyAccessExpression } from "typescript";
import { blockFinding } from "./blocks.ts";
import type { SourceFile } from "./discovery.ts";
import { isImportedCalleeShadowed } from "./security-flow-rules.ts";
import type { Finding } from "./types.ts";

const syntax = createRequire(import.meta.url)("typescript") as typeof import("typescript");
const METHOD_MATCHERS = new Set([
  "toBe", "toEqual", "toStrictEqual", "toBeNull", "toBeUndefined", "toBeDefined",
  "toBeTruthy", "toBeFalsy", "toBeNaN", "toContain", "toHaveLength", "toThrow",
  "toHaveBeenCalled", "toHaveBeenCalledWith", "toMatchObject", "toMatch", "toHaveProperty", "toThrowError",
]);
const MODIFIERS = new Set(["not", "resolves", "rejects"]);

/**
 * Check the receiver of a known method against the imported assertion names visible at the statement.
 * @param member - Property accessed by the standalone expression.
 * @param assertions - Local names imported for Vitest's expect function.
 * @param shadows - Function scopes containing var declarations that shadow the imports.
 * @returns True when the chain starts with a call to the imported assertion function.
 */
function isBoundMatcher(member: PropertyAccessExpression, assertions: ReadonlySet<string>, shadows: ReadonlyMap<string, Set<Node>>): boolean {
  if (!METHOD_MATCHERS.has(member.name.text)) return false;
  let receiver = member.expression;
  while (syntax.isPropertyAccessExpression(receiver) && MODIFIERS.has(receiver.name.text)) receiver = receiver.expression;
  if (!syntax.isCallExpression(receiver) || !syntax.isIdentifier(receiver.expression)) return false;
  const binding = receiver.expression;
  return assertions.has(binding.text) && !isImportedCalleeShadowed(binding, binding.text) && !isHoistedBinding(binding, shadows);
}

/**
 * Check whether a function-scoped var masks this imported name, including before its declaration.
 * @param binding - Identifier used by the runner or matcher.
 * @param shadows - Scopes indexed by the var name they introduce.
 * @returns True if an enclosing scope owns a var of the same name.
 */
export function isHoistedBinding(binding: import("typescript").Identifier, shadows: ReadonlyMap<string, Set<Node>>): boolean {
  const scopes = shadows.get(binding.text);
  return Boolean(scopes?.size && syntax.findAncestor(binding.parent, ancestor => scopes.has(ancestor)));
}

/**
 * Report the exact source line of each standalone matcher reference whose comparison never executes.
 * @param body - Registered test callback body.
 * @param assertions - Names of Vitest expect imports in the source.
 * @param shadows - Hoisted bindings belonging to enclosing functions.
 * @param title - Test name used for the finding's symbol.
 * @param file - Source file in the analysis report.
 * @param findings - Destination for detected matcher reads.
 * @returns Nothing. Adds findings for the current test, excluding nested callable bodies.
 */
export function reportDiscardedMatchers(body: Node, assertions: ReadonlySet<string>, shadows: ReadonlyMap<string, Set<Node>>, title: string, file: SourceFile, findings: Finding[]): void {
  const source = body.getSourceFile();
  /**
   * Inspect statements reached by the callback's own body.
   * @param node - Syntax node to inspect for a discarded matcher.
   * @returns Nothing. Records matcher findings and visits children in source order.
   */
  function inspect(node: Node): void {
    if (syntax.isFunctionLike(node) || syntax.isClassLike(node)) return;
    if (syntax.isExpressionStatement(node)) {
      let expression = node.expression;
      while (syntax.isAwaitExpression(expression) || syntax.isParenthesizedExpression(expression)) expression = expression.expression;
      if (syntax.isPropertyAccessExpression(expression) && isBoundMatcher(expression, assertions, shadows)) {
        const matcher = expression.name;
        const line = source.getLineAndCharacterOfPosition(matcher.getStart()).line + 1;
        findings.push(blockFinding({ ruleId: "test-quality.discarded-check", message: `Test \`${title}\` reads Vitest matcher ${matcher.text} without calling it.`, file,
          block: { startLine: line, lineCount: 1, name: title }, severity: "warning", pillar: "test-quality" }));
      }
    }
    node.forEachChild(inspect);
  }
  inspect(body);
}
