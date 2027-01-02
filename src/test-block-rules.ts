// Evaluates test-quality rules on each parsed `test(...)` or `it(...)` block in a project scan.
//
// Checks for unlabeled loops inside tests and overly broad test structure patterns while exempting clear table-driven tests.
// Called by the block orchestrator whenever a discovered callable is flagged as a test registration.
import { createRequire } from "node:module";
import type { CallExpression, Expression, Node, SourceFile as SyntaxFile } from "typescript";
import { blockFinding, blockFindingWithMetadata, type BlockFindingArgs, type FunctionBlock, hasAssertion } from "./blocks.ts";
import { isHoistedBinding, reportDiscardedMatchers } from "./discarded-matcher-rule.ts";
import { type SourceFile } from "./discovery.ts";
import { escapeRegex } from "./findings-helpers.ts";
import { isImportedCalleeShadowed, recordHoistedVarBindings, statementBindsName } from "./security-flow-rules.ts";
import { importAliases } from "./security-rubric-scopes.ts";
import { pushStaticAnalysisRedundantTestFindings, type StaticAnalysisSourceContext } from "./static-analysis-redundant-rules.ts";
import { countMatches, matchingCloseParen } from "./text-scans.ts";
import type { Finding, Severity } from "./types.ts";

const syntax = createRequire(import.meta.url)("typescript") as typeof import("typescript");

// Named runtime imports determine which local calls belong to Vitest.
interface VitestBindings {
  runners: Set<string>;
  extensions: Map<string, Set<Node>>;
  assertions: Set<string>;
}

/**
 * Collects Vitest's named imports before walking registrations so their position in the file does not matter.
 * @param source - shared syntax tree for the test file
 * @returns Local runner and aliased assertion names. Type-only imports contribute no callable names.
 */
function vitestBindings(source: SyntaxFile): VitestBindings {
  const bindings: VitestBindings = { runners: new Set(), extensions: new Map(), assertions: new Set() };
  source.statements.forEach((statement) => collectVitestImports(statement, bindings));
  return bindings;
}

/**
 * Collects the local runtime names that identify Vitest calls in this file.
 * @param statement - possible import declaration
 * @param bindings - names available to registration and assertion checks
 * @returns Nothing. Records recognized named imports in the supplied sets.
 */
function collectVitestImports(statement: Node, bindings: VitestBindings): void {
  if (!syntax.isImportDeclaration(statement) || !syntax.isStringLiteral(statement.moduleSpecifier) || statement.moduleSpecifier.text !== "vitest") return;
  const clause = statement.importClause;
  if (clause?.isTypeOnly || !clause?.namedBindings || !syntax.isNamedImports(clause.namedBindings)) return;
  for (const specifier of clause.namedBindings.elements) {
    if (specifier.isTypeOnly) continue;
    const name = (specifier.propertyName ?? specifier.name).text;
    if (name === "test" || name === "it") bindings.runners.add(specifier.name.text);
    if (name === "expect") bindings.assertions.add(specifier.name.text);
  }
}

/**
 * Identifies a factory call on a visible Vitest runner, including a previously extended one.
 * @param expression - prospective factory call supplying a registration target
 * @param method - Vitest factory name to match
 * @param bindings - runner names bound in the module
 * @returns True when the factory receiver resolves to a recognized runner.
 */
function isRunnerFactory(expression: Expression, method: string, bindings: VitestBindings): boolean {
  if (!syntax.isCallExpression(expression) || !syntax.isPropertyAccessExpression(expression.expression)) return false;
  const member = expression.expression;
  if (member.name.text !== method || !syntax.isIdentifier(member.expression)) return false;
  return isVitestRunner(member.expression, bindings);
}

/**
 * Restricts a fixture extension to the block that declares it and rejects shadowed runner names.
 * @param target - runner identifier at its use site
 * @param bindings - named runner imports and lexical scopes declaring extensions
 * @returns True when the visible name refers to a Vitest runner.
 */
function isVitestRunner(target: import("typescript").Identifier, bindings: VitestBindings): boolean {
  const name = target.text;
  const scopes = bindings.extensions.get(name);
  if (scopes) {
    const owner = syntax.findAncestor(target, (ancestor) => scopes.has(ancestor));
    if (owner) return !isImportedCalleeShadowed(target, name, owner);
  }
  return bindings.runners.has(name) && !isImportedCalleeShadowed(target, name);
}

/**
 * Records a const-bound fixture runner in the lexical scope where its registrations can see it.
 * @param statement - variable statement encountered before subsequent registrations
 * @param bindings - module bindings augmented by recognized extensions
 * @returns True when a new runner became available to dependent extensions.
 */
function collectFixtureExtensions(statement: import("typescript").VariableStatement, bindings: VitestBindings): boolean {
  let added = false;
  if (!(statement.declarationList.flags & syntax.NodeFlags.Const)) return false;
  for (const declaration of statement.declarationList.declarations) {
    if (!syntax.isIdentifier(declaration.name) || !declaration.initializer || !isRunnerFactory(declaration.initializer, "extend", bindings)) continue;
    const name = declaration.name.text;
    const scopes = bindings.extensions.get(name) ?? new Set<Node>();
    if (scopes.has(statement.parent)) continue;
    added = true;
    scopes.add(statement.parent);
    bindings.extensions.set(name, scopes);
  }
  return added;
}

/**
 * Checks the two operands of a bound Vitest assertion before string contents are masked for the loop check.
 *
 * @param actual - The test's call to expect or its imported alias.
 * @param code - Masked source used by the ordinary equality check.
 * @returns True when the matcher repeats the same expression and passes the ordinary self-comparison check.
 */
function comparesVitestValueToItself(actual: CallExpression, code: string): boolean {
  const member = actual.parent;
  // Only a direct equality matcher can turn this assertion into a self-comparison finding.
  if (!syntax.isPropertyAccessExpression(member) || member.expression !== actual || !/^to(?:Be|Equal|StrictEqual)$/.test(member.name.text)) return false;
  const matcher = member.parent;
  const actualOperand = actual.arguments[0];
  // Match the ordinary one-argument assertion. A custom message or extra matcher argument is outside this check.
  if (!syntax.isCallExpression(matcher) || matcher.expression !== member || actual.arguments.length !== 1 || matcher.arguments.length !== 1
      || !actualOperand || actualOperand.getText() !== matcher.arguments[0]?.getText()) return false;
  // Keep the ordinary rule's exclusions, including repeated calls whose results can differ.
  const maskedCall = "expect" + code.slice(actual.expression.end, matcher.end);
  return maskedCall.search(EXPECT_EQUALITY) === 0 && !changesValue(code.slice(actualOperand.getStart(), actualOperand.end));
}

/**
 * Finds self-comparisons and gives loop checks the ordinary expect spelling for imported assertion aliases.
 *
 * @param body - Callback for the test being reviewed.
 * @param names - Assertion names recognised for this registration.
 * @param code - Masked source with the same offsets as the syntax tree.
 * @returns The loop-check input and whether this test contains a bound self-comparison.
 */
function vitestAssertions(body: Node, names: ReadonlySet<string>, code: string): { structureBody: string; selfComparison: boolean } {
  const parts: string[] = [];
  let cursor = body.getStart();
  let selfComparison = false;
  /**
   * Records each assertion at its original position so loop checks can recognise an imported alias.
   * @param node - The callback expression being checked.
   * @returns Nothing. Records the comparison and any alias replacement in source order.
   */
  function visit(node: Node): void {
    // A locally shadowed name can call a test helper unrelated to Vitest.
    if (syntax.isCallExpression(node) && syntax.isIdentifier(node.expression) && names.has(node.expression.text)) {
      const shadowed = isImportedCalleeShadowed(node.expression, node.expression.text);
      if (!shadowed) selfComparison ||= comparesVitestValueToItself(node, code);
      // A local expect is ordinary code. Do not feed its spelling to the textual loop checks.
      if (shadowed || node.expression.text !== "expect") {
        parts.push(code.slice(cursor, node.expression.getStart()), shadowed ? "localCall" : "expect");
        cursor = node.expression.end;
      }
    }
    node.forEachChild(visit);
  }
  visit(body);
  parts.push(code.slice(cursor, body.end));
  return { structureBody: parts.join(""), selfComparison };
}

type BoundAssertions = ReturnType<typeof vitestAssertions>;

/**
 * Resolves Vitest assertions once for ordinary tests and fixture registrations.
 * Each test must retain its original symbol and line. Ordinary blocks own their findings,
 * so this pass only emits findings for registrations outside that scan.
 * @param file - discovered file used for finding locations
 * @param source - shared syntax tree for binding and registration positions
 * @param code - masked source for the existing loop and assertion detectors
 * @param findings - findings for registrations outside the ordinary block scan
 * @param blocks - ordinary blocks with their original locations and symbols
 * @param checkDiscarded - Whether to inspect standalone matcher reads in bound Vitest tests.
 * @returns Bound assertion inputs for the ordinary test checks.
 */
export function analyseVitestRegistrations(file: SourceFile, source: SyntaxFile, code: string, findings: Finding[], blocks: FunctionBlock[], checkDiscarded = false): Map<FunctionBlock, BoundAssertions> {
  const ordinary = new Map<FunctionBlock, BoundAssertions>();
  const bindings = vitestBindings(source);
  if (bindings.runners.size === 0 && bindings.assertions.size === 0) return ordinary;
  const names = new Set(["expect", ...bindings.assertions]);
  const tests = new Map(blocks.filter(block => block.isTest).map(block => [block.declarationLine, block]));
  /**
   * Checks one registration and only credits calls through the runner binding visible at that site.
   * @param call - candidate invocation containing the test title and callback
   * @returns Nothing. Appends a loop or comparison finding when the callback qualifies.
   */
  function checkRegistration(call: CallExpression): void {
    const [title, callback] = call.arguments;
    if (!title || !syntax.isStringLiteralLike(title) || !callback || !(syntax.isArrowFunction(callback) || syntax.isFunctionExpression(callback))) return;
    const target = call.expression;
    const kind = registrationKind(target, bindings);
    if (!kind) return;
    const startLine = source.getLineAndCharacterOfPosition(call.getStart(source)).line + 1;
    const assertions = vitestAssertions(callback.body, names, code);
    const test = tests.get(startLine);
    // Attached comments may change the reporting line. Match the call on its declaration line.
    if (kind === "plain" && test?.name === title.text) {
      ordinary.set(test, assertions);
      return;
    }
    const lineCount = source.getLineAndCharacterOfPosition(call.end).line + 2 - startLine;
    const block = { startLine, lineCount, name: title.text };
    const { structureBody, selfComparison } = assertions;
    if (kind === "variant") analyseTestStructureChecks(file, block, structureBody, findings);
    const body = callback.body;
    const trivial = kind === "variant" ? hasTrivialAssertion(code.slice(body.getStart(), body.end), body.getText(), selfComparison) : selfComparison;
    if (trivial) {
      findings.push(blockFinding({ ruleId: "test-quality.trivial-assertion", message: `Test \`${block.name}\` contains an assertion that compares a value to itself.`, file, block, severity: "warning", pillar: "test-quality" }));
    }
  }
  /**
   * Visits registrations in source order on the existing parse.
   * @param node - syntax subtree to scan
   * @returns Nothing. Each call is checked once.
   */
  function visit(node: Node): void {
    if (checkDiscarded && syntax.isVariableDeclarationList(node) && !(node.flags & syntax.NodeFlags.BlockScoped)) {
      const scope = syntax.findAncestor(node.parent, parent => syntax.isFunctionLike(parent) || syntax.isClassStaticBlockDeclaration(parent) || syntax.isModuleBlock(parent)) ?? source;
      recordHoistedVarBindings(node, scope, shadows);
    }
    if (syntax.isVariableStatement(node)) extensions.push(node);
    // Save calls until fixture imports and aliases have been collected for the entire file.
    if (syntax.isCallExpression(node)) registrations.push(node);
    node.forEachChild(visit);
  }
  const registrations: CallExpression[] = [];
  const shadows = new Map<string, Set<Node>>();
  if (checkDiscarded) for (const name of [...bindings.assertions, ...bindings.runners]) shadows.set(name, new Set());
  const extensions: import("typescript").VariableStatement[] = [];
  source.forEachChild(visit);
  // Each successful pass adds a unique name and scope. Cycles without a runner remain unresolved.
  let added = true;
  while (added) {
    added = false;
    for (const statement of extensions) {
      if (collectFixtureExtensions(statement, bindings)) added = true;
    }
  }
  // A registration inside a helper can use a fixture runner declared later in the file.
  for (const call of registrations) {
    checkRegistration(call);
    if (checkDiscarded) inspectDiscardedRegistration(call, bindings, shadows, file, findings);
  }
  return ordinary;
}

/**
 * Distinguishes registrations already checked as bare tests from the additional Vitest factories.
 * @param target - expression invoked with the title and callback
 * @param bindings - module's Vitest imports and fixture extensions
 * @returns The registration kind, or undefined for benchmarks and unrelated call targets.
 */
function registrationKind(target: Expression, bindings: VitestBindings): "plain" | "variant" | undefined {
  if (syntax.isIdentifier(target)) {
    if (target.text === "test" || target.text === "it") return isImportedCalleeShadowed(target, target.text) ? undefined : "plain";
    if (isVitestRunner(target, bindings)) return "variant";
  }
  return isRunnerFactory(target, "for", bindings) || isRunnerFactory(target, "extend", bindings) ? "variant" : undefined;
}

/**
 * Resolve ordinary, extended and parameterized Vitest runners before assigning a discarded matcher to their callback.
 * @param target - Invoked runner expression.
 * @param bindings - Vitest runner imports and derived fixture bindings.
 * @param shadows - Scopes with var declarations shadowing the runner binding.
 * @returns Whether the registration belongs to a visible Vitest runner.
 */
function hasBoundVitestRunner(target: Expression, bindings: VitestBindings, shadows: ReadonlyMap<string, Set<Node>>): boolean {
  if (syntax.isIdentifier(target)) return isVitestRunner(target, bindings) && !isHoistedBinding(target, shadows);
  if (syntax.isCallExpression(target) && syntax.isPropertyAccessExpression(target.expression) && ["each", "for", "extend"].includes(target.expression.name.text)) {
    return hasBoundVitestRunner(target.expression.expression, bindings, shadows);
  }
  return syntax.isPropertyAccessExpression(target) && ["only", "concurrent"].includes(target.name.text) && hasBoundVitestRunner(target.expression, bindings, shadows);
}

/**
 * Find a discarded matcher inside a registered callback, including tests with an options argument.
 * @param call - Candidate test invocation.
 * @param bindings - Imported assertions and test runners visible in the file.
 * @param shadows - Scopes that introduce a function-local var binding.
 * @param file - Source file used for reporting.
 * @param findings - Destination for recognized standalone matcher reads.
 * @returns Nothing. Unrelated calls and registrations without a literal title are skipped.
 */
function inspectDiscardedRegistration(call: CallExpression, bindings: VitestBindings, shadows: ReadonlyMap<string, Set<Node>>, file: SourceFile, findings: Finding[]): void {
  const title = call.arguments[0];
  if (!title || !syntax.isStringLiteralLike(title) || !hasBoundVitestRunner(call.expression, bindings, shadows)) return;
  const callback = call.arguments.slice(1, 3).find(arg => syntax.isArrowFunction(arg) || syntax.isFunctionExpression(arg));
  if (callback) reportDiscardedMatchers(callback.body, bindings.assertions, shadows, title.text, file, findings);
}

// Provisional rule output gathered during a test-block walk. Built before the surrounding context
// (file, line) is known, then promoted into a real Finding by the caller.
interface TestBlockCheck {
  ruleId: string;
  message: string;
  severity: Severity;
}

/**
 * Check a test block in stable order: assertion quality, mock quality, shared-state mutation, and loop structure.
 *
 * @param file - source file used to locate findings
 * @param block - test block whose executable text and location the checks use
 * @param findings - caller's list that receives findings from every check
 * @param staticContext - surrounding source for assertion analysis; omission limits it to the block's own source and starting line
 * @param assertions - Vitest callback with aliases and shadowed helpers resolved
 * @returns Nothing. Appends the findings from this test block to the supplied list.
 */
export function analyseTestBlock(file: SourceFile, block: FunctionBlock, findings: Finding[], staticContext?: StaticAnalysisSourceContext, assertions?: BoundAssertions): void {
  const body = block.codeBody;
  const sourceContext = staticContext ?? { source: block.body, codeSource: block.codeBody, startLine: block.startLine };
  analyseAssertionQuality(file, block, body, sourceContext, findings, assertions?.selfComparison);
  analyseMockQuality(file, block, body, findings);
  analyseGlobalStateMutation(file, block, findings);
  analyseTestStructureChecks(file, block, assertions?.structureBody ?? body, findings);
}

/**
 * Checks the test body for assertion-quality problems and static-analysis redundancy.
 * Uses the block's original text and staticContext to assess whether static evidence makes an assertion redundant.
 *
 * @param file - source file used to anchor stable findings
 * @param block - test block providing original text and location metadata for findings
 * @param body - masked test body scanned by assertion-quality checks
 * @param staticContext - surrounding source context used to evaluate redundant assertions
 * @param findings - caller's list that receives findings from both checks
 * @param repeatedExpect - comparison result from the bound Vitest calls
 * @returns Nothing. Appends stable findings from both assertion-quality checks to the supplied list.
 */
function analyseAssertionQuality(file: SourceFile, block: FunctionBlock, body: string, staticContext: StaticAnalysisSourceContext, findings: Finding[], repeatedExpect?: boolean): void {
  for (const check of assertionQualityChecks(block, body, repeatedExpect)) {
    findings.push(blockFinding({ ruleId: check.ruleId, message: check.message, file, block, severity: check.severity, pillar: "test-quality" }));
  }
  pushStaticAnalysisRedundantTestFindings(file, block, block.body, body, staticContext, findings);
}

/**
 * Return active assertion-quality checks for the masked test body.
 * Predicates are evaluated before filtering, and retained checks keep their declared emission order.
 *
 * @param block - test block whose name appears in emitted check messages
 * @param body - masked test body scanned for trivial assertions
 * @param repeatedExpect - comparison result from the bound Vitest calls
 * @returns Matched assertion-quality checks in declared order, or an empty list when none matched.
 */
function assertionQualityChecks(block: FunctionBlock, body: string, repeatedExpect?: boolean): TestBlockCheck[] {
  const testName = block.name;
  const checks: Array<TestBlockCheck & { active: boolean }> = [
    { active: hasTrivialAssertion(body, block.body, repeatedExpect), ruleId: "test-quality.trivial-assertion", message: `Test \`${testName}\` contains an assertion that compares a value to itself.`, severity: "warning" },
  ];
  return checks.filter((check) => check.active).map(({ active: _active, ...check }) => check);
}

/**
 * Checks the test body for unused mock variables.
 *
 * @param file - source file used to locate each advisory
 * @param block - test block used to anchor each advisory
 * @param body - masked test body scanned for unused mock declarations
 * @param findings - caller's list that receives one advisory per unused mock
 * @returns Nothing. Appends one stable test-quality.unused-mock finding with the mock name to the supplied list for each match.
 */
function analyseMockQuality(file: SourceFile, block: FunctionBlock, body: string, findings: Finding[]): void {
  const unusedMocks = unusedMockVariables(body);
  for (const mock of unusedMocks) {
    findings.push(
      blockFindingWithMetadata({
        ruleId: "test-quality.unused-mock",
        message: `Mock \`${mock}\` is created but not used.`,
        file,
        block,
        severity: "advisory",
        pillar: "test-quality",
        metadata: { mockName: mock },
      }),
    );
  }
}

/**
 * Checks the test body for changes to process or runtime state that other tests may share.
 *
 * @param file - source file used to locate the warning
 * @param block - test block used to anchor and name the warning, and whose masked body is checked for assignments
 * @param findings - caller's list that receives the warning when a mutation matches
 * @returns Nothing. On a match, appends a stable test-quality.global-state-mutation warning for the supplied file and block to findings.
 */
function analyseGlobalStateMutation(file: SourceFile, block: FunctionBlock, findings: Finding[]): void {
  if (hasGlobalStateMutation(block)) {
    findings.push(blockFinding({ ruleId: "test-quality.global-state-mutation", message: `Test \`${block.name}\` mutates global process or runtime state.`, file, block, severity: "warning", pillar: "test-quality" }));
  }
}

/**
 * Flag loops that may hide which test iteration failed. Confidence is medium because the label heuristic can miss indirect messages.
 *
 * @param file - source file used to locate the advisory
 * @param block - test block used to anchor and name the advisory
 * @param body - test code checked for loops the heuristic considers reportable
 * @param findings - caller's list that receives the advisory
 * @returns Nothing. Appends a stable test-quality.loop-in-test finding when the heuristic matches.
 */
function analyseTestStructureChecks(file: SourceFile, block: BlockFindingArgs["block"], body: string, findings: Finding[]): void {
  if (controlFlowContainsNonFixtureLoop(body)) {
    findings.push(blockFindingWithMetadata({ ruleId: "test-quality.loop-in-test", message: "Test contains loop logic that hides which iteration failed.", file, block, severity: "advisory", pillar: "test-quality", metadata: {} }));
  }
}

/**
 * Checks whether masked source contains a reportable for or while loop with an assertion.
 *
 * @param source - masked test body scanned for loop segments
 * @returns True when a loop with an assertion is exempt by neither fixture nor labeled-case checks; false otherwise.
 */
function controlFlowContainsNonFixtureLoop(source: string): boolean {
  for (const match of source.matchAll(/\b(?:for|while)\b/g)) {
    const start = match.index ?? 0;
    const segment = controlFlowSegment(source, start);
    if (!hasAssertion(segment)) {
      continue;
    }
    if (isFixtureLoop(source, start, segment)) {
      continue;
    }
    if (isLabeledCaseLoop(source, start, segment)) {
      continue;
    }
    return true;
  }
  return false;
}

/**
 * Checks whether a loop can skip the loop-in-test finding because its recognized assertions identify the failed case.
 * A multiline message can mention the label. A supported expected operand must equal the label name after trimming.
 * A label can be a loop binding, or a value taken from one through `const` declarations and nested `for...of` lists.
 *
 * @param source - masked test body, read past the segment when a loop without braces spans several lines
 * @param start - character offset in source where the loop keyword begins
 * @param segment - masked loop text containing the header and body to check
 * @returns True if a subtest title or the assertion itself identifies each case.
 */
function isLabeledCaseLoop(source: string, start: number, segment: string): boolean {
  const hasBodyBrace = controlFlowBodyBraceIndex(segment, 0, -1) !== undefined;
  const parts = hasBodyBrace ? loopSegmentParts(segment) : bracelessLoopParts(source, start);
  if (!parts) {
    return false;
  }
  const boundNames = loopBoundNames(parts.header);
  if (boundNames.length === 0) {
    return false;
  }
  const body = withoutNamedSubtests(parts.body, boundNames);
  if (body !== parts.body && !hasAssertion(body)) {
    return true;
  }
  if (hasUnsafeFixtureLoopBranch("", body)) {
    return false;
  }
  // Reject the exemption when the loop mixes in assertion forms (`should.be`, `.resolves`/`.rejects`) that have no verified per-case label.
  if (/\.\s*should\s*\.\s*be\s*\./.test(body) || /\.\s*(?:rejects|resolves)\b/.test(body)) {
    return false;
  }
  const assertionCalls = assertionCallChains(body);
  if (assertionCalls.length === 0) {
    return false;
  }
  // Only a built-in assertion is known to print these arguments. A project helper may take the case as data and never name it on failure.
  if (!hasBodyBrace && !assertionCalls.every((call) => /^(?:assert(?:\.[A-Za-z]+)?|expect)\s*[(<]/.test(call))) {
    return false;
  }
  const labelNames = loopDerivedLocalNames(body, boundNames);
  return assertionCalls.every((call) => hasLoopCaseLabel(call, labelNames));
}

// A context method such as t.test(title, options, callback). A bare test() registers a different test.
const SUBTEST_CALL_OPENER = /\b[A-Za-z_$][\w$]*\s*\.\s*test\s*\(/g;

/**
 * Skip assertions covered by a subtest title that the runner prints on failure.
 * The outer scan still visits loops nested inside each callback.
 *
 * @param body - masked loop body, including any assertions beside the subtests
 * @param boundNames - names introduced by the loop header
 * @returns The body with named subtests removed, retaining separate statements on each side.
 */
function withoutNamedSubtests(body: string, boundNames: string[]): string {
  let labels: Set<string> | undefined;
  let start = 0;
  const remaining: string[] = [];
  for (const match of body.matchAll(SUBTEST_CALL_OPENER)) {
    if (match.index < start) continue;
    const close = matchingCloseParen(body, match.index + match[0].length - 1);
    if (close === undefined) continue;
    const [title = "", ...rest] = assertionArguments(body.slice(match.index, close + 1));
    // A RegExp.test(value) call has no callback. Options may precede a subtest callback.
    if (!rest.some((arg) => /^\s*(?:async\s*)?(?:function\b|(?:\([^()]*\)|[A-Za-z_$][\w$]*)\s*=>)/.test(arg))) continue;
    labels ??= loopDerivedLocalNames(body, boundNames);
    if (!mentionsName(title, labels)) continue;
    remaining.push(body.slice(start, match.index));
    start = close + 1;
  }
  return remaining.concat(body.slice(start)).join(" ");
}

// Only call forms with supported per-case label arguments can clear a loop warning; `.should.be` matchers have no proved label form.
const ASSERTION_CALL_OPENER = /\b(?:assert(?:\.[A-Za-z]+|[A-Z][A-Za-z0-9_$]*)?|expect(?:\.(?:assertions|hasAssertions)|[A-Z][A-Za-z0-9_$]*)?|[A-Za-z_$][A-Za-z0-9_$]*Check)\s*(?:<(?!\s)(?:(?!&&|\|\|)[^;\r\n])+>\s*)?\(/g;
// One chained call such as `.toBe(` after a closed call.
const CHAINED_CALL_LINK = /^\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*\s*(?:<[^;]*?>\s*)?\(/;

/**
 * Return recognized assertion-chain slices from the masked loop body, including nested assertion calls inside outer assertion arguments.
 * Skip an unmatched opening call or member-chained property call; if a later chained call is unclosed, retain the complete prefix already measured.
 *
 * @param body - masked loop body scanned for assertion openers and chained calls
 * @returns Matched assertion-chain slices in source order, or an empty list when no opener can be matched.
 */
function assertionCallChains(body: string): string[] {
  const calls: string[] = [];
  for (const match of body.matchAll(ASSERTION_CALL_OPENER)) {
    const start = match.index ?? 0;
    // Skip member calls chained onto an earlier expression (such as `foo.expectCheck(`), while keeping nested standalone assertions checked.
    if (start > 0 && body[start - 1] === ".") {
      continue;
    }
    let close = matchingCloseParen(body, start + match[0].length - 1);
    if (close === undefined) {
      continue;
    }
    for (let link = body.slice(close + 1).match(CHAINED_CALL_LINK); link; link = body.slice(close + 1).match(CHAINED_CALL_LINK)) {
      const linkClose = matchingCloseParen(body, close + link[0].length);
      if (linkClose === undefined) {
        break;
      }
      close = linkClose;
    }
    calls.push(body.slice(start, close + 1));
  }
  return calls;
}

// A `const` declaration or a `for...of` binding: the keyword, the bound name or flat pattern, then `=` or `of`.
const VALUE_BINDING = /\b(const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*|\{[^{};]*\}|\[[^[\];]*\])(?:\s*:[^=;\n]*|\s*)(=(?![=>])|of\b)\s*/g;

/**
 * Return the names in body whose value comes from the case, for use as assertion labels.
 * Reads bindings in source order so a label can pass through several steps. A nested list that does not mention the case adds nothing,
 * because its values alone cannot tell the reader which outer case failed.
 *
 * @param body - masked loop body searched for const declarations and nested for-of headers
 * @param boundNames - names bound by the loop itself
 * @returns The loop's own names, followed by the local names derived from them.
 */
function loopDerivedLocalNames(body: string, boundNames: string[]): Set<string> {
  const caseNames = new Set(boundNames);
  for (const match of body.matchAll(VALUE_BINDING)) {
    const [text, keyword, pattern = "", operator] = match;
    const isNestedLoop = operator === "of";
    if (!isNestedLoop && keyword !== "const") continue;
    const valueStart = match.index + text.length;
    const origin = body.slice(valueStart, statementEnd(body, valueStart));
    // A position or key repeats across cases, so a list of them cannot label the outer one.
    if (isNestedLoop && /\b(?:entries|keys)\s*\(/.test(origin)) continue;
    if (mentionsName(origin, caseNames)) patternNames(pattern).forEach((name) => caseNames.add(name));
  }
  return caseNames;
}

/**
 * List the local names that a binding creates, leaving out renamed property keys and default values.
 *
 * @param pattern - plain name, or one level of object or array destructuring
 * @returns Names available to the statements after the binding.
 */
function patternNames(pattern: string): string[] {
  const elements = pattern.replace(/^[{[]|[}\]]$/g, "").split(",");
  return elements.map((element) => element.replace(/=[\s\S]*$/, "").replace(/^[\s\S]*:/, "").replace("...", "").trim()).filter((name) => /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name));
}

/**
 * Check whether an expression uses one of the names as a whole identifier.
 *
 * @param expression - masked expression text
 * @param names - identifiers to look for
 * @returns True when a name appears.
 */
function mentionsName(expression: string, names: ReadonlySet<string>): boolean {
  // Keep the dot on property names so fixed.row cannot stand in for row. Spread leaves its operand visible.
  return (expression.match(/\.\.\.|(?:\.\s*)?[\w$]+/g) ?? []).some((word) => names.has(word));
}

/**
 * Find where a statement or a parenthesized loop list ends, so text after it is never read as part of the value.
 *
 * @param source - masked source with balanced delimiters
 * @param start - offset inside the statement
 * @returns Offset of the first semicolon, line break or closing delimiter outside nested groups, or the source length.
 */
function statementEnd(source: string, start: number): number {
  let depth = 0;
  for (let index = start; index < source.length; index += 1) {
    const character = source[index] ?? "";
    if ("([{".includes(character)) depth += 1;
    else if (")]}".includes(character)) depth -= 1;
    if (depth < 0 || (depth === 0 && (character === ";" || character === "\n"))) return index;
  }
  return source.length;
}

/**
 * Splits a loop whose body is a single statement on the header's line. The statement itself can continue over several lines.
 *
 * @param source - masked test body containing the loop
 * @param start - character offset in source where the loop keyword begins
 * @returns Header and body slices, or undefined when the header does not close.
 */
function bracelessLoopParts(source: string, start: number): { header: string; body: string } | undefined {
  const parenIndex = source.indexOf("(", start);
  const headerCloseIndex = parenIndex === -1 ? undefined : matchingHeaderCloseParen(source, parenIndex);
  if (headerCloseIndex === undefined) {
    return undefined;
  }
  const bodyStart = headerCloseIndex + 1;
  return { header: source.slice(start, bodyStart), body: source.slice(bodyStart, statementEnd(source, bodyStart)) };
}

/**
 * Extract identifier names bound by for-of, for-in or C-style headers.
 * While-loops bind nothing here, so they never take the labeled opt-out.
 *
 * @param header - loop header text preceding the body brace
 * @returns Bound identifier names from the loop header, or an empty list when none are declared.
 */
function loopBoundNames(header: string): string[] {
  const binding = header.match(/\b(?:const|let|var)\s+([^)]*?)\s+(?:of|in)\b/)?.[1]
    ?? header.match(/\b(?:let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=/)?.[1]
    ?? "";
  return [...binding.matchAll(/[A-Za-z_$][A-Za-z0-9_$]*/g)].map((match) => match[0] ?? "").filter(Boolean);
}

/**
 * Return whether the assertion call text in statement labels a case with one of the loop bindings or derived locals.
 * Looks for a whole-word match in argument three for binary assert calls or argument two otherwise, plus bare expected operands.
 *
 * @param statement - recognized assertion-chain text from a loop body
 * @param boundNames - loop bindings and derived local names accepted as case labels
 * @returns True when the assertion message or expected operand matches a label name; false otherwise.
 */
function hasLoopCaseLabel(statement: string, boundNames: ReadonlySet<string>): boolean {
  const argumentsList = assertionArguments(statement);
  const isBinaryAssert = /^assert\.(?:(?:not)?(?:strictEqual|deepStrictEqual|equal|deepEqual)|throws|rejects|match|doesNotMatch)\b/i.test(statement);
  const isExpect = /^expect\s*\(/.test(statement);
  const message = argumentsList[isBinaryAssert ? 2 : 1] ?? "";
  const matcher = isExpect ? statement.slice((matchingCloseParen(statement, statement.indexOf("(")) ?? statement.length) + 1) : "";
  const expected = isBinaryAssert ? argumentsList[1] ?? "" : isExpect ? assertionArguments(matcher)[0] ?? "" : "";
  return mentionsName(message, boundNames) || boundNames.has(expected.trim());
}

/**
 * Return comma-separated argument slices from statement's outer call; strings and comments must already be masked.
 * Nested delimiters stay within a slice.
 *
 * @param statement - masked call expression whose outer argument list is split
 * @returns Argument slices from the outer call (retaining an interior slice on an empty call), or an empty list if parentheses are unmatched.
 */
function assertionArguments(statement: string): string[] {
  const open = statement.indexOf("(");
  const close = matchingCloseParen(statement, open);
  if (open < 0 || close === undefined) {
    return [];
  }
  const argumentsList: string[] = [];
  let depth = 0;
  let start = open + 1;
  for (let index = start; index < close; index += 1) {
    const character = statement[index] ?? "";
    if ("([{".includes(character)) depth += 1;
    else if (")]}".includes(character)) depth -= 1;
    else if (character === "," && depth === 0) {
      argumentsList.push(statement.slice(start, index));
      start = index + 1;
    }
  }
  argumentsList.push(statement.slice(start, close));
  return argumentsList;
}

/**
 * Return whether segment has an accepted fixture iterable and a final non-ignored statement starting with a recognized assertion.
 * Switch, case, or default markers disqualify the loop; an assertion-bearing if disqualifies it unless matched as a fixture guard.
 *
 * @param source - masked source surrounding the loop for preceding declaration lookup
 * @param start - character offset in source where the loop keyword begins
 * @param segment - bounded loop text containing header and body
 * @returns True when the loop iterates an accepted fixture table safely and ends with a recognized assertion; false otherwise.
 */
function isFixtureLoop(source: string, start: number, segment: string): boolean {
  const parts = loopSegmentParts(segment);
  if (!parts || !hasFixtureIterable(source, start, parts.header)) {
    return false;
  }
  if (hasUnsafeFixtureLoopBranch(source.slice(0, start + parts.bodyBraceIndex + 1), parts.body)) {
    return false;
  }
  // A bare void-name marker can follow the terminal assertion without disqualifying the loop. A void-wrapped call still counts.
  const statements = parts.body.split(/[;\n]/).map((statement) => statement.trim()).filter((statement) => statement.length > 0 && statement !== "}" && !/^(?:break|continue)\b/.test(statement) && !/^void\s+[A-Za-z_$][A-Za-z0-9_$]*$/.test(statement));
  const lastStatement = statements[statements.length - 1] ?? "";
  return /^(?:assert\.[a-z]+\s*\(|expect\s*\(|[a-z][A-Za-z0-9_]*\.should(?:Be|Equal)?\s*\()/i.test(lastStatement);
}

/**
 * Splits a loop segment into header and body at the body-opening brace, walking past the header's balanced parentheses first
 * so that a destructured binding such as `for (const { name } of rows)` does not end the header at the destructuring brace.
 *
 * @param segment - bounded loop text beginning at the loop keyword
 * @returns Header slice, body interior slice, and body-brace offset, or undefined for braceless or unclosed headers.
 */
function loopSegmentParts(segment: string): { header: string; body: string; bodyBraceIndex: number } | undefined {
  const parenIndex = segment.indexOf("(");
  if (parenIndex === -1) {
    return undefined;
  }
  const headerCloseIndex = matchingHeaderCloseParen(segment, parenIndex);
  if (headerCloseIndex === undefined) {
    return undefined;
  }
  const bodyBraceIndex = segment.indexOf("{", headerCloseIndex);
  if (bodyBraceIndex === -1) {
    return undefined;
  }
  return { header: segment.slice(0, bodyBraceIndex), body: segment.slice(bodyBraceIndex + 1, segment.length - 1), bodyBraceIndex };
}

/**
 * Find the closing-parenthesis index for the loop-header opener at parenIndex in segment, counting nested parentheses.
 *
 * @param segment - loop text containing the header parentheses
 * @param parenIndex - offset of the header's opening parenthesis inside segment
 * @returns Closing-parenthesis offset in segment, or undefined if the outer group does not close before segment ends.
 */
function matchingHeaderCloseParen(segment: string, parenIndex: number): number | undefined {
  let depth = 0;
  for (let index = parenIndex; index < segment.length; index += 1) {
    const character = segment[index];
    if (character === "(") {
      depth += 1;
    } else if (character === ")") {
      depth -= 1;
      if (depth === 0) {
        return index;
      }
    }
  }
  return undefined;
}

/**
 * Return whether loop body contains a switch-like construct or an assertion-bearing if segment without a recognized fixture-membership guard.
 * Other if segments without assertions do not reject the fixture loop.
 *
 * @param sourceBeforeLoopBody - preceding source text supplying declarations for fixture guard lookup
 * @param body - loop body text checked for switch markers and conditional assertions
 * @returns True when an unsafe switch or unguarded assertion branch is found; false otherwise.
 */
function hasUnsafeFixtureLoopBranch(sourceBeforeLoopBody: string, body: string): boolean {
  if (/\bswitch\s*\(|\bcase\s|\bdefault\s*:/.test(body)) {
    return true;
  }
  for (const match of body.matchAll(/\bif\b/g)) {
    const start = match.index ?? 0;
    const segment = controlFlowSegment(body, start);
    const sourceBeforeCondition = `${sourceBeforeLoopBody}${body.slice(0, start)}`;
    if (hasAssertion(segment) && !isInvariantAssertionConditional(sourceBeforeCondition, sourceBeforeCondition.length, segment)) {
      return true;
    }
  }
  return false;
}

/**
 * Return whether header looks like an inline fixture iterable or names a recognized fixture constant or const-bound table.
 *
 * @param source - masked source providing preceding declarations for const-bound lookup
 * @param start - character offset in source where the loop begins
 * @param header - loop header text inspected for an inline or named fixture iterable
 * @returns True when the header iterates a recognized fixture iterable; false when no accepted shape was found.
 */
function hasFixtureIterable(source: string, start: number, header: string): boolean {
  if (/\bof\s*\[/.test(header) || /\bof\s+Object\.(?:entries|keys|values)\s*\(/.test(header)) {
    return true;
  }
  const iterableName = header.match(/\bof\s+([A-Za-z_$][A-Za-z0-9_$]*)\b/)?.[1] ?? "";
  return iterableName !== "" && (isFixtureConstantIterableName(iterableName) || hasConstBoundFixtureIterable(source.slice(0, start), iterableName));
}

/**
 * Return whether iterableName has fixture vocabulary and a const assignment in sourceBeforeLoop with an accepted initializer shape.
 * The assignment text must reach a semicolon at the end of the prefix; arrays, Object.entries/keys/values, or discovery calls qualify.
 *
 * @param sourceBeforeLoop - source prefix preceding the loop header
 * @param iterableName - identifier bound by the loop's `of` clause
 * @returns True when the identifier matches fixture vocabulary and an accepted const initializer; false otherwise.
 */
function hasConstBoundFixtureIterable(sourceBeforeLoop: string, iterableName: string): boolean {
  if (!isFixtureIterableName(iterableName)) {
    return false;
  }
  const assignment = sourceBeforeLoop.match(new RegExp(`\\bconst\\s+${escapeRegex(iterableName)}\\s*=\\s*([\\s\\S]*?);\\s*$`));
  const initializer = assignment?.[1]?.trim() ?? "";
  return initializer.startsWith("[") || /^Object\.(?:entries|keys|values)\s*\(/.test(initializer) || isFixtureDiscoveryCall(initializer);
}

/**
 * Check whether an identifier carries a recognized fixture-table suffix for the loop-exemption heuristic.
 *
 * @param name - identifier name from a loop iterable
 * @returns True when the name ends with an accepted fixture-table suffix; false otherwise.
 */
function isFixtureIterableName(name: string): boolean {
  return /(?:agents|cases|checks|entries|examples|fixtures|files|ids|paths|records|scenarios|scores|snapshots)$/i.test(name);
}

/**
 * Check whether an identifier uses only uppercase letters, digits and underscores and has a fixture suffix; no local declaration is required.
 *
 * @param name - identifier name from a loop iterable
 * @returns True when the name matches constant-case naming and a fixture suffix; false otherwise.
 */
function isFixtureConstantIterableName(name: string): boolean {
  return /^[A-Z0-9_]+$/.test(name) && isFixtureIterableName(name);
}

/**
 * Check whether initializer contains a call named glob, globSync, readdir, readdirSync, or beginning with discover, find or list.
 * This name heuristic does not verify where the function was declared or whether it discovers fixtures.
 *
 * @param initializer - trimmed initializer expression from a const fixture binding
 * @returns True when a recognized discovery call pattern appears in the initializer; false otherwise.
 */
function isFixtureDiscoveryCall(initializer: string): boolean {
  return /\b(?:glob|globSync|readdir|readdirSync|discover[A-Za-z0-9_$]*|find[A-Za-z0-9_$]*|list[A-Za-z0-9_$]*)\s*\(/.test(initializer);
}

/**
 * Check whether segment's condition matches the fixture-membership guard heuristic using source text before offset start.
 * The invariant heuristic checks text before the first opening brace as the condition; with no brace, the guard cannot qualify.
 *
 * @param source - preceding source text containing declarations visible before the conditional
 * @param start - character offset in source where the conditional segment starts
 * @param segment - conditional segment text beginning at `if`
 * @returns True when the condition matches the fixture-membership guard heuristic; false otherwise.
 */
function isInvariantAssertionConditional(source: string, start: number, segment: string): boolean {
  const condition = segment.slice(0, Math.max(0, segment.indexOf("{"))).trim();
  return isFixtureMembershipGuard(source.slice(0, start), condition);
}

/**
 * Check whether condition's first has/includes target is declared as a const with a new Set or array initializer in sourceBeforeCondition.
 *
 * @param sourceBeforeCondition - source prefix preceding the conditional statement
 * @param condition - conditional header text before the opening brace
 * @returns True when the guarded target is declared as a const Set or array; false when the target or declaration cannot be matched.
 */
function isFixtureMembershipGuard(sourceBeforeCondition: string, condition: string): boolean {
  const guardTarget = condition.match(/\b([A-Za-z_$][A-Za-z0-9_$]*)\.(?:has|includes)\s*\(/)?.[1] ?? "";
  if (!guardTarget) {
    return false;
  }
  return new RegExp(`\\bconst\\s+${escapeRegex(guardTarget)}\\s*=\\s*(?:new\\s+Set\\s*\\(|\\[)`).test(sourceBeforeCondition);
}

/**
 * Extract bounded control-flow text in masked source beginning at keyword offset start for assertion detection.
 * With no same-line body brace, returns the rest of that line; an unmatched brace limits the result to the header and opening brace.
 *
 * @param source - masked source text containing the control-flow construct
 * @param start - character offset in source where the control-flow keyword begins
 * @returns Bounded control-flow slice starting at the keyword offset.
 */
function controlFlowSegment(source: string, start: number): string {
  const lineEnd = source.indexOf("\n", start);
  const openBrace = controlFlowBodyBraceIndex(source, start, lineEnd);
  if (openBrace === undefined) {
    return source.slice(start, lineEnd === -1 ? source.length : lineEnd);
  }
  const closeBrace = matchingCloseBrace(source, openBrace);
  return source.slice(start, closeBrace === undefined ? openBrace + 1 : closeBrace + 1);
}

/**
 * In masked source, scan from the keyword offset start up to lineEnd for the first opening brace outside parentheses.
 *
 * @param source - masked source text being scanned
 * @param start - character offset of the control-flow keyword
 * @param lineEnd - end-of-line offset bounding the scan, or -1 to scan to the end of source
 * @returns Offset of the first body-opening brace outside parentheses, or undefined if none is found.
 */
function controlFlowBodyBraceIndex(source: string, start: number, lineEnd: number): number | undefined {
  const limit = lineEnd === -1 ? source.length : lineEnd;
  let parenDepth = 0;
  for (let index = start; index < limit; index += 1) {
    const character = source[index];
    if (character === "(") {
      parenDepth += 1;
    } else if (character === ")") {
      parenDepth = Math.max(0, parenDepth - 1);
    } else if (character === "{" && parenDepth === 0) {
      return index;
    }
  }
  return undefined;
}

/**
 * Find the closing-brace index for the opening-brace offset openBrace in masked source, to bound a loop or conditional body.
 *
 * @param source - masked source text containing the braced block
 * @param openBrace - offset of the opening brace in source
 * @returns Offset of the matching closing brace, or undefined when the braces never balance before source ends.
 */
function matchingCloseBrace(source: string, openBrace: number): number | undefined {
  let depth = 0;
  for (let index = openBrace; index < source.length; index += 1) {
    const character = source[index];
    if (character === "{") {
      depth += 1;
    } else if (character === "}") {
      depth -= 1;
      if (depth === 0) {
        return index;
      }
    }
  }
  return undefined;
}

/**
 * Exclude operations that can change a repeated read.
 * @param operand - Masked expression, excluding strings and comments.
 * @returns Whether evaluating it can change the next read of the same expression.
 */
function changesValue(operand: string): boolean {
  return /\+\+|--|(?<![!=<>])=(?!=|>)|\b(?:await|yield|delete|new)\b/.test(operand);
}

// Capture operands without surrounding whitespace or masked comments.
const ASSERT_EQUALITY = /\bassert\.(?:equal|strictEqual|deepEqual)\s*\(\s*([^,\n]+?)\s*,\s*([^,\n)]+?)\s*(?:,|\))/dg;
const EXPECT_EQUALITY = /\bexpect\s*\(\s*([^)]+?)\s*\)\s*\.\s*to(?:Be|Equal|StrictEqual)\s*\(\s*([^)]+?)\s*\)/dg;

/**
 * Check whether the test always passes because it asserts true or compares an expression with itself.
 *
 * @param masked - Test body with strings and comments hidden so example text cannot count as an assertion.
 * @param source - Original test body at the same offsets. String contents distinguish the two operands.
 * @param repeatedExpect - Comparison already checked against a bound Vitest assertion, when available.
 * @returns True when the test contains a supported trivial assertion.
 */
function hasTrivialAssertion(masked: string, source: string, repeatedExpect?: boolean): boolean {
  return /\bassert\.ok\s*\(\s*true\s*\)/.test(masked)
    || hasMatchingOperands(ASSERT_EQUALITY, masked, source)
    || (repeatedExpect ?? hasMatchingOperands(EXPECT_EQUALITY, masked, source));
}

/**
 * Locate equality calls in executable code, then compare what the test actually passed on each side.
 *
 * @param pattern - Supported assertion form, with a capture group for each operand.
 * @param masked - Executable test text with positions preserved.
 * @param source - Original test text at the same offsets as the masked body.
 * @returns True when an assertion repeats an operand.
 */
function hasMatchingOperands(pattern: RegExp, masked: string, source: string): boolean {
  for (const match of masked.matchAll(pattern)) {
    const [, actualRange, expectedRange] = match.indices ?? [];
    // Only a call with both operands can support a self-comparison finding.
    if (actualRange && expectedRange) {
      const actualOperand = source.slice(...actualRange).trim();
      // A missing argument cannot establish which values the test compares.
      if (actualOperand && actualOperand === source.slice(...expectedRange).trim() && !changesValue(masked.slice(...actualRange))) return true;
    }
  }
  return false;
}

/**
 * Find `const mockX = vi.fn(...)` declarations whose binding appears only once in the body,
 * because that single occurrence is the declaration itself and the mock is never wired in.
 *
 * @param source - masked test body scanned for mock variable declarations and references
 * @returns Unused mock variable names for `test-quality.unused-mock` to anchor on.
 */
function unusedMockVariables(source: string): string[] {
  const names: string[] = [];
  for (const match of source.matchAll(/\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:(?:vi|jest)\.fn|sinon\.stub|createMock|mock)\s*\(/g)) {
    const name = match[1] ?? "";
    if (name) {
      const escaped = escapeRegex(name);
      if (countMatches(source, new RegExp(`(?<![\\w$])${escaped}(?![\\w$])`, "g")) <= 1) {
        names.push(name);
      }
    }
  }
  return names;
}

const GLOBAL_STATE_WRITE = /\b(?:process\.env\.\w+|globalThis\.[\w$]+|Date\.now|Math\.random)\s*=(?!=|>)/;

/**
 * Names the shared setting that a write can change.
 * @param node - assignment or delete target
 * @returns The shared property name when the source identifies it.
 */
function stateName(node: Expression): string | undefined {
  if (!syntax.isPropertyAccessExpression(node)) return undefined;
  const owner = node.expression;
  if (syntax.isPropertyAccessExpression(owner) && syntax.isIdentifier(owner.expression) && owner.expression.text === "process" && owner.name.text === "env") return 'process.env.' + node.name.text;
  if (!syntax.isIdentifier(owner)) return undefined;
  const name = owner.text + '.' + node.name.text;
  return owner.text === "globalThis" || ["process.env", "Math.random", "Date.now"].includes(name) ? name : undefined;
}

/**
 * Looks only at direct cleanup statements, because a nested function or conditional might never run.
 * @param body - callback body or finally block
 * @returns Shared properties explicitly deleted or assigned a saved value.
 */
function restoredState(body: Node): Set<string> {
  const expressions = syntax.isBlock(body)
    ? body.statements.filter(syntax.isExpressionStatement).map(statement => statement.expression)
    : [body];
  return new Set(expressions.map(resetName).filter((name): name is string => name !== undefined));
}

/**
 * Identifies the target of a delete or assignment from a saved value.
 * @param expression - proposed restoration expression
 * @returns Its known state name, if the expression performs a reset.
 */
function resetName(expression: Node): string | undefined {
  if (syntax.isDeleteExpression(expression)) return stateName(expression.expression);
  if (!syntax.isBinaryExpression(expression) || expression.operatorToken.kind !== syntax.SyntaxKind.EqualsToken) return undefined;
  const saved = expression.right;
  return syntax.isIdentifier(saved) || syntax.isPropertyAccessExpression(saved) || syntax.isElementAccessExpression(saved) ? stateName(expression.left) : undefined;
}

/**
 * Identifies the lexical scope where a suite actually registers its hooks.
 * @param scope - syntax ancestor of a test
 * @returns The file or suite's direct statements, because a hook registered in a sibling suite cannot protect this test.
 */
function suiteStatements(scope: Node): readonly import("typescript").Statement[] {
  if (syntax.isSourceFile(scope)) return scope.statements;
  if (!syntax.isBlock(scope) || !syntax.isFunctionLike(scope.parent)) return [];
  const registration = scope.parent.parent;
  return syntax.isCallExpression(registration) && /^(?:describe|suite|context)(?:\.(?:only|skip))?$/.test(registration.expression.getText()) ? scope.statements : [];
}

/**
 * Searches each enclosing suite because nested tests also run their parent suites' per-test hooks.
 * @param callback - test function whose registration determines the suite
 * @returns Names directly reset by a registered afterEach hook.
 */
function registeredRestorations(callback: Node): Set<string> {
  const restored = new Set<string>();
  for (let scope: Node | undefined = callback.parent; scope; scope = scope.parent) {
    for (const statement of suiteStatements(scope)) {
      if (!syntax.isExpressionStatement(statement) || !syntax.isCallExpression(statement.expression)) continue;
      const call = statement.expression;
      if (!syntax.isIdentifier(call.expression) || call.expression.text !== "afterEach" || isImportedCalleeShadowed(call, "afterEach")) continue;
      const hook = call.arguments[0];
      if (hook && (syntax.isArrowFunction(hook) || syntax.isFunctionExpression(hook))) {
        for (const name of restoredState(hook.body)) restored.add(name);
      }
    }
  }
  return restored;
}

/**
 * Walks the write's enclosing statements because a finally before an unrelated write cannot restore it.
 * @param write - assignment in the test
 * @param name - shared property being assigned
 * @param callback - test callback that bounds the walk
 * @param hooks - names restored by per-test hooks
 * @returns True if this occurrence has a matching cleanup.
 */
function writeIsRestored(write: import("typescript").BinaryExpression, name: string, callback: Node, hooks: Set<string>): boolean {
  /**
   * Checks a cleanup for an exact property or a saved copy of the environment.
   * @param names - settings restored at one site
   * @returns True when cleanup includes this write.
   */
  const covers = (names: Set<string>): boolean => names.has(name) || (name.startsWith("process.env.") && names.has("process.env"));
  if (covers(hooks)) return true;
  for (let node: Node = write; node !== callback; node = node.parent) {
    if (syntax.isTryStatement(node.parent) && node.parent.finallyBlock) {
      const cleanup = node.parent.finallyBlock;
      const protectedWrite = node === cleanup
        ? write.parent.parent === cleanup && resetName(write) === name
        : covers(restoredState(cleanup));
      if (protectedWrite) return true;
    }
    // An assignment immediately followed by try has no intervening statement that could skip its finally.
    if (syntax.isExpressionStatement(node) && node.expression === write && syntax.isBlock(node.parent)) {
      const next = node.parent.statements[node.parent.statements.indexOf(node) + 1];
      if (next && syntax.isTryStatement(next) && next.finallyBlock && covers(restoredState(next.finallyBlock))) return true;
    }
  }
  return false;
}

/**
 * Checks the callback's own assignments against the cleanup that runs for the test.
 * @param block - test callback and its masked source
 * @returns True when a shared property assignment lacks a matching per-test restoration.
 */
function hasGlobalStateMutation(block: FunctionBlock): boolean {
  if (!GLOBAL_STATE_WRITE.test(block.codeBody)) return false;
  const callback = block.callableNode;
  if (!callback || !(syntax.isArrowFunction(callback) || syntax.isFunctionExpression(callback))) return true;
  const hooks = registeredRestorations(callback);
  /**
   * Stops at the first write that the test leaves behind.
   * @param node - syntax subtree in the test
   * @returns True for an unprotected write or undefined to continue the walk.
   */
  const unprotected = (node: Node): true | undefined => {
    if (syntax.isFunctionLike(node) && !runsInsideTest(node)) return undefined;
    if (syntax.isBinaryExpression(node) && node.operatorToken.kind === syntax.SyntaxKind.EqualsToken) {
      const name = stateName(node.left);
      if (name && !writeIsRestored(node, name, callback, hooks)) return true;
    }
    return node.forEachChild(unprotected);
  };
  return unprotected(callback.body) ?? false;
}

/**
 * Identify a nested function whose caller runs it immediately. Merely constructing a generator leaves its body dormant.
 * @param node - nested function-like syntax
 * @returns True for a directly invoked function or the executor passed to the built-in Promise constructor.
 */
function runsInsideTest(node: Node): boolean {
  if (!(syntax.isArrowFunction(node) || syntax.isFunctionExpression(node)) || node.asteriskToken) return false;
  let callable: Node = node;
  while (syntax.isParenthesizedExpression(callable.parent)) callable = callable.parent;
  const parent = callable.parent;
  if (syntax.isCallExpression(parent)) return parent.expression === callable;
  if (!syntax.isNewExpression(parent) || parent.arguments?.[0] !== callable || !syntax.isIdentifier(parent.expression) || parent.expression.text !== "Promise") return false;
  const source = parent.getSourceFile();
  return !isImportedCalleeShadowed(parent, "Promise") && !source.statements.some(statement => statementBindsName(statement, "Promise"))
    && !importAliases(source).has("Promise");
}
