// Runs per-line and multi-line catch checks over each TypeScript or JavaScript source file during analysis.
//
// Evaluates enabled line-level rule families in a fixed order so finding lists stay deterministic across runs:
// - security and modernisation regex passes, type-safety checks, reliability checks, and variable naming;
// - dead-code passes (`analyseUnusedImports`, `analyseUnreachable`) are scheduled separately by `analyser.ts`.
import { createRequire } from "node:module";
import type { CommentRecord } from "./comment-scanner.ts";
import { ruleEnabled, ruleSeverity } from "./config.ts";
import { type SourceFile } from "./discovery.ts";
import { finding } from "./findings-helpers.ts";
import { pushIdentifierQualityAt, pushShortVariableAt } from "./naming-pushers.ts";
import { codeLineFlags, type ParsedScript } from "./parsed-script.ts";
import { ruleDescriptors } from "./rules.ts";
import { analyseReliabilityLine, analyseSwallowedCatches, analyseDoubleCasts, analyseTsDirectives, analyseTypeSafetyLine, analyseUselessCatches } from "./safety-rules.ts";
import { analyseSecurityFlowLine, fixedRedirectLines, isImportedCalleeShadowed } from "./security-flow-rules.ts";
import { unwrap } from "./security-rubric-scopes.ts";
import { codeLineForMatching } from "./source-text.ts";
import type { Config, Finding, Pillar, Severity } from "./types.ts";

// TypeScript is CommonJS at runtime; literal guards only walk the shared parse (ADR-012).
const require = createRequire(import.meta.url);
const typescriptSyntax = require("typescript") as typeof import("typescript");

type TsSourceFile = import("typescript").SourceFile;
type TsNode = import("typescript").Node;
type TsExpression = import("typescript").Expression;
type MarkupDefinition = import("typescript").VariableDeclaration | import("typescript").ParameterDeclaration | import("typescript").FunctionDeclaration;

// Descriptor for one regex-backed line rule. `pattern` is the cheap test and `globalPattern`
// (optional) is used when the rule needs all matches for emission, not just the first hit.
interface LineRuleCheck {
  ruleId: string;
  pattern: RegExp;
  globalPattern?: RegExp;
  message: string;
  severity: Severity;
  pillar: Pillar;
}

/*
 * Per-line scratch state shared across every line rule in a single pass. `codeLine` is the
 * comment-masked variant - checks that must stay stable against literal content operate on it.
 */
interface LineRuleContext {
  file: SourceFile;
  line: string;
  codeLine: string;
  // Full masked source as one array per line, indexed 0-based. Exposed so per-line rules that need
  // forward look-ahead (for-of body brace-balancing in `pushVariableNameFindings`) can scan beyond
  // the current line without re-splitting the source.
  codeLines: readonly string[];
  // One flag per line, true where it carries code; the for-of body span counts only these lines.
  isCodeLine: readonly boolean[];
  lineNumber: number;
  config: Config;
  findings: Finding[];
  // 1-based lines whose only `.innerHTML =` assignments have local evidence for safe markup.
  fixedInnerHtmlLines: ReadonlySet<number>;
  localRedirectLines: ReadonlySet<number> | undefined;
  evalCallLines: EvalCallLines;
  // 1-based lines inside `declare global { ... }`.
  globalDeclarationLines: ReadonlySet<number>;
  // Facts from one syntax walk: weak-crypto hashes to exempt, and the document.write and string-timer lines that replace those line patterns.
  sinkFacts: SecuritySinkFacts;
  codeChecks: LineRuleCheck[];
  literalChecks: LineRuleCheck[];
  variables: RegExp;
  gates: LineRuleGates;
}

// What the syntax tree shows about `eval` and Function-constructor calls that a line pattern cannot see.
interface EvalCallLines {
  // 1-based lines whose calls all take fixed strings or substitution-free templates.
  fixed: ReadonlySet<number>;
  // 1-based lines that call `eval` on a window, also behind brackets or a type assertion as in `(window as any).eval(code)`.
  onWindow: ReadonlySet<number>;
}

const CODE_LINE_CHECKS = codeLineChecks();
const LITERAL_LINE_CHECKS = literalLineChecks();
const VARIABLE_DECLARATIONS = /\b(?:const|let|for\s*\(\s*const|for\s*\(\s*let)\s+([A-Za-z_$][A-Za-z0-9_$]*)/g;

// Per-file rule-family switches. They avoid re-running helpers when every rule they emit is disabled.
interface LineRuleGates {
  shouldRunTypeSafety: boolean;
  shouldRunReliability: boolean;
  shouldRunStringTimer: boolean;
  shouldRunSecurityFlow: boolean;
  shouldRunVariableNaming: boolean;
  shouldRunUselessCatch: boolean;
  shouldRunSwallowedCatch: boolean;
}

const TYPE_SAFETY_RULE_IDS = [
  "modernisation.double-cast",
  "modernisation.non-null-assertion",
  "waste.exported-any",
] as const;

const RELIABILITY_RULE_IDS = [
  "security.async-foreach",
  "security.throw-non-error",
] as const;

const SECURITY_FLOW_LINE_RULE_IDS = [
  "security.dynamic-regexp",
  "security.open-redirect-candidate",
  "security.path-traversal-candidate",
  "security.ssrf-candidate",
] as const;

const VARIABLE_NAMING_RULE_IDS = [
  "naming.identifier-quality",
  "naming.short-variable",
] as const;

/**
 * Run per-line checks and multi-line catch detectors when their rules are enabled.
 * The analyser schedules analyseUnusedImports and analyseUnreachable separately to preserve stable finding order.
 *
 * @param file - Source file used to attribute findings.
 * @param source - Original source text used by literal and catch checks.
 * @param codeSource - Masked source text used for code matching.
 * @param config - Rule switches and tracking tokens for the enabled checks.
 * @param findings - Collector for line and catch findings.
 * @param comments - Comments identified by the shared whole-file scan.
 * @param parsed - Optional syntax tree. Literal guards use text behavior when the parse is absent or has diagnostics.
 * @returns Nothing. Appends findings and resets the shared variable matcher before checking each line.
 */
export function analyseLineRules(file: SourceFile, source: string, codeSource: string, config: Config, findings: Finding[], comments: readonly CommentRecord[], parsed?: ParsedScript): void {
  const syntax = parsed?.diagnostics.length === 0 ? parsed.sourceFile : undefined;
  const sourceLines = source.split(/\r?\n/);
  const codeLines = codeSource.split(/\r?\n/);
  const gates: LineRuleGates = {
    shouldRunTypeSafety: TYPE_SAFETY_RULE_IDS.some((ruleId) => ruleEnabled(config, ruleId)),
    shouldRunReliability: RELIABILITY_RULE_IDS.some((ruleId) => ruleEnabled(config, ruleId)),
    shouldRunStringTimer: ruleEnabled(config, "security.string-timer"),
    shouldRunSecurityFlow: SECURITY_FLOW_LINE_RULE_IDS.some((ruleId) => ruleEnabled(config, ruleId)),
    shouldRunVariableNaming: VARIABLE_NAMING_RULE_IDS.some((ruleId) => ruleEnabled(config, ruleId)),
    shouldRunUselessCatch: ruleEnabled(config, "waste.useless-catch"),
    shouldRunSwallowedCatch: ruleEnabled(config, "waste.swallowed-catch"),
  };
  const context: LineRuleContext = {
    file,
    line: "",
    codeLine: "",
    codeLines,
    isCodeLine: gates.shouldRunVariableNaming ? codeLineFlags(source, parsed) : [],
    lineNumber: 0,
    config,
    findings,
    fixedInnerHtmlLines: ruleEnabled(config, "security.inner-html") ? fixedInnerHtmlAssignmentLines(sourceLines, syntax) : new Set(),
    localRedirectLines: syntax && ruleEnabled(config, "security.open-redirect-candidate") && /\.(?:redirect|assign|replace|href)\b/.test(source)
      && !/\r(?!\n)|[\u2028\u2029]/.test(source) ? fixedRedirectLines(syntax) : undefined,
    evalCallLines: findEvalCallLines(ruleEnabled(config, "security.eval-call") || ruleEnabled(config, "security.new-function") ? syntax : undefined),
    globalDeclarationLines: ruleEnabled(config, "modernisation.var-declaration") ? globalAugmentationLines(syntax) : new Set(),
    sinkFacts: securitySinkFacts(syntax, config),
    codeChecks: CODE_LINE_CHECKS.filter((check) => ruleEnabled(config, check.ruleId)),
    literalChecks: LITERAL_LINE_CHECKS.filter((check) => ruleEnabled(config, check.ruleId)),
    variables: VARIABLE_DECLARATIONS,
    gates,
  };
  sourceLines.forEach((line, index) => {
    context.line = line;
    context.codeLine = codeLines[index] ?? codeLineForMatching(line);
    context.lineNumber = index + 1;
    context.variables.lastIndex = 0;
    analyseLineRuleContext(context);
  });

  if (ruleEnabled(config, "modernisation.ts-comment-without-rationale")) {
    analyseTsDirectives({ file, source, sourceLines, comments }, findings, config.trackingTokens);
  }
  if (ruleEnabled(config, "modernisation.double-cast")) {
    analyseDoubleCasts(file, comments, codeLines, syntax, findings);
  }
  if (gates.shouldRunUselessCatch) {
    analyseUselessCatches(file, codeSource, findings);
  }
  if (gates.shouldRunSwallowedCatch) {
    analyseSwallowedCatches(file, source, codeSource, findings, config.trackingTokens);
  }
}

/**
 * Runs per-line checks using the current line and rule gates in the supplied context.
 *
 * @param context - Per-line scratch state holding the current line, rule gates, and findings array.
 * @returns Nothing. Appends matches to the context's findings in stable order so that emission is repeatable.
 */
function analyseLineRuleContext(context: LineRuleContext): void {
  if (context.gates.shouldRunTypeSafety) {
    analyseTypeSafetyLine(context.file, context.codeLine, context.lineNumber, context.findings);
  }
  if (context.gates.shouldRunReliability) {
    analyseReliabilityLine(context.file, context.codeLine, context.lineNumber, context.findings);
  }
  if (context.gates.shouldRunStringTimer) {
    pushStringTimerFinding(context);
  }
  if (context.gates.shouldRunSecurityFlow) {
    analyseSecurityFlowLine(context.file, context.codeLine, context.lineNumber, context.findings, context.localRedirectLines);
  }
  pushPatternCheckFindings(context);
  if (context.gates.shouldRunVariableNaming) {
    pushVariableNameFindings(context);
  }
}

// Each pattern check's advice is its catalogue remediation, carried on the finding so every output shows it.
const PATTERN_CHECK_REMEDIATION = new Map(ruleDescriptors().map((descriptor) => [descriptor.ruleId, descriptor.remediation]));

/**
 * Code-shape rules that must match against the masked code without comment or literal noise.
 *
 * @returns The eval, Function-constructor, innerHTML, and document.write security checks.
 */
function codeLineChecks(): LineRuleCheck[] {
  return [
    { ruleId: "security.eval-call", pattern: /(?<![\w$]|(?<!\.\.)\.)eval\s*\((?!\s*\))|(?:[Ww]indow|\b(?:globalThis|global|self|top|parent|win|defaultView))[!?]?\.eval\s*\(/, message: "eval() executes dynamic code.", severity: "error", pillar: "security" },
    { ruleId: "security.new-function", pattern: /\bnew\s+Function\s*\(|(?:^|[=(:,])\s*Function\s*\(/, message: "Function constructor executes dynamic code.", severity: "error", pillar: "security" },
    { ruleId: "security.inner-html", pattern: /\.innerHTML\s*=(?!=)(?!\s*(?:""|''))|\bdangerouslySetInnerHTML\s*=(?!=)|(?<!\.)\bdangerouslySetInnerHTML\s*:/, message: "HTML injection sink can introduce XSS.", severity: "warning", pillar: "security" },
    { ruleId: "security.document-write", pattern: /\bdocument\.write\s*\(/, message: "document.write() can introduce injection risks.", severity: "warning", pillar: "security" },
  ];
}

/**
 * Rules that need to see the raw line including literals, such as "javascript:" URLs and "md5" matches.
 * Global patterns are generated via withGlobalPattern so global-match operations stay safe.
 *
 * @returns Security, maintainability, and modernisation line checks with global patterns attached.
 */
function literalLineChecks(): LineRuleCheck[] {
  const checks: LineRuleCheck[] = [
    { ruleId: "security.weak-crypto", pattern: /\bcreateHash\s*\(\s*["'](?:md5|sha1)["']|\bcreateHmac\s*\(\s*["']md5["']|\bcreateCipher\s*\(|\b(?:secureProtocol|minVersion|maxVersion)\s*:\s*["'](?:SSLv2_method|SSLv3_method|TLSv1(?:_method)?|TLSv1\.1)["']/i, message: "Weak cryptographic primitive is used.", severity: "warning", pillar: "security" },
    { ruleId: "security.disabled-tls-verification", pattern: /\b(?:process\.env\.)?NODE_TLS_REJECT_UNAUTHORIZED\b\s*=\s*["']0["']|\brejectUnauthorized\s*:\s*false\b/i, message: "TLS certificate verification is disabled.", severity: "error", pillar: "security" },
    { ruleId: "security.javascript-url", pattern: /(["'`])\s*javascript\s*:(?!\s+URLs?\b)(?!\s*\1(?!\s*(?:\+|\.\s*concat\s*\()))/i, message: "javascript: URL literal can execute script.", severity: "error", pillar: "security" },
    { ruleId: "security.sql-concatenation", pattern: /\b(?:query|execute|raw|prepare)\s*\(\s*(?:`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{|"[^"]*(?:SELECT|INSERT|UPDATE|DELETE)[^"]*"\s*\+|'[^']*(?:SELECT|INSERT|UPDATE|DELETE)[^']*'\s*\+)/i, message: "SQL text is composed with runtime string interpolation.", severity: "warning", pillar: "security" },
    { ruleId: "modernisation.date-now-candidate", pattern: /\bnew\s+Date\s*\(\s*\)\s*\.getTime\s*\(\s*\)|\bNumber\s*\(\s*new\s+Date\s*\(\s*\)\s*\)/, message: "Current-time expression can use Date.now().", severity: "advisory", pillar: "modernisation" },
    { ruleId: "waste.any-type", pattern: /:\s*any\b|as\s+any\b/, message: "any weakens TypeScript's type guarantees.", severity: "warning", pillar: "maintainability" },
    { ruleId: "modernisation.var-declaration", pattern: /\bvar\s+[A-Za-z_$]/, message: "var declaration should usually be let or const.", severity: "advisory", pillar: "modernisation" },
  ];
  return checks.map(withGlobalPattern);
}

/**
 * Copies the supplied line check with a global pattern so that scans can advance past rejected matches.
 * Reuses an already-global pattern; otherwise adds the g flag to a copy and keeps the original pattern on the check.
 *
 * @param check - Line rule descriptor whose pattern is copied or reused as a global regular expression.
 * @returns Copy of the check with `globalPattern` populated.
 */
function withGlobalPattern(check: LineRuleCheck): LineRuleCheck {
  return {
    ...check,
    globalPattern: check.pattern.flags.includes("g") ? check.pattern : new RegExp(check.pattern.source, `${check.pattern.flags}g`),
  };
}

/**
 * Flags candidate browser timer calls with string callbacks and execScript calls with string arguments.
 *
 * @param context - supplies the masked line to check, its report location, and the findings array to update
 * @returns - returns nothing. Appends a stable security.string-timer finding when the line matches.
 */
function pushStringTimerFinding(context: LineRuleContext): void {
  const timerLines = context.sinkFacts.stringTimerLines;
  if (timerLines ? timerLines.has(context.lineNumber) : stringTimerCandidate(context.codeLine)) {
    context.findings.push(finding({ ruleId: "security.string-timer", message: "Timer callback is provided as a string.", file: context.file, line: context.lineNumber, severity: "warning", pillar: "security" }));
  }
}

/**
 * Runs enabled code and literal checks for the current line, skipping exempt eval, innerHTML, and literal matches.
 * Literal checks reset and advance shared regex state so that scanning can continue past masked or exempt match starts.
 *
 * @param context - Per-line state providing enabled checks, the raw and masked lines, and the findings target.
 * @returns Nothing. Appends one stable finding per matched rule to `context.findings` using configured or default severity.
 */
function pushPatternCheckFindings(context: LineRuleContext): void {
  for (const check of context.codeChecks) {
    if ((check.ruleId === "security.eval-call" || check.ruleId === "security.new-function") && context.evalCallLines.fixed.has(context.lineNumber)) {
      continue;
    }
    if (check.ruleId === "security.inner-html" && isFixedInnerHtmlLine(context)) {
      continue;
    }
    const writeLines = check.ruleId === "security.document-write" ? context.sinkFacts.documentWriteLines : undefined;
    const isWindowEval = check.ruleId === "security.eval-call" && context.evalCallLines.onWindow.has(context.lineNumber);
    if (writeLines ? writeLines.has(context.lineNumber) : isWindowEval || check.pattern.test(context.codeLine)) {
      context.findings.push(finding({ ruleId: check.ruleId, message: check.message, file: context.file, line: context.lineNumber, severity: ruleSeverity(context.config, check.ruleId, check.severity), pillar: check.pillar, remediation: PATTERN_CHECK_REMEDIATION.get(check.ruleId) }));
    }
  }
  for (const check of context.literalChecks) {
    const isExemptMatch = literalCheckExemption(check.ruleId, context);
    if (rawPatternStartsInCode(context.line, context.codeLine, check.globalPattern ?? check.pattern, isExemptMatch)) {
      context.findings.push(finding({ ruleId: check.ruleId, message: check.message, file: context.file, line: context.lineNumber, severity: ruleSeverity(context.config, check.ruleId, check.severity), pillar: check.pillar, remediation: PATTERN_CHECK_REMEDIATION.get(check.ruleId) }));
    }
  }
}

/**
 * Selects a match-index exemption predicate for the current line when the rule supports exemptions.
 * TLS matches are exempt inside recognized deep-equality assertions; JavaScript URL literals next to equality operators are exempt.
 * SQL is exempt when it inserts only quoted identifiers, and `var` is exempt inside `declare global`.
 *
 * @param ruleId - Rule identifier being evaluated on the current line.
 * @param context - Per-line state supplying masked lines, raw line text, and line number.
 * @returns Predicate testing whether a match at a column index is exempt, or undefined when the rule has no exemption.
 */
function literalCheckExemption(ruleId: string, context: LineRuleContext): ((index: number) => boolean) | undefined {
  // Only inert `rejectUnauthorized: false` config literals inside deep-equality assertions are exempt; live env assignments stay flagged.
  if (ruleId === "security.disabled-tls-verification") {
    return (index: number) => /^rejectUnauthorized\s*:\s*false\b/i.test(context.line.slice(index))
      && isInsideDeepEqualityAssertion(context.codeLines, context.lineNumber - 1, index);
  }
  if (ruleId === "security.javascript-url") {
    return (index: number) => isComparisonOperandLiteral(context.line, index);
  }
  // An MD5 or SHA-1 createHash whose names show a checksum or content identifier, and no security use, stays quiet.
  if (ruleId === "security.weak-crypto") {
    return (index: number) => context.sinkFacts.nonSecurityWeakHashStarts.has(`${context.lineNumber}:${index}`);
  }
  if (ruleId === "security.sql-concatenation") {
    return (index: number) => insertsOnlyQuotedIdentifiers(context.line.slice(index));
  }
  // Only `var` puts a declared name on `globalThis`, so `let` or `const` would break the typing.
  if (ruleId === "modernisation.var-declaration") {
    return () => context.globalDeclarationLines.has(context.lineNumber);
  }
  return undefined;
}

/**
 * Checks for SQL whose only runtime parts are quoted table or column names, such as `DELETE FROM ${mysql.escapeId(table)}`.
 * A driver cannot bind a name as a parameter, so quoting is the safe way to insert one. Inside a text such as `'${quoteName(name)}'` the
 * value can still end that text, because such a helper escapes another kind of quote.
 *
 * @param call - source line from the start of the query call
 * @returns True when one template on this line is the whole statement and every insertion is one call to an identifier-quoting helper.
 */
function insertsOnlyQuotedIdentifiers(call: string): boolean {
  const template = /^\w+\s*\(\s*`([^`]*)`\s*[,)]/.exec(call)?.[1] ?? "";
  const insertions = [...template.matchAll(/\$\{([^}]*)\}/g)].map((match) => match[1] ?? "");
  // The text before an insertion inside a SQL string has an odd number of single quotes. The insertions themselves do not count.
  const texts = template.split(/\$\{[^}]*\}/);
  const isInsideText = texts.slice(0, -1).some((_, index) => texts.slice(0, index + 1).join("").split("'").length % 2 === 0);
  return insertions.length > 0 && !isInsideText && insertions.every((insertion) => /^\s*(?:[\w$]+\.)*(?:escape|quote)(?:Path|Identifiers?|Id|Name|Table(?:Name)?|Column(?:Name)?)\([^()]*\)\s*$/.test(insertion));
}

/**
 * Collects the lines of top-level `declare global { ... }` blocks.
 *
 * @param syntax - Clean TypeScript syntax tree, or undefined when the file did not parse.
 * @returns 1-based line numbers, or empty when the file has no such block or uses non-LF line breaks.
 */
function globalAugmentationLines(syntax: TsSourceFile | undefined): Set<number> {
  const lines = new Set<number>();
  if (!syntax?.text.includes("declare global") || /\r(?!\n)|[\u2028\u2029]/.test(syntax.text)) {
    return lines;
  }
  for (const statement of syntax.statements) {
    if ((statement.flags & typescriptSyntax.NodeFlags.GlobalAugmentation) === 0) {
      continue;
    }
    const lastLine = syntax.getLineAndCharacterOfPosition(statement.getEnd()).line + 1;
    for (let line = syntax.getLineAndCharacterOfPosition(statement.getStart()).line + 1; line <= lastLine; line += 1) {
      lines.add(line);
    }
  }
  return lines;
}

/**
 * Checks whether the raw source line has an equality or inequality operator beside the literal starting at index.
 * This lets the URL rule exempt defensive checks such as `href === 'javascript:void(0)'`.
 *
 * @param rawLine - Unmasked source line containing the matched literal.
 * @param index - Zero-based column where the opening quote of the literal starts.
 * @returns True when an equality or inequality operator precedes or follows the literal; otherwise false.
 */
function isComparisonOperandLiteral(rawLine: string, index: number): boolean {
  if (/[=!]==?\s*$/.test(rawLine.slice(0, index))) {
    return true;
  }
  const quote = rawLine[index] ?? "";
  let position = index + 1;
  // Skip escaped quotes so the operator check on the right starts after the whole literal.
  while (position < rawLine.length && rawLine[position] !== quote) {
    position += rawLine[position] === "\\" ? 2 : 1;
  }
  return /^\s*[=!]==?(?!=)/.test(rawLine.slice(position + 1));
}

const WINDOW_NAME = /[Ww]indow$|^(?:globalThis|win|defaultView)$/;
// These name a window on their own or as a part of one. A syntax tree or a scope has a `parent` too, and an interpreter calls its `eval`.
const WINDOW_LINK_NAME = /^(?:global|self|top|parent)$/;

/**
 * Tells whether an expression is a browser window or the global object, going by its name.
 * Brackets and type assertions are looked through, and one side of a choice such as `window || global` is enough.
 *
 * @param receiver - Expression whose `eval` method is called.
 * @returns True for names such as `window`, `parent`, `frame.contentWindow` and `window["parent"]`; false for other objects, such as `redis` and `node.parent`.
 */
function isWindowObject(receiver: TsNode): boolean {
  const owner = unwrap(receiver);
  if (typescriptSyntax.isConditionalExpression(owner)) {
    return isWindowObject(owner.whenTrue) || isWindowObject(owner.whenFalse);
  }
  if (typescriptSyntax.isBinaryExpression(owner)) {
    return isWindowObject(owner.left) || isWindowObject(owner.right);
  }
  const isFixedKey = typescriptSyntax.isElementAccessExpression(owner) && typescriptSyntax.isStringLiteralLike(owner.argumentExpression);
  if (typescriptSyntax.isPropertyAccessExpression(owner) || isFixedKey) {
    const name = typescriptSyntax.isPropertyAccessExpression(owner) ? owner.name.text : (owner.argumentExpression as import("typescript").StringLiteralLike).text;
    return WINDOW_NAME.test(name) || (WINDOW_LINK_NAME.test(name) && isWindowObject(owner.expression));
  }
  return typescriptSyntax.isIdentifier(owner) && (WINDOW_NAME.test(owner.text) || WINDOW_LINK_NAME.test(owner.text));
}

/**
 * Collects the lines where every eval call and Function constructor takes only strings or substitution-free templates, and those
 * that call eval on a window. Any other argument prevents the exemption even when a fixed call shares that line.
 *
 * @param syntax - Clean TypeScript syntax tree, or undefined to preserve text-based checks on missing or incompatible parses.
 * @returns 1-based line numbers of both kinds, or empty sets when syntax is undefined or uses non-LF line breaks.
 */
function findEvalCallLines(syntax: TsSourceFile | undefined): EvalCallLines {
  const fixed = new Set<number>();
  const dynamic = new Set<number>();
  const onWindow = new Set<number>();
  // Keep text fallback when parser line boundaries differ from the LF-based finding locations.
  if (syntax === undefined || !/\b(?:eval|Function)\s*\(/.test(syntax.text) || /\r(?!\n)|[\u2028\u2029]/.test(syntax.text)) {
    return { fixed, onWindow };
  }
  /**
   * Records fixed and dynamic calls in the supplied syntax subtree so a literal call cannot hide a dynamic call on the same line.
   *
   * @param node - AST node to inspect and traverse recursively.
   * @returns Nothing. Adds each matching line number to the applicable enclosing sets.
   */
  const visit = (node: TsNode): void => {
    if (typescriptSyntax.isCallExpression(node) || typescriptSyntax.isNewExpression(node)) {
      const callee = node.expression;
      const name = typescriptSyntax.isIdentifier(callee) ? callee
        : typescriptSyntax.isPropertyAccessExpression(callee) ? callee.name : undefined;
      if (name?.text === "eval" || name?.text === "Function") {
        const line = syntax.getLineAndCharacterOfPosition(name.getStart(syntax)).line + 1;
        const codeStrings = node.arguments ?? [];
        const isFixed = codeStrings.length > 0 && codeStrings.every(typescriptSyntax.isStringLiteralLike);
        (isFixed ? fixed : dynamic).add(line);
        if (name.text === "eval" && typescriptSyntax.isPropertyAccessExpression(callee) && isWindowObject(callee.expression)) {
          onWindow.add(line);
        }
      }
    }
    node.forEachChild(visit);
  };
  syntax.forEachChild(visit);
  return { fixed: new Set([...fixed].filter((line) => !dynamic.has(line))), onWindow };
}

/**
 * Determines whether the current line in context can skip security.inner-html.
 * The line must be in the fixed-assignment set, which leaves out any line that also writes unknown markup.
 *
 * @param context - Per-line state supplying the line number, masked code line, and precomputed fixed innerHTML lines.
 * @returns True when the line is in `fixedInnerHtmlLines`.
 */
function isFixedInnerHtmlLine(context: LineRuleContext): boolean {
  return context.fixedInnerHtmlLines.has(context.lineNumber);
}

/**
 * Finds 1-based lines whose innerHTML or dangerouslySetInnerHTML writes have local evidence for fixed or sanitized markup.
 * Compound writes prevent the exemption; without syntax, falls back to sourceLines because masking would hide the literal text.
 *
 * @param sourceLines - Raw source lines inspected when no clean syntax tree is available.
 * @param syntax - Clean TypeScript syntax tree, or undefined when falling back to single-line literal matching.
 * @returns 1-based line numbers whose only recognized writes qualify for an exemption.
 */
function fixedInnerHtmlAssignmentLines(sourceLines: readonly string[], syntax: TsSourceFile | undefined): Set<number> {
  const fixed = new Set<number>();
  // Keep text fallback when no clean parse exists or parser line boundaries differ from LF-split finding locations.
  if (syntax === undefined || /\r(?!\n)|[\u2028\u2029]/.test(syntax.text)) {
    sourceLines.forEach((line, index) => {
      if (/^[^]*?\.innerHTML\s*=\s*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\$]|\\.|\$(?!\{))*`)\s*;?\s*(?:\/\/.*)?$/.test(line)
        && line.split(".innerHTML").length === 2) {
        fixed.add(index + 1);
      }
    });
    return fixed;
  }
  const dynamic = new Set<number>();
  /**
   * Visits a syntax node and its descendants to record markup writes in the shared fixed or dynamic sets.
   *
   * @param node - AST node to inspect and traverse recursively.
   * @returns Nothing. Adds the line number of each markup write to `fixed` or `dynamic`.
   */
  const visit = (node: TsNode): void => {
    const write = innerHtmlWrite(node) ?? reactHtmlWrite(node);
    if (write) (write.isFixed ? fixed : dynamic).add(syntax.getLineAndCharacterOfPosition(write.name.getStart(syntax)).line + 1);
    node.forEachChild(visit);
  };
  syntax.forEachChild(visit);
  return new Set([...fixed].filter((line) => !dynamic.has(line)));
}

// One write of markup: the property name that anchors its line, and whether local evidence shows the markup is safe.
interface MarkupWrite {
  name: TsNode;
  isFixed: boolean;
}

/**
 * Read an assignment to an element's innerHTML.
 * Compound assignments remain dynamic because they depend on existing markup or an unmodelled operation.
 * @param node - Syntax node to inspect.
 * @returns The write, or undefined when the node is not one.
 */
function innerHtmlWrite(node: TsNode): MarkupWrite | undefined {
  const { FirstAssignment, LastAssignment, EqualsToken } = typescriptSyntax.SyntaxKind;
  if (!typescriptSyntax.isBinaryExpression(node) || node.operatorToken.kind < FirstAssignment || node.operatorToken.kind > LastAssignment
    || !typescriptSyntax.isPropertyAccessExpression(node.left) || node.left.name.text !== "innerHTML") return undefined;
  const isFixed = node.operatorToken.kind === EqualsToken && (isFixedMarkup(node.right, 3) || returnsInertTemplate(node, node.left));
  return { name: node.left.name, isFixed };
}

/**
 * Read the HTML given to React in `dangerouslySetInnerHTML={{ __html: markup }}` or in the same pair of a props object.
 * @param node - Syntax node to inspect.
 * @returns The write, or undefined when the node is not one. Only an object written in place with that one key can be fixed.
 */
function reactHtmlWrite(node: TsNode): MarkupWrite | undefined {
  if (!typescriptSyntax.isJsxAttribute(node) && !typescriptSyntax.isPropertyAssignment(node) || node.name.getText() !== "dangerouslySetInnerHTML") return undefined;
  const props = node.initializer && typescriptSyntax.isJsxExpression(node.initializer) ? node.initializer.expression : node.initializer;
  const html = props && typescriptSyntax.isObjectLiteralExpression(props) && props.properties.length === 1 ? props.properties[0] : undefined;
  const isFixed = html !== undefined && typescriptSyntax.isPropertyAssignment(html) && html.name.getText() === "__html" && isFixedMarkup(html.initializer, 3);
  return { name: node.name, isFixed };
}

/**
 * Find a uniquely declared markup value through enclosing blocks in this file.
 * Walk inward to outward so a declaration in an outer block cannot vouch for a shadowing local.
 * @param use - The identifier or call site that reads the name.
 * @param name - Simple name to resolve.
 * @returns The declaration if its binding has no visible reassignment, or undefined.
 */
function markupDefinition(use: TsNode, name: string): MarkupDefinition | undefined {
  for (let scope = use.parent; scope; scope = scope.parent) {
    if (typescriptSyntax.isFunctionLike(scope)) {
      const parameter = scope.parameters.find((entry) => entry.name.getText() === name);
      if (parameter) return stableMarkupBinding(use, scope, name, parameter) ? parameter : undefined;
    }
    if (!typescriptSyntax.isBlock(scope) && !typescriptSyntax.isSourceFile(scope)) continue;
    const definitions = scope.statements.flatMap((statement) => markupStatementDefinitions(statement, name));
    const definition = definitions[0];
    if (!definition) continue;
    const visible = typescriptSyntax.isFunctionDeclaration(definition) || definition.getEnd() <= use.getStart();
    return definitions.length === 1 && visible && stableMarkupBinding(use, scope, name, definition) ? definition : undefined;
  }
  return undefined;
}

/**
 * Check whether a same-file binding can supply evidence at this use site.
 * @param use - Node reading the binding.
 * @param scope - Block or function that introduces the binding.
 * @param name - Name of the binding under review.
 * @param definition - The unique declaration found at the use site.
 * @returns True when no inner scope hides the name and no write replaces the value.
 */
function stableMarkupBinding(use: TsNode, scope: TsNode, name: string, definition: MarkupDefinition): boolean {
  return !isImportedCalleeShadowed(use, name, scope) && !markupNameIsWritten(scope, name, definition);
}

/**
 * Read a block statement for declarations of a markup producer.
 * @param statement - Direct statement in the block containing the candidate.
 * @param name - Simple binding name the consumer reads.
 * @returns Matching local definitions in declaration order.
 */
function markupStatementDefinitions(statement: import("typescript").Statement, name: string): MarkupDefinition[] {
  if (typescriptSyntax.isFunctionDeclaration(statement) && statement.name?.text === name) return [statement];
  if (!typescriptSyntax.isVariableStatement(statement)) return [];
  return statement.declarationList.declarations.filter((entry) => entry.name.getText() === name);
}

/**
 * Check a scope for writes that invalidate a markup binding.
 * @param scope - Syntax subtree containing the binding and its uses.
 * @param name - Bound name to look for.
 * @param definition - Declaration already accounted for by the binding search.
 * @returns True when the subtree contains an assignment or update to the name.
 */
function markupNameIsWritten(scope: TsNode, name: string, definition: MarkupDefinition): boolean {
  const { FirstAssignment, LastAssignment, PlusPlusToken, MinusMinusToken } = typescriptSyntax.SyntaxKind;
  /**
   * Check this node's write, then search its descendants.
   * @param node - Syntax node to inspect.
   * @returns True when a write to the target name is found.
   */
  const writes = (node: TsNode): boolean => {
    if (node !== definition && typescriptSyntax.isVariableDeclaration(node) && mentionsMarkupBinding(node.name, name)) return true;
    if (typescriptSyntax.isBinaryExpression(node) && node.operatorToken.kind >= FirstAssignment
      && node.operatorToken.kind <= LastAssignment && mentionsMarkupBinding(node.left, name)) return true;
    if ((typescriptSyntax.isPostfixUnaryExpression(node) || typescriptSyntax.isPrefixUnaryExpression(node))
      && (node.operator === PlusPlusToken || node.operator === MinusMinusToken) && node.operand.getText() === name) return true;
    return node.forEachChild((child) => writes(child) || undefined) === true;
  };
  return writes(scope);
}

/**
 * Check whether an assignment target or pattern mentions the binding, including destructuring.
 * @param target - Syntax of the target being written.
 * @param name - Name whose earlier evidence would be invalidated.
 * @returns True if the name occurs in the target.
 */
function mentionsMarkupBinding(target: TsNode, name: string): boolean {
  if (typescriptSyntax.isIdentifier(target)) return target.text === name;
  if (typescriptSyntax.isPropertyAccessExpression(target) || typescriptSyntax.isElementAccessExpression(target)) return false;
  return target.forEachChild((child) => mentionsMarkupBinding(child, name) || undefined) === true;
}

/**
 * Read a visible local's initializer.
 * @param expression - Identifier used in the markup expression or as a DOM receiver.
 * @returns Its single initializer, if the binding can be resolved.
 */
function markupInitializer(expression: TsNode): TsExpression | undefined {
  if (!typescriptSyntax.isIdentifier(expression)) return undefined;
  const definition = markupDefinition(expression, expression.text);
  return definition && typescriptSyntax.isVariableDeclaration(definition) ? definition.initializer : undefined;
}

/**
 * Check local evidence for a fixed string, numeric text, a DOM copy or sanitized HTML.
 * Treat unknown producers as dynamic because fixed-looking names alone provide no evidence about the markup.
 * @param expression - Expression written to an innerHTML property.
 * @param depth - Remaining aliases and expression nodes the rule can follow.
 * @returns True when a supported safe shape accounts for the markup.
 */
function isFixedMarkup(expression: TsExpression, depth: number): boolean {
  if (depth < 0) return false;
  if (isStaticText(expression)) return true;
  if (typescriptSyntax.isParenthesizedExpression(expression)) return isFixedMarkup(expression.expression, depth - 1);
  const { MinusToken, PlusToken } = typescriptSyntax.SyntaxKind;
  if (typescriptSyntax.isBinaryExpression(expression)) {
    return expression.operatorToken.kind === MinusToken || expression.operatorToken.kind === PlusToken
      && isFixedMarkup(expression.left, depth - 1) && isFixedMarkup(expression.right, depth - 1);
  }
  const init = markupInitializer(expression);
  if (init) return isFixedMarkup(init, depth - 1);
  if (typescriptSyntax.isPropertyAccessExpression(expression) && expression.name.text === "innerHTML") {
    const receiver = expression.expression;
    if (!typescriptSyntax.isIdentifier(receiver)) return false;
    const definition = markupDefinition(receiver, receiver.text);
    return definition !== undefined && (typescriptSyntax.isParameter(definition)
      ? /^HTML[A-Z][a-zA-Z]*Element$/.test(definition.type?.getText() ?? "")
      : typescriptSyntax.isVariableDeclaration(definition) && isElementCreation(definition.initializer));
  }
  return isSanitizedMarkup(expression);
}

// Packages whose default export removes scripts and event handlers from HTML.
const HTML_SANITIZER_PACKAGE = /^(?:(?:isomorphic-)?dompurify|sanitize-html)$/;
// Options that name what a sanitizer lets through. Others, such as `FORBID_TAGS` and `nonTextTags`, only remove more.
const SANITIZER_ALLOW_OPTION = /^["']?(?:(?:ADD|ALLOWED)_(?:TAGS|ATTR)|allowed(?:Tags|Attributes))["']?$/;

/**
 * Check for markup that a published HTML sanitizer or Angular's own has cleaned.
 * @param expression - Expression that produces the markup.
 * @returns True when a supported sanitizer returns it.
 */
function isSanitizedMarkup(expression: TsExpression): boolean {
  return isSanitizerCall(expression) || isLocalAngularSanitizerResult(expression);
}

/**
 * Check for a call to a published HTML sanitizer that this file imports under the called name.
 * @param expression - Expression that produces the markup.
 * @returns True for `DOMPurify.sanitize(html)` and `sanitizeHtml(html)` when the import is visible at the call and no option lets scripts through.
 */
function isSanitizerCall(expression: TsExpression): boolean {
  if (!typescriptSyntax.isCallExpression(expression) || !hasKnownSanitizerOptions(expression.arguments[1])) return false;
  const callee = expression.expression;
  const binding = typescriptSyntax.isPropertyAccessExpression(callee) && callee.name.text === "sanitize" ? callee.expression : callee;
  if (!typescriptSyntax.isIdentifier(binding)) return false;
  const syntax = expression.getSourceFile();
  return !isImportedCalleeShadowed(expression, binding.text, syntax) && syntax.statements.some((statement) =>
    typescriptSyntax.isImportDeclaration(statement) && typescriptSyntax.isStringLiteral(statement.moduleSpecifier)
    && HTML_SANITIZER_PACKAGE.test(statement.moduleSpecifier.text) && statement.importClause?.name?.text === binding.text);
}

/**
 * Require a readable set of sanitizer options before crediting the call.
 * @param options - Second argument of the sanitizer call, if any.
 * @returns True for the default options and known literal lists that exclude scripts and event handlers.
 */
function hasKnownSanitizerOptions(options: TsExpression | undefined): boolean {
  if (!options) return true;
  if (!typescriptSyntax.isObjectLiteralExpression(options)) return false;
  return options.properties.every(option => {
    if (!typescriptSyntax.isPropertyAssignment(option) || typescriptSyntax.isComputedPropertyName(option.name)) return false;
    const key = option.name.getText().replace(/^["']|["']$/g, "");
    if (["FORBID_TAGS", "FORBID_ATTR", "nonTextTags"].includes(key)) return true;
    return SANITIZER_ALLOW_OPTION.test(key) && literalSanitizerList(option.initializer);
  });
}

// Names that keep a script or an event handler. `sanitize-html` reads `*` in an attribute name as any text, so `on*` keeps `onclick`.
const UNSAFE_SANITIZER_NAME = /^(?:script|on[a-z]+|(?:o(?:n[a-z]*)?)?\*.*)$/i;

/**
 * Reads the literal tag and attribute lists a sanitizer is allowed to retain.
 * @param entry - one option or a nested element of its allowlist
 * @returns True when every retained name is known and none is a script, an event handler or a pattern that can match one.
 */
function literalSanitizerList(entry: TsExpression): boolean {
  if (typescriptSyntax.isStringLiteralLike(entry)) return !UNSAFE_SANITIZER_NAME.test(entry.text);
  if (typescriptSyntax.isArrayLiteralExpression(entry)) return entry.elements.every(literalSanitizerList);
  return typescriptSyntax.isObjectLiteralExpression(entry) && entry.properties.every(property =>
    typescriptSyntax.isPropertyAssignment(property) && !typescriptSyntax.isComputedPropertyName(property.name) && literalSanitizerList(property.initializer));
}

/**
 * Check a DOM element creation with a literal HTML tag.
 * @param expression - Creation expression from a local declaration, if present.
 * @param tag - Exact tag required when checking an inert template.
 * @returns True when a supported document receiver creates that literal element.
 */
function isElementCreation(expression: TsExpression | undefined, tag?: string): boolean {
  if (!expression || !typescriptSyntax.isCallExpression(expression)) return false;
  const receiver = expression.expression.getText();
  if (receiver !== "document.createElement" && (tag !== "template"
    || receiver !== "this.inertDocument.createElement" && receiver !== "getDOM().getDefaultDocument().createElement")) return false;
  const name = expression.arguments[0];
  return expression.arguments.length === 1 && name !== undefined && typescriptSyntax.isStringLiteral(name)
    && (tag === undefined || name.text === tag);
}

/**
 * Recognize HTML parsed into a newly created template and returned before use in the live DOM.
 * @param assignment - The innerHTML assignment.
 * @param target - Property being assigned, whose receiver should be a template binding.
 * @returns True for a returned inert template with no intervening statement after the assignment.
 */
function returnsInertTemplate(assignment: TsNode, target: import("typescript").PropertyAccessExpression): boolean {
  const receiver = target.expression;
  const statement = assignment.parent;
  if (!typescriptSyntax.isIdentifier(receiver) || !typescriptSyntax.isExpressionStatement(statement)
    || !typescriptSyntax.isBlock(statement.parent)) return false;
  const statements = statement.parent.statements;
  const position = statements.indexOf(statement);
  const declared = statements[position - 1];
  const returned = statements[position + 1];
  if (!declared || !typescriptSyntax.isVariableStatement(declared)) return false;
  const template = declared.declarationList.declarations[0];
  return returned !== undefined && typescriptSyntax.isReturnStatement(returned) && returned.expression?.getText() === receiver.text
    && declared.declarationList.declarations.length === 1 && template?.name.getText() === receiver.text
    && isElementCreation(template.initializer, "template");
}

/**
 * Check a local helper's return for Angular's HTML sanitizer and an optional fixed fallback.
 * Read only straight-line helpers so an alternate return cannot bypass the sanitizer.
 * @param expression - Call assigned to the markup sink.
 * @returns True when the local helper returns the recognized sanitizer result.
 */
function isLocalAngularSanitizerResult(expression: TsExpression): boolean {
  if (!typescriptSyntax.isCallExpression(expression) || !typescriptSyntax.isIdentifier(expression.expression)) return false;
  const helper = markupDefinition(expression.expression, expression.expression.text);
  if (!helper || !typescriptSyntax.isFunctionDeclaration(helper) || !helper.body) return false;
  const { statements } = helper.body;
  const returned = statements.at(-1);
  if (!returned || !typescriptSyntax.isReturnStatement(returned) || !returned.expression
    || !statements.slice(0, -1).every(typescriptSyntax.isVariableStatement)) return false;
  let sanitized = markupInitializer(returned.expression) ?? returned.expression;
  if (typescriptSyntax.isBinaryExpression(sanitized) && sanitized.operatorToken.kind === typescriptSyntax.SyntaxKind.QuestionQuestionToken
    && isStaticText(sanitized.right)) sanitized = sanitized.left;
  return isAngularHtmlSanitizerCall(sanitized);
}

/**
 * Verify that a call selects the HTML context of Angular's imported sanitizer.
 * @param expression - Candidate expression returned from a same-file helper.
 * @returns True for a sanitize call on a parameter typed with Angular's DomSanitizer.
 */
function isAngularHtmlSanitizerCall(expression: TsExpression): boolean {
  if (!typescriptSyntax.isCallExpression(expression) || !typescriptSyntax.isPropertyAccessExpression(expression.expression)
    || expression.expression.name.text !== "sanitize" || expression.arguments[0]?.getText() !== "SecurityContext.HTML") return false;
  const receiver = expression.expression.expression;
  const context = expression.arguments[0];
  if (!context || isImportedCalleeShadowed(context, "SecurityContext")) return false;
  const binding = markupDefinition(receiver, receiver.getText());
  const syntax = expression.getSourceFile();
  return binding !== undefined && typescriptSyntax.isParameter(binding) && binding.type?.getText() === "DomSanitizer"
    && hasMarkupImport(syntax, "@angular/platform-browser", "DomSanitizer") && hasMarkupImport(syntax, "@angular/core", "SecurityContext");
}

/**
 * Check a source file for a same-name import from the framework module.
 * @param syntax - Source file containing the candidate call.
 * @param moduleName - Exact framework module path.
 * @param name - Named import required by the evidence check.
 * @returns True when the known import is present without renaming.
 */
function hasMarkupImport(syntax: TsSourceFile, moduleName: string, name: string): boolean {
  return syntax.statements.some((statement) => {
    if (!typescriptSyntax.isImportDeclaration(statement) || !typescriptSyntax.isStringLiteral(statement.moduleSpecifier)
      || statement.moduleSpecifier.text !== moduleName) return false;
    const imports = statement.importClause?.namedBindings;
    return imports !== undefined && typescriptSyntax.isNamedImports(imports)
      && imports.elements.some((entry) => !entry.propertyName && entry.name.text === name);
  });
}

// Deep-equality assertions whose arguments are expected values: chai's `.to.deep.equal`, jest and vitest's `toEqual`,
// and node's `assert.deepStrictEqual`. The named set is deliberately closed; any other call stays reportable.
const DEEP_EQUALITY_ASSERTION_CALLEE = /(?:\.to\.deep\.equal|\.toEqual|\bassert\.deepStrictEqual)\s*$/;
// How far back the enclosing-call search walks. An expected object literal longer than this is reported, not guessed.
const ENCLOSING_CALL_SEARCH_LINES = 200;

/**
 * Check call context for expected values because rejectUnauthorized: false in an assertion configures nothing.
 * The check applies in any file, and a real agent call nested inside an assertion remains reportable.
 *
 * @param codeLines - Masked source lines searched backward for the enclosing call.
 * @param lineIndex - Zero-based line containing the value under review.
 * @param column - Zero-based position where the backward search begins on that line.
 * @returns True if the first unmatched opening parenthesis in the search window belongs to a recognized assertion, otherwise false.
 */
function isInsideDeepEqualityAssertion(codeLines: readonly string[], lineIndex: number, column: number): boolean {
  let unclosedCalls = 0;
  const firstLine = Math.max(0, lineIndex - ENCLOSING_CALL_SEARCH_LINES);
  for (let index = lineIndex; index >= firstLine; index -= 1) {
    const codeLine = codeLines[index] ?? "";
    for (let position = (index === lineIndex ? column : codeLine.length) - 1; position >= 0; position -= 1) {
      if (codeLine[position] === ")") {
        unclosedCalls += 1;
      } else if (codeLine[position] === "(") {
        if (unclosedCalls === 0) {
          const calleeText = codeLine.slice(0, position).trim() === "" ? (codeLines[index - 1] ?? "") : codeLine.slice(0, position);
          return DEEP_EQUALITY_ASSERTION_CALLEE.test(calleeText);
        }
        unclosedCalls -= 1;
      }
    }
  }
  return false;
}

/**
 * Checks the current code line for short or generic variable names in declarations and destructuring.
 * A for-of binding skips the short-name check when its body scan counts at most 10 code lines because compact loop names are idiomatic.
 *
 * @param context - Per-line state holding the current masked line, line array, code-line flags, and findings array.
 * @returns Nothing. Appends variable naming findings to `context.findings`.
 */
function pushVariableNameFindings(context: LineRuleContext): void {
  for (const match of context.codeLine.matchAll(context.variables)) {
    const name = match[1] ?? "";
    const matchText = match[0] ?? "";
    const headerTail = context.codeLine.slice((match.index ?? 0) + matchText.length);
    const isForOfHeader = matchText.startsWith("for") && /^\s+of\b/.test(headerTail);
    const loopBodyLineCount = isForOfHeader ? forOfBodyLineSpan(context.codeLines, context.isCodeLine, context.lineNumber - 1) : undefined;
    pushShortVariableFinding(context, name, loopBodyLineCount);
    pushIdentifierQualityFinding(context, name);
  }
  for (const name of destructuredLocalNames(context.codeLine)) {
    pushShortVariableAt(context.file, context.lineNumber, name, context.config, context.findings, "destructure");
    pushIdentifierQualityAt(context.file, context.lineNumber, name, context.config, context.findings, "destructure");
  }
}

/**
 * Counts the code-line span of a for-of body starting at the opener line using masked lines so string braces are ignored.
 * Capped at a 50-line scan window because malformed input must not stall the walker and avoid false exemptions on unclosed loops.
 *
 * @param codeLines - Comment-and-literal-masked source lines scanned for brace balance.
 * @param isCodeLine - Per-line flags counting only non-empty code lines inside the brace span.
 * @param openerLineIndex - Zero-based index of the line containing the for-of header.
 * @returns 1 for brace-less single statements, the inclusive code-line count from `{` to `}`, or Infinity if unclosed within 50 lines.
 */
function forOfBodyLineSpan(codeLines: readonly string[], isCodeLine: readonly boolean[], openerLineIndex: number): number {
  const maxLines = 50;
  const end = Math.min(codeLines.length, openerLineIndex + maxLines);
  let state: ForOfBraceScanState = { depth: 0, bodyOpenerLine: -1 };
  for (let i = openerLineIndex; i < end; i += 1) {
    state = advanceForOfBraceScan(state, codeLines[i] ?? "", i);
    if (state.bodyOpenerLine !== -1 && state.depth <= 0) {
      return isCodeLine.slice(state.bodyOpenerLine, i + 1).filter(Boolean).length;
    }
  }
  return state.bodyOpenerLine === -1 ? 1 : Infinity;
}

// Working state for the per-line brace scan. Returning a fresh value each line keeps the outer
// loop's npath low and the transition rules explicit.
interface ForOfBraceScanState {
  depth: number;
  bodyOpenerLine: number;
}

/**
 * Computes the next brace-scan state from the current line and prior state so the caller can measure the loop body.
 * Does not mutate the supplied state; `bodyOpenerLine` stays -1 until the first opening brace is seen.
 *
 * @param state - Prior brace-nesting depth and opener line index.
 * @param line - Masked source line scanned for opening and closing braces.
 * @param lineIndex - Zero-based index of the current line.
 * @returns Fresh brace-scan state with updated depth and opener line index.
 */
function advanceForOfBraceScan(state: ForOfBraceScanState, line: string, lineIndex: number): ForOfBraceScanState {
  const opens = (line.match(/\{/g) ?? []).length;
  const closes = (line.match(/\}/g) ?? []).length;
  const bodyOpenerLine = opens > 0 && state.bodyOpenerLine === -1 ? lineIndex : state.bodyOpenerLine;
  return { depth: state.depth + opens - closes, bodyOpenerLine };
}

/**
 * Extracts candidate local names from a shallow scan of const or let object destructuring for naming rules.
 * Splits at every comma, strips any default suffix, and yields the alias or plain identifier for each matching fragment.
 *
 * @param codeLine - Masked source line inspected for object destructuring bindings.
 * @returns Candidate bound local identifier names, or empty when no bindings match.
 */
function destructuredLocalNames(codeLine: string): string[] {
  const names: string[] = [];
  for (const block of codeLine.matchAll(/\b(?:const|let)\s+\{([^}]+)\}\s*=/g)) {
    const inner = block[1] ?? "";
    for (const part of inner.split(",")) {
      const trimmed = part.trim().replace(/\s*=[^,]*$/, "");
      const aliased = trimmed.match(/[A-Za-z_$][A-Za-z0-9_$]*\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)/);
      const plain = trimmed.match(/^([A-Za-z_$][A-Za-z0-9_$]*)$/);
      const name = aliased?.[1] ?? plain?.[1];
      if (name) {
        names.push(name);
      }
    }
  }
  return names;
}

/**
 * Checks a declared identifier against the short-variable rule using the current context's file, line, and configuration.
 *
 * @param context - Per-line state supplying file metadata, line number, config, and findings array.
 * @param name - Declared variable identifier to evaluate.
 * @param loopBodyLineCount - Optional for-of body code-line count; undefined disables the short-body exemption.
 * @returns Nothing. Appends any stable finding to `context.findings` with the declaration surface.
 */
function pushShortVariableFinding(context: LineRuleContext, name: string, loopBodyLineCount?: number): void {
  pushShortVariableAt(context.file, context.lineNumber, name, context.config, context.findings, "declaration", loopBodyLineCount);
}

/**
 * Checks a declared identifier for low-information names using the current context's file, line, and configuration.
 *
 * @param context - Per-line state supplying file metadata, line number, config, and findings array.
 * @param name - Declared variable identifier to evaluate.
 * @returns Nothing. Appends any stable `naming.identifier-quality` finding to `context.findings` with the declaration surface.
 */
function pushIdentifierQualityFinding(context: LineRuleContext, name: string): void {
  pushIdentifierQualityAt(context.file, context.lineNumber, name, context.config, context.findings, "declaration");
}

/**
 * Tests whether a global pattern matches rawLine at a non-whitespace character in codeLine unless exempted.
 * Resets and mutates `pattern.lastIndex`, and advances past rejected empty matches to avoid repeating the same match.
 *
 * @param rawLine - Unmasked source line searched for pattern matches.
 * @param codeLine - Masked source line used to verify the match start is not blanked out.
 * @param pattern - Regular expression that must have the global flag for stateful scanning.
 * @param isExemptMatch - Optional predicate taking match index to exempt rule-specific hits; omitting it disables exemptions.
 * @returns True on the first non-exempt match starting on a non-whitespace `codeLine` character; otherwise false.
 */
function rawPatternStartsInCode(rawLine: string, codeLine: string, pattern: RegExp, isExemptMatch?: (index: number) => boolean): boolean {
  const globalPattern = pattern;
  let match: RegExpExecArray | null;
  globalPattern.lastIndex = 0;
  while ((match = globalPattern["exec"](rawLine)) !== null) {
    const index = match.index ?? 0;
    if (isNonWhitespaceCharacter(codeLine[index] ?? "") && !isExemptMatch?.(index)) {
      return true;
    }
    if (match[0] === "") {
      globalPattern.lastIndex += 1;
    }
  }
  return false;
}

/**
 * Checks whether a single character is non-empty and not a space, tab, carriage return, or newline for masked match-start checks.
 *
 * @param character - Single character or empty value from the masked code line at a match start.
 * @returns True when `character` is non-empty and not space, tab, CR, or LF; otherwise false.
 */
function isNonWhitespaceCharacter(character: string): boolean {
  return character !== "" && character !== " " && character !== "\t" && character !== "\r" && character !== "\n";
}

/**
 * Checks whether codeLine contains a call prefix for setTimeout, setInterval, or execScript followed by an opening quote or backtick.
 * Matches bare calls and calls through window, self, or globalThis so browser string-to-code evaluation can be reported.
 *
 * @param codeLine - Masked source line inspected for string-callback timer or execScript calls.
 * @returns True when a bare or global-object timer or execScript call starts with a quote or backtick; otherwise false.
 */
function stringTimerCandidate(codeLine: string): boolean {
  return (
    /(?:^|[^.\w$])(?:setTimeout|setInterval|execScript)\s*\(\s*["'`]/.test(codeLine) ||
    /\b(?:window|self|globalThis)\.(?:setTimeout|setInterval|execScript)\s*\(\s*["'`]/.test(codeLine)
  );
}

// What one syntax walk proves for the weak-crypto, document.write and string-timer checks.
// An undefined line set keeps the text matcher when the parse is unusable or its line boundaries differ from the text scan.
interface SecuritySinkFacts {
  // `line:column` starts of MD5 or SHA-1 createHash calls whose names show checksum or content-identifier use and no security use.
  nonSecurityWeakHashStarts: ReadonlySet<string>;
  // 1-based lines holding a browser document.write call with dynamic content.
  documentWriteLines: ReadonlySet<number> | undefined;
  // 1-based lines holding a global setTimeout, setInterval or execScript call whose first argument is a string.
  stringTimerLines: ReadonlySet<number> | undefined;
}

// A sink candidate whose name is checked after the walk, once all lexical bindings are known.
interface GlobalSinkCall {
  node: import("typescript").CallExpression;
  // Empty for `popup.document.write`, whose receiver need not be a global.
  globalName: string;
}

const TIMER_SINKS = new Set(["setTimeout", "setInterval", "execScript"]);
const GLOBAL_OBJECTS = new Set(["window", "self", "globalThis"]);
const BLOCK_SCOPES = new Set([
  typescriptSyntax.SyntaxKind.SourceFile, typescriptSyntax.SyntaxKind.ModuleBlock, typescriptSyntax.SyntaxKind.Block,
  typescriptSyntax.SyntaxKind.CaseBlock, typescriptSyntax.SyntaxKind.ForStatement,
  typescriptSyntax.SyntaxKind.ForInStatement, typescriptSyntax.SyntaxKind.ForOfStatement,
]);
const HOISTED_SCOPES = new Set([
  typescriptSyntax.SyntaxKind.SourceFile, typescriptSyntax.SyntaxKind.ModuleBlock, typescriptSyntax.SyntaxKind.ClassStaticBlockDeclaration,
]);
const LEXICAL_DECLARATIONS = new Set([
  typescriptSyntax.SyntaxKind.VariableDeclaration, typescriptSyntax.SyntaxKind.FunctionDeclaration,
  typescriptSyntax.SyntaxKind.ClassDeclaration, typescriptSyntax.SyntaxKind.EnumDeclaration, typescriptSyntax.SyntaxKind.ModuleDeclaration,
]);
// Words in a hash input or name that mark a password, secret, token, signature or session use.
const SECURITY_HASH_WORDS = new Set([
  "auth", "authenticate", "authentication", "authorization", "credential", "credentials", "csrf", "jwt", "login", "nonce", "otp",
  "passphrase", "passwd", "password", "passwords", "pwd", "salt", "secret", "secrets", "session", "sign", "signature", "signed",
  "signing", "token", "tokens",
]);
const SECURITY_HASH_COMPOUNDS = /apikey|accesskey|privatekey|secretkey/;
// Words in a hash input or name that show a checksum, cache key, file or content identifier, or a generated name.
const NON_SECURITY_HASH_WORDS = new Set(["cache", "checksum", "checksums", "content", "contents", "etag", "file", "files", "name", "names"]);

/**
 * Walks the clean syntax tree once to prove which weak hashes are checksums and which document.write and timer calls reach the
 * browser globals. A local binding shadows a global only within its own scope.
 *
 * @param syntax - Clean TypeScript syntax tree, or undefined to keep every check on its line pattern.
 * @param config - Rule switches; hashes are judged only while `security.weak-crypto` is enabled.
 * @returns The facts each check reads; without a usable tree the line sets are undefined and no hash is exempt.
 */
function securitySinkFacts(syntax: TsSourceFile | undefined, config: Config): SecuritySinkFacts {
  const nonSecurityWeakHashStarts = new Set<string>();
  // Keep the line patterns when parser line boundaries differ from the LF-split finding locations.
  if (syntax === undefined || /\r(?!\n)|[\u2028\u2029]/.test(syntax.text)) {
    return { nonSecurityWeakHashStarts, documentWriteLines: undefined, stringTimerLines: undefined };
  }
  const shouldCheckHashes = ruleEnabled(config, "security.weak-crypto") && syntax.text.includes("createHash");
  const bindings = new Map<string, Set<TsNode>>();
  const writes: GlobalSinkCall[] = [];
  const timers: GlobalSinkCall[] = [];
  /**
   * Converts a node's start position to the 1-based line the line checks report on.
   *
   * @param node - AST node whose first token, after leading comments, sets the line.
   * @returns The 1-based line number.
   */
  const lineOf = (node: TsNode): number => syntax.getLineAndCharacterOfPosition(node.getStart(syntax)).line + 1;
  /**
   * Records declared names, weak-hash exemptions and global sink candidates in the supplied syntax subtree.
   *
   * @param node - AST node to inspect and traverse recursively.
   * @returns Nothing. Adds to `bindings`, `nonSecurityWeakHashStarts`, `writes` and `timers`.
   */
  const visit = (node: TsNode): void => {
    recordGlobalBinding(node, bindings);
    if (typescriptSyntax.isCallExpression(node)) {
      const hashName = shouldCheckHashes ? weakHashCalleeName(node) : undefined;
      if (hashName && isProvenNonSecurityHash(node)) {
        const start = syntax.getLineAndCharacterOfPosition(hashName.getStart(syntax));
        nonSecurityWeakHashStarts.add(`${start.line + 1}:${start.character}`);
      }
      const write = documentWriteCall(node);
      if (write !== undefined) {
        writes.push({ node, globalName: write });
      }
      const timer = stringTimerCall(node, syntax);
      if (timer !== undefined) {
        timers.push({ node, globalName: timer });
      }
    }
    node.forEachChild(visit);
  };
  syntax.forEachChild(visit);
  /**
   * Keeps the lines where the call's receiver is unshadowed or need not be a global.
   *
   * @param calls - Candidate sink calls collected by the walk.
   * @returns The 1-based lines to report, each listed once however many sink calls it holds.
   */
  const globalLines = (calls: readonly GlobalSinkCall[]): Set<number> =>
    new Set(calls.filter(({ node, globalName }) => {
      const scopes = bindings.get(globalName);
      return !scopes || !typescriptSyntax.findAncestor(node.parent, (ancestor) => scopes.has(ancestor));
    }).map(({ node }) => lineOf(node.expression)));
  return { nonSecurityWeakHashStarts, documentWriteLines: globalLines(writes), stringTimerLines: globalLines(timers) };
}

/**
 * Records runtime bindings that can shadow a browser sink. Ambient declarations describe an existing value.
 *
 * @param node - AST node to inspect.
 * @param bindings - Scope nodes indexed by name, updated in place.
 * @returns Nothing.
 */
function recordGlobalBinding(node: TsNode, bindings: Map<string, Set<TsNode>>): void {
  if (!("name" in node) || !node.name || !typescriptSyntax.isIdentifier(node.name as TsNode)) return;
  const name = (node.name as import("typescript").Identifier).text;
  if (name !== "document" && !TIMER_SINKS.has(name) && !GLOBAL_OBJECTS.has(name)) return;
  if (isAmbientDeclaration(node)) return;
  const scope = globalBindingScope(node);
  if (scope) {
    const scopes = bindings.get(name) ?? new Set<TsNode>();
    scopes.add(scope);
    bindings.set(name, scopes);
  }
}

/**
 * Finds a runtime binding's scope. The syntax tree lacks a binder, so `var`, parameters, imports and lexical
 * declarations need separate handling to keep shadowing inside the correct scope.
 *
 * @param node - Declaration or destructured binding element to locate.
 * @returns Scope node governing references to the name, or undefined for a name that is not a runtime binding.
 */
export function globalBindingScope(node: TsNode): TsNode | undefined {
  const owner = typescriptSyntax.isBindingElement(node)
    ? typescriptSyntax.findAncestor(node.parent, (ancestor) => typescriptSyntax.isVariableDeclaration(ancestor) || typescriptSyntax.isParameter(ancestor))
    : node;
  return owner && declarationScope(owner);
}

/**
 * Resolve the enclosing scope after destructuring has been traced to its declaration.
 * @param owner - Declaration that may introduce a runtime name.
 * @returns The scope that owns the name, or undefined for type-only or unrelated syntax.
 */
function declarationScope(owner: TsNode): TsNode | undefined {
  if (typescriptSyntax.isParameter(owner)) return owner.parent;
  if (typescriptSyntax.isFunctionExpression(owner) || typescriptSyntax.isClassExpression(owner)) return owner;
  if (typescriptSyntax.isImportEqualsDeclaration(owner)) return owner.isTypeOnly ? undefined : owner.parent;
  if (typescriptSyntax.isImportSpecifier(owner) && owner.isTypeOnly) return undefined;
  const importClause = typescriptSyntax.findAncestor(owner, typescriptSyntax.isImportClause);
  if (importClause) return importClause.isTypeOnly ? undefined : importClause.getSourceFile();
  if (!LEXICAL_DECLARATIONS.has(owner.kind)) return undefined;
  if (typescriptSyntax.isCatchClause(owner.parent)) return owner.parent;
  const hoisted = typescriptSyntax.isVariableDeclarationList(owner.parent)
    && (owner.parent.flags & typescriptSyntax.NodeFlags.BlockScoped) === 0;
  return typescriptSyntax.findAncestor(owner.parent, (ancestor) => hoisted
    ? HOISTED_SCOPES.has(ancestor.kind) || typescriptSyntax.isFunctionLike(ancestor)
    : BLOCK_SCOPES.has(ancestor.kind));
}

/**
 * Checks whether a declaration sits under a `declare` modifier, which re-declares an existing global rather than shadowing it.
 *
 * @param node - Declaration node to check, with its ancestors.
 * @returns True when the node or an enclosing statement carries `declare`.
 */
function isAmbientDeclaration(node: TsNode): boolean {
  for (let current: TsNode | undefined = node; current; current = current.parent) {
    if (typescriptSyntax.canHaveModifiers(current)
      && typescriptSyntax.getModifiers(current)?.some((modifier) => modifier.kind === typescriptSyntax.SyntaxKind.DeclareKeyword)) {
      return true;
    }
  }
  return false;
}

/**
 * Finds the `createHash` name of a `createHash("md5")` or `createHash("sha1")` call, matching the weak-crypto line pattern.
 *
 * @param call - Call expression to inspect.
 * @returns The `createHash` identifier node, or undefined for any other call.
 */
function weakHashCalleeName(call: import("typescript").CallExpression): TsNode | undefined {
  const callee = call.expression;
  const name = typescriptSyntax.isIdentifier(callee) ? callee : typescriptSyntax.isPropertyAccessExpression(callee) ? callee.name : undefined;
  const algorithm = call.arguments[0];
  const isWeak = algorithm !== undefined && typescriptSyntax.isStringLiteral(algorithm) && /^(?:md5|sha1)$/i.test(algorithm.text);
  return name?.text === "createHash" && isWeak ? name : undefined;
}

/**
 * Checks whether a weak hash is shown to be a checksum or content identifier. The names read are its `update` input, the name
 * its result is stored in, a hasher variable's later `update` and `digest` uses, and every enclosing function's name.
 * A hash whose names say neither, such as a `hash(data)` helper, stays reported: its callers may pass a password.
 *
 * @param call - The `createHash` call.
 * @returns True only when a name shows checksum, cache, file, content or name use and no name shows a password, secret,
 *   token, signature, session or similar use.
 */
function isProvenNonSecurityHash(call: import("typescript").CallExpression): boolean {
  const names: string[] = [];
  const chainEnd = hashChainEnd(call, names);
  const target = assignedName(chainEnd);
  if (target !== undefined) {
    names.push(target);
  }
  const declaration = chainEnd.parent;
  // A hasher kept in a variable is fed and read through later `hasher.update(...)` and `hasher.digest()` calls.
  if (declaration && typescriptSyntax.isVariableDeclaration(declaration) && typescriptSyntax.isIdentifier(declaration.name)) {
    collectHasherUses(declaration.name.text, enclosingScope(call), names);
  }
  for (let current: TsNode | undefined = call.parent; current; current = current.parent) {
    const functionName = functionLikeName(current);
    if (functionName !== undefined) {
      names.push(functionName);
    }
  }
  return !names.some(isSecurityName) && names.some((name) => nameWords(name).some((word) => NON_SECURITY_HASH_WORDS.has(word)));
}

/**
 * Follows a hasher call chain such as `createHash("md5").update(input).digest("hex")` to its last call, reading each `update` input.
 *
 * @param call - First call of the chain.
 * @param names - Identifier names found in `update` arguments, updated in place.
 * @returns The outermost call of the chain.
 */
function hashChainEnd(call: TsNode, names: string[]): TsNode {
  let chainEnd = call;
  for (;;) {
    const access = chainEnd.parent;
    const outer = access?.parent;
    if (!access || !outer || !typescriptSyntax.isPropertyAccessExpression(access) || access.expression !== chainEnd
      || !typescriptSyntax.isCallExpression(outer) || outer.expression !== access) {
      return chainEnd;
    }
    if (access.name.text === "update") {
      outer.arguments.forEach((argument) => collectIdentifierNames(argument, names));
    }
    chainEnd = outer;
  }
}

/**
 * Reads the later uses of a hasher variable in its scope: the inputs of `hasher.update(...)` and where each chain's result is stored.
 *
 * @param hasher - Variable name holding the hash object.
 * @param scope - Function body or source file to search.
 * @param names - Names found, updated in place.
 * @returns Nothing.
 */
function collectHasherUses(hasher: string, scope: TsNode, names: string[]): void {
  /**
   * Visits a syntax subtree looking for calls on the hasher variable.
   *
   * @param node - AST node to inspect and traverse recursively.
   * @returns Nothing. Adds update inputs and result names to `names`.
   */
  const visit = (node: TsNode): void => {
    const callee = typescriptSyntax.isCallExpression(node) ? node.expression : undefined;
    if (callee && typescriptSyntax.isPropertyAccessExpression(callee) && typescriptSyntax.isIdentifier(callee.expression) && callee.expression.text === hasher) {
      const end = hashChainEnd(callee.expression, names);
      const target = assignedName(end);
      if (target !== undefined) {
        names.push(target);
      }
    }
    node.forEachChild(visit);
  };
  visit(scope);
}

/**
 * Finds the nearest enclosing function body, or the source file at top level, as the scope a hasher variable lives in.
 *
 * @param node - Node to start from.
 * @returns The nearest function-like ancestor or the source file.
 */
function enclosingScope(node: TsNode): TsNode {
  let current = node.parent;
  while (current && !typescriptSyntax.isFunctionLike(current) && !typescriptSyntax.isSourceFile(current)) {
    current = current.parent;
  }
  return current ?? node;
}

/**
 * Names the variable, property or assignment target that receives an expression's value.
 *
 * @param node - Expression whose parent is inspected.
 * @returns The receiving name, or undefined when the value is not stored under a name.
 */
function assignedName(node: TsNode): string | undefined {
  const parent = node.parent;
  if (!parent) {
    return undefined;
  }
  if (typescriptSyntax.isVariableDeclaration(parent) && parent.initializer === node && typescriptSyntax.isIdentifier(parent.name)) {
    return parent.name.text;
  }
  if (typescriptSyntax.isPropertyAssignment(parent) && parent.initializer === node) {
    return memberNameText(parent.name);
  }
  if (typescriptSyntax.isBinaryExpression(parent) && parent.right === node && parent.operatorToken.kind === typescriptSyntax.SyntaxKind.EqualsToken) {
    return typescriptSyntax.isIdentifier(parent.left) ? parent.left.text
      : typescriptSyntax.isPropertyAccessExpression(parent.left) ? parent.left.name.text : undefined;
  }
  return undefined;
}

/**
 * Names a function-like node: its own name, or the variable, property or assignment that holds it.
 *
 * @param node - Any AST node.
 * @returns The function's name, or undefined for other nodes and anonymous functions stored nowhere.
 */
function functionLikeName(node: TsNode): string | undefined {
  if (!typescriptSyntax.isFunctionLike(node)) {
    return undefined;
  }
  const ownName = "name" in node && node.name ? memberNameText(node.name as TsNode) : undefined;
  return ownName ?? assignedName(node);
}

/**
 * Reads the text of an identifier or string-literal member name.
 *
 * @param name - Property or declaration name node.
 * @returns The name text, or undefined for computed and other names.
 */
function memberNameText(name: TsNode): string | undefined {
  return typescriptSyntax.isIdentifier(name) || typescriptSyntax.isStringLiteral(name) || typescriptSyntax.isPrivateIdentifier(name) ? name.text : undefined;
}

/**
 * Collects every identifier name inside an expression, including property names such as the `name` in `user.name`.
 *
 * @param node - Expression subtree to search.
 * @param names - Collected names, updated in place.
 * @returns Nothing.
 */
function collectIdentifierNames(node: TsNode, names: string[]): void {
  if (typescriptSyntax.isIdentifier(node)) {
    names.push(node.text);
  }
  node.forEachChild((child) => collectIdentifierNames(child, names));
}

/**
 * Checks whether an identifier's words mark a security use, such as `hashPassword`, `sessionToken` or `api_key`.
 * A whole word must match, so `design`, `author` and `tokenizer` do not count.
 *
 * @param name - Identifier text to split on case changes and separators.
 * @returns True when a word is in the security list or the name contains a key compound such as `apikey`.
 */
function isSecurityName(name: string): boolean {
  return nameWords(name).some((word) => SECURITY_HASH_WORDS.has(word)) || SECURITY_HASH_COMPOUNDS.test(name.toLowerCase().replace(/[^a-z]/g, ""));
}

/**
 * Splits an identifier into lowercase words at case changes and separators, so `fileChecksum` gives `file` and `checksum`.
 *
 * @param name - Identifier text.
 * @returns The lowercase words, possibly with empty strings where separators repeat.
 */
function nameWords(name: string): string[] {
  return name.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/);
}

/**
 * Recognises a `document.write` call on the browser document with dynamic content.
 * A call on `x.document`, such as a popup's document, counts; literal-only content cannot inject markup and stays quiet.
 *
 * @param call - Call expression to inspect.
 * @returns `"document"` for a bare `document.write` that needs the global, `""` for a `.document.write` property chain,
 *   or undefined when the call is not a dynamic browser document write.
 */
function documentWriteCall(call: import("typescript").CallExpression): string | undefined {
  const callee = call.expression;
  if (!typescriptSyntax.isPropertyAccessExpression(callee) || callee.name.text !== "write" || call.arguments.every(isStaticText)) {
    return undefined;
  }
  const target = callee.expression;
  if (typescriptSyntax.isIdentifier(target) && target.text === "document") {
    const argument = call.arguments[0];
    if (call.arguments.length === 1 && argument && isCurrentScriptClone(argument)) return undefined;
    return "document";
  }
  if (!typescriptSyntax.isPropertyAccessExpression(target) || target.name.text !== "document") return undefined;
  const receiver = target.expression;
  return typescriptSyntax.isIdentifier(receiver) && GLOBAL_OBJECTS.has(receiver.text) ? receiver.text : "";
}

/**
 * Check a document.write argument made by a local rewrite of the page's own current script.
 * Unknown producers stay reportable because a helper can add input beyond the script it receives.
 * @param argument - Markup passed to the browser document writer.
 * @returns True when the assignment and same-file helper prove the supported clone shape.
 */
function isCurrentScriptClone(argument: TsExpression): boolean {
  const init = markupInitializer(argument);
  if (!init || !typescriptSyntax.isBinaryExpression(init)
    || init.operatorToken.kind !== typescriptSyntax.SyntaxKind.AmpersandAmpersandToken
    || init.left.getText() !== "document.currentScript" || !typescriptSyntax.isCallExpression(init.right)) return false;
  const call = init.right;
  if (!typescriptSyntax.isIdentifier(call.expression) || call.arguments.length !== 1
    || call.arguments[0]?.getText() !== "document.currentScript.outerHTML") return false;
  const helper = markupDefinition(call.expression, call.expression.text);
  return helper !== undefined && typescriptSyntax.isFunctionDeclaration(helper) && isScriptCloneHelper(helper);
}

/**
 * Read a clone helper that checks and rewrites its input with one fixed regex. Requiring the same input and regex
 * in both calls keeps an unrelated test from supplying evidence for the rewrite.
 * @param helper - Same-file function declaration called with the current script markup.
 * @returns True when a regex and a fixed rewrite determine the returned markup.
 */
function isScriptCloneHelper(helper: import("typescript").FunctionDeclaration): boolean {
  const parameter = helper.parameters[0];
  const expression = helper.body && soleReturnExpression(helper.body);
  if (helper.parameters.length !== 1 || !parameter || !expression) return false;
  if (!typescriptSyntax.isBinaryExpression(expression) || expression.operatorToken.kind !== typescriptSyntax.SyntaxKind.AmpersandAmpersandToken
    || !typescriptSyntax.isCallExpression(expression.left) || !typescriptSyntax.isCallExpression(expression.right)) return false;
  const check = expression.left;
  const rewrite = expression.right;
  const pattern = rewrite.arguments[0];
  return pattern !== undefined && typescriptSyntax.isIdentifier(pattern)
    && checksScriptCloneInput(check, pattern.text, parameter.name.getText())
    && rewrite.expression.getText() === `${parameter.name.getText()}.replace` && rewrite.arguments.length === 2
    && fixedCloneReplacement(pattern, rewrite.arguments[1]);
}

/**
 * Check the guard before the script rewrite against the same regex and input.
 * @param call - Guard call found on the left of the helper's short-circuit return.
 * @param pattern - Variable that holds the rewrite regex.
 * @param input - Helper parameter that holds the script markup.
 * @returns True when the call tests exactly that input on that regex.
 */
function checksScriptCloneInput(call: import("typescript").CallExpression, pattern: string, input: string): boolean {
  return call.expression.getText() === `${pattern}.test` && call.arguments.length === 1 && call.arguments[0]?.getText() === input;
}

/**
 * Read the expression returned by a function whose only statement is a return.
 * @param body - Function block under inspection.
 * @returns Return expression without grouping parentheses, if the body has exactly one return.
 */
function soleReturnExpression(body: import("typescript").Block): TsExpression | undefined {
  const statement = body.statements[0];
  if (body.statements.length !== 1 || !statement || !typescriptSyntax.isReturnStatement(statement)) return undefined;
  let expression = statement.expression;
  while (expression && typescriptSyntax.isParenthesizedExpression(expression)) expression = expression.expression;
  return expression;
}

/**
 * Check a fixed script rewrite pattern and a callback that uses its captured path.
 * @param pattern - Identifier bound to the regex.
 * @param replacement - Substitution callback passed to String.replace.
 * @returns True when the callback has just one return using fixed text and its capture.
 */
function fixedCloneReplacement(pattern: TsExpression, replacement: TsExpression | undefined): boolean {
  const fixedPattern = markupInitializer(pattern);
  if (!fixedPattern || !typescriptSyntax.isRegularExpressionLiteral(fixedPattern)
    || !replacement || !typescriptSyntax.isFunctionExpression(replacement)) return false;
  const capture = replacement.parameters[1]?.name;
  const returned = soleReturnExpression(replacement.body);
  return capture !== undefined && typescriptSyntax.isIdentifier(capture) && replacement.parameters.length === 2
    && returned !== undefined && isFixedCaptureRewrite(returned, capture.text, 5);
}

/**
 * Check each part of a replacement expression, allowing only text and a literal rewrite of the capture.
 * @param expression - Return expression or a component joined to its result.
 * @param capture - Name of the callback's capture parameter.
 * @param depth - Remaining levels of concatenation.
 * @returns True when the expression does not read outside the clone callback.
 */
function isFixedCaptureRewrite(expression: TsExpression, capture: string, depth: number): boolean {
  if (depth < 0) return false;
  if (typescriptSyntax.isStringLiteralLike(expression)) return true;
  if (typescriptSyntax.isBinaryExpression(expression) && expression.operatorToken.kind === typescriptSyntax.SyntaxKind.PlusToken) {
    return isFixedCaptureRewrite(expression.left, capture, depth - 1) && isFixedCaptureRewrite(expression.right, capture, depth - 1);
  }
  return typescriptSyntax.isCallExpression(expression) && expression.expression.getText() === `${capture}.replace`
    && expression.arguments.length === 2 && expression.arguments.every(typescriptSyntax.isStringLiteral);
}

/**
 * Checks whether an expression is fixed text: a string, number or substitution-free template, or a `+` join of them.
 *
 * @param node - Argument expression to test.
 * @returns True for content that holds no runtime value.
 */
function isStaticText(node: TsNode): boolean {
  if (typescriptSyntax.isParenthesizedExpression(node)) {
    return isStaticText(node.expression);
  }
  if (typescriptSyntax.isBinaryExpression(node) && node.operatorToken.kind === typescriptSyntax.SyntaxKind.PlusToken) {
    return isStaticText(node.left) && isStaticText(node.right);
  }
  return typescriptSyntax.isStringLiteral(node) || typescriptSyntax.isNoSubstitutionTemplateLiteral(node) || typescriptSyntax.isNumericLiteral(node);
}

/**
 * Recognises a global timer or execScript call whose first argument starts as a string, matching the string-timer line pattern.
 *
 * @param call - Call expression to inspect.
 * @param syntax - Source file the call belongs to, used to read the first argument's text.
 * @returns The global name the call needs (`setTimeout`, or the `window` in `window.setTimeout`), or undefined for any other call.
 */
function stringTimerCall(call: import("typescript").CallExpression, syntax: TsSourceFile): string | undefined {
  const firstArgument = call.arguments[0];
  if (firstArgument === undefined || !/^["'`]/.test(firstArgument.getText(syntax))) {
    return undefined;
  }
  const callee = call.expression;
  if (typescriptSyntax.isIdentifier(callee)) {
    return TIMER_SINKS.has(callee.text) ? callee.text : undefined;
  }
  const isGlobalTimer = typescriptSyntax.isPropertyAccessExpression(callee) && TIMER_SINKS.has(callee.name.text)
    && typescriptSyntax.isIdentifier(callee.expression) && GLOBAL_OBJECTS.has(callee.expression.text);
  return isGlobalTimer ? callee.expression.getText(syntax) : undefined;
}
