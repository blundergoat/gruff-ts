// Keeps source-backed false-positive repairs visible to developers running Gruff on their tests.

// Each case pairs a benign source shape with nearby code that must still report.
// The fixture runs through the public analysis path so masking and block discovery are covered.
import assert from "node:assert/strict";
import test from "node:test";
import { renderReport } from "./cli.ts";
import { renderSummary } from "./report-renderers.ts";
import { analyseFixture, analyseProject, withDefaultOffRulesOn } from "./test-fixtures.ts";
import { countMatches } from "./text-scans.ts";

// waste.swallowed-catch ships off by default; these tests switch it on so they still exercise its detector.
const SWALLOWED_CATCH_ON = { config: { rules: { "waste.swallowed-catch": { enabled: true } } } };

test("exported overloads share the first signature's documentation", () => {
  const report = analyseFixture(`// File overview: exported overload fixtures.

/** Resolves numeric or named ports. */
export function port(value: number): number;
export function port(value: string): number;
export function port(value: number | string) { return Number(value); }

export function label(value: number): string;
export function label(value: string): string;
export function label(value: number | string) { return String(value); }
export function separate() { return 1; }`);
  const findings = report.findings.filter((row) => row.ruleId === "docs.missing-exported-function-doc");
  assert.deepEqual(findings.map((row) => [row.symbol, row.line]), [["label", 8], ["separate", 11]]);
});

test("directive comments leave the file overview open for real prose", () => {
  const directives = '#!/usr/bin/env node\n/// <reference types="node" />\n/* eslint-disable\n   no-console */\n';
  const code = "export const port = 42;\n";
  const rule = "docs.missing-file-overview";
  assert.equal(analyseFixture(directives + code).findings.filter((row) => row.ruleId === rule).length, 1);
  assert.deepEqual(analyseFixture(directives + "/** Parse port numbers. */\n" + code).findings.filter((row) => row.ruleId === rule), []);
  assert.deepEqual(analyseFixture("// Parse port numbers.\n// eslint-disable-next-line\n" + code).findings.filter((row) => row.ruleId === rule), []);
});

test("FP-#10 security.inner-html ignores empty-string DOM clearing", () => {
  // Fixture clears via "" and '', then assigns user input on line 4 - only the line-4 assignment
  // should fire because it's the actual injection sink.
  const expectedFiringLine = 4;
  const expectedFindingCount = 1;
  const report = analyseFixture(`function clear(container: HTMLElement, userInput: string): void {
  container.innerHTML = "";
  container.innerHTML = '';
  container.innerHTML = userInput;
}
`, withDefaultOffRulesOn());
  const findings = report.findings.filter((entry) => entry.ruleId === "security.inner-html");
  assert.equal(findings.length, expectedFindingCount);
  assert.equal(findings[0]?.line, expectedFiringLine);
});

// Vendor-documented samples must never report: AWS's example key, the jwt.io sample token and a published test card.
//
// A live-shaped key still reports (FAMILY-CONTRACT.md section 5), and every value is assembled from parts.
test("sensitive-data rules do not report vendor-documented sample values", () => {
  const example = ["AKIA", "IOSFODNN7", "EXAMPLE"].join("");
  const live = ["AKIA", "Q7R2M8N4", "P6T9V1X3"].join("");
  const jwt = [
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ",
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
  ].join(".");
  const card = ["4111", "1111", "1111", "1111"].join(" ");
  const report = analyseFixture(`export const exampleKey = "${example}";
export const liveKey = "${live}";
export const sampleToken = "${jwt}";
export const paymentCardNumber = "${card}";
`, withDefaultOffRulesOn());
  const reported = report.findings.filter((entry) => entry.ruleId.startsWith("sensitive-data.")).map((entry) => `${entry.ruleId}:${entry.line}`);
  assert.deepEqual(reported, ["sensitive-data.aws-access-key:2"]);
});

test("FP-#6 waste.unused-import sees identifiers inside template interpolations", () => {
  const report = analyseFixture(`import { getPackageVersion, formatRow } from "./helpers";

const banner = \`gruff v\${getPackageVersion()}\`;
const row = \`| \${formatRow("x")} |\`;
void banner;
void row;
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "waste.unused-import");
  assert.deepEqual(findings.map((entry) => entry.symbol).sort(), []);
});

test("template interpolation code remains visible to executable-source rules", () => {
  const report = analyseFixture(`export function render(input: string): string {
  return \`value: \${eval(input)}\`;
}
`);
  assert.equal(report.findings.some((entry) => entry.ruleId === "security.eval-call"), true);
});

test("unused import detects multiline named imports", () => {
  const report = analyseFixture(`import {
  usedThing,
  unusedThing,
} from "./helpers";

export function render(): string {
  return usedThing();
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "waste.unused-import");
  assert.deepEqual(findings.map((entry) => entry.symbol), ["unusedThing"]);
});

test("countMatches does not mutate caller-owned global regex state", () => {
  const pattern = /value/g;
  const preservedLastIndex = 3;
  pattern.lastIndex = preservedLastIndex;
  assert.equal(countMatches("value value", pattern), 2);
  assert.equal(pattern.lastIndex, preservedLastIndex);
});

test("FP-#1 parse-error does not fire on valid nested template literals", () => {
  const report = analyseFixture(`const names = ["a", "b"];
const banner = \`**Skills:** \${names.map((n) => \`\\\`\${n}\\\`\`).join(", ")}\`;
void banner;
`);
  assert.deepEqual(report.diagnostics, []);
});

test("FP-#4 waste.unreachable-code respects braceless if-return guard clauses", () => {
  const report = analyseFixture(`function route(command: string): string {
  if (command === "quality")
    return "quality-result";
  if (command === "skill")
    return "skill-result";
  return "default";
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "waste.unreachable-code");
  assert.deepEqual(findings, []);
});

test("waste.unreachable-code keeps a braceless guard open across a comment", () => {
  const report = analyseFixture(`export function start(isReady: boolean): void {
  if (!isReady)
    // The caller retries later.
    return;
  launch();
  return;
  launch();
}
`);
  assert.deepEqual(report.findings.filter((entry) => entry.ruleId === "waste.unreachable-code").map((entry) => entry.line), [7]);
});

test("FP-#12 waste.unreachable-code recognises multi-line if predicate", () => {
  // Verbatim repro from the 2026-05-25 goat-flow feedback §1: when an if-predicate spans several
  // lines and ends in a braceless consequent, the consequent is the conditional body. The next
  // top-level return is the function's only unconditional exit and must not be flagged.
  const report = analyseFixture(`function isSideEffectful(method: string, path: string): boolean {
  if (
    method === "POST" &&
    path.startsWith("/api/")
  )
    return true;
  return method === "DELETE" && path.startsWith("/api/terminal/");
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "waste.unreachable-code");
  assert.deepEqual(findings, []);
});

test("FP-#13 waste.unreachable-code recognises multi-line while predicate", () => {
  // Parallel coverage for `while (\n …\n)\n  body;\nnext` - the body is conditional and `next` must
  // not be flagged. while/for/if share the same braceless-opener detection path.
  const report = analyseFixture(`function drain(items: number[]): number {
  let total = 0;
  while (
    items.length > 0 &&
    total < 100
  )
    total += items.shift() ?? 0;
  return total;
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "waste.unreachable-code");
  assert.deepEqual(findings, []);
});

test("FP-#14 waste.unreachable-code recognises single-line predicate", () => {
  // Regression guard for the original FP-#4 protection - the paren-depth change must not
  // regress the single-line `if (x)\n  return;\nnext` case. Two distinct guard clauses ensure both
  // the first and second consequent are correctly treated as conditional.
  const report = analyseFixture(`function pick(command: string, fallback: string): string {
  if (command === "quality")
    return "quality-result";
  if (command === "skill")
    return "skill-result";
  return fallback;
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "waste.unreachable-code");
  assert.deepEqual(findings, []);
});

test("FP-#15 waste.unreachable-code still flags genuine unreachable code", () => {
  // Negative test: the rule's real signal must survive nested parentheses. A `return;` followed by another
  // top-level statement (no conditional context) is unreachable and must still fire.
  // The expected firing line is the third line of the fixture (where `console.log` sits after the
  // unconditional return on line 2).
  const expectedUnreachableLine = 3;
  const report = analyseFixture(`function genuinelyUnreachable(x: number): boolean {
  return x > 0;
  console.log("never");
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "waste.unreachable-code");
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.line, expectedUnreachableLine);
});

// Contract: a statement is unreachable only when an earlier one in the same list always leaves it, whatever the layout.
test("waste.unreachable-code reads statements, not lines", () => {
  // Only the lines after the `if`/`else` and after the last `return` can never run; every other pair is a layout that once misled the rule.
  const report = analyseFixture(`const originalExit = process.exit;
export function pick(rows: string[], fallback: string): string {
  if (
    rows.some((row) => {
      if (row === "") return false;
      return row === fallback;
    })
  )
    return fallback;
  if (rows.length === 0) {
    rows.push(fallback);
  } else if (
    rows.includes("last")
  )
    return "last";
  const [first] = rows;
  process.exit = originalExit;
  return describe(first);
  function describe(row = ""): string {
    return row;
  }
}
export function drain(rows: string[]): number {
  for (const row of rows) {
    if (row) { continue; } else { break; }
    console.log(row);
  }
  return rows.length

  console.log("never")
}
`);
  assert.deepEqual(report.findings.filter((entry) => entry.ruleId === "waste.unreachable-code").map((entry) => entry.line), [26, 30]);
});

test("FP-#16 waste.swallowed-catch accepts /* ignore */ rationale", () => {
  // Bare-token vocabulary widening (§2.2 of the 2026-05-25 feedback): the most common idiom for
  // documented teardown swallows is a one-word comment. Five common forms must clear; an empty
  // catch body must still fire so the rule's real signal is preserved.
  const report = analyseFixture(`async function close(stream: { close(): Promise<void> }): Promise<void> {
  try {
    await stream.close();
  } catch {
    /* ignore */
  }
}
`, SWALLOWED_CATCH_ON);
  const findings = report.findings.filter((entry) => entry.ruleId === "waste.swallowed-catch");
  assert.deepEqual(findings, []);
});

test("FP-#17 waste.swallowed-catch accepts /* cleanup */ rationale", () => {
  const report = analyseFixture(`async function release(handle: { close(): void }): Promise<void> {
  try {
    handle.close();
  } catch {
    /* cleanup */
  }
}
`, SWALLOWED_CATCH_ON);
  const findings = report.findings.filter((entry) => entry.ruleId === "waste.swallowed-catch");
  assert.deepEqual(findings, []);
});

test("FP-#18 waste.swallowed-catch accepts /* teardown */ rationale", () => {
  const report = analyseFixture(`function dispose(handle: { close(): void }): void {
  try {
    handle.close();
  } catch {
    /* teardown */
  }
}
`, SWALLOWED_CATCH_ON);
  const findings = report.findings.filter((entry) => entry.ruleId === "waste.swallowed-catch");
  assert.deepEqual(findings, []);
});

test("FP-#19 waste.swallowed-catch accepts /* no-op */ rationale", () => {
  const report = analyseFixture(`function tryParse(value: string): unknown {
  try {
    return JSON.parse(value);
  } catch {
    /* no-op */
  }
  return undefined;
}
`, SWALLOWED_CATCH_ON);
  const findings = report.findings.filter((entry) => entry.ruleId === "waste.swallowed-catch");
  assert.deepEqual(findings, []);
});

test("family abbreviation defaults require projects to opt in to fn and cb", () => {
  const abbreviatedParameterSource = `export function bind(fn: (value: number) => number, cb: () => void): (value: number) => number {
  return (value: number) => {
    const result = fn(value);
    cb();
    return result;
  };
}
`;
  const defaultShortVariableSymbols = analyseFixture(abbreviatedParameterSource).findings
    .filter((entry) => entry.ruleId === "naming.short-variable")
    .map((entry) => entry.symbol)
    .sort();
  const configuredShortVariableFindings = analyseFixture(abbreviatedParameterSource, { config: { allowlists: { acceptedAbbreviations: ["cb", "fn"] } } }).findings
    .filter((entry) => entry.ruleId === "naming.short-variable");

  assert.deepEqual(defaultShortVariableSymbols, ["cb", "fn"]);
  assert.deepEqual(configuredShortVariableFindings, []);
});

test("FP-#23 naming.short-variable accepts for-of binding in short body", () => {
  // §2.8(b): a single-character binding inside a for-of whose body spans ≤ 10 lines is idiomatic
  // (the scope is locally obvious). The walker scans forward through codeLines to count body lines.
  const report = analyseFixture(`export function logAll(files: string[]): void {
  for (const f of files) {
    console.log(f);
  }
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "naming.short-variable");
  assert.deepEqual(findings, []);
});

test("FP-#24 naming.short-variable still flags for-of binding in long body", () => {
  /*
   * Negative fixture covers the long-body regression: when the body is > 10 lines the binding
   * outlives the locally obvious scope and the rule's signal returns. Body below spans 12 lines
   * (open brace to close brace).
   */
  const report = analyseFixture(`export function processFiles(files: string[]): number {
  let total = 0;
  for (const f of files) {
    const length = f.length;
    const first = f.charAt(0);
    const last = f.charAt(length - 1);
    const upper = f.toUpperCase();
    const lower = f.toLowerCase();
    const reversed = f.split("").reverse().join("");
    const padded = f.padEnd(20);
    const trimmed = f.trim();
    const replaced = f.replace(/x/g, "y");
    total += length + first.length + last.length + upper.length + lower.length + reversed.length + padded.length + trimmed.length + replaced.length;
  }
  return total;
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "naming.short-variable" && entry.symbol === "f");
  assert.equal(findings.length, 1);
});

test("FP-#25 naming.short-variable still flags non-for-of short declaration", () => {
  // Negative: the for-of body exemption must NOT leak into ordinary `const x = …` declarations.
  // The rule's primary signal (short variables in general scope) is preserved.
  const report = analyseFixture(`export function compute(): number {
  const x = 5;
  return x * 2;
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "naming.short-variable" && entry.symbol === "x");
  assert.equal(findings.length, 1);
});

test("FP-#41 summary renders per-severity rule rows with description", () => {
  // The top-N rules block carries per-severity split + one-line description so an operator
  // triaging a noisy run can see whether the top entry is errors or advisories at a glance.
  const report = analyseFixture(`function helperOne(): void { eval(input); }
function helperTwo(): void { eval(input); }
`);
  const summary = renderSummary(report);
  // The eval calls fire security.eval-call as error-severity findings; the row should show the err
  // count and the rule's description from the catalogue.
  assert.match(summary, /- security\.eval-call: \d+ \(\d+ err \/ \d+ warn \/ \d+ adv\) - Flags eval\(\) dynamic code execution\./);
});

test("FP-#42 summary rule row truncates long description with ellipsis", () => {
  // The description budget keeps each row legible at 100 columns. A rule with a long description
  // (`docs.missing-internal-function-doc` is the longest documentation-pillar description today)
  // should render with a trailing ellipsis when it exceeds the 60-char body limit.
  const report = analyseFixture(`function helperOne(): void {}
function helperTwo(): void {}
`);
  const summary = renderSummary(report);
  assert.match(summary, /- docs\.missing-internal-function-doc: \d+ \(\d+ err \/ \d+ warn \/ \d+ adv\) - .*…/);
});

test("FP-#43 analyse text footer hint appears at threshold and not below", () => {
  // Synthetic fixture crafted to cross the 50-finding threshold. Each `var copyN = x;` line fires
  // modernisation.var-declaration, so we generate enough lines to push past 50.
  const aboveThreshold = analyseFixture(`function noisy(x: unknown): boolean {
${Array.from({ length: 55 }, (_, index) => "  var copy" + index + " = x;").join("\n")}
  return false;
}
`);
  const aboveText = renderReport(aboveThreshold, "text");
  assert.match(aboveText, /Tip: \d+ findings is more than a flat list usefully shows/);

  const belowThreshold = analyseFixture(`function clean(x: unknown): boolean {
  return x === null;
}
`);
  const belowText = renderReport(belowThreshold, "text");
  assert.equal(/Tip: \d+ findings/.test(belowText), false);
});

test("FP-#44 analyse footer hint does not appear in HTML / markdown / JSON outputs", () => {
  // Negative coverage: the volume hint is text-only by design. HTML/Markdown/JSON consumers parse
  // their format strictly and a stray "Tip:" line would break them.
  const report = analyseFixture(`function noisy(x: unknown, y: unknown): boolean {
${Array.from({ length: 55 }, () => "  if (x == y) return true;").join("\n")}
  return false;
}
`);
  const html = renderReport(report, "html");
  const markdown = renderReport(report, "markdown");
  const json = renderReport(report, "json");
  assert.equal(/Tip: \d+ findings/.test(html), false);
  assert.equal(/Tip: \d+ findings/.test(markdown), false);
  assert.equal(/Tip: \d+ findings/.test(json), false);
});

test("FP-#45 v3 analysis omits retired topRules while preserving score values", () => {
  // The v3 summary omits the independent machine-summary ranking. Human summary rule rows remain, while
  // analysis JSON carries the native score once in the canonical composite container.
  const report = analyseFixture(`function helperOne(): void { eval(input); }
`);
  const json = JSON.parse(renderReport(report, "json"));
  const scoreKeys = Object.keys(json.score).sort();
  assert.deepEqual(scoreKeys, ["clusters", "composite", "evaluatedFiles", "pillars", "ruleAttribution", "scoredPillars", "topOffenders"]);
  assert.deepEqual(json.score.composite, { grade: report.score.grade, score: report.score.composite });
});

test("FP-#38 summary renderers include per-severity grade breakdown lines", () => {
  // §3.2(a): an F composite driven entirely by advisories reads identically to an F driven by
  // errors in the headline. The breakdown lines surface the difference. Text + markdown surfaces
  // both render the three lines; HTML renders three grade pills. The JSON adapter keeps those
  // presentation rows out of the machine score (covered by FP-#40 below).
  const report = analyseFixture(`function helperOne(): void { eval(input); }
function helperTwo(): void { eval(input); }
`);
  const textOutput = renderReport(report, "text");
  assert.match(textOutput, /Composite: [A-F] \(\d+\.\d{2} \/ 100\)/);
  assert.match(textOutput, /Errors:\s+[A-F] \(\d+\)/);
  assert.match(textOutput, /Warnings:\s+[A-F] \(\d+\)/);
  assert.match(textOutput, /Advisory:\s+[A-F] \(\d+\)/);

  const markdownOutput = renderReport(report, "markdown");
  assert.match(markdownOutput, /Composite: \*\*[A-F] \(\d+\.\d{2} \/ 100\)\*\*/);
  assert.match(markdownOutput, /- Errors:\s+[A-F] \(\d+\)/);
  assert.match(markdownOutput, /- Warnings:\s+[A-F] \(\d+\)/);
  assert.match(markdownOutput, /- Advisory:\s+[A-F] \(\d+\)/);

  const htmlOutput = renderReport(report, "html");
  assert.match(htmlOutput, /severity-grades/);
  assert.match(htmlOutput, /Errors <span class="grade-pill/);
  assert.match(htmlOutput, /Warnings <span class="grade-pill/);
  assert.match(htmlOutput, /Advisory <span class="grade-pill/);
});

test("FP-#39 top-offender lines use quality N.N/100 wording in summary", () => {
  // §3.3: the trailing `score 0.0` was opaque - the new wording (`quality 0.0/100`) reads as a
  // labelled quality metric so an operator scanning the top-offender list knows what the number is.
  const report = analyseFixture(`function helperOne(): void { eval(input); }
function helperTwo(): void { eval(input); }
`);
  const summary = renderSummary(report);
  assert.match(summary, /quality \d+\.\d\/100/);
  assert.equal(/findings, score \d+\.\d/.test(summary), false);
});

test("FP-#40 v3 adapter preserves score values while changing only their container shape", () => {
  // The machine adapter nests the
  // existing composite value and grade without adding a second calculation or legacy score alias.
  const report = analyseFixture(`function helperOne(): void { eval(input); }
`);
  const json = JSON.parse(renderReport(report, "json"));
  assert.equal(json.schemaVersion, "gruff.analysis.v3");
  const scoreKeys = Object.keys(json.score).sort();
  assert.deepEqual(scoreKeys, ["clusters", "composite", "evaluatedFiles", "pillars", "ruleAttribution", "scoredPillars", "topOffenders"]);
  assert.deepEqual(json.score.composite, { grade: report.score.grade, score: report.score.composite });
});

test("FP-#32 docs.missing-exported-function-doc fires on export function", () => {
  // §2.9 of the 2026-05-25 feedback: exported API surface fires the warning-tier variant; the
  // baseline `export function foo()` shape is the canonical case.
  const report = analyseFixture(`export function publicHelper(): string {
  return "hello";
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "docs.missing-exported-function-doc" && entry.symbol === "publicHelper");
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.severity, "warning");
});

test("FP-#33 docs.missing-exported-function-doc fires on export const fn = () => ...", () => {
  // Pattern 3 extension: `export const fn = () => ...` is the arrow-assignment export shape; previously
  // the block-pattern regex didn't match the leading `export`, so neither variant of the doc rule
  // fired. The regex matches and isExported flags the binding as exported. The fixture
  // intentionally omits the return-type annotation because the underlying pattern 3 regex doesn't
  // accept `: Foo` between `)` and `=>` (a pre-existing limitation).
  const report = analyseFixture(`export const publicArrow = (input) => {
  return input + 1;
};
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "docs.missing-exported-function-doc" && entry.symbol === "publicArrow");
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.severity, "warning");
});

test("FP-#33b docs.missing-exported-function-doc fires on plain and aliased re-exports", () => {
  // Locally-declared functions re-exported via `export { foo }` or `export { foo as bar }` are
  // public surface; the rule keys off the local declaration name in either form.
  const plain = analyseFixture(`function publicViaReExport(): string { return "hi"; }\n\nexport { publicViaReExport };\n`);
  const aliased = analyseFixture(`function localFn(): number { return 1; }\n\nexport { localFn as exposedFn };\n`);
  assert.equal(plain.findings.find((entry) => entry.ruleId === "docs.missing-exported-function-doc" && entry.symbol === "publicViaReExport")?.severity, "warning");
  assert.equal(aliased.findings.find((entry) => entry.ruleId === "docs.missing-exported-function-doc" && entry.symbol === "localFn")?.severity, "warning");
});

test("FP-#33e docs.missing-exported-function-doc fires on export default function", () => {
  // Pattern 2 in functionBlockPatterns accepts the optional `default` token so the declaration parses.
  const report = analyseFixture(`export default function defaultHelper(): number {
  return 42;
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "docs.missing-exported-function-doc" && entry.symbol === "defaultHelper");
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.severity, "warning");
});

test("FP-#33d local declaration stays internal when a same-named symbol is re-exported via `from`", () => {
  // `export { foo } from "./x"` does not bind `foo` locally; the local helper must stay internal.
  const report = analyseFixture(`function helper(): number {
  return 1;
}

export { helper } from "./other";
`);
  assert.equal(report.findings.some((entry) => entry.ruleId === "docs.missing-exported-function-doc" && entry.symbol === "helper"), false);
  assert.equal(report.findings.filter((entry) => entry.ruleId === "docs.missing-internal-function-doc" && entry.symbol === "helper").length, 1);
});

test("FP-#34 docs.missing-internal-function-doc fires on internal helper", () => {
  // Internal helpers fire the advisory variant. The body's lack of leading comment is the trigger;
  // a function with even a brief leading comment clears.
  const report = analyseFixture(`function internalHelper(): string {
  return "internal";
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "docs.missing-internal-function-doc" && entry.symbol === "internalHelper");
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.severity, "advisory");
});

test("FP-#35 docs.missing-exported-function-doc clears when leading comment present", () => {
  // Negative for the exported variant: a leading comment satisfies the rule for both severities.
  const report = analyseFixture(`// Returns a greeting.
export function publicHelper(): string {
  return "hello";
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "docs.missing-exported-function-doc");
  assert.deepEqual(findings, []);
});

test("FP-#36 docs.missing-internal-function-doc clears when leading comment present", () => {
  // Negative for the internal variant. Symmetric coverage with the exported clear case.
  const report = analyseFixture(`// Joins parts with a separator.
function internalHelper(parts: string[]): string {
  return parts.join("-");
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "docs.missing-internal-function-doc");
  assert.deepEqual(findings, []);
});

test("FP-#37 docs.missing-exported-function-doc and docs.missing-internal-function-doc separate by export status", () => {
  // Combined: one file with both shapes proves the rule splits emission correctly. The exported
  // entry fires the warning-tier rule; the internal entry fires the advisory-tier rule. Both
  // appear in the same scan with the correct rule IDs and severities.
  const report = analyseFixture(`export function publicEntry(): string {
  return helper();
}

function helper(): string {
  return "value";
}
`);
  const exported = report.findings.filter((entry) => entry.ruleId === "docs.missing-exported-function-doc" && entry.symbol === "publicEntry");
  const internal = report.findings.filter((entry) => entry.ruleId === "docs.missing-internal-function-doc" && entry.symbol === "helper");
  assert.equal(exported.length, 1);
  assert.equal(internal.length, 1);
  assert.equal(exported[0]?.severity, "warning");
  assert.equal(internal[0]?.severity, "advisory");
});

test("FP-#26 test-quality.loop-in-test accepts literal-array fixture loop", () => {
  // §2.6 of the 2026-05-25 feedback: table-test pattern iterating over a literal array with an
  // assertion in the body is parametric coverage, not control-flow noise. Suppression criteria
  // are: iterable is `[...]`, body has no branching, and body's last statement is an assertion.
  const report = analyseFixture(`test("table coverage", () => {
  for (const x of [1, 2, 3]) {
    assert.equal(x > 0, true);
  }
});
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "test-quality.loop-in-test");
  assert.deepEqual(findings, []);
});

test("FP-#27 test-quality.loop-in-test accepts Object.entries fixture loop", () => {
  // Sibling shape: `Object.entries(literal)` is the property-bag table-test idiom.
  const report = analyseFixture(`test("entry coverage", () => {
  for (const [k, v] of Object.entries({a: 1, b: 2})) {
    expect(v).toBeDefined();
    void k;
  }
});
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "test-quality.loop-in-test");
  assert.deepEqual(findings, []);
});

test("FP-#28 test-quality.loop-in-test still flags dynamic-iterable loop", () => {
  // Negative: when the iterable is a function call (network, fixture builder, etc.) the loop is
  // genuine control flow and the rule's signal returns.
  const report = analyseFixture(`test("dynamic loop", async () => {
  for (const item of await fetchItems()) {
    assert.ok(item);
  }
});
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "test-quality.loop-in-test");
  assert.equal(findings.length, 1);
});

test("FP-#29 test-quality.loop-in-test still flags conditional inside literal-array loop", () => {
  // Negative: even with a literal-array iterable, the presence of an `if` inside the body means
  // not every branch terminates in an assertion. The conservative isFixtureLoop heuristic opts out
  // when any if/switch/case/default is detected; the rule then fires on the inner assertion.
  const report = analyseFixture(`test("conditional body", () => {
  for (const x of [1, 2, 3]) {
    if (x > 1) {
      assert.ok(x);
    }
  }
});
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "test-quality.loop-in-test");
  assert.equal(findings.length, 1);
});

test("FP-#20 waste.swallowed-catch still flags /* silent */ and empty catch", () => {
  // Negative coverage: two forms deliberately NOT widened. `silent` matches real defects in
  // goat-flow's dashboard-projects.ts and must keep firing. Empty catch bodies are the rule's
  // primary signal. Deferred-work markers were never in any widened set, so they need no explicit
  // case here.
  const silentReport = analyseFixture(`function f(handle: { close(): void }): void {
  try { handle.close(); } catch {
    /* silent */
  }
}
`, SWALLOWED_CATCH_ON);
  assert.equal(silentReport.findings.some((entry) => entry.ruleId === "waste.swallowed-catch"), true);

  const emptyReport = analyseFixture(`function h(handle: { close(): void }): void {
  try { handle.close(); } catch {}
}
`, SWALLOWED_CATCH_ON);
  assert.equal(emptyReport.findings.some((entry) => entry.ruleId === "waste.swallowed-catch"), true);
});

// Fixture purpose: the public-export inventory resolved `export { Foo as Bar }` to the local
// declaration and kept the local name, so the class/file rule compared `Foo` against `bar.ts`.
// Stable contract: the rule judges the module's public name, because that is what it advertises.
test("FP-#47 an aliased sole-class export matching its file name stays quiet", () => {
  const aliasedReport = analyseProject({
    "bar.ts": `// File overview: aliased sole-class export.

/** Does a thing. */
class Foo {
  /** Runs the thing. */
  runThing(): number {
    return 1;
  }
}

export { Foo as Bar };
`,
  });
  assert.equal(aliasedReport.findings.some((entry) => entry.ruleId === "naming.class-file-mismatch"), false);

  // An alias that genuinely matches neither the class nor the file must still fire.
  const mismatchedReport = analyseProject({
    "bar.ts": `// File overview: aliased sole-class export with a real mismatch.

/** Does a thing. */
class Foo {
  /** Runs the thing. */
  runThing(): number {
    return 1;
  }
}

export { Foo as Widget };
`,
  });
  assert.equal(mismatchedReport.findings.some((entry) => entry.ruleId === "naming.class-file-mismatch"), true);
});

// Fixture purpose: the callable match point anchors on the name line, so a declaration whose
// modifiers sit on the previous line hid its own docblock from the leading-comment check.
// Stable contract: documentation findings follow the declaration, not the name's line number.
test("FP-#48 a documented split-line declaration keeps its docblock", () => {
  const documentedReport = analyseFixture(`// File overview: split-line documented export.

/**
 * Returns the configured limit.
 *
 * @returns the limit value
 */
export async function
publicApi(): Promise<number> {
  return 1;
}
`);
  assert.equal(documentedReport.findings.some((entry) => entry.ruleId === "docs.missing-exported-function-doc"), false);

  // The same split-line shape without a docblock must still fire. The intervening statement keeps
  // the file-overview comment from reading as this declaration's own leading comment.
  const undocumentedReport = analyseFixture(`// File overview: split-line undocumented export.

const configuredLimit = 1;

export async function
publicApi(): Promise<number> {
  return configuredLimit;
}
`);
  assert.equal(undocumentedReport.findings.some((entry) => entry.ruleId === "docs.missing-exported-function-doc"), true);
});

// Fixture purpose: decorated methods are the common form of the same anchor bug. A comment sits
// above the decorators, but the check started at the name line and saw only `@HttpCode(200)`.
// Stable contract: decorators belong to the declaration, so documentation above them counts.
test("FP-#49 a comment above a method's decorators counts as its documentation", () => {
  const documentedReport = analyseFixture(`// File overview: decorated controller methods.

export class OrderController {
  // Sums the supplied values and returns the total.
  @Post("sum")
  @HttpCode(200)
  sumValues(values: number[]): number {
    return values.reduce((total, value) => total + value, 0);
  }
}
`);
  const missingDocRules = ["docs.missing-internal-function-doc", "docs.missing-exported-function-doc"];
  assert.equal(documentedReport.findings.some((entry) => missingDocRules.includes(entry.ruleId)), false);

  // A decorated method with nothing above it must still report missing documentation.
  const undocumentedReport = analyseFixture(`// File overview: decorated controller methods.

export class OrderController {
  private readonly auditTrail: string[] = [];

  @Post("sum")
  @HttpCode(200)
  sumValues(values: number[]): number {
    return values.reduce((total, value) => total + value, 0);
  }
}
`);
  assert.equal(undocumentedReport.findings.some((entry) => missingDocRules.includes(entry.ruleId)), true);
});

test("a declaration's JSDoc survives a multi-line decorator or a line comment below it", () => {
  // Fixture covers comments that used to lose their declaration, beside two classes whose comments really are missing.
  const report = analyseFixture(`// File overview: decorated declarations.
/** Shows one tab. */
@Component({
  selector: "tab",
})
export class Tab {}

/** Stores a real number. */
// The base type is shared with Decimal.
export class Real {}

// Describes one row.
/** @internal */
export interface Row { key: string }

@Component({
  selector: "bare",
})
export class Bare {}

/** Describes the constant, not the class. */
const width = 1;
@Component({ selector: "plain" })
export class Plain {}
`);
  const undocumented = report.findings.filter((entry) => ["docs.missing-public-doc", "docs.missing-interface-doc"].includes(entry.ruleId));
  assert.deepEqual(undocumented.map((entry) => entry.symbol), ["Bare", "Plain"]);
});

// The upward search for decorators used to climb over neighbouring class fields and report a constructor on an earlier member's line.
test("a class member without a comment reports on its own first line", () => {
  const report = analyseFixture(`// File overview: decorated members.
/** Shows a panel. */
export class Panel {
  @Input() title = "";
  @Output() closed = new EventEmitter();

  constructor(private readonly host: Host) { host.attach(this); }

  @HostListener("click")
  handleClick(event: Event): void { this.closed.emit(event); }
}
`);
  const members = report.findings.filter((entry) => /^docs\.missing-(?:internal|exported)-function-doc$/.test(entry.ruleId));
  assert.deepEqual(members.map((entry) => [entry.symbol, entry.line]), [["constructor", 7], ["handleClick", 9]]);
});

test("names and ambient globals that must be written that way stay quiet", () => {
  const report = analyseFixture(`// File overview: schema helpers.
declare global {
  var cachedClient: Client | undefined;
}
var legacy = 1;
/** Accepts every value. @returns the schema */
export function any(): Schema { return new Schema(legacy); }
/** Reads a value. @param input - raw value @returns the value */
export function read(input: any): Schema { return input; }
`);
  const reported = report.findings.filter((entry) => ["modernisation.var-declaration", "waste.exported-any"].includes(entry.ruleId));
  assert.deepEqual(reported.map((entry) => [entry.ruleId, entry.line]).sort(), [["modernisation.var-declaration", 5], ["waste.exported-any", 9]]);
});

// TypeScript ends a line at a lone CR, LS or PS and findings do not. An exemption by line would then hide the `var` or class below the exempt one.
test("exemptions by line stay off in a file with other line breaks", () => {
  const reported = ["\r", "\u2028", "\u2029"].map((separator) => {
    const report = analyseFixture(`// File overview: sample.${separator}// More.
declare global {
  var ambient: number;
}
var real = 1;
/** Described. */
// More.
export class Described {}
export class Bare {}
`);
    return report.findings.filter((entry) => ["modernisation.var-declaration", "docs.missing-public-doc"].includes(entry.ruleId)).map((entry) => entry.line);
  });
  assert.deepEqual(reported, [[3, 5, 8, 9], [3, 5, 8, 9], [3, 5, 8, 9]]);
});

// Fixture purpose: the local-callable exemption reads the binding line, so an exported arrow was
// treated as local. Its rationale is that parameters sit beside their implementation, which is not
// true of a cross-file export. Stable contract: equally public shapes are judged equally.
test("FP-#50 short parameters stay reported on exported variable-bound callables", () => {
  const exportedReport = analyseFixture(`// File overview: exported callables with short parameters.

/**
 * Transforms a value for the public API.
 *
 * @param x - the value to transform
 * @returns the transformed value
 */
export const transform = (x: number): number => {
  return x * 2;
};
`);
  assert.equal(exportedReport.findings.some((entry) => entry.ruleId === "naming.short-variable"), true);

  // A module-local arrow keeps the exemption the rule was introduced to provide.
  const localReport = analyseFixture(`// File overview: local callable with a short parameter.

const transform = (x: number): number => {
  return x * 2;
};

/**
 * Doubles the supplied total.
 *
 * @param total - value to double
 * @returns the doubled value
 */
export function doubleTotal(total: number): number {
  return transform(total);
}
`);
  assert.equal(localReport.findings.some((entry) => entry.ruleId === "naming.short-variable"), false);
});

test("block anchors land on the declaration, never on the blank line above it", () => {
  // The prefix walk absorbs decorators, docblocks and blank lines so a block includes its leading
  // documentation. The old scanner also stopped on the blank separator, so a finding pointed at empty
  // space belonging to the declaration above - un-triageable, and un-suppressible by line.
  const source = `export function first(): number {
  return 1;
}

/** Doc line for second. */
export function second(alpha: number, beta: number): number {
  return alpha + beta;
}

test("mutates global state", () => {
  process.env.MODE = "test";
});
`;
  const report = analyseFixture(source);
  const lines = source.split("\n");

  assert.ok(report.findings.length > 0, "the anchor fixture produced no findings, so it proved nothing");

  // The claim is about the source text at the reported line, not about which rules happened to fire.
  for (const finding of report.findings) {
    const text = finding.line === undefined ? "x" : (lines[finding.line - 1] ?? "");
    assert.equal(text.trim() === "", false, `${finding.ruleId} anchors on blank line ${String(finding.line)}`);
  }

  const byRule = new Map(report.findings.map((finding) => [finding.ruleId, finding.line]));
  // Named so the assertions below read as source positions rather than bare numbers: `second` is preceded
  // by a blank line and a docblock, and the test callable is preceded by a blank line only.
  const docblockLineOfSecond = 5;
  const declarationLineOfTestCallable = 10;

  // The anchor is the docblock, never the blank line 4 that separates it from `first`.
  assert.equal(byRule.get("docs.missing-param-tag"), docblockLineOfSecond);
  // The anchor is the callable's own declaration line, never the blank line 9 above it.
  assert.equal(byRule.get("test-quality.global-state-mutation"), declarationLineOfTestCallable);
});

// A file overview or a divider above a function is not that function's docblock, so the
// missing-doc rule reports the function and the docblock rules do not judge that comment.
const FUNCTION_DOC_RULE_IDS = new Set(["docs.missing-exported-function-doc", "docs.missing-param-tag", "docs.missing-return-tag"]);

// Analyzes the fixture program in source and returns rule and symbol lines for the selected documentation rules in deterministic sorted order.
// Returns an empty list when none of those rules report.
function functionDocFindings(source: string): string[] {
  return analyseFixture(source)
    .findings.filter((entry) => FUNCTION_DOC_RULE_IDS.has(entry.ruleId))
    .map((entry) => `${entry.ruleId} ${entry.symbol ?? ""}`)
    .sort();
}

test("a file overview above the first function is not its docblock", () => {
  // A blank line after it, or a file-level tag, marks the opening comment as the file's overview.
  const afterBlankLine = functionDocFindings(`/** Label helpers shared by the report renderers. */

export function joinAfterOverview(left: string): string {
  return left.trim();
}
`);
  const tagged = functionDocFindings(`/** @file Label helpers shared by the report renderers. */
export function joinAfterFileTag(left: string): string {
  return left.trim();
}
`);
  assert.deepEqual(afterBlankLine, ["docs.missing-exported-function-doc joinAfterOverview"]);
  assert.deepEqual(tagged, ["docs.missing-exported-function-doc joinAfterFileTag"]);
});

test("a divider comment above a function is not its docblock", () => {
  const findings = functionDocFindings(`// Fixture module for divider comments.
import { join } from "node:path";

// ---- helpers
export function afterLineDivider(left: string): string {
  return join(left);
}

/* ==== */
export function afterBlockDivider(left: string): string {
  return join(left);
}

// -----
export function afterDashDivider(left: string): string {
  return join(left);
}

/** ---- */
export function afterDocDivider(left: string): string {
  return join(left);
}
`);
  assert.deepEqual(findings, [
    "docs.missing-exported-function-doc afterBlockDivider",
    "docs.missing-exported-function-doc afterDashDivider",
    "docs.missing-exported-function-doc afterDocDivider",
    "docs.missing-exported-function-doc afterLineDivider",
  ]);
});

test("a function's own docblock still counts at the top of a file and below a divider", () => {
  // Control: the tag rules still read each docblock, and the missing-doc rule stays quiet.
  const findings = functionDocFindings(`/** Joins one label for the report header. */
export function joinAtTop(left: string): string {
  return left.trim();
}

// ---- helpers
/** Joins one label for the report footer. */
export function joinBelowDivider(left: string): string {
  return left.trim();
}
`);
  assert.deepEqual(findings, [
    "docs.missing-param-tag joinAtTop",
    "docs.missing-param-tag joinBelowDivider",
    "docs.missing-return-tag joinAtTop",
    "docs.missing-return-tag joinBelowDivider",
  ]);
});

// Analyses the TypeScript fixture in source and returns the readonly-candidate symbols in stable sorted order.
// Uses an empty string for a missing symbol so that assertions can see a finding even when it names no field.
// Returns an empty list when the fixture produces no candidates.
function readonlyCandidates(source: string): string[] {
  return analyseFixture(source)
    .findings.filter((entry) => entry.ruleId === "modernisation.readonly-property-candidate")
    .map((entry) => entry.symbol ?? "")
    .sort();
}

test("T-10 readonly candidates skip a field a method reassigns", () => {
  // The T-10 reproduction: `timerId` is reassigned in schedule(), so only `label` can become readonly.
  const candidates = readonlyCandidates(`/** Retries a connection on a timer. */
export class Reconnector {
  private timerId: number | null;
  private label: string;

  constructor(private readonly delayMs: number) {
    this.timerId = null;
    this.label = "idle";
  }

  schedule(): void {
    this.timerId = setTimeout(() => this.schedule(), this.delayMs);
  }

  describe(): string {
    return this.label + ":" + this.timerId;
  }
}
`);
  assert.deepEqual(candidates, ["label"]);
});

test("T-10 every write form outside the constructor disqualifies a field", () => {
  // Each field but `kept` has one write the constructor exemption does not cover, including a write
  // from a callback inside the constructor and a write to another instance of the same class.
  const candidates = readonlyCandidates(`export class Counter {
  private kept: number;
  private total: number;
  private hits: number;
  private first: string;
  private named: string;
  private cleared: string;
  private looped: string;
  private deferred: string;
  private shared: string;

  constructor(items: string[]) {
    this.kept = 0;
    this.total = 0;
    this.hits = 0;
    this.first = "";
    this.named = "";
    this.cleared = "";
    this.looped = "";
    this.deferred = "";
    this.shared = "";
    items.forEach(() => { this.deferred = "seen"; });
  }

  update(items: string[], other: Counter, source: { named: string }): void {
    this.total += items.length;
    this.hits++;
    [this.first] = items;
    ({ named: this.named } = source);
    delete (this as { cleared?: string }).cleared;
    for (this.looped of items) {
      void this.looped;
    }
    other.shared = this.kept.toString();
  }
}
`);
  assert.deepEqual(candidates, ["kept"]);
});

test("T-10 a class writing through this[...] or Object.assign(this, ...) reports no field", () => {
  // Neither write names its member in the syntax tree, so no field in either class is provably unwritten.
  const candidates = readonlyCandidates(`export class ByKey {
  private label: string;

  constructor(key: "label", value: string) {
    this.label = "";
    this[key] = value;
  }
}

export class Merged {
  private label: string;

  constructor(init: Partial<Merged>) {
    this.label = "";
    Object.assign(this, init);
  }
}
`);
  assert.deepEqual(candidates, []);
});

test("T-10 public, protected, static and unparseable fields are not readonly candidates", () => {
  // Another file can write a public or protected field; a static field is not a constructor assignment;
  // a file the parser reports errors for has unknown writes. Only the private instance field reports.
  const candidates = readonlyCandidates(`export class Visibility {
  public shown: string;
  protected inherited: string;
  private static count: number;
  private hidden: string;

  constructor() {
    this.shown = "";
    this.inherited = "";
    this.hidden = "";
  }
}
`);
  assert.deepEqual(candidates, ["hidden"]);
  assert.deepEqual(readonlyCandidates(`export class Broken {
  private label: string;

  constructor() {
    this.label = "";
  }
`), []);
});

test("waste.unused-import handles inline type specifiers and aliases via AST without flagging the type keyword", () => {
  // Inline type modifiers (`import { test, type TestContext }`) must resolve to the local binding,
  // never the `type` keyword, and must still catch truly unused inline type imports even when
  // another `type` keyword appears in the file.
  const usedInlineReport = analyseFixture(`import { test, type TestContext } from "node:test";

test("uses context", (context: TestContext) => {
  void context;
});
`);
  assert.deepEqual(
    usedInlineReport.findings.filter((entry) => entry.ruleId === "waste.unused-import").map((entry) => entry.symbol),
    [],
  );

  // Fixture purpose: mix used and unused inline type imports, aliases, and value imports alongside a local type keyword.
  const mixedInlineReport = analyseFixture(`import {
  usedHelper,
  type UsedContract,
  type UnusedContract,
  type RawRecord as UnusedAlias,
  type RawShape as UsedAlias,
  unusedHelper,
} from "./contracts";

type LocalMarker = UsedContract | UsedAlias;

export function run(input: LocalMarker): string {
  return usedHelper(input);
}
`);
  assert.deepEqual(
    mixedInlineReport.findings.filter((entry) => entry.ruleId === "waste.unused-import").map((entry) => entry.symbol),
    ["UnusedAlias", "UnusedContract", "unusedHelper"],
  );
});

test("T-10 computed const string keys on sibling instances disqualify readonly without suppressing unrelated map writes", () => {
  const candidates = readonlyCandidates(`export class Box {
  private label: string;
  private kept: string;

  constructor(label: string, kept: string) {
    this.label = label;
    this.kept = kept;
  }

  rename(other: Box, counts: Record<string, number>, dynamicKey: string): void {
    const key = "label" as const;
    other[key] = this.kept;
    counts[dynamicKey] = 1;
  }
}
`);
  assert.deepEqual(candidates, ["kept"]);

  // A loop variable or destructured local named like the outer constant hides it, so neither write names a known property.
  const shadowed = readonlyCandidates(`const key = "label";
export class Box {
  private label: string;
  private kept: string;

  constructor(label: string, kept: string) {
    this.label = label;
    this.kept = kept;
  }

  copy(other: Box, keys: Array<"label" | "kept">, options: { key: "label" | "kept" }): void {
    for (const key of keys) {
      other[key] = this.kept;
    }
    const { key } = options;
    other[key] = this.kept;
  }
}
`);
  assert.deepEqual(shadowed, ["kept", "label"]);
});
