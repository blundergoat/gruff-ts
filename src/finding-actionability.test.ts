// Regression suite for actionable findings, first built from the goat-flow false-positive report.
//
// - Prose about task markers stays quiet, and a stated remediation clears its finding.
// - Graded severities follow the evidence each rule already computes.
// - Documentation rules handle default and abstract class exports, directive prologues, callback throws and short suppression rationales.
import assert from "node:assert/strict";
import test from "node:test";
import { makeFinding } from "./findings.ts";
import { ruleDescriptors } from "./rules.ts";
import { scoreReport } from "./scoring.ts";
import { analyseFixture, analyseProject } from "./test-fixtures.ts";
import type { Finding } from "./types.ts";

test("public documentation includes direct named default and abstract class exports", () => {
  const report = analyseProject({
    "shape.ts": "export abstract class Shape {}\n",
    "anonymous.ts": "interface Local {}\nexport default class implements Local {}\n",
    "circle.ts": "export default class Circle {}\n",
    "documented.ts": "// Purpose of the exported fixture.\n\n/** Defines the shared base shape. */\nexport default abstract class Documented {}\n",
  });
  const symbols = report.findings
    .filter((finding) => finding.ruleId === "docs.missing-public-doc")
    .map((finding) => finding.symbol).sort();

  assert.deepEqual(symbols, ["Circle", "Shape"]);
});

test("the file overview can follow a directive prologue without moving past ordinary code", () => {
  const report = analyseProject({
    "client.ts": "#!/usr/bin/env node\n\"use strict\";\n'use client'\n/**\n * Renders the client view without server dependencies.\n */\n\nexport const view = 1;\n",
    "missing.ts": "\"use client\";\nexport const view = 1;\n",
    "late.ts": "const ordinary = 1;\n\"use client\";\n/** A later comment is not a file overview. */\nexport { ordinary };\n",
  });
  const paths = report.findings
    .filter((finding) => finding.ruleId === "docs.missing-file-overview")
    .map((finding) => finding.filePath).sort();

  assert.deepEqual(paths, ["late.ts", "missing.ts"]);
});

// Contract: a direct throw must still ask for @throws; a throw inside a callback does not count against the function that registers it.
test("a throw belongs to its nearest callable", () => {
  const report = analyseFixture([
    "// File overview for the callback and direct-call cases.",
    "/** Registers a handler for later invocation. */",
    "export function install(register: (handler: () => void) => void): void {",
    "  register(() => { throw new Error('callback failed'); });",
    "}",
    "",
    "/** Rejects a value that the caller supplied. */",
    "export function validate(value: number): void {",
    "  if (value < 0) { throw new Error('negative value'); }",
    "}",
  ].join("\n"));
  const symbols = report.findings
    .filter((finding) => finding.ruleId === "docs.missing-error-behavior-doc")
    .map((finding) => finding.symbol);

  assert.deepEqual(symbols, ["validate"]);
});

// Contract: a suppression rationale must have at least three words after a standalone `--` separator.
// `upstream types lag` passes; a two-word rationale and a directive with no separator both report.
test("plain suppression rationale needs three words after the separator", () => {
  const report = analyseFixture([
    "// eslint-disable-next-line @typescript-eslint/no-explicit-any -- upstream types lag",
    "const accepted = input as any;",
    "// eslint-disable-next-line @typescript-eslint/no-explicit-any -- two words",
    "const short = input as any;",
    "// eslint-disable-next-line alpha-beta, gamma-delta",
    "const unexplained = input as any;",
  ].join("\n"));
  const lines = report.findings
    .filter((finding) => finding.ruleId === "docs.suppression-without-rationale")
    .map((finding) => finding.line);

  assert.deepEqual(lines, [3, 5]);
});

// Biome and Istanbul read a reason after a colon. A comment above explains the suppression only when it is about the tool or the rule.
test("suppressions accept a colon reason and a comment above that names the tool", () => {
  const findings = ruleFindings([
    "// biome-ignore lint/suspicious/noExplicitAny: upstream types lag behind",
    "const accepted = input as any;",
    "// biome-ignore lint/suspicious/noExplicitAny: <explanation>",
    "const placeholder = input as any;",
    "/* Prettier would split this table across lines. */",
    "// prettier-ignore",
    "const table = [1, 2, 3, 4];",
    "// TODO: extend the coverage table.",
    "// prettier-ignore",
    "const rows = [1, 2, 3, 4];",
    "/* eslint-enable no-console, no-alert, no-eval */",
    "// eslint-disable-next-line no-alert",
    "const other = input;",
    "// A later pass removes every eslint-disable comment.",
    "const prose = input;",
  ].join("\n"), "docs.suppression-without-rationale");
  assert.deepEqual(findings.map((entry) => entry.line), [3, 9, 12]);
});

// Scans source as fileName and returns only findings for ruleId, or an empty array when none match.
// Missing or empty fileName selects bad.ts; scanning creates and removes a temporary project and restores the working directory.
function ruleFindings(source: string, ruleId: string, fileName?: string) {
  const report = analyseFixture(source, fileName ? { fileName } : {});
  return report.findings.filter((entry) => entry.ruleId === ruleId);
}

// Scans source in a temporary project with ruleId explicitly enabled, then returns only that rule's findings.
// Creates and removes fixture files and restores the working directory; returns an empty array when the rule reports nothing.
function enabledRuleFindings(source: string, ruleId: string) {
  const report = analyseFixture(source, { config: { rules: { [ruleId]: { enabled: true } } } });
  return report.findings.filter((entry) => entry.ruleId === ruleId);
}

// Builds a finding for scoring tests; ruleId, pillar and severity set its classification, and line distinguishes its fingerprint.
// Returns a medium-confidence finding for src/sample.ts with a generated message.
function scoredFinding(ruleId: string, pillar: Finding["pillar"], severity: Finding["severity"], line: number): Finding {
  return makeFinding({ ruleId, message: `${ruleId} fired.`, filePath: "src/sample.ts", line, severity, pillar, confidence: "medium" });
}

test("composite counts clean pillars as perfect instead of dropping them", () => {
  // Covers the punished-finisher regression: a pillar with zero findings must average in at 100,
  // not vanish from the mean, so finishing a pillar can never lower the headline score.
  const expectedPillarUniverse = 11;
  const pillarUniverseCount = new Set(ruleDescriptors().map((descriptor) => descriptor.pillar)).size;
  assert.equal(pillarUniverseCount, expectedPillarUniverse);
  const score = scoreReport([
    scoredFinding("docs.missing-file-overview", "documentation", "advisory", 1),
    scoredFinding("security.process-exec", "security", "warning", 2),
  ], 10);
  // Both findings are medium confidence, which weighs 0.75x, so a heuristic finding counts for less than a certain defect.
  //
  // Over ten evaluated files documentation weighs 0.75 (density 0.075, score 78.57) and security 3.00 (density 0.30, score 62.50).
  const documentationScore = 78.57;
  const securityScore = 62.5;
  const expectedComposite = (documentationScore + securityScore + 100 * (pillarUniverseCount - 2)) / pillarUniverseCount;
  assert.equal(score.composite, Math.round(expectedComposite * 100) / 100);
  assert.equal(score.pillars.find((pillar) => pillar.pillar === "documentation")?.score, documentationScore);
  assert.equal(score.pillars.find((pillar) => pillar.pillar === "security")?.score, securityScore);
});

test("removing any single finding never decreases the composite", () => {
  // Covers the report's invariant: fixing a finding must never read as a score regression.
  const findings = [
    scoredFinding("docs.missing-file-overview", "documentation", "advisory", 1),
    scoredFinding("security.process-exec", "security", "warning", 2),
    scoredFinding("security.eval-usage", "security", "error", 3),
    scoredFinding("size.file-length", "size", "warning", 4),
  ];
  const fullComposite = scoreReport(findings, 10).composite;
  findings.forEach((_finding, index) => {
    const reducedComposite = scoreReport(findings.filter((_entry, entryIndex) => entryIndex !== index), 10).composite;
    assert.equal((reducedComposite ?? 0) >= (fullComposite ?? 0), true, `removing finding ${index} lowered the composite`);
  });
});

test("stale-param-tag stays quiet for parenthesised parameter types", () => {
  // Covers the paren-type regression the shared AST parse fixed: every tag below is correct, so
  // indexed typeof, parenthesised unions, nested generics, and function types must all stay clean.
  const findings = ruleFindings(`const SECTIONS = ["a", "b"] as const;

/**
 * Accepts one section pick per call.
 *
 * @param section - one of the known sections
 * @param authority - the resolution authority
 * @param pair - union-typed spare values
 * @param picks - reads chosen section entries
 * @param onDone - completion callback
 * @returns whether the section was accepted
 */
export function withComplexTypes(
  section: (typeof SECTIONS)[number],
  authority: string,
  pair: (string | number)[],
  picks: Array<(typeof SECTIONS)[number]>,
  onDone: (value: string) => void,
): boolean {
  onDone(authority);
  return section.length > 0 && pair.length + picks.length >= 0;
}
`, "docs.stale-param-tag");
  assert.deepEqual(findings, []);
});

test("parameter tags follow every overload and never ask for the this pseudo-parameter", () => {
  const source = `/**
 * Reads a query value.
 *
 * @param property - name of the value
 * @param pipes - transforms to apply
 * @param removed - no signature declares this
 * @returns the value
 */
export function query(property: string): string;
export function query(property: string, ...pipes: string[]): string;
export function query(...rest: string[]): string { return rest.join(); }

/**
 * Lists the rows of a model.
 *
 * @returns the rows
 */
export function rows(this: Model): string[] { return this.rows; }

/**
 * Finds one row of a model.
 *
 * @returns the row
 */
export function row(this: Model, key: string): string { return this.rows[key]; }

/**
 * Waits before the next poll.
 *
 * @param timeout - delay in milliseconds
 * @param polling - settings that hold the delay
 * @param retries - no signature declares this
 */
export function wait({ timeout }: Polling): void { sleep(timeout); }
`;
  assert.deepEqual(ruleFindings(source, "docs.stale-param-tag").map((entry) => entry.metadata.parameter), ["removed", "retries"]);
  assert.deepEqual(ruleFindings(source, "docs.missing-param-tag").map((entry) => [entry.symbol, entry.metadata.parameter]), [["row", "key"]]);
});

test("stale-param-tag still fires when a tag names a removed parameter", () => {
  // Covers detection preservation beside a parenthesised type: the stale tag must still report.
  const findings = ruleFindings(`/**
 * Formats the header row.
 *
 * @param removedName - no longer exists
 * @param value - the text to format
 * @returns the formatted text
 */
export function formatHeader(value: (string | null)[]): string {
  return String(value.length);
}
`, "docs.stale-param-tag");
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.metadata.parameter, "removedName");
});

test("todo-without-tracking stays quiet on prose describing marker words", () => {
  // Covers the marker-prose regression: a JSDoc and a line comment ABOUT "TODO" handling fired twice.
  const findings = ruleFindings(`/**
 * Find the placeholder an author left in a readiness answer.
 * Use when checking a section, so an unfilled "TODO", "???", or bare "Answer:" is reported
 * back to the author instead of shipping as though it were a real answer.
 *
 * @param line - one line as the author wrote it; empty means nothing to inspect
 * @returns the marker text, or null when the line is properly filled in
 */
export function unresolvedMarker(line: string): string | null {
  // The author parked the answer with a TODO/TBD marker, so name it back to them.
  if (line.includes("TODO")) return "TODO";
  return null;
}
`, "docs.todo-without-tracking");
  assert.deepEqual(findings, []);
});

test("todo-without-tracking stays quiet on quoted, backticked, and mid-sentence mentions", () => {
  // Covers the mention-shape regression: quoted, backticked, and mid-sentence marker words are prose.
  const findings = ruleFindings(`// "TODO" entries in the queue are rendered with a badge.
// The \`FIXME\` token is highlighted by the editor plugin.
// Rows keep their HACK column until the export finishes.
export const badge = "shown";
`, "docs.todo-without-tracking");
  assert.deepEqual(findings, []);
});

test("todo-without-tracking stays quiet on markers inside fenced doc examples", () => {
  // Covers the fenced-example regression: a marker shown inside a doc-comment code fence is a sample.
  const findings = ruleFindings(`/**
 * Renders the task list, keeping unfinished entries visible.
 *
 * \`\`\`ts
 * TODO: implement the fast path
 * \`\`\`
 */
export function renderTasks(): string {
  return "";
}
`, "docs.todo-without-tracking");
  assert.deepEqual(findings, []);
});

test("todo-without-tracking still reports real leading markers", () => {
  // Covers the detection-preservation contract: every conventional marker form keeps firing, and a remark in parentheses is not an owner.
  const findings = ruleFindings(`// TODO: replace the retry shim once the upstream fix ships
// FIXME - overflow when the queue exceeds 32k entries
// HACK (falls back to the slow path on Windows)
// XXX
// todo: lowercase markers still count
export const retryEnabled = true;
`, "docs.todo-without-tracking");
  assert.deepEqual(findings.map((entry) => entry.metadata.marker), ["TODO", "FIXME", "HACK", "XXX", "TODO"]);
  assert.deepEqual(findings.map((entry) => entry.line), [1, 2, 3, 4, 5]);
});

test("todo-without-tracking accepts an owner on the marker and a link on another line of the comment", () => {
  const findings = ruleFindings(`// HACK(matt) fall back to the slow path on Windows
// TODO(#27607): remove the shim
export const slowPath = true;

// TODO: remove this flag once the runner supports it.
// See https://example.test/runner/42
export const flag = true;

// Workaround for https://example.test/runner/43
// TODO: drop it.
export const workaround = true;

// TODO(alex): this task has an owner
// TODO: this one does not, so line 14 reports
export const owned = true;

// https://example.test/runner/44

// TODO: a gap separates this from the link, so line 19 reports
export const unrelated = true;
export const beside = true; // TODO: the next line is another comment, so line 21 reports
// https://example.test/runner/45
`, "docs.todo-without-tracking");
  assert.deepEqual(findings.map((entry) => entry.line), [14, 19, 21]);
});

test("todo-without-tracking keeps space-delimited markers and tracked exemptions", () => {
  // Covers the existing contract: bare continuation markers fire, tracked markers stay quiet.
  const findings = ruleFindings(`// TODO add the missing owner
// TODO #123 tracked reference stays quiet
// FIXME tracked in GH-456
export const ready = false;
`, "docs.todo-without-tracking");
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.line, 1);
});

// Fixture covers the test-setup regression: a genuine purpose JSDoc without the rule's keyword
// vocabulary must still clear docs.fixture-purpose-missing.
const GENUINE_PURPOSE_SETUP_FIXTURE = `import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { it } from "node:test";

/**
 * Models a crash after draft deletion but before receipt creation. Writes a
 * stale owner marker and removes the complete disposable project afterward.
 */
it("rejects an orphaned stale claim when its draft is already gone", () => {
  const root = mkdtempSync("repro-");
  const capture = {
    projectRoot: root,
    intervalMs: 60_000,
    stableMs: 0,
    claimStaleMs: 0,
    stagingDir: root,
  };
  const nonce = "orphaned-stale-owner";
  const claimPath = capture.stagingDir + nonce;
  writeFileSync(claimPath, "{}");
  writeFileSync(root, "{}");
  writeFileSync(nonce, "{}");
  assert.equal(claimPath.length > 0, true);
});
`;

test("fixture-purpose-missing is cleared by a genuine purpose comment above the test", () => {
  const findings = ruleFindings(GENUINE_PURPOSE_SETUP_FIXTURE, "docs.fixture-purpose-missing", "recovery.test.ts");
  assert.deepEqual(findings, []);
});

test("fixture-purpose-missing reads a stacked // run above a fixture as one comment", () => {
  // Covers the stacked-header regression: vocabulary on the first line of a // run must count.
  const findings = ruleFindings(`// Covers the parser regression sweep for the recovery scanner.
// Each entry mirrors one incident crash shape.
const parserSweepFixture = \`
const a1 = 1;
const a2 = 2;
const a3 = 3;
const a4 = 4;
const a5 = 5;
const a6 = 6;
const a7 = 7;
const a8 = 8;
const a9 = 9;
const a10 = 10;
const a11 = 11;
const a12 = 12;
const a13 = 13;
\`;
`, "docs.fixture-purpose-missing", "sweep.test.ts");
  assert.deepEqual(findings, []);
});

test("fixture-purpose-missing names the setup shape and the accepted comment position", () => {
  // Covers the message-honesty contract: the reported fix must be the fix that clears the finding.
  const undocumented = GENUINE_PURPOSE_SETUP_FIXTURE.split("\n").filter((line) => !/^ \*|^\/\*\*|^ \*\//.test(line)).join("\n");
  const findings = ruleFindings(undocumented, "docs.fixture-purpose-missing", "recovery.test.ts");
  assert.equal(findings.length, 1);
  assert.match(findings[0]?.message ?? "", /builds a large fixture setup without a purpose comment/);
  assert.match(findings[0]?.remediation ?? "", /directly above the test declaration/);
  assert.equal(findings[0]?.metadata.targetKind, "test-setup");
});

test("fixture-purpose-missing does not mistake Angular's component handle for test data", () => {
  const setup = Array.from({ length: 12 }, (_, index) => `  const row${index} = readRow(${index});`).join("\n");
  /**
   * Builds a test whose setup is long enough for the rule.
   *
   * @param firstLine - statement that names something `fixture`
   * @returns source of one test block
   */
  const testUsing = (firstLine: string): string => `it("renders the rows", () => {\n${firstLine}\n${setup}\n  expect(row0).toBe(row1);\n});\n`;
  const reported = [
    "  const fixture: ComponentFixture<Rows> = TestBed.createComponent(Rows);",
    "  fixture.detectChanges();",
    "  const fixture = readFixture();",
  ].map((firstLine) => ruleFindings(testUsing(firstLine), "docs.fixture-purpose-missing", "rows.spec.ts").length);
  assert.deepEqual(reported, [0, 0, 1]);
  const sharedHandle = `let fixture: ComponentFixture<Rows>;\n${testUsing("  fixture = createTestComponent(template);")}`;
  assert.deepEqual(ruleFindings(sharedHandle, "docs.fixture-purpose-missing", "rows.spec.ts"), []);
});

test("fixture-purpose-missing is cleared by the remediation vocabulary above the test", () => {
  // Covers the stated-remediation contract: wording taken from the remediation text clears it.
  const reworded = GENUINE_PURPOSE_SETUP_FIXTURE.replace(
    /Models a crash after draft deletion but before receipt creation\. Writes a\n \* stale owner marker and removes the complete disposable project afterward\./,
    "Covers the stale-claim recovery regression.",
  );
  const findings = ruleFindings(reworded, "docs.fixture-purpose-missing", "recovery.test.ts");
  assert.deepEqual(findings, []);
});

// Builds JSDoc and line comment fixture sources from jsdocLines, placing each header directly above body.
// Returns jsdoc and lineRun with trailing newlines so tests can compare both styles, including tag findings expected only for JSDoc.
// Empty jsdocLines produces an empty JSDoc block and no line comment header.
function commentStyleVariants(jsdocLines: string[], body: string): { jsdoc: string; lineRun: string } {
  return {
    jsdoc: ["/**", ...jsdocLines.map((line) => ` * ${line}`), " */", body, ""].join("\n"),
    lineRun: [...jsdocLines.map((line) => `// ${line}`), body, ""].join("\n"),
  };
}

test("missing-side-effect-doc treats JSDoc and // runs identically", () => {
  const sideEffectBody = `export function persistMarker(path: string): void {
  writeFileSync(path, "{}");
}`;
  const silentComment = commentStyleVariants(["Prepares the run marker for later comparison."], sideEffectBody);
  assert.equal(enabledRuleFindings(silentComment.jsdoc, "docs.missing-side-effect-doc").length, 1);
  assert.equal(enabledRuleFindings(silentComment.lineRun, "docs.missing-side-effect-doc").length, 1);

  // The 0.4.0 trap: side-effect vocabulary on the FIRST line of a two-line comment must count.
  const documentedComment = commentStyleVariants(["Writes the run marker to disk so a later", "comparison can read it back."], sideEffectBody);
  assert.deepEqual(enabledRuleFindings(documentedComment.jsdoc, "docs.missing-side-effect-doc"), []);
  assert.deepEqual(enabledRuleFindings(documentedComment.lineRun, "docs.missing-side-effect-doc"), []);
});

// Reported shape (`parseUnderline`, 13 of 13 on the reporting repository).
// A regular expression's `.exec` is a member call, not process execution.
//
// A bare `exec(cmd)`, a child-process module call and `execFileSync(cmd)` still report.
// A locally declared function named `spawn` stays a residual this receiver guard cannot see.
// Receiver contract: a bare call or a call on a child-process module counts as execution, and any other member call does not.
test("missing-side-effect-doc does not read a regular expression's exec as process execution", () => {
  const pure = [
    "/** Overview: repro for docs.missing-side-effect-doc on pure functions. */",
    "",
    "/** Parse a setext underline into its heading level. */",
    "export function parseUnderline(line: string): number | null {",
    "  const underline = /^ {0,3}(=+|-+)[\\t ]*$/.exec(line)?.[1];",
    "  if (!underline) return null;",
    "  return underline.startsWith(\"=\") ? 1 : 2;",
    "}",
    "",
  ].join("\n");
  assert.deepEqual(enabledRuleFindings(pure, "docs.missing-side-effect-doc"), []);

  const executing = [
    "import { exec, execFileSync } from \"node:child_process\";",
    "import * as cp from \"node:child_process\";",
    "",
    "/** Handles the configured build step. */",
    "export function runBuild(command: string): void {",
    "  exec(command);",
    "}",
    "",
    "/** Handles the configured lint step. */",
    "export function runLint(command: string): void {",
    "  cp.execSync(command);",
    "}",
    "",
    "/** Handles the configured test step. */",
    "export function runTests(command: string): Buffer {",
    "  return execFileSync(command);",
    "}",
    "",
  ].join("\n");
  assert.deepEqual(enabledRuleFindings(executing, "docs.missing-side-effect-doc").map((finding) => finding.symbol), ["runBuild", "runLint", "runTests"]);
});

test("missing-error-behavior-doc treats JSDoc and // runs identically", () => {
  const throwingBody = `export function requirePayload(value: string): string {
  if (value === "") {
    throw new Error("payload required");
  }
  return value;
}`;
  const silentComment = commentStyleVariants(["Validates the payload shape before use."], throwingBody);
  assert.equal(ruleFindings(silentComment.jsdoc, "docs.missing-error-behavior-doc").length, 1);
  assert.equal(ruleFindings(silentComment.lineRun, "docs.missing-error-behavior-doc").length, 1);

  const documentedComment = commentStyleVariants(["Returns the payload unchanged.", "@throws Error when the payload is empty."], throwingBody);
  assert.deepEqual(ruleFindings(documentedComment.jsdoc, "docs.missing-error-behavior-doc"), []);
  assert.deepEqual(ruleFindings(documentedComment.lineRun, "docs.missing-error-behavior-doc"), []);
});

test("fixture-purpose-missing treats JSDoc and // run purpose comments identically", () => {
  const lineRunVariant = GENUINE_PURPOSE_SETUP_FIXTURE.replace(
    /\/\*\*\n \* Models a crash after draft deletion but before receipt creation\. Writes a\n \* stale owner marker and removes the complete disposable project afterward\.\n \*\//,
    "// Models a crash after draft deletion but before receipt creation. Writes a\n// stale owner marker and removes the complete disposable project afterward.",
  );
  assert.notEqual(lineRunVariant, GENUINE_PURPOSE_SETUP_FIXTURE);
  assert.deepEqual(ruleFindings(lineRunVariant, "docs.fixture-purpose-missing", "recovery.test.ts"), []);
});

test("a plain comment replaces one missing function comment with one request for both tags", () => {
  for (const id of ["docs.missing-exported-function-doc", "docs.missing-internal-function-doc"]) {
    const descriptor = ruleDescriptors().find((rule) => rule.ruleId === id);
    assert.match(descriptor?.falsePositiveShapes?.[0]?.mitigation ?? "", /JSDoc.*@param.*@returns/, id);
  }
  const untaggedBody = `export function formatLabel(value: string): string {
  return value.trim();
}`;
  const variants = commentStyleVariants(["Formats a label for the report header."], untaggedBody);
  assert.equal(ruleFindings(variants.jsdoc, "docs.missing-param-tag").length, 1);
  assert.equal(ruleFindings(variants.jsdoc, "docs.missing-return-tag").length, 1);
  const tags = analyseFixture(variants.lineRun).findings.filter((entry) => entry.symbol === "formatLabel" && entry.ruleId.startsWith("docs."));
  assert.deepEqual(tags.map((entry) => entry.ruleId), ["docs.missing-param-tag"]);
  assert.match(tags[0]?.message ?? "", /JSDoc block.*@param for `value`.*@returns/);
  assert.match(tags[0]?.remediation ?? "", /JSDoc.*@param.*controls.*@returns/);
  const returnOnly = analyseFixture(variants.lineRun, { config: { rules: { "docs.missing-param-tag": { options: { everyCallable: false } } } } });
  assert.deepEqual(returnOnly.findings.filter((row) => row.symbol === "formatLabel").map((row) => row.ruleId), ["docs.missing-return-tag"]);
});

test("a single JSDoc request respects disabled rules and the stronger configured severity", () => {
  const source = `// Flush pending entries asynchronously.
export async function flushAsync(target: string): Promise<void> {
  await Promise.resolve(target);
}`;
  const param = "docs.missing-param-tag";
  const result = "docs.missing-return-tag";
  /** Compare the two tag checks on the same public function.
   * @param rules - Project overrides for this scan.
   * @returns Tag requests visible under those overrides.
   */
  const scan = (rules: Record<string, unknown>) => analyseFixture(source, { config: { rules } }).findings
    .filter((row) => row.ruleId === param || row.ruleId === result);
  assert.deepEqual(scan({ [param]: { enabled: false } }).map((row) => row.ruleId), [result]);
  const paramOnly = scan({ [result]: { enabled: false } });
  assert.deepEqual(paramOnly.map((row) => row.ruleId), [param]);
  assert.doesNotMatch(paramOnly[0]?.message ?? "", /@returns/);
  assert.match(paramOnly[0]?.remediation ?? "", /@param.*controls/);
  assert.doesNotMatch(paramOnly[0]?.remediation ?? "", /@returns/);
  const strict = scan({ [result]: { severity: "error" } });
  assert.deepEqual(strict.map((row) => [row.ruleId, row.severity]), [[result, "error"]]);
  assert.match(strict[0]?.message ?? "", /@param.*@returns/);
  assert.match(strict[0]?.remediation ?? "", /JSDoc.*@param.*controls.*@returns/);
  assert.match(strict[0]?.remediation ?? "", /Promise<void>.*resolves/);
});

test("return-only scans check exports and preserve the single replacement for internal helpers", () => {
  // The combined request for a private helper belongs to the parameter rule unless the project disables it.
  const source = `// Formats a label.
export function formatLabel(value: string) { return clean(value); }
// Removes padding.
function clean(value: string) { return value.trim(); }`;
  const result = "docs.missing-return-tag";
  const execution = { includeRules: [result], excludeRules: [], includePillars: [], excludePillars: [] };
  const report = analyseProject({ "label.ts": source }, { execution });
  assert.deepEqual(report.findings.map((row) => [row.ruleId, row.symbol]), [[result, "formatLabel"]]);
  const disabled = analyseFixture(source, { config: { rules: { "docs.missing-param-tag": { enabled: false } } } });
  assert.deepEqual(disabled.findings.filter((row) => row.ruleId === result).map((row) => row.symbol), ["formatLabel", "clean"]);
});

test("a plain return description covers a result while a bare return word or a misplaced tag still needs attention", () => {
  const source = `// Returns the total in cents.
export function total(): number { return 20; }

// Returns.
export function price(): number { return 10; }

// Returns no value.
export function reset(): void {}

// Computes total. Returns the total in cents.
export function amount(): number { return 10; }

// Returns "ok".
export function status(): string { return "ok"; }

// Returns early when the cache is warm.
export function load(): number { return 20; }

// Never returns.
export function stop(): never { throw Error(); }

// Returns the total in cents.
// @returns
export function tagged(): number { return 20; }`;
  assert.deepEqual(ruleFindings(source, "docs.missing-return-tag").map((row) => row.symbol), ["price", "load", "tagged"]);
});

test("type-only methods stay quiet while internal implementations and abstract methods still need comments", () => {
  // Keep interface documentation independent of the method signatures in both kinds of type declarations.
  const source = `interface Order { total(): number; }
const order = {} as { amount(): number };
class Invoice { total(): number { return 3; } }
function amount(): number { return 4; }
abstract class Payment { abstract cost(): number; }`;
  const findings = analyseFixture(source).findings;
  const internal = findings.filter((row) => row.ruleId === "docs.missing-internal-function-doc");
  assert.deepEqual(internal.map((row) => [row.symbol, row.line]), [["total", 3], ["amount", 4], ["cost", 5]]);
  assert.equal(findings.some((row) => row.ruleId === "docs.missing-interface-doc" && row.symbol === "Order"), true);
});

test("throw documentation follows errors through catches, cleanup and nested callables", () => {
  // Each helper has the same explicit throw. Only the route out of the helper differs.
  const source = `/** Uses the fallback. */
function recovered() { try { throw Error(); } catch { return 0; } }
/** Cleans up. */
function cleanup() { try { throw Error(); } finally { close(); } }
/** Reports the original failure. */
function retry() { try { throw Error(); } catch (error) { throw error; } }
/** Reports cleanup failure. */
function finish() { try { throw Error(); } catch {} finally { throw Error(); } }
/** Recovers after cleanup. */
function outer() { try { try { throw Error(); } finally { close(); } } catch { return 0; } }
/** Returns a helper that can fail. */
function factory() {
  /** Reads a value. */
  function read() { throw Error(); }
  return read;
}`;
  const warnings = ruleFindings(source, "docs.missing-error-behavior-doc");
  assert.deepEqual(warnings.map((row) => row.symbol).sort(), ["cleanup", "finish", "read", "retry"]);
});

test("throw documentation is not asked of a test, but still applies to its helpers", () => {
  // Only the runner calls a test, so nobody reads its @throws tag. A helper in the same file has callers.
  const source = `// Rejects a redirected target.
it("rejects redirected targets", () => {
  try { select(); } catch (error) { throw error; }
});
// Points the runner at a disposable folder.
function buildTarget(): never { throw Error(); }`;
  const warnings = ruleFindings(source, "docs.missing-error-behavior-doc", "target.test.ts");
  assert.deepEqual(warnings.map((row) => row.symbol), ["buildTarget"]);
});

test("missing function comments ask about escaping errors only", () => {
  const source = `export function local() { try { throw Error(); } catch { return 0; } }
export function escape() { try { throw Error(); } catch (error) { throw error; } }`;
  const warnings = ruleFindings(source, "docs.missing-exported-function-doc");
  assert.deepEqual(warnings.map((row) => [row.symbol, row.message.includes("say when it throws")]), [["local", false], ["escape", true]]);
});

test("loop-in-test lets labeled data-driven loops opt out", () => {
  // Covers the parametrized-test contract: a per-case assertion message keeps a failing row
  // identifiable, which is exactly what this rule exists to protect.
  const labeled = ruleFindings(`test("runs every case", () => {
  for (const row of buildCases()) {
    assert.equal(run(row.input), row.expected, \`case \${row.name} failed\`);
  }
});
`, "test-quality.loop-in-test", "cases.test.ts");
  assert.deepEqual(labeled, []);

  const unlabeled = ruleFindings(`test("runs every case", () => {
  for (const row of buildCases()) {
    assert.equal(run(row.input), row.expected);
  }
});
`, "test-quality.loop-in-test", "cases.test.ts");
  assert.equal(unlabeled.length, 1);
  assert.match(unlabeled[0]?.message ?? "", /hides which iteration failed/);
  assert.equal(unlabeled[0]?.confidence, "medium");
});

test("loop-in-test handles destructured row bindings in both opt-outs", () => {
  // Covers the destructured-binding gap: the body brace must be found past the header parens,
  // not at the destructuring brace inside them.
  const labeled = ruleFindings(`test("runs destructured cases", () => {
  for (const { name, input } of buildCases()) {
    assert.equal(run(input), name, \`case \${name} failed\`);
  }
});
`, "test-quality.loop-in-test", "cases.test.ts");
  assert.deepEqual(labeled, []);

  const literalTable = ruleFindings(`test("sweeps the fixture table", () => {
  for (const { name } of [{ name: "a" }, { name: "b" }]) {
    assert.ok(name);
  }
});
`, "test-quality.loop-in-test", "cases.test.ts");
  assert.deepEqual(literalTable, []);

  const unlabeled = ruleFindings(`test("hides the failing case", () => {
  for (const { input } of buildCases()) {
    assert.equal(run(input), true);
  }
});
`, "test-quality.loop-in-test", "cases.test.ts");
  assert.equal(unlabeled.length, 1);
});

test("fixture-purpose-missing still fires on undocumented and trivially commented fixtures", () => {
  // Covers detection preservation: no comment and sub-sentence comments both keep reporting.
  const lines = Array.from({ length: 13 }, (_value, index) => `const b${index} = ${index};`).join("\n");
  const undocumentedFindings = ruleFindings(`const routeSweepFixture = \`\n${lines}\n\`;\n`, "docs.fixture-purpose-missing", "routes.test.ts");
  assert.equal(undocumentedFindings.length, 1);
  assert.equal(undocumentedFindings[0]?.line, 1);
  assert.equal(undocumentedFindings[0]?.symbol, "routeSweepFixture");
  assert.equal(Number(undocumentedFindings[0]?.metadata.fixtureLines) > 12, true);

  const trivialFindings = ruleFindings(`// setup data\nconst routeSweepFixture = \`\n${lines}\n\`;\n`, "docs.fixture-purpose-missing", "routes.test.ts");
  assert.equal(trivialFindings.length, 1);
});

// Fixture for the missing-doc message built from the signature.
const SIGNATURE_MESSAGE_SOURCE = `export function joinChecked(left: string, right: string): string {
  if (left === "") {
    throw new Error("empty");
  }
  return left + right;
}

export function logPair(this: unknown, label: string, { value }: { value: number }): void {
  console.log(label, value);
}

function countInferred(items: string[]) {
  return items.length;
}

export async function flushAll(): Promise<void> {
  await Promise.resolve();
}

function resetState() {
  return;
}
`;

// Scans SIGNATURE_MESSAGE_SOURCE in a temporary project and returns missing function-documentation messages keyed by symbol.
// Creates and removes fixture files and restores the working directory; missing symbols use undefined and later duplicate keys win.
function signatureMessages(): Map<string | undefined, string> {
  const missingDocRules = new Set(["docs.missing-exported-function-doc", "docs.missing-internal-function-doc"]);
  const findings = analyseFixture(SIGNATURE_MESSAGE_SOURCE).findings.filter((entry) => missingDocRules.has(entry.ruleId));
  return new Map(findings.map((entry) => [entry.symbol, entry.message]));
}

test("the missing-doc message names each parameter and asks for the return value and errors when the callable has them", () => {
  const expected = "Exported function `joinChecked` is missing a leading maintainer comment; describe parameters `left`, `right`; describe the return value; say when it throws.";
  assert.equal(signatureMessages().get("joinChecked"), expected);
});

test("the missing-doc message skips this and destructured parameters and still asks for the return contract on a void callable", () => {
  assert.equal(signatureMessages().get("logPair"), "Exported function `logPair` is missing a leading maintainer comment; describe parameter `label`; describe the return value.");
});

test("the missing-doc message reads an unannotated return value from the body and keeps the internal wording", () => {
  const expected = "Internal function `countInferred` is missing a leading maintainer comment; describe parameter `items`; describe the return value.";
  assert.equal(signatureMessages().get("countInferred"), expected);
});

test("the missing-doc message asks for the return contract even on parameterless void or async void functions", () => {
  const messages = signatureMessages();
  assert.equal(messages.get("flushAll"), "Exported function `flushAll` is missing a leading maintainer comment; describe the return value.");
  assert.equal(messages.get("resetState"), "Internal function `resetState` is missing a leading maintainer comment; describe the return value.");
});

test("docs.stale-param-tag accepts destructured JSDoc object and matching dotted property tags while flagging bogus tags", () => {
  // Fixture purpose: valid JSDoc object name and matching dotted keys for a destructured object parameter.
  const validSource = `// File overview: destructured JSDoc parameter contract.

/**
 * Adapt a launcher failure into a bounded delivery payload.
 *
 * @param {object} launchContract - decoded host contract
 * @param {object} failureContext - optional delivery facts
 * @param {string} failureContext.childStandardError - bounded child stderr
 * @param {number} failureContext.launcherDurationMs - measured launcher wait
 * @returns {string} rendered delivery detail
 */
export function formatDelivery(
  launchContract: { id: string },
  { childStandardError = "", launcherDurationMs = 0 }: { childStandardError?: string; launcherDurationMs?: number } = {},
): string {
  return \`\${launchContract.id}:\${childStandardError}:\${launcherDurationMs}\`;
}
`;
  assert.deepEqual(
    analyseFixture(validSource).findings.filter((entry) => entry.ruleId === "docs.stale-param-tag"),
    [],
  );

  // Fixture purpose: invalid dotted property and extra ghost parameter tag listed before the valid destructured object tag.
  const invalidSource = `// File overview: invalid destructured JSDoc parameter contract.

/**
 * Adapt a launcher failure into a bounded delivery payload.
 *
 * @param {string} ghostParam - stale unrelated parameter listed first
 * @param {object} [failureContext] - optional delivery facts
 * @param {string} [failureContext.childStandardError=""] - bounded child stderr
 * @param {string} failureContext.removedField - stale dotted property
 * @returns {string} rendered delivery detail
 */
export function formatBrokenDelivery(
  { childStandardError = "" }: { childStandardError?: string } = {},
): string {
  return childStandardError;
}
`;
  assert.deepEqual(
    analyseFixture(invalidSource).findings
      .filter((entry) => entry.ruleId === "docs.stale-param-tag")
      .map((entry) => [entry.symbol, entry.metadata.parameter]),
    [["formatBrokenDelivery", "ghostParam, failureContext.removedField"]],
  );
});

test("docs.stale-param-tag checks non-export everyCallable targets in source files while skipping test files", () => {
  // Fixture purpose: private helper and class method carrying stale @param tags across source and test paths.
  const source = `// File overview: internal helper and method stale @param tags.

/**
 * Format an internal badge.
 * @param oldLabel - removed parameter name
 * @param label - current parameter name
 * @returns formatted badge text
 */
function formatBadge(label: string): string {
  return label.trim();
}

export class BadgePrinter {
  /**
   * Render one badge.
   * @param oldBadge - removed method parameter
   * @param badge - current method parameter
   * @returns rendered badge text
   */
  render(badge: string): string {
    return formatBadge(badge);
  }
}
`;
  const srcFindings = analyseFixture(source, { fileName: "src/badges.ts" }).findings.filter((entry) => entry.ruleId === "docs.stale-param-tag");
  assert.deepEqual(
    srcFindings.map((entry) => [entry.symbol, entry.metadata.parameter]),
    [
      ["formatBadge", "oldLabel"],
      ["render", "oldBadge"],
    ],
  );

  const testFindings = analyseFixture(source, { fileName: "test/badges.test.ts" }).findings.filter((entry) => entry.ruleId === "docs.stale-param-tag");
  assert.deepEqual(testFindings, []);
});

test("docs.missing-why-for-complex-code skips complex it/test callbacks while still flagging non-test helpers", () => {
  // Fixture purpose: four-level nested branch shared between an it() callback and a production helper.
  const complexBody = `
  let score = 0;
  if (flags.a) {
    if (flags.b) {
      if (flags.c) {
        if (flags.d) {
          score += 1;
        }
      }
    }
  }
  return score;`;
  const testCallbackSource = `// File overview: complex test callback should not draw missing-why-for-complex-code.
import { it } from "node:test";

/** Fixture purpose: check nested status combinations across all formats. */
it("checks nested status combinations across all formats", () => {
  const flags = { a: true, b: true, c: true, d: true };${complexBody}
});
`;
  assert.deepEqual(
    analyseFixture(testCallbackSource, { fileName: "test/status.test.ts", config: { rules: { "docs.missing-why-for-complex-code": { enabled: true } } } }).findings.filter((entry) => entry.ruleId === "docs.missing-why-for-complex-code"),
    [],
  );

  const helperSource = `// File overview: complex non-test helper without rationale still fires.

/** Compute a score from nested flag checks. */
export function computeScore(flags: { a: boolean; b: boolean; c: boolean; d: boolean }): number {${complexBody}
}
`;
  assert.equal(
    analyseFixture(helperSource, { fileName: "src/score.ts", config: { rules: { "docs.missing-why-for-complex-code": { enabled: true } } } }).findings.some((entry) => entry.ruleId === "docs.missing-why-for-complex-code" && entry.symbol === "computeScore"),
    true,
  );
});

test("docs.missing-return-tag enforces @returns on void, Promise<void>, asserts, never, and undefined while exempting constructors and setters", () => {
  // Fixture purpose: void-family return types missing @returns or carrying bare @returns {void}, alongside a class constructor and setter.
  const source = `// File overview: return-tag contract across void-family signatures and class special members.

/**
 * Emit a log entry.
 * @param message - line to emit
 */
export function emitLog(message: string): void {
  console.log(message);
}

/**
 * Flush pending entries asynchronously.
 * @param target - output target
 */
export async function flushAsync(target: string): Promise<void> {
  await Promise.resolve(target);
}

/**
 * Assert that an input is a non-empty string.
 * @param candidate - untrusted value
 */
export function assertText(candidate: unknown): asserts candidate is string {
  if (typeof candidate !== "string") {
    throw new Error("expected string");
  }
}

/**
 * Abort execution with a fatal error.
 * @param reason - fatal message
 */
export function failAlways(reason: string): never {
  throw new Error(reason);
}

/**
 * Explicitly return undefined after clearing state.
 * @param key - entry key
 */
export function clearSlot(key: string): undefined {
  void key;
  return undefined;
}

/**
 * Store and update a label with a bare void return tag on reset.
 */
export class LabelStore {
  private current = "";

  /**
   * Initialize the store with an opening label.
   * @param initial - opening label
   */
  constructor(initial: string) {
    this.current = initial;
  }

  /**
   * Update the stored label.
   * @param next - replacement label
   */
  set label(next: string) {
    this.current = next;
  }

  /**
   * Clear the stored label.
   * @returns {void}
   */
  clear(): void {
    this.current = "";
  }
}
`;
  const returnFindings = analyseFixture(source, { fileName: "src/returns.ts" }).findings
    .filter((entry) => entry.ruleId === "docs.missing-return-tag");
  const advice = new Map(returnFindings.map(row => [row.symbol, row.remediation]));
  assert.match(advice.get("emitLog") ?? "", /void.*does/);
  assert.match(advice.get("flushAsync") ?? "", /Promise<void>.*resolves/);
  assert.match(advice.get("failAlways") ?? "", /never.*control/);
  assert.deepEqual(returnFindings.map(row => `${row.symbol}: ${row.message}`).sort(), [
    "assertText: Docblock for `assertText` is missing @returns.",
    "clear: Docblock for `clear` has no description for @returns.",
    "clearSlot: Docblock for `clearSlot` is missing @returns.",
    "emitLog: Docblock for `emitLog` is missing @returns.",
    "failAlways: Docblock for `failAlways` is missing @returns.",
    "flushAsync: Docblock for `flushAsync` is missing @returns.",
  ]);

  // Constructors and setters stay exempt from missing-doc return hints as well.
  const undocumentedClass = `// File overview: undocumented constructor and setter.
export class BareStore {
  constructor() {}
  set label(next: string) {
    void next;
  }
}
`;
  const missingDocMessages = analyseFixture(undocumentedClass, { fileName: "src/bare-store.ts" }).findings
    .filter((entry) => entry.ruleId === "docs.missing-internal-function-doc" || entry.ruleId === "docs.missing-exported-function-doc")
    .map((entry) => `${entry.symbol}: ${entry.message}`);
  assert.equal(missingDocMessages.some((line) => line.includes("describe the return value")), false);
});

test("plain return prose leaves only the parameter request even when missing returns are errors", () => {
  const report = analyseFixture("// Returns the total in cents.\nexport function total(qty: number) { return qty * 100; }\n", {
    config: { rules: { "docs.missing-return-tag": { severity: "error" } } },
  });
  const tags = report.findings.filter((row) => row.ruleId === "docs.missing-param-tag" || row.ruleId === "docs.missing-return-tag");
  assert.deepEqual(tags.map((row) => [row.ruleId, row.severity]), [["docs.missing-param-tag", "advisory"]]);
  assert.doesNotMatch(tags[0]?.message ?? "", /@returns/);
});

test("docs.missing-param-tag and docs.missing-return-tag close both // and /* */ comment loopholes on non-test source", () => {
  // Fixture purpose: slash and plain block comments (including fake tag text) beside a compliant JSDoc helper.
  const source = `// File overview: non-JSDoc comment loophole coverage.

// Formats a slash-commented helper.
// @param label - slash tags are not JSDoc
// @returns formatted string
export function slashHelper(label: string): string {
  return label.trim();
}

/*
 * Formats a plain block-commented helper.
 * @param label - non-JSDoc block tags are not JSDoc
 * @returns formatted string
 */
function blockHelper(label: string): string {
  return label.trim();
}

/**
 * Formats a compliant JSDoc helper.
 * @param label - label to trim
 * @returns trimmed label
 */
export function jsdocHelper(label: string): string {
  return blockHelper(label);
}
`;
  const defaultFindings = analyseFixture(source, { fileName: "src/comments.ts" }).findings
    .filter((entry) => entry.ruleId === "docs.missing-param-tag" || entry.ruleId === "docs.missing-return-tag")
    .map((entry) => `${entry.ruleId} ${entry.symbol}: ${entry.message}`)
    .sort();
  assert.deepEqual(defaultFindings, [
    "docs.missing-param-tag blockHelper: Comment for `blockHelper` must be a JSDoc block (`/** ... */`) with @param for `label`.",
    "docs.missing-param-tag slashHelper: Comment for `slashHelper` must be a JSDoc block (`/** ... */`) with @param for `label`.",
    "docs.missing-return-tag blockHelper: Comment for `blockHelper` must be a JSDoc block (`/** ... */`) with @returns.",
    "docs.missing-return-tag slashHelper: Comment for `slashHelper` must be a JSDoc block (`/** ... */`) with @returns.",
  ]);

  const optOutFindings = analyseFixture(source, {
    fileName: "src/comments.ts",
    config: {
      rules: {
        "docs.missing-param-tag": { options: { everyCallable: false } },
        "docs.missing-return-tag": { options: { everyCallable: false } },
      },
    },
  }).findings.filter((entry) => entry.ruleId === "docs.missing-param-tag" || entry.ruleId === "docs.missing-return-tag");
  assert.deepEqual(optOutFindings, []);
});

test("docs.missing-param-tag and docs.missing-return-tag skip test paths while keeping fixture directories checked", () => {
  // Fixture purpose: untagged JSDoc and slash helper reused across test and fixture paths.
  const source = `// File overview: path-policy check for doc tags.

/** Formats one label. */
export function formatOne(label: string): string {
  return label.trim();
}

// Formats another label with a slash comment.
function formatTwo(label: string): string {
  return formatOne(label);
}
export const sample = formatTwo("ok");
`;
  const tagRules = new Set(["docs.missing-param-tag", "docs.missing-return-tag"]);
  assert.deepEqual(
    analyseFixture(source, { fileName: "test/unit/format.test.ts" }).findings.filter((entry) => tagRules.has(entry.ruleId)),
    [],
  );
  assert.deepEqual(
    analyseFixture(source, { fileName: "src/format.test.ts" }).findings.filter((entry) => tagRules.has(entry.ruleId)),
    [],
  );
  for (const fileName of ["fixtures/sample-format.ts", "testdata/sample-format.ts"]) {
    const tags = analyseFixture(source, { fileName }).findings.filter((entry) => tagRules.has(entry.ruleId));
    assert.deepEqual(tags.map((entry) => [entry.symbol, entry.ruleId]), [
      ["formatOne", "docs.missing-param-tag"],
      ["formatOne", "docs.missing-return-tag"],
      ["formatTwo", "docs.missing-param-tag"],
    ], fileName);
    assert.match(tags[2]?.message ?? "", /@returns/, fileName);
  }
});

test("docs.missing-error-behavior-doc keeps requiring explicit @throws on throwing source callables", () => {
  const source = `// File overview: strict @throws contract remains active.

/**
 * Parse a required positive limit.
 * @param rawLimit - caller-provided limit text
 * @returns parsed positive integer
 */
export function parsePositiveLimit(rawLimit: string): number {
  const parsed = Number(rawLimit);
  if (!Number.isInteger(parsed) || parsed <= 0) {
    throw new Error("limit must be a positive integer");
  }
  return parsed;
}
`;
  const errorDocFindings = analyseFixture(source, { fileName: "src/limits.ts" }).findings.filter(
    (entry) => entry.ruleId === "docs.missing-error-behavior-doc",
  );
  assert.equal(errorDocFindings.length, 1);
  assert.equal(errorDocFindings[0]?.symbol, "parsePositiveLimit");
});

test("waste.unused-import recognises $-bearing bindings while still catching unused $ beside template interpolations", () => {
  const usedDollarSource = `// File overview: $-bearing imports exercised in tagged templates, calls, and property access.
import { $, $state, events$ } from "./runtime";

export async function runShell(target: string): Promise<void> {
  const count = $state(0);
  await $\`echo \${target} \${count}\`;
  events$.emit(target);
}
`;
  assert.deepEqual(
    analyseFixture(usedDollarSource, { fileName: "src/dollar-used.ts" }).findings.filter((entry) => entry.ruleId === "waste.unused-import"),
    [],
  );

  const unusedDollarSource = `// File overview: unused $ import beside an unrelated template interpolation.
import { $, $unused } from "./runtime";

export function greet(name: string): string {
  return \`hello \${name}\`;
}
`;
  assert.deepEqual(
    analyseFixture(unusedDollarSource, { fileName: "src/dollar-unused.ts" }).findings
      .filter((entry) => entry.ruleId === "waste.unused-import")
      .map((entry) => entry.symbol),
    ["$", "$unused"],
  );
});
