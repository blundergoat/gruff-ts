// Acceptance and rejection coverage for the ratified `sensitiveExclusions:` config section.
//
// The cases mirror `gruff-spec/fixtures/sensitive-exclusions/cases.v1.json` so this port's native
// suite fails for the same reasons the cross-port conformance suite would. Every secret-shaped value
// below is a synthetic fixture constant from `test-fixtures.ts`; none is a live credential.
import assert from "node:assert/strict";
import test from "node:test";
import { ConfigLoadError } from "./config-load-error.ts";
import { isBuiltInTestPath } from "./sensitive-exclusions.ts";
import { renderHookReport } from "./hook-contract.ts";
import { renderReport, renderSummary } from "./report-renderers.ts";
import { AWS_ACCESS_KEY_FIXTURE_VALUE, analyseProject, JWT_FIXTURE_VALUE, withDefaultOffRulesOn } from "./test-fixtures.ts";
import type { AnalysisOptions, AnalysisReport } from "./types.ts";

const AWS_RULE_ID = "sensitive-data.aws-access-key";
const JWT_RULE_ID = "sensitive-data.jwt-token";
const NON_SENSITIVE_RULE_ID = "waste.any-type";
const AWS_FIXTURE_PATH = "secrets/aws.env";
const AWS_SIBLING_FIXTURE_PATH = "secrets/aws-sibling.env";
const JWT_FIXTURE_PATH = "secrets/jwt.env";

// The synthetic corpus every case scans: one AWS key, a sibling file with the same rule, and a JWT
// in a third file. Three files are the minimum that can prove a scope suppresses one file's finding
// while the same rule elsewhere and a different rule in the same file both keep reporting.
const SENSITIVE_CORPUS: Record<string, string> = {
  [AWS_FIXTURE_PATH]: `AWS_ACCESS_KEY_ID=${AWS_ACCESS_KEY_FIXTURE_VALUE}\n`,
  [AWS_SIBLING_FIXTURE_PATH]: `AWS_ACCESS_KEY_ID=${AWS_ACCESS_KEY_FIXTURE_VALUE}\n`,
  [JWT_FIXTURE_PATH]: `SESSION_TOKEN=${JWT_FIXTURE_VALUE}\n`,
};

// Returns fixture YAML with a schema header and already-indented entries. An empty array leaves the sensitiveExclusions key without list items.
// Text rendering supports mappings that the fixture object's inline-array serializer cannot express.
// Enables the default-off AWS access-key and JWT rules so the corpus produces findings to exclude. ADR-021 governs the JWT default.
function sensitiveExclusionConfig(entries: string[]): string {
  const enableRules = ["rules:", `  ${AWS_RULE_ID}:`, "    enabled: true", `  ${JWT_RULE_ID}:`, "    enabled: true"];
  return ["schemaVersion: gruff-ts.config.v0.1", ...enableRules, "sensitiveExclusions:", ...entries].join("\n") + "\n";
}

// Returns the corpus report under the analysis schema. Pass indented YAML exclusion entries. Invalid config can throw ConfigLoadError.
// Writes a temporary project, scans from its directory, then restores the working directory and removes the project even if scanning fails.
// Forces config loading because the fixture skips it when neither a config object nor a config path is supplied.
function analyseWithExclusions(entries: string[]): AnalysisReport {
  return analyseProject({ ...SENSITIVE_CORPUS, ".gruff-ts.yaml": sensitiveExclusionConfig(entries) }, { shouldSkipConfig: false });
}

// Returns the ConfigLoadError from already-indented YAML exclusion entries so tests can check the diagnostic.
// The scan writes a temporary project and changes into it, then restores the working directory and removes the fixture.
//
// @throws {AssertionError} - when the scan succeeds or throws a different error type.
function exclusionConfigError(entries: string[]): ConfigLoadError {
  try {
    analyseWithExclusions(entries);
  } catch (error) {
    assert.ok(error instanceof ConfigLoadError, `expected a config error, got ${String(error)}`);
    return error;
  }
  throw new assert.AssertionError({ message: "expected the config to be rejected" });
}

// Counts findings in the supplied report for one rule and file so tests can check suppression and continued reporting.
// The test contract is a count by rule and path. Zero means the report has no finding for that pair.
function findingCount(report: AnalysisReport, ruleId: string, filePath: string): number {
  return report.findings.filter((finding) => finding.ruleId === ruleId && finding.filePath === filePath).length;
}

// Returns the first Suppressed findings: row in rendered text so the summary and report can be compared directly.
//
// @throws {AssertionError} - when no row begins with Suppressed findings:
function suppressionLine(rendered: string): string {
  const line = rendered.split("\n").find((candidate) => candidate.startsWith("Suppressed findings:"));
  assert.ok(line !== undefined, "the surface applied an exclusion without publishing a suppression row");
  return line;
}

test("an exact rule and path suppresses that scope, counts it, and leaves siblings reporting", () => {
  const baseline = analyseProject(SENSITIVE_CORPUS, withDefaultOffRulesOn());
  assert.ok(findingCount(baseline, AWS_RULE_ID, AWS_FIXTURE_PATH) >= 1, "fixture must produce the AWS finding it excludes");

  const report = analyseWithExclusions([
    `  - rule: ${AWS_RULE_ID}`,
    `    path: ${AWS_FIXTURE_PATH}`,
    "    reason: Synthetic AWS key used by the redaction corpus; not a live credential.",
  ]);

  assert.equal(findingCount(report, AWS_RULE_ID, AWS_FIXTURE_PATH), 0, "the declared scope must be suppressed");
  assert.ok(findingCount(report, AWS_RULE_ID, AWS_SIBLING_FIXTURE_PATH) >= 1, "the same rule in another file must keep reporting");
  assert.ok(findingCount(report, JWT_RULE_ID, JWT_FIXTURE_PATH) >= 1, "another sensitive rule must keep reporting");
  assert.equal(report.suppressions.length, 1);
  assert.deepEqual(
    { index: report.suppressions[0]?.index, rule: report.suppressions[0]?.rule, paths: report.suppressions[0]?.paths, symbol: report.suppressions[0]?.symbol },
    { index: 0, rule: AWS_RULE_ID, paths: [AWS_FIXTURE_PATH], symbol: null },
  );
  assert.ok((report.suppressions[0]?.suppressed ?? 0) >= 1, "the audit row must count what it suppressed");
});

test("an exclusion whose scope matches no finding reports zero instead of failing", () => {
  const report = analyseWithExclusions([
    `  - rule: ${AWS_RULE_ID}`,
    "    path: secrets/absent-from-corpus.env",
    "    reason: Retained while the fixture is being removed.",
  ]);

  assert.equal(report.suppressions[0]?.suppressed, 0, "a scope matching nothing must report zero, not break the build");
  assert.ok(findingCount(report, AWS_RULE_ID, AWS_FIXTURE_PATH) >= 1, "an unmatched entry must suppress nothing");
});

test("a symbol narrows the scope, so it matches nothing on a pillar whose findings carry no symbol", () => {
  const report = analyseWithExclusions([
    `  - rule: ${AWS_RULE_ID}`,
    `    path: ${AWS_FIXTURE_PATH}`,
    "    symbol: Fixtures::awsSample",
    "    reason: Narrowed to one symbol while the fixture is refactored.",
  ]);

  assert.equal(report.suppressions[0]?.symbol, "Fixtures::awsSample", "the symbol must be accepted and published");
  assert.equal(report.suppressions[0]?.suppressed, 0);
  assert.ok(findingCount(report, AWS_RULE_ID, AWS_FIXTURE_PATH) >= 1, "the symbol did not match, so the finding survives");
});

test("two entries with different scopes are independent and each reports its own count", () => {
  const report = analyseWithExclusions([
    `  - rule: ${AWS_RULE_ID}`,
    `    path: ${AWS_FIXTURE_PATH}`,
    "    reason: Synthetic AWS key used by the redaction corpus.",
    `  - rule: ${JWT_RULE_ID}`,
    `    path: ${JWT_FIXTURE_PATH}`,
    "    reason: Synthetic JWT used by the redaction corpus.",
  ]);

  assert.equal(report.suppressions.length, 2);
  assert.ok((report.suppressions[0]?.suppressed ?? 0) >= 1);
  assert.ok((report.suppressions[1]?.suppressed ?? 0) >= 1);
  assert.equal(findingCount(report, AWS_RULE_ID, AWS_FIXTURE_PATH), 0);
  assert.equal(findingCount(report, JWT_RULE_ID, JWT_FIXTURE_PATH), 0);
  assert.ok(findingCount(report, AWS_RULE_ID, AWS_SIBLING_FIXTURE_PATH) >= 1, "excluding one file must leave the sibling reporting");
});

// Section 13a lets no surface that filters do it in silence, so every surface that applies the family's built-in
// test-path skip publishes its count.
test("the built-in test-path skip is counted on analyse text, summary text and the hook payload", () => {
  const key = ["AKIA", "Q7R2M8N4", "P6T9V1X3"].join("");
  const report = analyseProject({
    "src/login.spec.ts": `export const accessKeyId = "${key}";\n`,
    "source.ts": "export const ok = 1;\n",
  }, withDefaultOffRulesOn());
  const expected = `builtInTestPath[src/login.spec.ts] ${AWS_RULE_ID}: `;

  assert.ok(renderReport(report, "text").includes(expected), renderReport(report, "text"));
  assert.ok(renderSummary(report).includes(expected), renderSummary(report));
  // The hook renders from an analysis runner rather than a report, so the prepared report is handed straight back.
  const hookOptions: AnalysisOptions = { paths: ["."], shouldSkipConfig: true, format: "json", failOn: "none", shouldIncludeIgnored: false, changedScope: "symbol", shouldSkipBaseline: true };
  const payload = JSON.parse(renderHookReport(() => report, { currentOptions: hookOptions, scopedOptions: hookOptions, hasChangedRegion: false })) as {
    suppressions?: Array<{ path: string; source?: string }>;
  };

  assert.deepEqual((payload.suppressions ?? []).map((row) => [row.path, row.source]), [["src/login.spec.ts", "built-in"]]);
  assert.equal(JSON.stringify(payload.suppressions).includes(key), false, "no suppression surface may carry matched value material");
});

// A key in test, fixture or example files must be skipped and counted, one row per rule and file.
//
// Production code and `latest.ts`, whose name only resembles a test, must still report (FAMILY-CONTRACT.md section 13a).
test("the built-in test-path class skips sensitive-data findings in test, fixture and example files and counts them", () => {
  const key = ["AKIA", "Q7R2M8N4", "P6T9V1X3"].join("");
  const body = `export const accessKeyId = "${key}";\n`;
  const report = analyseProject({
    "Tests/Fixtures/keys.ts": body,
    "examples/demo.ts": body,
    "src/login.spec.ts": body,
    "src/config.ts": body,
    "src/latest.ts": body,
  }, withDefaultOffRulesOn());

  const keyFiles = report.findings.filter((finding) => finding.ruleId === AWS_RULE_ID).map((finding) => finding.filePath).sort();
  assert.deepEqual(keyFiles, ["src/config.ts", "src/latest.ts"]);
  const builtIn = report.suppressions.filter((row) => row.source === "built-in").map((row) => [row.index, row.paths[0], row.rule]);
  assert.deepEqual(builtIn, [
    [0, "Tests/Fixtures/keys.ts", AWS_RULE_ID],
    [1, "examples/demo.ts", AWS_RULE_ID],
    [2, "src/login.spec.ts", AWS_RULE_ID],
  ]);
  assert.ok(renderReport(report, "text").includes(`builtInTestPath[examples/demo.ts] ${AWS_RULE_ID}: 1 (`), renderReport(report, "text"));
});

// A deliberate `eval` in test and example files must be skipped and counted with the security reason.
//
// The same call in production code must still report, which proves the rule still runs (FAMILY-CONTRACT.md section 13a).
test("the built-in test-path class skips security findings in test and example files and counts them", () => {
  const body = "export function run(expression: string): unknown {\n  return eval(expression);\n}\n";
  const report = analyseProject({
    "src/runner.ts": body,
    "src/runner.spec.ts": body,
    "examples/run-demo.ts": body,
  });

  const securityFiles = [...new Set(report.findings.filter((finding) => finding.ruleId.startsWith("security.")).map((finding) => finding.filePath))];
  assert.deepEqual(securityFiles, ["src/runner.ts"]);
  const securityRows = report.suppressions.filter((row) => row.source === "built-in" && row.rule.startsWith("security."));
  assert.deepEqual([...new Set(securityRows.map((row) => row.paths[0]))].sort(), ["examples/run-demo.ts", "src/runner.spec.ts"]);
  assert.deepEqual([...new Set(securityRows.map((row) => row.reason))], [
    "Test, fixture and example files exercise insecure calls on purpose, so security rules skip them by path.",
  ]);
});

// gruff-ts analyses `.mts` and `.cts` scripts, so their test files carry the same built-in skip as `.ts` tests (FAMILY-CONTRACT.md section 13a).
test("test files with mts and cts extensions are test paths", () => {
  assert.equal(isBuiltInTestPath("web/login.spec.mts"), true);
  assert.equal(isBuiltInTestPath("web/keys.test.cts"), true);
  assert.equal(isBuiltInTestPath("web/login.mts"), false);
  assert.equal(isBuiltInTestPath("web/login.spec.vue"), false);
});

// The base-name pattern accepts any character but a newline before its suffix, as the other four ports' patterns do.
test("a test-file base name may hold a carriage return, as it may in every other port", () => {
  assert.equal(isBuiltInTestPath("src/keys\r_test.go"), true);
  assert.equal(isBuiltInTestPath("src/keys\n_test.go"), false);
});

// Test-path rows must sort by UTF-8 bytes like the other four ports, not by JavaScript's UTF-16 string order.
test("test-path rows sort by UTF-8 bytes, so a private-use character comes before an emoji", () => {
  const body = `export const accessKeyId = "${["AKIA", "Q7R2M8N4", "P6T9V1X3"].join("")}";\n`;
  const report = analyseProject({ "src/\u{1F600}.spec.ts": body, "src/\u{E000}.spec.ts": body }, withDefaultOffRulesOn());

  const testPathRows = report.suppressions.filter((row) => row.source === "built-in").map((row) => row.paths[0]);
  assert.deepEqual(testPathRows, ["src/\u{E000}.spec.ts", "src/\u{1F600}.spec.ts"]);
});

test("a suppressed finding leaves the score and the text total, not the finding list", () => {
  const report = analyseWithExclusions([
    `  - rule: ${AWS_RULE_ID}`,
    `    path: ${AWS_FIXTURE_PATH}`,
    "    reason: Synthetic AWS key used by the redaction corpus.",
  ]);
  const text = renderReport(report, "text");

  assert.match(text, /Suppressed findings: \d+ via sensitiveExclusions\[0\] sensitive-data\.aws-access-key: \d+ \(Synthetic AWS key used by the redaction corpus\.\)/);
  assert.equal(report.summary.total, report.findings.length, "the summary counts only surviving findings");
  assert.equal(text.includes(AWS_ACCESS_KEY_FIXTURE_VALUE), false, "no suppression surface may carry matched value material");
});

test("summary text publishes the same suppression count analyse publishes for one tree", () => {
  const report = analyseWithExclusions([
    `  - rule: ${AWS_RULE_ID}`,
    `    path: ${AWS_FIXTURE_PATH}`,
    "    reason: Synthetic AWS key used by the redaction corpus.",
  ]);
  const summaryText = renderSummary(report);
  const summaryRow = suppressionLine(summaryText);

  assert.match(summaryRow, /^Suppressed findings: [1-9][0-9]* via sensitiveExclusions\[0\] sensitive-data\.aws-access-key: [1-9][0-9]* \(Synthetic AWS key used by the redaction corpus\.\)$/);
  assert.equal(summaryRow, suppressionLine(renderReport(report, "text")), "both surfaces filter the same tree, so both must report one identical count");
  assert.equal(findingCount(report, AWS_RULE_ID, AWS_FIXTURE_PATH), 0, "summary still applies the exclusion it reports");
  assert.ok(summaryText.indexOf("Suppressed findings:") > summaryText.indexOf("Findings:"), "the audit row is an extension line below the canonical block");
  assert.equal(summaryText.includes(AWS_ACCESS_KEY_FIXTURE_VALUE), false, "no suppression surface may carry matched value material");
});

test("a missing reason is rejected because an unexplained suppression is unreviewable", () => {
  const error = exclusionConfigError([`  - rule: ${AWS_RULE_ID}`, `    path: ${AWS_FIXTURE_PATH}`]);

  assert.match(error.message, /sensitiveExclusions\[0\]\.reason/);
});

test("a whitespace-only reason is rejected because whitespace is not a rationale", () => {
  const error = exclusionConfigError([`  - rule: ${AWS_RULE_ID}`, `    path: ${AWS_FIXTURE_PATH}`, '    reason: "   "']);

  assert.match(error.message, /sensitiveExclusions\[0\]\.reason/);
});

test("a wildcard rule is rejected because a blanket suppression hides findings nobody reviewed", () => {
  const error = exclusionConfigError(['  - rule: "*"', `    path: ${AWS_FIXTURE_PATH}`, "    reason: Everything here is synthetic."]);

  assert.match(error.message, /sensitiveExclusions\[0\]\.rule/);
});

test("a pillar name is rejected because it is a blanket suppression wearing a rule id", () => {
  const error = exclusionConfigError(["  - rule: sensitive-data", `    path: ${AWS_FIXTURE_PATH}`, "    reason: Everything here is synthetic."]);

  assert.match(error.message, /sensitiveExclusions\[0\]\.rule/);
  assert.match(error.message, /pillar/);
});

test("a glob over rule ids is rejected as blanket suppression", () => {
  const error = exclusionConfigError(['  - rule: "sensitive-data.*"', `    path: ${AWS_FIXTURE_PATH}`, "    reason: Everything here is synthetic."]);

  assert.match(error.message, /sensitiveExclusions\[0\]\.rule/);
});

test("an unknown rule id fails loudly instead of silently suppressing nothing", () => {
  const error = exclusionConfigError(["  - rule: sensitive-data.not-a-real-rule", `    path: ${AWS_FIXTURE_PATH}`, "    reason: Synthetic fixture."]);

  assert.match(error.message, /sensitiveExclusions\[0\]\.rule/);
  assert.match(error.message, /unknown rule id/);
});

test("a known rule outside the sensitive-data pillar is rejected", () => {
  const error = exclusionConfigError([`  - rule: ${NON_SENSITIVE_RULE_ID}`, `    path: ${AWS_FIXTURE_PATH}`, "    reason: Synthetic fixture."]);

  assert.match(error.message, /sensitiveExclusions\[0\]\.rule/);
  assert.match(error.message, /sensitive-data pillar/);
});

test("an absolute path is rejected because it escapes the analysed project", () => {
  const error = exclusionConfigError([`  - rule: ${AWS_RULE_ID}`, "    path: /etc/secrets/aws.env", "    reason: Synthetic fixture."]);

  assert.match(error.message, /sensitiveExclusions\[0\]\.path/);
  assert.match(error.message, /absolute/);
});

test("a parent-escape path is rejected because a traversal leaves the project", () => {
  const error = exclusionConfigError([`  - rule: ${AWS_RULE_ID}`, "    path: ../secrets/aws.env", "    reason: Synthetic fixture."]);

  assert.match(error.message, /sensitiveExclusions\[0\]\.path/);
});

test("a path glob is rejected because it suppresses files nobody enumerated", () => {
  const error = exclusionConfigError([`  - rule: ${AWS_RULE_ID}`, '    path: "secrets/*.env"', "    reason: Synthetic fixture."]);

  assert.match(error.message, /sensitiveExclusions\[0\]\.path/);
  assert.match(error.message, /glob/);
});

test("message, value, and preview keys are rejected so value matching cannot return", () => {
  for (const [key, value] of [["message_contains", "AKIA"], ["messageContains", "AKIA"], ["value", "AKIA"], ["preview", "[redacted:aws-access-key]"]]) {
    const error = exclusionConfigError([`  - rule: ${AWS_RULE_ID}`, `    path: ${AWS_FIXTURE_PATH}`, `    ${String(key)}: ${JSON.stringify(String(value))}`, "    reason: Synthetic fixture."]);

    assert.match(error.message, new RegExp(`sensitiveExclusions\\[0\\]\\.${String(key)}`), `expected the diagnostic to name ${String(key)}`);
  }
});

test("a second entry claiming one scope is rejected so the audit count cannot split", () => {
  const error = exclusionConfigError([
    `  - rule: ${AWS_RULE_ID}`,
    `    path: ${AWS_FIXTURE_PATH}`,
    "    reason: First rationale.",
    `  - rule: ${AWS_RULE_ID}`,
    `    path: ${AWS_FIXTURE_PATH}`,
    "    reason: Second rationale.",
  ]);

  assert.match(error.message, /sensitiveExclusions\[1\]/);
  assert.match(error.message, /duplicate/);
});

test("root-only exclusion paths are rejected and repeated leading ./ prefixes still match", () => {
  for (const rootPath of ["./", ".", "././"]) {
    const error = exclusionConfigError([`  - rule: ${AWS_RULE_ID}`, `    path: ${JSON.stringify(rootPath)}`, "    reason: Synthetic fixture."]);
    assert.match(error.message, /sensitiveExclusions\[0\]\.path/, rootPath);
    assert.match(error.message, /project root/, rootPath);
  }

  const report = analyseWithExclusions([
    `  - rule: ${AWS_RULE_ID}`,
    `    path: "././${AWS_FIXTURE_PATH}"`,
    "    reason: Repeated relative prefix normalises to the exact reviewed path.",
  ]);
  assert.equal(findingCount(report, AWS_RULE_ID, AWS_FIXTURE_PATH), 0);
  assert.equal(report.suppressions[0]?.paths[0], AWS_FIXTURE_PATH);
});
