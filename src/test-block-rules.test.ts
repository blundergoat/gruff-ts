// Exercises the test-block rules that developers see after scanning their test files.

// These focused fixtures isolate assertion and structure decisions from project discovery.
// Full analysis-path cases in false-positive-fixes.test.ts also cover source masking.
import assert from "node:assert/strict";
import test from "node:test";
import { hasAssertion, type FunctionBlock } from "./blocks.ts";
import type { SourceFile } from "./discovery.ts";
import { analyseTestBlock } from "./test-block-rules.ts";
import { analyseFixture } from "./test-fixtures.ts";
import type { Finding } from "./types.ts";

// Exercise the public scan path with the same assertion import in both genuine and shadowed contexts.
test("discarded Vitest matchers report their statement and exclude consumed or unrelated properties", () => {
  const ruleId = "test-quality.discarded-check";
  const source = [
    'import { test as scenario, expect as check } from "vitest";',
    'import { test } from "node:test";',
    'scenario("bounds", () => {',
    '  check(value).toBeNull;',
    '  if (ready) check(value).not.toBeUndefined;',
    '  check(value).toBeNull();',
    '  check(value).to.be.ok;',
    '  const matcher = check(value).toBeNull;',
    '  function unused() { check(value).toBeNull; }',
    '});',
    'scenario("local", (check) => { check(value).toBeNull; });',
    'test("foreign", () => { check(value).toBeNull; });',
  ].join("\n");
  const options = { fileName: "bounds.test.ts" };
  const enabled = analyseFixture(source, options);
  assert.deepEqual(enabled.findings.filter(row => row.ruleId === ruleId).map(row => [row.symbol, row.line]), [["bounds", 4], ["bounds", 5]]);
  const disabled = analyseFixture(source, { ...options, config: { rules: { [ruleId]: { enabled: false } } } });
  assert.equal(disabled.findings.some(row => row.ruleId === ruleId), false);
});

// Run real registrations beside local getters to guard both missed comparisons and false warnings.
test("Vitest discarded matcher warnings follow runner variants, awaited reads and hoisted bindings", () => {
  const ruleId = "test-quality.discarded-check";
  const source = [
    'import { test, expect as check } from "vitest";',
    'test.each([1])("table", value => { (check(value).toMatchObject); });',
    'test.only("exclusive", async () => { await (check(task).resolves.toHaveProperty); });',
    'test.concurrent("concurrent", () => { check(handler).toHaveBeenCalledWith; });',
    'test("options", { timeout: 40 }, () => { check(run).toThrowError; });',
    'test("hoisted", () => { if (ready) { var check = () => ({ get toMatch() { throw Error(); } }); } check(value).toMatch; });',
    'function local() { if (ready) { var test = register; } test.only("foreign", () => { check(x).toMatch; }); }',
    'test("called", async () => { await (check(run).resolves.toHaveBeenCalled()); });',
  ].join("\n");
  const report = analyseFixture(source, { fileName: "variants.test.ts", config: { rules: { [ruleId]: { enabled: true } } } });
  const findings = report.findings.filter(row => row.ruleId === ruleId);
  assert.deepEqual(findings.map(row => [row.symbol, row.line, row.severity]), [
    ["table", 2, "warning"], ["exclusive", 3, "warning"], ["concurrent", 4, "warning"], ["options", 5, "warning"],
  ]);
});

test("Vitest reports each stable comparison once and ignores writes", () => {
  const report = analyseFixture(`import { test, expect, expect as check } from "vitest";
test("writes", () => { expect(index++).toBe(index++); });
test("alias writes", () => { check(index++).toBe(index++); });
/** Compares a value. */
test("both", () => { expect(x).toBe(x); check(x).toBe(x); });
`, { fileName: "writes.test.ts" });
  assert.deepEqual(report.findings.filter(row => row.ruleId === "test-quality.trivial-assertion").map(row => row.symbol), ["both"]);
});

test("Vitest resolves dependent runners and respects shadowed expect in loops", () => {
  const report = analyseFixture(`import { test, expect } from "vitest";
function register() {
  const derived = base.extend({});
  derived("visible", () => { for (const row of rows) expect(row).toBe(0); });
}
const base = test.extend({});
base("shadow", (expect) => { for (const row of rows) expect(row).toBe(0); });
register();
`, { fileName: "nested.test.ts" });
  assert.deepEqual(report.findings.filter(row => row.ruleId === "test-quality.loop-in-test").map(row => row.symbol), ["visible"]);
});

test("ordinary Vitest loops ignore local expect helpers and keep imported assertions", () => {
  const report = analyseFixture(`import { test, expect, expect as check } from "vitest";
test("local", () => {
  const expect = (value: number) => ({toBe: (other: number) => value + other});
  for (const row of rows) expect(row).toBe(0);
});
test("parameter", (expect) => { for (const row of rows) expect(row).toBe(row); });
test("real", () => { for (const row of rows) expect(row).toBe(0); });
test("alias", () => { for (const row of rows) check(row).toBe(0); });
`, { fileName: "plain.test.ts" });
  assert.deepEqual(report.findings.filter(row => row.ruleId === "test-quality.loop-in-test").map(row => row.symbol), ["real", "alias"]);
  assert.deepEqual(report.findings.filter(row => row.ruleId === "test-quality.trivial-assertion"), []);
});

test("loops in Vitest extensions and parameterized tests retain their registration lines", () => {
  const report = analyseFixture(`import { test, expect, bench } from "vitest";
const withRows = test.extend({});
withRows("rows", () => { for (const row of rows) expect(row.id).toBe(1); });
test.for(rows)("row", () => { for (const row of rows) expect(row.id).toBe(1); });
bench("speed", () => { for (const row of rows) expect(row.id).toBe(1); });
other.for(rows)("other", () => { for (const row of rows) expect(row.id).toBe(1); });
describe("local fixture", () => {
  const nested = withRows.extend({});
  nested("inner", () => { for (const row of rows) expect(row.id).toBe(1); });
});
nested("outside", () => { for (const row of rows) expect(row.id).toBe(1); });
`, { fileName: "rows.test.ts" });
  assert.deepEqual(report.findings.filter((row) => row.ruleId === "test-quality.loop-in-test").map((row) => row.line), [3, 4, 9]);
});

test("fixture registrations can use a later declaration and an aliased assertion", () => {
  const report = analyseFixture([
    'import { test, expect as check } from "vitest";',
    'function register() {',
    '  withRows("unlabeled", () => { for (const row of rows) check(row.id).toBe(1); });',
    '  withRows("shadowed", (check) => { for (const row of rows) check(row.id).toBe(1); });',
    '}',
    'const withRows = test.extend({});',
    'register();',
  ].join("\n"), { fileName: "rows.test.ts" });
  assert.deepEqual(report.findings.filter(row => row.ruleId === "test-quality.loop-in-test").map(row => row.line), [3]);
});

test("trivial assertions follow the Vitest expect binding", () => {
  const report = analyseFixture(`import { it, expect as check } from "vitest";
import { verify } from "./other";
it("same", () => { check(total).toBe(total); });
it("different", () => { check(total).toBe(limit); });
it("member", () => { other.check(total).toBe(total); });
it("foreign", () => { verify(total).toBe(total); });
it("shadow", (check) => { check(total).toBe(total); });
it("both", () => { expect(total).toBe(total); check(total).toBe(total); });
it("separate evaluations", () => { check(Math.random()).toBe(Math.random()); });
it("distinct strings", () => { check("left").toBe("rght"); });
it("distinct keys", () => { check(obj["left"]).toBe(obj["rght"]); });
`, { fileName: "sum.test.ts" });
  assert.deepEqual(report.findings.filter((row) => row.ruleId === "test-quality.trivial-assertion").map((row) => row.line), [3, 8]);
});

// A comment's carriage return was masked to a space, so with Windows line endings every operand after a comment was
// read one character late: two different operands both became `.x)` and looked identical.
test("trivial assertions read the right operands after a comment in a CRLF file", () => {
  const source = [
    "import { expect, test } from \"vitest\";",
    "test(\"compares fields\", () => {",
    "  // compare the copies",
    "  expect(a.x).toBe(b.x);",
    "});",
    "test(\"same value\", () => {",
    "  // compare to itself",
    "  expect(total).toBe(total);",
    "});",
    "",
  ].join("\r\n");
  const report = analyseFixture(source, { fileName: "fields.test.ts" });
  assert.deepEqual(report.findings.filter(row => row.ruleId === "test-quality.trivial-assertion").map(row => row.line), [6]);
});

test("ordinary assertions compare the original strings and property keys", () => {
  const report = analyseFixture(`import { test, expect } from "vitest";
import assert from "node:assert/strict";
test("different strings", () => { expect("left").toBe("rght"); });
test("different keys", () => { assert.equal(obj["left"], obj["rght"]); });
test("identical key", () => { expect(obj["left"]).toBe(obj["left"]); });
test("identical literal", () => { assert.equal("left", "left"); });
test("sample text", () => { log("expect(x).toBe(x)"); });
test("comment on actual", () => { expect(total /* measured */).toBe(total); });
test("comment on expected", () => { assert.equal("left", /* expected */ "left"); });
test("different commented keys", () => { expect(obj["left"] /* measured */).toBe(obj["rght"]); });
`, { fileName: "values.test.ts" });
  assert.deepEqual(report.findings.filter(row => row.ruleId === "test-quality.trivial-assertion").map(row => row.line), [5, 6, 8, 9]);
});

test("Vitest fixture registrations compare actual operands for direct and aliased assertions", () => {
  // Fixture purpose: Exercise direct and imported expect calls in a test.extend callback, including separate reads and shadowed names.
  const report = analyseFixture(`import { test, expect, expect as check } from "vitest";
const withRows = test.extend({});
withRows("different strings", () => { expect("left").toBe("rght"); });
withRows("different keys", () => { expect(obj["left"]).toBe(obj["rght"]); });
withRows("aliased keys", () => { check(obj["left"]).toBe(obj["rght"]); });
withRows("same key", () => { expect(obj["left"]).toBe(obj["left"]); });
withRows("same aliased key", () => { check(obj["left"]).toBe(obj["left"]); });
withRows("separate calls", () => { expect(Math.random()).toBe(Math.random()); });
withRows("shadow", (expect) => { expect(total).toBe(total); });
withRows("literal assert", () => { assert.ok(true); });
withRows("message and separate reads", () => { check(index++, "context").toBe(index++); });
withRows("extra matcher argument", () => { expect(index++).toBe(index++, "context"); });
`, { fileName: "rows.test.ts" });
  assert.deepEqual(report.findings.filter(row => row.ruleId === "test-quality.trivial-assertion").map(row => row.line), [6, 7, 10]);
});

const SOURCE_FILE: SourceFile = {
  absolutePath: "/tmp/test-block-rules.test.ts",
  displayPath: "src/test-block-rules.test.ts",
  isScript: true,
};

const TEST_START_LINE = 3;
const EXPECTED_STATIC_REDUNDANT_FINDINGS = 4;
const STATIC_REDUNDANT_RULE_ID = "test-quality.static-analysis-redundant-test";

// This fixture matrix protects the checks enabled when a registration result is discarded.
const DISCARDED_REGISTRATION_CASES = [
    { body: "assert.equal(result, result);", ruleId: "test-quality.trivial-assertion" },
];
// Check both observed registration forms so discarding their result cannot hide a test from scan rules.
for (const registration of ["it", "test"]) {
  // Try every quality-control body so the void prefix preserves its warning and source identity.
  for (const { body, ruleId } of DISCARDED_REGISTRATION_CASES) {
    // Compare complete quality findings so anchors and identities stay stable with the void prefix.
    test(`discarding ${registration} preserves ${ruleId}`, () => {
      const source = `// File overview: test registration result fixture.
${registration}("request behavior", () => {
  ${body}
});
`;
      const ordinary = analyseFixture(source).findings.filter((finding) => finding.ruleId.startsWith("test-quality."));
      const discarded = analyseFixture(source.replace(`${registration}(`, `void ${registration}(`)).findings.filter((finding) => finding.ruleId.startsWith("test-quality."));
      assert.equal(ordinary.some((finding) => finding.ruleId === ruleId), true, ruleId);
      assert.deepEqual(discarded, ordinary, `${registration}: ${ruleId}`);
    });
  }
}

const ASSERTION_AND_MOCK_CALLBACK = `
  const unusedMock = jest.fn();
  const total = calculateTotal();
  assert.ok(true);
  assert.equal(total, 42);
  expect(() => fail()).toThrow(Error);
`;

const SETUP_BLOAT_CALLBACK = `
  const one = buildOne();
  const two = buildTwo();
  const three = buildThree();
  const four = buildFour();
  const five = buildFive();
  const six = buildSix();
  const seven = buildSeven();
  const eight = buildEight();
  const nine = buildNine();
  const ten = buildTen();
  const eleven = buildEleven();
  const twelve = buildTwelve();
  const thirteen = buildThirteen();
  assert.ok(one);
`;

const STRUCTURAL_CALLBACK = `
  const timer = setTimeout(() => done(), 10);
  if (ready) {
    assert.ok(ready);
  }
  for (const item of items) {
    assert.ok(item);
  }
  test.only("nested", () => assert.ok(nestedReady));
  assert.ok(timer);
`;

const STRUCTURAL_SETUP_ONLY_CALLBACK = `
  const collected = [];
  for (const item of items) {
    collected.push(item);
  }
  if (collected.length === 0) {
    collected.push(fallback);
  }
  assert.equal(collected.length, 1);
`;

const CONST_BOUND_FIXTURE_LOOP_CALLBACK = `
  const cases = [
    { name: "alpha", value: 1 },
    { name: "beta", value: 2 },
  ];
  for (const entry of cases) {
    assert.ok(entry.value);
  }
`;

const CONST_BOUND_FIXTURE_DISCOVERY_CALLBACK = `
  const files = globSync("fixtures/*.json");
  for (const file of files) {
    expect(file).toMatch(/json$/);
  }
`;

const CONST_BOUND_FIXTURE_GUARD_CALLBACK = `
  const cases = [
    { name: "alpha", value: 1, skip: false },
    { name: "beta", value: 2, skip: true },
  ];
  for (const entry of cases) {
    if (entry.skip) {
      continue;
    }
    assert.ok(entry.value);
  }
`;

const STATIC_ANALYSIS_REDUNDANT_CALLBACK = `
  function renderCatalogue(): string {
    return "catalogue";
  }
  const analyseSecurityFlow = () => undefined;
  assert.equal(typeof renderCatalogue, "function");
  assert.strictEqual(typeof analyseSecurityFlow, "function", "public export");
  assert.ok(new FindingReport() instanceof FindingReport);
  expect(new Result()).toBeInstanceOf(Result);
`;

const IMPORTED_STATIC_ANALYSIS_REDUNDANT_CALLBACK = `
  assert.equal(typeof rules.ruleDescriptors, "function");
  assert.strictEqual(typeof analyseSecurityFlow, "function", "public export");
`;

const IMPORTABILITY_SENTINEL_CALLBACK = `
  assert.equal(typeof ruleDescriptors, "function");
`;

const IMPORTED_STATIC_CONTEXT_PREFIX = `
import * as rules from "./rules.ts";
import { analyseSecurityFlow } from "./security-flow-rules.ts";
`;

const IMPORTABILITY_SENTINEL_CONTEXT_PREFIX = `
import { ruleDescriptors } from "./rules.ts";
`;

const NON_NULLABLE_RETURN_CALLBACK = `
  interface Result {
    value: string;
  }
  function getResult(): Result {
    return { value: "ok" };
  }
  const buildResult = (): Promise<Result> => Promise.resolve({ value: "ok" });
  assert.notEqual(getResult(), null);
  expect(buildResult()).toBeDefined();
  assert.notEqual(service.getResult(), null);
`;

const RUNTIME_PAYLOAD_TYPE_CALLBACK = `
  const rawRow = JSON.parse(payload);
  assert.ok(rawRow && typeof rawRow === "object");
  assert.equal(typeof row.pillar, "string");
  assert.equal(typeof row.score, "number");
  assert.equal(typeof row.findings, "number");
`;

const RUNTIME_CALLABLE_TYPEOF_CALLBACK = `
  const handler = createMiddleware({ timeout: 100 });
  assert.equal(typeof handler, "function");
  const plugin = loadPlugin("formatter");
  assert.equal(typeof plugin.activate, "function");
`;

const MIXED_STATIC_AND_BEHAVIOR_CALLBACK = `
  function renderReport(): string[] {
    return [];
  }
  assert.equal(typeof renderReport, "function");
  assert.deepEqual(renderer.renderReport(input), ["finding.md"]);
`;

test("analyseTestBlock reports assertion and mock quality findings", () => {
  const findings = analyseTestCallback(ASSERTION_AND_MOCK_CALLBACK);

  assert.deepEqual(ruleIds(findings), [
    "test-quality.trivial-assertion",
    "test-quality.unused-mock",
  ]);
});

test("analyseTestBlock reports structural test smells once per block", () => {
  const findings = analyseTestCallback(STRUCTURAL_CALLBACK);

  assert.deepEqual(ruleIds(findings), [
    "test-quality.loop-in-test",
  ]);
});

test("test-quality findings carry actionable advice in report JSON", () => {
  const bodies = [
    STRUCTURAL_CALLBACK,
    ASSERTION_AND_MOCK_CALLBACK,
    ...DISCARDED_REGISTRATION_CASES.map((entry) => entry.body),
    "process.env.MODE = 'test'; assert.ok(result);",
  ];
  const findings = bodies.flatMap((body) => analyseTestCallback(body));
  const rules = ["global-state-mutation", "loop-in-test", "trivial-assertion"];
  for (const rule of rules) {
    const finding = findings.find((entry) => entry.ruleId === `test-quality.${rule}`);
    assert.ok(finding, rule);
    assert.ok(finding.remediation, `${rule} must carry advice in JSON`);
    assert.doesNotMatch(finding.remediation, /raise.*limit|ignore.*path|split.*separate tests|name expected values/i, rule);
  }
});

test("global-state-mutation accepts a restore that runs even when an assertion fails", () => {
  /**
   * Checks one test body for unrestored global state.
   *
   * @param body - statements of the test
   * @param hooks - code before the test in the same file
   * @returns True when the rule reports the test
   */
  const isReported = (body: string, hooks = ""): boolean => {
    const source = hooks + "\ntest('fixture', () => { " + body + " });";
    return analyseFixture(source, { fileName: "cleanup.test.ts" }).findings.some(finding => finding.ruleId === "test-quality.global-state-mutation" && finding.symbol === "fixture");
  };
  const setMode = "process.env.MODE = 'test'; ";
  assert.deepEqual([
    isReported(`(() => { ${setMode} })();`),
    isReported(`new Promise(resolve => { ${setMode} resolve(); });`),
    isReported(`new Promise(() => { ${setMode} });`, "class Promise { constructor(executor) {} }"),
    isReported(`const unused = () => { ${setMode} };`),
    isReported(`(function* () { ${setMode} })();`),
    isReported(`try { (() => { ${setMode} })(); } finally { delete process.env.MODE; }`),
  ], [true, true, false, false, false, false]);
  assert.deepEqual([
    isReported(`${setMode}try { assert.ok(run()); } finally { process.env.MODE = saved; }`),
    isReported(`${setMode}try { assert.ok(run()); } finally { process.env = saved; }`),
    isReported(`${setMode}assert.ok(run());`, "afterEach(() => { delete process.env.MODE; });\n"),
    isReported(`${setMode}assert.ok(run());`, "afterEach(async ({ page }) => { await page.close(); delete process.env.MODE; });\n"),
    isReported("assert.ok(process.env.MODE === 'test');"),
  ], [false, false, false, false, false]);
  // A last statement is skipped by a failed assertion, the next two restore something else, and a hook passed by name shows no restore.
  assert.deepEqual([
    isReported(`${setMode}assert.ok(run()); process.env.MODE = saved;`),
    isReported(`${setMode}try { assert.ok(run()); } finally { delete process.env.MODE_NAME; }`),
    isReported("Date.now = () => 0; assert.ok(run());", "afterEach(() => { process.env = saved; });\n"),
    isReported(`${setMode}assert.ok(run());`, "afterEach(stopServer)\n"),
    isReported(`${setMode}assert.ok(run());`, "afterEach(() => { assert.ok(process.env.MODE); });"),
    isReported(`${setMode}assert.ok(run());`, "describe('another suite', () => { afterEach(() => { delete process.env.MODE; }); });"),
    isReported(`${setMode}assert.ok(run());`, "function unused() { afterEach(() => { delete process.env.MODE; }); }"),
    isReported(`try { assert.ok(run()); } finally { delete process.env.MODE; } ${setMode}`),
    isReported(`${setMode}try { assert.ok(run()); } finally { for (const key of keys) { process.env[key] = saved[key]; } }`),
    isReported("try { assert.ok(run()); } finally { delete process.env.MODE; process.env.MODE = 'later'; }"),
  ], [true, true, true, true, true, true, true, true, true, true]);
});

test("an unlabeled loop with a should.be assertion still reports loop-in-test", () => {
  // An assertion inside a loop can still hide which item failed, even though the test is not assertion-free.
  const findings = analyseTestCallback(`
  for (const item of items) {
    item.should.be.equal(1);
  }
`);

  assert.equal(findings.some((finding) => finding.ruleId === "test-quality.loop-in-test"), true);
});

test("analyseTestBlock ignores setup-only loops and conditionals", () => {
  const findings = analyseTestCallback(STRUCTURAL_SETUP_ONLY_CALLBACK);

  assert.deepEqual(ruleIds(findings), []);
});

test("analyseTestBlock accepts const-bound fixture loops", () => {
  const findings = analyseTestCallback(CONST_BOUND_FIXTURE_LOOP_CALLBACK);

  assert.deepEqual(ruleIds(findings), []);
});

test("analyseTestBlock accepts const-bound fixture discovery loops", () => {
  const findings = analyseTestCallback(CONST_BOUND_FIXTURE_DISCOVERY_CALLBACK);

  assert.deepEqual(ruleIds(findings), []);
});

test("analyseTestBlock accepts const-bound fixture loop guard clauses", () => {
  const findings = analyseTestCallback(CONST_BOUND_FIXTURE_GUARD_CALLBACK);

  assert.deepEqual(ruleIds(findings), []);
});

test("analyseTestBlock reports static-analysis-redundant shape assertions", () => {
  const findings = analyseTestCallback(STATIC_ANALYSIS_REDUNDANT_CALLBACK, SOURCE_FILE.displayPath, "asserts static shape");
  const staticFindings = findings.filter((finding) => finding.ruleId === STATIC_REDUNDANT_RULE_ID);

  assert.equal(staticFindings.length, EXPECTED_STATIC_REDUNDANT_FINDINGS);
  assert.equal(staticFindings.every((finding) => finding.confidence === "high"), true);
  assert.match(staticFindings[0]?.message ?? "", /Static-analysis-redundant candidate: high confidence/);
  assert.equal(staticFindings[0]?.metadata.testFile, SOURCE_FILE.displayPath);
  assert.equal(staticFindings[0]?.metadata.testMethod, "asserts static shape");
  assert.match(String(staticFindings[0]?.metadata.assertion), /typeof renderCatalogue/);
  assert.match(String(staticFindings[0]?.metadata.staticFact), /declared as a function/);
  assert.match(String(staticFindings[0]?.metadata.sourceProof), /src\/test-block-rules\.test\.ts:4/);
  assert.match(String(staticFindings[0]?.metadata.recommendation), /observable behavior/);
});

test("analyseTestBlock reports imported static-analysis-redundant shape assertions only with import evidence", () => {
  const findings = analyseTestCallback(IMPORTED_STATIC_ANALYSIS_REDUNDANT_CALLBACK, SOURCE_FILE.displayPath, "asserts imported static shape", IMPORTED_STATIC_CONTEXT_PREFIX);
  const staticFindings = findings.filter((finding) => finding.ruleId === STATIC_REDUNDANT_RULE_ID);

  assert.equal(staticFindings.length, 2);
  assert.deepEqual(staticFindings.map((finding) => finding.metadata.sourceProof), [
    "src/test-block-rules.test.ts:2",
    "src/test-block-rules.test.ts:3",
  ]);
  assert.match(String(staticFindings[0]?.metadata.staticFact), /namespace import/);
  assert.match(String(staticFindings[1]?.metadata.staticFact), /named import/);
});

test("analyseTestBlock downgrades static-analysis importability sentinels to review guidance", () => {
  const findings = analyseTestCallback(IMPORTABILITY_SENTINEL_CALLBACK, SOURCE_FILE.displayPath, "importability contract exposes rule descriptors", IMPORTABILITY_SENTINEL_CONTEXT_PREFIX);
  const staticFinding = findings.find((finding) => finding.ruleId === STATIC_REDUNDANT_RULE_ID);

  assert.equal(staticFinding?.confidence, "medium");
  assert.match(staticFinding?.message ?? "", /review importability sentinel/i);
  assert.equal(staticFinding?.metadata.reasonCategory, "importability-sentinel");
  assert.equal(staticFinding?.metadata.suggestedAction, "review-or-document");
  assert.match(String(staticFinding?.metadata.recommendation), /document why runtime module-load coverage matters/);
});

test("analyseTestBlock reports non-null assertions only for visible non-nullable return declarations", () => {
  const findings = analyseTestCallback(NON_NULLABLE_RETURN_CALLBACK, SOURCE_FILE.displayPath, "asserts non-null declared returns");
  const staticFindings = findings.filter((finding) => finding.ruleId === STATIC_REDUNDANT_RULE_ID);

  assert.equal(staticFindings.length, 2);
  assert.deepEqual(staticFindings.map((finding) => finding.metadata.staticFact), [
    "`getResult()` declares a non-nullable `Result` return type.",
    "`buildResult()` declares a non-nullable `Promise<Result>` return type.",
  ]);
});

test("analyseTestBlock keeps runtime payload type assertions quiet", () => {
  const findings = analyseTestCallback(RUNTIME_PAYLOAD_TYPE_CALLBACK);

  assert.deepEqual(findings.filter((finding) => finding.ruleId === STATIC_REDUNDANT_RULE_ID), []);
});

test("analyseTestBlock keeps runtime callable typeof assertions quiet", () => {
  const findings = analyseTestCallback(RUNTIME_CALLABLE_TYPEOF_CALLBACK);

  assert.deepEqual(findings.filter((finding) => finding.ruleId === STATIC_REDUNDANT_RULE_ID), []);
});

test("analyseTestBlock reports only the redundant assertion in mixed behavior tests", () => {
  const findings = analyseTestCallback(MIXED_STATIC_AND_BEHAVIOR_CALLBACK);

  assert.deepEqual(
    findings.filter((finding) => finding.ruleId === STATIC_REDUNDANT_RULE_ID).map((finding) => finding.metadata.assertion),
    ['assert.equal(typeof renderReport, "function")'],
  );
});

// Returns the default-contract test-quality findings for callbackBody. An empty list means no check reported a finding.
// displayPath and testName set the file and test labels in the findings.
// staticSourcePrefix adds preceding declarations for static analysis. With an empty prefix, source numbering starts at the fixture's test line.
function analyseTestCallback(callbackBody: string, displayPath = SOURCE_FILE.displayPath, testName = "fixture", staticSourcePrefix = ""): Finding[] {
  const findings: Finding[] = [];
  const block = testBlockFixture(callbackBody, testName);
  const staticSource = `${staticSourcePrefix}${block.body}`;
  analyseTestBlock({ ...SOURCE_FILE, displayPath }, block, findings, {
    source: staticSource,
    codeSource: staticSource,
    startLine: staticSourcePrefix === "" ? TEST_START_LINE : 1,
  });
  return findings;
}

// Build and return a FunctionBlock for callbackBody under testName so tests can inspect developer-visible test-quality findings.
// An empty callback body represents a test with no executable work; its parameter list is intentionally empty.
function testBlockFixture(callbackBody: string, testName: string): FunctionBlock {
  const body = `test(${JSON.stringify(testName)}, () => {` + callbackBody + "});";
  return {
    name: testName,
    params: "",
    startLine: TEST_START_LINE,
    lineCount: body.split(/\r?\n/).length,
    codeLineCount: body.split(/\r?\n/).length,
    body,
    codeBody: body,
    isPublic: false,
    isExported: false,
    isTest: true,
    hasLeadingComment: true,
    declarationLine: TEST_START_LINE,
  };
}

// Returns the scanned findings' rule IDs in stable input order for exact fixture assertions. An empty list means no findings were supplied.
function ruleIds(findings: Finding[]): string[] {
  return findings.map((finding) => finding.ruleId);
}

// Regression (`test-quality.loop-in-test`, 18 of 18 on the reporting repository): a prettier-wrapped per-case message and a message built from a
//
// loop-derived local both identify the failing row.
// A looped assertion with no message, and one whose message names no loop binding, still fire: the rule's contract is an identifiable row.
test("loop-in-test reads wrapped and derived-local per-case messages", () => {
  const report = analyseFixture([
    "/** Overview: repro for loop-in-test line-wrapping blindness. */",
    "import assert from \"node:assert/strict\";",
    "import { describe, it } from \"node:test\";",
    "const ITEMS = [\"alpha\", \"beta\", \"gamma\"];",
    "describe(\"s\", () => {",
    "  it(\"single-line message is seen\", () => {",
    "    for (const item of ITEMS) {",
    "      assert.ok(item.length > 0, `${item}: empty`);",
    "    }",
    "  });",
    "  it(\"identical message, prettier-wrapped, is seen\", () => {",
    "    for (const item of ITEMS) {",
    "      assert.ok(",
    "        item.length > 0,",
    "        `${item}: empty`,",
    "      );",
    "    }",
    "  });",
    "  it(\"derived local message is seen\", () => {",
    "    for (const item of ITEMS) {",
    "      const label = `prefix/${item}`;",
    "      assert.ok(item.length > 0, `${label}: empty`);",
    "    }",
    "  });",
    "  it(\"no message still fires\", () => {",
    "    for (const item of ITEMS) {",
    "      assert.ok(item.length > 0);",
    "    }",
    "  });",
    "  it(\"message naming no binding still fires\", () => {",
    "    for (const item of ITEMS) {",
    "      const size = ITEMS.length;",
    "      assert.ok(item.length > 0, `${size}: empty`);",
    "    }",
    "  });",
    "});",
    "",
  ].join("\n"), { fileName: "loops.test.ts" });
  const loopTests = report.findings.filter((entry) => entry.ruleId === "test-quality.loop-in-test").map((entry) => entry.symbol).sort();

  assert.deepEqual(loopTests, ["message naming no binding still fires", "no message still fires"]);
});

// Each case distinguishes a supported label or guard from the nearest unsafe mutation.
const TEST_BLOCK_STRUCTURE_CASES: ReadonlyArray<{ name: string; body: string; rule: string; reports: boolean }> = [
  { name: "bare case message", body: "for (const item of items) { assert.ok(valid(item), item); }", rule: "loop-in-test", reports: false },
  { name: "concatenated case message", body: "for (const item of items) { assert.ok(valid(item), 'case: ' + item); }", rule: "loop-in-test", reports: false },
  { name: "call-built case message", body: "for (const item of items) { assert.ok(valid(item), describeCase(item)); }", rule: "loop-in-test", reports: false },
  { name: "case expected operand", body: "for (const item of items) { assert.equal(actual(), item); }", rule: "loop-in-test", reports: false },
  { name: "expect case expected operand", body: "for (const item of items) { expect(actual()).toBe(item); }", rule: "loop-in-test", reports: false },
  { name: "C-style case message", body: "for (let index = 0; index < items.length; index++) { assert.ok(valid(items[index]), `case ${index}`); }", rule: "loop-in-test", reports: false },
  { name: "for-in case message", body: "for (const key in items) { assert.ok(valid(items[key]), key); }", rule: "loop-in-test", reports: false },
  { name: "actual alone lacks case context", body: "for (const item of items) { assert.ok(valid(item)); }", rule: "loop-in-test", reports: true },
  { name: "constant message lacks case context", body: "for (const item of items) { assert.ok(valid(item), 'item'); }", rule: "loop-in-test", reports: true },
  { name: "label cannot hide branch policy", body: "for (const item of items) { if (item.ok) { assert.ok(valid(item), item); } }", rule: "loop-in-test", reports: true },
  { name: "nested list taken from the case", body: "for (const row of rows) { for (const path of row.paths) { assert.ok(valid(path), path); } }", rule: "loop-in-test", reports: false },
  { name: "nested flag beside the case", body: "for (const row of rows) { for (const flag of [true, false]) { assert.ok(valid(row, flag), `${row} ${flag}`); } }", rule: "loop-in-test", reports: false },
  { name: "nested flag alone hides the case", body: "for (const row of rows) { for (const flag of [true, false]) assert.ok(valid(row, flag), String(flag)); }", rule: "loop-in-test", reports: true },
  { name: "nested position alone hides the case", body: "for (const row of rows) { for (const [index, path] of row.paths.entries()) { assert.ok(valid(path), `${index}`); } }", rule: "loop-in-test", reports: true },
  { name: "nested list without a message", body: "for (const row of rows) { for (const path of row.paths) { assert.ok(valid(path)); } }", rule: "loop-in-test", reports: true },
  { name: "array destructured from the case", body: "for (const row of rows) { const [, place = ''] = row.split('|'); assert.ok(valid(place), place); }", rule: "loop-in-test", reports: false },
  { name: "object destructured from the case", body: "for (const row of rows) { const { place: where } = row; assert.ok(valid(where), where); }", rule: "loop-in-test", reports: false },
  { name: "second local built from the first", body: "for (const row of rows) { const place = row.trim(); const label: string = place.toUpperCase(); assert.ok(valid(place), label); }", rule: "loop-in-test", reports: false },
  { name: "local whose value starts on the next line", body: "for (const row of rows) { const label =\n    row.place; assert.ok(valid(row), label); }", rule: "loop-in-test", reports: false },
  { name: "braceless case message", body: "for (const row of rows) assert.deepEqual(parse(row), { ok: true }, row);", rule: "loop-in-test", reports: false },
  { name: "braceless case message over several lines", body: "for (const row of rows) assert.ok(\n  valid(row),\n  row,\n);", rule: "loop-in-test", reports: false },
  { name: "braceless helper that may not print the case", body: "for (const row of rows) expectMatch(schema, row);", rule: "loop-in-test", reports: true },
  { name: "subtest title names the case", body: "for (const row of rows) { await t.test(`${row} case`, () => { assert.ok(valid(row)); }); }", rule: "loop-in-test", reports: false },
  { name: "subtest title is a local taken from the case", body: "for (const row of rows) { const label = `row ${row}`; await t.test(label, () => { assert.ok(valid(row)); }); }", rule: "loop-in-test", reports: false },
  { name: "subtest options before the callback", body: "for (const row of rows) { await t.test(`${row} case`, { timeout: 1000 }, () => { assert.ok(valid(row)); }); }", rule: "loop-in-test", reports: false },
  { name: "subtest title names both nested cases", body: "for (const row of rows) { for (const flag of flags) { await t.test(`${row} ${flag}`, () => { assert.ok(valid(row, flag)); }); } }", rule: "loop-in-test", reports: false },
  { name: "branch inside a named subtest", body: "for (const row of rows) { await t.test(`${row} case`, () => { if (row.ok) { assert.ok(valid(row)); } }); }", rule: "loop-in-test", reports: false },
  { name: "braceless loop over a named subtest", body: "for (const row of rows) await t.test(`${row} case`, () => { assert.ok(valid(row)); });", rule: "loop-in-test", reports: false },
  { name: "subtest title is constant", body: "for (const row of rows) { await t.test('one case', () => { assert.ok(valid(row)); }); }", rule: "loop-in-test", reports: true },
  { name: "subtest title reads a case property", body: "for (const row of rows) { await t.test(row.name, () => { assert.ok(valid(row)); }); }", rule: "loop-in-test", reports: false },
  { name: "subtest property only shares the case name", body: "for (const row of rows) { await t.test(fixed.row, () => { assert.ok(valid(row)); }); }", rule: "loop-in-test", reports: true },
  { name: "derived label uses an unrelated property", body: "for (const row of rows) { const label = fixed?.row; assert.ok(valid(row), label); }", rule: "loop-in-test", reports: true },
  { name: "message looks up the case by key", body: "for (const row of rows) { assert.ok(valid(row), labels[row]); }", rule: "loop-in-test", reports: false },
  { name: "message property only shares the case name", body: "for (const row of rows) { assert.ok(valid(row), fixed.row); }", rule: "loop-in-test", reports: true },
  { name: "subtest title names only the inner case", body: "for (const row of rows) { for (const flag of flags) { await t.test(`flag ${flag}`, () => { assert.ok(valid(row, flag)); }); } }", rule: "loop-in-test", reports: true },
  { name: "assertion beside a named subtest", body: "for (const row of rows) { assert.ok(row); await t.test(`${row} case`, () => { assert.ok(valid(row)); }); }", rule: "loop-in-test", reports: true },
  { name: "unlabelled loop inside a named subtest", body: "for (const row of rows) { await t.test(`${row} case`, () => { for (const flag of flags) { assert.ok(valid(row, flag)); } }); }", rule: "loop-in-test", reports: true },
  { name: "pattern check is not a subtest", body: "for (const row of rows) { assert.ok(pattern.test(row)); }", rule: "loop-in-test", reports: true },
  { name: "braceless loop without a message", body: "for (const row of rows) assert.ok(valid(row)); assert.ok(done, row);", rule: "loop-in-test", reports: true },
];

// Full analysis covers masking and shared-node ownership as well as each detector predicate.
for (const { name, body, rule, reports } of TEST_BLOCK_STRUCTURE_CASES) {
  test(`test block structure: ${name}`, () => {
    const report = analyseFixture(`import assert from "node:assert/strict";\nimport { it } from "node:test";\nit("${name}", async (t) => { ${body} });`, { fileName: "test-block-structure.test.ts" });
    const actual = report.findings.some((finding) => finding.ruleId === `test-quality.${rule}`);
    assert.equal(actual, reports, name);
  });
}

test("assertion detection rejects comparisons with expect and loop-in-test catches mixed should and nested assertions", () => {
  assert.equal(hasAssertion("if (expect < high && high > (low)) { prepare(); }"), false);
  assert.equal(hasAssertion("expect<Result>(actual).toEqual(expected);"), true);
  const testFile = [
    "// File overview: loop assertion fixture.",
    'test("mixed should assertion", () => {',
    "  const items = [1, 2];",
    "  for (const item of items) {",
    "    assert.ok(item > 0, String(item));",
    "    item.should.be.equal(item);",
    "  }",
    "});",
    'test("nested unlabeled assertion", () => {',
    "  const items = [1, 2];",
    "  for (const item of items) {",
    "    assert.ok((assert.ok(item > 0), true), String(item));",
    "  }",
    "});",
    "",
  ].join("\n");
  const report = analyseFixture(testFile, { fileName: "src/sample.test.ts" });
  const loopFindings = report.findings.filter((finding) => finding.ruleId === "test-quality.loop-in-test");
  assert.equal(loopFindings.length, 2);
});

// A dollar sign is not a word character, so a plain word boundary never matched before one and every such mock looked unused.
test("uses of a mock whose name starts with a dollar sign are counted", () => {
  const report = analyseFixture(`it("loads once", () => {
  const $fetch = vi.fn();
  const $spare = vi.fn();
  load($fetch);
  expect($fetch).toHaveBeenCalledTimes(1);
});
`, { fileName: "load.test.ts" });
  assert.deepEqual(report.findings.filter((finding) => finding.ruleId === "test-quality.unused-mock").map((finding) => /\$\w+/.exec(finding.message)?.[0]), ["$spare"]);
});
