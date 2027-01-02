// Security, sensitive-data, config-health, and test-quality expansion tests with safe fixture values.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { AnalysisReport } from "./cli.ts";
import { exitFor } from "./scoring.ts";
import { analyseFixture, analyseProject, REPO_ROOT, TS_IGNORE_DIRECTIVE, withDefaultOffRulesOn, writeFixtureFiles } from "./test-fixtures.ts";

// waste.swallowed-catch ships off by default; these tests switch it on so they still exercise its detector.
const SWALLOWED_CATCH_ON = { config: { rules: { "waste.swallowed-catch": { enabled: true } } } };

test("extended type-safety rubric finds explicit unsafety without false positives", () => {
  const unsafeReport = analyseFixture(`export function unsafeApi(input: ${"any"}): ${"any"} {
  // ${TS_IGNORE_DIRECTIVE}
  const user = input as ${"unknown"} as { profile?: { name: string } };
  return user${"!"}.profile${"!"}.name;
}
`);
  const unsafeRuleIds = new Set(unsafeReport.findings.map((finding) => finding.ruleId));
  ["modernisation.ts-comment-without-rationale", "modernisation.non-null-assertion", "modernisation.double-cast", "waste.exported-any"].forEach((ruleId) => {
    assert.equal(unsafeRuleIds.has(ruleId), true, `expected ${ruleId}`);
  });

  const cleanReport = analyseFixture(`function acceptsString(value: string): string {
  return value;
}

export function safeApi(input: unknown): string {
  // ${"@ts-expect-error"} -- third-party overload rejects this documented regression fixture
  acceptsString(123);
  const user = input as { profile?: { name?: string } };
  return user.profile?.name ?? "anonymous";
}
`);
  ["modernisation.ts-comment-without-rationale", "modernisation.non-null-assertion", "modernisation.double-cast", "waste.exported-any"].forEach((ruleId) => {
    assert.equal(cleanReport.findings.some((finding) => finding.ruleId === ruleId), false, `unexpected ${ruleId}`);
  });
});

test("extended reliability rubric finds unsafe async patterns without false positives", () => {
  // Fixture covers unsafe async patterns across callbacks, floating promises, catch, and thrown strings.
  const unsafeReport = analyseFixture(`async function unreliable(userIds: string[]): Promise<void> {
  userIds.forEach(${"async"} (userId) => {
    await sendEmailAsync(userId);
  });
  ${"sendEmailAsync"}(userIds[0]);
  try {
    await sendEmailAsync("primary");
  } catch (error) {
    // FIXME
  }
  throw ${JSON.stringify("failed")};
}
`, SWALLOWED_CATCH_ON);
  const unsafeRuleIds = new Set(unsafeReport.findings.map((finding) => finding.ruleId));
  ["security.async-foreach", "waste.swallowed-catch", "security.throw-non-error"].forEach((ruleId) => {
    assert.equal(unsafeRuleIds.has(ruleId), true, `expected ${ruleId}`);
  });

  // Fixture covers async safe cases that should avoid reliability findings.
  const cleanReport = analyseFixture(`async function reliable(userIds: string[]): Promise<void> {
  for (const userId of userIds) {
    await sendEmailAsync(userId);
  }
  void sendEmailAsync("queued");
  return fetch("https://example.test/health").then(() => undefined);
}

async function reportsFailure(): Promise<void> {
  try {
    await sendEmailAsync("primary");
  } catch (error) {
    throw error;
  }
  throw new Error("failed");
}
`, SWALLOWED_CATCH_ON);
  ["security.async-foreach", "waste.swallowed-catch", "security.throw-non-error"].forEach((ruleId) => {
    assert.equal(cleanReport.findings.some((finding) => finding.ruleId === ruleId), false, `unexpected ${ruleId}`);
  });
});

test("swallowed catch accepts explicit rationale comments", () => {
  // Fixture pairs a rationale-only catch with a placeholder-only catch so the rule keeps signal.
  const report = analyseFixture(`function optionalProbe(): void {
  try {
    probe();
  } catch {
    // optional detection only; absence is safe
  }
}

function cacheWrite(): void {
  try {
    writeCache();
  } catch {
    // Cache write failure is non-fatal.
  }
}

function closeSocket(): void {
  try {
    socket.close();
  } catch {
    /* already closed */
  }
}

function compose(): void {
  try {
    readDirectory();
  } catch {
    // Directory unreadable: composition continues with what we have.
  }
}

function bareSwallow(): void {
  try {
    probe();
  } catch {
    // FIXME
  }
}
`, SWALLOWED_CATCH_ON);
  const swallowed = report.findings.filter((finding) => finding.ruleId === "waste.swallowed-catch");
  assert.equal(swallowed.length, 1);
  assert.equal(swallowed[0]?.symbol, undefined);
});

test("extended type-safety config can disable new rules", () => {
  // Config contract: modernisation.non-null-assertion | no thresholds |
  // metadata expression | disabled fixture below.
  const source = `function readName(profile?: { name: string }): string {
  return profile${"!"}.name;
}
`;
  const defaultReport = analyseFixture(source);
  assert.equal(defaultReport.findings.some((finding) => finding.ruleId === "modernisation.non-null-assertion"), true);

  const disabledReport = analyseFixture(source, {
    config: { rules: { "modernisation.non-null-assertion": { enabled: false } } },
  });
  assert.equal(disabledReport.findings.some((finding) => finding.ruleId === "modernisation.non-null-assertion"), false);
});

test("security line-rule severity honours config overrides", () => {
  const source = `function loadHelper(transpiled: string): unknown {
  return new Function(transpiled)();
}
`;
  const defaultReport = analyseFixture(source);
  const defaultFinding = defaultReport.findings.find((finding) => finding.ruleId === "security.new-function");
  assert.equal(defaultFinding?.severity, "error");

  const tunedReport = analyseFixture(source, {
    config: { rules: { "security.new-function": { severity: "warning" } } },
  });
  const tunedFinding = tunedReport.findings.find((finding) => finding.ruleId === "security.new-function");
  assert.equal(tunedFinding?.severity, "warning");
});

/*
 * Regression fixture covers the config contract, temp-project filesystem writes, and a fixed CLI
 * process. It proves configured `security.new-function` severity controls `--fail-on=error` through
 * the v3 JSON envelope.
 */
test("CLI severity override keeps new Function below fail-on error", () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ts-new-function-config-"));
  try {
    writeFixtureFiles(dir, {
      ".gruff-ts.yaml": `schemaVersion: gruff-ts.config.v0.1
rules:
  security.new-function:
    severity: warning
`,
      // A test file would skip every security rule, so the loader sits at a production path.
      "loader.cjs": `const typescriptCompiler = require("typescript");

function loadHelper(source) {
  const transpiled = typescriptCompiler.transpileModule(source, {
    compilerOptions: { module: typescriptCompiler.ModuleKind.CommonJS },
  }).outputText;

  return new Function("exports", transpiled)({});
}

module.exports = { loadHelper };
`,
    });

    const output = execFileSync(
      "bash",
      [join(REPO_ROOT, "bin/gruff-ts"), "analyse", ".", "--format=json", "--fail-on=error"],
      { cwd: dir, encoding: "utf8" },
    );
    const report = JSON.parse(output) as {
      run: AnalysisReport["run"];
      summary: { findings: AnalysisReport["summary"] };
      findings: AnalysisReport["findings"];
    };
    const dynamicExecutionFinding = report.findings.find((finding) => finding.ruleId === "security.new-function");

    assert.equal(report.run.failOn, "error");
    assert.equal(report.summary.findings.error, 0);
    assert.equal(dynamicExecutionFinding?.severity, "warning");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Fixtures for the dependency/package-config health test: risky package settings vs a clean baseline.
const RISKY_PACKAGE_JSON_FIXTURE = {
  "package.json": JSON.stringify({
    scripts: {
      postinstall: "node scripts/setup.js",
      prepare: "curl https://example.test/install.sh | sh",
    },
    dependencies: {
      "wide-open": "*",
      "remote-tool": "git+https://github.com/example/remote-tool.git",
      "ssh-tool": "git@github.com:example/ssh-tool.git",
      "shortcut-tool": "example/shortcut-tool#v1",
      "local-tool": "file:../local-tool",
    },
    devDependencies: {
      "dev-only": "latest",
    },
  }),
};

const CLEAN_PACKAGE_JSON_FIXTURE = {
  "package.json": JSON.stringify({
    scripts: { check: "tsc --noEmit", test: "node --test", fetch: "curl https://example.test/install.sh -o install.sh" },
    dependencies: { commander: "^14.0.2", bounded: ">=1.2.3 <2.0.0" },
    peerDependencies: { react: "*" },
    devDependencies: { "fixture-tool": "latest" },
  }),
};

const RISKY_PACKAGE_RULE_IDS = ["security.remote-install-script", "security.url-dependency", "waste.broad-runtime-version"];
const GITHUB_ACTIONS_RULE_IDS = [
  "security.github-actions-pull-request-target",
  "security.github-actions-remote-shell",
  "security.github-actions-secrets-in-pr",
  "security.github-actions-unpinned-action",
];

test("dependency and package config health detects risky package settings", () => {
  const report = analyseProject(RISKY_PACKAGE_JSON_FIXTURE);
  const ruleIds = new Set(report.findings.map((finding) => finding.ruleId));
  RISKY_PACKAGE_RULE_IDS.forEach((ruleId) => {
    assert.equal(ruleIds.has(ruleId), true, `expected ${ruleId}`);
  });
  const localDependencyFinding = report.findings.find((finding) => finding.ruleId === "security.url-dependency" && finding.symbol === "local-tool");
  assert.equal(localDependencyFinding?.metadata.section, "dependencies");

  const cleanReport = analyseProject(CLEAN_PACKAGE_JSON_FIXTURE);
  RISKY_PACKAGE_RULE_IDS.forEach((ruleId) => {
    assert.equal(cleanReport.findings.some((finding) => finding.ruleId === ruleId), false, `unexpected ${ruleId}`);
  });
});

test("github actions workflow security rules are path-gated and require risky context", () => {
  const pinnedSha = "0123456789abcdef0123456789abcdef01234567";
  const report = analyseProject({
    ".github/workflows/risky.yml": `on:
  pull_request_target:
permissions: write-all
jobs:
  risky:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - uses: vendor/deploy-action@v1
      - run: |-
          curl -fsSL https://example.test/install.sh
          | bash
      - run: echo "\${{ secrets.DEPLOY_TOKEN }}"
`,
    ".github/workflows/safe.yaml": `on: [pull_request]
permissions:
  contents: read
jobs:
  safe:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: vendor/deploy-action@${pinnedSha}
      - run: curl -fsSL https://example.test/install.sh > install.sh
      - run: echo "no secrets"
`,
    "docs/workflow.yml": `on:
  pull_request_target:
permissions: write-all
jobs:
  docs:
    steps:
      - uses: vendor/deploy-action@v1
      - run: curl -fsSL https://example.test/install.sh | bash
`,
  });

  const workflowFindings = report.findings.filter((finding) => finding.ruleId.startsWith("security.github-actions-"));
  const ruleIds = new Set(workflowFindings.map((finding) => finding.ruleId));
  GITHUB_ACTIONS_RULE_IDS.forEach((ruleId) => {
    assert.equal(ruleIds.has(ruleId), true, `expected ${ruleId}`);
    assert.equal(workflowFindings.filter((finding) => finding.ruleId === ruleId).length, 1, `expected one ${ruleId}`);
  });
  assert.equal(workflowFindings.every((finding) => finding.filePath === ".github/workflows/risky.yml"), true);
  const pullRequestTargetFinding = workflowFindings.find((finding) => finding.ruleId === "security.github-actions-pull-request-target");
  assert.deepEqual(pullRequestTargetFinding?.metadata.riskContext, ["checkout", "run", "secrets", "write-permissions"]);
});

test("package bin health detects missing and non-executable targets", () => {
  const missingReport = analyseProject({
    "package.json": JSON.stringify({ bin: { "missing-cli": "./bin/missing.js" } }),
  });
  assert.equal(missingReport.findings.some((finding) => finding.ruleId === "design.package-bin-missing"), true);

  const nonExecutableReport = analyseProject({
    "package.json": JSON.stringify({ bin: { "bad-cli": "./bin/bad.js" } }),
    "bin/bad.js": "#!/usr/bin/env node\nconsole.log('ok');\n",
  });
  assert.equal(nonExecutableReport.findings.some((finding) => finding.ruleId === "design.package-bin-not-executable"), true);

  const noBinReport = analyseProject({
    "package.json": JSON.stringify({ scripts: { test: "node --test" } }),
  });
  assert.equal(noBinReport.findings.some((finding) => finding.ruleId.startsWith("design.package-bin-")), false);

  const executableReport = analyseProject(
    {
      "package.json": JSON.stringify({ bin: { "good-cli": "./bin/good.js" } }),
      "bin/good.js": "#!/usr/bin/env node\nconsole.log('ok');\n",
    },
    { executableFiles: ["bin/good.js"] },
  );
  assert.equal(executableReport.findings.some((finding) => finding.ruleId.startsWith("design.package-bin-")), false);
});

// Fixture covers executable security sinks while keeping noisy safe references nearby.
const SECURITY_RISKY_FIXTURE = `import { createHash } from "node:crypto";
import { spawn } from "node:child_process";

function unsafe(userInput: string, userId: string): void {
  new Function(userInput)();
  setTimeout("alert(1)", 10);
  window.setInterval("alert(1)", 10);
  execScript("alert(1)");
  spawn(userInput, []);
  Math.random();
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  const insecureAgent = { rejectUnauthorized: false, minVersion: "TLSv1" };
  location.href = "javascript:alert(1)";
  element.dangerouslySetInnerHTML = { __html: userInput };
  element.__proto__ = {};
  element["__proto__"] = {};
  db.query("SELECT * FROM users WHERE id = " + userId);
  createHash("sha1").update(userInput);
  void insecureAgent;
}

function safe(userId: string): void {
  const docs = "new Function(userInput)";
  const urlText = "xjavascript:alert(1)";
  const urlDocs = "javascript: URL literal can execute script.";
  const protoText = "__proto__";
  const secureAgent = { rejectUnauthorized: true, minVersion: "TLSv1.2" };
  timer.setTimeout("not global code", 10);
  setTimeout(() => alert("ok"), 10);
  crypto.getRandomValues(new Uint32Array(1));
  db.query("SELECT * FROM users WHERE id = ?", [userId]);
  createHash("sha256").update(userId);
  void urlText;
  void urlDocs;
  void protoText;
  void secureAgent;
}
`;

const SECURITY_RISKY_RULE_IDS = [
  "security.new-function",
  "security.string-timer",
  "security.disabled-tls-verification",
  "security.javascript-url",
  "security.inner-html",
  "security.sql-concatenation",
  "security.weak-crypto",
];

test("risk expansion finds security rules with safe non-candidates", () => {
  const report = analyseFixture(SECURITY_RISKY_FIXTURE, withDefaultOffRulesOn());
  const ruleIds = new Set(report.findings.map((finding) => finding.ruleId));
  SECURITY_RISKY_RULE_IDS.forEach((ruleId) => {
    assert.equal(ruleIds.has(ruleId), true, `expected ${ruleId}`);
  });

  const newFunctionFindings = report.findings.filter((finding) => finding.ruleId === "security.new-function");
  const expectedStringTimerFindings = 3;
  assert.equal(newFunctionFindings.length, 1);
  assert.equal(report.findings.filter((finding) => finding.ruleId === "security.string-timer").length, expectedStringTimerFindings);
  assert.equal(report.findings.filter((finding) => finding.ruleId === "security.javascript-url").length, 1);
});

test("weak-crypto preserves weak-hash findings and excludes HMAC-SHA1", () => {
  const report = analyseFixture(`import * as crypto from "node:crypto";
function cryptoChecks(data: string, key: string): void {
  crypto.createHash("md5").update(data);
  crypto.createHash("sha1").update(data);
  crypto.createHmac("sha1", key).update(data);
}
`);
  assert.deepEqual(
    report.findings.filter((finding) => finding.ruleId === "security.weak-crypto").map((finding) => finding.line),
    [3, 4],
  );
});

test("weak-crypto stays quiet only on hashes named as checksums or content identifiers", () => {
  const report = analyseFixture(`import * as crypto from "node:crypto";
export function fileChecksum(contents: Buffer): string { return crypto.createHash("md5").update(contents).digest("hex"); }
export function cacheKeyFor(url: string): string { const cacheKey = crypto.createHash("sha1").update(url).digest("hex"); return cacheKey; }
export function etagOf(body: string): string { const digest = crypto.createHash("md5"); digest.update(body); return digest.digest("hex"); }
export function hashPassword(password: string): string { return crypto.createHash("md5").update(password).digest("hex"); }
export function signRequest(payload: string): string { const signature = crypto.createHash("sha1").update(payload).digest("hex"); return signature; }
export function issue(userId: string): string { const hasher = crypto.createHash("md5"); hasher.update(userId); const sessionToken = hasher.digest("hex"); return sessionToken; }
export function legacy(key: string, data: string): unknown { return [crypto.createHmac("md5", key).update(data), crypto.createCipher("aes192", data)]; }
export const hash = (data: string): string => crypto.createHash("md5").update(data).digest("hex");
`);
  assert.deepEqual(
    report.findings.filter((finding) => finding.ruleId === "security.weak-crypto").map((finding) => finding.line),
    [5, 6, 7, 8, 9],
  );
});

test("document.write and string timers report only the browser globals", () => {
  // One file uses browser globals and same-named local parameters so the rule must distinguish their scopes.
  const report = analyseFixture(`declare const userHtml: string;
declare const popup: Window;
export function sinks(clock: { setTimeout(code: string, ms: number): void }): void {
  document.write(userHtml);
  popup.document.write(userHtml);
  document.write("<p>Loading</p>" + "<br>");
  setTimeout("tick()", 10);
  window.setInterval("refresh(" + userHtml + ")", 50);
  clock.setTimeout("not the global timer", 10);
  setTimeout(() => undefined, 10);
}
export function localSinks(document: Document, setTimeout: (code: string) => void): void {
  document.write(userHtml);
  setTimeout("local");
}
`);
  const shadowed = analyseFixture(`declare const userHtml: string;
const document = { write(text: string): string { return text; } };
function execScript(scriptText: string): void { void scriptText; }
export function local(): void {
  document.write(userHtml);
  execScript("window.date = new Date()");
}
`);
  /**
   * Lists the lines one rule reports in a fixture report.
   *
   * @param ruleId - Rule whose findings are read.
   * @param fixture - Report to read.
   * @returns The 1-based finding lines in the report's deterministic order; a finding without a line counts as line 0.
   */
  const lines = (ruleId: string, fixture: typeof report): number[] => fixture.findings.filter((finding) => finding.ruleId === ruleId).map((finding) => finding.line ?? 0);
  assert.deepEqual(lines("security.document-write", report), [4, 5]);
  assert.deepEqual(lines("security.string-timer", report), [7, 8]);
  assert.deepEqual(lines("security.document-write", shadowed), []);
  assert.deepEqual(lines("security.string-timer", shadowed), []);
});

test("sql-concatenation flags query execute and raw attack shapes", () => {
  // This fixture covers SQL sink variants, unknown runtime prefix interpolation, SQL that quotes the joined value, and safe counterparts.
  // The plus sign in the last query belongs to the SQL.
  const report = analyseFixture(`function unsafe(db: any, client: any, knex: any, name: string, prefix: string, userPrefix: string, id: string): void {
  db.query(\`SELECT * FROM users WHERE name = \${name}\`);
  db.query(\`SELECT * FROM \${prefix}users WHERE name = \${name}\`);
  db.query(\`SELECT * FROM \${userPrefix}users WHERE id = ?\`, [id]);
  db.query("SELECT * FROM t WHERE id = " + id);
  client.execute("DELETE FROM t WHERE id = " + id);
  knex.raw("UPDATE t SET name = " + name);
  db.query("SELECT * FROM users WHERE id = '" + id + "'");
  db.query('SELECT * FROM users WHERE id = "' + id + '"');
}

function safe(db: any, xpath: any, id: string): void {
  db.query("SELECT * FROM users WHERE id = ?", [id]);
  xpath.query("//item[@id='" + id + "']");
  db.query("SELECT 'a' + 'b'");
}
`);

  const expectedSqlFindingLines = [2, 3, 4, 5, 6, 7, 8, 9];
  const sqlFindings = report.findings.filter((finding) => finding.ruleId === "security.sql-concatenation");

  assert.deepEqual(
    sqlFindings.map((finding) => finding.line),
    expectedSqlFindingLines,
  );
});

test("sql-concatenation treats prepare as a sink only for composed SQL", () => {
  const report = analyseFixture(`function unsafe(db: any, id: string): void {
  db.prepare("SELECT * FROM users WHERE id = " + id);
}

function safe(db: any, id: string): void {
  db.prepare("SELECT * FROM users WHERE id = ?", [id]);
}
`);

  const sqlFindings = report.findings.filter((finding) => finding.ruleId === "security.sql-concatenation");

  assert.deepEqual(
    sqlFindings.map((finding) => finding.line),
    [2],
  );
});

const SOURCE_TO_SINK_RULE_IDS = [
  "security.path-traversal-candidate",
  "security.ssrf-candidate",
  "security.open-redirect-candidate",
  "security.dynamic-regexp",
];

test("source-to-sink security rubrics require visible external input in risky sinks", () => {
  // Fixture covers every same-line source-to-sink rule plus safe literal non-candidates.
  const source = `import { readFileSync } from "node:fs";

function unsafe(req: any, res: any): void {
  readFileSync(req.query.file, "utf8");
  fetch(req.body.url);
  res.redirect(req.query.next);
  new RegExp(process.argv[2]);
}

function safe(req: any, res: any): void {
  const localPath = "config.json";
  readFileSync(localPath, "utf8");
  fetch("https://example.test/health");
  res.redirect("/dashboard");
  new RegExp("^[a-z]+$");
  const docs = "fetch(req.query.url); res.redirect(req.query.next);";
  void docs;
}
`;
  const report = analyseFixture(source);
  const ruleIds = new Set(report.findings.map((finding) => finding.ruleId));
  SOURCE_TO_SINK_RULE_IDS.forEach((ruleId) => {
    assert.equal(ruleIds.has(ruleId), true, `expected ${ruleId}`);
  });
  SOURCE_TO_SINK_RULE_IDS.forEach((ruleId) => {
    assert.equal(report.findings.filter((finding) => finding.ruleId === ruleId).length, 1, `expected one ${ruleId}`);
  });
  const pathFinding = report.findings.find((finding) => finding.ruleId === "security.path-traversal-candidate");
  assert.equal(pathFinding?.confidence, "medium");
  assert.equal(pathFinding?.metadata.sourceKind, "request");
  assert.equal(pathFinding?.metadata.sinkKind, "filesystem-path");
});

test("risk expansion finds direct modernisation and waste rules with safe non-candidates", () => {
  // Fixture covers modernization and waste detections with adjacent safe alternatives.
  const report = analyseFixture(`function risky(value: unknown, source: Record<string, string>): number {
  if (!!source.ready) {
    observe(source);
  }
  if (Boolean(source.ready)) {
    observe(source);
  }
  if (value == "1") {
    observe(source);
  }
  const timestamp = new Date().getTime();
  const copy = Object.assign({}, source);
  try {
    return timestamp + Object.keys(copy).length;
  } catch (error) {
    throw error;
  }
}

function safe(value: unknown, source: Record<string, string>): void {
  if (source.ready) {
    observe(source);
  }
  if (value == null) {
    observe(source);
  }
  const timestamp = Date.now();
  const copy = { ...source };
  void timestamp;
  void copy;
}

function finish(): void {
  doWork();
  return;
}
`, withDefaultOffRulesOn());
  const ruleIds = new Set(report.findings.map((finding) => finding.ruleId));
  ["modernisation.date-now-candidate", "waste.useless-catch", "waste.useless-return"].forEach((ruleId) => {
    assert.equal(ruleIds.has(ruleId), true, `expected ${ruleId}`);
  });
});

test("risk expansion finds scoped test-quality rules", () => {
  // Fixture covers test-quality detections across assertions, mocks, global mutation, and setup bloat.
  const report = analyseFixture(`import assert from "node:assert/strict";
import test from "node:test";

test("magic assertion", () => {
  const total = calculateTotal();
  expect(total).toBe(42);
});

test("mock only", () => {
  const serviceMock = vi.fn();
  serviceMock();
  expect(serviceMock).toHaveBeenCalled();
});

test("unused mock", () => {
  const unusedMock = jest.fn();
  assert.ok(true);
});

test("exception type only", () => {
  expect(() => fail()).toThrow(Error);
});

test("global mutation", () => {
  process.env.NODE_ENV = "test";
  assert.equal(process.env.NODE_ENV, "test");
});

test("snapshot only", () => {
  expect(routeOrder("new", false)).toMatchSnapshot();
});

test("no throw only", () => {
  assert.doesNotThrow(() => routeOrder("new", false));
});

test("setup bloat", () => {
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
  expect(one).toBeDefined();
});

test("playwright expectation", async () => {
  await expect(page.locator("h1")).toHaveText("Home");
});

test("rejects expectation", async () => {
  await assert.rejects(() => fail(), Error);
});

function testBuildsLibraryValue(): void {
  expect(1).toBe(1);
}
`);
  const ruleIds = new Set(report.findings.map((finding) => finding.ruleId));
  ["test-quality.unused-mock", "test-quality.global-state-mutation"].forEach((ruleId) => {
    assert.equal(ruleIds.has(ruleId), true, `expected ${ruleId}`);
  });
  assert.deepEqual(report.findings.filter((finding) => finding.pillar === "test-quality" && finding.symbol === "testBuildsLibraryValue"), []);
});

// A digest fixes a container image the way a commit SHA fixes an action, so only the tagged action below is unpinned.
test("a container image pinned by digest counts as pinned", () => {
  const report = analyseProject({ ".github/workflows/lint.yml": `on: push
jobs:
  lint:
    steps:
      - uses: docker://ghcr.io/danger/danger-js@sha256:${"ab".repeat(32)}
      - uses: danger/danger-js@v12
` });
  assert.deepEqual(report.findings.filter((finding) => finding.ruleId === "security.github-actions-unpinned-action").map((finding) => finding.line), [6]);
});

test("configured severity overrides reach scanner families that hardcode literals", () => {
  // Three families that never consulted ruleSeverity before the central pass: comment, safety, class rules.
  const report = analyseFixture(`// File overview: severity override fixture.
// TODO tighten this later
export class PaymentController {
  ship(value?: string): string {
    return value!.trim();
  }
}
`, {
    fileName: "helpers.ts",
    config: { rules: { "docs.todo-without-tracking": { severity: "error" }, "modernisation.non-null-assertion": { severity: "error" }, "naming.class-file-mismatch": { severity: "error" } } },
  });
  assert.equal(report.findings.find((finding) => finding.ruleId === "docs.todo-without-tracking")?.severity, "error");
  assert.equal(report.findings.find((finding) => finding.ruleId === "modernisation.non-null-assertion")?.severity, "error");
  assert.equal(report.findings.find((finding) => finding.ruleId === "naming.class-file-mismatch")?.severity, "error");
  // `--fail-on=error` must honor the configured severity, not the descriptor default.
  assert.equal(exitFor(report, "error"), 1);
});

// Axios regression (`http2.smoke.test.cjs`): `rejectUnauthorized: false` as the expected value of a deep-equality
// assertion configures nothing. The same test file's real `http2Options` setting, a real agent, and the environment
// switch all still report at error.
test("disabled-tls-verification skips expected values in deep-equality assertions only", () => {
  // A test file would skip every security rule, so the smoke source sits at a production path (http2-smoke.cjs).
  const report = analyseFixture([
    "const { expect } = require(\"chai\");",
    "",
    "it(\"keeps instance-level http2Options in request config\", async () => {",
    "  const client = axios.create({",
    "    http2Options: {",
    "      rejectUnauthorized: false,",
    "    },",
    "  });",
    "  const response = await client.get(\"/\");",
    "  expect(response.data.http2Options).to.deep.equal({",
    "    rejectUnauthorized: false,",
    "  });",
    "  expect(response.data).toEqual({ rejectUnauthorized: false, sessionTimeout: 5000 });",
    "  assert.deepStrictEqual(client.defaults.http2Options, { rejectUnauthorized: false });",
    "  expect(new https.Agent({ rejectUnauthorized: false })).to.be.ok;",
    "  process.env.NODE_TLS_REJECT_UNAUTHORIZED = \"0\";",
    "});",
    "",
  ].join("\n"), { fileName: "http2-smoke.cjs" });
  const tlsFindings = report.findings.filter((entry) => entry.ruleId === "security.disabled-tls-verification");

  assert.deepEqual(tlsFindings.map((entry) => entry.line), [6, 15, 16]);
  assert.equal(tlsFindings.every((entry) => entry.severity === "error"), true);
});

// FAMILY-CONTRACT section 15: a rationale written in the `//` lines above a directive explains it as well as one after it.
test("a rationale in the comment lines above a @ts- directive counts", () => {
  const explained = analyseFixture(`// The upstream typings lag the runtime by one release,
// so this call is checked at runtime instead.
// @ts-expect-error
export const loaded: number = loadValue();
`);
  assert.deepEqual(explained.findings.filter((finding) => finding.ruleId === "modernisation.ts-comment-without-rationale"), []);
  // The interpolation splits the directive so the scan of this test file does not read the fixture as one.
  const bare = analyseFixture(`// ${"@"}ts-expect-error
export const loaded: number = loadValue();
`);
  assert.equal(bare.findings.filter((finding) => finding.ruleId === "modernisation.ts-comment-without-rationale").length, 1);
});

// Contract: any reason counts on the directive's own line, as in typescript-eslint's ban-ts-comment. A compiler error code alone does not.
test("a @ts- directive accepts a short reason and stays unread inside a string", () => {
  const directive = `${"@"}ts-expect-error`;
  const report = analyseFixture([
    `// ${directive} -- untyped`,
    "load();",
    `// ${directive} TS6133`,
    "load();",
    `// ${directive} TODO: explain`,
    "load();",
    `/* ${directive} */ load();`,
    "const generated = `",
    `  // ${directive}`,
    "`;",
  ].join("\n"));
  assert.deepEqual(report.findings.filter((finding) => finding.ruleId === "modernisation.ts-comment-without-rationale").map((finding) => finding.line), [3, 5, 7]);
});

// TypeScript reads a directive on a comment's last line only, and one that switches off a whole file needs a reason as well.
test("a @ts- directive counts only where TypeScript reads it", () => {
  const report = analyseFixture([
    `// ${"@"}ts-nocheck`,
    "/*",
    ` * ${"@"}ts-ignore`,
    " */",
    "load();",
    "/* The loader has no types.",
    ` * ${"@"}ts-ignore */`,
    "load();",
  ].join("\n"));
  assert.deepEqual(report.findings.filter((finding) => finding.ruleId === "modernisation.ts-comment-without-rationale").map((finding) => finding.line), [1, 7]);
});

// Someone who repairs one rule scans with that rule alone, so it must not depend on data that only other rules ask for.
test("ts-comment-without-rationale reports when it is the only rule that runs", () => {
  const execution = { includeRules: ["modernisation.ts-comment-without-rationale"], excludeRules: [], includePillars: [], excludePillars: [] };
  const report = analyseProject({ "load.ts": `// ${TS_IGNORE_DIRECTIVE}\nload();\n// ${TS_IGNORE_DIRECTIVE} -- untyped\nload();\n` }, { execution });
  assert.deepEqual(report.findings.map((finding) => finding.line), [1]);
});

// Each quiet line only reads, checks or cleans what the rule looks for; each reported line is the closest risky form.
test("security line rules stay quiet on reads, checks and sanitized markup", () => {
  // Pairs of lines: a harmless use first, then the form of it that still has to report.
  const report = analyseFixture(`import DOMPurify from "dompurify"; import type { Redis } from "ioredis";
export const isSafe = (url: string) => !url.startsWith("javascript:");
export const link = (input: string) => "javascript:" + input;
export const run = (redis: Redis, script: string) => redis.eval(script);
export const runHere = (script: string) => globalThis.eval(script);
export const hasMarkup = (props: { dangerouslySetInnerHTML?: unknown }) => Boolean(props.dangerouslySetInnerHTML);
export const Clean = ({ html }: { html: string }) => <p dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
export const Fixed = () => <p dangerouslySetInnerHTML={{ __html: "<b>Hi</b>" }} />;
export const Raw = ({ html }: { html: string }) => <p dangerouslySetInnerHTML={{ __html: html }} />;
export function show(target: HTMLElement, html: string, cleaner: { sanitize(html: string): string }): void {
  target.innerHTML = DOMPurify.sanitize(html);
  target.innerHTML = cleaner.sanitize(html);
}
`, { fileName: "markup.tsx" });
  const reported = report.findings.filter((finding) => /^security\.(?:javascript-url|eval-call|inner-html)$/.test(finding.ruleId)).map((finding) => `${finding.ruleId}:${finding.line}`);
  assert.deepEqual(reported.sort(), ["security.eval-call:5", "security.inner-html:12", "security.inner-html:9", "security.javascript-url:3"]);
});

// The `return;` that is a catch block's only statement is that catch's handling, so it must not report as a useless return.
test("a bare return that is a catch block's only statement is not a useless return", () => {
  const inCatch = analyseFixture(`export function parseQuietly(text: string): void {
  try {
    JSON.parse(text);
  } catch {
    // Malformed input is reported by the caller.
    return;
  }
}
`, withDefaultOffRulesOn());
  assert.deepEqual(inCatch.findings.filter((finding) => finding.ruleId === "waste.useless-return"), []);
  const trailing = analyseFixture(`export function finish(work: () => void): void {
  work();
  return;
}
`, withDefaultOffRulesOn());
  assert.equal(trailing.findings.filter((finding) => finding.ruleId === "waste.useless-return").length, 1);
});

// Deleting an early exit changes what runs next, and `noImplicitReturns` rejects a value-returning function that loses its last return.
// Only the last statement of a function that returns nothing must report.
test("a bare return that the function still needs is not a useless return", () => {
  // Fixture covers each place an early exit can sit, beside one return that really is redundant.
  const report = analyseFixture(`function stopsAtFirstEmpty(rows: string[]): void {
  for (const row of rows) {
    if (row === "")
      return;
  }
}
function skipsWhenDone(isDone: boolean): void {
  if (isDone) {
    return;
  }
}
function triesOnce(work: () => void): void {
  try {
    work();
    return;
  } finally {
    work();
  }
}
function findsFirst(rows: string[]): string | undefined {
  for (const row of rows) {
    if (row !== "") return row;
  }
  return;
}
function returnsFromTheEnd(rows: string[]): void {
  const lengths = rows.map((row) => { return row.length; });
  for (const length of lengths) {
    if (length === 0) return;
  }
  return;
}
`, withDefaultOffRulesOn());
  const useless = report.findings.filter((finding) => finding.ruleId === "waste.useless-return");
  assert.deepEqual(useless.map((finding) => [finding.symbol, finding.line]), [["returnsFromTheEnd", 31]]);
});

// A catch comment explains by shape; a lone label that names no intent must still report.
test("swallowed catch reads a two-word reason by shape and still reports a lone label", () => {
  // This fixture covers both shapes: a two-word reason that passes and a lone label that reports.
  const report = analyseFixture(`export function readTwoWordReason(): void {
  try {
    refresh();
  } catch {
    // Snapshot expired.
  }
}

export function readLabelled(): void {
  try {
    refresh();
  } catch {
    /* silent */
  }
}
`, SWALLOWED_CATCH_ON);
  assert.deepEqual(report.findings.filter((finding) => finding.ruleId === "waste.swallowed-catch").map((finding) => finding.line), [12]);
});

test("security.inner-html skips fixed literals and security.javascript-url skips comparison operands", () => {
  // Lines 2-6 assign fixed text, including a multi-line static template; line 9's `+=` adds markup;
  // line 12 only compares.
  const report = analyseFixture(`function render(target: HTMLElement, message: string, href: string): boolean {
  target.innerHTML = 'Loading, please wait';
  target.innerHTML = \`<p>Static</p>\`;
  target.innerHTML = \`
    <div class="panel">Ready</div>
  \`;
  target.innerHTML = \`<p>\${message}</p>\`;
  target.innerHTML = message;
  target.innerHTML = '<h2>Results</h2>'; target.innerHTML += message;
  const anchor = document.createElement("a");
  anchor.href = 'javascript:alert(document.cookie)';
  return href === 'javascript:void(0)' || 'javascript:void(0)' !== href;
}
`, withDefaultOffRulesOn());

  const innerHtmlLines = report.findings.filter((finding) => finding.ruleId === "security.inner-html").map((finding) => finding.line);
  const javascriptUrlLines = report.findings.filter((finding) => finding.ruleId === "security.javascript-url").map((finding) => finding.line);
  assert.deepEqual(innerHtmlLines, [7, 8, 9]);
  assert.deepEqual(javascriptUrlLines, [11]);
});

// Invariant: local evidence must account for the value. Reassignments, input and imported producers remain reportable.
test("markup exemptions use local evidence and retain unknown HTML producers", () => {
  const source = [
    'import { SecurityContext } from "@angular/core";',
    'import { DomSanitizer } from "@angular/platform-browser";',
    'import { importedMarkup } from "./markup";',
    'function clean(markup: string, sanitizer: DomSanitizer) {',
    '  const safeMarkup = sanitizer.sanitize(SecurityContext.HTML, markup) ?? "";',
    '  return safeMarkup;',
    '}',
    'function parse(markup: string) {',
    '  const template = document.createElement("template");',
    '  template.innerHTML = markup;',
    '  return template;',
    '}',
    'function render(target: HTMLElement, heading: HTMLHeadingElement, input: string, sanitizer: DomSanitizer) {',
    '  const fixedShell = "<span>Ready</span>";',
    '  target.innerHTML = fixedShell;',
    '  target.innerHTML = "+" + (input.length - 2);',
    '  target.innerHTML = heading.innerHTML;',
    '  target.innerHTML = clean(input, sanitizer);',
    '  const rendered = document.createElement("div");',
    '  rendered.textContent = input;',
    '  target.innerHTML = rendered.innerHTML;',
    '  target.innerHTML === input;',
    '  target.innerHTML = input; // reports',
    '  target.innerHTML = importedMarkup(false); // reports',
    '  let updated = "initial";',
    '  updated = input;',
    '  target.innerHTML = updated; // reports',
    '  let destructured = "initial";',
    '  [destructured] = [input];',
    '  target.innerHTML = destructured; // reports',
    '}',
  ].join("\n");
  const report = analyseFixture(source);
  const expected = source.split("\n").flatMap((line, index) => line.endsWith("// reports") ? [index + 1] : []);
  assert.deepEqual(report.findings.filter((finding) => finding.ruleId === "security.inner-html").map((finding) => finding.line), expected);
});

// Invariant: a local rewrite of the current script stays quiet. The popup still reports caller-supplied markup.
test("document.write skips a fixed local script rewrite and still reports popup markup", () => {
  const source = [
    'const scriptPattern = /src="([^"]+)"/;',
    'function cloneScript(markup: string) {',
    '  return (scriptPattern.test(markup) && markup.replace(scriptPattern, function (_match, pathname) {',
    '    return \'src="\' + pathname.replace("/old/", "/new/") + \'"\';',
    '  }));',
    '}',
    'const cloned = document.currentScript && cloneScript(document.currentScript.outerHTML);',
    'if (cloned) document.write(cloned);',
    'function renderExport(content: string) {',
    '  window.open("", "_blank")?.document.write(content); // reports',
    '}',
  ].join("\n");
  const report = analyseFixture(source);
  const expected = source.split("\n").flatMap((line, index) => line.endsWith("// reports") ? [index + 1] : []);
  assert.deepEqual(report.findings.filter((finding) => finding.ruleId === "security.document-write").map((finding) => finding.line), expected);
});

// Invariant: a fixed path keeps its destination, even when request text follows it. A second unsafe call still reports.
test("open redirects distinguish fixed paths and deployment routes from caller-selected destinations", () => {
  const source = [
    'function redirectToProduct(req, res) {',
    '  res.redirect("/products/" + req.params.id);',
    '  res.redirect("/login?return=" +',
    '    encodeURIComponent(req.query.next));',
    '  res.redirect(process.env.BASE_PATH + "/profile");',
    '  res.redirect(req.query.next); // reports',
    '  const destination = req.query.next ?? "/";',
    '  res.redirect(destination); // reports',
    '  res.redirect("/" + req.query.next); // reports',
    '  res.redirect("/products/" + req.params.id); res.redirect(req.query.next); // reports',
    '}',
    'function configuredByCaller(process, res) {',
    '  res.redirect(process.env.BASE_PATH + "/profile"); // reports',
    '}',
  ].join("\n");
  const report = analyseFixture(source);
  const expected = source.split("\n").flatMap((line, index) => line.endsWith("// reports") ? [index + 1] : []);
  assert.deepEqual(report.findings.filter((finding) => finding.ruleId === "security.open-redirect-candidate").map((finding) => finding.line), expected);
});

test("security.url-dependency reports the entry that declares the URL spec, not the first key sharing its name", () => {
  // `left-pad` is also an override key on line 3, above the dependency entry on line 6.
  const report = analyseProject({
    "package.json": `{
  "name": "fixture",
  "overrides": { "left-pad": "1.3.0" },
  "devDependencies": { "typescript": "5.6.3" },
  "dependencies": {
    "left-pad": "git+https://github.com/example/left-pad.git"
  }
}
`,
  });

  const lines = report.findings.filter((finding) => finding.ruleId === "security.url-dependency").map((finding) => finding.line);
  assert.deepEqual(lines, [6]);
});

// Contract: fixed V8 and browser stubs stay quiet; unknown input keeps the line reportable, including mixed calls.
test("eval-call keeps dynamic inputs and excludes fixed code strings", () => {
  const report = analyseFixture([
    "function evaluate(input: string): void {",
    "  eval(input);",
    "  eval(\"(o) => %HasFastProperties(o)\");",
    "  window.eval(input);",
    "  window.eval(\"Date.now = () => 0\");",
    "  eval(`1 + 1`);",
    "  eval(`print(${input})`);",
    "  eval(\"fixed\"); eval(input);",
    "  const text = \"fixed\";",
    "  eval(text);",
    "  page.$eval(\"h1\", (heading) => heading.textContent);",
    "}",
  ].join("\n"));
  assert.deepEqual(report.findings.filter((finding) => finding.ruleId === "security.eval-call").map((finding) => finding.line), [2, 4, 7, 8, 10]);
});

test("new-function excludes a constructor whose every argument is fixed text", () => {
  const report = analyseFixture([
    "new Function(\"modulePath\", `return import(modulePath);`)(modulePath);",
    "new Function(\"value\", body);",
    "new Function(`return ${input};`);",
    "new Function(\"return this\")(); new Function(input);",
  ].join("\n"));
  assert.deepEqual(report.findings.filter((finding) => finding.ruleId === "security.new-function").map((finding) => finding.line), [2, 3, 4]);
});

// A driver cannot bind a table name. The exemption must not hide text joined to the template, or a value on the same line or a later one.
test("sql-concatenation excludes statements that insert only quoted identifiers", () => {
  const report = analyseFixture([
    "db.query(`DELETE FROM ${this.escapePath(schema)}.${mysql.escapeId(table)}`);",
    "db.query(`SELECT * FROM ${mysql.escapeId(table)} WHERE id = ${id}`);",
    "db.query(`DELETE FROM ${this.escapePath(table)}",
    "  WHERE id = ${id}`);",
    "db.query(`SELECT * FROM users WHERE name = ${mysql.escape(name)}`);",
    "db.query(`SELECT * FROM ${table}`);",
    "db.query(`DELETE FROM ${this.escapePath(table)}` + where);",
    "db.query(\"SELECT * FROM \" + table + ` ORDER BY ${mysql.escapeId(column)}`);",
    "db.query(`DELETE FROM ${this.escapePath(table)} WHERE id = ?`, [id]);",
    "db.query(`SELECT * FROM users WHERE name = '${quoteIdentifier(name)}'`);",
    "db.query(`SELECT * FROM ${quoteIdentifier(table)} WHERE state = 'open' ORDER BY ${quoteIdentifier(column)}`);",
  ].join("\n"));
  assert.deepEqual(report.findings.filter((finding) => finding.ruleId === "security.sql-concatenation").map((finding) => finding.line), [2, 3, 5, 6, 7, 8, 10]);
});

test("eval-call retains text fallback when parsing fails", () => {
  const report = analyseFixture("function evaluate(): void {\n  eval(\"fixed\");\n");
  assert.deepEqual(report.findings.filter((finding) => finding.ruleId === "security.eval-call").map((finding) => finding.line), [2]);
});

// Contract: parser-only line boundaries must not let a fixed call hide unknown input on the reported line.
test("eval-call retains text fallback for non-LF line separators", () => {
  const lines = ["\r", "\u2028", "\u2029"].map((separator) => {
    const report = analyseFixture(`eval("fixed");${separator}eval(input);`);
    return report.findings.filter((finding) => finding.ruleId === "security.eval-call").map((finding) => finding.line);
  });
  assert.deepEqual(lines, [[1], [1], [1]]);
});

test("safety rules reject lowercase todo catch comments and adjacent lint-directive comments", () => {
  const source = [
    "// File overview: safety rules fixture.",
    "export function run(input: unknown): void {",
    "  try {",
    "    JSON.parse(String(input));",
    "  } catch {",
    "    // todo: handle malformed input later",
    "  }",
    "  // eslint-disable-next-line no-console",
    `  // ${"@ts-expect"}-error`,
    "  void (input as string).trim();",
    "}",
    "",
  ].join("\n");
  const report = analyseProject({ "src/safety.ts": source }, SWALLOWED_CATCH_ON);
  assert.equal(report.findings.some((finding) => finding.ruleId === "waste.swallowed-catch"), true);
  assert.equal(report.findings.some((finding) => finding.ruleId === "modernisation.ts-comment-without-rationale"), true);
});

test("line rules still flag NODE_TLS_REJECT_UNAUTHORIZED inside assertions and Allman catch returns stay quiet", () => {
  const source = [
    "// File overview: TLS and catch fixture.",
    "export function check(assert: { deepStrictEqual: (left: unknown, right: unknown) => void }, run: () => void): void {",
    '  assert.deepStrictEqual(process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0", "0");',
    "  try {",
    "    run();",
    "  } catch (error)",
    "  {",
    "    return;",
    "  }",
    "}",
    "",
  ].join("\n");
  const report = analyseProject({ "src/tls.ts": source }, { config: { rules: { "waste.useless-return": { enabled: true } } } });
  assert.equal(report.findings.some((finding) => finding.ruleId === "security.disabled-tls-verification"), true);
  assert.equal(report.findings.some((finding) => finding.ruleId === "waste.useless-return"), false);
});

test("waste.broad-runtime-version reports the runtime entry line when devDependencies lists the same package earlier", () => {
  const report = analyseProject({
    "package.json": `{
  "name": "fixture",
  "devDependencies": { "left-pad": "1.3.0" },
  "dependencies": {
    "left-pad": "*"
  }
}
`,
  });
  const lines = report.findings.filter((finding) => finding.ruleId === "waste.broad-runtime-version").map((finding) => finding.line);
  assert.deepEqual(lines, [5]);
});
