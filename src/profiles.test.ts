// Named-profile fixture matrix: built-in preset behaviour, extends-chain flattening, child-wins
// overrides, CLI-over-config precedence, and the load-time validation paths. The determinism and
// cycle-detection proof tests live in cli.test.ts alongside the other config-loading tests; everything
// else that exercises the profile resolver is here.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { cwd } from "node:process";
import test from "node:test";
import type { AnalysisReport } from "./cli.ts";
import { resolveProfile } from "./config.ts";
import { BUILT_IN_PROFILES, isKnownRuleId, profileSummaries } from "./profiles.ts";
import { ruleDescriptors } from "./rules.ts";
import { analyseProject, REPO_ROOT, writeFixtureFiles } from "./test-fixtures.ts";

// A small file carrying one naming smell, one security smell, and one maintainability smell, used to
// prove which pillars a profile enables.
const PROFILE_PILLAR_FIXTURE = { "bad.ts": `const xy = 1;\neval(input);\nconsole.log(xy);\n` };

// Configured rules take precedence over gruff.minimal, but the family security profile replaces their selection.
// Writes a temporary project, runs both CLI commands and removes the files afterwards.
test("family profiles preserve default selection and isolate the security grade", () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-profile-"));
  try {
    writeFileSync(join(root, "probe.ts"), "export function check(input: string): void { eval(input); }\n");
    writeFileSync(join(root, ".gruff-ts.yaml"), [
      "schemaVersion: gruff-ts.config.v0.1", "profile: gruff.minimal", "rules:",
      "  security.eval-call:", "    enabled: false", "  docs.missing-exported-function-doc:", "    enabled: true",
    ].join("\n"));
    const bin = join(REPO_ROOT, "bin/gruff-ts");
    const options = { cwd: root, encoding: "utf8" } as const;
    for (const command of ["analyse", "report"]) {
      const args = [command, "--format=json", "--fail-on=none", "probe.ts"];
      const normal = JSON.parse(execFileSync(bin, args, options));
      const configured = JSON.parse(execFileSync(bin, [...args, "--profile", "default"], options));
      assert.deepEqual(configured.findings, normal.findings);
      assert.deepEqual(configured.score, normal.score);
      assert.deepEqual(normal.findings.map((item: { ruleId: string }) => item.ruleId), ["docs.missing-exported-function-doc"]);
      const security = JSON.parse(execFileSync(bin, [...args, "--profile", "security"], options));
      assert.deepEqual(security.findings.map((item: { ruleId: string }) => item.ruleId), ["security.eval-call"]);
      assert.deepEqual(security.score.scoredPillars, ["security", "sensitive-data"]);
      assert.deepEqual(security.paths.extensions.ts.paths.scanned, ["probe.ts"]);
    }
    const rejected = spawnSync(bin, ["analyse", "--profile", "security", "--include-rule", "docs.missing-exported-function-doc"], options);
    assert.equal(rejected.status, 2);
    assert.match(rejected.stderr, /--include-rule/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("profile minimal enables only the security and sensitive-data pillars", () => {
  const report = analyseProject(PROFILE_PILLAR_FIXTURE, { profile: "gruff.minimal" });
  assert.equal(report.findings.some((finding) => finding.ruleId === "security.eval-call"), true, "security stays enabled under minimal");
  assert.equal(report.findings.some((finding) => finding.pillar === "naming"), false, "naming is disabled under minimal");
  assert.equal(report.findings.some((finding) => finding.pillar === "maintainability"), false, "maintainability is disabled under minimal");
  assert.ok(report.findings.every((finding) => finding.pillar === "security" || finding.pillar === "sensitive-data"), "minimal yields only security/sensitive-data findings");
});

test("profile recommended reproduces the zero-config rule mix", () => {
  // Returns one sorted rule ID per finding in the report, so the profile parity contract checks which rules fired and how often.
  const ruleMix = (report: AnalysisReport): string[] => report.findings.map((finding) => finding.ruleId).sort();
  const recommended = analyseProject(PROFILE_PILLAR_FIXTURE, { profile: "gruff.recommended" });
  const zeroConfig = analyseProject(PROFILE_PILLAR_FIXTURE, { shouldSkipConfig: true });
  assert.deepEqual(ruleMix(recommended), ruleMix(zeroConfig), "recommended must reproduce zero-config findings exactly");
});

test("profile child overrides a parent threshold", () => {
  // A tiny file recommended would never flag for length; an inline profile that extends recommended and
  // tightens size.file-length to a few lines must flag it, proving the child threshold applied.
  const tinyFile = { "long.ts": `${"const value = 1;\n".repeat(6)}export {};\n` };
  const tightenedConfig = { profile: { extends: "gruff.recommended", rules: { "size.file-length": { threshold: 3 } } } };
  assert.equal(analyseProject(tinyFile, { profile: "gruff.recommended" }).findings.some((finding) => finding.ruleId === "size.file-length"), false, "default threshold leaves the tiny file alone");
  assert.equal(analyseProject(tinyFile, { config: tightenedConfig }).findings.some((finding) => finding.ruleId === "size.file-length"), true, "tightened child threshold fires");
});

test("profile child disables a rule the parent enabled", () => {
  const evalFixture = { "bad.ts": `eval(input);\n` };
  const disablingConfig = { profile: { extends: "gruff.recommended", rules: { "security.eval-call": { enabled: false } } } };
  assert.equal(analyseProject(evalFixture, { profile: "gruff.recommended" }).findings.some((finding) => finding.ruleId === "security.eval-call"), true, "recommended flags eval");
  assert.equal(analyseProject(evalFixture, { config: disablingConfig }).findings.some((finding) => finding.ruleId === "security.eval-call"), false, "child disable suppresses eval");
});

test("profile extends chain depth 3 applies all overrides", () => {
  // Each level overrides a different rule; the flattened result must carry all three named thresholds.
  const level1FileLength = 3;
  const level2FunctionLength = 4;
  const level3Cyclomatic = 2;
  const dir = mkdtempSync(join(tmpdir(), "gruff-ts-profile-chain-"));
  try {
    writeFixtureFiles(dir, {
      "level1.yaml": `extends: ./level2.yaml\nrules:\n  size.file-length:\n    threshold: ${level1FileLength}\n`,
      "level2.yaml": `extends: ./level3.yaml\nrules:\n  size.function-length:\n    threshold: ${level2FunctionLength}\n`,
      "level3.yaml": `extends: gruff.recommended\nrules:\n  complexity.cyclomatic:\n    threshold: ${level3Cyclomatic}\n`,
    });
    const definition = resolveProfile("./level1.yaml", dir);
    assert.equal(definition.rules.get("size.file-length")?.threshold, level1FileLength, "level1 override survives");
    assert.equal(definition.rules.get("size.function-length")?.threshold, level2FunctionLength, "level2 override survives");
    assert.equal(definition.rules.get("complexity.cyclomatic")?.threshold, level3Cyclomatic, "level3 override survives");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("nested profile files resolve extends relative to the profile file", () => {
  const relativeProfileFileLength = 9;
  const relativeBaseFunctionLength = 7;
  const dir = mkdtempSync(join(tmpdir(), "gruff-ts-profile-relative-"));
  try {
    writeFixtureFiles(dir, {
      "profiles/team.yaml": `extends: ./base.yaml\nrules:\n  size.file-length:\n    threshold: ${relativeProfileFileLength}\n`,
      "profiles/base.yaml": `extends: gruff.recommended\nrules:\n  size.function-length:\n    threshold: ${relativeBaseFunctionLength}\n`,
    });
    writeFixtureFiles(dir, { "profiles/old.yaml": "rules:\n  waste.unused-parameter:\n    enabled: false\n" });
    assert.throws(() => resolveProfile("./profiles/old.yaml", dir),
      (error: unknown) => error instanceof Error && "suggestion" in error && String(error.suggestion).includes("old.yaml") && String(error.suggestion).includes("waste.unused-parameter"));
    const definition = resolveProfile("./profiles/team.yaml", dir);
    assert.equal(definition.rules.get("size.file-length")?.threshold, relativeProfileFileLength);
    assert.equal(definition.rules.get("size.function-length")?.threshold, relativeBaseFunctionLength);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("profile missing extends file errors clearly", () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ts-profile-missing-"));
  try {
    assert.throws(() => resolveProfile("./nonexistent.yaml", dir), /Profile extends file not found/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("profile with an unknown rule id errors clearly", () => {
  assert.throws(
    () => resolveProfile({ extends: "gruff.recommended", rules: { "made.up-rule": { enabled: false } } }, cwd()),
    /Unknown rule id in profile: "made\.up-rule"/,
  );
});

test("a retired profile rule points to config migration", () => {
  assert.throws(
    () => resolveProfile({ rules: { "waste.unused-parameter": { enabled: false } } }, cwd()),
    (error: unknown) => error instanceof Error && "suggestion" in error && String(error.suggestion).includes("migrate-config"),
  );
});

test("profile strict makes its tighter parameter-count threshold reachable", () => {
  // Six parameters sit under the recommended limit of 7 and over the strict limit of 4.
  const source = { "wide.ts": "export function wide(a: number, b: number, c: number, d: number, e: number, f: number): number {\n  return a + b + c + d + e + f;\n}\n" };

  assert.equal(analyseProject(source, { profile: "gruff.recommended" }).findings.some((finding) => finding.ruleId === "size.parameter-count"), false);
  assert.equal(analyseProject(source, { profile: "gruff.strict" }).findings.some((finding) => finding.ruleId === "size.parameter-count"), true);
});

test("CLI profile strict overrides a config profile minimal", () => {
  const namingFixture = { "bad.ts": `const xy = 1;\nconsole.log(xy);\n` };
  const minimalConfig = { profile: "gruff.minimal" };
  assert.equal(analyseProject(namingFixture, { config: minimalConfig }).findings.some((finding) => finding.pillar === "naming"), false, "config minimal disables naming");
  assert.equal(analyseProject(namingFixture, { config: minimalConfig, profile: "gruff.strict" }).findings.some((finding) => finding.ruleId === "naming.short-variable"), true, "CLI strict re-enables naming over config minimal");
});

// A rule the user names must run or the empty report would look like a passed check. The mixed list used to hide the one that was off.
test("a rule named on the command line runs where the project turned it off", () => {
  const files = { "long.ts": `const xy = 1;\n${"console.log(xy);\n".repeat(4)}` };
  const config = { profile: "gruff.minimal", rules: { "size.file-length": { enabled: false, threshold: 3 }, "naming.short-variable": { enabled: true } } };
  const execution = { includeRules: ["size.file-length", "naming.short-variable"], excludeRules: [], includePillars: [], excludePillars: [] };
  // Returns the sorted rule IDs reported when these selectors run against the project above.
  const reported = (selectors: typeof execution): string[] => analyseProject(files, { config, execution: selectors }).findings.map((finding) => finding.ruleId).sort();
  assert.deepEqual(reported(execution), ["naming.short-variable", "size.file-length"]);
  assert.deepEqual(reported({ ...execution, includeRules: ["size.file-length"] }), ["size.file-length"]);
  assert.deepEqual(reported({ ...execution, excludeRules: ["size.file-length"] as never[] }), ["naming.short-variable"]);
});

test("built-in profiles reference only catalogue rule ids", () => {
  const offenders = [...BUILT_IN_PROFILES.entries()].flatMap(([name, definition]) => [...definition.rules.keys()].filter((ruleId) => !isKnownRuleId(ruleId)).map((ruleId) => `${name}:${ruleId}`));
  assert.deepEqual(offenders, [], "built-in profiles reference unknown rule ids");
});

test("profile summaries report all three built-ins with monotonic enabled counts", () => {
  const summaries = profileSummaries();
  assert.deepEqual(summaries.map((summary) => summary.name), ["gruff.minimal", "gruff.recommended", "gruff.strict"]);
  const byName = new Map(summaries.map((summary) => [summary.name, summary]));
  const minimal = byName.get("gruff.minimal");
  const recommended = byName.get("gruff.recommended");
  const strict = byName.get("gruff.strict");
  assert.ok(minimal && recommended && strict, "all three summaries present");
  assert.ok(minimal.enabledRuleCount < recommended.enabledRuleCount, "minimal enables fewer rules than recommended");
  // Presets must leave these opt-in checks alone. The rationale check scored 6/18, below the 60% precision floor.
  const offByDefault = ruleDescriptors().filter((descriptor) => descriptor.isEnabledByDefault === false).map((descriptor) => descriptor.ruleId);
  assert.deepEqual(offByDefault.sort(), [
    "complexity.cyclomatic",
    "docs.missing-invariant-doc",
    "docs.missing-side-effect-doc",
    "docs.missing-why-for-complex-code",
    "sensitive-data.aws-access-key",
    "sensitive-data.database-url-password",
    "sensitive-data.jwt-token",
    "waste.async-promise-executor",
    "waste.swallowed-catch",
    "waste.useless-return",
  ]);
  assert.equal(recommended.enabledRuleCount, recommended.totalRuleCount - offByDefault.length, "recommended enables every rule that is on by default");
  assert.equal(strict.enabledRuleCount, strict.totalRuleCount - offByDefault.length, "strict enables every rule that is on by default");
  assert.ok(strict.tightenedThresholdCount > 0, "strict tightens at least one threshold");
});
