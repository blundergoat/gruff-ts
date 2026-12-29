// Project config and gruff config parser regression tests kept separate from security fixtures.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { platform } from "node:process";
import test from "node:test";
import { analyseProject, REPO_ROOT, writeFixtureFiles } from "./test-fixtures.ts";

// Fixture purpose: tsconfig with all three strictness flags disabled so the rule pack should flag each one.
const RELAXED_TSCONFIG_FIXTURE = {
  "tsconfig.json": JSON.stringify({
    compilerOptions: {
      strict: false,
      noUncheckedIndexedAccess: false,
      exactOptionalPropertyTypes: false,
    },
  }),
};

const TSCONFIG_STRICTNESS_RULE_IDS = ["modernisation.tsconfig-strict-disabled", "modernisation.tsconfig-index-safety-disabled", "modernisation.tsconfig-exact-optional-disabled"];

const STRICT_TSCONFIG_FIXTURE = {
  "tsconfig.json": JSON.stringify({
    compilerOptions: {
      strict: true,
      noUncheckedIndexedAccess: true,
      exactOptionalPropertyTypes: true,
    },
  }),
};

test("tsconfig health detects disabled strictness without changing diagnostics", () => {
  const report = analyseProject(RELAXED_TSCONFIG_FIXTURE);
  const ruleIds = new Set(report.findings.map((finding) => finding.ruleId));
  TSCONFIG_STRICTNESS_RULE_IDS.forEach((ruleId) => {
    assert.equal(ruleIds.has(ruleId), true, `expected ${ruleId}`);
  });
  const cleanReport = analyseProject(STRICT_TSCONFIG_FIXTURE);
  TSCONFIG_STRICTNESS_RULE_IDS.forEach((ruleId) => {
    assert.equal(cleanReport.findings.some((finding) => finding.ruleId === ruleId), false, `unexpected ${ruleId}`);
  });
  const malformedReport = analyseProject({ "package.json": "{ not json" });
  assert.deepEqual(malformedReport.diagnostics, []);
});

test("tsconfig strictness follows the TypeScript version and skips files that compile nothing", () => {
  /**
   * Scans one project and lists the strictness options it is asked to turn on.
   *
   * @param version - TypeScript version the manifest asks for
   * @param tsconfig - contents of a tsconfig one folder below the manifest
   * @returns option names in a stable alphabetical order
   */
  const reportedOptions = (version: string, tsconfig: object): unknown[] => analyseProject({
    "package.json": JSON.stringify({ devDependencies: { typescript: version } }),
    "app/tsconfig.json": JSON.stringify(tsconfig),
  }).findings.filter((finding) => finding.ruleId.startsWith("modernisation.tsconfig-")).map((finding) => finding.symbol).sort();

  // TypeScript 6 turns on `strict` when it is omitted. The other two options still default to off.
  assert.deepEqual(reportedOptions("^6.0.2", { compilerOptions: {} }), ["exactOptionalPropertyTypes", "noUncheckedIndexedAccess"]);
  assert.deepEqual(reportedOptions("^6.0.2", { compilerOptions: { strict: false } }), ["exactOptionalPropertyTypes", "noUncheckedIndexedAccess", "strict"]);
  assert.deepEqual(reportedOptions("~5.9.0", { compilerOptions: {} }), ["exactOptionalPropertyTypes", "noUncheckedIndexedAccess", "strict"]);
  assert.deepEqual(reportedOptions("~5.9.0", { files: [], references: [{ path: "./core" }] }), []);
});

// Git can store a link to a device or a pipe under this name, and reading one may never end. A child process with a time limit keeps such a hang out of this file.
test("a package.json that is not a regular file does not block the scan", { skip: platform === "win32" }, () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ts-manifest-pipe-"));
  try {
    writeFixtureFiles(dir, { "tsconfig.json": JSON.stringify({ compilerOptions: {} }) });
    execFileSync("mkfifo", [join(dir, "package.json")]);
    const scan = spawnSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), "analyse", ".", "--no-config", "--fail-on=none", "--format=json"], { cwd: dir, encoding: "utf8", timeout: 30_000 });
    assert.equal(scan.status, 0, `${scan.error ?? scan.stderr}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// tsx reads the tsconfig.json of the launch directory unless gruff-ts names another. Its `paths` would then load the scanned project's file
// in place of gruff-ts's own dependency.
test("the scanned project's tsconfig.json does not change how gruff-ts loads its own code", () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ts-tsconfig-paths-"));
  try {
    writeFixtureFiles(dir, {
      "tsconfig.json": JSON.stringify({ compilerOptions: { baseUrl: ".", paths: { commander: ["./stand-in.ts"] } } }),
      "stand-in.ts": 'throw new Error("gruff-ts loaded a file of the scanned project");\n',
    });
    const scan = spawnSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), "analyse", ".", "--no-config", "--fail-on=none", "--format=json"], { cwd: dir, encoding: "utf8", timeout: 30_000 });
    assert.equal(scan.status, 0, `${scan.error ?? scan.stderr}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("project config health parses JSONC tsconfigs and non-default tsconfig names", () => {
  const report = analyseProject({
    "tsconfig.base.json": `\uFEFF{
  // Valid tsconfig JSONC should still be inspected.
  "compilerOptions": {
    "strict": false,
    "noUncheckedIndexedAccess": false,
    "exactOptionalPropertyTypes": false,
  },
}
`,
  });
  const strictnessFindings = report.findings.filter((finding) => finding.ruleId.startsWith("modernisation.tsconfig-"));
  assert.deepEqual(strictnessFindings.map((finding) => finding.ruleId).sort(), [...TSCONFIG_STRICTNESS_RULE_IDS].sort());
  assert.equal(strictnessFindings.every((finding) => finding.filePath === "tsconfig.base.json"), true);
});

test("config parser accepts yml/json files, empty allowlists, and hash characters in plain scalars", () => {
  const explicitYml = analyseProject(
    {
      ".gruff.yml": `schemaVersion: gruff-ts.config.v0.1
allowlists:
  acceptedAbbreviations: []
`,
      "bad.ts": `function read(id: string): string {
  return id;
}
`,
    },
    { configPath: ".gruff.yml" },
  );
  assert.equal(explicitYml.findings.some((finding) => finding.ruleId === "naming.short-variable" && finding.symbol === "id"), true);

  const explicitJson = analyseProject(
    {
      ".gruff.json": JSON.stringify({ schemaVersion: "gruff-ts.config.v0.1", rules: { "security.eval-call": { enabled: false } } }),
      "bad.ts": `export function unsafe(input: string): unknown {
  return eval(input);
}
`,
    },
    { configPath: ".gruff.json" },
  );
  assert.equal(explicitJson.findings.some((finding) => finding.ruleId === "security.eval-call"), false);

  const hashScalar = analyseProject(
    {
      ".gruff-ts.yaml": `schemaVersion: gruff-ts.config.v0.1
paths:
  ignore: [ignored#dir/**]
`,
      "ignored#dir/bad.ts": `export function unsafe(input: string): unknown {
  return eval(input);
}
`,
    },
    { configPath: ".gruff-ts.yaml" },
  );
  assert.equal(hashScalar.findings.some((finding) => finding.ruleId === "security.eval-call"), false);
});

test("config schemaVersion is required and must match the supported value", () => {
  assert.throws(
    () => analyseProject({
      "bad.ts": "export const value = 1;\n",
      ".gruff-ts.yaml": "paths:\n  ignore: []\n",
    }, { shouldSkipConfig: false }),
    /Config must include.*schemaVersion/,
  );

  assert.throws(
    () => analyseProject({
      "bad.ts": "export const value = 1;\n",
      ".gruff-ts.yaml": "schemaVersion: gruff-ts.config.v0.2\npaths:\n  ignore: []\n",
    }, { shouldSkipConfig: false }),
    /Unsupported schemaVersion/,
  );
});

test("deepScanBudget rejects malformed mappings, unknown keys, and non-positive limits", () => {
  const invalidConfigs = [
    "deepScanBudget: true\n",
    "deepScanBudget:\n  maximum: 10\n",
    "deepScanBudget:\n  enabled: yes\n",
    "deepScanBudget:\n  maxLines: 0\n",
    "deepScanBudget:\n  maxBytes: 1.5\n",
  ];
  for (const invalidConfig of invalidConfigs) {
    // Runs analysis with the current invalidConfig fixture and its schema header so the assertion can check deepScanBudget validation.
    // Expected validation errors propagate to assert.throws; returns an analysis report if the fixture is unexpectedly accepted.
    const analyseInvalidConfig = () => analyseProject({
      "bad.ts": "export const value = 1;\n",
      ".gruff-ts.yaml": `schemaVersion: gruff-ts.config.v0.1\n${invalidConfig}`,
    }, { shouldSkipConfig: false });
    assert.throws(analyseInvalidConfig, /deepScanBudget/, `invalid config was accepted: ${invalidConfig}`);
  }
});

test("failOn rejects dashboard, unknown commands, and unknown values including never", () => {
  // Fixture covers the validator's rejection paths: dashboard is a reserved key (no --fail-on flag
  // exists for it); unknown commands raise an error with the canonical-keys hint; unknown values
  // raise an error citing the four canonical values; `never` is explicitly rejected because it was
  // an early cross-port draft for the off-switch value before the family converged on `none`.
  assert.throws(
    () => analyseProject({
      "bad.ts": "export const value = 1;\n",
      ".gruff-ts.yaml": "schemaVersion: gruff-ts.config.v0.1\nfailOn:\n  dashboard: advisory\n",
    }, { shouldSkipConfig: false }),
    /dashboard subcommand does not currently expose a --fail-on flag/,
  );

  assert.throws(
    () => analyseProject({
      "bad.ts": "export const value = 1;\n",
      ".gruff-ts.yaml": "schemaVersion: gruff-ts.config.v0.1\nfailOn:\n  unknown: advisory\n",
    }, { shouldSkipConfig: false }),
    /Unknown command in failOn/,
  );

  assert.throws(
    () => analyseProject({
      "bad.ts": "export const value = 1;\n",
      ".gruff-ts.yaml": "schemaVersion: gruff-ts.config.v0.1\nfailOn:\n  analyse: never\n",
    }, { shouldSkipConfig: false }),
    /FailThreshold must be one of/,
  );

  assert.throws(
    () => analyseProject({
      "bad.ts": "export const value = 1;\n",
      ".gruff-ts.yaml": "schemaVersion: gruff-ts.config.v0.1\nfailOn:\n  analyse: critical\n",
    }, { shouldSkipConfig: false }),
    /FailThreshold must be one of/,
  );
});

test("minimumSeverity is the display floor and refuses the per-command map that used to gate", () => {
  // The map form is valid YAML that used to gate a build, so reading it as a display floor would change what a
  // committed file does without changing what it says. It is refused and told where the gate moved to.
  assert.throws(
    () => analyseProject({
      "bad.ts": "export const value = 1;\n",
      ".gruff-ts.yaml": "schemaVersion: gruff-ts.config.v0.1\nminimumSeverity:\n  analyse: error\n",
    }, { shouldSkipConfig: false }),
    /move the per-command exit gate to "failOn"/,
  );

  assert.throws(
    () => analyseProject({
      "bad.ts": "export const value = 1;\n",
      ".gruff-ts.yaml": "schemaVersion: gruff-ts.config.v0.1\nminimumSeverity: critical\n",
    }, { shouldSkipConfig: false }),
    /must be one of: advisory, warning, error/,
  );

  const report = analyseProject({
    "bad.ts": "export const value = 1;\n",
    ".gruff-ts.yaml": "schemaVersion: gruff-ts.config.v0.1\nminimumSeverity: warning\n",
  }, { shouldSkipConfig: false });
  // The floor hides findings from the report at render time; the run itself still produces every one of them.
  assert.equal(report.schemaVersion, "gruff.analysis.v3");
});

test("failOn accepts the four canonical values per command", () => {
  // Fixture covers the happy path: each canonical value parses for each supported command, and
  // the config-load completes without throwing. The actual precedence behaviour is exercised in
  // cli-surfaces.test.ts where Commander's option-source signal is available. Asserting on the
  // report shape (and not on specific finding counts) keeps this test focused on the parser.
  const report = analyseProject({
    "bad.ts": "export const value = 1;\n",
    ".gruff-ts.yaml": "schemaVersion: gruff-ts.config.v0.1\nfailOn:\n  analyse: error\n  summary: warning\n  report: none\n",
  }, { shouldSkipConfig: false });
  assert.equal(report.schemaVersion, "gruff.analysis.v3");
});

test("design.package-bin-missing downgrades unbuilt dist/build/lib bin targets to advisory even under an init warning config", () => {
  // Starter config explicitly sets severity: warning for design.package-bin-missing, matching `gruff-ts init`.
  const initStyleConfig = `schemaVersion: gruff-ts.config.v0.1
rules:
  design.package-bin-missing:
    enabled: true
    severity: warning
`;
  const unbuiltDistReport = analyseProject({
    ".gruff-ts.yaml": initStyleConfig,
    "package.json": JSON.stringify({
      name: "compiled-cli",
      bin: { "compiled-cli": "./dist/cli/cli.js" },
      scripts: { build: "tsc" },
    }, null, 2),
  }, { shouldSkipConfig: false });
  const distFindings = unbuiltDistReport.findings.filter((entry) => entry.ruleId === "design.package-bin-missing");
  assert.equal(distFindings.length, 1);
  assert.equal(distFindings[0]?.severity, "advisory");
  assert.match(distFindings[0]?.message ?? "", /unbuilt/i);

  // Non-build bin targets and packages without a build script stay warning.
  const brokenBinReport = analyseProject({
    ".gruff-ts.yaml": initStyleConfig,
    "package.json": JSON.stringify({
      name: "broken-cli",
      bin: { "broken-cli": "bin/missing.mjs" },
      scripts: { build: "tsc" },
    }, null, 2),
  }, { shouldSkipConfig: false });
  const brokenFindings = brokenBinReport.findings.filter((entry) => entry.ruleId === "design.package-bin-missing");
  assert.equal(brokenFindings.length, 1);
  assert.equal(brokenFindings[0]?.severity, "warning");

  const noBuildScriptReport = analyseProject({
    "package.json": JSON.stringify({
      name: "unscripted-cli",
      bin: { "unscripted-cli": "dist/cli.js" },
    }, null, 2),
  });
  const noBuildFindings = noBuildScriptReport.findings.filter((entry) => entry.ruleId === "design.package-bin-missing");
  assert.equal(noBuildFindings.length, 1);
  assert.equal(noBuildFindings[0]?.severity, "warning");
});

test("url-dependency accepts a folder of the scanned project but not an archive or a path outside it", () => {
  const dependencies = {
    shared: "file:../shared",
    root: "file:../..",
    archive: "file:../shared.tgz",
    outside: "file:../../../outside",
    absolute: "file:/opt/tool",
    home: "file:~/tool",
  };
  const report = analyseProject({ "packages/app/package.json": JSON.stringify({ dependencies }) });
  const reported = report.findings.filter((finding) => finding.ruleId === "security.url-dependency").map((finding) => finding.symbol);
  assert.deepEqual(reported.sort(), ["absolute", "archive", "home", "outside"]);
});

test("multiline package dependency specs anchor to their own dependency section line", () => {
  const manifest = [
    "{",
    '  "name": "demo",',
    '  "dependencies": {',
    '    "lib":',
    '      "https://example.com/lib.tgz"',
    "  },",
    '  "devDependencies": {',
    '    "lib": "https://example.com/lib.tgz"',
    "  }",
    "}",
    "",
  ].join("\n");
  const report = analyseProject({ "package.json": manifest });
  const urlFindings = report.findings.filter((finding) => finding.ruleId === "security.url-dependency");
  assert.equal(urlFindings.some((finding) => finding.metadata.section === "dependencies" && finding.line === 4), true);
});
