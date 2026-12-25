// Exercises the CLI as a user runs it and checks the reports they open or feed into CI.
//
// Covers command help, JSON and SARIF output, summary gates, and dashboard HTML controls.
// Also checks that invalid scans and failed upgrades leave saved config or review files available.
import { findingIdentities } from "./baseline-identity.ts";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { analyse, buildProgram, renderReport, ruleDescriptors } from "./cli.ts";
import { VERSION } from "./constants.ts";
import type { AnalysisReport } from "./cli.ts";
import { ruleDefaultEnabled } from "./rules.ts";
import { analyseFixture, analyseProject, REPO_ROOT } from "./test-fixtures.ts";

const VERSION_PATTERN = VERSION.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

test("root CLI exposes gruff console command and option parity", () => {
  const list = execFileSync("./bin/gruff-ts", [], { encoding: "utf8" });
  const help = execFileSync("./bin/gruff-ts", ["--help"], { encoding: "utf8" });
  const explicitList = execFileSync("./bin/gruff-ts", ["list"], { encoding: "utf8" });
  const version = execFileSync("./bin/gruff-ts", ["--version"], { encoding: "utf8" });

  assert.equal(help, list);
  assert.equal(explicitList, list);
  assert.equal(version, `gruff-ts ${VERSION}\n`);
  assert.match(list, new RegExp(`^gruff-ts ${VERSION_PATTERN}\\n\\nUsage:\\n  command \\[options\\] \\[arguments\\]`));
  ["-h, --help", "--silent", "-q, --quiet", "-V, --version", "--ansi|--no-ansi", "-n, --no-interaction", "-v|vv|vvv, --verbose"].forEach((option) => {
    assert.match(list, new RegExp(option.replace(/[|]/g, "\\|")));
  });
  ["analyse", "completion", "dashboard", "help", "hook", "init", "list", "list-profiles", "list-rules", "report", "summary"].forEach((command) => {
    assert.match(list, new RegExp(`^  ${command}\\s+`, "m"));
  });
});

test("root CLI mirrors gruff php ANSI menu styling", () => {
  const ansiMenu = execFileSync("./bin/gruff-ts", ["--ansi"], { encoding: "utf8" });
  const plainMenu = execFileSync("./bin/gruff-ts", ["--no-ansi"], { encoding: "utf8" });

  assert.match(ansiMenu, new RegExp(`gruff-ts \\x1B\\[32m${VERSION_PATTERN}\\x1B\\[39m`));
  assert.match(ansiMenu, /\u001b\[33mUsage:\u001b\[39m/);
  assert.match(ansiMenu, /\u001b\[33mOptions:\u001b\[39m/);
  assert.match(ansiMenu, /\u001b\[32m-h, --help\u001b\[39m/);
  assert.match(ansiMenu, /display help for the \u001b\[32mlist\u001b\[39m command/i);
  assert.match(ansiMenu, /\u001b\[33mAvailable commands:\u001b\[39m/);
  assert.match(ansiMenu, /\u001b\[32manalyse\u001b\[39m/);
  assert.equal(/\u001b\[[0-9;]*m/.test(plainMenu), false);
});

test("list-rules CLI prints text and deterministic json", () => {
  assert.equal(assertRuleListTextOutput(), true);
  assert.equal(assertRuleListJsonOutput(), true);
});

test("list-rules JSON publishes every rule's default-enabled flag from the registry", () => {
  const listing = JSON.parse(execFileSync("./bin/gruff-ts", ["list-rules", "--format=json"], { encoding: "utf8" })) as {
    rules: { id: string; defaultEnabled: unknown }[];
  };
  // Every record carries a boolean, because the family catalogue reader compares it with the reviewed default.
  for (const rule of listing.rules) {
    assert.equal(typeof rule.defaultEnabled, "boolean", `${rule.id} publishes defaultEnabled`);
    assert.equal(rule.defaultEnabled, ruleDefaultEnabled(rule.id), `${rule.id} defaultEnabled follows the registry`);
  }
  assert.equal(listing.rules.length, ruleDescriptors().length);
});

test("list-rules <ruleId> prints labelled per-rule detail in text mode", () => {
  // A positional argument switches to single-rule explain mode. The text section carries every
  // populated descriptor field plus the config-key list so an operator can see knobs without
  // grepping `src/config.ts`.
  const output = execFileSync("./bin/gruff-ts", ["list-rules", "complexity.cyclomatic"], { encoding: "utf8" });
  assert.match(output, /Rule:\s+complexity\.cyclomatic/);
  assert.match(output, /Pillar:\s+complexity/);
  assert.match(output, /Severity:\s+warning/);
  assert.match(output, /Confidence:\s+high/);
  assert.match(output, /Threshold:\s+15/);
  assert.match(output, /Description: /);
  assert.match(output, /Remediation: /);
  assert.match(output, /rules\.complexity\.cyclomatic\.enabled/);
  assert.match(output, /rules\.complexity\.cyclomatic\.threshold \(int, default: 15\)/);
});

test("list-rules <ruleId> renders JSON envelope with tool + rule + configKeys", () => {
  // JSON variant for docs/integration consumers. Shape: `{ tool: {name, version}, rule: { …listed record, configKeys: [...] } }`,
  // where the listed record is the same family shape the catalogue publishes (`id`, `defaultSeverity`, `thresholds`).
  const text = execFileSync("./bin/gruff-ts", ["list-rules", "design.large-module-concentration", "--format=json"], { encoding: "utf8" });
  const payload = JSON.parse(text);
  assert.equal(payload.tool?.name, "gruff-ts");
  assert.equal(payload.rule?.id, "design.large-module-concentration");
  assert.equal(typeof payload.rule?.defaultSeverity, "string");
  assert.equal("ruleId" in payload.rule, false);
  assert.equal("severity" in payload.rule, false);
  assert.deepEqual(payload.rule?.optionKeys, ["minFiles", "minLines"]);

  const thresholded = JSON.parse(execFileSync("./bin/gruff-ts", ["list-rules", "complexity.cyclomatic", "--format=json"], { encoding: "utf8" }));
  assert.deepEqual(thresholded.rule?.thresholds, { maxComplexity: 15 });
  assert.equal("threshold" in thresholded.rule, false);
  assert.equal(Array.isArray(payload.rule?.configKeys), true);
  const enabledKey = payload.rule.configKeys.find((entry: { key: string }) => entry.key === "rules.design.large-module-concentration.enabled");
  assert.equal(enabledKey?.type, "bool");
});

// A rule that ships off by default (ADR-021) says so on both detail surfaces. Spawns the built binary three times.
// Stable contract: the JSON enabled key's default agrees with `defaultEnabled`, and the text card names the default.
test("list-rules <ruleId> shows an off-by-default rule as off in both formats", () => {
  const offRule = "waste.swallowed-catch";
  const payload = JSON.parse(execFileSync("./bin/gruff-ts", ["list-rules", offRule, "--format=json"], { encoding: "utf8" }));
  assert.equal(payload.rule?.defaultEnabled, false);
  const enabledKey = payload.rule.configKeys.find((entry: { key: string }) => entry.key === `rules.${offRule}.enabled`);
  assert.equal(enabledKey?.default, false);
  assert.match(execFileSync("./bin/gruff-ts", ["list-rules", offRule], { encoding: "utf8" }), /^Enabled by default: no$/m);
  assert.match(execFileSync("./bin/gruff-ts", ["list-rules", "design.large-module-concentration"], { encoding: "utf8" }), /^Enabled by default: yes$/m);
});

test("list-rules <ruleId> prints reviewed false-positive guidance in both formats", () => {
  // Guidance reaches users only if the surfaces carry it. The JSON branch spreads the
  // descriptor so it gains the field for free, but both text renderers hand-format each field and
  // would drop it silently, which is what this guard exists to catch.
  const text = execFileSync("./bin/gruff-ts", ["list-rules", "security.async-foreach"], { encoding: "utf8" });
  assert.match(text, /Known false positives:/);
  assert.match(text, /\n {4}-> /);

  const payload = JSON.parse(execFileSync("./bin/gruff-ts", ["list-rules", "security.async-foreach", "--format=json"], { encoding: "utf8" }));
  assert.equal(Array.isArray(payload.rule?.falsePositiveShapes), true);
  assert.ok(payload.rule.falsePositiveShapes.length > 0);
  const malformed = payload.rule.falsePositiveShapes
    .filter((entry: { shape: unknown; mitigation: unknown }) => typeof entry.shape !== "string" || typeof entry.mitigation !== "string");
  assert.deepEqual(malformed, []);

  // A high-confidence rule omits the field, so its detail card shows no guidance heading at all.
  const highConfidence = execFileSync("./bin/gruff-ts", ["list-rules", "security.eval-call"], { encoding: "utf8" });
  assert.equal(highConfidence.includes("Known false positives:"), false);
});

test("list-rules unknown id exits 2 with the documented stderr message", () => {
  // Commander's `program.error({ exitCode: 2 })` is the canonical "usage error" code in this CLI;
  // hoisting it into a named constant keeps the assertion intent explicit.
  const expectedUsageErrorExitCode = 2;
  let exitCode = 0;
  let stderr = "";
  try {
    execFileSync("./bin/gruff-ts", ["list-rules", "not-a-real-rule"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  } catch (error: unknown) {
    const failure = error as { status?: number; stderr?: string };
    exitCode = failure.status ?? 0;
    stderr = failure.stderr ?? "";
  }
  assert.equal(exitCode, expectedUsageErrorExitCode);
  assert.match(stderr, /unknown rule "not-a-real-rule"/);
});

test("list-rules (no argument) output is byte-identical across runs", () => {
  // Regression guard: the new positional must not change the no-arg behaviour. Two runs return
  // identical bytes; the first run is what users have always seen.
  const firstRun = execFileSync("./bin/gruff-ts", ["list-rules"], { encoding: "utf8" });
  const secondRun = execFileSync("./bin/gruff-ts", ["list-rules"], { encoding: "utf8" });
  assert.equal(firstRun, secondRun);
});

/**
 * Spawns the rule catalogue command and verifies representative metadata.
 *
 * @returns true once every check passes; a failed check throws instead of returning false
 */
function assertRuleListTextOutput(): boolean {
  const text = execFileSync("./bin/gruff-ts", ["list-rules"], { encoding: "utf8" });
  assert.match(text, new RegExp(`gruff-ts ${VERSION_PATTERN} rules \\(\\d+\\)`));
  assert.match(text, /security\.eval-call \| security \| error \| high \|/);
  assert.match(text, /complexity\.cyclomatic \| complexity \| warning \| high \| .*threshold: 15/);
  return true;
}

/**
 * Verifies deterministic JSON catalogue output, shared rule fields, and representative rule metadata.
 *
 * @returns true once every check passes; a failed check throws instead of returning false
 */
function assertRuleListJsonOutput(): boolean {
  const parsed = readDeterministicRuleListJson();
  assert.equal(parsed.schemaVersion, undefined);
  assert.equal(parsed.tool?.name, "gruff-ts");
  // Checks example threshold maps and requires thresholds to be absent if security.eval-call is listed.
  // Every rule must have string id and defaultSeverity fields and omit the legacy top-level keys.
  assert.equal(ruleListJsonHasThreshold(parsed, "complexity.cyclomatic", { maxComplexity: 15 }), true);
  assert.equal(ruleListJsonHasThreshold(parsed, "design.large-module-concentration", { threshold: 55 }), true);
  assert.equal(parsed.rules?.find((rule) => rule.id === "security.eval-call")?.thresholds, undefined);
  assert.equal(parsed.rules?.every((rule) => typeof rule.id === "string" && typeof rule.defaultSeverity === "string"), true);
  assert.equal(parsed.rules?.some((rule) => "ruleId" in rule || "severity" in rule || "threshold" in rule), false);
  assert.equal(ruleListJsonHasOptionKey(parsed, "design.large-module-concentration", "minFiles"), true);
  return true;
}

type RuleListJsonRule = {
  id?: string;
  pillar?: string;
  defaultSeverity?: string;
  confidence?: string;
  description?: string;
  thresholds?: Record<string, number>;
  optionKeys?: string[];
};

type RuleListJsonPayload = {
  schemaVersion?: string;
  tool?: { name?: string; version?: string };
  rules?: RuleListJsonRule[];
};

/**
 * Starts the CLI twice in synchronous calls to render the rule catalogue as UTF-8 JSON and asserts that the output text matches.
 *
 * @returns the first render parsed and cast to the listing shape without validation
 */
function readDeterministicRuleListJson(): RuleListJsonPayload {
  const firstJsonText = execFileSync("./bin/gruff-ts", ["list-rules", "--format=json"], { encoding: "utf8" });
  const secondJsonText = execFileSync("./bin/gruff-ts", ["list-rules", "--format=json"], { encoding: "utf8" });
  assert.equal(firstJsonText, secondJsonText);
  return JSON.parse(firstJsonText) as RuleListJsonPayload;
}

/**
 * Checks one rule's threshold map without making the catalogue test branch-heavy.
 *
 * @param payload - catalogue whose rules are searched for the id and threshold map
 * @param ruleId - id of the rule to find
 * @param thresholds - expected threshold map, compared as JSON text, so its key order must match too
 * @returns true when a rule with that id has exactly this threshold map; false when none does or the catalogue has no rules
 */
function ruleListJsonHasThreshold(payload: RuleListJsonPayload, ruleId: string, thresholds: Record<string, number>): boolean {
  return payload.rules?.some((rule) => rule.id === ruleId && JSON.stringify(rule.thresholds) === JSON.stringify(thresholds)) ?? false;
}

/**
 * Checks one rule option key without making the catalogue test branch-heavy.
 *
 * @param payload - catalogue whose rules are searched for the id and option key
 * @param ruleId - id of the rule to find
 * @param optionKey - option name that rule must list in optionKeys
 * @returns true when a rule with that id lists the option; false when none does or the catalogue has no rules
 */
function ruleListJsonHasOptionKey(payload: RuleListJsonPayload, ruleId: string, optionKey: string): boolean {
  return payload.rules?.some((rule) => rule.id === ruleId && rule.optionKeys?.includes(optionKey)) ?? false;
}

test("console globals suppress normal output and completion emits a script", () => {
  const quietRules = execFileSync("./bin/gruff-ts", ["--quiet", "list-rules"], { encoding: "utf8" });
  assert.equal(quietRules, "");

  const completion = execFileSync("./bin/gruff-ts", ["completion"], { encoding: "utf8" });
  assert.match(completion, /complete -F _gruff_ts_completion gruff-ts/);
  assert.match(completion, /commands="analyse check-ignore completion dashboard hook init list list-profiles list-rules migrate-config report summary"/);
  assert.match(completion, /text json html markdown github hotspot sarif/);

  const analyseHelp = execFileSync("./bin/gruff-ts", ["analyse", "--help"], { encoding: "utf8" });
  assert.match(analyseHelp, /sarif/);
  assert.match(analyseHelp, /--changed-ranges <ranges>/);
  assert.match(analyseHelp, /--since <ref>/);
  assert.match(analyseHelp, /--changed-scope <scope>/);
  assert.match(analyseHelp, /--profile <spec>/);
});

test("summary exits 0 on findings unless --fail-on asks for a gate", () => {
  const args = ["summary", "fixtures/sample.ts", "--no-config", "--no-baseline"];
  assert.equal(spawnSync("./bin/gruff-ts", args, { encoding: "utf8" }).status, 0);
  assert.equal(spawnSync("./bin/gruff-ts", [...args, "--fail-on=advisory"], { encoding: "utf8" }).status, 1);
});

// The gate runs before display filtering. JSON users still need the process verdict and the visible finding totals.
// Writes a temporary project, invokes the CLI against it, and removes the project afterwards.
test("the JSON exit code agrees with each gate after display filtering", () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-json-gate-"));
  try {
    const path = join(root, "sample.ts");
    writeFileSync(path, "export function choose(value: string): string { return value; }\n");
    const rule = "docs.missing-exported-function-doc";
    const args = ["analyse", path, "--no-config", "--format=json", "--include-rule", rule];
    const cases = [
      { flags: ["--min-confidence=high"], status: 0, visible: 1 },
      { flags: ["--hide-rule", rule], status: 1, visible: 0 },
    ];
    // A user can raise the confidence gate or hide a rule. Check the visible counts and published verdict for both choices.
    for (const { flags, status, visible } of cases) {
      const scan = spawnSync("./bin/gruff-ts", [...args, ...flags], { encoding: "utf8" });
      const report = JSON.parse(scan.stdout);
      assert.equal(scan.status, status);
      assert.equal(report.summary.exitCode, status);
      assert.equal(report.summary.findings.total, visible);
      assert.equal(report.findings.length, visible);
      assert.deepEqual(report.score.scoredPillars, ["documentation"]);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// The destination can name the same physical file without using the same path spelling.
// Writes and hard-links a temporary config, runs migration twice, and removes the temporary directory.
test("migration creates a separate output and preserves a hard-linked original", () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-config-migration-"));
  try {
    const input = join(root, "old.json");
    const alias = join(root, "alias.json");
    const output = join(root, "new.json");
    const original = JSON.stringify({ minimumSeverity: { analyse: "warning" } });
    writeFileSync(input, original);
    linkSync(input, alias);
    const args = ["migrate-config", "--config", input, "--output"];
    assert.equal(spawnSync("./bin/gruff-ts", [...args, alias]).status, 2);
    assert.equal(readFileSync(input, "utf8"), original);
    assert.equal(spawnSync("./bin/gruff-ts", [...args, output]).status, 0);
    const migrated = JSON.parse(readFileSync(output, "utf8"));
    assert.deepEqual(migrated.failOn, { analyse: "warning" });
    assert.equal(Object.hasOwn(migrated, "minimumSeverity"), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// Both failure paths must avoid the baseline writer, since its output can hide debt in a later scan.
// Writes a temporary source and baseline, invokes analysis twice, and cleans up the files.
test("an invalid scan leaves an existing baseline destination alone", () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-incomplete-baseline-"));
  try {
    const source = join(root, "sample.ts");
    const baseline = join(root, "saved.json");
    const original = "previous review\n";
    writeFileSync(baseline, original);
    const args = ["analyse", source, "--no-config", "--format=json", "--generate-baseline", baseline];
    writeFileSync(source, "export const okay = 1;\n");
    assert.equal(spawnSync("./bin/gruff-ts", [...args, "--changed-ranges="]).status, 2);
    assert.equal(readFileSync(baseline, "utf8"), original);
    writeFileSync(source, "export const broken = {\n");
    assert.equal(spawnSync("./bin/gruff-ts", args).status, 2);
    assert.equal(readFileSync(baseline, "utf8"), original);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("an unreadable --changed-ranges value exits 2 with one run-invalidating diagnostic", () => {
  const base = ["analyse", "fixtures/sample.ts", "--no-config", "--no-baseline", "--fail-on=none"];
  // A value naming no range at all is malformed too: the caller asked for a scoped run over nothing.
  const emptyRangesMessage = "--changed-ranges must include at least one range such as 3-3 or 8-10";
  for (const [value, message] of [["abc", "invalid --changed-ranges entry: abc"], [",", emptyRangesMessage], ["", emptyRangesMessage]]) {
    const json = spawnSync("./bin/gruff-ts", [...base, "--format=json", `--changed-ranges=${value}`], { encoding: "utf8" });
    assert.equal(json.status, 2, `${value}: exit`);
    const payload = JSON.parse(json.stdout) as { schemaVersion: string; summary: { exitCode: number }; diagnostics: Array<{ type: string; message: string; invalidatesRun: boolean }>; findings: unknown[] };
    assert.equal(payload.schemaVersion, "gruff.analysis.v3");
    assert.equal(payload.summary.exitCode, 2);
    assert.deepEqual(payload.diagnostics.map(({ type, message, invalidatesRun }) => ({ type, message, invalidatesRun })), [{ type: "changed-region", message, invalidatesRun: true }]);
    assert.deepEqual(payload.findings, [], `${value}: findings beside an unreadable scope`);

    const text = spawnSync("./bin/gruff-ts", [...base, `--changed-ranges=${value}`], { encoding: "utf8" });
    assert.equal(text.status, 2, `${value}: text exit`);
    assert.equal(text.stderr, `gruff-ts: ${message}\n`);
  }
  // The hook keeps its own fatal payload for the same inputs, empty among them: widening a hook run silently
  // would hand an agent a whole-tree finding list attributed to the edit it just made.
  for (const unusableRanges of ["abc", ""]) {
    const hook = spawnSync("./bin/gruff-ts", ["hook", "fixtures/sample.ts", "--no-config", `--changed-ranges=${unusableRanges}`], { encoding: "utf8" });
    assert.equal(hook.status, 2, `${unusableRanges}: hook exit`);
    const payload = JSON.parse(hook.stdout) as { findings: unknown[]; diagnostics: Array<{ type: string; severity: string }> };
    assert.deepEqual(payload.diagnostics.map(({ type, severity }) => ({ type, severity })), [{ type: "changed-region", severity: "fatal" }]);
    assert.deepEqual(payload.findings, [], `${unusableRanges}: findings beside an unusable scope`);
  }
});

test("summary CLI prints compact scan digest without per-finding spam", () => {
  const output = execFileSync("./bin/gruff-ts", ["summary", "fixtures/sample.ts", "--fail-on=none", "--no-config", "--no-baseline"], { encoding: "utf8" });
  assert.match(output, new RegExp(`^gruff-ts ${VERSION_PATTERN} summary`));
  assert.equal(output.includes(`Path: ${join(process.cwd(), "fixtures/sample.ts")}\n`), true);
  assert.match(output, /^Duration: (?:\d+ms|\d+\.\d{2}s)$/m);
  assert.match(output, /^Pillars$/m);
  assert.match(output, /^ {2}\S+\s+[A-F]\s+\d+\.\d{2} findings=\d+/m);
  assert.match(output, /Top 10 rules:/);
  assert.match(output, /Top 10 file offenders:/);
  assert.equal(/^Baseline:/m.test(output), false);
  assert.equal(output.includes("Findings:\n- ["), false);
});

test("summary JSON is the exact v3 analysis projection", () => {
  const output = execFileSync(
    "./bin/gruff-ts",
    ["summary", "fixtures/sample.ts", "--format=json", "--top=1", "--fail-on=none", "--no-config", "--no-baseline"],
    { encoding: "utf8" },
  );
  const payload = JSON.parse(output) as Record<string, unknown>;
  const analysis = JSON.parse(execFileSync(
    "./bin/gruff-ts",
    ["analyse", "fixtures/sample.ts", "--format=json", "--fail-on=none", "--no-config", "--no-baseline"],
    { encoding: "utf8" },
  )) as Record<string, unknown>;
  delete analysis.findings;
  analysis.schemaVersion = "gruff.summary.v3";

  assert.equal(payload.schemaVersion, "gruff.summary.v3");
  assert.equal("findings" in payload, false);
  assert.equal("topRules" in payload, false);
  assert.equal("topOffenders" in payload, false);
  assert.deepEqual(payload, analysis);
  const score = payload.score as Record<string, unknown>;
  const pillars = score.pillars as unknown[] | undefined;
  assert.ok(Array.isArray(pillars) && pillars.length > 0);
  pillars.forEach(assertPillarRowShape);
});

/**
 * Checks the fields of a parsed pillar row against the schema contract in renderSummaryJson.
 *
 * @param rawRow - a score.pillars element that must be an object with a string pillar and numeric score, penalty and findings fields
 * @returns Nothing. It asserts that the row is an object with the expected field types.
 */
function assertPillarRowShape(rawRow: unknown): void {
  assert.ok(rawRow && typeof rawRow === "object");
  const row = rawRow as Record<string, unknown>;
  assert.equal(typeof row.pillar, "string");
  assert.equal(typeof row.score, "number");
  assert.equal(typeof row.penalty, "number");
  assert.equal(typeof row.findings, "number");
}

test("summary CLI reports generated and applied baseline metadata", () => {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-summary-baseline-"));
  try {
    const samplePath = join(projectRoot, "sample.ts");
    const baselinePath = join(projectRoot, "gruff-baseline.json");
    writeFileSync(samplePath, "eval(input);\n");
    const generated = execFileSync(
      "./bin/gruff-ts",
      ["summary", samplePath, "--generate-baseline", baselinePath, "--fail-on=none", "--no-config"],
      { encoding: "utf8" },
    );
    assert.match(generated, /^Baseline: generated .*gruff-baseline\.json; current findings still shown$/m);
    assert.match(generated, /^Findings: [1-9]\d* total/m);

    const applied = execFileSync(
      "./bin/gruff-ts",
      ["summary", samplePath, "--baseline", baselinePath, "--fail-on=none", "--no-config"],
      { encoding: "utf8" },
    );
    assert.match(applied, /^Baseline: explicit .*gruff-baseline\.json; suppressed [1-9]\d* findings$/m);
    assert.match(applied, /^Findings: 0 total · 0 error · 0 warning · 0 advisory$/m);
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

test("json report uses schema version", () => {
  const report = analyse({
    paths: [],
    shouldSkipConfig: true,
    format: "json",
    failOn: "none",
    shouldIncludeIgnored: false,
    changedScope: "symbol",
    shouldSkipBaseline: true,
  });
  const rendered = renderReport(report, "json");
  assert.match(rendered, /"schemaVersion": "gruff\.analysis\.v3"/);
});

test("json report emits only canonical v3 paths without mutating findings", () => {
  const report = analyseFixture(`function run(value: string): void {
  eval(value);
}
`);
  const before = JSON.stringify(report);
  const payload = JSON.parse(renderReport(report, "json")) as {
    findings: Array<{ file: string; stableIdentity: string; metadata: { locationPrecision: string } }>;
    score: { topOffenders: Array<{ file: string }> };
  };
  const [finding] = payload.findings;
  const [offender] = payload.score.topOffenders;
  const [nativeFinding] = report.findings;
  assert.ok(finding);
  assert.equal(finding.file, nativeFinding?.filePath);
  assert.equal("filePath" in finding, false);
  assert.match(finding.stableIdentity, /^[0-9a-f]{16}$/);
  assert.equal(finding.metadata.locationPrecision, "line-only");
  assert.ok(offender);
  assert.equal(offender.file, report.score.topOffenders[0]?.filePath);
  assert.equal("filePath" in offender, false);
  assert.ok(nativeFinding);
  assert.equal(JSON.stringify(report), before);
  assert.equal("file" in nativeFinding, false);
});

// A literal backslash can alias a different source after path normalization.
test("refuse ambiguous POSIX source names", { skip: process.platform === "win32" }, () => {
  for (const name of ["a:b.ts", "dir\\name.ts"]) {
    const files = { [name]: "export {};", "dir/name.ts": "export {};" };
    assert.throws(() => analyseProject(files), /drive prefix or literal backslash/u);
  }
});

// A scan launched from a sibling directory names its target as `../project`. The JSON report must still be
// published, with the operand made project-relative, and a baseline outside the project simply has no path.
// Spawns the built binary three times and writes a project and a baseline inside a fresh temporary directory,
// which is removed again whether an assertion threw or not.
test("json report survives a target and a baseline outside the launch directory", () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-ts-outside-"));
  try {
    mkdirSync(join(root, "launch"));
    mkdirSync(join(root, "project"));
    writeFileSync(join(root, "project", "probe.ts"), "export function probe(rx: number): number {\n  return rx + rx;\n}\n");
    const bin = join(REPO_ROOT, "bin/gruff-ts");
    const flags = ["--no-config", "--fail-on", "none", "--format", "json"];

    const fromSibling = spawnSync("bash", [bin, "analyse", "../project", "--no-baseline", ...flags], { cwd: join(root, "launch"), encoding: "utf8" });
    assert.equal(fromSibling.status, 0, fromSibling.stderr);
    assert.deepEqual((JSON.parse(fromSibling.stdout) as { run: { inputs: string[] } }).run.inputs, ["."]);

    spawnSync("bash", [bin, "analyse", ".", "--generate-baseline", "../reviewed.json", "--no-config", "--fail-on", "none"], { cwd: join(root, "project"), encoding: "utf8" });
    const outsideBaseline = spawnSync("bash", [bin, "analyse", ".", "--baseline", "../reviewed.json", ...flags], { cwd: join(root, "project"), encoding: "utf8" });
    assert.equal(outsideBaseline.status, 0, outsideBaseline.stderr);
    const baseline = (JSON.parse(outsideBaseline.stdout) as { baseline: { applied: boolean; path?: string } }).baseline;
    assert.equal(baseline.applied, true);
    assert.equal("path" in baseline, false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// `..` typed from one of the project's own subdirectories names the project. Read against the project root instead of the
// launch directory, it named the directory above, here holding stray.ts, so every machine command scanned it and threw.
// Spawns the built binary nine times inside a fresh temporary directory, which is removed again whether an assertion
// threw or not.
test("machine json is the same from inside the project, a sibling and a subdirectory", () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-ts-launch-"));
  try {
    mkdirSync(join(root, "project", "sub"), { recursive: true });
    mkdirSync(join(root, "sibling"));
    writeFileSync(join(root, "project", "probe.ts"), "export function probe(rx: number): number {\n  return rx + rx;\n}\n");
    writeFileSync(join(root, "stray.ts"), "export function stray(unused: number): void {}\n");
    const bin = join(REPO_ROOT, "bin/gruff-ts");
    // Spawns the CLI for command from directory, passing target as the scan path, and asserts that the run succeeds.
    // Returns JSON text for the report sections expected to stay stable. Missing sections serialize as null array entries.
    const stable = (command: string, directory: string, target: string): string => {
      const result = spawnSync("bash", [bin, command, target, "--no-config", "--fail-on", "none", "--format", "json"], { cwd: directory, encoding: "utf8" });
      assert.equal(result.status, 0, `${command} ${target}: ${result.stderr}`);
      const payload = JSON.parse(result.stdout) as Record<string, unknown>;
      return JSON.stringify(["findings", "score", "summary", "paths", "diagnostics"].map((key) => payload[key]));
    };

    for (const command of ["analyse", "summary", "report"]) {
      const inside = stable(command, join(root, "project"), ".");
      assert.equal(stable(command, join(root, "sibling"), "../project"), inside, `${command} from a sibling`);
      assert.equal(stable(command, join(root, "project", "sub"), ".."), inside, `${command} from a subdirectory`);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// `--config` means the path the user typed, so from a nested directory a config named two levels up is read against
// that directory, as the target two levels up is, and not against the project root the target resolves to, where it
// named no file.
// Spawns the built binary twice inside a fresh temporary directory, which is removed again whether an assertion threw
// or not.
test("an explicit relative config is read from the launch directory", () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-ts-config-launch-"));
  try {
    mkdirSync(join(root, "project", "a", "b"), { recursive: true });
    writeFileSync(join(root, "project", "probe.ts"), "export function probe(rx: number): number {\n  return rx + rx;\n}\n");
    writeFileSync(join(root, "project", "cfg.yaml"), "schemaVersion: gruff-ts.config.v0.1\nminimumSeverity: error\n");
    const bin = join(REPO_ROOT, "bin/gruff-ts");
    const flags = ["--no-baseline", "--fail-on", "none", "--format", "json"];

    const nested = spawnSync("bash", [bin, "analyse", "../..", "--config", "../../cfg.yaml", ...flags], { cwd: join(root, "project", "a", "b"), encoding: "utf8" });
    const inside = spawnSync("bash", [bin, "analyse", ".", "--config", "cfg.yaml", ...flags], { cwd: join(root, "project"), encoding: "utf8" });

    assert.equal(nested.status, 0, nested.stderr);
    assert.deepEqual(JSON.parse(nested.stdout).findings, JSON.parse(inside.stdout).findings);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// A different launch directory must preserve reviewed findings without including an unreviewed sibling file.
// Starts the CLI in a temporary project and removes the project after both baseline replays.
test("a marked project keeps its reviewed findings across launch directories", () => {
  const parent = mkdtempSync(join(tmpdir(), "gruff-ts-reviewed-"));
  try {
    const project = join(parent, "sample");
    const source = join(project, "src");
    mkdirSync(join(source, ".git"), { recursive: true });
    writeFileSync(join(project, "package.json"), '{"name":"local-sample","private":true}');
    writeFileSync(join(source, "sample.ts"), "export function example() { return 1; }\n");
    const analyse = [join(REPO_ROOT, "bin/gruff-ts"), "analyse", "--format", "json", "--fail-on", "none"];
    execFileSync("bash", [...analyse, "--generate-baseline", "reviewed.json", "src/sample.ts"], { cwd: project });
    writeFileSync(join(project, "sibling.ts"), "export function sibling() { return 2; }\n");
    for (const [cwd, ...operands] of [[parent, "sample/reviewed.json", "sample/src/sample.ts"], [source, "../reviewed.json"]] as const) {
      const stdout = execFileSync("bash", [...analyse, "--baseline", ...operands], { cwd, encoding: "utf8" });
      const { baseline } = JSON.parse(stdout) as { baseline: { path: string; entries: number; unchangedFindings: number; newFindings: number } };
      assert.equal(baseline.path, "reviewed.json");
      assert.ok(baseline.entries > 0);
      assert.equal(baseline.unchangedFindings, baseline.entries);
      assert.equal(baseline.newFindings, 0);
    }
  } finally {
    rmSync(parent, { recursive: true, force: true });
  }
});

// A baseline path typed two levels inside the project names the project's own file, for writing and for reading. Read
// against the project root it named a file above the project: the write landed there and the read never found it.
// Stable contract: the launch directory never changes which baseline file a run writes or reads.
// Spawns the built binary twice inside a fresh temporary directory, which is removed again whether an assertion threw
// or not.
test("typed baseline paths are read from the launch directory", () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-ts-baseline-launch-"));
  try {
    const project = join(root, "outer", "project");
    mkdirSync(join(project, "a", "b"), { recursive: true });
    writeFileSync(join(project, "probe.ts"), "export function probe(rx: number): number {\n  return rx + rx;\n}\n");
    const bin = join(REPO_ROOT, "bin/gruff-ts");
    const nested = join(project, "a", "b");
    const baselineFile = join("..", "..", "base.json");

    const generated = spawnSync("bash", [bin, "analyse", "../..", "--no-config", "--fail-on", "none", "--generate-baseline", baselineFile], { cwd: nested, encoding: "utf8" });
    const applied = spawnSync("bash", [bin, "analyse", "../..", "--no-config", "--fail-on", "none", "--format", "json", "--baseline", baselineFile], { cwd: nested, encoding: "utf8" });

    assert.equal(generated.status, 0, generated.stderr);
    assert.equal(existsSync(join(project, "base.json")), true);
    assert.equal(existsSync(join(root, "base.json")), false);
    assert.equal(applied.status, 0, applied.stderr);
    assert.deepEqual((JSON.parse(applied.stdout) as { baseline: { applied: boolean; path?: string } }).baseline.path, "base.json");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// Two targets named from a sibling directory have no root inside the launch directory. The JSON caller must get one
// run-invalidating target-error diagnostic and no findings with exit 2, not a throw while the report renders.
// Spawns the built binary twice in a fresh temporary directory, removed again whether an assertion threw or not.
test("several targets outside the launch directory are refused with a target-error envelope", () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-ts-targets-"));
  try {
    for (const directory of ["launch", "a", "b"]) {
      mkdirSync(join(root, directory));
    }
    writeFileSync(join(root, "a", "one.ts"), "export const one = 1;\n");
    writeFileSync(join(root, "b", "two.ts"), "export const two = 2;\n");
    const bin = join(REPO_ROOT, "bin/gruff-ts");
    const flags = ["--no-config", "--no-baseline", "--format", "json"];

    const refused = spawnSync("bash", [bin, "analyse", "../a", "../b", ...flags], { cwd: join(root, "launch"), encoding: "utf8" });
    assert.equal(refused.status, 2, refused.stderr);
    const report = JSON.parse(refused.stdout) as { diagnostics: { type: string; invalidatesRun: boolean }[]; findings: unknown[] };
    assert.deepEqual(report.diagnostics.map((diagnostic) => diagnostic.type), ["target-error"]);
    assert.equal(report.diagnostics[0]?.invalidatesRun, true);
    assert.deepEqual(report.findings, []);

    const single = spawnSync("bash", [bin, "analyse", "../a", "--fail-on", "none", ...flags], { cwd: join(root, "launch"), encoding: "utf8" });
    assert.equal(single.status, 0, single.stderr);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// Migrating a 0.5 baseline onto itself, under the default name or any other, must be refused with one baseline-error
// diagnostic and exit 2, like every other port, and must leave the 0.5 file byte-identical for a retreat.
// Spawns the built binary twice in a fresh temporary directory, removed again whether an assertion threw or not.
test("an in-place baseline migration is refused with a baseline-error envelope, not a crash", () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-ts-in-place-"));
  try {
    writeFileSync(join(root, "probe.ts"), "export const probe = 1;\n");
    const legacy = `${JSON.stringify({ schemaVersion: "gruff.baseline.v1", entries: [] }, null, 2)}\n`;
    const bin = join(REPO_ROOT, "bin/gruff-ts");

    for (const name of ["gruff-baseline.json", "reviewed.json"]) {
      writeFileSync(join(root, name), legacy);
      const run = spawnSync("bash", [bin, "analyse", ".", "--no-config", "--format", "json", "--migrate-baseline", name, "--generate-baseline", name], { cwd: root, encoding: "utf8" });
      assert.equal(run.status, 2, run.stderr);
      const report = JSON.parse(run.stdout) as { diagnostics: { type: string }[] };
      assert.deepEqual(report.diagnostics.map((diagnostic) => diagnostic.type), ["baseline-error"], name);
      assert.equal(readFileSync(join(root, name), "utf8"), legacy, name);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// npm installs the scoped package at node_modules/@blundergoat/gruff-ts and hoists tsx to node_modules/tsx, two
// levels above the package. The launcher must find it there when run from a directory that is not the installing
// project, where a bare `tsx` import has nothing to resolve against. The test writes that layout into a fresh
// temporary directory, links the real tsx in, spawns the launcher, and removes the directory whether an assertion threw
// or not.
test("the launcher finds a hoisted tsx for a scoped install run from another directory", () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-ts-scoped-"));
  // The launch directory is a sibling temporary directory, so no node_modules above it can resolve a bare `tsx`.
  const elsewhere = mkdtempSync(join(tmpdir(), "gruff-ts-elsewhere-"));
  try {
    const packageDir = join(root, "node_modules", "@blundergoat", "gruff-ts");
    mkdirSync(join(packageDir, "bin"), { recursive: true });
    mkdirSync(join(packageDir, "src"), { recursive: true });
    copyFileSync(join(REPO_ROOT, "bin/gruff-ts"), join(packageDir, "bin", "gruff-ts"));
    copyFileSync(join(REPO_ROOT, "bin/gruff-ts.mjs"), join(packageDir, "bin", "gruff-ts.mjs"));
    copyFileSync(join(REPO_ROOT, "tsconfig.json"), join(packageDir, "tsconfig.json"));
    writeFileSync(join(packageDir, "src", "cli.ts"), "const marker: string = \"scoped-launch-ok\";\nconsole.log(marker);\n");
    symlinkSync(join(REPO_ROOT, "node_modules", "tsx"), join(root, "node_modules", "tsx"));

    const run = spawnSync("bash", [join(packageDir, "bin", "gruff-ts")], { cwd: elsewhere, encoding: "utf8" });
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.stdout.trim(), "scoped-launch-ok");
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(elsewhere, { recursive: true, force: true });
  }
});

// Fixture for the SARIF render test. Hoisted out of the test body so the test reaches its first
// assertion within the setup-bloat threshold; the fixture data itself is non-trivial because it
// encodes the cross-pillar coverage SARIF must round-trip.
const SARIF_FIXTURE_REPORT: AnalysisReport = {
  schemaVersion: "gruff.analysis.v3",
  tool: { name: "gruff-ts", version: "0.1.0-test" },
  run: { projectRoot: "/tmp/project", format: "sarif", failOn: "none", generatedAt: "2026-05-15T00:00:00.000Z" },
  summary: { advisory: 1, warning: 1, error: 1, total: 3 },
  paths: { analysedFiles: 1, scanned: ["src/bad.ts"], ignoredPaths: [], skipped: [], missingPaths: [] },
  diagnostics: [],
  suppressions: [],
  findings: [
    { ruleId: "security.eval-call", message: "Avoid eval().", filePath: "./src\\bad.ts", line: 7, endLine: 10, column: 3, severity: "error", pillar: "security", secondaryPillars: ["sensitive-data"], tier: "v0.1", confidence: "high", symbol: "run", remediation: "Use a dispatch table.", metadata: { target: "eval" }, fingerprint: "abc123", stableIdentity: "stable-abc123" },
    { ruleId: "waste.console-log", message: "Avoid console logging.", filePath: "src\\warn.ts", line: 8, severity: "warning", pillar: "maintainability", secondaryPillars: [], tier: "v0.1", confidence: "high", metadata: {}, fingerprint: "def456", stableIdentity: "stable-def456" },
    { ruleId: "docs.missing-public-doc", message: "Document public exports.", filePath: "./src/docs.ts", line: 9, severity: "advisory", pillar: "documentation", secondaryPillars: [], tier: "v0.1", confidence: "medium", metadata: { exported: true }, fingerprint: "ghi789", stableIdentity: "stable-ghi789" },
  ],
  score: {
    composite: 91,
    grade: "A",
    evaluatedFiles: 10,
    clusters: [],
    ruleAttribution: [],
    scoredPillars: ["security"],
    pillars: [{ pillar: "security", applicable: true, score: 91, grade: "A", penalty: 9, findings: 1 }],
    topOffenders: [{ filePath: "src/bad.ts", score: 91, penalty: 9, findings: 1 }],
  },
};

test("sarif report renders code scanning contract without mutating native json schema", () => {
  const report = SARIF_FIXTURE_REPORT;
  const beforeSarif = JSON.stringify(report);
  const payload = JSON.parse(renderReport(report, "sarif"));
  assert.equal(JSON.stringify(report), beforeSarif);
  const rules = payload.runs[0].tool.driver.rules as Array<{
    id: string;
    name: string;
    shortDescription: { text: string };
    fullDescription: { text: string };
    help: { text: string };
    properties: Record<string, unknown>;
  }>;
  const descriptors = ruleDescriptors();
  const ruleIds = rules.map((rule) => rule.id);
  const results = payload.runs[0].results;
  const result = results[0];
  const evalDescriptor = descriptors.find((descriptor) => descriptor.ruleId === "security.eval-call");
  const evalRule = rules.find((rule) => rule.id === "security.eval-call");

  assert.equal(payload.version, "2.1.0");
  assert.equal(payload.runs[0].tool.driver.name, "gruff-ts");
  assert.equal(payload.runs[0].tool.driver.semanticVersion, "0.1.0-test");
  assert.deepEqual(ruleIds, [...ruleIds].sort());
  assert.deepEqual(ruleIds, descriptors.map((descriptor) => descriptor.ruleId));
  assert.ok(evalDescriptor);
  assert.ok(evalRule);
  assert.equal(evalRule.name, evalDescriptor.ruleId);
  assert.equal(evalRule.shortDescription.text, evalDescriptor.description);
  assert.equal(evalRule.fullDescription.text, evalDescriptor.description);
  assert.equal(evalRule.help.text, evalDescriptor.remediation);
  assert.equal(evalRule.properties.pillar, evalDescriptor.pillar);
  assert.equal(evalRule.properties.defaultSeverity, evalDescriptor.severity);
  assert.equal(evalRule.properties.confidence, evalDescriptor.confidence);
  // SARIF publishes the registry's default rather than a fixed stamp, so a rule turned off by default would say so here.
  assert.equal(evalRule.properties.defaultEnabled, evalDescriptor.isEnabledByDefault !== false);
  rules.forEach((rule) => {
    assert.equal(rule.properties.defaultEnabled, ruleDefaultEnabled(rule.id), `${rule.id} SARIF defaultEnabled`);
  });
  results.forEach((sarifResult: SarifResult) => {
    assert.equal(rules[sarifResult.ruleIndex ?? -1]?.id ?? sarifResult.ruleId, sarifResult.ruleId);
    assert.equal(typeof sarifResult.partialFingerprints?.gruffFingerprint, "string");
    assert.equal("primary" in (sarifResult.partialFingerprints ?? {}), false);
    assert.equal("codeFlows" in sarifResult, false);
    assert.equal("threadFlows" in sarifResult, false);
    assert.equal("fixes" in sarifResult, false);
    assert.equal("relatedLocations" in sarifResult, false);
    assert.equal("suppressions" in sarifResult, false);
  });
  assert.equal(result.ruleId, "security.eval-call");
  assert.equal(result.ruleIndex, ruleIds.indexOf("security.eval-call"));
  assert.equal(result.level, "error");
  assert.equal(result.message.text, "Avoid eval().");
  assert.equal(result.locations[0].physicalLocation.artifactLocation.uri, "src/bad.ts");
  const expectedStartLine = 7;
  const expectedStartColumn = 3;
  const expectedEndLine = 10;
  assert.equal(result.locations[0].physicalLocation.region.startLine, expectedStartLine);
  assert.equal(result.locations[0].physicalLocation.region.startColumn, expectedStartColumn);
  assert.equal(result.locations[0].physicalLocation.region.endLine, expectedEndLine);
  // Code scanning groups alerts by the ratified durable identity, not by the line-bearing fingerprint.
  assert.equal(result.partialFingerprints.gruffFingerprint, findingIdentities(SARIF_FIXTURE_REPORT.findings.slice(0, 1))[0]?.identity);
  assert.equal(result.properties.severity, "error");
  assert.equal(result.properties.pillar, "security");
  assert.deepEqual(result.properties.secondaryPillars, ["sensitive-data"]);
  assert.equal(result.properties.symbol, "run");
  assert.equal(result.properties.remediation, "Use a dispatch table.");
  assert.equal(result.properties.metadata.target, "eval");
  assert.equal(results[1].level, "warning");
  assert.equal(results[1].locations[0].physicalLocation.artifactLocation.uri, "src/warn.ts");
  assert.equal(results[1].properties.severity, "warning");
  assert.deepEqual(results[1].properties.metadata, {});
  assert.equal(results[2].level, "note");
  assert.equal(results[2].locations[0].physicalLocation.artifactLocation.uri, "src/docs.ts");
  assert.equal(results[2].properties.severity, "advisory");
  assert.equal(payload.runs[0].properties.gruffSchemaVersion, "gruff.analysis.v3");
  assert.equal(payload.runs[0].properties.generatedAt, "2026-05-15T00:00:00.000Z");
  const expectedScore = 91;
  assert.equal(payload.runs[0].properties.score, expectedScore);
  assert.equal(payload.runs[0].properties.grade, "A");
  assert.equal(JSON.parse(renderReport(report, "json")).schemaVersion, "gruff.analysis.v3");
  assert.equal(JSON.stringify(report), beforeSarif);
});

test("machine renderers escape SARIF URIs and GitHub annotation properties", () => {
  const [baseFinding] = SARIF_FIXTURE_REPORT.findings;
  assert.ok(baseFinding);
  const report: AnalysisReport = {
    ...SARIF_FIXTURE_REPORT,
    findings: [
      {
        ...baseFinding,
        ruleId: "docs.rule,with:colon",
        filePath: "./src/path with #hash,comma%.ts",
      },
    ],
  };

  const sarif = JSON.parse(renderReport(report, "sarif"));
  const github = renderReport(report, "github");
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, "src/path%20with%20%23hash%2Ccomma%25.ts");
  assert.match(github, /^::error file=src\/path with #hash%2Ccomma%25.ts,line=7,title=docs\.rule%2Cwith%3Acolon::Avoid eval\(\)\.$/);
});

type SarifResult = {
  ruleId: string;
  ruleIndex?: number;
  // Absent for a sensitive result, which has no durable identity to publish.
  partialFingerprints?: { gruffFingerprint: unknown } & Record<string, unknown>;
  properties?: { pillar?: string };
  locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }>;
};

// Checks sarifResult's gruffFingerprint policy and uses rules as the indexed catalogue for rule identity.
// A resolved ruleIndex must agree with ruleId; missing or out-of-range indices fall back to ruleId and pass this check.
// Returns nothing after checking that the first URI has no leading ./ and contains no backslash. A missing URI passes as an empty string.
function assertSarifResultShape(rules: Array<{ id: string }>, sarifResult: SarifResult): void {
  // Sensitive results must have an undefined gruffFingerprint value. Other results must provide a string.
  const isSensitive = sarifResult.ruleId.startsWith("sensitive-data.") || sarifResult.properties?.pillar === "sensitive-data";
  assert.equal(typeof sarifResult.partialFingerprints?.gruffFingerprint, isSensitive ? "undefined" : "string");
  const indexedRule = typeof sarifResult.ruleIndex === "number" ? rules[sarifResult.ruleIndex] : undefined;
  assert.equal(indexedRule?.id ?? sarifResult.ruleId, sarifResult.ruleId);
  const uri = sarifResult.locations[0]?.physicalLocation.artifactLocation.uri ?? "";
  assert.equal(uri.startsWith("./"), false);
  assert.equal(uri.includes("\\"), false);
}

test("analyse CLI emits parseable sarif for both format syntaxes", () => {
  ([
    ["--format", "sarif"],
    ["--format=sarif"],
  ] as const).forEach((formatArgs) => {
    const output = execFileSync("./bin/gruff-ts", ["analyse", "fixtures/sample.ts", ...formatArgs, "--fail-on=none", "--no-config", "--no-baseline"], { encoding: "utf8" });
    const payload = JSON.parse(output);
    const rules = payload.runs[0].tool.driver.rules;
    const ruleIds = rules.map((rule: { id: string }) => rule.id);
    const results = payload.runs[0].results;

    assert.equal(payload.version, "2.1.0");
    assert.equal(payload.runs.length, 1);
    assert.equal(payload.runs[0].tool.driver.name, "gruff-ts");
    assert.equal(payload.runs[0].tool.driver.semanticVersion, VERSION);
    assert.deepEqual(ruleIds, [...ruleIds].sort());
    assert.equal(results.length > 0, true);
    results.forEach((sarifResult: SarifResult) => assertSarifResultShape(rules, sarifResult));
  });
});

test("sarif fail-on preserves error exit behavior", () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ts-sarif-fail-on-"));
  try {
    const target = join(dir, "bad.ts");
    writeFileSync(
      target,
      `export function run(source: string): unknown {
  return eval(source);
}
`,
    );

    const result = spawnSync("./bin/gruff-ts", ["analyse", target, "--format", "sarif", "--fail-on", "error", "--no-config", "--no-baseline"], { encoding: "utf8" });
    assert.equal(result.status, 1);
    assert.equal(result.stderr, "");
    const payload = JSON.parse(result.stdout);
    assert.equal(payload.version, "2.1.0");
    assert.equal(payload.runs[0].results.some((sarifResult: { ruleId?: string }) => sarifResult.ruleId === "security.eval-call"), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Fixture for the HTML render test. Hoisted out of the test body to keep setup-bloat under
// threshold; the fixture intentionally embeds HTML metacharacters that the renderer must escape.
const ESCAPING_FIXTURE_REPORT: AnalysisReport = {
  schemaVersion: "gruff.analysis.v3",
  tool: { name: "gruff-ts", version: "0.1.0-test<script>" },
  run: { projectRoot: "/tmp/project", format: "html", failOn: "none", generatedAt: "2026-05-15T00:00:00.000Z" },
  summary: { advisory: 0, warning: 1, error: 1, total: 2 },
  paths: { analysedFiles: 1, scanned: ["src/<bad>.ts"], ignoredPaths: [], skipped: [], missingPaths: [] },
  diagnostics: [],
  suppressions: [],
  findings: [
    { ruleId: "docs.<script>", message: "Message with <script>alert(1)</script>", filePath: "src/<bad>.ts", line: 7, severity: "warning", pillar: "documentation", secondaryPillars: [], tier: "v0.1", confidence: "high", symbol: "badSymbol", metadata: {}, fingerprint: "abc123", stableIdentity: "stable-abc123" },
    { ruleId: "complexity.cyclomatic", message: "Function has cyclomatic complexity 12.", filePath: "src/Complex.ts", line: 11, severity: "error", pillar: "complexity", secondaryPillars: [], tier: "v0.1", confidence: "high", symbol: "run", metadata: {}, fingerprint: "def456", stableIdentity: "stable-def456" },
  ],
  score: {
    composite: 82.5,
    grade: "B",
    evaluatedFiles: 10,
    clusters: [],
    ruleAttribution: [],
    scoredPillars: ["documentation"],
    pillars: [{ pillar: "documentation", applicable: true, score: 84, grade: "B", penalty: 16, findings: 1 }],
    topOffenders: [{ filePath: "src/<bad>.ts", score: 88, penalty: 16, findings: 1 }],
  },
};

test("html report uses dashboard parity anchors and escapes values", () => {
  const rendered = renderReport(ESCAPING_FIXTURE_REPORT, "html");

  ["paper", "masthead", "wordmark", "verdict", "grade-stamp", "pillar-grid", "offender-list", "chart-section", "finding"].forEach((anchor) => {
    assert.match(rendered, new RegExp(`class="${anchor}`));
  });
  assert.match(rendered, /gruff-ts/);
  assert.match(rendered, /inspected for human sign-off/);
  assert.match(rendered, /src\/&lt;bad&gt;\.ts/);
  assert.match(rendered, /docs\.&lt;script&gt;/);
  assert.match(rendered, /Message with &lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.equal(rendered.includes("0.1.0-test<script>"), false);
  assert.equal(rendered.includes("src/<bad>.ts"), false);
  assert.equal(rendered.includes("<script>alert(1)</script>"), false);
});

test("html report renders canonical 7-column Pillars table matching text/json shape", () => {
  const rendered = renderReport(ESCAPING_FIXTURE_REPORT, "html");
  const pillarsMatch = rendered.match(/<section class="pillars">[\s\S]*?<\/section>/);
  assert.ok(pillarsMatch, "pillars section not found");
  const section = pillarsMatch[0];

  assert.match(section, /<h2 class="section-head">Pillars\s/);
  assert.match(section, /<table class="pillar-table">/);
  assertHtmlPillarHeaders(section);

  const rows = parseHtmlPillarRows(section);
  assert.ok(rows.length > 0, "no pillar rows rendered");
  assertHtmlPillarRowsSorted(rows);
  assertHtmlPillarScoresWellFormed(rows);
});

// Parsed shape of one row from the HTML pillar table. Cells may legitimately be undefined if the
// renderer omits decoration spans, so the typed shape mirrors that uncertainty rather than coerce.
interface ParsedHtmlPillarRow {
  pillar: string | undefined;
  grade: string | undefined;
  score: string | undefined;
  findings: number;
  advisory: number;
  warning: number;
  error: number;
}

const pillarHeaderColumns = ["pillar", "grade", "score", "findings", "advisory", "warning", "error"] as const;

/**
 * Confirms every required pillar header is present in the canonical cross-port order.
 * The first header has no class attribute. The remaining headers carry class="num".
 *
 * @param section - HTML of the pillars section; the test fails unless every column header is present and its plain-text headers read in order
 * @returns nothing. It checks the header markup and order with assertions.
 */
function assertHtmlPillarHeaders(section: string): void {
  pillarHeaderColumns.forEach((header, index) => {
    const numericColumnAttribute = index === 0 ? "" : ' class="num"';
    assert.match(section, new RegExp(`<th scope="col"${numericColumnAttribute}>${header}</th>`));
  });
  const headerOrder = [...section.matchAll(/<th[^>]*>([^<]+)<\/th>/g)].map((entry) => entry[1]);
  assert.deepEqual(headerOrder, [...pillarHeaderColumns]);
}

/**
 * Extracts the body rows from the HTML pillar section into a typed shape so individual
 * assertions only reference field names, never regex group indices.
 *
 * @param section - HTML of the report's pillars section, whose first table row is the header
 * @returns a row per matched table row after the first, from its cells in order; a skipped cell shifts values left, missing ones are undefined or NaN
 */
function parseHtmlPillarRows(section: string): ParsedHtmlPillarRow[] {
  const rowMatches = [...section.matchAll(/<tr>(?:(?!<\/?thead).)*?<\/tr>/g)].slice(1);
  return rowMatches.map((entry) => {
    const cells = [...entry[0].matchAll(/<td[^>]*>(?:<span[^>]*>)?([^<]+)(?:<\/span>)?<\/td>/g)].map((cell) => cell[1]);
    return {
      pillar: cells[0],
      grade: cells[1],
      score: cells[2],
      findings: Number(cells[3]),
      advisory: Number(cells[4]),
      warning: Number(cells[5]),
      error: Number(cells[6]),
    };
  });
}

/**
 * Verifies the cross-port sort contract. Larger finding counts come first, with ascending pillar names so that ties have a deterministic order.
 *
 * @param rows - parsed HTML pillar rows in rendered order; the test fails at the first neighbouring pair out of order
 * @returns Nothing. Checks adjacent rows, treating missing pillar names as empty strings. Fewer than two rows require no comparison.
 */
function assertHtmlPillarRowsSorted(rows: ParsedHtmlPillarRow[]): void {
  for (let i = 1; i < rows.length; i += 1) {
    const previous = rows[i - 1];
    const current = rows[i];
    assert.ok(previous && current);
    if (previous.findings === current.findings) {
      assert.ok((previous.pillar ?? "") <= (current.pillar ?? ""), `pillar sort broken at ${current.pillar}`);
    } else {
      assert.ok(previous.findings > current.findings, `findings sort broken at ${current.pillar}`);
    }
  }
}

/**
 * Check the text shown in the score column of each supplied pillar row.
 *
 * @param rows - parsed HTML pillar rows; the test fails unless every score is digits, a point and exactly two digits
 * @returns Nothing. Fails on a missing or malformed score. An empty row list makes no assertions.
 */
function assertHtmlPillarScoresWellFormed(rows: ParsedHtmlPillarRow[]): void {
  rows.forEach((row) => {
    assert.match(row.score ?? "", /^\d+\.\d{2}$/);
  });
}

test("markdown report renders canonical 7-column Pillars table matching cross-port shape", () => {
  const rendered = renderReport(ESCAPING_FIXTURE_REPORT, "markdown");

  assert.match(rendered, /^# gruff-ts report$/m);
  assert.match(rendered, /^## Pillars$/m);
  assert.match(rendered, /^\| Pillar \| Grade \| Score \| Findings \| Advisory \| Warning \| Error \|$/m);
  assert.match(rendered, /^\| --- \| --- \| ---: \| ---: \| ---: \| ---: \| ---: \|$/m);

  // Pillars block must appear before the per-finding bullet list so CI/PR previews see it first.
  const pillarsHeadingIndex = rendered.indexOf("## Pillars");
  const firstFindingIndex = rendered.indexOf("- `");
  assert.ok(pillarsHeadingIndex > 0, "Pillars heading missing");
  assert.ok(firstFindingIndex > 0, "no findings rendered");
  assert.ok(pillarsHeadingIndex < firstFindingIndex, "Pillars block should precede the findings list");

  const parsedRows = parseMarkdownPillarRows(rendered);
  assert.ok(parsedRows.length > 0, "no pillar rows rendered");
  parsedRows.forEach((row) => {
    assert.match(row.score, /^\d+\.\d{2}$/, `score should be 2-decimal: ${row.score}`);
    assert.match(row.grade, /^[A-F]$/, `grade should be a single letter: ${row.grade}`);
  });
  assertPillarSortOrder(parsedRows);

  // Every applicable pillar surfaces, including those with zero findings (clean rows render A/100.00).
  const cleanPillarRow = parsedRows.find((row) => row.pillar === "size");
  assert.ok(cleanPillarRow, "clean pillar row missing");
  assert.equal(cleanPillarRow.grade, "A");
  assert.equal(cleanPillarRow.score, "100.00");
  assert.equal(cleanPillarRow.findings, 0);
});

// Shape of one parsed row used by the markdown table test. Kept narrow because the test only
// validates the cross-port column contract; the renderer is the source of truth for everything
// else (e.g. whitespace, decoration).
interface ParsedMarkdownPillarRow {
  pillar: string;
  grade: string;
  score: string;
  findings: number;
  advisory: number;
  warning: number;
  error: number;
}

// Parses pipe-prefixed lines after the pillar separator in the rendered Markdown report for row assertions.
// Returns rows before the next double newline or the end of the report. It returns an empty array if no captured line starts with a pipe.
// Asserts that the required pillar separator is present.
function parseMarkdownPillarRows(rendered: string): ParsedMarkdownPillarRow[] {
  const tableMatch = rendered.match(/\| --- \| --- \| ---: \| ---: \| ---: \| ---: \| ---: \|\n([\s\S]*?)(?:\n\n|$)/);
  assert.ok(tableMatch, "pillar data rows not found");
  const dataRows = (tableMatch[1] ?? "").split("\n").filter((line) => line.startsWith("|"));
  return dataRows.map(parseMarkdownPillarRow);
}

// Parses line from the Markdown pillar table into text fields and numeric counts for assertions.
// Returns empty strings for missing text cells, zero for missing or blank counts and NaN for counts that cannot be converted to numbers.
function parseMarkdownPillarRow(line: string): ParsedMarkdownPillarRow {
  const cells = line.split("|").slice(1, -1).map((cell) => cell.trim());
  const [pillar = "", gradeText = "", score = "", findings = "0", advisory = "0", warning = "0", error = "0"] = cells;
  return {
    pillar,
    grade: gradeText,
    score,
    findings: Number(findings),
    advisory: Number(advisory),
    warning: Number(warning),
    error: Number(error),
  };
}

/**
 * Validates the cross-port sort contract: findings DESC, then pillar ASC.
 *
 * @param rows - parsed markdown pillar rows in rendered order; the test fails at the first neighbouring pair out of order
 * @returns nothing. Asserts the sort order of neighboring rows and makes no pairwise checks for fewer than two rows.
 */
function assertPillarSortOrder(rows: ParsedMarkdownPillarRow[]): void {
  for (let i = 1; i < rows.length; i += 1) {
    const previous = rows[i - 1];
    const current = rows[i];
    assert.ok(previous && current);
    if (previous.findings === current.findings) {
      assert.ok(previous.pillar <= current.pillar, `pillar sort broken at ${current.pillar}`);
    } else {
      assert.ok(previous.findings > current.findings, `findings sort broken at ${current.pillar}`);
    }
  }
}

test("html report rendering does not mutate json report output", () => {
  const report = analyseFixture(`export function process(value: string): string {
  return value;
}
`);
  const before = renderReport(report, "json");

  renderReport(report, "html");

  assert.equal(renderReport(report, "json"), before);
  assert.match(before, /"schemaVersion": "gruff\.analysis\.v3"/);
});

test("report command ignores default baselines", () => {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-ts-report-baseline-"));
  try {
    writeFileSync(
      join(projectRoot, "bad.ts"),
      `export function unsafe(input: string): unknown {
  return eval(input);
}
`,
    );
    execFileSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), "analyse", ".", "--generate-baseline", "gruff-baseline.json", "--fail-on=none", "--no-config"], { cwd: projectRoot, encoding: "utf8" });
    const output = execFileSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), "report", ".", "--format=json", "--fail-on=none", "--no-config"], { cwd: projectRoot, encoding: "utf8" });
    const report = JSON.parse(output) as AnalysisReport;
    assert.equal(report.baseline, undefined);
    assert.equal(report.findings.some((finding) => finding.ruleId === "security.eval-call"), true);
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

// ADR-006 contract: `analyse` text names a discovered baseline and its source, and `--no-baseline` declines it.
// Side effects: writes a temporary project, spawns the CLI three times inside it, then removes it.
test("analyse text names a discovered default baseline and --no-baseline declines it", () => {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-ts-discovered-baseline-"));
  const cli = join(REPO_ROOT, "bin/gruff-ts");
  try {
    writeFileSync(join(projectRoot, "bad.ts"), "export function unsafe(input: string): unknown {\n  return eval(input);\n}\n");
    execFileSync("bash", [cli, "analyse", ".", "--fail-on=none", "--no-config", "--generate-baseline", "gruff-baseline.json"], { cwd: projectRoot, encoding: "utf8" });

    const applied = execFileSync("bash", [cli, "analyse", ".", "--fail-on=none", "--no-config"], { cwd: projectRoot, encoding: "utf8" });
    assert.match(applied, /Baseline: default gruff-baseline\.json; suppressed \d+ findings?/);
    const declinedOutput = execFileSync("bash", [cli, "analyse", ".", "--fail-on=none", "--no-config", "--format=json", "--no-baseline"], { cwd: projectRoot, encoding: "utf8" });
    const declined = JSON.parse(declinedOutput) as AnalysisReport;
    assert.equal(declined.findings.some((finding) => finding.ruleId === "security.eval-call"), true);
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

// Spawns the CLI with args to check rejection of an invalid constrained value. The label identifies the case in assertion failures.
// Returns nothing. It asserts that status differs from zero and stderr contains the 'must be one of:' marker.
function assertConstrainedValueRejected(label: string, args: string[]): void {
  const result = spawnSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), ...args], { encoding: "utf8" });
  assert.notEqual(result.status, 0, `${label} must fail fast`);
  assert.equal(result.stderr.includes("must be one of:"), true, `${label} must name the accepted values`);
}

test("constrained option values fail fast as usage errors naming the accepted set", () => {
  assertConstrainedValueRejected("analyse --format", ["analyse", "--format", "bogus", "--no-config", "--no-baseline"]);
  assertConstrainedValueRejected("analyse --fail-on", ["analyse", "--fail-on", "bogus", "--no-config", "--no-baseline"]);
  assertConstrainedValueRejected("analyse --changed-scope", ["analyse", "--changed-scope", "bogus", "--no-config", "--no-baseline"]);
  assertConstrainedValueRejected("report --format", ["report", "--format", "bogus", "--no-config"]);
  assertConstrainedValueRejected("report --fail-on", ["report", "--fail-on", "bogus", "--no-config"]);
  assertConstrainedValueRejected("summary --fail-on", ["summary", "--fail-on", "bogus", "--no-config"]);
});

test("deep-scan CLI override accepts paired limits or off and rejects partial values", () => {
  for (const command of ["analyse", "hook", "report", "summary"]) {
    const invalid = spawnSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), command, "--deep-scan-budget", "100", "--no-config"], { encoding: "utf8" });
    assert.notEqual(invalid.status, 0, `${command} must reject an unpaired budget`);
    assert.match(invalid.stderr, /LINES:BYTES, or off/);
  }
});

test("valid constrained values and bare directory arguments keep working", () => {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-ts-valid-values-"));
  try {
    writeFileSync(join(projectRoot, "clean.ts"), "// File overview: valid-values fixture.\nexport const fine = 1;\n");
    const valid = spawnSync(
      "bash",
      [join(REPO_ROOT, "bin/gruff-ts"), "analyse", ".", "--format", "json", "--fail-on", "none", "--changed-scope", "file", "--no-config", "--no-baseline"],
      { cwd: projectRoot, encoding: "utf8" },
    );
    assert.equal(valid.status, 0);
    assert.equal(JSON.parse(valid.stdout).schemaVersion, "gruff.analysis.v3");

    // Family CLI contract: a bare directory operand means the whole subtree (dir equals dir/**).
    mkdirSync(join(projectRoot, "sub"), { recursive: true });
    writeFileSync(join(projectRoot, "sub", "nested.ts"), "// File overview: bare-directory fixture.\nexport function risky(input: string): unknown {\n  return eval(input);\n}\n");
    const bareDirRun = spawnSync(
      "bash",
      [join(REPO_ROOT, "bin/gruff-ts"), "analyse", "sub", "--format", "json", "--fail-on", "none", "--no-config", "--no-baseline"],
      { cwd: projectRoot, encoding: "utf8" },
    );
    assert.equal(bareDirRun.status, 0);
    const bareDirReport = JSON.parse(bareDirRun.stdout) as { findings: Array<{ ruleId: string; file: string }> };
    assert.equal(bareDirReport.findings.some((finding) => finding.ruleId === "security.eval-call" && finding.file === "sub/nested.ts"), true);
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

/*
 * Fixture purpose: the console catalogue is hand-written and the completion script is rendered from it, so a
 * command registered on the program and forgotten in the catalogue is invisible in both.
 * Stable contract: every registered command appears in the catalogue and in every shell completion script, so a
 * user who runs `gruff-ts` or presses tab sees the whole command surface.
 * Spawns the built binary four times to read what a user would actually see; it writes nothing and needs no fixture.
 */
test("every registered command appears in the catalogue and in every completion script", () => {
  // Commander keeps its own help command out of `commands`, so the catalogue's `help` row is added back here.
  const registered = [...buildProgram().commands.map((command) => command.name()), "help"].sort();
  const catalogue = execFileSync("./bin/gruff-ts", [], { encoding: "utf8", cwd: REPO_ROOT });
  const listed = catalogue
    .split("Available commands:")[1]
    ?.split("\n")
    .map((line) => line.trim().split(/\s+/u)[0])
    .filter((name) => name !== undefined && name.length > 0)
    .sort() ?? [];

  // check-ignore was registered and absent from this list, so nothing surfaced it to a user.
  assert.deepEqual(listed, registered);

  for (const shell of ["bash", "zsh", "fish"]) {
    const completion = execFileSync("./bin/gruff-ts", ["completion", shell], { encoding: "utf8", cwd: REPO_ROOT });

    // `help` is deliberately absent from completions; every other registered command must appear as an exact token.
    for (const command of registered.filter((name) => name !== "help")) {
      const escapedCommand = command.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const tokenPattern = new RegExp(`(?:^|[\\s'"(])${escapedCommand}(?:$|[\\s'":)])`, "m");
      assert.match(completion, tokenPattern, `${shell} completion omits exact token ${command}`);
    }
  }
});
