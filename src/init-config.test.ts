// Behavioural coverage for `gruff-ts init`: registry parity, enabled-state handling, and option defaults.
// These tests exercise the generated starter config a CLI user reviews before adopting the analyser.
// They also protect parser round-trips and the command's no-clobber contract for existing projects.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { loadConfig } from "./config.ts";
import { DEFAULT_CONFIG_FILE_NAME, DEFAULT_IGNORED_PATHS, RULE_OPTION_DEFAULTS, renderDefaultConfig, shouldPromptForInit } from "./init-config.ts";
import type { InitPromptContext } from "./init-config.ts";
import { ruleDescriptors } from "./rules.ts";
import { REPO_ROOT } from "./test-fixtures.ts";
import type { AnalysisOptions, Config } from "./types.ts";

test("renderDefaultConfig includes every descriptor rule id", () => {
  const yaml = renderDefaultConfig();
  assertDefaultConfigIncludesEveryDescriptor(yaml);
});

test("renderDefaultConfig seeds each rule's enabled state from its registry default", () => {
  const yaml = renderDefaultConfig();
  assertDefaultConfigOptInStates(yaml);
});

test("renderDefaultConfig emits threshold and severity only for rules with descriptor thresholds", () => {
  const yaml = renderDefaultConfig();
  assertDefaultConfigThresholdFields(yaml);
});

// A newly initialized project should see the shared family vocabulary and understand how this
// allowlist affects naming findings before it edits the generated YAML.
test("renderDefaultConfig explains and seeds the family abbreviation allowlist", () => {
  const generatedConfig = renderDefaultConfig();
  const expectedFamilyAbbreviationBlock = [
    "allowlists:",
    "  # Abbreviations listed here are accepted in identifiers without a naming finding.",
    "  # Replace this list with the short terms reviewers accept in this project.",
    "  acceptedAbbreviations:",
    "    - age",
    "    - app",
    "    - db",
    "    - fs",
    "    - id",
    "    - io",
    "    - key",
    "    - log",
    "    - max",
    "    - min",
    "    - now",
    "    - raw",
    "    - rx",
    "    - tx",
    "    - ui",
    "    - url",
  ].join("\n");

  assert.equal(generatedConfig.includes(expectedFamilyAbbreviationBlock), true);
});

test("renderDefaultConfig documents the exact class-file pair allowlist", () => {
  const generatedConfig = renderDefaultConfig();
  assert.match(generatedConfig, /acceptedClassFilePairs: \[focusModeTranscript:TranscriptFocusController\]/);
});

test("RULE_OPTION_DEFAULTS mirrors live optionNumber and optionBoolean call-site defaults", () => {
  // The init renderer hardcodes option defaults because RuleDescriptor only carries optionKeys,
  // not values. Drift between this table and the rule implementations would make `gruff-ts init`
  // produce subtly-wrong starter config; assert parity by parsing the call sites directly.
  const implementationSources = ["src/analyser.ts", "src/project-rules.ts"].map((path) => readFileSync(join(REPO_ROOT, path), "utf8")).join("\n");
  const implementationDefaults = parseOptionDefaults(implementationSources);
  assert.deepEqual(normalizeOptionDefaults(RULE_OPTION_DEFAULTS), implementationDefaults);
});

test("renderDefaultConfig seeds the tag rules' everyCallable switch on", () => {
  const generatedConfig = renderDefaultConfig();
  assert.match(generatedConfig, /\n {2}docs\.missing-param-tag:\n {4}enabled: true\n {4}options:\n {6}everyCallable: true\n/);
  assert.match(generatedConfig, /\n {2}docs\.missing-return-tag:\n {4}enabled: true\n {4}options:\n {6}everyCallable: true\n/);
});

// Guards the init contract: the generated allowlist must mirror the runtime defaults, so a fresh
// init cannot silently make a project stricter or looser than a zero-config scan. Reads the
// defaults through a throwaway filesystem directory that is removed afterward.
test("renderDefaultConfig seeds the same abbreviations as the runtime defaults", () => {
  const abbreviationsBlock = renderDefaultConfig().split("acceptedAbbreviations:")[1] ?? "";
  const generatedAbbreviations: string[] = [];
  for (const line of abbreviationsBlock.split("\n").slice(1)) {
    const entry = line.match(/^    - ([a-z0-9]+)$/)?.[1];
    if (!entry) {
      break;
    }
    generatedAbbreviations.push(entry);
  }
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-init-defaults-"));
  try {
    const defaults = loadConfig(projectRoot, { ...baseOptions(), shouldSkipConfig: true });
    assert.deepEqual([...generatedAbbreviations].sort(), [...defaults.acceptedAbbreviations].sort());
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

test("renderDefaultConfig round-trips through loadConfig with every rule registered", () => {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-init-"));
  try {
    writeFileSync(join(projectRoot, DEFAULT_CONFIG_FILE_NAME), renderDefaultConfig());
    const config = loadConfig(projectRoot, baseOptions());
    assertLoadedConfigContainsEveryRule(config.rules);
    assert.deepEqual(config.ignoredPaths, [...DEFAULT_IGNORED_PATHS]);
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

test("renderDefaultConfig seeds the cross-port agent-harness ignore globs and omits .github/", () => {
  const yaml = renderDefaultConfig();
  assert.deepEqual([...DEFAULT_IGNORED_PATHS], [
    ".agents/**",
    ".antigravitycli/**",
    ".claude/**",
    ".codex/**",
    ".goat-flow/**",
  ]);
  assert.match(
    yaml,
    /paths:\n(?:  #.*\n)+  ignore:\n    - "\.agents\/\*\*"\n    - "\.antigravitycli\/\*\*"\n    - "\.claude\/\*\*"\n    - "\.codex\/\*\*"\n    - "\.goat-flow\/\*\*"\n/,
  );
  assert.equal(yaml.includes(".github/"), false);
});

test("gruff-ts init writes the default config, refuses to overwrite, and respects --force", () => {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-init-cli-"));
  try {
    const firstRun = execFileSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), "init"], { cwd: projectRoot, encoding: "utf8" });
    const configPath = join(projectRoot, DEFAULT_CONFIG_FILE_NAME);
    assert.match(firstRun, new RegExp(`^Wrote .*${DEFAULT_CONFIG_FILE_NAME}\\n\\nNext: generate an adoption baseline with:\\n  gruff-ts analyse \\. --generate-baseline gruff-baseline\\.json --fail-on=none\\nThen gate new findings with:\\n  gruff-ts analyse \\. --baseline gruff-baseline\\.json --fail-on=advisory\\n$`));
    const firstContent = readFileSync(configPath, "utf8");
    assert.equal(firstContent, renderDefaultConfig());
    assert.match(firstContent, /# Recursive scans already respect \.gitignore/);
    assert.match(firstContent, /#   - "src\/generated\/\*\*"/);

    writeFileSync(configPath, "# user edits\n");
    const refused = spawnSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), "init"], { cwd: projectRoot, encoding: "utf8" });
    assert.equal(refused.status, 1, "second init must exit non-zero without --force");
    assert.equal(refused.stdout, "");
    assert.match(refused.stderr, /Refusing to overwrite existing config/);
    assert.equal(readFileSync(configPath, "utf8"), "# user edits\n", "second init must not touch the file");

    const overwritten = execFileSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), "init", "--force"], { cwd: projectRoot, encoding: "utf8" });
    assert.match(overwritten, new RegExp(`^Overwrote .*${DEFAULT_CONFIG_FILE_NAME}\\n\\nNext: generate an adoption baseline with:`));
    assert.equal(readFileSync(configPath, "utf8"), renderDefaultConfig());
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

// Reading a device may never end, and a config written to it would be lost. The null device stands in for an endless one.
test("gruff-ts init --force refuses a .gruff-ts.yaml that links to a device", { skip: process.platform === "win32" }, () => {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-init-device-"));
  try {
    symlinkSync("/dev/null", join(projectRoot, DEFAULT_CONFIG_FILE_NAME));
    const refused = spawnSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), "init", "--force"], { cwd: projectRoot, encoding: "utf8" });
    assert.equal(refused.status, 1);
    assert.equal(refused.stdout, "");
    assert.match(refused.stderr, /Refusing to overwrite .*\.gruff-ts\.yaml: it is not a regular file/);
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

test("gruff-ts init refuses to write .gruff-ts.yaml when a non-canonical supported config already exists", () => {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-init-precedence-"));
  try {
    const incumbentPath = join(projectRoot, ".gruff.yaml");
    writeFileSync(incumbentPath, "rules: {}\n");

    const refused = spawnSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), "init"], { cwd: projectRoot, encoding: "utf8" });
    assert.equal(refused.status, 1, "init must refuse so .gruff-ts.yaml does not silently take precedence");
    assert.equal(refused.stdout, "");
    assert.match(refused.stderr, /Refusing to overwrite existing config: .*\.gruff\.yaml/);
    assert.equal(existsSync(join(projectRoot, DEFAULT_CONFIG_FILE_NAME)), false, "must not create the higher-precedence file");
    assert.equal(readFileSync(incumbentPath, "utf8"), "rules: {}\n", "incumbent config must remain untouched");
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

test("renderDefaultConfig preserves passed paths.ignore entries as a block sequence", () => {
  const yaml = renderDefaultConfig([".agents/**", ".claude/**", "fixtures/**"]);
  assert.match(yaml, /paths:\n(?:  #.*\n)+  ignore:\n    - "\.agents\/\*\*"\n    - "\.claude\/\*\*"\n    - "fixtures\/\*\*"\n/);
});

test("gruff-ts init --force preserves the existing paths.ignore entries", () => {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-init-preserve-"));
  try {
    const configPath = join(projectRoot, DEFAULT_CONFIG_FILE_NAME);
    writeFileSync(configPath, renderDefaultConfig([".agents/**", ".goat-flow/**", "fixtures/**"]));

    const overwritten = execFileSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), "init", "--force"], { cwd: projectRoot, encoding: "utf8" });
    assert.match(overwritten, /^Overwrote /);

    const newContent = readFileSync(configPath, "utf8");
    assert.equal(newContent, renderDefaultConfig([".agents/**", ".goat-flow/**", "fixtures/**"]));
    assert.match(newContent, /  ignore:\n    - "\.agents\/\*\*"\n    - "\.goat-flow\/\*\*"\n    - "fixtures\/\*\*"/);
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

test("gruff-ts init --force preserves an explicit empty paths.ignore list", () => {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-init-preserve-empty-ignore-"));
  try {
    const configPath = join(projectRoot, DEFAULT_CONFIG_FILE_NAME);
    writeFileSync(configPath, renderDefaultConfig([]));

    const overwritten = execFileSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), "init", "--force"], { cwd: projectRoot, encoding: "utf8" });
    assert.match(overwritten, /^Overwrote /);

    const newContent = readFileSync(configPath, "utf8");
    assert.equal(newContent, renderDefaultConfig([]));
    assert.match(newContent, /  ignore: \[\]\n/);
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

test("gruff-ts init --force preserves paths.ignore from a pre-schemaVersion config", () => {
  // Regression: 0.2.0 introduced a required `schemaVersion:` field. Routing the preservation
  // read through the strict loader meant any older `.gruff-ts.yaml` (no schemaVersion) threw
  // ConfigLoadError, silently dropping the user's curated `paths.ignore` on init --force.
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-init-preserve-legacy-"));
  try {
    const configPath = join(projectRoot, DEFAULT_CONFIG_FILE_NAME);
    writeFileSync(configPath, "paths:\n  ignore:\n    - \"legacy/**\"\n    - \"vendored/**\"\n");

    const overwritten = execFileSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), "init", "--force"], { cwd: projectRoot, encoding: "utf8" });
    assert.match(overwritten, /^Overwrote /);

    const newContent = readFileSync(configPath, "utf8");
    assert.match(newContent, /schemaVersion: gruff-ts\.config\.v0\.1/);
    assert.match(newContent, /  ignore:\n    - "legacy\/\*\*"\n    - "vendored\/\*\*"/);
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

test("gruff-ts init --force preserves paths.ignore from a non-canonical supported config", () => {
  // Regression: the preservation gate previously checked only `.gruff-ts.yaml`, so projects whose
  // incumbent was `.gruff.yaml`/`.yml`/`.json` lost their curated ignore entries on `init --force`.
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-init-preserve-noncanonical-"));
  try {
    const incumbentPath = join(projectRoot, ".gruff.yaml");
    writeFileSync(incumbentPath, renderDefaultConfig([".agents/**", "fixtures/**"]));

    const overwritten = execFileSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), "init", "--force"], { cwd: projectRoot, encoding: "utf8" });
    assert.match(overwritten, new RegExp(`^Wrote .*${DEFAULT_CONFIG_FILE_NAME}`));

    const newContent = readFileSync(join(projectRoot, DEFAULT_CONFIG_FILE_NAME), "utf8");
    assert.match(newContent, /  ignore:\n    - "\.agents\/\*\*"\n    - "fixtures\/\*\*"/);
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

test("shouldPromptForInit returns true only when every gate passes", () => {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-prompt-"));
  try {
    assert.equal(shouldPromptForInit(promptContext(projectRoot)), true, "baseline missing-config case must prompt");

    writeFileSync(join(projectRoot, DEFAULT_CONFIG_FILE_NAME), "rules: {}\n");
    assert.equal(shouldPromptForInit(promptContext(projectRoot)), false, "existing config must suppress prompt");
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

test("shouldPromptForInit suppresses on every individual opt-out gate", () => {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-prompt-gates-"));
  try {
    assert.equal(shouldPromptForInit({ ...promptContext(projectRoot), isInteractionAllowed: false }), false);
    assert.equal(shouldPromptForInit({ ...promptContext(projectRoot), isOutputSuppressed: true }), false);
    assert.equal(shouldPromptForInit({ ...promptContext(projectRoot), shouldSkipConfig: true }), false);
    assert.equal(shouldPromptForInit({ ...promptContext(projectRoot), hasExplicitConfig: true }), false);
    assert.equal(shouldPromptForInit({ ...promptContext(projectRoot), isStdinTty: false }), false);
    assert.equal(shouldPromptForInit({ ...promptContext(projectRoot), isStdoutTty: false }), false);
    assert.equal(shouldPromptForInit({ ...promptContext(projectRoot), isStderrTty: false }), false);
    assert.equal(shouldPromptForInit({ ...promptContext(projectRoot), isMachineFormat: true }), false);
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

test("gruff-ts analyse --no-interaction skips the init prompt in a config-less project", () => {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-prompt-cli-"));
  try {
    writeFileSync(join(projectRoot, "sample.ts"), "export const value = 1;\n");
    const result = spawnSync(
      "bash",
      [join(REPO_ROOT, "bin/gruff-ts"), "--no-interaction", "analyse", "--fail-on=none", "--no-baseline", "."],
      { cwd: projectRoot, encoding: "utf8" },
    );
    assert.equal(result.status, 0, `analyse should succeed without prompting, stderr=${result.stderr}`);
    assert.equal(result.stderr.includes("Run 'gruff-ts init'"), false, "must not print the init prompt with --no-interaction");
    assert.equal(existsSync(join(projectRoot, DEFAULT_CONFIG_FILE_NAME)), false, "must not write a config when prompt is suppressed");
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

// Returns default analysis options for loadConfig tests; callers supply the project root separately.
function baseOptions(): AnalysisOptions {
  return { paths: ["."], shouldSkipConfig: false, format: "text", failOn: "none", shouldIncludeIgnored: false, changedScope: "symbol", shouldSkipBaseline: true };
}

// Returns an interactive, unsuppressed prompt-test context for the supplied project root, with no explicit config or opt-out.
function promptContext(projectRoot: string): InitPromptContext {
  return {
    projectRoot,
    shouldSkipConfig: false,
    hasExplicitConfig: false,
    isInteractionAllowed: true,
    isOutputSuppressed: false,
    isStdinTty: true,
    isStdoutTty: true,
    isStderrTty: true,
  };
}

// Returns nothing after checking for each registered rule's heading marker in the rendered YAML. A missing marker fails the test.
function assertDefaultConfigIncludesEveryDescriptor(yaml: string): void {
  for (const descriptor of ruleDescriptors()) {
    assert.equal(yaml.includes(`  ${descriptor.ruleId}:`), true, `missing rule entry for ${descriptor.ruleId}`);
  }
}

// Returns nothing after checking that each rule's explicit enabled value in the rendered YAML matches its catalogue default.
function assertDefaultConfigOptInStates(yaml: string): void {
  for (const descriptor of ruleDescriptors()) {
    const block = renderedRuleBlock(yaml, descriptor.ruleId);
    // A rule its descriptor turns off is seeded off, so a fresh init does not quietly turn it back on.
    assert.equal(renderedRuleField(block, "enabled"), String(descriptor.isEnabledByDefault !== false), `enabled mismatch for ${descriptor.ruleId}`);
  }
}

// Returns nothing after checking each rule block in the rendered YAML against its descriptor.
// Rules with numeric thresholds must render matching threshold and severity fields. Other rules must omit both.
function assertDefaultConfigThresholdFields(yaml: string): void {
  for (const descriptor of ruleDescriptors()) {
    const block = renderedRuleBlock(yaml, descriptor.ruleId);
    if (typeof descriptor.threshold === "number") {
      assert.equal(renderedRuleField(block, "threshold"), String(descriptor.threshold), `threshold mismatch for ${descriptor.ruleId}`);
      assert.equal(renderedRuleField(block, "severity"), descriptor.severity, `severity mismatch for ${descriptor.ruleId}`);
    } else {
      assert.equal(renderedRuleField(block, "threshold"), undefined, `unexpected threshold for ${descriptor.ruleId}`);
      assert.equal(renderedRuleField(block, "severity"), undefined, `unexpected severity for ${descriptor.ruleId}`);
    }
  }
}

// Returns nothing after asserting that the loaded rule overrides contain every registered rule with its descriptor's default enabled state.
function assertLoadedConfigContainsEveryRule(ruleOverrides: Config["rules"]): void {
  for (const descriptor of ruleDescriptors()) {
    const ruleOverride = ruleOverrides.get(descriptor.ruleId);
    assert.notEqual(ruleOverride, undefined, `loadConfig dropped ${descriptor.ruleId}`);
    assert.equal(ruleOverride?.enabled, descriptor.isEnabledByDefault !== false, `enabled state mismatch for ${descriptor.ruleId}`);
  }
}

// Returns the named rule's block from the supplied rendered YAML, including its heading; asserts if the rule marker is absent.
function renderedRuleBlock(yaml: string, ruleId: string): string {
  const marker = `  ${ruleId}:\n`;
  const start = yaml.indexOf(marker);
  assert.notEqual(start, -1, `no rendered block for ${ruleId}`);
  const bodyStart = start + marker.length;
  const nextRuleOffset = yaml.slice(bodyStart).search(/\n  [a-z-]+\.[a-z0-9-]+:\n/);
  const end = nextRuleOffset === -1 ? yaml.length : bodyStart + nextRuleOffset;
  return yaml.slice(start, end);
}

// Returns the text captured for key from the rendered block, or undefined when the field pattern does not match.
function renderedRuleField(block: string, key: string): string | undefined {
  const match = block.match(new RegExp(`^    ${key}:\\s*(\\S.*)$`, "m"));
  return match?.[1];
}

// Extracts numeric or boolean literal defaults from optionNumber and optionBoolean calls in rule source, using config or receiver.config.
// Returns a deterministic map by rule ID and option key, empty when no calls match.
function parseOptionDefaults(source: string): Map<string, Map<string, number | boolean>> {
  const usages = new Map<string, Map<string, number | boolean>>();
  for (const match of source.matchAll(/option(?:Number|Boolean)\((?:[A-Za-z_$][A-Za-z0-9_$]*\.)?config,\s*"([^"]+)",\s*"([^"]+)",\s*(-?\d+(?:\.\d+)?|true|false)\)/g)) {
    const ruleId = match[1] ?? "";
    const key = match[2] ?? "";
    const rawDefault = match[3] ?? "0";
    const defaultValue = rawDefault === "true" || rawDefault === "false" ? rawDefault === "true" : Number(rawDefault);
    const ruleDefaults = usages.get(ruleId) ?? new Map<string, number | boolean>();
    ruleDefaults.set(key, defaultValue);
    usages.set(ruleId, ruleDefaults);
  }
  return sortNestedMap(usages);
}

// Converts the readonly hardcoded table into the same Map<ruleId, Map<key, value>> shape so the
// drift assertion compares like-for-like with deepEqual.
function normalizeOptionDefaults(defaults: Readonly<Record<string, Readonly<Record<string, number | boolean>>>>): Map<string, Map<string, number | boolean>> {
  const result = new Map<string, Map<string, number | boolean>>();
  for (const [ruleId, options] of Object.entries(defaults)) {
    result.set(ruleId, new Map(Object.entries(options)));
  }
  return sortNestedMap(result);
}

// Returns a new map of the supplied rule defaults with rule ids and option keys sorted for deterministic iteration.
function sortNestedMap(input: Map<string, Map<string, number | boolean>>): Map<string, Map<string, number | boolean>> {
  return new Map(
    [...input.entries()]
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([ruleId, options]) => [ruleId, new Map([...options.entries()].sort(([left], [right]) => left.localeCompare(right)))]),
  );
}

// Regression guard for opt-in rules: regeneration must never silently re-enable a sensitive
// finding a reviewer accepted in writing. Losing the entry would also lose its rationale, which is
// the one thing that made the suppression reviewable (FAMILY-CONTRACT.md, search:
// `### 13a. Sensitive exclusions`). Creates a temporary project root, writes a config into it, runs
// the real `init --force` binary against it, and removes the root afterwards.
test("gruff-ts init --force preserves reviewed sensitive exclusions", () => {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-init-preserve-exclusions-"));
  try {
    const configPath = join(projectRoot, DEFAULT_CONFIG_FILE_NAME);
    writeFileSync(
      configPath,
      [
        "schemaVersion: gruff-ts.config.v0.1",
        "sensitiveExclusions:",
        "  - rule: sensitive-data.aws-access-key",
        "    path: src/fixtures/sample.ts",
        "    reason: Synthetic key used by the loader fixture.",
        "",
      ].join("\n"),
    );

    const overwritten = execFileSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), "init", "--force"], { cwd: projectRoot, encoding: "utf8" });
    assert.match(overwritten, /^Overwrote /);

    const newContent = readFileSync(configPath, "utf8");
    assert.match(newContent, /^sensitiveExclusions:$/mu);
    assert.match(newContent, /  - rule: "sensitive-data\.aws-access-key"/);
    assert.match(newContent, /    path: "src\/fixtures\/sample\.ts"/);
    assert.match(newContent, /    reason: "Synthetic key used by the loader fixture\."/);
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});
