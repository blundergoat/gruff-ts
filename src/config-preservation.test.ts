// Checks which project settings survive regeneration when a user runs `init --force`.
//
// Keep the complete mapping so failed validation leaves the original file intact.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { loadConfig, minimumSeverityFor } from "./config.ts";
import { ConfigLoadError } from "./config-load-error.ts";
import { extractPreservedConfigFields } from "./config-preservation.ts";
import { migrateConfigText } from "./migrate-config.ts";

// Creates a temporary project directory and passes its path to the scenario callback so writes stay isolated between tests.
// Returns nothing. It attempts to remove the whole directory even if the callback throws.
function withTempProjectRoot(action: (path: string) => void): void {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-config-preservation-"));
  try {
    action(projectRoot);
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
}

test("extractPreservedConfigFields reads paths.ignore from a pre-schemaVersion YAML config", () => {
  withTempProjectRoot((projectRoot) => {
    const configPath = join(projectRoot, ".gruff-ts.yaml");
    writeFileSync(configPath, "paths:\n  ignore:\n    - \"legacy/**\"\n    - \"vendored/**\"\n");

    const preserved = extractPreservedConfigFields(configPath);

    assert.deepEqual(preserved.ignoredPaths, ["legacy/**", "vendored/**"]);
    assert.equal(preserved.raw.schemaVersion, undefined);
    writeFileSync(configPath, "paths:\n  ignore: []\n");
    assert.deepEqual(extractPreservedConfigFields(configPath).ignoredPaths, []);
    writeFileSync(configPath, "paths: legacy/**\n");
    assert.throws(() => extractPreservedConfigFields(configPath), /"paths"/);
    writeFileSync(configPath, "paths:\n  ignore: [\"legacy/**\", 42]\n");
    assert.throws(() => extractPreservedConfigFields(configPath), /paths\.ignore/);
  });
});

test("extractPreservedConfigFields keeps legacy command gates intact for validation", () => {
  withTempProjectRoot((projectRoot) => {
    const configPath = join(projectRoot, ".gruff-ts.yaml");
    writeFileSync(configPath, "minimumSeverity:\n  analyse: warning\n  summary: garbage\n");
    assert.deepEqual(extractPreservedConfigFields(configPath).raw, { failOn: { analyse: "warning", summary: "garbage" } });

    // A scalar display floor and a command gate can coexist.
    writeFileSync(configPath, "failOn:\n  analyse: error\nminimumSeverity: warning\n");
    assert.deepEqual(extractPreservedConfigFields(configPath).raw, { failOn: { analyse: "error" }, minimumSeverity: "warning" });
  });
});

test("extractPreservedConfigFields returns empty fields for an empty config file", () => {
  withTempProjectRoot((projectRoot) => {
    const configPath = join(projectRoot, ".gruff-ts.yaml");
    writeFileSync(configPath, "");
    assert.deepEqual(extractPreservedConfigFields(configPath), { raw: {}, ignoredPaths: [] });
  });
});

test("extractPreservedConfigFields leaves invalid exclusion scopes visible to the loader", () => {
  withTempProjectRoot((projectRoot) => {
    const configPath = join(projectRoot, ".gruff-ts.yaml");
    const scope = { rule: "sensitive-data.aws-access-key", path: "src/fixtures/scoped.ts", symbol: 123, reason: "Invalid scope." };
    writeFileSync(configPath, "sensitiveExclusions:\n  - rule: sensitive-data.aws-access-key\n    path: src/fixtures/scoped.ts\n    symbol: 123\n    reason: Invalid scope.\n");
    assert.deepEqual(extractPreservedConfigFields(configPath).raw.sensitiveExclusions, [scope]);
  });
});

/**
 * Loads one written config file through the full 0.6.0 config loader for migration round-trip verification.
 *
 * @param projectRoot - temporary project root holding the written config file
 * @param configPath - path to the migrated YAML or JSON config file
 * @returns Resolved 0.6.0 configuration loaded from `configPath`.
 */
function loadMigratedConfig(projectRoot: string, configPath: string) {
  return loadConfig(projectRoot, {
    paths: [projectRoot],
    config: configPath,
    shouldSkipConfig: false,
    format: "text",
    failOn: "none",
    shouldIncludeIgnored: false,
    changedScope: "symbol",
    shouldSkipBaseline: true,
  });
}

// Fixture purpose: proves YAML migration strips retired 0.5 rules, allowlists, secretPreviews, and retired sensitive exclusions.
// Writes a temporary .gruff-ts.yaml to verify loadConfig acceptance and removes the directory afterward.
test("migrateConfigText prunes retired 0.5 rules, allowlist keys, and sensitive exclusions from YAML and passes loadConfig", () => {
  const legacyYaml = [
    "# Keep team header comment.",
    "schemaVersion: gruff-ts.config.v0.1",
    "minimumSeverity:",
    "  analyse: warning",
    "  summary: none",
    "allowlists:",
    "  acceptedAbbreviations:",
    "    - id",
    "    - cli",
    "  secretPreviews:",
    "    mode: masked",
    "  acceptedBooleanNames:",
    "    - active",
    "  acceptedCasingPairs:",
    "    - foo:bar",
    "  bannedGenericNames:",
    "    - helper",
    "  booleanPrefixes:",
    "    - is",
    "  hungarianPrefixes:",
    "    - str",
    "  knownAcronyms:",
    "    - CLI",
    "  negativeBooleanAllowed:",
    "    - disabled",
    "sensitiveExclusions:",
    "  - rule: sensitive-data.high-entropy-string",
    "    path: src/old-fixture.ts",
    "    reason: Retired 0.5 entropy suppression.",
    "  - rule: sensitive-data.aws-access-key",
    "    path: src/test-fixtures.ts",
    "    reason: Active reviewed fixture suppression.",
    "rules:",
    "  docs.stale-comment:",
    "    enabled: false",
    "  naming.generic-function:",
    "    enabled: true",
    "    severity: advisory",
    "  waste.unused-parameter:",
    "    enabled: false",
    "  docs.missing-return-tag:",
    "    enabled: true",
    "    options:",
    "      everyCallable: true",
    "",
  ].join("\n");

  const migration = migrateConfigText(legacyYaml, "yaml");
  assert.equal(migration.text.includes("# Keep team header comment."), true);
  assert.equal(migration.text.includes("docs.stale-comment"), false);
  assert.equal(migration.text.includes("naming.generic-function"), false);
  assert.equal(migration.text.includes("waste.unused-parameter"), false);
  assert.equal(migration.text.includes("knownAcronyms"), false);
  assert.equal(migration.text.includes("secretPreviews"), false);
  assert.equal(migration.text.includes("sensitive-data.high-entropy-string"), false);
  assert.equal(migration.text.includes("sensitive-data.aws-access-key"), true);
  assert.equal(migration.changes.some((change) => change.description.includes("docs.stale-comment")), true);
  assert.equal(migration.changes.some((change) => change.description.includes("knownAcronyms")), true);
  assert.equal(migration.changes.some((change) => change.description.includes("sensitive-data.high-entropy-string")), true);

  withTempProjectRoot((projectRoot) => {
    const outputPath = join(projectRoot, ".gruff-ts.yaml");
    writeFileSync(outputPath, migration.text);
    const loaded = loadMigratedConfig(projectRoot, outputPath);
    assert.equal(minimumSeverityFor(loaded, "analyse"), "warning");
    assert.equal(loaded.acceptedAbbreviations.has("cli"), true);
    assert.equal(loaded.sensitiveExclusions.length, 1);
    assert.equal(loaded.sensitiveExclusions[0]?.rule, "sensitive-data.aws-access-key");
  });
});

// Fixture purpose: proves emptied YAML allowlists, rules, and sensitiveExclusions sections rewrite to valid {} or [] literals.
// Writes a temporary .gruff-ts.yaml to verify loadConfig acceptance and removes the directory afterward.
test("migrateConfigText rewrites emptied YAML sensitiveExclusions, allowlists, and rules sections to empty literals", () => {
  const legacyYaml = [
    "schemaVersion: gruff-ts.config.v0.1",
    "allowlists: # keep trailing comment",
    "  secretPreviews:",
    "    mode: masked",
    "  knownAcronyms:",
    "    - CLI",
    "sensitiveExclusions:",
    "  - rule: sensitive-data.hardcoded-env-value",
    "    path: src/env.ts",
    "    reason: Retired 0.5 exclusion.",
    "  - rule: sensitive-data.high-entropy-string",
    "    path: src/entropy.ts",
    "    reason: Retired 0.5 entropy exclusion.",
    "rules:",
    "  docs.stale-comment:",
    "    enabled: false",
    "",
  ].join("\n");

  const migration = migrateConfigText(legacyYaml, "yaml");
  assert.match(migration.text, /^allowlists: \{\} # keep trailing comment$/m);
  assert.match(migration.text, /^sensitiveExclusions: \[\]$/m);
  assert.match(migration.text, /^rules: \{\}$/m);
  withTempProjectRoot((projectRoot) => {
    const outputPath = join(projectRoot, ".gruff-ts.yaml");
    writeFileSync(outputPath, migration.text);
    const loaded = loadMigratedConfig(projectRoot, outputPath);
    assert.deepEqual(loaded.sensitiveExclusions, []);
    assert.equal(loaded.rules.size, 0);
  });
});

// Fixture purpose: proves JSON migration strips retired 0.5 rules, allowlists, secretPreviews, and retired sensitive exclusions.
// Writes a temporary .gruff-ts.json to verify loadConfig acceptance and removes the directory afterward.
test("migrateConfigText prunes retired 0.5 rules, allowlist keys, and sensitive exclusions from JSON and passes loadConfig", () => {
  const legacyJson = JSON.stringify(
    {
      minimumSeverity: { analyse: "error" },
      allowlists: {
        acceptedAbbreviations: ["id", "cli"],
        secretPreviews: true,
        knownAcronyms: ["API"],
        booleanPrefixes: ["is"],
      },
      sensitiveExclusions: [
        { rule: "sensitive-data.high-entropy-string", path: "src/old.ts", reason: "Retired entropy rule." },
        { rule: "sensitive-data.aws-access-key", path: "src/fixture.ts", reason: "Reviewed synthetic key." },
      ],
      rules: {
        "docs.useless-docblock": { enabled: false },
        "security.floating-promise": { enabled: true },
        "docs.missing-param-tag": { enabled: true },
      },
    },
    null,
    2,
  );

  const migration = migrateConfigText(legacyJson, "json");
  assert.equal(migration.changes.some((change) => change.description.includes("docs.useless-docblock")), true);
  assert.equal(migration.changes.some((change) => change.description.includes("knownAcronyms")), true);
  assert.equal(migration.changes.some((change) => change.description.includes("sensitive-data.high-entropy-string")), true);

  withTempProjectRoot((projectRoot) => {
    const outputPath = join(projectRoot, ".gruff-ts.json");
    writeFileSync(outputPath, migration.text);
    const loaded = loadMigratedConfig(projectRoot, outputPath);
    assert.equal(minimumSeverityFor(loaded, "analyse"), "error");
    assert.equal(loaded.sensitiveExclusions.length, 1);
    assert.equal(loaded.sensitiveExclusions[0]?.rule, "sensitive-data.aws-access-key");
  });
});

test("migrateConfigText and CLI reject unknown non-retired keys before writing output", () => {
  const typoYaml = [
    "schemaVersion: gruff-ts.config.v0.1",
    "rules:",
    "  docs.not-a-real-rule:",
    "    enabled: false",
    "",
  ].join("\n");
  assert.throws(() => migrateConfigText(typoYaml, "yaml"), ConfigLoadError);

  const typoJson = JSON.stringify({
    schemaVersion: "gruff-ts.config.v0.1",
    allowlists: { bogusCustomKey: ["x"] },
  });
  assert.throws(() => migrateConfigText(typoJson, "json"), ConfigLoadError);

  withTempProjectRoot((projectRoot) => {
    const inputPath = join(projectRoot, "old.yaml");
    const outputPath = join(projectRoot, "migrated.yaml");
    writeFileSync(inputPath, typoYaml);
    const run = spawnSync("./bin/gruff-ts", ["migrate-config", "--config", inputPath, "--output", outputPath], { encoding: "utf8" });
    assert.equal(run.status, 2);
    assert.equal(existsSync(outputPath), false);
    assert.match(run.stderr, /docs\.not-a-real-rule/);
  });
});

test("migrateConfigText leaves unquoted current schemaVersion unchanged", () => {
  const current = "schemaVersion: gruff-ts.config.v0.1\nfailOn:\n  analyse: advisory\n";
  const result = migrateConfigText(current, "yaml");
  assert.deepEqual(result.changes, []);
  assert.equal(result.text, current);
});

// Fixture purpose: verifies the 0.6 migration contract so YAML and JSON config migration prune retired 0.5 rules
// inside inline profile.rules and reject unknown profile names or rules before writing output.
// Side effects: writes and removes temporary migrated config files on the filesystem to verify loadConfig round-trips.
test("migrateConfigText prunes retired 0.5 rules inside inline profile.rules and validates profile specs", () => {
  const inlineYaml = [
    "schemaVersion: gruff-ts.config.v0.1",
    "profile:",
    "  extends: gruff.recommended",
    "  rules:",
    "    docs.stale-comment:",
    "      enabled: false",
    "    docs.missing-param-tag:",
    "      enabled: true",
    "",
  ].join("\n");
  const migratedYaml = migrateConfigText(inlineYaml, "yaml");
  assert.equal(migratedYaml.changes.some((change) => change.description.includes("docs.stale-comment")), true);
  assert.equal(migratedYaml.text.includes("docs.stale-comment"), false);
  assert.equal(migratedYaml.text.includes("docs.missing-param-tag"), true);

  const emptiedProfileRulesYaml = [
    "schemaVersion: gruff-ts.config.v0.1",
    "profile:",
    "  extends: gruff.recommended",
    "  rules:",
    "    docs.stale-comment:",
    "      enabled: false",
    "",
  ].join("\n");
  const emptiedMigration = migrateConfigText(emptiedProfileRulesYaml, "yaml");
  assert.match(emptiedMigration.text, /^  rules: \{\}$/m);

  const inlineJson = JSON.stringify({
    schemaVersion: "gruff-ts.config.v0.1",
    profile: {
      extends: "gruff.recommended",
      rules: {
        "docs.useless-docblock": { enabled: false },
        "docs.missing-param-tag": { enabled: true },
      },
    },
  });
  const migratedJson = migrateConfigText(inlineJson, "json");
  assert.equal(migratedJson.changes.some((change) => change.description.includes("docs.useless-docblock")), true);
  assert.equal(migratedJson.text.includes("docs.useless-docblock"), false);

  withTempProjectRoot((projectRoot) => {
    const yamlPath = join(projectRoot, ".gruff-ts.yaml");
    writeFileSync(yamlPath, migratedYaml.text);
    const loadedYaml = loadMigratedConfig(projectRoot, yamlPath);
    assert.equal(loadedYaml.schemaVersion, "gruff-ts.config.v0.1");

    const jsonPath = join(projectRoot, ".gruff-ts.json");
    writeFileSync(jsonPath, migratedJson.text);
    const loadedJson = loadMigratedConfig(projectRoot, jsonPath);
    assert.equal(loadedJson.schemaVersion, "gruff-ts.config.v0.1");
  });

  assert.throws(
    () => migrateConfigText("schemaVersion: gruff-ts.config.v0.1\nprofile: does-not-exist\n", "yaml"),
    ConfigLoadError,
  );
  assert.throws(
    () => migrateConfigText("schemaVersion: gruff-ts.config.v0.1\nprofile:\n  rules:\n    docs.not-a-real-rule:\n      enabled: false\n", "yaml"),
    ConfigLoadError,
  );
});
