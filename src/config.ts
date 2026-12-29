// Resolves the project settings used by analyse, summary, report, and hook.
//
// Starts with built-in defaults and layers on settings from the user's project, profile, and command flags.
// Invalid settings produce a startup error before the user relies on the requested scan or exit gate.
import { existsSync, statSync } from "node:fs";
import { basename, dirname, isAbsolute, join } from "node:path";
import { arrayValue, isString, objectValue, parseConfigFile, SUGGEST_EDIT_CONFIG, SUGGEST_INIT_FORCE } from "./config-parse.ts";
import { ConfigLoadError } from "./config-load-error.ts";
import { BUILT_IN_PROFILES, builtInProfileNames, DEFAULT_PROFILE_NAME, isKnownRuleId, ruleOptionKeys } from "./profiles.ts";
import { ruleDefaultEnabled } from "./rules.ts";
import { applyExecutionSelectors } from "./selectors.ts";
import { parseSensitiveExclusions } from "./sensitive-exclusions.ts";
import type { AnalysisOptions, Config, DeepScanBudgetOverride, FailThreshold, InlineProfileSpec, MinimumSeverityCommand, ProfileDefinition, ProfileRuleSetting, ProfileSpec, Severity } from "./types.ts";

// Represents one validated per-rule override before it joins the user's effective configuration.
//
// Optional fields preserve the difference between an omitted setting and an explicit value.
type RuleOverride = Config["rules"] extends Map<string, infer RuleOverrideValue> ? RuleOverrideValue : never;

const DEFAULT_CONFIG_FILES = [".gruff-ts.yaml", ".gruff.json", ".gruff.yaml", ".gruff.yml"] as const;

/*
 * Every key a `.gruff-ts.yaml` may carry, at the root and inside the two blocks that take a fixed set.
 *
 * A key outside these sets is refused rather than ignored: a misspelled `sensitivExclusions:` or `minimumSeverty:`
 * that loads silently is a setting the user believes is in force and is not, which is the one configuration failure
 * a reader cannot see by looking at their own file.
 */
const KNOWN_ROOT_KEYS: ReadonlySet<string> = new Set([
  "schemaVersion", "profile", "deepScanBudget", "minimumSeverity", "failOn", "paths", "allowlists", "rules", "sensitiveExclusions",
]);
const KNOWN_PATHS_KEYS: ReadonlySet<string> = new Set(["ignore"]);
const KNOWN_ALLOWLISTS_KEYS: ReadonlySet<string> = new Set([
  "acceptedAbbreviations", "acceptedClassFilePairs", "placeholderNames", "trackingTokens",
]);
// Recognised separately so the loader can refuse it by name with section 5's explanation without advertising it as a valid key.
const REFUSED_ALLOWLISTS_KEYS: ReadonlySet<string> = new Set(["secretPreviews"]);
const LEGACY_SECRET_PREVIEWS_ERROR = 'Config key "allowlists.secretPreviews" is removed in 0.6.0: FAMILY-CONTRACT.md section 5 makes category markers unconditional, so the key authorises nothing; delete it from the configuration.';
const LEGACY_MINIMUM_SEVERITY_ERROR = 'Config key "minimumSeverity" is the display floor in 0.6.0 and takes one severity, not a per-command map; move the per-command exit gate to "failOn", which is the key that gates the exit code.';
// Suggestion on every legacy-config refusal: the `migrate-config` commands for YAML and JSON configs, then how to retry with the new file.
const LEGACY_CONFIG_MIGRATION = "For YAML, run `gruff-ts migrate-config --config '.gruff-ts.yaml' --output 'gruff-ts.migrated.yaml'`. "
  + "For JSON, run `gruff-ts migrate-config --config '.gruff.json' --output 'gruff-ts.migrated.json'`. "
  + "Use your config path for the input, write the new file beside it, and retry analysis with `--config` pointing to the new file.";

// The 40 rules retired in 0.6.0 under ADR-021 (UPGRADING.md items 21, 24, and 26).
//
// A config that names one in `rules:` stops with the `migrate-config` commands instead of the plain unknown-rule advice.
// Only known retired ids are pruned automatically, so genuine typos in `rules:` or `sensitiveExclusions:` still fail validation loudly.
const RETIRED_0_5_RULE_IDS: ReadonlySet<string> = new Set([
  "complexity.cognitive",
  "design.deep-relative-import",
  "docs.magic-threshold-without-rationale",
  "docs.stale-comment",
  "docs.useless-docblock",
  "modernisation.loose-equality",
  "modernisation.nullish-coalescing-candidate",
  "modernisation.object-spread-candidate",
  "modernisation.optional-chaining-candidate",
  "modernisation.public-property",
  "naming.acronym-case",
  "naming.boolean-prefix",
  "naming.generic-function",
  "naming.generic-parameter",
  "naming.hungarian-notation",
  "naming.inconsistent-casing",
  "naming.negative-boolean",
  "security.floating-promise",
  "security.github-actions-broad-permissions",
  "security.insecure-random",
  "security.process-exec",
  "security.proto-access",
  "security.risky-lifecycle-script",
  "sensitive-data.hardcoded-env-value",
  "sensitive-data.high-entropy-string",
  "test-quality.conditional-logic",
  "test-quality.exception-type-only",
  "test-quality.magic-number-assertion",
  "test-quality.mock-only-test",
  "test-quality.no-assertions",
  "test-quality.no-throw-only-test",
  "test-quality.only-skip",
  "test-quality.sleep-in-test",
  "test-quality.snapshot-only-test",
  "waste.commented-out-code",
  "waste.console-log",
  "waste.empty-function",
  "waste.redundant-boolean-cast",
  "waste.redundant-variable",
  "waste.unused-parameter",
]);
// Pinned-corpus size and scan-cost measurements set these paired defaults because either line count
// or byte count can make deep parsing disproportionately expensive while ordinary source stays below both.
export const DEEP_SCAN_DEFAULT_MAX_LINES = 20_000;
export const DEEP_SCAN_DEFAULT_MAX_BYTES = 2_000_000;

/**
 * Creates the complete zero-config behavior used when a user runs Gruff without custom settings.
 * User and profile values may overlay these defaults later; the schema version remains fixed for this release.
 *
 * @returns Default configuration with built-in allowlists, empty rule overrides, and default deep-scan limits.
 */
function defaultConfig(): Config {
  return {
    schemaVersion: "gruff-ts.config.v0.1",
    ignoredPaths: [],
    acceptedAbbreviations: new Set(["age", "app", "db", "fs", "id", "io", "key", "log", "max", "min", "now", "raw", "rx", "tx", "ui", "url"]),
    acceptedClassFilePairs: new Set(),
    placeholderNames: new Set(["foo", "bar", "baz", "tmp", "temp", "thing", "stuff", "data", "value", "item"]),
    trackingTokens: [],
    minimumSeverity: new Map(),
    rules: new Map(),
    deepScanBudget: {
      enabled: true,
      maxLines: DEEP_SCAN_DEFAULT_MAX_LINES,
      maxBytes: DEEP_SCAN_DEFAULT_MAX_BYTES,
      override: "default",
    },
    sensitiveExclusions: [],
  };
}

/**
 * Resolves a user-supplied config or profile path against the caller's base directory.
 * Absolute paths remain unchanged so CLI and config-file references behave consistently.
 *
 * @param projectRoot - base directory used to anchor relative paths
 * @param path - user-supplied config or profile path to resolve
 * @returns Original path when absolute, or the path joined under `projectRoot`.
 */
function absolutize(projectRoot: string, path: string): string {
  return isAbsolute(path) ? path : join(projectRoot, path);
}

/**
 * Builds effective analysis settings by layering the config file, profile, CLI budget, and rule selectors over defaults.
 * A missing default file leaves built-in settings in place; read, parse, and validation errors stop loading.
 *
 * @param projectRoot - workspace root that anchors config discovery and profile resolution
 * @param options - CLI options that can choose or skip a config file, override the profile, set budget, and select rules
 * @returns Effective analysis settings after all config sources and overrides are applied.
 */
function loadConfig(projectRoot: string, options: AnalysisOptions): Config {
  const config = defaultConfig();
  const path = options.shouldSkipConfig ? undefined : selectedConfigPath(projectRoot, options);
  const parsedConfig: Record<string, unknown> = path ? parseConfigFile(path, options.config ?? basename(path)) : {};
  // Schema and supported-key checks apply to selected files. Zero-config use needs no file.
  if (path) {
    applyConfigValues(config, parsedConfig);
  }
  applyProfile(config, options, parsedConfig, projectRoot, path);
  applyDeepScanBudgetOverride(config, options.deepScanBudget);
  // The execution selectors choose which rules run, so they narrow the catalogue last, after every other source.
  const paramTagEnabled = ruleEnabled(config, "docs.missing-param-tag");
  applyExecutionSelectors(config, options.execution);
  if (paramTagEnabled && !ruleEnabled(config, "docs.missing-param-tag")) config.paramTagFiltered = true;
  return config;
}

/**
 * Fills missing rule entries in the effective config from the selected profile and merges its ignore paths.
 * Selects the CLI profile before the parsed file's profile even when file loading is skipped; profile errors stop loading.
 *
 * @param config - effective configuration updated in place with profile rule defaults and ignore paths
 * @param options - CLI options that may supply an overriding profile specification
 * @param parsedConfig - parsed config file mapping that may declare a `profile` entry
 * @param projectRoot - base directory used to resolve a CLI profile path when relative
 * @param configPath - resolved config path anchoring relative `profile:` entries in that config, or undefined when none loaded
 * @returns Nothing. Mutates `config` in place when a profile is configured, or leaves it unchanged when omitted.
 */
function applyProfile(
  config: Config,
  options: AnalysisOptions,
  parsedConfig: Record<string, unknown>,
  projectRoot: string,
  configPath: string | undefined,
): void {
  const usesCliProfile = options.profile !== undefined;
  const configuredProfile = usesCliProfile ? options.profile : parsedConfig.profile;
  // When both sources omit a profile, the current defaults and explicit settings carry forward.
  if (configuredProfile === undefined) {
    return;
  }
  // A profile named inside a config file resolves relative to that config file's directory so `--config` and hook replay stay portable.
  const baseDirectory = usesCliProfile || configPath === undefined ? projectRoot : dirname(configPath);
  applyProfileUnderlay(config, resolveProfile(parseProfileSpec(configuredProfile), baseDirectory));
}

/**
 * Fills the effective config's missing rule entries from the resolved profile.
 * Profile ignore paths join explicit ignores so either user choice keeps a path out of the scan.
 *
 * @param config - effective configuration updated in place with fallback rule entries and merged ignore paths
 * @param definition - resolved profile supplying rule settings and ignore paths
 * @returns Nothing. Mutates `config.rules` and `config.ignoredPaths` in place.
 */
function applyProfileUnderlay(config: Config, definition: ProfileDefinition): void {
  for (const [ruleId, setting] of definition.rules) {
    // An existing rule entry came from the user's top-level config and must remain authoritative.
    if (!config.rules.has(ruleId)) {
      config.rules.set(ruleId, profileRuleToConfig(setting));
    }
  }
  // Empty profile ignores leave the user's current scan surface unchanged.
  if (definition.ignoredPaths.length > 0) {
    config.ignoredPaths = [...new Set([...config.ignoredPaths, ...definition.ignoredPaths])];
  }
}

/**
 * Converts one profile rule into the shape used during analysis.
 * Omitted fields stay absent, while missing options become an empty map for callers that enumerate them.
 *
 * @param setting - validated rule setting from a resolved profile
 * @returns Per-rule override preserving explicit fields and defaulting `options` to an empty map.
 */
function profileRuleToConfig(setting: ProfileRuleSetting): RuleOverride {
  return {
    ...(setting.enabled !== undefined ? { enabled: setting.enabled } : {}),
    ...(setting.threshold !== undefined ? { threshold: setting.threshold } : {}),
    ...(setting.severity !== undefined ? { severity: setting.severity } : {}),
    options: setting.options ?? new Map(),
  };
}

/**
 * Resolves a built-in, file-backed, or inline profile, with child overrides taking precedence.
 * Keeps references local and uses the visit chain to report invalid profiles or explain inheritance cycles.
 *
 * @param spec - parsed profile reference string or inline profile specification
 * @param projectRoot - directory used to resolve initial relative file paths
 * @param chain - ancestor profile paths visited so far for inheritance cycle detection
 * @returns Effective profile definition after resolving bases and applying overrides.
 */
function resolveProfile(spec: ProfileSpec, projectRoot: string, chain: string[] = []): ProfileDefinition {
  if (typeof spec === "string") {
    return resolveProfileRef(spec, projectRoot, chain);
  }
  return resolveInlineProfile(spec, projectRoot, chain);
}

/**
 * Resolves a bundled profile name or a local file reference into a profile definition.
 * Bundled names take precedence; file resolution uses the visit chain to detect cycles and can fail with a config error.
 *
 * @param ref - built-in profile name or path to a local profile file
 * @param projectRoot - directory from which relative file references are resolved
 * @param chain - ancestor profile paths visited so far for cycle detection
 * @returns Cloned built-in preset or resolved file-backed profile definition.
 */
function resolveProfileRef(ref: string, projectRoot: string, chain: string[]): ProfileDefinition {
  const builtIn = BUILT_IN_PROFILES.get(ref) ?? BUILT_IN_PROFILES.get(`gruff.${ref}`);
  // A bundled match receives its own rule map and ignore list so collection edits cannot alter the preset.
  if (builtIn) {
    return cloneProfileDefinition(builtIn);
  }
  return resolveProfileFile(ref, projectRoot, chain);
}

/**
 * Loads a local profile with its inherited settings resolved before analysis.
 * Resolves `ref` from `projectRoot`, uses the file's directory for relative bases, and lets other filesystem read errors propagate.
 *
 * @param ref - local profile file path to read and resolve
 * @param projectRoot - directory used to resolve `ref` when relative
 * @param chain - ancestor profile paths tracked for cycle detection
 * @returns Resolved profile definition with inherited bases applied.
 * @throws {ConfigLoadError} - if a profile file is missing or invalid, or inheritance revisits a path in the chain.
 */
function resolveProfileFile(ref: string, projectRoot: string, chain: string[]): ProfileDefinition {
  const path = absolutize(projectRoot, ref);
  assertNoProfileCycle(path, chain);
  // A missing user-selected file cannot safely fall back to a different profile.
  if (!existsSync(path)) {
    throw new ConfigLoadError(
      `Profile extends file not found: ${path}.`,
      `Point \`extends:\` (or --profile) at an existing .yaml/.yml/.json profile file, or use a built-in name: ${builtInProfileNames().join(", ")}.`,
    );
  }
  const spec = inlineSpecFromObject(parseConfigFile(path));
  for (const ruleId of Object.keys(spec.rules ?? {})) {
    if (isRetiredRuleId(ruleId)) {
      throw new ConfigLoadError(`Rule ${JSON.stringify(ruleId)} in profile ${path} was retired in 0.6.0.`,
        `Remove ${JSON.stringify(ruleId)} from the rules in ${path}. Config migration only edits inline profiles.`);
    }
  }
  return resolveInlineProfile(spec, dirname(path), [...chain, path]);
}

/**
 * Resolves an inline profile by applying its overrides onto the resolved base profile.
 * Omitted `extends` selects the recommended profile; invalid base profiles or child rules stop loading with `ConfigLoadError`.
 *
 * @param spec - inline profile overrides and optional `extends` base reference
 * @param projectRoot - directory containing the profile file for resolving relative bases
 * @param chain - ancestor profile paths used to detect inheritance cycles
 * @returns Profile definition combining the resolved base and inline overrides.
 */
function resolveInlineProfile(spec: InlineProfileSpec, projectRoot: string, chain: string[]): ProfileDefinition {
  const base = resolveProfileRef(spec.extends ?? DEFAULT_PROFILE_NAME, projectRoot, chain);
  return overlayProfile(base, spec);
}

/**
 * Builds a new profile with inline settings taking precedence over the resolved base field by field.
 * A supplied ignore list replaces the base list while omission inherits it; throws `ConfigLoadError` for unknown child rule IDs.
 *
 * @param base - resolved base profile definition supplying inherited rules and ignore paths
 * @param spec - inline profile overrides to apply on top of `base`
 * @returns New profile definition with child overrides applied over `base`.
 */
function overlayProfile(base: ProfileDefinition, spec: InlineProfileSpec): ProfileDefinition {
  const rules = new Map(base.rules);
  // Each child rule may override only the fields the user supplied while retaining inherited fields.
  for (const [ruleId, setting] of Object.entries(spec.rules ?? {})) {
    assertKnownProfileRule(ruleId);
    rules.set(ruleId, mergeRuleSetting(rules.get(ruleId), setting));
  }
  const ignoredPaths = spec.ignoredPaths !== undefined ? [...spec.ignoredPaths] : [...base.ignoredPaths];
  return { name: base.name, rules, ignoredPaths };
}

/**
 * Merges one inherited rule setting with the user's child fields.
 * Explicit false and zero values win, omitted fields continue to inherit, and no parent yields only child fields.
 *
 * @param parent - inherited rule setting from the base profile, when present
 * @param child - child rule setting whose defined fields override `parent`
 * @returns Combined rule setting with child fields overriding any inherited fields.
 */
function mergeRuleSetting(parent: ProfileRuleSetting | undefined, child: ProfileRuleSetting): ProfileRuleSetting {
  return { ...parent, ...child };
}

/**
 * Copies a resolved profile with its own rule map and ignore list while inner rule settings remain shared.
 * Use this for bundled profiles whose shared definitions must remain stable across commands.
 *
 * @param definition - profile definition whose collections are shallow-cloned
 * @returns Cloned profile definition with independent `rules` map and `ignoredPaths` array.
 */
function cloneProfileDefinition(definition: ProfileDefinition): ProfileDefinition {
  return { name: definition.name, rules: new Map(definition.rules), ignoredPaths: [...definition.ignoredPaths] };
}

/**
 * Checks the profile path against the active resolution chain to prevent recursive loading from looping.
 * Throws with the visit order so users can find and break the `extends` cycle.
 *
 * @param key - resolved profile path about to be loaded
 * @param chain - ordered ancestor profile paths currently being resolved
 * @returns Nothing. Completes when `key` is not already present in `chain`.
 * @throws {ConfigLoadError} - when the key is already in the chain of profile paths being resolved.
 */
function assertNoProfileCycle(key: string, chain: string[]): void {
  // A repeated path means the user's profile chain has returned to a file already being resolved.
  if (chain.includes(key)) {
    throw new ConfigLoadError(
      `Profile inheritance cycle detected: ${[...chain, key].join(" -> ")}.`,
      "Break the `extends:` cycle so each profile in the chain is reached only once.",
    );
  }
}

/**
 * Checks a profile's rule identifier against the catalogue before it can affect analysis.
 * Throws for unknown names so users do not mistake a typo for applied policy.
 *
 * @param ruleId - rule identifier configured in a profile's `rules` block
 * @returns Nothing. Completes when `ruleId` exists in the rule catalogue.
 * @throws {ConfigLoadError} - when the rule id is not in the gruff-ts rule catalogue.
 */
function assertKnownProfileRule(ruleId: string): void {
  // A name outside the rule catalogue cannot produce the behavior the user requested.
  if (!isKnownRuleId(ruleId)) {
    // A retired ID in a profile gets the config migration instructions.
    if (isRetiredRuleId(ruleId)) {
      throw legacyConfigError(`Unknown rule id in profile: ${JSON.stringify(ruleId)}. This rule was retired in 0.6.0.`);
    }
    throw new ConfigLoadError(
      `Unknown rule id in profile: ${JSON.stringify(ruleId)}.`,
      "Use a rule id from `gruff-ts list-rules`; profile `rules:` keys must match the catalogue exactly.",
    );
  }
}

/**
 * Converts the user's parsed profile value into a named/file reference or inline profile.
 * An empty mapping leaves base selection to the profile resolver.
 *
 * @param configuredProfile - raw `profile` setting from CLI options or parsed config
 * @returns Profile reference string or validated inline profile specification.
 * @throws {ConfigLoadError} - for a value outside string or mapping, a non-string extends, or a rule mapping that fails field validation.
 */
function parseProfileSpec(configuredProfile: unknown): ProfileSpec {
  // A string preserves the exact built-in name or local path the user selected.
  if (typeof configuredProfile === "string") {
    return configuredProfile;
  }
  const block = objectValue(configuredProfile);
  // A non-string value with another shape cannot identify a profile, so config loading stops.
  if (!block) {
    throw new ConfigLoadError(
      "`profile:` must be a built-in name, a profile file path, or a mapping with `extends:` and overrides.",
      SUGGEST_EDIT_CONFIG,
    );
  }
  return inlineSpecFromObject(block);
}

/**
 * Extracts overrides from a parsed inline or file-backed profile mapping.
 * Without an `extends` field, resolution uses the recommended profile; extra top-level fields have no effect.
 *
 * @param block - parsed key-value mapping representing an inline or file-backed profile
 * @returns Validated inline profile specification with optional `extends`, `rules`, and `ignoredPaths`.
 * @throws {ConfigLoadError} - when extends is supplied with a non-string value or a rule mapping fails field validation.
 */
function inlineSpecFromObject(block: Record<string, unknown>): InlineProfileSpec {
  const spec: InlineProfileSpec = {};
  // A supplied base must name a built-in profile or local profile file.
  if ("extends" in block) {
    // Non-string bases cannot resolve to the profile the user intended.
    if (!isString(block.extends)) {
      throw new ConfigLoadError("`profile.extends` must be a string: a built-in name or a relative profile file path.", SUGGEST_EDIT_CONFIG);
    }
    spec.extends = block.extends;
  }
  const rulesBlock = objectValue(block.rules);
  // Without a rules mapping, the profile adds no rule overrides.
  if (rulesBlock) {
    spec.rules = profileRulesFromBlock(rulesBlock);
  }
  // An ignoredPaths key replaces inherited ignores. A non-list value or a list without strings clears them.
  if ("ignoredPaths" in block) {
    spec.ignoredPaths = arrayValue(block.ignoredPaths).filter(isString);
  }
  return spec;
}

/**
 * Extracts rule settings from the parsed profile `rules` mapping and rejects non-mapping values so typos never become silent no-ops.
 * Shares field validation with direct config and propagates `ConfigLoadError` for invalid fields; rule IDs are checked during overlay.
 *
 * @param rulesBlock - parsed `rules` mapping from a profile definition
 * @returns Record mapping rule identifiers to validated profile rule settings.
 * @throws {ConfigLoadError} when a rule entry is not a mapping or fails field validation.
 */
function profileRulesFromBlock(rulesBlock: Record<string, unknown>): Record<string, ProfileRuleSetting> {
  const rules: Record<string, ProfileRuleSetting> = {};
  for (const [ruleId, value] of Object.entries(rulesBlock)) {
    const rule = objectValue(value);
    // Reject scalar or array rule entries such as `size.function-length: true` instead of silently ignoring the user's policy.
    if (!rule) {
      throw new ConfigLoadError(
        `Invalid config for rule ${JSON.stringify(ruleId)}: expected a mapping with enabled, threshold, severity, or options.`,
        SUGGEST_EDIT_CONFIG,
      );
    }
    rules[ruleId] = ruleConfigValue(ruleId, rule);
  }
  return rules;
}

/**
 * Selects the explicit `--config` path or the first supported project-root config file.
 * An explicit path resolves relative to the launch directory as scan targets are; no match selects zero-config behavior without error.
 *
 * @param projectRoot - workspace root searched when no explicit `--config` path is supplied
 * @param options - CLI analysis options that may specify an explicit `config` path
 * @returns Resolved path to the selected configuration file, or `undefined` when none applies.
 */
function selectedConfigPath(projectRoot: string, options: AnalysisOptions): string | undefined {
  return options.config ? absolutize(process.cwd(), options.config) : defaultConfigPath(projectRoot);
}

/**
 * Updates the effective config from the parsed file before applying profiles and CLI overrides.
 * Checks the schema and supported keys first, then validates each section; a `ConfigLoadError` stops loading on a rejected setting.
 *
 * @param config - effective configuration mutated in place with validated settings from the file
 * @param parsedConfig - raw parsed configuration mapping to validate and apply
 * @returns Nothing. Updates `config` in place across schema, keys, budget, severity, paths, allowlists, rules, and exclusions.
 */
function applyConfigValues(config: Config, parsedConfig: Record<string, unknown>): void {
  applySchemaVersionConfig(parsedConfig);
  assertKnownKeys(parsedConfig, KNOWN_ROOT_KEYS, "");
  assertKnownKeys(objectValue(parsedConfig.paths), KNOWN_PATHS_KEYS, "paths.");
  assertKnownKeys(objectValue(parsedConfig.allowlists), KNOWN_ALLOWLISTS_KEYS, "allowlists.", REFUSED_ALLOWLISTS_KEYS);
  applyDeepScanBudgetConfig(config, parsedConfig);
  applyDisplayFloorConfig(config, parsedConfig);
  applyFailOnConfig(config, parsedConfig);
  applyPathConfig(config, parsedConfig);
  applyAllowlistConfig(config, parsedConfig);
  applyRuleConfig(config, parsedConfig);
  config.sensitiveExclusions = parseSensitiveExclusions(parsedConfig);
}

/**
 * Validates config key names before analysis because an ignored typo would leave a setting out of force.
 * The error names the first rejected key and gives a stable, sorted list of accepted keys, excluding separately refused legacy keys.
 *
 * @param block - config mapping to validate. An omitted block is allowed.
 * @param known - permitted unprefixed key names for the block
 * @param prefix - config path prefix shown before key names in the diagnostic
 * @param separatelyRefused - optional legacy keys deferred to a dedicated migration error; an empty set rejects every unknown key here
 * @returns nothing. Validation continues for an omitted block or one whose keys are all recognised.
 * @throws {ConfigLoadError} - the block contains a key outside the known set
 */
function assertKnownKeys(
  block: Record<string, unknown> | undefined,
  known: ReadonlySet<string>,
  prefix: string,
  separatelyRefused: ReadonlySet<string> = new Set(),
): void {
  // A missing or non-mapping section supplies no keys here, so the caller can continue its other config checks.
  if (!block) {
    return;
  }
  const unknownKey = Object.keys(block).find((key) => !known.has(key) && !separatelyRefused.has(key));
  if (unknownKey === undefined) {
    return;
  }
  const rejected = JSON.stringify(prefix + unknownKey);
  const accepted = [...known].sort().map((key) => prefix + key).join(", ");
  throw new ConfigLoadError(`Unknown config key ${rejected}. Valid keys: ${accepted}.`, SUGGEST_EDIT_CONFIG);
}

/**
 * Applies the user's configured line and byte limits before analysis so the report can explain any truncated checks.
 * Omitted settings inherit the current budget; null values are invalid.
 *
 * @param config - effective configuration whose `deepScanBudget` is updated in place
 * @param parsedConfig - parsed config mapping that may contain a `deepScanBudget` block
 * @returns Nothing. Updates `config.deepScanBudget` in place when `deepScanBudget` is configured.
 * @throws {ConfigLoadError} for an invalid budget mapping, unknown key, or invalid enabled flag or limit.
 */
function applyDeepScanBudgetConfig(config: Config, parsedConfig: Record<string, unknown>): void {
  const rawBudget = parsedConfig.deepScanBudget;
  // A project with no budget block keeps the current limits.
  if (rawBudget === undefined) {
    return;
  }
  const budget = objectValue(rawBudget);
  // An explicit null does not select a budget. Users who want unlimited analysis can set enabled to false.
  if (!budget) {
    throw new ConfigLoadError('Config key "deepScanBudget" must be a mapping.', SUGGEST_EDIT_CONFIG);
  }
  const allowedKeys = new Set(["enabled", "maxLines", "maxBytes"]);
  const unknownKey = Object.keys(budget).find((key) => !allowedKeys.has(key));
  // A typo such as maxLine could make a user think a limit is in effect when it was ignored.
  if (unknownKey) {
    throw new ConfigLoadError(`Unknown deepScanBudget key: ${JSON.stringify(unknownKey)}. Valid keys: enabled, maxLines, maxBytes.`, SUGGEST_EDIT_CONFIG);
  }
  // A user can change just the line or byte limit and keep the inherited enabled setting.
  const enabled = budget.enabled === undefined ? config.deepScanBudget.enabled : budget.enabled;
  // An explicit null or string gives the user an error with the accepted settings.
  if (typeof enabled !== "boolean") {
    throw new ConfigLoadError('Config key "deepScanBudget.enabled" must be true or false.', SUGGEST_EDIT_CONFIG);
  }
  const maxLines = positiveBudgetLimit(budget.maxLines, "maxLines", config.deepScanBudget.maxLines);
  const maxBytes = positiveBudgetLimit(budget.maxBytes, "maxBytes", config.deepScanBudget.maxBytes);
  config.deepScanBudget = { enabled, maxLines, maxBytes, override: "config" };
}

/**
 * Validates a configured scan bound as a safe positive integer, or returns the caller's fallback when omitted.
 *
 * @param configuredLimit - raw limit value supplied under `deepScanBudget`
 * @param key - limit key name (`maxLines` or `maxBytes`) reported in the config error
 * @param fallback - inherited bound returned when `configuredLimit` is undefined
 * @returns Validated positive integer limit, or `fallback` when omitted.
 * @throws {ConfigLoadError} - when the limit is set but is not a number, not a safe integer, or not greater than zero.
 */
function positiveBudgetLimit(configuredLimit: unknown, key: "maxLines" | "maxBytes", fallback: number): number {
  if (configuredLimit === undefined) {
    return fallback;
  }
  if (typeof configuredLimit !== "number" || !Number.isSafeInteger(configuredLimit) || configuredLimit <= 0) {
    throw new ConfigLoadError(`Config key "deepScanBudget.${key}" must be a positive integer.`, SUGGEST_EDIT_CONFIG);
  }
  return configuredLimit;
}

/**
 * Applies a CLI budget choice to the effective config; an absent choice leaves the existing budget in effect.
 * Enabling sets both limits from the CLI, disabling retains the existing limits, and either choice records the CLI as source.
 *
 * @param config - effective configuration whose `deepScanBudget` is updated in place
 * @param override - CLI budget override when supplied, or `undefined` to preserve existing settings
 * @returns Nothing. Mutates `config.deepScanBudget` when `override` is present.
 */
function applyDeepScanBudgetOverride(config: Config, override: DeepScanBudgetOverride | undefined): void {
  if (!override) {
    return;
  }
  config.deepScanBudget = override.enabled
    ? { enabled: true, maxLines: override.maxLines, maxBytes: override.maxBytes, override: "cli" }
    : { ...config.deepScanBudget, enabled: false, override: "cli" };
}

/**
 * Checks the parsed configuration's required schema version before any user setting affects the scan.
 * Throws with migration guidance for missing or unsupported versions; the supported value already matches the default config.
 *
 * @param parsedConfig - raw parsed configuration mapping expected to carry `schemaVersion`
 * @returns Nothing. Completes when `schemaVersion` equals `"gruff-ts.config.v0.1"`.
 * @throws {ConfigLoadError} - when schemaVersion is missing or is any value other than "gruff-ts.config.v0.1".
 */
function applySchemaVersionConfig(parsedConfig: Record<string, unknown>): void {
  const schemaVersion = parsedConfig.schemaVersion;
  // A missing version leaves Gruff unable to know which configuration contract the user intended.
  if (schemaVersion === undefined) {
    throw new ConfigLoadError('Config must include `schemaVersion: gruff-ts.config.v0.1` at the top.', SUGGEST_INIT_FORCE);
  }
  // Any other version is unsupported and must not be interpreted as the current schema.
  if (schemaVersion !== "gruff-ts.config.v0.1") {
    throw new ConfigLoadError(`Unsupported schemaVersion: ${JSON.stringify(schemaVersion)}. Supported: "gruff-ts.config.v0.1".`, SUGGEST_INIT_FORCE);
  }
}

/**
 * Sets the report's display floor. Existing per-command gates must move to failOn to keep their build behavior.
 *
 * @param config - effective config whose display floor is updated
 * @param parsedConfig - file settings that may supply a minimumSeverity value
 * @returns - nothing. Updates the effective config in place when a valid floor is supplied.
 * @throws {ConfigLoadError} - when minimumSeverity is a mapping or a supplied value other than advisory, warning, or error
 */
function applyDisplayFloorConfig(config: Config, parsedConfig: Record<string, unknown>): void {
  const configuredFloor = parsedConfig.minimumSeverity;
  // An omitted key leaves the current display floor in effect.
  if (configuredFloor === undefined) {
    return;
  }
  // A per-command map is the older `minimumSeverity` shape; loading stops with exit 2 and the `migrate-config` commands.
  if (objectValue(configuredFloor)) {
    throw legacyConfigError(LEGACY_MINIMUM_SEVERITY_ERROR);
  }
  if (configuredFloor !== "advisory" && configuredFloor !== "warning" && configuredFloor !== "error") {
    throw new ConfigLoadError(`Config key "minimumSeverity" must be one of: advisory, warning, error. Got: ${JSON.stringify(configuredFloor)}.`, SUGGEST_EDIT_CONFIG);
  }
  config.displayFloor = configuredFloor;
}

/**
 * Loads a project's per-command exit gates so a developer and CI get the same result without repeating `--fail-on`.
 *
 * @param config - effective configuration whose `minimumSeverity` map receives validated command gates
 * @param parsedConfig - parsed configuration mapping that may supply a `failOn` section
 * @returns Nothing. Populates `config.minimumSeverity` in place for each configured command gate.
 * @throws {ConfigLoadError} for a non-mapping, an unknown command, or an invalid threshold.
 */
function applyFailOnConfig(config: Config, parsedConfig: Record<string, unknown>): void {
  // Omitting failOn keeps the current command thresholds.
  if (parsedConfig.failOn === undefined) {
    return;
  }
  const block = objectValue(parsedConfig.failOn);
  // A bare `failOn: warning` gives no command to gate. Ask the user to name one, such as analyse.
  if (!block) {
    throw new ConfigLoadError('Config key "failOn" must be a mapping of commands to thresholds.', SUGGEST_EDIT_CONFIG);
  }
  // Apply each gate so a project can fail analyse at warning while allowing summary to exit successfully.
  for (const [commandName, value] of Object.entries(block)) {
    config.minimumSeverity.set(assertGatedCommand(commandName), parseFailThresholdConfig(value));
  }
}

/**
 * Checks a `failOn` command name to confirm it supports a configured exit threshold.
 * Throws for `dashboard` and unknown names because they cannot provide the gate the configuration implies.
 *
 * @param commandName - command key read from the `failOn` configuration block
 * @returns Unchanged `commandName` narrowed to the supported gated commands.
 * @throws {ConfigLoadError} - when commandName is dashboard or any name other than analyse, summary, or report.
 */
function assertGatedCommand(commandName: string): MinimumSeverityCommand {
  // Dashboard has no --fail-on behavior, so accepting it would promise users a gate that cannot run.
  if (commandName === "dashboard") {
    throw new ConfigLoadError('Unknown command in failOn: "dashboard". The dashboard subcommand does not currently expose a --fail-on flag; configuring its threshold is not supported.', "Remove the `dashboard:` line from `failOn:` in `.gruff-ts.yaml`, or open an issue if dashboard should gate.");
  }
  // These are the only commands whose user-facing exit status supports a configured minimum severity.
  if (commandName === "analyse" || commandName === "summary" || commandName === "report") {
    return commandName;
  }
  throw new ConfigLoadError(`Unknown command in failOn: ${JSON.stringify(commandName)}. Valid keys: analyse, summary, report.`, SUGGEST_EDIT_CONFIG);
}

/**
 * Validates a configured exit threshold against the CLI's accepted values.
 * Unsupported values fail with the accepted choices instead of silently changing the user's CI gate.
 *
 * @param configuredThreshold - raw threshold value configured for a gated command
 * @returns Validated fail threshold (`none`, `advisory`, `warning`, or `error`).
 * @throws {ConfigLoadError} - when the configured threshold is not none, advisory, warning, or error.
 */
function parseFailThresholdConfig(configuredThreshold: unknown): FailThreshold {
  // CLI resolution receives none as an explicit gate choice, distinct from an omitted threshold.
  if (configuredThreshold === "none" || configuredThreshold === "advisory" || configuredThreshold === "warning" || configuredThreshold === "error") {
    return configuredThreshold;
  }
  throw new ConfigLoadError(`FailThreshold must be one of: advisory, warning, error, none. Got: ${JSON.stringify(configuredThreshold)}.`, SUGGEST_EDIT_CONFIG);
}

/**
 * Looks up the configured threshold for one command during CLI option resolution.
 * Missing values mean the user did not override that command, so callers continue to the binary default.
 *
 * @param config - effective configuration holding per-command exit thresholds
 * @param command - gated subcommand whose configured threshold is requested
 * @returns Configured threshold for `command`, or `undefined` when unconfigured.
 */
function minimumSeverityFor(config: Config, command: MinimumSeverityCommand): FailThreshold | undefined {
  return config.minimumSeverity.get(command);
}

/**
 * Replaces the effective config's path exclusions with strings from the parsed `paths.ignore` list.
 * A missing list, a non-list value, or a list with no strings clears these config-based exclusions.
 *
 * @param config - effective configuration whose `ignoredPaths` list is replaced in place
 * @param parsedConfig - parsed configuration mapping that may contain `paths.ignore`
 * @returns Nothing. Updates `config.ignoredPaths` in place.
 */
function applyPathConfig(config: Config, parsedConfig: Record<string, unknown>): void {
  const paths = objectValue(parsedConfig.paths);
  config.ignoredPaths = arrayValue(paths?.ignore).filter(isString);
}

/**
 * Updates the effective config from parsed allowlists, lowercasing supplied naming values for matching.
 * A present naming or tracking key replaces its setting (non-lists or stringless lists clear it); omitted keys keep theirs.
 *
 * @param config - effective configuration whose allowlist sets and tracking tokens are updated in place
 * @param parsedConfig - parsed configuration mapping that may contain an `allowlists` section
 * @returns Nothing. Mutates `config` allowlist sets and compiled `trackingTokens` in place.
 * @throws {ConfigLoadError} - when allowlists.secretPreviews is present or a tracking token string is an invalid regular expression.
 */
function applyAllowlistConfig(config: Config, parsedConfig: Record<string, unknown>): void {
  const allowlists = objectValue(parsedConfig.allowlists);
  const abbreviations = arrayValue(allowlists?.acceptedAbbreviations).filter(isString);
  // A supplied abbreviation list replaces the defaults, including when the user intentionally supplies an empty list.
  if (allowlists && "acceptedAbbreviations" in allowlists) {
    config.acceptedAbbreviations = new Set(abbreviations.map((value) => value.toLowerCase()));
  }
  // Even an empty legacy list stops loading because category redaction markers are unconditional.
  if (allowlists && "secretPreviews" in allowlists) {
    throw legacyConfigError(LEGACY_SECRET_PREVIEWS_ERROR);
  }
  applyNamingAllowlist(config, allowlists, "acceptedClassFilePairs");
  applyNamingAllowlist(config, allowlists, "placeholderNames");
  // Tracking tokens are project vocabulary, so none ship by default. Each supplied string becomes a case-insensitive pattern.
  if (allowlists && "trackingTokens" in allowlists) {
    config.trackingTokens = arrayValue(allowlists.trackingTokens).filter(isString).map((pattern) => trackingTokenPattern(pattern));
  }
}

/**
 * Compiles a case-insensitive regular expression for a pattern from `allowlists.trackingTokens`.
 *
 * @param pattern - regular expression source text supplied in configuration
 * @returns Case-insensitive regular expression built from `pattern`.
 * @throws {ConfigLoadError} - Invalid syntax stops config loading and identifies the entry to fix or remove.
 */
function trackingTokenPattern(pattern: string): RegExp {
  try {
    return new RegExp(pattern, "i");
  } catch {
    throw new ConfigLoadError(`Config key "allowlists.trackingTokens" holds an invalid regular expression: ${JSON.stringify(pattern)}.`, "Fix or remove that entry in `.gruff-ts.yaml`.");
  }
}

/**
 * Replaces the effective config's naming set for the selected key with lowercase strings from the parsed allowlists.
 * A supplied value with no usable strings clears the selected set; missing sections or keys leave it untouched.
 *
 * @param config - effective configuration whose selected naming set is updated in place
 * @param allowlists - parsed `allowlists` mapping, or `undefined` when omitted
 * @param key - target naming allowlist field (`acceptedClassFilePairs` or `placeholderNames`)
 * @returns Nothing. Replaces `config[key]` when `allowlists` explicitly contains `key`.
 */
function applyNamingAllowlist(config: Config, allowlists: Record<string, unknown> | undefined, key: "acceptedClassFilePairs" | "placeholderNames"): void {
  // If the section or selected key is missing, the current set stays in effect.
  if (!allowlists || !(key in allowlists)) {
    return;
  }
  config[key] = new Set(arrayValue(allowlists[key]).filter(isString).map((value) => value.toLowerCase()));
}

/**
 * Applies per-rule overrides from the parsed `rules` mapping to the effective config.
 * Rejects unknown rule IDs and non-mapping rule entries loudly so malformed settings never become silent no-ops.
 *
 * @param config - effective configuration whose `rules` map receives validated per-rule overrides
 * @param parsedConfig - parsed configuration mapping that may supply a `rules` section
 * @returns Nothing. Populates `config.rules` in place for each valid rule mapping.
 * @throws {ConfigLoadError} when a rule entry is not a mapping, names an unknown rule, has an unknown key, or fails field validation.
 */
function applyRuleConfig(config: Config, parsedConfig: Record<string, unknown>): void {
  const rules = objectValue(parsedConfig.rules);
  // Without a rules mapping, the effective config adds no file overrides from this section.
  if (!rules) {
    return;
  }
  for (const [ruleId, value] of Object.entries(rules)) {
    // A misspelled id would otherwise sit in the map as a silent no-op the user believes is policy.
    if (!isKnownRuleId(ruleId)) {
      // A retired id from an older config gets the `migrate-config` commands; any other unknown id gets the `list-rules` advice below.
      if (isRetiredRuleId(ruleId)) {
        throw legacyConfigError(`Unknown rule id: ${JSON.stringify(ruleId)}. This rule was retired in 0.6.0.`);
      }
      throw new ConfigLoadError(
        `Unknown rule id: ${JSON.stringify(ruleId)}.`,
        "Use a rule id from `gruff-ts list-rules`; `rules:` keys must match the catalogue exactly.",
      );
    }
    const rule = objectValue(value);
    // Reject shorthand scalars such as `size.function-length: false` instead of ignoring the override silently.
    if (!rule) {
      throw new ConfigLoadError(
        `Invalid config for rule ${JSON.stringify(ruleId)}: expected a mapping with enabled, threshold, severity, or options.`,
        SUGGEST_EDIT_CONFIG,
      );
    }
    config.rules.set(ruleId, ruleConfigValue(ruleId, rule));
  }
}

// Every key a rule block may carry; a sibling port's `thresholds:` map is not one of them.
const RULE_BLOCK_KEYS: ReadonlySet<string> = new Set(["enabled", "options", "severity", "threshold"]);

// Option keys that switch a rule on or off for a wider scope, such as the tag rules' `everyCallable`; every other option is numeric.
const BOOLEAN_RULE_OPTION_KEYS: ReadonlySet<string> = new Set(["everyCallable"]);

/**
 * Builds an override from the supplied rule block; direct config and profiles share this field-validation path.
 * Without an `options` mapping callers use option defaults; throws `ConfigLoadError` for unknown keys or invalid fields.
 *
 * @param ruleId - catalogue rule identifier used to select accepted options and identify errors
 * @param rule - parsed mapping of rule override fields (`enabled`, `threshold`, `severity`, `options`)
 * @returns Validated rule override containing explicit fields and validated option values.
 */
function ruleConfigValue(ruleId: string, rule: Record<string, unknown>): RuleOverride {
  // A key alongside threshold that gruff-ts does not read, such as a sibling port's spelling, is refused, not ignored.
  assertKnownKeys(rule, RULE_BLOCK_KEYS, `rules.${ruleId}.`);
  assertRuleThresholdConfig(rule);
  assertRuleEnabledConfig(rule);
  const ruleOverride: RuleOverride = { options: validatedRuleOptions(ruleId, rule.options) };
  applyRuleEnabledConfig(ruleOverride, rule);
  applyRuleThresholdConfig(ruleOverride, rule);
  applyRuleSeverityConfig(ruleOverride, rule);
  return ruleOverride;
}

/**
 * Validates the rule block's explicit `enabled` setting before it can change the user's scan.
 * Missing means inherit; throws on YAML words such as `no` because only `true` and `false` reliably control the rule.
 *
 * @param rule - parsed rule mapping to inspect for an `enabled` setting
 * @returns Nothing. Completes when `enabled` is omitted or strictly a true/false flag.
 * @throws {ConfigLoadError} - when the rule block sets enabled to a non-boolean value.
 */
function assertRuleEnabledConfig(rule: Record<string, unknown>): void {
  // A supplied non-boolean would otherwise look like a successful enable or disable choice while doing nothing.
  if ("enabled" in rule && typeof rule.enabled !== "boolean") {
    throw new ConfigLoadError(
      `Rule config key "enabled" must be true or false; got ${JSON.stringify(rule.enabled)}.`,
      "YAML 1.2 treats `no`/`off`/`yes`/`on` as strings - write `enabled: true` or `enabled: false`.",
    );
  }
}

/**
 * Checks the rule block's optional `threshold` and `severity` overrides independently before analysis.
 * Omitted fields keep their inherited settings; invalid overrides identify the exact field to correct.
 *
 * @param rule - parsed rule mapping to inspect for `threshold` and `severity`
 * @returns Nothing. Completes when supplied `threshold` and `severity` overrides are valid.
 * @throws {ConfigLoadError} - when threshold is nonnumeric or severity is outside advisory, warning, and error.
 */
function assertRuleThresholdConfig(rule: Record<string, unknown>): void {
  // A supplied threshold must be numeric to define a meaningful rule boundary for the user.
  if ("threshold" in rule && typeof rule.threshold !== "number") {
    throw new ConfigLoadError('Rule config key "threshold" must be numeric.', SUGGEST_EDIT_CONFIG);
  }
  // A supplied severity must use the report severity names that --fail-on compares against.
  if ("severity" in rule && !isSeverity(rule.severity)) {
    throw new ConfigLoadError('Rule config key "severity" must be "advisory", "warning", or "error".', SUGGEST_EDIT_CONFIG);
  }
}

/**
 * Copies an explicit `enabled` choice from the configured rule entry into the supplied rule override.
 * Missing values preserve the profile or descriptor behavior the user already selected.
 *
 * @param ruleOverride - target override object updated in place
 * @param rule - parsed rule mapping that may supply an explicit `enabled` flag
 * @returns Nothing. Sets `ruleOverride.enabled` when `rule.enabled` is a true/false flag.
 */
function applyRuleEnabledConfig(ruleOverride: RuleOverride, rule: Record<string, unknown>): void {
  // Only an explicit boolean represents a user choice to enable or disable the rule.
  if (typeof rule.enabled === "boolean") {
    ruleOverride.enabled = rule.enabled;
  }
}

/**
 * Copies a numeric threshold from the configured rule entry into the supplied rule override.
 *
 * @param ruleOverride - target override object updated in place
 * @param rule - parsed rule mapping that may supply a numeric `threshold`
 * @returns Nothing. Sets `ruleOverride.threshold` when `rule.threshold` is numeric.
 */
function applyRuleThresholdConfig(ruleOverride: RuleOverride, rule: Record<string, unknown>): void {
  // A missing or nonnumeric setting leaves the override untouched, preserving the inherited threshold when no override exists.
  if (typeof rule.threshold === "number") {
    ruleOverride.threshold = rule.threshold;
  }
}

/**
 * Copies a supported severity from the configured rule entry into the supplied rule override.
 * Missing or unsupported values leave the inherited severity untouched.
 *
 * @param ruleOverride - target override object updated in place
 * @param rule - parsed rule mapping that may supply a `severity` override
 * @returns Nothing. Sets `ruleOverride.severity` when `rule.severity` is a valid severity.
 */
function applyRuleSeverityConfig(ruleOverride: RuleOverride, rule: Record<string, unknown>): void {
  // Only a supported severity can change how the finding appears and affects exit thresholds.
  if (isSeverity(rule.severity)) {
    ruleOverride.severity = rule.severity;
  }
}

/**
 * Validates options from `optionsValue` for `ruleId`, using that rule's public option catalogue.
 * Undefined, null, arrays, and non-object values yield an empty map, leaving the rule's option defaults in use.
 *
 * @param ruleId - catalogue rule identifier whose accepted option keys are enforced
 * @param optionsValue - raw `options` value supplied in a rule configuration block
 * @returns Validated option map keyed by option name.
 * @throws {ConfigLoadError} - when an option name is not one the rule accepts, or its value has the wrong type.
 */
function validatedRuleOptions(ruleId: string, optionsValue: unknown): Map<string, number | boolean> {
  const options = new Map<string, number | boolean>();
  const configuredOptions = objectValue(optionsValue);
  // No options mapping means this rule uses its documented option defaults.
  if (!configuredOptions) {
    return options;
  }
  const acceptedKeys = ruleOptionKeys(ruleId);
  // Every supplied option must be both supported by the rule and of its type before analysis uses it.
  for (const [name, option] of Object.entries(configuredOptions)) {
    // Reject unknown keys first so a typo is reported as the typo, not as a type error.
    if (!acceptedKeys.includes(name)) {
      const accepted = acceptedKeys.length > 0 ? `accepts options: ${acceptedKeys.join(", ")}` : "accepts no options";
      throw new ConfigLoadError(`Unknown option ${JSON.stringify(name)} for rule ${ruleId}; the rule ${accepted}.`, SUGGEST_EDIT_CONFIG);
    }
    options.set(name, ruleOptionValue(ruleId, name, option));
  }
  return options;
}

/**
 * Validates one rule option value using boolean or numeric checks selected by `name`.
 *
 * @param ruleId - catalogue rule identifier reported in error diagnostics
 * @param name - option key selecting boolean switch validation or numeric validation
 * @param option - raw configured option value for `name`
 * @returns Unchanged `option` value once confirmed to match the expected type.
 * @throws {ConfigLoadError} - when a switch is not a boolean, or a numeric option is not a number.
 */
function ruleOptionValue(ruleId: string, name: string, option: unknown): number | boolean {
  const isSwitch = BOOLEAN_RULE_OPTION_KEYS.has(name);
  // A switch takes only true or false, so a YAML word such as yes cannot look like a choice that does nothing.
  if (isSwitch && typeof option === "boolean") {
    return option;
  }
  // A numeric option takes only a number, because nothing else can define the boundary the user intended.
  if (!isSwitch && typeof option === "number") {
    return option;
  }
  const expected = isSwitch ? "true or false" : "numeric";
  throw new ConfigLoadError(`Rule config option ${JSON.stringify(name)} for ${ruleId} must be ${expected}; got ${JSON.stringify(option)}.`, SUGGEST_EDIT_CONFIG);
}

/**
 * Finds the first candidate under `projectRoot` that is a regular file, for zero-argument config discovery.
 * Returns `undefined` when there is none, so loading starts from built-in defaults.
 *
 * @param projectRoot - workspace directory checked in deterministic priority order for default config files
 * @returns Path to the first regular candidate config file, or `undefined` when there is none.
 */
function defaultConfigPath(projectRoot: string): string | undefined {
  // Config names are checked in documented priority order so users get a deterministic selection.
  for (const fileName of DEFAULT_CONFIG_FILES) {
    const candidate = join(projectRoot, fileName);
    // Discovery selects one path. The loader handles reading and validation.
    // Git can store a link to a device under this name, and reading one may never end.
    if (existsSync(candidate) && statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return undefined;
}

/**
 * Determines whether one rule should run for the user's scan.
 * If the effective config has no enabled override for the rule, it runs unless its descriptor disables it by default.
 *
 * @param config - effective analysis configuration holding per-rule overrides
 * @param ruleId - catalogue rule identifier to query
 * @returns Whether `ruleId` is enabled for the scan.
 */
function ruleEnabled(config: Config, ruleId: string): boolean {
  return config.rules.get(ruleId)?.enabled ?? ruleDefaultEnabled(ruleId);
}

/**
 * Looks up the configured threshold for one rule or falls back to the caller's documented default.
 * Rules use this during analysis so omitted user settings behave consistently.
 *
 * @param config - effective analysis configuration holding per-rule overrides
 * @param ruleId - catalogue rule identifier to query
 * @param defaultValue - fallback limit used when no threshold override is configured
 * @returns Configured threshold for `ruleId`, or `defaultValue` when omitted.
 */
function threshold(config: Config, ruleId: string, defaultValue: number): number {
  return config.rules.get(ruleId)?.threshold ?? defaultValue;
}

/**
 * Looks up the configured severity for one rule or falls back to the descriptor default shown to users.
 * Rules use this when building findings so report severity and exit behavior stay aligned.
 *
 * @param config - effective analysis configuration holding per-rule overrides
 * @param ruleId - catalogue rule identifier to query
 * @param defaultSeverity - fallback severity used when no override is configured
 * @returns Effective severity for `ruleId`.
 */
function ruleSeverity(config: Config, ruleId: string, defaultSeverity: Severity): Severity {
  return config.rules.get(ruleId)?.severity ?? defaultSeverity;
}

/**
 * Looks up the named numeric option for the selected rule in the effective config.
 *
 * @param config - effective analysis configuration holding per-rule overrides
 * @param ruleId - catalogue rule identifier to query
 * @param name - option key to read from the rule's validated options map
 * @param defaultValue - fallback value returned when the option is missing or has another type
 * @returns Configured option value for `name`, or `defaultValue` when absent or of another type.
 */
function optionNumber(config: Config, ruleId: string, name: string, defaultValue: number): number {
  const option = config.rules.get(ruleId)?.options.get(name);
  return typeof option === "number" ? option : defaultValue;
}

/**
 * Looks up a named switch for the selected rule in the effective config, such as `everyCallable` for a tag rule.
 *
 * @param config - effective analysis configuration holding per-rule overrides
 * @param ruleId - catalogue rule identifier to query
 * @param name - option key to read from the rule's validated options map
 * @param isOnByDefault - fallback flag returned when the option is missing or has another type
 * @returns Configured switch state for `name`, or `isOnByDefault` when absent or of another type.
 */
function optionBoolean(config: Config, ruleId: string, name: string, isOnByDefault: boolean): boolean {
  const option = config.rules.get(ruleId)?.options.get(name);
  return typeof option === "boolean" ? option : isOnByDefault;
}

/**
 * Checks whether a parsed config value belongs to the public severity vocabulary (`advisory`, `warning`, or `error`).
 * Load-time validation and rule application share this guard so users see one consistent set of accepted values.
 *
 * @param configValue - raw configuration value to test against the supported severity names
 * @returns Whether `configValue` is a valid severity name.
 */
function isSeverity(configValue: unknown): configValue is Severity {
  return configValue === "advisory" || configValue === "warning" || configValue === "error";
}

/**
 * Validates an already-parsed configuration mapping against the 0.6.0 config loader, including inline and built-in `profile:` blocks.
 *
 * Used by `migrate-config` so migrated output is guaranteed loadable before it is written.
 * When `baseDirectory` is supplied, relative file-backed profile references are resolved on disk too.
 *
 * @param parsedConfig - parsed YAML or JSON config object to validate
 * @param baseDirectory - optional folder for resolving file-backed profiles; when omitted, only built-in names and file-shaped paths are checked
 * @returns Nothing. Completes when every key, profile, rule override, allowlist, and sensitive exclusion passes 0.6.0 validation.
 * @throws {ConfigLoadError} - when any key, profile, rule id, option, allowlist, or sensitive exclusion would be rejected by `loadConfig`.
 */
function validateParsedConfig(parsedConfig: Record<string, unknown>, baseDirectory?: string): void {
  applyConfigValues(defaultConfig(), parsedConfig);
  // A migrated `profile:` must still name a real profile, or the migrated file would fail when the user next runs a scan.
  if (parsedConfig.profile !== undefined) {
    validateProfileValue(parseProfileSpec(parsedConfig.profile), baseDirectory);
  }
}

/**
 * Validates a parsed `profile:` specification against built-in presets, rule IDs, and optionally on-disk file references.
 *
 * @param spec - parsed string or inline profile specification from configuration
 * @param baseDirectory - optional folder for resolving file-backed profiles; when omitted, on-disk profile files cannot be opened
 * @returns Nothing. Throws when the profile references an unknown preset/rule or fails resolution.
 * @throws {ConfigLoadError} - when a rule ID, built-in profile name, or referenced profile file is invalid.
 */
function validateProfileValue(spec: ProfileSpec, baseDirectory: string | undefined): void {
  // When the config's folder is known, resolve the profile exactly as a scan would, including profile files on disk.
  if (baseDirectory !== undefined) {
    resolveProfile(spec, baseDirectory);
    return;
  }
  // An inline profile can override rules; each one must be a rule ID this version knows.
  if (typeof spec === "object") {
    // The first unknown rule ID stops the migration with a config error.
    for (const ruleId of Object.keys(spec.rules ?? {})) {
      assertKnownProfileRule(ruleId);
    }
  }
  const ref = typeof spec === "string" ? spec : spec.extends;
  // An inline profile without `extends:` has no base profile to check.
  if (ref === undefined) {
    return;
  }
  const isBuiltIn = BUILT_IN_PROFILES.has(ref) || BUILT_IN_PROFILES.has(`gruff.${ref}`);
  const looksLikeFilePath = /[\\/]|(?:\.ya?ml|\.json)$/iu.test(ref);
  // Without a folder to resolve files against, accept only a built-in name or a value shaped like a profile file path.
  if (!isBuiltIn && !looksLikeFilePath) {
    throw new ConfigLoadError(
      `Unknown profile: ${JSON.stringify(ref)}.`,
      `Use a built-in profile name (${builtInProfileNames().join(", ")}) or point at an existing .yaml/.yml/.json profile file.`,
    );
  }
}

/**
 * Include migration steps on every CLI surface that reports a legacy config refusal.
 * Runs when loading meets a per-command `minimumSeverity` map, `allowlists.secretPreviews`, or a retired rule id; the run exits 2.
 *
 * @param message - Names the rejected legacy setting.
 * @returns A config error with the migration command in the analysis diagnostic and hook remediation.
 */
function legacyConfigError(message: string): ConfigLoadError {
  return new ConfigLoadError(message, LEGACY_CONFIG_MIGRATION, true, { includeSuggestionInDiagnostic: true });
}

/**
 * Identify retired rules eligible for migration while leaving unknown IDs to normal validation.
 * Config loading calls it for each `rules:` key that the live catalogue does not know.
 *
 * @param ruleId - Candidate rule ID from configuration.
 * @returns True when the ID is retired and absent from the live catalogue.
 */
function isRetiredRuleId(ruleId: string): boolean {
  return RETIRED_0_5_RULE_IDS.has(ruleId) && !isKnownRuleId(ruleId);
}

export { defaultConfigPath, isRetiredRuleId, loadConfig, minimumSeverityFor, optionBoolean, optionNumber, resolveProfile, ruleEnabled, ruleSeverity, threshold, validateParsedConfig };
