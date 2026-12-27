// Writes a small project configuration and preserves overrides when regenerating an older starter.
// A scan only offers setup interactively when the project has no config.
import { existsSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createInterface } from "node:readline/promises";
import { isDeepStrictEqual } from "node:util";
import { ConfigLoadError } from "./config-load-error.ts";
import { objectValue, parseYamlConfig } from "./config-parse.ts";
import { DEEP_SCAN_DEFAULT_MAX_BYTES, DEEP_SCAN_DEFAULT_MAX_LINES, defaultConfigPath, validateParsedConfig } from "./config.ts";
import { extractPreservedConfigFields } from "./config-preservation.ts";
import { ruleDescriptors } from "./rules.ts";

const DEFAULT_CONFIG_FILE_NAME = ".gruff-ts.yaml";

// Default option values for rules declaring `optionKeys`, mirrored here so `gruff-ts init` stays self-contained.
// `init-config.test.ts` asserts parity with the live `optionNumber`/`optionBoolean` defaults in rule implementations.
const RULE_OPTION_DEFAULTS: Readonly<Record<string, Readonly<Record<string, number | boolean>>>> = {
  "design.large-module-concentration": { minFiles: 4, minLines: 80 },
  "docs.missing-param-tag": { everyCallable: true },
  "docs.missing-return-tag": { everyCallable: true },
};

// Starter abbreviation allowlist copied from `defaultConfig()` in `config.ts`, emitted as a readable YAML block sequence.
// Project-specific domain acronyms belong in the repository's `.gruff-ts.yaml` rather than this universal starter list.
const DEFAULT_ACCEPTED_ABBREVIATIONS: readonly string[] = [
  "age", "app", "db", "fs", "id", "io", "key", "log", "max", "min", "now", "raw", "rx", "tx", "ui", "url",
];

// Starter agent-harness ignore globs seeded into `paths.ignore` on fresh `gruff-ts init`.
// `.github/**` is intentionally omitted so GitHub Actions security rules run on newly initialized repositories.
const DEFAULT_IGNORED_PATHS: readonly string[] = [
  ".agents/**",
  ".antigravitycli/**",
  ".claude/**",
  ".codex/**",
  ".goat-flow/**",
];

// Result of an init write attempt, including the no-clobber branches for existing config files and for a device or a pipe.
interface InitResult {
  removed?: string[];
  path: string;
  status: "written" | "overwritten" | "exists" | "not-a-file";
}

// Inputs `analyse` and `summary` pass before deciding whether to prompt the user to run `gruff-ts init`.
//
// All three TTY flags matter so piped JSON commands (such as `--format=json | jq`) never block on an invisible interactive prompt.
interface InitPromptContext {
  projectRoot: string;
  shouldSkipConfig: boolean;
  hasExplicitConfig: boolean;
  isInteractionAllowed: boolean;
  isOutputSuppressed: boolean;
  isMachineFormat?: boolean;
  isStdinTty: boolean;
  isStdoutTty: boolean;
  isStderrTty: boolean;
}

/**
 * Builds a starter that inherits rule defaults.
 * The scan scope is invariant on refresh. Only new projects get the starter ignores.
 *
 * @param ignoredPaths - local ignores or the agent directories seeded on first use
 * @param settings - validated overrides from an existing file
 * @returns YAML ready for the project loader
 */
function renderDefaultConfig(
  ignoredPaths: readonly string[] = DEFAULT_IGNORED_PATHS,
  settings: Record<string, unknown> = {},
): string {
  const { schemaVersion = "gruff-ts.config.v0.1", paths, allowlists, ...overrides } = settings;
  const { acceptedAbbreviations = DEFAULT_ACCEPTED_ABBREVIATIONS, ...otherLists } = objectValue(allowlists) ?? {};
  const abbreviations = isDeepStrictEqual(acceptedAbbreviations, DEFAULT_ACCEPTED_ABBREVIATIONS)
    ? ["  acceptedAbbreviations:", ...DEFAULT_ACCEPTED_ABBREVIATIONS.map((word) => `    - ${word}`)]
    : renderFields({ acceptedAbbreviations }, "  ");
  return [
    `schemaVersion: ${schemaVersion}`,
    "",
    renderPathsSection(ignoredPaths),
    "",
    "allowlists:",
    "  # Abbreviations listed here are accepted in identifiers without a naming finding.",
    "  # Replace this list with the short terms reviewers accept in this project.",
    ...abbreviations,
    ...renderFields(otherLists, "  "),
    "",
    ...renderFields(overrides, ""),
    ...(overrides.rules === undefined ? [
      "# Uncomment to override the file length limit and severity.",
      "# rules:",
      "#   size.file-length:",
      "#     threshold: 800",
      "#     severity: warning",
    ] : []),
  ].join("\n") + "\n";
}

/**
 * Formats the loader's mappings and lists, including the mappings in sensitiveExclusions.
 *
 * @param fields - validated configuration entries
 * @param indent - space prefix at this mapping depth
 * @returns block YAML with quoted strings, including strings that look like numbers or booleans
 */
function renderFields(fields: Record<string, unknown>, indent: string): string[] {
  return Object.entries(fields).flatMap(([key, value]) => {
    const label = `${indent}${key}:`;
    const block = objectValue(value);
    if (block && Object.keys(block).length > 0) {
      return [label, ...renderFields(block, indent + "  ")];
    }
    if (Array.isArray(value) && value.length > 0) {
      const lines = value.flatMap((entry: unknown) => {
        const mapping = objectValue(entry);
        if (!mapping) return [`${indent}  - ${JSON.stringify(entry)}`];
        const [first, ...rest] = renderFields(mapping, indent + "    ");
        return [`${indent}  - ${first?.trimStart()}`, ...rest];
      });
      return [label, ...lines];
    }
    return [`${label} ${JSON.stringify(value)}`];
  });
}

/**
 * Removes settings equal to installed defaults and records their full names for the user.
 *
 * @param fields - editable mapping from the current file
 * @param defaults - values inherited when the corresponding keys are absent
 * @param removed - names to report after a successful write
 * @param prefix - path to this mapping in the file
 * @returns Nothing. Changes only matching leaves and their emptied parents.
 */
function removeDefaults(fields: Record<string, unknown>, defaults: Record<string, unknown>, removed: string[], prefix = ""): void {
  for (const [key, fallback] of Object.entries(defaults)) {
    if (!Object.hasOwn(fields, key)) continue;
    const child = objectValue(fields[key]);
    const inherited = objectValue(fallback);
    if (child && inherited) {
      if (Object.keys(child).length === 0 && prefix !== "rules.") removed.push(prefix + key);
      removeDefaults(child, inherited, removed, `${prefix}${key}.`);
      // Even an empty rule mapping masks that rule in a subsequently selected CLI profile.
      if (Object.keys(child).length === 0 && prefix !== "rules.") delete fields[key];
    } else if (isDeepStrictEqual(fields[key], fallback)) {
      removed.push(prefix + key);
      delete fields[key];
    }
  }
}

/**
 * Reads project overrides before regeneration.
 * Profile precedence is invariant. An explicit rule masks the whole corresponding profile entry,
 * even when the rule matches the registry.
 *
 * @param path - selected config file, including supported aliases
 * @param projectRoot - directory for resolving any referenced profile
 * @param removed - settings that will inherit their current values after regeneration
 * @returns validated settings and ignore globs to render in the canonical file
 */
function readOverrides(path: string, projectRoot: string, removed: string[]) {
  const { raw, ignoredPaths } = extractPreservedConfigFields(path);
  const settings: Record<string, unknown> = { schemaVersion: "gruff-ts.config.v0.1", ...raw };
  validateParsedConfig(settings, projectRoot);
  const rules = Object.fromEntries(ruleDescriptors().map(({ ruleId, isEnabledByDefault, severity, threshold }) => [
    ruleId, { enabled: isEnabledByDefault !== false, severity, threshold, options: RULE_OPTION_DEFAULTS[ruleId] },
  ]));
  removeDefaults(settings, {
    failOn: { analyse: "advisory", summary: "none", report: "none" },
    sensitiveExclusions: [],
    allowlists: { acceptedClassFilePairs: [], trackingTokens: [] },
    deepScanBudget: { enabled: true, maxLines: DEEP_SCAN_DEFAULT_MAX_LINES, maxBytes: DEEP_SCAN_DEFAULT_MAX_BYTES },
    ...(raw.profile === undefined ? { rules } : {}),
  }, removed);
  return { settings, ignoredPaths: Object.keys(raw).length === 0 ? DEFAULT_IGNORED_PATHS : ignoredPaths };
}

/**
 * Writes .gruff-ts.yaml when no supported config exists or force is enabled.
 * Uses DEFAULT_CONFIG_FILES precedence so the caller can name the blocking file or carry its settings forward on a forced write.
 *
 * @param projectRoot - directory to search for the incumbent config and write the canonical file
 * @param shouldOverwrite - allows a canonical write even when a supported config already exists
 * @returns the incumbent path with exists when skipped, or the canonical path with written or overwritten after a write,
 * and with not-a-file when it is not a regular file
 * @throws {ConfigLoadError} when the original or regenerated config fails validation before writing
 * @throws {Error} when the filesystem cannot read or write the selected file
 */
function writeDefaultConfig(projectRoot: string, shouldOverwrite: boolean): InitResult {
  const targetPath = join(projectRoot, DEFAULT_CONFIG_FILE_NAME);
  const existingConfigPath = defaultConfigPath(projectRoot);
  if (existingConfigPath !== undefined && !shouldOverwrite) {
    return { path: existingConfigPath, status: "exists" };
  }
  const targetExists = existsSync(targetPath);
  // A device or a pipe cannot hold the config, and opening one may never end.
  if (targetExists && !statSync(targetPath).isFile()) {
    return { path: targetPath, status: "not-a-file" };
  }
  const removed: string[] = [];
  const existing = existingConfigPath ? readOverrides(existingConfigPath, projectRoot, removed) : undefined;
  const yaml = renderDefaultConfig(existing?.ignoredPaths, existing?.settings);
  const parsed = parseYamlConfig(yaml);
  validateParsedConfig(parsed, projectRoot);
  // Refuse lossy conversions from an alias or a value outside the supported YAML subset.
  if (existing && !isDeepStrictEqual(parsed, {
    ...existing.settings,
    paths: { ignore: existing.ignoredPaths },
    allowlists: { acceptedAbbreviations: DEFAULT_ACCEPTED_ABBREVIATIONS, ...objectValue(existing.settings.allowlists) },
  })) {
    throw new ConfigLoadError("Cannot preserve the existing settings in YAML.", "Review the config before regenerating it.");
  }
  writeFileSync(targetPath, yaml);
  return { path: targetPath, status: targetExists ? "overwritten" : "written", removed };
}

/**
 * Build the `paths` YAML section with guidance comments and configured ignore patterns.
 * Fresh configs seed `DEFAULT_IGNORED_PATHS`; an explicit empty list emits `ignore: []`.
 *
 * @param ignoredPaths - starter or preserved path exclusions written under `paths.ignore`
 * @returns YAML `paths:` block containing either `ignore: []` or JSON-quoted ignore list entries
 */
function renderPathsSection(ignoredPaths: readonly string[]): string {
  const header = [
    "paths:",
    "  # Recursive scans already respect .gitignore plus built-in default directories",
    "  # such as .git, node_modules, build, dist, coverage, and vendor.",
    "  # (.git, dist, and vendor are always skipped; node_modules, build, and coverage apply as fallback when no .gitignore governs.)",
    "  # Add project-specific generated or local outputs here when Git does not ignore them.",
  ];
  if (ignoredPaths.length === 0) {
    return [...header, "  ignore: []"].join("\n");
  }
  return [
    ...header,
    "  ignore:",
    ...ignoredPaths.map((ignoredPath) => `    - ${JSON.stringify(ignoredPath)}`),
  ].join("\n");
}

/**
 * Decide whether analyse or summary may offer init when interaction is allowed and output is not suppressed.
 * Requires no explicit config or opt-out, three TTY streams and no supported config file at the project root.
 *
 * @param context - CLI flags, stream state and project root used to decide whether to prompt
 * @returns Whether the prompt should be shown.
 */
function shouldPromptForInit(context: InitPromptContext): boolean {
  if (!context.isInteractionAllowed) {
    return false;
  }
  // Quiet runs and JSON, SARIF, GitHub or hotspot output never stop to ask, so automation reading stdout is not blocked.
  if (context.isOutputSuppressed || context.isMachineFormat === true) {
    return false;
  }
  if (context.shouldSkipConfig || context.hasExplicitConfig) {
    return false;
  }
  if (!context.isStdinTty || !context.isStdoutTty || !context.isStderrTty) {
    return false;
  }
  return defaultConfigPath(context.projectRoot) === undefined;
}

/**
 * Ask the user a yes/no question on stderr, reading stdin; empty or other answers mean no.
 * The readline interface closes when the question settles.
 *
 * @param question - prompt text written to stderr verbatim
 * @returns true for a trimmed, case-insensitive y or yes; false for other answers
 */
async function promptYesNo(question: string): Promise<boolean> {
  const readlineInterface = createInterface({ input: process.stdin, output: process.stderr });
  try {
    const answer = await readlineInterface.question(question);
    return /^(y|yes)$/i.test(answer.trim());
  } finally {
    readlineInterface.close();
  }
}

export type { InitPromptContext, InitResult };
export {
  DEFAULT_CONFIG_FILE_NAME,
  DEFAULT_IGNORED_PATHS,
  RULE_OPTION_DEFAULTS,
  promptYesNo,
  renderDefaultConfig,
  shouldPromptForInit,
  writeDefaultConfig,
};
