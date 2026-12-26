// Read the whole document so init can validate every setting before replacing a config.
import { ConfigLoadError } from "./config-load-error.ts";
import { isString, objectValue, parseConfigFile } from "./config-parse.ts";
import { hasLegacyCommandGate } from "./migrate-config.ts";

/**
 * Preserves project settings across regeneration, including files predating schemaVersion.
 * A legacy gate moves intact so the normal validator sees invalid commands or thresholds.
 *
 * @param configPath - supported config chosen by the usual discovery order
 * @returns The parsed settings and the exact ignore list, including an explicit empty list.
 * @throws {ConfigLoadError} for invalid syntax, conflicting gates or an unreadable ignore list
 */
export function extractPreservedConfigFields(configPath: string) {
  const raw = parseConfigFile(configPath);
  if (hasLegacyCommandGate(raw)) {
    raw.failOn = raw.minimumSeverity;
    delete raw.minimumSeverity;
  }

  const paths = objectValue(raw.paths);
  if (raw.paths !== undefined && !paths) {
    throw new ConfigLoadError("Config key \"paths\" must be a mapping.", "Correct the paths block before regenerating.");
  }
  const ignore = paths?.ignore;
  if (ignore !== undefined && (!Array.isArray(ignore) || !ignore.every(isString))) {
    throw new ConfigLoadError("Config key \"paths.ignore\" must be a list of strings.", "Correct the ignore list before regenerating.");
  }
  return { raw, ignoredPaths: ignore ?? [] };
}
