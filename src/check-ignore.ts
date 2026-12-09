// Explains ignore decisions for explicit path operands before a hook or CI script starts a scan.
// Config comes from the same project root as analysis. Local paths are shown relative to the launch directory.
//
// Like git check-ignore, this command exits 0 for at least one ignored path, 1 for none and 2 for a config error.
import { cwd } from "node:process";
import { projectRootFromTargets, targetsFromLaunchDirectory } from "./analyser.ts";
import { loadConfig } from "./config.ts";
import { absolutize, classifyPathIgnore, displayPath, type PathIgnoreClassification } from "./discovery.ts";
import type { AnalysisOptions } from "./types.ts";

/** Output encodings supported by the `check-ignore` command. */
export type CheckIgnoreFormat = "text" | "json";

/**
 * Reads config from the project root `analyse` would pick for the same paths and classifies each path through discovery ignore rules.
 * Config paths.ignore takes precedence over other ignore sources.
 *
 * @param inputs - File or directory paths, relative to the launch directory, to classify against the ignore rules.
 * @param options - Analysis options that select config and control whether ordinary ignore rules are bypassed.
 * @returns One classification per input in order, using launch-directory paths and including the matching source and pattern for ignored paths.
 */
export function checkIgnore(inputs: string[], options: AnalysisOptions): PathIgnoreClassification[] {
  const launchDirectory = cwd();
  // From src/, checking example.ts uses project-root patterns for src/example.ts and reports it as example.ts.
  const projectRoot = projectRootFromTargets(inputs);
  const config = loadConfig(projectRoot, targetsFromLaunchDirectory({ ...options, paths: inputs }));
  return inputs.map((input) => {
    const absolute = absolutize(launchDirectory, input);
    return { ...classifyPathIgnore(projectRoot, absolute, options, config), path: displayPath(launchDirectory, absolute) };
  });
}

/**
 * Converts path classifications to the `git check-ignore` exit status.
 * The CLI's `runWithConfigErrorHandling` assigns exit 2 for configuration failures.
 *
 * @param results - Path ignore classifications produced by `checkIgnore`.
 * @returns `0` if any path in `results` is ignored, and `1` otherwise, including for an empty list.
 */
export function checkIgnoreExitCode(results: PathIgnoreClassification[]): number {
  return results.some((result) => result.isIgnored) ? 0 : 1;
}

/**
 * Formats path classifications as JSON or tab-delimited text.
 * JSON includes every path with `null` for missing match details; text lists ignored paths with a tab before `source:pattern`.
 *
 * @param results - Path ignore classifications to format.
 * @param format - Output format (`"json"` for all paths, `"text"` for ignored paths only).
 * @returns Formatted classification output, or an empty string in `"text"` format when no path is ignored.
 */
export function renderCheckIgnore(results: PathIgnoreClassification[], format: CheckIgnoreFormat): string {
  if (format === "json") {
    return JSON.stringify(
      results.map((result) => ({
        path: result.path,
        ignored: result.isIgnored,
        source: result.source ?? null,
        pattern: result.pattern ?? null,
      })),
      null,
      2,
    );
  }
  return results
    .filter((result) => result.isIgnored)
    .map((result) => `${result.path}\t${result.source}:${result.pattern}`)
    .join("\n");
}
