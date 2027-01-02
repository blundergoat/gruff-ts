// Handles startup and the two common requests that do not need the analyser.
import { lstatSync, mkdirSync } from "node:fs";
import { enableCompileCache } from "node:module";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { VERSION } from "./constants.ts";

type FlagOrder = "any" | "flags-before-path";

const PROBE = ["hook", "--capabilities", "--format", "json"];
export const HOOK_CONTRACT_VERSION = "gruff.hook.v2";

/**
 * Builds the analyzer identity block shared by the capability and report envelopes.
 *
 * @returns Object identifying the analyzer name (`"gruff-ts"`) and current `VERSION`.
 */
export function analyzerInfo(): { name: "gruff-ts"; version: string } {
  return { name: "gruff-ts", version: VERSION };
}

/**
 * Builds the `gruff.hook.v2` capability handshake so consumers can use its stable `supports` and `flags` fields before requesting analysis.
 *
 * @returns Pretty-printed JSON with a trailing newline advertising contract version, analyzer info, supported features, and CLI flags.
 */
export function renderHookCapabilities(): string {
  return JSON.stringify({
    contractVersion: HOOK_CONTRACT_VERSION,
    analyzer: analyzerInfo(),
    supports: {
      baseline: true,
      baselineV3: true,
      changedRanges: true,
      confidenceGate: true,
      deepScanBudget: true,
      // Producer advertisement only: diagnostics are always reported in-band; the advertised
      // failOnDiagnostics flag is the explicit consumer request that changes exit semantics.
      diagnostics: true,
      diff: true,
      ignoreReport: true,
      metadata: true,
      newOnly: true,
      scopeField: true,
      sizeBandCrossings: true,
      stableIdentity: true,
    },
    flags: {
      baseline: "--baseline",
      changedRanges: "--changed-ranges",
      deepScanBudget: "--deep-scan-budget",
      diff: "--diff",
      failOnDiagnostics: "--fail-on-diagnostics",
      minConfidence: "--min-confidence",
      sizeBandCrossings: "--report-size-crossings",
    },
    flagOrder: "any" satisfies FlagOrder,
  }, null, 2) + "\n";
}

/**
 * Answer an exact version or capability request. Any other spelling goes through the full command parser.
 *
 * @param args - arguments after the program name
 * @returns The complete stdout text, or undefined when the request needs the full program.
 */
export function quickAnswer(args: readonly string[]): string | undefined {
  if (args.length === 1 && args[0] === "--version") {
    return `gruff-ts ${VERSION}\n`;
  }
  const isProbe = args.length === PROBE.length && PROBE.every((word, index) => args[index] === word);
  return isProbe ? renderHookCapabilities() : undefined;
}

/**
 * Cache compiled modules in the user's own folder. Each worker opts in separately.
 * Side effect: creates the cache directory and enables Node's compile cache for this thread.
 *
 * @returns Nothing. A read-only home or an unsafe directory leaves caching off.
 */
export function enablePrivateCompileCache(): void {
  if (process.env.NODE_DISABLE_COMPILE_CACHE === "1" || process.env.NODE_COMPILE_CACHE) {
    return;
  }
  try {
    const home = homedir();
    if (!isAbsolute(home)) {
      return;
    }
    const directory = join(home, ".gruff-ts-compile-cache");
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    const info = lstatSync(directory);
    if (!info.isDirectory() || (process.getuid && (info.uid !== process.getuid() || (info.mode & 0o077) !== 0))) {
      return;
    }
    enableCompileCache(directory);
  } catch {
    // The analyser works without a cache on hosts with no writable home.
  }
}
