// Shared analyzer types define the settings, findings, diagnostics, and reports exposed across the TypeScript port.
//
// CLI commands, rules, and renderers share these shapes so users and CI get one consistent view of every run.
// Optional flags and source coordinates stay omitted when absent rather than turning into `null`.

import type { DeclarationSpan } from "./baseline-identity.ts";

/** Finding impact level used for scoring, output, and fail-on thresholds. */
export type Severity = "advisory" | "warning" | "error";

/** High-level rubric category assigned to every finding. */
export type Pillar =
  | "size"
  | "complexity"
  | "dead-code"
  | "maintainability"
  | "naming"
  | "documentation"
  | "modernisation"
  | "security"
  | "sensitive-data"
  | "test-quality"
  | "design";

/** Analyzer confidence attached to a finding or descriptor. */
export type Confidence = "low" | "medium" | "high";

/** Output renderer selected by CLI options or direct callers. */
export type OutputFormat = "text" | "json" | "html" | "markdown" | "github" | "hotspot" | "sarif";

/** Minimum severity that causes a non-zero CLI exit. */
export type FailThreshold = "none" | "advisory" | "warning" | "error";

/** Changed-region filter precision for diff-aware analysis. */
export type ChangedScopeMode = "symbol" | "hunk" | "file";

/** Records which layer selected the effective bounded deep-scan settings. */
export type DeepScanBudgetOverrideState = "default" | "config" | "cli";

/** Effective per-source bounds for expensive script analysis. */
export interface DeepScanBudget {
  enabled: boolean;
  maxLines: number;
  maxBytes: number;
  override: DeepScanBudgetOverrideState;
}

/** Atomic CLI override; disabling the budget intentionally carries no numeric limits. */
export type DeepScanBudgetOverride =
  | { enabled: false }
  | { enabled: true; maxLines: number; maxBytes: number };

/**
 * Defines the stable options contract resolved from one user command before analysis starts.
 *
 * Optional paths and filters stay absent when the user did not select them, allowing downstream code to preserve default behavior.
 */
export interface AnalysisOptions {
  paths: string[];
  config?: string;
  /** CLI profile name or file; missing means use the config-file profile or the recommended default. */
  profile?: string;
  shouldSkipConfig: boolean;
  format: OutputFormat;
  failOn: FailThreshold;
  shouldIncludeIgnored: boolean;
  diff?: string;
  /** Commit already resolved for a working-tree comparison that also selects untracked files. */
  workingTreeCommit?: string;
  /** True when `diff` came from `--diff-base` and names an explicit Git revision rather than a `--diff` mode keyword. */
  isDiffExplicitRef?: boolean;
  since?: string;
  changedRanges?: string;
  changedScope: ChangedScopeMode;
  diffPatch?: string;
  historyFile?: string;
  baseline?: string;
  generateBaseline?: string;
  /** Only a bare --generate-baseline follows the project root. */
  isDefaultBaselineDestination?: boolean;
  /** 0.5 baseline whose reviews are carried into `generateBaseline`; absent means nothing is carried across. */
  migrateBaseline?: string;
  /** Overwrite a 0.5 baseline at the shared default path instead of refusing, which is what `--force` means. */
  shouldForceBaselineOverwrite?: boolean;
  shouldSkipBaseline: boolean;
  deepScanBudget?: DeepScanBudgetOverride;
  /**
   * Which rules this run executes, from `--include-rule` and its three siblings.
   *
   * Absent means the whole catalogue runs. It belongs here, and the presentation selectors do not, because these
   * change what is found and therefore the score.
   */
  execution?: ExecutionSelectors;
}

/**
 * Which rules one run executes, chosen by `--include-rule`, `--exclude-rule`, `--include-pillar` and `--exclude-pillar`.
 *
 * Every list is empty when the user asked for nothing, which leaves the full catalogue running.
 */
export interface ExecutionSelectors {
  securityProfile?: boolean;
  includeRules: string[];
  excludeRules: string[];
  includePillars: string[];
  excludePillars: string[];
}

/** Commands that support a configured `failOn` gate; dashboard is absent because it has no `--fail-on` behavior (ADR-004). */
export type MinimumSeverityCommand = "analyse" | "summary" | "report";

/**
 * Describes the complete settings used for one user scan after defaults, profiles, and config overlays.
 *
 * Every collection is present even when empty, while the fixed schema version lets consumers use the shape without field guards.
 */
export interface Config {
  /** Required config-schema version; missing or different values stop the user's command before analysis (ADR-004). */
  schemaVersion: "gruff-ts.config.v0.1";
  ignoredPaths: string[];
  acceptedAbbreviations: Set<string>;
  acceptedClassFilePairs: Set<string>;
  placeholderNames: Set<string>;
  /** Project rationale and tracking references such as milestone ids, from `allowlists.trackingTokens`; none ship by default. */
  trackingTokens: RegExp[];
  /** Per-command `--fail-on` defaults from `failOn:`; an empty map means each command keeps its binary default (ADR-004). */
  minimumSeverity: Map<MinimumSeverityCommand, FailThreshold>;
  /** The `minimumSeverity:` display floor: findings below it are hidden from the report and still scored and gated. */
  displayFloor?: Severity;
  rules: Map<string, { enabled?: boolean; threshold?: number; severity?: Severity; options: Map<string, number | boolean> }>;
  /** True when a CLI filter hid the parameter rule that owns a private helper's combined documentation request. */
  paramTagFiltered?: boolean;
  deepScanBudget: DeepScanBudget;
  /** Reviewed sensitive-data suppressions in declaration order; an empty list means nothing is suppressed. */
  sensitiveExclusions: SensitiveExclusion[];
}

/**
 * Describes one reviewed suppression from the config file's `sensitiveExclusions:` section.
 *
 * The scope is exactly one rule id in exactly one project-relative file, narrowed further when the user supplies a symbol.
 * Stable contract: nothing is matched against a finding's message or its detected value, so a suppression can never depend on secret material.
 */
export interface SensitiveExclusion {
  rule: string;
  path: string;
  /** Present only when the user narrowed the scope; a finding without that exact symbol keeps reporting. */
  symbol?: string;
  reason: string;
}

/**
 * Reports what one configured sensitive exclusion suppressed during the user's scan.
 *
 * Every configured entry publishes a row even when it matched nothing, so a suppression is counted rather than silently invisible.
 * `symbol` is null when the entry did not narrow to one, and `paths` holds the entry's single configured path as the family-shaped list.
 */
export interface SuppressionSummary {
  index: number;
  rule: string;
  paths: string[];
  symbol: string | null;
  reason: string;
  suppressed: number;
  /** `built-in` on a row the family test-path skip produced, `inline` or `duplicate` on a section 13c row; absent on a configured entry's row. */
  source?: "built-in" | "inline" | "duplicate";
}

/**
 * A finding another tool's comment or a repeated claim removed (FAMILY-CONTRACT.md section 13c).
 *
 * Invariant: it never reaches the findings list, the score or the exit code; SARIF keeps it as a result marked suppressed.
 */
export interface SuppressedFinding {
  finding: Finding;
  /** The audit reason a SARIF reader sees on the suppressed result. */
  justification: string;
}

/**
 * Describes one rule override inside a profile before it joins the user's effective configuration.
 *
 * Missing fields inherit from the base profile or descriptor; a missing options map means the profile did not tune any option.
 */
export interface ProfileRuleSetting {
  enabled?: boolean;
  threshold?: number;
  severity?: Severity;
  options?: Map<string, number | boolean>;
}

/**
 * What a user writes for `profile:` (or passes to `--profile`): a built-in name / file path string,
 * or an inline object that extends a base profile and layers per-rule and path overrides on top.
 */
export type ProfileSpec = string | InlineProfileSpec;

/**
 * Describes the inline profile form users can place in configuration.
 *
 * Missing `extends` selects recommended; missing rules or ignored paths inherit the base, while supplied values use child-wins behavior.
 */
export interface InlineProfileSpec {
  extends?: string;
  rules?: Record<string, ProfileRuleSetting>;
  ignoredPaths?: string[];
}

/**
 * Describes a fully resolved profile ready to sit beneath the user's direct configuration.
 *
 * Empty rules or ignored paths mean the profile adds no values in that area; the recommended profile is therefore a no-op delta.
 */
export interface ProfileDefinition {
  name: string;
  rules: Map<string, ProfileRuleSetting>;
  ignoredPaths: string[];
}

/**
 * Defines the stable finding contract shown in user reports and machine integrations.
 *
 * Missing locations, symbols, or remediation mean the rule could not provide that context; metadata remains an object even when empty.
 */
export interface Finding {
  ruleId: string;
  message: string;
  filePath: string;
  line?: number;
  endLine?: number;
  column?: number;
  severity: Severity;
  pillar: Pillar;
  secondaryPillars: Pillar[];
  tier: "v0.1";
  confidence: Confidence;
  symbol?: string;
  remediation?: string;
  metadata: Record<string, unknown>;
  fingerprint: string;
  stableIdentity: string;
  /**
   * The ratified durable identity this run computed, which SARIF publishes as the code-scanning fingerprint.
   * Absent for a sensitive finding, which has no durable name, and for a finding built outside the analyser.
   */
  baselineIdentity?: string;
  /**
   * The subject that identity hashed, which carries the declaration ordinal a consumer needs to recompute it.
   * Absent wherever `baselineIdentity` is, because the two are computed together or not at all.
   */
  baselineSubject?: string;
  // True when a v3 file could have numbered this name differently, so its saved reviews need checking again.
  baselineRankMoved?: boolean;
}

/**
 * Describes a runtime problem encountered while preparing or reading the user's scan inputs.
 *
 * Missing file or line fields mean the problem applies to the command or input set rather than one precise source location.
 */
export interface RunDiagnostic {
  diagnosticType: string;
  message: string;
  filePath?: string;
  line?: number;
  /** False marks a visible diagnostic that must not change an otherwise-successful exit status. */
  invalidatesRun?: false;
}

/**
 * Names the policy source that excluded a path from the user's scan.
 *
 * Config ignores always apply; `--include-ignored` can bypass discovery ignores from Git or Gruff defaults (ADR-003).
 */
export type IgnoreSource = "config" | "gitignore" | "default";

/**
 * Describes one path excluded from the user's analysis surface.
 *
 * The source and matching pattern explain why it was skipped, so no field is optional or empty for a recorded entry.
 */
export interface SkippedPath {
  path: string;
  source: IgnoreSource;
  pattern: string;
}

/**
 * Describes a non-fatal difference between the scan surface requested by the user and the files Gruff could analyze.
 *
 * Notes explain empty, bounded, or non-text inputs without changing exit status; fatal preparation problems remain diagnostics.
 */
export interface ScanSurfaceNote {
  noteType: "no-analysable-files" | "bounded-deep-scan" | "non-text-file";
  path: string;
  message: string;
}

/**
 * Native analysis state consumed by CLI renderers, HTML/dashboard views, and the coding-agent hook.
 *
 * Invariant: native identities and score values remain stable while JSON renderers project this state into `gruff.analysis.v3`.
 */
export interface AnalysisReport {
  schemaVersion: "gruff.analysis.v3";
  tool: { name: "gruff-ts"; version: string };
  run: {
    projectRoot: string;
    format: OutputFormat;
    failOn: FailThreshold;
    generatedAt: string;
    inputs?: string[];
    config?: string;
    includeIgnored?: true;
  };
  summary: { advisory: number; warning: number; error: number; total: number };
  paths: { analysedFiles: number; scanned: string[]; ignoredPaths: string[]; skipped: SkippedPath[]; missingPaths: string[] };
  diagnostics: RunDiagnostic[];
  /** Missing means the scan produced no non-fatal surface notes. */
  notes?: ScanSurfaceNote[];
  /** Configured audit rows in declaration order, then built-in test-path, inline and duplicate rows;
   * empty only when nothing is configured and nothing was removed. */
  suppressions: SuppressionSummary[];
  findings: Finding[];
  /** Findings section 13c removed; never in the JSON envelope, which counts them in `suppressions`, but kept by SARIF. */
  suppressedFindings?: SuppressedFinding[];
  suppressedCount?: number;
  score: {
    /** Mean of the applicable pillar scores; null when nothing applicable was evaluated. */
    composite: number | null;
    /** Letter grade derived from `composite`; null whenever `composite` is. */
    grade: string | null;
    /** Ratified scoring denominator: script files that survived discovery. */
    evaluatedFiles: number;
    /** Every pillar this run could reach, so the composite's denominator is visible. */
    scoredPillars: Pillar[];
    /** Correlated concepts that billed one shared weight, so a reader can see what the grade counted once. */
    clusters: Array<{ file: string; symbol: string; ruleIds: string[]; findings: number; weight: number }>;
    /** How much weight each native rule removed from the score; the native ruleId is the attribution key. */
    ruleAttribution: Array<{ ruleId: string; findings: number; weight: number }>;
    pillars: Array<{ pillar: Pillar; applicable: boolean; score: number | null; grade: string | null; penalty: number; findings: number }>;
    topOffenders: Array<{ filePath: string; score: number | null; penalty: number; findings: number }>;
  };
  /**
   * Present only when a baseline was used or written. `suppressed` counts the reviewed debt this run hid;
   * `newFindings` is the gated count the user must still act on, and is absent on a generate run, which hides nothing.
   */
  baseline?: {
    path: string;
    source: string;
    suppressed: number;
    generated: boolean;
    entries?: number;
    newFindings?: number;
    unchangedFindings?: number;
    resolvedFindings?: number;
    sensitiveCounted?: number;
  };
}

/**
 * One reviewed code shape that trips a rule without representing the defect it targets, shown in `list-rules --rule <id>`.
 *
 * `shape` names the pattern a developer recognises in source; `mitigation` names a concrete config key or code adjustment.
 * Omitted when no reviewed false-positive shapes exist rather than emitted as an empty array.
 */
export interface FalsePositiveShape {
  shape: string;
  mitigation: string;
}

/**
 * The public metadata for one rule: what `list-rules` prints, what reports carry, and what the
 * generated config comments describe. Every optional member is omitted rather than emitted empty,
 * so an absent key means the rule has no such control rather than an unset one.
 */
export interface RuleDescriptor {
  ruleId: string;
  pillar: Pillar;
  severity: Severity;
  confidence: Confidence;
  description: string;
  remediation: string;
  /** False for a rule that runs only when a config enables it; omitted means the rule is on by default. Published as `defaultEnabled`. */
  isEnabledByDefault?: boolean;
  threshold?: number;
  optionKeys?: readonly string[];
  /** Allowlist keys shown to users for this rule; missing means the rule has no allowlist control. */
  allowlistKeys?: readonly string[];
  fixtureExemption?: string;
  /** Reviewed false-positive guidance; missing means no shape has been reviewed for this rule. */
  falsePositiveShapes?: readonly FalsePositiveShape[];
}

// Both reports must use the same primary scan so the hook can match each finding in the edit to its review status.
// The comparison report can also include project findings on unchanged files.
export interface HookAnalysisReports {
  currentReport: AnalysisReport;
  scopedReport: AnalysisReport;
  /** Production paths needed to reconstruct a concentration finding in the prior Git tree. */
  concentrationPaths?: string[];
  /** Every measured function by file, including those with no finding, so same-named functions can be counted. */
  declarationSpans?: Map<string, DeclarationSpan[]>;
  /** New files and rename or copy destinations that the change selector named. */
  introducedFiles?: Set<string> | undefined;
}
