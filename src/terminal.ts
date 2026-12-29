// Shared scan coverage for analyse and summary. Only the terminal limits individual examples.
import { Buffer } from "node:buffer";
import { ruleDescriptors } from "./rules.ts";
import { checkedFiles } from "./scan-coverage.ts";
import { compositeLine } from "./scoring.ts";
import type { AnalysisReport, Finding, Pillar, Severity } from "./types.ts";

const CAPPED = new Set([
  "docs.missing-error-behavior-doc", "docs.missing-exported-function-doc", "docs.missing-file-overview",
  "docs.missing-interface-doc", "docs.missing-internal-function-doc", "docs.missing-invariant-doc",
  "docs.missing-param-tag", "docs.missing-public-doc", "docs.missing-return-tag",
  "docs.missing-side-effect-doc", "docs.missing-why-for-complex-code",
]);
const GROUP: Record<Pillar, number> = {
  security: 1, "sensitive-data": 1, "test-quality": 2,
  "dead-code": 3, design: 3, complexity: 3, size: 3, maintainability: 3,
  modernisation: 4, naming: 4, documentation: 4,
};
const SEVERITY: Record<Severity, number> = { error: 0, warning: 1, advisory: 2 };

/**
 * Return the ordering pass for an active finding.
 * @param finding - Row to order after baseline processing.
 * @returns Security first, then remaining errors, then other findings.
 * @throws Error when a pillar has no family rank.
 */
function priority(finding: Finding): number {
  const group = GROUP[finding.pillar];
  if (group === undefined) throw new Error(`Unranked pillar: ${finding.pillar}`);
  if (group === 1) return 0;
  return finding.severity === "error" ? 1 : 2;
}

/**
 * Order findings using UTF-8 byte order for paths and rule IDs.
 * @param left - First active finding.
 * @param right - Second active finding.
 * @returns Zero for exact ties so the stable sort preserves input order.
 */
function compareExamples(left: Finding, right: Finding): number {
  return priority(left) - priority(right)
    || GROUP[left.pillar] - GROUP[right.pillar]
    || SEVERITY[left.severity] - SEVERITY[right.severity]
    || Buffer.compare(Buffer.from(left.filePath), Buffer.from(right.filePath))
    || (left.line ?? 0) - (right.line ?? 0)
    || Buffer.compare(Buffer.from(left.ruleId), Buffer.from(right.ruleId));
}

/**
 * Apply the ten-example limit per listed rule to a copy of the active rows.
 * @param findings - Findings in machine output order.
 * @returns Ordered visible rows and omitted counts by rule.
 */
export function terminalExamples(findings: Finding[]) {
  const counts = new Map<string, number>();
  const omitted = new Map<string, number>();
  const shown = [...findings].sort(compareExamples).filter(({ ruleId }) => {
    if (!CAPPED.has(ruleId)) return true;
    const count = (counts.get(ruleId) ?? 0) + 1;
    counts.set(ruleId, count);
    if (count <= 10) return true;
    omitted.set(ruleId, count - 10);
    return false;
  });
  return { shown, omitted };
}

/**
 * Count skips without counting syntax errors as ignored files.
 * @param report - Scan paths, ignore sources and non-text notes.
 * @param checked - Files read and parsed.
 * @returns File counts with a pointer to the complete machine list.
 */
function fileCoverage(report: AnalysisReport, checked: number): string {
  const reasons = new Map<string, number>();
  for (const detail of report.paths.skipped) reasons.set(detail.source, (reasons.get(detail.source) ?? 0) + 1);
  const nonText = report.notes?.filter((note) => note.noteType === "non-text-file").length ?? 0;
  if (nonText) reasons.set("non-text", nonText);
  const files = `Files: ${checked} checked · ${report.paths.ignoredPaths.length + nonText} skipped`;
  const details = [...reasons.keys()].sort().map((reason) => `${reason}: ${reasons.get(reason)}`);
  return [files, ...details, "list: paths.extensions.ts.paths.scanned"].join(" · ");
}

/**
 * Qualify the grade immediately after the canonical finding tally.
 * @param report - Final report with baseline and diagnostic information.
 * @param emptyPatch - Whether the caller supplied an empty patch on stdin.
 * @returns Canonical lines, coverage, unassessed pillars and retry advice for the end of the report.
 */
export function terminalCoverage(report: AnalysisReport, emptyPatch: boolean) {
  const failures = report.diagnostics.filter((issue) => issue.invalidatesRun !== false);
  const checked = checkedFiles(report.paths.scanned, failures);
  const fatal = failures.some((issue) => !["read-error", "parse-error"].includes(issue.diagnosticType));
  const incomplete = checked && !fatal ? "partial (grade covers checked files only)" : "failed";
  const status = failures.length ? incomplete : checked ? "complete" : "empty selection";
  const assessed = new Set(report.score.pillars.filter((entry) => entry.applicable && entry.grade !== null).map((entry) => entry.pillar));
  if (status === "failed") assessed.clear();
  const unassessed = [...new Set(ruleDescriptors().map((rule) => rule.pillar))].filter((pillar) => !assessed.has(pillar));
  const reviewed = report.baseline?.suppressed ?? 0;
  const review = `Review: ${report.summary.total} active · ${reviewed} baselined`;
  const header = [
    status === "failed" ? compositeLine(null, null) : compositeLine(report.score.composite, report.score.grade),
    `Findings: ${report.summary.total} total · ${report.summary.error} error · ${report.summary.warning} warning · ${report.summary.advisory} advisory`,
    `Status: ${status}`,
    ...(emptyPatch && status === "empty selection" ? ["Empty patch: no files checked."] : []),
    fileCoverage(report, checked),
    review + (reviewed ? ` (grade excludes ${reviewed} baselined findings)` : ""),
  ];
  if (unassessed.length) header.push(`Unassessed: ${unassessed.join(", ")}`);
  const footer = failures.map((issue) => `${issue.filePath ?? "Scan"}: ${issue.message}`);
  if (footer.length) footer.push("Scan incomplete. Fix the reported errors and rerun the same command.");
  return { header, footer, assessed };
}
