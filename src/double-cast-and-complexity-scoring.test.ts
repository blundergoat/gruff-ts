// Check how overlapping findings appear in a TypeScript report.
//
// The fixtures cover shared source locations and the effect of a documented trust boundary on cast severity.
// Report assertions check which findings a developer sees when several rules apply to the same declaration.
import assert from "node:assert/strict";
import test from "node:test";

import { renderReport } from "./cli.ts";
import { scoreReport } from "./scoring.ts";
import { analyseFixture } from "./test-fixtures.ts";
import type { AnalysisReport, Finding } from "./types.ts";

// One long-and-complex function: the size finding plus the cyclomatic finding on the same symbol.
// This is the P5 cluster that survives the design.god-function retirement (ADR-009, ADR-011).
const CLUSTER_FINDINGS: Finding[] = [
  clusterFinding("complexity.cyclomatic"),
  clusterFinding("size.function-length", "size"),
];
const FULL_SCORE = 100;
const WARNING_PENALTY = 4;
const CLUSTERED_SINGLE_PENALTY = WARNING_PENALTY / CLUSTER_FINDINGS.length;
// Under the ratified curve `50 + 50 / (1 + density / 0.1)`, a file's density is its own weight over
// one file: the clustered stack weighs 4.00, so the file scores 51.22.
const EXPECTED_CLUSTER_FILE_SCORE = 51.22;
// Eleven rule-backed pillars average into the composite; the nine without findings count as 100.
// Over ten evaluated files complexity and size each weigh 2 (density 0.2, score 66.67), so the
// composite is (66.67 + 66.67 + 900) / 11.
const SCOREABLE_PILLAR_COUNT = 11;
const EXPECTED_CLUSTER_COMPOSITE_SCORE = 93.94;
// Two unclustered warnings weigh 8.00 on one file, which the per-file curve scores 50.62.
const SEPARATE_COMPLEXITY_SCORE = 50.62;

const COMPLEXITY_CLUSTER_REPORT: AnalysisReport = {
  schemaVersion: "gruff.analysis.v3",
  tool: { name: "gruff-ts", version: "0.3.0-test" },
  run: { projectRoot: "/tmp/project", format: "text", failOn: "none", generatedAt: "2026-05-31T00:00:00.000Z" },
  summary: { advisory: 0, warning: CLUSTER_FINDINGS.length, error: 0, total: CLUSTER_FINDINGS.length },
  paths: { analysedFiles: 1, scanned: ["bad.ts"], ignoredPaths: [], skipped: [], missingPaths: [] },
  diagnostics: [],
  suppressions: [],
  findings: CLUSTER_FINDINGS,
  score: {
    composite: EXPECTED_CLUSTER_FILE_SCORE,
    grade: "A",
    evaluatedFiles: 10,
    clusters: [],
    ruleAttribution: [],
    scoredPillars: ["complexity", "size"],
    pillars: [
      {
        pillar: "complexity",
        applicable: true,
        score: FULL_SCORE - CLUSTERED_SINGLE_PENALTY,
        grade: "A",
        penalty: CLUSTERED_SINGLE_PENALTY,
        findings: 1,
      },
      { pillar: "size", applicable: true, score: FULL_SCORE - CLUSTERED_SINGLE_PENALTY, grade: "A", penalty: CLUSTERED_SINGLE_PENALTY, findings: 1 },
    ],
    topOffenders: [
      { filePath: "bad.ts", score: EXPECTED_CLUSTER_FILE_SCORE, penalty: WARNING_PENALTY, findings: CLUSTER_FINDINGS.length },
    ],
  },
};

test("modernisation.double-cast marks rationale-backed trust boundaries", () => {
  const report = analyseFixture(`interface ParsedConfig {
  ok: boolean;
}

function parseConfig(input: unknown): ParsedConfig {
  const parsed = input as unknown as ParsedConfig; // trust boundary: schema validated upstream
  const copied = input as unknown as ParsedConfig;
  return parsed.ok ? parsed : copied;
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "modernisation.double-cast");
  assert.deepEqual(
    findings.map((entry) => ({ severity: entry.severity, rationale: entry.metadata.rationale })),
    [
      { severity: "advisory", rationale: "trust-boundary" },
      { severity: "warning", rationale: undefined },
    ],
  );
});

test("double casts follow the same assertion chain across spellings", () => {
  const report = analyseFixture(`const parenthesized = (input as unknown) as Result;
const angled = <Result><any>input;
const mixed = (<unknown>input) as Result;
const multiline = input as unknown as
  Result; // trust boundary: external input validated
const separate = [(input as any) as A, (other as any) as B];
const single = input as Result;
const constOnly = ([1] as const) as Values;
const expression = (input as unknown).value as Result;
const shared = [input as unknown as A, (input as unknown) as B];
`);
  const rows = report.findings.filter((entry) => entry.ruleId === "modernisation.double-cast");
  assert.deepEqual(report.diagnostics, []);
  assert.deepEqual(rows.map((row) => [row.line, row.endLine ?? row.line, row.metadata.sourceType, row.severity]), [
    [1, 1, "unknown", "warning"], [2, 2, "any", "warning"], [3, 3, "unknown", "warning"],
    [4, 5, "unknown", "advisory"], [6, 6, "any", "warning"], [6, 6, "any", "warning"],
    [10, 10, "unknown", "warning"], [10, 10, "unknown", "warning"],
  ]);
  assert.notEqual(rows[4]?.column, rows[5]?.column);
  assert.equal(rows[6]?.column, undefined);
  assert.ok(rows[7]?.column);
  const tsx = analyseFixture("const view = <View data={(input as unknown) as Props} />;", { fileName: "view.tsx" });
  assert.deepEqual(tsx.diagnostics, []);
  assert.equal(tsx.findings.filter((entry) => entry.ruleId === "modernisation.double-cast").length, 1);
  for (const [cast, intermediate] of [["input as (unknown) as Result", "unknown"], ["input as ((any)) as Result", "any"], ["<Result><(unknown)>input", "unknown"]]) {
    const parsed = analyseFixture(`const output = ${cast};`);
    assert.deepEqual(parsed.diagnostics, []);
    assert.deepEqual(parsed.findings.filter(row => row.ruleId === "modernisation.double-cast").map(row => row.metadata.sourceType), [intermediate]);
  }
  const broken = analyseFixture("const old = input as unknown as Result;\nconst added = (input as unknown) as Result;\nconst =");
  assert.equal(broken.diagnostics.length, 1);
  assert.deepEqual(broken.findings.filter((entry) => entry.ruleId === "modernisation.double-cast").map((entry) => entry.line), [1]);
});

test("only comment text explains a double cast", () => {
  const report = analyseFixture('const text = "// validated"; const value = input as unknown as Result;\nconst other = (input as any) as Schema; // TODO');
  assert.deepEqual(report.findings.filter(row => row.ruleId === "modernisation.double-cast").map(row => row.severity), ["warning", "warning"]);
  const template = analyseFixture("const label = `line one\n// validated`; const value = input as unknown as Result;");
  assert.equal(template.findings.find(row => row.ruleId === "modernisation.double-cast")?.severity, "warning");
});

test("overlapping mixed casts retain both spans and legacy casts credit the final rationale", () => {
  const report = analyseFixture("const value = (<unknown>(x as any)) as\n Result;\nconst other = x as unknown as Box<\n Result>; // trust boundary: validated\n");
  const casts = report.findings.filter(row => row.ruleId === "modernisation.double-cast");
  assert.deepEqual(casts.map(row => [row.endLine, row.severity]).sort(), [[1, "warning"], [2, "warning"], [4, "advisory"]]);
});

test("non-LF separators keep each legacy double cast alongside new syntax findings", () => {
  for (const separator of ["\r", "\u2028", "\u2029"]) {
    const source = ["const first = 1;", "const old = input as unknown as Result;", "const added = (input as any) as Other;"].join(separator);
    const report = analyseFixture(source);
    assert.deepEqual(report.diagnostics, []);
    const rows = report.findings.filter((entry) => entry.ruleId === "modernisation.double-cast");
    assert.deepEqual(rows.map((row) => [row.line, row.column ?? null, row.metadata.sourceType]), [
      [1, null, "unknown"], [3, 22, "any"],
    ]);
    const explained = analyseFixture(source + " // trust boundary: validated");
    assert.equal(explained.findings.find((row) => row.ruleId === "modernisation.double-cast" && row.column)?.severity, "advisory");
  }
});

test("text reports correlated complexity while v3 preserves its score values", () => {
  const text = renderReport(COMPLEXITY_CLUSTER_REPORT, "text");
  assert.match(text, /Correlated complexity clusters:/);
  assert.match(text, /bad\.ts#tangled: \d linked findings/);

  const json = JSON.parse(renderReport(COMPLEXITY_CLUSTER_REPORT, "json"));
  assert.deepEqual(Object.keys(json.score).sort(), ["clusters", "composite", "evaluatedFiles", "pillars", "ruleAttribution", "scoredPillars", "topOffenders"]);
  assert.deepEqual(json.score.composite, { grade: COMPLEXITY_CLUSTER_REPORT.score.grade, score: EXPECTED_CLUSTER_FILE_SCORE });
});

// P5 (DESIGN-PRINCIPLES): a function that is both long (size.function-length) and complex
// (complexity.cyclomatic) moves the grade once. The two findings share one max-severity weight,
// so the file is scored on a weight of 4.00 rather than 8.00 while every
// finding stays listed (topOffenders count == CLUSTER_FINDINGS.length). The retired design.god-function (ADR-011)
// composite is gone, so P5 now rests on this score-clustering invariant alone, not a named rule.
test("score contract clusters correlated complexity penalties by symbol", () => {
  const score = scoreReport(CLUSTER_FINDINGS, 10);

  assert.equal(score.topOffenders[0]?.findings, CLUSTER_FINDINGS.length);
  assert.equal(score.topOffenders[0]?.score, EXPECTED_CLUSTER_FILE_SCORE);
  assert.equal(score.composite, EXPECTED_CLUSTER_COMPOSITE_SCORE);
  // Every rule-backed pillar now carries a row, so the clustering assertion reads the two that
  // actually carry findings; weights are published at the ratified two decimals.
  assert.deepEqual(
    score.pillars
      .filter((pillar) => pillar.findings > 0)
      .map((pillar) => ({ pillar: pillar.pillar, penalty: pillar.penalty, findings: pillar.findings }))
      .sort((left, right) => left.pillar.localeCompare(right.pillar)),
    [
      { pillar: "complexity", penalty: 2, findings: 1 },
      { pillar: "size", penalty: 2, findings: 1 },
    ],
  );
});

test("score contract keeps different-symbol complexity penalties separate", () => {
  const score = scoreReport([
    clusterFinding("complexity.cyclomatic", "complexity", "first"),
    clusterFinding("complexity.cyclomatic", "complexity", "second"),
  ], 10);

  assert.equal(score.pillars[0]?.penalty, WARNING_PENALTY * 2);
  assert.equal(score.topOffenders[0]?.score, SEPARATE_COMPLEXITY_SCORE);
});

// Returns a clustered finding for report and scoring fixtures. The rule ID labels it, and the pillar selects which score it counts against.
// The symbol names the cluster. The rule ID and symbol determine the stable fixture identifiers.
function clusterFinding(ruleId: string, pillar: Finding["pillar"] = "complexity", symbol = "tangled"): Finding {
  return {
    ruleId,
    message: `${ruleId} fired.`,
    filePath: "bad.ts",
    line: 12,
    severity: "warning",
    pillar,
    secondaryPillars: [],
    tier: "v0.1",
    confidence: "high",
    symbol,
    metadata: {},
    fingerprint: `${ruleId}:bad:${symbol}`,
    stableIdentity: `${ruleId}:bad:${symbol}:stable`,
  };
}
