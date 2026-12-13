// GitHub Actions secrets-in-pr fixtures: which event guards make a secret reference unreachable from a
// pull request, and which ones still report it.
import assert from "node:assert/strict";
import test from "node:test";
import { analyseProject } from "./test-fixtures.ts";

// Warning ordering and fingerprints remain unchanged; only own PR-unreachable references become quiet.
const secret = "${{ secrets.DEPLOY_TOKEN }}";
const EVENT_GUARD_CASES: Array<[string, boolean]> = [
  ["github.event_name == 'issues'", false],
  ["github.event_name != 'pull_request_target'", false],
  ["${{ !(github.event_name == 'pull_request_target') }}", false],
  ["(github.event_name == 'push' || github.event_name == 'issues')", false],
  ["github.event_name == 'issues' && inputs.enabled", false],
  ["inputs.enabled && github.event_name == 'issues'", false],
  ["github.event_name == 'PULL_REQUEST_TARGET'", true],
  ["github.event_name == 'pull_request_target'", true],
  ["github.event_name != 'issues'", true],
  ["inputs.enabled", true],
  ["github.event_name == 'issues' || inputs.enabled", true],
  ["${{ github.event_name == 'issues' }} trailing", true],
  ["github.event_name == 'issues' trailing", true],
  ["github.event_name == 'issues' &&", true],
  ["github.event_name == 'issues' && contains(inputs.x, 'x')", true],
  ["github.event_name == 0", true],
  ["!github.event_name == 'issues'", true],
];
for (const [condition, reports] of EVENT_GUARD_CASES) {
  test("complete event guard: " + condition, () => {
    const report = analyseProject({
      ".github/workflows/guard.yml": `on: [pull_request_target, issues]\njobs:\n  build:\n    if: ${condition}\n    steps:\n      - run: echo "${secret}"\n`,
    });
    assert.equal(report.findings.some((finding) => finding.ruleId === "security.github-actions-secrets-in-pr"), reports);
  });
}

const GUARD_OWNERSHIP_CASES: Array<[string, number]> = [
  [`jobs:\n  build:\n    steps:\n      - run: echo ${secret}\n    if: github.event_name == 'issues'`, 0],
  [`'jobs':\n  'build':\n    'steps':\n      - 'run': echo ${secret}\n        'if': github.event_name == 'issues'`, 0],
  [`jobs:\n  build:\n    steps:\n      - if: github.event_name == 'issues'\n        run: echo ${secret}`, 0],
  [`jobs:\n  build:\n    steps:\n      - run: |\n          if: github.event_name == 'issues'\n          echo ${secret}`, 1],
  [`jobs:\n  build:\n    steps:\n      - run: |\n          echo ${secret}\n        if: github.event_name == 'issues'`, 0],
  [`env:\n  TOKEN: ${secret}\njobs:\n  build:\n    if: github.event_name == 'issues'\n    steps:\n      - run: echo ready`, 1],
  [`jobs:\n  build:\n    env:\n      TOKEN: ${secret}\n    steps:\n      - if: github.event_name == 'issues'\n        run: echo ready`, 1],
  [`jobs:\n  safe:\n    if: github.event_name == 'issues'\n    steps:\n      - run: echo ready\n  build:\n    steps:\n      - run: echo ${secret}`, 1],
  [`jobs:\n  build:\n    steps:\n      - if: github.event_name == 'issues'\n        run: echo ready\n      - run: echo ${secret}`, 1],
  [`jobs:\n  build:\n    steps:\n      - run: echo ${secret}\n        with:\n          if: github.event_name == 'issues'`, 1],
  [`jobs:\n  build:\n    if: github.event_name == 'issues'\n    if: inputs.enabled\n    steps:\n      - run: echo ${secret}`, 1],
  [`jobs:\n  build:\n    if: github.event_name == 'issues'\n    steps:\n      - run: echo ${secret}\n  build:\n    steps:\n      - run: echo ready`, 1],
  [`jobs:\n  build:\n    if: github.event_name == 'issues'\n    env: &shared\n      TOKEN: ${secret}\n    steps:\n      - run: echo ready`, 1],
  [`jobs:\n  build:\n    if: github.event_name == 'issues'\n    <<: *shared\n    steps:\n      - run: echo ${secret}`, 1],
  [`jobs: {build: {if: "github.event_name == 'issues'", env: {VALUE: ${secret}}}}`, 1],
  [`jobs:\n  build:\n    if: github.event_name == 'issues'\n    env:\n      TOKEN: ${secret}\n    steps:\n      - *shared`, 1],
];
for (const [body, expected] of GUARD_OWNERSHIP_CASES) {
  test("own workflow guard: " + body, () => {
    const report = analyseProject({ ".github/workflows/guard.yml": `on:\n  pull_request_target:\n${body}\n` });
    assert.equal(report.findings.filter((finding) => finding.ruleId === "security.github-actions-secrets-in-pr").length, expected);
  });
}

test("secrets-in-pr reads the on: key and reports only pull_request_target, never GITHUB_TOKEN", () => {
  const job = "jobs:\n  build:\n    steps:\n      - run: echo \"${{ secrets.DEPLOY_TOKEN }}\"\n      - run: echo \"${{ secrets.GITHUB_TOKEN }}\"\n";
  const report = analyseProject({
    ".github/workflows/target-scalar.yml": `on: pull_request_target\n${job}`,
    ".github/workflows/target-flow.yml": `on: [push, pull_request_target]\n${job}`,
    ".github/workflows/target-mapping.yml": `"on":\n  "pull_request_target":\n    branches: [main]\n${job}`,
    ".github/workflows/plain-pr.yml": `on:\n  pull_request:\n${job}`,
    ".github/workflows/comment.yml": `on: issue_comment\n${job.replace("steps:", "if: github.event.issue.pull_request\n    steps:")}`,
  });

  assert.deepEqual(
    report.findings
      .filter((finding) => finding.ruleId === "security.github-actions-secrets-in-pr")
      .map((finding) => `${finding.filePath}:${finding.symbol}`)
      .sort(),
    [
      ".github/workflows/target-flow.yml:DEPLOY_TOKEN",
      ".github/workflows/target-mapping.yml:DEPLOY_TOKEN",
      ".github/workflows/target-scalar.yml:DEPLOY_TOKEN",
    ],
  );
});

test("GitHub Actions workflow event parser handles indentless block sequences, multiline flow arrays, and nested flow maps", () => {
  const indentless = [
    "name: ci",
    "on:",
    "- pull_request_target",
    "jobs:",
    "  build:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - run: echo ${{ secrets.DEPLOY_TOKEN }}",
    "",
  ].join("\n");
  const multilineFlow = [
    "name: ci",
    "on: [",
    "  pull_request_target,",
    "  issues",
    "]",
    "jobs:",
    "  build:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - run: echo ${{ secrets.DEPLOY_TOKEN }}",
    "",
  ].join("\n");
  const nestedFlowMap = [
    "name: ci",
    "on: {",
    "  push: { branches: [main] },",
    "  pull_request_target: {}",
    "}",
    "jobs:",
    "  build:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - run: echo ${{ secrets.DEPLOY_TOKEN }}",
    "",
  ].join("\n");
  const indentlessReport = analyseProject({ ".github/workflows/a.yml": indentless }, { shouldIncludeIgnored: true });
  const flowReport = analyseProject({ ".github/workflows/b.yml": multilineFlow }, { shouldIncludeIgnored: true });
  const nestedMapReport = analyseProject({ ".github/workflows/c.yml": nestedFlowMap }, { shouldIncludeIgnored: true });
  assert.equal(indentlessReport.findings.some((finding) => finding.ruleId === "security.github-actions-secrets-in-pr"), true);
  assert.equal(flowReport.findings.some((finding) => finding.ruleId === "security.github-actions-secrets-in-pr"), true);
  assert.equal(nestedMapReport.findings.some((finding) => finding.ruleId === "security.github-actions-secrets-in-pr"), true);
});

test("GitHub Actions workflow event parser handles flow sequences and mappings nested on the line below on:", () => {
  const nestedFlowSeq = [
    "name: ci",
    "on:",
    "  [push, pull_request_target]",
    "jobs:",
    "  build:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - run: echo ${{ secrets.DEPLOY_TOKEN }}",
    "",
  ].join("\n");
  const nestedMultilineFlowSeq = [
    "name: ci",
    "on:",
    "  [",
    "    push,",
    "    pull_request_target",
    "  ]",
    "jobs:",
    "  build:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - run: echo ${{ secrets.DEPLOY_TOKEN }}",
    "",
  ].join("\n");
  const nestedFlowMap = [
    "name: ci",
    "on:",
    "  { push: {}, pull_request_target: {} }",
    "jobs:",
    "  build:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - run: echo ${{ secrets.DEPLOY_TOKEN }}",
    "",
  ].join("\n");
  for (const [label, workflow] of [
    ["nested-flow-seq", nestedFlowSeq],
    ["nested-multiline-flow-seq", nestedMultilineFlowSeq],
    ["nested-flow-map", nestedFlowMap],
  ] as const) {
    const report = analyseProject({ ".github/workflows/nested.yml": workflow }, { shouldIncludeIgnored: true });
    assert.equal(report.findings.some((finding) => finding.ruleId === "security.github-actions-secrets-in-pr"), true, label);
  }
});

// pull_request_target reports only a job that checks out the pull request's own code and then runs it.
const HEAD_CHECKOUT = "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
const PULL_REQUEST_TARGET_JOB_CASES: Array<[string, string, number]> = [
  ["label-only job", "on: pull_request_target\npermissions: write-all\njobs:\n  label:\n    steps:\n      - uses: actions/labeler@v5\n", 0],
  ["base checkout in an unrelated job", "on: [pull_request_target, push]\njobs:\n  triage:\n    steps:\n      - uses: actions/labeler@v5\n  build:\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm test\n", 0],
  ["job guard rules out the event", "on: [pull_request_target, push]\njobs:\n  build:\n    if: github.event_name != 'pull_request_target'\n    steps:\n" + HEAD_CHECKOUT + "      - run: npm test\n", 0],
  ["event named only in an if: guard", "on: push\njobs:\n  build:\n    if: github.event_name != 'pull_request_target'\n    steps:\n" + HEAD_CHECKOUT + "      - run: npm test\n", 0],
  ["execution before the head checkout", "on: pull_request_target\njobs:\n  build:\n    steps:\n      - run: echo base\n" + HEAD_CHECKOUT, 0],
  ["head checkout then run", "on: pull_request_target\njobs:\n  build:\n    steps:\n" + HEAD_CHECKOUT + "      - run: npm test\n", 1],
  ["steps written as a flow sequence", "on: pull_request_target\njobs:\n  build:\n    steps: [{ uses: actions/checkout@v4, with: { ref: \"${{ github.head_ref }}\" } }, { run: npm test }]\n", 1],
  ["one job written as a flow mapping", "on: pull_request_target\njobs:\n  build: { runs-on: ubuntu-latest, steps: [{ uses: actions/checkout@v4, with: { ref: \"${{ github.head_ref }}\" } }, { run: npm test }] }\n", 1],
  ["jobs written as a flow mapping", "on: pull_request_target\njobs: { build: { steps: [{ uses: actions/checkout@v4, with: { ref: \"${{ github.head_ref }}\" } }, { run: npm test }] } }\n", 1],
  ["flow-sequence steps with a base checkout", "on: pull_request_target\njobs:\n  build:\n    steps: [{ uses: actions/checkout@v4 }, { run: npm test }]\n", 0],
  ["head-ref checkout then local action", "on:\n  pull_request_target:\njobs:\n  docs:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.head_ref }}\n      - uses: ./.github/actions/build\n", 1],
];
for (const [label, workflow, expected] of PULL_REQUEST_TARGET_JOB_CASES) {
  test("pull_request_target job scope: " + label, () => {
    const report = analyseProject({ ".github/workflows/target.yml": workflow });
    assert.equal(report.findings.filter((finding) => finding.ruleId === "security.github-actions-pull-request-target").length, expected);
  });
}
