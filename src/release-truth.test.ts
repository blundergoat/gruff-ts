// Release-truth tests protect facts that users and package consumers rely on between releases.
//
// - Scans one unchanged project twice through the full analyser pipeline and expects reports that differ only by `run.generatedAt`.
// - Pins which file kinds a scan accepts at all.
// - Holds the documented rule counts and schema versions to the live catalogue and renderers.
// - Runs the baseline upgrade commands from the guide.
//
// Maintainers reach it when report generation changes ordering, identity, or volatile run metadata.
// They also reach it when they add or remove a discovery extension or a rule descriptor, or bump a schema.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chdir, cwd } from "node:process";
import test from "node:test";
import { BASELINE_SCHEMA_VERSION } from "./baseline-file.ts";
import { EXACT_SECRET_TEXT_FILES, SCRIPT_FILE_EXTENSIONS, TEXT_FILE_EXTENSIONS } from "./discovery.ts";
import { VERSION } from "./constants.ts";
import { quickAnswer, renderHookCapabilities } from "./quick-answers.ts";
import { renderReport, renderSummaryJson } from "./report-renderers.ts";
import { ruleDescriptors } from "./rules.ts";
import { analyseProjectInCurrentDirectory, REPO_ROOT, setupAnalyseProjectDirectory } from "./test-fixtures.ts";
import type { AnalysisReport } from "./types.ts";

test("launcher answers only the exact version and capability requests", () => {
  assert.equal(quickAnswer(["--version"]), `gruff-ts ${VERSION}\n`);
  assert.equal(quickAnswer(["hook", "--capabilities", "--format", "json"]), renderHookCapabilities());
  for (const args of [
    ["hook --capabilities", "--format", "json"],
    ["hook", "--capabilities", "--format json"],
    ["hook", "--capabilities", "--format", "json", "--unknown"],
    ["--version", "--unknown"],
    ["analyse", "--version"],
  ]) {
    assert.equal(quickAnswer(args), undefined, JSON.stringify(args));
  }
});

const EVALUATION_CALL = ["ev", "al"].join("");
const DETERMINISM_FIXTURE_SOURCE = [
  "// File overview: repeated release-report fixture.",
  "/** Executes a source expression so both scans contain a stable security finding. */",
  "export function executeUserExpression(source: string): unknown {",
  `  return ${EVALUATION_CALL}(source);`,
  "}",
].join("\n");

/*
 * Returns report's native state as JSON after cloning it and removing run.generatedAt for deterministic comparisons.
 * Invariant: every path, finding, score, and ordering decision remains under byte comparison.
 */
function normalizedReportBytes(report: AnalysisReport): string {
  const normalizedReport = structuredClone(report);
  Reflect.deleteProperty(normalizedReport.run, "generatedAt");
  return JSON.stringify(normalizedReport);
}

/*
 * Scans one unchanged user project twice and compares its visible content and finding identities.
 * Side effect: writes and removes a temporary project on the filesystem after both scans.
 * Invariant: only each independently valid generation timestamp may vary.
 */
test("repeated scans differ only by run.generatedAt", () => {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-ts-release-truth-"));
  const originalWorkingDirectory = cwd();
  const scanOptions = { shouldSkipConfig: true } as const;

  // Both scans use one project root so path metadata represents the same user command and scope.
  try {
    setupAnalyseProjectDirectory(projectRoot, { "src/release-fixture.ts": DETERMINISM_FIXTURE_SOURCE }, scanOptions);
    chdir(projectRoot);
    const firstReport = analyseProjectInCurrentDirectory(scanOptions);
    const secondReport = analyseProjectInCurrentDirectory(scanOptions);

    assert.equal(new Date(firstReport.run.generatedAt).toISOString(), firstReport.run.generatedAt);
    assert.equal(new Date(secondReport.run.generatedAt).toISOString(), secondReport.run.generatedAt);
    assert.equal(firstReport.findings.length > 0, true, "fixture must exercise finding identity and order");
    assert.equal(normalizedReportBytes(firstReport), normalizedReportBytes(secondReport));

    // Ordered fingerprints prove the stable bytes did not conceal finding reordering or identity churn.
    const firstFindingFingerprints = firstReport.findings.map((finding) => finding.fingerprint);
    const secondFindingFingerprints = secondReport.findings.map((finding) => finding.fingerprint);
    assert.deepEqual(firstFindingFingerprints, secondFindingFingerprints);
  } finally {
    chdir(originalWorkingDirectory);
    rmSync(projectRoot, { recursive: true, force: true });
  }
});

// One fixture per file kind the discovery allowlist accepts. Contents are inert on purpose: the
// assertion counts analysed files, so nothing here needs to produce a finding.
const SCANNED_FIXTURE_FILES: Record<string, string> = {
  "asset.ts": "export const first = 1;\n",
  "asset.tsx": "export const second = 2;\n",
  "asset.js": "export const third = 3;\n",
  "asset.jsx": "export const fourth = 4;\n",
  "asset.mjs": "export const fifth = 5;\n",
  "asset.cjs": "module.exports = { sixth: 6 };\n",
  "asset.mts": "export const moduleValue: number = 7;\n",
  "asset.cts": "const commonValue: number = 8;\nmodule.exports = { commonValue };\n",
  "asset.conf": "setting = on\n",
  "asset.config": "setting = on\n",
  "asset.env": "EXAMPLE_FLAG=1\n",
  "asset.ini": "[section]\nsetting = on\n",
  "asset.json": '{ "setting": true }\n',
  "asset.toml": "setting = true\n",
  "asset.xml": "<setting>on</setting>\n",
  "asset.yaml": "setting: true\n",
  "asset.yml": "setting: true\n",
  ".env": "EXAMPLE_FLAG=1\n",
  ".envrc": "export EXAMPLE_FLAG=1\n",
  ".netrc": "machine example.invalid\n",
  ".npmrc": "registry=https://registry.npmjs.org/\n",
  ".pypirc": "[distutils]\nindex-servers =\n",
};

// File kinds a scan must ignore. CSS is the load-bearing entry: it left discovery in 0.3.0, and the
// agent instruction files went on claiming it for two minor releases because nothing compared them.
const UNSCANNED_FIXTURE_FILES: Record<string, string> = {
  "asset.css": "a { color: red; }\n",
  "asset.scss": "a { color: red; }\n",
  "asset.html": "<p>text</p>\n",
  "asset.md": "# heading\n",
  "asset.txt": "text\n",
};

// Which file kinds gruff reads is repeated in prose across the docs and every agent instruction file,
// and no single edit updates them all. A failure here hands the maintainer that sweep list.
const SCAN_SURFACE_SWEEP_NOTE =
  "discovery allowlist changed - sweep the scan-surface sentence in CLAUDE.md, AGENTS.md, .github/copilot-instructions.md, README.md, docs/rules.md, .goat-flow/architecture.md, and .goat-flow/glossary.md";

/**
 * Scans a temporary project with config loading disabled so the test can compare the analysed file count with the expected total.
 * Writes the fixture to the filesystem, switches the process working directory for the scan, then restores it and removes the fixture.
 *
 * @param files - fixture paths relative to the temporary project, mapped to their contents
 * @returns Number of files the analyser counted in the temporary project
 */
function analysedFileCount(files: Record<string, string>): number {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-ts-scan-surface-"));
  const originalWorkingDirectory = cwd();
  const scanOptions = { shouldSkipConfig: true } as const;

  try {
    setupAnalyseProjectDirectory(projectRoot, files, scanOptions);
    chdir(projectRoot);
    return analyseProjectInCurrentDirectory(scanOptions).paths.analysedFiles;
  } finally {
    chdir(originalWorkingDirectory);
    rmSync(projectRoot, { recursive: true, force: true });
  }
}

/*
 * Pins the discovery allowlist so a widened or narrowed scan surface cannot ship while the documentation still describes the old one.
 *
 * The literal lists are what catch widening: a fixture headcount only moves for an extension that already has a fixture.
 * Without them, adding an unlisted kind such as `properties` would leave both counts green.
 * Invariant: any edit to the three allowlists in `src/discovery.ts` fails one of these assertions.
 */
test("discovery allowlist matches the documented scan surface", () => {
  const expectedScannedCount = Object.keys(SCANNED_FIXTURE_FILES).length;

  assert.deepEqual([...SCRIPT_FILE_EXTENSIONS], ["ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts"], SCAN_SURFACE_SWEEP_NOTE);
  assert.deepEqual([...TEXT_FILE_EXTENSIONS], ["conf", "config", "env", "ini", "json", "toml", "xml", "yaml", "yml"], SCAN_SURFACE_SWEEP_NOTE);
  assert.deepEqual([...EXACT_SECRET_TEXT_FILES], [".npmrc", ".pypirc", ".envrc", ".netrc"], SCAN_SURFACE_SWEEP_NOTE);

  // The counts stay because the lists alone do not prove discovery honours them.
  // The `.env` prefix rule and the extensionless names reach a scanned file through a different branch than an extension does.
  assert.equal(analysedFileCount(SCANNED_FIXTURE_FILES), expectedScannedCount, SCAN_SURFACE_SWEEP_NOTE);
  assert.equal(analysedFileCount(UNSCANNED_FIXTURE_FILES), 0, SCAN_SURFACE_SWEEP_NOTE);
});

// Files that state the catalogue size in prose, with how many times each one states it. README says it
// twice, so pinning the tally also catches a claim being deleted rather than merely going stale.
const RULE_COUNT_SURFACES = [
  { path: "package.json", claimCount: 1 },
  { path: "README.md", claimCount: 2 },
  { path: "docs/rules.md", claimCount: 1 },
  { path: ".goat-flow/architecture.md", claimCount: 1 },
];

// The per-pillar tally is duplicated in two files with different markup. Both rows carry the pillar
// name and its count, so one pattern each is enough to read them back.
const PILLAR_COUNT_SURFACES = [
  { path: "docs/rules.md", rowPattern: /^- ([a-z-]+): (\d+)$/gmu },
  { path: "README.md", rowPattern: /^\| `([a-z-]+)` \| (\d+) \|$/gmu },
];

// Adding or removing a rule touches six separate prose claims across four files, and no single edit
// updates them together. A failure here names them so the maintainer does not have to remember.
const RULE_COUNT_SWEEP_NOTE =
  "rule catalogue size changed - update package.json description, README.md (summary row, catalogue intro, and pillar table), docs/rules.md (header and Pillar Counts), and .goat-flow/architecture.md";

/*
 * Tallies how many rules each pillar contributes to the live catalogue.
 * Invariant: the returned map is the comparison target for every documented per-pillar table.
 */
function livePillarCounts(): Map<string, number> {
  const counts = new Map<string, number>();

  for (const descriptor of ruleDescriptors()) {
    counts.set(descriptor.pillar, (counts.get(descriptor.pillar) ?? 0) + 1);
  }
  return counts;
}

/*
 * Reads tally rows from the documentation file at path using global rowPattern, with pillar in group 1 and numeric count in group 2.
 * Returns a pillar-to-count map; no matches gives an empty map, and later rows replace earlier counts for the same pillar.
 */
function documentedPillarCounts(path: string, rowPattern: RegExp): Map<string, number> {
  const rows = [...readFileSync(path, "utf8").matchAll(rowPattern)];

  return new Map(rows.map((row) => [String(row[1]), Number(row[2])]));
}

// Reads the file at path and returns counts from N rules matches, where N is a run of digits, in file order.
// An empty array means the file supplied no count claims in that form.
function documentedTotals(path: string): number[] {
  return [...readFileSync(path, "utf8").matchAll(/\b(\d+) rules\b/gu)].map((match) => Number(match[1]));
}

/*
 * Holds every published rule count to the live descriptor catalogue, totals and per-pillar alike.
 *
 * Invariant: adding or removing a descriptor fails here until all four documents are reconciled.
 * Each side is assembled whole and compared once, so the failure names the file rather than an anonymous loop iteration.
 */
test("documented rule counts match the live catalogue", () => {
  const liveTotal = ruleDescriptors().length;
  const livePillars = livePillarCounts();

  const publishedTotals = new Map(RULE_COUNT_SURFACES.map((surface) => [surface.path, documentedTotals(surface.path)]));
  const expectedTotals = new Map(RULE_COUNT_SURFACES.map((surface) => [surface.path, Array<number>(surface.claimCount).fill(liveTotal)]));
  assert.deepEqual(publishedTotals, expectedTotals, RULE_COUNT_SWEEP_NOTE);

  const publishedPillars = new Map(PILLAR_COUNT_SURFACES.map((surface) => [surface.path, documentedPillarCounts(surface.path, surface.rowPattern)]));
  const expectedPillars = new Map(PILLAR_COUNT_SURFACES.map((surface) => [surface.path, livePillars]));
  assert.deepEqual(publishedPillars, expectedPillars, RULE_COUNT_SWEEP_NOTE);
});

// Files that state the current public output contract and supported input. Decision records, the
// changelog, upgrade notes, the README's migration paragraph and dated learning entries quote retired
// versions on purpose, so they stay out of this list.
const SCHEMA_CONTRACT_SURFACES = [
  "CLAUDE.md",
  "AGENTS.md",
  ".github/copilot-instructions.md",
  ".goat-flow/architecture.md",
  ".goat-flow/glossary.md",
  "docs/agent-hook.md",
  "docs/configuration.md",
  "docs/output-formats.md",
];

// Agent orientation docs kept stale schema strings through two version bumps because nothing compared
// them with the renderers; a failure names each file and literal to fix.
const SCHEMA_SWEEP_NOTE =
  "a documented schema version no longer matches what gruff-ts emits - update each listed literal, and keep retired versions only in historical records";

// The public output families a consumer can pin; each must report a live version below.
const PUBLIC_OUTPUT_FAMILIES = ["analysis", "baseline", "hook", "hotspot", "summary"];

// Matches every public output schema string; the config input schema uses a different prefix.
const SCHEMA_LITERAL_PATTERN = /gruff\.(?:analysis|summary|baseline|hotspot|hook)\.v\d+/gu;

/*
 * Names the output family a schema string belongs to, such as "baseline" for the baseline schema.
 * Returns the second dotted segment, or the original schemaVersion when that segment is absent; an empty segment stays empty.
 */
function schemaFamily(schemaVersion: string): string {
  return schemaVersion.split(".")[1] ?? schemaVersion;
}

/*
 * Reads one version field from a rendered JSON payload a consumer receives.
 * Invariant: a missing or non-string field fails here rather than becoming an undefined map entry.
 */
function renderedVersionField(json: string, field: string): string {
  const versionField: unknown = Reflect.get(JSON.parse(json) as object, field);
  assert.equal(typeof versionField, "string", `rendered payload must carry a string ${field}`);
  return String(versionField);
}

/*
 * Returns schema versions by output family, using one scan for analysis, summary and hotspot.
 * Writes a temporary project, changes into it for the scan, then restores the working directory and removes the project.
 * Invariant: every version comes from a renderer or the exported baseline constant, never a document.
 */
function liveSchemaVersions(): Map<string, string> {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-ts-schema-truth-"));
  const originalWorkingDirectory = cwd();
  const scanOptions = { shouldSkipConfig: true } as const;

  try {
    setupAnalyseProjectDirectory(projectRoot, { "src/schema-fixture.ts": "export const fixtureValue = 1;\n" }, scanOptions);
    chdir(projectRoot);
    const report = analyseProjectInCurrentDirectory(scanOptions);
    const versions = [
      renderedVersionField(renderReport(report, "json"), "schemaVersion"),
      renderedVersionField(renderSummaryJson(report), "schemaVersion"),
      renderedVersionField(renderReport(report, "hotspot"), "schemaVersion"),
      renderedVersionField(renderHookCapabilities(), "contractVersion"),
      BASELINE_SCHEMA_VERSION,
    ];
    return new Map(versions.map((version) => [schemaFamily(version), version]));
  } finally {
    chdir(originalWorkingDirectory);
    rmSync(projectRoot, { recursive: true, force: true });
  }
}

/*
 * Holds every schema string in the current-contract documents to the version gruff-ts emits.
 * Invariant: a schema bump fails here until each listed document quotes the new version.
 */
test("documented schema versions match the versions gruff-ts emits", () => {
  const live = liveSchemaVersions();
  assert.deepEqual([...live.keys()].sort(), PUBLIC_OUTPUT_FAMILIES, "every public output family must report a live version");

  // Only an explicit read-only label can describe the older input. An unqualified v3 claim is still stale.
  const staleLiterals = SCHEMA_CONTRACT_SURFACES.flatMap((path) =>
    [...readFileSync(join(REPO_ROOT, path), "utf8").replaceAll("read-only `gruff.baseline.v3`", "").matchAll(SCHEMA_LITERAL_PATTERN)]
      .map((match) => match[0])
      .filter((literal) => live.get(schemaFamily(literal)) !== literal)
      .map((literal) => `${path}: ${literal}`));
  assert.deepEqual(staleLiterals, [], SCHEMA_SWEEP_NOTE);
});

/*
 * Runs the published upgrade commands in order in a temporary project that still has a v3 baseline.
 * Invariant: following the guide leaves v4 where a plain scan and CI look for it, and keeps the v3 file for rollback.
 */
test("the documented TypeScript v3 upgrade makes v4 the default baseline", () => {
  const projectRoot = mkdtempSync(join(tmpdir(), "gruff-ts-guide-"));
  const section = readFileSync(join(REPO_ROOT, "UPGRADING.md"), "utf8").split("### Upgrade a TypeScript v3 baseline")[1]?.split("\n## ")[0] ?? "";
  const commands = [...section.matchAll(/```bash\n([\s\S]*?)```/gu)].map((match) => match[1]).join("");
  const original = JSON.stringify({ schemaVersion: "gruff.baseline.v3", toolLanguage: "ts", occurrences: [] });
  // Runs guide commands in Bash inside the temporary project, with this checkout answering for the published package.
  const terminal = (script: string) => spawnSync("bash", ["-ec", `npx() { shift; "$GRUFF" "$@"; }\n${script}`], {
    cwd: projectRoot, encoding: "utf8", env: { ...process.env, GRUFF: join(REPO_ROOT, "bin/gruff-ts") },
  });
  try {
    setupAnalyseProjectDirectory(projectRoot, { "rows.ts": DETERMINISM_FIXTURE_SOURCE, "gruff-baseline.json": original }, {});
    const gate = "npx gruff-ts analyse . --fail-on-new";
    assert.equal(terminal(gate).status, 1, "the v3 file must leave the finding new before the upgrade");
    const upgrade = terminal(commands);
    assert.equal(upgrade.status, 0, `${commands}\n${upgrade.stdout}${upgrade.stderr}`);
    const scan = terminal(gate);
    assert.equal(scan.status, 0, scan.stdout);
    assert.match(readFileSync(join(projectRoot, "gruff-baseline.json"), "utf8"), /"gruff\.baseline\.v4"/u);
    assert.equal(readFileSync(join(projectRoot, "gruff-baseline.v3.json"), "utf8"), original);
  } finally {
    rmSync(projectRoot, { recursive: true, force: true });
  }
});
