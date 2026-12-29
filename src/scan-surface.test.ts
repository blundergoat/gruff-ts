// Checks what users see when a scan has no files, reaches its budget, or encounters generated code.
//
// Report diagnostics explain when a budget skipped deeper checks. Text-level checks still run.
// Generated files skip documentation and naming checks while keeping sensitive-data coverage.
// Files that cannot be read, decoded or parsed, and unknown rule IDs in suppression comments, surface as notes or diagnostics.
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chdir, cwd, platform } from "node:process";
import test from "node:test";
import { renderReport, renderSummary, renderSummaryJson } from "./report-renderers.ts";
import { analyseFixture, analyseProject, analyseProjectInCurrentDirectory, GOOGLE_API_KEY_FIXTURE_VALUE, PRIVATE_KEY_HEADER_FIXTURE_VALUE } from "./test-fixtures.ts";

test("requested directory hidden by parent gitignore reports a no-analysable-files note", () => {
  // The adoption-scan repro: a nested project excluded by the parent's .gitignore analysed zero
  // files and exited clean. The note names the cause; diagnostics stay empty so exit codes hold.
  const report = analyseProject(
    {
      ".gitignore": "nested/\n",
      "nested/app.ts": "export const value = 1;\n",
      "root.ts": "export const root = 1;\n",
    },
    { paths: ["nested"] },
  );
  assert.equal(report.paths.analysedFiles, 0);
  assert.deepEqual(report.diagnostics, []);
  const notes = report.notes ?? [];
  assert.equal(notes.length, 1);
  assert.equal(notes[0]?.noteType, "no-analysable-files");
  assert.equal(notes[0]?.path, "nested");
  assert.match(notes[0]?.message ?? "", /excluded by ignore rules/);
});

test("a nested package keeps the launch project's ignore policy", () => {
  const report = analyseProject({
    "nested/package.json": "{}",
    "nested/app.ts": "export const value = 1;\n",
  }, { paths: ["nested/app.ts"], config: { paths: { ignore: ["nested/**"] } } });
  assert.equal(report.paths.analysedFiles, 0);
});

test("one ignored input plus one analysed input notes only the ignored input", () => {
  // Multi-input runs must attribute the note per input - an input that contributed files gets none.
  const report = analyseProject(
    {
      ".gitignore": "nested/\n",
      "nested/app.ts": "export const value = 1;\n",
      "src/root.ts": "/** Root fixture value. */\nexport const root = 1;\n",
    },
    { paths: ["nested", "src"] },
  );
  assert.equal(report.paths.analysedFiles, 1);
  const notes = report.notes ?? [];
  assert.deepEqual(notes.map((note) => note.path), ["nested"]);
});

// A target outside the launch directory anchors the project root to that target, so its findings stay project-relative.
// Previously the launch directory stayed the root and this finding carried an absolute path, which the
// `gruff.analysis.v3` contract rejects, so the report could not serialise at all.
//
// Side effects: creates two temporary directories, writes a source file into one, changes the process working directory
// to the other for the duration of the scan, then restores the original directory and removes both trees.
test("findings outside the launch directory are project-relative to the scanned root", () => {
  const scanWorkingDirectory = mkdtempSync(join(tmpdir(), "gruff-run-root-"));
  const externalProjectDirectory = mkdtempSync(join(tmpdir(), "gruff-external-root-"));
  const originalWorkingDirectory = cwd();
  try {
    const externalSourcePath = join(externalProjectDirectory, "external.ts");
    writeFileSync(externalSourcePath, "export function run(input: string): unknown { return eval(input); }\n");
    chdir(scanWorkingDirectory);
    const report = analyseProjectInCurrentDirectory({ paths: [externalProjectDirectory] });
    const evalFinding = report.findings.find((entry) => entry.ruleId === "security.eval-call");

    assert.equal(evalFinding?.filePath, "external.ts");
    assert.equal(evalFinding?.filePath.startsWith("../"), false);
    assert.equal(evalFinding?.filePath.startsWith("/"), false);
  } finally {
    chdir(originalWorkingDirectory);
    rmSync(scanWorkingDirectory, { recursive: true, force: true });
    rmSync(externalProjectDirectory, { recursive: true, force: true });
  }
});

test("size file-length counts substantive lines instead of documentation padding", () => {
  const commentOnlyTypeScript = Array.from({ length: 1001 }, (_, index) => `// Documentation line ${index + 1}`).join("\n");
  const blockCommentTypeScript = ["/**", ...Array.from({ length: 1001 }, (_, index) => ` * Guide line ${index + 1}`), " */"].join("\n");
  const substantiveTypeScript = Array.from({ length: 1001 }, (_, index) => `export const route${index} = "// route ${index}";`).join("\n");

  const typeScriptFinding = analyseFixture(commentOnlyTypeScript, { fileName: "help-guide.ts" }).findings.find((finding) => finding.ruleId === "size.file-length");
  const blockCommentFinding = analyseFixture(blockCommentTypeScript, { fileName: "block-guide.ts" }).findings.find((finding) => finding.ruleId === "size.file-length");
  const substantiveFinding = analyseFixture(substantiveTypeScript, { fileName: "routes.ts" }).findings.find((finding) => finding.ruleId === "size.file-length");

  assert.equal(typeScriptFinding, undefined);
  assert.equal(blockCommentFinding, undefined);
  assert.deepEqual(substantiveFinding?.metadata, { lines: 1001, threshold: 1000, limitBand: "lower" });
});

test("size file-length reads JavaScript and TypeScript only", () => {
  // FAMILY-CONTRACT.md section 12 (search `Size and complexity findings in two bands`): data files are not logic.
  const dataFiles = {
    "large.json": ["[", ...Array.from({ length: 1600 }, (_, index) => `  { "route": ${index} },`), "  {}", "]"].join("\n"),
    "settings.yaml": Array.from({ length: 1600 }, (_, index) => `key${index}: ${index}`).join("\n"),
    "settings.toml": Array.from({ length: 1600 }, (_, index) => `key${index} = ${index}`).join("\n"),
    "guide.xml": ["<guide>", ...Array.from({ length: 1600 }, (_, index) => `  <line n="${index}"/>`), "</guide>"].join("\n"),
    "long.js": Array.from({ length: 1600 }, (_, index) => `export const value${index} = ${index};`).join("\n"),
  };
  const reported = analyseProject(dataFiles).findings.filter((finding) => finding.ruleId === "size.file-length").map((finding) => finding.filePath);
  assert.deepEqual(reported, ["long.js"]);
});

test("a normally analysable scan carries no notes field", () => {
  // The native field is absent when there are no notes, so the v3 adapter also omits
  // `extensions.ts.topLevel.notes` for an ordinary scan.
  const report = analyseFixture("export const value = 1;\n");
  assert.equal(report.notes, undefined);
});

test("relative .cjs and .mjs imports resolve to the matching TypeScript modules", () => {
  // `shared.ts` is a decoy: `./shared.cjs` must resolve to `shared.cts`, so the reported cycle names the files that import each other.
  const report = analyseProject({
    "entry.mts": 'import { shared } from "./shared.cjs";\nexport const entry = shared + 1;\n',
    "shared.cts": 'import { entry } from "./entry.mjs";\nexport const shared = entry + 1;\n',
    "entry.mjs": "export const generated = 1;\n",
    "shared.cjs": "exports.generated = 1;\n",
    "shared.ts": "export const unrelated = 1;\n",
  }, { config: { rules: { "design.circular-import": { enabled: true } } } });
  const cycle = report.findings.find((finding) => finding.ruleId === "design.circular-import");

  assert.deepEqual(cycle?.metadata?.files, ["entry.mts", "shared.cts"]);
});

// Invalid UTF-8 alone skips the file with a `non-text-file` note; a NUL byte instead stops it with a read-error, as the next test shows.
test("invalid UTF-8 without NUL stays a non-text skip", () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-non-utf8-"));
  const path = join(root, "binary.js");
  try {
    writeFileSync(path, Uint8Array.of(0xff));
    const report = analyseProjectInCurrentDirectory({ paths: [path] });
    assert.deepEqual(report.diagnostics, []);
    assert.equal(report.paths.analysedFiles, 0);
    assert.match(renderReport(report, "text"), /Skipped files: 1\b/);
    assert.deepEqual(report.notes?.map((note) => [note.noteType, note.path]), [["non-text-file", "binary.js"]]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("NUL in a script is a fatal read diagnostic naming the file", () => {
  const report = analyseFixture("// fixture\n// raw: \0\n", { fileName: "binary.js" });
  assert.equal(report.paths.analysedFiles, 0);
  assert.deepEqual(report.diagnostics.map((note) => [note.diagnosticType, note.filePath, note.line]), [["read-error", "binary.js", 2]]);
  assert.equal(report.diagnostics[0]?.invalidatesRun, undefined);
  assert.deepEqual(report.findings, []);
});

test("warns on retired and misspelled Gruff IDs in comments while ignoring string data", () => {
  // Line 2's trailing comma makes an invalid list, so it adds no warning; the comment-like text on line 3 is string data.
  const report = analyseFixture(
    "// gruff: disable=waste.unused-parameter, docs.missing-public-dc, docs.missing-public-doc -- fixture\n"
    + "// gruff: disable=docs.malformed-list, -- invalid list fixture\n"
    + 'export const decoy = "// gruff: disable=docs.decoy-rule";\n',
  );
  assert.deepEqual(
    report.diagnostics.map((note) => [note.diagnosticType, note.line, note.invalidatesRun, note.message]),
    [
      ["suppression-unknown-rule", 1, false, 'Unknown gruff rule ID "waste.unused-parameter" in suppression comment.'],
      ["suppression-unknown-rule", 1, false, 'Unknown gruff rule ID "docs.missing-public-dc" in suppression comment.'],
    ],
  );
});

test("missing external operands keep launch policy for valid local files", () => {
  const report = analyseProject({
    "nested/package.json": "{}",
    "nested/app.ts": "export const value = 1;\n",
  }, { paths: ["nested/app.ts", "../missing-external/file.ts"], config: { paths: { ignore: ["nested/**"] } } });
  assert.equal(report.paths.analysedFiles, 0);
});

test("template expressions contain real comments while template text stays literal", () => {
  const report = analyseFixture([
    'const text = `// gruff: disable=docs.literal ${',
    '  { label: /* gruff: disable=docs.typo */ `nested ${ /* gruff: disable=docs.other */ value }` }.label',
    '} // gruff: disable=docs.literal`;',
  ].join("\n"));
  assert.deepEqual(report.diagnostics.map(row => row.line), [2, 2]);
});

test("unknown suppressions use each physical line of a block comment", () => {
  const report = analyseFixture(["/*", " * gruff: disable=docs.first-typo", " * gruff: disable-next=docs.second-typo", " */", 'const example = "gruff: disable=docs.other";'].join("\r\n"));
  assert.deepEqual(report.diagnostics.map((row) => row.line), [2, 3]);
});

test("unknown suppression warnings survive the deep scan budget", () => {
  const report = analyseProject({ "app.ts": "// gruff: disable=docs.typo\n" }, {
    config: { deepScanBudget: { enabled: true, maxBytes: 1, maxLines: 1 } },
  });
  assert.deepEqual(report.diagnostics.map(row => row.diagnosticType).sort(), ["bounded-deep-scan", "suppression-unknown-rule"]);
});

test("a piped diff keeps suppression warnings in the selected files", () => {
  // Mirrors `--diff -` with a piped patch: only `changed.ts` is in the patch, so `unchanged.ts` gets no unknown-rule warning.
  const diffPatch = [
    "diff --git a/changed.ts b/changed.ts",
    "--- a/changed.ts",
    "+++ b/changed.ts",
    "@@ -1 +1,2 @@",
    " export const changed = 1;",
    "+// gruff: disable=docs.changed-rule",
    "",
  ].join("\n");
  const report = analyseProject(
    {
      "changed.ts": "export const changed = 1;\n// gruff: disable=docs.changed-rule\n",
      "unchanged.ts": "export const unchanged = 1;\n// gruff: disable=docs.unchanged-rule\n",
    },
    { diff: "-", diffPatch },
  );
  assert.deepEqual(report.diagnostics.filter((note) => note.diagnosticType === "suppression-unknown-rule").map((note) => note.filePath), ["changed.ts"]);
});

test("a script file over the default line budget keeps text rules and reports a non-fatal diagnostic", () => {
  // The 146k-line copied perf fixture timed out whole scans. Over-budget files still count as
  // analysed, still run size/sensitive-data/text rules, but skip deep script passes (the eval
  // call below would otherwise produce security.eval-call).
  const filler = Array.from({ length: 20_001 }, (_, index) => `export const filler${index} = ${index};`).join("\n");
  const hugeSource = `${filler}\nconst secret = "${GOOGLE_API_KEY_FIXTURE_VALUE}";\neval(input);\n`;
  const report = analyseProject(
    { "huge.ts": hugeSource },
    { paths: ["huge.ts"], config: { rules: { "size.file-length": { severity: "warning" } } } },
  );

  assert.equal(report.paths.analysedFiles, 1);
  const diagnostic = report.diagnostics.find((entry) => entry.diagnosticType === "bounded-deep-scan");
  assert.ok(diagnostic);
  assert.equal(diagnostic.filePath, "huge.ts");
  assert.equal(diagnostic.invalidatesRun, false);
  assert.match(diagnostic.message, /path=huge\.ts; lines=20004; bytes=\d+; maxLines=20000; maxBytes=2000000; override=default/);
  assert.equal(report.findings.some((finding) => finding.ruleId === "size.file-length"), true);
  assert.equal(report.findings.some((finding) => finding.ruleId === "sensitive-data.api-key-pattern"), true);
  assert.equal(report.findings.some((finding) => finding.ruleId === "security.eval-call"), false);
});

test("a smaller sibling file still receives full deep analysis next to a bounded file", () => {
  // The budget is per file: the eval in the small file keeps firing while the huge file is bounded.
  const filler = Array.from({ length: 20_001 }, (_, index) => `export const filler${index} = ${index};`).join("\n");
  const report = analyseProject({
    "huge.ts": `${filler}\neval(input);\n`,
    "small.ts": `/** Small fixture. */\nexport function run(input: string): void {\n  eval(input);\n}\n`,
  });
  const evalFindings = report.findings.filter((finding) => finding.ruleId === "security.eval-call");
  assert.deepEqual(evalFindings.map((finding) => finding.filePath), ["small.ts"]);
  assert.deepEqual(report.diagnostics.filter((entry) => entry.diagnosticType === "bounded-deep-scan").map((entry) => entry.filePath), ["huge.ts"]);
});

test("config can trigger the byte bound and CLI settings take precedence or disable it", () => {
  const source = `/** Small fixture. */\nexport function run(input: string): void { eval(input); }\n`;
  const configured = analyseProject(
    { "small.ts": source },
    { config: { deepScanBudget: { enabled: true, maxLines: 100, maxBytes: 20 } } },
  );
  assert.match(configured.diagnostics[0]?.message ?? "", /maxLines=100; maxBytes=20; override=config/);
  assert.equal(configured.findings.some((finding) => finding.ruleId === "security.eval-call"), false);

  const overridden = analyseProject(
    { "small.ts": source },
    {
      config: { deepScanBudget: { enabled: true, maxLines: 1, maxBytes: 1 } },
      deepScanBudget: { enabled: true, maxLines: 100, maxBytes: 10_000 },
    },
  );
  assert.equal(overridden.diagnostics.some((entry) => entry.diagnosticType === "bounded-deep-scan"), false);
  assert.equal(overridden.findings.some((finding) => finding.ruleId === "security.eval-call"), true);

  const disabled = analyseProject(
    { "small.ts": source },
    { config: { deepScanBudget: { enabled: true, maxLines: 1, maxBytes: 1 } }, deepScanBudget: { enabled: false } },
  );
  assert.equal(disabled.diagnostics.some((entry) => entry.diagnosticType === "bounded-deep-scan"), false);
  assert.equal(disabled.findings.some((finding) => finding.ruleId === "security.eval-call"), true);
});

test("the deep-scan budget never applies to non-code text", () => {
  const report = analyseProject(
    { "notes.yaml": "- secret prose\n".repeat(20) },
    { config: { deepScanBudget: { enabled: true, maxLines: 1, maxBytes: 1 } } },
  );
  // Counts the fixture and the generated config, so a text file discovery stops scanning cannot pass this as a budget exemption.
  assert.equal(report.paths.analysedFiles, 2);
  assert.equal(report.diagnostics.some((entry) => entry.diagnosticType === "bounded-deep-scan"), false);
});

test("bounded deep-scan diagnostics are visible in diagnostic report formats", () => {
  const report = analyseProject(
    { "small.ts": "export const value = 1;\n" },
    { config: { deepScanBudget: { enabled: true, maxLines: 1, maxBytes: 1 } } },
  );
  // The family contract keeps the scan-budget notice visible in every output format, hotspot included.
  for (const format of ["text", "json", "html", "markdown", "github", "sarif", "hotspot"] as const) {
    assert.match(renderReport(report, format), /bounded-deep-scan/, format);
  }
  assert.match(renderSummary(report), /bounded-deep-scan/);
  assert.match(renderSummaryJson(report), /bounded-deep-scan/);
});

test("generated files skip docs/naming findings but keep sensitive-data findings", () => {
  // D6 policy: a generated .d.ts with a bare lint suppression produces no suppression-rationale
  // or missing-doc findings, but a private-key marker in the same generated file must still flag.
  const eslintDisable = ["eslint", "-disable-next-line @typescript-eslint/no-explicit-any"].join("");
  const generatedSource = `// AUTO-GENERATED FROM schema.json - DO NOT EDIT
// ${eslintDisable}
export function generatedHelper(value: any): string {
  const embedded = "${PRIVATE_KEY_HEADER_FIXTURE_VALUE}";
  return String(value) + embedded;
}
`;
  const report = analyseFixture(generatedSource, { fileName: "generated-api.d.ts" });
  assert.equal(report.findings.some((finding) => finding.pillar === "documentation"), false);
  assert.equal(report.findings.some((finding) => finding.pillar === "naming"), false);
  assert.equal(report.findings.some((finding) => finding.ruleId === "sensitive-data.private-key"), true);
});

test("handwritten source with the same suppression still produces docs findings", () => {
  // The generated skip is marker-based; the identical suppression in maintainer-authored source
  // keeps its docs.suppression-without-rationale finding.
  const handwrittenSource = `// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function helper(value: any): string {
  return String(value);
}
`;
  const report = analyseFixture(handwrittenSource, { fileName: "handwritten.ts" });
  assert.equal(report.findings.some((finding) => finding.ruleId === "docs.suppression-without-rationale"), true);
});

test("zero-evaluated-file reports render n/a instead of A 100.00 in pillar tables", () => {
  const report = analyseProject({ "src/notes.json": "{}\n" });
  const summary = renderSummary(report);
  const markdown = renderReport(report, "markdown");
  const html = renderReport(report, "html");
  const jsonPayload = JSON.parse(renderReport(report, "json")) as {
    score: { composite: { score: number | null; grade: string | null }; evaluatedFiles: number; pillars: Array<{ pillar: string; score: number | null; grade: string | null }> };
  };
  assert.match(summary, /security\s+n\/a\s+n\/a/);
  assert.match(markdown, /\| security \| n\/a \| n\/a \|/);
  assert.match(html, />security<\/td><td class="num"><span class="grade-pill [^"]*">n\/a<\/span><\/td><td class="num">n\/a<\/td>/);
  assert.equal(jsonPayload.score.evaluatedFiles, 0);
  assert.equal(jsonPayload.score.composite.score, null);
  assert.equal(jsonPayload.score.composite.grade, null);
  assert.equal(jsonPayload.score.pillars.every((row) => row.score === null && row.grade === null), true);
});

test("a completed parse followed by rule stack exhaustion blocks the scan", () => {
  const report = analyseFixture("const result = value" + " + value".repeat(6_000) + ";");
  assert.deepEqual(report.diagnostics.map(row => row.diagnosticType), ["read-error"]);
  assert.match(report.diagnostics[0]?.message ?? "", /Unable to analyse file: RangeError/);
  assert.equal(report.paths.analysedFiles, 0);
});

test("a file nested too deeply to analyse reports a parse-error, not a read-error", () => {
  // 1,000 nested parentheses already exhaust Node's default stack, so 10,000 leave a wide margin.
  const depth = 10_000;
  const report = analyseFixture(`export const x = ${"(".repeat(depth)}1${")".repeat(depth)};\n`);

  assert.deepEqual(report.diagnostics.map((diagnostic) => [diagnostic.diagnosticType, diagnostic.filePath]), [["parse-error", "bad.ts"]]);
  assert.match(report.diagnostics[0]?.message ?? "", /^Source nests too deeply to analyse: RangeError: Maximum call stack size exceeded/);
});

test("a recoverable syntax error contributes neither a file nor a finding to the grade", () => {
  const files = { "good.ts": "export function total(value: number) { return value + 1; }\n" };
  const execution = { securityProfile: false, includeRules: ["docs.missing-exported-function-doc"], excludeRules: [], includePillars: [], excludePillars: [] };
  const good = analyseProject(files, { execution });
  const partial = analyseProject({ ...files, "broken.ts": "export function broken( {\n" }, { execution });
  assert.ok(partial.diagnostics.some((issue) => issue.diagnosticType === "parse-error" && issue.filePath === "broken.ts"));
  assert.ok(partial.findings.some((finding) => finding.filePath === "broken.ts"));
  assert.equal(partial.score.evaluatedFiles, 1);
  assert.deepEqual(partial.score.composite, good.score.composite);
});

// Permission bits do not stop Windows or root from reading a file, so the read cannot be made to fail there.
// Node defines getuid only on POSIX, so it is reached through the global process instead of a named import that Windows would reject.
test("a file that cannot be read still reports a read-error", { skip: platform === "win32" || process.getuid?.() === 0 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ts-unreadable-"));
  const previous = cwd();
  try {
    writeFileSync(join(dir, "locked.ts"), "export const value = 1;\n");
    chmodSync(join(dir, "locked.ts"), 0o000);
    chdir(dir);
    const report = analyseProjectInCurrentDirectory({});

    assert.deepEqual(report.diagnostics.map((diagnostic) => [diagnostic.diagnosticType, diagnostic.filePath]), [["read-error", "locked.ts"]]);
    assert.match(report.diagnostics[0]?.message ?? "", /^Unable to read file: /);
    assert.equal(report.paths.analysedFiles, 0);
  } finally {
    chdir(previous);
    rmSync(dir, { recursive: true, force: true });
  }
});
