// Checks that scanning files on worker threads gives the same report as scanning them all on the main thread.
//
// Workers send each file's scan back by structured clone, and a file whose worker scan stops on an error is scanned
// again on the main thread. These tests pin the merged report, the scans that must stay on the main thread, and the
// main thread's recovery when workers stop answering.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, cpSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { join } from "node:path";
import { platform } from "node:process";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { analyse, workerFileScanMessage } from "./analyser.ts";
import { loadConfig } from "./config.ts";
import { fileScanWorkerCount, overrideFileScanWorkers, startedFileScanWorkerCount, type FileScanWorkerOverride } from "./file-scan-workers.ts";
import { setupAnalyseProjectDirectory } from "./test-fixtures.ts";
import type { AnalysisOptions, AnalysisReport } from "./types.ts";

// Twelve files covering each per-file outcome: findings, an import cycle, inline suppressions, a parse error, a NUL byte,
// a stack overflow while parsing, a stack overflow after parsing, a text asset and a test file.
// Where a stack overflows depends on which code the engine has optimised so far, so the overflowing files nest far past
// the main thread's limit: it first overflowed at 700 nested parentheses and has parsed 1,000 once warmed.
const MIXED_PROJECT: Record<string, string> = {
  "src/a.ts": "import { b } from \"./b.ts\";\nexport function a(input: string): unknown {\n  return eval(input) ?? b;\n}\nexport const status = fetch(\"http://status.example.com\");\n",
  "src/b.ts": "import { a } from \"./a.ts\";\nexport const b = typeof a;\n",
  "src/suppressed.ts": "export function run(input: string): unknown {\n  // gruff: disable-next=security.eval-call\n  return eval(input);\n}\n",
  "src/unknown-rule.ts": "// gruff: disable-next=not.a-rule\nexport const value = 1;\n",
  "src/broken.ts": "export function (\n",
  "src/binary.js": "// fixture\n// raw: \0\n",
  "src/deep.ts": `export const x = ${"(".repeat(10_000)}1${")".repeat(10_000)};\n`,
  "src/long-sum.ts": "export const total = value" + " + value".repeat(6_000) + ";\ndeclare const value: number;\n",
  "src/helpers/format.ts": "export function f(x: number, y: number, z: number): number {\n  const q = x * y;\n  return q + z;\n}\n",
  "src/widget.test.ts": "import test from \"node:test\";\ntest(\"widget\", () => {});\n",
  "config/settings.json": "{\n  \"name\": \"fixture\",\n  \"debug\": true\n}\n",
  "scripts/build.mjs": "export function build(files) {\n  return files.map((file) => file.trim());\n}\n",
};

// Writes the files into a new temporary directory, runs prepare on it, scans it once per worker setting, and removes the directory afterwards.
// The scan names the directory by its absolute path: a worker resolves the inherited `--import tsx` against the current
// directory, so changing into the fixture would leave every worker unable to load.
// Invariant: each scan runs under its own override, which is cleared even when the scan throws; the run timestamp is blanked so reports compare.
function reportsPerSetting(
  files: Record<string, string>,
  settings: (FileScanWorkerOverride | undefined)[],
  options: Partial<AnalysisOptions> = {},
  prepare: (dir: string) => void = () => undefined,
): AnalysisReport[] {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ts-workers-"));
  try {
    setupAnalyseProjectDirectory(dir, files, {});
    prepare(dir);
    return settings.map((setting) => {
      overrideFileScanWorkers(setting);
      try {
        const report = analyse({ paths: [dir], shouldSkipConfig: true, format: "json", failOn: "none", shouldIncludeIgnored: false, changedScope: "symbol", shouldSkipBaseline: true, ...options });
        return { ...report, run: { ...report.run, generatedAt: "" } };
      } finally {
        overrideFileScanWorkers(undefined);
      }
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// In the second and third settings workers alone scan every file, so a lost field, a reordered result or a missed retry
// shows as a report difference; the fourth lets the main thread claim files too.
// The overflowing files stop in a worker and come back to the main thread, which gives them their labels.
// Stable contract: the report does not depend on how many workers scan the files or which thread scans each one.
test("one worker, four workers and the main thread alone give the same report", { timeout: 60_000 }, () => {
  const workersBefore = startedFileScanWorkerCount();
  const [serial, oneWorker, fourWorkers, fourWithMain] = reportsPerSetting(MIXED_PROJECT, [
    { count: 0 },
    { count: 1, mainThreadScans: false },
    { count: 4, mainThreadScans: false },
    { count: 4 },
  ]);

  assert.equal(startedFileScanWorkerCount() - workersBefore, 9);
  assert.deepEqual(oneWorker, serial);
  assert.deepEqual(fourWorkers, serial);
  assert.deepEqual(fourWithMain, serial);
  assert.deepEqual(serial?.diagnostics.map((diagnostic) => [diagnostic.diagnosticType, diagnostic.filePath]), [
    ["read-error", "src/binary.js"],
    ["parse-error", "src/broken.ts"],
    ["parse-error", "src/deep.ts"],
    ["read-error", "src/long-sum.ts"],
    ["suppression-unknown-rule", "src/unknown-rule.ts"],
  ]);
  assert.match(serial?.diagnostics[2]?.message ?? "", /^Source nests too deeply to analyse: RangeError: Maximum call stack size exceeded/);
  assert.match(serial?.diagnostics[3]?.message ?? "", /^Unable to analyse file: RangeError: Maximum call stack size exceeded/);
  assert.ok(serial?.findings.some((finding) => finding.ruleId === "design.circular-import"));
  assert.ok(serial?.findings.some((finding) => finding.ruleId === "security.plaintext-transport-literal" && finding.column !== undefined));
});

// A worker's stack is a third of the main thread's, so a file the main thread can parse may overflow in a worker.
// Sending that worker's scan would label the file too deep where a main-thread scan analyses it.
// The test writes the two files to a temporary directory and removes it afterwards.
// Stable contract: a worker sends a scan only when it finished, and leaves a file whose scan stopped on an error to the main thread.
test("a worker sends only finished scans and leaves an interrupted file to the main thread", () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ts-worker-message-"));
  try {
    writeFileSync(join(dir, "deep.ts"), `export const x = ${"(".repeat(10_000)}1${")".repeat(10_000)};\n`);
    writeFileSync(join(dir, "plain.ts"), "export function run(input: string): unknown {\n  return eval(input);\n}\n");
    const config = loadConfig(dir, { paths: [dir], shouldSkipConfig: true, format: "json", failOn: "none", shouldIncludeIgnored: false, changedScope: "symbol", shouldSkipBaseline: true });
    const deep = workerFileScanMessage(3, { absolutePath: join(dir, "deep.ts"), displayPath: "deep.ts", isScript: true }, config);
    const plain = workerFileScanMessage(4, { absolutePath: join(dir, "plain.ts"), displayPath: "plain.ts", isScript: true }, config);

    assert.deepEqual(deep, { index: 3 });
    assert.equal(plain.index, 4);
    assert.deepEqual(plain.scan?.findings.map((finding) => finding.ruleId).filter((ruleId) => ruleId === "security.eval-call"), ["security.eval-call"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// A worker reads the locked file and fails, so the main thread reads it again and reports its own read failure.
// Permission bits do not stop Windows or root from reading a file, so the read cannot be made to fail there.
// Stable contract: a file whose worker scan fails gets the diagnostic a main-thread scan gives it.
test("a file a worker cannot read gets the main thread's read-error", { skip: platform === "win32" || process.getuid?.() === 0, timeout: 60_000 }, () => {
  const files = { "locked.ts": "export const value = 1;\n", "open.ts": "export const other = 2;\n" };
  const [workers, serial] = reportsPerSetting(files, [{ count: 2, mainThreadScans: false }, { count: 0 }], {}, (dir) => chmodSync(join(dir, "locked.ts"), 0o000));

  assert.deepEqual(workers, serial);
  assert.deepEqual(workers?.diagnostics.map((diagnostic) => [diagnostic.diagnosticType, diagnostic.filePath]), [["read-error", "locked.ts"]]);
  assert.match(workers?.diagnostics[0]?.message ?? "", /^Unable to read file: /);
});

// Each worker here claims a file and exits without answering, the way a worker killed by running out of memory would.
// The main thread cannot see a worker exit while it waits, so only the idle timeout lets it scan those files itself.
// A blocked thread cannot run a test timeout, so the scan runs in a child process that is killed after 30 seconds.
// The child runs a script file, not `--eval`: workers inherit the parent's `--input-type` flag, and Node refuses to start them with it.
// The test writes the worker entry, the child's script and the project to a temporary directory, which it removes afterwards.
// Stable contract: workers that stop answering delay the scan by the idle timeout and leave its report unchanged.
test("workers that die after claiming files leave the main thread to scan them", () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ts-dying-worker-"));
  try {
    const entry = join(dir, "dying-worker.mjs");
    writeFileSync(entry, "import { workerData } from \"node:worker_threads\";\nAtomics.add(workerData.shared, 0, 1);\nprocess.exit(1);\n");
    const project = join(dir, "project");
    setupAnalyseProjectDirectory(project, MIXED_PROJECT, {});
    const script = [
      `import { isDeepStrictEqual } from "node:util";`,
      `import { analyse } from ${JSON.stringify(new URL("./analyser.ts", import.meta.url).href)};`,
      `import { overrideFileScanWorkers } from ${JSON.stringify(new URL("./file-scan-workers.ts", import.meta.url).href)};`,
      `const scan = (setting) => {`,
      `  overrideFileScanWorkers(setting);`,
      `  const report = analyse({ paths: [${JSON.stringify(project)}], shouldSkipConfig: true, format: "json", failOn: "none", shouldIncludeIgnored: false, changedScope: "symbol", shouldSkipBaseline: true });`,
      `  return { ...report, run: { ...report.run, generatedAt: "" } };`,
      `};`,
      `const serial = scan({ count: 0 });`,
      `const dying = scan({ count: 2, entry: new URL(${JSON.stringify(pathToFileURL(entry).href)}), idleTimeoutMs: 200, mainThreadScans: false });`,
      `process.stdout.write(JSON.stringify({ identical: isDeepStrictEqual(dying, serial), findings: dying.findings.length }));`,
    ].join("\n");
    const childScript = join(dir, "child.mjs");
    writeFileSync(childScript, script);
    const child = spawnSync(process.execPath, [...process.execArgv, childScript], { encoding: "utf8", timeout: 30_000 });

    assert.equal(child.status, 0, child.stderr);
    const result = JSON.parse(child.stdout) as { identical: boolean; findings: number };
    assert.equal(result.identical, true);
    assert.ok(result.findings > 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// An installed package sits under node_modules, where Node will not strip types and tsx hooks only the main thread.
// The test copies the analyser's source and an ES module manifest under a temporary node_modules folder, links its three
// dependencies there, and spawns a child script that scans with workers alone and an idle timeout longer than the child may live, so
// workers that cannot load leave the child waiting until it is killed. The test removes the temporary folder afterwards.
// Stable contract: workers load from an installed package and give the report a main-thread scan gives.
test("workers load from an installed package under node_modules", { timeout: 60_000 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ts-installed-workers-"));
  try {
    const installed = join(dir, "node_modules", "@blundergoat", "gruff-ts", "src");
    cpSync(fileURLToPath(new URL(".", import.meta.url)), installed, { recursive: true, filter: (source) => !source.endsWith(".test.ts") });
    writeFileSync(join(installed, "..", "package.json"), JSON.stringify({ name: "@blundergoat/gruff-ts", type: "module" }));
    for (const dependency of ["commander", "tsx", "typescript"]) {
      symlinkSync(fileURLToPath(new URL(`../node_modules/${dependency}`, import.meta.url)), join(dir, "node_modules", dependency), "junction");
    }
    const project = join(dir, "project");
    setupAnalyseProjectDirectory(project, MIXED_PROJECT, {});
    const script = [
      `import { isDeepStrictEqual } from "node:util";`,
      `import { analyse } from ${JSON.stringify(pathToFileURL(join(installed, "analyser.ts")).href)};`,
      `import { overrideFileScanWorkers } from ${JSON.stringify(pathToFileURL(join(installed, "file-scan-workers.ts")).href)};`,
      `const scan = (setting) => {`,
      `  overrideFileScanWorkers(setting);`,
      `  const report = analyse({ paths: [${JSON.stringify(project)}], shouldSkipConfig: true, format: "json", failOn: "none", shouldIncludeIgnored: false, changedScope: "symbol", shouldSkipBaseline: true });`,
      `  return { ...report, run: { ...report.run, generatedAt: "" } };`,
      `};`,
      `const serial = scan({ count: 0 });`,
      `const workers = scan({ count: 2, idleTimeoutMs: 120_000, mainThreadScans: false });`,
      `process.stdout.write(JSON.stringify({ identical: isDeepStrictEqual(workers, serial), findings: workers.findings.length }));`,
    ].join("\n");
    const childScript = join(dir, "child.mjs");
    writeFileSync(childScript, script);
    const child = spawnSync(process.execPath, [...process.execArgv, childScript], { encoding: "utf8", timeout: 45_000 });

    assert.equal(child.status, 0, child.stderr);
    const result = JSON.parse(child.stdout) as { identical: boolean; findings: number };
    assert.equal(result.identical, true);
    assert.ok(result.findings > 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// A process at its thread limit makes `new Worker` throw at once; an entry URL the constructor refuses fails the same way.
// Stable contract: when no worker can start, the main thread scans every file and the report matches a main-thread scan.
test("workers that cannot start leave the main thread to scan every file", { timeout: 60_000 }, () => {
  const refused = new URL("https://example.invalid/file-scan-worker.mjs");
  const workersBefore = startedFileScanWorkerCount();
  const [unstarted, serial] = reportsPerSetting(MIXED_PROJECT, [{ count: 2, entry: refused }, { count: 0 }]);

  assert.equal(startedFileScanWorkerCount(), workersBefore);
  assert.deepEqual(unstarted, serial);
});

// A changed-region scan keeps parsed trees for symbol expansion, and a parsed tree cannot leave its thread.
// Stable contract: one-file scans and changed-region scans start no worker, even when the policy allows workers.
test("a one-file scan and a changed-region scan start no worker", () => {
  const patch = "diff --git a/src/a.ts b/src/a.ts\n--- a/src/a.ts\n+++ b/src/a.ts\n@@ -2,3 +2,3 @@\n export function a(input: string): unknown {\n-  return input;\n+  return eval(input) ?? b;\n }\n";
  const workersBefore = startedFileScanWorkerCount();
  const [oneFile] = reportsPerSetting({ "only.ts": "export const value = 1;\n" }, [{ count: 4 }]);
  const [changedRegion, changedRegionSerial] = reportsPerSetting(MIXED_PROJECT, [{ count: 4 }, { count: 0 }], { diff: "-", diffPatch: patch });

  assert.equal(startedFileScanWorkerCount(), workersBefore);
  assert.equal(oneFile?.paths.analysedFiles, 1);
  assert.deepEqual(changedRegion, changedRegionSerial);
  assert.ok(changedRegion?.findings.some((finding) => finding.filePath === "src/a.ts" && finding.ruleId === "security.eval-call"));
  assert.ok(changedRegion?.findings.every((finding) => finding.filePath === "src/a.ts"));
});

// Each worker loads its own tsx hooks, analyser and TypeScript library, so the cap bounds a large scan's added memory.
// Stable contract: one file, or a folder below the size where workers pay off, keeps the main thread, and no scan uses more than five workers.
test("the worker policy keeps small scans on the main thread and caps workers at five", () => {
  assert.equal(fileScanWorkerCount(1), 0);
  assert.equal(fileScanWorkerCount(199), 0);
  const expected = Math.min(5, availableParallelism());
  assert.equal(fileScanWorkerCount(5_000), expected > 1 ? expected : 0);
});
