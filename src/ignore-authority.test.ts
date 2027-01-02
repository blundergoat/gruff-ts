// Config `paths.ignore` is authoritative in every invocation shape (explicit file operand and
// diff/changed-region run), and `check-ignore` shares the same engine. Regression coverage for
// ADR-007: previously, an explicitly supplied config-ignored file was analysed and flagged.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chdir, cwd } from "node:process";
import test from "node:test";
import { checkIgnore, checkIgnoreExitCode, renderCheckIgnore } from "./check-ignore.ts";
import { renderReport } from "./cli.ts";
import { loadConfig } from "./config.ts";
import { discoverSources, sourceFileLookup } from "./discovery.ts";
import { renderDefaultConfig } from "./init-config.ts";
import { analyseProject, analyseProjectInCurrentDirectory, writeFixtureFiles, yamlConfigFixture } from "./test-fixtures.ts";
import type { AnalysisOptions } from "./types.ts";

// A source that would emit findings (`eval` -> security) if it were ever scanned, so "no findings"
// proves the file was excluded rather than merely clean.
const FLAGGABLE_SOURCE = "export function run(input: string): unknown {\n  return eval(input);\n}\n";
const IGNORE_FIXTURES_CONFIG = { paths: { ignore: ["fixtures/**"] } } as const;
const CHECK_IGNORE_OPTIONS: AnalysisOptions = {
  paths: ["fixtures/sample.ts", "app.ts"],
  shouldSkipConfig: false,
  format: "json",
  failOn: "none",
  shouldIncludeIgnored: false,
  changedScope: "symbol",
  shouldSkipBaseline: true,
};

test("analyse excludes an explicitly supplied config-ignored file and reports it with source + pattern", () => {
  const report = analyseProject(
    { "fixtures/sample.ts": FLAGGABLE_SOURCE },
    { config: IGNORE_FIXTURES_CONFIG, paths: ["fixtures/sample.ts"] },
  );
  assert.equal(report.paths.analysedFiles, 0);
  assert.deepEqual(report.findings, []);
  assert.deepEqual(report.paths.skipped, [{ path: "fixtures/sample.ts", source: "config", pattern: "fixtures/**" }]);
  assert.deepEqual(report.paths.ignoredPaths, ["fixtures/sample.ts"]);
});

test("a changed-region run touching a config-ignored file still excludes it", () => {
  const report = analyseProject(
    { "fixtures/sample.ts": FLAGGABLE_SOURCE },
    { config: IGNORE_FIXTURES_CONFIG, paths: ["fixtures/sample.ts"], changedRanges: "1-3" },
  );
  assert.equal(report.paths.analysedFiles, 0);
  assert.deepEqual(report.findings, []);
  assert.equal(
    report.paths.skipped.some((entry) => entry.path === "fixtures/sample.ts" && entry.source === "config" && entry.pattern === "fixtures/**"),
    true,
  );
});

test("--include-ignored never overrides config paths.ignore", () => {
  const report = analyseProject(
    { "fixtures/sample.ts": FLAGGABLE_SOURCE },
    { config: IGNORE_FIXTURES_CONFIG, paths: ["fixtures/sample.ts"], shouldIncludeIgnored: true },
  );
  assert.equal(report.paths.analysedFiles, 0);
  assert.deepEqual(report.findings, []);
  assert.equal(report.paths.skipped.some((entry) => entry.path === "fixtures/sample.ts" && entry.source === "config"), true);
});

test("check-ignore shares the engine: config-ignored path -> verdict + pattern, clean path -> not ignored", () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ci-"));
  const previous = cwd();
  try {
    mkdirSync(join(dir, "fixtures"));
    writeFileSync(join(dir, "fixtures/sample.ts"), FLAGGABLE_SOURCE);
    writeFileSync(join(dir, "app.ts"), "export const x = 1;\n");
    writeFileSync(join(dir, ".gruff-ts.yaml"), yamlConfigFixture(IGNORE_FIXTURES_CONFIG));
    chdir(dir);
    const results = checkIgnore(["fixtures/sample.ts", "app.ts"], CHECK_IGNORE_OPTIONS);
    assert.deepEqual(results, [
      { path: "fixtures/sample.ts", isIgnored: true, source: "config", pattern: "fixtures/**" },
      { path: "app.ts", isIgnored: false },
    ]);
    assert.equal(checkIgnoreExitCode(results), 0);
    const parsed = JSON.parse(renderCheckIgnore(results, "json"));
    assert.deepEqual(parsed, [
      { path: "fixtures/sample.ts", ignored: true, source: "config", pattern: "fixtures/**" },
      { path: "app.ts", ignored: false, source: null, pattern: null },
    ]);
  } finally {
    chdir(previous);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("check-ignore does not apply gitignore rules to explicit file operands", () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ci-gitignore-"));
  const previous = cwd();
  try {
    writeFileSync(join(dir, ".gitignore"), "ignored.ts\n");
    writeFileSync(join(dir, "ignored.ts"), FLAGGABLE_SOURCE);
    chdir(dir);
    const results = checkIgnore(["ignored.ts"], { ...CHECK_IGNORE_OPTIONS, paths: ["ignored.ts"], shouldSkipConfig: true });
    assert.deepEqual(results, [{ path: "ignored.ts", isIgnored: false }]);
  } finally {
    chdir(previous);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("check-ignore keeps explicit files under fallback parents but reports the directory", () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ci-default-ignore-"));
  const previous = cwd();
  try {
    mkdirSync(join(dir, "dist"));
    writeFileSync(join(dir, "dist/generated.ts"), FLAGGABLE_SOURCE);
    chdir(dir);
    const results = checkIgnore(["dist/generated.ts", "dist"], {
      ...CHECK_IGNORE_OPTIONS,
      paths: ["dist/generated.ts", "dist"],
      shouldSkipConfig: true,
    });
    assert.deepEqual(results, [
      { path: "dist/generated.ts", isIgnored: false },
      { path: "dist", isIgnored: true, source: "default", pattern: "dist/" },
    ]);
  } finally {
    chdir(previous);
    rmSync(dir, { recursive: true, force: true });
  }
});

// Launched from `src`, analyse reads the parent project's config, so check-ignore must reach the same verdict there.
test("check-ignore from a subdirectory reads the project config", () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ci-subdirectory-"));
  const previous = cwd();
  try {
    mkdirSync(join(dir, "src"));
    writeFileSync(join(dir, "package.json"), "{}\n");
    writeFileSync(join(dir, "src/skip.ts"), FLAGGABLE_SOURCE);
    writeFileSync(join(dir, ".gruff-ts.yaml"), yamlConfigFixture({ paths: { ignore: ["src/skip.ts"] } }));
    chdir(join(dir, "src"));
    const results = checkIgnore(["skip.ts"], { ...CHECK_IGNORE_OPTIONS, paths: ["skip.ts"] });
    assert.deepEqual(results, [{ path: "skip.ts", isIgnored: true, source: "config", pattern: "src/skip.ts" }]);
  } finally {
    chdir(previous);
    rmSync(dir, { recursive: true, force: true });
  }
});

/*
 * Reads back the directories the starter config tells a new user a recursive scan already skips.
 * Invariant: the names come from the rendered seed, so rewording the seed cannot bypass the check.
 * Throws an assertion error if the rendered seed omits the directory-example marker.
 */
function seedDefaultIgnoredDirectories(): string[] {
  const seedLine = renderDefaultConfig().split("\n").find((line) => line.includes("# such as "));
  assert.ok(seedLine, "the init seed must name example default-ignored directories");
  return seedLine
    .replace(/^.*# such as /u, "")
    .replace(/\.$/u, "")
    .split(/,\s*(?:and\s+)?/u);
}

test("every directory the init seed calls default-ignored is skipped by a recursive scan", () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ci-seed-defaults-"));
  const previous = cwd();
  try {
    const directories = seedDefaultIgnoredDirectories();
    assert.equal(directories.length > 0, true, "the seed must name at least one directory");
    for (const directory of directories) {
      mkdirSync(join(dir, directory));
    }
    chdir(dir);
    const results = checkIgnore(directories, { ...CHECK_IGNORE_OPTIONS, paths: directories, shouldSkipConfig: true });
    // A name the engine would scan is a false promise in every config `gruff-ts init` writes.
    assert.deepEqual(results.filter((result) => !result.isIgnored).map((result) => result.path), []);
  } finally {
    chdir(previous);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("explicit files and include-ignored never cross the VCS boundary", () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ci-vcs-ignore-"));
  const previous = cwd();
  try {
    mkdirSync(join(dir, ".git"));
    writeFileSync(join(dir, ".git/config.ts"), FLAGGABLE_SOURCE);
    chdir(dir);
    const results = checkIgnore([".git/config.ts"], {
      ...CHECK_IGNORE_OPTIONS,
      paths: [".git/config.ts"],
      shouldIncludeIgnored: true,
      shouldSkipConfig: true,
    });
    assert.deepEqual(results, [
      { path: ".git/config.ts", isIgnored: true, source: "default", pattern: ".git/" },
    ]);
  } finally {
    chdir(previous);
    rmSync(dir, { recursive: true, force: true });
  }
});

// The run root follows an outside target, so a target inside `.git` roots the run there and its report path has no `.git` component left to match.
// Writes and removes a temporary repository and launch directory, and changes the process working directory while it scans.
test("a target inside a VCS directory stays blocked when addressed from outside the repository", () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ci-vcs-outside-"));
  const previous = cwd();
  try {
    mkdirSync(join(dir, "repo/.git"), { recursive: true });
    mkdirSync(join(dir, "launch"));
    writeFileSync(join(dir, "repo/.git/config.ts"), FLAGGABLE_SOURCE);
    chdir(join(dir, "launch"));
    for (const target of ["../repo/.git/config.ts", "../repo/.git"]) {
      const report = analyseProjectInCurrentDirectory({ paths: [target], shouldSkipConfig: true, shouldIncludeIgnored: true });
      assert.equal(report.paths.analysedFiles, 0, target);
      assert.deepEqual(report.findings, [], target);
    }
  } finally {
    chdir(previous);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("fallback names match at any depth while ordinary control directories stay scannable", () => {
  const report = analyseProject(
    {
      "nested/dist/hidden.ts": FLAGGABLE_SOURCE,
      ".fleet/hidden.ts": FLAGGABLE_SOURCE,
      "cache/visible.ts": FLAGGABLE_SOURCE,
      "generated/visible.ts": FLAGGABLE_SOURCE,
      "target/visible.ts": FLAGGABLE_SOURCE,
      "tmp/visible.ts": FLAGGABLE_SOURCE,
      ".goat-flow/visible.ts": FLAGGABLE_SOURCE,
    },
    { shouldSkipConfig: true },
  );

  assert.deepEqual([...new Set(report.findings.map((finding) => finding.filePath))].sort(), [
    ".goat-flow/visible.ts",
    "cache/visible.ts",
    "generated/visible.ts",
    "target/visible.ts",
    "tmp/visible.ts",
  ]);
  assert.equal(report.paths.skipped.some((entry) => entry.path === ".fleet"), true);
  assert.equal(report.paths.skipped.some((entry) => entry.path === "nested/dist"), true);
});

test("nested ignore rules override a negated parent and anchor paths at their own directory", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ignore-order-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFixtureFiles(dir, {
    ".gitignore": "*.ts\n!pkg/\n",
    "outside.ts": "",
    "pkg/.gitignore": "/hidden.ts\n*.gen.ts\n!/keep.gen.ts\n",
    "pkg/hidden.ts": "",
    "pkg/keep.gen.ts": "",
    "pkg/sub/keep.gen.ts": "",
    "pkg/sub/hidden.ts": "",
  });
  const options = { ...CHECK_IGNORE_OPTIONS, paths: [], shouldSkipConfig: true };
  const result = discoverSources(dir, options, loadConfig(dir, options));
  assert.deepEqual(result.files.map((file) => file.displayPath), ["pkg/keep.gen.ts", "pkg/sub/hidden.ts"]);
  assert.deepEqual(result.skipped.map(({ path, pattern }) => [path, pattern]), [
    ["outside.ts", "*.ts"], ["pkg/hidden.ts", "hidden.ts"], ["pkg/sub/keep.gen.ts", "*.gen.ts"],
  ]);
});

// An import can reach a re-included file, but it cannot reopen a pruned subtree or bypass config and VCS exclusions.
// Writes and removes a temporary project containing each of these cases.
test("import lookup admits the same files as a full walk with and without ignored paths", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-import-lookup-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const files = {
    ".gitignore": "excluded/\n*.js\n",
    "excluded/.gitignore": "!index.ts\n",
    "excluded/index.ts": "",
    "lib/.gitignore": "!/index.js\n",
    "lib/index.js": "",
    "lib/sub/index.js": "",
    "lib/sub/index.ts": "",
    "lib/dist/built.js": "",
    "lib/config.json": "{}",
    "lib/ignored.ts": "",
    ".git/index.ts": "",
  };
  writeFixtureFiles(dir, files);
  for (const shouldIncludeIgnored of [false, true]) {
    const options = { ...CHECK_IGNORE_OPTIONS, paths: [], shouldSkipConfig: true, shouldIncludeIgnored };
    const config = { ...loadConfig(dir, options), ignoredPaths: ["lib/ignored.ts"] };
    const lookup = sourceFileLookup(dir, options, config);
    const listed = discoverSources(dir, options, config).files;
    const expected = new Map(listed.map((file) => [file.displayPath, file]));
    for (const path of [...Object.keys(files), "lib", "lib/missing.ts", "missing/index.ts"]) {
      assert.deepEqual(lookup(path), expected.get(path), path);
    }
  }
});

test("ignore matching checks every display component of a literal POSIX backslash", { skip: process.platform === "win32" }, () => {
  const excluded = analyseProject({ ".gitignore": "a/\n", "a\\b.ts": "" });
  assert.deepEqual(excluded.paths.skipped, [{ path: "a/b.ts", source: "gitignore", pattern: "a" }]);
  const rules = { ".gitignore": "*.ts\n!a/\n" };
  // Once included, both spellings must reach the normal portability check.
  assert.throws(() => analyseProject({ ...rules, "a\\b.ts": "" }), /literal backslash/u);
  assert.throws(() => analyseProject({ ...rules, "a\\b/app.ts": "" }), /literal backslash/u);
});

test("a narrow scan stops at the first missing directory of a long unresolved import", () => {
  const source = 'import "./' + "x/".repeat(10_000) + 'missing";\n';
  const report = analyseProject({ "main.ts": source }, { paths: ["main.ts"] });
  assert.equal(report.paths.analysedFiles, 1);
});

test("an ancestor gitignore disables fallback only for its subtree", () => {
  const report = analyseProject(
    {
      "packages/app/.gitignore": "*.log\n",
      "packages/app/node_modules/visible.ts": FLAGGABLE_SOURCE,
      "packages/other/node_modules/hidden.ts": FLAGGABLE_SOURCE,
    },
    { shouldSkipConfig: true },
  );

  const findingPaths = new Set(report.findings.map((finding) => finding.filePath));
  assert.equal(findingPaths.has("packages/app/node_modules/visible.ts"), true);
  assert.equal(findingPaths.has("packages/other/node_modules/hidden.ts"), false);
});

// FAMILY-CONTRACT.md section 7: copied, built and minified code is skipped at any depth and in any
// ASCII case even under a governing .gitignore, and every skip is listed with its family reason.
test("third-party, build-output and minified classes skip whatever the .gitignore says and are listed", () => {
  const report = analyseProject({
    ".gitignore": "*.log\n",
    "app.ts": "export const ready = true;\n",
    "vendor/copied.ts": FLAGGABLE_SOURCE,
    "Vendors/copied.ts": FLAGGABLE_SOURCE,
    "pkg/THIRD_PARTY/copied.ts": FLAGGABLE_SOURCE,
    "pkg/third-party/copied.ts": FLAGGABLE_SOURCE,
    "web/bower_components/copied.ts": FLAGGABLE_SOURCE,
    "app/Dist/built.ts": FLAGGABLE_SOURCE,
    "static/jquery.min.js": FLAGGABLE_SOURCE,
    "static/theme.min.css": "a{}",
  });

  assert.equal(report.paths.analysedFiles, 1);
  assert.deepEqual(report.findings.filter((finding) => finding.ruleId.startsWith("security.")), []);
  // gruff-ts never scans .css, so the minified stylesheet is unsupported rather than listed as ignored.
  // gruff-ts sorts skipped paths with `localeCompare` collation, so `Vendors` follows `vendor` and `THIRD_PARTY`
  // precedes `third-party`.
  assert.deepEqual(report.paths.skipped, [
    { path: "app/Dist", source: "default", pattern: "dist/" },
    { path: "pkg/THIRD_PARTY", source: "default", pattern: "third_party/" },
    { path: "pkg/third-party", source: "default", pattern: "third-party/" },
    { path: "static/jquery.min.js", source: "default", pattern: "*.min.*" },
    { path: "vendor", source: "default", pattern: "vendor/" },
    { path: "Vendors", source: "default", pattern: "vendors/" },
    { path: "web/bower_components", source: "default", pattern: "bower_components/" },
  ]);
  const details = (JSON.parse(renderReport(report, "json")) as { paths: { details: { path: string; reason: string }[] } }).paths.details;
  assert.deepEqual(details.map((detail) => [detail.path, detail.reason]), [
    ["app/Dist", "build-output"],
    ["pkg/THIRD_PARTY", "dependency"],
    ["pkg/third-party", "dependency"],
    ["static/jquery.min.js", "generated"],
    ["vendor", "dependency"],
    ["Vendors", "dependency"],
    ["web/bower_components", "dependency"],
  ]);
});

test("--include-ignored and explicit files bring the section 7 classes back", () => {
  const files = { "vendor/copied.ts": FLAGGABLE_SOURCE, "dist/built.ts": FLAGGABLE_SOURCE, "static/app.min.js": FLAGGABLE_SOURCE };
  const included = analyseProject(files, { shouldIncludeIgnored: true });
  const explicit = analyseProject(files, { paths: ["vendor/copied.ts", "static/app.min.js"] });

  assert.equal(included.paths.analysedFiles, 3);
  assert.equal(explicit.paths.analysedFiles, 2);
  assert.deepEqual(explicit.paths.skipped, []);
});

test("first-party names that only resemble the section 7 classes stay in scope", () => {
  const controls = ["build/scripts/release.ts", "distro/x.ts", "external/typings.ts", "lib/helpers.ts", "src/admin.mini.js", "src/dist.ts",
    "src/vendor.ts", "vendoring/x.ts", "src/app.min.js.map"];
  const report = analyseProject({ ".gitignore": "*.log\n", ...Object.fromEntries(controls.map((path) => [path, "export const kept = 1;\n"])) });

  // The source map is not a scannable extension, so every other control is analysed and none is skipped.
  assert.equal(report.paths.analysedFiles, controls.filter((path) => !path.endsWith(".map")).length);
  assert.deepEqual(report.paths.skipped, []);
});
