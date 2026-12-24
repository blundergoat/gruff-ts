// Changed-region parsing tests cover the public option-to-scope boundary near the implementation.
//
// They pass `changedRegionScope` the options that `--diff`, `--since` and `--diff-base` set, including a patch piped on stdin with `--diff -`.
// Tests that spawn git and the CLI work in a temporary directory and return early when git is not available.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { analyse, analyseHookReports } from "./analyser.ts";
import { ChangedRegionError, changedRegionScope } from "./changed-regions.ts";
import { gitAvailable, REPO_ROOT } from "./test-fixtures.ts";
import type { AnalysisOptions } from "./types.ts";

// Keep the patch paths stable even when a contributor's Git config changes or removes the usual prefixes.
const PATCH_COMMAND = ["diff", "--src-prefix=a/", "--dst-prefix=b/"];
const BASE_OPTIONS: AnalysisOptions = {
  paths: ["src/app.ts"],
  shouldSkipConfig: true,
  format: "json",
  failOn: "none",
  shouldIncludeIgnored: false,
  changedScope: "symbol",
  shouldSkipBaseline: true,
};
const CONTEXT_DIFF_PATCH = [
  "diff --git a/src/app.ts b/src/app.ts",
  "--- a/src/app.ts",
  "+++ b/src/app.ts",
  "@@ -10,3 +10,3 @@",
  " context();",
  "-oldValue();",
  "+newValue();",
  " unchanged();",
  "",
].join("\n");
const DELETION_ONLY_DIFF_PATCH = [
  "diff --git a/src/app.ts b/src/app.ts",
  "--- a/src/app.ts",
  "+++ b/src/app.ts",
  "@@ -5,1 +5,0 @@",
  "-oldValue();",
  "",
].join("\n");

test("changedRegionScope merges explicit changed ranges", () => {
  const scope = changedRegionScope({
    ...BASE_OPTIONS,
    changedRanges: "2-4,4,8",
    changedScope: "hunk",
  });

  assert.equal(scope?.mode, "hunk");
  assert.deepEqual(scope?.explicitRanges, [{ start: 2, end: 4 }, { start: 8, end: 8 }]);
});

test("changedRegionScope parses added target lines from context diffs", () => {
  const scope = changedRegionScope({
    ...BASE_OPTIONS,
    diff: "-",
    diffPatch: CONTEXT_DIFF_PATCH,
  });

  assert.deepEqual(scope?.rangesByFile.get("src/app.ts"), [{ start: 11, end: 11 }]);
});

test("stdin validates every hunk and treats header-shaped additions as source", () => {
  const pair = "--- a/app.ts\n+++ b/app.ts\n";
  const first = "@@ -1 +1 @@\n-old\n+++ source\n";
  // A complete first hunk must never hide a truncated second hunk or unfinished file header.
  for (const tail of ["@@ -3 +3 @@\n", "@@ -3 +3 @@\n-old\n", "@@ -3,1 +3,0 @@\n+wrong\n", "--- a/other.ts\n+++ b/other.ts\n"]) {
    assert.throws(() => changedRegionScope({ ...BASE_OPTIONS, diffPatch: pair + first + tail }), ChangedRegionError);
  }
  const scope = changedRegionScope({ ...BASE_OPTIONS, diffPatch: pair + first });
  assert.ok(scope);
  assert.deepEqual([...scope.rangesByFile], [["app.ts", [{ start: 1, end: 1 }]]]);
});

test("Git can suppress the leading space on empty context lines", () => {
  const header = "--- a/app.ts\n+++ b/app.ts\n@@ -1,2 +1,2 @@\n";
  const scope = changedRegionScope({ ...BASE_OPTIONS, diffPatch: header + "\n-old\n+new\n" });
  assert.deepEqual(scope?.rangesByFile.get("app.ts"), [{ start: 2, end: 2 }]);
  assert.throws(() => changedRegionScope({ ...BASE_OPTIONS, diffPatch: header + "-old\n+new\n" }), ChangedRegionError);
});

test("stdin paths from Git select only changes inside the nested project", { skip: !gitAvailable() }, () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-patch-paths-"));
  try {
    execFileSync("git", ["init", "--quiet", root]);
    const project = join(root, "nested");
    mkdirSync(project);
    const patch = ["app.ts", "nested/app.ts"].map((file, index) =>
      `diff --git a/${file} b/${file}\n--- a/${file}\n+++ b/${file}\n@@ -0,0 +${index + 1} @@\n+change\n`).join("");
    const scope = changedRegionScope({ ...BASE_OPTIONS, diffPatch: patch }, project);
    assert.ok(scope);
    assert.deepEqual([...scope.rangesByFile], [["app.ts", [{ start: 2, end: 2 }]]]);

    // A plain unified diff without `diff --git` headers stays project-relative even inside a nested Git directory.
    writeFileSync(join(root, "app.ts"), "export const rootCopy = 1;\n");
    writeFileSync(join(project, "app.ts"), "export const nestedCopy = 1;\n");
    const plainPatch = "--- a/app.ts\n+++ b/app.ts\n@@ -1 +1 @@\n-export const nestedCopy = 0;\n+export const nestedCopy = 1;\n";
    const plainScope = changedRegionScope({ ...BASE_OPTIONS, diffPatch: plainPatch }, project);
    assert.ok(plainScope);
    assert.deepEqual([...plainScope.rangesByFile], [["app.ts", [{ start: 1, end: 1 }]]]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("Git-quoted names identify the same project file in rename and target headers", () => {
  const path = 'a/café "address.ts';
  const name = String.raw`"a/caf\303\251 \"address.ts"`;
  const header = String.raw`"b/a/caf\303\251 \"address.ts"`;
  const rename = `diff --git a/old.ts ${header}\nsimilarity index 100%\nrename from old.ts\nrename to ${name}\n`;
  const edit = `--- a/old.ts\n+++ ${header}\t\n@@ -1 +1 @@\n-old\n+new\n`;
  const options = { ...BASE_OPTIONS, changedScope: "file" as const };
  const renamed = changedRegionScope({ ...options, diffPatch: rename });
  assert.ok(renamed);
  assert.deepEqual([...renamed.changedFiles], [path]);
  const edited = changedRegionScope({ ...options, diffPatch: edit });
  assert.ok(edited);
  assert.deepEqual([...edited.rangesByFile], [[path, [{ start: 1, end: 1 }]]]);
});

test("a trailing space before the timestamp tab belongs to the target filename", () => {
  const patch = "--- a/app.ts \t\n+++ b/app.ts \t\n@@ -1 +1 @@\n-old\n+new\n";
  const scope = changedRegionScope({ ...BASE_OPTIONS, diffPatch: patch });
  assert.deepEqual([...(scope?.rangesByFile.keys() ?? [])], ["app.ts "]);
});

test("Git mode changes and empty additions select the surviving files in the project", () => {
  const patch = [
    // Git leaves spaces unquoted and quotes the UTF-8 bytes of the newly added filename.
    "diff --git a/pkg/run b/tool.ts b/pkg/run b/tool.ts", "old mode 100644", "new mode 100755",
    String.raw`diff --git "a/pkg/caf\303\251.ts" "b/pkg/caf\303\251.ts"`, "new file mode 100644", "index 0000000..e69de29",
    "diff --git a/pkg/before.ts b/pkg/after.ts", "old mode 100644", "new mode 100755", "similarity index 100%",
    "rename from pkg/before.ts", "rename to pkg/after.ts",
    "diff --git a/pkg/removed.ts b/pkg/removed.ts", "deleted file mode 100644", "index e69de29..0000000",
    "diff --git a/pkg/empty.ts b/pkg/empty.ts", "deleted file mode 100644", "index 473a0f4..0000000",
  ].join("\n");
  const scope = changedRegionScope({ ...BASE_OPTIONS, diffPatch: patch, changedScope: "file" });
  assert.ok(scope);
  assert.deepEqual([...scope.changedFiles], ["pkg/run b/tool.ts", "pkg/café.ts", "pkg/after.ts"]);
  assert.deepEqual([...scope.wholeFiles], ["pkg/café.ts", "pkg/after.ts"]);
  assert.equal(scope.rangesByFile.size, 0);
});

test("binary edits select the whole surviving file without a text hunk or mode change", () => {
  const deleted = "diff --git a/old.ts b/old.ts\ndeleted file mode 100644\nBinary files a/old.ts and /dev/null differ\n";
  const edit = "diff --git a/sample file.ts b/sample file.ts\nindex efeee5d..8273ebc 100644\n";
  for (const patch of [
    edit + "Binary files a/sample file.ts and b/sample file.ts differ\n",
    edit + "GIT binary patch\ndelta 6\nNcmb1;oFKu-000A>0NVfn\n\ndelta 4\nLcmb1?m>>ZF0q6kQ\n\n",
    "diff --git sample file.ts sample file.ts\nindex efeee5d..8273ebc 100644\nBinary files sample file.ts and sample file.ts differ\n",
  ]) {
    const scope = changedRegionScope({ ...BASE_OPTIONS, diffPatch: deleted + patch });
    assert.ok(scope);
    assert.deepEqual([...scope.changedFiles], ["sample file.ts"]);
    assert.deepEqual([...scope.wholeFiles], ["sample file.ts"]);
    assert.deepEqual([...(scope.removedFiles ?? [])], ["old.ts"]);
  }
});

test("incomplete Git metadata, binary blocks and invalid hunk starts cannot select a clean scope", () => {
  for (const tail of [
    "new mode 100755\n", "old mode 100644\n", "rename to app.ts\n", "copy from old.ts\nrename to app.ts\n",
    "new file mode 100644\n", "deleted file mode 100644\n",
    "new file mode 100644\nindex e69de29..0000000\n", "deleted file mode 100644\nindex 1234567..1234567\n",
    "new file mode 100644\nindex 0000000..e69\n", "old mode 100644\nnew mode 100755\nindex 1234567..89abcde 100\n",
    "deleted file mode 100644\nindex 473a0f4..0",
    "new file mode 100644\nindex 1234567..1234567\nindex 0000000..e69de29\n",
    "new file mode 100644\ndeleted file mode 100644\nindex 0000000..e69de29\n",
    "GIT binary patch\n", "GIT binary patch\nliteral 3\nKcmZQzVg>*J3IGNG\n",
    "--- a/app.ts\n+++ b/app.ts\n@@ -0 +1 @@\n-a\n+b\n", "--- a/app.ts\n+++ b/app.ts\n@@ -1 +0 @@\n-a\n+b\n",
  ]) {
    const diffPatch = "diff --git a/app.ts b/app.ts\n" + tail;
    assert.throws(() => changedRegionScope({ ...BASE_OPTIONS, diffPatch }), ChangedRegionError, tail);
  }
});

test("metadata cannot complete a file with a missing new path or hunk", () => {
  const incomplete = "diff --git a/app.ts b/app.ts\n--- a/app.ts\nnew mode 100755\n";
  assert.throws(() => changedRegionScope({ ...BASE_OPTIONS, diffPatch: incomplete }), ChangedRegionError);
  const missingHunk = "diff --git a/app.ts b/app.ts\n--- a/app.ts\n+++ b/app.ts\nnew mode 100755\n";
  assert.throws(() => changedRegionScope({ ...BASE_OPTIONS, diffPatch: missingHunk }), ChangedRegionError);
});

// A mode change or rename completes its Git section before the index line, so a stream cut off after that line
// used to pass with the edit it announced unchecked. The headers are Git 2.43 output for a mode change and a rename with edits.
test("an index line naming changed content needs its hunk or binary marker", () => {
  const hunk = "+++ b/app.ts\n@@ -2 +2 @@\n-  return input;\n+  return eval(input);\n";
  const sections = [
    ["mode change", "diff --git a/app.ts b/app.ts\nold mode 100644\nnew mode 100755\nindex 9ede300..32e0734\n", "--- a/app.ts\n"],
    ["rename", "diff --git a/old.ts b/app.ts\nsimilarity index 74%\nrename from old.ts\nrename to app.ts\nindex 600d48a..aba7e16 100644\n", "--- a/old.ts\n"],
  ] as const;
  for (const [label, header, oldPath] of sections) {
    assert.throws(() => changedRegionScope({ ...BASE_OPTIONS, diffPatch: header }), ChangedRegionError, `${label} cut after its index line`);
    // The stream can also stop inside the line, before the second blob ID shows whether the content changed.
    const cutInside = header.slice(0, header.indexOf("..") + 2);
    assert.throws(() => changedRegionScope({ ...BASE_OPTIONS, diffPatch: cutInside }), ChangedRegionError, `${label} cut inside its index line`);
    // `git diff -w` prints this header alone when it hides every edit, so it is refused wherever it sits in the patch.
    assert.throws(() => changedRegionScope({ ...BASE_OPTIONS, diffPatch: header + CONTEXT_DIFF_PATCH }), ChangedRegionError, `${label} header before another file`);
    const complete = changedRegionScope({ ...BASE_OPTIONS, diffPatch: header + oldPath + hunk });
    assert.deepEqual([...(complete?.rangesByFile ?? [])], [["app.ts", [{ start: 2, end: 2 }]]], `${label} with its hunk`);
  }
  const binary = changedRegionScope({ ...BASE_OPTIONS, diffPatch: sections[0][1] + "Binary files a/app.ts and b/app.ts differ\n", changedScope: "file" });
  assert.deepEqual([...(binary?.changedFiles ?? [])], ["app.ts"]);
  // `git diff --binary` prints the encoded content instead of that line. Git 2.43 output for a mode change with edits.
  const encoded = "diff --git a/logo.bin b/logo.bin\nold mode 100644\nnew mode 100755\n"
    + "index bdc955b7b2e610ad5a72302b139a2e6cb325519a..350ed01038bfaa2fda2722ada23a75bdd971bd68\n"
    + "GIT binary patch\nliteral 3\nKcmZQzVg>*J3IGNG\n\nliteral 2\nJcmZQz1ONa700IC2\n\n";
  assert.deepEqual([...(changedRegionScope({ ...BASE_OPTIONS, diffPatch: encoded, changedScope: "file" })?.changedFiles ?? [])], ["logo.bin"]);
  // When `git diff -I` hides all changed lines, its output can look like a truncated patch on stdin.
  // A complete section for the next file cannot supply the missing hunk.
  for (const header of ["new file mode 100644\nindex 0000000..f72bab6\n", "deleted file mode 100644\nindex f72bab6..0000000\n"]) {
    const diffPatch = "diff --git a/fresh.ts b/fresh.ts\n" + header;
    assert.throws(() => changedRegionScope({ ...BASE_OPTIONS, diffPatch }), ChangedRegionError);
    assert.throws(() => changedRegionScope({ ...BASE_OPTIONS, diffPatch: diffPatch + CONTEXT_DIFF_PATCH }), ChangedRegionError);
  }
});

test("changedRegionScope skips deletion-only hunks", () => {
  const scope = changedRegionScope({
    ...BASE_OPTIONS,
    diff: "-",
    diffPatch: DELETION_ONLY_DIFF_PATCH,
  });

  assert.deepEqual(scope?.rangesByFile.get("src/app.ts"), undefined);
});

test("changedRegionScope rejects direct stdin diff calls without a patch body", () => {
  assert.throws(() => changedRegionScope({ ...BASE_OPTIONS, diff: "-" }), /requires diffPatch input/);
});

// Reached when an upstream command fails and its error text, not a patch, is piped into `gruff-ts analyse --diff -`.
test("changedRegionScope refuses stdin text that is not a patch", () => {
  assert.throws(
    () => changedRegionScope({ ...BASE_OPTIONS, diff: "-", diffPatch: "upstream patch unavailable\n" }),
    (error: unknown) => error instanceof ChangedRegionError && /did not contain a unified diff/.test(error.message),
  );
});

test("changedRegionScope accepts an empty stdin patch as no change", () => {
  const scope = changedRegionScope({ ...BASE_OPTIONS, diff: "-", diffPatch: "" });

  assert.equal(scope?.changedFiles.size, 0);
});

// A directory can contain nonportable names unrelated to the selected change.
test("diff discovery validates only selected paths and keeps full scans strict", { skip: process.platform === "win32" }, () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-portable-diff-"));
  try {
    writeFileSync(join(root, "app.ts"), "export const a = 1;\n");
    writeFileSync(join(root, "a:b.ts"), "export const b = 1;\n");
    writeFileSync(join(root, "a\\b.ts"), "export const c = 1;\n");
    const options = { ...BASE_OPTIONS, paths: [root] };
    const patch = "--- a/app.ts\n+++ b/app.ts\n@@ -1 +1 @@\n-old\n+new\n";
    for (const diffPatch of ["", patch]) {
      const scoped = { ...options, diff: "-", diffPatch };
      const expected = diffPatch ? 1 : 0;
      assert.equal(analyse(scoped).paths.analysedFiles, expected);
      assert.equal(analyseHookReports(options, scoped, true).scopedReport.paths.analysedFiles, expected);
    }
    assert.throws(() => analyse(options), /drive prefix or literal backslash/u);
    assert.throws(() => analyse({ ...options, diff: "-", diffPatch: patch.replaceAll("app.ts", "a/b.ts") }), /literal backslash/u);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("changedRegionScope accepts a rename-only stdin patch and selects its destination whole-file", () => {
  const renameOnly = "diff --git a/src/old.ts b/src/app.ts\nsimilarity index 100%\nrename from src/old.ts\nrename to src/app.ts\n";

  const scope = changedRegionScope({ ...BASE_OPTIONS, diff: "-", diffPatch: renameOnly });
  assert.ok(scope);
  assert.deepEqual([...scope.wholeFiles], ["src/app.ts"]);
});

test("nested stdin patches resolve --relative, --no-relative, blob matches, and repo-root ties", { skip: !gitAvailable() }, () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-nested-stdin-"));
  const inRoot = { cwd: root, stdio: "ignore" as const };
  try {
    execFileSync("git", ["init", "--quiet"], inRoot);
    execFileSync("git", ["config", "user.email", "fixture@example.test"], inRoot);
    execFileSync("git", ["config", "user.name", "Fixture"], inRoot);
    mkdirSync(join(root, "pkg/src"), { recursive: true });
    mkdirSync(join(root, "src"), { recursive: true });
    writeFileSync(join(root, "pkg/edited.ts"), "export const a = 1;\n");
    writeFileSync(join(root, "src/twin.ts"), "export const a = 1;\n");
    writeFileSync(join(root, "pkg/src/twin.ts"), "export const a = 1;\n");
    writeFileSync(join(root, "src/distinct.ts"), "export const clean = 1;\n");
    writeFileSync(join(root, "pkg/src/distinct.ts"), "export const a = 1;\n");
    execFileSync("git", ["add", "."], inRoot);
    execFileSync("git", ["commit", "--quiet", "-m", "base"], inRoot);

    const pkg = join(root, "pkg");
    // 1. Relative and no-relative edits both resolve to edited.ts.
    writeFileSync(join(pkg, "edited.ts"), "export const a = 1;\nexport function edited() { return 1; }\n");
    const relPatch = execFileSync("git", [...PATCH_COMMAND, "--relative", "--unified=0", "--", "edited.ts"], { cwd: pkg, encoding: "utf8" });
    const repoPatch = execFileSync("git", [...PATCH_COMMAND, "--no-relative", "--unified=0", "--", "edited.ts"], { cwd: pkg, encoding: "utf8" });
    assert.deepEqual([...(changedRegionScope({ ...BASE_OPTIONS, diff: "-", diffPatch: relPatch }, pkg)?.changedFiles ?? [])], ["edited.ts"]);
    assert.deepEqual([...(changedRegionScope({ ...BASE_OPTIONS, diff: "-", diffPatch: repoPatch }, pkg)?.changedFiles ?? [])], ["edited.ts"]);

    // 2. Collision tie resolves to repo root (outside pkg -> empty).
    writeFileSync(join(root, "src/twin.ts"), "export const a = 1;\nexport function edited() { return 1; }\n");
    writeFileSync(join(pkg, "src/twin.ts"), "export const a = 1;\nexport function edited() { return 1; }\n");
    const tiePatch = execFileSync("git", [...PATCH_COMMAND, "--relative", "--unified=0", "--", "src/twin.ts"], { cwd: pkg, encoding: "utf8" });
    const tie = changedRegionScope({ ...BASE_OPTIONS, diff: "-", diffPatch: tiePatch }, pkg);
    assert.ok(tie);
    assert.deepEqual([...tie.changedFiles], []);

    // 3. Mixed-root tie (1 blob match at root vs 1 in pkg, even with 2 paths present in pkg) resolves to repo root (empty in pkg).
    writeFileSync(join(pkg, "src/twin.ts"), "export const a = 1;\n");
    const mixedPatch = execFileSync("git", [...PATCH_COMMAND, "--no-relative", "--unified=0", "--", "src/twin.ts"], { cwd: root, encoding: "utf8" })
      + execFileSync("git", [...PATCH_COMMAND, "--relative", "--unified=0", "--", "edited.ts"], { cwd: pkg, encoding: "utf8" });
    const mixed = changedRegionScope({ ...BASE_OPTIONS, diff: "-", diffPatch: mixedPatch }, pkg);
    assert.ok(mixed);
    assert.deepEqual([...mixed.changedFiles], []);

    // 4. Distinct blob match in pkg resolves to pkg/src/distinct.ts.
    writeFileSync(join(pkg, "src/distinct.ts"), "export const a = 1;\nexport function edited() { return 1; }\n");
    const distinctPatch = execFileSync("git", [...PATCH_COMMAND, "--relative", "--unified=0", "--", "src/distinct.ts"], { cwd: pkg, encoding: "utf8" });
    assert.deepEqual([...(changedRegionScope({ ...BASE_OPTIONS, diff: "-", diffPatch: distinctPatch }, pkg)?.changedFiles ?? [])], ["src/distinct.ts"]);
    // Config-excluded content cannot break a tie between two surviving destinations.
    const ignored = changedRegionScope({ ...BASE_OPTIONS, diffPatch: distinctPatch }, pkg, ["src/distinct.ts"]);
    assert.ok(ignored);
    assert.deepEqual([...ignored.changedFiles], []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("nested stdin patches match a CRLF checkout only where Git normalizes the text", { skip: !gitAvailable() }, () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-nested-crlf-"));
  try {
    const pkg = join(root, "pkg");
    mkdirSync(pkg);
    execFileSync("git", ["init", "--quiet"], { cwd: root });
    writeFileSync(join(root, ".gitattributes"), "*.ts -text\n");
    writeFileSync(join(pkg, ".gitattributes"), "*.ts text eol=crlf\n");
    const before = "export const value = 1;\r\n";
    const after = "export const value = 2;\r\n";
    writeFileSync(join(root, "sample.ts"), before);
    writeFileSync(join(pkg, "sample.ts"), before);
    execFileSync("git", ["add", "."], { cwd: root });
    writeFileSync(join(pkg, "sample.ts"), after);
    const diffPatch = execFileSync("git", [...PATCH_COMMAND, "--relative", "--", "sample.ts"], { cwd: pkg, encoding: "utf8" });
    for (const other of [before, after]) {
      // Even identical checkout bytes at the repository root stay CRLF because that path has -text.
      writeFileSync(join(root, "sample.ts"), other);
      const scope = changedRegionScope({ ...BASE_OPTIONS, diff: "-", diffPatch }, pkg);
      assert.ok(scope);
      assert.deepEqual([...scope.changedFiles], ["sample.ts"]);
    }
    // An untracked destination can still identify a saved patch by its normalized blob.
    execFileSync("git", ["rm", "--cached", "-f", "sample.ts"], { cwd: pkg });
    const untracked = changedRegionScope({ ...BASE_OPTIONS, diff: "-", diffPatch }, pkg);
    assert.ok(untracked);
    assert.deepEqual([...untracked.changedFiles], ["sample.ts"]);
    // The repository copy now matches exactly. A possible conversion in pkg cannot take the edit away from it.
    writeFileSync(join(root, "sample.ts"), after.replaceAll("\r\n", "\n"));
    const exact = changedRegionScope({ ...BASE_OPTIONS, diff: "-", diffPatch }, pkg);
    assert.ok(exact);
    assert.deepEqual([...exact.changedFiles], []);

    // The root file entered the index with CRLF. Automatic conversion respects that history, while forced text overrides it.
    writeFileSync(join(root, "sample.ts"), after);
    execFileSync("git", ["config", "core.autocrlf", "true"], { cwd: root });
    for (const attr of ["text=auto", "!text", "text"]) {
      writeFileSync(join(root, ".gitattributes"), "*.ts " + attr + "\n");
      const scope = changedRegionScope({ ...BASE_OPTIONS, diff: "-", diffPatch }, pkg);
      assert.ok(scope);
      assert.deepEqual([...scope.changedFiles], attr === "text" ? [] : ["sample.ts"], attr);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("nested SHA-256 patches can match the index after a second edit to a quoted filename", { skip: !gitAvailable() }, (t) => {
  const root = mkdtempSync(join(tmpdir(), "gruff-index-path-"));
  try {
    const init = spawnSync("git", ["init", "--object-format=sha256", "--quiet"], { cwd: root });
    if (init.status !== 0) return t.skip("Git does not support SHA-256 repositories");
    const pkg = join(root, "pkg");
    mkdirSync(pkg);
    const file = process.platform === "win32" ? "row.ts" : "two\nlines.ts";
    writeFileSync(join(root, file), "export const value = 0;\n");
    writeFileSync(join(pkg, file), "export const value = 1;\n");
    execFileSync("git", ["add", "."], { cwd: root });
    const diffPatch = execFileSync("git", [...PATCH_COMMAND, "--cached", "--relative", "--full-index"], { cwd: pkg, encoding: "utf8" });
    writeFileSync(join(pkg, file), "export const value = 2;\n");
    // Both paths exist, neither disk copy matches the staged content, and only the nested index entry does.
    const staged = changedRegionScope({ ...BASE_OPTIONS, diffPatch }, pkg);
    assert.ok(staged);
    assert.deepEqual([...staged.changedFiles], [file]);
    const unstaged = changedRegionScope({ ...BASE_OPTIONS, diff: "unstaged" }, pkg);
    assert.ok(unstaged);
    assert.deepEqual([...unstaged.changedFiles], [file]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("a pinned working-tree diff keeps the original commit and untracked files after HEAD moves", { skip: !gitAvailable() }, () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-pinned-"));
  const options = { cwd: root, encoding: "utf8" as const };
  try {
    execFileSync("git", ["init", "--quiet"], options);
    for (const revision of [1, 2]) {
      writeFileSync(join(root, "tracked.ts"), `export const value = ${revision};\n`);
      execFileSync("git", ["add", "tracked.ts"], options);
      execFileSync("git", ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "--quiet", "-m", String(revision)], options);
    }
    const workingTreeCommit = execFileSync("git", ["rev-parse", "HEAD~1"], options).trim();
    writeFileSync(join(root, "new.ts"), "export const added = 1;\n");
    const scope = changedRegionScope({ ...BASE_OPTIONS, diff: "working-tree", workingTreeCommit }, root);
    assert.ok(scope);
    assert.deepEqual(scope.rangesByFile.get("tracked.ts"), [{ start: 1, end: 1 }]);
    assert.deepEqual([...scope.wholeFiles], ["new.ts"]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// The user's Git config reaches the diff Gruff reads from Git. A textconv driver that hid an edit left a mode change with no hunk,
// and `diff.mnemonicPrefix` named files `i/` and `w/`, which match no scanned file. Spawns git in a temporary directory.
test("--diff unstaged reads real hunks and paths under a textconv driver and mnemonic prefixes", () => {
  if (!gitAvailable()) {
    return;
  }
  const root = mkdtempSync(join(tmpdir(), "gruff-diff-config-"));
  const inRoot = { cwd: root, stdio: "ignore" } as const;
  try {
    execFileSync("git", ["init", "--quiet"], inRoot);
    writeFileSync(join(root, "hidden.ts"), "const before = 1;\n");
    writeFileSync(join(root, "plain.ts"), "const before = 1;\n");
    execFileSync("git", ["add", "hidden.ts", "plain.ts"], inRoot);
    // The driver prints nothing for either version of `hidden.ts`, so Git's default diff shows its mode change and no hunk.
    execFileSync("git", ["config", "diff.same.textconv", "true"], inRoot);
    writeFileSync(join(root, ".gitattributes"), "hidden.ts diff=same\n");
    execFileSync("git", ["config", "diff.mnemonicPrefix", "true"], inRoot);
    execFileSync("git", ["update-index", "--chmod=+x", "hidden.ts"], inRoot);
    writeFileSync(join(root, "hidden.ts"), "const after = 1;\n");
    writeFileSync(join(root, "plain.ts"), "const after = 1;\n");

    const scope = changedRegionScope({ ...BASE_OPTIONS, diff: "unstaged" }, root);
    assert.deepEqual([...(scope?.rangesByFile ?? [])], [["hidden.ts", [{ start: 1, end: 1 }]], ["plain.ts", [{ start: 1, end: 1 }]]]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// Fixture purpose: proves --diff-base - reads a unified diff from stdin, and both --diff-base staged and
// --since staged resolve a branch named staged rather than colliding with --diff staged mode.
// Stable contract: explicit ref flags stay separate from --diff mode keywords. Spawns git and the CLI in a temp directory.
test("CLI supports --diff-base - from stdin and treats --diff-base staged and --since staged as Git refs", () => {
  if (!gitAvailable()) {
    return;
  }
  const root = mkdtempSync(join(tmpdir(), "gruff-changed-diff-base-"));
  const bin = join(REPO_ROOT, "bin/gruff-ts");
  try {
    writeFileSync(join(root, "app.ts"), "// File overview: diff-base fixture.\nexport function run(input: string): string {\n  return input;\n}\n");
    execFileSync("git", ["init"], { cwd: root, stdio: "ignore" });
    execFileSync("git", ["config", "user.email", "fixture@example.test"], { cwd: root, stdio: "ignore" });
    execFileSync("git", ["config", "user.name", "Fixture"], { cwd: root, stdio: "ignore" });
    execFileSync("git", ["add", "."], { cwd: root, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "base"], { cwd: root, stdio: "ignore" });
    execFileSync("git", ["branch", "staged"], { cwd: root, stdio: "ignore" });

    writeFileSync(join(root, "app.ts"), "// File overview: diff-base fixture.\nexport function run(input: string): unknown {\n  return eval(input);\n}\n");
    execFileSync("git", ["add", "app.ts"], { cwd: root, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "add eval"], { cwd: root, stdio: "ignore" });

    // Unlike a literal mode name, a short name shared by two refs cannot identify a unique size comparison.
    execFileSync("git", ["config", "core.warnAmbiguousRefs", "false"], { cwd: root });
    execFileSync("git", ["branch", "collision", "HEAD~1"], { cwd: root });
    execFileSync("git", ["tag", "collision"], { cwd: root });
    const ambiguous = spawnSync("bash", [bin, "hook", "--no-config", "--diff", "collision", "--report-size-crossings"], { cwd: root, encoding: "utf8" });
    assert.equal(ambiguous.status, 2, ambiguous.stderr);
    const rejected = JSON.parse(ambiguous.stdout) as { findings: unknown[]; diagnostics: { type: string }[] };
    assert.deepEqual(rejected.findings, []);
    assert.deepEqual(rejected.diagnostics.map((row) => row.type), ["changed-region"]);

    const patch = [
      "diff --git a/app.ts b/app.ts",
      "--- a/app.ts",
      "+++ b/app.ts",
      "@@ -3,1 +3,1 @@",
      "-  return input;",
      "+  return eval(input);",
      "",
    ].join("\n");
    const stdinRun = spawnSync("bash", [bin, "analyse", "app.ts", "--no-config", "--no-baseline", "--fail-on=none", "--format=json", "--diff-base", "-"], {
      cwd: root,
      input: patch,
      encoding: "utf8",
    });
    assert.equal(stdinRun.status, 0, stdinRun.stderr);
    const stdinReport = JSON.parse(stdinRun.stdout) as { findings: Array<{ ruleId: string }> };
    assert.equal(stdinReport.findings.some((finding) => finding.ruleId === "security.eval-call"), true);

    for (const refFlags of [["--diff-base", "staged"], ["--since", "staged"]]) {
      const refRun = spawnSync("bash", [bin, "analyse", "app.ts", "--no-config", "--no-baseline", "--fail-on=none", "--format=json", ...refFlags], {
        cwd: root,
        encoding: "utf8",
      });
      assert.equal(refRun.status, 0, `${refFlags.join(" ")}: ${refRun.stderr}`);
      const refReport = JSON.parse(refRun.stdout) as { findings: Array<{ ruleId: string }> };
      assert.equal(refReport.findings.some((finding) => finding.ruleId === "security.eval-call"), true, refFlags.join(" "));
    }

    const diffModeRun = spawnSync("bash", [bin, "analyse", "app.ts", "--no-config", "--no-baseline", "--fail-on=none", "--format=json", "--diff", "staged"], {
      cwd: root,
      encoding: "utf8",
    });
    assert.equal(diffModeRun.status, 0, diffModeRun.stderr);
    const diffModeReport = JSON.parse(diffModeRun.stdout) as { findings: Array<{ ruleId: string }> };
    assert.equal(diffModeReport.findings.length, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// Fixture purpose: confirms a plain non-Git unified diff in a nested package stays project-relative without stripping the Git subdir prefix.
// Side effects: writes a temporary Git repository, spawns git, and cleans up the filesystem.
test("plain non-Git unified diff in a nested Git subdirectory stays project-relative", () => {
  if (!gitAvailable()) {
    return;
  }
  const root = mkdtempSync(join(tmpdir(), "gruff-ts-plain-nested-diff-"));
  const pkg = join(root, "pkg");
  try {
    mkdirSync(pkg, { recursive: true });
    writeFileSync(join(root, "app.ts"), "export const rootVal = 1;\n");
    writeFileSync(join(pkg, "app.ts"), "export const pkgVal = 1;\n");
    execFileSync("git", ["init"], { cwd: root, stdio: "ignore" });
    execFileSync("git", ["config", "user.email", "fixture@example.test"], { cwd: root, stdio: "ignore" });
    execFileSync("git", ["config", "user.name", "Fixture"], { cwd: root, stdio: "ignore" });
    execFileSync("git", ["add", "."], { cwd: root, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "initial"], { cwd: root, stdio: "ignore" });

    const plainPatch = "--- app.ts\n+++ app.ts\n@@ -1 +1 @@\n-export const pkgVal = 1;\n+export const pkgVal = 2;\n";
    const scope = changedRegionScope(
      { paths: [pkg], format: "json", failOn: "none", shouldIncludeIgnored: false, shouldSkipConfig: true, shouldSkipBaseline: true, diff: "-", diffPatch: plainPatch, changedScope: "symbol" },
      pkg,
    );
    assert.ok(scope);
    assert.equal(scope.changedFiles.has("app.ts"), true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// Fixture purpose: verifies diff-narrowed scans keep design.large-module-concentration on dominant touched files without FPs on balanced projects.
// Side effects: writes temporary project directories, spawns the CLI binary, and removes the directories.
test("diff-narrowed analysis reports large-module concentration on a dominant touched file without false positives on balanced projects", () => {
  const bin = join(REPO_ROOT, "bin/gruff-ts");
  const dominant = mkdtempSync(join(tmpdir(), "gruff-diff-dominant-"));
  const balanced = mkdtempSync(join(tmpdir(), "gruff-diff-balanced-"));
  try {
    mkdirSync(join(dominant, "src"), { recursive: true });
    mkdirSync(join(balanced, "src"), { recursive: true });
    const bigLines = ["/** Large module fixture. */", ...Array.from({ length: 90 }, (_, idx) => `export const v${idx} = ${idx};`), ""].join("\n");
    writeFileSync(join(dominant, "src/large.ts"), bigLines);
    for (const small of ["a.ts", "b.ts", "c.ts"]) {
      writeFileSync(join(dominant, "src", small), "/** Small module. */\nexport const x = 1;\n");
    }
    const renameLarge = "diff --git a/src/old-large.ts b/src/large.ts\nsimilarity index 100%\nrename from src/old-large.ts\nrename to src/large.ts\n";
    const dominantRun = spawnSync("bash", [bin, "analyse", ".", "--no-config", "--no-baseline", "--fail-on=none", "--format=json", "--diff", "-"], {
      cwd: dominant,
      input: renameLarge,
      encoding: "utf8",
    });
    assert.equal(dominantRun.status, 0, dominantRun.stderr);
    const dominantReport = JSON.parse(dominantRun.stdout) as { findings: Array<{ ruleId: string; file: string }>; paths: { analysedFiles: number } };
    assert.equal(dominantReport.paths.analysedFiles, 1);
    assert.equal(dominantReport.findings.some((item) => item.ruleId === "design.large-module-concentration" && item.file === "src/large.ts"), true);

    const balancedLines = ["/** Balanced module fixture. */", ...Array.from({ length: 85 }, (_, idx) => `export const b${idx} = ${idx};`), ""].join("\n");
    for (const file of ["a.ts", "b.ts", "c.ts", "d.ts"]) {
      writeFileSync(join(balanced, "src", file), balancedLines);
    }
    const renameBalanced = "diff --git a/src/old-a.ts b/src/a.ts\nsimilarity index 100%\nrename from src/old-a.ts\nrename to src/a.ts\n";
    const balancedRun = spawnSync("bash", [bin, "analyse", ".", "--no-config", "--no-baseline", "--fail-on=none", "--format=json", "--diff", "-"], {
      cwd: balanced,
      input: renameBalanced,
      encoding: "utf8",
    });
    assert.equal(balancedRun.status, 0, balancedRun.stderr);
    const balancedReport = JSON.parse(balancedRun.stdout) as { findings: Array<{ ruleId: string }>; paths: { analysedFiles: number } };
    assert.equal(balancedReport.paths.analysedFiles, 1);
    assert.equal(balancedReport.findings.some((item) => item.ruleId === "design.large-module-concentration"), false);
  } finally {
    rmSync(dominant, { recursive: true, force: true });
    rmSync(balanced, { recursive: true, force: true });
  }
});

// Stable contract: diff-narrowed scans do not emit false-positive design.large-module-concentration findings on balanced projects.
// Side effects: writes a temporary multi-file project, spawns gruff-ts analyse, and deletes the temporary directory.
test("diff-narrowed scan skips design.large-module-concentration on a small patch in a balanced project", () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-ts-large-mod-diff-"));
  const bin = join(REPO_ROOT, "bin/gruff-ts");
  try {
    const body = Array.from({ length: 120 }, (_, i) => `export const v${i} = ${i};`).join("\n");
    for (const name of ["a.ts", "b.ts", "c.ts", "d.ts"]) {
      writeFileSync(join(root, name), `// File overview: balanced module ${name}.\n${body}\n`);
    }
    const patch = [
      "diff --git a/a.ts b/a.ts",
      "--- a/a.ts",
      "+++ b/a.ts",
      "@@ -2,1 +2,1 @@",
      "-export const v0 = 0;",
      "+export const v0 = 0;",
      "",
    ].join("\n");
    const run = spawnSync("bash", [bin, "analyse", ".", "--no-config", "--no-baseline", "--fail-on=none", "--format=json", "--diff", "-"], {
      cwd: root,
      input: patch,
      encoding: "utf8",
    });
    assert.equal(run.status, 0, run.stderr);
    const report = JSON.parse(run.stdout) as { findings: Array<{ ruleId: string }>; paths: { analysedFiles: number } };
    assert.equal(report.paths.analysedFiles, 1);
    assert.equal(report.findings.some((finding) => finding.ruleId === "design.large-module-concentration"), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// Stable contract: git diff --relative piped from an unmarked subdirectory inside a marked project resolves to the edited file.
// Side effects: writes files to a temporary Git repository, spawns git and gruff-ts subprocesses, and deletes the temporary directory.
test("stdin git diff --relative in an unmarked ..tools subdirectory resolves changed files", () => {
  if (!gitAvailable()) {
    return;
  }
  const root = mkdtempSync(join(tmpdir(), "gruff-ts-subdir-relative-"));
  const srcDir = join(root, "..tools");
  const bin = join(REPO_ROOT, "bin/gruff-ts");
  try {
    mkdirSync(srcDir, { recursive: true });
    writeFileSync(join(root, "package.json"), '{"name":"fixture","version":"1.0.0"}\n');
    writeFileSync(join(srcDir, "app.ts"), "// File overview: subdir app.\nexport function run(x: string): string {\n  return x;\n}\n");
    execFileSync("git", ["init"], { cwd: root, stdio: "ignore" });
    execFileSync("git", ["config", "user.email", "fixture@example.test"], { cwd: root, stdio: "ignore" });
    execFileSync("git", ["config", "user.name", "Fixture"], { cwd: root, stdio: "ignore" });
    execFileSync("git", ["add", "."], { cwd: root, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "init"], { cwd: root, stdio: "ignore" });
    writeFileSync(join(srcDir, "app.ts"), "// File overview: subdir app.\nexport function run(x: string): unknown {\n  return eval(x);\n}\n");
    const relPatch = execFileSync("git", [...PATCH_COMMAND, "--relative"], { cwd: srcDir, encoding: "utf8" });

    const run = spawnSync("bash", [bin, "analyse", "--no-config", "--no-baseline", "--fail-on=none", "--format=json", "--diff", "-"], {
      cwd: srcDir,
      input: relPatch,
      encoding: "utf8",
    });
    assert.equal(run.status, 0, run.stderr);
    const report = JSON.parse(run.stdout) as { findings: Array<{ ruleId: string }>; paths: { analysedFiles: number } };
    assert.equal(report.paths.analysedFiles, 1);
    assert.equal(report.findings.some((finding) => finding.ruleId === "security.eval-call"), true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// Stable contract: intermediate-cwd --relative patches rebase into nested packages, and root-ignored siblings do not hide launch matches.
// Side effects: creates a temporary Git repo, spawns git and gruff-ts, and removes the temporary directory.
test("stdin --relative patch from intermediate directory and per-root ignore check", () => {
  if (!gitAvailable()) {
    return;
  }
  const root = mkdtempSync(join(tmpdir(), "gruff-ts-intermediate-cwd-"));
  const packagesDir = join(root, "packages");
  const appDir = join(packagesDir, "app");
  const bin = join(REPO_ROOT, "bin/gruff-ts");
  try {
    mkdirSync(join(appDir, "src"), { recursive: true });
    writeFileSync(join(appDir, "package.json"), '{"name":"app","version":"1.0.0"}\n');
    writeFileSync(join(appDir, "src/index.ts"), "// File overview: app.\nexport const ok = 1;\n");
    execFileSync("git", ["init", "--quiet"], { cwd: root });
    execFileSync("git", ["add", "."], { cwd: root });
    writeFileSync(join(appDir, "src/index.ts"), "// File overview: app.\nexport function bad(x: string): unknown { return eval(x); }\n");
    const relPatch = execFileSync("git", [...PATCH_COMMAND, "--relative", "--", "app/src/index.ts"], { cwd: packagesDir, encoding: "utf8" });

    const run = spawnSync("bash", [bin, "analyse", "app", "--no-config", "--no-baseline", "--fail-on=none", "--format=json", "--diff", "-"], {
      cwd: packagesDir,
      input: relPatch,
      encoding: "utf8",
    });
    assert.equal(run.status, 0, run.stderr);
    const report = JSON.parse(run.stdout) as { findings: Array<{ ruleId: string }>; paths: { analysedFiles: number } };
    assert.equal(report.paths.analysedFiles, 1);
    assert.equal(report.findings.some((finding) => finding.ruleId === "security.eval-call"), true);

    // Package-local ignore patterns skip hashing inside appDir without suppressing an unignored repo-root match.
    mkdirSync(join(root, "src"), { recursive: true });
    writeFileSync(join(root, "src/index.ts"), "// File overview: root copy.\nexport const ok = 1;\n");
    writeFileSync(join(appDir, "src/only.ts"), "// File overview: app extra.\nexport const extra = 1;\n");
    execFileSync("git", ["add", "."], { cwd: root });
    writeFileSync(join(root, "src/index.ts"), "// File overview: root copy.\nexport const ok = 2;\n");
    const rootPatch = execFileSync("git", [...PATCH_COMMAND, "--", "src/index.ts"], { cwd: root, encoding: "utf8" });
    const scope = changedRegionScope({ ...BASE_OPTIONS, diffPatch: rootPatch }, appDir, ["src/index.ts"]);
    assert.ok(scope);
    assert.deepEqual([...scope.changedFiles], []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// Stable contract: stdin patches with path traversal or unmapped mnemonic prefixes fail closed with exit 2 and a changed-region diagnostic.
// Side effects: writes files to a temporary directory, spawns gruff-ts subprocesses, and deletes the temporary directory.
test("stdin patch refuses path traversal and unmapped mnemonic prefixes", () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-ts-stdin-refusal-"));
  const bin = join(REPO_ROOT, "bin/gruff-ts");
  try {
    writeFileSync(join(root, "app.ts"), "// File overview: clean.\nexport const ok = 1;\n");
    const cases = [
      "diff --git a/../outside.ts b/../outside.ts\n--- a/../outside.ts\n+++ b/../outside.ts\n@@ -1 +1 @@\n-a\n+b\n",
      "diff --git a/my file.ts b/../escape.ts\n--- a/my file.ts\n+++ b/../escape.ts\n@@ -1 +1 @@\n-a\n+b\n",
      "diff --git a/app.ts b/app.ts\n--- a/app.ts\n+++ b/\n@@ -1 +1 @@\n-a\n+b\n",
      "diff --git a/app.ts b/app.ts\n--- a/app.ts\n+++ ./\n@@ -1 +1 @@\n-a\n+b\n",
      "diff --git a/old.ts b/app.ts\nsimilarity index 74%\nrename from old.ts\nrename to app.ts\n",
      "--- ../outside.ts\n+++ ../outside.ts\n@@ -1 +1 @@\n-a\n+b\n",
      "diff --git i/app.ts w/app.ts\n--- i/app.ts\n+++ w/app.ts\n@@ -1 +1 @@\n-a\n+b\n",
      ...["b a", "w i", "w c", "w o", "i c", "2 1"].map((pair) => {
        const [old, next] = pair.split(" ").map((prefix) => `${prefix}/app.ts`);
        return `diff --git ${old} ${next}\n--- ${old}\n+++ ${next}\n@@ -1 +1 @@\n-a\n+b\n`;
      }),
      "diff --git b/app.ts a/app.ts\ndeleted file mode 100644\n--- b/app.ts\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n",
      "diff --git b/my app.ts a/my old.ts\nsimilarity index 100%\nrename from my app.ts\nrename to my old.ts\n",
      "diff --git a/app.ts b/app.ts\nGIT binary patch\nliteral 3\nKcmZQzVg>*J\n\n",
      "diff --git a/app.ts b/app.ts\nGIT binary patch\nliteral 0\nHcmV?d00001\n\nliteral 0\nHcmV?d00001\n\nliteral 0\nHcmV?d00001\n\n",
      "GIT binary patch\nliteral 0\nHcmV?d00001\n\n",
      "diff --git a/app.ts b/app.ts\nBinary files a/app.ts\n",
      "diff --git a/app.ts b/app.ts\nold mode 100644\nnew mode invalid\n",
      "diff --git a/app.ts b/app.ts\nnew file mode 100649\nindex 0000000..e69de29\n",
    ];
    for (const patch of cases) {
      const analyseRun = spawnSync("bash", [bin, "analyse", ".", "--no-config", "--no-baseline", "--format=json", "--diff", "-"], {
        cwd: root,
        input: patch,
        encoding: "utf8",
      });
      assert.equal(analyseRun.status, 2, `analyse should exit 2 for: ${patch}`);
      const analyseReport = JSON.parse(analyseRun.stdout) as { diagnostics: Array<{ type: string }>; findings: unknown[] };
      assert.equal(analyseReport.findings.length, 0);
      assert.equal(analyseReport.diagnostics.some((diag) => diag.type === "changed-region"), true);

      const hookRun = spawnSync("bash", [bin, "hook", ".", "--no-config", "--diff", "-"], {
        cwd: root,
        input: patch,
        encoding: "utf8",
      });
      assert.equal(hookRun.status, 2, `hook should exit 2 for: ${patch}`);
      const hookReport = JSON.parse(hookRun.stdout) as { diagnostics: Array<{ type: string; severity: string }>; findings: unknown[] };
      assert.equal(hookReport.findings.length, 0);
      assert.equal(hookReport.diagnostics.some((diag) => diag.type === "changed-region" && diag.severity === "fatal"), true);
    }
    // Real folders can share Git's reversed prefix letters. The move metadata names both in full.
    for (const [from, to] of [["b/my old.ts", "a/my new.ts"], ["w/old.ts", "i/new.ts"]] as const) {
      mkdirSync(join(root, dirname(to)));
      writeFileSync(join(root, to), "// File overview: clean.\nexport const moved = 1;\n");
      const input = `diff --git ${from} ${to}\nsimilarity index 100%\nrename from ${from}\nrename to ${to}\n`;
      const moveRun = spawnSync("bash", [bin, "hook", ".", "--no-config", "--diff", "-"], { cwd: root, input, encoding: "utf8" });
      assert.equal(moveRun.status, 0, moveRun.stderr);
      assert.equal((JSON.parse(moveRun.stdout) as { run: { analysedFiles: number } }).run.analysedFiles, 1);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// Excluding a file is the advice for a name that reports cannot express, so the scan of the other files must then finish.
// Side effects: creates a temporary Git repository, spawns git and gruff-ts, and removes the directory.
test("an ignored name that reports cannot express does not fail a scan", { skip: !gitAvailable() || process.platform === "win32" }, () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-ts-drive-name-"));
  try {
    writeFileSync(join(root, ".gruff-ts.yaml"), "schemaVersion: gruff-ts.config.v0.1\npaths:\n  ignore: ['a:b.ts']\n");
    const names = ["a:b.ts", "app.ts"];
    for (const name of names) writeFileSync(join(root, name), "export const value = 1;\n");
    execFileSync("git", ["init", "--quiet"], { cwd: root });
    execFileSync("git", ["add", "."], { cwd: root });
    // An unstaged edit puts the ignored name into Git's own diff as well.
    for (const name of names) writeFileSync(join(root, name), "export const value = 2;\n");
    const report = ["--format", "json", "--fail-on", "none"];
    // A full scan also counts the config file.
    for (const [args, analysedFiles] of [
      [["analyse", ".", ...report], 2], [["analyse", ...names, ...report], 1], [["analyse", "a:b.ts", ...report], 0],
      [["analyse", ".", "--diff", "unstaged", ...report], 1], [["hook", ".", "--diff", "unstaged"], 1],
    ] as const) {
      const run = spawnSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), ...args], { cwd: root, encoding: "utf8" });
      assert.equal(run.status, 0, `${args.join(" ")}: ${run.stdout}${run.stderr}`);
      const output = JSON.parse(run.stdout) as { run: { analysedFiles?: number }; paths?: { analysedFiles: number } };
      assert.equal(output.paths?.analysedFiles ?? output.run.analysedFiles, analysedFiles, args.join(" "));
    }
    // A missing Windows path cannot appear as a report location either. Its message still tells the user what went wrong.
    const missing = spawnSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), "analyse", "C:\\work\\gone.ts", ...report], { cwd: root, encoding: "utf8" });
    assert.equal(missing.status, 2, missing.stderr);
    assert.match(missing.stdout, /does not exist: C:/u);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// Stable contract: a diff scan reads all of its input, however slowly the patch arrives and however much Git prints.
// Side effects: creates a temporary Git repository, spawns git, bash and gruff-ts, and removes the directory.
test("diff scans read late patches and more than 1 MiB of Git output", { skip: !gitAvailable() || process.platform === "win32" }, () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-ts-input-"));
  const bin = join(REPO_ROOT, "bin/gruff-ts");
  // Long lines pass 1 MiB while staying under the line limit for deep checks.
  const padding = `// ${"padding ".repeat(20)}\n`.repeat(8_000);
  const source = "// File overview: large.\nexport function run(text: string): string {\n  eval(text);\n  return text;\n}\n";
  /**
   * Reads the lines of `eval` findings from one finished hook run.
   * Invariant: the run must exit 0, because a refused scan also lists no findings.
   *
   * @param run - Finished process with a JSON report on standard output.
   * @returns Lines of `eval` findings in report order.
   */
  const evalLines = (run: { status: number | null; stdout: string }): number[] => {
    assert.equal(run.status, 0, run.stdout);
    const report = JSON.parse(run.stdout) as { findings: Array<{ ruleId: string; line: number }> };
    return report.findings.filter((finding) => finding.ruleId === "security.eval-call").map((finding) => finding.line);
  };
  try {
    writeFileSync(join(root, "big.ts"), source + padding);
    execFileSync("git", ["init", "--quiet"], { cwd: root });
    execFileSync("git", ["add", "."], { cwd: root });
    writeFileSync(join(root, "big.ts"), source.replace("  return text;", "  const copy = text;\n  return copy;") + padding);
    // Git must read back the whole earlier version, or the old finding in the edited function would look new.
    assert.deepEqual(evalLines(spawnSync("bash", [bin, "hook", "big.ts", "--no-config", "--diff", "unstaged"], { cwd: root, encoding: "utf8" })), []);
    // The added file makes the diff itself larger than the limit.
    writeFileSync(join(root, "added.ts"), source + padding);
    execFileSync("git", ["add", "--intent-to-add", "added.ts"], { cwd: root });
    assert.deepEqual(evalLines(spawnSync("bash", [bin, "hook", "added.ts", "--no-config", "--diff", "unstaged"], { cwd: root, encoding: "utf8" })), [3]);

    const patch = join(root, "late.patch");
    writeFileSync(patch, "--- /dev/null\n+++ b/small.ts\n@@ -0,0 +1,5 @@\n" + source.replaceAll(/^/gmu, "+").slice(0, -1));
    writeFileSync(join(root, "small.ts"), source);
    const late = spawnSync("bash", ["-c", '(sleep 1; cat "$1") | "$2" hook small.ts --no-config --diff -', "late", patch, bin], { cwd: root, encoding: "utf8" });
    assert.deepEqual(evalLines(late), [3], late.stderr);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// Stable contract: Git lists a changed file under its real name, so naming it through a link must select the same changes.
// The hook must also find the earlier version there, or an old finding in the edited function would look new.
// Side effects: creates temporary Git repositories, spawns git and gruff-ts, and removes the directories.
test("changed files reached through links match their real path, and links leaving the project are refused", { skip: !gitAvailable() || process.platform === "win32" }, () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-ts-links-"));
  const outside = mkdtempSync(join(tmpdir(), "gruff-ts-links-outside-"));
  const bin = join(REPO_ROOT, "bin/gruff-ts");
  const source = "// File overview: linked.\nexport function run(text: string): string {\n  eval(text);\n  return text;\n}\n";
  /**
   * Runs one command and reads the parts of its JSON report that these checks compare.
   * Invariant: every run skips config, so only the path spelling can change the result.
   *
   * @param args - Command, scan path and flags.
   * @param input - Patch text for standard input.
   * @returns Exit status, diagnostic types and the lines of `eval` findings.
   */
  const scan = (args: string[], input = "") => {
    const run = spawnSync("bash", [bin, ...args, "--no-config"], { cwd: root, input, encoding: "utf8" });
    const report = JSON.parse(run.stdout) as { diagnostics: Array<{ type: string }>; findings: Array<{ ruleId: string; line: number }> };
    const lines = report.findings.filter((finding) => finding.ruleId === "security.eval-call").map((finding) => finding.line);
    return { status: run.status, types: report.diagnostics.map((diagnostic) => diagnostic.type), lines };
  };
  try {
    mkdirSync(join(root, "src/sub"), { recursive: true });
    writeFileSync(join(root, "package.json"), '{"name":"fixture","version":"1.0.0"}\n');
    writeFileSync(join(root, "src/sub/app.ts"), source);
    writeFileSync(join(outside, "util.ts"), source);
    symlinkSync("src", join(root, "linked"));
    symlinkSync("src/sub/app.ts", join(root, "linked.ts"));
    symlinkSync(outside, join(root, "away"));
    symlinkSync(join(outside, "util.ts"), join(root, "away.ts"));
    execFileSync("git", ["init", "--quiet"], { cwd: root });
    execFileSync("git", ["add", "."], { cwd: root });
    execFileSync("git", ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "--quiet", "-m", "base"], { cwd: root });
    writeFileSync(join(root, "src/sub/app.ts"), source.replace("  return", "  eval(text.trim());\n  return"));
    const patch = execFileSync("git", PATCH_COMMAND, { cwd: root, encoding: "utf8" });

    for (const path of ["src/sub/app.ts", "linked", "linked/sub", "linked/sub/app.ts", "linked.ts"]) {
      for (const mode of ["HEAD", "working-tree", "unstaged"]) {
        assert.deepEqual(scan(["hook", path, "--diff", mode]), { status: 0, types: [], lines: [4] }, `hook ${path} ${mode}`);
      }
      // An analysis and a piped patch have no earlier version to compare, so the whole edited function counts.
      const both = { status: 0, types: [], lines: [3, 4] };
      assert.deepEqual(scan(["analyse", path, "--since", "HEAD", "--format=json", "--fail-on=none"]), both, `analyse ${path}`);
      assert.deepEqual(scan(["hook", path, "--diff", "-"], patch), both, `hook ${path} stdin`);
    }
    // Gruff never scans an unsupported or ignored file, so a link to one leaves no gap and must not fail the run.
    writeFileSync(join(outside, "notes.md"), "# Notes\n");
    writeFileSync(join(outside, "ignore.yaml"), 'schemaVersion: gruff-ts.config.v0.1\npaths:\n  ignore:\n    - "away/**"\n');
    for (const args of [["away/notes.md", "--no-config"], ["away", "--config", join(outside, "ignore.yaml")], ["away/util.ts", "--config", join(outside, "ignore.yaml")]]) {
      const skipped = spawnSync("bash", [bin, "hook", ...args, "--diff", "HEAD"], { cwd: root, encoding: "utf8" });
      assert.equal(skipped.status, 0, `hook ${args.join(" ")}: ${skipped.stdout}`);
    }
    const refused = { status: 2, types: ["changed-region"], lines: [] };
    for (const path of ["away", "away/util.ts", "away.ts"]) {
      assert.deepEqual(scan(["hook", path, "--diff", "HEAD"]), refused, `hook ${path}`);
      assert.deepEqual(scan(["analyse", path, "--format=json", "--diff", "-"], patch), refused, `analyse ${path} stdin`);
      assert.deepEqual(scan(["hook", path, "--diff", "-"]), { status: 0, types: [], lines: [] }, `hook ${path} clean stdin`);
      assert.deepEqual(scan(["hook", path]), { status: 0, types: [], lines: [3] }, `hook ${path} full scan`);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});
