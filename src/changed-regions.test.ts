// Changed-region parsing tests cover the public option-to-scope boundary near the implementation.
//
// They pass `changedRegionScope` the options that `--diff`, `--since` and `--diff-base` set, including a patch piped on stdin with `--diff -`.
// Tests that spawn git and the CLI work in a temporary directory and return early when git is not available.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { ChangedRegionError, changedRegionScope } from "./changed-regions.ts";
import { gitAvailable, REPO_ROOT } from "./test-fixtures.ts";
import type { AnalysisOptions } from "./types.ts";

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
      "--- a/" + file + "\n+++ b/" + file + "\n@@ -0,0 +" + (index + 1) + " @@\n+change\n").join("");
    const scope = changedRegionScope({ ...BASE_OPTIONS, diffPatch: patch }, project);
    assert.ok(scope);
    assert.deepEqual([...scope.rangesByFile], [["app.ts", [{ start: 2, end: 2 }]]]);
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
  ].join("\n");
  const scope = changedRegionScope({ ...BASE_OPTIONS, diffPatch: patch, changedScope: "file" });
  assert.ok(scope);
  assert.deepEqual([...scope.changedFiles], ["pkg/run b/tool.ts", "pkg/café.ts", "pkg/after.ts"]);
  assert.deepEqual([...scope.wholeFiles], ["pkg/café.ts"]);
  assert.equal(scope.rangesByFile.size, 0);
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
  // Git 2.43 prints an added file's header alone when `-I` hides every line. The file is still scanned whole, so nothing goes unchecked.
  const added = changedRegionScope({ ...BASE_OPTIONS, diffPatch: "diff --git a/fresh.ts b/fresh.ts\nnew file mode 100644\nindex 0000000..f72bab6\n" });
  assert.deepEqual([...(added?.wholeFiles ?? [])], ["fresh.ts"]);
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

test("changedRegionScope accepts a rename-only stdin patch", () => {
  const renameOnly = "diff --git a/src/old.ts b/src/app.ts\nsimilarity index 100%\nrename from src/old.ts\nrename to src/app.ts\n";

  assert.notEqual(changedRegionScope({ ...BASE_OPTIONS, diff: "-", diffPatch: renameOnly }), undefined);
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
