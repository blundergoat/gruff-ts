// Verify presentation and delivery on the same complete, partial and reviewed scans.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { makeFinding } from "./findings.ts";
import { terminalExamples } from "./terminal.ts";
import { REPO_ROOT } from "./test-fixtures.ts";
import type { Finding, Pillar } from "./types.ts";

const rule = "docs.missing-exported-function-doc";

test("only listed rules have a per-rule terminal limit", () => {
  const docs = makeFinding({ ruleId: rule, message: "Missing docs", filePath: "a.ts", line: 1, pillar: "documentation", severity: "advisory", confidence: "high" });
  for (const count of [0, 9, 10, 11]) {
    const input: Finding[] = Array(count).fill(docs);
    const { shown, omitted } = terminalExamples(input);
    assert.equal(shown.length, Math.min(count, 10));
    assert.equal(omitted.get(rule) ?? 0, Math.max(0, count - 10));
    assert.equal(input.length, count);
  }
});

test("security comes first, then errors, then warnings with stable ties", () => {
  const security = makeFinding({ ruleId: "security.disabled-tls-verification", message: "Warning", filePath: "z.ts", line: 1, pillar: "security", severity: "warning", confidence: "high" });
  const size: Finding = { ...security, pillar: "size", severity: "error" };
  const first: Finding = { ...security, pillar: "test-quality", filePath: "a.ts" };
  const tied = { ...first, message: "Second" };
  const later = { ...first, filePath: "b.ts" };
  const input = [later, first, tied, size, security];
  assert.deepEqual(terminalExamples(input).shown, [security, size, first, tied, later]);
  assert.equal(terminalExamples(Array(11).fill(security)).shown.length, 11);
  assert.throws(() => terminalExamples([first, { ...tied, pillar: "unknown" as Pillar }]), /Unranked pillar/u);
});

test("CLI reports cover failure, partial results, reviewed counts and all hook rows", () => {
  const root = mkdtempSync(join(tmpdir(), "gruff-terminal-"));
  /**
   * Invoke the CLI with empty standard input.
   * @param expected - Expected exit code.
   * @param args - Command and options.
   * @returns Captured standard output.
   */
  const scan = (expected: number, ...args: string[]): string => {
    const result = spawnSync(join(REPO_ROOT, "bin/gruff-ts"), args, { cwd: root, input: "", encoding: "utf8" });
    assert.equal(result.status, expected, result.stderr + result.stdout);
    return result.stdout;
  };
  try {
    assert.match(scan(0, "analyse", "--diff", "-"), /Empty patch: no files checked/u);
    assert.match(scan(0, "summary", "."), /Status: empty selection/u);
    const broken = join(root, "broken.ts");
    writeFileSync(broken, "export function broken( {\n");
    for (const command of ["analyse", "summary"]) {
      const failed = scan(2, command, ".");
      assert.match(failed, /Composite: n\/a.*Status: failed/su);
      const machine = JSON.parse(scan(2, command, ".", "--format", "json"));
      assert.equal(machine.score.composite.score, null);
    }
    writeFileSync(join(root, "valid.ts"), Array.from({ length: 11 }, (_, index) => `export function example${index}(value: number): number { return value; }\n`).join(""));
    for (const command of ["analyse", "summary"]) {
      const partial = scan(2, command, ".");
      assert.match(partial, /Status: partial/u);
      assert.ok(partial.includes(rule));
    }
    rmSync(broken);
    const hook = JSON.parse(scan(0, "hook", "."));
    assert.equal(hook.findings.filter((finding: Finding) => finding.ruleId === rule).length, 11);
    assert.ok(scan(1, "analyse", ".").includes(`Omitted: ${rule} · 1 more`));
    scan(0, "analyse", "--generate-baseline");
    for (const command of ["analyse", "summary"]) {
      const reviewed = scan(0, command, ".");
      assert.match(reviewed, /Status: complete/u);
      assert.match(reviewed, /Review: 0 active · (\d+) baselined \(grade excludes \1 /u);
    }
    assert.match(scan(0, "summary", "--no-baseline", "."), /0 baselined/u);
    const baseline = join(root, "gruff-baseline.json");
    renameSync(baseline, join(root, "reviews.json"));
    assert.match(scan(0, "summary", "--baseline", "reviews.json", "."), /grade excludes/u);
    writeFileSync(baseline, '{"schemaVersion":"gruff.baseline.v1"}');
    scan(2, "summary", ".");
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});
