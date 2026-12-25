// Check which import paths produce architecture findings across a TypeScript project.
//
// A scan limited to changed files still needs the surrounding project to identify cycles that include a changed module.
// Separate fixtures cover deep imports, overlapping cycles and type-only imports.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chdir, cwd } from "node:process";
import test from "node:test";
import { rootGraphSourceReadCount } from "./analyser.ts";
import type { AnalysisReport } from "./cli.ts";
import { analyseProject, analyseProjectInCurrentDirectory, setupAnalyseProjectDirectory } from "./test-fixtures.ts";

// Fixture covers deterministic project graph findings for deep imports and cycles; the deep path
// and two-file cycle are intentional because the fingerprint contract must stay stable across
// discovery permutations.
const CROSS_FILE_GRAPH_FIXTURE = {
  "src/app/feature/controller.ts": `import { sharedValue } from "../../../shared/value";
import { startCycle } from "../cycle/a";

export function renderController(): string {
  return sharedValue + startCycle();
}
`,
  "src/app/cycle/a.ts": `import { fromB } from "./b";

export function startCycle(): string {
  return fromB();
}
`,
  "src/app/cycle/b.ts": `import { startCycle } from "./a";

export function fromB(): string {
  return startCycle();
}
`,
  "src/shared/value.ts": `export const sharedValue = "shared";
`,
  "src/large.ts": Array.from({ length: 20 }, (_, index) => `export const largeValue${index} = ${index};`).join("\n"),
};

const CROSS_FILE_GRAPH_CONFIG = {
  rules: {
    "design.large-module-concentration": { threshold: 40, severity: "advisory", options: { minFiles: 4, minLines: 8 } },
  },
};

test("project architecture index finds deterministic cross-file findings", () => {
  const first = analyseProject(CROSS_FILE_GRAPH_FIXTURE, { config: CROSS_FILE_GRAPH_CONFIG });
  const second = analyseProject(CROSS_FILE_GRAPH_FIXTURE, { config: CROSS_FILE_GRAPH_CONFIG });
  const ruleIds = new Set(first.findings.map((finding) => finding.ruleId));
  assert.equal(ruleIds.has("design.circular-import"), true);
  assert.equal(ruleIds.has("design.large-module-concentration"), true);
  assert.deepEqual(
    first.findings
      .filter((finding) => finding.ruleId.startsWith("design."))
      .map((finding) => [finding.filePath, finding.line, finding.ruleId, finding.symbol, finding.fingerprint]),
    second.findings
      .filter((finding) => finding.ruleId.startsWith("design."))
      .map((finding) => [finding.filePath, finding.line, finding.ruleId, finding.symbol, finding.fingerprint]),
  );
});

test("circular import finding is stable across source iteration order", () => {
  const first = analyseProject({
    "src/cycle/a.ts": `import { fromB } from "./b";
export function fromA(): string {
  return fromB();
}
`,
    "src/cycle/b.ts": `import { fromA } from "./a";
export function fromB(): string {
  return fromA();
}
`,
  });
  const second = analyseProject({
    "src/cycle/b.ts": `import { fromA } from "./a";
export function fromB(): string {
  return fromA();
}
`,
    "src/cycle/a.ts": `import { fromB } from "./b";
export function fromA(): string {
  return fromB();
}
`,
  });
  const firstCycle = first.findings.find((finding) => finding.ruleId === "design.circular-import");
  const secondCycle = second.findings.find((finding) => finding.ruleId === "design.circular-import");
  assert.ok(firstCycle);
  assert.ok(secondCycle);
  assert.deepEqual(
    [firstCycle.filePath, firstCycle.line, firstCycle.symbol, firstCycle.fingerprint],
    [secondCycle.filePath, secondCycle.line, secondCycle.symbol, secondCycle.fingerprint],
  );
});

const MULTI_CYCLE_SCC_FIXTURE = {
  "src/charts/index.ts": `export { AreaChart } from "./AreaChart";
export { BarChart } from "./BarChart";
`,
  "src/charts/AreaChart.ts": `import { BarChart } from "./index";
export function AreaChart(): string {
  return BarChart();
}
`,
  "src/charts/BarChart.ts": `import { AreaChart } from "./index";
export function BarChart(): string {
  return AreaChart();
}
`,
};

test("circular import groups a multi-cycle SCC into one canonical finding", () => {
  const cycles = circularImportFindings(analyseProject(MULTI_CYCLE_SCC_FIXTURE));
  assert.equal(cycles.length, 1);

  const [cycle] = cycles;
  assert.ok(cycle);
  assert.equal(cycle.filePath, "src/charts/AreaChart.ts");
  assert.equal(cycle.line, 1);
  assert.equal(cycle.symbol, "src/charts/AreaChart.ts -> src/charts/BarChart.ts -> src/charts/index.ts");
  assert.deepEqual(cycle.metadata.files, ["src/charts/AreaChart.ts", "src/charts/BarChart.ts", "src/charts/index.ts"]);
  assert.deepEqual(cycle.metadata.representativeCycle, ["src/charts/AreaChart.ts", "src/charts/index.ts", "src/charts/AreaChart.ts"]);
});

test("circular import reports independent SCCs separately", () => {
  const cycles = circularImportFindings(
    analyseProject({
      "src/alpha/a.ts": `import { fromB } from "./b";
export function fromA(): string {
  return fromB();
}
`,
      "src/alpha/b.ts": `import { fromA } from "./a";
export function fromB(): string {
  return fromA();
}
`,
      "src/beta/c.ts": `import { fromD } from "./d";
export function fromC(): string {
  return fromD();
}
`,
      "src/beta/d.ts": `import { fromC } from "./c";
export function fromD(): string {
  return fromC();
}
`,
    }),
  );

  assert.equal(cycles.length, 2);
  assert.deepEqual(cycles.map((finding) => finding.metadata.files), [
    ["src/alpha/a.ts", "src/alpha/b.ts"],
    ["src/beta/c.ts", "src/beta/d.ts"],
  ]);
});

test("narrow circular import run uses root graph context without widening analysed files", () => {
  const report = analyseProject(
    {
      "src/cycle/a.ts": `import { fromB } from "./sub/b";
export function fromA(): string {
  return fromB();
}
`,
      "src/cycle/sub/b.ts": `import { fromA } from "../a";
export function fromB(): string {
  return fromA();
}
`,
      "src/unrequested/deep.ts": `import { helper } from "../../../shared/helper";
export const value = helper;
`,
      "shared/helper.ts": `export const helper = "helper";
`,
    },
    { paths: ["src/cycle/sub/b.ts"] },
  );
  const cycles = circularImportFindings(report);

  assert.equal(report.paths.analysedFiles, 1);
  assert.equal(cycles.length, 1);
  assert.equal(cycles[0]?.filePath, "src/cycle/a.ts");
  assert.deepEqual(cycles[0]?.metadata.files, ["src/cycle/a.ts", "src/cycle/sub/b.ts"]);
});

// Fixture purpose: each way a cycle could change if the root graph read only the scripts a request reaches.
// One cycle runs through two unrequested files and one closes through a barrel `index.ts`. Another follows `.mjs`
// specifiers to their `.mts` sources past a same-named `.ts`. A type-only back edge closes no cycle. A `foo.ts` the
// index does not retain sends `./foo` on to `foo/index.ts`. An over-budget file drops out of the graph. Two cycles are
// joined by a one-way edge. A gitignored file stays outside the root graph even when a run names it.
const REACHABLE_GRAPH_FIXTURE: Record<string, string> = {
  ".gitignore": "ignored/\n",
  "src/ring/one.ts": `import { two } from "./two";\nexport const one = (): number => two();\n`,
  "src/ring/two.ts": `import { three } from "./three";\nexport const two = (): number => three();\n`,
  "src/ring/three.ts": `import { one } from "./one";\nexport const three = (): number => one();\n`,
  "src/barrel/index.ts": `export { item } from "./item";\n`,
  "src/barrel/item.ts": `import { label } from ".";\nexport const item = (): string => label;\nexport const label = "item";\n`,
  "src/esm/left.mts": `import { right } from "./right.mjs";\nexport const left = (): number => right();\n`,
  "src/esm/right.mts": `import { left } from "./left.mjs";\nexport const right = (): number => left();\n`,
  "src/esm/left.ts": `export const left = 0;\n`,
  "src/types/model.ts": `import { helper } from "./helper";\nexport interface Model { value: string }\nexport const build = helper;\n`,
  "src/types/helper.ts": `import type { Model } from "./model";\nexport const helper = (model: Model): string => model.value;\n`,
  "generated/shadow/main.ts": `import { foo } from "./foo";\nexport const main = foo;\n`,
  "generated/shadow/foo.ts": `export const foo = 1;\n`,
  "generated/shadow/foo/index.ts": `import { main } from "../main";\nexport const foo = main;\n`,
  "src/big/small.ts": `import { huge } from "./huge";\nexport const small = huge;\n`,
  "src/big/huge.ts": `import { small } from "./small";\nexport const huge = small;\n${"\n".repeat(60)}`,
  "src/join/p.ts": `import { q } from "./q";\nexport const p = (): number => q();\n`,
  "src/join/q.ts": `import { p } from "./p";\nimport { s } from "./s";\nexport const q = (): number => p() + s();\n`,
  "src/join/r.ts": `import { s } from "./s";\nexport const r = (): number => s();\n`,
  "src/join/s.ts": `import { r } from "./r";\nexport const s = (): number => r();\n`,
  "src/plain/target.ts": `import { back } from "../../ignored/back";\nexport const target = back;\n`,
  "ignored/back.ts": `import { target } from "../src/plain/target";\nexport const back = target;\n`,
};

// A narrow run reads only the scripts its requested files reach, so it must report exactly the cycles a scan of the
// whole root reports through each requested file: same members, same order, same anchor line and representative path.
test("a one-file run reports exactly the root cycles that pass through that file", () => {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ts-reachable-"));
  const previous = cwd();
  const budget = { deepScanBudget: { enabled: true, maxLines: 40, maxBytes: 100_000 } } as const;
  try {
    setupAnalyseProjectDirectory(dir, REACHABLE_GRAPH_FIXTURE, {});
    chdir(dir);
    const full = circularImportFindings(analyseProjectInCurrentDirectory(budget));
    assert.deepEqual(full.map((finding) => finding.metadata.files), [
      ["generated/shadow/foo/index.ts", "generated/shadow/main.ts"],
      ["src/barrel/index.ts", "src/barrel/item.ts"],
      ["src/esm/left.mts", "src/esm/right.mts"],
      ["src/join/p.ts", "src/join/q.ts"],
      ["src/join/r.ts", "src/join/s.ts"],
      ["src/ring/one.ts", "src/ring/three.ts", "src/ring/two.ts"],
    ]);
    for (const path of Object.keys(REACHABLE_GRAPH_FIXTURE).filter((name) => name !== ".gitignore")) {
      const narrow = circularImportFindings(analyseProjectInCurrentDirectory({ paths: [path], ...budget }));
      const throughPath = full.filter((finding) => Array.isArray(finding.metadata.files) && finding.metadata.files.includes(path));
      assert.deepEqual(narrow, throughPath, path);
    }
  } finally {
    chdir(previous);
    rmSync(dir, { recursive: true, force: true });
  }
});

// The cycle-context walk starts at the requested scripts and follows their runtime imports, however large the root grows.
// Stable contract: config and secret text files, a requested one included, and scripts the request cannot reach stay unread.
test("a narrow run reads only the scripts its requested files reach when it builds cycle context", () => {
  const before = rootGraphSourceReadCount();
  const report = analyseProject(
    {
      "src/a.ts": `import { b } from "./b";\nexport const a = (): number => b();\n`,
      "src/b.ts": `import { a } from "./a";\nexport const b = (): number => a();\n`,
      "src/caller.ts": `import { a } from "./a";\nexport const caller = a;\n`,
      "config.json": "{}\n",
      ".env": "MODE=test\n",
      "settings.yaml": "mode: test\n",
    },
    { paths: ["src/a.ts", "config.json"] },
  );

  assert.deepEqual(circularImportFindings(report).map((finding) => finding.metadata.files), [["src/a.ts", "src/b.ts"]]);
  assert.equal(rootGraphSourceReadCount() - before, 2);
});

test("changed-region diff keeps a cycle through a changed member and suppresses unrelated cycles", () => {
  // Fixture covers project-relationship changed-region attribution: the diff touches only the
  // alpha cycle's non-anchor member, so that cycle stays visible via root graph context while
  // out-of-region findings in the changed file are counted in `suppressedCount` and untouched beta files stay unscanned.
  const report = analyseProject(
    {
      "src/alpha/a.ts": `import { fromB } from "./b";
export function fromA(): string {
  return fromB();
}
`,
      "src/alpha/b.ts": `import { fromA } from "./a";
export function fromB(): string {
  return fromA();
}
`,
      "src/beta/c.ts": `import { fromD } from "./d";
export function fromC(): string {
  return fromD();
}
`,
      "src/beta/d.ts": `import { fromC } from "./c";
export function fromD(): string {
  return fromC();
}
`,
    },
    {
      diff: "-",
      diffPatch: [
        "diff --git a/src/alpha/b.ts b/src/alpha/b.ts",
        "--- a/src/alpha/b.ts",
        "+++ b/src/alpha/b.ts",
        "@@ -1,0 +2 @@",
        "+export function fromB(): string {",
        "",
      ].join("\n"),
    },
  );
  const cycles = circularImportFindings(report);

  assert.equal(cycles.length, 1);
  assert.equal(cycles[0]?.filePath, "src/alpha/a.ts");
  assert.deepEqual(cycles[0]?.metadata.files, ["src/alpha/a.ts", "src/alpha/b.ts"]);
  assert.equal((report.suppressedCount ?? 0) > 0, true);
});

test("disabled circular import rule emits no cycle finding", () => {
  const report = analyseProject(
    {
      "src/cycle/a.ts": `import { fromB } from "./b";
export function fromA(): string {
  return fromB();
}
`,
      "src/cycle/b.ts": `import { fromA } from "./a";
export function fromB(): string {
  return fromA();
}
`,
    },
    { config: { rules: { "design.circular-import": { enabled: false } } } },
  );

  assert.equal(report.findings.some((finding) => finding.ruleId === "design.circular-import"), false);
});

test("project graph ignores type-only import cycles", () => {
  const report = analyseProject({
    "src/types/a.ts": `import type { B } from "./b";
export interface A {
  b: B;
}
`,
    "src/types/b.ts": `import type { A } from "./a";
export interface B {
  a: A;
}
`,
  });
  assert.equal(report.findings.some((finding) => finding.ruleId === "design.circular-import"), false);
});

// Each pair of files imports each other without the `type` keyword. Only a cycle that the running program follows may report.
test("project graph reads how the imported names are used", () => {
  const usesPhoto = `import { Photo } from "./photo";\nexport class User {}\nexport const makePhoto = () => new Photo();\n`;
  const cases: Array<[string, string, string, boolean]> = [
    ["annotation only", `import { User } from "./user";\nexport class Photo { owner?: User; }\n`, usesPhoto, false],
    ["inline type specifier", `import { type User } from "./user";\nexport class Photo { owner?: User; }\n`, usesPhoto, false],
    ["relation callbacks", `import { User } from "./user";\nexport class Photo { @ManyToOne(() => User) User: User; }\n`,
      `import { Photo } from "./photo";\nexport class User { @OneToMany(() => Photo, (photo) => photo.User) photos: Photo[]; }\n`, false],
    ["relation callback beside inheritance", `import { User } from "./user";\nexport class Photo extends User {}\n`,
      `import { Photo } from "./photo";\nexport class User { @OneToOne(() => Photo) photo: Photo; }\n`, true],
    ["value use", `import { User } from "./user";\nexport class Photo { owner = new User(); }\n`, usesPhoto, true],
    ["constructor injection", `import { User } from "./user";\n@Injectable()\nexport class Photo { constructor(readonly owner: User) {} }\n`, usesPhoto, true],
    ["parameter decorator alone", `import { User } from "./user";\nexport class Photo { constructor(@Inject("size") size: number, readonly owner: User) {} }\n`, usesPhoto, true],
    ["deferred injection", `import { User } from "./user";\n@Module({ imports: [forwardRef(() => User)] })\nexport class Photo {}\n`, usesPhoto, true],
    ["type use beside a re-export", `import { User } from "./user";\nexport { User as Owner } from "./user";\nexport class Photo { owner?: User; }\n`, usesPhoto, true],
  ];
  const reported = cases.map(([label, photo, user]) => [label, circularImportFindings(analyseProject({ "src/photo.ts": photo, "src/user.ts": user })).length > 0]);
  assert.deepEqual(reported, cases.map(([label, , , isCycle]) => [label, isCycle]));
});

// `emitDecoratorMetadata` makes the file read the property type while it loads. CommonJS gets `undefined` and goes on, but an ES module stops with a ReferenceError.
test("an entity pair reports only where Node loads the files as ES modules", () => {
  /**
   * Checks one entity pair for a cycle.
   *
   * @param type - annotation on the relation property
   * @param manifests - package.json files of the project
   * @param extension - extension of both entity files
   * @returns True when the rule reports the pair
   */
  const isReported = (type: string, manifests: Record<string, string>, extension = "ts"): boolean => circularImportFindings(analyseProject({
    ...manifests,
    [`app/photo.${extension}`]: `import { User } from "./user";\nexport class Photo { @ManyToOne(() => User) user: ${type}; }\n`,
    [`app/user.${extension}`]: `import { Photo } from "./photo";\nexport class User { @OneToMany(() => Photo, (photo) => photo.user) photos: Photo[]; }\n`,
  })).length > 0;
  const esModule = { "package.json": JSON.stringify({ type: "module" }) };
  assert.deepEqual([
    isReported("User", esModule),
    isReported("User", {}, "mts"),
    isReported("Relation<User>", esModule),
    isReported("User", esModule, "cts"),
    isReported("User", { ...esModule, "app/package.json": JSON.stringify({ name: "app" }) }),
  ], [true, true, false, false, false]);
});

// An import without names still runs the other file. It must not swallow the import on the next line.
test("project graph follows side-effect imports", () => {
  const report = analyseProject({
    "src/a.ts": `import "reflect-metadata";\nimport "./b";\nimport { c } from "./c";\nexport const a = c;\n`,
    "src/b.ts": `import "./a";\n`,
    "src/c.ts": "export const c = 1;\n",
  });
  assert.deepEqual(circularImportFindings(report).map((finding) => [finding.symbol, finding.line]), [["src/a.ts -> src/b.ts", 2]]);
});

// A narrow scan reads the graph from disk and a full scan reuses its own results. Both must drop the same type-only member.
test("narrow and full scans agree on a cycle that loses a type-only member", () => {
  const files = {
    "src/a.ts": `import { runB } from "./b";\nimport { Context } from "./context";\nexport const runA = (context: Context): unknown => runB(context);\n`,
    "src/b.ts": `import { runA } from "./a";\nexport const runB = (context: unknown): unknown => runA(context as never);\n`,
    "src/context.ts": `import { runA } from "./a";\nexport class Context { run(): unknown { return runA(this); } }\n`,
  };
  const cycles = [[], ["src/a.ts"], ["src/context.ts"]].map((paths) => circularImportFindings(analyseProject(files, paths.length > 0 ? { paths } : {})).map((finding) => finding.symbol));
  assert.deepEqual(cycles, [["src/a.ts -> src/b.ts"], ["src/a.ts -> src/b.ts"], []]);
});

/**
 * Contract helper that returns only circular-import findings from the supplied report.
 *
 * @param report - analysis of a project fixture
 * @returns - the report's design.circular-import findings in report order, or an empty array when none fired
 */
function circularImportFindings(report: AnalysisReport): AnalysisReport["findings"] {
  return report.findings.filter((finding) => finding.ruleId === "design.circular-import");
}
