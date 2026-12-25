// Cases for the rules that compare a comment with what its function does.
//
// - A comment that names the change or the order in ordinary words passes, and one that leaves it out reports.
// - Names, types and everyday words that only look like a change or a contract stay quiet.
// - A comment is judged only against the function it belongs to, not the one on the next line.
import assert from "node:assert/strict";
import test from "node:test";
import { analyseFixture } from "./test-fixtures.ts";

// Each comment sits above a function whose body has the named effect. A comment passes when it says what changes, in any ordinary form.
const SIDE_EFFECT_COMMENT_CASES: ReadonlyArray<{ comment: string; body: string; reports: boolean }> = [
  { comment: "Write the report.", body: "writeFileSync(path, text);", reports: false },
  { comment: "Saves the report.", body: "writeFileSync(path, text);", reports: false },
  { comment: "Side effects: replaces the report.", body: "writeFileSync(path, text);", reports: false },
  { comment: "Creates the report on disk.", body: "writeFileSync(path, text);", reports: false },
  { comment: "Checks the draft, then removes the old folder.", body: "rmSync(path);", reports: false },
  { comment: "Run the formatter over one project.", body: "spawnSync(path);", reports: false },
  { comment: "Points the proxy at a local address.", body: "process.env.HTTP_PROXY = path;", reports: false },
  { comment: "Sends an empty reply.", body: "response.end();", reports: false },
  { comment: "Prepares the monthly figures for review.", body: "writeFileSync(path, text);", reports: true },
  { comment: "Creates the monthly figures.", body: "writeFileSync(path, text);", reports: true },
  { comment: "Leaves the saved selection and the original file untouched.", body: "writeFileSync(path, text);", reports: true },
  { comment: "Telling the user to replace a line that still works would be wrong.", body: "rmSync(path);", reports: true },
  { comment: "Saves the report.", body: "spawnSync(path);", reports: true },
  { comment: "Summarises the figures. @param path - removes nothing", body: "rmSync(path);", reports: true },
  { comment: "Summarises the figures. @param path - location on the file system", body: "rmSync(path);", reports: true },
  { comment: "Summarises the figures with no side effects.", body: "rmSync(path);", reports: true },
];

for (const { comment, body, reports } of SIDE_EFFECT_COMMENT_CASES) {
  test(`side-effect comment ${reports ? "reports" : "passes"}: ${comment} ${body}`, () => {
    const report = analyseFixture(`// ${comment}\nfunction handle(path: string, text: string): void {\n  ${body}\n}\n`, { config: { rules: { "docs.missing-side-effect-doc": { enabled: true } } } });
    assert.equal(report.findings.some((finding) => finding.ruleId === "docs.missing-side-effect-doc"), reports);
  });
}

test("a side effect is a call the function makes, not its name, its type or a page listener", () => {
  // Fixture covers text that looks like an effect: a signature, a comparison, and an event listener beside one real server.
  const report = analyseFixture(`export abstract class Store {
  // Adds one row to the table.
  abstract rename(from: string, to: string): void;
  // Turns the rows into one line.
  write(rows: string[]): string {
    return rows.join(" ");
  }
}
// Picks the reporter for this machine.
function reporterName(): string {
  return process.env.CI === "true" ? "plain" : "fancy";
}
// Checks the picture once it has loaded.
function checkPicture(renderer: Renderer, picture: Element): void {
  renderer.listen(picture, "load", () => verify(picture));
}
// Looks at one port.
function checkPort(server: Server): void {
  server.listen(0);
}
// Handles one report.
const handleReport = (path: string, text: string): void => writeFileSync(path, text);
// Adapts the disk for tests.
function memoryDisk(files: Map<string, string>): object {
  return { writeFile(path: string, text: string) { files.set(path, text); } };
}
`, { config: { rules: { "docs.missing-side-effect-doc": { enabled: true } } } });
  const symbols = report.findings.filter((finding) => finding.ruleId === "docs.missing-side-effect-doc").map((finding) => finding.symbol);
  assert.deepEqual(symbols, ["checkPort", "handleReport"]);
});

test("a contract is a returned order or a declared field, not an everyday word", () => {
  // Fixture covers words that used to read as a contract, beside the orders and fields a caller really depends on.
  const report = analyseFixture(`// Finds the shared commit.
function sharedCommit(baseline: string, finding: string): string {
  const names = [baseline, finding];
  names.sort();
  return names.join("");
}
// Lists the names in use.
export function listNames(rows: string[]): string[] {
  return rows.filter(Boolean).sort();
}
// Lists the codes in use.
export function listCodes(rows: string[]): string[] {
  const codes = rows.filter(Boolean);
  codes.sort();
  return codes;
}
// Lists the names from A to Z, in alphabetical order.
export function listOrderedNames(rows: string[]): string[] {
  return rows.filter(Boolean).sort();
}
// Wraps the rows for saving.
export function wrapRows(rows: string[]): object {
  return { schemaVersion: "rows.v1", rows };
}
// Shortens the row for a log line.
export const rowKey = (row: SavedRow): string => row.fingerprint;
// Lists the labels in use.
export const listLabels = (rows: string[]): string[] => rows.filter(Boolean).sort();
// Builds a lister for one group.
export const makeLister = (group: string) => (rows: string[]) => {
  return rows.filter((row) => row !== group).sort();
};
// Labels one row.
export function rowLabel(row: SavedRow): string {
  const { fingerprint: label } = row;
  return label;
}
// Finds rows by their label.
export interface RowFinder {
  find(rows: SavedRow[], fingerprint: string): SavedRow | undefined;
}
// Options for one run.
export interface RunOptions {
  /** Report a finding even when the baseline is stable. */
  isLoud: boolean;
}
// One row on screen.
export interface ShownRow { label: string }
// One saved row.
export interface SavedRow {
  readonly fingerprint: string;
}
`, { config: { rules: { "docs.missing-invariant-doc": { enabled: true } } } });
  const symbols = report.findings.filter((finding) => finding.ruleId === "docs.missing-invariant-doc").map((finding) => finding.symbol);
  assert.deepEqual(symbols.sort(), ["SavedRow", "listCodes", "listLabels", "listNames", "rowKey", "rowLabel", "wrapRows"]);
});

const THROWING_BODY = "(text: string): string {\n  if (!text) throw new Error(\"empty\");\n  return text;\n}";

// Each source has one comment and one throwing function called `parse`. Only a comment that belongs to `parse` can lack its `@throws` tag.
const COMMENT_OWNER_CASES: ReadonlyArray<{ owner: string; source: string; reports: boolean }> = [
  { owner: "a variable on the line between", source: `// The default limit.\nexport const limit = 3;\nfunction parse${THROWING_BODY}\n`, reports: false },
  { owner: "code on the same line", source: `export const limit = 3; // The default limit.\nfunction parse${THROWING_BODY}\n`, reports: false },
  { owner: "code after it on the same line", source: `/* The default limit. */ export const limit = 3;\nfunction parse${THROWING_BODY}\n`, reports: false },
  { owner: "a class", source: `/** Reads one kind of file. */\nclass Reader {\n  parse${THROWING_BODY}\n}\n`, reports: false },
  { owner: "an outer function", source: `// Reads every file.\nfunction readAll(): void {\n  function parse${THROWING_BODY}\n  parse("a");\n}\n`, reports: false },
  { owner: "a test", source: `// Covers an empty file.\nit("reads a file", () => {\n  function parse${THROWING_BODY}\n  parse("a");\n});\n`, reports: false },
  { owner: "another function's signature", source: `// Reads a number.\ndeclare function read(text: string): number;\nfunction parse${THROWING_BODY}\n`, reports: false },
  { owner: "the function", source: `export const limit = 3;\n// Reads one file.\n\nfunction parse${THROWING_BODY}\n`, reports: true },
  { owner: "the function, above its overload signature", source: `// Reads one file.\nfunction parse(text: string): string;\nfunction parse${THROWING_BODY}\n`, reports: true },
  { owner: "the method, above its overload signature", source: `class Reader {\n  // Reads one file.\n  parse(text: string): string;\n  parse${THROWING_BODY}\n}\n`, reports: true },
  { owner: "the method, above its decorator", source: `class Reader {\n  // Reads one file.\n  @Memoize()\n  parse${THROWING_BODY}\n}\n`, reports: true },
  { owner: "the method, below its decorator", source: `class Reader {\n  @Memoize()\n  // Reads one file.\n  parse${THROWING_BODY}\n}\n`, reports: true },
  { owner: "the function, above its modifier line", source: `// Reads one file.\nexport\nfunction parse${THROWING_BODY}\n`, reports: true },
];

for (const { owner, source, reports } of COMMENT_OWNER_CASES) {
  test(`a comment that belongs to ${owner} ${reports ? "is" : "is not"} judged as the comment of parse`, () => {
    const findings = analyseFixture(source).findings.filter((finding) => finding.ruleId === "docs.missing-error-behavior-doc" && finding.symbol === "parse");
    assert.equal(findings.length, reports ? 1 : 0);
  });
}

test("an interface is not judged by a comment on the line before it", () => {
  const source = "// The default limit.\nexport const limit = 3;\nexport interface SavedRow {\n  fingerprint: string;\n}\n";
  const report = analyseFixture(source, { config: { rules: { "docs.missing-invariant-doc": { enabled: true } } } });
  assert.equal(report.findings.some((finding) => finding.ruleId === "docs.missing-invariant-doc"), false);
});
