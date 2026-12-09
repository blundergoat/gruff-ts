// Shared-parse boundary tests: AST callable discovery (the shapes regex discovery missed), the
// legacy one-block-per-line and anonymous-callback policies, TSX parsing, and the one-parse-per-
// script invariant that keeps the boundary from silently regressing into multiple parser calls.
import assert from "node:assert/strict";
import test from "node:test";
import ts from "typescript";
import { functionBlocks, functionBlockScanCount } from "./blocks.ts";
import type { SourceFile } from "./discovery.ts";
import { codeLineFlags, parsedScriptParseCount, parseScript } from "./parsed-script.ts";
import { analyseSecurityFlow } from "./security-flow-rules.ts";
import { maskNonCode } from "./source-text.ts";
import { analyseFixture, analyseProject } from "./test-fixtures.ts";

test("arrow class fields follow the method tag switches independently", () => {
  const source = `// File overview: button handlers.
class Button {
  /** Handles a click. */
  click = (value: number) => value;
  /** Handles a press. */
  press(value: number) { return value; }
}`;
  const paramRule = "docs.missing-param-tag";
  const returnRule = "docs.missing-return-tag";
  // Keep the parameter and return switches independent when comparing arrow fields with ordinary methods.
  const tags = (param: boolean, returns: boolean) => analyseFixture(source, { config: { rules: {
    [paramRule]: { options: { everyCallable: param } }, [returnRule]: { options: { everyCallable: returns } },
  } } }).findings.filter((row) => row.ruleId === paramRule || row.ruleId === returnRule);
  const params = tags(true, false);
  const returns = tags(false, true);
  assert.deepEqual(params.map((row) => [row.ruleId, row.symbol]), [["docs.missing-param-tag", "click"], ["docs.missing-param-tag", "press"]]);
  assert.deepEqual(returns.map((row) => [row.ruleId, row.symbol]), [["docs.missing-return-tag", "click"], ["docs.missing-return-tag", "press"]]);
  assert.deepEqual(tags(false, false), []);
});

test("module extensions retain TypeScript grammar and their implied Node format", () => {
  const esm = parseScript({ displayPath: "module.mts", isScript: true }, "export const count: number = 1;");
  const common = parseScript({ displayPath: "common.cts", isScript: true }, "const count: number = 1; module.exports = count;");

  assert.deepEqual(esm?.diagnostics, []);
  assert.deepEqual(common?.diagnostics, []);
  assert.equal(esm?.sourceFile.impliedNodeFormat, ts.ModuleKind.ESNext);
  assert.equal(common?.sourceFile.impliedNodeFormat, ts.ModuleKind.CommonJS);
});

// Parses source using fileName as the script path and returns discovered function blocks for the fixture assertions.
function discoveredBlocks(fileName: string, source: string) {
  const parsed = parseScript({ displayPath: fileName, isScript: true }, source);
  return functionBlocks(source, maskNonCode(source), parsed);
}

test("AST discovery finds generic, multi-line, and parenless callables the regex missed", () => {
  const source = `// File overview: discovery fixture.
export function generic<T extends string>(first: Map<string, number>, second: [string, number], third: { nested: string } = { nested: "x" }): T[] {
  return [];
}
const parenless = value => value + 1;
export async function multiLine(
  first: string,
  second: number,
): Promise<void> {
  await Promise.resolve(first + second);
}
`;
  const blocks = discoveredBlocks("fixture.ts", source);
  const byName = new Map(blocks.map((block) => [block.name, block]));

  // Generic signature: discovered, and the parameter count comes from AST nodes, so the commas
  // inside the generic type, tuple type, and object default do not inflate it (three, not eight).
  assert.equal(byName.get("generic")?.parameterCount, 3);
  assert.equal(byName.get("generic")?.isExported, true);
  // Parenless single-argument arrow: discovered with exactly one parameter.
  assert.equal(byName.get("parenless")?.parameterCount, 1);
  // Multi-line signature with async export: discovered at its declaration line (the sixth fixture
  // line, where `export async function multiLine(` sits).
  const MULTI_LINE_DECLARATION_LINE = 6;
  assert.equal(byName.get("multiLine")?.parameterCount, 2);
  assert.equal(byName.get("multiLine")?.declarationLine, MULTI_LINE_DECLARATION_LINE);
});

test("AST discovery keeps the legacy anonymous-callback and one-block-per-line policies", () => {
  const source = `// File overview: policy fixture.
function outer(items: string[]): number {
  items.forEach(item => {
    void item;
  });
  function inner(): void {}
  return items.length;
}
const first = () => 1; const second = () => 2;
`;
  const names = discoveredBlocks("fixture.ts", source).map((block) => block.name);
  // Named declarations at any nesting depth stay discovered; anonymous argument callbacks stay
  // out (their naming policy is deferred), and one line still yields at most one block.
  assert.deepEqual(names, ["outer", "inner", "first"]);
});

test("TSX components parse cleanly and their callables are discovered", () => {
  const source = `// File overview: tsx fixture.
export const Widget = (props: { label: string }) => {
  return <div title="Don't stop">{props.label}</div>;
};
`;
  const parsed = parseScript({ displayPath: "widget.tsx", isScript: true }, source);
  assert.equal(parsed?.diagnostics.length, 0);
  const blocks = functionBlocks(source, maskNonCode(source), parsed);
  assert.equal(blocks.some((block) => block.name === "Widget"), true);
});

test("parameter-count uses AST parameters, not commas inside nested type syntax", () => {
  // Six real parameters whose generic, tuple, and default commas would comma-split to twelve;
  // the AST count keeps the rule quiet at the default threshold of seven.
  const quiet = analyseFixture(`// File overview: parameter-count fixture.
export function wideTypes(a: Map<string, number>, b: [string, number], c: Set<Map<string, string>>, d: { nested: string } = { nested: "x" }, e: Array<[number, number]>, f: string): void {
  void [a, b, c, d, e, f];
}
`);
  assert.equal(quiet.findings.some((finding) => finding.ruleId === "size.parameter-count"), false);

  // Eight plain parameters stay a true positive with the actual count in message and metadata.
  const loud = analyseFixture(`// File overview: parameter-count fixture.
export function manyParams(a: string, b: string, c: string, d: string, e: string, f: string, g: string, h: string): void {
  void [a, b, c, d, e, f, g, h];
}
`);
  // The fixture declares exactly eight plain parameters (a through h).
  const DECLARED_PLAIN_PARAMETERS = 8;
  const finding = loud.findings.find((found) => found.ruleId === "size.parameter-count");
  assert.equal(finding?.metadata.parameters, DECLARED_PLAIN_PARAMETERS);
});

test("AST export classification handles split declarations and same-name class methods", () => {
  const splitExportBlocks = discoveredBlocks("split-export.ts", `export async function
publicApi(): Promise<void> {
  await Promise.resolve();
}
`);
  const publicApi = splitExportBlocks.find((block) => block.name === "publicApi");
  assert.equal(publicApi?.declarationLine, 2);
  assert.equal(publicApi?.startLine, 2);
  assert.equal(publicApi?.isPublic, true);
  assert.equal(publicApi?.isExported, true);

  const sameNameBlocks = discoveredBlocks("same-name.ts", `function helper(): number {
  return 1;
}
class Worker {
  helper(): number {
    return 2;
  }
}
export { helper };
`).filter((block) => block.name === "helper");
  assert.deepEqual(
    sameNameBlocks.map((block) => ({ declarationLine: block.declarationLine, isExported: block.isExported })),
    [
      { declarationLine: 1, isExported: true },
      { declarationLine: 5, isExported: false },
    ],
  );
});

test("one analysed script parses exactly once per run", () => {
  const before = parsedScriptParseCount();
  analyseProject({
    "first.ts": "// File overview: parse-count fixture.\nexport const one = 1;\n",
    "second.ts": "// File overview: parse-count fixture.\nexport function two(): number {\n  return 2;\n}\n",
  });
  // Diagnostics, security-flow analysis, block discovery, and docblock rules all consumed the
  // same two parses; any additional parser call in the pipeline would raise this delta.
  assert.equal(parsedScriptParseCount() - before, 2);

  const beforeSymbolScope = parsedScriptParseCount();
  analyseProject({
    "scoped.ts": "// File overview: symbol-scope parse-count fixture.\nexport function scoped(): number {\n  return 1;\n}\n",
    // The line-count budget rejects this file before parsing; symbol widening must not reparse it.
    "oversized.ts": "\n".repeat(20_001),
  }, { changedRanges: "3-3" });
  assert.equal(parsedScriptParseCount() - beforeSymbolScope, 1);
});

// The rule pass, the baseline's declaration spans and changed-region scoping all read a file's blocks. They pass the
// raw source or its masked code as the code source, so one parse needs at most one scan for each of those two texts.
test("one analysed script builds at most two block scans per run", () => {
  const before = functionBlockScanCount();
  analyseProject({
    "first.ts": "// File overview: scan-count fixture.\nexport const one = 1;\n",
    "second.ts": "// File overview: scan-count fixture.\nexport function two(): number {\n  return [1, 2].map((item) => item * 2).length;\n}\n",
  });
  const scans = functionBlockScanCount() - before;
  assert.ok(scans <= 4, `${scans} block scans for two scripts`);

  const beforeSymbolScope = functionBlockScanCount();
  analyseProject({ "scoped.ts": "// File overview: scan-count fixture.\nexport function scoped(): number {\n  return 1;\n}\n" }, { changedRanges: "3-3" });
  const scopedScans = functionBlockScanCount() - beforeSymbolScope;
  assert.ok(scopedScans <= 2, `${scopedScans} block scans for one changed-region script`);
});

// FAMILY-CONTRACT section 12 counts code lines: comment text and, with a parse, decorator spans read as blank, while code
// sharing a line with either still counts. CRLF files give the same flags as LF files.
test("code-line flags blank comments and decorators line by line in LF and CRLF files", () => {
  const lines = [
    "// File overview: code-line fixture.",
    "@Component({",
    "  /* nested note */ selector: \"card\",",
    "})",
    "export class Card {",
    "  @Input() name = \"card\"; // trailing note",
    "  @Output()",
    "  changed = 1;",
    "",
    "  /* opens",
    "     closes */ value = 2;",
    "}",
    "",
  ];
  const withParse = [false, false, false, false, true, true, false, true, false, false, true, true, false];
  const withoutParse = [false, true, true, true, true, true, true, true, false, false, true, true, false];
  for (const newline of ["\n", "\r\n"]) {
    const source = lines.join(newline);
    const parsed = parseScript({ displayPath: "card.ts", isScript: true }, source);
    assert.ok(parsed);
    assert.deepEqual(codeLineFlags(source, parsed), withParse, JSON.stringify(newline));
    assert.deepEqual(codeLineFlags(source, parsed), withParse, `repeat ${JSON.stringify(newline)}`);
    assert.deepEqual(codeLineFlags(source), withoutParse, `no parse ${JSON.stringify(newline)}`);
    // Other text under the same parse gets its own flags, never the parse's earlier result.
    assert.deepEqual(codeLineFlags(`x${newline}// note`, parsed), [true, false], `other text ${JSON.stringify(newline)}`);
  }
  assert.deepEqual(codeLineFlags(""), [false]);
});

// The one-parse-per-run assertion above only sees parses that go through the shared counter.
//
// The security-flow scanner is the pipeline's second parser entry point, so its fallback parse must be counted too.
// Otherwise a caller that stopped passing the run's parse would re-parse every script while the count still read one per file.
// Stable contract: every parser entry point in the pipeline increments the shared counter.
test("the security-flow fallback parse is counted by the shared boundary", () => {
  const fileStub = { displayPath: "flow.ts", absolutePath: "/flow.ts", isScript: true } as SourceFile;
  const source = "function read(req) {\n  const target = req.query.path;\n  fs.readFile(target);\n}\n";

  const before = parsedScriptParseCount();
  analyseSecurityFlow(fileStub, source, []);
  assert.equal(parsedScriptParseCount() - before, 1, "the fallback parse must be visible to the counter");

  // Supplying the run's shared parse must add no parse of its own.
  const shared = parseScript(fileStub, source);
  const beforeShared = parsedScriptParseCount();
  analyseSecurityFlow(fileStub, source, [], shared?.sourceFile);
  assert.equal(parsedScriptParseCount() - beforeShared, 0, "a threaded shared parse must not reparse");
});

test("parenthesized var function expressions are discovered and measured", () => {
  const parenthesizedVar = [
    "// File overview: parenthesized var function fixture.",
    "var run = (function (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) {",
    "  return a + b + c + d + e + f + g + h;",
    "});",
    "export { run };",
    "",
  ].join("\n");
  const report = analyseProject({ "src/paren.ts": parenthesizedVar });
  assert.equal(report.findings.some((finding) => finding.ruleId === "size.parameter-count" && finding.symbol === "run"), true);
});
