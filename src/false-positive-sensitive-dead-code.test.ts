// Checks which references count as uses of named imports and private methods in a scanned file.
import assert from "node:assert/strict";
import test from "node:test";
import { analyseFixture } from "./test-fixtures.ts";

test("only JSDoc link targets keep a named import in use", () => {
  const report = analyseFixture(`import type { Policy as Retry, See, Café, Caf, Δ, CodeTarget, PlainTarget, Plain, Prefix, Label, Text } from "./retry";
/** Use {@link Retry.attempts | Label}, {@link Café} or {@link PrefixLong}.
 * {@linkcode CodeTarget} and {@linkplain PlainTarget}
 * @see See
 * @see Δ
 * Plain is also mentioned here. An unfinished {@link Plain
 */
export const hint = "{@link Text}";`);
  const unused = report.findings.filter((row) => row.ruleId === "waste.unused-import").map((row) => row.symbol).sort();
  assert.deepEqual(unused, ["Caf", "Label", "Plain", "Prefix", "Text"]);
});

test("JSX uses the factories it compiles to, and only the ones it needs", () => {
  /**
   * Scans one component file for unused imports.
   *
   * @param source - component source
   * @returns names the rule reports
   */
  const unused = (source: string): unknown[] => analyseFixture(source, { fileName: "view.tsx" }).findings
    .filter((row) => row.ruleId === "waste.unused-import").map((row) => row.symbol);
  assert.deepEqual(unused(`import { h, Fragment } from "preact";\nexport const view = () => <><p>text</p></>;`), []);
  assert.deepEqual(unused(`import { h, Fragment, render } from "preact";\nexport const view = () => <p>text</p>;`), ["Fragment", "render"]);
  assert.deepEqual(unused(`import { h } from "preact";\nexport const view = "text";`), ["h"]);
  assert.deepEqual(unused(`/** @jsx jsx */\nimport { jsx, css } from "@emotion/react";\nexport const view = () => <p />;`), ["css"]);
});

test("a parameter can hide an import without hiding type references or uses in other scopes", () => {
  // The template reads the parameter. The other two imports have independent uses outside the shadowed body.
  const report = analyseFixture(`import { format as render, total, type Price } from "./pricing";
import "./setup";
import { round } from "./math";
export interface Rounder { apply(round: number): number; }
export function label(render: string, total: number, Price: Price) { return \`\${render} \${total}\`; }
export const amount = total();`);
  const unused = report.findings.filter((row) => row.ruleId === "waste.unused-import");
  assert.deepEqual(unused.map((row) => row.symbol).sort(), ["render", "round"]);
  assert.match(unused[0]?.remediation ?? "", /side effects/);
});

test("computed method keys use the enclosing scope while member names do not read imports", () => {
  // The first key reads the import before its method can bind a parameter. The second key reads the outer function's parameter.
  const report = analyseFixture(`import { key, local, Label, field, alias, entry } from "./keys";
export const prices = { [key](key: number) { return key; } };
export function make(local: string) { return { [local]() { return 1; } }; }
export type Price = Catalog.Label;
export class Row { field() { return 1; } }
const { entry: value } = prices;
export { value as alias };`);
  const unused = report.findings.filter((row) => row.ruleId === "waste.unused-import");
  assert.deepEqual(unused.map((row) => row.symbol).sort(), ["Label", "alias", "entry", "field", "local"]);
});

test("compound keys, decorators and type heritage use names outside method parameters", () => {
  // The outer parameter hides the imported runtime value, and the arrow parameter hides `hidden` inside the computed key.
  // The type references, decorators and method key still use their imports.
  const report = analyseFixture(`import { makeKey, inject, tag, hidden, runtime, type Shape, type Base, type Models } from "./helpers";
export function make(Shape: number, Base: number, Models: number, runtime: any) {
  interface Derived extends Base, Models.Row {}
  class Row extends runtime implements Shape {
    constructor(@inject() inject: unknown) { super(); }
    @tag() [makeKey()](tag: string, makeKey: string) {}
    [((hidden: string) => hidden)("key")]() {}
  }
  return Row;
}`);
  const unused = report.findings.filter((row) => row.ruleId === "waste.unused-import");
  assert.deepEqual(unused.map((row) => row.symbol).sort(), ["hidden", "runtime"]);
});

test("decorators protect only their own private methods", () => {
  const report = analyseFixture(`class Width {
  @listen(
    "resize"
  )
  private resize() {}
  private unused() {}
}`);
  const unused = report.findings.filter((row) => row.ruleId === "dead-code.unused-private-method");
  assert.deepEqual(unused.map((row) => row.symbol), ["unused"]);
});

test("a private constructor is excluded while an unused private method is reported", () => {
  // Purpose: a `private constructor()` is never called by name, so it stays quiet while its unused sibling still reports.
  const report = analyseFixture("class Registry {\n  private constructor() {}\n  private unused(): number { return 42; }\n}\n");
  const symbols = report.findings
    .filter((finding) => finding.ruleId === "dead-code.unused-private-method")
    .map((finding) => finding.symbol);

  assert.deepEqual(symbols, ["unused"]);
});

test("FP-#48 dead-code.unused-private-method counts method references as usage", () => {
  // Purpose: the audit shape - a private method passed as a bare method reference
  // (`items.map(this.double)`) - is real usage and stays quiet, while the genuinely
  // unused sibling in the same class keeps the rule's coverage proof alive.
  const report = analyseFixture(`export class Doubler {
  run(items: number[]): number[] {
    return items.map(this.double);
  }
  private double(n: number): number {
    return n * 2;
  }
  private tripleUnused(n: number): number {
    return n * 3;
  }
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "dead-code.unused-private-method");
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.symbol, "tripleUnused");
});

test("FP-#48b dead-code.unused-private-method ignores mentions inside comments and strings", () => {
  // Purpose: the rule counts usage against masked code, so a name appearing only in a comment
  // and a string literal is not usage evidence in either the call count or the reference count.
  const report = analyseFixture(`export class Worker {
  run(): void {
    // halver is documented here but never invoked anywhere
    console.log("halver(2) appears only inside this string");
  }
  private halver(n: number): number {
    return n / 2;
  }
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "dead-code.unused-private-method");
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.symbol, "halver");
});

test("FP-#48c dead-code.unused-private-method keeps direct calls quiet", () => {
  // Purpose: existing-behaviour lock-in - a same-file `this.double(n)` call already suppressed
  // the finding before reference counting landed and must keep doing so.
  const report = analyseFixture(`export class Caller {
  run(items: number[]): number[] {
    return items.map((n) => this.double(n));
  }
  private double(n: number): number {
    return n * 2;
  }
}
`);
  assert.equal(report.findings.some((entry) => entry.ruleId === "dead-code.unused-private-method"), false);
});

test("FP-#48d dead-code.unused-private-method ignores unrelated receivers sharing the name", () => {
  // Purpose: reference-count usage evidence requires a `this` receiver, so a property access on an
  // unrelated object (`settings.refresh`) must not mask the genuinely unused private `refresh`.
  const report = analyseFixture(`export class Cache {
  run(settings: { refresh: boolean }): boolean {
    return settings.refresh;
  }
  private refresh(): number {
    return 1;
  }
}
`);
  const findings = report.findings.filter((entry) => entry.ruleId === "dead-code.unused-private-method");
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.symbol, "refresh");
});
