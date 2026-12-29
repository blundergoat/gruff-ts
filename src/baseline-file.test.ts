// Tests how users generate, apply, and migrate reviews in gruff-baseline.json.
//
// Moving a finding to another line keeps its review. A new occurrence and any sensitive finding stay visible.
// The upgrade cases protect the earlier review file if regeneration or migration cannot read it.
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, linkSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { applyBaseline, baselineReviewDiagnostics, migrateBaseline, requireOverwritableDefaultPath, writeBaseline } from "./baseline-file.ts";
import { baselineSubject, classFieldSpans, computeIdentityFor, declarationPositionFromSpans, findingIdentities, normaliseMeasuredValues } from "./baseline-identity.ts";
import { applyBaselineOptions } from "./baseline-options.ts";
import { parseScript } from "./parsed-script.ts";
import { analyseProject, REPO_ROOT } from "./test-fixtures.ts";
import type { AnalysisOptions, Finding } from "./types.ts";

// The digests the family case file pins for other ports; reproducing them is the only proof the rule is one rule.
const ORACLE_PINS = [
  { toolLanguage: "rs", ruleId: "docs.missing-readme", path: "src/widget.rs", subject: "process#1", identity: "aff839f0cf33b11e" },
  { toolLanguage: "rs", ruleId: "docs.missing-readme", path: "src/widget.rs", subject: "process#2", identity: "4ab8dc0e1ec4b969" },
  { toolLanguage: "rs", ruleId: "docs.missing-readme", path: "src/widget.rs", subject: "File has no module documentation", identity: "bdb4503a37614a4f" },
  { toolLanguage: "ts", ruleId: "docs.missing-readme", path: "src/widget.rs", subject: "process#1", identity: "caa4bb2431af313d" },
  { toolLanguage: "rs", ruleId: "docs.missing-readme", path: "src/gadget.rs", subject: "process#1", identity: "8f717ea2d0f8af15" },
];

test("identity matches the family oracle", () => {
  for (const pin of ORACLE_PINS) {
    assert.equal(computeIdentityFor(pin.toolLanguage, pin.ruleId, pin.path, pin.subject), pin.identity, `identity for ${pin.toolLanguage} ${pin.subject}`);
  }
});

test("measured values never enter a symbol-less identity", () => {
  assert.equal(normaliseMeasuredValues("File has 1010 lines (limit 1000)"), "File has # lines (limit #)");
  assert.equal(normaliseMeasuredValues("12.5% over 1,234 lines in v0.5.2"), "#% over # lines in v#");
  assert.equal(normaliseMeasuredValues("File has no module documentation"), "File has no module documentation");
});

// A symbol the ordinal separator makes ambiguous is a property of the scanned code, not a failure of the tool.
// gruff-ts used to throw here, uncaught, so one Angular test named after a GitHub issue ended the whole run with
// no output at all. The finding must survive without an identity, exactly as a sensitive finding does.
test("a finding whose own text cannot name it is reported without an identity, and does not end the run", () => {
  const unnameableSymbol = finding({ symbol: "should allow lookahead binding on second pass #35118" });
  const noSymbolNoMessage = finding({ symbol: "", message: "" });

  assert.deepEqual(findingIdentities([unnameableSymbol]), [undefined]);
  assert.deepEqual(findingIdentities([noSymbolNoMessage]), [undefined]);

  // The unnameable finding must not cost its neighbours their identities either.
  const named = finding({ symbol: "process" });
  const identities = findingIdentities([unnameableSymbol, named]);

  assert.equal(identities[0], undefined);
  assert.equal(identities[1]?.subject, "process#1");
});

// The declaration ordinal is this module's own invariant: it ranks a symbol this module already accepted, so
// losing it is a defect here rather than anything the scanned project did. Keeping that one case fatal is why the
// repair above is a narrow return rather than a blanket catch, which would have hidden this contract breaking.
test("a symbol accepted without a declaration ordinal still throws, because that is this module's own defect", () => {
  assert.throws(
    () => baselineSubject(finding({ symbol: "process" }), 0),
    /without a declaration ordinal/u,
  );
});

test("a generated baseline stores one line-free row per identity", () => {
  withProject((dir) => {
    const path = join(dir, "baseline.json");
    writeBaseline(path, [finding()]);
    const document = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;

    assert.equal(document.schemaVersion, "gruff.baseline.v4");
    assert.equal(document.toolLanguage, "ts");
    assert.deepEqual(document.occurrences, [
      { identity: computeIdentityFor("ts", "naming.short", "src/app.ts", "process#1"), count: 1, ruleId: "naming.short", path: "src/app.ts", subject: "process#1" },
    ]);
  });
});

test("a line-shifted finding stays hidden and a new sibling does not", () => {
  withProject((dir) => {
    const path = join(dir, "baseline.json");
    writeBaseline(path, [finding()]);

    const sibling = finding({ symbol: "other", line: 400 });
    const application = applyBaseline(path, [finding({ line: 300 }), sibling]);

    assert.deepEqual(application.findings, [sibling]);
    assert.equal(application.counts.unchanged, 1);
    assert.equal(application.counts.new, 1);
  });
});

// The ordinal counts every same-named declaration the parser saw, not only the ones that warned. Ranking findings
// alone gave the reviewed second `process` ordinal 1 while the first was clean; the day the first started warning it
// took ordinal 1 and the stored review, and the reviewed one came back as new.
// Stable contract: a stored review stays on its own declaration whatever the other declarations' findings do.
test("an earlier same-named declaration that starts warning does not inherit the later one's review", () => {
  withProject((dir) => {
    const path = join(dir, "baseline.json");
    const spansBefore = new Map([["src/app.ts", [{ name: "process", startLine: 2, endLine: 2 }, { name: "process", startLine: 3, endLine: 3 }]]]);
    writeBaseline(path, [finding({ line: 3 })], declarationPositionFromSpans(spansBefore));
    const document = JSON.parse(readFileSync(path, "utf8")) as { occurrences: Array<{ subject: string }> };
    assert.deepEqual(document.occurrences.map((entry) => entry.subject), ["process#2"]);

    // Removing the comment above the first declaration moves both up a line and makes the first one warn.
    const spansAfter = new Map([["src/app.ts", [{ name: "process", startLine: 1, endLine: 1 }, { name: "process", startLine: 2, endLine: 2 }]]]);
    const earlier = finding({ line: 1 });
    const reviewed = finding({ line: 2 });
    const application = applyBaseline(path, [earlier, reviewed], declarationPositionFromSpans(spansAfter));

    assert.deepEqual(application.findings, [earlier]);
    assert.equal(application.counts.unchanged, 1);
    assert.equal(application.counts.new, 1);
  });
});

// Fastify's header and parameter warning both belong to routeHandler. Dropping the rationale warning used to reopen the parameter review.
test("excluding or satisfying the rationale check keeps the reviewed parameter on its declaration", () => {
  withProject((dir) => {
    const path = join(dir, "baseline.json");
    const resolve = declarationPositionFromSpans(new Map([["src/app.ts", [{ name: "routeHandler", startLine: 460, endLine: 590 }]]]));
    const header = { pillar: "documentation" as const, symbol: "routeHandler", line: 459 };
    const rationale = finding({ ...header, ruleId: "docs.missing-why-for-complex-code" });
    const parameter = finding({ ...header, ruleId: "docs.missing-param-tag" });
    writeBaseline(path, [rationale, parameter], resolve);

    const excluded = applyBaseline(path, [parameter], resolve, false);
    assert.deepEqual(excluded.findings, []);
    assert.deepEqual(excluded.resolved, []);
    const explained = applyBaseline(path, [parameter], resolve);
    assert.deepEqual(explained.findings, []);
    assert.deepEqual(explained.resolved.map((entry) => entry.ruleId), [rationale.ruleId]);
  });
});

// Two declarations really do need two slots. Only the second result was reviewed before the first started warning.
test("a new result warning on the first namesake cannot spend the second declaration's review", () => {
  withProject((dir) => {
    const path = join(dir, "baseline.json");
    const resolve = declarationPositionFromSpans(new Map([["src/app.ts", [
      { name: "process", startLine: 2, endLine: 20 },
      { name: "process", startLine: 23, endLine: 24 },
    ]]]));
    const rationale = finding({ ruleId: "docs.missing-why-for-complex-code", pillar: "documentation", line: 1 });
    const first = finding({ ruleId: "docs.missing-return-tag", pillar: "documentation", line: 1 });
    const second = finding({ ruleId: first.ruleId, pillar: first.pillar, line: 22 });
    writeBaseline(path, [rationale, second], resolve);

    const replay = applyBaseline(path, [first, second], resolve);
    assert.deepEqual(replay.findings, [first]);
    assert.equal(replay.counts.unchanged, 1);
  });
});

// 0.8.0 saved route#2 both for a lone function with a leading comment and for a second method.
// Invariant: neither may inherit a review after filtering. Write both kinds of rows to a temporary file.
test("the same v3 review cannot hide either possible owner, even after filtering", () => {
  withProject((dir) => {
    const path = join(dir, "original.json");
    const parameter = { identity: "7881df8e7595db2d", count: 1, ruleId: "docs.missing-param-tag", path: "route.js", subject: "route#2" };
    const rationale = { identity: "c7389986a5f3d634", count: 1, ruleId: "docs.missing-why-for-complex-code", path: "route.js", subject: "route#1" };
    const both = routeWarnings(false, true).filter((item) => item.ruleId === parameter.ruleId);
    assert.deepEqual(both.map((item) => item.line), [1, 22]);

    for (const rows of [[parameter, rationale], [parameter], [{ identity: parameter.identity, count: 1 }]]) {
      writeFileSync(path, JSON.stringify({ schemaVersion: "gruff.baseline.v3", toolLanguage: "ts", occurrences: rows }));
      assert.deepEqual(applyBaseline(path, both).statuses, ["new", "new"]);
      assert.deepEqual(applyBaseline(path, both.slice(1)).statuses, ["new"]);
      assert.deepEqual(applyBaseline(path, both.slice(0, 1)).resolved, []);
    }
  });
});

// The old file may combine unaffected, ambiguous and edited rows. A label must never override
// the live owner or claim an uncertain review was fixed. The fixture writes only to a temporary directory.
test("v3 preserves file and first-declaration counts while later ranks and leading-comment rules require review", () => {
  withProject((dir) => {
    const path = join(dir, "gruff-baseline.json");
    const file = finding({ symbol: "", message: "File has 1200 lines" });
    const first = finding({ line: 2 });
    const later = finding({ line: 23 });
    const comments = LEADING_COMMENT_RULES.map((ruleId) => finding({ ruleId, line: 2 }));
    const findings = [file, first, later, ...comments];
    const rows = findingIdentities(findings).map((named, index) => ({
      identity: named?.identity, count: 2, subject: named?.subject, path: "src/app.ts", ruleId: findings[index]?.ruleId,
    }));
    const header = { schemaVersion: "gruff.baseline.v3", toolLanguage: "ts" };
    writeFileSync(path, JSON.stringify({ ...header, occurrences: rows }));

    const result = applyBaseline(path, findings);
    assert.deepEqual(result.statuses, ["unchanged", "unchanged", "new", ...comments.map(() => "new")]);
    assert.deepEqual(result.resolved.map((row) => [row.subject, row.count]), [["File has # lines", 1], ["process#1", 1]]);
    const diagnostics = baselineReviewDiagnostics(result.unverified, result.findings, "scan");
    assert.equal(diagnostics.length, 1);
    assert.equal(diagnostics[0]?.invalidatesRun, false);
    assert.match(diagnostics[0]?.message ?? "", /for 10 TypeScript v3/);
    const clean = applyBaseline(path, []);
    assert.equal(clean.counts.absent, 4);
    // With no finding left, the warning must not send the user looking for one.
    const [notice] = baselineReviewDiagnostics(clean.unverified, clean.findings, "scan");
    assert.match(notice?.message ?? "", /^10 TypeScript v3 review\(s\) match no current finding\. There is nothing to review/);

    // Even plausible labels on the wrong digest cannot convert an older review to a first declaration.
    const relabelled = rows.map((row) => ({ ...row, subject: "process#1", ruleId: first.ruleId }));
    writeFileSync(path, JSON.stringify({ ...header, occurrences: relabelled }));
    assert.deepEqual(applyBaseline(path, findings).statuses, result.statuses);
    assert.equal(applyBaseline(path, []).counts.absent, 2);
  });
});

// Replay the two real input shapes against the same edited file. Checking the number of warnings
// would miss a reader that spent one review on the wrong declaration.
test("a corrected save keeps the original parameter review when a namesake starts warning", () => {
  withProject((dir) => {
    const both = routeWarnings(false, true).filter((item) => item.ruleId === "docs.missing-param-tag");
    for (const [history, expectedLine] of [[routeWarnings(false, false), 22], [routeWarnings(true, true), 1]] as const) {
      const path = join(dir, "saved.json");
      assert.deepEqual(history.map((item) => item.ruleId).sort(), ["docs.missing-param-tag", "docs.missing-why-for-complex-code"]);
      writeBaseline(path, history);
      assert.deepEqual(applyBaseline(path, both).findings.map((item) => item.line), [expectedLine]);
    }
  });
});

// Each of these rules points at the comment above a function, so each could take a declaration slot of its own.
const LEADING_COMMENT_RULES = [
  "docs.missing-error-behavior-doc",
  "docs.missing-invariant-doc",
  "docs.missing-side-effect-doc",
  "docs.missing-why-for-complex-code",
];

// A decorator, or a second doc block, puts the start of the method above the comment that belongs to it.
// Stable contract: every warning about one method carries that method's rank.
test("warnings on a leading comment rank with their own method, whatever sits above the comment", () => {
  const rules = [...LEADING_COMMENT_RULES, "size.parameter-count"];
  const branches = [..."abcdefghijklmnop"].map((value) => `    if (key === "${value}") return ["${value}"];`);
  const load = ["  load(key, b, c, d, e, f, g, h) {", "    if (!key) throw new Error(h);", "    writeFileSync(key, b);", ...branches, "    return [b, c, d, e, f, g].sort();", "  }"];
  const [line, block] = ["// Loads the stored rows.", "/** Loads the stored rows. */"];
  for (const header of [[line], ["@Bound()", line], ["@Bound()", block], ["/** Row helpers. */", block]]) {
    const method = [...header.map((text) => `  ${text}`), ...load];
    const source = ['import { writeFileSync } from "node:fs";', "class First {", ...method, "}", "class Second {", ...method, "}"].join("\n");
    const { findings } = analyseProject({ "rows.ts": source }, {
      config: { rules: Object.fromEntries(rules.map((ruleId) => [ruleId, { enabled: true }])) },
      execution: { securityProfile: false, includeRules: rules, excludeRules: [], includePillars: [], excludePillars: [] },
    });
    const ranks = rules.map((ruleId) => [ruleId, ...findings.filter((item) => item.ruleId === ruleId).map((item) => item.baselineSubject)]);
    assert.deepEqual(ranks, rules.map((ruleId) => [ruleId, "load#1", "load#2"]), header.join(" "));
  }
});

// Default rules only. The comment above a lone function used to be saved as load#1 and its parameters as load#2,
// so a second load inherited the parameter review once the first was fixed.
test("a reviewed function that throws neither hides a namesake nor loses its review when documented", () => {
  withProject((dir) => {
    const path = join(dir, "saved.json");
    // Scan one source text under the default rules and return its parameter-count findings.
    const scan = (source: string) => analyseProject({ "rows.ts": source }).findings.filter((item) => item.ruleId === "size.parameter-count");
    const body = '{ if (!a) throw new Error("missing row"); return [a, b, c, d, e, f, g, h]; }';
    const wide = `load(a, b, c, d, e, f, g, h) ${body}`;
    writeBaseline(path, analyseProject({ "rows.ts": `// Loads one row.\nfunction ${wide}\n` }).findings);

    const documented = scan(`/** Loads one row.\n * @throws {Error} When the row is missing.\n */\nfunction ${wide}\n`);
    assert.deepEqual(applyBaseline(path, documented).statuses, ["unchanged"]);
    const namesake = scan(`// Loads one row.\nfunction load(a) { return a; }\nclass Other {\n  ${wide}\n}\n`);
    assert.deepEqual(applyBaseline(path, namesake).statuses, ["new"]);
  });
});

// One documented and one summary-only `load`, as a class field and as a function. Only the summary-only one warns.
// Returns the parameter warnings, in source order.
function loadWarnings(isFieldDocumented: boolean): Finding[] {
  const [bare, full] = ["/** Loads the rows. */", "/**\n * Loads the rows.\n * @param id Row id.\n * @returns The rows.\n */"];
  const [field, callable] = isFieldDocumented ? [full, bare] : [bare, full];
  const source = `class Store {\n${field}\nload = (id) => { return id; };\n}\n${callable}\nfunction load(id) { return id; }\n`;
  return analyseProject({ "rows.js": source }).findings.filter((item) => item.ruleId === "docs.missing-param-tag");
}

// A function kept in a class field had no recorded position, so a review of `function load` also hid the field's own warning.
test("a review of a function never hides the same warning on a class field with its name", () => {
  withProject((dir) => {
    const path = join(dir, "saved.json");
    const [reviewed, introduced] = [loadWarnings(true), loadWarnings(false)];
    assert.deepEqual([reviewed.length, introduced.length], [1, 1]);
    writeBaseline(path, reviewed);
    assert.deepEqual(applyBaseline(path, reviewed).statuses, ["unchanged"]);
    assert.deepEqual(applyBaseline(path, introduced).statuses, ["new"]);
  });
});

// 0.8.0 saved the function as load#1, the position the class field holds now. This writes such a file, whose review
// must stay unmatched because it names either one.
test("a v3 review of a name that a class field shares needs checking again", () => {
  withProject((dir) => {
    const path = join(dir, "original.json");
    const row = { identity: computeIdentityFor("ts", "docs.missing-param-tag", "rows.js", "load#1"), count: 1, ruleId: "docs.missing-param-tag", path: "rows.js", subject: "load#1" };
    writeFileSync(path, JSON.stringify({ schemaVersion: "gruff.baseline.v3", toolLanguage: "ts", occurrences: [row] }));
    const older = applyBaseline(path, loadWarnings(false));
    assert.deepEqual([older.statuses, older.unverified.length, older.counts.absent], [["new"], 1, 0]);
    // The clean field has the first position, so the function's warning has another number. A hook must still mention the review.
    const renumbered = applyBaseline(path, loadWarnings(true), undefined, false);
    assert.deepEqual([renumbered.statuses, baselineReviewDiagnostics(renumbered.unverified, renumbered.findings, "edit").length], [["new"], 1]);
    // With no warning left on either one, the review is resolved whichever it was.
    assert.equal(applyBaseline(path, []).counts.absent, 1);
  });
});

// The other rules can scan a long generated call chain, so this search must not be the first to run out of stack.
test("the search for class fields does not depend on how deeply the source nests", () => {
  const source = `class Store {\n  load = (id) => id;\n}\nstart()${".then()".repeat(20_000)};\n`;
  const parsed = parseScript({ displayPath: "rows.js", isScript: true }, source);
  assert.ok(parsed);
  assert.deepEqual(classFieldSpans(parsed.sourceFile, parsed).map((span) => span.name), ["load"]);
});

// Fixing a warning on `const cb` used to renumber the functions named cb, so the next one took over a saved review.
// This writes reviews in both formats and checks that each function must keep its own.
test("fixing a variable's warning leaves the reviews of same-named functions in place", () => {
  withProject((dir) => {
    const path = join(dir, "saved.json");
    const wide = "a, b, c, d, e, f, g, h";
    // Scans one variable and two functions named cb. A function warns only when its parameter list is the wide one.
    // Returns the findings on cb.
    const rows = (name: string, first: string, second: string) => analyseProject({
      "rows.js": `function total() {\n  const ${name} = 3;\n  return ${name};\n}\nfunction cb(${first}) { return first; }\nclass Other {\n  cb(${second}) { return first; }\n}\n`,
    }).findings.filter((item) => ["size.parameter-count", "naming.short-variable"].includes(item.ruleId) && item.symbol === "cb");
    const saved = rows("cb", wide, "first");
    assert.deepEqual(saved.map((item) => item.baselineSubject).sort(), ["cb#1", "cb#3"]);
    writeBaseline(path, saved);
    assert.deepEqual(applyBaseline(path, rows("count", "first", wide)).statuses, ["new"]);
    assert.deepEqual(applyBaseline(path, rows("count", wide, "first")).statuses, ["unchanged"]);

    // In v3 the variable came first, so its saved cb#1 is neither the function now numbered cb#1 nor a fixed warning.
    const entry = { ruleId: "naming.short-variable", path: "rows.js", subject: "cb#1" };
    const occurrence = { ...entry, identity: computeIdentityFor("ts", entry.ruleId, entry.path, entry.subject), count: 1 };
    writeFileSync(path, JSON.stringify({ schemaVersion: "gruff.baseline.v3", toolLanguage: "ts", occurrences: [occurrence] }));
    const older = applyBaseline(path, saved);
    assert.deepEqual([older.statuses, older.unverified.length, older.counts.absent], [["new", "new"], 1, 0]);
  });
});

// Build the two histories with the analyser so filtered views reuse the identities assigned before selection.
// Returns only the tag and rationale warnings, in source order.
function routeWarnings(documentFirst: boolean, addMethod: boolean): Finding[] {
  const tag = "docs.missing-param-tag";
  const why = "docs.missing-why-for-complex-code";
  const header = documentFirst ? "/** Routes known states to stable output.\n * @param value Incoming state.\n */" : "// Routes known states to stable output.";
  const branches = [..."abcdefghijklmnop"].map((value) => `  if (value === "${value}") return "${value}";`);
  const method = ["class Other {", "  /** Routes the incoming request to its destination. */", "  route(other) { return other; }", "}"];
  const source = [header, "function route(value) {", ...branches, "  return value;", "}", ...(addMethod ? method : [])].join("\n");
  const report = analyseProject({ "route.js": source }, {
    config: { rules: { [why]: { enabled: true } } },
    execution: { securityProfile: false, includeRules: [why, tag], excludeRules: [], includePillars: [], excludePillars: [] },
  });
  assert.deepEqual(report.diagnostics, []);
  return report.findings;
}

// A later consumer handed a filtered subset (inline suppressions removed, one hook view) must not re-rank it: the
// identity the analyser stamped over the whole scan is reused, and two findings on it count instead of colliding.
// Stable contract: a stamped identity and subject pass through unchanged, so filtering never moves an ordinal.
test("a finding the analyser already named keeps that identity in every later consumer", () => {
  const stamped = { ...finding({ line: 40 }), baselineIdentity: "abcdef0123456789", baselineSubject: "process#2" };
  const sameDeclaration = { ...finding({ line: 41 }), baselineIdentity: "abcdef0123456789", baselineSubject: "process#2" };
  const identities = findingIdentities([stamped, sameDeclaration]);

  assert.deepEqual(identities.map((named) => named?.subject), ["process#2", "process#2"]);
  assert.equal(identities[0]?.identity, "abcdef0123456789");
  assert.equal(identities[0]?.declarationKey, identities[1]?.declarationKey);
});

test("a second occurrence beyond the reviewed count is new and the lowest line is spent", () => {
  withProject((dir) => {
    const path = join(dir, "baseline.json");
    writeBaseline(path, [finding({ symbol: "", message: "Function has 12 parameters", line: 10 })]);

    // The run is supplied out of order, so a port spending the count in scan order would hide the wrong occurrence.
    const later = finding({ symbol: "", message: "Function has 12 parameters", line: 90 });
    const earlier = finding({ symbol: "", message: "Function has 12 parameters", line: 10 });
    const application = applyBaseline(path, [later, earlier]);

    assert.equal(application.counts.unchanged, 1);
    assert.deepEqual(application.findings, [later]);
  });
});

test("a measured file-level finding survives the file growing", () => {
  withProject((dir) => {
    const path = join(dir, "baseline.json");
    writeBaseline(path, [finding({ symbol: "", message: "File has 1010 lines (limit 1000)", line: 1 })]);

    const application = applyBaseline(path, [finding({ symbol: "", message: "File has 1200 lines (limit 1000)", line: 1 })]);

    assert.equal(application.findings.length, 0);
    assert.equal(application.counts.unchanged, 1);
    assert.equal(application.counts.collision, 0);
  });
});

test("a sensitive finding is never stored and never hidden", () => {
  withProject((dir) => {
    const path = join(dir, "baseline.json");
    const secret = finding({ ruleId: "sensitive-data.aws-access-key", pillar: "sensitive-data", symbol: "", message: "Possible secret" });
    writeBaseline(path, [secret]);
    const document = JSON.parse(readFileSync(path, "utf8")) as { occurrences: unknown[]; sensitive: { counts: { total: number } } };

    assert.deepEqual(document.occurrences, []);
    assert.equal(document.sensitive.counts.total, 1);

    const application = applyBaseline(path, [secret]);

    assert.deepEqual(application.findings, [secret]);
    assert.equal(application.counts.notEligible, 1);
  });
});

test("a baseline written by another port is refused", () => {
  withProject((dir) => {
    const path = join(dir, "baseline.json");
    writeBaseline(path, [finding()]);
    const document = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
    // Another tool can also use a format this version does not know. Its writer still explains the refusal best.
    for (const schemaVersion of ["gruff.baseline.v3", "gruff.baseline.v4", "gruff.baseline.v5"]) {
      const bytes = JSON.stringify({ ...document, schemaVersion, toolLanguage: "go" });
      writeFileSync(path, bytes);

      // Only a save can replace the file, so only its refusal offers --force.
      assert.throws(() => applyBaseline(path, [finding()]), (error: Error) => /written by gruff-go.*separate filename/u.test(error.message) && !error.message.includes("--force"));
      const save = spawnSync("bash", [join(REPO_ROOT, "bin/gruff-ts"), "analyse", ".", "--no-config", "--generate-baseline=baseline.json"], { cwd: dir, encoding: "utf8" });
      assert.equal(save.status, 2, save.stdout);
      assert.match(`${save.stdout}${save.stderr}`, /written by gruff-go.*separate filename.*--force/u);
      assert.equal(readFileSync(path, "utf8"), bytes);
    }
  });
});

test("a row that could expire or leak fails the file", () => {
  withProject((dir) => {
    const path = join(dir, "baseline.json");
    writeFileSync(path, JSON.stringify({ schemaVersion: "gruff.baseline.v3", toolLanguage: "ts", occurrences: [{ identity: "0".repeat(16), count: 1, line: 12 }] }));

    assert.throws(() => applyBaseline(path, []), /forbidden key "line"/u);
  });
});

test("a 0.5 baseline fails closed and names the migration command", () => {
  withProject((dir) => {
    writeLegacyInput(dir);

    assert.throws(() => applyBaseline(join(dir, "legacy.json"), [finding()]), /--migrate-baseline/u);
  });
});

// Writes a malformed default baseline in a temporary project and checks that the generation guard preserves it.
// Invariant: an existing unreadable default is protected unless force is explicit.
test("an unreadable default baseline is refused without force", () => {
  withProject((dir) => {
    const path = join(dir, "gruff-baseline.json");
    const original = "{damaged baseline";
    writeFileSync(path, original);
    assert.throws(() => requireOverwritableDefaultPath(path, false), /destroy the retreat path/u);
    assert.equal(readFileSync(path, "utf8"), original);
    assert.doesNotThrow(() => requireOverwritableDefaultPath(path, true));
  });
});

// Git can store a link to a device under this name, and reading one may never end. The null device stands in for an endless one.
test("a default baseline that links to a device counts as missing", { skip: process.platform === "win32" }, () => {
  withProject((dir) => {
    symlinkSync("/dev/null", join(dir, "gruff-baseline.json"));
    const findings = [finding()];
    const options: AnalysisOptions = {
      paths: ["."], shouldSkipConfig: true, format: "json", failOn: "none", shouldIncludeIgnored: false, changedScope: "symbol", shouldSkipBaseline: false,
    };
    assert.deepEqual(applyBaselineOptions(dir, options, findings), { findings, diagnostics: [] });
  });
});

test("migration carries reviews forward and leaves its input byte-identical", () => {
  withProject((dir) => {
    const original = writeLegacyInput(dir);
    const outputPath = join(dir, "migrated.json");

    const migration = migrateBaseline(join(dir, "legacy.json"), outputPath, [finding(), finding({ symbol: "unreviewed", line: 400 })]);
    const migrated = JSON.parse(readFileSync(outputPath, "utf8")) as { schemaVersion: string; occurrences: Array<{ identity: string }> };
    assert.equal(migrated.schemaVersion, "gruff.baseline.v4");

    assert.equal(migration.accepted, 1);
    // The 0.5 digest named a line and this one does not, so the migration re-identifies rather than translates.
    assert.equal(migrated.occurrences[0]?.identity, computeIdentityFor("ts", "naming.short", "src/app.ts", "process#1"));
    assert.deepEqual(readFileSync(join(dir, "legacy.json")), original);
  });
});

test("migration refuses to write over its own input", () => {
  withProject((dir) => {
    const original = writeLegacyInput(dir);
    const inputPath = join(dir, "legacy.json");

    assert.throws(() => migrateBaseline(inputPath, inputPath, [finding()]), /different file/u);
    assert.deepEqual(readFileSync(inputPath), original);
  });
});

test("a 0.5 input naming two row containers is refused, and its bytes are left alone", () => {
  withProject((dir) => {
    const inputPath = join(dir, "legacy.json");
    const ambiguous = Buffer.from(`${JSON.stringify({ schemaVersion: "gruff.baseline.v1", entries: [], findings: [] }, null, 2)}\n`);
    writeFileSync(inputPath, ambiguous);

    assert.throws(() => migrateBaseline(inputPath, join(dir, "migrated.json"), [finding()]), /more than one row container/u);
    assert.deepEqual(readFileSync(inputPath), ambiguous);
    // A refused migration writes nothing, so the user is not left with a half-migrated second file.
    assert.equal(existsSync(join(dir, "migrated.json")), false);
  });
});

test("an output hard-linked to the input is refused, because it is the same inode under another name", () => {
  withProject((dir) => {
    const original = writeLegacyInput(dir);
    const outputPath = join(dir, "hard-link.json");
    linkSync(join(dir, "legacy.json"), outputPath);

    assert.throws(() => migrateBaseline(join(dir, "legacy.json"), outputPath, [finding()]), /different file/u);
    assert.deepEqual(readFileSync(join(dir, "legacy.json")), original);
  });
});

test("a baseline only ever removes reviewed findings from the score and the exit code", () => {
  withProject((dir) => {
    const path = join(dir, "baseline.json");
    const reviewed = finding();
    const fresh = finding({ symbol: "other", line: 400 });
    const secret = finding({ ruleId: "sensitive-data.aws-access-key", pillar: "sensitive-data", symbol: "", message: "Possible secret" });
    writeBaseline(path, [reviewed, secret]);

    const application = applyBaseline(path, [reviewed, fresh, secret]);

    // Only the reviewed finding leaves the gated set; the new one and the secret still fail the run.
    assert.deepEqual(application.findings, [fresh, secret]);
    assert.equal(application.counts.unchanged, 1);
    assert.equal(application.counts.new, 1);
    assert.equal(application.counts.notEligible, 1);
  });
});

test("a generate at the default path keeps the retreat copy unless the user forces it", () => {
  withProject((dir) => {
    const defaultPath = join(dir, "gruff-baseline.json");
    const legacyBytes = Buffer.from(JSON.stringify({ schemaVersion: "gruff.baseline.v1", entries: [] }));

    // An empty project has nothing to protect.
    requireOverwritableDefaultPath(defaultPath, false);

    writeFileSync(defaultPath, legacyBytes);
    assert.throws(() => requireOverwritableDefaultPath(defaultPath, false), /--force/u);
    // The refusal is not a write: the retreat copy is exactly as the user left it.
    assert.deepEqual(readFileSync(defaultPath), legacyBytes);
    // The destructive case stays available and stays explicit.
    requireOverwritableDefaultPath(defaultPath, true);

    // The replacement is a current file, so its next refresh needs no force.
    writeBaseline(defaultPath, [finding()]);
    requireOverwritableDefaultPath(defaultPath, false);
  });
});

test("a written baseline carries no sentinel, raw, partial, hashed or encoded", () => {
  withProject((dir) => {
    // A synthetic AWS-shaped literal, not a live credential; it exists to be searched for.
    const sentinel = `AKIA${"IOSFODNN7EXAMPLE"}`;
    const secret = finding({
      ruleId: "sensitive-data.aws-access-key",
      pillar: "sensitive-data",
      symbol: "",
      message: `possible AWS access key ${sentinel} in a literal`,
    });
    const path = join(dir, "gruff-baseline.json");
    writeBaseline(path, [secret]);
    const written = readFileSync(path, "utf8");

    for (const [name, form] of Object.entries(sentinelForms(sentinel))) {
      assert.equal(written.includes(form), false, `the written baseline carries the ${name} form of the sentinel`);
    }
    // What it does carry is a count, which is what makes the secret auditable without naming it.
    assert.equal(written.includes('"sensitive-data.aws-access-key": 1'), true);
  });
});

test("requireOverwritableDefaultPath rejects uppercase legacy baseline filenames", () => {
  withProject((dir) => {
    const legacyPath = join(dir, "GRUFF-BASELINE.JSON");
    writeFileSync(legacyPath, JSON.stringify({ schemaVersion: "gruff.baseline.v1", entries: [] }));
    assert.throws(() => requireOverwritableDefaultPath(legacyPath, false), /retreat path/);
  });
});

test("declarationPositionFromSpans selects the innermost enclosing span for nested declarations", () => {
  const resolver = declarationPositionFromSpans(new Map([
    ["src/app.ts", [
      { name: "work", startLine: 1, endLine: 20 },
      { name: "work", startLine: 8, endLine: 12 },
    ]],
  ]));
  assert.equal(
    resolver(finding({ ruleId: "size.function-length", message: "Function `work` is long.", line: 10, pillar: "size", symbol: "work" })),
    8,
  );
});

test("same-line same-named declarations receive distinct baseline ordinals", () => {
  const resolver = declarationPositionFromSpans(new Map([
    ["src/app.ts", [
      { name: "helper", startLine: 1, endLine: 1, startColumn: 1, endColumn: 30 },
      { name: "helper", startLine: 1, endLine: 1, startColumn: 35, endColumn: 65 },
    ]],
  ]));
  const first = finding({ symbol: "helper", line: 1, column: 10 });
  const second = finding({ symbol: "helper", line: 1, column: 45 });
  const identities = findingIdentities([first, second], resolver);

  assert.deepEqual(identities.map((entry) => entry?.subject), ["helper#1", "helper#2"]);
  assert.notEqual(identities[0]?.identity, identities[1]?.identity);
  assert.notEqual(identities[0]?.declarationKey, identities[1]?.declarationKey);

  const endToEnd = analyseProject({
    "src/same-line.ts": "// File overview: same-line declarations.\nexport const pair = [{ helper: () => 1 }, { helper: (one: number, two: number, three: number, four: number, five: number, six: number, seven: number, eight: number) => {\n  return one + two + three + four + five + six + seven + eight;\n} }];\n",
  });
  const paramFindings = endToEnd.findings.filter((entry) => entry.symbol === "helper" && entry.ruleId === "size.parameter-count");
  assert.deepEqual(paramFindings.map((entry) => entry.baselineSubject), ["helper#2"]);
});

// Fixture purpose: column precision applies only between same-named declarations on one line.
// Stable contract: a lone declaration, or a finding outside every span, keeps a line-only ordinal no matter which column a rule reports.
test("columns never split ordinals for findings outside spans or for a lone declaration", () => {
  const resolver = declarationPositionFromSpans(new Map([["src/app.ts", [{ name: "solo", startLine: 5, endLine: 9 }]]]));
  const outsideFirst = finding({ ruleId: "naming.short", symbol: "Widget", line: 3, column: 1 });
  const outsideSecond = finding({ ruleId: "docs.missing-jsdoc", symbol: "Widget", line: 3, column: 14 });
  const insideFirst = finding({ ruleId: "naming.short", symbol: "solo", line: 5, column: 1 });
  const insideSecond = finding({ ruleId: "size.parameter-count", symbol: "solo", line: 5, column: 14 });
  const identities = findingIdentities([outsideFirst, outsideSecond, insideFirst, insideSecond], resolver);

  assert.deepEqual(identities.map((entry) => entry?.subject), ["Widget#1", "Widget#1", "solo#1", "solo#1"]);
});

// Fixture purpose: verifies deterministic legacy baseline migration with exact-line tiebreaking and non-starving bipartite matching.
// Side effects: writes and removes temporary baseline JSON files inside withProject.
test("legacy migration prefers exact legacy line matches and solves complementary partial rows without starvation", () => {
  withProject((dir) => {
    const exactLineLegacy = join(dir, "exact-line.json");
    const exactLineOutput = join(dir, "exact-line-v4.json");
    writeFileSync(
      exactLineLegacy,
      JSON.stringify({
        schemaVersion: "gruff.baseline.v1",
        entries: [{ ruleId: "naming.short", filePath: "src/app.ts", line: 50, symbol: "process", message: "naming.short message" }],
      }),
    );
    const earlier = finding({ symbol: "process", line: 10 });
    const exactMatch = finding({ symbol: "process", line: 50 });
    const spans = new Map([["src/app.ts", [{ name: "process", startLine: 10, endLine: 12 }, { name: "process", startLine: 50, endLine: 52 }]]]);
    const exactMigration = migrateBaseline(exactLineLegacy, exactLineOutput, [earlier, exactMatch], declarationPositionFromSpans(spans));
    assert.equal(exactMigration.accepted, 1);
    const exactDoc = JSON.parse(readFileSync(exactLineOutput, "utf8")) as { occurrences: Array<{ subject: string }> };
    assert.deepEqual(exactDoc.occurrences.map((entry) => entry.subject), ["process#2"]);

    const bipartiteLegacy = join(dir, "bipartite.json");
    const bipartiteOutput = join(dir, "bipartite-v4.json");
    writeFileSync(
      bipartiteLegacy,
      JSON.stringify({
        schemaVersion: "gruff.baseline.v1",
        entries: [
          { ruleId: "naming.short", filePath: "src/app.ts", message: "first message" },
          { ruleId: "naming.short", filePath: "src/app.ts", symbol: "process" },
        ],
      }),
    );
    const firstFinding = finding({ symbol: "process", message: "first message", line: 10 });
    const secondFinding = finding({ symbol: "process", message: "second message", line: 20 });
    const bipartiteMigration = migrateBaseline(bipartiteLegacy, bipartiteOutput, [firstFinding, secondFinding]);
    assert.equal(bipartiteMigration.accepted, 2);
  });
});

// Returns the test secret as raw text, its first eight characters, SHA-256 hex, and Base64 for the baseline leak assertions.
function sentinelForms(sentinel: string): Record<string, string> {
  return {
    raw: sentinel,
    partial: sentinel.slice(0, 8),
    hashed: createHash("sha256").update(sentinel).digest("hex"),
    encoded: Buffer.from(sentinel).toString("base64"),
  };
}

// What one test varies about an ordinary finding; a symbol-less case sets `symbol` to the empty string.
// Stable contract: every other field is fixed, so a case varies exactly the input whose effect it proves.
interface FindingOverrides {
  ruleId?: string;
  message?: string;
  pillar?: Finding["pillar"];
  symbol?: string;
  line?: number;
  column?: number;
}

// Returns a baseline test finding with fixture defaults for fields the supplied overrides leave unset.
// Stable contract: the fingerprint and stable identity are placeholders, because baseline matching reads neither.
function finding(overrides: FindingOverrides = {}): Finding {
  const symbol = overrides.symbol ?? "process";
  return {
    ruleId: overrides.ruleId ?? "naming.short",
    message: overrides.message ?? "naming.short message",
    filePath: "src/app.ts",
    line: overrides.line ?? 12,
    ...(overrides.column === undefined ? {} : { column: overrides.column }),
    severity: "advisory",
    pillar: overrides.pillar ?? "naming",
    secondaryPillars: [],
    tier: "v0.1",
    confidence: "high",
    // An empty symbol override creates a file-level finding, whose baseline subject comes from the message with measurements stripped.
    ...(symbol === "" ? {} : { symbol }),
    metadata: {},
    fingerprint: "0".repeat(16),
    stableIdentity: "0".repeat(16),
  };
}

// Writes the 0.5 fixture as legacy.json in the supplied directory and returns its bytes for comparison after migration.
// Stable contract: those bytes are exactly what the migration must leave untouched.
function writeLegacyInput(dir: string): Buffer {
  const legacy = Buffer.from(
    `${JSON.stringify(
      {
        schemaVersion: "gruff.baseline.v1",
        generatedAt: "2026-08-01T00:00:00.000Z",
        entries: [{ fingerprint: "3f6a8b2d5c9e1704", ruleId: "naming.short", filePath: "src/app.ts", line: 12, symbol: "process", message: "naming.short message" }],
      },
      null,
      2,
    )}\n`,
  );
  writeFileSync(join(dir, "legacy.json"), legacy);
  return legacy;
}

// Writes a fresh temporary directory and passes its path to the test callback so each case has its own baseline files.
// Returns nothing. Attempts to remove the temporary directory even if the callback throws.
function withProject(run: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ts-baseline-"));
  try {
    run(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
