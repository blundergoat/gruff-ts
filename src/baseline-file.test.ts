// Tests how users generate, apply, and migrate reviews in gruff-baseline.json.
//
// Moving a finding to another line keeps its review. A new occurrence and any sensitive finding stay visible.
// The upgrade cases protect the earlier review file if regeneration or migration cannot read it.
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { existsSync, linkSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { applyBaseline, migrateBaseline, requireOverwritableDefaultPath, writeBaseline } from "./baseline-file.ts";
import { baselineSubject, computeIdentityFor, declarationPositionFromSpans, findingIdentities, normaliseMeasuredValues } from "./baseline-identity.ts";
import { applyBaselineOptions } from "./baseline-options.ts";
import { analyseProject } from "./test-fixtures.ts";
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

    assert.equal(document.schemaVersion, "gruff.baseline.v3");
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
    writeFileSync(path, JSON.stringify({ ...document, toolLanguage: "go" }));

    assert.throws(() => applyBaseline(path, [finding()]), /written by go/u);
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
    const migrated = JSON.parse(readFileSync(outputPath, "utf8")) as { occurrences: Array<{ identity: string }> };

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

    // Regenerating v3 over v3 is not destructive, because v3 is what the tool now reads.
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
    const exactLineOutput = join(dir, "exact-line-v3.json");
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
    const bipartiteOutput = join(dir, "bipartite-v3.json");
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
// Stable contract: the fingerprint and stable identity are placeholders, because baseline v3 reads neither.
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
