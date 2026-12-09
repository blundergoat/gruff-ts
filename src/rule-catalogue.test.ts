// Rule catalogue tests keep scanner descriptors, fixtures, and review doctrine aligned.
// Maintainers reach these guards when a rule changes what users see in scans or configuration.
// Release checks also use them to stop published catalogue facts from drifting silently.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { cwd } from "node:process";
import { ruleDescriptors } from "./cli.ts";
import { loadConfig, ruleEnabled, ruleSeverity, threshold } from "./config.ts";
import { SECURITY_EXPANSION_RISKY_RULE_IDS, SECURITY_EXPANSION_RULE_QUALITY_DOCTRINE } from "./fixtures/rule-catalogue-security-doctrine.ts";
import { ruleCatalogueCoverageFindings, ruleCatalogueCoverageRuleIds } from "./test-fixtures.ts";
import type { AnalysisOptions } from "./types.ts";

const RULE_QUALITY_FIXTURE_CATEGORIES = ["valid", "invalid", "noisy-valid", "missing-invalid"] as const;
const EXPECTED_RELEASE_RULE_COUNT = 84;
// Every medium- and low-confidence rule carries reviewed false-positive guidance; the high-confidence
// remainder omits the field. Naming both counts keeps the two guards below arithmetically linked.
const EXPECTED_GUIDED_RULE_COUNT = 53;

// Check the descriptor's option keys against the catalogue ordering and uniqueness invariant. An absent list counts as empty.
// Returns nothing. Fails the test if the keys are out of order or repeated, using the rule ID to identify the failure.
function assertSortedUniqueOptionKeys(descriptor: { ruleId: string; optionKeys?: readonly string[] }): void {
  const optionKeys = descriptor.optionKeys ?? [];
  assert.deepEqual(optionKeys, [...optionKeys].sort(), `option key ordering for ${descriptor.ruleId}`);
  assert.equal(new Set(optionKeys).size, optionKeys.length, `option key uniqueness for ${descriptor.ruleId}`);
}

// Checks that descriptor.ruleId is in the fixture IDs coverageIds or has a nonempty fixtureExemption.
// Any nonempty exemption must exceed ten characters. Returns nothing when both checks pass and throws an assertion error when either fails.
function assertDescriptorCoverageOrExemption(descriptor: { ruleId: string; fixtureExemption?: string }, coverageIds: Set<string>): void {
  const exemption = descriptor.fixtureExemption ?? "";
  const hasExemption = exemption.length > 0;
  assert.equal(hasExemption || coverageIds.has(descriptor.ruleId), true, `missing positive fixture coverage for ${descriptor.ruleId}`);
  assert.ok(!hasExemption || exemption.length > 10, `fixture exemption reason for ${descriptor.ruleId}`);
}

type RuleQualityCategory = (typeof RULE_QUALITY_FIXTURE_CATEGORIES)[number];
type RuleQualityDescriptor = ReturnType<typeof ruleDescriptors>[number];

// Returns analyse options for loading the shipped .gruff-ts.yaml from the test working directory.
// The tests use the effective config to check rule enablement and descriptor defaults.
function repoScanOptions(): AnalysisOptions {
  return { paths: ["."], shouldSkipConfig: false, format: "json", failOn: "none", shouldIncludeIgnored: false, changedScope: "symbol", shouldSkipBaseline: true };
}

// Pairs valid, invalid, and noisy fixtures for one rule-doctrine assertion.
interface RuleQualityDoctrineCase {
  ruleId: string;
  signalSource: string;
  expectedPillar: RuleQualityDescriptor["pillar"];
  expectedSeverity: RuleQualityDescriptor["severity"];
  expectedConfidence: RuleQualityDescriptor["confidence"];
  fixtureCategories: readonly RuleQualityCategory[];
  invalidFixture: string;
  noisyValidFixture: string;
  missingInvalidFixture: string;
  falsePositiveEscapeHatch: string;
  fingerprintStability: string;
}

const riskyRuleIdsRequiringNoisyValidProof = [
  "docs.fixture-purpose-missing",
  "docs.missing-error-behavior-doc",
  "docs.missing-invariant-doc",
  "docs.missing-side-effect-doc",
  "docs.missing-why-for-complex-code",
  "docs.suppression-without-rationale",
  "docs.todo-without-tracking",
  "security.disabled-tls-verification",
  "security.eval-call",
  ...SECURITY_EXPANSION_RISKY_RULE_IDS,
  "security.new-function",
  "security.string-timer",
  "security.inner-html",
  "security.javascript-url",
  "security.weak-crypto",
  "sensitive-data.api-key-pattern",
  "test-quality.static-analysis-redundant-test",
] as const;

const riskyRuleQualityDoctrine = [
  {
    ruleId: "docs.fixture-purpose-missing",
    signalSource: "test and fixture file scan for large source literals, generated fixture sources, and fixture-heavy setup blocks",
    expectedPillar: "documentation",
    expectedSeverity: "advisory",
    expectedConfidence: "medium",
    fixtureCategories: RULE_QUALITY_FIXTURE_CATEGORIES,
    invalidFixture: "large inline source fixture, generated fixture source, or fixture-heavy test setup without a nearby purpose comment",
    noisyValidFixture: "ordinary prose strings, UI text, markdown snippets, snapshots, short code examples, and purpose-commented fixtures",
    missingInvalidFixture: "large scanner-relevant fixture remains reported when unrelated strings and documented fixtures are present",
    falsePositiveEscapeHatch: "scope to test/fixture-like files, require large source-like content or fixture setup signals, and accept purpose vocabulary or a substantive leading explanation with stacked // headers read as one comment",
    fingerprintStability: "anchor to the fixture declaration, helper call, or test invocation line rather than fixture body text",
  },
  {
    ruleId: "docs.missing-error-behavior-doc",
    signalSource: "commented function body scan for throw, catch, process.exit, diagnostics, or finding pushes",
    expectedPillar: "documentation",
    expectedSeverity: "advisory",
    expectedConfidence: "medium",
    fixtureCategories: RULE_QUALITY_FIXTURE_CATEGORIES,
    invalidFixture: "commented function with throw/catch/reporting behavior but no error-behavior marker",
    noisyValidFixture: "ordinary pure functions and comments that explicitly mention throws, reports, exits, or recovery",
    missingInvalidFixture: "error behavior remains reported when unrelated useful comments are present",
    falsePositiveEscapeHatch: "require an existing leading comment and bounded observable error-behavior tokens",
    fingerprintStability: "anchor to the leading comment line plus function symbol",
  },
  {
    ruleId: "docs.missing-invariant-doc",
    signalSource: "commented declaration scan for schema, fingerprint, baseline, report, and deterministic contracts",
    expectedPillar: "documentation",
    expectedSeverity: "advisory",
    expectedConfidence: "medium",
    fixtureCategories: RULE_QUALITY_FIXTURE_CATEGORIES,
    invalidFixture: "commented function or interface that owns schemaVersion or fingerprint fields without invariant wording",
    noisyValidFixture: "contract-bearing comments that mention schema, fingerprint, stable, deterministic, or invariant",
    missingInvalidFixture: "contract-bearing declaration remains reported when unrelated comments are present",
    falsePositiveEscapeHatch: "require an existing leading comment and explicit contract vocabulary in declaration or body",
    fingerprintStability: "anchor to the leading comment line plus declaration symbol",
  },
  {
    ruleId: "docs.missing-side-effect-doc",
    signalSource: "commented function body scan for explicit filesystem, process, environment, server, and child-process APIs",
    expectedPillar: "documentation",
    expectedSeverity: "advisory",
    expectedConfidence: "medium",
    fixtureCategories: RULE_QUALITY_FIXTURE_CATEGORIES,
    invalidFixture: "commented function that writes files, mutates process state, or spawns a process without naming the side effect",
    noisyValidFixture: "pure parsing/string helpers and comments that explicitly mention writes, persists, spawns, or environment",
    missingInvalidFixture: "observable side effect remains reported when unrelated comments are present",
    falsePositiveEscapeHatch: "do not infer from function names alone except known persistence entry points",
    fingerprintStability: "anchor to the leading comment line plus function symbol",
  },
  {
    ruleId: "docs.missing-why-for-complex-code",
    signalSource: "commented function metrics reused from existing size, cyclomatic, cognitive, and nesting thresholds",
    expectedPillar: "documentation",
    expectedSeverity: "advisory",
    expectedConfidence: "low",
    fixtureCategories: RULE_QUALITY_FIXTURE_CATEGORIES,
    invalidFixture: "commented function over an existing complexity threshold without because/why/tradeoff context",
    noisyValidFixture: "simple commented functions and complex functions whose comments mention why, because, or tradeoffs",
    missingInvalidFixture: "complex control flow remains reported when a restating or generic comment is present",
    falsePositiveEscapeHatch: "missing comments stay owned by docs.missing-exported-function-doc / docs.missing-internal-function-doc; the context-doc rules require a leading comment to fire",
    fingerprintStability: "anchor to the leading comment line plus function symbol",
  },
  {
    ruleId: "docs.suppression-without-rationale",
    signalSource: "comment-text scanner over lint, formatter, coverage, and tool suppression markers",
    expectedPillar: "documentation",
    expectedSeverity: "advisory",
    expectedConfidence: "low",
    fixtureCategories: RULE_QUALITY_FIXTURE_CATEGORIES,
    invalidFixture: "eslint, biome, oxlint, coverage, or prettier suppression without because/reason/tracking text",
    noisyValidFixture: "suppression markers with because, reason, false-positive, issue, ADR, or task context",
    missingInvalidFixture: "unexplained suppression remains reported beside documented suppressions",
    falsePositiveEscapeHatch: "TypeScript directives keep the existing modernisation rule to avoid duplicate findings",
    fingerprintStability: "anchor to the suppression comment line and not to the suppression rationale body",
  },
  {
    ruleId: "docs.todo-without-tracking",
    signalSource: "comment-text scanner requiring issue, owner, date, ADR, milestone, or task tracking markers",
    expectedPillar: "documentation",
    expectedSeverity: "advisory",
    expectedConfidence: "medium",
    fixtureCategories: RULE_QUALITY_FIXTURE_CATEGORIES,
    invalidFixture: "TODO, FIXME, HACK, or XXX comment with no tracking context",
    noisyValidFixture: "marker words inside strings/templates/regexes, quoted or mid-sentence prose mentions, plus comments with explicit tracking markers",
    missingInvalidFixture: "untracked marker remains reported when tracked marker examples are present",
    falsePositiveEscapeHatch: "scan extracted comments only and accept bounded tracking patterns",
    fingerprintStability: "anchor to the marker comment line and keep raw TODO text out of the fingerprint",
  },
  {
    ruleId: "security.eval-call",
    signalSource: "masked source executable-line scan",
    expectedPillar: "security",
    expectedSeverity: "error",
    expectedConfidence: "high",
    fixtureCategories: RULE_QUALITY_FIXTURE_CATEGORIES,
    invalidFixture: "direct eval call in executable code",
    noisyValidFixture: "eval text inside comments, strings, regex bodies, and templates",
    missingInvalidFixture: "direct eval remains reported when noisy fixtures are present",
    falsePositiveEscapeHatch: "run only against masked executable source",
    fingerprintStability: "keep file path, rule id, executable line, and symbol identity stable",
  },
  {
    ruleId: "security.new-function",
    signalSource: "masked source executable-line scan",
    expectedPillar: "security",
    expectedSeverity: "error",
    expectedConfidence: "high",
    fixtureCategories: RULE_QUALITY_FIXTURE_CATEGORIES,
    invalidFixture: "direct Function constructor in executable code",
    noisyValidFixture: "constructor text inside comments, strings, regex bodies, and templates",
    missingInvalidFixture: "constructor call remains reported when noisy fixtures are present",
    falsePositiveEscapeHatch: "run only against masked executable source",
    fingerprintStability: "keep the executable line as the finding anchor",
  },
  {
    ruleId: "security.disabled-tls-verification",
    signalSource: "raw text scan anchored to executable TLS-disable tokens",
    expectedPillar: "security",
    expectedSeverity: "error",
    expectedConfidence: "high",
    fixtureCategories: RULE_QUALITY_FIXTURE_CATEGORIES,
    invalidFixture: "NODE_TLS_REJECT_UNAUTHORIZED zero or rejectUnauthorized false",
    noisyValidFixture: "safe TLS settings and prose references to rejectUnauthorized",
    missingInvalidFixture: "literal TLS-disable tokens remain reported alongside safe settings",
    falsePositiveEscapeHatch: "require an exact disable assignment or object-property value",
    fingerprintStability: "keep the concrete TLS-disable line as the finding anchor",
  },
  {
    ruleId: "security.string-timer",
    signalSource: "masked source executable-line scan",
    expectedPillar: "security",
    expectedSeverity: "warning",
    expectedConfidence: "high",
    fixtureCategories: RULE_QUALITY_FIXTURE_CATEGORIES,
    invalidFixture: "timer call with a string callback",
    noisyValidFixture: "timer text inside comments, strings, regex bodies, templates, and arbitrary receiver methods",
    missingInvalidFixture: "string timer remains reported when noisy fixtures are present",
    falsePositiveEscapeHatch: "require a global or browser timer call with a string-like first argument",
    fingerprintStability: "keep the timer call line as the finding anchor",
  },
  {
    ruleId: "security.inner-html",
    signalSource: "masked source executable-line scan",
    expectedPillar: "security",
    expectedSeverity: "warning",
    expectedConfidence: "high",
    fixtureCategories: RULE_QUALITY_FIXTURE_CATEGORIES,
    invalidFixture: "innerHTML assignment in executable code",
    noisyValidFixture: "innerHTML text inside comments, strings, regex bodies, and templates",
    missingInvalidFixture: "assignment remains reported when noisy fixtures are present",
    falsePositiveEscapeHatch: "require an executable assignment token",
    fingerprintStability: "keep the assignment line as the finding anchor",
  },
  {
    ruleId: "security.javascript-url",
    signalSource: "raw string-literal scan guarded by executable-code position",
    expectedPillar: "security",
    expectedSeverity: "error",
    expectedConfidence: "high",
    fixtureCategories: RULE_QUALITY_FIXTURE_CATEGORIES,
    invalidFixture: "string literal that begins with javascript:",
    noisyValidFixture: "plain text mentioning javascript URLs in comments or nonmatching strings",
    missingInvalidFixture: "javascript URL literal remains reported with noisy strings present",
    falsePositiveEscapeHatch: "require the javascript: token to start in executable code",
    fingerprintStability: "anchor to the literal line without including the URL body",
  },
  ...SECURITY_EXPANSION_RULE_QUALITY_DOCTRINE,
  {
    ruleId: "security.weak-crypto",
    signalSource: "raw text scan anchored to executable crypto API tokens, with md5 and sha1 hashes judged by their syntax context",
    expectedPillar: "security",
    expectedSeverity: "warning",
    expectedConfidence: "high",
    fixtureCategories: RULE_QUALITY_FIXTURE_CATEGORIES,
    invalidFixture: "md5 or sha1 hashing of passwords, tokens or signatures, createCipher, or legacy TLS protocol options",
    noisyValidFixture: "sha256, modern TLS options, md5 checksums and cache keys, plus prose references to old algorithms",
    missingInvalidFixture: "weak crypto tokens remain reported with safe crypto nearby",
    falsePositiveEscapeHatch: "require exact weak algorithm or legacy protocol tokens, and leave md5 or sha1 hashes named as checksums or content identifiers quiet",
    fingerprintStability: "keep the weak crypto line as the finding anchor",
  },
  {
    ruleId: "test-quality.static-analysis-redundant-test",
    signalSource: "test block assertion scan for direct typeof-function, self-instance, and visible non-null return assertions",
    expectedPillar: "test-quality",
    expectedSeverity: "advisory",
    expectedConfidence: "high",
    fixtureCategories: RULE_QUALITY_FIXTURE_CATEGORIES,
    invalidFixture: "unit test assertion that checks a statically named function, self-construction instance relationship, or visible non-null return declaration",
    noisyValidFixture: "runtime payload shape assertions, behavioral value assertions, parser/error/process checks, and integration-contract tests",
    missingInvalidFixture: "shape-only assertion remains reported when behavioral assertions are present in the same test",
    falsePositiveEscapeHatch: "match only direct code-shape assertions and require visible local declarations for non-null return candidates",
    fingerprintStability: "anchor to the flagged assertion line and test block symbol so multiple candidates in one test stay distinct",
  },
] as const satisfies readonly RuleQualityDoctrineCase[];

const riskyRuleQualityExceptions = [
  {
    ruleId: "sensitive-data.api-key-pattern",
    reason:
      "Vendor key patterns intentionally scan raw text so committed secrets in comments, fixtures, and config are still findings; noisy-valid proof is deferred to rule-specific allowlist refinements.",
  },
] as const;

test("documentation catalogue covers comment rule pack", () => {
  const descriptors = ruleDescriptors();
  const descriptorByRuleId = new Map(descriptors.map((descriptor) => [descriptor.ruleId, descriptor]));
  const config = loadConfig(cwd(), repoScanOptions());
  const coverageIds = ruleCatalogueCoverageRuleIds();
  const doctrineIds: Set<string> = new Set(riskyRuleQualityDoctrine.filter((entry) => entry.expectedPillar === "documentation").map((entry) => entry.ruleId));
  const documentationRuleIds = descriptors.filter((descriptor) => descriptor.pillar === "documentation").map((descriptor) => descriptor.ruleId);

  documentationRuleIds.forEach((ruleId) => {
    assert.notEqual(descriptorByRuleId.get(ruleId), undefined, `missing descriptor for ${ruleId}`);
    assert.equal(ruleEnabled(config, ruleId), true, `repo config does not enable ${ruleId}`);
    assert.equal(coverageIds.has(ruleId), true, `missing cumulative fixture coverage for ${ruleId}`);
  });
  riskyRuleIdsRequiringNoisyValidProof.filter((ruleId) => ruleId.startsWith("docs.")).forEach((ruleId) => {
    assert.equal(doctrineIds.has(ruleId), true, `missing documentation doctrine for ${ruleId}`);
  });
});

// Pins the public release count so adding or removing a user-visible rule requires an intentional
// catalogue and documentation update instead of silently changing the published scanner surface.
test("release catalogue contains exactly 84 rule descriptors", () => {
  const currentRuleCount = ruleDescriptors().length;
  assert.equal(currentRuleCount, EXPECTED_RELEASE_RULE_COUNT);
});

// A rule a user is told to trust less than the others owes them the shapes it gets wrong. This is
// the metadata floor: every medium- and low-confidence rule carries at least one reviewed shape,
// and each entry names both the pattern and what to do about it.
test("every medium and low confidence rule carries reviewed false-positive guidance", () => {
  const unguided = ruleDescriptors()
    .filter((descriptor) => descriptor.confidence !== "high")
    .filter((descriptor) => (descriptor.falsePositiveShapes ?? []).length === 0)
    .map((descriptor) => descriptor.ruleId);

  assert.deepEqual(unguided, []);

  // Reported as one list rather than asserted in a loop, so a failure names every offending rule
  // at once instead of stopping at the first.
  const blankEntries = ruleDescriptors()
    .flatMap((descriptor) => (descriptor.falsePositiveShapes ?? []).map((entry) => ({ descriptor, entry })))
    .filter(({ entry }) => entry.shape.trim().length === 0 || entry.mitigation.trim().length === 0)
    .map(({ descriptor }) => descriptor.ruleId);

  assert.deepEqual(blankEntries, []);
});

// Omission is the contract, not an accident. A high-confidence rule leaves the field off entirely
// so an absent field reads as "no shape reviewed" rather than "reviewed and found none" - an empty
// array would publish the second claim, which no one has made.
test("high confidence rules omit falsePositiveShapes rather than publishing an empty array", () => {
  const highConfidence = ruleDescriptors().filter((descriptor) => descriptor.confidence === "high");

  // The 31 high-confidence rules are the complement of the 53 medium/low rules that carry guidance.
  assert.equal(highConfidence.length, EXPECTED_RELEASE_RULE_COUNT - EXPECTED_GUIDED_RULE_COUNT);

  const publishingShapes = highConfidence
    .filter((descriptor) => descriptor.falsePositiveShapes !== undefined)
    .map((descriptor) => descriptor.ruleId);
  assert.deepEqual(publishingShapes, []);

  const exported = JSON.parse(JSON.stringify(ruleDescriptors())) as Array<Record<string, unknown>>;
  const emptyArrays = exported.filter((rule) => Array.isArray(rule["falsePositiveShapes"]) && (rule["falsePositiveShapes"] as unknown[]).length === 0);
  assert.deepEqual(emptyArrays, []);
});

test("rule descriptors cover emitted rules and fixture-backed coverage", () => {
  const descriptors = ruleDescriptors();
  const descriptorIds = descriptors.map((descriptor) => descriptor.ruleId);
  assert.deepEqual(descriptorIds, [...descriptorIds].sort());
  assert.equal(new Set(descriptorIds).size, descriptorIds.length);

  descriptors.forEach((descriptor) => {
    assert.match(descriptor.ruleId, /^[a-z-]+\.[a-z0-9-]+$/);
    assert.ok(descriptor.description.length > 10, `description for ${descriptor.ruleId}`);
    assert.ok(descriptor.remediation.length > 10, `remediation for ${descriptor.ruleId}`);
    assertSortedUniqueOptionKeys(descriptor);
  });

  const coverageIds = ruleCatalogueCoverageRuleIds();
  const descriptorIdSet = new Set(descriptorIds);
  coverageIds.forEach((ruleId) => {
    assert.equal(descriptorIdSet.has(ruleId), true, `missing descriptor for emitted rule ${ruleId}`);
  });
  descriptors.forEach((descriptor) => {
    assertDescriptorCoverageOrExemption(descriptor, coverageIds);
  });
});

// The advice table found these pattern-check findings carried no advice of their own; each now carries its rule's remediation.
const PATTERN_CHECK_RULE_IDS = [
  "modernisation.date-now-candidate",
  "modernisation.var-declaration",
  "security.disabled-tls-verification",
  "security.document-write",
  "security.eval-call",
  "security.inner-html",
  "security.javascript-url",
  "security.new-function",
  "security.sql-concatenation",
  "security.weak-crypto",
  "waste.any-type",
];

test("pattern-check findings carry their catalogue remediation", () => {
  const remediation = new Map(ruleDescriptors().map((descriptor) => [descriptor.ruleId, descriptor.remediation]));
  const findings = ruleCatalogueCoverageFindings().filter((finding) => PATTERN_CHECK_RULE_IDS.includes(finding.ruleId));

  assert.deepEqual([...new Set(findings.map((finding) => finding.ruleId))].sort(), PATTERN_CHECK_RULE_IDS);
  for (const finding of findings) {
    assert.equal(finding.remediation, remediation.get(finding.ruleId), finding.ruleId);
  }
});

test("rule descriptors keep limit knobs out of remediation and allowlist knobs in it", () => {
  // FAMILY-CONTRACT.md section 15 (search `Config hints in advice`): no advice offers raising a limit, and allowlist
  // hints on naming rules stay. A threshold or option key is a limit, so it lives in docs/rules.md and the catalogue's
  // false-positive mitigations; an allowlist key is not, so its `allowlists.<key>` path stays in the remediation.
  // Pre-filtering by descriptor shape avoids in-loop conditionals so the assertion runs as a deterministic table check.
  const descriptors = ruleDescriptors();
  descriptors.filter((descriptor) => typeof descriptor.threshold === "number").forEach((descriptor) => {
    assert.doesNotMatch(descriptor.remediation, /rules\.|threshold/, `${descriptor.ruleId} remediation offers its limit`);
  });
  descriptors.filter((descriptor) => descriptor.optionKeys !== undefined).forEach((descriptor) => {
    (descriptor.optionKeys ?? []).forEach((optionKey) => {
      assert.doesNotMatch(descriptor.remediation, new RegExp(`\\b${optionKey}\\b`), `${descriptor.ruleId} remediation offers option ${optionKey}`);
    });
  });
  descriptors.filter((descriptor) => descriptor.allowlistKeys !== undefined).forEach((descriptor) => {
    assert.match(descriptor.remediation, /allowlists\./, `${descriptor.ruleId} remediation missing allowlists. reference`);
  });
});

test("rule quality doctrine covers risky scanner descriptors", () => {
  const descriptors = new Map(ruleDescriptors().map((descriptor) => [descriptor.ruleId, descriptor]));
  const doctrine = new Map<string, RuleQualityDoctrineCase>(riskyRuleQualityDoctrine.map((entry) => [entry.ruleId, entry]));
  const exceptions = new Map<string, string>(riskyRuleQualityExceptions.map((entry) => [entry.ruleId, entry.reason]));
  const categoryVocabulary = [...RULE_QUALITY_FIXTURE_CATEGORIES].sort();

  const exceptionOnlyIds = riskyRuleIdsRequiringNoisyValidProof.filter((ruleId) => !doctrine.has(ruleId));
  const doctrineRuleIds = riskyRuleIdsRequiringNoisyValidProof.filter((ruleId) => doctrine.has(ruleId));

  riskyRuleIdsRequiringNoisyValidProof.forEach((ruleId) => {
    assert.notEqual(descriptors.get(ruleId), undefined, `risky rule has no descriptor: ${ruleId}`);
    assert.equal(Boolean(doctrine.get(ruleId)) || Boolean(exceptions.get(ruleId)), true, `risky rule missing noisy-valid doctrine or exception: ${ruleId}`);
  });

  exceptionOnlyIds.forEach((ruleId) => {
    const exception = exceptions.get(ruleId) ?? "";
    assert.ok(exception.length > 80, `risky rule exception is too terse: ${ruleId}`);
  });

  doctrineRuleIds.forEach((ruleId) => assertRiskyRuleDoctrineEntry({ ruleId, descriptors, doctrine, exceptions, categoryVocabulary }));
});

// `RiskyRuleDoctrineCheck` bundles per-rule lookup tables for risky-rule doctrine assertions.
// Passed as a single object so the helper stays under the size.parameter-count budget.
interface RiskyRuleDoctrineCheck {
  ruleId: string;
  descriptors: Map<string, RuleQualityDescriptor>;
  doctrine: Map<string, RuleQualityDoctrineCase>;
  exceptions: Map<string, string>;
  categoryVocabulary: readonly string[];
}

// Check the stable catalogue contract for the rule selected by check using its descriptor, doctrine, exception list, and fixture vocabulary.
// Returns nothing. Fails if the descriptor or doctrine is missing, an exception exists, or pillar, severity, confidence, or vocabulary differ.
// Each checked doctrine explanation must exceed 20 characters.
function assertRiskyRuleDoctrineEntry(check: RiskyRuleDoctrineCheck): void {
  const { ruleId, descriptors, doctrine, exceptions, categoryVocabulary } = check;
  const descriptor = descriptors.get(ruleId);
  const entry = doctrine.get(ruleId);
  assert.ok(entry, `expected doctrine entry for ${ruleId}`);
  assert.equal(exceptions.get(ruleId), undefined, `risky rule should use doctrine or exception, not both: ${ruleId}`);
  assert.equal(descriptor?.pillar, entry.expectedPillar, `pillar drift for ${ruleId}`);
  assert.equal(descriptor?.severity, entry.expectedSeverity, `severity drift for ${ruleId}`);
  assert.equal(descriptor?.confidence, entry.expectedConfidence, `confidence drift for ${ruleId}`);
  assert.deepEqual([...entry.fixtureCategories].sort(), categoryVocabulary, `fixture vocabulary for ${ruleId}`);
  ([
    ["signalSource", entry.signalSource],
    ["invalidFixture", entry.invalidFixture],
    ["noisyValidFixture", entry.noisyValidFixture],
    ["missingInvalidFixture", entry.missingInvalidFixture],
    ["falsePositiveEscapeHatch", entry.falsePositiveEscapeHatch],
    ["fingerprintStability", entry.fingerprintStability],
  ] as const).forEach(([field, value]) => {
    assert.ok(value.length > 20, `${field} is too terse for ${ruleId}`);
  });
}

test("rule descriptor thresholds and options match implementation and config defaults", () => {
  const descriptors = ruleDescriptors();
  const descriptorThresholds = new Map(
    descriptors.filter((descriptor) => typeof descriptor.threshold === "number").map((descriptor) => [descriptor.ruleId, descriptor.threshold ?? 0]),
  );
  const descriptorOptions = new Map(
    descriptors.filter((descriptor) => (descriptor.optionKeys ?? []).length > 0).map((descriptor) => [descriptor.ruleId, [...(descriptor.optionKeys ?? [])].sort()]),
  );
  const implementationSources = ["src/cli.ts", "src/analyser.ts", "src/blocks.ts", "src/comment-rules.ts", "src/project-rules.ts", "src/sensitive-data-rules.ts", "src/test-block-rules.ts"].map((path) => readFileSync(path, "utf8")).join("\n");
  const implementationThresholds = thresholdUsages(implementationSources);
  assert.deepEqual(descriptorThresholds, implementationThresholds);
  assert.deepEqual(descriptorOptions, optionUsages(implementationSources));

  // The shipped `.gruff-ts.yaml` writes an explicit block for every rule. Assert the loaded config enables every
  // threshold-owning rule and leaves its threshold and its severity at the descriptor default, so a drifted value in
  // the repo config surfaces here rather than silently changing gruff-ts's own scan.
  const config = loadConfig(cwd(), repoScanOptions());
  descriptors.filter((entry) => typeof entry.threshold === "number").forEach((descriptor) => {
    assert.equal(ruleEnabled(config, descriptor.ruleId), true, `repo config disables ${descriptor.ruleId}`);
    assert.equal(threshold(config, descriptor.ruleId, descriptor.threshold ?? 0), descriptor.threshold ?? 0, `repo config overrides ${descriptor.ruleId} threshold`);
    assert.equal(ruleSeverity(config, descriptor.ruleId, descriptor.severity), descriptor.severity, `repo config overrides ${descriptor.ruleId} severity`);
  });
});

// Scan source text for threshold(config, ...) or threshold(owner.config, ...) with a double-quoted rule ID and decimal default.
// Return a deterministic map by rule ID. The last match supplies each rule's default, and no matches yield an empty map.
function thresholdUsages(source: string): Map<string, number> {
  const usages = new Map<string, number>();
  for (const match of source.matchAll(/threshold\((?:[A-Za-z_$][A-Za-z0-9_$]*\.)?config,\s*"([^"]+)",\s*(-?\d+(?:\.\d+)?)\)/g)) {
    const ruleId = match[1] ?? "";
    const thresholdValue = Number(match[2] ?? "0");
    usages.set(ruleId, thresholdValue);
  }
  return new Map([...usages.entries()].sort(([left], [right]) => left.localeCompare(right)));
}

// Scan source text for optionNumber or optionBoolean calls with config or owner.config and double-quoted rule IDs and keys.
// Return a deterministic map of rule IDs to sorted, unique keys for the descriptor comparison. No matches give an empty map.
function optionUsages(source: string): Map<string, string[]> {
  const usages = new Map<string, Set<string>>();
  for (const match of source.matchAll(/option(?:Number|Boolean)\((?:[A-Za-z_$][A-Za-z0-9_$]*\.)?config,\s*"([^"]+)",\s*"([^"]+)"/g)) {
    const ruleId = match[1] ?? "";
    const key = match[2] ?? "";
    usages.set(ruleId, usages.get(ruleId) ?? new Set<string>());
    usages.get(ruleId)?.add(key);
  }
  return new Map([...usages.entries()].sort(([left], [right]) => left.localeCompare(right)).map(([ruleId, keys]) => [ruleId, [...keys].sort()]));
}
