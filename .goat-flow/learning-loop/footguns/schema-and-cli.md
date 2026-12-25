---
category: schema-and-cli
last_reviewed: 2026-12-25
---

# Schema + CLI surface footguns

## Footgun: the bundled YAML subset could not express a list of multi-key mappings

**Status:** active | **Created:** 2026-08-22 | **Evidence:** ACTUAL_MEASURED
**Evidence context:** M02 `sensitiveExclusions:` construction in gruff-ts.
**Decision changed:** Before designing any new config section, check whether its shape is expressible in `src/config-parse.ts`; a family-ratified shape is not automatically parseable here, and discovering that after the loader and matcher are written means reopening the parser under time pressure.
**Trigger phase:** SCOPE

ADR-012 keeps gruff-ts free of a YAML dependency, so `src/config-parse.ts` (search: `function parseYamlConfig`) hand-rolls a documented subset. Until M02 every config section was a mapping or a list of scalars, and the subset covered exactly that. `parseYamlArrayItem` (search: `function parseYamlArrayItem`) read `- key: value`, built a one-key object, and returned; the item's remaining keys, written at a deeper indent on the following lines, were never consumed. Control returned to `parseYamlObject`, whose `assertYamlIndent` (search: `function assertYamlIndent`) rejected them. A probe of the ratified section against the pre-M02 parser produced `Invalid YAML indentation near "path: secrets/aws.env"` - a list of multi-key mappings, the single most ordinary YAML shape, was unrepresentable.

Nothing in the port revealed this. The rule catalogue, the allowlists, and `paths.ignore` all avoid the shape, so the gap survived four releases with no failing test and no documentation of the limit. The fix is `addYamlArrayItemSiblingKeys` (`src/config-parse.ts`, search: `function addYamlArrayItemSiblingKeys`), which fixes the item's key column from the first continuation line and consumes siblings at exactly that indent, so a deeper line still fails rather than silently nesting.

**Portability question for the family (high-risk, M03 review):** gruff-ts is the only port whose configuration parser is project-owned, so it is the only port where a ratified config shape can be unrepresentable rather than merely unimplemented. rs, go, php and py all parse config through a library that already accepts arbitrary YAML or JSON, which means the family ratified `sensitiveExclusions:` without anyone checking that every port could parse it - the check only happened here, during implementation, because here it failed. The question M03 should answer: does contract ratification need an explicit parser-capability gate for the ports that own their parser, or does gruff-ts accept a standing obligation to extend `config-parse.ts` for whatever shape the family ratifies? The second answer has a cost the first does not - every extension widens what a malformed config can mean, and the subset is deliberately narrow because a silent misparse produces wrong findings and a stable but wrong baseline.

## Footgun: score value semantics and JSON field shape are different contracts

**Status:** active | **Created:** 2026-05-31 | **Evidence:** OBSERVED
**Evidence context:** M06 score clustering.

`scoreReport` (`src/scoring.ts`, search: `function scoreReport`) owns both the public analysis score object shape and the numeric semantics inside that shape. M06 added correlated-complexity clustering (`src/scoring.ts`, search: `function scoringPenaltyMap`) so `score.composite`, `score.pillars[].penalty`, and `score.topOffenders[].score` can change while the JSON field names stay unchanged. It is valid to keep the analysis `schemaVersion` when only score values change, but comments/docs must not say "score semantics unchanged" or "composite score byte-stable" unless the math is actually untouched. When editing scoring or report wording, grep for `score semantics`, `field shape`, `byte-stable`, `gruff.analysis.v`, and `schema unchanged`; then verify against `src/double-cast-and-complexity-scoring.test.ts` (search: `clusters correlated complexity penalties by symbol`) and `.goat-flow/learning-loop/decisions/ADR-009-cluster-correlated-complexity-score-penalties.md` (search: `score field names and detailed finding array stay unchanged`).

## Footgun: durable docs keep stale claims because no gate re-checks paths, anchors, or `Status` against live source

**Status:** active | **Created:** 2026-05-30 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** After any module split or landed fix, grep every `search:` anchor against current source AND re-read every `Status:` in the touched bucket in the same change; never trust a green `stats --check` as proof that a durable claim still holds.
**Trigger phase:** VERIFY
**Incident count:** 3
**Latest occurrence:** 2026-08-11
**hallucination-risk:** high

`src/cli.ts` was split into focused modules and is now a 24-line shell, but durable docs kept naming it as the home of symbols that moved. Verified relocations: `exitFor` -> `src/scoring.ts` (search: `function exitFor`); `analyse` -> `src/analyser.ts`; `buildProgram` / `normalizeOptions` -> `src/cli-program.ts`; `changedFiles` -> `src/findings-helpers.ts`; `writeBaseline` / `applyBaseline` -> `src/baseline.ts`; `makeFinding` -> `src/findings.ts`; `RULE_DESCRIPTORS` / `ruleDescriptors` -> `src/rules.ts`; `isDefaultIgnoredDir` -> `src/discovery.ts` (since folded into `classifyIgnore`); `startDashboard` -> `src/dashboard.ts`; `renderHtml` / `escapeHtml` -> `src/report-html.ts`; `analyseSensitiveData` -> `src/sensitive-data-rules.ts`.

The reason this survived two audits is mechanical: no shipped gate resolves an anchor. `goat-flow stats --check` exited 0 with empty findings and warnings on 2026-08-08 while 13 citations across four footgun buckets still pointed at `src/cli.ts` for symbols living elsewhere, because the check confirms the cited *path* exists and `src/cli.ts` does exist. A `grep ... src/cli.ts` static gate has the same shape of blind spot: it matches nothing and silently passes. Only comparing `search:` anchors against live source finds this.

Repointed on 2026-08-08 across `dashboard.md`, `schema-and-cli.md`, and `sensitive-data.md`. One survivor is correct and must stay: `src/cli.ts` (search: `buildProgram().parseAsync(argv)`) genuinely lives in the entrypoint. Treat any file path or schema version stated in a doc or plan as advisory until re-grepped.

Third occurrence, 2026-08-11, in two shapes the 2026-08-08 sweep did not cover. First, the sweep repointed only learning-loop buckets, so the hot-path instruction files kept the same drift: the `CLAUDE.md` router table still listed `src/cli.ts` plus its test as the project's Source row. A doc sweep MUST include `CLAUDE.md`, `AGENTS.md`, and `.github/copilot-instructions.md`, which no bucket-scoped grep reaches. Second, the decay is not limited to paths: two entries in this bucket still read `Status: active` after their defects shipped fixes (`--format` argParser wiring, `shouldPromptForInit` stdout gating), and one cited `buildInitPromptContext`, a symbol that has never existed here. `stats --check` passed both because it validates cited paths and frontmatter dates, never the claim. The cheap detector is to re-run an entry's own stated reproduction: both stale entries collapsed in one command each.

## Footgun: routing migration-path reads through the strict schema validator silently clobbers user state

**Status:** active | **Created:** 2026-05-27 | **Evidence:** OBSERVED
**Evidence context:** PR #4 review, Codex P1.

`readExistingPreservedConfig` (`src/init-config.ts`, search: `function readExistingPreservedConfig`) originally called `loadConfig` to recover `paths.ignore` and `minimumSeverity` from the existing file before `init --force` regenerates it. `loadConfig` runs `applySchemaVersionConfig` (`src/config.ts`, search: `function applySchemaVersionConfig`), which throws `ConfigLoadError` on any config without `schemaVersion: gruff-ts.config.v0.1` - exactly the shape of every pre-0.1.2 config in the wild. The `try { ... } catch { return EMPTY }` swallowed the throw and the regenerated file lost the user's curated entries. The CHANGELOG simultaneously promised "init --force preserves … paths.ignore"; the implementation delivered the opposite for the migration cohort.

The fix splits the readers: `src/config-preservation.ts` (search: `extractPreservedConfigFields`) reads the preserved fields permissively (no schemaVersion gate, malformed entries dropped silently) for the migration handoff. The analyser load path still uses the strict validator so misconfigurations surface in context at the next run.

When introducing a strict validator for a new required field, audit every code path that reads existing config for purposes OTHER than running the analyser - preservation, diff, dry-run, doc generation. Each one needs a permissive reader that bypasses the new gate, because "no migration shim" is a contract for the analyser load path, not for tools that translate the user's old config into a new shape. Tests: `init-config.test.ts`, search: `preserves paths.ignore from a pre-schemaVersion config`.

## Footgun: catching only ConfigLoadError lets raw IO/parse errors escape the formatted error path

**Status:** active | **Created:** 2026-05-27 | **Evidence:** OBSERVED
**Evidence context:** PR #4 review, Codex P2.

`runWithConfigErrorHandling` (`src/cli-program.ts`, search: `async function runWithConfigErrorHandling`) catches `ConfigLoadError` and rethrows everything else. The catch is correct as written; the gap was upstream. `parseConfigFile` (`src/config-parse.ts`, search: `function parseConfigFile`) called `readFileSync` and `JSON.parse` directly: `--config <missing>` produced raw `ENOENT`, malformed `.gruff.json` produced raw `SyntaxError`, both bypassed the "gruff-ts: config error\n  ..." stderr template and the documented exit-2 contract by dumping a Node stack.

The fix wraps both producers (`readConfigSource` search: `function readConfigSource`, and `parseConfigSource` search: `function parseConfigSource`) so the IO and parse errors are rewrapped as `ConfigLoadError` at the boundary. The catch site stays unchanged.

Standing rule for any new CLI surface that wraps user input: rewrap raw producer errors as the public error type at the *boundary*, not at the *handler*. Widening the catch in `runWithConfigErrorHandling` to swallow `SyntaxError | NodeJS.ErrnoException` would have worked, but every future call site would inherit the broader catch and lose visibility into genuine bugs that happen to throw the same shapes. Keep the catch narrow; lift the producers to the public error type.

## Footgun: schema version strings are public contract

**Status:** active | **Created:** 2026-05-10 | **Updated:** 2026-05-30 | **Evidence:** OBSERVED

Three string literals are part of the public output contract: `gruff.analysis.v3` (`src/types.ts`, search: `schemaVersion: "gruff.analysis.v3";`), `gruff.baseline.v3` (`src/baseline-file.ts`, search: `export const BASELINE_SCHEMA_VERSION`), and `gruff.hotspot.v1` (`src/report-renderers.ts`, search: `schemaVersion: "gruff.hotspot.v1"`). The `analysis` schema bumped v1->v2 in 0.2.0 and is now v3; `baseline` is now v3, and the old v1 string survives only as `LEGACY_BASELINE_SCHEMA_VERSION`, which is refused with a pointer to `--migrate-baseline`. Downstream consumers (CI integrations, baseline files already on disk) match on these strings exactly. `applyBaseline` throws `unsupported baseline schema` (`src/baseline-file.ts`, search: `unsupported baseline schema`) on any other version, so bumping the baseline version invalidates every existing `gruff-baseline.json` in users' repos unless a migration path ships with it. Bump only when the user explicitly asks AND a migration story is in place.

## Footgun: `exitFor` returns 2 on any run-invalidating diagnostic, regardless of `--fail-on`

**Status:** active | **Created:** 2026-05-10 | **Evidence:** OBSERVED

`exitFor` (`src/scoring.ts`, search: `diagnostic.invalidatesRun !== false`) returns `2` for any diagnostic not marked `invalidatesRun: false`, before it ever consults `failOn`. A single `read-error`, `missing-path`, `parse-error`, or `history-error` fails the run even with `--fail-on none`; only notices such as `bounded-deep-scan` and `baseline-collision` opt out. Tests and CI users sometimes assume `--fail-on none` is "always exit 0" - it is not. A new diagnostic type fails every consumer's CI on first appearance unless it sets `invalidatesRun: false`.

## Footgun: `--no-baseline` and `--no-config` are CommanderJS auto-negations, not custom flags

**Status:** active | **Created:** 2026-05-10 | **Evidence:** OBSERVED

`normalizeOptions` (`src/cli-program.ts`, search: `function normalizeOptions`) reads `rawOptions.config === false` and `rawOptions.noConfig === true` to decide whether to load the default `.gruff-ts.yaml`; same pattern for baseline (`baselineValue === false || rawOptions.noBaseline === true`). These come from Commander's `--no-config`/`--no-baseline` automatic negations, which set the *positive* option to `false`. If you migrate to a different CLI framework or change the option declaration, both branches must be reviewed together - testing only `noConfig` will leave silent gaps.

## Footgun: default-ignored directories are hardcoded and lowercase-only

**Status:** active | **Created:** 2026-05-10 | **Evidence:** OBSERVED

`classifyIgnore` (`src/discovery.ts`, search: `function classifyIgnore`) compares every path component, by exact case-sensitive equality, against two fixed lowercase lists. `VCS_DIRECTORIES` (`.git`, `.hg`, `.svn`) always applies, even to explicit files. `FALLBACK_DIRECTORIES` (`src/discovery.ts`, search: `const FALLBACK_DIRECTORIES`) holds `.fleet`, `.idea`, `.vscode`, `build`, `coverage`, `dist`, `node_modules`, and `vendor`, and applies only to a walk with `--include-ignored` off when no `.gitignore` governs the path. Project conventions like `Build/`, `out/`, `tmp/`, `__pycache__/`, `.next/`, `.turbo/`, `.venv/` are NOT ignored by default - they get walked, scanned, and reported. Adding to the list is one line, but every addition is a behavioural change for users who had findings inside those dirs accepted into their baseline.

## Footgun: `gruff-ts init --force` regenerates the whole YAML and can wipe user customisations

**Status:** active | **Created:** 2026-05-24 | **Evidence:** OBSERVED

`writeDefaultConfig` (`src/init-config.ts`, search: `function writeDefaultConfig`) overwrites `.gruff-ts.yaml` with the registry-derived default whenever `--force` is set. As of 2026-05-24 the function preserves the existing `paths.ignore` block (via `readExistingIgnoredPaths`, search: `function readExistingIgnoredPaths`) - reading it from whichever supported config exists (precedence-aware via `existingConfigPath`, search: `existingConfigPath !== undefined ? readExistingIgnoredPaths`) so non-canonical `.gruff.yaml`/`.yml`/`.json` incumbents also keep their entries - but **everything else is still clobbered**: `allowlists.acceptedAbbreviations` custom entries, any per-rule `threshold`/`severity`/`options` tuning, disabled rules, and so on revert to the rendered defaults. A real incident in 2026-05 dropped a project's curated `paths.ignore` (`.agents/**`, `.claude/**`, `.codex/**`, `.github/**`, `.goat-flow/**`, `fixtures/**`) when init was rerun without `--force` protections; the regression was only noticed after the commit had been pushed. When editing the init flow: NEVER add a new regenerated section without either (a) reading the existing value and preserving it, or (b) writing a loud stderr warning that lists what is about to be lost. When asked to regenerate the config in a real project: review the diff before committing - `git diff -- .gruff-ts.yaml` is the only thing standing between the user and a silent customisation loss.

## Footgun: rule count and scanned-file-types are mirrored across many docs with no consistency test

**Status:** active | **Created:** 2026-05-30 | **Evidence:** ACTUAL_MEASURED
**Evidence context:** scanned-types half re-measured against HEAD on 2026-08-14; the rule-count half is still ungated.

Removing `size.stylesheet-length` (the CSS-scan removal) required hand-editing the rule count in `package.json` description, `README.md` (catalogue row + the "contains N rules" line + the `size` pillar table row), `docs/rules.md` (header count + `## Pillar Counts` + the per-rule bullet), `.goat-flow/architecture.md`, plus the scanned-types sentence in `README.md` and `.goat-flow/glossary.md`. No test asserts any of these agree with `RULE_DESCRIPTORS`; `scripts/bump-version.sh --check` only checks the version string, not the rule count. Adding/removing a rule, or changing the discovery extension allowlist, silently drifts these unless you grep every surface - before claiming a rule add/remove is done, `grep -rn "<N> rules\|<N-1> rules" package.json README.md docs/ .goat-flow/` and reconcile. Separately: the discovery extension allowlist (`src/discovery.ts`, search: `function pushSourceFile`) is a DISTINCT surface from the catalogue - a file-type-gated rule goes dead when its type leaves the allowlist (`size.stylesheet-length` only ever fired on `.css` via `isCssPath`, so dropping `css` from discovery made the rule dead and it was deleted with it).

Second occurrence, measured 2026-08-14, and the reason this entry now names a gate. The 0.3.0 sweep listed above covers user-facing docs only. It never reached `CLAUDE.md`, `AGENTS.md`, or `.github/copilot-instructions.md`, so all three went on telling every agent "It scans TypeScript, JavaScript, CSS, and common config files" from 0.3.0 through 0.5.0 - two minor releases of a hot-path claim that was false the day it was written. Measured: a temp project holding only `style.css` reports `paths.analysedFiles: 0`, and an explicit `analyse style.css` operand also reports `0` without listing the file under `skipped` or `missingPaths`, so the failure is silent in both discovery entry paths. The agent-facing cost is worse than a stale number: an agent that believes the claim wires gruff into a stylesheet pipeline and reads the resulting zero findings as a clean bill.

Gate added: `src/release-truth.test.ts` (search: `discovery allowlist matches the documented scan surface`) writes one fixture per accepted extension and one per rejected extension, then asserts both counts. The assertion message carries the prose sweep list (search: `SCAN_SURFACE_SWEEP_NOTE`). Verified load-bearing by re-adding `"css"` to the allowlist and watching the test fail, then reverting.

Corrected 2026-08-16 after a PR review reported the gate was weaker than this entry claimed. The counts alone caught **removals** and **re-adds of the five listed rejects** only. Adding an extension absent from `UNSCANNED_FIXTURE_FILES` moved neither count, because a fixture headcount can only move for a file kind somebody already wrote a fixture for. Measured on the pre-fix tree: appending `"properties"` to the text allowlist left `npm run check` fully green (`# pass 3 # fail 0`) - the exact widening this entry promised would fail. The counts were re-checking the fixtures, not the allowlist. Fixed by exporting the three lists from `src/discovery.ts` (search: `export const SCRIPT_FILE_EXTENSIONS`) and asserting them with `deepEqual`; the same `"properties"` edit now fails (`not ok 2`) and the counts stay to prove discovery honours the lists through the `.env` prefix and extensionless-name branches. General class: **a behavioural gate over an enumerated fixture set tests the fixtures, not the enumeration** - to gate a list, assert the list. When a doc sweep touches scanned types or rule counts, the sweep MUST include the three agent instruction files; no bucket-scoped or `docs/`-scoped grep reaches them.

Rule-count half gated 2026-08-14 by `documented rule counts match the live catalogue` in the same file (search: `RULE_COUNT_SWEEP_NOTE`). It reads every `N rules` claim in `package.json`, `README.md`, `docs/rules.md`, and `.goat-flow/architecture.md`, plus both per-pillar tables (`docs/rules.md` `## Pillar Counts` and README's duplicate table), and compares all of them to `ruleDescriptors()`. Verified load-bearing against a wrong total and a wrong pillar row, each reverted. Two traps this exposed and closed: `README.md` publishes THREE separate count claims including its own pillar table, and the rule-removal pattern in `patterns/rule-catalogue.md` had listed only `docs/rules.md`, so its "grep the rule id first" hedge could never reach `README.md` or `package.json` - neither names a rule id. This entry stays active because the general class - a durable doc asserting a fact with no gate re-checking it - is only gated for these two specific claims; the same pattern file was simultaneously found asserting `gruff.analysis.v1` years after the v2 bump.

## Footgun: discovery has two entry paths - the walk and the explicit-file short-circuit

**Status:** active | **Created:** 2026-05-30 | **Evidence:** OBSERVED

`discoverSourceInput` (`src/discovery.ts`, search: `function discoverSourceInput`) handles an explicit file operand by short-circuiting to `pushSourceFile` and returning BEFORE the directory `walk`. Any ignore/scoping policy enforced inside the walk (`classifyIgnore`, formerly `isIgnoredDiscoveryPath`) does NOT apply to explicitly-supplied files unless the `stats.isFile()` branch calls it too. This is exactly how config `paths.ignore` leaked: authoritative in the walk but bypassed for `analyse <file>` and for the changed-file paths a coding-agent hook passes - so the hook flagged deliberately-excluded files (ADR-007 fixed it by calling `classifyIgnore` with empty gitignore rules in the isFile branch: config rules plus the always-on VCS directories, preserving ADR-003's "explicit files bypass git/default"). When adding any discovery-scope rule, wire it into BOTH the walk and the explicit-file branch, and add an `analyse <single-file>` regression, not just a directory-scan one.

## Footgun: changed-region diff scope is not the same as project context

**Status:** active | **Created:** 2026-06-01 | **Updated:** 2026-12-20 | **Evidence:** ACTUAL_MEASURED
**Evidence context:** review feedback, focused regression tests, and runtime reproduction.

`analyse` (`src/analyser.ts`, search: `function analyse`) originally filtered `discovery.files` before scanning whenever `--diff` / `--since` produced a file/range scope. That made per-file work cheaper, but it also built `ProjectIndex` from a partial project. Cross-file rules then lied: a changed exported source covered only by an unchanged central test could get `test-quality.missing-nearby-test`, and graph rules could miss unchanged nodes that complete a cycle. The correct split is "scan with whole-project context, then filter emitted findings"; `suppressedCount` becomes the count of full-scan findings dropped by region filtering, so tests must not expect zero simply because only one changed file remains visible.

The same surface has a second trap: hunk headers are ranges in the target file, not proof that every target line in the range changed. Piped diffs usually include context, so trusting `@@ -10,5 +10,5 @@` keeps nearby untouched findings. Parse hunk bodies: `+` lines add target ranges, space-prefixed lines only advance the target cursor, `-` lines do not, and target length `0` means deletion-only with no target range. Base-ref modes should mirror `git diff <ref>`: pass the ref after `--end-of-options` and do not union untracked files except for the explicit `working-tree` mode.

Third trap (resolved 2026-06-11): the emitted-finding filter attributed every finding by its anchor `filePath` alone, so `design.circular-import` (anchored at the lexicographically first SCC member under ADR-015) vanished from `--diff` / `--since` and un-based `hook --changed-ranges` runs whenever the edit touched a non-anchor member, while the docs promised attribution via "a project relationship that includes the requested file". The original hook regression test only passed by coincidence: its `--changed-ranges 1-1` overlapped the anchor file's line-1 import, because explicit ranges are file-agnostic. `isFindingInChangedScope` (`src/changed-regions.ts`, search: `projectRelationshipTouchesChange`) now keeps project-relationship findings when any `metadata.files` member is a changed file. When adding a project-scope rule whose finding spans several files, add its id to `PROJECT_RELATIONSHIP_RULE_IDS` and pin a non-anchor-member regression, not only an anchor-overlap one.

Check for a live selection before considering deleted peers. At `d78bd463`, a deletion-only patch with a baseline made `hook --diff - --fail-on-new` exit 1 on an untouched module with zero files analysed. In `src/analyser.ts`, pass the narrowed discovery to `removedProductionPaths`. Keep the deleted peer in the comparison when another file is selected. Verify both outcomes in `src/hook-contract.test.ts` (search: `a peer can make an untouched module`).

Tests: `src/changed-regions.test.ts` (search: `parses added target lines`, `skips deletion-only hunks`), `src/baseline-and-project.test.ts` (search: `keeps central test context`, `base-ref diff does not include unrelated untracked files`), `src/project-graph-rules.test.ts` (search: `changed-region diff keeps a cycle`), and `src/hook-contract.test.ts` (search: `range misses the canonical anchor line`).

## Footgun: `check-ignore` answers both explicit-file and changed-file prefilter questions

**Status:** active | **Created:** 2026-06-01 | **Evidence:** OBSERVED
**Evidence context:** review feedback plus ignore-authority tests.

`check-ignore` (`src/check-ignore.ts`, search: `function checkIgnore`) calls `classifyPathIgnore` (`src/discovery.ts`) without knowing whether the caller is asking "would `analyse this-file.ts` scan it?" or "would `analyse . --diff ...` later skip this changed path during the walk?" Those are not identical for default/git ignores: explicit file operands bypass `.gitignore` by design, while a directory walk stops at built-in ignored parent dirs like `dist/` and `node_modules/`.

The compromise is deliberate: file inputs to `check-ignore` do NOT apply `.gitignore`, matching explicit-file analysis, but paths under default-ignored parent dirs DO report a default ignore so agent changed-file prefilters do not feed generated outputs into later hook stages. Config `paths.ignore` remains authoritative in every shape. Whenever `check-ignore` changes, add one explicit-file `.gitignore` regression and one default-parent file regression; testing only config ignores misses the fork.

## Footgun: pre-existing `M <config>` in git status at session start may already represent a customisation loss

**Status:** active | **Created:** 2026-05-24 | **Evidence:** OBSERVED

If a session starts with `M .gruff-ts.yaml` (or any other user-curated config) already in the working tree, do NOT treat that as "fine, the user is mid-edit." Run `git diff HEAD -- .gruff-ts.yaml` before editing the file, so a staged regeneration shows too - a regenerated config from `gruff-ts init --force` (`src/init-config.ts`, search: `function writeDefaultConfig`) can look like ordinary modifications but actually represent destroyed user customisations (`allowlists.acceptedAbbreviations`, rule tuning, and anything else `extractPreservedConfigFields` does not carry across). If the diff shows entries vanishing from a sequence, surface that to the user before doing anything else; do not let the loss ride into your own commits or into a user commit that bundles it.

## Footgun: `cli.ts` must keep using `parseAsync` because action handlers are async

**Status:** active | **Created:** 2026-05-24 | **Evidence:** OBSERVED

`src/cli.ts` (search: `buildProgram().parseAsync(argv)`) now awaits Commander's async `parseAsync()` inside an async IIFE, because action handlers in `src/cli-program.ts` for `analyse`, `summary`, `report`, and `dashboard` are `async` (each `await`s `maybePromptInitConfig`). Commander's docs require `parseAsync` when handlers return a Promise; the earlier synchronous `parse(argv)` let any rejection after the first `await` (prompt failure, downstream throw past the prompt gate) escape Commander's error path as an unhandled promise rejection. Minimal repro confirmed at the time: an async action that threw after a `setTimeout` triggered `process.on("unhandledRejection")` with the message intact while the main path had already returned, and exit-code semantics from `process.exitCode = exitFor(...)` were not reliable downstream of the first `await`. Do not regress the entrypoint to `parse()`: anyone adding another `await` to an action, or registering a new async command, depends on `parseAsync` staying in place.

## Footgun: a JSON parser's error message quotes the start of the file it could not parse

**Status:** active | **Created:** 2026-09-13 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Never copy a parser's message, or any field read from the file, into a diagnostic about a file
the user named. State what is wrong in fixed words and name only the path.
**Trigger phase:** ACT

On Node 22, `JSON.parse` fails with messages such as `Unexpected token 'N', "NOTJSON_Zx"... is not valid JSON`, which
carry the file's opening characters. M22's first `baseline-error` diagnostic appended that message, so a `--baseline`
that named the wrong file printed its first bytes into the report. A fresh-context review also found the
foreign-baseline diagnostic echoing any `toolLanguage` text. `unreadableReason` and `writerName` (`src/baseline-file.ts`,
search: `function unreadableReason`) now use fixed words, and `src/baseline-and-project.test.ts`
(search: `unusable baseline`) asserts that no diagnostic carries the file's text.

## Footgun: `ConfigLoadError` also carries three refusals that are not configuration failures

**Status:** active | **Created:** 2026-09-21 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Never treat a caught `ConfigLoadError` as proof that the configuration failed to load. Read
`isConfigLoadFailure` before publishing anything keyed on that meaning, such as a `config-error` diagnostic.
**Trigger phase:** ACT

This is the mirror of the sibling entry about IO and parse errors escaping the formatted path. There the problem
was too few failures reaching `ConfigLoadError`; here it is too many. Besides the loader's own throws in
`src/config.ts` and `src/sensitive-exclusions.ts`, `src/cli-program.ts` raises the same type for three refusals
the caller asked for by combining flags: `--history-file` with a changed-region selector
(search: `function assertFullScanHistoryOptions`), an unusable `--deep-scan-budget`, and `--fail-on-new` with no
applied baseline (search: `needs an applied baseline to compare against`).

M46 decision 5 published a `config-error` envelope from `runWithConfigErrorHandling`'s catch and so stamped that
type on a `--history-file` conflict, which `src/history-scope.test.ts` caught. The worse case had no test:
`--fail-on-new` throws **after** a successful scan, so publishing there would have replaced a report the run had
already produced with an empty envelope claiming nothing was analysed. The type now records which it is
(`src/config-load-error.ts`, search: `isConfigLoadFailure`), and only a genuine load failure publishes.


## Footgun: line-level YAML pruning that deletes every child leaves a bare header that breaks list or YAML 1.2 contracts

**Status:** active | **Created:** 2026-11-25 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Whenever line-level YAML migration removes children of a block section, track kept vs removed counts and rewrite emptied headers to `[]` or `{}` before validating with `validateParsedConfig`.
**Trigger phase:** ACT
**Caught at:** VERIFY

**Prevention:** Do not leave bare `sensitiveExclusions:`, `allowlists:`, or `rules:` headers after pruning all of their child lines; rewrite emptied list headers to `[]` and emptied mapping headers to `{}`, then run `validateParsedConfig` before writing output.

**Why it happens:** `parseNestedYamlValue` (`src/config-parse.ts`, search: `function parseNestedYamlValue`) decodes a bare key with no indented block as `{}`, which fails `Array.isArray` validation for `sensitiveExclusions:`, while standard YAML 1.2 parsers decode bare `allowlists:` or `rules:` as `null` instead of `{}`.

**Evidence:** `src/migrate-config.ts` (search: `function finalizeEmptiedYamlSection`), `src/config.ts` (search: `function validateParsedConfig`), and `src/config-preservation.test.ts` (search: `rewrites emptied YAML sensitiveExclusions`).

## Resolved Entries

## Footgun: `gruff-ts init` only guards against `.gruff-ts.yaml`, not the four-name precedence list

**Status:** resolved | **Created:** 2026-05-24 | **Evidence:** OBSERVED

`writeDefaultConfig` once called `existsSync(join(projectRoot, DEFAULT_CONFIG_FILE_NAME))` to decide whether to refuse a write, while config resolution treats four names as interchangeable defaults via `DEFAULT_CONFIG_FILES` (`src/config.ts`, search: `const DEFAULT_CONFIG_FILES`): `.gruff-ts.yaml`, `.gruff.json`, `.gruff.yaml`, `.gruff.yml`, with `.gruff-ts.yaml` first. Reproduced at the time: with only `.gruff.yaml` present, `gruff-ts init` printed `Wrote .gruff-ts.yaml` with no warning and the project's effective config silently switched to the registry-derived default. Resolved: `writeDefaultConfig` now refuses whenever any supported name exists (`src/init-config.ts`, search: `const existingConfigPath = defaultConfigPath(projectRoot);`), pinned by `src/init-config.test.ts` (search: `refuses to write .gruff-ts.yaml when a non-canonical supported config already exists`). Adding a fifth name to `DEFAULT_CONFIG_FILES` still has to keep that guard and test in step.

## Footgun: the finding fingerprint embeds `line`, so a baseline keyed on it churns on pure code movement

**Status:** resolved | **Created:** 2026-06-01 | **Evidence:** OBSERVED
**Evidence context:** 0.4.0 baseline plan audit.

`makeFinding` (`src/findings.ts`, search: `const fingerprint = createHash`) hashes `[ruleId, filePath, line, symbol]` into the 16-hex fingerprint, and the v1 `applyBaseline` keyed suppression on `(fingerprint, ruleId, filePath)`. Because `line` was inside the hash, inserting code above a baselined finding resurfaced it as "new" even though the defect was unchanged. The 0.4.0 M24 plan assumed the opposite, and that false assumption triggered ADR-013. Resolved by the `gruff.baseline.v3` format: `applyBaseline` (`src/baseline-file.ts`, search: `export function applyBaseline`) matches a line-free identity plus a reviewed `count`, and SARIF `partialFingerprints.gruffFingerprint` now carries `baselineIdentity` (`src/report-renderers.ts`, search: `return { gruffFingerprint: finding.baselineIdentity };`). The line-bearing fingerprint survives for report dedupe (`src/baseline.ts`, search: `function dedupeFindings`); never reintroduce `line` or `fingerprint` as the persistent-baseline match key.

## Footgun: `--format` argParser wiring is inconsistent across commands

**Status:** resolved | **Created:** 2026-05-24 | **Evidence:** ACTUAL_MEASURED
**Evidence context:** original reproduction re-run against HEAD on 2026-08-11.

`summary` once declared `--format` with no Commander argParser and coerced the render format with `rawOptions.format === "json" ? "json" : "text"`, so a typo like `--format=jsno` exited 0 with text output and broke downstream JSON consumers, while `list-rules --format=garbage` failed loudly. Resolved by taking the "argParser everywhere" branch: every `--format` option in `src/cli-program.ts` now passes an explicit parser (`parseAnalyseFormat`, `parseSummaryFormat`, `parseHookFormat`, `parseReportFormat`), including `registerSummaryCommand` (search: `function registerSummaryCommand`). The original reproduction, `gruff-ts summary fixtures --format=garbage --no-config --no-baseline`, now exits 1 with `argument 'garbage' is invalid. must be text or json`. The surviving `const summaryFormat` coercion (search: `const summaryFormat`) is only type narrowing now, because Commander rejects out-of-range values before the action body runs. When adding a `--format` flag to another command, keep the parser; do not reintroduce the silent-fallback half.

## Footgun: `shouldPromptForInit` gates on stdin/stderr TTY but not stdout

**Status:** resolved | **Created:** 2026-05-24 | **Evidence:** OBSERVED
**Evidence context:** re-verified at both the predicate and the caller on 2026-08-11.

The interactive-init prompt originally tested only stdin and stderr, so `gruff-ts analyse . --format=json | jq ...` launched from an interactive shell still saw two TTYs and blocked the pipeline on a prompt the user never asked for. Resolved: `shouldPromptForInit` (`src/init-config.ts`, search: `function shouldPromptForInit`) now refuses to prompt unless all three streams are TTYs, `InitPromptContext` (search: `interface InitPromptContext`) carries `isStdoutTty`, and the caller reads the real handle (`src/cli-program.ts`, search: `isStdoutTty: process.stdout.isTTY === true`). Per-gate coverage is pinned in `src/init-config.test.ts` (search: `shouldPromptForInit suppresses on every individual opt-out gate`). Any future widening of "is this run interactive?" must still reason about all three streams. Note for anchor hygiene: the earlier text of this entry cited a `buildInitPromptContext` helper that has never existed in this repo, which is why the entry outlived its fix.

## Footgun: diff-base replay reconstructs only materialized files

**Status:** resolved | **Created:** 2026-06-11 | **Evidence:** ACTUAL_MEASURED
**Evidence context:** runtime reproduction plus regression test.

`keysFromDiffBase` (`src/hook-contract.ts`, search: `function keysFromDiffBase`), reached through `hookDiffBaseIdentities`, replays the base ref inside a temp tree built only from materialized paths. When a finding depends on a file outside that tree, the base scan misses it, and the hook blames the edit for a pre-existing finding. `design.circular-import` has hit this twice:

- **Members, 2026-06-11.** The tree held only finding anchors, so the base scan saw a partial import graph. Resolved by materializing the `metadata.files` members too; pinned in `src/hook-contract.test.ts` (search: `materializes SCC members`).
- **Manifest, 2026-12-25.** The tree held no `package.json`, which decides whether a member is an ES module. In an ES module, a decorated property can close a cycle that CommonJS leaves open, so the base scan found none. Resolved by materializing every `package.json` above the members; pinned in `src/changed-region-contract.test.ts` (search: `keeps an old entity cycle suppressed in an ES module project`).

When a rule starts to read any file beyond its anchor, add that file to `findingBasePaths` (search: `function findingBasePaths`). A member missing at the base ref is the correct "this cycle is new" signal, not an error.
