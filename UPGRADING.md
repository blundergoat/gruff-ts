# Upgrading

How to move a project between `gruff-ts` releases, what each upgrade changes, and how to roll back if the timing is wrong.

## Refresh your config after upgrading

Save a copy of `.gruff-ts.yaml` before running `npx gruff-ts init --force`. Review the diff and the list of removed settings. The command keeps your ignored paths and settings that differ from the installed defaults. It removes matching values, including any you pinned deliberately. Add those pins back if you want to keep them across future upgrades.

When the file uses `profile`, `init --force` keeps local rule entries. Removing one could bring a different profile setting back into effect.

Older starters can still pin a previous default. To adopt a changed default, delete the old override and run `npx gruff-ts analyse .` to review the effect. If the rule has no other settings, delete its whole entry.

For legacy YAML, run `npx gruff-ts migrate-config --config .gruff-ts.yaml --output gruff-ts.migrated.yaml` first. Review the new file before replacing the original. To roll back, restore the original file and the version of Gruff that read it.

## What stays stable within a minor line, such as `0.9.x`

- Rule IDs keep their meaning and are never renamed or repurposed mid-line.
- Config filenames and documented keys stay compatible.
- Exit codes for `--fail-on` stay fixed.
- Output schema versions bump only on a minor release.

## What breaks in `0.9.0`

Your configuration still loads. If you use a baseline, keep the original file and the version of Gruff that wrote it.

- **BREAKING: TypeScript now writes `gruff.baseline.v4`.** An older reader could silently assign a review to a different function with the same name. It rejects v4 with exit `2`. Version 0.9.0 can read your TypeScript `gruff.baseline.v3` file. It refuses to replace that file, even with `--force`. [Upgrade reviews separately](#upgrade-a-typescript-v3-baseline).
- **The complex-function rationale check is now opt-in.** To keep receiving it, set `rules.docs.missing-why-for-complex-code.enabled` to `true` in `.gruff-ts.yaml`. Only an explicit `enabled: true` keeps it running. An entry that sets just its `severity` no longer does. If you enable it after saving with it off, expect unreviewed rationales to appear.
- **A few code-scanning alerts can close and reopen once.** The corrected numbers also identify SARIF results. In eight projects, 244 of 42,540 identities changed.
- **BREAKING: a changed-line run can't save a baseline.** `--generate-baseline` exits with code `2` with a diff or line filter such as `--diff`, `--since` or `--changed-ranges`, even with `--force`. Save from a run without those options.
- **A narrower scan can't replace a baseline.** `--generate-baseline` exits with code `2` if it would drop reviews that it did not check. Repeat the original scan, or pass `--force` to drop them.
- **A bare `--generate-baseline` saves at the project root.** To keep saving in the current directory, type `--generate-baseline gruff-baseline.json`.
- **Some findings in your baseline can come back as new.** A gate that used to pass can then fail. This affects `docs.missing-public-doc` on a class with a decorator, and `design.circular-import` on a cycle that now has fewer files. Review them before saving to a separate path.

Upgrade with `npm install --save-dev @blundergoat/gruff-ts@^0.9.0`.

### Upgrade a TypeScript v3 baseline

A leading comment, or a warning on a variable or type, used to take a number from the functions with
the same name. The same saved key could mean “the first function” in one revision and “the second
method” in another. Version 0.9.0 numbers functions first, in the order they appear. A line move alone still preserves a
review. File-level matches and first declarations retain their counts, except for four checks that
read the comment above a function: `docs.missing-error-behavior-doc`, `docs.missing-invariant-doc`,
`docs.missing-side-effect-doc` and `docs.missing-why-for-complex-code`. A name is also uncertain when it
belongs to a function stored in a class field, such as `load = () => {}`, or when a function shares it
with a variable or type that has a warning. For all of these and for later ranks, Gruff leaves uncertain
findings visible as new. It reports `baseline-review-required` and
leaves unverified reviews out of the resolved count. A gate such as `--fail-on-new` can therefore
fail on the first scan.

1. Keep the v3 file untouched. With the old tool, check out the exact reviewed revision and repeat
   the original scan with the same paths, config, rule selection and limits. Compare the unfiltered
   findings, files actually checked, skipped files and accepted counts. Reproducing the filename
   or the current warning total alone cannot establish who was reviewed.
2. On that revision, compare each changed finding with its declaration. Check both the prior rule
   settings and the settings you plan to use. If you cannot reproduce the review, or coverage
   differs, review the affected findings yourself. Saving the current branch without checking it
   can also accept new warnings.
3. With 0.9.0, save the verified selection to an unused file in the project. For a full-project
   scan, run the commands below on the reviewed revision. Then repeat the second one on the
   current branch.

   ```bash
   npx gruff-ts analyse . --generate-baseline gruff-baseline.v4.json
   npx gruff-ts analyse . --baseline gruff-baseline.v4.json
   ```

4. Make the new file the default and commit both files. CI, hooks and plain scans then load v4.
   If they pass another filename to `--baseline`, use that name instead of `gruff-baseline.json`.

   ```bash
   mv gruff-baseline.json gruff-baseline.v3.json
   mv gruff-baseline.v4.json gruff-baseline.json
   ```

To roll back, restore the pinned earlier tool and move the v3 file back to its old name. Never change the
schema label by hand. `--migrate-baseline` accepts only 0.5 files and writes a separate v4 file.

## What breaks in `0.8.0`

Your config and `gruff.baseline.v3` baseline from `0.7.0` still load, and JSON schema names stay the same.

- **BREAKING: some file names stop a scan.** A source path with a drive prefix such as `C:`, or a literal backslash on Linux or macOS, exits with code `2`. Rename the file or exclude it with `paths.ignore`, where you write a backslash in the name as `/`.
- **BREAKING: links out of the project stop a diff scan.** With `--diff` or `--since`, a path that links to source files outside the project exits with code `2`. Pass the real path instead.
- **BREAKING: moved files are checked in full.** `analyse --diff`, `analyse --since` and `hook --diff` report every finding in a file that you move or rename without editing, so a gate that used to pass can now fail. If you use a baseline, regenerate it after the move to accept the old findings.
- **A reversed patch exits with code `2`.** `--diff -` refuses the output of `git diff -R`, because its line numbers may not match your files. Pipe the patch without `-R`, or swap the two revisions. Gruff cannot recognise a reversed patch made with `--no-prefix`.
- **Two more kinds of patch exit with code `2`.** `--diff -` refuses a patch that names an added or deleted file without its content, as `git diff -D` does for deletions. It also refuses a patch made with `diff.mnemonicPrefix`. Pipe the patch without `-D`, and with `--src-prefix=a/ --dst-prefix=b/`.
- **A source file with a NUL byte fails a diff scan.** Diff scans now read files that Git marks as binary, and exit with code `2` for one that contains a NUL byte.
- **`--profile security` and `--profile default` are built in.** To load a profile file with one of these names, give its path, such as `./security.yaml`.

Upgrade with `npm install --save-dev @blundergoat/gruff-ts@^0.8.0`.

## What breaks in `0.6.0`

`0.6.0` is a coordinated family release: the same contract breaks land across all five gruff ports at once, so a polyglot repo only migrates once.

### Machine contracts and CLI behavior

- **Node.js 22.12 or newer is required** - `engines` moves from `>=22` to `>=22.12.0` because the CLI's argument parser, Commander 15, requires it. Update Node.js within the 22 line, or move to 24 or 26.
- **JSON envelopes move from v2 to v3** - `analyse` and `report --format=json` emit `gruff.analysis.v3`; `summary --format=json` emits `gruff.summary.v3` (the same shape without top-level `findings`, so `--top` affects text output only). Update consumers to gate on `schemaVersion`, read `file` instead of `filePath`, read `score.composite.{score,grade}`, and read `paths.details` instead of `paths.skipped`. See the full mapping in [Output Formats](docs/output-formats.md).
- **Agent-hook envelope moves to `gruff.hook.v2`** - `contractVersion` bumps and the envelope adds two required keys: `run` (mode, scope, operands, `analysedFiles`, applied baseline) and `suppressions` (audit rows). Exit codes are fixed at `0` (nothing hit a requested gate), `1` (an explicit `--fail-on`, `--fail-on-new`, or `--fail-on-diagnostics` gate tripped), and `2` (the run could not complete). Consumers that read only the keys they need keep working; schema validators must accept the two new keys.
- **`list-rules --format=json` adopts the family rule shape** - Each rule uses `id` (was `ruleId`), `defaultSeverity` (was `severity`), and a named `thresholds` map (was scalar `threshold`). `list-rules <id> --format=json` publishes the same shape under `rule`. Analysis findings still carry `ruleId`.
- **`summary` exits `0` by default** - `summary`'s default `--fail-on` moves from `advisory` to `none`. CI jobs that expect `summary` to fail on findings must pass `--fail-on advisory` (or another severity) or set `failOn.summary` in `.gruff-ts.yaml`. Configs generated by an earlier `init` already pin `summary: advisory`.
- **`report --no-baseline` is removed** - `report` never applied baselines, so `--no-baseline` was a silent no-op and now exits `2`. Remove it from `report` commands; `analyse` and `summary` keep the flag.
- **Invalid ranges and unusable baselines exit `2`** - An empty (`--changed-ranges=`) or malformed `--changed-ranges` value exits `2` with a `changed-region` diagnostic and no findings instead of silently scanning the whole repo or crashing. Callers computing dynamic ranges should skip the run when the range is empty. Missing, malformed, or 0.5 `--baseline` files exit `2` with a `baseline-error` diagnostic instead of exit `1`.

### Configuration and validation

- **Per-command exit gates move from `minimumSeverity:` to `failOn:`** - `minimumSeverity:` is now a single display floor (`advisory`, `warning`, or `error`) that filters printed output without changing scores or exit codes. A 0.5 per-command map under `minimumSeverity:` exits `2` until renamed to `failOn:` (keeping `analyse`, `summary`, and `report`, rejecting `dashboard`).
- **`allowlists.secretPreviews` and unknown rule keys are rejected** - `allowlists.secretPreviews` is removed because reports use fixed category markers unconditionally. Inside `rules.<id>`, only `enabled`, `severity`, `threshold`, and `options` are accepted; any other key (including `thresholds:`) exits `2`.
- **Tracking tokens come from config** - Workflow-specific references (ADR numbers, milestone IDs, task paths) no longer count automatically as tracking or rationale. Add regexes under `allowlists.trackingTokens` for `docs.todo-without-tracking`, `modernisation.ts-comment-without-rationale`, and `waste.swallowed-catch`.
- **`gruff-ts migrate-config` handles 0.5 configs automatically** - Run `gruff-ts migrate-config --config <old> --output <new>` to rename `minimumSeverity:`, strip all retired rules, allowlist keys, `secretPreviews`, and retired `sensitiveExclusions:`, and validate the output before writing.

### Baselines, identities, and SARIF

- **Baselines move to `gruff.baseline.v3` with line-free identities** - Each row stores a line-free SHA-256 identity (`symbol#ordinal` or a digit-normalised message) plus an accepted count, so line shifts stop expiring reviews and same-named declarations stay separate. `0.5` baselines fail closed with exit `2`; migrate them with `--migrate-baseline`.
- **Sensitive-data findings can no longer be baselined** - Baselines record secret counts under `sensitive.counts` without storing rows or paths, and hand-written rows cannot suppress a secret. Replace baselined secrets with reason-bearing entries under `sensitiveExclusions:`.
- **SARIF `partialFingerprints.gruffFingerprint` switches to the durable identity** - Existing code-scanning alerts close and reopen once on upgrade, then survive ordinary edits. Sensitive-data findings publish no `partialFingerprints` so alerts are not grouped under a durable key.

### Scoring

- **Normalized confidence-weighted scoring** - Pillar scores now use `floor + (100 - floor) / (1 + density / densityScale)` over evaluated script files, so repo size no longer drags down grades. Error weight rises from `8` to `12`, advisory weight drops from `1.5` to `1`, and findings weigh by confidence (`0.5` low, `0.75` medium, `1.0` high).
- **`score.pillars[]` lists every rule-backed pillar and composites can be `null`** - Every pillar now appears with `applicable` and `grade`, and `score.composite.{score,grade}` return `null` (`Composite: n/a (nothing evaluated)`) when zero scripts were evaluated instead of reporting `100` / `A`.

### Rules, defaults, and discovery

- **40 low-precision rules are removed (ADR-021)** - Removed after the 0.6.0 precision measurement:
  - Complexity & design: `complexity.cognitive`, `design.deep-relative-import`
  - Documentation: `docs.magic-threshold-without-rationale`, `docs.stale-comment`, `docs.useless-docblock`
  - Modernisation: `modernisation.loose-equality`, `modernisation.nullish-coalescing-candidate`, `modernisation.object-spread-candidate`, `modernisation.optional-chaining-candidate`, `modernisation.public-property`
  - Naming: `naming.acronym-case`, `naming.boolean-prefix`, `naming.generic-function`, `naming.generic-parameter`, `naming.hungarian-notation`, `naming.inconsistent-casing`, `naming.negative-boolean`
  - Security & sensitive data: `security.floating-promise`, `security.github-actions-broad-permissions`, `security.insecure-random`, `security.process-exec`, `security.proto-access`, `security.risky-lifecycle-script`, `sensitive-data.hardcoded-env-value`, `sensitive-data.high-entropy-string`
  - Test quality: `test-quality.conditional-logic`, `test-quality.exception-type-only`, `test-quality.magic-number-assertion`, `test-quality.mock-only-test`, `test-quality.no-assertions`, `test-quality.no-throw-only-test`, `test-quality.only-skip`, `test-quality.sleep-in-test`, `test-quality.snapshot-only-test`
  - Maintainability (`waste.*`): `waste.commented-out-code`, `waste.console-log`, `waste.empty-function`, `waste.redundant-boolean-cast`, `waste.redundant-variable`, `waste.unused-parameter`
  - Their seven allowlist keys are also removed: `acceptedBooleanNames`, `acceptedCasingPairs`, `bannedGenericNames`, `booleanPrefixes`, `hungarianPrefixes`, `knownAcronyms`, `negativeBooleanAllowed`.
  - Any config, `sensitiveExclusions:` entry, or `--include-rule`/`--exclude-rule` flag naming a retired ID exits `2`. Use `gruff-ts migrate-config` to prune old configs automatically, or `gruff-ts init --force` to reset to defaults. Baseline rows for retired rules still load and report as resolved. `docs.missing-why-for-complex-code` keeps a fixed cognitive-complexity trigger of 15, and ESLint `no-console`, `eqeqeq`, and `no-unused-vars` comments no longer suppress anything.
- **12 rules are off by default (ADR-021)** - `complexity.cyclomatic`, `docs.missing-invariant-doc`, `docs.missing-side-effect-doc`, `security.inner-html`, `security.open-redirect-candidate`, `security.path-traversal-candidate`, `security.unsafe-deserialization`, `sensitive-data.aws-access-key`, `sensitive-data.database-url-password`, `sensitive-data.jwt-token`, `waste.swallowed-catch`, and `waste.useless-return` require `rules.<id>.enabled: true`. Older `init`-generated configs already set `enabled: true` and keep them on; before `0.10.0`, narrowing `--include-rule` to disabled rules exits `2`.
- **Every `sensitive-data.*` rule defaults to `warning` and detects AWS `ASIA` tokens** - All eight surviving sensitive-data rules move from `error` to `warning` (use `--fail-on=warning` or per-rule `severity: error` to keep failing builds on them), and `sensitive-data.aws-access-key` now reports temporary `ASIA` session keys alongside `AKIA` keys.
- **Security and sensitive-data rules skip test, fixture, and example paths** - Files under `test`, `tests`, `__tests__`, `spec`, `testdata`, `fixtures`, or `examples` (any case) or named like a test are skipped with counted `source: "built-in"` audit rows. Real secrets or unsafe calls inside those paths are no longer reported.
- **JSDoc tag rules require `/** ... */` contracts across non-test callables** - File overviews and section dividers no longer count as function docblocks, and `everyCallable` is on by default for `docs.missing-param-tag` and `docs.missing-return-tag`. On non-test source (skipping test files while keeping fixture directories checked), both rules require `/** ... */` blocks with described tags rather than `//` or `/* */` comments, `docs.missing-return-tag` requires described `@returns` on every checked callable including `void` (excluding constructors and setters), `docs.stale-param-tag` covers all non-test `everyCallable` targets (accepting destructured object and dotted-key tags), and undocumented public methods of exported classes report as `docs.missing-exported-function-doc` (`warning`). Set `everyCallable: false` on both rules to keep the earlier export-only scope.
- **Default discovery follows the family fallback policy** - Non-VCS fallbacks defer to any governing `.gitignore` and match at any depth, committed control metadata stays scannable, explicit file arguments bypass Git and fallback exclusions, VCS internals remain blocked even with `--include-ignored`, and vendored directories, `dist`, and `.min.` files are skipped by default. `cache`, `generated`, `target`, and `tmp` are no longer skipped by default; add them to `paths.ignore` if Git does not already ignore them.

## Upgrade workflow (`0.5.x` -> `0.6.0`)

1. Check which breaks above affect your project. A repo with no committed baseline and no hand-written config is mostly affected by the rule and default changes.
2. Upgrade the package:

   ```bash
   npm install --save-dev @blundergoat/gruff-ts@^0.6
   ```

3. Migrate or regenerate your config (if you have one):
   - Keep surviving overrides: `npx gruff-ts migrate-config --config .gruff-ts.yaml --output .gruff-ts.060.yaml` (use a fresh filename with the same extension; YAML stays YAML and JSON stays JSON), inspect the diff, then replace `.gruff-ts.yaml`.
   - In 0.6.0, `npx gruff-ts init --force` reset rule settings to shipped defaults. For the current release, see [Refresh your config after upgrading](#refresh-your-config-after-upgrading).
4. Migrate your baseline (if you have one) instead of regenerating it from scratch:

   ```bash
   npx gruff-ts analyse --migrate-baseline gruff-baseline.json --generate-baseline gruff-baseline.060.json --fail-on=none
   ```

   This writes a separate file and leaves your `0.5` baseline untouched.
5. Run `npx gruff-ts summary . --baseline gruff-baseline.060.json` and compare finding counts against your previous run (passing `--baseline` avoids auto-loading the incompatible `0.5` `gruff-baseline.json`). Once satisfied, back up the `0.5` file if you need a rollback path and move `gruff-baseline.060.json` into `gruff-baseline.json`.

## Limitations

- `0.5` baselines cannot be read directly by `0.6.0`; migrate them with `--migrate-baseline` rather than hand-editing.
- Sensitive-data findings cannot be baselined; move any previously baselined sample secret to a reason-bearing `sensitiveExclusions:` entry.
- Finding identities change once at `0.6.0`, so reviewed findings look new until baseline migration runs.

## Rolling back

If now is not the right time to upgrade, pin the line you came from:

```bash
npm install --save-dev @blundergoat/gruff-ts@~0.8
```

Use `@~0.7`, `@~0.6` or `@~0.5` if you came from one of those. Keep the config and baseline files you had before the upgrade: the version that wrote them still reads them, and the migration commands still convert `0.5` files when you return.

## Reporting an upgrade regression

Open an issue at <https://github.com/blundergoat/gruff-ts/issues> with the versions you moved between, the command you ran, and the finding that changed. Any finding that shifted without a listed break above is a regression, not an upgrade cost.
