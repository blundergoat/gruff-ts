---
category: pr-review
last_reviewed: 2026-12-13
---

# PR review patterns

## Pattern: isolate shadowing with a rename control

**Created:** 2026-12-13
**Decision changed:** When a review attributes a finding to a name collision, change only the unrelated declaration's name and compare the reported call sites.

**Context:** An outer variable and a block-local variable can share a name. Renaming the unused outer variable leaves the inner expression and its meaning intact.

**Approach:** Run both spellings through the same rule. Then keep the shadowed use and a genuine use together in the regression fixture. Assert the exact lines so a missing finding and an extra one cannot cancel out in a count.

When every use should report, give each declaration a distinct value and check the values in source order. The test `var stays inside a class static block` in `src/security-rubric-rules.test.ts` checks three hosts. A reader that picked the outer value every time would still report the right lines.

**Evidence:** At `91e7105`, renaming only the outer `url` restored the inner finding. Renaming only the module helper removed the warning on the callback. See `src/security-rubric-rules.test.ts` at `firingLines` and the test `timing comparisons use the module helper only where its binding is visible`.

## Pattern: empirically reproduce multi-agent PR review claims before agreeing

**Created:** 2026-05-24

**Context:** Bot-driven reviews (Copilot, Codex, CodeRabbit) often each leave a dozen comments on the same diff. Some are real bugs, some are theoretical, some are already addressed in a later commit on the same PR, some directly contradict each other. Reading the comments without verification overestimates the agreement signal: three bots flagging similar-sounding findings can still all be wrong. The cost of a small `grep` or shell repro is far less than acting on a phantom bug or dismissing a real one. Applied during PR #3 review (2026-05-23/24): of ~25 surfaced findings across three bots, six survived empirical verification; the remaining ~19 were stale, theoretical, or in active disagreement.

**Approach:** For each claim that names a specific behavior (not a doc/style nit):

1. Open the cited file at the cited symbol on the current branch and read the actual code. PR comments reference an earlier commit; later commits often fix or relocate the code. CodeRabbit explicitly tags its own resolved findings with `✅ Addressed in commit <sha>` - skip those.
2. If the claim is "X happens when Y", build the smallest repro that exercises Y. A 5-line script, a `bin/<cli> --bad-flag`, a temp-directory experiment. Do not reason about whether the bug "would" trigger; trigger it. Examples that worked: a minimal Commander script with an async action that throws after `setTimeout` to verify the `parse` vs `parseAsync` claim; a `/tmp` directory with one of the non-`.gruff-ts.yaml` config names to verify the init precedence guard; `gruff-ts summary fixtures --format=garbage` to verify the silent-coercion claim.
3. When two agents contradict each other (e.g., one says "fail fast on unknown `--format`", another says "preserve permissive fallback"), the existing code already encodes a decision. Read the surrounding comment to find what the maintainer intended, then update either the code or the comment to match. Do not silently flip behavior just to satisfy one bot.
4. Bucket findings into `OBSERVED` (your own repro confirmed it), `THEORETICAL` (the bot's reasoning is correct but the threat model does not apply - e.g. TOCTOU on a single-user CLI write), `STALE` (already addressed in a later commit), `DISAGREE` (two bots contradict; resolve by reading code). Report the bucket and the reason explicitly. Lazy "agree with all" inflates noise; lazy "disagree with all" misses real bugs.
5. Land each regression test in the existing domain test file for the subsystem it fixes instead of bundling cross-subsystem fixes into a PR-numbered file (see `.goat-flow/learning-loop/lessons/workflow.md`, search: `## Lesson: name new source and test files by domain responsibility, never by PR, ticket, or milestone batch`).

The repros for PR #3 took ~10 minutes total and produced concrete evidence to attach to each verdict, which is what the operator can actually act on.

**Reinforced (PR #6, 2026-06-04):** Two refinements held up on a second multi-bot review. (1) Check the *premise*, not just the *mechanism*. Copilot claimed a `.gruff-ts.yaml` test fixture had "an extra leading space before `rules:`" that would make the parser throw on unexpected indent. The mechanism is real - `config-parse.ts` (search: `function assertYamlIndent`) does throw on over-indent - but the premise was false: no leading space existed. Reading the raw bytes plus a full `node --test` run (22/22 on the two touched files) refuted it. A correct-sounding mechanism wrapped around a hallucinated premise is the common bot failure mode; verify the fact the claim rests on, not just its logic. (2) A real *signal* can ship with a wrong *fix*. CodeRabbit's MD038 flag on a footgun line was a genuine defect (escaped backticks were mangling the render), but its suggested edit tightened an already-correct nearby anchor instead of the escaped-backtick source. Confirm the defect, then fix the actual cause - do not apply a bot's literal patch on trust. See `.goat-flow/learning-loop/footguns/docs-authoring.md` (search: `escaped backticks`).

**Reinforced (PR #9, 2026-08-16):** A third multi-bot pass inverted the usual hit rate and produced a fourth refinement. All six distinct claims raised in a 48-hour window - one Cursor Bugbot, five Codex - reproduced. PR #3 confirmed 6 of ~25; here it was 6 of 6. The difference was the *kind* of claim: every one named a specific input and a specific wrong output ("`watch --no-color git push` exits 0", "`--differences=permanent` reaches the unknown-option path"), and several said the bot had already run the repro. Treat "the claim carries a concrete input and an asserted observation" as the signal worth spending a repro on, ahead of which bot raised it or how many agreed. Two further notes: (1) a bot can be right about the defect and still under-report its extent - the `xargs --eof`/`--replace` report missed that `-e` and `-i` share the same optional-argument grammar, and the `watch --color` report missed `--beep`, so after confirming a claim, sweep its whole option table rather than patching the named case; (2) a claim about a *gate* deserves the same treatment as a claim about product code - the report that `release-truth.test.ts` did not catch a widened allowlist was correct, and the fixture-count design had read as sufficient to two prior reviewers. See `.goat-flow/learning-loop/lessons/verification.md` (search: `prove a gate fails in every direction`).
