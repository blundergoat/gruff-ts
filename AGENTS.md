# AGENTS.md

`gruff-ts` governs AI-generated code: wired in as a coding-agent hook, it forces an agent to produce changes a human who did not write them can sign off on - legible enough to verify, secure where the reviewer's eye slips, and tested for real behavior rather than low-signal ceremony. Mechanically it is a TypeScript project quality analyzer: a dependency-light Node.js/ESM CLI with a thin `src/cli.ts` bootstrap and focused runtime modules under `src/`. It scans TypeScript and JavaScript (`ts`, `tsx`, `js`, `jsx`, `mjs`, `cjs`, `mts`, `cts`) plus config and text assets (`conf`, `config`, `env`, `ini`, `json`, `toml`, `xml`, `yaml`, `yml`, any `.env*` name, and `.npmrc`/`.pypirc`/`.envrc`/`.netrc`); CSS is not scanned, and `src/discovery.ts`:`pushSourceFile` is the only authority. It emits findings across 11 pillars (complexity, dead-code, design, documentation, maintainability, modernisation, naming, security, sensitive-data, size, test-quality). Core invariant: every finding carries a line-free baseline identity (`src/baseline-identity.ts`) so baselines (`gruff.baseline.v4` and read-only `gruff.baseline.v3`, matching identity + count) and report snapshots (`gruff.analysis.v3`) round-trip without churn.

goat-flow version: 1.22.0

## Workspace Boundary

This repo is the **selected target project**. If the controlling goat-flow workspace differs from the target, treat its workflow, dist, and manifest as read-only context, not paths to edit. Inside this target project, only Codex/Antigravity-owned surfaces (`AGENTS.md`, `.codex/`, `.agents/skills/`, `.agents/hooks.json`, shared `.goat-flow/`) are in scope unless the user widens it. Do not modify `CLAUDE.md` or `.claude/` without explicit scope.

## Truth Order

1. User's explicit instruction for this session.
2. This file.
3. `.goat-flow/architecture.md` and `.goat-flow/code-map.md`.
4. Skills loaded on demand from `.agents/skills/`.
5. Existing source under `src/`, `bin/`, `scripts/`.

The Never tier and accepted ADR safety constraints are non-overridable. Approval may release an Ask First boundary or provide the explicit commit/push authorization required below, but it cannot waive safety enforcement.

## Autonomy Tiers

- **Always:** Read source before changing it; run `npm run check` on changed `.ts`; edit within declared scope; append progress lines to the active session log when one exists.
- **Ask First:** Before touching any of: schema strings (`gruff.analysis.v3`, `gruff.summary.v3`, `gruff.baseline.v4`, read-only `gruff.baseline.v3`, `gruff.hotspot.v1`, `gruff.hook.v2`), the `Finding` shape, the default-ignored directory list, baseline file format, dashboard wire format, or `package.json`/`tsconfig.json`. State boundary touched, related code read (file:symbol), footgun checked, local instruction checked, rollback command.
- **Never:** Keep writing after an interruption or a "no changes" instruction; commit/push without explicit ask; relax `tsconfig.json` strict flags; introduce runtime dependencies beyond `commander`, `tsx`, and `typescript` (syntax-only parsing per ADR-012); bypass `.goat-flow/hooks/deny-dangerous.mjs` or `.goat-flow/hooks/deny-git-mutations.mjs`; edit `CLAUDE.md` or `.claude/` (peer agent surfaces).

## Hard Rules

- Modify files in place via `apply_patch`. Never create `_v2`, `_new`, `_backup`, `cli.modified.ts`.
- Severity order: SECURITY > CORRECTNESS > INTEGRATION > PERFORMANCE > STYLE.
- `tsconfig.json` runs with `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`. New code must compile without weakening these.
- Schema versions are public contract - bump only when the user explicitly asks.
- Use semantic anchors (file:`symbolName`) in references, not bare line numbers.
- Sub-agents get one objective, structured return, ≤5 calls; this overrides the larger implementation budget in `skill-conventions.md`.
- No new abstractions or error handling beyond what was asked.
- Ambiguous requirements: present interpretations, do not pick silently.

## Commit Messages

Conventional commits (`type(scope): subject`); observed types: feat, refactor, chore, docs, fix, perf, test. Name the concrete behavior, file family, or command that changed - no bare weak verbs (`update`, `change`, `tweak`) as the whole subject. Full reference: `docs/coding-standards/git-commit-message.md`.

## Key Resources

- **Learning loop** (INDEX-first before every change): `.goat-flow/learning-loop/footguns/`, `.goat-flow/learning-loop/lessons/`, `.goat-flow/learning-loop/patterns/`, `.goat-flow/learning-loop/decisions/`.
- **Tool playbooks**: `.goat-flow/skill-docs/playbooks/README.md` is the full index (e.g. `.goat-flow/skill-docs/playbooks/browser-use.md`, `.goat-flow/skill-docs/playbooks/page-capture.md`) - read BEFORE declaring a tool unavailable.
- Orientation: `.goat-flow/code-map.md`, `.goat-flow/architecture.md`, `.goat-flow/glossary.md`.

## Essential Commands

```bash
npm run check        # tsc --noEmit && npm test
npm test             # node --import tsx --test "src/**/*.test.ts"
npm run start-dev    # tsx src/cli.ts dashboard (binds 127.0.0.1:8767)
./bin/gruff-ts analyse . --fail-on=advisory   # the self-scan gate CI enforces
bash scripts/preflight-checks.sh              # 8-step local gate: version, npm audit, check, self-scan, docs-drift (+fixtures), shellcheck, hook policy
node .goat-flow/hooks/deny-dangerous.mjs --self-test=full && node .goat-flow/hooks/deny-git-mutations.mjs --self-test=full  # verify deny hooks
```

## Execution Loop: READ → SCOPE → ACT → VERIFY

When a `goat-*` skill is active, its Step 0 replaces READ and selects the skill's mode/depth. SCOPE still applies before writes: a skill may write when its selected mode permits writes or the user explicitly approves them. `/goat-plan` File-Write may create gitignored milestone files without a separate approval gate; `/goat-debug` D3 still requires approval before fixes. Resume at ACT after Step 0 output or when a blocking gate releases.

### READ
MUST read relevant files before changes. Never fabricate codebase facts (read live `src/types.ts`, `src/rules.ts`, `src/constants.ts`, and touched modules). For URL, local HTML, localhost, screenshot, rendered UI, or browser-visible behaviour (`dashboard` on `127.0.0.1:8767`), check browser evidence first. Search generated `INDEX.md` files in `.goat-flow/learning-loop/{footguns,lessons,patterns}/` before opening source entries; include `decisions/INDEX.md` for architecture, schema, or setup work. Ignore-aware search tools skip gitignored `.goat-flow/{plans,logs,scratchpad}/`; use `command grep -r` when a sweep must reach them. Before declaring any tool or capability unavailable, read its playbook in `.goat-flow/skill-docs/playbooks/` (e.g. `browser-use.md`, `page-capture.md`) and run its "Availability Check" verbatim - project-local CLI tools at `~/.local/bin/` are valid; do not conflate "no harness/MCP tool" with "no tool". Before editing prose, load its playbook (`changelog.md`, `release-notes.md`, `writing-human-facing-prose.md`, or `writing-agent-facing-instructions.md`).

### SCOPE
Declare intent, complexity tier (Hotfix: 2 reads/3 turns; Standard: 4/10; System: 6/20; Infra: 8/25), mode (Plan/Implement/Explain/Debug/Review), allowed files, non-goals, and max blast radius. Expanding beyond scope = stop and re-scope.

### ACT
Declare `State: [MODE] | Goal: [one line] | Exit: [condition]`. Modes: **Plan** (planning artefacts, exit on LGTM), **Implement** (edit in 2-3 turns via `apply_patch`; 4th read without writing = checkpoint), **Explain** (walkthrough only), **Debug** (file + semantic anchor first, fixes after review), **Review** (investigate first).

### VERIFY
MUST run `npm run check` after touching `src/**/*.ts`, then `./bin/gruff-ts analyse . --fail-on=advisory` (or `bash scripts/preflight-checks.sh`). MUST run `shellcheck` on `.sh` changes and cross-reference grep after renames (`grep -r symbol src/`). For plan work, run `goat-flow plans time start <milestone-file> --category <product|proof|other>`, tick `- [x]` immediately, and close with `goat-flow plans time stop <milestone-file> --finalize`.

**Hallucination red-flags:**
1. **Checks passed.** Quote the literal `tsc`/`node --test` pass line from this session - not paraphrase, not cached output.
2. **Completion.** List the specific files changed this turn or say none changed.
3. **Fix verification.** Run the original repro before claiming a bug is fixed.
4. **Hedged claims.** "Should work", "probably fine", "looks good" are not verification.

Before reporting done, reject the rationalisations in `.goat-flow/skill-docs/skill-preamble.md` (`Rationalisations to reject`). Stop-the-line on broken tests, failed `tsc`, or regression (two corrections = rewind); log VERIFY failures/corrections in `.goat-flow/learning-loop/`.

## Definition of Done
- `npm run check` AND `./bin/gruff-ts analyse . --fail-on=advisory` pass (paste literal pass lines; `bash scripts/preflight-checks.sh` covers both).
- No broken cross-references, unapproved boundary changes (peer-agent files untouched), or missed learning-loop/session updates.

## Artifact Routing
Route "add a footgun" → `.goat-flow/learning-loop/footguns/` (read `README.md` first), "add a lesson" → `.goat-flow/learning-loop/lessons/`, "add a decision/ADR" → `.goat-flow/learning-loop/decisions/`, "add a pattern" → `.goat-flow/learning-loop/patterns/`. Runtime code, hooks, and agent config stay out of scope unless explicitly requested.

## Router Table

| Resource | Path |
|----------|------|
| Instruction file | `AGENTS.md` |
| Architecture | `.goat-flow/architecture.md` |
| Code map / glossary | `.goat-flow/code-map.md`, `.goat-flow/glossary.md` |
| Security policy | `.goat-flow/security-policy.md` (optional; read by goat-security) |
| Learning loop | `.goat-flow/learning-loop/footguns/`, `.goat-flow/learning-loop/lessons/`, `.goat-flow/learning-loop/patterns/`, `.goat-flow/learning-loop/decisions/` |
| Skill reference (meta) | `.goat-flow/skill-docs/` |
| Tool playbooks (README index; tools e.g. browser-use, page-capture; disciplines e.g. changelog, release notes, prose style) | `.goat-flow/skill-docs/playbooks/` - read when a request names one, and BEFORE declaring a tool unavailable |
| Skill-authoring methodology | `.goat-flow/skill-docs/skill-quality-testing/` - load the README, then the topical authoring guide |
| Codex & Antigravity skills/config | `.agents/skills/`, `.agents/hooks.json`, `.codex/config.toml`, `.codex/hooks.json`, `.goat-flow/hooks/` (shared) |
| Source | `src/analyser.ts` (pipeline), `src/rules.ts` (catalogue), `src/cli-program.ts` (commands); `src/cli.ts` is a thin entrypoint |
| Entry point / scripts | `bin/gruff-ts`, `bin/gruff-ts.mjs`, `scripts/preflight-checks.sh`, `scripts/check.sh`, `scripts/start-dev.sh` |
| Fixtures | `fixtures/sample.ts` |
| Build / config | `package.json`, `tsconfig.json` |
| Commit policy | `docs/coding-standards/git-commit-message.md` |
| Workspace notes | `.goat-flow/logs/sessions/`, `.goat-flow/plans/`, `.goat-flow/scratchpad/` |
| Peer instructions | `CLAUDE.md` |
