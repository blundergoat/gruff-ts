# Code Map

```
gruff-ts/
├── AGENTS.md                      = Codex instruction file (hot path; do not edit peer Claude surfaces)
├── CLAUDE.md                      = Claude instruction file (peer-agent surface; do not edit during Codex turns)
├── README.md                      = user-facing CLI overview, workflows, config, safety notes, and development commands
├── CHANGELOG.md                   = dated public release notes, newest first; the unreleased version heads the file
├── CONTRIBUTING.md                = contributor setup, rule-change checklist, docs expectations
├── SECURITY.md                    = public vulnerability reporting and security boundaries
├── package.json                   = npm manifest; declares bin "gruff-ts" -> bin/gruff-ts.mjs; runtime dependencies are commander and typescript
├── package-lock.json              = npm lockfile
├── tsconfig.json                  = strict + noUncheckedIndexedAccess + exactOptionalPropertyTypes
├── .gruff-ts.yaml                 = repo-level gruff-ts YAML config
├── .gitignore                     = ignores node_modules, dist, .gruff-history.json, gruff-baseline.json, local agent settings
├── .npmignore                     = secondary npm ignore list; package.json files allowlist remains authoritative
├── docs/
│   ├── README.md                  = docs index; pairs with the top-level README as the user-facing surface
│   ├── agent-hook.md              = coding-agent hook contract and diff-scoped gating (cited by architecture.md)
│   ├── ci-integration.md          = wiring the self-scan and exit codes into CI
│   ├── configuration.md           = config shape, ignored paths, allowlists, thresholds/options
│   ├── dashboard.md               = local dashboard usage and routes
│   ├── output-formats.md          = text/json/html/markdown/github/hotspot/sarif rendering
│   ├── philosophy.md              = product framing: governing AI-generated code (cited by architecture.md)
│   ├── releasing.md               = public release checklist, version bump, and installed-tarball smoke gates
│   ├── reports-and-ci.md          = output formats, exit codes, baselines, SARIF/GitHub, dashboard
│   ├── rules.md                   = per-rule catalogue with pillar counts
│   └── coding-standards/
│       └── git-commit-message.md  = commit-message reference the agent instruction files cite as authority
│
├── .github/
│   ├── copilot-instructions.md    = Copilot instruction file (peer-agent surface; sweep with CLAUDE.md + AGENTS.md)
│   ├── git-commit-instructions.md = project commit-message policy
│   ├── hooks/hooks.json           = Copilot hook registration (scripts shared in .goat-flow/hooks/)
│   ├── skills/                    = installed Copilot skill copies (goat, goat-clarity, goat-plan/debug/review/critique/security/qa)
│   └── workflows/ci.yml           = npm ci → npm run check → gruff-ts self-scan on main/dev push/PR
│
├── bin/
│   ├── gruff-ts                   = POSIX shell shim; execs node "$SCRIPT_DIR/gruff-ts.mjs" "$@"
│   └── gruff-ts.mjs               = runs src/cli.ts through tsx in a checkout or compiled JavaScript in an installation
│
├── src/                           = modular runtime plus focused Node test coverage
│   ├── cli.ts                     = thin CLI bootstrap and public re-exports; delegates to analyser.ts
│   ├── cli-program.ts             = Commander wiring for the twelve registered commands and shared option normalization
│   ├── hook-contract.ts           = gruff.hook.v2 reports and new-only filtering
│   ├── quick-answers.ts           = hook capabilities, version replies and private compile cache
│   ├── analyser.ts                = scan orchestrator: config -> discovery -> shared parse -> rules -> baseline -> report
│   ├── changed-regions.ts         = --diff/--since/--changed-ranges region parsing and finding attribution
│   ├── parsed-script.ts           = one TypeScript syntax parse per script, shared by callable, docs, flow, and complexity consumers
│   ├── complexity-metrics.ts      = syntax-aware cyclomatic, cognitive, and nesting measurements with deterministic breakdowns
│   ├── discovery.ts               = source walk, gitignore handling, supported extensions, and default ignored directories
│   ├── check-ignore.ts            = check-ignore command core over the shared discovery ignore engine
│   ├── project-rules.ts           = cross-file imports, cycles, module concentration, and nearby-test analysis
│   ├── blocks.ts                  = callable-owned size, complexity, waste, naming, and documentation rules
│   ├── line-rules.ts              = per-line modernisation, naming, security, and waste patterns
│   ├── class-rules.ts             = exported-declaration docs, class/file-name mismatch and readonly candidates
│   ├── public-exports.ts          = supported public declaration inventory for class/file contract checks
│   ├── dead-code-rules.ts         = unreachable code, unused imports, and unused private methods
│   ├── doc-rules.ts               = file overview, public docs, JSDoc tag, and interface rules
│   ├── comment-rules.ts           = stale comment, tracking, suppression, and rationale rules
│   ├── comment-scanner.ts         = JavaScript and TypeScript comment records consumed by comment rules
│   ├── context-doc-rules.ts       = maintainer-context documentation rubrics
│   ├── fixture-purpose-rules.ts   = fixture-purpose rubric pack
│   ├── test-block-rules.ts        = setup, assertion, mock, sleep, loop, and structural test rules
│   ├── duplicate-test-group-rules.ts = opt-in complete test groups from the shared AST, preserving lexical containers and literal boundaries
│   ├── safety-rules.ts            = type-safety, async reliability, catch, and throw rules
│   ├── security-flow-rules.ts     = syntax-aware source-to-sink candidates and unsafe parser/execution checks
│   ├── github-actions-rules.ts    = GitHub Actions workflow rules
│   ├── github-actions-event-guards.ts = bounded event-guard proof that keeps unreachable workflow secret sinks quiet
│   ├── naming-pushers.ts          = shared naming finding emitters and remediation metadata
│   ├── project-config-rules.ts    = package, TypeScript, workflow, dependency, and config-health rules
│   ├── sensitive-data-rules.ts    = secret-like detectors with allowlisted redacted previews
│   ├── sensitive-exclusions.ts    = sensitiveExclusions config section, validator, matcher, and audit counter
│   ├── source-text.ts             = non-code masking and source-text helpers
│   ├── text-scans.ts              = tracking-marker summaries, byte lines, and generic text scans
│   ├── baseline-file.ts           = v4 baseline read/write/apply, conservative v3 reads, 0.5 migration, and unusable-file errors
│   ├── baseline-identity.ts       = line-free baseline identity per finding (family finding-identity contract)
│   ├── baseline-options.ts        = baseline option resolution shared by CLI commands
│   ├── baseline.ts                = canonical finding order, dedupe, and score-history recording
│   ├── scoring.ts                 = report scoring, summaries, and finding exit semantics
│   ├── pillar-summary.ts          = canonical summary pillar rows and ordering
│   ├── rules.ts                   = public rule catalogue, listed by `gruff-ts list-rules`
│   ├── profiles.ts                = built-in rule profile presets that profile: and --profile resolve
│   ├── selectors.ts               = execution versus presentation rule selectors
│   ├── rule-list.ts               = list-rules, profile list, and shell completion rendering
│   ├── dashboard.ts               = loopback dashboard server and scan endpoint
│   ├── report-html.ts             = escaped self-contained HTML and dashboard report rendering
│   ├── report-renderers.ts        = text, JSON, Markdown, GitHub, hotspot, SARIF, and summary rendering
│   ├── config.ts                  = config loading and effective rule settings
│   ├── config-parse.ts            = dependency-free YAML subset parsing and value narrowing
│   ├── config-preservation.ts     = fields retained across init --force regeneration
│   ├── init-config.ts             = init seed rendering and guarded (re)generation of .gruff-ts.yaml
│   ├── migrate-config.ts          = out-of-place 0.5 -> 0.6 config rewrite behind migrate-config
│   ├── config-load-error.ts       = user-facing config error and remediation context
│   ├── findings.ts                = stable finding construction and fingerprint identity
│   ├── findings-helpers.ts        = shared finding helpers and centralized severity overrides
│   ├── static-analysis-redundant-rules.ts = low-signal static-analysis test detection
│   ├── types.ts                   = public Finding, report, option, config, and descriptor types
│   ├── constants.ts               = package version constant
│   ├── test-fixtures.ts           = shared synthetic projects and fixture helpers for tests
│   └── *.test.ts                  = focused Node suites for rules, CLI, reports, contracts, and release truth
│
├── scripts/
│   ├── build-dist.mjs             = bundles the CLI, quick answers and worker for npm
│   ├── bump-version.sh            = semver bump/check for package.json + src/constants.ts
│   ├── check.sh                   = wrapper for `npm run check` (tsc --noEmit && npm test)
│   ├── dependency-install.sh      = pinned dependency install helper
│   ├── dependency-update.sh       = dependency bump helper
│   ├── npm-publish.sh             = publish helper run after the release gates pass
│   ├── pack-smoke.sh              = pack, manifest, fresh-install, output, and exit-semantics release gate
│   ├── preflight-checks.sh        = 8-check local gate: version consistency, npm audit, npm run check, gruff self-scan,
│   │                                documentation drift + its mutation fixtures, shellcheck, and the deny/post-turn hook policy self-tests
│   ├── start-dev.sh               = wrapper for `npm run start-dev` with env host/port/project-root overrides
│   └── test-performance.sh        = gruff-perf.v1 performance matrix/baseline helper
│
├── fixtures/
│   └── sample.ts                  = sample source used by manual smoke tests / dashboard
│
├── .claude/                       = Claude Code agent surface (no hooks/ dir; the scripts live in .goat-flow/hooks/)
│   ├── settings.json              = Claude permissions and hook registrations for pre-tool checks,
│   │                                edited-source feedback and the Stop check via .goat-flow/hooks/run-hook.mjs
│   ├── settings.local.json        = local-only overrides (gitignored)
│   └── skills/
│       ├── goat/                  = dispatcher skill
│       ├── goat-clarity/          = comment, naming, and placement remediation skill
│       ├── goat-plan/             = milestone planner
│       ├── goat-debug/            = debug skill
│       ├── goat-review/           = code review skill
│       ├── goat-critique/         = multi-perspective critique skill
│       ├── goat-security/         = security review skill
│       └── goat-qa/               = QA/test skill
│
├── .agents/                       = shared Codex and Antigravity skills plus Antigravity hook registrations (.agents/hooks.json)
├── .codex/                        = Codex config, permission profile, and hook registrations (.codex/hooks.json)
│
├── .goat-flow/                    = shared project guidance, learning loop and skill references
│   ├── config.yaml                = goat-flow version, skill install policy, and hook toggles
│   ├── architecture.md            = system overview (this companion file)
│   ├── code-map.md                = this file
│   ├── glossary.md                = domain term definitions
│   ├── security-policy.md         = scoped security review policy (`.goat-flow/security-policy.md`, read by goat-security)
│   ├── hooks/                     = shared Node hooks and the optional milestone timer
│   ├── learning-loop/{footguns,lessons,patterns,decisions}/ = learning loop dirs (READMEs inside)
│   ├── plans/, scratchpad/        = milestone plans + ephemeral work (gitignored contents)
│   ├── logs/sessions/, logs/quality/, logs/critiques/, logs/security/    = local continuity + skill output
│   ├── skill-docs/                = meta references (skill-preamble, skill-conventions, README)
│   └── skill-docs/playbooks/README.md = playbook index and selection guidance
│
├── node_modules/                  = vendored npm dependencies; never edit. Holds the goat-flow package whose
│                                    workflow/hooks/ templates the installed .goat-flow/hooks/ scripts diff against
└── .idea/                         = JetBrains IDE config (gitignored, do not edit)
```

Generated/gitignored at runtime (paths exist only after the user runs them):
- `gruff-baseline.json` - written by `analyse --generate-baseline`
- `.gruff-history.json` - written by `analyse --history-file <path>`
- `dist/` - generated by `npm run build` for the installed package. Checkouts run `src/cli.ts` even when this directory exists.
