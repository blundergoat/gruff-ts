# gruff-ts

`gruff-ts` governs AI-generated code. Wired in as a coding-agent hook, it pushes an agent to produce changes a human who did not write them can sign off on: readable enough to verify by eye, guarded against unsafe patterns reviewers easily miss, and backed by tests that check real behavior instead of padding coverage.

Under the hood it is a lightweight static analyser for TypeScript and JavaScript. It scans source, tests, package metadata, and config files, then outputs reports for terminals, CI annotations, SARIF code scanning, static HTML, and a local dashboard. Because it relies on static heuristics, run it alongside `tsc`, ESLint, tests, dependency scanners, and code review rather than instead of them.

## Why gruff-ts Exists

When AI writes the code, the reviewer is never the author. The agent holds full context while editing; the human asked to approve the diff does not. Conventional linters assume an author who already understands the code and just wants it tidy. `gruff-ts` optimises for the person reviewing code they did not write.

That breaks into three goals:

- **Verifiable.** A reviewer should be able to confirm what a change does by reading it, without reconstructing what the agent had in mind. Complexity, size, naming, and documentation rules push code toward plain intent.
- **Secure where the eye slips.** Human reviewers routinely skim past disabled TLS verification, `eval` and `new Function`, injection-shaped string building, and committed secrets. Security and sensitive-data rules catch those mechanically.
- **Honestly tested.** Tests should buy confidence, not line count. The test-quality pillar flags tautological assertions, shape-only checks that duplicate TypeScript, unused mocks, unlabelled assertion loops, global state mutation, and copy-pasted test bodies so an agent cannot clear a "write tests" step with padding.

Documentation rules are strict on purpose, even on a private one-liner. Coding agents often write code that looks plausible while misunderstanding the requirement. Requiring a doc comment stating intent, parameters, return behavior, and error conditions gives the reviewer an independent claim to check against the implementation - a mismatch between the comment and the code is an immediate warning sign.

Run as a hook on agent edits, `gruff-ts` gives the agent its findings right after each edit, while they are easy to fix. That feedback is advice, and an agent can ignore it. To stop a change, [set a gate](docs/agent-hook.md#picking-the-gate-level). To connect the hook, follow [Check that edits are scanned](docs/agent-hook.md#check-that-edits-are-scanned). See [Philosophy](docs/philosophy.md) for more background.

## Status At A Glance

| Field | Value |
| --- | --- |
| Release line | `0.9.0` |
| Runtime | Node.js `22.12+`; release CI covers 22, 24, and 26 |
| Runtime dependencies | `commander` and `typescript` |
| Package | `@blundergoat/gruff-ts` |
| Binary | `gruff-ts` |
| Rule catalogue | 86 rules across 11 pillars |
| Primary config | `.gruff-ts.yaml`; `.gruff.json`, `.gruff.yaml`, and `.gruff.yml` are fallback files |
| Analysis schema | `gruff.analysis.v3` |
| Summary schema | `gruff.summary.v3` |
| Baseline schema | `gruff.baseline.v4` for new saves, `gruff.baseline.v3` for older input |
| Hotspot schema | `gruff.hotspot.v1` |
| Agent-hook schema | `gruff.hook.v2` |
| Config schema | `gruff-ts.config.v0.1` |
| Severity gate | `--fail-on` with `none`, `advisory`, `warning`, `error` |
| Dashboard | `127.0.0.1:8767` by default |

Scanned file types include TypeScript, JavaScript, JSON, YAML, TOML, INI, XML, and `.env*`.

## Requirements

- Node.js `22.12+`, matching [`package.json`](package.json).
- npm for source-checkout development.
- Git only for diff modes.

## Install

Install as a project dev dependency:

```bash
npm install --save-dev @blundergoat/gruff-ts
npx gruff-ts summary .
```

From this checkout:

```bash
npm install
./bin/gruff-ts analyse . --fail-on=none
```

## Quick Start

Run the first scan from your project root. Gruff uses its built-in defaults when the project has no configuration.

```bash
npx gruff-ts summary .

# Explore without failing because of findings.
npx gruff-ts analyse . --fail-on=none

# Gate on warning and error findings.
npx gruff-ts analyse . --fail-on=warning

# Check your unstaged edits. If git fails, the command fails too, instead of passing on an empty patch.
(set -o pipefail; git diff | npx gruff-ts analyse --diff - --fail-on=warning)

# Check a coding agent's edits. Low-confidence findings are reported but do not fail the check.
npx gruff-ts hook --diff working-tree --fail-on=warning --min-confidence=medium .

# Emit SARIF for code scanning.
npx gruff-ts analyse . --format=sarif --fail-on=none > gruff-ts.sarif

# Generate a fresh-start baseline.
npx gruff-ts analyse . --generate-baseline

# Start the local dashboard.
npx gruff-ts dashboard
```

Open `http://127.0.0.1:8767/` for the dashboard.

### Try It On A Passing Test

[Two Zod tests](https://github.com/colinhacks/zod/blob/e516c3baf22615e20934116abebfed6c000222c2/packages/zod/src/v4/classic/tests/number.test.ts#L240-L276) write `toBeNull` without calling it, so those lines check nothing. This small test makes the same slip. Its expected value is our own and says nothing about what Zod should return.

Use an empty folder, so nothing in your own project changes. This example was checked with gruff-ts `0.9.0` and Vitest `5.1.2`. If you try it inside an existing project, keep the Vitest version you have and install only `@blundergoat/gruff-ts`.

```bash
npm init -y
npm install --save-dev @blundergoat/gruff-ts vitest
```

Save this as `bounds.test.ts`. A list with no lower bounds should have no minimum:

```ts
import { expect, test } from "vitest";

test("number has no minimum", () => {
  const lowerBounds: number[] = [];
  const minimum = Math.max(...lowerBounds);
  expect(minimum).toBeNull;
});
```

Version `0.9.0` leaves this check off, and `--include-rule` alone exits with code `2` there. Switch the check on in `.gruff-ts.yaml`. If you already have that file, add only the entry under `rules`.

```yaml
schemaVersion: gruff-ts.config.v0.1
rules:
  test-quality.discarded-check:
    enabled: true
```

Run the test, then scan it:

```bash
npx vitest run bounds.test.ts
npx gruff-ts analyse bounds.test.ts --include-rule test-quality.discarded-check --no-baseline --fail-on none
```

Vitest passes the test. The scan reports line 6:

```text
- [warning] bounds.test.ts:6 test-quality.discarded-check - Test `number has no minimum` reads Vitest matcher toBeNull without calling it.
```

The exit code is `0` because of `--fail-on none`, so read the findings. Check that the scan also says `Status: complete` and `1 checked`.

Now call the matcher:

```diff
-  expect(minimum).toBeNull;
+  expect(minimum).toBeNull();
```

Run both commands again. The warning is gone and the test fails with `expected -Infinity to be null`, because `Math.max()` of nothing is `-Infinity`. `gruff-ts` reads the code and never runs the test, so a clean scan does not mean the test passes. Decide which value is right before you change anything. Here it is `null`, so fix the calculation:

```diff
-  const minimum = Math.max(...lowerBounds);
+  const minimum = lowerBounds.length ? Math.max(...lowerBounds) : null;
```

Now the test passes and the scan stays clean. In a longer test, ask the same about every matcher that you start to call: which bound does it read, and which value should it expect?

## Commands

| Command | Purpose |
| --- | --- |
| `analyse [paths...]` | Run the analyser and print findings. |
| `summary [paths...]` | Print compact score, pillar, rule, and file summaries. |
| `report [paths...]` | Render an HTML or JSON report to stdout or `--output`. |
| `init` | Write a compact [`.gruff-ts.yaml`](docs/configuration.md) that inherits rule defaults. |
| `migrate-config` | Rewrite a 0.5 config for the current version (pruning retired rules, allowlists, and exclusions and validating output), writing to a different file. |
| `list-rules` | Print rule metadata as text or JSON. |
| `list-profiles` | Print the built-in profiles (`gruff.minimal`, `gruff.recommended`, `gruff.strict`) with their rule-count summary, as text or JSON. |
| `check-ignore <paths...>` | Report whether each path is ignored (config, gitignore, or default) with the matching source and pattern; runs no analysis. |
| `hook [paths...]` | Emit the `gruff.hook.v2` coding-agent contract and capability metadata. |
| `dashboard` | Serve the local browser dashboard. |
| `completion [shell]` | Print a shell completion script for `bash`, `zsh`, or `fish`. |
| `list`, `help` | Show the registered command catalogue, and per-command help. Use `--help` on the root or a command for the same detail. |

Global console options match the broader gruff CLI surface: `--silent`, `--quiet`, `--ansi` / `--no-ansi`, `--no-interaction`, and `-v` / `-vv` / `-vvv`.

## Output Formats

In the JSON analysis report, `paths.extensions.ts.paths.scanned` lists the project-relative paths counted in `paths.analysedFiles`, sorted with each file listed once.

`analyse --format <fmt>` accepts:

| Format | Use it for |
| --- | --- |
| `text` | Human terminal output. |
| `json` | Full `gruff.analysis.v3` report. |
| `html` | Self-contained inspection report. |
| `markdown` | Pull-request or issue comment summary. |
| `github` | GitHub Actions workflow annotations. |
| `hotspot` | `gruff.hotspot.v1` file-offender JSON. |
| `sarif` | SARIF 2.1.0 for code scanning. |

`report --format <fmt>` accepts `html` and `json`.

Both `analyse` and `summary` use the project’s `gruff-baseline.json`. To see reviewed findings, run `gruff-ts summary --no-baseline .`. To use another file, run `gruff-ts summary --baseline reviews.json .`.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Run completed and no finding met `--fail-on`. |
| `1` | At least one finding met `--fail-on`. |
| `2` | Fatal diagnostic such as missing input, parse error, config error, diff failure, baseline failure, or invalid input. |

`analyse` defaults to `--fail-on advisory`, while `summary`, `report`, and `hook` default to `--fail-on none` so an initial `summary` prints findings and exits `0`. The table above covers `analyse`, `summary`, and `report`; `hook` gates only when the caller asks and has [its own exit codes](docs/agent-hook.md#the-model). You can override the `analyse`, `summary`, and `report` defaults per project with `failOn:` in `.gruff-ts.yaml` (precedence: CLI flag > config > binary default; see ADR-004 and [Configuration](docs/configuration.md)).

## CI Usage

Generic CI command:

```bash
npx gruff-ts analyse . --format=github --fail-on=warning
```

SARIF jobs can write an artifact for code scanning:

```bash
npx gruff-ts analyse . --format=sarif --fail-on=none > gruff-ts.sarif
```

A security gate can skip the adoption baseline and run only the security and sensitive-data pillars. Secret findings report at `warning`, so gate at `warning`:

```bash
npx gruff-ts analyse . --no-baseline --include-pillar security,sensitive-data --fail-on=warning
```

## Configuration

To exclude generated files, create `.gruff-ts.yaml` in the project root and add the generated directory to `paths.ignore` before scanning.

```bash
npx gruff-ts init
# Add generated/** to paths.ignore in .gruff-ts.yaml.
npx gruff-ts summary .
```

`analyse`, `summary`, `report`, and `hook` auto-load the first supported config file in the project root:

1. `.gruff-ts.yaml`
2. `.gruff.json`
3. `.gruff.yaml`
4. `.gruff.yml`

Use `--config <path>` for an explicit file or `--no-config` to skip config loading. Recursive scans respect root and nested `.gitignore` files; `--include-ignored` includes default and Git-ignored paths for one run, but `paths.ignore` entries still apply as project policy.

```yaml
schemaVersion: gruff-ts.config.v0.1

paths:
  ignore:
    - "generated/**"

allowlists:
  acceptedAbbreviations:
    - api
    - cli

rules:
  complexity.cyclomatic:
    enabled: true # off by default; a threshold alone does not turn it on
    threshold: 10
    severity: warning
  size.file-length:
    threshold: 400
    severity: warning
```

To flag complex functions whose leading comment omits the reason for a decision, set `rules.docs.missing-why-for-complex-code.enabled` to `true`. The check is off by default. See [Configuration](docs/configuration.md) for the full config shape.

## Profiles

On `analyse` and `report`, `--profile default` keeps the configured rules and score, just like omitting the flag. `--profile security` enables all `security` and `sensitive-data` rules — including rules that are off by default in the catalogue or disabled in project settings. Only pillars with active rules count toward the grade. On `analyse`, CLI filters then narrow the selection. The command exits with code `2` if they remove every rule or `--include-rule` names a rule outside the profile. If a filtered save would discard unchecked reviews, it exits `2` and preserves the baseline. Use a separate filename for the filtered scan, or pass `--force` to discard those reviews.

To load a profile file, include its extension, for example `--profile ./default.json` or `--profile ./security.yaml`.

### Named profiles and files

A `profile:` selects a named bundle of rules instead of enumerating every rule by hand. Three profiles ship with the binary:

| Profile | Intent |
| --- | --- |
| `gruff.minimal` | Security and sensitive-data rules only - the smallest sanity gate for incremental adoption. |
| `gruff.recommended` | Every pillar at its default threshold and severity - identical to gruff's zero-config behaviour. |
| `gruff.strict` | Every pillar enabled with tightened size and design thresholds for high-bar repositories. |

`gruff-ts list-profiles` prints them with their enabled-rule counts. Select one in config or on the CLI:

```yaml
# Shorthand: the whole profile in one line.
profile: recommended
```

```yaml
# Compose: extend a built-in, then override a few rules or add ignored paths.
profile:
  extends: gruff.recommended      # a built-in name OR a relative path like ./team-profile.yaml
  rules:
    complexity.cyclomatic:
      enabled: true
      threshold: 12
    docs.missing-public-doc:
      enabled: false
  ignoredPaths:
    - "examples/**"
```

For named profiles and files, `--profile <name-or-path>` applies a profile for one run (on `analyse`, `report`, `summary`, and `dashboard`) and overrides a config-file `profile:`. The value is a built-in name (the bare `minimal` / `recommended` / `strict` short forms are accepted too) or a path to a `.yaml`/`.yml`/`.json` profile file.

Semantics:

- **Named profile precedence (highest first):** `--profile` flag, config `profile:` block, the `extends:` base chain, the built-in default `gruff.recommended`. A top-level `rules:` entry still overrides the profile for that rule.
- **`extends:`** accepts a built-in name or a relative file path - never a remote URL, never shell. A shared profile file's top level is itself a profile spec (`extends` / `rules` / `ignoredPaths`).
- **Last-wins, deterministic:** a child profile's per-rule fields override the parent's same-rule fields, and a child `ignoredPaths` array replaces (does not concatenate) the parent's.
- **Validated at load time:** an unknown built-in name resolved as a missing file, a missing `extends:` file, an `extends:` cycle, and a rule id outside the catalogue all fail with a clear error before any scan runs.

## Rules And Pillars

The current catalogue contains 86 rules:

| Pillar | Rules |
| --- | ---: |
| `complexity` | 1 |
| `dead-code` | 1 |
| `design` | 4 |
| `documentation` | 15 |
| `maintainability` | 9 |
| `modernisation` | 9 |
| `naming` | 3 |
| `security` | 26 |
| `sensitive-data` | 8 |
| `size` | 3 |
| `test-quality` | 7 |

Use `npx gruff-ts list-rules --format=json` for exact rule IDs, severities, confidence levels, remediation text, thresholds, and options.

## Baselines And Changed-Code Scans

For editor and coding-agent feedback, use `hook`. It emits `gruff.hook.v2` JSON and is advisory by default (`--fail-on none`): it publishes findings and exits `0`. It exits `1` only when a gate you asked for trips (`--fail-on`, `--fail-on-new`, or `--fail-on-diagnostics`), and `2` when the run could not happen. [Using gruff-ts As A Coding-Agent Hook](docs/agent-hook.md) covers the envelope, wiring, gate levels, and CI use:

```bash
npx gruff-ts hook --format=json --changed-ranges "3-3,8-10" src/foo.ts
npx gruff-ts hook --capabilities --format=json
```

Baselines suppress reviewed findings by a line-free identity and the count each row accepts, so an
unrelated edit that shifts line numbers does not re-open reviewed debt:

```bash
npx gruff-ts analyse . --generate-baseline
npx gruff-ts analyse . --baseline gruff-baseline.json --fail-on=warning
npx gruff-ts analyse . --no-baseline --fail-on=none
```

Run `analyse . --generate-baseline` to save `gruff-baseline.json` at the project root. The next scan loads it automatically. In a folder shared with another Gruff tool, use a separate filename for each tool. For example, save with `--generate-baseline gruff-ts-baseline.json` and load with `--baseline gruff-ts-baseline.json`. Both paths start in the directory where you run the command.

**Upgrading a TypeScript v3 baseline?** Keep the original. 0.9.0 reads it but cannot tell which
function some reviews belonged to. Those findings stay visible. Verify the original review
before saving to a separate v4 path. Even `--force` cannot replace the v3 file.
See [Upgrade a TypeScript v3 baseline](UPGRADING.md#upgrade-a-typescript-v3-baseline).

The receipt counts accepted occurrences. Sensitive findings and findings whose symbol contains `#` stay visible and count towards the exit status. Only these unsaved findings can trip `--fail-on` during a successful save.

A narrower scan that would drop unchecked reviews exits `2` and leaves the file unchanged. Rerun the original scan or use `--force` if you intend to discard those reviews. Changed-line scans cannot save a baseline, even with `--force`.

Changed-file scans use Git only when requested:

```bash
npx gruff-ts analyse . --diff=working-tree --format=github --fail-on=warning
npx gruff-ts analyse . --diff=staged --format=json --fail-on=none
```

`--diff` accepts `working-tree`, `staged`, `unstaged`, or a base ref. `report` renders raw inspection output and does not accept `--baseline`; use `analyse` when baseline suppression matters.

Changed-region scans keep only findings attributable to the changed hunk or its enclosing symbol:

```bash
npx gruff-ts analyse --format=json --changed-ranges "3-3,8-10" src/foo.ts
npx gruff-ts analyse --format=json --since HEAD src/foo.ts
git diff | npx gruff-ts analyse --format=json --diff -
```

Piped Git patches use paths relative to the repository root, including when the scan targets a nested package. From a nested directory, `git diff --no-relative` produces those paths.

Pipe the patch as Git prints it by default. An option that hides every changed line of a file, such as `-w`, `-b` or `-I`, can leave a mode change or rename with no hunk, and that run exits `2`. Paths need the default `a/` and `b/` prefixes: with `diff.mnemonicPrefix` set, add `--src-prefix=a/ --dst-prefix=b/`. A reversed patch from `git diff -R` also exits `2`, because its line numbers may not match your files.

Use `--changed-scope file` when a CI workflow intentionally wants every finding from touched
files, including file-wide metrics such as `size.file-length`. The default `symbol` scope keeps
the coding-agent feedback focused on the changed line or enclosing declaration.

JSON output keeps the normal `findings` array and reports the filtered count as `diff.filteredFindings` and `summary.suppressedFindings` when changed-region filtering is active.

## Dashboard

```bash
npx gruff-ts dashboard --host 127.0.0.1 --port 8767 --project-root .
```

The dashboard serves a local iframe report and compact controls panel. It has no authentication; keep the default loopback bind unless the network is trusted. The `/scan` endpoint analyses filesystem paths from request parameters, so the bind address is the main safety boundary.

In polyglot repositories, `gruff-ts` defaults to port `8767`, `gruff-rs` defaults to `8766`, and `gruff-go`, `gruff-php`, and `gruff-py` default to `8765`; use `--port` when running multiple dashboards at the same time.

## Trust Boundary

Default scans read local source, config, and package metadata files only. TypeScript and JavaScript scans include `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.mts`, and `.cts`. `gruff-ts` does not execute target application code, run tests, type-check or emit through `tsc`, query package registries, or fetch vulnerability feeds. Installed commands run compiled JavaScript. `typescript` parses syntax only and `commander` parses CLI arguments. Source checkouts use the development dependency `tsx`. Git runs only when you pass a diff mode. Sensitive-data findings print fixed category markers rather than matched secret characters or lengths across terminal, JSON, SARIF, GitHub, Markdown, hotspot, and HTML output.

## Stability Contract

`gruff-ts` treats rule IDs, finding fingerprints, baseline identities, `gruff.analysis.v3`, `gruff.summary.v3`, `gruff.baseline.v4`, `gruff.hotspot.v1`, `gruff.hook.v2`, `gruff-ts.config.v0.1`, SARIF output, and CLI exit codes as compatibility-sensitive. Only the baseline format changes in `0.9.0`. The analysis and summary envelopes stay at v3. See [Upgrading](UPGRADING.md) for migration and rollback. Future breaking changes land only in coordinated releases and are documented in [CHANGELOG.md](CHANGELOG.md).

Analysis JSON uses `file` for findings and top offenders (the legacy `filePath` alias was removed in `0.6.0`). See [Output formats](docs/output-formats.md) for the v2-to-v3 field mapping.

## How It Compares

| Tool | Relationship |
| --- | --- |
| `tsc` | Type checking. `gruff-ts` does not prove type correctness or replace compiler diagnostics. |
| ESLint | Rule-driven linting. `gruff-ts` adds scoring, baselines, reports, dashboard, and cross-file/project-quality signals. |
| Prettier / formatters | Formatting only. `gruff-ts` does not format code. |
| Knip / ts-prune | Focused unused export/dead-code tools. `gruff-ts` includes broader quality and security-oriented heuristics. |
| `npm audit` / dependency scanners | Advisory-backed dependency checks. `gruff-ts` reports local static signals and does not replace advisory feeds. |

## Development

```bash
npm install
npm run check
npm test
npm run start-dev
./bin/gruff-ts analyse . --fail-on=none
```

Source lives under `src/`: `src/cli.ts` is the bootstrap, `src/cli-program.ts` owns Commander wiring, `src/analyser.ts` orchestrates scans, and focused sibling modules own rules and renderers.

## Documentation

- [Docs index](docs/README.md)
- [Output formats](docs/output-formats.md)
- [Upgrading](UPGRADING.md)
- [Changelog](CHANGELOG.md)
- [Configuration](docs/configuration.md)
- [Rules catalogue](docs/rules.md)
- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)

## Author

Built by [Matthew Hansen](https://www.blundergoat.com/about).

## License

[MIT](LICENSE)
