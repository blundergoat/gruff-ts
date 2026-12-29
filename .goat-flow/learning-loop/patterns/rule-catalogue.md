---
category: rule-catalogue
last_reviewed: 2026-10-03
---

# Rule catalogue patterns

## Pattern: removing a rule from the gruff-ts catalogue
**Created:** 2026-05-24

**When to use:** the user asks to delete a rule (e.g. `docs.todo-density`, `naming.abbreviation`). This is a multi-file change with non-obvious surface area; missing any one step leaves either a test failure, a hallucinated descriptor, or an orphan YAML entry.

**Mechanical checklist** (run grep for the rule id first to confirm the full surface area; this list is the minimum):

1. **`src/rules.ts`** — delete the descriptor entry from `RULE_DESCRIPTORS` (search: `ruleId: "<id>"`). Catalogue is alphabetised by `ruleId` and that ordering is asserted by `rule descriptors cover emitted rules and fixture-backed coverage` — do not reshuffle siblings.

2. **Implementation module** — find via `grep -rn "<rule-id>" src/` and delete:
   - The body that calls `findings.push({ ruleId: "<id>", … })` and any helper called only from it.
   - The matching import in callers (the `pushXxxAt` function for pusher-style rules lives in `src/naming-pushers.ts`; call sites are in `src/analyser.ts` (`pushParameterNamingFindings`), `src/class-rules.ts` (`analyseInterfaceFields`), `src/line-rules.ts` (`pushVariableNameFindings`)).
   - Any helper-only imports that go unused (e.g. `todoMarkerSummary` was only used by `docs.todo-density`; dropping the rule orphaned the entire `commentTextForLine` chain in `src/text-scans.ts`).

3. **`src/types.ts` + `src/config.ts`** — if the rule had a dedicated config field (e.g. `abbreviationDenylist: Set<string>`), drop:
   - The field in `interface Config` (`src/types.ts`).
   - The seed entry in `defaultConfig()` (`src/config.ts`, search: `function defaultConfig`).
   - The `applyNamingAllowlist(config, allowlists, "<key>")` call in `applyAllowlistConfig`.
   - The string literal in the `applyNamingAllowlist` type-union signature.

4. **`src/init-config.ts`** — drop any commented `# default:`/`# <key>:` block in `renderAllowlistsSection` that references the removed config field, and any `RULE_OPTION_DEFAULTS` entry if the rule had `optionKeys`.

5. **`.gruff-ts.yaml`** — delete the rule block (search: `<rule-id>:`) and any allowlist-comment block for a removed config field.

6. **Tests** — at minimum:
   - Per-rule test file (e.g. `src/naming-rules.test.ts`) - drop the dedicated tests and any references in shared canonical lists such as `NAMING_PILLAR_RULE_IDS`.
   - `src/test-fixtures.ts` — drop the rule from `catalogueCoverageOptions` (`function catalogueCoverageOptions`).
   - `src/rule-catalogue.test.ts` — drop the rule from `riskyRuleIdsRequiringNoisyValidProof` and the `riskyRuleQualityDoctrine` array if present.
   - `src/cli.test.ts` — drop dedicated tests AND remove the rule id from any `noisyRules` Set in the scanner-guardrail tests (`test("scanner guardrail fixtures keep noisy-valid …")`).
   - Any cross-rule overlap test (e.g. `test("naming rule pack cross-rule overlap stays disjoint")`) that references the removed rule needs its fixture and assertions trimmed.

7. **`docs/rules.md`** — delete the bullet under the matching pillar AND decrement two counts: the total ("X rules across 11 pillars" at the top) and the per-pillar count in `## Pillar Counts`.

8. **`docs/configuration.md`** — drop the rule from the example YAML if present, the allowlist table row if the rule had a dedicated field, and any Adoption Defaults block that names it.

9. **`.goat-flow/glossary.md`** — replace any prose example that uses the rule id (the rule-id glossary entry lists examples; substitute another extant rule).

10. **The other three count surfaces** — `docs/rules.md` is not the only place the catalogue size is published, and none of these mention the rule id, so the id grep below cannot find them:
   - `README.md` — the summary-table row ("X rules across 11 pillars"), the catalogue intro ("The current catalogue contains X rules:"), AND its own per-pillar table, which duplicates `## Pillar Counts`.
   - `package.json` — the `description` field names the total.
   - `.goat-flow/architecture.md` — the System Overview sentence names the total.

**Verification:** `grep -rn "<rule-id>" src/ docs/ .gruff-ts.yaml .goat-flow/learning-loop/` should return ONLY incidental string matches (comment context). Root the `.goat-flow/` half at `learning-loop/` or deeper: a recursive grep started at `.goat-flow/` silently returns zero hits because its `.gitignore` opens with `*`. That grep searches for the rule ID, so it cannot see a stale COUNT - `npm run check` is what catches those, via `documented rule counts match the live catalogue` (`src/release-truth.test.ts`), which compares every published total and per-pillar table against `ruleDescriptors()` and names the surfaces to sweep on failure. The descriptor-coverage and YAML-parity tests in `src/rule-catalogue.test.ts` and `src/init-config.test.ts` cross-check that the YAML, registry, and implementation agree. Watch for `tests N pass N fail 0`.

**Footgun reminder:** removing a rule is a breaking change for consumers. Any user config whose `rules:` block still names the id stops loading, because the loader rejects unknown ids (`src/config.ts`, search: `Unknown rule id:`). Baseline rows for the rule go stale, and CI grep checks break. Removing a rule does NOT bump the analysis schema - the user has to explicitly ask, per CLAUDE.md Hard Rules. This line names no schema version on purpose: earlier revisions quoted one and went stale twice. Read the live literal from `src/types.ts`; `src/release-truth.test.ts` holds the current-contract docs to it.

## Pattern: preserving user customisations across config regeneration
**Created:** 2026-05-24

**Approach:** When regenerating `.gruff-ts.yaml`, find the incumbent with `defaultConfigPath` even if it has a different supported filename. In `src/init-config.ts` (search: `function writeDefaultConfig`), leave the incumbent alone unless the user requested `--force`.

1. Read the full mapping with `src/config-preservation.ts` (search: `export function extractPreservedConfigFields`). Preserve an explicit empty ignore list and translate the old gate key only if it is unambiguous. In `src/init-config.ts` (search: `function readOverrides`), supply a missing schema version and validate the result.
2. Record the paths of redundant settings removed by `removeDefaults`. Preserve the local rule entries when a profile is present because a local entry can mask a profile override.
3. Parse the rendered YAML, validate it and compare it with the expected settings using `isDeepStrictEqual` before writing. A failed conversion must leave the original bytes intact.

**Verification:** In `src/init-config.test.ts`, exercise `preserves paths.ignore from a non-canonical supported config`, `preserves paths.ignore from a pre-schemaVersion config` and `lists redundant defaults and keeps explicit rule and project settings`.
