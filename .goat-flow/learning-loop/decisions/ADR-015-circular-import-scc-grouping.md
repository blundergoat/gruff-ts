# ADR-015: Circular Import SCC Grouping And Canonical Anchor

**Status:** Implemented
**Date:** 2026-06-10
**Updated:** 2026-12-25
**Author(s):** Codex, user
**Ticket/Context:** 0.4.0 M09 circular-import report explosion and M02 root-graph context prerequisite.

## Decision

`design.circular-import` reports one finding per strongly connected component in the discovered
non-type relative import graph, not one finding per simple cycle variant.

For each SCC:

- `filePath` anchors to the lexicographically first member path.
- `line` anchors to the first non-type import edge in that anchor file that points to another SCC
  member, falling back to line 1 only if no such edge is found.
- `symbol` is the canonical sorted member list joined with ` -> `. Hook stable identity for project
  findings continues to include `symbol`, so the SCC member set is the stable identity component.
- `metadata.files` is the sorted SCC member list.
- `metadata.representativeCycle` is one deterministic closed import path inside the SCC, starting
  and ending at the canonical anchor when such a path can be found.

Type-only imports remain excluded from the graph. Self-loops are not newly reported in this
milestone because the previous simple-cycle detector ignored them.

No `Finding` shape, schema string, baseline format, or hook envelope changes are approved or
needed. Finding count, message, metadata, symbol, fingerprint, and hook stable-identity churn are
accepted as the intentional output-policy change.

For future M02 root-context narrow runs, keep the same canonical anchor even when the requested
file is another SCC member. The filter may decide whether an SCC intersects the requested paths,
but it must not re-anchor the finding to the requested file because that would create divergent
fingerprints for the same architectural cycle.

## Context

Adoption scans showed `design.circular-import` could emit many findings inside one strongly
connected area. OpenUI emitted 108 circular-import findings, with 46 anchored on one chart file.
The old implementation explored simple paths up to length 12 from every file and deduped by the
sorted file set. That preserved determinism, but it produced multiple variants that told the same
reviewer story: "this import region is mutually connected."

M02 may later widen graph context for narrow-path runs. If M09 did not settle cycle grouping first,
a single edited file inside a large SCC could surface many simple-cycle variants in the agent hook.

## Failure Mode Comparison

| Option | What fails | Why rejected or accepted |
| --- | --- | --- |
| Keep simple-cycle output | One SCC can emit many variants and overwhelm the reviewer. M02 root context would amplify this in hooks. | Rejected. It preserves old fingerprints but fails the adoption-scale noise evidence. |
| One finding per SCC with canonical anchor | Fingerprints and finding counts change, but the architectural signal maps to the real graph unit. | Accepted. Owner approved count/fingerprint churn for M09. |
| One finding per requested member in narrow runs | Narrow and full runs would disagree on filePath, line, fingerprint, and hook identity for the same SCC. | Rejected. It would make baselines and M02 filtering harder to reason about. |
| Cap simple-cycle variants per SCC | Still reports arbitrary variants and requires omitted-count semantics. | Rejected. SCC grouping is simpler and more stable. |

## Consequences

`src/project-rules.ts` must build circular-import findings from deterministic SCC detection over
the existing `importsByFile` graph. Graph construction must continue using
`importEdgesForSource` and `isTypeOnlyImportStatement`; no second import parser should be added.

Tests must include:

- one SCC with multiple simple cycles collapsing to one finding;
- two independent SCCs remaining two findings;
- type-only cycles staying at zero findings;
- two-file cycle output staying deterministic across source iteration order;
- hook stable identity using the canonical SCC symbol intentionally.

M23 package/import graph health must consume this policy rather than reintroducing simple-cycle
canonicalization as the primary output shape.

## Amendment: how an import is used, 2026-12-25

The import text cannot show that `import { User } from "./user"` is used only as a type, or only inside a decorator callback. On 12 projects, 18 of the 240 reported cycles existed only in types, and 199 existed only because ORM entities or models named each other in callbacks such as `@ManyToOne(() => User)`.

The graph is still built by `importEdgesForSource` and `isTypeOnlyImportStatement`. `withImportUses` in `src/project-rules.ts` then reads the files of each candidate cycle again through the syntax tree and adds how each import is used. This is a second look at existing edges, not a second import parser.

- An import used only as a type leaves the graph, because TypeScript leaves it out of its output. JavaScript files, and files that cannot be parsed, keep every import.
- An import used only in decorator callbacks stays in the graph. A cycle is quiet only when **every** import inside it is of this kind, because then every file has loaded before a callback reads another one.
- One other import in the cycle is enough to report it. If `Admin extends User` and `User` names `Admin` in a callback, loading `user.ts` first fails with "Class extends value undefined".
- A type that a decorator reads counts as a runtime use. In CommonJS, a callback on the same property makes that read harmless. In an ES module it throws a ReferenceError, so the property still counts there.

Dropping callback imports from the graph was tried first and rejected. It hid cycles with a real load-time import on the other side, including two in Nest's own samples.

**Known gaps:** `verbatimModuleSyntax` keeps an import of a class that is only used as a type, and the rule does not read that setting. The module format comes from the file extension or the nearest `package.json`, so an ES module build made by a bundler is treated as CommonJS.

Tests: `project graph reads how the imported names are used`, `an entity pair reports only where Node loads the files as ES modules`, `project graph follows side-effect imports`, and `narrow and full scans agree on a cycle that loses a type-only member`.

## Reversibility

Reverting this decision requires restoring simple-cycle enumeration and accepting renewed
finding-count expansion. Because fingerprints and baseline entries churn in both directions, any
revert should be called out as a public behaviour change in the changelog.
