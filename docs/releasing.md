# Releasing

This checklist prepares a public `@blundergoat/gruff-ts` release.
Publishing, git tags, and public release creation are maintainer-owned actions.

## Bump The Version

After approval, set the dated `CHANGELOG.md` header to the release version.
Run `scripts/bump-version.sh <new-version>` with that version to update
`package.json`, `package-lock.json`, and `src/constants.ts` together.
Verify the result with `scripts/bump-version.sh --check`.

## Required Release Gates

- [ ] `scripts/bump-version.sh --check` reports the intended version.
- [ ] `CHANGELOG.md` has the intended version and release date.
- [ ] `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, and public docs describe
      the shipped behavior.
- [ ] Every required release milestone is complete and human gates are
      accepted.
- [ ] `LICENSE` is present and matches the package's MIT license declaration.
- [ ] `npm run check` passes.
- [ ] `scripts/preflight-checks.sh` passes all gates (version lockstep, npm audit, TypeScript + tests, self-scan, documentation drift + fixtures, ShellCheck, and safety hook self-tests).
- [ ] `npm run build` succeeds and `npm pack --dry-run` contains only the reviewed package files.
- [ ] `bash scripts/pack-smoke.sh` passes. See [Installed Package Smoke](#installed-package-smoke)
      for the Windows `.cmd` check using the same tarball.
- [ ] Repository CI passes on Node.js 22, 24, and 26. Node 22.12 is the package
      minimum; check the
      [Node.js release table](https://nodejs.org/en/about/previous-releases)
      before dropping or adding a line.

## Package Review

Run the build before packing. It uses the development dependency `esbuild` to
compile the CLI, quick answers and worker. A checkout still loads `src/cli.ts`
through `tsx` even when `dist/` exists.

```bash
npm run build
npm pack --dry-run
```

The package should include:

- `bin/gruff-ts.mjs` (the npm `gruff-ts` entry point) and `bin/gruff-ts` (the shell wrapper)
- `dist/cli.mjs`, `dist/quick-answers.mjs`, the compiled worker entry
  `dist/file-scan-worker-entry.mjs`, `dist/file-scan-worker-bootstrap.mjs`
  and the shared JavaScript chunks
- public docs under `docs/`, except the maintainer-only release checklist and
  coding standards
- `README.md`, `CHANGELOG.md`, `UPGRADING.md`, `CONTRIBUTING.md`, `SECURITY.md`, and `LICENSE`
- `package.json` and `tsconfig.json`

The package must exclude:

- `src/`, including tests and fixtures
- `scripts/` and root `fixtures/`
- `node_modules/`, coverage and local build output outside `dist/`
- `.agents/`, `.claude/`, `.codex/`, `.github/`, and `.goat-flow/`
- agent instruction files and this repository's `.gruff-ts.yaml`
- environment, secret, scratchpad, and session-log files

The manifest's `files` allowlist is authoritative. `.npmignore` does not remove
a path that the allowlist explicitly includes, so review the actual dry-run or
tarball rather than inferring package contents from ignore rules.

## Installed Package Smoke

Run `bash scripts/pack-smoke.sh` to build and check a local package. To test the same tarball
on Linux and Windows, pack it once on Linux and keep the printed path.

```bash
artifact_dir=$(mktemp -d)
npm run build
package_name=$(npm pack --ignore-scripts --pack-destination "$artifact_dir" --silent)
printf '%s\n' "$artifact_dir/$package_name"
bash scripts/pack-smoke.sh "$artifact_dir/$package_name"
```

On Windows, use Git Bash with native Windows Node.js. From the same release
checkout, run `bash scripts/pack-smoke.sh "<path-to-tarball>"` with the Windows
copy of that file. The script checks the package name and version against
the checkout before installing. Confirm both runs print the same SHA-256
digest and the Windows run prints `Hook smoke passed: gruff-ts.cmd`.

The script installs the tarball in a fresh project whose path contains spaces
and `#`. From a separate directory it checks the installed version, hook
capabilities, a finding with the project's configured severity and a clean
scan. It also checks package contents and the exit status of `analyse --fail-on=error`.
The gate starts the installed worker directly and requires a complete scan.
This catches worker failures that a retry on the main thread can hide.

## Publish And Verify

`bash scripts/npm-publish.sh` is the publish wrapper. It reads the name and version from
`package.json` and stops at once if npm already has that version. It then asks whether to log in
through npm's browser flow with a passkey (the default) or use a token with Bypass 2FA enabled,
checks version lockstep, runs preflight, rebuilds `dist/`, prints a dry-run summary, and requires
manual confirmation before it calls `npm publish`. Before that prompt it warns about uncommitted
changes to package files, runtime source, the build script or the lockfile. It refuses to publish if
the package contents changed after the dry run. npm prints its login and verification links
instead of opening a browser, so the flow works from WSL; open each link in any browser. If you
cancel the browser verification at publish time, the script offers a retry without rerunning the
checks.
The tag and the public release remain maintainer-owned actions performed through the approved
release process after every gate above is green.

After publication:

- [ ] Install the exact published version in a fresh temporary project.
- [ ] Run `gruff-ts --help`.
- [ ] Run `gruff-ts analyse . --fail-on=none`.
- [ ] Run `gruff-ts summary . --fail-on=none`.
- [ ] Run `gruff-ts list-rules` and confirm the rule count matches the README.
- [ ] Verify the public README installation flow.
- [ ] Confirm the public release notes match the dated changelog.
