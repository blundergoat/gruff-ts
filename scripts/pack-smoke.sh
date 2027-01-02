#!/usr/bin/env bash
# Verifies a supplied npm tarball, or packs the current checkout when called without arguments.
# The gate runs the installed gruff-ts binary in a fresh project against a generated fixture.
# Maintainers use it before publishing to catch missing runtime files, leaked tests, or broken exits.
set -euo pipefail

SCRIPT_DIRECTORY="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPOSITORY_ROOT="$(CDPATH='' cd -- "$SCRIPT_DIRECTORY/.." && pwd)"
TEMPORARY_SMOKE_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/gruff-ts-pack-smoke.XXXXXX")"
PACKAGE_OUTPUT_DIRECTORY="$TEMPORARY_SMOKE_ROOT/package-output"
CONSUMER_PROJECT_DIRECTORY="$TEMPORARY_SMOKE_ROOT/consumer # project"
CALLER_DIRECTORY="$TEMPORARY_SMOKE_ROOT/unrelated caller"
PACKAGE_CONTENTS_FILE="$TEMPORARY_SMOKE_ROOT/package-contents.txt"
SUCCESS_REPORT_FILE="$TEMPORARY_SMOKE_ROOT/success-report.json"
FAILURE_REPORT_FILE="$TEMPORARY_SMOKE_ROOT/failure-report.json"

# Removes every temporary package and consumer file when the gate succeeds or stops early.
# Users never see residue from this maintainer-only release check in their project.
remove_temporary_smoke_workspace() {
  rm -rf -- "$TEMPORARY_SMOKE_ROOT"
}

# Stops the release gate with a concrete package-consumer failure.
# A missing detail means the gate itself is malformed, so Bash rejects an empty argument.
stop_pack_smoke() {
  # An empty detail would hide which installed-user expectation failed.
  local failure_detail="${1:?pack smoke failure detail is required}"
  printf 'Pack smoke failed: %s\n' "$failure_detail" >&2
  exit 1
}

# Requires one exact path in the packed tarball, such as the CLI launcher or runtime entry point.
# An empty path means the assertion is invalid and stops before a release artifact is accepted.
require_package_entry() {
  # A missing path would turn this check into a meaningless archive search.
  local package_entry="${1:?package entry is required}"

  # If a runtime path is absent, a user could install successfully but fail when launching the CLI.
  if ! grep -Fxq "package/$package_entry" "$PACKAGE_CONTENTS_FILE"; then
    stop_pack_smoke "tarball is missing $package_entry"
  fi
}

# Rejects one path pattern that belongs only to repository development or test fixtures.
# Empty pattern or label values stop the gate instead of silently weakening the package guard.
reject_package_pattern() {
  # A missing pattern would no longer protect the published file set.
  local excluded_pattern="${1:?excluded package pattern is required}"
  # A missing label would make the release failure unclear to its maintainer.
  local excluded_label="${2:?excluded package label is required}"

  # If repository-only files appear, the package manifest has drifted beyond its reviewed surface.
  if grep -Eq "$excluded_pattern" "$PACKAGE_CONTENTS_FILE"; then
    stop_pack_smoke "tarball includes $excluded_label"
  fi
}

# Requires a stable JSON fragment in output produced by the installed binary.
# Empty text or label values stop the gate because they cannot prove a user's report contract.
require_report_text() {
  # Empty report text would make every output look acceptable.
  local expected_report_text="${1:?expected report text is required}"
  # Empty labels would leave the maintainer without a useful failure reason.
  local report_expectation_label="${2:?report expectation label is required}"

  # If installed output omits this fragment, the packaged CLI did not complete the expected scan.
  if ! grep -Fq "$expected_report_text" "$SUCCESS_REPORT_FILE"; then
    stop_pack_smoke "installed report is missing $report_expectation_label"
  fi
}

trap remove_temporary_smoke_workspace EXIT

mkdir -p "$PACKAGE_OUTPUT_DIRECTORY" "$CONSUMER_PROJECT_DIRECTORY/src" "$CALLER_DIRECTORY"

# A release can use the same artifact on Linux and Windows without packing the checkout twice.
if (( $# == 0 )); then
  (
    cd "$REPOSITORY_ROOT"
    npm run build
    npm pack --pack-destination "$PACKAGE_OUTPUT_DIRECTORY" --ignore-scripts --loglevel=error >/dev/null
  )
elif (( $# == 1 )); then
  cp -- "$1" "$PACKAGE_OUTPUT_DIRECTORY/"
else
  stop_pack_smoke "usage: bash scripts/pack-smoke.sh [package.tgz]"
fi

shopt -s nullglob
PACKAGE_TARBALLS=("$PACKAGE_OUTPUT_DIRECTORY"/*.tgz)
shopt -u nullglob

# A release invocation must create exactly one installable artifact for the fresh consumer project.
if ((${#PACKAGE_TARBALLS[@]} != 1)); then
  stop_pack_smoke "expected one tarball, found ${#PACKAGE_TARBALLS[@]}"
fi

PACKAGE_TARBALL_PATH="${PACKAGE_TARBALLS[0]}"
tar -tzf "$PACKAGE_TARBALL_PATH" > "$PACKAGE_CONTENTS_FILE"

require_package_entry "package.json"
require_package_entry "bin/gruff-ts"
require_package_entry "bin/gruff-ts.mjs"
require_package_entry "dist/cli.mjs"
require_package_entry "dist/quick-answers.mjs"
require_package_entry "dist/file-scan-worker-bootstrap.mjs"
require_package_entry "dist/file-scan-worker-entry.mjs"
reject_package_pattern '^package/src(/|$)' "TypeScript source"
reject_package_pattern '^package/scripts(/|$)' "maintainer scripts"
reject_package_pattern '^package/(\.agents|\.goat-flow|\.github)(/|$)' "agent or repository workflow files"

# An older tarball can agree with its own CLI. Check the release identity before installing it.
tar -xOzf "$PACKAGE_TARBALL_PATH" package/package.json > "$TEMPORARY_SMOKE_ROOT/packed.json"
node - "$REPOSITORY_ROOT/package.json" "$TEMPORARY_SMOKE_ROOT/packed.json" "$PACKAGE_TARBALL_PATH" <<'NODE'
const { createHash } = require("node:crypto");
const { readFileSync } = require("node:fs");
const [checkoutPath, packedPath, tarball] = process.argv.slice(2);
const checkout = JSON.parse(readFileSync(checkoutPath, "utf8"));
const packed = JSON.parse(readFileSync(packedPath, "utf8"));
require("node:assert/strict").deepEqual(Object.keys(packed.dependencies).sort(), ["commander", "typescript"]);
if (packed.name !== checkout.name || packed.version !== checkout.version) {
  console.error(`Pack smoke failed: expected ${checkout.name}@${checkout.version}, got ${packed.name}@${packed.version}`);
  process.exit(1);
}
const digest = createHash("sha256").update(readFileSync(tarball)).digest("hex");
console.log(`Testing ${packed.name}@${packed.version} (SHA-256 ${digest})`);
NODE

(
  cd "$CONSUMER_PROJECT_DIRECTORY"
  printf '%s\n' '{"name":"gruff-ts-pack-smoke","private":true}' > package.json
  npm install "$PACKAGE_TARBALL_PATH" --ignore-scripts --no-audit --no-fund --loglevel=error >/dev/null
)

PACKAGED_BINARY="$CONSUMER_PROJECT_DIRECTORY/node_modules/.bin/gruff-ts"
INSTALLED_PACKAGE="$CONSUMER_PROJECT_DIRECTORY/node_modules/@blundergoat/gruff-ts"
GENERATED_FIXTURE_PATH="$CONSUMER_PROJECT_DIRECTORY/src/release-smoke.ts"
SECURITY_SINK_NAME='ev''al'

# If npm did not expose the declared binary, a user cannot invoke the package after installation.
if [[ ! -x "$PACKAGED_BINARY" ]]; then
  stop_pack_smoke "installed package did not expose an executable gruff-ts binary"
fi

printf '%s\n' \
  '// File overview: installed package release fixture.' \
  '/** Executes a source expression to exercise one packaged security rule. */' \
  'export function executeSmokeExpression(source: string): unknown {' \
  "  return ${SECURITY_SINK_NAME}(source);" \
  '}' > "$GENERATED_FIXTURE_PATH"

(
  cd "$CALLER_DIRECTORY"
  "$PACKAGED_BINARY" analyse "$GENERATED_FIXTURE_PATH" --format=json --fail-on=none --no-config --no-baseline > "$SUCCESS_REPORT_FILE"
)

require_report_text '"schemaVersion": "gruff.analysis.v3"' "analysis schema"
require_report_text '"analysedFiles": 1' "single-file scan count"
require_report_text '"ruleId": "security.eval-call"' "known security finding"

# Calling the .cmd directly from Git Bash splits the shim path at the first space.
if [[ "$(node -p 'process.platform')" == win32 ]]; then
  HOOK_BINARY="$PACKAGED_BINARY.cmd"
  HOOK_COMMAND=(cmd.exe //d //c call "$HOOK_BINARY")
else
  HOOK_BINARY="$PACKAGED_BINARY"
  HOOK_COMMAND=("$HOOK_BINARY")
fi

# The default severity is error. A warning proves the outside caller found the consumer's config.
cat > "$CONSUMER_PROJECT_DIRECTORY/.gruff-ts.yaml" <<'YAML'
schemaVersion: gruff-ts.config.v0.1
rules:
  security.eval-call:
    severity: warning
YAML
CLEAN_FIXTURE_PATH="$CONSUMER_PROJECT_DIRECTORY/src/clean.ts"
printf '%s\n' '// File overview: clean release fixture.' 'export const releaseChannel = "stable";' > "$CLEAN_FIXTURE_PATH"

(
  cd "$CALLER_DIRECTORY"
  "${HOOK_COMMAND[@]}" --version > version.txt
  "${HOOK_COMMAND[@]}" hook --capabilities --format=json > capabilities.json
  "${HOOK_COMMAND[@]}" hook --capabilities --format json > quick-capabilities.json
  cmp capabilities.json quick-capabilities.json
  "${HOOK_COMMAND[@]}" hook --format=json "$GENERATED_FIXTURE_PATH" > finding.json
  "${HOOK_COMMAND[@]}" hook --format=json "$CLEAN_FIXTURE_PATH" > clean.json

  node - "$INSTALLED_PACKAGE/package.json" <<'NODE'
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const readJson = path => JSON.parse(readFileSync(path, "utf8"));
const { bin, version } = readJson(process.argv[2]);
assert.equal(bin["gruff-ts"], "bin/gruff-ts.mjs");
assert.equal(readFileSync("version.txt", "utf8").trim(), `gruff-ts ${version}`);

const report = readJson("finding.json");
const clean = readJson("clean.json");
for (const payload of [readJson("capabilities.json"), report, clean]) {
  assert.equal(payload.contractVersion, "gruff.hook.v2");
  assert.deepEqual(payload.analyzer, { name: "gruff-ts", version });
}
for (const scan of [report, clean]) {
  assert.equal(scan.run.analysedFiles, 1);
  assert.deepEqual(scan.diagnostics, []);
}
const finding = report.findings.find(entry => entry.ruleId === "security.eval-call");
assert.ok(finding, "expected security.eval-call in the installed hook output");
assert.equal(finding.file, "src/release-smoke.ts");
assert.equal(finding.line, 4);
assert.equal(finding.severity, "warning");
assert.deepEqual(clean.findings, []);
NODE
)
printf 'Hook smoke passed: %s verified the installed version, capabilities, configured finding and clean scan.\n' "${HOOK_BINARY##*/}"

# An error-severity finding must return one so CI users can distinguish findings from usage failures.
if (
  cd "$CONSUMER_PROJECT_DIRECTORY"
  "$PACKAGED_BINARY" analyse "$GENERATED_FIXTURE_PATH" --format=json --fail-on=error --no-config --no-baseline > "$FAILURE_REPORT_FILE"
); then
  stop_pack_smoke "installed binary returned zero despite an error-severity finding"
else
  FINDING_EXIT_STATUS=$?
fi

# Exit two means an operational failure, while any value above two breaks the documented CLI contract.
if ((FINDING_EXIT_STATUS != 1)); then
  stop_pack_smoke "installed binary returned $FINDING_EXIT_STATUS instead of one for a gated finding"
fi

# A CLI scan retries missing work on the main thread. Start the installed worker
# directly and require a completed scan for the same fixture. A real script keeps
# Node from passing eval-only flags to the worker.
cat > "$CALLER_DIRECTORY/worker-smoke.mjs" <<'NODE'
import assert from "node:assert/strict";
import { once } from "node:events";
import { MessageChannel, Worker } from "node:worker_threads";

const [entry, absolutePath] = process.argv.slice(2);
const files = [{ absolutePath, displayPath: "src/release-smoke.ts", isScript: true }];
const config = {
  schemaVersion: "gruff-ts.config.v0.1", ignoredPaths: [], acceptedAbbreviations: new Set(),
  acceptedClassFilePairs: new Set(), placeholderNames: new Set(), trackingTokens: [],
  minimumSeverity: new Map(), rules: new Map(), sensitiveExclusions: [],
  deepScanBudget: { enabled: true, maxLines: 20_000, maxBytes: 2_000_000, override: "default" },
};
const shared = new Int32Array(new SharedArrayBuffer(2 * Int32Array.BYTES_PER_ELEMENT));
const { port1, port2 } = new MessageChannel();
const worker = new Worker(entry, {
  workerData: { files, config, shared, port: port2 },
  transferList: [port2],
  resourceLimits: { stackSizeMb: 0.5 },
});
const timer = setTimeout(() => worker.terminate(), 30_000);
try {
  let result;
  port1.on("message", message => { result = message; });
  // Drain the message channel even if the worker exits before the parent reads it.
  const [[status]] = await Promise.all([once(worker, "exit"), once(port1, "close")]);
  assert.equal(status, 0);
  assert.equal(Atomics.load(shared, 1), 1);
  assert.equal(result?.index, 0);
  assert.equal(result.scan?.isEvaluated, true, "worker did not finish the file");
  assert.ok(result.scan.findings.some(finding => finding.ruleId === "security.eval-call"));
} finally {
  clearTimeout(timer);
  port1.close();
}
NODE
node "$CALLER_DIRECTORY/worker-smoke.mjs" "$INSTALLED_PACKAGE/dist/file-scan-worker-bootstrap.mjs" "$GENERATED_FIXTURE_PATH"
printf 'Pack smoke passed: installed worker completed one scan, installed CLI output and finding exit verified.\n'
