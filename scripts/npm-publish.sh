#!/usr/bin/env bash
# npm-publish.sh
#
# Purpose:
#   Release gruff-ts to npm with local preflight checks and human confirmation.
#
# Usage:
#   bash scripts/npm-publish.sh
#
# Behavior:
#   1) reads package.json name/version and stops if npm already has that version
#   2) asks how to satisfy npm's 2FA requirement: log in through npm's browser
#      flow with a passkey/security key (default), or use a Bypass 2FA token
#   3) checks version lockstep and runs the release preflight gate
#   4) prints a dry-run publish summary, records the tarball shasum, and warns
#      when packaged files or build inputs have uncommitted changes
#   5) asks for manual confirmation, then rechecks the shasum before each
#      publish attempt so only the previewed bytes ship; after a cancelled
#      browser verification the publish can be retried without rerunning checks
#
# Exit:
#   0 if published or explicitly aborted, non-zero on failed auth/preflight/publish
#   or package contents that changed after the dry run.
#
# Requirements:
#   - node, npm, git
#   - A browser on any machine for npm's login and passkey links. npm prints
#     them (--browser=false) and never launches a browser: its opener rejects
#     WSL outright unless BROWSER is set.
#   - For token-only publishing, use a granular token with package publish
#     permission and Bypass 2FA enabled, from npm user config, NPM_TOKEN, or
#     NODE_AUTH_TOKEN. This script treats the latter two as token aliases;
#     NPM_TOKEN wins if both are set. In token mode, environment tokens use
#     a temporary npm config that is removed on exit. Never commit tokens.
set -euo pipefail

REGISTRY_URL="https://registry.npmjs.org/"
AUTH_SOURCE=""
AUTH_MODE=""
TEMP_NPMRC=""
PACKAGE_NAME=""

usage() {
  cat <<'USAGE'
Usage:
  bash scripts/npm-publish.sh
  bash scripts/npm-publish.sh --help

Publishes the current package version to npm after:
  - npm authentication: browser login with a passkey/security key (default)
    or a token with Bypass 2FA enabled
  - scripts/bump-version.sh --check
  - scripts/preflight-checks.sh
  - npm publish --dry-run

The final publish still requires an interactive y/N confirmation.
USAGE
}

die() {
  printf 'npm-publish: %s\n' "$*" >&2
  exit 1
}

repo_root() {
  local script_dir
  script_dir="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
  CDPATH='' cd -- "$script_dir/.." && pwd
}

read_package_name() {
  node -p "require('./package.json').name"
}

read_package_version() {
  node -p "require('./package.json').version"
}

cleanup() {
  if [[ -n "$TEMP_NPMRC" && -f "$TEMP_NPMRC" ]]; then
    rm -f -- "$TEMP_NPMRC"
  fi
}
trap cleanup EXIT

print_auth_instructions() {
  local reason="$1"

  printf 'Error: %s\n' "$reason" >&2
  cat >&2 <<EOF

Browser login (default): rerun the script and choose option 1. Open the link
  npm prints in any browser and use your passkey/security key. Do not use
  account recovery codes to publish. npm may print another verification link
  when publishing.

If npm reports an account suspension or security hold, stop and follow npm's
  account instructions. Retrying authentication cannot clear that hold.

Token-only publishing: create a granular token with "Read and write (publish
  and stage)" for ${PACKAGE_NAME} and "Bypass 2FA" enabled. Set it as
  NPM_TOKEN, or store it in your npm user config. NODE_AUTH_TOKEN is an alias;
  this script accepts either name, and you only need one. Do not commit a
  token-bearing .npmrc.
EOF
}

configure_token_from_env() {
  local token_source=""
  local token_value=""

  if [[ -n "${NPM_TOKEN:-}" ]]; then
    token_source="NPM_TOKEN"
    token_value="$NPM_TOKEN"
  elif [[ -n "${NODE_AUTH_TOKEN:-}" ]]; then
    token_source="NODE_AUTH_TOKEN"
    token_value="$NODE_AUTH_TOKEN"
  else
    return 0
  fi

  TEMP_NPMRC=$(mktemp)
  chmod 0600 "$TEMP_NPMRC"
  {
    printf 'registry=%s\n' "$REGISTRY_URL"
    printf '//registry.npmjs.org/:_authToken=%s\n' "$token_value"
  } >"$TEMP_NPMRC"

  export NPM_CONFIG_USERCONFIG="$TEMP_NPMRC"
  AUTH_SOURCE="$token_source"
}

# Shasum of the tarball npm would publish from the current tree. npm tarballs
# are content-derived, so an equal shasum proves a publish ships exactly the
# bytes the dry run showed. Callers run this inside $(...), where Bash turns
# `set -e` off, so a failed probe returns explicitly and npm's error stays on stderr.
pack_shasum() {
  local pack_json
  pack_json=$(npm pack --dry-run --json --ignore-scripts) || return 1
  node - "$pack_json" <<'NODE'
const [record] = JSON.parse(process.argv[2]);
if (!record?.shasum) throw new Error("npm pack reported no shasum");
const paths = new Set(record.files.map(file => file.path));
for (const entry of ["cli", "quick-answers", "file-scan-worker-bootstrap", "file-scan-worker-entry"]) {
  if (!paths.has(`dist/${entry}.mjs`)) throw new Error(`Missing compiled entry: ${entry}`);
}
if ([...paths].some(path => path.startsWith("src/"))) throw new Error("Unexpected TypeScript sources in package");
console.log(record.shasum);
NODE
}

# Compiled files in dist are ignored by Git. Check their working-tree inputs
# alongside the files npm packs directly.
uncommitted_packaged_files() {
  local pack_json changed
  pack_json=$(npm pack --dry-run --json --ignore-scripts) || return 1
  # quotePath=false keeps non-ASCII paths literal so they match npm's file list.
  changed=$(git -c core.quotePath=false diff --name-only HEAD &&
    git -c core.quotePath=false ls-files --others --exclude-standard) || return 1
  node - "$pack_json" "$changed" <<'NODE'
const [record] = JSON.parse(process.argv[2]);
const paths = new Set(record.files.map(file => file.path));
for (const path of process.argv[3].split("\n")) {
  const source = path.startsWith("src/") && !path.endsWith(".test.ts")
    && path !== "src/test-fixtures.ts" && !path.startsWith("src/fixtures/");
  if (paths.has(path) || source || path === "scripts/build-dist.mjs" || path === "package-lock.json") {
    console.log(path);
  }
}
NODE
}

# npm never accepts a second publish of the same version, so catch it before
# the login and release check rather than at the final publish. Lookup failures
# other than a match (404, offline) continue; the publish itself still enforces it.
fail_if_already_published() {
  local version="$1" published
  if published=$(npm view "${PACKAGE_NAME}@${version}" version --registry="$REGISTRY_URL" 2>/dev/null) &&
    [[ "$published" == "$version" ]]; then
    die "${PACKAGE_NAME}@${version} is already on npm. Bump the version before publishing."
  fi
}

verify_publish_auth() {
  local npm_user auth_choice

  echo "--- Auth check ---"
  echo "Choose how this publish will satisfy npm's 2FA requirement:"
  echo "  1) Log in through the browser with your passkey/security key (default)"
  echo "  2) Use a token with Bypass 2FA enabled"
  read -rp "Authentication method [1/2, default 1]: " auth_choice ||
    die "no answer read; run this script from an interactive terminal."
  case "$auth_choice" in
    "" | 1) AUTH_MODE="web" ;;
    2) AUTH_MODE="token" ;;
    *) die "choose 1 or 2." ;;
  esac

  if [[ "$AUTH_MODE" == "web" ]]; then
    echo "Open the login link npm prints in any browser and use your passkey/security key."
    echo "Do not use account recovery codes to publish."
    # An inherited OTP forces npm into legacy auth, even with auth-type=web, so
    # clear it explicitly. --browser=false makes npm print the link and poll for
    # completion instead of launching a browser: npm's opener rejects WSL unless
    # BROWSER is set, and a printed link works from any terminal.
    if ! npm login --auth-type=web --otp= --browser=false --registry="$REGISTRY_URL"; then
      print_auth_instructions "npm browser login failed. See npm's error above."
      exit 1
    fi
    AUTH_SOURCE="npm web login"
  else
    echo "NPM_TOKEN and NODE_AUTH_TOKEN are aliases for the same npm token; NPM_TOKEN takes priority."
    # Called outside an `if` so errexit stays on: inside one, a failed temp-file
    # creation or write would fall through to publishing.
    configure_token_from_env
    if [[ -n "$AUTH_SOURCE" ]]; then
      echo "Using ${AUTH_SOURCE} via temporary npm config."
    fi
    echo "The token must have publish permission for ${PACKAGE_NAME} and Bypass 2FA enabled."
  fi

  if ! npm_user=$(npm whoami --registry="$REGISTRY_URL"); then
    print_auth_instructions "unable to verify npm login for ${REGISTRY_URL}. See npm's error above."
    exit 1
  fi

  echo "Logged in as: ${npm_user}"
  echo "Credential source: ${AUTH_SOURCE:-npm config or npm login}"
  # Profile reads are a separate capability from package publishing. A failed
  # profile lookup cannot establish whether this credential can publish.
  echo "npm will verify publishing permission and 2FA when publishing."
  if [[ "$AUTH_MODE" == "web" ]]; then
    echo "npm may print another verification link after the release check; open it the same way."
  fi
  echo ""
}

main() {
  if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
  fi

  if [[ "$#" -ne 0 ]]; then
    usage >&2
    die "unknown argument: $1"
  fi

  cd "$(repo_root)"
  [[ -f package.json ]] || die "package.json not found"

  PACKAGE_NAME="$(read_package_name)" || die "failed to read package.json name"
  local version
  version="$(read_package_version)" || die "failed to read package.json version"
  [[ -n "$PACKAGE_NAME" ]] || die "package.json has no name field"
  [[ -n "$version" ]] || die "package.json has no version field"

  local publish_args=("--registry=$REGISTRY_URL")
  if [[ "$PACKAGE_NAME" == @*/* ]]; then
    publish_args+=(--access public)
  fi

  echo "Publishing ${PACKAGE_NAME}@${version}"
  fail_if_already_published "$version"
  verify_publish_auth

  echo "--- Preflight ---"
  bash scripts/bump-version.sh --check
  bash scripts/preflight-checks.sh
  echo ""

  echo "--- Dry run ---"
  npm run build
  npm publish --dry-run "${publish_args[@]}"
  echo ""

  local approved_shasum current_shasum packaged_changes confirm retry
  approved_shasum=$(pack_shasum)
  echo "Tarball shasum locked for confirmation: ${approved_shasum}"

  # A warning only: a failed check (for example, outside a Git checkout) skips it.
  if packaged_changes=$(uncommitted_packaged_files) && [[ -n "$packaged_changes" ]]; then
    echo "Warning: these packaged files or build inputs have uncommitted changes:"
    printf '%s\n' "$packaged_changes" | sed 's/^/  /'
  fi

  read -rp "Publish ${PACKAGE_NAME}@${version} to npm? (y/N) " confirm
  if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
    echo "Aborted."
    exit 0
  fi

  # Each attempt rechecks the approved tarball, because a retry can come minutes
  # later and another session may have changed packaged files in the meantime.
  while true; do
    current_shasum=$(pack_shasum)
    if [[ "$current_shasum" != "$approved_shasum" ]]; then
      die "package contents changed since the dry run (shasum ${approved_shasum} -> ${current_shasum}). Re-run the script."
    fi

    # npm owns the 2FA challenge; --browser=false makes it print the link rather
    # than launch a browser (see the login call). --dry-run=false stops an
    # inherited dry-run setting from turning this into a silent no-op. Do not
    # capture or pipe this command: npm needs an interactive terminal to start
    # its authentication flow.
    if npm publish --otp= --browser=false --dry-run=false "${publish_args[@]}"; then
      break
    fi

    # Only a cancelled browser verification is worth retrying, so token mode exits.
    echo "Publish failed. If npm reports a suspension or security hold, stop; retries cannot clear it." >&2
    if [[ "$AUTH_MODE" != "web" ]]; then
      exit 1
    fi
    read -rp "If you cancelled browser authentication, retry publishing? (y/N) " retry
    if [[ "$retry" != "y" && "$retry" != "Y" ]]; then
      exit 1
    fi
  done
  echo ""
  echo "Published: https://www.npmjs.com/package/${PACKAGE_NAME}/v/${version}"
}

main "$@"
