#!/usr/bin/env bash
# Install one pinned scanner into $TOOLS_DIR, verifying a SHA-256 checksum.
#
#   install-tools.sh trufflehog | osv-scanner | semgrep | ruff | oxlint | bandit
#
# Versions and checksums come from the environment (set in the workflow's
# top-level `env:` block), so the workflow file is the single place to bump
# them. Semgrep and bandit, with their dependencies, are hash-locked in
# semgrep-requirements.txt and bandit-requirements.txt; semgrep's rules come
# from a pinned semgrep-rules commit.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# Defaults match the workflow layout; override for local runs.
TOOLS_DIR=${TOOLS_DIR:-${RUNNER_TEMP:?}/tools}
mkdir -p "$TOOLS_DIR"
dl=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/dl.XXXXXX")
trap 'rm -rf "$dl"' EXIT

fetch() { # url dest
  curl --fail --silent --show-error --location --retry 3 --proto '=https' --tlsv1.2 -o "$2" "$1"
}
verify() { # file sha256
  echo "$2  $1" | sha256sum --check --strict --quiet
}

case "${1:?tool name required}" in
  trufflehog)
    : "${TRUFFLEHOG_VERSION:?}" "${TRUFFLEHOG_SHA256:?}"
    tarball="trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz"
    fetch "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/${tarball}" "$dl/$tarball"
    verify "$dl/$tarball" "$TRUFFLEHOG_SHA256"
    tar -xzf "$dl/$tarball" -C "$dl" trufflehog
    install -m 0755 "$dl/trufflehog" "$TOOLS_DIR/trufflehog"
    "$TOOLS_DIR/trufflehog" --version
    ;;
  osv-scanner)
    : "${OSV_SCANNER_VERSION:?}" "${OSV_SCANNER_SHA256:?}"
    fetch "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64" "$dl/osv-scanner"
    verify "$dl/osv-scanner" "$OSV_SCANNER_SHA256"
    install -m 0755 "$dl/osv-scanner" "$TOOLS_DIR/osv-scanner"
    "$TOOLS_DIR/osv-scanner" --version
    ;;
  semgrep)
    : "${SEMGREP_VERSION:?}" "${SEMGREP_RULES_COMMIT:?}"
    grep -q "^semgrep==${SEMGREP_VERSION} " "$here/semgrep-requirements.txt" \
      || { echo "semgrep-requirements.txt does not pin semgrep==${SEMGREP_VERSION}" >&2; exit 1; }
    python3 -m venv "$TOOLS_DIR/semgrep-venv"
    "$TOOLS_DIR/semgrep-venv/bin/python" -m pip install --quiet --disable-pip-version-check \
      --require-hashes --only-binary=:all: --no-deps -r "$here/semgrep-requirements.txt"
    "$TOOLS_DIR/semgrep-venv/bin/semgrep" --version
    rules="$TOOLS_DIR/semgrep-rules"
    rm -rf "$rules" && git init --quiet "$rules"
    git -C "$rules" fetch --quiet --depth 1 https://github.com/semgrep/semgrep-rules.git "$SEMGREP_RULES_COMMIT"
    git -C "$rules" checkout --quiet --detach FETCH_HEAD
    test "$(git -C "$rules" rev-parse HEAD)" = "$SEMGREP_RULES_COMMIT"
    echo "semgrep-rules $SEMGREP_RULES_COMMIT"
    ;;
  ruff)
    : "${RUFF_VERSION:?}" "${RUFF_SHA256:?}"
    tarball="ruff-x86_64-unknown-linux-gnu.tar.gz"
    fetch "https://github.com/astral-sh/ruff/releases/download/${RUFF_VERSION}/${tarball}" "$dl/$tarball"
    verify "$dl/$tarball" "$RUFF_SHA256"
    tar -xzf "$dl/$tarball" -C "$dl"
    install -m 0755 "$dl/ruff-x86_64-unknown-linux-gnu/ruff" "$TOOLS_DIR/ruff"
    "$TOOLS_DIR/ruff" --version
    ;;
  oxlint)
    : "${OXLINT_VERSION:?}" "${OXLINT_SHA256:?}"
    tarball="oxlint-x86_64-unknown-linux-gnu.tar.gz"
    fetch "https://github.com/oxc-project/oxc/releases/download/oxlint_v${OXLINT_VERSION}/${tarball}" "$dl/$tarball"
    verify "$dl/$tarball" "$OXLINT_SHA256"
    tar -xzf "$dl/$tarball" -C "$dl"
    install -m 0755 "$dl/oxlint-x86_64-unknown-linux-gnu" "$TOOLS_DIR/oxlint"
    "$TOOLS_DIR/oxlint" --version
    ;;
  bandit)
    : "${BANDIT_VERSION:?}"
    grep -q "^bandit==${BANDIT_VERSION} " "$here/bandit-requirements.txt" \
      || { echo "bandit-requirements.txt does not pin bandit==${BANDIT_VERSION}" >&2; exit 1; }
    python3 -m venv "$TOOLS_DIR/bandit-venv"
    "$TOOLS_DIR/bandit-venv/bin/python" -m pip install --quiet --disable-pip-version-check \
      --require-hashes --only-binary=:all: --no-deps -r "$here/bandit-requirements.txt"
    "$TOOLS_DIR/bandit-venv/bin/bandit" --version | head -n 1
    ;;
  *)
    echo "unknown tool: $1" >&2
    exit 2
    ;;
esac
