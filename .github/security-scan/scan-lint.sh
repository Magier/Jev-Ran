#!/usr/bin/env bash
# Linter jobs: scan-lint.sh ruff | bandit | oxlint
#
# Read-only: no --fix, no caches written into the checkout. Linters run over
# application code and tests. Project config is honoured only where it is a
# data file (ruff TOML, oxlint JSON); bandit reads no repository config, and
# oxlint is always given an explicit config so it never loads a JS/TS config
# file from the repository.
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tool=${1:?usage: scan-lint.sh ruff|bandit|oxlint}
# Defaults match the workflow layout; override for local runs.
REPO_DIR=${REPO_DIR:-${GITHUB_WORKSPACE:?}/repo}
RESULT_DIR=${RESULT_DIR:-${RUNNER_TEMP:?}/result}
TOOLS_DIR=${TOOLS_DIR:-${RUNNER_TEMP:?}/tools}
limit=${SCAN_TIMEOUT:-20m}
case "$tool" in
  ruff) check=python-lint; bin="$TOOLS_DIR/ruff" ;;
  bandit) check=python-security; bin="$TOOLS_DIR/bandit-venv/bin/bandit" ;;
  oxlint) check=javascript-lint; bin="$TOOLS_DIR/oxlint" ;;
  *) echo "unknown linter: $tool" >&2; exit 2 ;;
esac
out="$RESULT_DIR/$check.json"
mkdir -p "$RESULT_DIR"
raw=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/$tool-raw.XXXXXX")
trap 'rm -rf "$raw"' EXIT

languages=$(python3 -I "$here/detect.py" languages --repo "$REPO_DIR")
sanitize() { # exit-code [config]
  python3 -I "$here/sanitize_linters.py" "$tool" --raw "$raw/out.json" --exit-code "$1" \
    --version "${version:-unknown}" --repo "$REPO_DIR" --languages "$languages" --config "${2:-}" \
    --timeout "$limit" --out "$out"
}
needs_run=$(python3 -I -c '
import json, sys
langs, tool = json.loads(sys.argv[1]), sys.argv[2]
need = ("javascript", "typescript") if tool == "oxlint" else ("python",)
print("yes" if any(langs.get(l) == "scanned" for l in need) else "no")' "$languages" "$tool")
if [ "$needs_run" = no ]; then
  sanitize 0 # records an explicit skip
  exit 0
fi
if [ ! -x "$bin" ]; then
  python3 -I "$here/result_tool.py" write --check "$check" --status error \
    --reason "$tool is not installed (install step failed)" --out "$out"
  exit 0
fi

rc=0
config=""
cd "$REPO_DIR" || exit 1
case "$tool" in
  ruff)
    version=$("$bin" --version | awk '{print $2}')
    for f in ruff.toml .ruff.toml; do [ -f "$f" ] && { config="$f"; break; }; done
    if [ -z "$config" ] && [ -f pyproject.toml ] && grep -q '^\[tool\.ruff' pyproject.toml; then
      config="pyproject.toml [tool.ruff]"
    fi
    timeout --kill-after=30s "$limit" "$bin" check --output-format json --no-cache --no-respect-gitignore \
      --no-fix . >"$raw/out.json" 2>"$raw/err.log" || rc=$?
    ;;
  bandit)
    version=$("$bin" --version 2>/dev/null | awk 'NR==1{print $2}')
    timeout --kill-after=30s "$limit" "$bin" --recursive . --format json --output "$raw/out.json" --quiet \
      >"$raw/stdout.log" 2>"$raw/err.log" || rc=$?
    ;;
  oxlint)
    version=$("$bin" --version | awk '{print $2; exit}')
    cfg="$raw/empty-oxlintrc.json"
    echo '{}' >"$cfg"
    for f in .oxlintrc.json .oxlintrc.jsonc; do
      if [ -f "$f" ] && [ ! -L "$f" ]; then cfg="$REPO_DIR/$f"; config="$f"; break; fi
    done
    timeout --kill-after=30s "$limit" "$bin" --format json -c "$cfg" --no-ignore . \
      >"$raw/out.json" 2>"$raw/err.log" || rc=$?
    ;;
esac

sanitize "$rc" "$config"
