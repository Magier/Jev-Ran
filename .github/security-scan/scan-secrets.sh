#!/usr/bin/env bash
# Secrets job: TruffleHog over all git history reachable from HEAD.
# Raw output stays in a temp dir that is deleted on exit; only the sanitized
# result is written to $RESULT_DIR/secrets.json.
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# Defaults match the workflow layout; override for local runs.
REPO_DIR=${REPO_DIR:-${GITHUB_WORKSPACE:?}/repo}
RESULT_DIR=${RESULT_DIR:-${RUNNER_TEMP:?}/result}
TOOLS_DIR=${TOOLS_DIR:-${RUNNER_TEMP:?}/tools}
limit=${SCAN_TIMEOUT:-20m}
out="$RESULT_DIR/secrets.json"
mkdir -p "$RESULT_DIR"
raw=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/secrets-raw.XXXXXX")
trap 'rm -rf "$raw"' EXIT

bin="$TOOLS_DIR/trufflehog"
if [ ! -x "$bin" ]; then
  python3 -I "$here/result_tool.py" write --check secrets --status error \
    --reason "trufflehog is not installed (install step failed)" --out "$out"
  exit 0
fi
version=$("$bin" --version 2>&1 | awk '{print $NF; exit}')

verification=off
args=(git "file://$REPO_DIR" --branch HEAD --no-update --json --fail)
if [ "${VERIFY_SECRETS:-false}" = "true" ]; then
  verification=on
else
  args+=(--no-verification)
fi

rc=0
timeout --kill-after=30s "$limit" "$bin" "${args[@]}" >"$raw/out.jsonl" 2>"$raw/err.log" || rc=$?

python3 -I "$here/sanitize_trufflehog.py" --raw "$raw/out.jsonl" --exit-code "$rc" --version "$version" \
  --repo "$REPO_DIR" --verification "$verification" --timeout "$limit" --out "$out"
