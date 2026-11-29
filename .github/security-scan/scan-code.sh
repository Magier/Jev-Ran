#!/usr/bin/env bash
# Code job: Semgrep with security rules selected from a pinned semgrep-rules
# checkout, for the languages present. Application code and tests are both
# scanned: repository .semgrepignore files are removed first (the checkout is
# disposable) so neither Semgrep's defaults nor repo content can hide files.
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# Defaults match the workflow layout; override for local runs.
REPO_DIR=${REPO_DIR:-${GITHUB_WORKSPACE:?}/repo}
RESULT_DIR=${RESULT_DIR:-${RUNNER_TEMP:?}/result}
TOOLS_DIR=${TOOLS_DIR:-${RUNNER_TEMP:?}/tools}
limit=${SCAN_TIMEOUT:-20m}
out="$RESULT_DIR/code.json"
mkdir -p "$RESULT_DIR"
raw=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/code-raw.XXXXXX")
trap 'rm -rf "$raw"' EXIT

languages=$(python3 -I "$here/detect.py" languages --repo "$REPO_DIR")
enabled=$(python3 -I -c 'import json,sys; print(",".join(k for k,v in json.loads(sys.argv[1]).items() if v=="scanned"))' "$languages")

sanitize() { # exit-code
  python3 -I "$here/sanitize_semgrep.py" --raw "$raw/out.json" --meta "$raw/meta.json" --exit-code "$1" \
    --version "${version:-unknown}" --repo "$REPO_DIR" --languages "$languages" --timeout "$limit" --out "$out"
}

if [ -z "$enabled" ]; then
  sanitize 0 # records an explicit skip
  exit 0
fi

venv="$TOOLS_DIR/semgrep-venv"
if [ ! -x "$venv/bin/semgrep" ] || [ ! -d "$TOOLS_DIR/semgrep-rules" ]; then
  python3 -I "$here/result_tool.py" write --check code --status error \
    --reason "semgrep or its pinned rules are not installed (install step failed)" --out "$out"
  exit 0
fi
version=$("$venv/bin/semgrep" --version 2>/dev/null | tail -n 1)

if ! "$venv/bin/python" -I "$here/select_semgrep_rules.py" --rules-root "$TOOLS_DIR/semgrep-rules" \
    --languages "$enabled" --out-config "$raw/rules.json" --out-meta "$raw/meta.json" >"$raw/select.log" 2>&1; then
  python3 -I "$here/result_tool.py" write --check code --status error --version "$version" \
    --reason "could not select security rules from the pinned semgrep-rules checkout" --out "$out"
  exit 0
fi

find "$REPO_DIR" -name .semgrepignore -not -path "$REPO_DIR/.git/*" -delete
printf '.git/\n' >"$REPO_DIR/.semgrepignore"

rc=0
(
  cd "$REPO_DIR" &&
    SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 \
      timeout --kill-after=30s "$limit" "$venv/bin/semgrep" scan --config "$raw/rules.json" \
      --metrics=off --disable-version-check --json --output "$raw/out.json" --quiet \
      --max-target-bytes 5000000 .
) >"$raw/stdout.log" 2>"$raw/err.log" || rc=$?

sanitize "$rc"
