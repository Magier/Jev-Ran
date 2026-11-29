#!/usr/bin/env bash
# Privacy job: built-in scanner over tracked text files at HEAD.
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# Defaults match the workflow layout; override for local runs.
REPO_DIR=${REPO_DIR:-${GITHUB_WORKSPACE:?}/repo}
RESULT_DIR=${RESULT_DIR:-${RUNNER_TEMP:?}/result}
limit=${SCAN_TIMEOUT:-20m}
out="$RESULT_DIR/privacy.json"
mkdir -p "$RESULT_DIR"

rc=0
timeout --kill-after=30s "$limit" python3 -I "$here/privacy_scan.py" --repo "$REPO_DIR" --out "$out" || rc=$?

if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
  python3 -I "$here/result_tool.py" write --check privacy --status timeout --exit-code "$rc" \
    --reason "privacy scan exceeded the $limit time limit" --out "$out"
elif [ "$rc" -ne 0 ] || [ ! -s "$out" ]; then
  python3 -I "$here/result_tool.py" write --check privacy --status error --exit-code "$rc" \
    --reason "privacy scan exited with $rc" --out "$out"
fi
