#!/usr/bin/env bash
# Dependencies job: OSV-Scanner against the OSV offline databases (downloaded
# at scan time into a temp dir), so no package list is sent to an API.
# --no-ignore keeps a repository .gitignore from hiding tracked lockfiles.
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# Defaults match the workflow layout; override for local runs.
REPO_DIR=${REPO_DIR:-${GITHUB_WORKSPACE:?}/repo}
RESULT_DIR=${RESULT_DIR:-${RUNNER_TEMP:?}/result}
TOOLS_DIR=${TOOLS_DIR:-${RUNNER_TEMP:?}/tools}
limit=${SCAN_TIMEOUT:-20m}
out="$RESULT_DIR/dependencies.json"
mkdir -p "$RESULT_DIR"
raw=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/deps-raw.XXXXXX")
trap 'rm -rf "$raw"' EXIT

deps=$(python3 -I "$here/detect.py" dependency-files --repo "$REPO_DIR")
if [ "$deps" = "[]" ]; then
  python3 -I "$here/sanitize_osv.py" --exit-code 0 --repo "$REPO_DIR" --out "$out" # explicit skip
  exit 0
fi

bin="$TOOLS_DIR/osv-scanner"
if [ ! -x "$bin" ]; then
  python3 -I "$here/result_tool.py" write --check dependencies --status error \
    --reason "osv-scanner is not installed (install step failed)" --out "$out"
  exit 0
fi
version=$("$bin" --version 2>/dev/null | awk -F': ' 'NR==1{print $2}')

rc=0
(
  cd "$REPO_DIR" &&
    OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$raw/db" \
      timeout --kill-after=30s "$limit" "$bin" scan source --recursive --no-ignore \
      --offline-vulnerabilities --download-offline-databases \
      --format json --output-file "$raw/out.json" .
) >"$raw/stdout.log" 2>"$raw/err.log" || rc=$?

python3 -I "$here/sanitize_osv.py" --raw "$raw/out.json" --log "$raw/err.log" --exit-code "$rc" \
  --version "$version" --repo "$REPO_DIR" --timeout "$limit" --out "$out"
