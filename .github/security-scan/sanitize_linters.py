"""Turn raw ruff, bandit and oxlint JSON into sanitized results.

All three interpolate source text into their messages (ruff even suggests
whole string literals), so every message goes through ``scrub`` which blanks
quoted and backticked spans. Fix edits, code snippets and source text are
never copied.

Documented exit behaviour used to tell findings from scanner errors:

* ruff check: 0 = no violations, 1 = violations, 2 = abnormal termination.
* bandit: 0 = no issues, 1 = issues found; anything else is an error. Bandit
  also exits 0 when it scanned nothing, so zero scanned files while Python
  files are tracked is treated as an error.
* oxlint: 0 = no error-level diagnostics, 1 = error-level diagnostics *or* a
  fatal problem (bad config, ...). With ``--format json`` a fatal problem
  prints no JSON, so exit 1 is a completed scan only when the output parses.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import (
    TIMEOUT_EXIT_CODES,
    clean_text,
    finalize,
    make_finding,
    new_result,
    repo_relative,
    write_result,
)

CHECK_FOR_TOOL = {"ruff": "python-lint", "bandit": "python-security", "oxlint": "javascript-lint"}
_QUOTED = re.compile(r"`[^`\n]*`|\"[^\"\n]*\"|'[^'\n]*'")
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec)(/|$)|(^|/)test_[^/]*$|_test\.py$|\.(test|spec)\.[a-z]+$")


def scrub(text: str) -> str:
    """Blank anything quoted: that is where linters interpolate source."""
    return _QUOTED.sub(lambda m: m.group(0)[0] + "…" + m.group(0)[0], clean_text(text, 400))


def _load_json(raw_path: Path | None):
    if raw_path is None or not raw_path.exists():
        return None, "produced no output file"
    try:
        return json.loads(raw_path.read_text(encoding="utf-8")), ""
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None, "output is not valid JSON"


def _start(tool: str, version: str, exit_code: int | None, languages: dict[str, str], needs: tuple[str, ...]):
    result = new_result(CHECK_FOR_TOOL[tool], version)
    result["exit_code"] = exit_code
    result["coverage"] = {"languages": {k: v for k, v in languages.items() if k in needs}}
    present = [lang for lang in needs if languages.get(lang) == "scanned"]
    return result, present


# --------------------------------------------------------------------------
# ruff
# --------------------------------------------------------------------------

def build_ruff(raw_path, exit_code, version, repo, languages, config, timeout=""):
    result, present = _start("ruff", version, exit_code, languages, ("python",))
    result["coverage"]["config"] = config or "ruff defaults (no project config found)"
    if not present:
        return finalize(result, "skipped", "no Python files are tracked")
    if exit_code in TIMEOUT_EXIT_CODES:
        return finalize(result, "timeout", f"ruff exceeded the {timeout or 'configured'} time limit")
    if exit_code not in (0, 1):
        return finalize(result, "error", f"ruff exited with {exit_code} (2 = abnormal termination)")
    data, err = _load_json(raw_path)
    if err or not isinstance(data, list):
        return finalize(result, "error", f"ruff {err or 'output is not a JSON array'}")
    findings = []
    for d in data:
        if not isinstance(d, dict):
            continue
        code = d.get("code") or "syntax-error"
        name = clean_text(d.get("name") or "", 80)
        bug_class = code.startswith(("F8", "E9", "PLE")) or code == "syntax-error"
        url = clean_text(d.get("url") or "", 200)
        fixable = bool(d.get("fix"))
        remediation = (
            f"Apply ruff's fix locally (ruff check --fix --select {code} <file>) and review the diff."
            if fixable
            else f"Rewrite the code to satisfy {code} ({name or 'see rule'})."
        )
        if url:
            remediation += f" Rule docs: {url}"
        findings.append(
            make_finding(
                rule_id=code,
                severity="medium" if bug_class else "low",
                confidence="high",
                path=repo_relative(d.get("filename") or "<unknown>", repo),
                line=(d.get("location") or {}).get("row"),
                end_line=(d.get("end_location") or {}).get("row"),
                message=scrub(d.get("message") or name or code),
                remediation=remediation,
                rule_name=name or None,
                help_url=url or None,
            )
        )
    if exit_code == 1 and not findings:
        return finalize(result, "error", "ruff reported violations (exit 1) but none were parsed")
    findings.sort(key=lambda f: (f["location"]["path"], f["location"].get("line") or 0))
    result["findings"] = findings
    result["coverage"]["files_with_findings"] = len({f["location"]["path"] for f in findings})
    return finalize(result, "completed")


# --------------------------------------------------------------------------
# bandit
# --------------------------------------------------------------------------

BANDIT_FIXES = {
    "B101": "Replace the assert with an explicit check that raises; asserts are removed under python -O.",
    "B105": "Move the credential out of the source into an environment variable or secret store.",
    "B106": "Move the credential out of the source into an environment variable or secret store.",
    "B107": "Do not use a credential as a default argument; load it from configuration at runtime.",
    "B108": "Create temporary files with the tempfile module instead of a fixed path.",
    "B110": "Handle or log the exception instead of silently passing.",
    "B113": "Pass an explicit timeout= to the requests call.",
    "B201": "Never run Flask with debug=True outside local development.",
    "B301": "Do not unpickle untrusted data; use a safe format such as JSON.",
    "B311": "Use the secrets module for anything security-sensitive instead of random.",
    "B324": "Use SHA-256 or better, or pass usedforsecurity=False if the hash is not used for security.",
    "B404": "Make sure subprocess is only called with trusted, validated arguments.",
    "B506": "Use yaml.safe_load instead of yaml.load.",
    "B602": "Pass the command as a list without shell=True.",
    "B603": "Make sure the command and arguments are trusted or validated before running them.",
    "B607": "Call the executable by absolute path, or validate PATH, so a planted binary cannot be run.",
    "B608": "Use parameterized queries instead of building SQL from strings.",
}


def build_bandit(raw_path, exit_code, version, repo, languages, timeout=""):
    result, present = _start("bandit", version, exit_code, languages, ("python",))
    result["coverage"]["config"] = "bandit defaults; repository config files are not read"
    if not present:
        return finalize(result, "skipped", "no Python files are tracked")
    if exit_code in TIMEOUT_EXIT_CODES:
        return finalize(result, "timeout", f"bandit exceeded the {timeout or 'configured'} time limit")
    if exit_code not in (0, 1):
        return finalize(result, "error", f"bandit exited with {exit_code} (expected 0 or 1)")
    data, err = _load_json(raw_path)
    if err or not isinstance(data, dict) or not isinstance(data.get("results"), list):
        return finalize(result, "error", f"bandit {err or 'output has no results array'}")
    metrics = data.get("metrics") or {}
    files = [k for k in metrics if k != "_totals"]
    totals = metrics.get("_totals") or {}
    result["coverage"].update({
        "files_scanned": len(files),
        "test_files_scanned": sum(1 for f in files if TEST_PATH.search(repo_relative(f, repo))),
        "lines_of_code": totals.get("loc"),
        "nosec_suppressions": totals.get("nosec", 0),
    })
    if not files:
        return finalize(result, "error", "bandit scanned no files although Python files are tracked")
    errs = sorted({repo_relative(e.get("filename", "?"), repo) for e in data.get("errors") or [] if isinstance(e, dict)})
    if errs:
        result["coverage"]["files_with_errors"] = errs[:50]
        result["errors"].append(f"bandit could not analyze {len(errs)} file(s); see coverage.files_with_errors")

    findings, asserts_in_tests = [], 0
    for r in data["results"]:
        path = repo_relative(r.get("filename") or "<unknown>", repo)
        test_id = clean_text(r.get("test_id") or "B000", 10)
        if test_id == "B101" and TEST_PATH.search(path):
            asserts_in_tests += 1  # assert is how tests work
            continue
        cwe = (r.get("issue_cwe") or {}).get("id")
        url = clean_text(r.get("more_info") or "", 200)
        fix = BANDIT_FIXES.get(test_id, "Review the flagged call and apply the guidance for this check.")
        findings.append(
            make_finding(
                rule_id=test_id,
                severity=str(r.get("issue_severity") or "unknown"),
                confidence=str(r.get("issue_confidence") or "") or None,
                path=path,
                line=r.get("line_number"),
                message=scrub(r.get("issue_text") or r.get("test_name") or test_id),
                remediation=fix + (f" Guidance: {url}" if url else ""),
                rule_name=clean_text(r.get("test_name") or "", 80) or None,
                cwe=[f"CWE-{cwe}"] if cwe else [],
                help_url=url or None,
            )
        )
    result["coverage"]["assert_findings_in_tests_ignored"] = asserts_in_tests
    if exit_code == 1 and not findings and not asserts_in_tests:
        return finalize(result, "error", "bandit reported issues (exit 1) but none were parsed")
    findings.sort(key=lambda f: (f["location"]["path"], f["location"].get("line") or 0))
    result["findings"] = findings
    return finalize(result, "completed")


# --------------------------------------------------------------------------
# oxlint
# --------------------------------------------------------------------------

def build_oxlint(raw_path, exit_code, version, repo, languages, config, timeout=""):
    result, present = _start("oxlint", version, exit_code, languages, ("javascript", "typescript"))
    result["coverage"]["config"] = config or "oxlint defaults (correctness rules; no project config found)"
    if not present:
        return finalize(result, "skipped", "no JavaScript or TypeScript files are tracked")
    if exit_code in TIMEOUT_EXIT_CODES:
        return finalize(result, "timeout", f"oxlint exceeded the {timeout or 'configured'} time limit")
    if exit_code not in (0, 1):
        return finalize(result, "error", f"oxlint exited with {exit_code} (expected 0 or 1)")
    data, err = _load_json(raw_path)
    if err or not isinstance(data, dict) or not isinstance(data.get("diagnostics"), list):
        why = "printed no JSON report (fatal error such as an invalid config)" if exit_code == 1 else (err or "has no diagnostics array")
        return finalize(result, "error", f"oxlint {why}")
    result["coverage"].update({"files_scanned": data.get("number_of_files"), "rules_enabled": data.get("number_of_rules")})
    findings, parse_errors = [], set()
    for d in data["diagnostics"]:
        if not isinstance(d, dict):
            continue
        path = repo_relative(d.get("filename") or "<unknown>", repo)
        code = clean_text(d.get("code") or "", 80)
        span = ((d.get("labels") or [{}])[0] or {}).get("span") or {}
        if not code and d.get("severity") == "error":
            parse_errors.add(path)
            code = "parse-error"
        url = clean_text(d.get("url") or "", 200)
        help_text = scrub(d.get("help") or "")
        remediation = (help_text or f"Fix the code flagged by {code}.") + (f" Rule docs: {url}" if url else "")
        findings.append(
            make_finding(
                rule_id=code,
                severity="medium" if d.get("severity") == "error" else "low",
                confidence="high",
                path=path,
                line=span.get("line"),
                message=scrub(d.get("message") or code),
                remediation=remediation,
                help_url=url or None,
            )
        )
    if parse_errors:
        result["coverage"]["files_with_parse_errors"] = sorted(parse_errors)[:50]
    findings.sort(key=lambda f: (f["location"]["path"], f["location"].get("line") or 0))
    result["findings"] = findings
    return finalize(result, "completed")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("tool", choices=sorted(CHECK_FOR_TOOL))
    ap.add_argument("--raw", type=Path)
    ap.add_argument("--exit-code", type=int, required=True)
    ap.add_argument("--version", default="unknown")
    ap.add_argument("--repo", type=Path, default=Path("."))
    ap.add_argument("--languages", default="{}")
    ap.add_argument("--config", default="", help="which project config file the linter used, if any")
    ap.add_argument("--timeout", default="")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    langs = json.loads(args.languages)
    if args.tool == "ruff":
        result = build_ruff(args.raw, args.exit_code, args.version, args.repo, langs, args.config, args.timeout)
    elif args.tool == "bandit":
        result = build_bandit(args.raw, args.exit_code, args.version, args.repo, langs, args.timeout)
    else:
        result = build_oxlint(args.raw, args.exit_code, args.version, args.repo, langs, args.config, args.timeout)
    write_result(args.out, result)
    print(f"{result['check']}: status={result['status']} findings={result['summary']['findings']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
