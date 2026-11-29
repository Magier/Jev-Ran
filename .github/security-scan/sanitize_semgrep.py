"""Turn raw Semgrep JSON into a sanitized result.

Semgrep runs without ``--error``, so its documented exit code is 0 whether or
not there are findings; any non-zero code is a scanner error. Per-file parse
errors inside an otherwise successful run are recorded as coverage gaps.

Per-match fields that can carry source text (``extra.lines``,
``extra.message`` after metavariable interpolation, ``extra.metavars``,
``extra.fix``) are never copied. The message comes from the rule template.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import (  # noqa: E402
    TIMEOUT_EXIT_CODES,
    clean_text,
    finalize,
    make_finding,
    new_result,
    repo_relative,
    write_result,
)

SEVERITY_MAP = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "low",
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
}
_METAVAR = re.compile(r"\$[A-Z][A-Z0-9_]*")
_ADVICE = re.compile(
    r"\b(use|instead|consider|avoid|ensure|set|prefer|replace|do not|don't|validate|sanitize|escape|remove)\b",
    re.I,
)
TEST_DIR = re.compile(r"(^|/)(tests?|__tests__|spec)(/|$)|(^|/)test_[^/]*$|_test\.[a-z]+$|\.(test|spec)\.[a-z]+$")


def _template(message: str) -> str:
    return _METAVAR.sub("<expr>", message)


def _remediation(message: str, cwe: list, refs: list) -> str:
    sentences = re.split(r"(?<=[.!?])\s+", message)
    advice = [s for s in sentences if _ADVICE.search(s)]
    text = " ".join(advice[:2]) if advice else ""
    if not text:
        text = "Rewrite the flagged code so the unsafe pattern described by the rule no longer occurs."
    if cwe:
        text += f" Weakness: {cwe[0]}."
    if refs:
        text += f" Guidance: {refs[0]}"
    return text


def _rule_for(check_id: str, meta: dict[str, dict]) -> tuple[str, dict]:
    if check_id in meta:
        return check_id, meta[check_id]
    # Semgrep prefixes IDs with the config file's location; strip it.
    best = ""
    for rule_id in meta:
        if check_id.endswith("." + rule_id) and len(rule_id) > len(best):
            best = rule_id
    return (best, meta[best]) if best else (check_id, {})


def build(
    raw_path: Path | None,
    exit_code: int,
    version: str,
    repo: Path,
    meta_path: Path | None,
    languages: dict[str, str],
    timeout: str = "",
) -> dict:
    result = new_result("code", version)
    result["exit_code"] = exit_code
    meta: dict[str, dict] = {}
    if meta_path and meta_path.exists():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    per_dir: dict[str, int] = {}
    for m in meta.values():
        per_dir[m.get("language", "?")] = per_dir.get(m.get("language", "?"), 0) + 1
    result["coverage"] = {
        "languages": languages,
        "ruleset": "semgrep-rules (pinned commit), metadata.category == security only",
        "rules_selected": len(meta),
        "rules_by_language_dir": per_dir,
        "ignore_files": "repository .semgrepignore files are removed before scanning; tests are included",
    }

    scanned_langs = [lang for lang, state in languages.items() if state == "scanned"]
    if not scanned_langs:
        return finalize(result, "skipped", "no Python, JavaScript or TypeScript files are tracked")
    if exit_code in TIMEOUT_EXIT_CODES:
        return finalize(result, "timeout", f"semgrep exceeded the {timeout or 'configured'} time limit")
    if exit_code != 0:
        return finalize(result, "error", f"semgrep exited with {exit_code} (expected 0)")
    if raw_path is None or not raw_path.exists():
        return finalize(result, "error", "semgrep produced no output file")
    try:
        data = json.loads(raw_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return finalize(result, "error", "semgrep output is not valid JSON")
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        return finalize(result, "error", "semgrep output has no results array")

    scanned = [repo_relative(p, repo) for p in (data.get("paths") or {}).get("scanned", [])]
    result["coverage"]["files_scanned"] = len(scanned)
    result["coverage"]["test_files_scanned"] = sum(1 for p in scanned if TEST_DIR.search(p))
    parse_failures = sorted(
        {
            repo_relative(e.get("path"), repo)
            for e in data.get("errors") or []
            if isinstance(e, dict) and e.get("path")
        }
    )
    if parse_failures:
        result["coverage"]["files_with_errors"] = parse_failures[:50]
        result["errors"].append(
            f"semgrep could not fully analyze {len(parse_failures)} file(s); see coverage.files_with_errors"
        )
    other_errors = [e for e in data.get("errors") or [] if isinstance(e, dict) and not e.get("path")]
    if other_errors:
        types = sorted({clean_text(str(e.get("type", "error")), 60) for e in other_errors})
        result["errors"].append(f"semgrep reported non-file errors: {', '.join(types)[:200]}")

    findings = []
    for r in data["results"]:
        rule_id, m = _rule_for(str(r.get("check_id", "")), meta)
        extra = r.get("extra") or {}
        md = extra.get("metadata") or {}
        message = _template(m.get("message") or "Semgrep security rule matched.")
        cwe = m.get("cwe") or []
        refs = m.get("references") or []
        findings.append(
            make_finding(
                rule_id=rule_id,
                severity=SEVERITY_MAP.get(str(extra.get("severity") or m.get("severity")).upper(), "unknown"),
                confidence=str(md.get("confidence") or m.get("confidence") or "") or None,
                path=repo_relative(r.get("path", "<unknown>"), repo),
                line=(r.get("start") or {}).get("line"),
                end_line=(r.get("end") or {}).get("line"),
                message=message,
                remediation=_remediation(message, cwe, refs),
                cwe=[clean_text(c, 120) for c in cwe[:3]],
            )
        )
    findings.sort(key=lambda f: (f["location"]["path"], f["location"].get("line") or 0, f["rule_id"]))
    result["findings"] = findings
    return finalize(result, "completed")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--raw", type=Path)
    ap.add_argument("--meta", type=Path)
    ap.add_argument("--exit-code", type=int, required=True)
    ap.add_argument("--version", default="unknown")
    ap.add_argument("--repo", type=Path, default=Path("."))
    ap.add_argument("--languages", default="{}", help="JSON object: language -> scanned|skipped: reason")
    ap.add_argument("--timeout", default="")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    result = build(
        args.raw, args.exit_code, args.version, args.repo, args.meta, json.loads(args.languages), args.timeout
    )
    write_result(args.out, result)
    print(f"code: status={result['status']} findings={result['summary']['findings']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
