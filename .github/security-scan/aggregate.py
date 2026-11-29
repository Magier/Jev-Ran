"""Combine per-scanner results into one JSON report and one Markdown summary.

Exit status: 0 when every expected scanner completed or was explicitly
skipped (findings are advisory), 1 when any scanner errored, timed out, or
left a missing or malformed result. The partial report is always written
first, and every available result is kept.

Each result is re-validated and re-copied through an allow-list here, so a
bug in a sanitizer cannot push unexpected fields into the published report.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import CHECKS, SCHEMA_VERSION, SEVERITIES, STATUSES, clean_text, utc_now

TITLES = {"secrets": "Secrets", "code": "Code security", "dependencies": "Vulnerable dependencies", "privacy": "Privacy",
          "python-lint": "Python lint", "python-security": "Python security lint", "javascript-lint": "JavaScript lint"}
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
LOCATION_KEYS = {"path", "line", "end_line", "commit", "in_current_tree", "column", "field"}
FINDING_SCALARS = {"rule_id", "severity", "confidence", "message", "remediation", "verification", "occurrences",
                   "cvss_max", "category", "field", "rule_name", "help_url"}
FINDING_LISTS = {"lines", "cwe", "aliases"}
MAX_TABLE_ROWS = 50
SUMMARY_LIMIT = 900_000  # GitHub caps a step summary at 1 MiB


class Invalid(Exception):
    pass


def _scalar(v: Any) -> Any:
    if v is None or isinstance(v, (bool, int, float)):
        return v
    return clean_text(v, 500)


def _sanitize_tree(node: Any, depth: int = 0) -> Any:
    """Generic copy for free-form coverage data: strings capped, sizes bounded."""
    if depth > 6:
        return None
    if isinstance(node, dict):
        return {clean_text(k, 80): _sanitize_tree(v, depth + 1) for k, v in list(node.items())[:200]}
    if isinstance(node, list):
        return [_sanitize_tree(v, depth + 1) for v in node[:200]]
    return _scalar(node)


def _finding(raw: Any) -> dict:
    if not isinstance(raw, dict):
        raise Invalid("finding is not an object")
    loc = raw.get("location")
    if not isinstance(loc, dict) or not isinstance(loc.get("path"), str) or not loc["path"]:
        raise Invalid("finding has no location.path")
    for key in ("rule_id", "message", "remediation"):
        if not isinstance(raw.get(key), str) or not raw[key].strip():
            raise Invalid(f"finding has no {key}")
    out: dict[str, Any] = {k: _scalar(raw[k]) for k in FINDING_SCALARS if k in raw}
    if out.get("severity") not in SEVERITIES:
        out["severity"] = "unknown"
    out["location"] = {k: _scalar(v) for k, v in loc.items() if k in LOCATION_KEYS}
    for key in FINDING_LISTS:
        if isinstance(raw.get(key), list):
            out[key] = [_scalar(v) for v in raw[key][:20]]
    if isinstance(raw.get("package"), dict):
        out["package"] = {k: _scalar(raw["package"].get(k)) for k in ("name", "version", "ecosystem")}
    if isinstance(raw.get("related_locations"), list):
        out["related_locations"] = [
            {k: _scalar(v) for k, v in r.items() if k in LOCATION_KEYS | {"role"}}
            for r in raw["related_locations"][:10]
            if isinstance(r, dict) and isinstance(r.get("path"), str)
        ]
    return out


def validate(raw: Any, check: str) -> dict:
    if not isinstance(raw, dict):
        raise Invalid("result is not a JSON object")
    if raw.get("schema_version") != SCHEMA_VERSION:
        raise Invalid(f"unsupported schema_version {raw.get('schema_version')!r}")
    if raw.get("check") != check:
        raise Invalid(f"result is for check {raw.get('check')!r}, expected {check!r}")
    if raw.get("status") not in STATUSES:
        raise Invalid(f"unknown status {raw.get('status')!r}")
    if not isinstance(raw.get("findings"), list):
        raise Invalid("findings is not a list")
    findings = [_finding(f) for f in raw["findings"]]
    return {
        "check": check,
        "tool": clean_text(raw.get("tool") or CHECKS[check], 40),
        "version": clean_text(raw.get("version") or "unknown", 60),
        "status": raw["status"],
        "status_reason": clean_text(raw.get("status_reason") or "", 300),
        "exit_code": raw.get("exit_code") if isinstance(raw.get("exit_code"), int) else None,
        "generated_at": clean_text(raw.get("generated_at") or "", 40),
        "coverage": _sanitize_tree(raw.get("coverage") or {}),
        "errors": [clean_text(e, 300) for e in (raw.get("errors") or [])[:20]],
        "findings": findings,
        "finding_count": len(findings),
    }


def load_results(results_dir: Path) -> dict[str, dict]:
    files: dict[str, list[Path]] = {}
    if results_dir.is_dir():
        for p in sorted(results_dir.rglob("*.json")):
            if p.stem in CHECKS and not p.is_symlink():
                files.setdefault(p.stem, []).append(p)
    tools: dict[str, dict] = {}
    for check, tool in CHECKS.items():
        base = {"check": check, "tool": tool, "version": "unknown", "exit_code": None, "coverage": {},
                "errors": [], "findings": [], "finding_count": 0}
        paths = files.get(check, [])
        if not paths:
            tools[check] = {**base, "status": "missing",
                            "status_reason": "no result file was produced (job crashed, timed out, was cancelled, or its upload failed)"}
            continue
        try:
            raw = json.loads(paths[0].read_text(encoding="utf-8"))
            tools[check] = validate(raw, check)
        except (json.JSONDecodeError, UnicodeDecodeError):
            tools[check] = {**base, "status": "malformed", "status_reason": "result file is not valid JSON"}
        except Invalid as exc:
            tools[check] = {**base, "status": "malformed", "status_reason": f"result file failed validation: {exc}"}
        if len(paths) > 1:
            tools[check]["errors"].append(f"{len(paths)} result files found for this check; the first was used")
    return tools


def build_report(tools: dict[str, dict], context: dict[str, Any]) -> dict:
    incomplete = [
        {"check": c, "tool": t["tool"], "status": t["status"], "reason": t["status_reason"]}
        for c, t in tools.items()
        if t["status"] not in ("completed", "skipped")
    ]
    findings = []
    for check, t in tools.items():
        for f in t["findings"]:
            findings.append({"check": check, "tool": t["tool"], **f})
    findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 99), f["check"], f["location"]["path"]))
    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now(),
        **context,
        "overall_status": "incomplete" if incomplete else "complete",
        "ci_result": "fail" if incomplete else "pass",
        "advisory": True,
        "advisory_note": "Findings do not fail CI in this version; only an incomplete scan does.",
        "incomplete_tools": incomplete,
        "finding_count": len(findings),
        "findings_by_severity": by_sev,
        "tools": tools,
        "findings": findings,
    }


# --------------------------------------------------------------------------
# Markdown
# --------------------------------------------------------------------------

def md(text: Any) -> str:
    s = clean_text("" if text is None else text, 400)
    for a, b in (("\\", "\\\\"), ("|", "\\|"), ("<", "&lt;"), (">", "&gt;"), ("`", "'"), ("[", "\\["), ("]", "\\]"), ("*", "\\*"), ("_", "\\_")):
        s = s.replace(a, b)
    return s


def loc_text(loc: dict) -> str:
    s = loc.get("path", "?")
    if loc.get("line"):
        s += f":{loc['line']}"
    if loc.get("commit"):
        s += f" @{loc['commit']}"
    return md(s)


STATUS_ICON = {"completed": "✅ completed", "skipped": "⏭️ skipped", "error": "❌ error", "timeout": "⏱️ timeout",
               "missing": "❌ missing", "malformed": "❌ malformed"}


def render_markdown(report: dict) -> str:
    out: list[str] = ["# Security scan report", ""]
    if report["overall_status"] == "complete":
        out.append(f"**Overall: ✅ complete. {report['finding_count']} finding(s), advisory only (CI passes).**")
    else:
        names = ", ".join(f"{i['tool']} ({i['status']})" for i in report["incomplete_tools"])
        out.append(f"**Overall: ❌ INCOMPLETE. {md(names)} did not produce a usable result. "
                   f"Partial results are below; this run fails CI.**")
    out.append("")
    ctx = [f"{k}: `{md(report[k])}`" for k in ("repository", "ref", "sha") if report.get(k)]
    if report.get("run_url"):
        ctx.append(f"[workflow run]({report['run_url']})")
    if ctx:
        out += [" · ".join(ctx), ""]
    out.append("Machine-readable report: artifact **`security-report`** → `security-report.json`.")
    out.append("")

    out += ["| Check | Tool | Version | Status | Findings | Notes |", "|---|---|---|---|---|---|"]
    for check, t in report["tools"].items():
        note = t["status_reason"] or "; ".join(t["errors"][:2])
        gaps = (t.get("coverage") or {}).get("gaps") or []
        if gaps:
            note = (note + "; " if note else "") + f"{len(gaps)} coverage gap(s)"
        out.append(f"| {TITLES[check]} | {md(t['tool'])} | {md(t['version'])} | {STATUS_ICON.get(t['status'], md(t['status']))} "
                   f"| {t['finding_count']} | {md(note)} |")
    out.append("")

    if report["incomplete_tools"]:
        out += ["## Incomplete scanners", ""]
        for i in report["incomplete_tools"]:
            out.append(f"- **{md(i['tool'])}** ({TITLES[i['check']]}): {md(i['status'])}. {md(i['reason'])}")
        out.append("")

    out += ["## Findings", ""]
    if not report["findings"]:
        out += ["No findings from the scanners that completed.", ""]
    for check, t in report["tools"].items():
        fs = sorted(t["findings"], key=lambda f: SEV_ORDER.get(f["severity"], 99))
        if not fs:
            continue
        out += [f"### {TITLES[check]} ({md(t['tool'])}): {len(fs)}", "",
                "| Severity | Confidence | Rule | Location | Explanation | Remediation |", "|---|---|---|---|---|---|"]
        for f in fs[:MAX_TABLE_ROWS]:
            location = loc_text(f["location"])
            for r in f.get("related_locations") or []:
                location += f"<br>source: {loc_text(r)}"
            out.append(f"| {md(f['severity'])} | {md(f.get('confidence') or '-')} | `{md(f['rule_id'])}` | {location} "
                       f"| {md(f['message'])} | {md(f['remediation'])} |")
        if len(fs) > MAX_TABLE_ROWS:
            out.append(f"\n_{len(fs) - MAX_TABLE_ROWS} more in security-report.json._")
        out.append("")

    out += ["## Coverage and limits", ""]
    sec = report["tools"]["secrets"].get("coverage") or {}
    if sec:
        out.append(f"- **Secrets:** {md(sec.get('source', ''))}. {md(sec.get('note', ''))}")
    code = report["tools"]["code"].get("coverage") or {}
    if code.get("languages"):
        langs = ", ".join(f"{k}: {v}" for k, v in code["languages"].items())
        out.append(f"- **Code:** {md(langs)}. Files scanned: {code.get('files_scanned', '?')} "
                   f"(tests: {code.get('test_files_scanned', '?')}); rules: {code.get('rules_selected', '?')}.")
    dep = report["tools"]["dependencies"].get("coverage") or {}
    if dep:
        scanned = ", ".join(f"{s['path']} ({s.get('packages', '?')} pkgs)" for s in dep.get("scanned_files") or []) or "none"
        out.append(f"- **Dependencies:** files analyzed: {md(scanned)}.")
        for g in dep.get("gaps") or []:
            out.append(f"  - ⚠️ coverage gap: `{md(g.get('path'))}`: {md(g.get('reason'))}")
    priv = report["tools"]["privacy"].get("coverage") or {}
    if priv:
        cats = ", ".join(f"{k}: {v}" for k, v in (priv.get("scanned_by_category") or {}).items())
        skipped = ", ".join(f"{k}: {v.get('count')}" for k, v in (priv.get("skipped") or {}).items()) or "none"
        out.append(f"- **Privacy:** {priv.get('text_files_scanned', '?')} of {priv.get('tracked_files', '?')} tracked files "
                   f"scanned ({md(cats)}; tests: {priv.get('test_files_scanned', '?')}); skipped: {md(skipped)}; "
                   f"datasets parsed: {priv.get('datasets_parsed', 0)}.")
        for lim in priv.get("limits") or []:
            out.append(f"  - {md(lim)}")
    for check in ("python-lint", "python-security", "javascript-lint"):
        t = report["tools"].get(check) or {}
        cov = t.get("coverage") or {}
        if not cov:
            continue
        parts = [f"config: {cov['config']}"] if cov.get("config") else []
        for key, label in (("files_scanned", "files scanned"), ("test_files_scanned", "tests"),
                           ("rules_enabled", "rules"), ("nosec_suppressions", "nosec suppressions"),
                           ("assert_findings_in_tests_ignored", "asserts in tests ignored")):
            if cov.get(key) is not None:
                parts.append(f"{label}: {cov[key]}")
        for key in ("files_with_errors", "files_with_parse_errors"):
            if cov.get(key):
                parts.append(f"⚠️ {len(cov[key])} file(s) could not be analyzed")
        if t.get("status") == "skipped":
            parts.insert(0, t.get("status_reason", "skipped"))
        out.append(f"- **{TITLES[check]} ({md(t.get('tool'))}):** {md('; '.join(parts))}")
    out.append("")
    text = "\n".join(out)
    if len(text.encode("utf-8")) > SUMMARY_LIMIT:
        text = text.encode("utf-8")[:SUMMARY_LIMIT].decode("utf-8", "ignore") + "\n\n_Summary truncated; see security-report.json._\n"
    return text


def context_from_env() -> dict[str, Any]:
    env = os.environ
    ctx: dict[str, Any] = {
        "repository": env.get("GITHUB_REPOSITORY"),
        "ref": env.get("GITHUB_REF_NAME"),
        "sha": env.get("GITHUB_SHA"),
        "event": env.get("GITHUB_EVENT_NAME"),
    }
    if env.get("GITHUB_SERVER_URL") and env.get("GITHUB_REPOSITORY") and env.get("GITHUB_RUN_ID"):
        ctx["run_url"] = f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}/actions/runs/{env['GITHUB_RUN_ID']}"
    return {k: clean_text(v, 200) for k, v in ctx.items() if v}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--results", type=Path, required=True, help="directory holding <check>.json files (searched recursively)")
    ap.add_argument("--report", type=Path, required=True, help="where to write security-report.json")
    ap.add_argument("--summary", type=Path, required=True, help="where to write the Markdown summary")
    args = ap.parse_args(argv)
    report = build_report(load_results(args.results), context_from_env())
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    with args.summary.open("a", encoding="utf-8") as fh:
        fh.write(render_markdown(report))
    print(f"overall={report['overall_status']} findings={report['finding_count']} "
          f"incomplete={[i['check'] for i in report['incomplete_tools']]}")
    return 0 if report["overall_status"] == "complete" else 1


if __name__ == "__main__":
    sys.exit(main())
