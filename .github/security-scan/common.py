"""Shared helpers for the security-scan workflow.

Every scanner job writes one sanitized result file with the shape built here.
Raw scanner output never leaves the job: sanitizers read it from a temporary
directory, copy only allow-listed fields, and never copy matched values,
source snippets, or tool messages that may interpolate them.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
import subprocess
from collections.abc import Iterable
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

# check name -> tool name. The aggregator expects exactly one result per check.
CHECKS: dict[str, str] = {
    "secrets": "trufflehog",
    "code": "semgrep",
    "dependencies": "osv-scanner",
    "privacy": "privacy-scan",
    "python-lint": "ruff",
    "python-security": "bandit",
    "javascript-lint": "oxlint",
}

STATUSES = ("completed", "error", "timeout", "skipped")
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
CONFIDENCES = ("high", "medium", "low")

# Exit codes produced by `timeout(1)`: 124 when the limit is hit, 137 when the
# process had to be killed after --kill-after.
TIMEOUT_EXIT_CODES = (124, 137)

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def utc_now() -> str:
    return _dt.datetime.now(_dt.UTC).replace(microsecond=0).isoformat()


def clean_text(value: Any, limit: int = 400) -> str:
    """Single-line, length-capped text. Used for every free-text field."""
    text = _CONTROL.sub(" ", str(value)).strip()
    text = re.sub(r"\s+", " ", text)
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


def repo_relative(path: str | os.PathLike[str], root: str | os.PathLike[str] | None = None) -> str:
    """Return a normalized repo-relative POSIX path.

    Absolute paths are made relative to ``root`` when they fall under it.
    Anything that still escapes the repository is replaced by a marker so a
    report can never point outside the checkout.
    """
    raw = os.fspath(path)
    if root is not None:
        root_abs = os.path.realpath(os.fspath(root))
        candidate = raw if os.path.isabs(raw) else os.path.join(root_abs, raw)
        # Do not resolve symlinks of the target itself: the path is reported,
        # not opened.
        candidate = os.path.normpath(candidate)
        if candidate == root_abs or candidate.startswith(root_abs + os.sep):
            raw = os.path.relpath(candidate, root_abs)
        elif os.path.isabs(raw):
            return "<outside-repository>"
    norm = os.path.normpath(raw).replace(os.sep, "/")
    if norm.startswith("../") or norm == ".." or os.path.isabs(norm):
        return "<outside-repository>"
    norm = norm.removeprefix("./")
    return clean_text(norm, 300)


def new_result(check: str, version: str | None) -> dict[str, Any]:
    if check not in CHECKS:
        raise ValueError(f"unknown check {check!r}")
    return {
        "schema_version": SCHEMA_VERSION,
        "check": check,
        "tool": CHECKS[check],
        "version": clean_text(version or "unknown", 60),
        "status": "error",
        "status_reason": "",
        "exit_code": None,
        "generated_at": utc_now(),
        "summary": {"findings": 0},
        "coverage": {},
        "findings": [],
        "errors": [],
    }


def make_finding(
    *,
    rule_id: str,
    severity: str,
    path: str,
    message: str,
    remediation: str,
    confidence: str | None = None,
    line: int | None = None,
    **extra: Any,
) -> dict[str, Any]:
    sev = severity.lower() if severity else "unknown"
    if sev not in SEVERITIES:
        sev = "unknown"
    conf = confidence.lower() if isinstance(confidence, str) else None
    if conf not in CONFIDENCES:
        conf = None
    location: dict[str, Any] = {"path": path}
    if isinstance(line, int) and line > 0:
        location["line"] = line
    for key in ("end_line", "commit", "in_current_tree", "column", "field"):
        if key in extra:
            location[key] = extra.pop(key)
    finding: dict[str, Any] = {
        "rule_id": clean_text(rule_id, 200),
        "severity": sev,
        "confidence": conf,
        "location": location,
        "message": clean_text(message, 500),
        "remediation": clean_text(remediation, 500),
    }
    finding.update(extra)
    return finding


def finalize(result: dict[str, Any], status: str, reason: str = "") -> dict[str, Any]:
    if status not in STATUSES:
        raise ValueError(status)
    result["status"] = status
    result["status_reason"] = clean_text(reason, 300)
    result["summary"]["findings"] = len(result["findings"])
    by_sev: dict[str, int] = {}
    for f in result["findings"]:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    result["summary"]["by_severity"] = by_sev
    return result


def write_result(path: str | os.PathLike[str], result: dict[str, Any]) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    tmp.write_text(json.dumps(result, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    tmp.replace(out)


def tracked_files(repo: str | os.PathLike[str]) -> list[tuple[str, str]]:
    """Return (mode, path) for every tracked entry, without following anything."""
    out = subprocess.run(
        ["git", "-C", os.fspath(repo), "-c", "core.quotepath=off", "ls-files", "-s", "-z"],
        check=True,
        capture_output=True,
    ).stdout
    entries = []
    for rec in out.split(b"\0"):
        if not rec:
            continue
        meta, _, name = rec.partition(b"\t")
        mode = meta.split(b" ", 1)[0].decode("ascii", "replace")
        entries.append((mode, name.decode("utf-8", "surrogateescape")))
    return entries


def read_json(path: str | os.PathLike[str]) -> Any:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def first(items: Iterable[Any], default: Any = None) -> Any:
    for item in items:
        return item
    return default
