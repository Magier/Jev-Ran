"""Turn raw OSV-Scanner output into a sanitized result with explicit coverage.

Documented exit codes (osv-scanner v2): 0 = packages scanned, no
vulnerabilities; 1-126 = vulnerabilities found; 127 = general error;
128 = no packages found; 129-255 = other errors.

Coverage is computed independently of the scanner: every tracked dependency
file is listed, and any that OSV-Scanner did not analyze (unsupported, parse
failure, or a manifest without a lockfile) is reported as a coverage gap and as
an informational finding, so a clean result is never silently partial.
"""

from __future__ import annotations

import argparse
import json
import posixpath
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
from detect import dependency_files  # noqa: E402

EXIT_CLEAN, EXIT_NO_PACKAGES, EXIT_GENERAL = 0, 128, 127
_SCANNED = re.compile(r"Scanned (.+?) file and found (\d+) packages?")
_EXTRACT_ERR = re.compile(r"Error during extraction: \(extracting as [^)]*\) (.+?): ")
_VERSION_PART = re.compile(r"\d+|[A-Za-z]+")
LOCKFILE_HINT = {
    "PyPI": "uv.lock, poetry.lock, pdm.lock, or a requirements.txt pinned with ==",
    "npm": "package-lock.json, yarn.lock, or pnpm-lock.yaml",
}


def _severity_from_score(score: str | None, db_sev: str | None) -> str:
    try:
        value = float(score) if score not in (None, "") else None
    except ValueError:
        value = None
    if value is not None:
        if value >= 9.0:
            return "critical"
        if value >= 7.0:
            return "high"
        if value >= 4.0:
            return "medium"
        if value > 0:
            return "low"
    mapped = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}
    return mapped.get(str(db_sev or "").upper(), "unknown")


def _vkey(version: str) -> tuple:
    parts = []
    for p in _VERSION_PART.findall(version):
        parts.append((0, int(p), "") if p.isdigit() else (-1, 0, p.lower()))
    return tuple(parts)


def _fixed_versions(vulns: list[dict], name: str, eco: str) -> list[str]:
    fixed = set()
    for v in vulns:
        for aff in v.get("affected") or []:
            pkg = aff.get("package") or {}
            if pkg.get("name", "").lower() != name.lower() or pkg.get("ecosystem") != eco:
                continue
            for rng in aff.get("ranges") or []:
                for ev in rng.get("events") or []:
                    if ev.get("fixed"):
                        fixed.add(str(ev["fixed"]))
    return sorted(fixed, key=_vkey)


def _unpinned_requirements(repo: Path, path: str) -> int:
    count = 0
    try:
        text = (repo / path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-") or "://" in line:
            continue
        if "==" not in line:
            count += 1
    return count


def _relativize(raw: str, repo: Path) -> str:
    rel = repo_relative(raw, repo)
    if rel == "<outside-repository>" or not raw.startswith("/"):
        # osv-scanner logs some paths relative to the filesystem root.
        alt = repo_relative("/" + raw.lstrip("/"), repo)
        if alt != "<outside-repository>":
            return alt
    return rel


def build(
    raw_path: Path | None,
    log_path: Path | None,
    exit_code: int | None,
    version: str,
    repo: Path,
    timeout: str = "",
) -> dict:
    result = new_result("dependencies", version)
    result["exit_code"] = exit_code
    discovered = dependency_files(repo)
    ecosystems = sorted({d["ecosystem"] for d in discovered})
    result["coverage"] = {
        "vulnerability_data": "OSV offline databases downloaded at scan time; no package list is sent to an API",
        "dependency_files_found": discovered,
        "ecosystems": {
            "PyPI": "scanned" if "PyPI" in ecosystems else "skipped: no Python dependency files",
            "npm": "scanned" if "npm" in ecosystems else "skipped: no JavaScript dependency files",
            **{e: "scanned" for e in ecosystems if e not in ("PyPI", "npm")},
        },
        "scanned_files": [],
        "gaps": [],
    }
    if not discovered:
        return finalize(result, "skipped", "no supported dependency manifests or lockfiles are tracked")
    if exit_code is None:
        return finalize(result, "error", "osv-scanner did not run")
    if exit_code in TIMEOUT_EXIT_CODES:
        return finalize(result, "timeout", f"osv-scanner exceeded the {timeout or 'configured'} time limit")
    vulns_found = 1 <= exit_code <= 126
    if exit_code not in (EXIT_CLEAN, EXIT_NO_PACKAGES) and not vulns_found:
        return finalize(result, "error", f"osv-scanner exited with {exit_code} (127 = general error, 129+ = other error)")

    data: dict = {"results": []}
    if exit_code != EXIT_NO_PACKAGES:
        if raw_path is None or not raw_path.exists():
            return finalize(result, "error", "osv-scanner produced no output file")
        try:
            data = json.loads(raw_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return finalize(result, "error", "osv-scanner output is not valid JSON")
        if not isinstance(data, dict) or not isinstance(data.get("results", []), list):
            return finalize(result, "error", "osv-scanner output has no results array")

    # Files the scanner reports having parsed, from JSON and from its log.
    scanned: dict[str, dict] = {}
    for res in data.get("results") or []:
        src = (res.get("source") or {}).get("path")
        if not src:
            continue
        rel = repo_relative(src, repo)
        pkgs = res.get("packages") or []
        scanned[rel] = {
            "path": rel,
            "packages": len(pkgs),
            "ecosystems": sorted({(p.get("package") or {}).get("ecosystem", "?") for p in pkgs}),
        }
    parse_errors: set[str] = set()
    if log_path and log_path.exists():
        log = log_path.read_text(encoding="utf-8", errors="replace")
        for m in _SCANNED.finditer(log):
            # The JSON lists only packages with vulnerabilities; the log has
            # the real number of packages extracted from each file.
            rel = _relativize(m.group(1), repo)
            scanned.setdefault(rel, {"path": rel, "ecosystems": []})["packages"] = int(m.group(2))
        for m in _EXTRACT_ERR.finditer(log):
            parse_errors.add(_relativize(m.group(1), repo))
    result["coverage"]["scanned_files"] = sorted(scanned.values(), key=lambda s: s["path"])

    findings: list[dict] = []
    for dep in discovered:
        path, eco, kind = dep["path"], dep["ecosystem"], dep["kind"]
        if path in scanned and path not in parse_errors:
            if posixpath.basename(path).startswith("requirements"):
                unpinned = _unpinned_requirements(repo, path)
                if unpinned:
                    scanned[path]["unpinned_requirements"] = unpinned
                    result["coverage"]["gaps"].append(
                        {"path": path, "reason": f"{unpinned} requirement(s) not pinned with ==; matched versions may differ from what is installed"}
                    )
            continue
        if path in parse_errors:
            reason = "osv-scanner could not parse this file"
            fix = f"Fix the syntax of {path} (regenerate it with its package manager) so it can be analyzed."
        elif kind == "manifest":
            siblings = {
                s for s in scanned
                if posixpath.dirname(s) == posixpath.dirname(path)
                and any(d["path"] == s and d["ecosystem"] == eco and d["kind"] == "lockfile" for d in discovered)
            }
            if siblings:
                continue  # covered by a lockfile in the same directory
            reason = "manifest declares version ranges and no lockfile was found next to it, so no versions could be matched"
            fix = f"Commit a lockfile next to {path} ({LOCKFILE_HINT.get(eco, 'the ecosystem lockfile')}) so resolved versions can be checked."
        else:
            reason = f"not analyzed by osv-scanner {version} (unsupported format or no packages extracted)"
            fix = f"Check that {path} is a valid, non-empty lockfile in a format OSV-Scanner supports."
        result["coverage"]["gaps"].append({"path": path, "reason": reason})
        findings.append(
            make_finding(
                rule_id="coverage/dependency-file-not-analyzed",
                severity="info",
                confidence="high",
                path=path,
                message=f"Dependency file was not analyzed for vulnerabilities: {reason}.",
                remediation=fix,
                category="coverage-gap",
            )
        )

    for res in data.get("results") or []:
        src = repo_relative((res.get("source") or {}).get("path", "<unknown>"), repo)
        for pkg in res.get("packages") or []:
            info = pkg.get("package") or {}
            name = clean_text(info.get("name", "?"), 120)
            ver = clean_text(info.get("version", "?"), 60)
            eco = clean_text(info.get("ecosystem", "?"), 40)
            vulns = pkg.get("vulnerabilities") or []
            by_id = {v.get("id"): v for v in vulns}
            groups = pkg.get("groups") or [{"ids": [v.get("id")], "max_severity": ""} for v in vulns]
            for g in groups:
                ids = [i for i in g.get("ids") or [] if i]
                if not ids:
                    continue
                primary = next((i for i in ids if i.startswith("GHSA-")), ids[0])
                recs = [by_id[i] for i in ids if i in by_id]
                rec = next((r for r in recs if r.get("summary")), recs[0] if recs else {})
                db_sev = (rec.get("database_specific") or {}).get("severity")
                fixed = [f for f in _fixed_versions([by_id[i] for i in ids if i in by_id], info.get("name", ""), info.get("ecosystem", "")) if _vkey(f) > _vkey(ver)]
                remediation = (
                    f"Upgrade {name} from {ver} to {fixed[0]} or later and regenerate {posixpath.basename(src)}."
                    if fixed
                    else f"No fixed {name} release is listed; replace or remove the dependency, or apply the mitigations in {primary}."
                )
                summary = clean_text(rec.get("summary") or "", 180)
                findings.append(
                    make_finding(
                        rule_id=primary,
                        severity=_severity_from_score(g.get("max_severity"), db_sev),
                        confidence="high",
                        path=src,
                        message=f"{name} {ver} ({eco}) is affected by {primary}" + (f": {summary}" if summary else "."),
                        remediation=remediation,
                        aliases=[clean_text(i, 60) for i in ids],
                        package={"name": name, "version": ver, "ecosystem": eco},
                        cvss_max=clean_text(g.get("max_severity") or "", 10) or None,
                    )
                )

    findings.sort(key=lambda f: ({"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4, "info": 5}[f["severity"]], f["location"]["path"], f["rule_id"]))
    result["findings"] = findings
    if vulns_found and not any(f["rule_id"] != "coverage/dependency-file-not-analyzed" for f in findings):
        result["errors"].append(f"osv-scanner exited {exit_code} (vulnerabilities found) but none were parsed")
        return finalize(result, "error", "vulnerabilities reported by exit code but missing from output")
    return finalize(result, "completed")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--raw", type=Path)
    ap.add_argument("--log", type=Path)
    ap.add_argument("--exit-code", type=int)
    ap.add_argument("--version", default="unknown")
    ap.add_argument("--repo", type=Path, default=Path("."))
    ap.add_argument("--timeout", default="")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    result = build(args.raw, args.log, args.exit_code, args.version, args.repo, args.timeout)
    write_result(args.out, result)
    print(f"dependencies: status={result['status']} findings={result['summary']['findings']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
