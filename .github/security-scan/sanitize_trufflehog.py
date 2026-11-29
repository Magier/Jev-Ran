"""Turn raw TruffleHog JSON lines into a sanitized result.

TruffleHog is run with ``--fail``, whose documented behaviour is exit code 183
when results were found and 0 when none were. Any other exit code is a
scanner error. Only the detector name, file, line, commit and verification
state are kept: the raw secret, redacted form, secret parts, extra data
(account IDs and similar) and commit author email are dropped.
"""

from __future__ import annotations

import argparse
import json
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
    tracked_files,
    write_result,
)

EXIT_CLEAN = 0
EXIT_FOUND = 183


def build(
    raw_path: Path | None,
    exit_code: int,
    version: str,
    repo: Path,
    verification: bool,
    timeout: str = "",
) -> dict:
    result = new_result("secrets", version)
    result["exit_code"] = exit_code
    result["coverage"] = {
        "source": "git history reachable from the scanned revision (HEAD), all commits",
        "online_verification": verification,
        "note": (
            "Detections are unverified pattern matches; online verification was disabled."
            if not verification
            else "Online verification was enabled; unverified results are still reported."
        ),
    }

    if exit_code in TIMEOUT_EXIT_CODES:
        return finalize(result, "timeout", f"trufflehog exceeded the {timeout or 'configured'} time limit")
    if exit_code not in (EXIT_CLEAN, EXIT_FOUND):
        return finalize(result, "error", f"trufflehog exited with {exit_code} (expected 0 or 183)")
    if raw_path is None or not raw_path.exists():
        return finalize(result, "error", "trufflehog produced no output file")

    try:
        regular = {p for mode, p in tracked_files(repo) if mode in ("100644", "100755")}
    except Exception:  # noqa: BLE001 - presence is informative only
        regular = None
    contents: dict[str, str | None] = {}

    def still_present(path: str, secret: str) -> bool | None:
        """Whether the matched value is still in the tracked file at HEAD.

        The value is compared in memory only and never written anywhere.
        """
        if regular is None or not secret:
            return None
        if path not in regular:
            return False
        if path not in contents:
            target = repo / path
            try:
                if target.is_symlink() or target.stat().st_size > 5_000_000:
                    contents[path] = None
                else:
                    contents[path] = target.read_text(encoding="utf-8", errors="replace")
            except OSError:
                contents[path] = None
        text = contents[path]
        return None if text is None else secret in text

    grouped: dict[tuple, dict] = {}
    with raw_path.open(encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return finalize(result, "error", f"trufflehog output line {lineno} is not valid JSON")
            if not isinstance(rec, dict) or "DetectorName" not in rec:
                continue  # progress/log records, if any
            git = ((rec.get("SourceMetadata") or {}).get("Data") or {}).get("Git") or {}
            detector = clean_text(rec.get("DetectorName") or "unknown", 60)
            path = repo_relative(git.get("file") or "<unknown>")
            line_no = git.get("line") if isinstance(git.get("line"), int) else None
            commit = clean_text(git.get("commit") or "", 40)[:12]
            verified = bool(rec.get("Verified")) and verification
            key = (detector, path, line_no, commit, verified)
            if key in grouped:
                grouped[key]["occurrences"] += 1
                continue
            in_tree = still_present(path, str(rec.get("Raw") or ""))
            state = "verified live" if verified else "unverified"
            where = (
                "the value is still in the current version of the file"
                if in_tree
                else "the value was removed from the current tree but is still reachable in git history"
                if in_tree is False
                else "whether the value is still in the current tree is unknown"
            )
            decoder = clean_text(rec.get("DecoderName") or "PLAIN", 20)
            encoded = "" if decoder == "PLAIN" else f" (found after {decoder} decoding)"
            grouped[key] = make_finding(
                rule_id=f"trufflehog/{detector.lower()}",
                severity="critical" if verified else "high",
                confidence="high" if verified else "medium",
                path=path,
                line=line_no,
                commit=commit or None,
                in_current_tree=in_tree,
                message=(
                    f"{state.capitalize()} {detector} credential pattern{encoded} at commit "
                    f"{commit or '?'}; {where}."
                ),
                remediation=(
                    f"Treat the {detector} credential as exposed: revoke or rotate it with the provider, "
                    "then remove it from the code and load it from a secret store or CI secret. "
                    "Deleting it from the tree does not remove it from history, so rotation is required; "
                    "purge history with git filter-repo only after rotating."
                ),
                verification="verified" if verified else "unverified",
                occurrences=1,
            )

    result["findings"] = sorted(
        grouped.values(), key=lambda f: (f["location"]["path"], f["location"].get("line") or 0)
    )
    if exit_code == EXIT_FOUND and not result["findings"]:
        return finalize(result, "error", "trufflehog reported findings (exit 183) but none could be parsed")
    if exit_code == EXIT_CLEAN and result["findings"]:
        result["errors"].append("trufflehog exited 0 but emitted results; results kept")
    return finalize(result, "completed")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--raw", type=Path)
    ap.add_argument("--exit-code", type=int, required=True)
    ap.add_argument("--version", default="unknown")
    ap.add_argument("--repo", type=Path, default=Path("."))
    ap.add_argument("--verification", choices=("on", "off"), default="off")
    ap.add_argument("--timeout", default="")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    result = build(args.raw, args.exit_code, args.version, args.repo, args.verification == "on", args.timeout)
    write_result(args.out, result)
    print(f"secrets: status={result['status']} findings={result['summary']['findings']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
