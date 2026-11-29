"""Small helpers used by the job scripts and workflow steps.

``write``            write a result with no findings for a scanner that could not
                     run (install failure, timeout of the scanner itself, ...)
``assert-complete``  exit 1 unless the result exists, parses, and is completed
                     or skipped; used to mark the scanner job itself failed
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import CHECKS, finalize, new_result, write_result  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("write")
    w.add_argument("--check", choices=sorted(CHECKS), required=True)
    w.add_argument("--status", choices=("error", "timeout", "skipped"), required=True)
    w.add_argument("--reason", required=True)
    w.add_argument("--version", default="unknown")
    w.add_argument("--exit-code", type=int)
    w.add_argument("--out", type=Path, required=True)
    a = sub.add_parser("assert-complete")
    a.add_argument("result", type=Path)
    args = ap.parse_args(argv)

    if args.cmd == "write":
        result = new_result(args.check, args.version)
        result["exit_code"] = args.exit_code
        write_result(args.out, finalize(result, args.status, args.reason))
        print(f"{args.check}: status={args.status} ({args.reason})")
        return 0

    try:
        data = json.loads(args.result.read_text(encoding="utf-8"))
        status = data.get("status")
        reason = data.get("status_reason", "")
    except (OSError, ValueError, AttributeError):
        print(f"::error::no usable scanner result at {args.result.name}")
        return 1
    if status in ("completed", "skipped"):
        print(f"scanner {status}; findings: {data.get('summary', {}).get('findings', 0)} (advisory)")
        return 0
    print(f"::error::scanner did not complete: {status}: {reason}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
