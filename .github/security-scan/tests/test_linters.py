"""ruff / bandit / oxlint sanitizers: exit codes, skips and scrubbing.

Values that must not leak are synthetic and assembled at runtime.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import sanitize_linters as sl

SECRETISH = "".join(["SYNTH", "-lint-", "q7Z1", "-value"])  # noqa: FLY002 -- split on purpose so the literal never appears in source
PY = {"python": "scanned", "javascript": "skipped: none", "typescript": "skipped: none"}
JS = {"python": "skipped: none", "javascript": "scanned", "typescript": "skipped: none"}
NONE = {"python": "skipped: none", "javascript": "skipped: none", "typescript": "skipped: none"}


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = Path(tempfile.mkdtemp())
        self.raw = self.repo.parent / f"{self.repo.name}-raw.json"

    def write(self, data) -> Path:
        self.raw.write_text(data if isinstance(data, str) else json.dumps(data))
        return self.raw


class ScrubTest(unittest.TestCase):
    def test_quoted_spans_are_blanked(self) -> None:
        self.assertEqual(sl.scrub(f'Consider `"{SECRETISH}"` instead'), "Consider `…` instead")
        self.assertEqual(sl.scrub(f"Possible hardcoded password: '{SECRETISH}'"), "Possible hardcoded password: '…'")
        self.assertEqual(sl.scrub("Line too long (120 > 100)"), "Line too long (120 > 100)")


class RuffTest(Base):
    def diag(self, **kw):
        d = {"code": "FLY002", "name": "static-join-to-f-string", "message": f'Consider `"{SECRETISH}"` instead of string join',
             "filename": str(self.repo / "tests/test_x.py"), "location": {"row": 3, "column": 1},
             "end_location": {"row": 3, "column": 9}, "url": "https://docs.astral.sh/ruff/rules/static-join-to-f-string",
             "fix": {"edits": [{"content": f'"{SECRETISH}"'}]}, "severity": "error"}
        d.update(kw)
        return d

    def test_findings_scrubbed_and_located(self) -> None:
        r = sl.build_ruff(self.write([self.diag(), self.diag(code="F821", name="undefined-name", fix=None)]),
                          1, "0.17.5", self.repo, PY, "pyproject.toml [tool.ruff]")
        self.assertEqual(r["status"], "completed")
        self.assertNotIn(SECRETISH, json.dumps(r))
        f = r["findings"][0]
        self.assertEqual(f["location"], {"path": "tests/test_x.py", "line": 3, "end_line": 3})
        self.assertIn("ruff check --fix --select FLY002", f["remediation"])
        self.assertEqual({x["rule_id"]: x["severity"] for x in r["findings"]}, {"FLY002": "low", "F821": "medium"})
        self.assertEqual(r["coverage"]["config"], "pyproject.toml [tool.ruff]")

    def test_exit_codes(self) -> None:
        self.assertEqual(sl.build_ruff(self.write([]), 0, "v", self.repo, PY, "")["status"], "completed")
        self.assertEqual(sl.build_ruff(self.write([]), 2, "v", self.repo, PY, "")["status"], "error")
        self.assertEqual(sl.build_ruff(self.write([]), 1, "v", self.repo, PY, "")["status"], "error")  # 1 promises findings
        self.assertEqual(sl.build_ruff(self.write("not json"), 0, "v", self.repo, PY, "")["status"], "error")
        self.assertEqual(sl.build_ruff(self.write([]), 124, "v", self.repo, PY, "")["status"], "timeout")
        self.assertEqual(sl.build_ruff(None, 0, "v", self.repo, NONE, "")["status"], "skipped")


class BanditTest(Base):
    def report(self, results, files=("app/main.py", "tests/test_main.py")):
        metrics = {str(self.repo / f): {"loc": 10} for f in files}
        metrics["_totals"] = {"loc": 10 * len(files), "nosec": 2}
        return {"results": results, "errors": [], "metrics": metrics}

    def result(self, test_id, path, text="Issue", severity="MEDIUM"):
        return {"test_id": test_id, "test_name": "name", "filename": str(self.repo / path), "line_number": 5,
                "issue_text": text, "issue_severity": severity, "issue_confidence": "HIGH",
                "issue_cwe": {"id": 259}, "more_info": "https://bandit.readthedocs.io/x", "code": f"pw = '{SECRETISH}'"}

    def test_asserts_in_tests_dropped_secrets_scrubbed(self) -> None:
        data = self.report([
            self.result("B101", "tests/test_main.py", "Use of assert detected."),
            self.result("B101", "app/main.py", "Use of assert detected.", "LOW"),
            self.result("B105", "app/main.py", f"Possible hardcoded password: '{SECRETISH}'", "LOW"),
        ])
        r = sl.build_bandit(self.write(data), 1, "1.9.4", self.repo, PY)
        self.assertEqual(r["status"], "completed")
        self.assertNotIn(SECRETISH, json.dumps(r))
        self.assertEqual(sorted(f["rule_id"] for f in r["findings"]), ["B101", "B105"])
        self.assertEqual(r["coverage"]["assert_findings_in_tests_ignored"], 1)
        self.assertEqual(r["coverage"]["nosec_suppressions"], 2)
        self.assertEqual(r["coverage"]["test_files_scanned"], 1)
        b105 = next(f for f in r["findings"] if f["rule_id"] == "B105")
        self.assertEqual((b105["severity"], b105["confidence"], b105["cwe"]), ("low", "high", ["CWE-259"]))
        self.assertIn("environment variable", b105["remediation"])

    def test_exit_codes_and_nothing_scanned(self) -> None:
        self.assertEqual(sl.build_bandit(self.write(self.report([])), 0, "v", self.repo, PY)["status"], "completed")
        self.assertEqual(sl.build_bandit(self.write(self.report([])), 2, "v", self.repo, PY)["status"], "error")
        nothing = sl.build_bandit(self.write(self.report([], files=())), 0, "v", self.repo, PY)
        self.assertEqual(nothing["status"], "error")
        self.assertIn("scanned no files", nothing["status_reason"])
        self.assertEqual(sl.build_bandit(None, 0, "v", self.repo, NONE)["status"], "skipped")


class OxlintTest(Base):
    def diag(self, **kw):
        d = {"message": f"Variable '{SECRETISH}' is declared but never used.", "code": "eslint(no-unused-vars)",
             "severity": "warning", "url": "https://oxc.rs/x", "help": f"Consider removing '{SECRETISH}'.",
             "filename": "web/app.js", "labels": [{"span": {"offset": 1, "length": 2, "line": 4, "column": 2}}]}
        d.update(kw)
        return d

    def report(self, diags):
        return {"diagnostics": diags, "number_of_files": 2, "number_of_rules": 96}

    def test_findings_and_parse_errors(self) -> None:
        data = self.report([self.diag(), self.diag(code="", severity="error", filename="web/broken.js", labels=[])])
        r = sl.build_oxlint(self.write(data), 1, "1.93.0", self.repo, JS, "")
        self.assertEqual(r["status"], "completed")
        self.assertNotIn(SECRETISH, json.dumps(r))
        self.assertEqual(r["coverage"]["files_with_parse_errors"], ["web/broken.js"])
        warn = next(f for f in r["findings"] if f["rule_id"] == "eslint(no-unused-vars)")
        self.assertEqual((warn["severity"], warn["location"]), ("low", {"path": "web/app.js", "line": 4}))

    def test_exit_one_without_json_is_error(self) -> None:
        r = sl.build_oxlint(self.write("Failed to parse oxlint configuration file."), 1, "v", self.repo, JS, "")
        self.assertEqual(r["status"], "error")
        self.assertIn("no JSON report", r["status_reason"])
        self.assertEqual(sl.build_oxlint(self.write(self.report([])), 0, "v", self.repo, JS, "")["status"], "completed")
        self.assertEqual(sl.build_oxlint(self.write(self.report([])), 3, "v", self.repo, JS, "")["status"], "error")
        self.assertEqual(sl.build_oxlint(None, 0, "v", self.repo, PY, "")["status"], "skipped")


if __name__ == "__main__":
    unittest.main()
