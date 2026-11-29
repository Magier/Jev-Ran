"""Report aggregation: the three required cases plus failure-mode edges.

Run: python3 -m unittest discover -s .github/security-scan/tests -v
All values are synthetic.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent
sys.path.insert(0, str(SCRIPTS))

from common import CHECKS, finalize, make_finding, new_result, write_result

AGGREGATE = SCRIPTS / "aggregate.py"


def completed(check: str, findings: list[dict] | None = None, status: str = "completed", reason: str = "") -> dict:
    result = new_result(check, "0.0.0-test")
    result["exit_code"] = 0
    result["findings"] = findings or []
    return finalize(result, status, reason)


def synthetic_finding(n: int, rule: str = "test/synthetic-rule", severity: str = "medium") -> dict:
    return make_finding(
        rule_id=rule,
        severity=severity,
        confidence="high",
        path=f"src/module_{n}.py",
        line=10 + n,
        message=f"Synthetic finding number {n}.",
        remediation="Apply the synthetic fix.",
    )


class AggregateCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.results = self.root / "results"
        self.results.mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def put(self, check: str, result: dict, artifact: str | None = None) -> None:
        # Mirrors download-artifact without merge-multiple: one dir per artifact.
        write_result(self.results / (artifact or f"scan-result-{check}") / f"{check}.json", result)

    def run_aggregate(self) -> tuple[int, dict, str]:
        report = self.root / "out" / "security-report.json"
        summary = self.root / "out" / "summary.md"
        proc = subprocess.run(
            [sys.executable, "-I", str(AGGREGATE), "--results", str(self.results), "--report", str(report),
             "--summary", str(summary)],
            capture_output=True, text=True, check=False,
        )
        self.assertTrue(report.exists(), proc.stderr)
        self.assertTrue(summary.exists(), proc.stderr)
        return proc.returncode, json.loads(report.read_text()), summary.read_text()

    # ---- the three required cases ------------------------------------------

    def test_clean_scan(self) -> None:
        for check in CHECKS:
            self.put(check, completed(check))
        rc, report, md = self.run_aggregate()
        self.assertEqual(rc, 0)
        self.assertEqual(report["overall_status"], "complete")
        self.assertEqual(report["ci_result"], "pass")
        self.assertEqual(report["finding_count"], 0)
        self.assertEqual(report["incomplete_tools"], [])
        self.assertEqual({t["status"] for t in report["tools"].values()}, {"completed"})
        self.assertIn("Overall: ✅ complete", md)
        self.assertIn("No findings", md)

    def test_completed_scan_with_findings_is_advisory(self) -> None:
        for check in CHECKS:
            self.put(check, completed(check))
        self.put("code", completed("code", [synthetic_finding(1, severity="high"), synthetic_finding(2)]))
        self.put("dependencies", completed("dependencies", [synthetic_finding(3, rule="GHSA-test-0000-0000")]))
        rc, report, md = self.run_aggregate()
        self.assertEqual(rc, 0, "findings alone must not fail CI in this version")
        self.assertEqual(report["overall_status"], "complete")
        self.assertTrue(report["advisory"])
        self.assertEqual(report["finding_count"], 3)
        self.assertEqual(report["findings_by_severity"], {"high": 1, "medium": 2})
        self.assertEqual(report["findings"][0]["severity"], "high")  # most severe first
        for f in report["findings"]:
            for key in ("rule_id", "severity", "confidence", "location", "message", "remediation", "check", "tool"):
                self.assertIn(key, f)
        self.assertIn("src/module\\_1.py:11", md)
        self.assertIn("GHSA-test-0000-0000", md)

    def test_missing_result_preserves_other_findings_and_fails(self) -> None:
        # secrets job produced nothing; code has findings; the rest are clean.
        for check in CHECKS:
            if check != "secrets":
                self.put(check, completed(check))
        self.put("code", completed("code", [synthetic_finding(1), synthetic_finding(2)]))
        rc, report, md = self.run_aggregate()
        self.assertEqual(rc, 1, "an incomplete scan must fail CI")
        self.assertEqual(report["overall_status"], "incomplete")
        self.assertEqual(report["ci_result"], "fail")
        self.assertEqual([(i["check"], i["tool"], i["status"]) for i in report["incomplete_tools"]],
                         [("secrets", "trufflehog", "missing")])
        self.assertEqual(report["tools"]["secrets"]["status"], "missing")
        self.assertEqual(report["tools"]["code"]["finding_count"], 2)
        self.assertEqual(report["finding_count"], 2)
        self.assertEqual({f["location"]["path"] for f in report["findings"]}, {"src/module_1.py", "src/module_2.py"})
        self.assertIn("INCOMPLETE", md)
        self.assertIn("trufflehog (missing)", md)
        self.assertIn("src/module\\_2.py:12", md)

    # ---- further failure modes ----------------------------------------------

    def test_malformed_and_errored_results_are_incomplete(self) -> None:
        for check in CHECKS:
            self.put(check, completed(check))
        self.put("secrets", completed("secrets", [synthetic_finding(1)]))
        bad = self.results / "scan-result-code" / "code.json"
        bad.parent.mkdir(exist_ok=True)
        bad.write_text("{not json")
        self.put("dependencies", completed("dependencies", status="timeout", reason="osv-scanner exceeded 20m"))
        self.put("privacy", {**completed("privacy"), "schema_version": 99})
        rc, report, _ = self.run_aggregate()
        self.assertEqual(rc, 1)
        statuses = {i["check"]: i["status"] for i in report["incomplete_tools"]}
        self.assertEqual(statuses, {"code": "malformed", "dependencies": "timeout", "privacy": "malformed"})
        self.assertEqual(report["finding_count"], 1, "secrets findings must be kept")

    def test_scanner_error_status_is_incomplete(self) -> None:
        for check in CHECKS:
            self.put(check, completed(check))
        self.put("code", completed("code", status="error", reason="semgrep exited with 2"))
        rc, report, md = self.run_aggregate()
        self.assertEqual(rc, 1)
        self.assertEqual(report["incomplete_tools"][0]["reason"], "semgrep exited with 2")
        self.assertIn("semgrep (error)", md)

    def test_linter_crash_is_named_and_others_kept(self) -> None:
        for check in CHECKS:
            self.put(check, completed(check))
        self.put("python-security", completed("python-security", [synthetic_finding(7, rule="B602")]))
        self.put("javascript-lint", completed("javascript-lint", status="error", reason="oxlint printed no JSON report"))
        rc, report, md = self.run_aggregate()
        self.assertEqual(rc, 1)
        self.assertEqual([(i["check"], i["tool"]) for i in report["incomplete_tools"]], [("javascript-lint", "oxlint")])
        self.assertEqual(report["finding_count"], 1)
        self.assertIn("oxlint (error)", md)
        self.assertIn("Python security lint", md)

    def test_explicit_skip_is_complete(self) -> None:
        for check in CHECKS:
            self.put(check, completed(check))
        self.put("dependencies", completed("dependencies", status="skipped", reason="no dependency files"))
        rc, report, md = self.run_aggregate()
        self.assertEqual(rc, 0)
        self.assertEqual(report["tools"]["dependencies"]["status"], "skipped")
        self.assertIn("skipped", md)

    def test_no_results_at_all(self) -> None:
        rc, report, _ = self.run_aggregate()
        self.assertEqual(rc, 1)
        self.assertEqual(len(report["incomplete_tools"]), len(CHECKS))

    def test_unexpected_fields_are_dropped_and_markdown_escaped(self) -> None:
        sentinel = "SYNTHETIC-" + "SNIPPET-" + "VALUE"
        f = synthetic_finding(1)
        f["snippet"] = sentinel
        f["location"]["raw"] = sentinel
        f["location"]["path"] = "src/a|b<img src=x>.py"
        result = completed("code", [f])
        result["raw_output"] = sentinel
        for check in CHECKS:
            self.put(check, completed(check))
        self.put("code", result)
        rc, report, md = self.run_aggregate()
        self.assertEqual(rc, 0)
        blob = json.dumps(report) + md
        self.assertNotIn(sentinel, blob)
        self.assertNotIn("<img", md)
        self.assertIn("a\\|b&lt;img", md)

    def test_finding_without_required_fields_is_malformed(self) -> None:
        for check in CHECKS:
            self.put(check, completed(check))
        result = completed("privacy", [synthetic_finding(1)])
        del result["findings"][0]["remediation"]
        self.put("privacy", result)
        rc, report, _ = self.run_aggregate()
        self.assertEqual(rc, 1)
        self.assertEqual(report["tools"]["privacy"]["status"], "malformed")


if __name__ == "__main__":
    unittest.main()
