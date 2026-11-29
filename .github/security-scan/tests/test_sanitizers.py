"""Scanner sanitizers: exit-code classification and never leaking values.

Every secret-like value is synthetic and assembled at runtime, so this file
does not itself trip the scanners it tests.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import sanitize_osv
import sanitize_semgrep
import sanitize_trufflehog

SYNTHETIC_SECRET = "".join(["SYNTH", "ETIC", "-", "x9Q2", "-", "NOT-A-REAL-KEY", "-7f3a"])  # noqa: FLY002 -- split on purpose so the literal never appears in source
SYNTHETIC_EMAIL = "".join(["committer", "@", "synthetic-author", ".", "de"])  # noqa: FLY002 -- split on purpose so the literal never appears in source


def git_repo(files: dict[str, str]) -> Path:
    root = Path(tempfile.mkdtemp())
    for name, content in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(root), "-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "x"],
                   check=True)
    return root


class TruffleHogTest(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = git_repo({"app/config.py": f"KEY = '{SYNTHETIC_SECRET}'\n", "app/old.py": "pass\n"})
        self.raw = self.repo.parent / f"{self.repo.name}-th.jsonl"

    def write_raw(self, records: list[dict]) -> None:
        self.raw.write_text("\n".join(json.dumps(r) for r in records) + "\n")

    def record(self, path: str, line: int, commit: str = "abcdef1234567890") -> dict:
        return {
            "DetectorName": "AWS", "DecoderName": "PLAIN", "Verified": False, "Raw": SYNTHETIC_SECRET,
            "RawV2": SYNTHETIC_SECRET + "extra", "Redacted": SYNTHETIC_SECRET[:6],
            "ExtraData": {"account": "000000000000"}, "SecretParts": {"key": SYNTHETIC_SECRET},
            "SourceMetadata": {"Data": {"Git": {"file": path, "line": line, "commit": commit,
                                                 "email": SYNTHETIC_EMAIL, "repository": "file:///x"}}},
        }

    def test_findings_are_sanitized_and_labelled_unverified(self) -> None:
        self.write_raw([self.record("app/config.py", 1), self.record("app/old.py", 1, "1111111111111111")])
        result = sanitize_trufflehog.build(self.raw, 183, "3.99.9", self.repo, verification=False)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(len(result["findings"]), 2)
        blob = json.dumps(result)
        for leaked in (SYNTHETIC_SECRET, SYNTHETIC_SECRET[:6], SYNTHETIC_EMAIL, "000000000000"):
            self.assertNotIn(leaked, blob)
        by_path = {f["location"]["path"]: f for f in result["findings"]}
        self.assertTrue(all(f["verification"] == "unverified" for f in result["findings"]))
        self.assertTrue(by_path["app/config.py"]["location"]["in_current_tree"])
        self.assertFalse(by_path["app/old.py"]["location"]["in_current_tree"], "removed value must be history-only")
        self.assertIn("still reachable in git history", by_path["app/old.py"]["message"])
        self.assertFalse(result["coverage"]["online_verification"])

    def test_exit_codes(self) -> None:
        self.write_raw([])
        self.assertEqual(sanitize_trufflehog.build(self.raw, 0, "v", self.repo, False)["status"], "completed")
        self.assertEqual(sanitize_trufflehog.build(self.raw, 1, "v", self.repo, False)["status"], "error")
        self.assertEqual(sanitize_trufflehog.build(self.raw, 124, "v", self.repo, False)["status"], "timeout")
        # exit 183 promises findings; an empty output is a scanner fault.
        self.assertEqual(sanitize_trufflehog.build(self.raw, 183, "v", self.repo, False)["status"], "error")

    def test_malformed_output_is_error(self) -> None:
        self.raw.write_text('{"DetectorName": "AWS", \n')
        result = sanitize_trufflehog.build(self.raw, 183, "v", self.repo, False)
        self.assertEqual(result["status"], "error")
        self.assertIn("not valid JSON", result["status_reason"])


class SemgrepTest(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = git_repo({"app/main.py": "x = 1\n", "tests/test_main.py": "y = 2\n"})
        self.tmp = Path(tempfile.mkdtemp())
        self.meta = self.tmp / "meta.json"
        self.meta.write_text(json.dumps({
            "python.lang.security.synthetic-rule": {
                "message": "Detected $VAR passed to a dangerous sink. Use a safe API instead.",
                "severity": "ERROR", "confidence": "HIGH", "cwe": ["CWE-78: OS Command Injection"],
                "references": ["https://example.com/guide"], "language": "python",
            }
        }))
        self.langs = {"python": "scanned", "javascript": "skipped: none", "typescript": "skipped: none"}

    def test_interpolated_message_and_lines_are_not_copied(self) -> None:
        raw = self.tmp / "out.json"
        raw.write_text(json.dumps({
            "results": [{
                "check_id": "tmp.rules.python.lang.security.synthetic-rule", "path": str(self.repo / "tests/test_main.py"),
                "start": {"line": 1}, "end": {"line": 1},
                "extra": {"message": f"Detected {SYNTHETIC_SECRET} passed", "lines": f"run('{SYNTHETIC_SECRET}')",
                          "metavars": {"$VAR": {"abstract_content": SYNTHETIC_SECRET}}, "severity": "ERROR",
                          "metadata": {"confidence": "HIGH"}},
            }],
            "errors": [], "paths": {"scanned": [str(self.repo / "app/main.py"), str(self.repo / "tests/test_main.py")]},
        }))
        result = sanitize_semgrep.build(raw, 0, "1.185.0", self.repo, self.meta, self.langs)
        self.assertEqual(result["status"], "completed")
        self.assertNotIn(SYNTHETIC_SECRET, json.dumps(result))
        f = result["findings"][0]
        self.assertEqual(f["rule_id"], "python.lang.security.synthetic-rule")
        self.assertEqual(f["location"], {"path": "tests/test_main.py", "line": 1, "end_line": 1})
        self.assertEqual(f["severity"], "high")
        self.assertIn("Use a safe API instead.", f["remediation"])
        self.assertEqual(result["coverage"]["test_files_scanned"], 1)

    def test_exit_codes_and_skip(self) -> None:
        raw = self.tmp / "missing.json"
        self.assertEqual(sanitize_semgrep.build(raw, 2, "v", self.repo, self.meta, self.langs)["status"], "error")
        self.assertEqual(sanitize_semgrep.build(raw, 124, "v", self.repo, self.meta, self.langs)["status"], "timeout")
        self.assertEqual(sanitize_semgrep.build(raw, 0, "v", self.repo, self.meta, self.langs)["status"], "error")
        none = {k: "skipped: none" for k in self.langs}
        skipped = sanitize_semgrep.build(raw, 0, "v", self.repo, self.meta, none)
        self.assertEqual(skipped["status"], "skipped")
        (self.tmp / "bad.json").write_text("[")
        self.assertEqual(sanitize_semgrep.build(self.tmp / "bad.json", 0, "v", self.repo, self.meta, self.langs)["status"],
                         "error")


class OsvTest(unittest.TestCase):
    def test_manifest_without_lockfile_is_a_visible_gap(self) -> None:
        repo = git_repo({"pyproject.toml": "[project]\nname='x'\ndependencies=['flask>=2']\n"})
        result = sanitize_osv.build(None, None, 128, "2.7.1", repo)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["coverage"]["gaps"][0]["path"], "pyproject.toml")
        self.assertEqual(result["findings"][0]["rule_id"], "coverage/dependency-file-not-analyzed")
        self.assertIn("lockfile", result["findings"][0]["remediation"])

    def test_vulnerability_parse_and_unparseable_lockfile(self) -> None:
        repo = git_repo({"requirements.txt": "demo-pkg==1.0.0\n", "web/package-lock.json": "{"})
        raw = repo.parent / f"{repo.name}-osv.json"
        raw.write_text(json.dumps({"results": [{
            "source": {"path": str(repo / "requirements.txt"), "type": "lockfile"},
            "packages": [{
                "package": {"name": "demo-pkg", "version": "1.0.0", "ecosystem": "PyPI"},
                "vulnerabilities": [{"id": "GHSA-test-aaaa-bbbb", "summary": "Synthetic issue",
                                     "database_specific": {"severity": "HIGH"},
                                     "affected": [{"package": {"name": "demo-pkg", "ecosystem": "PyPI"},
                                                   "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}]}]}],
                "groups": [{"ids": ["GHSA-test-aaaa-bbbb"], "max_severity": "7.5"}],
            }],
        }]}))
        log = repo.parent / f"{repo.name}-osv.log"
        log.write_text(f"Error during extraction: (extracting as javascript/packagelockjson) {str(repo).lstrip('/')}/web/package-lock.json: could not extract\n")
        result = sanitize_osv.build(raw, log, 1, "2.7.1", repo)
        self.assertEqual(result["status"], "completed")
        vuln = next(f for f in result["findings"] if f["rule_id"] == "GHSA-test-aaaa-bbbb")
        self.assertEqual(vuln["severity"], "high")
        self.assertIn("to 1.2.0", vuln["remediation"])
        self.assertEqual([s["path"] for s in result["coverage"]["scanned_files"]], ["requirements.txt"])
        gaps = {g["path"]: g["reason"] for g in result["coverage"]["gaps"]}
        self.assertIn("could not parse", gaps["web/package-lock.json"])

    def test_exit_codes_and_skip(self) -> None:
        repo = git_repo({"requirements.txt": "demo-pkg==1.0.0\n"})
        self.assertEqual(sanitize_osv.build(None, None, 127, "v", repo)["status"], "error")
        self.assertEqual(sanitize_osv.build(None, None, 130, "v", repo)["status"], "error")
        self.assertEqual(sanitize_osv.build(None, None, 124, "v", repo)["status"], "timeout")
        self.assertEqual(sanitize_osv.build(None, None, 1, "v", repo)["status"], "error")  # no output file
        empty = git_repo({"README.md": "hi\n"})
        self.assertEqual(sanitize_osv.build(None, None, 0, "v", empty)["status"], "skipped")


if __name__ == "__main__":
    unittest.main()
