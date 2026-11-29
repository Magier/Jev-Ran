"""Privacy scanner. Personal-looking values are synthetic and built at runtime."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import privacy_scan


def luhn_complete(prefix: str, length: int = 16) -> str:
    body = prefix + "7" * (length - len(prefix) - 1)
    for check in "0123456789":
        if privacy_scan._luhn(body + check):
            return body + check
    raise AssertionError


EMAIL = "".join(["rowan", ".", "testerly", "@", "mailhost-synthetic", ".", "de"])  # noqa: FLY002 -- split on purpose so the literal never appears in source
SSN = "-".join(["521", "48", "3907"])  # noqa: FLY002 -- split on purpose so the literal never appears in source
CARD = luhn_complete("45")
CARD_SPACED = " ".join(CARD[i:i + 4] for i in range(0, 16, 4))
PHONE = "".join(["+49 ", "30 ", "9182", "7364"])  # noqa: FLY002 -- split on purpose so the literal never appears in source
LAST_NAME = "".join(["Quill", "feather", "-Vane"])  # noqa: FLY002 -- split on purpose so the literal never appears in source; not PII-shaped; personal only via its column
VALUES = [EMAIL, SSN, CARD, CARD_SPACED, PHONE, LAST_NAME]


def repo_with(files: dict[str, str]) -> Path:
    root = Path(tempfile.mkdtemp())
    for name, content in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
    return root


class DetectorTest(unittest.TestCase):
    def kinds(self, text: str) -> set[str]:
        return {m.rule for m in privacy_scan.detect(text)}

    def test_value_detectors(self) -> None:
        self.assertEqual(self.kinds(f"contact {EMAIL}"), {"privacy/email-address"})
        self.assertEqual(self.kinds(f"ssn: {SSN}"), {"privacy/us-ssn"})
        self.assertEqual(self.kinds(f"card {CARD_SPACED}"), {"privacy/payment-card"})
        self.assertEqual(self.kinds(f"tel {PHONE}"), {"privacy/phone-number"})
        self.assertEqual(self.kinds("dob" + ' = "' + "1987-03-14" + '"'), {"privacy/date-of-birth"})

    def test_reserved_and_placeholder_values_are_ignored(self) -> None:
        ignored = [
            "user@example.com", "someone@corp.example", "git@github.com:org/repo.git",
            "123-45-6789", "4111 1111 1111 1111", "+1-202-555-0100", "GB82WEST12345698765432",
            "postgres" + "://svc:" + "pw-synthetic" + "@db.internal.de/app", "12345678@users.noreply.github.com",
            "version 1.2.3.4", "2024-01-15",
        ]
        for text in ignored:
            self.assertEqual(self.kinds(text), set(), text)

    def test_field_name_alone_is_not_evidence(self) -> None:
        self.assertEqual(self.kinds('email = "not-an-address"\nEMAIL_FIELD = "email"'), set())


class ScanTest(unittest.TestCase):
    def setUp(self) -> None:
        csv_rows = "id,email,last_name,ssn,card,phone,dob\n" + \
            f"1,{EMAIL},{LAST_NAME},{SSN},{CARD},{PHONE},1987-03-14\n" + \
            "2,user@example.com,n/a,,,,\n"
        self.repo = repo_with({
            "data/customers.csv": csv_rows,
            "data/profile.json": json.dumps({"user": {"name": "Synthetic Person", "email": "x@example.com"}}),
            "tests/test_customers.py": f'REF = "{LAST_NAME}"\nADDR = "{EMAIL}"\n',
            "src/app.py": "EMAIL_COLUMN = 'email'\n# no personal data here\n",
            "docs/notes.md": "Reach the team at support@example.com\n",
        })
        self.result = privacy_scan.scan(self.repo)

    def test_copied_dataset_values_report_both_locations(self) -> None:
        copies = [f for f in self.result["findings"] if f["rule_id"] == "privacy/dataset-value-copied"]
        pairs = {(f["location"]["path"], f["location"]["line"], f["related_locations"][0]["path"],
                  f["related_locations"][0]["line"], f["related_locations"][0]["field"]) for f in copies}
        self.assertIn(("tests/test_customers.py", 1, "data/customers.csv", 2, "last_name"), pairs)
        self.assertIn(("tests/test_customers.py", 2, "data/customers.csv", 2, "email"), pairs)
        ref = next(f for f in copies if f["related_locations"][0]["field"] == "last_name")
        self.assertEqual(ref["confidence"], "medium")  # column name + literal copy
        email = next(f for f in copies if f["related_locations"][0]["field"] == "email")
        self.assertEqual(email["confidence"], "high")  # value itself is an email
        self.assertIn("data/customers.csv:2", email["message"])

    def test_value_findings_in_data_and_tests(self) -> None:
        rules = {(f["location"]["path"], f["rule_id"]) for f in self.result["findings"]}
        for rule in ("privacy/email-address", "privacy/us-ssn", "privacy/payment-card", "privacy/phone-number",
                     "privacy/date-of-birth"):
            self.assertIn(("data/customers.csv", rule), rules)
        self.assertIn(("tests/test_customers.py", "privacy/email-address"), rules)
        self.assertFalse([r for r in rules if r[0] in ("src/app.py", "docs/notes.md", "data/profile.json")],
                         "generic field names and reserved domains must not be findings")

    def test_no_values_in_output(self) -> None:
        blob = json.dumps(self.result)
        for value in VALUES + ["Synthetic Person", "1987-03-14"]:
            self.assertNotIn(value, blob)

    def test_coverage_is_described(self) -> None:
        cov = self.result["coverage"]
        self.assertEqual(cov["text_files_scanned"], 5)
        self.assertEqual(cov["datasets_parsed"], 2)
        self.assertEqual(cov["test_files_scanned"], 1)
        self.assertTrue(cov["limits"])
        self.assertEqual(self.result["status"], "completed")

    def test_symlinks_are_not_followed(self) -> None:
        outside = Path(tempfile.mkdtemp()) / "secret.txt"
        outside.write_text(f"{EMAIL}\n")
        (self.repo / "link.txt").symlink_to(outside)
        subprocess.run(["git", "-C", str(self.repo), "add", "link.txt"], check=True)
        result = privacy_scan.scan(self.repo)
        self.assertEqual(result["coverage"]["skipped"]["symlink"]["paths"], ["link.txt"])
        self.assertFalse([f for f in result["findings"] if f["location"]["path"] == "link.txt"])


if __name__ == "__main__":
    unittest.main()
