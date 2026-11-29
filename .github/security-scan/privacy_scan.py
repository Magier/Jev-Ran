"""Privacy scan over tracked text files.

Two kinds of evidence are reported, and neither relies on a field name alone:

1. Value-level personal data in any tracked text file (source, comments,
   tests, fixtures, schemas, docs, CSV/JSON data): email addresses at
   non-reserved domains, phone numbers in international or North American
   format, US SSNs, Luhn-valid payment card numbers, mod-97-valid IBANs, and
   dates of birth next to a birth-date key.
2. Literals copied from checked-in datasets (CSV/TSV/JSON/JSONL) into other
   files. A dataset value is a candidate when it matches a detector above, or
   when its column/key names personal data AND the value is distinctive. A
   copy is reported with both locations.

No matched value is ever written: findings carry the rule, file, line, field
name and counts only. Coverage and limits are recorded so a clean result is
interpretable.
"""

from __future__ import annotations

import argparse
import bisect
import csv
import io
import json
import os
import re
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import clean_text, finalize, make_finding, new_result, tracked_files, write_result  # noqa: E402

VERSION = "1.0.0"
MAX_BYTES = 2 * 1024 * 1024
MAX_CANDIDATES = 50_000
MAX_COPY_FINDINGS = 500
MIN_LITERAL = 5
csv.field_size_limit(MAX_BYTES)

DATA_EXT = {".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".geojson"}
CODE_EXT = {
    ".py", ".pyi", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".sh", ".bash", ".go", ".rb", ".java",
    ".kt", ".rs", ".c", ".h", ".cpp", ".cs", ".php", ".sql", ".html", ".css", ".scss", ".vue", ".svelte",
}
DOC_EXT = {".md", ".rst", ".txt", ".adoc"}
CONFIG_EXT = {".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties", ".xml"}
TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|spec|fixtures?)(/|$)|(^|/)test_[^/]*$|_test\.[a-z]+$|\.(test|spec)\.[a-z]+$"
)

# --------------------------------------------------------------------------
# Value detectors
# --------------------------------------------------------------------------

COMMON_TLDS = {
    "com", "org", "net", "edu", "gov", "mil", "int", "io", "ai", "dev", "app", "info", "biz", "co", "me",
    "email", "online", "tech", "cloud", "xyz", "site", "name", "mobi", "pro", "eu", "asia", "page",
}
RESERVED_DOMAIN = re.compile(
    r"(^|\.)(example\.(com|net|org)|example|test|invalid|localhost|local|"
    r"users\.noreply\.github\.com|noreply\.github\.com)$",
    re.I,
)
NON_PERSONAL_LOCAL = {
    "noreply", "no-reply", "donotreply", "do-not-reply", "git", "support", "info", "admin", "security",
    "contact", "hello", "team", "sales", "help", "abuse", "postmaster", "webmaster", "root", "privacy",
    "legal", "press", "jobs", "billing", "notifications", "bot", "ci", "user", "username", "name",
    "email", "you", "your.name", "yourname", "firstname.lastname", "first.last", "john.doe", "jane.doe",
    "foo", "bar", "test", "someone", "somebody", "me", "example",
}
EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64})@((?:[A-Za-z0-9-]{1,63}\.)+([A-Za-z]{2,24}))(?![A-Za-z0-9-])"
)
PHONE_INTL = re.compile(r"(?<![\w+])\+[1-9](?:[ .-]?\(?\d{1,4}\)?){2,6}(?![\w])")
PHONE_NANP = re.compile(r"(?<![\w(+.-])(\(([2-9]\d{2})\) ?|([2-9]\d{2})[.-])([2-9]\d{2})[.-](\d{4})(?![\w.-])")
SSN = re.compile(r"(?<![\w-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\w-])")
SSN_EXAMPLES = {"123-45-6789", "078-05-1120", "219-09-9999", "111-11-1111"}
CARD = re.compile(r"(?<![\w-])(?:\d{4}[ -]){3}\d{1,7}(?![\w-])|(?<![\w-])\d{4}[ -]\d{6}[ -]\d{5}(?![\w-])|(?<![\w.-])\d{13,19}(?![\w.-])")
CARD_TEST_NUMBERS = {
    "4111111111111111", "4242424242424242", "4012888888881881", "4000056655665556", "5555555555554444",
    "5105105105105100", "2223003122003222", "378282246310005", "371449635398431", "6011111111111117",
    "6011000990139424", "3056930009020004", "36227206271667", "3566002020360505", "4000000000000002",
}
IBAN = re.compile(r"(?<![A-Z0-9])([A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?)(?![A-Za-z0-9])")
IBAN_LENGTHS = {
    "AD": 24, "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "EE": 20,
    "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IS": 26, "IT": 27,
    "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MT": 31, "NL": 18, "NO": 15, "PL": 28, "PT": 25,
    "RO": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "TR": 26,
}
IBAN_EXAMPLES = {
    "GB82WEST12345698765432", "DE89370400440532013000", "GB29NWBK60161331926819",
    "FR1420041010050500013M02606", "NL91ABNA0417164300", "CH9300762011623852957", "GB33BUKB20201555555555",
}
DOB_INLINE = re.compile(
    r"(?i)\b(dob|date_?of_?birth|birth_?date|birthday|geburtsdatum)\b[\"']?\s*[:=,]\s*[\"']?"
    r"(\d{4}-\d{2}-\d{2}|\d{1,2}[/.]\d{1,2}[/.]\d{4})"
)
DATE_VALUE = re.compile(r"^\s*(\d{4}-\d{2}-\d{2}|\d{1,2}[/.]\d{1,2}[/.]\d{4})(T[\d:.Z+-]*)?\s*$")


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _card_brand_ok(d: str) -> bool:
    n = len(d)
    if d[0] == "4":
        return n in (13, 16, 19)
    if d[:2] in ("34", "37"):
        return n == 15
    if 51 <= int(d[:2]) <= 55 or 2221 <= int(d[:4]) <= 2720:
        return n == 16
    if d[:4] == "6011" or d[:2] == "65" or 644 <= int(d[:3]) <= 649:
        return 16 <= n <= 19
    if 3528 <= int(d[:4]) <= 3589:
        return 16 <= n <= 19
    if d[:2] in ("36", "38", "39") or 300 <= int(d[:3]) <= 305:
        return 14 <= n <= 19
    return False


def _iban_ok(compact: str) -> bool:
    if IBAN_LENGTHS.get(compact[:2]) != len(compact) or compact in IBAN_EXAMPLES:
        return False
    rearranged = compact[4:] + compact[:4]
    num = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(num) % 97 == 1


@dataclass
class Match:
    rule: str
    kind: str
    confidence: str
    start: int
    end: int


RULES = {
    "privacy/email-address": ("email address", "medium",
        "Replace it with an address at a reserved domain such as user@example.com, or remove it; if it belongs to a real person, also purge it from git history."),
    "privacy/phone-number": ("phone number", "medium",
        "Replace it with a fictional number (for example +1-202-555-0100) or remove it; if it is real, purge it from git history."),
    "privacy/us-ssn": ("US social security number", "high",
        "Remove it or replace it with a synthetic value that cannot be issued (area 9xx); if it is real, purge it from git history and treat it as a data exposure."),
    "privacy/payment-card": ("payment card number", "high",
        "Replace it with a published test card number (for example 4111 1111 1111 1111); if it is real, purge it from git history and treat it as a data exposure."),
    "privacy/iban": ("IBAN", "high",
        "Replace it with a documented example IBAN (for example GB82WEST12345698765432); if it is real, purge it from git history."),
    "privacy/date-of-birth": ("date of birth", "medium",
        "Replace it with a synthetic date or remove the record; if it is real, purge it from git history."),
}


def detect(text: str) -> list[Match]:
    """Find value-level personal data. Matches never leave this process."""
    found: list[Match] = []
    for m in EMAIL.finditer(text):
        local, domain, tld = m.group(1).lower(), m.group(2).lower(), m.group(3).lower()
        if RESERVED_DOMAIN.search(domain) or local in NON_PERSONAL_LOCAL:
            continue
        if len(tld) != 2 and tld not in COMMON_TLDS:
            continue
        # userinfo in a URL (scheme://user:pass@host) is a credential, not an
        # email address; the secrets job covers it.
        token_start = max(text.rfind(c, 0, m.start()) for c in " \t\n\"'`<(,=")
        if "://" in text[token_start + 1 : m.start()]:
            continue
        found.append(Match("privacy/email-address", "email address", "high", m.start(), m.end()))
    for m in PHONE_INTL.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if digits.startswith("1") and digits[4:7] == "555":
            continue  # North American fictional range
        if 8 <= len(digits) <= 15:
            found.append(Match("privacy/phone-number", "phone number", "medium", m.start(), m.end()))
    for m in PHONE_NANP.finditer(text):
        exchange = m.group(4)
        if exchange == "555":
            continue
        found.append(Match("privacy/phone-number", "phone number", "low", m.start(), m.end()))
    for m in SSN.finditer(text):
        if m.group(0) not in SSN_EXAMPLES:
            found.append(Match("privacy/us-ssn", "US social security number", "medium", m.start(), m.end()))
    for m in CARD.finditer(text):
        raw = m.group(0)
        digits = re.sub(r"\D", "", raw)
        if not 13 <= len(digits) <= 19 or len(set(digits)) == 1 or digits in CARD_TEST_NUMBERS:
            continue
        if _luhn(digits) and _card_brand_ok(digits):
            conf = "medium" if not raw.isdigit() else "low"
            found.append(Match("privacy/payment-card", "payment card number", conf, m.start(), m.end()))
    for m in IBAN.finditer(text):
        compact = m.group(1).replace(" ", "")
        if _iban_ok(compact):
            found.append(Match("privacy/iban", "IBAN", "high", m.start(), m.end()))
    for m in DOB_INLINE.finditer(text):
        found.append(Match("privacy/date-of-birth", "date of birth", "medium", m.start(2), m.end(2)))
    return found


# --------------------------------------------------------------------------
# Dataset candidates
# --------------------------------------------------------------------------

PERSONAL_TOKENS = {
    "email", "mail", "phone", "mobile", "tel", "telephone", "fax", "ssn", "passport", "dob", "birth",
    "birthday", "birthdate", "surname", "address", "street", "zip", "zipcode", "postal", "postcode",
    "iban", "salary", "patient", "diagnosis", "password", "passwd", "secret", "token", "apikey",
    "username", "ip", "nationalid", "taxid", "license", "licence",
}
PERSONAL_COMPOUNDS = {
    "firstname", "lastname", "fullname", "givenname", "familyname", "displayname", "customername",
    "contactname", "patientname", "username", "emailaddress", "phonenumber", "dateofbirth",
    "socialsecuritynumber", "creditcard", "cardnumber", "accountnumber", "ipaddress", "streetaddress",
}
TRIVIAL = {"true", "false", "null", "none", "n/a", "na", "unknown", "redacted", "example", "default", "string"}


def _key_tokens(key: str) -> tuple[set[str], str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", key)
    tokens = {t for t in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if t}
    return tokens, "".join(sorted(tokens, key=spaced.lower().find))


def is_personal_key(key: str) -> bool:
    tokens, compact = _key_tokens(key)
    return bool(tokens & PERSONAL_TOKENS) or compact in PERSONAL_COMPOUNDS


def _distinctive(value: str) -> bool:
    v = value.strip()
    if len(v) < MIN_LITERAL or v.lower() in TRIVIAL:
        return False
    if v.isdigit() and len(v) < 6:
        return False
    if len(set(v)) <= 2:
        return False
    return bool(re.search(r"[A-Za-z0-9]", v))


@dataclass
class Candidate:
    value: str
    path: str
    line: int
    field: str
    kind: str | None  # detector kind when the value itself is personal data


@dataclass
class Stats:
    datasets: int = 0
    dataset_errors: list[str] = field(default_factory=list)
    candidates: int = 0
    candidates_truncated: bool = False


def _line_index(text: str) -> list[int]:
    return [i for i, ch in enumerate(text) if ch == "\n"]


def _line_of(index: list[int], pos: int) -> int:
    return bisect.bisect_right(index, pos - 1) + 1


def _candidate(value: object, key: str, personal_context: bool) -> tuple[str, str | None] | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        value = str(value)
        if len(re.sub(r"\D", "", value)) < 7:
            return None
    if not isinstance(value, str):
        return None
    v = value.strip()
    if len(v) > 300:
        return None
    hits = detect(v)
    if hits:
        return v, hits[0].kind
    if key and DATE_VALUE.match(v) and re.search(r"(?i)birth|dob", key):
        return v, "date of birth"
    if personal_context and _distinctive(v):
        return v, None
    return None


def dataset_candidates(path: str, text: str, out: list[Candidate], stats: Stats) -> list[tuple[str, int, str]]:
    """Collect copy candidates and return (rule, line, field) for field-context findings."""
    ext = os.path.splitext(path)[1].lower()
    context_findings: list[tuple[str, int, str]] = []
    try:
        if ext in (".csv", ".tsv"):
            reader = csv.reader(io.StringIO(text), delimiter="\t" if ext == ".tsv" else ",")
            header = next(reader, [])
            personal = [is_personal_key(h) for h in header]
            row_has_personal = any(personal)
            for row in reader:
                for i, cell in enumerate(row):
                    key = header[i] if i < len(header) else f"column {i + 1}"
                    ctx = (personal[i] if i < len(personal) else False) or (
                        key.strip().lower() == "name" and row_has_personal
                    )
                    cand = _candidate(cell, key, ctx)
                    if cand:
                        out.append(Candidate(cand[0], path, reader.line_num, clean_text(key, 60), cand[1]))
                        if cand[1] == "date of birth" and not detect(cell):
                            context_findings.append(("privacy/date-of-birth", reader.line_num, clean_text(key, 60)))
        else:
            index = _line_index(text)
            docs: list[tuple[object, int | None]] = []
            if ext in (".jsonl", ".ndjson"):
                for n, line in enumerate(text.splitlines(), 1):
                    if line.strip():
                        docs.append((json.loads(line), n))
            else:
                docs.append((json.loads(text), None))

            def walk(node: object, key: str, ctx: bool, line_hint: int | None) -> None:
                if isinstance(node, dict):
                    sibling_personal = any(is_personal_key(str(k)) for k in node)
                    for k, v in node.items():
                        k = str(k)
                        kctx = is_personal_key(k) or (k.lower() == "name" and sibling_personal)
                        walk(v, k, kctx, line_hint)
                elif isinstance(node, list):
                    for item in node:
                        walk(item, key, ctx, line_hint)
                else:
                    cand = _candidate(node, key, ctx)
                    if not cand:
                        return
                    line = line_hint
                    if line is None:
                        pos = text.find(json.dumps(cand[0])[1:-1])
                        line = _line_of(index, pos) if pos >= 0 else 1
                    out.append(Candidate(cand[0], path, line, clean_text(key, 60), cand[1]))
                    if cand[1] == "date of birth" and not detect(cand[0]):
                        context_findings.append(("privacy/date-of-birth", line, clean_text(key, 60)))

            for doc, hint in docs:
                walk(doc, "", False, hint)
        stats.datasets += 1
    except (csv.Error, json.JSONDecodeError, RecursionError, ValueError):
        stats.dataset_errors.append(path)
    return context_findings


# --------------------------------------------------------------------------
# Scan
# --------------------------------------------------------------------------

def category(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    base = os.path.basename(path).lower()
    if ext in DATA_EXT:
        return "data"
    if ext in CODE_EXT:
        return "code"
    if ext in DOC_EXT or base in ("readme", "license", "notice", "authors", "contributors"):
        return "docs"
    if ext in CONFIG_EXT or base.startswith(".env") or base in ("dockerfile", "makefile"):
        return "config"
    return "other"


def scan(repo: Path) -> dict:
    result = new_result("privacy", VERSION)
    result["exit_code"] = 0
    skipped: dict[str, list[str]] = {"binary": [], "too_large": [], "non_utf8": [], "symlink": [], "submodule": [], "unreadable": []}
    by_category: dict[str, int] = {}
    test_files = 0
    texts: dict[str, str] = {}

    entries = tracked_files(repo)
    for mode, path in entries:
        if mode == "160000":
            skipped["submodule"].append(path)
            continue
        if mode == "120000":
            skipped["symlink"].append(path)
            continue
        full = repo / path
        try:
            st = os.lstat(full)
        except OSError:
            skipped["unreadable"].append(path)
            continue
        if not stat.S_ISREG(st.st_mode):
            skipped["symlink" if stat.S_ISLNK(st.st_mode) else "unreadable"].append(path)
            continue
        if st.st_size > MAX_BYTES:
            skipped["too_large"].append(path)
            continue
        with open(full, "rb") as fh:
            data = fh.read()
        if b"\0" in data[:8192]:
            skipped["binary"].append(path)
            continue
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            skipped["non_utf8"].append(path)
            continue
        texts[path] = text
        cat = category(path)
        by_category[cat] = by_category.get(cat, 0) + 1
        if TEST_PATH.search(path):
            test_files += 1

    findings: list[dict] = []

    # 1. Value-level personal data, one finding per (file, rule).
    for path, text in texts.items():
        index = _line_index(text)
        grouped: dict[str, dict] = {}
        for m in detect(text):
            line = _line_of(index, m.start)
            g = grouped.setdefault(m.rule, {"lines": [], "count": 0, "conf": set()})
            g["count"] += 1
            g["conf"].add(m.confidence)
            if len(g["lines"]) < 10 and line not in g["lines"]:
                g["lines"].append(line)
        stats_tmp = Stats()
        if category(path) == "data":
            for rule, line, fld in dataset_candidates(path, text, [], stats_tmp):
                g = grouped.setdefault(rule, {"lines": [], "count": 0, "conf": set(), "fields": set()})
                g["count"] += 1
                g["conf"].add("medium")
                g.setdefault("fields", set()).add(fld)
                if len(g["lines"]) < 10 and line not in g["lines"]:
                    g["lines"].append(line)
        for rule, g in grouped.items():
            kind, severity, fix = RULES[rule]
            conf = "high" if "high" in g["conf"] else "medium" if "medium" in g["conf"] else "low"
            where = f"{category(path)} file" + (" (test)" if TEST_PATH.search(path) else "")
            extra = {"field": sorted(g["fields"])[0]} if g.get("fields") else {}
            findings.append(
                make_finding(
                    rule_id=rule,
                    severity=severity,
                    confidence=conf,
                    path=path,
                    line=min(g["lines"]),
                    message=f"Likely {kind} found {g['count']} time(s) in this {where}; first at line {min(g['lines'])}.",
                    remediation=fix,
                    occurrences=g["count"],
                    lines=sorted(g["lines"]),
                    **extra,
                )
            )

    # 2. Dataset literals copied elsewhere.
    stats = Stats()
    candidates: list[Candidate] = []
    for path, text in texts.items():
        if category(path) == "data":
            dataset_candidates(path, text, candidates, stats)
    if len(candidates) > MAX_CANDIDATES:
        candidates = candidates[:MAX_CANDIDATES]
        stats.candidates_truncated = True
    by_value: dict[str, list[Candidate]] = {}
    for c in candidates:
        by_value.setdefault(c.value, []).append(c)
    stats.candidates = len(by_value)

    copies: list[dict] = []
    truncated_copies = 0
    if by_value:
        literals = sorted(by_value, key=len, reverse=True)
        patterns = [
            re.compile(
                r"(?<![A-Za-z0-9])(?:" + "|".join(re.escape(v) for v in literals[i : i + 300]) + r")(?![A-Za-z0-9])"
            )
            for i in range(0, len(literals), 300)
        ]
        seen: set[tuple] = set()
        for path, text in texts.items():
            if category(path) == "data":
                continue
            index = None
            for pat in patterns:
                for m in pat.finditer(text):
                    if index is None:
                        index = _line_index(text)
                    line = _line_of(index, m.start())
                    for src in by_value[m.group(0)][:3]:
                        key = (path, line, src.path, src.line)
                        if key in seen:
                            continue
                        seen.add(key)
                        if len(copies) >= MAX_COPY_FINDINGS:
                            truncated_copies += 1
                            continue
                        detected = f", detected as {src.kind}" if src.kind else ""
                        copies.append(
                            make_finding(
                                rule_id="privacy/dataset-value-copied",
                                severity="high" if src.kind else "medium",
                                confidence="high" if src.kind else "medium",
                                path=path,
                                line=line,
                                message=(
                                    f"A value from dataset {src.path}:{src.line} (field '{src.field}'{detected}) "
                                    f"is copied literally into {path}:{line}."
                                ),
                                remediation=(
                                    f"Replace the literal at {path}:{line} with a synthetic value (generated fake data or "
                                    f"reserved values such as user@example.com); if {src.path} holds real personal data, "
                                    "anonymize it and purge it from git history."
                                ),
                                related_locations=[{"path": src.path, "line": src.line, "field": src.field, "role": "dataset source"}],
                            )
                        )
    findings.extend(copies)
    findings.sort(key=lambda f: (f["location"]["path"], f["location"].get("line") or 0, f["rule_id"]))
    result["findings"] = findings

    result["coverage"] = {
        "tracked_files": len(entries),
        "text_files_scanned": len(texts),
        "scanned_by_category": by_category,
        "test_files_scanned": test_files,
        "skipped": {k: {"count": len(v), "paths": v[:20]} for k, v in skipped.items() if v},
        "datasets_parsed": stats.datasets,
        "dataset_parse_errors": stats.dataset_errors[:20],
        "dataset_literals_checked": stats.candidates,
        "dataset_literals_truncated": stats.candidates_truncated,
        "copy_findings_truncated": truncated_copies,
        "detectors": [
            "email (non-reserved domains, personal-looking local part)",
            "phone (E.164 with +, or formatted North American)",
            "US SSN (valid area/group/serial, known examples excluded)",
            "payment card (Luhn + issuer prefix, published test numbers excluded)",
            "IBAN (country length + mod-97, documented examples excluded)",
            "date of birth (date next to a birth-date key or column)",
            f"dataset literal copied into a non-dataset file (>= {MIN_LITERAL} chars, detector match or personal-data field)",
        ],
        "limits": [
            "Pattern-based: names, postal addresses and free-text personal data are only found when copied from a dataset field that names them.",
            "Only exact literal copies are found; reformatted, split, hashed or partial copies are missed.",
            f"Files over {MAX_BYTES // (1024 * 1024)} MiB, binary files, non-UTF-8 files, symlinks and submodules are skipped (listed under skipped).",
            "Only the tracked tree at the scanned revision is inspected; git history is not (the secrets job covers history for credentials only).",
            "Reserved example domains, fictional 555 numbers, published test card numbers and documented example IBANs are deliberately ignored.",
            "International phone formats without a leading + and national ID schemes other than US SSN are not detected.",
        ],
    }
    if skipped["non_utf8"] or skipped["too_large"]:
        result["errors"].append(
            f"{len(skipped['non_utf8']) + len(skipped['too_large'])} text-like file(s) skipped (non-UTF-8 or too large); see coverage.skipped"
        )
    return finalize(result, "completed")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", type=Path, default=Path("."))
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    try:
        result = scan(args.repo)
    except Exception as exc:  # noqa: BLE001 - report the crash as a scanner error, without values
        result = finalize(new_result("privacy", VERSION), "error", f"privacy scan crashed: {type(exc).__name__}")
    write_result(args.out, result)
    print(f"privacy: status={result['status']} findings={result['summary']['findings']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
