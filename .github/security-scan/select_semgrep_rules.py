"""Select the security rules from a pinned semgrep-rules checkout.

Run with the Python interpreter of the semgrep virtualenv: it needs
ruamel.yaml, which semgrep already depends on.

Only rules whose ``metadata.category`` is ``security`` and whose language is
present in the repository are kept. Rule IDs are rewritten to the registry
style ``<dir>.<subdir>.<id>`` so they are stable and unique. A side file maps
each ID to its *uninterpolated* message and metadata; the sanitizer uses it
instead of Semgrep's per-match message, which can interpolate matched source.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ruamel.yaml import YAML

# Directory in semgrep-rules -> the repository language that enables it.
RULE_DIRS = {"python": "python", "javascript": "javascript", "typescript": "typescript"}
LANG_ALIASES = {"js": "javascript", "ts": "typescript", "py": "python", "python3": "python"}
# JavaScript rules also apply to TypeScript sources and vice versa.
COMPATIBLE = {"javascript": {"javascript", "typescript"}, "typescript": {"javascript", "typescript"}}


def select(rules_root: Path, languages: set[str]) -> tuple[list[dict], dict[str, dict]]:
    yaml = YAML(typ="safe")
    selected: list[dict] = []
    meta: dict[str, dict] = {}
    for dirname, lang in RULE_DIRS.items():
        enabled_by = COMPATIBLE.get(lang, {lang})
        if not (enabled_by & languages):
            continue
        base = rules_root / dirname
        for path in sorted(base.rglob("*.y*ml")):
            if path.name.endswith((".test.yaml", ".test.yml")):
                continue
            doc = yaml.load(path.read_text(encoding="utf-8"))
            if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
                continue
            prefix = ".".join(path.relative_to(rules_root).parent.parts)
            for rule in doc["rules"]:
                md = rule.get("metadata") or {}
                if md.get("category") != "security":
                    continue
                rule_langs = {LANG_ALIASES.get(lang_, lang_) for lang_ in rule.get("languages", [])}
                if not (rule_langs & (languages | {"regex", "generic"})):
                    continue
                rule_id = f"{prefix}.{rule['id']}"
                if rule_id in meta:
                    continue
                rule = dict(rule)
                rule["id"] = rule_id
                selected.append(rule)
                meta[rule_id] = {
                    "message": str(rule.get("message", "")),
                    "severity": str(rule.get("severity", "")),
                    "confidence": md.get("confidence"),
                    "likelihood": md.get("likelihood"),
                    "impact": md.get("impact"),
                    "cwe": md.get("cwe") if isinstance(md.get("cwe"), list) else [md.get("cwe")] if md.get("cwe") else [],
                    "references": [r for r in (md.get("references") or []) if isinstance(r, str)][:3],
                    "language": dirname,
                }
    return selected, meta


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rules-root", type=Path, required=True)
    ap.add_argument("--languages", required=True, help="comma-separated: python,javascript,typescript")
    ap.add_argument("--out-config", type=Path, required=True)
    ap.add_argument("--out-meta", type=Path, required=True)
    args = ap.parse_args(argv)
    languages = {lang for lang in args.languages.split(",") if lang}
    rules, meta = select(args.rules_root, languages)
    if not rules:
        print("no security rules selected", file=sys.stderr)
        return 2
    # JSON is valid YAML, so semgrep reads this file as a normal rules config.
    args.out_config.write_text(json.dumps({"rules": rules}), encoding="utf-8")
    args.out_meta.write_text(json.dumps(meta), encoding="utf-8")
    per_lang: dict[str, int] = {}
    for m in meta.values():
        per_lang[m["language"]] = per_lang.get(m["language"], 0) + 1
    print(json.dumps({"selected_rules": len(rules), "by_rule_dir": per_lang}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
