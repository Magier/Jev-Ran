"""Decide which scanners apply, from tracked files only.

``languages``         prints {"python": "scanned"|"skipped: ...", ...} as JSON
``dependency-files``  prints the tracked manifests/lockfiles as JSON
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import posixpath
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import tracked_files  # noqa: E402

LANGUAGE_EXTENSIONS = {
    "python": (".py", ".pyi", ".pyw"),
    "javascript": (".js", ".mjs", ".cjs", ".jsx"),
    "typescript": (".ts", ".tsx", ".mts", ".cts"),
}

# (glob on the basename, ecosystem, kind). "lockfile" means resolved versions
# OSV-Scanner can match; "manifest" means declared ranges that need a lockfile.
DEPENDENCY_FILES = [
    ("requirements*.txt", "PyPI", "lockfile"),
    ("Pipfile.lock", "PyPI", "lockfile"),
    ("poetry.lock", "PyPI", "lockfile"),
    ("pdm.lock", "PyPI", "lockfile"),
    ("uv.lock", "PyPI", "lockfile"),
    ("pylock.toml", "PyPI", "lockfile"),
    ("pylock.*.toml", "PyPI", "lockfile"),
    ("pyproject.toml", "PyPI", "manifest"),
    ("Pipfile", "PyPI", "manifest"),
    ("setup.py", "PyPI", "manifest"),
    ("setup.cfg", "PyPI", "manifest"),
    ("package-lock.json", "npm", "lockfile"),
    ("npm-shrinkwrap.json", "npm", "lockfile"),
    ("yarn.lock", "npm", "lockfile"),
    ("pnpm-lock.yaml", "npm", "lockfile"),
    ("bun.lock", "npm", "lockfile"),
    ("package.json", "npm", "manifest"),
    # Other ecosystems OSV-Scanner understands, so their absence from the
    # report is never silent.
    ("go.mod", "Go", "lockfile"),
    ("Cargo.lock", "crates.io", "lockfile"),
    ("Gemfile.lock", "RubyGems", "lockfile"),
    ("composer.lock", "Packagist", "lockfile"),
    ("pom.xml", "Maven", "lockfile"),
    ("gradle.lockfile", "Maven", "lockfile"),
    ("packages.lock.json", "NuGet", "lockfile"),
    ("pubspec.lock", "Pub", "lockfile"),
    ("mix.lock", "Hex", "lockfile"),
]

# Never treat vendored or generated trees as project manifests.
SKIP_DIRS = ("node_modules/", ".venv/", "venv/", "vendor/")


def languages(repo: Path) -> dict[str, str]:
    counts = {lang: 0 for lang in LANGUAGE_EXTENSIONS}
    for mode, path in tracked_files(repo):
        if mode not in ("100644", "100755"):
            continue
        lower = path.lower()
        for lang, exts in LANGUAGE_EXTENSIONS.items():
            if lower.endswith(exts):
                counts[lang] += 1
    return {
        lang: "scanned" if n else f"skipped: no tracked {'/'.join(LANGUAGE_EXTENSIONS[lang])} files"
        for lang, n in counts.items()
    }


def dependency_files(repo: Path) -> list[dict[str, str]]:
    found = []
    for mode, path in tracked_files(repo):
        if mode not in ("100644", "100755"):
            continue
        if any(f"/{d}" in f"/{path}" for d in SKIP_DIRS):
            continue
        base = posixpath.basename(path)
        for pattern, eco, kind in DEPENDENCY_FILES:
            if fnmatch.fnmatchcase(base, pattern):
                found.append({"path": path, "ecosystem": eco, "kind": kind})
                break
    return found


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("what", choices=("languages", "dependency-files"))
    ap.add_argument("--repo", type=Path, default=Path("."))
    args = ap.parse_args(argv)
    data = languages(args.repo) if args.what == "languages" else dependency_files(args.repo)
    print(json.dumps(data))
    return 0


if __name__ == "__main__":
    sys.exit(main())
