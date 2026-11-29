#!/usr/bin/env python3
"""Small playground for the GLiNER2.5 Decide classifiers."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any


DEFAULT_MODEL_ID = "fastino/GLiNER2.5-Decide"

EXAMPLES: list[tuple[str, str, dict[str, Any]]] = [
    (
        "single label",
        "Battery dies before lunch, but the keyboard and screen are excellent.",
        {"sentiment": ["positive", "negative", "mixed", "neutral"]},
    ),
    (
        "several decisions",
        "Production checkout is failing for every customer after the deploy.",
        {
            "severity": ["info", "low", "medium", "high", "critical"],
            "urgency": ["low", "normal", "high", "critical"],
            "route": ["support", "engineering", "security", "finance"],
        },
    ),
    (
        "multi-label",
        "The room is freezing, the shower is leaking, and I need someone tonight.",
        {
            "topics": {
                "labels": ["heating", "plumbing", "noise", "billing", "housekeeping"],
                "multi_label": True,
                "cls_threshold": 0.4,
            }
        },
    ),
    (
        "question over a passage",
        "The release was planned for Friday, but the team shipped it on Thursday.",
        {
            "answer": {
                "labels": ["yes", "no"],
                "prompt": "Was the release shipped on Friday?",
            }
        },
    ),
]


def show(model: Any, title: str, text: str, tasks: dict[str, Any]) -> None:
    print(f"\n--- {title} ---")
    print(f"text:  {text}")
    print(f"tasks: {json.dumps(tasks, ensure_ascii=False)}")
    result = model.classify_text(text, tasks)
    print(f"result:\n{json.dumps(result, indent=2, ensure_ascii=False)}")


def interactive(model: Any) -> None:
    print("\nInteractive mode. Enter a blank text to quit.")
    print('Tasks example: {"sentiment": ["positive", "negative", "neutral"]}')
    while True:
        text = input("\nText: ").strip()
        if not text:
            return
        raw_tasks = input("Tasks JSON: ").strip()
        try:
            tasks = json.loads(raw_tasks)
            if not isinstance(tasks, dict) or not tasks:
                raise ValueError("tasks must be a non-empty JSON object")
            show(model, "custom", text, tasks)
        except (json.JSONDecodeError, ValueError) as exc:
            print(f"Invalid tasks JSON: {exc}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="prompt repeatedly for text and a classification schema",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL_ID,
        help=f"Hugging Face model ID (default: {DEFAULT_MODEL_ID})",
    )
    args = parser.parse_args()

    # This checkpoint is public. Avoid sending a stale cached Hugging Face token,
    # which can turn an otherwise anonymous download into a 401 response.
    os.environ.setdefault("HF_HUB_DISABLE_IMPLICIT_TOKEN", "1")

    try:
        from gliner2 import AutoExtractor
    except ImportError as exc:
        missing = getattr(exc, "name", None) or str(exc)
        command = f'{sys.executable} -m pip install "gliner2[local]"'
        raise SystemExit(
            f"Missing local-inference dependency: {missing}\nInstall it with:\n  {command}"
        ) from exc

    print(f"Loading {args.model} (the first run downloads the checkpoint)...")
    model = AutoExtractor.from_pretrained(args.model)

    for example in EXAMPLES:
        show(model, *example)

    if args.interactive:
        interactive(model)


if __name__ == "__main__":
    main()
