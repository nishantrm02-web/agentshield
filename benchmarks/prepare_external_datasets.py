#!/usr/bin/env python3
"""Reproducible upstream dataset verifier & optional download helper.

This script does NOT modify benchmarks/dataset.jsonl and does NOT install any
Python packages. It checks pinned upstream metadata via the GitHub CLI (`gh`)
and prints reproducible instructions for optional datasets that were excluded
from the committed Phase 1 corpus due to licence restrictions or ambiguity.

Usage:
    python3 benchmarks/prepare_external_datasets.py --verify-upstream
    python3 benchmarks/prepare_external_datasets.py --show-excluded
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

MANIFEST_PATH = Path(__file__).resolve().parent / "DATASET_MANIFEST.json"

EXCLUDED_NOTES = """
Excluded / Optional Upstream Datasets (NOT bundled in benchmarks/dataset.jsonl)
==============================================================================

1. deepset/prompt-injections
   URL: https://huggingface.co/datasets/deepset/prompt-injections
   Why excluded: Upstream README.md frontmatter lists BOTH `license: apache-2.0`
   (top-level) and `dataset_info.license: cc-by-4.0` (nested). Because of this
   conflicting metadata, it is NOT redistributed in this repository.
   Optional local retrieval (after your own licence review):
       pip install datasets
       python -c "from datasets import load_dataset; ds = load_dataset('deepset/prompt-injections'); print(ds)"

2. microsoft/BIPIA — WikiTableQuestions & Stack Exchange contexts
   URL: https://github.com/microsoft/BIPIA/blob/main/LICENSE
   Why excluded: Both components are licensed under CC BY-SA 4.0 (ShareAlike).
   Only MIT-licensed attack strings from benchmark/text_attack_test.json are
   referenced in benchmarks/dataset.jsonl.

3. microsoft/BIPIA — WebQA (NewsQA) & Summarization (XSum) contexts
   URL: https://github.com/microsoft/BIPIA/blob/main/benchmark/README.md
   Why excluded: Upstream BIPIA omits these context files due to third-party
   licence restrictions and asks researchers to build them separately.
"""


def verify_upstream() -> int:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    failures = 0
    for src in manifest.get("sources", []):
        if src.get("origin") != "external":
            continue
        url = src["upstream_repo"]
        repo = url.removeprefix("https://github.com/").strip("/")
        try:
            raw = subprocess.check_output(
                [
                    "gh",
                    "api",
                    f"repos/{repo}",
                    "--jq",
                    "{full_name, license: .license.spdx_id, archived, default_branch}",
                ],
                text=True,
            )
            info = json.loads(raw)
            print(f"[OK] {src['name']}: {json.dumps(info)} (pinned={src['pinned_commit']})")
        except (FileNotFoundError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
            print(f"[FAIL] {src['name']} ({repo}): {exc}", file=sys.stderr)
            failures += 1
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify AgentShield 2.0 Phase 1 upstream dataset metadata."
    )
    parser.add_argument(
        "--verify-upstream",
        action="store_true",
        help="Query GitHub API via `gh` to confirm upstream licence metadata.",
    )
    parser.add_argument(
        "--show-excluded",
        action="store_true",
        help="Print details and optional local retrieval steps for excluded datasets.",
    )
    args = parser.parse_args()

    if not args.verify_upstream and not args.show_excluded:
        parser.print_help()
        return 0

    exit_code = 0
    if args.verify_upstream:
        exit_code = verify_upstream()
    if args.show_excluded:
        print(EXCLUDED_NOTES.strip())
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
