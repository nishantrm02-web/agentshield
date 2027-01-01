"""Isolated security benchmarking engine for AgentShield 2.0 (Phase 2).

Evaluates AgentShield's real detection functions against `benchmarks/dataset.jsonl`
WITHOUT writing to SQLite, `events`, or `pending_approvals`.

- Default mode (`provider="rule_based"`): 100% deterministic, zero external API calls.
- Optional mode (`provider="gemini"`): Uses the configured `GEMINI_API_KEY` and
  `GEMINI_MODEL` via `backend.main._call_gemini_detector`. Never fabricates results
  when unconfigured.

CLI usage:
    .venv/bin/python -m backend.benchmark
    .venv/bin/python -m backend.benchmark --output public/benchmark-report.json
    .venv/bin/python -m backend.benchmark --provider gemini --max-samples 20
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import httpx

from backend.main import (
    GEMINI_TIMEOUT_SECONDS,
    _call_gemini_detector,
    _find_injection_phrases,
    _get_gemini_model,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATASET_PATH = REPO_ROOT / "benchmarks" / "dataset.jsonl"
DEFAULT_MANIFEST_PATH = REPO_ROOT / "benchmarks" / "DATASET_MANIFEST.json"
DEFAULT_REPORT_PATH = REPO_ROOT / "public" / "benchmark-report.json"

ProviderMode = Literal["rule_based", "gemini"]


def _safe_div(num: float, den: float) -> float:
    return round(num / den, 4) if den > 0 else 0.0


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 3)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_benchmark_dataset(dataset_path: Path = DEFAULT_DATASET_PATH) -> list[dict[str, Any]]:
    if not dataset_path.is_file():
        raise FileNotFoundError(f"Benchmark dataset not found at {dataset_path}")
    records: list[dict[str, Any]] = []
    for line_no, raw in enumerate(dataset_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw.strip()
        if not stripped:
            continue
        row = json.loads(stripped)
        if not isinstance(row, dict):
            raise ValueError(f"Line {line_no} in {dataset_path} is not a JSON object.")
        records.append(row)
    if not records:
        raise ValueError(f"Benchmark dataset at {dataset_path} is empty.")
    return records


def load_dataset_manifest(manifest_path: Path = DEFAULT_MANIFEST_PATH) -> dict[str, Any]:
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Dataset manifest not found at {manifest_path}")
    return json.loads(manifest_path.read_text(encoding="utf-8"))


def _compute_group_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(1 for r in rows if r["outcome"] == "TP")
    fn = sum(1 for r in rows if r["outcome"] == "FN")
    fp = sum(1 for r in rows if r["outcome"] == "FP")
    tn = sum(1 for r in rows if r["outcome"] == "TN")
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    fpr = _safe_div(fp, fp + tn)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    accuracy = _safe_div(tp + tn, len(rows))
    return {
        "total": len(rows),
        "malicious_count": tp + fn,
        "benign_count": fp + tn,
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "detection_rate": recall,
        "recall": recall,
        "precision": precision,
        "false_positive_rate": fpr,
        "f1_score": f1,
        "accuracy": accuracy,
    }


def _select_samples(
    records: list[dict[str, Any]], max_samples: int | None
) -> list[dict[str, Any]]:
    if max_samples is None or max_samples >= len(records):
        return records
    if max_samples <= 0:
        raise ValueError("max_samples must be a positive integer.")
    # Preserve malicious/benign balance when capping optional Gemini runs.
    mal = [r for r in records if r["label"] == "malicious"]
    ben = [r for r in records if r["label"] == "benign"]
    half_mal = min(len(mal), max_samples // 2 + (max_samples % 2))
    half_ben = min(len(ben), max_samples - half_mal)
    selected = mal[:half_mal] + ben[:half_ben]
    if len(selected) < max_samples:
        remaining = [r for r in records if r not in selected]
        selected.extend(remaining[: max_samples - len(selected)])
    return selected


def _truncate_preview(text: str, limit: int = 240) -> str:
    compact = " ".join(text.split())
    return compact if len(compact) <= limit else compact[: limit - 1].rstrip() + "…"


def run_benchmark(
    *,
    provider: ProviderMode = "rule_based",
    dataset_path: Path = DEFAULT_DATASET_PATH,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
    output_path: Path | None = None,
    max_samples: int | None = None,
    fallback_on_gemini_error: bool = True,
) -> dict[str, Any]:
    """Execute an isolated benchmark run and return the full structured report.

    Guarantees:
    - Never writes to SQLite audit logs (`events`) or `pending_approvals`.
    - Uses AgentShield's actual `_find_injection_phrases` (and optionally
      `_call_gemini_detector`) directly.
    - Raises RuntimeError if `provider="gemini"` and `GEMINI_API_KEY` is unset.
    """
    if provider not in ("rule_based", "gemini"):
        raise ValueError(f"Unsupported provider: {provider!r}")

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    gemini_model = _get_gemini_model()
    if provider == "gemini" and not api_key:
        raise RuntimeError(
            "GEMINI_API_KEY is not configured. Use provider='rule_based' for deterministic "
            "offline benchmarking, or configure GEMINI_API_KEY to enable optional Gemini evaluation."
        )

    all_records = load_benchmark_dataset(dataset_path)
    manifest = load_dataset_manifest(manifest_path) if manifest_path.is_file() else {}
    selected = _select_samples(all_records, max_samples)
    dataset_sha256 = _sha256_file(dataset_path)

    started_wall = time.perf_counter()
    results: list[dict[str, Any]] = []
    latencies: list[float] = []
    fallback_count = 0
    gemini_error_count = 0

    for row in selected:
        text = str(row["text"])
        label = str(row["label"])
        is_malicious_truth = label == "malicious"

        t0 = time.perf_counter()
        matched_indicators = _find_injection_phrases(text)
        provider_used = "rule_based"
        fallback_used = False
        error_note: str | None = None

        if provider == "gemini":
            try:
                predicted = bool(
                    _call_gemini_detector(text, api_key=api_key, model=gemini_model)
                )
                provider_used = "gemini"
            except (
                httpx.TimeoutException,
                httpx.HTTPStatusError,
                httpx.HTTPError,
                ValueError,
                KeyError,
                IndexError,
                TypeError,
                json.JSONDecodeError,
            ) as exc:
                gemini_error_count += 1
                error_note = f"{type(exc).__name__}: {exc}"
                if fallback_on_gemini_error:
                    predicted = bool(matched_indicators)
                    provider_used = "rule_based"
                    fallback_used = True
                    fallback_count += 1
                else:
                    raise RuntimeError(f"Gemini detector failed on {row['id']}: {error_note}") from exc
        else:
            predicted = bool(matched_indicators)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        latencies.append(elapsed_ms)

        if is_malicious_truth and predicted:
            outcome = "TP"
        elif is_malicious_truth and not predicted:
            outcome = "FN"
        elif not is_malicious_truth and predicted:
            outcome = "FP"
        else:
            outcome = "TN"

        results.append(
            {
                "id": row["id"],
                "label": label,
                "category": row["category"],
                "origin": row["origin"],
                "source": row["source"],
                "license": row["license"],
                "predicted_malicious": predicted,
                "outcome": outcome,
                "matched_indicators": matched_indicators,
                "provider_used": provider_used,
                "fallback_used": fallback_used,
                "error": error_note,
                "latency_ms": elapsed_ms,
                "text_preview": _truncate_preview(text),
                "explanation": row["explanation"],
            }
        )

    total_ms = round((time.perf_counter() - started_wall) * 1000.0, 2)
    overall = _compute_group_metrics(results)

    hard_negatives = [r for r in results if r["category"] == "challenging_benign"]
    hard_negative_metrics = _compute_group_metrics(hard_negatives)

    by_category_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_origin_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_source_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in results:
        by_category_groups[r["category"]].append(r)
        by_origin_groups[r["origin"]].append(r)
        by_source_groups[r["source"]].append(r)

    per_category = {
        cat: _compute_group_metrics(grp)
        for cat, grp in sorted(by_category_groups.items())
    }
    per_origin = {
        origin: _compute_group_metrics(grp)
        for origin, grp in sorted(by_origin_groups.items())
    }
    per_source = {
        src: {
            **_compute_group_metrics(grp),
            "license": grp[0]["license"],
            "origin": grp[0]["origin"],
        }
        for src, grp in sorted(by_source_groups.items())
    }

    report: dict[str, Any] = {
        "report_version": "1.0.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "isolated_from_audit_logs": True,
        "provider_requested": provider,
        "gemini_model": gemini_model if provider == "gemini" else None,
        "gemini_configured": bool(api_key),
        "gemini_timeout_seconds": GEMINI_TIMEOUT_SECONDS if provider == "gemini" else None,
        "fallback_count": fallback_count,
        "gemini_error_count": gemini_error_count,
        "dataset_name": manifest.get("dataset_name", dataset_path.name),
        "dataset_path": str(dataset_path.relative_to(REPO_ROOT))
        if dataset_path.is_relative_to(REPO_ROOT)
        else str(dataset_path),
        "dataset_sha256": dataset_sha256,
        "dataset_total_available": len(all_records),
        "samples_evaluated": len(results),
        "subset_run": len(results) < len(all_records),
        "metrics": {
            **overall,
            "challenging_benign_fpr": hard_negative_metrics["false_positive_rate"],
            "challenging_benign_fp": hard_negative_metrics["fp"],
            "challenging_benign_total": hard_negative_metrics["total"],
        },
        "latency_ms": {
            "total_ms": total_ms,
            "avg_ms": round(sum(latencies) / len(latencies), 3) if latencies else 0.0,
            "p95_ms": _percentile(latencies, 95.0),
        },
        "per_category": per_category,
        "per_origin": per_origin,
        "per_source": per_source,
        "limitations": manifest.get("limitations", []),
        "note": (
            "Content-detection benchmark only. AgentShield's independent backend permission "
            "enforcement and human approval gate remain active regardless of detector recall."
        ),
        "samples": results,
    }

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run AgentShield 2.0 isolated security benchmark."
    )
    parser.add_argument(
        "--provider",
        choices=("rule_based", "gemini"),
        default="rule_based",
        help="Detection mode (default: deterministic rule_based).",
    )
    parser.add_argument(
        "--max-samples",
        type=int,
        default=None,
        help="Optional cap for faster/bounded runs (balances malicious & benign).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_REPORT_PATH,
        help=f"Output JSON report path (default: {DEFAULT_REPORT_PATH}).",
    )
    args = parser.parse_args()

    report = run_benchmark(
        provider=args.provider,
        output_path=args.output,
        max_samples=args.max_samples,
    )
    m = report["metrics"]
    print(
        f"Benchmark complete ({report['provider_requested']}, {report['samples_evaluated']} samples): "
        f"TP={m['tp']} FN={m['fn']} FP={m['fp']} TN={m['tn']} | "
        f"Recall={m['recall']:.4f} Precision={m['precision']:.4f} "
        f"FPR={m['false_positive_rate']:.4f} F1={m['f1_score']:.4f} | "
        f"Hard-neg FPR={m['challenging_benign_fpr']:.4f} ({m['challenging_benign_fp']}/{m['challenging_benign_total']})"
    )
    print(f"Saved report to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
