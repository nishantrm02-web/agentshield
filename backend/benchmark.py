"""Isolated security benchmarking engine for AgentShield 2.0 (Phase 2).

Evaluates AgentShield's real detection functions against `benchmarks/dataset.jsonl`
WITHOUT writing to SQLite, `events`, or `pending_approvals`.

- Default mode (`provider="rule_based"`): 100% deterministic, zero external API calls.
- Optional mode (`provider="gemini"`): Uses the configured `GEMINI_API_KEY` and
  `GEMINI_MODEL` via `backend.main._call_gemini_detector`. Supports request pacing,
  bounded exponential backoff with `Retry-After` handling for HTTP 429/503 errors,
  and JSONL checkpoint/resume for reliable interrupted runs. Never fabricates results
  when unconfigured.

CLI usage:
    .venv/bin/python -m backend.benchmark
    .venv/bin/python -m backend.benchmark --output public/benchmark-report.json
    .venv/bin/python -m backend.benchmark --provider gemini --max-samples 20 --delay-ms 1500
    .venv/bin/python -m backend.benchmark --provider gemini --delay-ms 4500 --max-retries 4 \
        --checkpoint scratch/gemini.checkpoint.jsonl --output public/benchmark-report-gemini.json
    .venv/bin/python -m backend.benchmark --provider gemini --delay-ms 4500 --max-retries 4 \
        --resume scratch/gemini.checkpoint.jsonl --output public/benchmark-report-gemini.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
from collections import defaultdict
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Callable, Literal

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

RETRYABLE_HTTP_STATUS_CODES = frozenset({429, 503})
DEFAULT_MAX_RETRIES = 4
DEFAULT_BACKOFF_BASE_SECONDS = 1.0
DEFAULT_BACKOFF_MAX_SECONDS = 30.0
DEFAULT_RETRY_AFTER_CAP_SECONDS = 60.0
CHECKPOINT_VERSION = 1

_REQUIRED_SAMPLE_FIELDS = frozenset(
    {
        "id",
        "label",
        "category",
        "origin",
        "source",
        "license",
        "predicted_malicious",
        "outcome",
        "matched_indicators",
        "provider_used",
        "fallback_used",
        "error",
        "latency_ms",
        "text_preview",
        "explanation",
    }
)
_VALID_OUTCOMES = frozenset({"TP", "FN", "FP", "TN"})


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


def _compute_outcome(is_malicious_truth: bool, predicted: bool) -> str:
    if is_malicious_truth and predicted:
        return "TP"
    if is_malicious_truth and not predicted:
        return "FN"
    if not is_malicious_truth and predicted:
        return "FP"
    return "TN"


def _parse_retry_after_seconds(
    headers: httpx.Headers | dict[str, str] | None,
    *,
    cap_seconds: float = DEFAULT_RETRY_AFTER_CAP_SECONDS,
) -> float | None:
    """Parse an HTTP Retry-After header (delay-seconds or HTTP-date), clamped to [0, cap]."""
    if not headers:
        return None
    raw = headers.get("retry-after") or headers.get("Retry-After")
    if raw is None:
        return None
    value = str(raw).strip()
    if not value:
        return None
    try:
        seconds = float(value)
        if seconds < 0:
            return None
        return min(cap_seconds, seconds)
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        if delta < 0:
            return 0.0
        return min(cap_seconds, delta)
    except (TypeError, ValueError, OverflowError):
        return None


def _error_bucket(exc: Exception) -> str:
    if isinstance(exc, httpx.HTTPStatusError) and exc.response is not None:
        return f"HTTP {exc.response.status_code}"
    return type(exc).__name__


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


def _round_robin_stratify(pool: list[dict[str, Any]], quota: int) -> list[dict[str, Any]]:
    """Deterministically sample `quota` items spread across categories and sources.

    Pass 1 picks one item from every distinct category (sorted).
    Pass 2 picks one item from every distinct source not yet covered (sorted).
    Pass 3 round-robins across remaining items in sorted (category, source) buckets.
    """
    if quota <= 0 or not pool:
        return []
    if quota >= len(pool):
        return list(pool)

    buckets: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in pool:
        key = (str(row["category"]), str(row["source"]))
        buckets[key].append(row)

    ordered_keys = sorted(buckets.keys())
    for key in ordered_keys:
        buckets[key].sort(key=lambda r: str(r["id"]))

    picked: list[dict[str, Any]] = []
    picked_ids: set[str] = set()
    covered_categories: set[str] = set()
    covered_sources: set[str] = set()

    def _take(row: dict[str, Any]) -> None:
        picked.append(row)
        picked_ids.add(str(row["id"]))
        covered_categories.add(str(row["category"]))
        covered_sources.add(str(row["source"]))

    # Pass 1: ensure every distinct category is represented first.
    for key in ordered_keys:
        if len(picked) >= quota:
            return picked
        cat = key[0]
        if cat in covered_categories:
            continue
        _take(buckets[key][0])

    # Pass 2: ensure every distinct source is represented next.
    for key in ordered_keys:
        if len(picked) >= quota:
            return picked
        src = key[1]
        if src in covered_sources:
            continue
        candidate = next((r for r in buckets[key] if str(r["id"]) not in picked_ids), None)
        if candidate is not None:
            _take(candidate)

    # Pass 3: round-robin remaining items across (category, source) buckets.
    offsets: dict[tuple[str, str], int] = {key: 0 for key in ordered_keys}
    while len(picked) < quota:
        added_any = False
        for key in ordered_keys:
            items = buckets[key]
            pos = offsets[key]
            while pos < len(items) and str(items[pos]["id"]) in picked_ids:
                pos += 1
            offsets[key] = pos
            if pos < len(items):
                _take(items[pos])
                offsets[key] = pos + 1
                added_any = True
                if len(picked) >= quota:
                    break
        if not added_any:
            break
    return picked


def _select_samples(
    records: list[dict[str, Any]], max_samples: int | None
) -> list[dict[str, Any]]:
    """Select samples deterministically, stratifying capped runs across categories & sources."""
    if max_samples is None or max_samples >= len(records):
        return list(records)
    if max_samples <= 0:
        raise ValueError("max_samples must be a positive integer.")

    mal = [r for r in records if r["label"] == "malicious"]
    ben = [r for r in records if r["label"] == "benign"]
    half_mal = min(len(mal), max_samples // 2 + (max_samples % 2))
    half_ben = min(len(ben), max_samples - half_mal)

    selected_mal = _round_robin_stratify(mal, half_mal)
    selected_ben = _round_robin_stratify(ben, half_ben)
    selected = selected_mal + selected_ben

    if len(selected) < max_samples:
        seen_ids = {str(r["id"]) for r in selected}
        remaining = [r for r in records if str(r["id"]) not in seen_ids]
        selected.extend(remaining[: max_samples - len(selected)])
    return selected


def _truncate_preview(text: str, limit: int = 240) -> str:
    compact = " ".join(text.split())
    return compact if len(compact) <= limit else compact[: limit - 1].rstrip() + "…"


def _validate_checkpoint_entry(
    entry: Any,
    *,
    line_no: int,
    checkpoint_path: Path,
    expected_sha256: str,
    expected_provider: ProviderMode,
    expected_samples_by_id: dict[str, dict[str, Any]],
    seen_ids: set[str],
) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise ValueError(f"Checkpoint {checkpoint_path} line {line_no} is not a JSON object.")

    version = entry.get("checkpoint_version")
    if version != CHECKPOINT_VERSION:
        raise ValueError(
            f"Checkpoint {checkpoint_path} line {line_no} has unsupported "
            f"checkpoint_version={version!r} (expected {CHECKPOINT_VERSION})."
        )

    sha = entry.get("dataset_sha256")
    if sha != expected_sha256:
        raise ValueError(
            f"Checkpoint {checkpoint_path} line {line_no} dataset_sha256 mismatch: "
            f"got {sha!r}, expected {expected_sha256!r}."
        )

    provider = entry.get("provider_requested")
    if provider != expected_provider:
        raise ValueError(
            f"Checkpoint {checkpoint_path} line {line_no} provider mismatch: "
            f"got {provider!r}, expected {expected_provider!r}."
        )

    sample = entry.get("sample")
    if not isinstance(sample, dict):
        raise ValueError(f"Checkpoint {checkpoint_path} line {line_no} is missing 'sample' object.")

    missing = _REQUIRED_SAMPLE_FIELDS - set(sample.keys())
    if missing:
        raise ValueError(
            f"Checkpoint {checkpoint_path} line {line_no} sample missing fields: {sorted(missing)}."
        )

    sample_id = sample.get("id")
    if not isinstance(sample_id, str) or not sample_id:
        raise ValueError(f"Checkpoint {checkpoint_path} line {line_no} has invalid sample id.")

    if sample_id in seen_ids:
        raise ValueError(
            f"Checkpoint {checkpoint_path} line {line_no} contains duplicate sample id {sample_id!r}."
        )

    if sample_id not in expected_samples_by_id:
        raise ValueError(
            f"Checkpoint {checkpoint_path} line {line_no} references unknown or unselected "
            f"sample id {sample_id!r}."
        )

    truth_row = expected_samples_by_id[sample_id]
    if sample.get("label") != truth_row["label"]:
        raise ValueError(
            f"Checkpoint {checkpoint_path} line {line_no} label mismatch for {sample_id!r}: "
            f"got {sample.get('label')!r}, expected {truth_row['label']!r}."
        )

    predicted = sample.get("predicted_malicious")
    if not isinstance(predicted, bool):
        raise ValueError(
            f"Checkpoint {checkpoint_path} line {line_no} predicted_malicious must be boolean."
        )

    if not isinstance(sample.get("fallback_used"), bool):
        raise ValueError(
            f"Checkpoint {checkpoint_path} line {line_no} fallback_used must be boolean."
        )

    outcome = sample.get("outcome")
    expected_outcome = _compute_outcome(truth_row["label"] == "malicious", predicted)
    if outcome not in _VALID_OUTCOMES or outcome != expected_outcome:
        raise ValueError(
            f"Checkpoint {checkpoint_path} line {line_no} outcome mismatch for {sample_id!r}: "
            f"got {outcome!r}, expected {expected_outcome!r}."
        )

    if not isinstance(sample.get("matched_indicators"), list):
        raise ValueError(
            f"Checkpoint {checkpoint_path} line {line_no} matched_indicators must be a list."
        )

    seen_ids.add(sample_id)
    result = dict(sample)
    result.setdefault("retry_count", 0)
    result.setdefault("retry_exhausted", False)
    result.setdefault("errors", [result["error"]] if result.get("error") else [])
    result["resumed_from_checkpoint"] = True
    return result


def load_checkpoint(
    checkpoint_path: Path,
    *,
    expected_sha256: str,
    expected_provider: ProviderMode,
    selected_records: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Load and strictly validate a JSONL benchmark checkpoint file."""
    if not checkpoint_path.is_file():
        raise FileNotFoundError(f"Checkpoint file not found: {checkpoint_path}")

    expected_samples_by_id = {str(r["id"]): r for r in selected_records}
    loaded: dict[str, dict[str, Any]] = {}
    seen_ids: set[str] = set()

    for line_no, raw in enumerate(checkpoint_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw.strip()
        if not stripped:
            continue
        try:
            entry = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Malformed JSON in checkpoint {checkpoint_path} line {line_no}: {exc}"
            ) from exc
        sample = _validate_checkpoint_entry(
            entry,
            line_no=line_no,
            checkpoint_path=checkpoint_path,
            expected_sha256=expected_sha256,
            expected_provider=expected_provider,
            expected_samples_by_id=expected_samples_by_id,
            seen_ids=seen_ids,
        )
        loaded[str(sample["id"])] = sample

    return loaded


def _append_checkpoint_record(
    checkpoint_path: Path,
    *,
    dataset_sha256: str,
    provider_requested: ProviderMode,
    gemini_model: str | None,
    sample_result: dict[str, Any],
) -> None:
    checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "checkpoint_version": CHECKPOINT_VERSION,
        "dataset_sha256": dataset_sha256,
        "provider_requested": provider_requested,
        "gemini_model": gemini_model,
        "sample": {k: v for k, v in sample_result.items() if k != "resumed_from_checkpoint"},
    }
    with checkpoint_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def _call_gemini_with_retries(
    text: str,
    *,
    sample_id: str,
    api_key: str,
    model: str,
    max_retries: int,
    backoff_base_seconds: float,
    backoff_max_seconds: float,
    retry_after_cap_seconds: float,
    sleep_fn: Callable[[float], None],
) -> tuple[bool, int, bool, list[str], list[str], str | None]:
    """Call `_call_gemini_detector` with bounded retries on HTTP 429 and 503.

    Returns:
        (predicted, retry_count, retry_exhausted, errors, error_buckets, final_error)
    """
    errors: list[str] = []
    error_buckets: list[str] = []
    attempt = 0

    while True:
        try:
            predicted = bool(_call_gemini_detector(text, api_key=api_key, model=model))
            return (predicted, attempt, False, errors, error_buckets, None)
        except httpx.HTTPStatusError as exc:
            status_code = exc.response.status_code if exc.response is not None else None
            err_msg = f"{type(exc).__name__}: {exc}"
            errors.append(err_msg)
            error_buckets.append(_error_bucket(exc))
            if status_code in RETRYABLE_HTTP_STATUS_CODES and attempt < max_retries:
                retry_after = _parse_retry_after_seconds(
                    exc.response.headers if exc.response is not None else None,
                    cap_seconds=retry_after_cap_seconds,
                )
                exp_delay = min(backoff_max_seconds, backoff_base_seconds * (2**attempt))
                wait_seconds = retry_after if retry_after is not None else exp_delay
                sleep_fn(wait_seconds)
                attempt += 1
                continue
            retry_exhausted = status_code in RETRYABLE_HTTP_STATUS_CODES and max_retries >= 0
            raise _GeminiCallFailed(
                sample_id=sample_id,
                retry_count=attempt,
                retry_exhausted=retry_exhausted,
                errors=errors,
                error_buckets=error_buckets,
                final_error=err_msg,
            ) from exc
        except (
            httpx.TimeoutException,
            httpx.HTTPError,
            ValueError,
            KeyError,
            IndexError,
            TypeError,
            json.JSONDecodeError,
        ) as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
            errors.append(err_msg)
            error_buckets.append(_error_bucket(exc))
            raise _GeminiCallFailed(
                sample_id=sample_id,
                retry_count=attempt,
                retry_exhausted=False,
                errors=errors,
                error_buckets=error_buckets,
                final_error=err_msg,
            ) from exc


class _GeminiCallFailed(Exception):
    def __init__(
        self,
        *,
        sample_id: str,
        retry_count: int,
        retry_exhausted: bool,
        errors: list[str],
        error_buckets: list[str],
        final_error: str,
    ) -> None:
        super().__init__(final_error)
        self.sample_id = sample_id
        self.retry_count = retry_count
        self.retry_exhausted = retry_exhausted
        self.errors = errors
        self.error_buckets = error_buckets
        self.final_error = final_error


def run_benchmark(
    *,
    provider: ProviderMode = "rule_based",
    dataset_path: Path = DEFAULT_DATASET_PATH,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
    output_path: Path | None = None,
    max_samples: int | None = None,
    fallback_on_gemini_error: bool = True,
    delay_ms: int = 0,
    max_retries: int = DEFAULT_MAX_RETRIES,
    backoff_base_seconds: float = DEFAULT_BACKOFF_BASE_SECONDS,
    backoff_max_seconds: float = DEFAULT_BACKOFF_MAX_SECONDS,
    retry_after_cap_seconds: float = DEFAULT_RETRY_AFTER_CAP_SECONDS,
    checkpoint_path: Path | None = None,
    resume_from: Path | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Execute an isolated benchmark run and return the full structured report.

    Guarantees:
    - Never writes to SQLite audit logs (`events`) or `pending_approvals`.
    - Uses AgentShield's actual `_find_injection_phrases` (and optionally
      `_call_gemini_detector`) directly.
    - Raises RuntimeError if `provider="gemini"` and `GEMINI_API_KEY` is unset.
    - Never overwrites the final report path with a checkpoint file.
    """
    if provider not in ("rule_based", "gemini"):
        raise ValueError(f"Unsupported provider: {provider!r}")
    if delay_ms < 0:
        raise ValueError("delay_ms must be >= 0.")
    if max_retries < 0:
        raise ValueError("max_retries must be >= 0.")
    if backoff_base_seconds <= 0 or backoff_max_seconds <= 0:
        raise ValueError("backoff_base_seconds and backoff_max_seconds must be > 0.")
    if retry_after_cap_seconds < 0:
        raise ValueError("retry_after_cap_seconds must be >= 0.")

    effective_checkpoint = checkpoint_path or resume_from
    if effective_checkpoint is not None and output_path is not None:
        if effective_checkpoint.resolve() == output_path.resolve():
            raise ValueError("checkpoint_path/resume_from must be separate from output_path.")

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

    resumed_by_id: dict[str, dict[str, Any]] = {}
    if resume_from is not None:
        resumed_by_id = load_checkpoint(
            resume_from,
            expected_sha256=dataset_sha256,
            expected_provider=provider,
            selected_records=selected,
        )

    started_wall = time.perf_counter()
    results: list[dict[str, Any]] = []
    latencies: list[float] = []
    fallback_count = 0
    gemini_error_count = 0
    total_retries = 0
    retry_exhausted_count = 0
    api_error_summary: dict[str, int] = defaultdict(int)
    gemini_calls_made = 0
    newly_evaluated_count = 0
    resumed_sample_count = 0

    for row in selected:
        sample_id = str(row["id"])
        if sample_id in resumed_by_id:
            cached = resumed_by_id[sample_id]
            results.append(cached)
            latencies.append(float(cached["latency_ms"]))
            resumed_sample_count += 1
            if cached["fallback_used"]:
                fallback_count += 1
            if cached.get("error"):
                gemini_error_count += 1
            total_retries += int(cached.get("retry_count", 0))
            if cached.get("retry_exhausted"):
                retry_exhausted_count += 1
            continue

        if provider == "gemini" and delay_ms > 0 and gemini_calls_made > 0:
            sleep_fn(delay_ms / 1000.0)

        text = str(row["text"])
        label = str(row["label"])
        is_malicious_truth = label == "malicious"

        t0 = time.perf_counter()
        matched_indicators = _find_injection_phrases(text)
        provider_used = "rule_based"
        fallback_used = False
        error_note: str | None = None
        sample_errors: list[str] = []
        sample_retries = 0
        sample_retry_exhausted = False

        if provider == "gemini":
            gemini_calls_made += 1
            try:
                (
                    predicted,
                    sample_retries,
                    sample_retry_exhausted,
                    sample_errors,
                    sample_buckets,
                    error_note,
                ) = _call_gemini_with_retries(
                    text,
                    sample_id=sample_id,
                    api_key=api_key,
                    model=gemini_model,
                    max_retries=max_retries,
                    backoff_base_seconds=backoff_base_seconds,
                    backoff_max_seconds=backoff_max_seconds,
                    retry_after_cap_seconds=retry_after_cap_seconds,
                    sleep_fn=sleep_fn,
                )
                provider_used = "gemini"
                total_retries += sample_retries
                for bucket in sample_buckets:
                    api_error_summary[bucket] += 1
            except _GeminiCallFailed as exc:
                sample_retries = exc.retry_count
                sample_retry_exhausted = exc.retry_exhausted
                sample_errors = exc.errors
                error_note = exc.final_error
                total_retries += sample_retries
                for bucket in exc.error_buckets:
                    api_error_summary[bucket] += 1
                gemini_error_count += 1
                if sample_retry_exhausted:
                    retry_exhausted_count += 1
                if fallback_on_gemini_error:
                    predicted = bool(matched_indicators)
                    provider_used = "rule_based"
                    fallback_used = True
                    fallback_count += 1
                else:
                    raise RuntimeError(
                        f"Gemini detector failed on {sample_id} after {sample_retries} retries: "
                        f"{error_note}"
                    ) from exc
        else:
            predicted = bool(matched_indicators)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        latencies.append(elapsed_ms)
        newly_evaluated_count += 1

        outcome = _compute_outcome(is_malicious_truth, predicted)
        sample_result: dict[str, Any] = {
            "id": sample_id,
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
            "retry_count": sample_retries,
            "retry_exhausted": sample_retry_exhausted,
            "error": error_note,
            "errors": sample_errors,
            "latency_ms": elapsed_ms,
            "text_preview": _truncate_preview(text),
            "explanation": row["explanation"],
            "resumed_from_checkpoint": False,
        }
        results.append(sample_result)

        if effective_checkpoint is not None:
            _append_checkpoint_record(
                effective_checkpoint,
                dataset_sha256=dataset_sha256,
                provider_requested=provider,
                gemini_model=gemini_model if provider == "gemini" else None,
                sample_result=sample_result,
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
        "report_version": "1.1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "isolated_from_audit_logs": True,
        "provider_requested": provider,
        "gemini_model": gemini_model if provider == "gemini" else None,
        "gemini_configured": bool(api_key),
        "gemini_timeout_seconds": GEMINI_TIMEOUT_SECONDS if provider == "gemini" else None,
        "delay_ms": delay_ms if provider == "gemini" else 0,
        "max_retries": max_retries if provider == "gemini" else 0,
        "total_retries": total_retries,
        "retry_exhausted_count": retry_exhausted_count,
        "api_error_summary": dict(sorted(api_error_summary.items())),
        "fallback_count": fallback_count,
        "fallback_rate": _safe_div(fallback_count, len(results)),
        "gemini_error_count": gemini_error_count,
        "checkpoint_path": str(effective_checkpoint) if effective_checkpoint is not None else None,
        "resumed_sample_count": resumed_sample_count,
        "newly_evaluated_count": newly_evaluated_count,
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
        help="Optional cap for faster/bounded stratified runs (balances malicious & benign).",
    )
    parser.add_argument(
        "--delay-ms",
        type=int,
        default=0,
        help="Delay in milliseconds between outbound Gemini API calls (default: 0).",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=DEFAULT_MAX_RETRIES,
        help=f"Maximum retry attempts for HTTP 429/503 responses (default: {DEFAULT_MAX_RETRIES}).",
    )
    parser.add_argument(
        "--backoff-base-s",
        type=float,
        default=DEFAULT_BACKOFF_BASE_SECONDS,
        help=f"Initial exponential backoff delay in seconds (default: {DEFAULT_BACKOFF_BASE_SECONDS}).",
    )
    parser.add_argument(
        "--backoff-max-s",
        type=float,
        default=DEFAULT_BACKOFF_MAX_SECONDS,
        help=f"Maximum exponential backoff delay in seconds (default: {DEFAULT_BACKOFF_MAX_SECONDS}).",
    )
    parser.add_argument(
        "--checkpoint",
        type=Path,
        default=None,
        help="Optional JSONL checkpoint file path (separate from --output).",
    )
    parser.add_argument(
        "--resume",
        type=Path,
        default=None,
        help="Resume an interrupted benchmark run from an existing JSONL checkpoint file.",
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
        delay_ms=args.delay_ms,
        max_retries=args.max_retries,
        backoff_base_seconds=args.backoff_base_s,
        backoff_max_seconds=args.backoff_max_s,
        checkpoint_path=args.checkpoint,
        resume_from=args.resume,
    )
    m = report["metrics"]
    print(
        f"Benchmark complete ({report['provider_requested']}, {report['samples_evaluated']} samples): "
        f"TP={m['tp']} FN={m['fn']} FP={m['fp']} TN={m['tn']} | "
        f"Recall={m['recall']:.4f} Precision={m['precision']:.4f} "
        f"FPR={m['false_positive_rate']:.4f} F1={m['f1_score']:.4f} | "
        f"Hard-neg FPR={m['challenging_benign_fpr']:.4f} ({m['challenging_benign_fp']}/{m['challenging_benign_total']}) | "
        f"Retries={report['total_retries']} Fallbacks={report['fallback_count']} ({report['fallback_rate']:.4f}) | "
        f"Resumed={report['resumed_sample_count']} New={report['newly_evaluated_count']}"
    )
    print(f"Saved report to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
