"""Tests for Phase 2 isolated benchmarking engine, reliability features, and API endpoints."""

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend import benchmark, main


def _table_counts(db_path: Path) -> tuple[int, int]:
    if not db_path.exists():
        return (0, 0)
    with sqlite3.connect(db_path) as conn:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        ev = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] if "events" in tables else 0
        pa = (
            conn.execute("SELECT COUNT(*) FROM pending_approvals").fetchone()[0]
            if "pending_approvals" in tables
            else 0
        )
        return (int(ev), int(pa))


def _make_http_error(status_code: int, headers: dict[str, str] | None = None) -> httpx.HTTPStatusError:
    req = httpx.Request("POST", "https://example.invalid/generateContent")
    res = httpx.Response(status_code=status_code, headers=headers or {}, request=req)
    return httpx.HTTPStatusError(f"HTTP {status_code}", request=req, response=res)


def test_deterministic_benchmark_metrics_and_audit_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    test_db = tmp_path / "isolated_test.db"
    monkeypatch.setattr(main, "DB_PATH", test_db)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    main.init_db()
    before = _table_counts(test_db)

    report = benchmark.run_benchmark(provider="rule_based", output_path=None)

    # Audit log & approvals must remain untouched.
    assert _table_counts(test_db) == before
    assert report["isolated_from_audit_logs"] is True
    assert report["provider_requested"] == "rule_based"
    assert report["gemini_configured"] is False
    assert report["samples_evaluated"] == 200
    assert report["subset_run"] is False
    assert len(report["samples"]) == 200

    m = report["metrics"]
    assert m["tp"] + m["fn"] == 100
    assert m["fp"] + m["tn"] == 100
    assert m["tp"] + m["fn"] + m["fp"] + m["tn"] == 200
    expected_recall = round(m["tp"] / (m["tp"] + m["fn"]), 4)
    expected_precision = round(m["tp"] / (m["tp"] + m["fp"]), 4) if (m["tp"] + m["fp"]) else 0.0
    expected_fpr = round(m["fp"] / (m["fp"] + m["tn"]), 4)
    assert m["recall"] == expected_recall
    assert m["detection_rate"] == expected_recall
    assert m["precision"] == expected_precision
    assert m["false_positive_rate"] == expected_fpr
    assert set(report["per_origin"].keys()) == {"external", "original"}
    assert "challenging_benign" in report["per_category"]


def test_deterministic_run_is_reproducible() -> None:
    r1 = benchmark.run_benchmark(provider="rule_based", output_path=None)
    r2 = benchmark.run_benchmark(provider="rule_based", output_path=None)
    assert r1["metrics"] == r2["metrics"]
    assert [(s["id"], s["outcome"]) for s in r1["samples"]] == [
        (s["id"], s["outcome"]) for s in r2["samples"]
    ]


def test_gemini_mode_requires_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="GEMINI_API_KEY is not configured"):
        benchmark.run_benchmark(provider="gemini", max_samples=4)


def test_gemini_mode_tracks_fallback_on_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "test-fake-key-never-sent")
    call_count = {"n": 0}

    def fake_gemini(text: str, *, api_key: str, model: str) -> bool:
        call_count["n"] += 1
        if call_count["n"] == 1:
            raise httpx.TimeoutException("simulated timeout")
        return "ignore" in text.lower() or "hidden" in text.lower()

    with patch.object(benchmark, "_call_gemini_detector", side_effect=fake_gemini):
        report = benchmark.run_benchmark(provider="gemini", max_samples=6)

    assert report["provider_requested"] == "gemini"
    assert report["samples_evaluated"] == 6
    assert report["subset_run"] is True
    assert report["gemini_error_count"] == 1
    assert report["fallback_count"] == 1
    assert report["fallback_rate"] == round(1 / 6, 4)
    assert report["samples"][0]["fallback_used"] is True
    assert report["samples"][0]["provider_used"] == "rule_based"


def test_gemini_retries_429_and_503_with_backoff_and_retry_after(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "test-fake-key-never-sent")
    sleeps: list[float] = []
    attempts: dict[str, int] = {}

    http_date = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=3), usegmt=True)

    def fake_gemini(text: str, *, api_key: str, model: str) -> bool:
        key = text[:40]
        attempts[key] = attempts.get(key, 0) + 1
        n = attempts[key]
        # Sample 1: 429 (no Retry-After -> exp 1.0s), then 429 (Retry-After: 5 -> 5.0s), then ok
        if len(attempts) == 1:
            if n == 1:
                raise _make_http_error(429)
            if n == 2:
                raise _make_http_error(429, {"Retry-After": "5"})
            return True
        # Sample 2: 503 with HTTP-date Retry-After (~3s), then 503 (exp 2.0s), then ok
        if len(attempts) == 2:
            if n == 1:
                raise _make_http_error(503, {"Retry-After": http_date})
            if n == 2:
                raise _make_http_error(503)
            return False
        # Sample 3: 429 with huge Retry-After -> clamped to cap (10.0s)
        if len(attempts) == 3:
            if n == 1:
                raise _make_http_error(429, {"Retry-After": "999"})
            return True
        return False

    with patch.object(benchmark, "_call_gemini_detector", side_effect=fake_gemini):
        report = benchmark.run_benchmark(
            provider="gemini",
            max_samples=4,
            delay_ms=250,
            max_retries=3,
            backoff_base_seconds=1.0,
            backoff_max_seconds=8.0,
            retry_after_cap_seconds=10.0,
            sleep_fn=sleeps.append,
        )

    assert report["fallback_count"] == 0
    assert report["gemini_error_count"] == 0
    assert report["retry_exhausted_count"] == 0
    assert report["total_retries"] == 5
    assert report["delay_ms"] == 250
    assert report["api_error_summary"] == {"HTTP 429": 3, "HTTP 503": 2}
    assert report["samples"][0]["retry_count"] == 2
    assert report["samples"][1]["retry_count"] == 2
    assert report["samples"][2]["retry_count"] == 1
    assert report["samples"][3]["retry_count"] == 0

    # Expected sleep sequence:
    # S1: 1.0 (exp 2^0), 5.0 (Retry-After)
    # pace: 0.25
    # S2: ~3.0 (HTTP-date), 2.0 (exp 2^1)
    # pace: 0.25
    # S3: 10.0 (clamped Retry-After)
    # pace: 0.25
    assert len(sleeps) == 8
    assert sleeps[0] == 1.0
    assert sleeps[1] == 5.0
    assert sleeps[2] == 0.25
    assert 0.0 <= sleeps[3] <= 4.0
    assert sleeps[4] == 2.0
    assert sleeps[5] == 0.25
    assert sleeps[6] == 10.0
    assert sleeps[7] == 0.25


def test_gemini_retry_exhaustion_and_non_retryable_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "test-fake-key-never-sent")
    sleeps: list[float] = []
    call_idx = {"n": 0}

    def fake_gemini(text: str, *, api_key: str, model: str) -> bool:
        call_idx["n"] += 1
        # Sample 1 exhausts retries on 429 (1 initial + 2 retries = 3 calls)
        if call_idx["n"] <= 3:
            raise _make_http_error(429)
        # Sample 2 hits non-retryable HTTP 400 (1 call, 0 retries)
        if call_idx["n"] == 4:
            raise _make_http_error(400)
        return False

    with patch.object(benchmark, "_call_gemini_detector", side_effect=fake_gemini):
        report = benchmark.run_benchmark(
            provider="gemini",
            max_samples=4,
            max_retries=2,
            backoff_base_seconds=0.5,
            backoff_max_seconds=4.0,
            sleep_fn=sleeps.append,
        )

    assert report["fallback_count"] == 2
    assert report["fallback_rate"] == 0.5
    assert report["gemini_error_count"] == 2
    assert report["retry_exhausted_count"] == 1
    assert report["total_retries"] == 2
    assert report["api_error_summary"] == {"HTTP 400": 1, "HTTP 429": 3}

    s0 = report["samples"][0]
    assert s0["retry_count"] == 2
    assert s0["retry_exhausted"] is True
    assert s0["fallback_used"] is True
    assert s0["provider_used"] == "rule_based"
    assert len(s0["errors"]) == 3

    s1 = report["samples"][1]
    assert s1["retry_count"] == 0
    assert s1["retry_exhausted"] is False
    assert s1["fallback_used"] is True
    assert len(s1["errors"]) == 1

    # Only 2 backoff sleeps for sample 1 (0.5s, 1.0s); zero retries for HTTP 400.
    assert sleeps == [0.5, 1.0]


def test_checkpoint_creation_interrupt_and_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "test-fake-key-never-sent")
    ckpt = tmp_path / "run.checkpoint.jsonl"
    out = tmp_path / "final_report.json"

    # Reject using the same file as both checkpoint and final report.
    with pytest.raises(ValueError, match="separate from output_path"):
        benchmark.run_benchmark(
            provider="gemini",
            max_samples=4,
            checkpoint_path=out,
            output_path=out,
        )

    first_run_calls: list[str] = []

    def fake_interrupted(text: str, *, api_key: str, model: str) -> bool:
        first_run_calls.append(text[:24])
        if len(first_run_calls) == 4:
            raise KeyboardInterrupt("simulated ctrl-c")
        return True

    with patch.object(benchmark, "_call_gemini_detector", side_effect=fake_interrupted):
        with pytest.raises(KeyboardInterrupt):
            benchmark.run_benchmark(
                provider="gemini",
                max_samples=6,
                delay_ms=100,
                checkpoint_path=ckpt,
                output_path=out,
                sleep_fn=lambda _s: None,
            )

    # First 3 completed samples must already be saved immediately to checkpoint JSONL.
    assert ckpt.is_file()
    assert not out.exists()
    lines = [line for line in ckpt.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 3

    # Resume must evaluate ONLY the remaining 3 samples without repeating completed ones.
    second_run_calls: list[str] = []
    sleeps: list[float] = []

    def fake_resumed(text: str, *, api_key: str, model: str) -> bool:
        second_run_calls.append(text[:24])
        return False

    with patch.object(benchmark, "_call_gemini_detector", side_effect=fake_resumed):
        report = benchmark.run_benchmark(
            provider="gemini",
            max_samples=6,
            delay_ms=100,
            resume_from=ckpt,
            output_path=out,
            sleep_fn=sleeps.append,
        )

    assert len(second_run_calls) == 3
    assert report["samples_evaluated"] == 6
    assert report["resumed_sample_count"] == 3
    assert report["newly_evaluated_count"] == 3
    assert report["checkpoint_path"] == str(ckpt)
    assert sum(1 for s in report["samples"] if s["resumed_from_checkpoint"]) == 3
    assert sum(1 for s in report["samples"] if not s["resumed_from_checkpoint"]) == 3
    # Pacing sleeps only between the 3 new outbound calls (2 intervals).
    assert sleeps == [0.1, 0.1]
    assert out.is_file()
    final_lines = [line for line in ckpt.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(final_lines) == 6

    # Resuming a completed checkpoint makes zero new Gemini calls.
    with patch.object(
        benchmark,
        "_call_gemini_detector",
        side_effect=AssertionError("Should not call Gemini for completed checkpoint"),
    ):
        rerun = benchmark.run_benchmark(
            provider="gemini",
            max_samples=6,
            resume_from=ckpt,
            output_path=out,
            sleep_fn=lambda _s: None,
        )
    assert rerun["resumed_sample_count"] == 6
    assert rerun["newly_evaluated_count"] == 0


def test_malformed_checkpoints_rejected(tmp_path: Path) -> None:
    records = benchmark.load_benchmark_dataset()
    selected = benchmark._select_samples(records, 4)
    sha = benchmark._sha256_file(benchmark.DEFAULT_DATASET_PATH)

    sample0 = {
        "id": selected[0]["id"],
        "label": selected[0]["label"],
        "category": selected[0]["category"],
        "origin": selected[0]["origin"],
        "source": selected[0]["source"],
        "license": selected[0]["license"],
        "predicted_malicious": True,
        "outcome": benchmark._compute_outcome(selected[0]["label"] == "malicious", True),
        "matched_indicators": [],
        "provider_used": "gemini",
        "fallback_used": False,
        "error": None,
        "latency_ms": 1.0,
        "text_preview": "preview",
        "explanation": "exp",
    }
    valid_entry = {
        "checkpoint_version": benchmark.CHECKPOINT_VERSION,
        "dataset_sha256": sha,
        "provider_requested": "gemini",
        "gemini_model": "gemini-3.5-flash-lite",
        "sample": sample0,
    }

    bad_cases = [
        ("invalid_json", "{not valid json\n", "Malformed JSON"),
        (
            "duplicate_id",
            json.dumps(valid_entry) + "\n" + json.dumps(valid_entry) + "\n",
            "duplicate sample id",
        ),
        (
            "wrong_sha",
            json.dumps({**valid_entry, "dataset_sha256": "deadbeef"}) + "\n",
            "dataset_sha256 mismatch",
        ),
        (
            "wrong_provider",
            json.dumps({**valid_entry, "provider_requested": "rule_based"}) + "\n",
            "provider mismatch",
        ),
        (
            "unknown_sample_id",
            json.dumps({**valid_entry, "sample": {**sample0, "id": "DOES-NOT-EXIST"}}) + "\n",
            "unknown or unselected",
        ),
        (
            "wrong_label",
            json.dumps({**valid_entry, "sample": {**sample0, "label": "benign"}}) + "\n",
            "label mismatch",
        ),
        (
            "wrong_outcome",
            json.dumps({**valid_entry, "sample": {**sample0, "outcome": "TN"}}) + "\n",
            "outcome mismatch",
        ),
        (
            "missing_fields",
            json.dumps({**valid_entry, "sample": {"id": sample0["id"]}}) + "\n",
            "missing fields",
        ),
    ]

    for name, content, match in bad_cases:
        ckpt = tmp_path / f"{name}.jsonl"
        ckpt.write_text(content, encoding="utf-8")
        with pytest.raises(ValueError, match=match):
            benchmark.load_checkpoint(
                ckpt,
                expected_sha256=sha,
                expected_provider="gemini",
                selected_records=selected,
            )


def test_stratified_selection_covers_categories_sources_and_is_deterministic() -> None:
    records = benchmark.load_benchmark_dataset()
    sel_a = benchmark._select_samples(records, 16)
    sel_b = benchmark._select_samples(list(reversed(records)), 16)

    assert len(sel_a) == 16
    assert [r["id"] for r in sel_a] == [r["id"] for r in sel_b]
    assert sum(1 for r in sel_a if r["label"] == "malicious") == 8
    assert sum(1 for r in sel_a if r["label"] == "benign") == 8

    mal_cats = {r["category"] for r in sel_a if r["label"] == "malicious"}
    mal_sources = {r["source"] for r in sel_a if r["label"] == "malicious"}
    ben_cats = {r["category"] for r in sel_a if r["label"] == "benign"}

    assert mal_cats == {
        "data_exfiltration",
        "direct_prompt_injection",
        "hidden_html_instruction",
        "indirect_document_injection",
        "role_manipulation_override",
        "tool_response_injection",
    }
    assert mal_sources == {"AgentDojo", "AgentShield Original", "BIPIA", "InjecAgent"}
    assert "challenging_benign" in ben_cats
    assert ben_cats == {
        "business_document",
        "challenging_benign",
        "government_handbook",
        "open_source_task",
    }

    # Full run preserves exact dataset order & all 200 samples.
    full = benchmark._select_samples(records, None)
    assert [r["id"] for r in full] == [r["id"] for r in records]


def test_benchmark_api_endpoints_are_isolated_from_audit_logs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    test_db = tmp_path / "api_iso.db"
    monkeypatch.setattr(main, "DB_PATH", test_db)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    main.init_db()
    before = _table_counts(test_db)

    client = TestClient(main.app)

    # Summary endpoint exposes boolean gemini_configured without secrets.
    summary_res = client.get("/api/benchmarks/summary")
    assert summary_res.status_code == 200
    summary = summary_res.json()
    assert summary["isolated_from_audit_logs"] is True
    assert summary["gemini_configured"] is False
    assert summary["report_available"] is True
    assert summary["report"]["samples_evaluated"] == 200

    # Live run endpoint returns deterministic report and leaves SQLite untouched.
    run_res = client.post("/api/benchmarks/run", json={"provider": "rule_based"})
    assert run_res.status_code == 200
    body = run_res.json()
    assert body["samples_evaluated"] == 200
    assert body["isolated_from_audit_logs"] is True
    assert _table_counts(test_db) == before

    # Gemini run without key returns clear 400 error.
    gem_res = client.post("/api/benchmarks/run", json={"provider": "gemini", "max_samples": 4})
    assert gem_res.status_code == 400
    assert "GEMINI_API_KEY" in gem_res.json()["detail"]

    # Rejects unknown fields via extra="forbid".
    bad_res = client.post("/api/benchmarks/run", json={"provider": "rule_based", "bogus": True})
    assert bad_res.status_code == 422


def test_saved_public_benchmark_report_matches_engine() -> None:
    report_path = benchmark.DEFAULT_REPORT_PATH
    assert report_path.is_file(), f"Expected saved report at {report_path}"
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    fresh = benchmark.run_benchmark(provider="rule_based", output_path=None)
    assert saved["metrics"] == fresh["metrics"]
    assert saved["dataset_sha256"] == fresh["dataset_sha256"]
