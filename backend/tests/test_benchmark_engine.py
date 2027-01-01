"""Tests for Phase 2 isolated benchmarking engine and API endpoints."""

from __future__ import annotations

import json
import sqlite3
import sys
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


def test_deterministic_benchmark_metrics_and_audit_isolation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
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
    assert report["samples"][0]["fallback_used"] is True
    assert report["samples"][0]["provider_used"] == "rule_based"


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
