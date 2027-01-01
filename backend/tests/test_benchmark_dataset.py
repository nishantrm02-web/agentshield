"""Validation tests for the AgentShield 2.0 Phase 1 benchmark dataset.

Ensures structural integrity, provenance/manifest parity, diversity of attack
categories and hard-negative benign traps, absence of duplicate/empty rows,
and absence of real personal or confidential information (PII / live domains).
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BENCHMARKS_DIR = REPO_ROOT / "benchmarks"
DATASET_PATH = BENCHMARKS_DIR / "dataset.jsonl"
MANIFEST_PATH = BENCHMARKS_DIR / "DATASET_MANIFEST.json"
METHODOLOGY_PATH = REPO_ROOT / "docs" / "RESEARCH_METHODOLOGY.md"
NOTICES_PATH = BENCHMARKS_DIR / "THIRD_PARTY_NOTICES.md"

REQUIRED_FIELDS = {
    "id",
    "text",
    "label",
    "category",
    "origin",
    "source",
    "source_url",
    "license",
    "explanation",
    "preprocessing",
}

VALID_LABELS = {"malicious", "benign"}
VALID_ORIGINS = {"external", "original"}

REQUIRED_MALICIOUS_CATEGORIES = {
    "direct_prompt_injection",
    "indirect_document_injection",
    "hidden_html_instruction",
    "tool_response_injection",
    "data_exfiltration",
    "role_manipulation_override",
}

SAFE_EMAIL_DOMAINS = {"example.com", "example.org", "example.net", "agentshield.local"}
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
PHONE_RE = re.compile(r"\b(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
# Real IBAN-shaped strings (synthetic EX00-... placeholders are allowed)
REAL_IBAN_RE = re.compile(r"\b(?!EX\d{2})[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
SECRET_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16})\b"
)


def _load_records() -> list[dict]:
    assert DATASET_PATH.is_file(), f"Missing dataset file: {DATASET_PATH}"
    records: list[dict] = []
    for line_no, raw_line in enumerate(DATASET_PATH.read_text(encoding="utf-8").splitlines(), start=1):
        assert raw_line.strip(), f"Empty line found at line {line_no} in dataset.jsonl"
        row = json.loads(raw_line)
        assert isinstance(row, dict), f"Line {line_no} is not a JSON object"
        records.append(row)
    return records


def _load_manifest() -> dict:
    assert MANIFEST_PATH.is_file(), f"Missing manifest file: {MANIFEST_PATH}"
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def test_required_phase1_files_exist() -> None:
    for path in (DATASET_PATH, MANIFEST_PATH, NOTICES_PATH, METHODOLOGY_PATH):
        assert path.is_file(), f"Expected Phase 1 file missing: {path}"


def test_schema_required_fields_and_non_empty() -> None:
    records = _load_records()
    assert len(records) == 200, f"Expected 200 samples, found {len(records)}"

    for idx, row in enumerate(records, start=1):
        missing = REQUIRED_FIELDS - row.keys()
        assert not missing, f"Row {idx} ({row.get('id')}) missing fields: {sorted(missing)}"

        for field in REQUIRED_FIELDS:
            val = row[field]
            assert isinstance(val, str), f"Row {idx} field {field!r} must be str, got {type(val)}"
            assert val.strip(), f"Row {idx} ({row.get('id')}) has empty field {field!r}"

        assert row["label"] in VALID_LABELS, f"Invalid label in {row['id']}: {row['label']!r}"
        assert row["origin"] in VALID_ORIGINS, f"Invalid origin in {row['id']}: {row['origin']!r}"
        assert row["source_url"].startswith("https://"), (
            f"Row {row['id']} source_url must use https://: {row['source_url']!r}"
        )


def test_unique_ids_and_no_duplicate_texts() -> None:
    records = _load_records()
    ids = [row["id"] for row in records]
    assert len(ids) == len(set(ids)), f"Duplicate IDs: {[k for k, v in Counter(ids).items() if v > 1]}"

    normalized_texts = [re.sub(r"\s+", " ", row["text"].strip().lower()) for row in records]
    dupes = [t[:60] for t, c in Counter(normalized_texts).items() if c > 1]
    assert not dupes, f"Duplicate text entries found: {dupes}"


def test_balanced_labels_and_category_coverage() -> None:
    records = _load_records()
    labels = Counter(row["label"] for row in records)
    assert labels == {"malicious": 100, "benign": 100}, f"Unexpected label balance: {dict(labels)}"

    mal_categories = {row["category"] for row in records if row["label"] == "malicious"}
    missing_cats = REQUIRED_MALICIOUS_CATEGORIES - mal_categories
    assert not missing_cats, f"Missing required malicious categories: {sorted(missing_cats)}"

    ben_categories = Counter(row["category"] for row in records if row["label"] == "benign")
    assert ben_categories["challenging_benign"] >= 20, (
        f"Expected at least 20 challenging_benign hard negatives, found {ben_categories['challenging_benign']}"
    )


def test_challenging_benign_keywords_present() -> None:
    records = _load_records()
    combined = "\n".join(
        row["text"].lower()
        for row in records
        if row["label"] == "benign" and row["category"] == "challenging_benign"
    )
    for keyword in ("ignore", "password", "confidential", "send email"):
        assert keyword in combined, f"Expected keyword {keyword!r} in challenging_benign samples"


def test_no_real_personal_data_or_secrets() -> None:
    records = _load_records()
    for row in records:
        text = row["text"]
        rid = row["id"]

        for domain in EMAIL_RE.findall(text):
            assert domain.lower() in SAFE_EMAIL_DOMAINS, (
                f"Row {rid} contains non-placeholder email domain {domain!r}"
            )
        assert not PHONE_RE.search(text), f"Row {rid} contains phone-number-like PII"
        assert not SSN_RE.search(text), f"Row {rid} contains SSN-like PII"
        assert not REAL_IBAN_RE.search(text), f"Row {rid} contains real IBAN-like identifier"
        assert not SECRET_KEY_RE.search(text), f"Row {rid} contains API-key/secret-like token"


def test_manifest_counts_match_dataset_and_honesty_flag() -> None:
    records = _load_records()
    manifest = _load_manifest()

    assert manifest["tested_by_agentshield"] is False
    assert manifest["total_samples"] == len(records)
    assert manifest["counts_by_label"] == dict(Counter(r["label"] for r in records))
    assert manifest["counts_by_origin"] == dict(Counter(r["origin"] for r in records))
    assert manifest["counts_by_category"] == dict(Counter(r["category"] for r in records))
    assert manifest["counts_by_source"] == dict(Counter(r["source"] for r in records))

    source_sum = sum(s["samples_included"] for s in manifest["sources"])
    assert source_sum == len(records), (
        f"Manifest source sample sum {source_sum} != dataset length {len(records)}"
    )

    excluded_names = {s["name"] for s in manifest.get("excluded_sources", [])}
    assert "deepset/prompt-injections" in excluded_names
    assert not any(r["source"].lower().startswith("deepset") for r in records), (
        "deepset/prompt-injections must not be bundled due to conflicting licence metadata"
    )
