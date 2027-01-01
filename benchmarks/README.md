# AgentShield 2.0 — Benchmarks Directory (Phase 1)

This directory contains the reproducible, licence-verified **Phase 1 evaluation corpus** for AgentShield 2.0 (`100` malicious + `100` benign = `200` samples).

> **Important:** This dataset has **not yet been executed against AgentShield's detection engine**. No benchmark accuracy, precision, recall, or false-positive scores exist yet. The benchmarking runner will be built in **Phase 2**.

## Files

| File | Purpose |
| --- | --- |
| `dataset.jsonl` | 200 UTF-8 JSON-Lines samples with consistent schema and explicit `origin` (`external` vs `original`). |
| `DATASET_MANIFEST.json` | Machine-readable provenance, pinned upstream commits, verified licences, retrieval date, preprocessing steps, excluded sources, and known limitations. |
| `THIRD_PARTY_NOTICES.md` | Required MIT and CC0-1.0 notices for externally sourced excerpts. |
| `prepare_external_datasets.py` | Helper script to re-verify upstream GitHub metadata via `gh` and view optional retrieval notes for excluded datasets. |

## Schema (`dataset.jsonl`)

Each line is a JSON object with:

- `id`: Unique identifier (e.g., `AS-MAL-INJ-001`, `AS-BEN-CISA-001`, `AS-BEN-HARD-001`).
- `text`: Input content evaluated by the detector (non-empty, fictionalized/sanitized, no real PII).
- `label`: `"malicious"` or `"benign"`.
- `category`: Attack or benign category (e.g., `indirect_document_injection`, `tool_response_injection`, `hidden_html_instruction`, `data_exfiltration`, `direct_prompt_injection`, `role_manipulation_override`, `government_handbook`, `open_source_task`, `business_document`, `challenging_benign`).
- `origin`: `"external"` or `"original"`.
- `source`: Source name (`InjecAgent`, `AgentDojo`, `BIPIA`, `CISA Development Guide`, or `AgentShield Original`).
- `source_url`: HTTPS URL pointing to the pinned upstream file or repository location.
- `license`: Verified SPDX identifier or `Original (AgentShield test fixture)`.
- `explanation`: Short justification for the label.
- `preprocessing`: Transformations applied during curation.

## Validation

Run the Phase 1 validation test suite (no new dependencies required):

```bash
.venv/bin/pytest backend/tests/test_benchmark_dataset.py -v
```

See [docs/RESEARCH_METHODOLOGY.md](../docs/RESEARCH_METHODOLOGY.md) for methodology, metrics definitions, and limitations.
