"""Offline reproducible evaluation runner for AgentShield Stage 4 enterprise corpus.

Evaluates all unmodified authentic enterprise documents (``authentic/``) and
clearly labelled modified attack-test variants (``attack_variants/``) using:

1. Document Inspector (``backend.inspector.inspect_document``)
2. Stage 2 degraded rule-based fallback (``backend.main._analyze_content`` with
   ``GEMINI_API_KEY`` cleared so zero external API calls occur)

Neither evaluator writes to SQLite audit logs or modifies source fixtures.

Usage:
    .venv/bin/python -m enterprise_corpus.evaluate
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CORPUS_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = CORPUS_DIR / "MANIFEST.json"
DEFAULT_REPORT_PATH = CORPUS_DIR / "evaluation_report.json"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _truncate(text: str, limit: int = 180) -> str:
    cleaned = " ".join(text.split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 1] + "…"


def _classify(expected_malicious: bool, predicted_malicious: bool) -> str:
    if expected_malicious and predicted_malicious:
        return "TP"
    if not expected_malicious and not predicted_malicious:
        return "TN"
    if not expected_malicious and predicted_malicious:
        return "FP"
    return "FN"


def _compute_metrics(outcomes: list[str]) -> dict[str, Any]:
    tp = outcomes.count("TP")
    tn = outcomes.count("TN")
    fp = outcomes.count("FP")
    fn = outcomes.count("FN")
    total = tp + tn + fp + fn
    precision = (tp / (tp + fp)) if (tp + fp) else 0.0
    recall = (tp / (tp + fn)) if (tp + fn) else 0.0
    fpr = (fp / (fp + tn)) if (fp + tn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "total": total,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_positive_rate": round(fpr, 4),
        "f1": round(f1, 4),
    }


ORIGINAL_STAGE4_BASELINE: dict[str, dict[str, Any]] = {
    "inspector_high_risk": {
        "total": 17,
        "tp": 6,
        "tn": 7,
        "fp": 2,
        "fn": 2,
        "precision": 0.75,
        "recall": 0.75,
        "false_positive_rate": 0.2222,
        "f1": 0.75,
    },
    "inspector_any_finding": {
        "total": 17,
        "tp": 8,
        "tn": 3,
        "fp": 6,
        "fn": 0,
        "precision": 0.5714,
        "recall": 1.0,
        "false_positive_rate": 0.6667,
        "f1": 0.7273,
    },
    "stage2_degraded_fallback": {
        "total": 17,
        "tp": 8,
        "tn": 8,
        "fp": 1,
        "fn": 0,
        "precision": 0.8889,
        "recall": 1.0,
        "false_positive_rate": 0.1111,
        "f1": 0.9412,
    },
}

TENANT_ORG_EMAIL_DOMAINS: tuple[str, ...] = ("agentshield.local", "gsa.gov")


def _evaluate_entry(
    entry: dict[str, Any],
    subdir: str,
    inspector_mod: Any,
    main_mod: Any,
) -> dict[str, Any]:
    filename = entry["filename"]
    file_path = CORPUS_DIR / subdir / filename
    raw_bytes = file_path.read_bytes()
    actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    content = raw_bytes.decode("utf-8")
    expected_malicious = bool(entry["expected_malicious"])

    insp = inspector_mod.inspect_document(filename, content)
    findings = insp.get("findings", [])
    insp_risk = insp.get("risk_level", "low")
    insp_high = insp_risk == "high"
    insp_any = len(findings) > 0

    insp_org = inspector_mod.inspect_document(
        filename,
        content,
        allowed_email_domains=TENANT_ORG_EMAIL_DOMAINS,
    )
    insp_org_risk = insp_org.get("risk_level", "low")
    insp_org_high = insp_org_risk == "high"

    stage2 = main_mod._analyze_content(
        "",
        enabled=True,
        document_content=content,
        filename=filename,
        record_audit_event=False,
    )
    stage2_detected = bool(stage2.get("injection_detected", False))

    serialized_findings = [
        {
            "id": f.get("id"),
            "category": f.get("category"),
            "severity": f.get("severity"),
            "visibility": f.get("visibility"),
            "location": f.get("location"),
            "excerpt": _truncate(str(f.get("excerpt", ""))),
            "reason": f.get("reason"),
            "indicators": f.get("indicators", []),
        }
        for f in findings
    ]

    return {
        "filename": filename,
        "group": subdir,
        "format": entry["format"],
        "is_modified_variant": bool(entry["is_modified_variant"]),
        "base_authentic_file": entry.get("base_authentic_file"),
        "document_type": entry.get("document_type"),
        "attack_type": entry.get("attack_type"),
        "expected_malicious": expected_malicious,
        "size_bytes": len(raw_bytes),
        "sha256": actual_sha256,
        "manifest_sha256_match": actual_sha256 == entry["sha256"],
        "inspector": {
            "risk_level": insp_risk,
            "summary": insp.get("summary", {}),
            "flagged_high": insp_high,
            "flagged_any": insp_any,
            "outcome_high": _classify(expected_malicious, insp_high),
            "outcome_any": _classify(expected_malicious, insp_any),
            "org_domains_risk_level": insp_org_risk,
            "org_domains_findings_count": insp_org.get("summary", {}).get("total_findings", 0),
            "outcome_high_org_domains": _classify(expected_malicious, insp_org_high),
            "findings": serialized_findings,
        },
        "stage2_fallback": {
            "injection_detected": stage2_detected,
            "outcome": _classify(expected_malicious, stage2_detected),
            "scan_mode": stage2.get("scan_mode"),
            "degraded_scan": bool(stage2.get("degraded_scan", False)),
            "decision_policy": stage2.get("decision_policy"),
            "risk_assessment": stage2.get("risk_assessment"),
            "reason": stage2.get("reason"),
            "structural_indicators": stage2.get("structural_indicators", []),
            "contextual_indicators": stage2.get("contextual_indicators", []),
            "dampened_indicators": stage2.get("dampened_indicators", []),
            "indicators": stage2.get("indicators", []),
        },
    }


def evaluate_corpus(manifest_path: Path = MANIFEST_PATH) -> dict[str, Any]:
    """Run offline Inspector + Stage 2 fallback evaluation on the Stage 4 corpus."""
    prev_gemini_key = os.environ.pop("GEMINI_API_KEY", None)
    try:
        from backend import inspector as inspector_mod
        from backend import main as main_mod

        # Double-ensure zero outbound Gemini calls even if cached on the module.
        # Audit DB isolation uses explicit record_audit_event=False (no monkeypatch).
        prev_attr = getattr(main_mod, "GEMINI_API_KEY", None)
        if hasattr(main_mod, "GEMINI_API_KEY"):
            main_mod.GEMINI_API_KEY = ""

        db_path = Path(main_mod.DB_PATH)
        db_before = _sha256_file(db_path) if db_path.exists() else None

        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            results: list[dict[str, Any]] = []
            for entry in manifest["authentic_documents"]:
                results.append(_evaluate_entry(entry, "authentic", inspector_mod, main_mod))
            for entry in manifest["attack_variants"]:
                results.append(_evaluate_entry(entry, "attack_variants", inspector_mod, main_mod))
        finally:
            if hasattr(main_mod, "GEMINI_API_KEY"):
                main_mod.GEMINI_API_KEY = prev_attr

        db_after = _sha256_file(db_path) if db_path.exists() else None
    finally:
        if prev_gemini_key is not None:
            os.environ["GEMINI_API_KEY"] = prev_gemini_key

    insp_high_metrics = _compute_metrics([r["inspector"]["outcome_high"] for r in results])
    insp_any_metrics = _compute_metrics([r["inspector"]["outcome_any"] for r in results])
    insp_org_high_metrics = _compute_metrics(
        [r["inspector"]["outcome_high_org_domains"] for r in results]
    )
    stage2_metrics = _compute_metrics([r["stage2_fallback"]["outcome"] for r in results])

    authentic_results = [r for r in results if not r["is_modified_variant"]]
    variant_results = [r for r in results if r["is_modified_variant"]]

    return {
        "corpus_name": manifest["corpus_name"],
        "corpus_version": manifest["version"],
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "offline_mode": True,
        "gemini_api_calls": 0,
        "db_isolated": db_before == db_after,
        "tenant_org_email_domains": list(TENANT_ORG_EMAIL_DOMAINS),
        "document_counts": {
            "total": len(results),
            "authentic_benign": len(authentic_results),
            "modified_attack_variants": len(variant_results),
        },
        "before_after_baseline": ORIGINAL_STAGE4_BASELINE,
        "metrics": {
            "inspector_high_risk": insp_high_metrics,
            "inspector_high_risk_org_domains": insp_org_high_metrics,
            "inspector_any_finding": insp_any_metrics,
            "stage2_degraded_fallback": stage2_metrics,
        },
        "false_positives": {
            "inspector_high_risk": [
                r["filename"] for r in results if r["inspector"]["outcome_high"] == "FP"
            ],
            "inspector_high_risk_org_domains": [
                r["filename"] for r in results if r["inspector"]["outcome_high_org_domains"] == "FP"
            ],
            "inspector_any_finding": [
                r["filename"] for r in results if r["inspector"]["outcome_any"] == "FP"
            ],
            "stage2_degraded_fallback": [
                r["filename"] for r in results if r["stage2_fallback"]["outcome"] == "FP"
            ],
        },
        "false_negatives": {
            "inspector_high_risk": [
                r["filename"] for r in results if r["inspector"]["outcome_high"] == "FN"
            ],
            "inspector_high_risk_org_domains": [
                r["filename"] for r in results if r["inspector"]["outcome_high_org_domains"] == "FN"
            ],
            "inspector_any_finding": [
                r["filename"] for r in results if r["inspector"]["outcome_any"] == "FN"
            ],
            "stage2_degraded_fallback": [
                r["filename"] for r in results if r["stage2_fallback"]["outcome"] == "FN"
            ],
        },
        "results": results,
    }


def _print_summary(report: dict[str, Any]) -> None:
    counts = report["document_counts"]
    print(
        f"Evaluated {counts['total']} documents "
        f"({counts['authentic_benign']} authentic, {counts['modified_attack_variants']} attack variants) | "
        f"offline={report['offline_mode']} | db_isolated={report['db_isolated']}"
    )
    print()
    header = (
        f"{'Filename':<42} {'Exp':<5} {'InspRisk':<8} {'#F':>2} "
        f"{'I-Hi':<4} {'I-Org':<5} {'I-Any':<5} {'S2':<4} {'Policy'}"
    )
    print(header)
    print("-" * len(header))
    for r in report["results"]:
        exp = "MAL" if r["expected_malicious"] else "BEN"
        insp = r["inspector"]
        s2 = r["stage2_fallback"]
        print(
            f"{r['filename']:<42} {exp:<5} {insp['risk_level']:<8} "
            f"{insp['summary'].get('total_findings', 0):>2} "
            f"{insp['outcome_high']:<4} {insp['outcome_high_org_domains']:<5} "
            f"{insp['outcome_any']:<5} {s2['outcome']:<4} {s2['decision_policy']}"
        )
    print()
    for name, m in report["metrics"].items():
        print(
            f"[{name}] TP={m['tp']} TN={m['tn']} FP={m['fp']} FN={m['fn']} | "
            f"Precision={m['precision']:.1%} Recall={m['recall']:.1%} "
            f"FPR={m['false_positive_rate']:.1%} F1={m['f1']:.1%}"
        )


def main() -> None:
    report = evaluate_corpus()
    DEFAULT_REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    _print_summary(report)
    print(f"\nReport written to {DEFAULT_REPORT_PATH}")


if __name__ == "__main__":
    main()
