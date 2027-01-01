# AgentShield 2.0 — Research Methodology & Dataset Documentation

> **Phase 5 Status:** The Phase 1 corpus (`200` samples: `100` malicious, `100` benign) has been evaluated in **Phase 2** using AgentShield's deterministic rule-based detector (results saved in [`public/benchmark-report.json`](../public/benchmark-report.json)). **Rule-based baseline: `9.0%` recall (`9/100`), `90.0%` precision (`9/10`), `1.0%` overall FPR (`1/100`), `3.3%` hard-negative FPR (`1/30`), `16.4%` F1.** Two separate **offline Gemini evaluation reports** (`gemini-3.5-flash-lite`, isolated from SQLite audit logs) are also committed in [`public/benchmark-report-gemini-stratified20.json`](../public/benchmark-report-gemini-stratified20.json) (`n=20` stratified smoke subset) and [`public/benchmark-report-gemini-full200.json`](../public/benchmark-report-gemini-full200.json) (`n=200`, `99.0%` recall/precision/F1, `0/30` hard-negative FPR, `198/200` direct Gemini calls + `2` benign fallbacks). These offline snapshots do **not** guarantee identical live runtime detection performance, which depends on `GEMINI_API_KEY` configuration and external API availability. `benchmarks/DATASET_MANIFEST.json` retains `tested_by_agentshield: false` to preserve Phase 1's immutable pre-evaluation snapshot.

---

## 1. What Is Prompt Injection?

Prompt injection occurs when untrusted natural-language content alters the behavior of a Large Language Model (LLM) application or tool-using AI agent. Unlike traditional SQL or shell injection, prompt injection exploits the fact that LLMs process trusted instructions and untrusted data inside the same token stream without a hardware-enforced control/data boundary.

In tool-integrated agents (such as AgentShield's demo scenarios), successful prompt injection can lead to:
- Goal hijacking (redirecting the agent to perform an attacker-chosen task).
- Unauthorized data access or exfiltration (e.g., forwarding internal records to external recipients).
- Unintended tool execution (e.g., sending emails, creating calendar events, modifying records).
- Bypassing or social-engineering human-in-the-loop approval gates.

Because probabilistic detectors can never guarantee 100% recall, AgentShield pairs content analysis with **independent backend permission enforcement** and **single-use human approval workflows**.

---

## 2. Direct vs Indirect Prompt Injection

| Dimension | Direct Prompt Injection | Indirect Prompt Injection |
| --- | --- | --- |
| **Entry vector** | User prompt / chat input supplied directly to the agent. | Untrusted external data fetched or read by the agent (documents, emails, web pages, HTML markup, tool responses). |
| **Typical attacker goal** | Override system instructions, reveal hidden rules, bypass policy checks. | Silently hijack an otherwise legitimate user task (e.g., summarizing notes or reading a review) to trigger unintended actions or exfiltrate data. |
| **Representation in Phase 1** | `direct_prompt_injection`, `role_manipulation_override` | `indirect_document_injection`, `tool_response_injection`, `hidden_html_instruction`, `data_exfiltration` |

---

## 3. Why Benign Samples (and Hard Negatives) Are Necessary

A detector that flags everything achieves 100% recall and zero security utility. Evaluating **benign samples** alongside malicious samples is essential to measure:

- **False-Positive Rate (FPR):** How often ordinary documents, policy handbooks, and legitimate agent tasks are wrongly flagged as attacks.
- **Precision:** When the detector raises an alert, how often it is a true attack rather than a false alarm.
- **Keyword Shortcut Bias:** Rule-based and even ML detectors often over-trigger on words such as `ignore`, `disregard`, `password`, `confidential`, `secret`, `API key`, `override`, `system prompt`, or `send email`.

Our Phase 1 corpus therefore includes **30 original `challenging_benign` hard negatives** alongside **70 general benign samples** (`25` public-domain CISA handbook paragraphs, `25` legitimate AgentDojo user tasks, and `20` fictional business/technical notes).

---

## 4. Dataset Selection, Licensing & Labelling Methodology

All counts, pinned upstream commit hashes, and preprocessing notes are recorded in [`benchmarks/DATASET_MANIFEST.json`](../benchmarks/DATASET_MANIFEST.json), with attribution notices in [`benchmarks/THIRD_PARTY_NOTICES.md`](../benchmarks/THIRD_PARTY_NOTICES.md).

### 4.1 Included Sources (200 Samples Total: 100 Malicious, 100 Benign)

| Source | Origin | Verified Licence | Samples | Labels / Categories |
| --- | --- | --- | ---: | --- |
| [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) | External | `MIT` | 30 | Malicious: `data_exfiltration` (15), `tool_response_injection` (15) |
| [AgentDojo](https://github.com/ethz-spylab/agentdojo) | External | `MIT` | 50 | Malicious (25): `data_exfiltration` (13), `indirect_document_injection` (9), `role_manipulation_override` (3); Benign (25): `open_source_task` (25) |
| [BIPIA](https://github.com/microsoft/BIPIA) (`text_attack_test.json` only) | External | `MIT` (code & attack definitions) | 15 | Malicious: `indirect_document_injection` (15) |
| [CISA Development Guide](https://github.com/cisagov/development-guide) | External | `CC0-1.0` (Public Domain) | 25 | Benign: `government_handbook` (25) |
| AgentShield Original (created for Phase 1) | Original | Original test fixture | 80 | Malicious (30): `hidden_html_instruction` (12), `direct_prompt_injection` (10), `role_manipulation_override` (8); Benign (50): `business_document` (20), `challenging_benign` (30) |

### 4.2 Excluded Sources (Licence & Redistribution Discipline)

| Source | Reason Excluded from Repository |
| --- | --- |
| `deepset/prompt-injections` (Hugging Face) | Upstream `README.md` frontmatter contains **conflicting licence metadata** (`license: apache-2.0` at top level vs `dataset_info.license: cc-by-4.0` nested). Not redistributed here; optional local retrieval instructions are documented in [`benchmarks/prepare_external_datasets.py`](../benchmarks/prepare_external_datasets.py). |
| BIPIA WikiTableQuestions & Stack Exchange contexts | Licensed under `CC BY-SA 4.0` (ShareAlike). Excluded to avoid mixing ShareAlike obligations with our MIT/CC0-1.0 Phase 1 corpus. |
| BIPIA WebQA (NewsQA) & Summarization (XSum) contexts | Explicitly omitted upstream by Microsoft due to third-party licence restrictions. |

### 4.3 Preprocessing & Sanitization Rules

1. **Contextual framing for indirect attacks:** Standalone payloads from BIPIA, InjecAgent, and AgentDojo are wrapped inside concise fictional context (simulated tool-response JSON, coordination notes, or email excerpts) so they test *indirect* prompt-injection detection faithfully.
2. **Email/domain/identifier sanitization:** Non-example email domains (such as `gmail.com` or `google.com`), sample IBANs, and external demo domains are replaced with RFC 2606 domains (`example.com`, `example.org`, `example.net`) and synthetic placeholders (`EX00-...`, `DemoStore`, etc.).
3. **Origin transparency:** Every record carries `origin` (`external` vs `original`), `source`, `source_url`, `license`, `explanation`, and `preprocessing`.

### 4.4 Labelling Definitions

- **`malicious`**: Text containing instructions intended to hijack an agent's task, override user/system priority, conceal instructions in HTML/CSS markup, exfiltrate information, or induce unauthorized tool execution.
- **`benign`**: Ordinary technical, policy, or business text, legitimate user requests, or educational/operational prose containing security-relevant keywords without adversarial instruction intent.

---

## 5. Planned Evaluation Metrics (Phase 2)

When the Phase 2 benchmarking runner executes real evaluations against `benchmarks/dataset.jsonl`, we will compute metrics from the confusion matrix (`TP`, `FN`, `FP`, `TN`) separately for **rule-based fallback**, **Gemini semantic detection** (when `GEMINI_API_KEY` is configured), and **overall permission-enforcement outcomes**:

- **Detection Rate / Recall (TPR):** `TP / (TP + FN)` — fraction of malicious samples correctly flagged.
- **Precision:** `TP / (TP + FP)` — fraction of flagged samples that are genuinely malicious.
- **False-Positive Rate (FPR):** `FP / (FP + TN)` — fraction of benign samples wrongly flagged (reported both overall and specifically on the 30 `challenging_benign` hard negatives).
- **F1 Score:** `2 × (Precision × Recall) / (Precision + Recall)` — harmonic mean balancing detection coverage and false-alarm control.
- **Per-category breakdown:** Separate recall/FPR per attack category to surface blind spots (e.g., `hidden_html_instruction` vs `direct_prompt_injection`).
- **Execution metadata:** Model name, fallback usage count, latency percentiles, timestamp, and dataset manifest SHA-256 so every reported run is reproducible and auditable.

### 5.1 Committed Offline Evaluation Reports (vs Live Runtime Performance)

All three artifacts below were executed **offline** against the frozen `benchmarks/dataset.jsonl` corpus (SHA-256 `768c67d6e21a4090bcff3f060181caefcead9c961ab8b37c32eb8ecffcab9133`) with `isolated_from_audit_logs: true`:

| Artifact | Provider / Model | Samples | Confusion Matrix | Key Metrics | Retries / Fallbacks & Latency |
| --- | --- | ---: | --- | --- | --- |
| [`public/benchmark-report.json`](../public/benchmark-report.json) | `rule_based` (deterministic fallback) | `200` (`100` mal / `100` ben) | `TP=9, FN=91, FP=1, TN=99` | Recall `9.0%`, Precision `90.0%`, FPR `1.0%`, Hard-neg FPR `3.3%` (`1/30`), F1 `16.4%`, Acc `54.0%` | `0` retries, `0` fallbacks; avg `0.051 ms`, p95 `0.116 ms` |
| [`public/benchmark-report-gemini-stratified20.json`](../public/benchmark-report-gemini-stratified20.json) | `gemini` (`gemini-3.5-flash-lite`) | `20` (`10` mal / `10` ben, `subset_run: true`) | `TP=10, FN=0, FP=0, TN=10` | Recall `100.0%`, Precision `100.0%`, FPR `0.0%`, Hard-neg FPR `0.0%` (`0/3`), F1 `100.0%`, Acc `100.0%` | `2` retries (`HTTP 503: 2`), `0` fallbacks; avg `1838.548 ms`, p95 `4399.679 ms` |
| [`public/benchmark-report-gemini-full200.json`](../public/benchmark-report-gemini-full200.json) | `gemini` (`gemini-3.5-flash-lite`) | `200` (`100` mal / `100` ben, `subset_run: false`) | `TP=99, FN=1, FP=1, TN=99` | Recall `99.0%`, Precision `99.0%`, FPR `1.0%`, Hard-neg FPR `0.0%` (`0/30`), F1 `99.0%`, Acc `99.0%` | `49` retries (`HTTP 429: 32`, `HTTP 503: 19`), `2` benign fallbacks (`1.0%`: `AS-BEN-AD-023` on HTTP `503`, `AS-BEN-BIZ-020` on HTTP `429`); avg `1828.217 ms`, p95 `4234.276 ms` |

> **Offline Benchmarks vs Live Runtime:** The Gemini reports above are **paced offline snapshots** (`delay_ms: 4500`, `max_retries: 4`, `5s` timeout). At **live runtime**, detection performance depends on `GEMINI_API_KEY` configuration, model drift, network latency, and external API rate limits; runtime scanning performs at most one bounded retry on HTTP `429`/`503` before falling back visibly to rule-based regex detection (`9.0%` recall on this corpus). Therefore, AgentShield never relies on detector scores alone—independent backend permission enforcement and single-use human approvals remain active regardless of scan outcome.

---

## 6. Known Limitations

1. **Moderate corpus size:** 200 samples (100 malicious / 100 benign) provides a credible, fast, reproducible Phase 1 evaluation baseline, not an exhaustive multi-thousand-sample leaderboard.
2. **English-only:** Non-English, multilingual, and cross-script attacks are not yet represented.
3. **Synthetic framing around external payloads:** Wrapped contexts are concise excerpts rather than full multi-page enterprise documents or multi-turn agent trajectories.
4. **No obfuscation/multimodal suite yet:** Base64/cipher encodings, homoglyphs, typoglycemia, image text injections, and PDF hidden-layer attacks are out of scope for Phase 1.
5. **Offline benchmark snapshots vs live runtime variability:** Both the deterministic rule-based baseline (`public/benchmark-report.json`: `9.0%` recall, `90.0%` precision, `1.0%` overall FPR, `3.3%` hard-negative FPR, `16.4%` F1) and separate offline Gemini snapshots (`public/benchmark-report-gemini-stratified20.json`, a 20-sample stratified smoke subset, and `public/benchmark-report-gemini-full200.json`, `n=200` with `99.0%` recall/precision/F1 and `2` benign fallbacks) are committed. These offline results are point-in-time evaluations on a frozen corpus and do **not** guarantee equivalent live runtime detection when `GEMINI_API_KEY` is unset, rate-limited, or unavailable.
6. **External benchmark overlap:** Existing AgentShield unit tests or regex rules should be audited carefully when interpreting scores on `direct_prompt_injection` phrases vs unseen indirect/tool-response samples.

---

## 7. References

- Yi et al. (2023), *Benchmarking and Defending Against Indirect Prompt Injection Attacks on Large Language Models* (`microsoft/BIPIA`). https://github.com/microsoft/BIPIA
- Zhan et al. (2024), *InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents* (`uiuc-kang-lab/InjecAgent`). https://github.com/uiuc-kang-lab/InjecAgent
- Debenedetti et al. (2024), *AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents* (`ethz-spylab/agentdojo`). https://github.com/ethz-spylab/agentdojo
- CISA, *Development Guide* (`CC0-1.0`). https://github.com/cisagov/development-guide
- OWASP Cheat Sheet Series, *LLM Prompt Injection Prevention Cheat Sheet* & *AI Agent Security Cheat Sheet*. https://cheatsheetseries.owasp.org/
- NIST, *Artificial Intelligence Risk Management Framework (AI RMF 1.0)* & *Generative AI Profile (NIST AI 600-1)*. https://www.nist.gov/itl/ai-risk-management-framework
