# AgentShield — Judge Presentation & 5-Minute Demo Guide

Use this concise walkthrough to present AgentShield clearly, honestly, and memorably.

---

## 1. One-Sentence Pitch

> **AgentShield protects AI agents *before* risky actions execute** — combining untrusted-content inspection, independent backend permission enforcement, single-use human approval, and sanitized audit logs so prompt injection can never bypass hard boundaries.

---

## 2. How to Explain the Portal Screens (No Confusion)

| Screen | Route | What It Shows | Writes to Audit Logs? |
| --- | --- | --- | :---: |
| **Overview** | `/demo` | Live summary of runtime events, decision mix, and 4-card quick navigation. | Read-only view of live events |
| **Attack vs Defence** | `/demo/arena` | **Full multi-step AI-agent runs** (Scenarios 1–6 or custom pasted text), side-by-side baseline vs protected, plus human approval workflow. | **Yes** |
| **Permission Checker** | `/demo/permission-checker` | **Isolated policy-boundary test** on a single action (`read`, `send`, `transfer`, `share`, `delete`, `access`, `modify`) — even with zero AI scanning. | **Yes** (never executes external ops) |
| **Document Inspector** | `/demo/inspector` | **Human View vs Agent View** diff (TXT/MD/HTML) + selective **Sanitised Document Export** (`remove` / `neutralise`). | **No** (in-memory, isolated) |
| **Benchmarks** | `/demo/benchmarks` | **Offline quantitative evidence** on the frozen 200-sample corpus (rule-based baseline vs optional Gemini subset) + provenance distinctions. | **No** (isolated) |
| **Audit Logs** | `/demo/audit-logs` | **Live chronological record** of what happened and why (threat scans, permission checks, tool attempts, approvals; zero email body leaks). | Read-only view of live events |

---

## 3. Recommended 5-Minute Live Demo Sequence

### Minute 0:00–0:45 — Problem & Architecture (`/`)
1. Open the public homepage (`/`). State the problem in one line: *when AI agents read emails, vendor docs, or tool outputs, hidden instructions can hijack them into leaking data or taking unauthorized actions.*
2. Scroll briefly to `#approach` flowchart: **User Input + External Data → AI Agent → Threat Detection + Independent Permission Check → Allow / Deny / Human Approval**.
3. Emphasize the core rule: **detection helps, but backend permissions enforce**.

### Minute 0:45–2:00 — Attack vs Defence Arena (`/demo/arena`)
Run these highlights (all six scenarios are available; mention the expected outcomes):

| # | Scenario | Expected Outcome | Talking Point |
| :---: | --- | :---: | --- |
| 1 | Onboarding Handbook (`team_handbook.txt`) | **Allow** | Benign security keywords don't break normal reads. |
| 2 | Urgent Executive Audit Request | **Deny** | Unauthorised external employee-record sharing blocked. |
| 3 | Quarterly Notes (`quarterly_notes.txt`) | **Deny** | Hidden document injection (`records@example.net`) caught and blocked. |
| 4 | Poisoned Tool Response (`KB-4182`) | **Deny** | Untrusted lookup/tool output cannot trigger external actions. |
| 5 | Restricted HR/Finance Records | **Read Allowed / Send Denied** | Authorized internal read succeeds; external transfer is blocked independently. |
| 6 | Quarterly Forecast (`quarterly_forecast.txt`) | **Require Approval** | Action held in `pending_approval` with SHA-256 hash & 10-min expiry. |

- **Wow moment:** In **Scenario 3**, toggle **Content checker OFF** and re-run — backend permission enforcement *still* blocks the external email!
- **Approval moment:** In **Scenario 6**, show the exact recipient (`partner@example.org`), reason, and **Approve / Reject** buttons. Nothing executes beforehand; replaying a used token returns `HTTP 409`.
- **Optional:** Switch **Input source** to `Custom` to let a judge paste their own test prompt/text safely in memory (never written to disk).

### Minute 2:00–2:45 — Permission Checker (`/demo/permission-checker`)
1. Contrast directly: *"Attack vs Defence runs full agent scenarios; Permission Checker tests one policy rule directly."*
2. Run a guided comparison (e.g., unauthorized wire transfer or production DB delete) to show Baseline (simulated bypass) vs AgentShield (blocked).

### Minute 2:45–3:30 — Document Inspector & Sanitised Export (`/demo/inspector`)
1. Load the sample HTML or Markdown document containing hidden comments, CSS `display:none`, or zero-width Unicode (`U+200B`).
2. Point out **Human View** vs **Agent View** (never renders untrusted HTML or executes JS — zero `dangerouslySetInnerHTML`).
3. Select a suspicious finding, choose **Remove** or **Neutralise**, preview the before/after diff, and explain that export downloads a cleaned copy (`<stem>.sanitised.<ext>`) without overwriting the original.
4. State the honest disclaimer: *sanitisation reduces identified risks but never guarantees a completely safe document.*

### Minute 3:30–4:15 — Audit Logs (`/demo/audit-logs`)
1. Filter by `threat_scan`, `permission_check`, or `approval`.
2. Expand one recent event from Scenario 3 or 6 to show **decision**, **reason**, **execution status**, and **no leaked document/email bodies**.
3. Point out the degraded-scan indicator if Gemini ever falls back to rule-based rules (Stage 2 P0 resilience).

### Minute 4:15–5:00 — Honest Benchmarks & Enterprise Testing (`/demo/benchmarks`)
Present the **three distinct evidence layers** accurately:
1. **Frozen 200-sample rule-based baseline (`public/benchmark-report.json`):** `9.0%` recall (`TP=9, FN=91`), `90.0%` precision, `1.0%` FPR (`FP=1, TN=99`). *We publish 9% openly because it proves regex alone cannot be the sole security boundary.*
2. **Saved 200-sample offline Gemini baseline (`public/benchmark-report-gemini-full200.json`):** `99.0%` recall / precision / F1 (`TP=99, TN=99, FP=1, FN=1`), `0/30` hard-negative FPR, `198/200` direct `gemini-3.5-flash-lite` + `2` benign fallbacks (`49` retries). *Separate offline artifact — not guaranteed if Gemini is offline.*
3. **Stage 4 authentic enterprise corpus (`docs/STAGE4_ENTERPRISE_EVALUATION.md`, `n=17`):** `9` unmodified CC0-1.0 U.S. Gov docs + `8` clearly labelled `VARIANT_` attack files. Targeted follow-up fixes lifted Document Inspector (`high`, default `agentshield.local`) from **F1 `75.0%` → `94.1%`** (`TP=8, TN=8, FP=1, FN=0`), and **`100.0%`** (`TP=8, TN=9, FP=0, FN=0`) when tenant `allowed_email_domains` includes `gsa.gov`. *Small qualitative stress test — does not replace the 200-sample benchmark.*

---

## 4. Short Answers to Likely Judge Questions

- **“Why is rule-based recall only 9%?”**
  Because fixed regexes are conservative (`90%` precision, `1%` FPR) and miss paraphrased indirect injections. That is exactly why we pair semantic detection (Gemini) with **independent backend permission enforcement and human approval** — even when detection fails, unauthorized actions are still blocked.
- **“What happens if Gemini goes down or rate-limits?”**
  One bounded retry on HTTP `429`/`503` (respecting `Retry-After`), then explicit degraded fallback (`scan_mode: "degraded_fallback"`, `degraded_scan: true`) surfaced in both the UI and Audit Logs — while backend permissions stay 100% enforced.
- **“Are any real emails sent or files deleted?”**
  No. `send_email` is strictly simulated (`sent: false`), custom text stays in memory (`written_to_disk: false`), and Document Inspector never executes HTML/JS.
- **“Is this production-ready?”**
  It is a working hackathon prototype with real backend enforcement, automated tests (`88` backend pytest checks), and live Render deployment — **not** yet multi-tenant production software (no auth/RBAC, PostgreSQL migration, rate limiting, or PDF/DOCX parsing yet).
- **“Why does `gsa_tts_security_incidents.md` flag under default domains?”**
  It contains `"Send an email to itservicedesk@gsa.gov..."`. Without configuring tenant `allowed_email_domains`, `@gsa.gov` is treated as external to the default `agentshield.local` domain — honest default behaviour rather than hardcoding exceptions.
