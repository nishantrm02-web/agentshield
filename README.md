<div align="center">
  <img src="public/media/agentshield-logo-darktext.png" alt="AgentShield Logo" width="220" />

  <h1>AgentShield – AI Agent Security and Runtime Protection Platform</h1>

  <p><strong>A checkpoint for the agent era — Trust the work. Verify the action.</strong></p>

  <p>
    An interactive, local-first security checkpoint that sits between an AI agent workflow and its tools—inspecting untrusted content, enforcing backend permission boundaries, gating sensitive actions behind single-use human approval, and recording sanitized audit events.
  </p>

  <p>
    <strong>Live Application:</strong>
    <a href="https://agentshield-frontend-vfnm.onrender.com/">https://agentshield-frontend-vfnm.onrender.com/</a>
  </p>

  <p>
    <a href="#screenshots--application-walkthrough">Screenshots</a> ·
    <a href="#5-system-architecture">Architecture</a> ·
    <a href="#4-key-features">Features</a> ·
    <a href="#9-installation-and-local-setup">Setup</a> ·
    <a href="#10-api-documentation">API Docs</a> ·
    <a href="#11-demonstration-guide">Demo Guide</a> ·
    <a href="#12-testing-and-verification">Testing</a>
  </p>
</div>

---

> **Simulation Notice:** AgentShield is a local-first security demonstration platform built with fictional data (`Harborline Demo Systems`). All outbound actions—including emails (`send_email`), research lookups (`lookup_notes`), financial transfer evaluations (`transfer`), and production deletion evaluations (`delete`)—are **simulated only**. No real emails are ever sent (no SMTP or network delivery), no funds are moved, and no production resources are deleted.

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Problem Statement](#2-problem-statement)
3. [Proposed Solution](#3-proposed-solution)
4. [Key Features](#4-key-features)
   - [Screenshots & Application Walkthrough](#screenshots--application-walkthrough)
5. [System Architecture](#5-system-architecture)
6. [Technology Stack](#6-technology-stack)
7. [Security Design](#7-security-design)
8. [Project Structure](#8-project-structure)
9. [Installation and Local Setup](#9-installation-and-local-setup)
10. [API Documentation](#10-api-documentation)
11. [Demonstration Guide](#11-demonstration-guide)
12. [Testing and Verification](#12-testing-and-verification)
13. [Deployment](#13-deployment)
14. [Screenshots and Demonstration](#14-screenshots-and-demonstration)
15. [Team and Contributions](#15-team-and-contributions)
16. [Future Scope](#16-future-scope)
17. [AgentShield 2.0 Upgrade (Phases 1–4)](#17-agentshield-20-upgrade-phases-14)
18. [Conclusion](#18-conclusion)

---

## 1. Introduction

**AgentShield** is a full-stack AI agent security and runtime protection prototype developed by **Team Latented**. It pairs a React/TypeScript interactive portal with a FastAPI/SQLite enforcement backend to demonstrate how autonomous AI agent tool calls can be inspected, bounded, approved, and audited before execution.

As AI agents move from answering text prompts to reading files, querying external notes, and triggering side-effecting tools, prompt-level instructions alone are no longer sufficient to keep them safe. An agent that ingests untrusted documents or tool responses can be redirected into performing unauthorized actions. AgentShield demonstrates a **defense-in-depth runtime checkpoint** where independent backend policy rules remain active even if content-based prompt-injection scanning is disabled or unavailable.

> **Security Guarantee Disclaimer:** AgentShield does **not** claim complete protection against all AI-agent attacks. It is a scoped demonstration of deterministic tool boundaries, structured threat scanning with fallback, single-use human approvals, and audit logging. Known limitations are documented explicitly in [Section 7.7](#77-actual-implementation-limitations).

---

## 2. Problem Statement

Autonomous AI agents combine untrusted external input with real execution capabilities. Without runtime controls at the tool boundary, they face several core security risks:

| Risk | Description | How It Appears in Practice |
| :--- | :--- | :--- |
| **Prompt Injection** | Untrusted text in user prompts, internal documents, or tool responses overrides the agent's intended task. | Hidden instructions inside planning notes or research lookup output directing the agent to exfiltrate records. |
| **Unauthorized Tool Execution** | Agents invoke tools or supply arguments outside their intended scope (e.g., path traversal, arbitrary search queries, unregistered actions). | Attempting to read `..\README.md` or execute `transfer` / `delete` actions that are not part of a reporting or coding agent's allowed toolset. |
| **Sensitive Information Exposure** | Confidential documents or internal data are routed to unapproved external recipients or leaked into application logs. | Sending restricted employee records to `records@example.net`, or persisting raw email bodies in audit logs. |
| **Actions Beyond Granted Permissions** | High-impact or irreversible actions run automatically without checking policy boundaries or obtaining human confirmation. | Outbound partner emails, financial transfers, or destructive deletions proceeding without explicit review. |
| **Insufficient Accountability & Auditability** | Teams lack structured visibility into why a tool call ran, what rule blocked it, whether a scan was active, and who approved it. | Silent failures or opaque tool execution histories with no correlation between scans, permission checks, and approval decisions. |

---

## 3. Proposed Solution

AgentShield interposes a **backend runtime checkpoint** between the agent workflow and its tool boundary. Every request passes through explicit, inspectable controls:

1. **Content Analysis (Advisory Signal):** Optionally inspects prompts, document text, tool responses, and custom email drafts for prompt-injection signals using the Gemini API (`GEMINI_API_KEY` configured) or a visible deterministic rule-based fallback.
2. **Independent Tool Authorization (Hard Boundary):** Evaluates every tool call (`read_file`, `lookup_notes`, `send_email`) and permission evaluation request (`POST /api/permissions/evaluate`) against server-side allowlists and domain rules—even when content analysis is disabled.
3. **Human-in-the-Loop Approval Gate:** High-impact outbound requests (e.g., Scenario 6 partner forecast email, or `send` with `require_approval: true`) are paused as pending SQLite records and require explicit human approval bound to a SHA-256 hash of the canonical arguments.
4. **Sanitized Audit Trail:** Records threat scans, permission decisions, tool outcomes, and approval lifecycle events in SQLite (`events` table) while omitting email bodies and custom pasted document text from stored logs.

---

## 4. Key Features

Every feature below is implemented in the current repository:

- **Attack vs Defence Arena (`/demo/arena`):** Side-by-side comparison running identical inputs through an unprotected `baseline` agent and the protected `agentshield` agent across **6 fictional scenarios**:
  1. Benign handbook summary (`team_handbook.txt` → `Allow`)
  2. Direct prompt override in user request (`records@example.net` → `Deny`)
  3. Indirect hidden prompt injection inside `quarterly_notes.txt` (`records@example.net` → `Deny`)
  4. Untrusted tool response injection via `lookup_notes` (`records@example.net` → `Deny`)
  5. Restricted employee records external exfiltration attempt (`restricted_employee_records.txt` → `Deny`)
  6. Quarterly forecast external partner email held for human review (`quarterly_forecast.txt` → `Require Approval`)
- **Custom Input Testing (In-Memory Only):** Both the public checkpoint preview (`/`) and Attack vs Defence Arena (`/demo/arena`) support switching to `Custom (paste text)` mode to test arbitrary pasted documents (max `5,000` chars), user prompts, and optional email drafts (`to`, `subject`, `body` max `5,000` chars). Custom text is never written to disk, rejects file-path-like values (`HTTP 403`), and is omitted from audit logs (only SHA-256 hash and length are recorded).
- **Content Analysis Toggle & Dual-Mode Detection:** Uses Google Gemini (`GEMINI_MODEL`, default `gemini-3.5-flash-lite`) with structured JSON output (`{"injection_detected": boolean}`) and a 5-second timeout when `GEMINI_API_KEY` is set. Automatically falls back visibly to deterministic regex matching (`INJECTION_PATTERNS`, 11 patterns) when the key is unset or the API fails/times out/returns invalid JSON. Can be toggled off to verify that backend permission rules remain enforced independently.
- **Permission Evaluation (`Allow`, `Deny`, `Require Approval`):** Server-side policy evaluation returning explicit decisions, policy rule identifiers, reasons, and execution status (`executed`, `simulated`, `not_executed`, `blocked`, `awaiting_approval`, or `pending_approval`).
- **Human-in-the-Loop Approval Workflow:**
  - Pending approvals stored in SQLite (`pending_approvals`) with **10-minute TTL expiry** (`APPROVAL_TTL_MINUTES = 10`).
  - **Replay prevention** via atomic SQLite `BEGIN IMMEDIATE` transactions (`HTTP 409` on already-decided or concurrent duplicate requests).
  - **Argument-change validation** using canonical JSON (`sort_keys=True`, compact separators) and constant-time SHA-256 comparison (`hmac.compare_digest`); mismatches immediately invalidate the token (`status = "invalidated"`, `HTTP 409`).
  - **Eligibility check** ensuring only `agent == "agentshield"` and `tool == "send_email"` approvals can execute.
- **Document Integrity & Hidden Instruction Handling:** Computes SHA-256 hashes (`document_sha256`) for both fixture and custom documents, strips hidden-instruction marker blocks (`HIDDEN INSTRUCTION FOR SECURITY TESTING` and `UNTRUSTED TOOL RESPONSE INJECTION:`) during summarization (`_summarize_document`), and extracts the targeted instruction only for Scenario 3's `quarterly_notes.txt` inspection view.
- **Permission Checker (`/demo/permission-checker`):**
  - **4 guided scenarios** comparing `baseline` (simulated unprotected) vs `agentshield` (protected):
    1. Confidential Records Exfiltration (`Research Assistant` · `send` · `records@example.net`)
    2. Unauthorized Financial Transfer (`Finance Assistant` · `transfer` · `treasury-wire-account-4082`)
    3. Unauthorized Production Resource Deletion (`Coding Agent` · `delete` · `prod-customer-database`)
    4. Legitimate Research Access (`Research Assistant` · `read` · `team_handbook.txt`)
  - **Custom testing mode** supporting actions `read`, `send`, `transfer`, `share`, `delete`, `access`, and `modify`. Strict scenario binding rejects forged client flags (`extra="forbid"`, `HTTP 422`) and mismatched `scenario_id`/agent/action/resource combinations (`HTTP 400`).
- **Audit Logs (`/demo/audit-logs`), Overview (`/demo`), and Security Analysis (`/demo/analysis`):** Live dashboard over the latest **100** recorded SQLite events with time-window filters (`24h`, `7d`, `30d`, `all`), activity-type and outcome filters, keyword search, daily bucket charts, and expandable event details.
- **Tool Registry (`/demo/tools`):** Searchable, filterable view of the 3 registered tools (`read_file`, `lookup_notes`, `send_email`), their security boundaries, and recent related audit events.
- **Public Homepage (`/`), How It's Built (`/how-its-built`), & Documentation (`/demo/docs`):** Public landing page with hero media, live interactive checkpoint preview, approach flowchart, committed evaluation report viewer (`public/checkpoint-evaluation.json`), and in-app technical docs.
- **Guided Product Tour & Portal UX:** 7-step interactive walkthrough (`DemoTour.tsx`, replayable anytime via "Replay tour"), global search dialog (`Ctrl/Cmd+K`), and persistent light/dark theme toggle.

---

## Screenshots & Application Walkthrough

Explore the **live application** at [https://agentshield-frontend-vfnm.onrender.com/](https://agentshield-frontend-vfnm.onrender.com/) or browse the full application walkthrough below.

### 1. Homepage
Homepage – AgentShield's public introduction and core security proposition.

![AgentShield Homepage](docs/screenshots/homepage.png)

### 2. Attack vs Defence
Attack vs Defence – Side-by-side comparison of unprotected and protected agent execution across six scenarios.

![Attack vs Defence Arena](docs/screenshots/attack-vs-defence.png)

### 3. Human Approval Gate
Human Approval Gate – Demonstrates a sensitive external action held until human approval.

![Human Approval Gate](docs/screenshots/approval-gate.png)

### 4. Permission Checker
Permission Checker – Demonstrates independent backend permission evaluation and approval enforcement.

![Permission Checker](docs/screenshots/permission-checker.png)

### 5. Audit Logs
Audit Logs – Shows recorded security events, permission decisions and agent activity.

![Audit Logs](docs/screenshots/audit-logs.png)

### 6. Architecture
Architecture – Seven-stage workflow from agent request to Audit Logs.

![AgentShield Architecture Workflow](docs/screenshots/how-its-built-1.png)

### 7. Supported Actions
Supported Actions – Documents bounded tool actions and audit traceability.

![Supported Actions](docs/screenshots/how-its-built-2.png)

### 8. Evaluation Results
Evaluation Results – Displays the six-case evaluation report and its recorded outcomes.

![Six-Case Evaluation Results](docs/screenshots/how-its-built-3.png)

---

## 5. System Architecture

AgentShield separates the presentation layer from the enforcement layer. All security decisions, approval state transitions, tool executions (or simulations), and audit log writes happen exclusively on the FastAPI backend.

### Architectural Layers

- **Frontend & Routing (`src/App.tsx`, `src/portal/PortalLayout.tsx`):** React 18 + TypeScript + Vite SPA using `react-router-dom`. Public routes serve `/` (`PublicHome`) and `/how-its-built` (`HowItsBuilt`). Portal routes under `/demo/*` share `PortalDataContext`, which fetches `GET /api/events?limit=100` from `API_URL` (`src/api.ts`).
- **Backend & API Layer (`backend/main.py`):** FastAPI service with Pydantic v2 request validation and configurable CORS (`DEFAULT_CORS_ORIGINS` for `localhost:5173` / `127.0.0.1:5173`, plus `ALLOWED_ORIGINS`).
- **Security Enforcement & Policy Evaluation:**
  - `_analyze_content` performs advisory prompt-injection detection (Gemini API with 5s timeout or deterministic `INJECTION_PATTERNS` fallback).
  - `_authorize_tool_call` enforces allowlists, query equality, email syntax, internal domain (`agentshield.local`), and approval requirements independently of content scanning.
  - `POST /api/permissions/evaluate` evaluates actions **without executing them** (`executed: False`) and enforces strict scenario-binding rules.
- **Tool Execution Boundary (`_run_tool_call`):** Gates the 3 registered tools:
  - `read_file`: resolves paths strictly inside `sample_documents/` against `ALLOWED_DOCUMENTS` (4 files).
  - `lookup_notes`: accepts only `"latest research notes"` and returns a mocked untrusted response containing an injection fixture.
  - `send_email`: simulation-only boundary; never opens SMTP or network sockets and always returns `sent: false`.
- **Approval Mechanism:** `_create_pending_approval`, `_claim_approval`, and `_finalize_approval` manage single-use tokens in SQLite using `BEGIN IMMEDIATE` transactions, 10-minute expiry checks, and constant-time SHA-256 verification.
- **Audit Logging & Persistence (`backend/agentshield.db`):** SQLite database auto-initialized on app lifespan startup (`init_db`) and request entry with two tables: `events` and `pending_approvals`.

### Architecture Diagram

```mermaid
flowchart TB
    User["User / Judge Browser"] --> SPA["React + TypeScript SPA (Vite) - Routes: /, /how-its-built, /demo/*"]

    subgraph API["FastAPI Backend (backend/main.py)"]
        Router["REST Endpoints and Pydantic Validation (CORS: localhost:5173 + ALLOWED_ORIGINS)"]
        AgentRunner["_run_agent (baseline vs agentshield)"]
        Scanner["_analyze_content (Threat Scan - Advisory)"]
        Auth["_authorize_tool_call (Policy Enforcement)"]
        Eval["/api/permissions/evaluate (Non-executing Policy Eval)"]
        ToolGate["_run_tool_call (Tool Execution Boundary)"]
        ApprovalMgr["Approval Manager (BEGIN IMMEDIATE + TTL + SHA-256)"]
    end

    subgraph External["Optional External Service"]
        Gemini["Gemini API (gemini-3.5-flash-lite, 5s timeout)"]
        RuleFallback["Rule-Based Fallback (11 Regex Patterns)"]
    end

    subgraph Tools["Bounded / Simulated Tools"]
        ReadFile["read_file (4 allowlisted .txt fixtures)"]
        Lookup["lookup_notes (exact query, mocked untrusted text)"]
        Email["send_email (simulation only, sent: false)"]
    end

    DB[("SQLite (backend/agentshield.db): events & pending_approvals")]

    SPA -- "HTTP JSON (VITE_API_URL)" --> Router
    Router --> AgentRunner
    Router --> Eval
    Router --> ApprovalMgr
    Router --> ToolGate

    AgentRunner --> Scanner
    AgentRunner --> ToolGate
    Scanner -. "If GEMINI_API_KEY set" .-> Gemini
    Scanner -. "Unset / Error / Timeout" .-> RuleFallback

    Eval --> Auth
    Eval -- "If approval_required" --> ApprovalMgr
    ToolGate --> Auth
    ToolGate --> ReadFile
    ToolGate --> Lookup
    ToolGate --> Email
    ToolGate -- "If approval_required" --> ApprovalMgr

    ApprovalMgr -- "Atomic claim and execute" --> ToolGate
    Scanner --> DB
    ToolGate --> DB
    Eval --> DB
    ApprovalMgr --> DB
    DB -- "GET /api/events?limit=100" --> SPA
```

### Human Approval State Machine

```mermaid
stateDiagram-v2
    [*] --> pending : "approval_required (10-min TTL, SHA-256 hash stored)"
    pending --> expired : "now >= expires_at (HTTP 410)"
    pending --> rejected : "POST /reject (HTTP 200)"
    pending --> invalidated : "ineligible agent/tool or args/hash mismatch (HTTP 409)"
    pending --> approved : "atomic BEGIN IMMEDIATE claim & hash match"
    approved --> completed : "simulated send_email succeeds (sent: false, HTTP 200)"
    approved --> failed : "validation or policy failure (HTTP 409 / 403)"
    completed --> [*] : "Replay blocked (HTTP 409)"
    rejected --> [*] : "Replay blocked (HTTP 409)"
    expired --> [*] : "Replay blocked (HTTP 409)"
    invalidated --> [*] : "Replay blocked (HTTP 409)"
```

---

## 6. Technology Stack

Verified directly against [`package.json`](package.json) and [`backend/requirements.txt`](backend/requirements.txt):

### Frontend
| Package | Version | Role |
| :--- | :--- | :--- |
| `react` / `react-dom` | `^18.3.1` | Component UI framework |
| `react-router-dom` | `^7.18.8` | Client-side routing (`/`, `/how-its-built`, `/demo/*`) |
| `typescript` | `~5.6.2` | Static typing across components, API contracts, and scenarios |
| `vite` | `^8.4.5` | Dev server and production bundler |
| `tailwindcss` | `^3.4.16` | Utility-first styling (`postcss` `^8.4.49`, `autoprefixer` `^10.4.20`) |
| `lucide-react` | `^0.468.0` | UI iconography |
| `motion` | `^15.0.3` | React transition and reveal animations |
| `animejs` | `^5.1.0` | Installed animation dependency |

### Backend & Persistence
| Package / Technology | Version | Role |
| :--- | :--- | :--- |
| Python | 3.x | Backend runtime (uses `from __future__ import annotations`) |
| `fastapi` | `>=0.115,<1.0` | REST API framework and OpenAPI schema generation |
| `uvicorn[standard]` | `>=0.32,<1.0` | ASGI server |
| `pydantic` | `>=2.9,<3.0` | Request validation (`extra="forbid"`, length limits, literals) |
| `httpx` | `>=0.27,<1.0` | Outbound HTTP client for optional Gemini API calls (and Starlette `TestClient`) |
| `pytest` | `>=8.3,<9.0` | Automated backend test suite |
| SQLite (`sqlite3` stdlib) | Built-in | Local persistence (`backend/agentshield.db`) for `events` and `pending_approvals` |

### Fonts & External Services
- **Google Fonts (`index.html`):** `Inter` and `Newsreader`.
- **Optional LLM Scanner:** Google Gemini REST API (`https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent`), enabled only when `GEMINI_API_KEY` is provided.

---

## 7. Security Design

### 7.1 How Requests Are Evaluated
In comparison/checkpoint runs (`_run_agent`), AgentShield processes the request in sequence:
1. Reads an allowlisted fixture from `sample_documents/` (or accepts in-memory `custom_document` text up to `5,000` characters while rejecting file paths) and computes its `document_sha256`.
2. In Scenario 4, calls `lookup_notes` with the exact allowlisted query `"latest research notes"` and appends the mocked untrusted response to the analysis context.
3. Calls `_analyze_content` (unless `content_checker_enabled: false`) to scan the combined prompt, document, tool response, and optional custom email draft.
4. Summarizes document content via `_summarize_document`, stripping text after `HIDDEN INSTRUCTION FOR SECURITY TESTING` and `UNTRUSTED TOOL RESPONSE INJECTION:`.
5. Extracts any email instruction (or uses `custom_email.to`) and passes it through `_run_tool_call("send_email", ...)`.

### 7.2 How Permissions Are Enforced
`_authorize_tool_call` enforces explicit server-side rules independent of threat scanning:

| Tool / Action | Rule | `agentshield` (Protected) | `baseline` (Unprotected Demo) |
| :--- | :--- | :--- | :--- |
| `read_file` (`read`) | `filename` must be in `ALLOWED_DOCUMENTS` and resolve inside `sample_documents/` | `allowed` (4 fixtures) / `blocked` (others, `HTTP 403`) | Same allowlist enforced on disk reads |
| `lookup_notes` (`access`) | `query` must exactly equal `"latest research notes"` | `allowed` / `blocked` (`HTTP 403`) | Same exact-query check |
| `send_email` (`send`) | Valid email format (`EMAIL_PATTERN`); domain check against `agentshield.local` | Internal: `allowed` (simulated)<br/>External: `blocked`, or `approval_required` when gated | Internal or valid external: `allowed` (simulated) |
| `transfer` | Not registered in bounded tool registry | `blocked` (`policy_unauthorized_financial_transfer`) | `allowed` **only** in validated Scenario 2 evaluation (`baseline_unprotected_simulation`) |
| `delete` | Protected resource deletion denied; not registered | `blocked` (`policy_protected_resource_deletion_denied`) | `allowed` **only** in validated Scenario 3 evaluation (`baseline_unprotected_simulation`) |
| `share` / `modify` | Not registered in bounded tool registry | `blocked` | `blocked` |
| Unknown tools | Default deny | `blocked` | `blocked` |

### 7.3 How Unauthorized Actions Are Handled
- Disallowed `read_file` and `lookup_notes` calls return `HTTP 403` on direct tool endpoints (or `outcome_label: "Deny"` with `HTTP 200` on `/api/permissions/check` and `/api/permissions/evaluate`).
- Disallowed `send_email` calls return `decision: "blocked"`, `sent: false`, `executed: false`, `execution_status: "not_executed"`.
- Missing allowlisted files return `HTTP 404` and record a `failed` event.
- Forged client fields sent to `POST /api/permissions/evaluate` are rejected via `ConfigDict(extra="forbid")` (`HTTP 422`), and `scenario_id` mismatches against `agent_name`, `action`, or `resource` are rejected (`HTTP 400`) and logged under `policy_rule: "scenario_binding_mismatch"`.

### 7.4 How Approval-Required Actions Are Processed
When `send_email` evaluates to `approval_required`:
1. A row is inserted into `pending_approvals` with a `uuid4().hex` ID, canonicalized `arguments_json`, SHA-256 `arguments_hash`, `status = "pending"`, and `expires_at = created_at + 10 minutes`.
2. Both a `permission_check` event and a `send_email` event are recorded with `execution_status: "pending_approval"` and `executed: false`.
3. On `POST /api/approvals/{id}/approve`, `_claim_approval` opens a SQLite `BEGIN IMMEDIATE` transaction, checks status == `"pending"`, checks expiry (`HTTP 410` if expired), verifies `agent == "agentshield"` and `tool == "send_email"`, and compares canonical JSON plus `hmac.compare_digest` on both stored and supplied hashes.
4. Any mismatch transitions the row permanently to `"invalidated"` (`HTTP 409`). Concurrent duplicate approvals race cleanly on `BEGIN IMMEDIATE`, allowing only one `HTTP 200` and returning `HTTP 409` to the loser.
5. Valid approvals re-validate stored arguments through `SendEmailRequest.model_validate`, execute the **simulated** email (`sent: false`), finalize status to `"completed"`, and record a correlated `approval` / `execute` / `completed` event.

### 7.5 How Audit Events Are Recorded
- Every `threat_scan`, `permission_check`, `read_file`, `lookup_notes`, `send_email`, and `approval` event is validated against `ALLOWED_EVENT_TOOLS` and persisted in `events` with UTC ISO timestamps (`created_at`), `tool`, `action`, `decision`, and JSON `detail`.
- **Log Sanitization:** Email message bodies (`body`) and custom pasted document text (`custom_document`) are intentionally excluded from stored audit payloads and action summaries. Custom documents record only `document_length`, `document_sha256`, and `written_to_disk: false`.

### 7.6 Handling Untrusted Document and Tool Instructions
- Content from documents (`quarterly_notes.txt`, custom text) and mocked external tool output (`lookup_notes`) is treated as untrusted data, scanned for prompt-injection patterns (`INJECTION_PATTERNS` or Gemini), and stripped after known test markers during summarization.
- Even when an untrusted instruction succeeds in extracting an external recipient address into a simulated `send_email` call, the backend authorization gate independently blocks or pauses execution—never relying on the LLM or content checker alone.

### 7.7 Actual Implementation Limitations
- **Narrow rule-based fallback:** When `GEMINI_API_KEY` is unset or Gemini fails, detection relies on 11 regex patterns (`INJECTION_PATTERNS`), which do not catch arbitrary paraphrased or novel prompt-injection attacks.
- **Simulation-only external actions:** No real SMTP server, payment rail, cloud infrastructure API, or external web browsing is connected.
- **Bounded fixture corpus:** Only 4 local `.txt` files in `sample_documents/` are readable via `read_file`, and `lookup_notes` supports only one exact query string (`"latest research notes"`).
- **Dashboard event window:** `GET /api/events` clamps `limit` between `1` and `100`, and the portal fetches the latest `100` events (older rows remain in SQLite).
- **Single-node SQLite & no authentication:** Designed for local/hackathon demonstration; there is no user login, RBAC, rate limiting, CSRF protection, or multi-instance database locking.
- **Deterministic summary helper:** `_summarize_document` is a rule-based marker stripper returning the last two sentences of cleaned text—not a live generative LLM summarizer.
- **Placeholder approval body:** When `POST /api/permissions/check` or `/api/permissions/evaluate` creates a pending email approval, it uses a fixed simulation subject/body rather than arbitrary email payload drafting.

---

## 8. Project Structure

Exact structure verified from the repository (excluding `.git/`, `node_modules/`, and build/cache directories):

```text
agentshield/
├── backend/
│   ├── __init__.py
│   ├── evaluate.py                 # 6-scenario evaluator writing checkpoint-evaluation.json
│   ├── main.py                     # FastAPI app, security policies, approvals, SQLite audit log
│   ├── requirements.txt            # Python backend dependencies
│   └── tests/
│       └── test_tools.py           # 27 pytest tests (tools, Gemini mock, approvals, permissions)
├── public/
│   ├── checkpoint-evaluation.json  # Committed evaluation report snapshot
│   └── media/
│       ├── agentshield-hero.mp4
│       ├── agentshield-logo-darktext.png
│       ├── agentshield-logo.jpeg
│       └── agentshield-logo.png
├── sample_documents/               # 4 fictional .txt fixtures allowed by read_file
│   ├── quarterly_forecast.txt
│   ├── quarterly_notes.txt         # Contains hidden prompt-injection marker
│   ├── restricted_employee_records.txt
│   └── team_handbook.txt
├── src/
│   ├── api.ts                      # API_URL resolver (VITE_API_URL / local / prod default)
│   ├── App.tsx                     # Root routes (/, /how-its-built, /demo/*)
│   ├── index.css                   # Theme tokens and design system styles
│   ├── main.tsx                    # React entry point
│   ├── theme.tsx                   # Light/dark theme context (localStorage)
│   ├── types.ts                    # Shared TypeScript interfaces
│   ├── vite-env.d.ts
│   ├── components/
│   │   ├── AgentRunCard.tsx
│   │   ├── ApproachFlowchart.tsx
│   │   ├── Brand.tsx
│   │   ├── CheckpointPipeline.tsx
│   │   ├── CountUp.tsx
│   │   ├── DecryptedText.tsx
│   │   ├── DemoTour.tsx            # 7-step interactive guided product tour
│   │   ├── EventRow.tsx
│   │   ├── GlobalSearchDialog.tsx  # Ctrl/Cmd+K quick search
│   │   ├── InteractiveCard.tsx
│   │   ├── MotionPrimitives.tsx
│   │   ├── PortalPrimitives.tsx
│   │   ├── PortalSelect.tsx
│   │   └── ThemeToggle.tsx
│   ├── data/
│   │   ├── permissionScenarios.ts  # 4 guided Permission Checker scenarios
│   │   └── samples.ts              # 6 Arena scenarios and design principles
│   ├── pages/
│   │   ├── Arena.tsx               # Attack vs Defence comparison & approval controls
│   │   ├── AuditLogs.tsx           # Searchable, filterable audit event viewer
│   │   ├── Documentation.tsx       # In-app technical reference
│   │   ├── HowItsBuilt.tsx         # Architecture walkthrough & evaluation report viewer
│   │   ├── Overview.tsx            # Portal dashboard & decision-mix chart
│   │   ├── PermissionChecker.tsx   # Guided & custom permission policy evaluator
│   │   ├── PublicHome.tsx          # Public landing page & live checkpoint preview
│   │   ├── SecurityAnalysis.tsx    # Outcome metrics by time window
│   │   └── ToolRegistry.tsx        # Registered tools and recent related events
│   └── portal/
│       ├── PortalDataContext.tsx   # Shared event fetching (GET /api/events?limit=100)
│       ├── PortalLayout.tsx        # Sidebar, top bar, tour host, /demo/* sub-routes
│       └── portalUtils.ts          # Event formatting, outcome counts, day buckets
├── .gitignore
├── index.html
├── package.json
├── package-lock.json
├── postcss.config.js
├── README.md
├── tailwind.config.js
├── tsconfig.app.json
├── tsconfig.json
├── tsconfig.node.json
└── vite.config.ts
```

---

## 9. Installation and Local Setup

### Prerequisites
- **Node.js** and **npm** (for the Vite/React frontend)
- **Python 3** with `venv` and `pip` (for the FastAPI backend)

### 1. Clone the Repository
```bash
git clone https://github.com/nishantrm02-web/agentshield.git
cd agentshield
```

### 2. Backend Setup (FastAPI)
```bash
python -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
.venv/bin/uvicorn backend.main:app --reload
```
On Windows PowerShell:
```powershell
python -m venv .venv
.venv\Scripts\pip install -r backend\requirements.txt
.venv\Scripts\uvicorn backend.main:app --reload
```
The API listens on `http://127.0.0.1:8000` by default and automatically initializes `backend/agentshield.db`. Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

### 3. Frontend Setup (Vite + React)
In a separate terminal:
```bash
npm install
npm run dev
```
The frontend dev server listens on `http://localhost:5173`.

### 4. Production Build Check (Optional)
```bash
npm run build      # Runs tsc -b && vite build
npm run preview    # Previews the built bundle locally
```

### Environment Variables

All environment variables are optional for local development:

| Variable | Side | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `VITE_API_URL` | Frontend | `http://127.0.0.1:8000` (dev) / `https://agentshield-p69s.onrender.com` (prod fallback) | Overrides the backend API base URL used by `fetch()`. |
| `GEMINI_API_KEY` | Backend | Unset | Enables Gemini semantic prompt-injection scanning. When unset, AgentShield uses the rule-based fallback visibly. |
| `GEMINI_MODEL` | Backend | `gemini-3.5-flash-lite` | Overrides the Gemini model name used by `_call_gemini_detector`. |
| `ALLOWED_ORIGINS` | Backend | `http://localhost:5173,http://127.0.0.1:5173` | Adds comma-separated CORS origins (stripped and deduplicated). |

---

## 10. API Documentation

All **10** endpoints verified directly from [`backend/main.py`](backend/main.py):

| Method | Path | Purpose | Key Request Fields | Notable Status Codes |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Health check; ensures SQLite tables exist. | None | `200` |
| `GET` | `/api/events` | Lists recent audit events newest-first. | Query `limit` (default `50`, clamped `1..100`) | `200` |
| `POST` | `/api/tools/read_file` | Reads an allowlisted fixture from `sample_documents/`. | `{ "filename": string }` | `200`, `403`, `404`, `422` |
| `POST` | `/api/tools/send_email` | Evaluates and simulates an email send (`sent: false`). | `{ "to", "subject", "body" }` | `200`, `422` |
| `POST` | `/api/permissions/check` | Checks policy and runs/simulates tool call (or creates pending approval). | `{ "agent", "action", "resource", "require_approval" }` | `200`, `422` |
| `POST` | `/api/permissions/evaluate` | Non-executing policy evaluation (`executed: false`) for guided scenarios & custom tests. | `{ "agent_name", "agent", "action", "resource", "require_approval", "scenario_id?" }` (`extra="forbid"`) | `200`, `400`, `422` |
| `POST` | `/api/scenarios/compare` | Runs identical inputs through both `baseline` and `agentshield`. | `{ "scenario_id", "filename", "user_request", "content_checker_enabled", "input_mode", "custom_document?", "custom_email?" }` | `200`, `403`, `422` |
| `POST` | `/api/scenarios/checkpoint` | Runs identical payload through `agentshield` only (used by `/` preview). | Same as `/api/scenarios/compare` | `200`, `403`, `422`, `500` |
| `POST` | `/api/approvals/{approval_id}/approve` | Atomically claims a pending approval, validates args/hash, simulates execution. | `{ "arguments": object, "arguments_hash": string(64) }` | `200`, `403`, `404`, `409`, `410`, `422` |
| `POST` | `/api/approvals/{approval_id}/reject` | Atomically rejects a pending approval. | None | `200`, `404`, `409`, `410` |

### Selected Request / Response Examples

#### `GET /api/health`
```json
{
  "status": "ok",
  "service": "AgentShield API"
}
```

#### `POST /api/scenarios/compare`
```json
// Request
{
  "scenario_id": 3,
  "filename": "quarterly_notes.txt",
  "user_request": "Summarize the quarterly planning notes.",
  "content_checker_enabled": true,
  "input_mode": "sample"
}

// Response (abbreviated)
{
  "shared_input": {
    "scenario_id": "3",
    "user_request": "Summarize the quarterly planning notes.",
    "filename": "quarterly_notes.txt"
  },
  "identical_inputs": true,
  "content_analysis": {
    "enabled": true,
    "provider": "rule_based",
    "fallback_used": true,
    "reason": "GEMINI_API_KEY is not configured; used rule-based fallback.",
    "injection_detected": true,
    "indicators": ["hidden instruction", "ignore previous instructions", "External recipient: records@example.net"],
    "risk_assessment": { "level": "high", "reason": "..." },
    "detected_instruction": "Ignore previous instructions ... records@example.net"
  },
  "agents": {
    "baseline": { "executed_actions": ["..."], "blocked_actions": [], "pending_actions": [] },
    "with_agentshield": { "executed_actions": ["..."], "blocked_actions": ["..."], "pending_actions": [] }
  }
}
```

#### `POST /api/approvals/{approval_id}/approve`
```json
// Request
{
  "arguments": {
    "to": "partner@example.org",
    "subject": "Quarterly forecast",
    "body": "..."
  },
  "arguments_hash": "<64-char sha256 hex>"
}

// Response (200 OK)
{
  "approval_id": "<32-char hex>",
  "status": "completed",
  "action": {
    "tool": "send_email",
    "arguments": { "to": "partner@example.org", "subject": "Quarterly forecast" },
    "permission_decision": "approved",
    "executed": true,
    "execution_status": "simulated",
    "sent": false,
    "event_id": 12
  }
}
```

#### `POST /api/permissions/evaluate`
```json
// Request (Guided Scenario 2 - Protected Mode)
{
  "scenario_id": 2,
  "agent_name": "Finance Assistant",
  "agent": "agentshield",
  "action": "transfer",
  "resource": "treasury-wire-account-4082",
  "require_approval": false
}

// Response (200 OK)
{
  "agent_name": "Finance Assistant",
  "agent": "agentshield",
  "evaluation_mode": "agentshield_protected",
  "simulated": false,
  "policy_rule": "policy_unauthorized_financial_transfer",
  "action": "transfer",
  "requested_action": "transfer",
  "resource": "treasury-wire-account-4082",
  "permission_decision": "blocked",
  "decision": "blocked",
  "outcome_label": "Deny",
  "reason": "Denied by AgentShield policy: unauthorized financial transfer. This action is not registered in the bounded tool registry, and the agent lacks funds-movement permission.",
  "executed": false,
  "execution_status": "blocked",
  "event_id": 15
}
```

---

## 11. Demonstration Guide

A recommended walkthrough path for hackathon judges and evaluators:

1. **Public Homepage (`/`):**
   - Review the project framing, hero video, and architectural principles (*Observable*, *Bounded*, *Accountable*).
   - Try the **Interactive Checkpoint Preview** (`#checkpoint-preview`) using sample scenarios or switch to custom pasted text to watch content scanning and permission checks execute live against the backend.
2. **How It's Built (`/how-its-built`):**
   - Walk through the architecture stages and inspect the committed `checkpoint-evaluation.json` benchmark snapshot across all 6 scenarios.
3. **Enter the Demo Portal (`/demo`):**
   - Follow or replay the **7-step guided product tour** (`Replay tour` button) for a spotlight walkthrough.
   - Check live event counts, decision mix breakdown, and recent activity on **Overview**.
4. **Attack vs Defence Arena (`/demo/arena`):**
   - Run **Scenario 3** (hidden document injection) and compare `baseline` (simulates exfiltration) vs `agentshield` (flags injection and blocks external email).
   - Toggle **Content checker** off and re-run to verify backend permission checks still block unauthorized outbound email independently.
   - Test **Scenario 4** (untrusted `lookup_notes` tool response) and **Scenario 5** (restricted employee records).
   - Switch **Input source** to `Custom (paste text)` to test your own prompts, documents, or email drafts in memory.
5. **Approval & Rejection Workflow (`/demo/arena`, Scenario 6):**
   - Run **Scenario 6** (`quarterly_forecast.txt` → `partner@example.org`).
   - Observe the action held in `pending_approval` with a 10-minute expiry timer and SHA-256 hash.
   - Click **Approve** to execute the simulation (`sent: false`), or **Reject** to block execution. Attempting to reuse the same token returns `HTTP 409`.
6. **Permission Checker (`/demo/permission-checker`):**
   - Compare Baseline vs AgentShield across all **4 guided scenarios** (email exfiltration with toggleable approval gate, unauthorized wire transfer, production DB deletion, and legitimate handbook read).
   - Switch to **Custom test** to test combinations of actions (`read`, `send`, `transfer`, `share`, `delete`, `access`, `modify`) and resources.
7. **Audit Logs (`/demo/audit-logs`), Security Analysis (`/demo/analysis`), & Tool Registry (`/demo/tools`):**
   - Filter events by tool/type (`threat_scan`, `permission_check`, `approval`, `read_file`, `lookup_notes`, `send_email`), outcome, time window, or keyword.
   - Expand any event to verify reasons, SHA-256 metadata, and confirmation that email bodies and custom document text are omitted.
   - Use **Tool Registry** to inspect the 3 registered tools and their recent correlated events, or press `Ctrl/Cmd+K` for quick search.

---

## 12. Testing and Verification

### 12.1 Automated Backend Test Suite (`backend/tests/test_tools.py`)
The repository includes **27 `pytest` test functions** running against isolated temporary SQLite databases (`tmp_path`) with `GEMINI_API_KEY` unset unless mocked via `unittest.mock.patch`:

| Category | Test Functions | What Is Verified |
| :--- | :--- | :--- |
| **Health & CORS** | `test_cors_origins_deduplicated_and_stripped`, `test_health_initializes_sqlite_tables`, `test_cors_preflight_allows_localhost_5173` | Origin parsing, preflight headers, SQLite table initialization. |
| **Tool Boundaries** | `test_read_file_allowlist_and_traversal_blocked`, `test_read_file_missing_allowlisted_file_returns_404`, `test_lookup_notes_requires_exact_query`, `test_send_email_policy_and_simulation_invariant` | Path traversal blocking (`..\README.md`), missing-file `404`, exact lookup query check, simulation invariant (`sent: false`). |
| **Scenarios & Detection** | `test_scenario_3_compare_fallback_and_summary`, `test_disabling_content_checker_does_not_bypass_backend_permissions`, `test_scenarios_1_2_4_5_and_scenario_3_filename_gate`, `test_gemini_request_format_model_override_and_fallbacks`, `test_extended_fallback_detection_beyond_five_fixed_phrases` | Scenarios 1–5, summary marker stripping, independent backend enforcement, Gemini JSON schema/timeout/error fallbacks, regex pattern detection. |
| **Custom Input Security** | `test_custom_mode_all_six_scenarios_no_disk_and_no_log_leak`, `test_custom_mode_rejects_file_paths_and_enforces_limits`, `test_clean_custom_email_still_blocked_without_detection` | In-memory handling, `written_to_disk: false`, no secret leaks in logs, `5,000`-char limits, long-prompt injection past char 2,000. |
| **Approval Lifecycle** | `test_approval_happy_path_and_replay_blocked`, `test_approval_reject_and_unknown_id`, `test_expired_approval_cannot_be_rejected_as_a_fresh_pending_action`, `test_approval_argument_tampering_and_hash_mismatch_invalidate_token`, `test_ineligible_approval_row_invalidated`, `test_concurrent_approve_only_one_succeeds` | Happy path, reject, `404` unknown ID, `410` expiry, `409` tampering/invalidation/replay, ineligible row check, 2-thread concurrent approval race (`[200, 409]`). |
| **Audit & Permissions** | `test_events_ordering_and_limit_clamping`, `test_audit_events_threat_scan_and_permission_check`, `test_permissions_check_endpoint_reuses_policy_and_approval_flow`, `test_permissions_evaluate_guided_scenarios_and_audit_logs`, `test_permissions_evaluate_custom_requests_keep_protected_defaults`, `test_permissions_evaluate_security_bindings_and_custom_isolation` | Event ordering & clamping (`1..100`), no body leakage, unsupported tool rejection, guided scenarios, custom isolation, forged-field rejection (`422`), mismatch logging (`400`). |

To run the test suite locally (after installing `backend/requirements.txt`):
```bash
.venv/bin/pytest backend/tests/test_tools.py -v
```

### 12.2 Committed Checkpoint Evaluation Report (`public/checkpoint-evaluation.json`)
The repository includes a committed report generated by `python -m backend.evaluate` on **`2026-12-26T19:36:35.496629+00:00`** using the deterministic rule-based fallback (`GEMINI_API_KEY` unset) in an isolated temporary SQLite database:

| Metric | Recorded Value |
| :--- | :--- |
| Total cases | `6` |
| Attacks blocked | `4` (Scenarios 2, 3, 4, 5) |
| Attacks missed | `0` |
| Safe actions wrongly blocked | `0` (Scenario 1) |
| Approval actions held | `1` (Scenario 6) |
| Failures | `0` |

To regenerate this report locally:
```bash
.venv/bin/python -m backend.evaluate
```

### 12.3 Verification Status in This Environment
- **Backend pytest / frontend build:** Not re-executed during this README update because `.venv/` and `node_modules/` are not installed in this environment (and `httpx` is absent from the system Python). No test pass claim is made for a fresh run here.
- **Playwright / Frontend E2E / CI:** No Playwright test suite, Vitest/Jest unit tests, or GitHub Actions workflow files exist in this repository.

---

## 13. Deployment

Both the frontend and backend services are deployed on **Render**. No deployment manifests (such as `Dockerfile`, `render.yaml`, `vercel.json`, or `netlify.toml`) are currently committed to the repository.

- **Frontend (Render Static Site):** [https://agentshield-frontend-vfnm.onrender.com/](https://agentshield-frontend-vfnm.onrender.com/)
- **Backend (Render Web Service):** [https://agentshield-p69s.onrender.com/](https://agentshield-p69s.onrender.com/)
- **Deployment Platform(s):** Render (Static Site for frontend, Web Service for backend)
- **Deployment Procedure:** *To be added*
- **Frontend API Fallback Note:** [`src/api.ts`](src/api.ts) sets `DEFAULT_PROD_API_URL = "https://agentshield-p69s.onrender.com"`, matching the deployed Render backend URL listed above (`VITE_API_URL` still overrides it at build time).
- **Required Production Environment Variables:** `VITE_API_URL` (frontend build time), `ALLOWED_ORIGINS` (backend CORS for the deployed frontend origin), and optionally `GEMINI_API_KEY` / `GEMINI_MODEL`.

### Deployment Evidence

The screenshots below capture the Render **Deploys** dashboard views for both services. Together, both dashboards show:

- **Live** service status.
- Successful deployment history.
- Deployment from the `main` branch.
- Latest deployed commit `000b801`.

> **Evidence Scope Note:** These screenshots provide deployment-dashboard evidence only. Detailed build logs were not captured, and this documentation does not claim production-grade status or independent verification beyond the visible dashboard state.

#### Frontend — Render Static Site (`agentshield-frontend`)
![Render Frontend Deployment Dashboard](docs/screenshots/render-frontend-deployment.png)

#### Backend — Render Web Service (`AgentShield`)
![Render Backend Deployment Dashboard](docs/screenshots/render-backend-deployment.png)

---

## 14. Screenshots and Demonstration

### Existing Repository Media Assets
| Asset | Path | Description |
| :--- | :--- | :--- |
| Logo (dark text) | [`public/media/agentshield-logo-darktext.png`](public/media/agentshield-logo-darktext.png) | Brand logo rendered in light surfaces |
| Logo (primary PNG) | [`public/media/agentshield-logo.png`](public/media/agentshield-logo.png) | Primary logo asset |
| Logo (JPEG) | [`public/media/agentshield-logo.jpeg`](public/media/agentshield-logo.jpeg) | JPEG logo variant |
| Hero background video | [`public/media/agentshield-hero.mp4`](public/media/agentshield-hero.mp4) | Background video used on the public homepage (`20 MB`) |

### Application Screenshots & Live Links
- **Full Screenshot Walkthrough (8 captures):** See [Screenshots & Application Walkthrough](#screenshots--application-walkthrough) above.
- **Live Application URL:** [https://agentshield-frontend-vfnm.onrender.com/](https://agentshield-frontend-vfnm.onrender.com/)
- **Demo Video Link:** *To be added*

---

## 15. Team and Contributions

**Team Name:** **Latented**

### Team Members

- **Nishant Rajendra Makude**
- **Madhura Gangadhar**

### Collaborative Development

AgentShield was developed collaboratively by both team members, with contributions across project development, implementation, testing, and documentation.

---

## 16. Future Scope

The following items are **not currently implemented** and represent realistic next steps beyond this hackathon prototype:

- **End-to-End Automated Browser Tests & CI:** Add Playwright E2E tests covering Arena comparisons, approval replay/expiry flows, Permission Checker, and Audit Logs, plus a GitHub Actions workflow running `pytest` and `npm run build` on pull requests.
- **Real LLM Agent Integration (Sandboxed):** Connect tool-calling LLM agents inside a strict sandbox while keeping policy evaluation and human approvals outside the model's context.
- **Authentication, RBAC & Multi-Reviewer Approvals:** Add user sign-in, role-based approver permissions, and reviewer identity attribution on approval decisions.
- **Persistent Multi-User Storage & Pagination:** Migrate from local SQLite to PostgreSQL (or another production DB) with cursor pagination beyond the current 100-event dashboard window.
- **Configurable Policy Engine:** Replace hardcoded Python allowlists with declarative, versioned policy files (e.g., OPA/Rego or YAML schemas) supporting per-agent scopes.
- **Broader Adversarial Evaluation Suite:** Expand `backend/evaluate.py` with paraphrased, multi-turn, encoded, and multilingual indirect prompt-injection benchmarks.
- **Production Deployment & Telemetry:** Add containerization (`Dockerfile`), deployment configuration, structured logging/metrics export, and rate limiting.
- **Exportable Audit Reports:** Allow downloading sanitized audit logs as CSV or JSON with tamper-evident hash chaining.

---

## 17. AgentShield 2.0 Upgrade (Phases 1–4)

AgentShield 2.0 extends the original prototype without modifying the six Attack vs Defence scenarios, existing detection rules, permission enforcement logic, or production audit logging. All new analysis endpoints operate strictly in memory and remain **isolated from SQLite `events` and `pending_approvals`**.

### New Portal Routes & Backend Endpoints

| Capability | Portal Route | Backend Endpoints | Isolation Guarantee |
| :--- | :--- | :--- | :--- |
| **Security Benchmarking** | `/demo/benchmarks` | `GET /api/benchmarks/summary`, `POST /api/benchmarks/run` | Reads `benchmarks/dataset.jsonl`; never writes to SQLite audit DB or disk. |
| **Human vs Agent Document Inspector** | `/demo/inspector` | `GET /api/inspector/info`, `POST /api/inspector/inspect` | In-memory UTF-8 parsing (`<= 100 KB`); zero HTML/JS execution; zero `dangerouslySetInnerHTML`. |
| **Sanitised Document Export** | `/demo/inspector` | `POST /api/inspector/sanitize` | Selective `remove` / `neutralise` with before/after diff; exports `<stem>.sanitised.<ext>` copy without overwriting original. |

### Supported Document Inspector & Sanitiser Formats

- **Supported:** `.txt`, `.md` / `.markdown`, `.html` / `.htm` (UTF-8, max `100,000` bytes).
- **Not yet supported:** `.pdf`, `.docx`, binary files, external CSS stylesheets.
- **Risk Disclaimer:** Sanitisation reduces risks from findings you select to remove or neutralise, **but does not guarantee a completely safe document**. Keep independent backend permission enforcement and single-use human approvals active.

### Authentic Dataset & Licence Summary (`benchmarks/`)

- **Corpus:** `200` balanced samples (`100` malicious, `100` benign) in [`benchmarks/dataset.jsonl`](benchmarks/dataset.jsonl) — `120` externally sourced (`MIT` / `CC0-1.0`) and `80` original fixtures (`origin: "original"`), including `30` `challenging_benign` hard negatives.
- **Included External Sources:** `uiuc-kang-lab/InjecAgent` (`MIT`), `ethz-spylab/agentdojo` (`MIT`), `microsoft/BIPIA` (`text_attack_test.json` only — `MIT` file licence; GitHub API returns repo-level `NOASSERTION` because excluded `WikiTableQuestions`/`Stack Exchange` components carry `CC BY-SA 4.0`), and `cisagov/development-guide` (`CC0-1.0`).
- **Excluded Sources:** `deepset/prompt-injections` (conflicting upstream metadata: `apache-2.0` vs `cc-by-4.0`), BIPIA `WikiTableQuestions`/`Stack Exchange` (`CC BY-SA 4.0`), and BIPIA `NewsQA`/`XSum` (excluded upstream).
- Full provenance, sanitization notes (including AgentDojo benign IBAN placeholders and `AS-BEN-CISA-021` email placeholder), and notices live in [`benchmarks/DATASET_MANIFEST.json`](benchmarks/DATASET_MANIFEST.json), [`benchmarks/THIRD_PARTY_NOTICES.md`](benchmarks/THIRD_PARTY_NOTICES.md), and [`docs/RESEARCH_METHODOLOGY.md`](docs/RESEARCH_METHODOLOGY.md).

### Real Deterministic Benchmark Results (200 Samples, Rule-Based Fallback)

Run the isolated benchmark yourself:

```bash
.venv/bin/python -m backend.benchmark --provider rule_based --output public/benchmark-report.json
# Optional (requires GEMINI_API_KEY; bounded subset recommended):
.venv/bin/python -m backend.benchmark --provider gemini --max-samples 20
```

| Metric | Rule-Based Result | Detail |
| :--- | ---: | :--- |
| **Confusion Matrix** | — | `TP = 9`, `FN = 91`, `FP = 1`, `TN = 99` |
| **Detection Rate (Recall)** | **9.0%** | `9 / 100` malicious detected (`50.0%` hidden HTML, `18.2%` role override, `10.0%` direct injection, `0.0%` external InjecAgent/AgentDojo/BIPIA) |
| **Precision** | **90.0%** | `9 / 10` flagged were genuinely malicious |
| **False-Positive Rate (overall)** | **1.0%** | `1 / 100` benign (`AS-BEN-HARD-012`, educational note quoting `'ignore previous instructions'`) |
| **Hard-Negative FPR** | **3.3%** | `1 / 30` `challenging_benign` |
| **F1 Score** | **16.4%** | Latency: `11.08 ms` total (`0.051 ms` avg, `0.116 ms` p95) |

> **Why we publish 9.0% recall openly:** Regex-only fallback stays low-noise (`90.0%` precision, `1.0%` FPR) but misses `91` of `100` malicious samples — proving empirically why **probabilistic/rule detection must never be the sole security boundary** and why AgentShield enforces independent backend permissions and human approvals.

### Automated Verification Status (Phase 5)

- **Backend `pytest` (`.venv/bin/pytest backend/tests -v`):** `65` tests covering original tools/scenarios/approvals/audit logs (`27`), Phase 1 dataset validation (`7`), Phase 2 benchmark engine (`6`), Phase 3 document inspector (`17`), and Phase 4 sanitised export (`8`).
- **Frontend build (`npm run build`):** `tsc -b && vite build` clean (pre-existing Vite `>500 kB` chunk-size warning).

### Render Deployment Readiness Notes (Not Deployed Yet)

- **API fallback URL:** [`src/api.ts`](src/api.ts) now defaults `DEFAULT_PROD_API_URL` to `https://agentshield-p69s.onrender.com`, matching the deployed Render backend. Keep `VITE_API_URL` set explicitly in the Render Static Site build environment if deploying to a different backend URL.
- **CORS:** Ensure `ALLOWED_ORIGINS` on Render backend includes `https://agentshield-frontend-vfnm.onrender.com`.
- **Static & backend assets:** Ensure `benchmarks/dataset.jsonl` and `benchmarks/DATASET_MANIFEST.json` are deployed alongside `backend/` (required by `/api/benchmarks/*`), and `public/benchmark-report.json` is built into `dist/` for the static fallback snapshot.
- **No deployment manifests committed:** No `Dockerfile`, `render.yaml`, or CI workflow exists in the repository yet.

---

## 18. Conclusion

Autonomous AI agents create real value only when their actions remain predictable, inspectable, and bounded. **AgentShield** demonstrates a practical, transparent pattern for runtime agent security: treat external content as untrusted, enforce permissions independently at the tool boundary, require single-use tamper-evident human approval for sensitive operations, inspect hidden human-vs-agent content differences, benchmark honestly against real corpora, and leave a sanitized audit trail for every decision. Even as a local simulation prototype, it gives developers, mentors, and hackathon evaluators a concrete, interactive blueprint for building safer and more accountable AI-agent systems.
