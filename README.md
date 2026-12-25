<div align="center">

# 🛡️ LLM-Guard
### Enterprise Zero-Trust AI Firewall & Security Command Center
*Built by **Axlero Solutions***

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/FastAPI-Zero--Trust%20Proxy-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/React%2019-SOC%20Dashboard-61DAFB?style=for-the-badge&logo=react&logoColor=black" alt="React 19" />
  <img src="https://img.shields.io/badge/Pytest-640%20Passed-2EA44F?style=for-the-badge&logo=pytest&logoColor=white" alt="640 Tests Passed" />
  <img src="https://img.shields.io/badge/OWASP-LLM%20Top%2010-D32F2F?style=for-the-badge&logo=owasp&logoColor=white" alt="OWASP LLM Top 10" />
  <img src="https://img.shields.io/badge/Docker-Hardened%20Non--Root-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker" />
</p>

<p align="center">
  <a href="#-defense-in-depth-architecture">Architecture</a> •
  <a href="#-security-coverage--verified-metrics">Metrics</a> •
  <a href="#-modular-system-overview">Modules</a> •
  <a href="#-api-reference">API Reference</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-configuration-reference">Configuration</a>
</p>

</div>

---

## Executive Overview

**LLM-Guard** is a production-hardened, **Zero-Trust AI Security Proxy** and **SOC Command Center** engineered to sit transparently between users/applications and upstream Large Language Models. Every prompt and model response passes through an inline, multi-stage defense pipeline that neutralizes adversarial jailbreaks, strips covert obfuscation payloads, redacts Global & Indian PII/secrets, enforces fail-closed Role-Based Access Control (RBAC), and streams structured audit events into a queryable SIEM store — all in **under 1 millisecond** average inspection latency.

| Metric | Verified Result | Target / Standard |
| :--- | :---: | :--- |
| **Backend Automated Test Suite** | **`640 / 640` Passing** | Full coverage across all 5 backend packages (`pytest`) |
| **Jailbreak Block Rate** | **`100.0%`** | Exceeds `>= 95%` enterprise defense benchmark |
| **False Positive Rate** | **`0.0%`** | Context-aware quoted-data handling (`RT007`) |
| **Firewall Inspection Latency** | **`< 1 ms` avg** | Bounded `p95` / `max` live telemetry tracking |
| **End-to-End Verification** | **`6 / 6` Stages** | Automated 1-click verification (`demo_walkthrough.py`) |

---

## 🏗️ Defense-in-Depth Architecture

Every request entering `/v1/chat` traverses six isolated security controls before an answer is returned to the caller:

```mermaid
flowchart TD
    A["Client / React 19 SOC Dashboard"] --> B["Role 2: FastAPI Proxy Gateway (proxy/)<br/>Fail-Closed API Key Auth • Sliding-Window Rate Limit • Request-ID"]
    B -->|"401 / 429 Denied"| Z["Role 3: SIEM Audit Store (SQLite)<br/>Anti-Spoof Identity + Telemetry"]
    B --> C["Role 5: Multi-Layer De-Obfuscation Normalizer (ml_rules/)<br/>Unicode Tag Smuggling • BiDi/Zero-Width • Homoglyphs • HTML/URL/Base64/Hex/Leet"]
    C --> D["Role 5: Two-Layer Detection Engine (ml_rules/)<br/>Deterministic Rules + RT007 Context Guard + TF-IDF/LogReg ML Classifier"]
    D -->|"HTTP 403 Blocked (<1ms)"| Z
    D -->|"Safe Prompt"| E["Role 4: Input DLP Sanitizer (dlp/)<br/>Masks Global & Indian PII (PAN, Passport, Financial, Keys)"]
    E --> F["Upstream OpenAI-Compatible LLM<br/>(or Zero-Cost Local Mock Fallback)"]
    F --> G["Role 4: Output DLP Validator (dlp/)<br/>Redacts Sensitive Leaks Before Response"]
    G --> H["Clean Response + Latency Headers"]
    G --> Z

    style A fill:#0f172a,stroke:#38bdf8,stroke-width:2px,color:#f8fafc
    style B fill:#0d9488,stroke:#5eead4,stroke-width:2px,color:#ffffff
    style C fill:#4338ca,stroke:#818cf8,stroke-width:2px,color:#ffffff
    style D fill:#7c3aed,stroke:#c4b5fd,stroke-width:2px,color:#ffffff
    style E fill:#b45309,stroke:#fcd34d,stroke-width:2px,color:#ffffff
    style F fill:#1e293b,stroke:#94a3b8,stroke-width:2px,color:#f8fafc
    style G fill:#b45309,stroke:#fcd34d,stroke-width:2px,color:#ffffff
    style Z fill:#991b1b,stroke:#fca5a5,stroke-width:2px,color:#ffffff
    style H fill:#166534,stroke:#86efac,stroke-width:2px,color:#ffffff
```

---

## 🔒 Security Coverage & Verified Metrics

LLM-Guard maps concrete defensive controls directly against **OWASP Top 10 for LLM Applications** and real-world adversarial bypass techniques:

| Threat Vector | OWASP Ref | Defense Control | Module | Enforcement |
| :--- | :---: | :--- | :---: | :--- |
| **Prompt Injection & Jailbreaks** | `LLM01` | Deterministic regex/keyword rules + TF-IDF & Logistic Regression ML classifier (SHA-256 dataset auto-retrain cache) | `ml_rules/` | Fail-fast `HTTP 403` |
| **Adversarial Obfuscation & Smuggling** | `LLM01` | Multi-pass normalizer decoding Unicode Tag ASCII smuggling, BiDi/zero-width marks, Cyrillic/Greek homoglyphs, single/double & uppercase hex HTML entities, URL/double-URL, Base64, Hex, and Leetspeak | `ml_rules/` | Normalized before scanning |
| **False Positives on Quoted Text** | `LLM01` | Context-aware quoted-data guard (`RT007`) distinguishes analysis/translation prompts from active instructions | `ml_rules/` | Safe allow (`0.0%` FP) |
| **PII & Secret Leakage (Global + Indian)** | `LLM02` | Bidirectional Input Sanitizer & Output Validator masking Emails, Phones, SSNs, Credit Cards, API Keys, Indian PAN (strict validation), Indian Passport, and financial IDs with reduced numeric false positives | `dlp/` | Inline masking & redaction |
| **Abuse, Flooding & Batch DoS** | `LLM04` | Sliding-window rate limiter (`LLM_GUARD_STRICT_IP_RATE_LIMIT`), max prompt length, and strict `/v1/batch` per-prompt & total character budgets | `proxy/` | `HTTP 429` / `HTTP 400` |
| **Unauthorized Access & Header Spoofing** | `LLM06` | Fail-closed server-side `LLM_GUARD_API_KEYS` registry, RBAC permission guards, anti-spoof SIEM actor attribution, `/health` policy leak guard, and `/redteam/check` telemetry isolation | `proxy/` + `rbac_siem/` | `HTTP 401` / `HTTP 403` + Audit |

---

## 🧩 Modular System Overview

The platform is architected into six decoupled, independently tested modules:

| Role | Package | Stack & Core Responsibilities |
| :--- | :--- | :--- |
| **Role 1 — SOC Frontend** | `frontend/` | **React 19, Vite 7, Tailwind CSS 4, Framer Motion, Recharts.** Futuristic SOC command center with real-time `Dashboard`, `Logs`, `Settings`, `StatCard`, `BlockedPrompts`, `SIEMLogs`, `RBACStatus`, `SensitivityControl`, `ApiKeyModal`, and interactive particle canvas. |
| **Role 2 — Proxy Gateway** | `proxy/` | **FastAPI, Pydantic, HTTPX.** Central reverse proxy orchestrating ML Rules, DLP, RBAC, and SIEM; fail-closed API-key authentication; sliding-window rate limiter; `/v1/batch` character budget guards; bounded `p95`/`max` latency & uptime telemetry; OpenAI-compatible client with deterministic local mock fallback. |
| **Role 3 — RBAC & SIEM** | `rbac_siem/` | **Python, SQLite, FastAPI Routers.** Role-Based Access Control (`ADMIN`, `ANALYST`, `VIEWER`) with granular permission enforcement (`require_permission`), structured `SecurityEvent` schema, SQLite persistent storage (`SIEMStorage`), and dedicated `/v1/logs*` & `/v1/siem/config` APIs. |
| **Role 4 — Data Loss Prevention** | `dlp/` | **Python Regex & Validators.** Input sanitizer (`sanitize_input`) and output validator (`validate_output`) with specialized Global + Indian PII/Financial/PAN/Passport detection and false-positive reduction. |
| **Role 5 — ML Rules Engine** | `ml_rules/` | **scikit-learn, joblib, Python.** Multi-layer de-obfuscation normalizer, deterministic rule engine with `RT007` quoted-data guard, ML jailbreak classifier (`jailbreak_model.joblib`), thread-safe dynamic JSON policy engine (`default_policy.json`), and standalone benchmark suite. |
| **Role 6 — Red Team Suite** | `red_team/` | **Python, HTTPX.** Automated adversarial attack simulator, curated payload dataset (`attacks.json`), live firewall HTTP test client, and Precision / Accuracy / F1 / Block-Rate evaluator. |

---

## 📡 API Reference

Interactive OpenAPI / Swagger documentation is automatically served at `http://127.0.0.1:8000/docs`.

| Method | Endpoint | Access / Guard | Description |
| :---: | :--- | :--- | :--- |
| `GET` | `/health` | Public (Hardened) | Service health, active modules (`ml_rules`, `dlp`, `rbac`, `siem`), and policy-leak guard |
| `POST` | `/v1/chat` | Rate-Limited (+ Optional Auth) | Full Zero-Trust prompt pipeline (`HTTP 403` on firewall block, DLP masking on input/output) |
| `POST` | `/v1/batch` | Auth + Char Budget Guard | Batch prompt evaluation through `ml_rules` with aggregate statistics and payload size caps |
| `POST` | `/redteam/check` | Telemetry-Isolated | Red Team evaluation hook (always returns `HTTP 200` with `blocked: bool`; excluded from live prod stats) |
| `GET` | `/v1/stats` | Protected (`X-API-Key`) | Live telemetry snapshot: total/allowed/blocked counts, block rate, PII redactions, uptime, `p95` & `max` latency |
| `GET / PUT` | `/v1/policy` | RBAC (`ADMIN` for write) | Read or dynamically update sensitivity, `max_length`, custom keywords, and allowlists (thread-safe) |
| `POST` | `/v1/policy/reset` | RBAC (`ADMIN`) + Audited | Reset active firewall policy back to `ml_rules/default_policy.json` |
| `GET` | `/v1/rbac/me` | Protected (`X-API-Key`) | Returns authenticated principal's resolved `user_id`, `role`, and granted RBAC permissions |
| `GET` | `/v1/siem/config` | RBAC (`MANAGE_USERS`) | Read-only RBAC role-to-permission policy matrix |
| `GET` | `/v1/logs` | Protected (SIEM Read) | Paginated SIEM audit log query (`limit`, `offset`, `severity`, `event_type`) |
| `GET` | `/v1/logs/blocked` | Protected (SIEM Read) | Filtered feed of blocked jailbreak & prompt-injection events for the SOC dashboard |
| `GET` | `/v1/logs/summary` | Protected (SIEM Read) | Aggregated SIEM counts grouped by severity and event type for dashboard charts |
| `GET` | `/v1/logs/export` | Protected (SIEM Export) | Export SIEM audit trail as formula-injection-safe CSV or JSON (`?format=csv\|json`) |

---

## 🚀 Quick Start

### 1. Clone & Install Backend Dependencies

```bash
git clone [https://github.com/rudyys0712/LLM-GUARD-BY-AXLERO-SOLUTIONS.git](https://github.com/rudyys0712/LLM-GUARD-BY-AXLERO-SOLUTIONS.git)
cd LLM-GUARD-BY-AXLERO-SOLUTIONS

# Create & activate virtual environment
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Configure Environment (Fail-Closed API Keys)

Copy `.env.example` to `.env` (or export variables in your shell). Protected routes fail closed with `HTTP 401` until `LLM_GUARD_API_KEYS` is configured:

```powershell
# PowerShell example
$env:LLM_GUARD_API_KEYS = "sk-admin-demo:ADMIN:sec-admin,sk-analyst-demo:ANALYST:soc-analyst,sk-viewer-demo:VIEWER:soc-viewer"
uvicorn proxy.main:app --reload --port 8000
```

> **Zero-Cost Local Mode:** If `LLM_API_URL` / `LLM_API_KEY` are left unset, `proxy/llm_client.py` automatically runs a deterministic local mock LLM so the entire pipeline works offline with zero API charges.

### 3. Launch the React 19 SOC Dashboard

Open a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Access the SOC Command Center at `http://localhost:5173` and enter one of your configured API keys (e.g., `sk-admin-demo`) in the API Key modal.

### 4. Run the 1-Click 6-Stage Live Demo

Runs all six security stages end-to-end in-process (Health Check → Jailbreak `403` Block → `RT007` Quoted-Data Safe Allow → Input DLP Masking → RBAC Enforcement → SIEM CSV Export):

```bash
python demo_walkthrough.py
```

### 5. Run the Full Test Suite & ML Benchmark

```bash
# Run all 640 automated backend tests
pytest -v

# Run the ML Rules jailbreak & latency benchmark
python ml_rules/benchmark.py
```

### 6. Run with Docker (Hardened Non-Root Container)

```bash
docker build -t llm-guard-proxy .
docker run --rm -p 8000:8000 \
  -e LLM_GUARD_API_KEYS="sk-admin-demo:ADMIN:sec-admin" \
  llm-guard-proxy
```

---

## ⚙️ Configuration Reference

All runtime controls are documented in [`.env.example`](.env.example):

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `LLM_GUARD_API_KEYS` | *(empty — fail-closed)* | **Required for protected routes.** Comma-separated `<secret_key>:<ROLE>[:<user_id>]` entries |
| `LLM_GUARD_REQUIRE_CHAT_AUTH` | `false` | Set `true` in production to enforce `X-API-Key` authentication on `/v1/chat` |
| `LLM_GUARD_STRICT_IP_RATE_LIMIT` | `false` | Set `true` in production to ignore untrusted `X-Client-ID` headers and rate-limit strictly by IP |
| `LLM_GUARD_ALLOWED_ORIGINS` | `localhost:3000,5173` | Explicit comma-separated CORS origins allowed to call the proxy |
| `LLM_GUARD_SIEM_DB` | OS temp directory | Custom filesystem path for the SQLite SIEM audit database |
| `LLM_API_URL` | *(local mock)* | Optional upstream OpenAI-compatible `/v1/chat/completions` endpoint |
| `LLM_API_KEY` | *(unset)* | API key for the upstream LLM provider |
| `LLM_MODEL` | `gpt-4o-mini` | Upstream model identifier |

---

## 📁 Repository Structure

<details>
<summary><strong>Click to expand complete project layout</strong></summary>

```text
LLM-GUARD-BY-AXLERO-SOLUTIONS/
├── .github/workflows/ci.yml        # Automated GitHub Actions CI pipeline
├── proxy/                          # Role 2: FastAPI Proxy Gateway, Auth, Rate Limit, Telemetry
│   ├── main.py                     # App entrypoint, CORS, routes, RBAC & SIEM wiring
│   ├── pipeline.py                 # Core Zero-Trust request/response execution pipeline
│   ├── auth.py                     # Fail-closed server-side API-key registry & identity parser
│   ├── middleware.py               # Sliding-window rate limiter & X-Request-ID tracing
│   ├── telemetry.py                # Bounded p95/max latency percentiles & uptime metrics
│   ├── siem_bridge.py              # Anti-spoof SIEM event emitter
│   ├── llm_client.py               # OpenAI-compatible client + local mock fallback
│   └── test_*.py                   # Comprehensive proxy & security hardening test suites
├── ml_rules/                       # Role 5: Two-Layer Prompt Firewall & ML Classifier
│   ├── normalizer.py               # Multi-layer de-obfuscation (Unicode Tags, BiDi, HTML, URL, B64, Hex, Leet)
│   ├── rules_engine.py             # Deterministic OWASP rules + RT007 context-aware guard
│   ├── classifier.py               # TF-IDF + Logistic Regression model with SHA-256 cache validation
│   ├── policy.py                   # Thread-safe dynamic policy & sensitivity engine
│   ├── benchmark.py                # Block-rate, false-positive, and latency benchmark runner
│   └── test_*.py                   # Evasion, obfuscation, XSS/exfiltration, and policy tests
├── dlp/                            # Role 4: Bidirectional Data Loss Prevention
│   ├── detector.py                 # Global + Indian PII/PAN/Passport/financial pattern detectors
│   ├── masker.py                   # Deterministic token redaction engine
│   ├── input_sanitizer.py          # Pre-LLM prompt PII sanitization
│   ├── output_validator.py         # Post-LLM response leak redaction
│   └── test_dlp.py                 # DLP & false-positive reduction test suite
├── rbac_siem/                      # Role 3: RBAC Policy Engine & SQLite SIEM Store
│   ├── rbac/                       # Roles, Permissions, and FastAPI access-control guards
│   ├── siem/                       # SecurityEvent schema, SIEMLogger, SQLite SIEMStorage
│   ├── api/                        # Mounted /v1/logs* & /v1/siem/config routers
│   └── tests/                      # RBAC & SIEM API integration tests
├── red_team/                       # Role 6: Automated Adversarial Testing Suite
│   ├── attacks.json                # Curated adversarial & benign benchmark payloads
│   ├── simulator.py                # Automated campaign runner against live proxy
│   ├── metrics.py                  # Precision, Recall, F1, and Block-Rate analytics
│   └── test_*.py                   # Red team unit & error-handling tests
├── frontend/                       # Role 1: React 19 + Vite 7 + Tailwind CSS 4 SOC Dashboard
│   ├── src/pages/                  # Dashboard, Logs, Settings views
│   ├── src/components/             # StatCard, BlockedPrompts, SIEMLogs, RBACStatus, SensitivityControl, ApiKeyModal
│   └── src/context/                # CommandCenterContext state & live API integration
├── demo_walkthrough.py             # 1-click 6-stage live security walkthrough
├── Dockerfile                      # Hardened non-root Python 3.12 container with HEALTHCHECK
├── .env.example                    # Documented security & runtime environment template
└── requirements.txt                # Pinned minimum backend dependencies
```

</details>

---

<div align="center">

**LLM-Guard** • Engineered by **Axlero Solutions**  
*Zero-Trust Defense for Enterprise Generative AI*

</div>
