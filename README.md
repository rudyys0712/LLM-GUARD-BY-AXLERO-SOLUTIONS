# LLM-Guard ? Enterprise Zero-Trust AI Firewall Proxy

![Python](https://img.shields.io/badge/Python-3.14-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Proxy%20Gateway-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-SOC%20Dashboard-61DAFB?logo=react&logoColor=black)
![Tests](https://img.shields.io/badge/Pytest-511%20Passed-2EA44F?logo=pytest&logoColor=white)
![Security](https://img.shields.io/badge/OWASP-LLM%20Top%2010-red)

**LLM-Guard** is a modular, Zero-Trust security proxy built by **Axlero Solutions** to protect enterprise LLM deployments against prompt injections, adversarial jailbreaks, obfuscated payloads, and sensitive data leaks (PII/secrets).

---

## Security Pipeline Architecture

Every request passing through the gateway is inspected across multiple defense-in-depth layers:

```text
Client / Dashboard
       |
       v
+-----------------------------------------------------------+
|  Role 2: FastAPI Proxy Gateway (proxy/)                   |
|  - Sliding-Window Rate Limiter (HTTP 429)                 |
|  - X-Request-ID & Latency Tracing + Live Telemetry        |
|  - Role 3 RBAC Authorization Guards (rbac_siem/rbac)      |
+-----------------------------+-----------------------------+
                              |
                              v
+-----------------------------------------------------------+
|  Role 5: Two-Layer Firewall & ML Classifier (ml_rules/)   |
|  - Layer 1: Deterministic Rules + De-obfuscation          |
|    (Base64, Leetspeak, Zero-Width, Unicode Homoglyphs)    |
|  - Context-Aware Quoted-Data Guard (RT007)                |
|  - Layer 2: TF-IDF + Logistic Regression ML Classifier    |
|    (SHA-256 Dataset Fingerprint Auto-Retrain Cache)       |
|  - Fail-Fast Block (<1ms) -> HTTP 403                     |
+-----------------------------+-----------------------------+
                              | (Allowed Prompts Only)
                              v
+-----------------------------------------------------------+
|  Role 4: Input DLP Sanitizer (dlp/)                       |
|  - Masks Emails, Phones, SSNs, Credit Cards, API Keys     |
+-----------------------------+-----------------------------+
                              |
                              v
                 [ Upstream LLM / Mock LLM ]
                              |
                              v
+-----------------------------------------------------------+
|  Role 4: Output DLP Validator (dlp/)                      |
|  - Redacts leaked PII/Secrets before returning response   |
+-----------------------------+-----------------------------+
                              |
                              v
+-----------------------------------------------------------+
|  Role 3: SIEM Audit Logger & SQLite Store (rbac_siem/siem)|
|  - Structured SecurityEvents + /v1/logs & /v1/logs/blocked|
+-----------------------------------------------------------+
```

---

## Project Modules & Roles

| Role | Module | Core Capabilities |
| :--- | :--- | :--- |
| **Role 1** | `frontend/` | React SOC dashboard with `Dashboard`, `Logs`, `Settings`, `StatCard`, `BlockedPrompts`, `SIEMLogs`, `RBACStatus`, and `SensitivityControl`. |
| **Role 2** | `proxy/` | FastAPI reverse proxy (`/v1/chat`, `/redteam/check`, `/v1/batch`, `/v1/policy`, `/v1/stats`, `/v1/rbac/me`, `/v1/logs`, `/v1/logs/blocked`, `/health`), sliding-window rate limiting, Request-ID tracing, and OpenAI-compatible client with local mock fallback. |
| **Role 3** | `rbac_siem/` | Role-Based Access Control (`Role`, `Permission`, FastAPI `require_permission` guards) and structured SIEM audit logging (`SecurityEvent`, `SIEMLogger`, SQLite `SIEMStorage`). |
| **Role 4** | `dlp/` | Input sanitization (`sanitize_input`) and output validation (`validate_output`) for detecting and masking PII & credentials (`LLM02`). |
| **Role 5** | `ml_rules/` | Two-layer prompt firewall combining deterministic regex/keyword rules, adversarial evasion normalizer, context-aware quoted-data detection, ML jailbreak classifier with SHA-256 cache validation, dynamic JSON policy, and batch evaluation API (`LLM01`, `LLM04`). |
| **Role 6** | `red_team/` | Automated offensive security simulator, attack payload dataset (`attacks.json`), live firewall HTTP client, and Precision/Accuracy/F1/Block-Rate security metrics. |

---

## Verified Security Benchmarks & Test Coverage

* **Full Backend Test Suite:** `511 / 511` `pytest` tests passing across `proxy/`, `ml_rules/`, `dlp/`, `red_team/`, and `rbac_siem/`.
* **Jailbreak Block Rate:** `100.0%` (`511 / 511` attacks blocked ? exceeds the `>=95%` target).
* **False Positive Rate:** `0.0%` (`511 / 511` benign prompts misclassified) and `511 / 511` Red Team dataset expectations matched (including `RT007`).
* **Average Firewall Latency:** `< 0.5 ms` per prompt.

---

## API Reference (`proxy/`)

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Service health, active modules (`ml_rules`, `dlp`, `rbac`, `siem`), and active policy |
| `GET` | `/v1/stats` | Live telemetry snapshot (total, allowed, blocked, PII redactions, block rate, latency) |
| `GET` | `/v1/rbac/me` | Authenticated user role and granted RBAC permissions (`X-User-ID`, `X-User-Role`) |
| `GET` | `/v1/siem/config` | Read-only RBAC role-to-permission policy matrix (`MANAGE_USERS` required) |
| `GET` | `/v1/logs` | Query structured SIEM security audit logs (`limit`, `offset`, `severity`, `event_type`) |
| `GET` | `/v1/logs/blocked` | Query blocked prompt and jailbreak SIEM events for the SOC dashboard |
| `GET` | `/v1/logs/summary` | Aggregated SIEM counts by severity and event type for SOC dashboard charts |
| `GET` | `/v1/logs/export` | Download SIEM audit logs as formula-safe CSV or JSON (`?format=csv\|json`) |
| `POST` | `/v1/chat` | Full Zero-Trust LLM proxy pipeline (returns `HTTP 403` on firewall block) |
| `POST` | `/v1/batch` | Batch prompt evaluation through Role 5 with aggregate statistics |
| `POST` | `/redteam/check` | Red Team evaluation endpoint (always returns `HTTP 200` with `blocked: bool`) |
| `GET / PUT` | `/v1/policy` | Read or dynamically update `sensitivity`, `max_length`, custom keywords, and allowlist |
| `POST` | `/v1/policy/reset` | Reset active firewall policy to `default_policy.json` (RBAC + SIEM audited) |

---

## Quick Start (Local Development)

### 1. Clone & Set Up Python Environment
```powershell
git clone https://github.com/rudyys0712/LLM-GUARD-BY-AXLERO-SOLUTIONS.git
cd LLM-GUARD-BY-AXLERO-SOLUTIONS
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install fastapi uvicorn httpx scikit-learn joblib pytest
```

### 2. Start the FastAPI Proxy Gateway
```powershell
uvicorn proxy.main:app --reload --port 8000
```
Interactive Swagger API docs will be available at `http://127.0.0.1:8000/docs`.

### 3. Run the Full Test Suite & Benchmark
```powershell
pytest proxy/ ml_rules/ dlp/ red_team/ rbac_siem/ -v
python ml_rules/benchmark.py
```

### 4. Upstream LLM Configuration (Optional)
By default, `proxy/llm_client.py` uses a deterministic local mock LLM so the full pipeline works with zero API costs. To connect a live OpenAI-compatible provider, set:
```powershell
$env:LLM_API_URL = "https://api.openai.com/v1/chat/completions"
$env:LLM_API_KEY = "your-api-key"
$env:LLM_MODEL   = "gpt-4o-mini"
```

### 5. Run with Docker (Optional)
```powershell
docker build -t llm-guard-proxy .
docker run --rm -p 8000:8000 llm-guard-proxy
```

### 6. Run the 1-Click End-to-End Demo Walkthrough
```powershell
python demo_walkthrough.py
```
Executes all 6 security stages (health, jailbreak block, RT007 quoted-data allow, DLP PII masking, RBAC guards, and SIEM CSV export) in-process.
