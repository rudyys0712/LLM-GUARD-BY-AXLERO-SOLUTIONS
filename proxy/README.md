# Role 2 ? LLM-Guard FastAPI Reverse Proxy Gateway (`proxy/`)

Enterprise Zero-Trust AI Firewall Proxy integrating **Role 5 (`ml_rules/`)**, **Role 4 (`dlp/`)**, and **Role 3 (`rbac_siem/`)**.

## Key Features

* **Defense-in-Depth Pipeline (`proxy/pipeline.py`):** Fail-fast prompt firewall (`HTTP 403`) -> Input DLP masking -> Upstream OpenAI-compatible LLM (or deterministic local mock fallback) -> Output DLP redaction -> SIEM audit logging.
* **Security Middleware (`proxy/middleware.py`):** Per-client sliding-window rate limiting (`HTTP 429`, with `LLM_GUARD_STRICT_IP_RATE_LIMIT=true` anti-spoofing), 64 KB OWASP LLM04 payload size guard (`HTTP 413`, incl. `Transfer-Encoding: chunked` defense), `X-Request-ID` & `X-Process-Time-Ms` tracing, and strict HTTP security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`).
* **RBAC Authorization (`proxy/auth.py`):** Enforces `rbac_siem.rbac` permissions via `X-User-ID` and `X-User-Role` headers (set `LLM_GUARD_API_KEYS` for constant-time server-side API key auth, or `LLM_GUARD_ENFORCE_RBAC=true` for strict header mode).
* **SIEM Audit Bridge (`proxy/siem_bridge.py`):** Thread-safe SQLite audit logging, analytics summaries, and OWASP-safe CSV/JSON log exports.

## Endpoints

| Method | Endpoint | Permission | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Health check, active modules, and active policy |
| `GET` | `/v1/rbac/me` | `VIEW_RBAC_STATUS` | Current user role and granted permissions |
| `GET` | `/v1/siem/config` | `MANAGE_USERS` | Read-only Role 3 RBAC role-to-permission matrix |
| `GET` | `/v1/stats` | `VIEW_DASHBOARD` | Live telemetry snapshot for dashboard stat cards |
| `GET` | `/v1/logs` | `VIEW_LOGS` | Query structured SIEM logs (`severity`, `event_type`, `limit`, `offset`) |
| `GET` | `/v1/logs/blocked` | `VIEW_LOGS` | Query blocked prompt and jailbreak SIEM events |
| `GET` | `/v1/logs/summary` | `VIEW_LOGS` | Aggregated SIEM counts by severity and event type |
| `GET` | `/v1/logs/export` | `VIEW_LOGS` | Download SIEM logs as formula-safe `csv` or `json` (`?format=csv`) |
| `POST` | `/v1/chat` | Public | Main Zero-Trust LLM proxy endpoint (`HTTP 403` on block) |
| `POST` | `/v1/batch` | `VIEW_DASHBOARD` | Batch prompt evaluation with aggregate stats |
| `POST` | `/redteam/check` | Public | Role 6 Red Team simulator endpoint (`HTTP 200` with `blocked: bool`) |
| `GET / PUT` | `/v1/policy` | `VIEW_SYSTEM_CONFIG` / `MODIFY_FIREWALL_CONFIG` | Read or dynamically update firewall policy |
| `POST` | `/v1/policy/reset` | `MODIFY_FIREWALL_CONFIG` | Reset active policy to `default_policy.json` (SIEM audited) |

## Quick Run

```powershell
uvicorn proxy.main:app --reload --port 8000
pytest proxy/ -v
```

### HTTP Protocol & Header Hardening
- Sanitizes inbound `X-Request-ID` headers against log/header injection (`^[A-Za-z0-9._-]{1,64}$`).
- Rejects malformed or negative `Content-Length` headers with `HTTP 400`.
- Enforces API `Content-Security-Policy`, `Permissions-Policy`, and `X-Permitted-Cross-Domain-Policies` headers.
- Enforces explicit CORS origin allowlisting via `LLM_GUARD_ALLOWED_ORIGINS` (disables wildcard `*` with credentials) and generic `HTTP 500` responses to prevent stack-trace leakage (CWE-209).
- Prevents `/health` policy disclosure, blocks `/v1/chat` sensitivity downgrade below active policy, preserves SIEM evidence when untrusted identity headers fail validation, and enforces batch/policy schema DoS bounds.
