# Role 2 — LLM-Guard FastAPI Proxy Gateway (proxy)

Zero-Trust reverse proxy unifying **Role 5 (ml_rules)**, **Role 4 (dlp)**, **Role 6 (red_team)**, and **Role 1 (frontend)**.

## Request Security Pipeline

1. **Middleware (middleware.py):** Enforces per-client sliding-window rate limiting (HTTP 429) and attaches X-Request-ID & X-Process-Time-Ms tracing headers.
2. **Layer 1 & 2 Firewall (ml_rules):** Fail-fast blocking of prompt injections, jailbreaks, and obfuscated payloads (<1ms).
3. **Input DLP (dlp.sanitize_input):** Masks PII and secrets before forwarding to the upstream LLM.
4. **Upstream LLM (llm_client.py):** OpenAI-compatible HTTP client with automatic local mock fallback when LLM_API_URL / LLM_API_KEY are unset.
5. **Output DLP (dlp.validate_output):** Redacts leaked sensitive data from LLM responses before returning to the user.

## API Endpoints

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| GET | /health | Service health, active modules, and current policy (exempt from rate limit) |
| GET | /v1/stats | Live telemetry (total, allowed, blocked, PII redactions, block rate, avg latency) |
| POST | /v1/chat | Full Zero-Trust LLM proxy (returns HTTP 403 on firewall block) |
| POST | /redteam/check | Dedicated Red Team endpoint (always returns HTTP 200 with blocked: bool) |
| GET / PUT | /v1/policy | Read or dynamically update live sensitivity, max_length, and custom keywords |

## Local Run & Verification

~~~powershell
# Start proxy gateway on port 8000
.\.venv\Scripts\python.exe -m uvicorn proxy.main:app --reload --port 8000

# Run full integration test suite
.\.venv\Scripts\python.exe -m pytest proxy/ ml_rules/ dlp/ red_team/ -v
~~~
