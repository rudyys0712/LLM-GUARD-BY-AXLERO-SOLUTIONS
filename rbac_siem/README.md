# LLM-Guard Role 3: RBAC and SIEM

Role-based access control (`rbac_siem/rbac/`) and security event logging and storage (`rbac_siem/siem/`) for LLM-Guard, a firewall that sits in front of LLM calls. This document describes what the code does today, including what is not finished.

> **Status: not production-ready.** Authorization is implemented and tested. Authentication is a static API key list read from an environment variable (see [Limitations](#15-current-limitations-and-future-improvements)).

## 1. Project Overview

| Package | Purpose |
|---|---|
| `rbac_siem/rbac/` | Roles, permissions, and the authorization engine with FastAPI dependencies |
| `rbac_siem/siem/` | Validated security events, a JSON logger, and append-only SQLite storage |
| `rbac_siem/api/` | Read-only HTTP routers for SIEM logs and the role/permission policy |
| `proxy/` (Role 2) | The gateway that wires Role 3 into the application (`auth.py`, `main.py`, `siem_bridge.py`) |

## 2. Role 3 Responsibilities

- Decide who may do what (authorization), as one central policy.
- Define the security event record and keep it free of control characters and common secret formats.
- Store events durably and serve them back through permission-protected, read-only endpoints.

`rbac_siem` performs **authorization only**. Identifying the caller is done by `proxy/auth.py`.

## 3. RBAC Architecture

Imports flow one way: `roles` <- `permissions` <- `access_control`. Importing `rbac_siem.rbac` does not need FastAPI.

- `Role.parse()` and `Permission.parse()` accept only exact members or exact strings. There is no trimming, case folding or wildcard.
- Routes ask for a **permission**. Application code never branches on a role.
- Failures deny. A missing identity, an unknown permission or an unmapped role is refused.
- Denial logs and HTTP bodies are generic (`Authentication required`, `Access denied`).

## 4. Available Roles

`ADMIN`, `ANALYST`, `VIEWER` (`rbac/roles.py`).

## 5. Permission System

Each role lists its permissions explicitly. There is no inheritance. The table is read-only at runtime (`rbac/permissions.py`).

| Permission | ADMIN | ANALYST | VIEWER |
|---|:-:|:-:|:-:|
| `VIEW_DASHBOARD` | yes | yes | yes |
| `VIEW_LOGS` | yes | yes | yes |
| `VIEW_RBAC_STATUS` | yes | yes | yes |
| `VIEW_SYSTEM_CONFIG` | yes | yes | |
| `CHANGE_SENSITIVITY` | yes | | |
| `MODIFY_FIREWALL_CONFIG` | yes | | |
| `MANAGE_USERS` | yes | | |

`CHANGE_SENSITIVITY` and `MANAGE_USERS` (beyond the config route) are defined but no proxy route in `proxy/main.py` uses `CHANGE_SENSITIVITY`.

## 6. Access Control and Authentication

**Authorization** (`rbac/access_control.py`):

- `AuthenticatedUser(user_id, role)` is a frozen dataclass. The role must be a `Role` member and the user ID is validated.
- `authorize()` returns a result and `enforce()` raises. A missing or invalid identity gives **401**. A permission that is not granted gives **403**.
- `require_permission(Permission.X)` builds a FastAPI dependency.
- `authorize_role_assignment()` requires `MANAGE_USERS` and refuses changing your own role. No route calls it yet.
- `get_current_user()` is the integration point. By default it always raises, so an app that forgot to wire authentication answers 401.

**Authentication** (`proxy/auth.py`, `resolve_request_user`), wired in `proxy/main.py` with `app.dependency_overrides[get_current_user] = resolve_request_user`:

- Identity comes only from the server-side registry in the `LLM_GUARD_API_KEYS` environment variable: comma-separated `key:ROLE[:user_id]` entries. Keys cannot contain `,` or `:`.
- The client sends the key as `X-API-Key` or `Authorization: Bearer <key>`. Comparison uses `hmac.compare_digest`.
- `X-User-ID` and `X-User-Role` are **not read**.
- With no registry, an invalid entry, a duplicate key, or no key presented, the request is rejected with 401. One bad entry rejects the whole registry and logs only the entry number.

> The `proxy/auth.py` in the inspected project is the revised, fail-closed version. Earlier versions fell back to header-based roles and defaulted to ADMIN. Any older documentation that mentions `X-User-Role` or `LLM_GUARD_ENFORCE_RBAC` (including `proxy/README.md`) is out of date.

## 7. SIEM Architecture

- `siem/event_schema.py`: immutable, validated `SecurityEvent`. Error messages name the field only, never the value.
- `siem/logger.py`: `SIEMLogger` writes one single-line, ASCII-only JSON record per event through Python's `logging`.
- `siem/log_storage.py`: `SIEMStorage`, an append-only SQLite store with no update or delete.
- `proxy/siem_bridge.py`: `ProxySIEMBridge` builds events for the proxy, stores them and logs them.
- The SIEM core uses only the standard library.

## 8. Event Logging and Storage

**Event fields:** `event_id`, `timestamp` (UTC), `event_type`, `severity`, `status`, `action`, `source`, `reason`, `user_id`, `user_role`, `metadata`.

- Event types: `PROMPT_BLOCKED`, `JAILBREAK_DETECTED`, `PII_DETECTED`, `UNAUTHORIZED_ACCESS`, `CONFIGURATION_CHANGED`, `OUTPUT_VALIDATION_FAILED`, `REQUEST_ALLOWED`, `AUTHORIZATION_FAILED`.
- Severities (lowest to highest): `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`. Statuses: `SUCCESS`, `BLOCKED`, `FAILED`.
- `metadata` is a flat mapping of at most 20 keys and 4096 bytes. Key names such as `password`, `token`, `prompt` and `response` are rejected, as are values that look like well-known secrets.

**Storage API (`SIEMStorage`):** `initialize()`, `close()`, `store_event()`, `get_event()`, `query_events()`, `count_events()`. It also works as a context manager.

```python
from rbac_siem.siem import SIEMStorage

with SIEMStorage("data/siem_events.db") as storage:
    total = storage.count_events()
    events = storage.query_events(limit=50, offset=0, newest_first=True)
```

- Queries filter by `event_type`, `severity`, `min_severity`, time range, `user_id` and `source`. `limit` is at most 1000.
- Every SQL value is a bound parameter. Rows are re-validated when read, and corrupt rows raise `StorageIntegrityError`.
- On POSIX the database file is created with mode 0600.
- The database location is set by `LLM_GUARD_SIEM_DB`. `ProxySIEMBridge` falls back to a file in the system temp directory when it is unset. `rbac_siem/api/logs.py` has no fallback and answers 503.
- **No redaction happens here.** DLP must clean content before an event is built.

## 9. API Endpoints

All Role 3 endpoints are read-only (`GET`). Every endpoint below requires a valid API key.

**Routers in `rbac_siem/api/`:**

| Method and path | Permission | Registered in `proxy/main.py`? |
|---|---|---|
| `GET /v1/siem/config` | `MANAGE_USERS` | Yes |
| `GET /v1/siem/logs` | `VIEW_LOGS` | **No** |

`GET /v1/siem/logs` supports `event_type`, `severity`, `start_time` and `end_time` (ISO-8601 with timezone), `limit` (1-200, default 50) and `offset`. It returns `total`, `limit`, `offset` and `logs`, newest first. Each entry holds only `event_id`, `timestamp`, `event_type`, `severity`, `status`, `action` and `source`. It never returns `reason`, `user_id`, `user_role` or `metadata`. Invalid parameters give 422 and storage problems give a generic 503 or 500.

**Role 3 routes defined directly in `proxy/main.py`:**

| Method and path | Permission |
|---|---|
| `GET /v1/rbac/me` | `VIEW_RBAC_STATUS` |
| `GET /v1/stats` | `VIEW_DASHBOARD` |
| `GET /v1/logs`, `/v1/logs/blocked`, `/v1/logs/summary`, `/v1/logs/export` | `VIEW_LOGS` |
| `POST /v1/batch` | `VIEW_DASHBOARD` |
| `GET /v1/policy` | `VIEW_SYSTEM_CONFIG` |
| `PUT /v1/policy`, `POST /v1/policy/reset` | `MODIFY_FIREWALL_CONFIG` |

The `/v1/logs*` routes return **full events**, including `reason`, `user_id`, `user_role` and `metadata`, to any role that holds `VIEW_LOGS` (all three roles).

**Routes with no authentication:** `GET /health` (shows the active policy), `POST /redteam/check`, `POST /v1/chat`.

## 10. Project Directory Structure

```
rbac_siem/
  api/        config.py, logs.py, __init__api.py (not an active package initializer)
  rbac/       roles.py, permissions.py, access_control.py, __init__.py
  siem/       event_schema.py, logger.py, log_storage.py, __init__.py
  tests/      test_rbac.py, test_siem.py, test_api.py
  config/     empty placeholder
  README.md   older Role 3 notes (partly out of date)
proxy/        main.py, auth.py, siem_bridge.py, middleware.py, tests (test_*.py)
```

`api/__init__api.py` is not named `__init__.py`, so its lazy exports do nothing. Import the routers from the submodules.

## 11. Installation and Dependencies

`requirements.txt`: `fastapi>=0.115.0`, `uvicorn[standard]>=0.30.0`, `httpx>=0.27.0`, `pydantic>=2.7.0`, `scikit-learn>=1.5.0`, `joblib>=1.4.0`, `pytest>=8.0.0`. The code uses modern typing syntax; testing here used Python 3.13.

```bash
pip install -r requirements.txt
```

## 12. How to Run

Set the server-side key list first. Without it every protected route returns 401. Choose long, random keys and keep them out of source control.

```bash
export LLM_GUARD_API_KEYS="<key>:ADMIN:<admin-id>,<key>:VIEWER:<viewer-id>"
export LLM_GUARD_SIEM_DB="/path/to/siem_events.db"
uvicorn proxy.main:app --port 8000
```

```bash
curl -H "X-API-Key: <key>" http://localhost:8000/v1/rbac/me
```

Run from the repository root. Serve over HTTPS in any shared environment.

## 13. How to Run Tests

```bash
python -m pytest rbac_siem/tests      # RBAC, SIEM and API tests
python -m pytest proxy                 # proxy tests
python -m pytest                       # everything
```

Results from one run against the inspected files (Python 3.13):

| Suite | Result |
|---|---|
| `rbac_siem/tests` | 352 passed |
| `dlp` | 11 passed |
| Whole project, original `auth.py` | 446 passed, 1 failed, 1 error |
| Whole project, revised `auth.py` | 423 passed, 24 failed, 1 error |

- The failure and error that remain with the original `auth.py` come from files missing from the supplied copy: `red_team/attacks.json` and the `demo_walkthrough` module.
- The 24 extra failures with the revised `auth.py` are in `proxy/test_*.py` files (for example `test_rbac_batch.py`, `test_siem_logs.py`, `test_export_logs.py`). They authenticate with `X-User-ID` and `X-User-Role` headers, which are no longer accepted. **The tests need updating to send API keys.** I did not change them.

## 14. Security Considerations

- Authentication cannot be bypassed with client headers, and a missing credential never yields a role.
- Key comparison is constant time. Keys are not logged.
- Errors and log lines avoid echoing client-controlled values. Event text is checked for control characters to prevent log injection. CSV exports neutralize spreadsheet formulas.
- Authorization is checked before storage is touched in `rbac_siem/api/logs.py`.
- `SecurityEvent` secret checks are best-effort. They do not replace DLP.

## 15. Current Limitations and Future Improvements

**Limitations**

- Authentication is a static API key list in an environment variable: no expiry, hashing, per-user login, rotation without restart, or failed-attempt auditing. No JWT, OIDC or session provider is implemented.
- `rbac_siem/api/logs.py` is implemented and tested (61 API tests pass) but **not registered** in `proxy/main.py`, so `/v1/siem/logs` is not served.
- The older `/v1/logs*` routes expose more event fields than the new router does.
- `POST /v1/chat`, `/health` and `/redteam/check` require no authentication. In the inspected `main.py`, `/v1/chat` writes client-supplied `X-User-ID` and `X-User-Role` into the audit log. A revised `main.py` that stops this was prepared separately and is not confirmed to be applied.
- CORS allows every origin with credentials.
- `VIEWER` can call `/v1/batch`, which evaluates arbitrary prompts against the firewall.
- No route yet uses `authorize_role_assignment` or user management.
- The request rate limiter can be keyed on a client-chosen `X-Client-ID` unless `LLM_GUARD_STRICT_IP_RATE_LIMIT=true`.
- Existing proxy tests need updating (see section 13). Role 3 tests were not run against the full application with every dependency.

**Future work**

- Register the logs router and retire or tighten the older `/v1/logs*` routes.
- Replace static keys with a real identity provider and hashed key storage.
- Require authentication on `/v1/chat`, and log the verified identity.
- Update the proxy tests and `proxy/README.md`, and rename `__init__api.py`.

## Files inspected for this document

`rbac_siem/rbac/` (`roles.py`, `permissions.py`, `access_control.py`, `__init__.py`), `rbac_siem/siem/` (`event_schema.py`, `logger.py`, `log_storage.py`, `__init__.py`), `rbac_siem/api/` (`logs.py`, `config.py`, `__init__api.py`), `rbac_siem/tests/test_api.py`, `proxy/auth.py`, `proxy/main.py`, `proxy/siem_bridge.py`, `proxy/middleware.py`, `proxy/test_api_key_auth.py`, `proxy/README.md`, `rbac_siem/README.md` (partly), `requirements.txt`. `test_rbac.py` and `test_siem.py` were run but not read in full.
