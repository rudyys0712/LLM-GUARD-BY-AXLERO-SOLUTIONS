# RBAC + SIEM Module (Role 3)

Role-based access control and security-event logging for **LLM-Guard** (LLM-GUARD-BY-AXLERO-SOLUTIONS).

This module provides three things:

1. **RBAC** – a closed set of roles, a fixed role-to-permission policy, and an authorization engine with a FastAPI dependency.
2. **SIEM** – a validated security-event schema, a JSON-line logger, and an append-only SQLite event store.
3. **API** – two read-only HTTP routes: `GET /v1/siem/logs` and `GET /v1/siem/config`.

> **Status: standalone and not yet integrated.** Nothing in this package authenticates users, nothing emits events automatically, and the routes are not yet mounted in the main proxy. See [Limitations and pending work](#limitations-and-pending-work).

This README was written from the module's source code and test suite only. The main proxy, the frontend, the project-level README and the project `requirements` file were **not** available when it was written, so integration notes below describe what this module expects, not what the proxy or frontend currently do.

---

## Table of contents

- [Architecture](#architecture)
- [Folder structure](#folder-structure)
- [Roles and permissions](#roles-and-permissions)
- [Authentication and authorization](#authentication-and-authorization)
- [SIEM event schema](#siem-event-schema)
- [Logging](#logging)
- [Storage](#storage)
- [API reference](#api-reference)
- [Running the tests](#running-the-tests)
- [Integration notes](#integration-notes)
- [Limitations and pending work](#limitations-and-pending-work)

---

## Architecture

```
                       trusted identity (built by YOUR auth layer)
                                      │
                                      ▼
 HTTP request ──►  get_current_user (dependency override)  ──►  AuthenticatedUser(user_id, role)
                                      │
                                      ▼
                      require_permission(Permission.X)        rbac/access_control.py
                         │ 401 / 403 (generic bodies)
                         ▼
        ┌───────────────────────────────┐
        │ api/logs.py   GET /v1/siem/logs   (VIEW_LOGS)    │
        │ api/config.py GET /v1/siem/config (MANAGE_USERS) │
        └───────────────┬───────────────┘
                        ▼
           siem/log_storage.py  (SQLite, append-only)
                        ▲
                        │  store_event(...)   ← called by the producer (pending wiring)
   siem/event_schema.py  SecurityEvent ──► siem/logger.py (stderr JSON lines / extra handlers)
```

Design points that are visible in the code:

- **Authorization only.** The RBAC package never reads headers, cookies, query strings or bodies to work out who someone is. It consumes an `AuthenticatedUser` that the application's own authentication layer builds.
- **Fail closed.** Missing/malformed identity → 401. Unknown permission, unmapped role, or any validation failure → denial. With no identity wired up, every protected route returns 401.
- **Single policy table.** Role → permission mapping lives only in `rbac/permissions.py`. Application code should ask for a permission, not branch on a role.
- **Dependency direction.** `roles` ← `permissions` ← `access_control`. Importing `rbac_siem.rbac` does not require FastAPI (FastAPI is imported lazily inside `require_permission` and `register_exception_handlers`).
- **SIEM core is standard-library only** (`event_schema`, `logger`, `log_storage`). Only `api/` needs FastAPI and Pydantic.

## Folder structure

As shipped (`__pycache__` omitted):

```
rbac_siem/
├── .gitkeep
├── README.md                  # this file
├── api/
│   ├── .gitkeep
│   ├── __init__api.py         # see note below
│   ├── config.py              # GET /v1/siem/config
│   └── logs.py                # GET /v1/siem/logs
├── config/
│   └── .gitkeep               # empty placeholder
├── rbac/
│   ├── __init__.py            # public API (re-exports)
│   ├── access_control.py      # AuthenticatedUser, authorize/enforce, FastAPI dependency
│   ├── permissions.py         # Permission enum + role→permission policy
│   └── roles.py               # Role enum, RBACError, InvalidRoleError
├── siem/
│   ├── .gitkeep
│   ├── __init__.py            # public API (re-exports)
│   ├── event_schema.py        # SecurityEvent, EventType, Severity, EventStatus
│   ├── log_storage.py         # SIEMStorage (SQLite)
│   └── logger.py              # SIEMLogger
└── tests/
    └── test_rbac.py           # RBAC unit tests + HTTP tests (203 tests)
```

Notes on the layout (verified):

- **`api/__init__api.py` is not a package initializer.** Python only treats a file named exactly `__init__.py` that way. As the folder stands, `rbac_siem.api` imports as a namespace package, so `from rbac_siem.api import logs_router` raises `ImportError`. The submodule imports work and are what the code relies on: `from rbac_siem.api.logs import router`, `from rbac_siem.api.config import router`. The lazy-export code inside that file is therefore **inactive** until the file is renamed to `__init__.py` (not done here, to avoid modifying existing files).
- There is **no `rbac_siem/__init__.py`**; the top-level folder works as a namespace package when its parent directory is on `sys.path`.
- `config/` is an empty placeholder. No configuration files exist; the only runtime setting is an environment variable (see [Storage](#storage)).
- There are **no tests for the SIEM modules or the API routes** (see limitations).

## Roles and permissions

Roles (`rbac/roles.py`, `Role` enum): `ADMIN`, `ANALYST`, `VIEWER`.

Permissions (`rbac/permissions.py`, `Permission` enum): `VIEW_DASHBOARD`, `VIEW_LOGS`, `VIEW_RBAC_STATUS`, `CHANGE_SENSITIVITY`, `MODIFY_FIREWALL_CONFIG`, `MANAGE_USERS`, `VIEW_SYSTEM_CONFIG`.

Policy (explicit per role; no wildcards, no inheritance):

| Permission               | ADMIN | ANALYST | VIEWER |
|--------------------------|:-----:|:-------:|:------:|
| `VIEW_DASHBOARD`         | ✔ | ✔ | ✔ |
| `VIEW_LOGS`              | ✔ | ✔ | ✔ |
| `VIEW_RBAC_STATUS`       | ✔ | ✔ | ✔ |
| `VIEW_SYSTEM_CONFIG`     | ✔ | ✔ |   |
| `CHANGE_SENSITIVITY`     | ✔ |   |   |
| `MODIFY_FIREWALL_CONFIG` | ✔ |   |   |
| `MANAGE_USERS`           | ✔ |   |   |

A permission is only *defined* here. Only two are currently enforced by a route in this package: `VIEW_LOGS` (`/v1/siem/logs`) and `MANAGE_USERS` (`/v1/siem/config`). The others are available for the main application to enforce; no route in this module uses them.

The policy is stored as a read-only `MappingProxyType` of `frozenset`s. A `Role` that has no entry gets no permissions.

Strict parsing: `Role.parse()` and `Permission.parse()` accept only a member or an exact, plain `str` value. Case variants, surrounding whitespace, `"*"`, lists and `str` subclasses are rejected. `Role.parse` is meant for trusted data (e.g. a role loaded from your user store) – **never** use it to turn a client-sent value into a privilege.

## Authentication and authorization

### What this module does *not* do

It does **not** authenticate anyone. There is no login, token verification, session handling, password handling or user store in this package, and no default or demo identity.

### Trust contract

`AuthenticatedUser(user_id, role)` (frozen dataclass) must be built only by your authentication layer, from data the server verified (a server-side user store, or claims from a token the server verified).

> **Client-supplied role headers are not authentication.** A header such as `X-User-Role`, or a role in a request body, query string or cookie, must never be used to build an `AuthenticatedUser`. This package reads no headers or bodies for identity, and the test suite includes a test that a client-supplied role is ignored. Verified by probe: sending `X-User-Role: ADMIN` to `/v1/siem/logs` with no identity wired returns 401.

`AuthenticatedUser` validation: `user_id` must be a non-empty printable `str` of at most 128 characters with no leading/trailing whitespace; `role` must be a `Role` member (raw strings are rejected). Python cannot stop other code from instantiating the class – keeping that to the auth layer is a code-review rule.

### Wiring identity (required before any route works)

`get_current_user()` is the integration point. Its default implementation always raises `AuthenticationRequiredError`, so an application that has not wired identity answers **401** on every protected route. Provide your own dependency, which returns an `AuthenticatedUser` (or `None` if unauthenticated), by either:

```python
app.dependency_overrides[get_current_user] = my_auth_dependency
# or, per route:
require_permission(Permission.VIEW_LOGS, user_dependency=my_auth_dependency)
```

Also call `register_exception_handlers(app)`. Without it, a route that raises `AuthenticationRequiredError` surfaces as a 500 instead of 401.

### Decision flow

1. `authorize(user, permission)` returns an `AuthorizationResult(allowed, reason, permission)`; `bool(result)` equals `allowed`. It never raises on denial.
2. `enforce(user, permission)` returns the user or raises `AuthenticationRequiredError` (missing/invalid identity → 401) or `AuthorizationDeniedError` (anything else → 403).
3. `require_permission(permission, *, user_dependency=None)` builds the FastAPI dependency. The permission is validated when the route is defined, so a typo fails at startup (`InvalidPermissionError`). Response bodies are generic:
   - 401 → `{"detail": "Authentication required"}`
   - 403 → `{"detail": "Access denied"}`
4. Denials are logged server-side through the stdlib logger of `rbac_siem.rbac.access_control` as `rbac_denied reason=… user=… role=… permission=…`. Reasons (`AuthorizationReason`): `granted`, `missing_identity`, `invalid_identity`, `unknown_permission`, `permission_not_granted`, `invalid_role`, `invalid_target`, `self_role_change`.

### Role assignment (anti self-promotion)

`authorize_role_assignment(actor, target_user_id, new_role)` / `enforce_role_assignment(...)` **authorize** a role change; they do not perform it. Rules: the actor needs `MANAGE_USERS`, `target_user_id` must be a valid id, `new_role` must be an exact valid role, and the actor can never change their own role (including ADMIN). `enforce_role_assignment` returns the validated `Role` to use for the write. There is **no HTTP route** for role assignment in this package, and no user store to write to (pending).

### Other exports

`has_permission`, `get_role_permissions`, `role_has_permission`, plus exceptions `RBACError`, `InvalidRoleError`, `InvalidPermissionError`, `InvalidIdentityError`, `AuthenticationRequiredError`, `AuthorizationDeniedError`. `InvalidRoleError`/`InvalidIdentityError` are intentionally *not* mapped to HTTP responses; they indicate corrupt server data or a coding error and surface as a logged 500 (which still denies access).

## SIEM event schema

`SecurityEvent` (`siem/event_schema.py`) is an immutable (`frozen`, `slots`, keyword-only) dataclass. Every instance is fully validated at construction. Validation errors raise `SecurityEventValidationError` naming only the field, never the rejected value.

| Field        | Type | Required | Rules |
|--------------|------|:--------:|-------|
| `event_type` | `EventType` | yes | enum member or its exact string |
| `severity`   | `Severity`  | yes | enum member or its exact string |
| `action`     | `str` | yes | `[A-Z][A-Z0-9_]{0,63}` (e.g. `BLOCK`) |
| `status`     | `EventStatus` | yes | enum member or its exact string |
| `source`     | `str` | yes | `[a-z][a-z0-9_.\-]{0,63}` (e.g. `ml_rules`) |
| `reason`     | `str` | yes | non-blank, max 256 chars, no control/format characters, no recognised secret patterns |
| `user_id`    | `str \| None` | no | `[A-Za-z0-9][A-Za-z0-9_.:@\-]{0,127}` |
| `user_role`  | `str \| None` | no | `[A-Za-z][A-Za-z0-9_\-]{0,31}`; format check only – it **cannot verify** a role is genuine, so pass it from the authenticated context only |
| `metadata`   | flat mapping | no | see below; stored as a read-only mapping |
| `event_id`   | `str` | no | canonical lower-case UUID; auto-generated UUID4 |
| `timestamp`  | aware `datetime` | no | naive values rejected; normalised to UTC; defaults to now (UTC) |

Enums:

- `EventType`: `PROMPT_BLOCKED`, `JAILBREAK_DETECTED`, `PII_DETECTED`, `UNAUTHORIZED_ACCESS`, `CONFIGURATION_CHANGED`, `OUTPUT_VALIDATION_FAILED`, `REQUEST_ALLOWED`, `AUTHORIZATION_FAILED`
- `Severity` (lowest → highest): `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`
- `EventStatus`: `SUCCESS`, `BLOCKED`, `FAILED`

Metadata rules: at most 20 keys; keys match `[A-Za-z][A-Za-z0-9_]{0,63}`; values are `None`, `bool`, `int` (|n| ≤ 2^53), finite `float`, `str` (≤ 256 chars, no control characters, no secret patterns), or a flat list/tuple of those (≤ 20 items); no nesting; serialised size ≤ 4096 bytes. Keys containing words such as `password`, `secret`, `token`, `apikey`, `credential`, `cookie`, `authorization`, `bearer`, `prompt`, `response`, `completion`, or the substrings `api_key`, `private_key`, `access_key`, are rejected.

`to_dict()` returns a JSON-safe dict with the keys `event_id, timestamp, event_type, severity, user_id, user_role, action, status, source, reason, metadata` (timestamp is ISO-8601 with microseconds). `to_json()` returns a compact single-line, ASCII-only JSON string (JSONL-safe).

> **The secret checks are best-effort only.** They do not redact anything. DLP/sanitisation must happen *before* an event is created. Pass short, pre-sanitised descriptors (rule names, counts, lengths, hashes) – never raw prompts, responses, credentials or tokens.

## Logging

`SIEMLogger` (`siem/logger.py`) emits validated events through the standard `logging` module, one single-line, printable-ASCII JSON record per event.

```python
from rbac_siem.siem import EventStatus, EventType, SIEMLogger, SecurityEvent, Severity

siem = SIEMLogger(name="llm_guard.siem", level="INFO")
siem.log_event(SecurityEvent(
    event_type=EventType.PROMPT_BLOCKED, severity=Severity.HIGH,
    action="BLOCK", status=EventStatus.BLOCKED, source="ml_rules",
    reason="jailbreak rule matched", metadata={"rule": "R-12"},
))
```

- Constructor: `SIEMLogger(name="llm_guard.siem", level=logging.INFO, *, handlers=None, add_default_handler=True, propagate=False, revalidate=True)`. Instances with the same `name` share one stdlib logger (level and handlers).
- Default handler writes to `sys.stderr` as `<UTC time>Z <LEVEL> <logger name> <json>`. No file or database I/O happens in this class.
- `log_event(event)` maps severity to level: `INFO`/`LOW` → INFO, `MEDIUM` → WARNING, `HIGH` → ERROR, `CRITICAL` → CRITICAL. `info/warning/error/critical(event)` override the level.
- Each record carries the event dict in `record.siem_payload` (plus `siem_event_id`, `siem_event_type`, `siem_severity`, `siem_status`) so extra handlers can use it.
- Events are re-validated before logging by default (`revalidate=True`). Failures raise `SIEMLoggingError` (never swallowed; message contains no event content). A broken handler is reported to the caller after all handlers have run.
- Public properties/methods: `name`, `level`, `set_level()`.
- `DEFAULT_LOGGER_NAME`, `SEVERITY_LEVELS`, `level_for_severity` are importable from `rbac_siem.siem.logger` (not re-exported from the package).

## Storage

`SIEMStorage` (`siem/log_storage.py`) is a thread-safe, **append-only** SQLite store (standard-library `sqlite3`). There is no update or delete API.

```python
from rbac_siem.siem import SIEMStorage

with SIEMStorage(db_path="data/siem_events.db") as storage:   # initialize() on enter, close() on exit
    storage.store_event(event)                 # -> True; DuplicateEventError on repeated event_id
    storage.get_event(event.event_id)          # -> SecurityEvent | None
    storage.query_events(min_severity="MEDIUM", limit=50)
    storage.count_events(event_type="PROMPT_BLOCKED")
```

- Constructor: `SIEMStorage(db_path="siem_events.db", *, busy_timeout=5.0, create_dirs=True)`. It performs no I/O; call `initialize()` or use `with`. `":memory:"` is supported.
- `store_event(event, *, ignore_duplicates=False) -> bool`: re-validates the event, writes it in a `BEGIN IMMEDIATE` transaction. An existing `event_id` raises `DuplicateEventError`, unless the stored record is identical and `ignore_duplicates=True` (returns `False`).
- `query_events(*, event_type, severity, min_severity, start_time, end_time, user_id, source, limit=100, offset=0, newest_first=True)`: filters combine with AND; `event_type`/`severity` accept one value or several; `start_time`/`end_time` are inclusive and must be timezone-aware; `limit` is 1–1000.
- `count_events(...)`: same filters, returns an `int`.
- Schema: table `siem_events(event_id PRIMARY KEY, timestamp_us, timestamp, event_type, severity, source, user_id, payload)`, where `payload` is the event's full JSON. Indexes on `timestamp_us`, `(event_type, timestamp_us)` and `(severity, timestamp_us)`. `PRAGMA user_version` is 1; a database with a newer version is refused.
- File handling: WAL journal mode, `synchronous = FULL`; new database files are created with mode `0o600` and new parent directories with `0o700` (POSIX).
- Rows are re-validated on read (`StorageIntegrityError` for corrupt or inconsistent rows). Error messages never contain the path, SQL, or event content.
- Errors: `SIEMStorageError` (base), `StorageValidationError`, `StorageNotInitializedError`, `DuplicateEventError`, `StorageDatabaseError`, `StorageIntegrityError`.
- **Nothing is redacted or encrypted.** Whatever the validated event contains is stored in plain text. `user_role` and `metadata` are stored but never returned by the API.

Runtime setting used by the API:

| Variable | Purpose |
|----------|---------|
| `LLM_GUARD_SIEM_DB` | Path to the SQLite database that `GET /v1/siem/logs` reads. If unset/blank or invalid, the endpoint returns **503**. There is deliberately no fallback path. |

## API reference

Both routes are **read-only** (`GET` only), use the `/v1/siem` prefix, and are tagged `siem`. Each is guarded by a route-level `require_permission(...)` dependency that runs before storage is touched. They return generic error bodies of the form `{"detail": "<message>"}`.

To use them, include the routers (`from rbac_siem.api.logs import router`, `from rbac_siem.api.config import router`), wire `get_current_user`, and call `register_exception_handlers(app)`.

### `GET /v1/siem/logs`

Permission: **`VIEW_LOGS`** (ADMIN, ANALYST, VIEWER). Returns events newest first.

Query parameters (all optional):

| Name | Type | Default | Constraints |
|------|------|---------|-------------|
| `event_type` | `EventType` | – | one of the enum values above |
| `severity`   | `Severity`  | – | exact match (one value) |
| `start_time` | ISO-8601 datetime | – | inclusive; **must include a timezone** (naive → 422) |
| `end_time`   | ISO-8601 datetime | – | inclusive; **must include a timezone** |
| `limit`      | int | `50` | 1–200 |
| `offset`     | int | `0`  | 0–2^53 |

Response `200` (`LogPage`):

```json
{
  "total": 1,
  "limit": 50,
  "offset": 0,
  "logs": [
    {
      "event_id": "ae8afe7e-a82b-4670-b3c7-a7ba176c115c",
      "timestamp": "2026-12-10T17:52:30.410572Z",
      "event_type": "PROMPT_BLOCKED",
      "severity": "HIGH",
      "status": "BLOCKED",
      "action": "BLOCK",
      "source": "ml_rules"
    }
  ]
}
```

`total` counts all events matching the filters (not just the page). `total` and `logs` are read in separate queries, so they can differ slightly if events are written in between. Only the seven fields above are returned (an explicit allow-list): `user_id`, `user_role`, `reason` and `metadata` are never included.

| Status | Body `detail` | When |
|--------|---------------|------|
| 401 | `Authentication required` | no/invalid identity (including when `get_current_user` is not wired) |
| 403 | `Access denied` | identity lacks `VIEW_LOGS` (not reachable with the current three roles, which all hold it) |
| 422 | `start_time must not be after end_time` / `Invalid start_time` / `Invalid end_time` / `Invalid query` / FastAPI validation errors | bad parameters or time range |
| 503 | `Log storage is unavailable` | `LLM_GUARD_SIEM_DB` unset/invalid, or database error |
| 500 | `Unable to retrieve logs` | other storage failure |

### `GET /v1/siem/config`

Permission: **`MANAGE_USERS`** (ADMIN only). Takes no parameters. Returns the role-to-permission policy as defined in code; it cannot change it.

Response `200` (`RBACConfig`). Roles appear in declaration order, permissions sorted by name:

```json
{
  "roles": [
    {"role": "ADMIN",   "permissions": ["CHANGE_SENSITIVITY", "MANAGE_USERS", "MODIFY_FIREWALL_CONFIG", "VIEW_DASHBOARD", "VIEW_LOGS", "VIEW_RBAC_STATUS", "VIEW_SYSTEM_CONFIG"]},
    {"role": "ANALYST", "permissions": ["VIEW_DASHBOARD", "VIEW_LOGS", "VIEW_RBAC_STATUS", "VIEW_SYSTEM_CONFIG"]},
    {"role": "VIEWER",  "permissions": ["VIEW_DASHBOARD", "VIEW_LOGS", "VIEW_RBAC_STATUS"]}
  ]
}
```

Errors: `401 Authentication required`; `403 Access denied` (ANALYST and VIEWER).

No other endpoints exist in this module. In particular there are no routes for writing events, changing roles, logging in, or reading `VIEW_RBAC_STATUS`/dashboard data.

## Running the tests

Requirements: Python 3.11+ (the code uses `typing.Self` and `logging.getLevelNamesMapping`; it was verified on 3.13), `pytest`. The HTTP tests also need `fastapi` and `httpx`; they are skipped if either is missing. `pydantic` v2 is needed for the API modules (`AwareDatetime`).

```bash
pip install pytest fastapi httpx
# from the directory that CONTAINS rbac_siem/
python -m pytest rbac_siem/tests -v
```

Verified result on the shipped sources: **203 passed**. The tests cover roles, the permission table, identity validation, `authorize`/`enforce`, role assignment, and a small FastAPI app that covers 401/403/422, ignoring client-supplied roles, unwired-app fail-closed behaviour, and generic error bodies.

Notes:

- The docstring at the top of `tests/test_rbac.py` says to run `python -m pytest rbac_siem/rbac/tests -v`. That path does not exist in this folder layout; use `rbac_siem/tests` as above.
- The test suite's HTTP app builds its own throwaway routes. It does **not** exercise `api/logs.py`, `api/config.py`, or any `siem/` module. Those were only checked by an ad-hoc manual probe during documentation, not by committed tests.
- No `requirements` file, `pytest.ini`, `conftest.py` or CI configuration is present in this folder.

## Integration notes

### Main proxy (FastAPI reverse proxy) – pending

Nothing in this folder imports or is imported by the proxy. What the proxy needs to do (derived from the code's contracts):

1. Implement authentication (outside this module) and provide a dependency that returns an `AuthenticatedUser` built from server-verified data. Override `get_current_user` with it.
2. Call `register_exception_handlers(app)` and `app.include_router(...)` for the logs and config routers.
3. Set `LLM_GUARD_SIEM_DB` to the database path.
4. Protect its own routes with `Depends(require_permission(Permission.…))` rather than checking roles directly.
5. Produce events: build `SecurityEvent`s (after DLP/sanitisation), then call `SIEMStorage.store_event` and, if wanted, `SIEMLogger.log_event`. These two calls are independent – see limitations.

The event schema's docstring describes `SecurityEvent` as the shared record for the reverse proxy, RBAC/SIEM, DLP pipeline and ML rules modules. That is the intended design; no producer exists in this folder.

### Frontend – pending

The routes are plain JSON over HTTP, so a Logs page can call `GET /v1/siem/logs` with the query parameters above and page using `limit`/`offset` against `total`. Points the frontend must respect:

- Use the server's session/credential mechanism for requests. Do **not** send a role from the browser expecting it to be honoured – the backend ignores client-supplied roles by design.
- Treat 401 as "not signed in" and 403 as "not permitted" and show generic messages; 503 means storage is not configured or unavailable.
- Role-based hiding of UI elements is a convenience only; enforcement is on the server. `GET /v1/siem/config` (ADMIN only) can supply the permission table.
- The frontend source was not inspected for this README; whether the existing Logs page already calls these endpoints is **unverified**.

## Limitations and pending work

**Not implemented (pending):**

- **Authentication.** No identity provider, login, token/session verification or user store. Until `get_current_user` is overridden, both endpoints return 401.
- **Role assignment route and persistence.** Only the authorization check exists; "keep at least one ADMIN" style rules must live in the persistence layer that does not exist yet.
- **Main proxy integration.** Routers are not mounted; no code calls the SIEM modules.
- **Automatic event production.** No code in this module creates `SecurityEvent`s. RBAC denials go only to the stdlib `rbac_denied` log line, **not** to the SIEM, even though `EventType` contains `UNAUTHORIZED_ACCESS` and `AUTHORIZATION_FAILED`.
- **Logger → storage bridge.** `SIEMLogger` and `SIEMStorage` are independent. `logger.py` mentions attaching a handler from `log_storage.py`, but `log_storage.py` provides no logging handler; callers must call both, or write their own handler using `record.siem_payload`.
- **Routes for the other permissions** (`VIEW_DASHBOARD`, `VIEW_RBAC_STATUS`, `VIEW_SYSTEM_CONFIG`, `CHANGE_SENSITIVITY`, `MODIFY_FIREWALL_CONFIG`) – defined, not enforced by anything in this folder.
- **Tests for `siem/` and `api/`.** None are committed.
- **Frontend wiring** and any real configuration under `config/`.

**Known issues in the shipped files:**

- `api/__init__api.py` should presumably be named `__init__.py`; as is, its lazy exports (`logs_router`, `config_router`, `LogEntry`, …) are not importable from `rbac_siem.api`.
- `tests/test_rbac.py` has a stale run-command in its docstring (see above).
- No dependency manifest is included in this folder, so required packages are listed here from imports only.

**Behavioural limits to be aware of:**

- `GET /v1/siem/logs` filters only by `event_type`, `severity` and time range. Storage also supports `min_severity`, `user_id`, `source` and multi-value filters, but the API does not expose them.
- API page size is capped at 200 (storage allows 1000); the API default is 50 (storage default is 100).
- Storage is append-only, unencrypted and unredacted; there is no retention, rotation or deletion mechanism.
- The schema's secret detection is a best-effort filter, not a DLP system.
- A single `SIEMStorage` instance holds one shared connection guarded by a lock. The logs route creates a new storage object per request.
