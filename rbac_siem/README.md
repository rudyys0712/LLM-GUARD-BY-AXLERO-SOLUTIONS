# LLM-Guard Role 3: RBAC and SIEM

**Project:** LLM-Guard – Generative AI Prompt Firewall  
**Organization:** Axlero Solutions  
**Module:** Role 3 – Role-Based Access Control (RBAC) and Security Information and Event Management (SIEM)  
**Implementation Status:** Core Implementation Completed

---

## 1. Project Overview

Role 3 implements Role-Based Access Control (RBAC) and Security Information and Event Management (SIEM) for LLM-Guard, a security firewall that sits in front of Large Language Model (LLM) calls.

The module provides centralized authorization, security event validation, persistent log storage, and permission-protected SIEM APIs.

| Package | Purpose |
|---|---|
| `rbac_siem/rbac/` | Roles, permissions, and authorization engine |
| `rbac_siem/siem/` | Security event schema, logger, and SQLite storage |
| `rbac_siem/api/` | SIEM logs and configuration API routers |
| `rbac_siem/tests/` | RBAC, SIEM, and API tests |
| `proxy/` | Authentication, application integration, and SIEM event bridge |

## 2. Role 3 Responsibilities

- Implement centralized role-based authorization.
- Define roles and permissions.
- Authenticate requests through the proxy's API-key authentication system.
- Validate and record security events.
- Store security events persistently.
- Provide permission-protected APIs for retrieving security logs.
- Integrate RBAC and SIEM functionality with the main proxy application.

**Architecture:** RBAC handles authorization, while `proxy/auth.py` identifies the authenticated caller.

## 3. RBAC Architecture

The RBAC module follows a layered architecture:

`roles.py` → `permissions.py` → `access_control.py`

### Main Components

**Roles (`rbac/roles.py`)**
- Defines supported user roles.
- Provides strict role parsing and validation.

**Permissions (`rbac/permissions.py`)**
- Defines available system permissions.
- Maps permissions to individual roles.
- Uses an explicit permission mapping without automatic inheritance.

**Access Control (`rbac/access_control.py`)**
- Provides authenticated user identity handling.
- Implements authorization checks.
- Provides FastAPI permission dependencies.
- Denies access when identity or permission validation fails.

The system follows the principle of least privilege.

## 4. Available Roles

Three roles are implemented:

| Role | Description |
|---|---|
| `ADMIN` | Administrative access to protected system operations |
| `ANALYST` | Access to permitted monitoring and analysis features |
| `VIEWER` | Restricted, primarily read-only access |

## 5. Permission System

Each role is assigned explicit permissions.

| Permission | ADMIN | ANALYST | VIEWER |
|---|:---:|:---:|:---:|
| `VIEW_DASHBOARD` | Yes | Yes | Yes |
| `VIEW_LOGS` | Yes | Yes | Yes |
| `VIEW_RBAC_STATUS` | Yes | Yes | Yes |
| `VIEW_SYSTEM_CONFIG` | Yes | Yes | No |
| `CHANGE_SENSITIVITY` | Yes | No | No |
| `MODIFY_FIREWALL_CONFIG` | Yes | No | No |
| `MANAGE_USERS` | Yes | No | No |

Authorization is checked using permissions rather than hardcoded role comparisons.

## 6. Authentication and Authorization

### API-Key Authentication

Authentication is integrated through `proxy/auth.py`.

The server reads trusted API-key entries from the `LLM_GUARD_API_KEYS` environment variable.

**API-key format:**

```text
<key>:<ROLE>:<user_id>
```

Example:

```text
test-admin-key:ADMIN:sec-admin
```

Supported request headers:

```http
X-API-Key: <key>
```

or

```http
Authorization: Bearer <key>
```

The implementation uses constant-time comparison with `hmac.compare_digest`.

Client-provided `X-User-ID` and `X-User-Role` headers are not trusted for authentication.

### Authorization Responses

| Status Code | Meaning |
|---|---|
| `200` | Authorized request |
| `401` | Missing or invalid authentication |
| `403` | Authenticated user lacks the required permission |

The authorization system follows a fail-closed approach.

## 7. SIEM Architecture

The SIEM module provides security event generation, validation, logging, and persistent storage.

### Main Components

**1. Event Schema – `siem/event_schema.py`**

- Defines the immutable `SecurityEvent` model.
- Validates security event fields.
- Checks event data for control characters and common secret formats.

**2. SIEM Logger – `siem/logger.py`**

- Implements `SIEMLogger`.
- Generates structured JSON log records.
- Uses Python's standard logging framework.

**3. Log Storage – `siem/log_storage.py`**

- Implements `SIEMStorage`.
- Uses SQLite for persistent storage.
- Supports event insertion, retrieval, filtering, and counting.
- Provides append-only storage operations.

**4. Proxy SIEM Bridge – `proxy/siem_bridge.py`**

- Connects proxy operations with the SIEM system.
- Builds security events.
- Stores and logs generated events.

## 8. Security Event Management

### Event Fields

The security event schema supports:

- `event_id`
- `timestamp`
- `event_type`
- `severity`
- `status`
- `action`
- `source`
- `reason`
- `user_id`
- `user_role`
- `metadata`

### Supported Event Types

- `PROMPT_BLOCKED`
- `JAILBREAK_DETECTED`
- `PII_DETECTED`
- `UNAUTHORIZED_ACCESS`
- `CONFIGURATION_CHANGED`
- `OUTPUT_VALIDATION_FAILED`
- `REQUEST_ALLOWED`
- `AUTHORIZATION_FAILED`

### Severity Levels

`INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`

### Event Statuses

`SUCCESS`, `BLOCKED`, `FAILED`

### Storage Features

- Persistent SQLite storage.
- Event retrieval by ID.
- Event filtering by event type and severity.
- Time-range filtering.
- User and source filtering.
- Pagination using limit and offset.
- Parameterized SQL queries.
- Validation of stored records when retrieved.

Database configuration:

```text
LLM_GUARD_SIEM_DB
```

## 9. SIEM API Integration

The SIEM API routers are implemented under `rbac_siem/api/` and integrated with the main proxy application.

### Available Role 3 Endpoints

| Method | Endpoint | Permission |
|---|---|---|
| GET | `/v1/siem/config` | `MANAGE_USERS` |
| GET | `/v1/siem/logs` | `VIEW_LOGS` |
| GET | `/v1/rbac/me` | `VIEW_RBAC_STATUS` |

### SIEM Logs API

The `/v1/siem/logs` endpoint provides permission-protected access to stored security events.

Supported query parameters:

- `event_type`
- `severity`
- `start_time`
- `end_time`
- `limit`
- `offset`

The response includes:

```json
{
  "total": 1,
  "limit": 50,
  "offset": 0,
  "logs": []
}
```

The dedicated SIEM logs API returns a restricted set of event fields to avoid exposing private event information.

### API Router Integration

The SIEM logs router is registered in `proxy/main.py`, allowing the main application to serve the SIEM logs endpoint.

## 10. Project Directory Structure

```text
rbac_siem/
│
├── rbac/
│   ├── __init__.py
│   ├── roles.py
│   ├── permissions.py
│   └── access_control.py
│
├── siem/
│   ├── __init__.py
│   ├── event_schema.py
│   ├── logger.py
│   └── log_storage.py
│
├── api/
│   ├── __init__.py
│   ├── __init__api.py
│   ├── config.py
│   └── logs.py
│
├── tests/
│   ├── conftest.py
│   ├── test_api.py
│   ├── test_rbac.py
│   ├── test_siem.py
│   └── test_siem_logs_api.py
│
└── README.md

proxy/
├── auth.py
├── main.py
├── siem_bridge.py
└── test_siem_integration.py
```

## 11. Installation and Dependencies

Install the project dependencies from the repository root:

```bash
pip install -r requirements.txt
```

Main dependencies include:

- FastAPI
- Uvicorn
- Pydantic
- HTTPX
- SQLite (Python standard library)
- Pytest

## 12. Configuration and Execution

Configure the server-side API keys and SIEM database location before starting the application.

### Environment Variables

```bash
LLM_GUARD_API_KEYS="<key>:ADMIN:<admin-id>,<key>:VIEWER:<viewer-id>"
LLM_GUARD_SIEM_DB="data/siem_events.db"
```

### Start the Application

```bash
uvicorn proxy.main:app --host 127.0.0.1 --port 8000
```

### Test Authentication

```bash
curl -H "X-API-Key: <key>" http://localhost:8000/v1/rbac/me
```

Use strong API keys and keep credentials out of source control.

## 13. Testing

Role 3 includes unit, API, and integration tests.

### Test Coverage

**RBAC Tests**
- Role validation.
- Permission mapping.
- Authorization decisions.
- Unauthorized access handling.

**SIEM Tests**
- Event schema validation.
- Event logging.
- SQLite storage.
- Event retrieval and filtering.

**API Tests**
- SIEM logs endpoint.
- Authentication and permission checks.
- Response validation.
- Pagination and error handling.

**Integration Tests**
- Proxy and SIEM integration.
- Security event auditing.
- Role-based access verification.
- Mounted SIEM logs router behavior.

### Run Tests

Run Role 3 tests:

```bash
python -m pytest rbac_siem/ -v
```

Run SIEM integration tests:

```bash
python -m pytest proxy/test_siem_integration.py -v
```

Run the complete backend test suite:

```bash
python -m pytest proxy/ ml_rules/ dlp/ red_team/ rbac_siem/ -v
```

### Latest Reported Backend Test Result

| Result | Count |
|---|---:|
| Passed | 641 |
| Failed | 0 |
| Warnings | 3 |

The reported result represents a successful full backend test run.

## 14. Security Considerations

- Authentication uses a trusted server-side API-key registry.
- Authorization follows a fail-closed approach.
- Permission checks protect restricted endpoints.
- API-key comparison uses constant-time comparison.
- SIEM event validation checks common secret formats.
- Structured logging helps prevent log injection.
- SQLite queries use bound parameters.
- The dedicated SIEM logs API limits the fields returned to clients.
- DLP remains responsible for cleaning sensitive content before event creation.

## 15. Current Limitations and Future Improvements

Although the core Role 3 implementation is complete, some production-level improvements remain.

### Current Limitations

- Authentication uses a static API-key registry stored in an environment variable.
- No JWT, OIDC, or session-based identity provider is implemented.
- API-key expiry and automated rotation are not implemented.
- User-management endpoints are not implemented.
- Some legacy proxy endpoints have different authentication and log-exposure behavior.
- Production deployment requires HTTPS, secure secret management, and appropriate CORS configuration.

### Future Improvements

- Integrate a dedicated identity provider.
- Implement secure API-key lifecycle management.
- Expand user-management functionality.
- Review authentication requirements across all proxy endpoints.
- Further strengthen production security and monitoring.

## 16. Completion Status

**Role 3 – RBAC and SIEM: Core Implementation Completed**

The Role 3 implementation includes:

- Role and permission management.
- Centralized authorization.
- API-key-based authentication integration.
- SIEM event schema and validation.
- Structured security event logging.
- Persistent SQLite log storage.
- SIEM API development and proxy integration.
- RBAC, SIEM, API, and integration testing.

The module provides the LLM-Guard platform with a centralized foundation for access control, security event auditing, and log monitoring.

---

**Developed as part of the LLM-Guard project at Axlero Solutions.**
