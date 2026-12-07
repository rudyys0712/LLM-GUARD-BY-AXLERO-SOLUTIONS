"""HTTP tests for ``GET /v1/siem/logs`` and ``GET /v1/siem/config``.

Run from the directory that contains ``rbac_siem/``::

    python -m pytest rbac_siem/tests/test_api.py -v

Needs ``fastapi`` and ``httpx``; the module is skipped if either is missing.

Authorization is never replaced. The only overrides are ``get_current_user``
(the documented integration point for authentication) and
``get_siem_storage`` (to use a temporary database).
"""

import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi import FastAPI
from fastapi.testclient import TestClient

from rbac_siem.api import config as config_api
from rbac_siem.api import logs as logs_api
from rbac_siem.rbac import (
    AuthenticatedUser,
    Permission,
    Role,
    get_current_user,
    get_role_permissions,
    register_exception_handlers,
)
from rbac_siem.siem import (
    EventStatus,
    EventType,
    SecurityEvent,
    Severity,
    SIEMStorage,
    SIEMStorageError,
    StorageDatabaseError,
    StorageValidationError,
)

LOGS = "/v1/siem/logs"
CONFIG = "/v1/siem/config"
T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)

PUBLIC_FIELDS = {
    "event_id", "timestamp", "event_type", "severity", "status", "action", "source",
}
# Synthetic markers placed in private event fields; none may reach a response.
PRIVATE_MARKERS = (
    "private-user-marker",
    "PrivateRoleMarker",
    "private-reason-marker",
    "private_meta_key",
    "private-meta-value",
)
SPOOFED_HEADERS = {
    "X-Role": "ADMIN",
    "X-User-Role": "ADMIN",
    "X-User": "admin",
    "X-User-Id": "admin",
    "Authorization": "Bearer not-a-real-token",
    "Cookie": "role=ADMIN; user_id=admin",
}


def make_event(minutes: int, **overrides) -> SecurityEvent:
    values = {
        "event_type": EventType.PROMPT_BLOCKED,
        "severity": Severity.HIGH,
        "action": "BLOCK",
        "status": EventStatus.BLOCKED,
        "source": "ml_rules",
        "reason": "private-reason-marker",
        "user_id": "private-user-marker",
        "user_role": "PrivateRoleMarker",
        "metadata": {"private_meta_key": "private-meta-value"},
        "timestamp": T0 + timedelta(minutes=minutes),
    }
    values.update(overrides)
    return SecurityEvent(**values)


def build_app() -> FastAPI:
    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(logs_api.router)
    app.include_router(config_api.router)
    return app


@pytest.fixture(autouse=True)
def no_configured_database(monkeypatch) -> None:
    """Never let a test reach a database configured in the environment."""
    monkeypatch.delenv("LLM_GUARD_SIEM_DB", raising=False)


@pytest.fixture
def events() -> list[SecurityEvent]:
    """Three synthetic events, oldest first."""
    return [
        make_event(0, severity=Severity.LOW),
        make_event(1, event_type=EventType.PII_DETECTED, source="dlp"),
        make_event(2, severity=Severity.CRITICAL),
    ]


@pytest.fixture
def db_path(tmp_path, events):
    path = tmp_path / "siem.db"
    with SIEMStorage(path) as storage:
        for event in events:
            storage.store_event(event)
    return path


@pytest.fixture
def api(db_path):
    """The real routers, with a swappable identity and temporary storage."""
    app = build_app()
    state: dict[str, object] = {"user": None, "storage_calls": 0}

    def trusted_identity() -> object:
        # Stand-in for the real authentication layer. Reads nothing from the
        # request, so clients cannot influence it.
        return state["user"]

    def temporary_storage() -> SIEMStorage:
        state["storage_calls"] += 1
        return SIEMStorage(db_path)

    app.dependency_overrides[get_current_user] = trusted_identity
    app.dependency_overrides[logs_api.get_siem_storage] = temporary_storage

    class Ctx:
        client = TestClient(app)
        application = app

        @staticmethod
        def login(role: Role) -> None:
            state["user"] = AuthenticatedUser(user_id="u-test", role=role)

        @staticmethod
        def set_raw(value: object) -> None:
            state["user"] = value

        @staticmethod
        def storage_calls() -> int:
            return state["storage_calls"]

    return Ctx


# --------------------------- authentication ----------------------------


@pytest.mark.parametrize("path", [LOGS, CONFIG])
class TestAuthentication:
    def test_unwired_app_fails_closed(self, path: str) -> None:
        response = TestClient(build_app()).get(path)
        assert response.status_code == 401
        assert response.json() == {"detail": "Authentication required"}

    def test_unwired_app_ignores_spoofed_identity(self, path: str) -> None:
        response = TestClient(build_app()).get(
            path,
            headers=SPOOFED_HEADERS,
            params={"role": "ADMIN", "user_id": "admin"},
        )
        assert response.status_code == 401

    def test_no_user_is_401_and_storage_untouched(self, api, path: str) -> None:
        response = api.client.get(path, headers=SPOOFED_HEADERS)
        assert response.status_code == 401
        assert response.json() == {"detail": "Authentication required"}
        assert api.storage_calls() == 0

    @pytest.mark.parametrize(
        "forged", [{"user_id": "x", "role": "ADMIN"}, "ADMIN", Role.ADMIN, object()]
    )
    def test_forged_identity_is_401(self, api, path: str, forged: object) -> None:
        api.set_raw(forged)
        assert api.client.get(path).status_code == 401
        assert api.storage_calls() == 0

    def test_authentication_precedes_query_validation(self, api, path: str) -> None:
        response = api.client.get(path, params={"limit": "bad", "severity": "bad"})
        assert response.status_code == 401


# ---------------------------- authorization ----------------------------


class TestAuthorization:
    @pytest.mark.parametrize("role", list(Role))
    def test_logs_follow_view_logs_permission(self, api, role: Role) -> None:
        # Every current role holds VIEW_LOGS.
        assert Permission.VIEW_LOGS in get_role_permissions(role)
        api.login(role)
        response = api.client.get(LOGS)
        assert response.status_code == 200
        assert response.json()["total"] == 3

    @pytest.mark.parametrize("role", [Role.ANALYST, Role.VIEWER])
    def test_config_is_403_without_manage_users(self, api, role: Role) -> None:
        api.login(role)
        response = api.client.get(
            CONFIG, headers=SPOOFED_HEADERS, params={"role": "ADMIN"}
        )
        assert response.status_code == 403
        assert response.json() == {"detail": "Access denied"}

    def test_admin_reads_exact_policy(self, api) -> None:
        api.login(Role.ADMIN)
        response = api.client.get(CONFIG)
        assert response.status_code == 200
        assert response.json() == {
            "roles": [
                {
                    "role": role.value,
                    "permissions": sorted(p.value for p in get_role_permissions(role)),
                }
                for role in Role
            ]
        }


# ------------------------------ logs data ------------------------------


class TestLogs:
    @pytest.mark.parametrize("role", list(Role))
    def test_only_public_fields_are_exposed(self, api, role: Role) -> None:
        api.login(role)
        response = api.client.get(LOGS)
        body = response.json()
        assert set(body) == {"total", "limit", "offset", "logs"}
        assert len(body["logs"]) == 3
        assert all(set(entry) == PUBLIC_FIELDS for entry in body["logs"])
        for marker in PRIVATE_MARKERS:
            assert marker not in response.text

    def test_newest_first_with_defaults(self, api, events) -> None:
        api.login(Role.VIEWER)
        body = api.client.get(LOGS).json()
        assert (body["limit"], body["offset"]) == (50, 0)
        assert [e["event_id"] for e in body["logs"]] == [
            e.event_id for e in reversed(events)
        ]

    @pytest.mark.parametrize(
        "params, expected",
        [
            ({"event_type": "PII_DETECTED"}, [1]),
            ({"severity": "CRITICAL"}, [2]),
            ({"start_time": (T0 + timedelta(minutes=1)).isoformat()}, [2, 1]),
            ({"end_time": (T0 + timedelta(minutes=1)).isoformat()}, [1, 0]),
            ({"event_type": "PII_DETECTED", "severity": "LOW"}, []),
        ],
    )
    def test_filters(self, api, events, params: dict, expected: list) -> None:
        api.login(Role.ANALYST)
        response = api.client.get(LOGS, params=params)
        assert response.status_code == 200
        body = response.json()
        assert body["total"] == len(expected)
        assert [e["event_id"] for e in body["logs"]] == [
            events[i].event_id for i in expected
        ]

    def test_pagination_total_ignores_page(self, api, events) -> None:
        api.login(Role.VIEWER)
        body = api.client.get(LOGS, params={"limit": 1, "offset": 1}).json()
        assert body["total"] == 3
        assert [e["event_id"] for e in body["logs"]] == [events[1].event_id]

    @pytest.mark.parametrize(
        "params",
        [
            {"event_type": "NOPE"},
            {"severity": "high"},
            {"severity": "HIGH' OR '1'='1"},
            {"start_time": "yesterday"},
            {"start_time": "2026-01-01T00:00:00"},  # no timezone
            {"end_time": "2026-01-01T00:00:00"},
            {"limit": 0},
            {"limit": 201},
            {"limit": "ten"},
            {"offset": -1},
            {"offset": 2**53 + 1},
        ],
    )
    def test_invalid_parameters_are_422(self, api, params: dict) -> None:
        api.login(Role.ADMIN)
        assert api.client.get(LOGS, params=params).status_code == 422

    @pytest.mark.parametrize(
        "params, detail",
        [
            (
                {
                    "start_time": "2026-01-02T00:00:00Z",
                    "end_time": "2026-01-01T00:00:00Z",
                },
                "start_time must not be after end_time",
            ),
            ({"start_time": "0001-01-01T00:00:00+05:30"}, "Invalid start_time"),
        ],
    )
    def test_invalid_time_range(self, api, params: dict, detail: str) -> None:
        api.login(Role.ADMIN)
        response = api.client.get(LOGS, params=params)
        assert response.status_code == 422
        assert response.json() == {"detail": detail}


# --------------------------- storage errors ----------------------------


class TestStorageErrors:
    def test_unconfigured_storage_is_503(self, api) -> None:
        del api.application.dependency_overrides[logs_api.get_siem_storage]
        api.login(Role.ADMIN)
        response = api.client.get(LOGS)
        assert response.status_code == 503
        assert response.json() == {"detail": "Log storage is unavailable"}

    def test_unopenable_database_is_503_without_path(
        self, api, tmp_path, monkeypatch
    ) -> None:
        del api.application.dependency_overrides[logs_api.get_siem_storage]
        monkeypatch.setenv("LLM_GUARD_SIEM_DB", str(tmp_path))  # a directory
        api.login(Role.ADMIN)
        response = api.client.get(LOGS)
        assert response.status_code == 503
        assert str(tmp_path) not in response.text

    @pytest.mark.parametrize(
        "error, status, detail",
        [
            (StorageValidationError("limit"), 422, "Invalid query"),
            (
                StorageDatabaseError("internal-marker"),
                503,
                "Log storage is unavailable",
            ),
            (SIEMStorageError("internal-marker"), 500, "Unable to retrieve logs"),
        ],
    )
    def test_errors_are_generic(
        self, api, error: Exception, status: int, detail: str
    ) -> None:
        class FailingStorage(SIEMStorage):
            def count_events(self, **filters) -> int:
                raise error

        api.application.dependency_overrides[logs_api.get_siem_storage] = (
            lambda: FailingStorage(":memory:")
        )
        api.login(Role.ADMIN)
        response = api.client.get(LOGS)
        assert response.status_code == status
        assert response.json() == {"detail": detail}

    def test_corrupt_record_is_500_without_content(self, api, db_path) -> None:
        conn = sqlite3.connect(db_path)
        try:
            with conn:
                conn.execute(
                    "UPDATE siem_events SET payload = ?",
                    (f"corrupt-marker-{uuid.uuid4()}",),
                )
        finally:
            conn.close()
        api.login(Role.ADMIN)
        response = api.client.get(LOGS)
        assert response.status_code == 500
        assert response.json() == {"detail": "Unable to retrieve logs"}


# ------------------------------ read-only ------------------------------


class TestReadOnly:
    @pytest.mark.parametrize("path", [LOGS, CONFIG])
    @pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
    def test_write_methods_are_405(self, api, path: str, method: str) -> None:
        api.login(Role.ADMIN)
        before = api.client.get(path).json()
        response = api.client.request(method, path, json={"roles": []})
        assert response.status_code == 405
        assert api.client.get(path).json() == before

    @pytest.mark.parametrize("router", [logs_api.router, config_api.router])
    def test_routers_declare_only_get(self, router) -> None:
        assert [route.methods for route in router.routes] == [{"GET"}]
