"""Integration tests for the mounted Role 3 logs router (GET /v1/siem/logs).

``rbac_siem/tests/test_api.py`` covers the router on a bare app with a stand-in
identity. These tests cover the assembled gateway: real API key authentication,
the storage override in ``proxy/main.py``, and events written by proxy routes.
No dependency is overridden here.

The API key registry is set up in this module because the fixtures in
``proxy/conftest.py`` do not apply to tests outside ``proxy/``.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from proxy.main import app, get_active_policy, rate_limiter, set_active_policy, siem_bridge
from rbac_siem.siem.event_schema import EventStatus, EventType, Severity

client = TestClient(app)

URL = "/v1/siem/logs"
# Test-only registry, in the ``<key>:<ROLE>:<user_id>`` format of proxy/auth.py.
TEST_API_KEYS = (
    "test-admin-key:ADMIN:sec-admin,"
    "test-analyst-key:ANALYST:analyst-1,"
    "test-viewer-key:VIEWER:viewer-1"
)
ADMIN = {"X-API-Key": "test-admin-key"}
ANALYST = {"X-API-Key": "test-analyst-key"}
VIEWER = {"X-API-Key": "test-viewer-key"}
PUBLIC_FIELDS = {
    "event_id", "timestamp", "event_type", "severity", "status", "action", "source",
}


@pytest.fixture(autouse=True)
def _api_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """Configure the registry per test; monkeypatch restores the environment."""
    monkeypatch.setenv("LLM_GUARD_API_KEYS", TEST_API_KEYS)


@pytest.fixture(autouse=True)
def _isolated_siem(tmp_path):
    """Throwaway database, clean rate limiter, and the original policy restored."""
    rate_limiter.reset()
    original_db = siem_bridge.db_path
    original_policy = get_active_policy()
    siem_bridge.configure_db(tmp_path / "siem_logs_api.db")
    try:
        yield
    finally:
        set_active_policy(original_policy)
        siem_bridge.configure_db(original_db)
        rate_limiter.reset()


def _record_private_event():
    return siem_bridge.record_event(
        event_type=EventType.PROMPT_BLOCKED,
        severity=Severity.HIGH,
        action="BLOCK",
        status=EventStatus.BLOCKED,
        reason="private-reason-marker",
        user_id="private-user-marker",
        user_role="VIEWER",
        metadata={"private_meta_key": "private-meta-value"},
    )


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"X-API-Key": "not-a-real-key"},
        {"Authorization": "Bearer not-a-real-key"},
        {"X-User-ID": "sec-admin", "X-User-Role": "ADMIN"},
    ],
)
def test_unauthenticated_requests_are_rejected(headers) -> None:
    _record_private_event()
    response = client.get(URL, headers=headers)
    assert response.status_code == 401
    assert "logs" not in response.json()


def test_missing_key_registry_fails_closed(monkeypatch) -> None:
    monkeypatch.delenv("LLM_GUARD_API_KEYS")
    assert client.get(URL, headers=ADMIN).status_code == 401


@pytest.mark.parametrize(
    "headers",
    [ADMIN, ANALYST, VIEWER, {"Authorization": "Bearer test-viewer-key"}],
)
def test_every_role_reads_only_public_fields(headers) -> None:
    event = _record_private_event()
    response = client.get(URL, headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert body["logs"][0]["event_id"] == event.event_id
    assert set(body["logs"][0]) == PUBLIC_FIELDS
    for marker in ("private-reason", "private-user", "private_meta", "private-meta"):
        assert marker not in response.text


def test_policy_changes_made_through_the_gateway_are_listed_newest_first() -> None:
    assert client.put("/v1/policy", json={"sensitivity": 0.6}, headers=ADMIN).status_code == 200
    assert client.post("/v1/policy/reset", headers=ADMIN).status_code == 200

    response = client.get(URL, params={"event_type": "CONFIGURATION_CHANGED"}, headers=VIEWER)
    assert response.status_code == 200
    assert [e["action"] for e in response.json()["logs"]] == ["POLICY_RESET", "POLICY_UPDATE"]


@pytest.mark.parametrize("headers", [ANALYST, VIEWER])
def test_refused_policy_change_creates_no_configuration_event(headers) -> None:
    refused = client.put("/v1/policy", json={"sensitivity": 0.6}, headers=headers)
    assert refused.status_code == 403
    response = client.get(URL, params={"event_type": "CONFIGURATION_CHANGED"}, headers=ADMIN)
    assert response.json()["total"] == 0


def test_filters_and_pagination_reach_the_configured_database() -> None:
    first = _record_private_event()
    second = _record_private_event()

    page = client.get(URL, params={"severity": "HIGH", "limit": 1, "offset": 1}, headers=ANALYST)
    assert page.status_code == 200
    assert page.json()["total"] == 2
    assert [e["event_id"] for e in page.json()["logs"]] == [first.event_id]
    assert first.event_id != second.event_id

    empty = client.get(URL, params={"severity": "CRITICAL"}, headers=ANALYST)
    assert empty.json()["total"] == 0


@pytest.mark.parametrize(
    "params",
    [{"severity": "HIGH' OR '1'='1"}, {"event_type": "NOPE"}, {"limit": 201}, {"offset": -1}],
)
def test_invalid_parameters_are_rejected(params) -> None:
    assert client.get(URL, params=params, headers=ADMIN).status_code == 422


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_logs_route_is_read_only(method: str) -> None:
    _record_private_event()
    assert client.request(method, URL, headers=ADMIN).status_code == 405
    assert client.get(URL, headers=ADMIN).json()["total"] == 1
