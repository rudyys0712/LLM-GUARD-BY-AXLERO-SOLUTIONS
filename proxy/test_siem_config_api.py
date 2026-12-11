"""Integration tests for mounted Role 3 RBAC config router (GET /v1/siem/config)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from fastapi.testclient import TestClient

from proxy.main import app, rate_limiter

client = TestClient(app)


def test_admin_can_read_siem_rbac_config() -> None:
    rate_limiter.reset()
    resp = client.get(
        "/v1/siem/config",
        headers={"X-User-ID": "sec-admin", "X-User-Role": "ADMIN", "X-API-Key": "test-admin-key"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "roles" in body
    role_names = [entry["role"] for entry in body["roles"]]
    assert "ADMIN" in role_names
    assert "ANALYST" in role_names
    assert "VIEWER" in role_names
    for entry in body["roles"]:
        assert entry["permissions"] == sorted(entry["permissions"])


def test_analyst_cannot_read_siem_rbac_config() -> None:
    rate_limiter.reset()
    resp = client.get(
        "/v1/siem/config",
        headers={"X-User-ID": "soc-analyst", "X-User-Role": "ANALYST", "X-API-Key": "test-analyst-key"},
    )
    assert resp.status_code == 403


def test_viewer_cannot_read_siem_rbac_config() -> None:
    rate_limiter.reset()
    resp = client.get(
        "/v1/siem/config",
        headers={"X-User-ID": "soc-viewer", "X-User-Role": "VIEWER", "X-API-Key": "test-viewer-key"},
    )
    assert resp.status_code == 403


def test_siem_rbac_config_requires_auth_in_strict_mode(monkeypatch) -> None:
    rate_limiter.reset()
    monkeypatch.setenv("LLM_GUARD_ENFORCE_RBAC", "true")
    resp = client.get("/v1/siem/config")
    assert resp.status_code == 401
