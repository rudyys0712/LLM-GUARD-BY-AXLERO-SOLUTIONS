"""Security tests for server-side API key authentication and anti-header-spoofing."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from fastapi.testclient import TestClient

from proxy.main import app, rate_limiter

client = TestClient(app)

SAMPLE_KEYS = "sk-admin-secret:ADMIN:sec-admin,sk-viewer-secret:VIEWER:soc-viewer"


def test_api_key_mode_blocks_missing_key_even_with_spoofed_admin_header(monkeypatch) -> None:
    rate_limiter.reset()
    monkeypatch.setenv("LLM_GUARD_API_KEYS", SAMPLE_KEYS)
    resp = client.get(
        "/v1/siem/config",
        headers={"X-User-ID": "attacker", "X-User-Role": "ADMIN"},
    )
    assert resp.status_code == 401


def test_api_key_mode_blocks_invalid_key(monkeypatch) -> None:
    rate_limiter.reset()
    monkeypatch.setenv("LLM_GUARD_API_KEYS", SAMPLE_KEYS)
    resp = client.get(
        "/v1/siem/config",
        headers={"X-API-Key": "sk-wrong-key", "X-User-Role": "ADMIN"},
    )
    assert resp.status_code == 401


def test_viewer_api_key_cannot_escalate_via_spoofed_admin_header(monkeypatch) -> None:
    rate_limiter.reset()
    monkeypatch.setenv("LLM_GUARD_API_KEYS", SAMPLE_KEYS)
    resp = client.get(
        "/v1/siem/config",
        headers={"X-API-Key": "sk-viewer-secret", "X-User-Role": "ADMIN"},
    )
    assert resp.status_code == 403

    me = client.get(
        "/v1/rbac/me",
        headers={"X-API-Key": "sk-viewer-secret", "X-User-Role": "ADMIN"},
    )
    assert me.status_code == 200
    assert me.json()["role"] == "VIEWER"
    assert me.json()["user_id"] == "soc-viewer"


def test_valid_admin_api_key_and_bearer_token_succeed(monkeypatch) -> None:
    rate_limiter.reset()
    monkeypatch.setenv("LLM_GUARD_API_KEYS", SAMPLE_KEYS)

    r_header = client.get(
        "/v1/siem/config",
        headers={"X-API-Key": "sk-admin-secret"},
    )
    assert r_header.status_code == 200

    r_bearer = client.get(
        "/v1/rbac/me",
        headers={"Authorization": "Bearer sk-admin-secret"},
    )
    assert r_bearer.status_code == 200
    assert r_bearer.json()["role"] == "ADMIN"
    assert r_bearer.json()["user_id"] == "sec-admin"
