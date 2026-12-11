"""Security tests for CORS origin hardening and CWE-209 safe 500 error handling."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from fastapi.testclient import TestClient

from proxy.main import _get_allowed_origins, app, rate_limiter

client = TestClient(app)


def test_cors_allows_explicit_local_origin_and_blocks_untrusted_origin() -> None:
    rate_limiter.reset()
    allowed_resp = client.get("/health", headers={"Origin": "http://localhost:3000"})
    assert allowed_resp.status_code == 200
    assert allowed_resp.headers.get("access-control-allow-origin") == "http://localhost:3000"

    blocked_resp = client.get("/health", headers={"Origin": "https://evil-attacker.example"})
    assert blocked_resp.status_code == 200
    assert blocked_resp.headers.get("access-control-allow-origin") is None


def test_cors_origin_parser_reads_env_safely(monkeypatch) -> None:
    monkeypatch.setenv("LLM_GUARD_ALLOWED_ORIGINS", "https://app.axlero.io, https://admin.axlero.io ")
    assert _get_allowed_origins() == ["https://app.axlero.io", "https://admin.axlero.io"]

    monkeypatch.setenv("LLM_GUARD_ALLOWED_ORIGINS", "   ")
    assert _get_allowed_origins() == ["http://localhost:3000"]


def test_fail_closed_auth_rejects_when_api_key_registry_unset(monkeypatch) -> None:
    rate_limiter.reset()
    monkeypatch.delenv("LLM_GUARD_API_KEYS", raising=False)
    resp = client.get("/v1/stats", headers={"X-API-Key": "test-admin-key"})
    assert resp.status_code == 401


def test_unhandled_exception_returns_generic_500_without_stack_trace(monkeypatch) -> None:
    rate_limiter.reset()

    def _boom():
        raise RuntimeError("sensitive_internal_db_path=/var/secret/prod.db")

    monkeypatch.setattr("proxy.main.telemetry.snapshot", _boom)
    safe_client = TestClient(app, raise_server_exceptions=False)
    resp = safe_client.get("/v1/stats", headers={"X-API-Key": "test-admin-key"})
    assert resp.status_code == 500
    assert resp.json() == {"detail": "Internal server error."}
    assert "sensitive_internal_db_path" not in resp.text
