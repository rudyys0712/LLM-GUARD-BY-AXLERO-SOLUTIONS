"""Pentest-style HTTP protocol & header hardening tests for ProxySecurityMiddleware."""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from fastapi.testclient import TestClient

from proxy.main import app, rate_limiter

client = TestClient(app)


def test_request_id_log_injection_and_oversized_header_sanitized() -> None:
    rate_limiter.reset()
    for malicious_id in ("<script>alert(1)</script>", "bad id with spaces", "A" * 120):
        resp = client.get("/health", headers={"X-Request-ID": malicious_id})
        assert resp.status_code == 200
        returned_id = resp.headers.get("X-Request-ID", "")
        assert returned_id != malicious_id
        assert re.fullmatch(r"[0-9a-f]{12}", returned_id)


def test_malformed_or_negative_content_length_rejected_with_400() -> None:
    rate_limiter.reset()
    for bad_cl in ("-10", "not-a-number"):
        resp = client.get("/v1/stats", headers={"Content-Length": bad_cl})
        assert resp.status_code == 400
        assert resp.json()["detail"] == "Invalid Content-Length header."
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("Content-Security-Policy") == "default-src 'none'; frame-ancestors 'none'"


def test_api_responses_enforce_strict_csp_and_permissions_policy() -> None:
    rate_limiter.reset()
    api_resp = client.get("/v1/stats", headers={"X-API-Key": "test-admin-key"})
    assert api_resp.status_code == 200
    assert api_resp.headers.get("Content-Security-Policy") == "default-src 'none'; frame-ancestors 'none'"
    assert api_resp.headers.get("Permissions-Policy") == "geolocation=(), microphone=(), camera=()"
    assert api_resp.headers.get("X-Permitted-Cross-Domain-Policies") == "none"

    docs_resp = client.get("/docs")
    assert docs_resp.status_code == 200
    assert docs_resp.headers.get("Content-Security-Policy") is None


def test_x_forwarded_for_rotation_cannot_bypass_strict_ip_rate_limit(monkeypatch) -> None:
    monkeypatch.setenv("LLM_GUARD_STRICT_IP_RATE_LIMIT", "true")
    rate_limiter.configure(max_requests=2, window_seconds=60)
    try:
        r1 = client.get("/v1/stats", headers={"X-Forwarded-For": "203.0.113.1", "X-API-Key": "test-admin-key"})
        r2 = client.get("/v1/stats", headers={"X-Forwarded-For": "203.0.113.2", "X-API-Key": "test-admin-key"})
        r3 = client.get("/v1/stats", headers={"X-Forwarded-For": "203.0.113.3", "X-API-Key": "test-admin-key"})
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r3.status_code == 429
    finally:
        rate_limiter.configure(max_requests=60, window_seconds=60)
