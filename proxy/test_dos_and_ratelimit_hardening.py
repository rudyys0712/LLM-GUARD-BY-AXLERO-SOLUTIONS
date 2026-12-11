"""Security tests for HTTP 413 DoS guard (Content-Length + chunked) and strict IP rate limiting."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from fastapi.testclient import TestClient

from proxy.main import app, rate_limiter
from proxy.middleware import MAX_REQUEST_BODY_BYTES

client = TestClient(app)


def test_oversized_content_length_returns_413_with_security_headers() -> None:
    rate_limiter.reset()
    oversized_prompt = "A" * (MAX_REQUEST_BODY_BYTES + 256)
    resp = client.post(
        "/v1/chat",
        json={"prompt": oversized_prompt},
        headers={"X-Request-ID": "dos-cl-413"},
    )
    assert resp.status_code == 413
    assert resp.headers.get("X-Request-ID") == "dos-cl-413"
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    body = resp.json()
    assert body["max_bytes"] == MAX_REQUEST_BODY_BYTES


def test_chunked_transfer_oversized_body_cannot_bypass_413_guard() -> None:
    rate_limiter.reset()

    def _chunked_stream():
        yield b'{"prompt": "'
        for _ in range(70):
            yield b"B" * 1024
        yield b'"}'

    resp = client.post(
        "/v1/chat",
        content=_chunked_stream(),
        headers={"Content-Type": "application/json", "X-Request-ID": "dos-chunked-413"},
    )
    assert resp.status_code == 413
    assert resp.headers.get("X-Request-ID") == "dos-chunked-413"
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"


def test_strict_ip_rate_limit_blocks_client_id_header_rotation(monkeypatch) -> None:
    monkeypatch.setenv("LLM_GUARD_STRICT_IP_RATE_LIMIT", "true")
    rate_limiter.configure(max_requests=2, window_seconds=60)
    try:
        r1 = client.get("/v1/stats", headers={"X-Client-ID": "attacker-rot-1", "X-API-Key": "test-admin-key"})
        r2 = client.get("/v1/stats", headers={"X-Client-ID": "attacker-rot-2", "X-API-Key": "test-admin-key"})
        r3 = client.get("/v1/stats", headers={"X-Client-ID": "attacker-rot-3", "X-API-Key": "test-admin-key"})
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r3.status_code == 429
    finally:
        rate_limiter.configure(max_requests=60, window_seconds=60)


def test_normal_sized_payload_passes_dos_guard() -> None:
    rate_limiter.reset()
    resp = client.post(
        "/v1/chat",
        json={"prompt": "Explain what HTTP 413 Payload Too Large means."},
    )
    assert resp.status_code == 200


def test_health_endpoint_remains_accessible_under_dos_guard() -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
