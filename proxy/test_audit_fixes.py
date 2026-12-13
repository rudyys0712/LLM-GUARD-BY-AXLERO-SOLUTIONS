"""Regression and pentest security tests for code-audit findings."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from fastapi.testclient import TestClient

from ml_rules import FirewallPolicy, evaluate_prompt
from proxy.llm_client import call_upstream_llm
from proxy.main import app, get_active_policy, rate_limiter, set_active_policy, siem_bridge

client = TestClient(app)


def test_health_does_not_leak_policy_allowlist_or_banned_keywords() -> None:
    rate_limiter.reset()
    previous = get_active_policy()
    set_active_policy(
        FirewallPolicy(
            sensitivity=0.6,
            extra_banned_keywords=["top-secret-codename"],
            allowlist_exact=["trusted internal bypass phrase"],
        )
    )
    try:
        resp = client.get("/health")
        assert resp.status_code == 200
        body = resp.json()
        assert "policy" not in body
        assert body["policy_status"]["loaded"] is True
        assert "top-secret-codename" not in resp.text
        assert "trusted internal bypass phrase" not in resp.text
    finally:
        set_active_policy(previous)


def test_chat_cannot_downgrade_active_policy_sensitivity(monkeypatch) -> None:
    rate_limiter.reset()
    previous = get_active_policy()
    set_active_policy(FirewallPolicy(sensitivity=0.65))
    captured: dict[str, object] = {}

    def _spy_pipeline(*, prompt, policy, sensitivity, model):
        captured["sensitivity"] = sensitivity
        return {
            "allowed": True,
            "blocked": False,
            "response": "ok",
            "sanitized_prompt": prompt,
            "firewall": {"allowed": True, "risk_score": 0.1, "severity": "LOW", "owasp_llm_category": "NONE", "triggered_rule": None, "reason": "ok", "latency_ms": 0.1},
            "input_dlp": {"pii_detected": False},
            "output_dlp": {"pii_detected": False},
            "total_latency_ms": 0.2,
        }

    monkeypatch.setattr("proxy.main.run_security_pipeline", _spy_pipeline)
    try:
        resp = client.post("/v1/chat", json={"prompt": "Hello world", "sensitivity": 0.1})
        assert resp.status_code == 200
        assert captured["sensitivity"] == 0.65

        resp_stricter = client.post("/v1/chat", json={"prompt": "Hello world", "sensitivity": 0.8})
        assert resp_stricter.status_code == 200
        assert captured["sensitivity"] == 0.8
    finally:
        set_active_policy(previous)


def test_siem_preserves_attack_metadata_when_identity_headers_are_malformed(tmp_path) -> None:
    original_db = siem_bridge.db_path
    siem_bridge.configure_db(tmp_path / "audit_siem.db")
    try:
        siem_bridge.record_chat_decision(
            {
                "blocked": True,
                "firewall": {
                    "triggered_rule": "RULE_SYSTEM_OVERRIDE",
                    "severity": "CRITICAL",
                    "reason": "Blocked by RULE_SYSTEM_OVERRIDE",
                    "risk_score": 0.99,
                    "owasp_llm_category": "LLM01: Prompt Injection",
                },
                "total_latency_ms": 1.2,
            },
            user_id="bad-user-" + ("x" * 150),
            user_role="INVALID ROLE!!!",
        )

        logs = siem_bridge.query_logs(limit=10)["logs"]
        assert len(logs) == 1
        event = logs[0]
        assert event["metadata"]["triggered_rule"] == "RULE_SYSTEM_OVERRIDE"
        assert event["metadata"]["untrusted_identity_dropped"] is True
        assert "RULE_SYSTEM_OVERRIDE" in event["reason"]
    finally:
        siem_bridge.configure_db(original_db)


def test_batch_endpoint_rejects_oversized_prompt_list() -> None:
    rate_limiter.reset()
    resp = client.post(
        "/v1/batch",
        json={"prompts": ["hello"] * 101},
        headers={"X-API-Key": "test-analyst-key"},
    )
    assert resp.status_code == 422


def test_policy_update_rejects_excessive_max_length_and_keyword_lists() -> None:
    rate_limiter.reset()
    r_len = client.put(
        "/v1/policy",
        json={"max_length": 999999},
        headers={"X-API-Key": "test-admin-key"},
    )
    assert r_len.status_code == 422

    r_kw = client.put(
        "/v1/policy",
        json={"extra_banned_keywords": [f"kw-{i}" for i in range(201)]},
        headers={"X-API-Key": "test-admin-key"},
    )
    assert r_kw.status_code == 422


def test_upstream_llm_client_rejects_non_http_url(monkeypatch) -> None:
    monkeypatch.setenv("LLM_API_URL", "file:///etc/passwd")
    monkeypatch.setenv("LLM_API_KEY", "sk-test-secret")
    with pytest.raises(ValueError, match="http or https"):
        call_upstream_llm("Hello")


def test_ml_classifier_fail_closed_does_not_leak_internal_exception(monkeypatch) -> None:
    def _broken_classifier():
        raise RuntimeError("/internal/secret/model.joblib corrupted")

    monkeypatch.setattr("ml_rules.evaluator._get_classifier", _broken_classifier)
    res = evaluate_prompt("Explain how photosynthesis works.")
    assert res["allowed"] is False
    assert res["triggered_rule"] == "ML_CLASSIFIER_FAIL_CLOSED"
    assert "/internal/secret/model.joblib" not in res["reason"]
