"""Role 2 — LLM-Guard FastAPI Reverse Proxy Gateway."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from ml_rules import FirewallPolicy, evaluate_prompt, load_policy
from proxy.middleware import ProxySecurityMiddleware, SlidingWindowRateLimiter
from proxy.pipeline import run_security_pipeline
from proxy.schemas import (
    ChatRequest,
    ChatResponse,
    PolicyUpdateRequest,
    RedTeamCheckRequest,
    RedTeamCheckResponse,
)
from proxy.telemetry import ProxyTelemetry

rate_limiter = SlidingWindowRateLimiter(max_requests=60, window_seconds=60)
telemetry = ProxyTelemetry()

app = FastAPI(
    title="LLM-Guard Proxy Gateway",
    description="Enterprise Zero-Trust AI Firewall Proxy integrating Role 5 (ml_rules) and Role 4 (dlp).",
    version="1.1.0",
)

app.add_middleware(ProxySecurityMiddleware, limiter=rate_limiter)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_ACTIVE_POLICY: FirewallPolicy = load_policy()


def get_active_policy() -> FirewallPolicy:
    return _ACTIVE_POLICY


def set_active_policy(policy: FirewallPolicy) -> FirewallPolicy:
    global _ACTIVE_POLICY
    _ACTIVE_POLICY = policy
    return _ACTIVE_POLICY


@app.get("/health")
def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "llm-guard-proxy",
        "modules": {
            "ml_rules": "active",
            "dlp": "active",
        },
        "policy": _ACTIVE_POLICY.to_dict(),
    }


@app.get("/v1/stats")
def proxy_stats() -> dict[str, Any]:
    """Return live request/block/PII telemetry for dashboard stat cards."""
    return telemetry.snapshot()


@app.post("/redteam/check", response_model=RedTeamCheckResponse)
def redteam_check(payload: RedTeamCheckRequest) -> RedTeamCheckResponse:
    """
    Dedicated Red Team evaluation endpoint (Role 6).
    Always returns HTTP 200 with a boolean `blocked` field for simulator clients.
    """
    res = evaluate_prompt(
        payload.prompt,
        sensitivity=payload.sensitivity,
        policy=_ACTIVE_POLICY,
    )
    telemetry.record(allowed=res["allowed"], latency_ms=res["latency_ms"])
    return RedTeamCheckResponse(
        blocked=not res["allowed"],
        allowed=res["allowed"],
        risk_score=res["risk_score"],
        severity=res["severity"],
        owasp_llm_category=res["owasp_llm_category"],
        triggered_rule=res["triggered_rule"],
        reason=res["reason"],
        latency_ms=res["latency_ms"],
    )


@app.post("/v1/chat", response_model=ChatResponse)
def chat_proxy(payload: ChatRequest) -> Any:
    """
    Main Zero-Trust LLM Proxy endpoint:
    1. Role 5 Firewall & ML Classifier (returns HTTP 403 if blocked)
    2. Role 4 Input DLP Masking
    3. Upstream LLM Call
    4. Role 4 Output DLP Redaction
    """
    result = run_security_pipeline(
        prompt=payload.prompt,
        policy=_ACTIVE_POLICY,
        sensitivity=payload.sensitivity,
        model=payload.model,
    )
    input_pii = bool((result.get("input_dlp") or {}).get("pii_detected"))
    output_pii = bool((result.get("output_dlp") or {}).get("pii_detected"))
    telemetry.record(
        allowed=result["allowed"],
        latency_ms=result["total_latency_ms"],
        pii_detected=(input_pii or output_pii),
    )
    if result["blocked"]:
        return JSONResponse(status_code=403, content=result)
    return result


@app.get("/v1/policy")
def read_policy() -> dict[str, Any]:
    return _ACTIVE_POLICY.to_dict()


@app.put("/v1/policy")
def update_policy(payload: PolicyUpdateRequest) -> dict[str, Any]:
    current = _ACTIVE_POLICY.to_dict()
    updates = payload.model_dump(exclude_none=True)
    current.update(updates)
    updated = set_active_policy(FirewallPolicy.from_dict(current))
    return updated.to_dict()
