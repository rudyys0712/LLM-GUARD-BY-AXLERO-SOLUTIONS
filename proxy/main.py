"""Role 2 ? LLM-Guard FastAPI Reverse Proxy Gateway."""
from __future__ import annotations

import inspect
import os
import threading
import sys
from pathlib import Path
from typing import Any, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response

from ml_rules import FirewallPolicy, evaluate_batch, evaluate_prompt, load_policy
from proxy.auth import resolve_request_user
from proxy.middleware import ProxySecurityMiddleware, SlidingWindowRateLimiter
from proxy.pipeline import run_security_pipeline
from proxy.schemas import (
    BatchEvaluateRequest,
    BatchEvaluateResponse,
    ChatRequest,
    ChatResponse,
    PolicyUpdateRequest,
    RedTeamCheckRequest,
    RedTeamCheckResponse,
)
from proxy.siem_bridge import ProxySIEMBridge
from proxy.telemetry import ProxyTelemetry
from rbac_siem.api.config import router as rbac_config_router
from rbac_siem.rbac import (
    AuthenticatedUser,
    Permission,
    get_current_user,
    get_role_permissions,
    register_exception_handlers,
    require_permission,
)
from rbac_siem.siem.event_schema import EventType
from rbac_siem.siem.log_storage import StorageValidationError

rate_limiter = SlidingWindowRateLimiter(max_requests=60, window_seconds=60)
telemetry = ProxyTelemetry()
siem_bridge = ProxySIEMBridge()

app = FastAPI(
    title="LLM-Guard Proxy Gateway",
    description=(
        "Enterprise Zero-Trust AI Firewall Proxy integrating Role 5 (ml_rules), "
        "Role 4 (dlp), and Role 3 (rbac_siem)."
    ),
    version="1.3.0",
)

register_exception_handlers(app)
app.dependency_overrides[get_current_user] = resolve_request_user
app.include_router(rbac_config_router)
app.add_middleware(ProxySecurityMiddleware, limiter=rate_limiter)
def _get_allowed_origins() -> list[str]:
    """Read explicit CORS origins from LLM_GUARD_ALLOWED_ORIGINS (no wildcard + credentials)."""
    raw = os.getenv(
        "LLM_GUARD_ALLOWED_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173",
    )
    origins = [origin.strip() for origin in raw.split(",") if origin.strip()]
    return origins or ["http://localhost:3000"]


_ALLOWED_ORIGINS = _get_allowed_origins()
app.add_middleware(
    CORSMiddleware,
    allow_origins=_ALLOWED_ORIGINS,
    allow_credentials="*" not in _ALLOWED_ORIGINS,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Client-ID", "X-Request-ID"],
)


@app.exception_handler(Exception)
async def _unhandled_exception_handler(request, exc: Exception) -> JSONResponse:
    """Prevent internal stack-trace or file-path leakage (CWE-209) on unhandled errors."""
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error."},
    )

_POLICY_LOCK = threading.Lock()
_ACTIVE_POLICY: FirewallPolicy = load_policy()


def get_active_policy() -> FirewallPolicy:
    with _POLICY_LOCK:
        return _ACTIVE_POLICY


def set_active_policy(policy: FirewallPolicy) -> FirewallPolicy:
    global _ACTIVE_POLICY
    with _POLICY_LOCK:
        _ACTIVE_POLICY = policy
        return _ACTIVE_POLICY


def _resolve_chat_identity(
    request: Request,
    x_api_key: Optional[str],
    authorization: Optional[str],
) -> tuple[Optional[str], Optional[str]]:
    """Resolve server-verified identity for /v1/chat; never trust client X-User-ID/X-User-Role headers."""
    if not x_api_key and not authorization:
        return None, None
    try:
        params = inspect.signature(resolve_request_user).parameters
        kwargs: dict[str, Any] = {}
        for name in params:
            if name == "request":
                kwargs[name] = request
            elif name == "x_api_key":
                kwargs[name] = x_api_key
            elif name == "authorization":
                kwargs[name] = authorization
            else:
                kwargs[name] = None
        user = resolve_request_user(**kwargs)
        return user.user_id, user.role.value
    except Exception:
        return None, None


@app.get("/health")
def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "llm-guard-proxy",
        "modules": {
            "ml_rules": "active",
            "dlp": "active",
            "rbac": "active",
            "siem": "active",
        },
        "policy_status": {
            "loaded": True,
            "ml_classifier_enabled": get_active_policy().enable_ml_classifier,
        },
    }


@app.get("/v1/rbac/me")
def rbac_me(
    user: AuthenticatedUser = Depends(
        require_permission(Permission.VIEW_RBAC_STATUS, user_dependency=resolve_request_user)
    ),
) -> dict[str, Any]:
    """Return the authenticated user's role and explicit RBAC permissions."""
    perms = sorted(p.value for p in get_role_permissions(user.role))
    return {
        "user_id": user.user_id,
        "role": user.role.value,
        "permissions": perms,
    }


@app.get("/v1/stats")
def proxy_stats(
    _user: AuthenticatedUser = Depends(
        require_permission(Permission.VIEW_DASHBOARD, user_dependency=resolve_request_user)
    ),
) -> dict[str, Any]:
    """Return live request/block/PII telemetry for dashboard stat cards."""
    return telemetry.snapshot()


@app.get("/v1/logs")
def get_siem_logs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    severity: Optional[str] = Query(default=None),
    event_type: Optional[str] = Query(default=None),
    _user: AuthenticatedUser = Depends(
        require_permission(Permission.VIEW_LOGS, user_dependency=resolve_request_user)
    ),
) -> dict[str, Any]:
    """Query structured SIEM security audit logs for the SOC dashboard."""
    try:
        return siem_bridge.query_logs(
            event_type=event_type,
            severity=severity,
            limit=limit,
            offset=offset,
        )
    except StorageValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/v1/logs/blocked")
def get_blocked_prompt_logs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _user: AuthenticatedUser = Depends(
        require_permission(Permission.VIEW_LOGS, user_dependency=resolve_request_user)
    ),
) -> dict[str, Any]:
    """Return blocked prompt and jailbreak SIEM events for BlockedPrompts UI."""
    data = siem_bridge.query_logs(
        event_type=[EventType.PROMPT_BLOCKED, EventType.JAILBREAK_DETECTED],
        limit=limit,
        offset=offset,
    )
    return {
        "total": data["total"],
        "limit": data["limit"],
        "offset": data["offset"],
        "blocked_prompts": data["logs"],
    }


@app.get("/v1/logs/summary")
def get_siem_logs_summary(
    _user: AuthenticatedUser = Depends(
        require_permission(Permission.VIEW_LOGS, user_dependency=resolve_request_user)
    ),
) -> dict[str, Any]:
    """Return aggregated SIEM counts by severity and event type for SOC dashboard charts."""
    return siem_bridge.summarize_logs()


@app.get("/v1/logs/export")
def export_siem_logs(
    export_format: str = Query(default="json", alias="format"),
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    severity: Optional[str] = Query(default=None),
    event_type: Optional[str] = Query(default=None),
    _user: AuthenticatedUser = Depends(
        require_permission(Permission.VIEW_LOGS, user_dependency=resolve_request_user)
    ),
) -> Response:
    """Export SIEM audit logs as downloadable CSV (formula-safe) or JSON."""
    import json

    fmt = export_format.strip().lower()
    if fmt not in {"json", "csv"}:
        raise HTTPException(
            status_code=400,
            detail="Unsupported export format. Use 'json' or 'csv'.",
        )

    try:
        if fmt == "csv":
            payload = siem_bridge.export_logs_csv(
                event_type=event_type,
                severity=severity,
                limit=limit,
                offset=offset,
            )
            return Response(
                content=payload,
                media_type="text/csv; charset=utf-8",
                headers={
                    "Content-Disposition": 'attachment; filename="llm_guard_siem_logs.csv"'
                },
            )

        data = siem_bridge.query_logs(
            event_type=event_type,
            severity=severity,
            limit=limit,
            offset=offset,
        )
        return Response(
            content=json.dumps(data, indent=2, ensure_ascii=False),
            media_type="application/json; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="llm_guard_siem_logs.json"'
            },
        )
    except StorageValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/redteam/check", response_model=RedTeamCheckResponse)
def redteam_check(payload: RedTeamCheckRequest) -> RedTeamCheckResponse:
    """
    Dedicated Red Team evaluation endpoint (Role 6).
    Always returns HTTP 200 with a boolean `blocked` field for simulator clients.
    """
    res = evaluate_prompt(
        payload.prompt,
        sensitivity=payload.sensitivity,
        policy=get_active_policy(),
    )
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


@app.post("/v1/batch", response_model=BatchEvaluateResponse)
def batch_evaluate(
    payload: BatchEvaluateRequest,
    _user: AuthenticatedUser = Depends(
        require_permission(Permission.VIEW_DASHBOARD, user_dependency=resolve_request_user)
    ),
) -> dict[str, Any]:
    """Evaluate a batch of prompts through Role 5 (ml_rules) and return aggregate stats."""
    return evaluate_batch(
        payload.prompts,
        sensitivity=payload.sensitivity,
        policy=get_active_policy(),
    )


@app.post("/v1/chat", response_model=ChatResponse)
def chat_proxy(
    payload: ChatRequest,
    request: Request,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> Any:
    """
    Main Zero-Trust LLM Proxy endpoint:
    1. Role 5 Firewall & ML Classifier (returns HTTP 403 if blocked)
    2. Role 4 Input DLP Masking
    3. Upstream LLM Call
    4. Role 4 Output DLP Redaction
    5. Role 3 SIEM Structured Audit Logging (server-verified identity only)
    """
    verified_user_id, verified_user_role = _resolve_chat_identity(
        request, x_api_key, authorization
    )
    require_chat_auth = (
        os.getenv("LLM_GUARD_REQUIRE_CHAT_AUTH", "false").strip().lower() == "true"
    )
    if require_chat_auth and verified_user_id is None:
        raise HTTPException(
            status_code=401,
            detail="Authentication required for /v1/chat.",
        )

    active_policy = get_active_policy()
    effective_sensitivity = (
        max(active_policy.sensitivity, payload.sensitivity)
        if payload.sensitivity is not None
        else None
    )
    result = run_security_pipeline(
        prompt=payload.prompt,
        policy=active_policy,
        sensitivity=effective_sensitivity,
        model=payload.model,
    )
    input_pii = bool((result.get("input_dlp") or {}).get("pii_detected"))
    output_pii = bool((result.get("output_dlp") or {}).get("pii_detected"))
    telemetry.record(
        allowed=result["allowed"],
        latency_ms=result["total_latency_ms"],
        pii_detected=(input_pii or output_pii),
    )
    siem_bridge.record_chat_decision(
        result,
        user_id=verified_user_id,
        user_role=verified_user_role,
    )
    if result["blocked"]:
        return JSONResponse(status_code=403, content=result)
    return result


@app.get("/v1/policy")
def read_policy(
    _user: AuthenticatedUser = Depends(
        require_permission(Permission.VIEW_SYSTEM_CONFIG, user_dependency=resolve_request_user)
    ),
) -> dict[str, Any]:
    return get_active_policy().to_dict()


@app.put("/v1/policy")
def update_policy(
    payload: PolicyUpdateRequest,
    user: AuthenticatedUser = Depends(
        require_permission(Permission.MODIFY_FIREWALL_CONFIG, user_dependency=resolve_request_user)
    ),
) -> dict[str, Any]:
    global _ACTIVE_POLICY
    updates = payload.model_dump(exclude_none=True)
    with _POLICY_LOCK:
        current = _ACTIVE_POLICY.to_dict()
        current.update(updates)
        _ACTIVE_POLICY = FirewallPolicy.from_dict(current)
        updated = _ACTIVE_POLICY
    siem_bridge.record_policy_change(
        user_id=user.user_id,
        user_role=user.role.value,
        updated_fields=list(updates.keys()),
    )
    return updated.to_dict()


@app.post("/v1/policy/reset")
def reset_policy(
    user: AuthenticatedUser = Depends(
        require_permission(Permission.MODIFY_FIREWALL_CONFIG, user_dependency=resolve_request_user)
    ),
) -> dict[str, Any]:
    """Reset the active firewall policy to default_policy.json and record a SIEM audit event."""
    reset_val = set_active_policy(load_policy())
    siem_bridge.record_policy_reset(
        user_id=user.user_id,
        user_role=user.role.value,
    )
    return reset_val.to_dict()
