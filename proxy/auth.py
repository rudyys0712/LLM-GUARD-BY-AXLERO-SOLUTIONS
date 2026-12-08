"""RBAC Authentication & Dependency Bridge between Role 2 (proxy) and Role 3 (rbac_siem)."""
from __future__ import annotations

import hmac
import os
from typing import Optional

from fastapi import Header, HTTPException

from rbac_siem.rbac import (
    AuthenticatedUser,
    AuthenticationRequiredError,
    Role,
)


def _load_api_key_registry() -> list[tuple[str, Role, str]]:
    """Parse server-side API keys from LLM_GUARD_API_KEYS.

    Format: comma-separated entries of ``<secret_key>:<ROLE>[:<user_id>]``
    Example: ``sk-admin-123:ADMIN:sec-admin,sk-viewer-456:VIEWER:soc-viewer``
    """
    raw = os.getenv("LLM_GUARD_API_KEYS", "").strip()
    if not raw:
        return []

    registry: list[tuple[str, Role, str]] = []
    for entry in raw.split(","):
        item = entry.strip()
        if not item:
            continue
        parts = [p.strip() for p in item.split(":")]
        if len(parts) < 2 or not parts[0]:
            continue
        secret_key = parts[0]
        role = Role.parse(parts[1])
        user_id = parts[2] if len(parts) >= 3 and parts[2] else f"key-{role.value.lower()}"
        registry.append((secret_key, role, user_id))
    return registry


def _extract_presented_key(
    x_api_key: Optional[str],
    authorization: Optional[str],
) -> Optional[str]:
    if x_api_key and x_api_key.strip():
        return x_api_key.strip()
    if authorization and authorization.strip().lower().startswith("bearer "):
        token = authorization.strip()[7:].strip()
        if token:
            return token
    return None


def resolve_request_user(
    x_user_id: Optional[str] = Header(default=None, alias="X-User-ID"),
    x_user_role: Optional[str] = Header(default=None, alias="X-User-Role"),
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> AuthenticatedUser:
    """Resolve an AuthenticatedUser for FastAPI routes backed by rbac_siem.rbac.

    Security precedence:
    1. If ``LLM_GUARD_API_KEYS`` is configured, server-side API key authentication is
       strictly enforced using constant-time comparison (``hmac.compare_digest``), and
       client-supplied ``X-User-Role`` headers are ignored to prevent role spoofing.
    2. Otherwise, falls back to ``X-User-Role`` validation (with ``LLM_GUARD_ENFORCE_RBAC``
       support) for local development and demo compatibility.
    """
    registry = _load_api_key_registry()
    if registry:
        presented = _extract_presented_key(x_api_key, authorization)
        if not presented:
            raise AuthenticationRequiredError()

        matched_role: Optional[Role] = None
        matched_uid: Optional[str] = None
        for secret_key, role, uid in registry:
            if hmac.compare_digest(presented, secret_key):
                matched_role = role
                matched_uid = uid

        if matched_role is None or matched_uid is None:
            raise HTTPException(status_code=401, detail="Invalid API key")

        return AuthenticatedUser(user_id=matched_uid, role=matched_role)

    strict_mode = os.getenv("LLM_GUARD_ENFORCE_RBAC", "false").strip().lower() == "true"

    if x_user_role is None:
        if strict_mode:
            raise AuthenticationRequiredError()
        return AuthenticatedUser(user_id=(x_user_id or "local-admin"), role=Role.ADMIN)

    try:
        role = Role.parse(x_user_role)
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid role header") from exc

    user_id = (x_user_id or f"user-{role.value.lower()}").strip()
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid user identity")

    return AuthenticatedUser(user_id=user_id, role=role)
