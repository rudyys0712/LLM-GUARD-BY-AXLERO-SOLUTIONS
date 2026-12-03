"""RBAC Authentication & Dependency Bridge between Role 2 (proxy) and Role 3 (rbac_siem)."""
from __future__ import annotations

import os
from typing import Optional

from fastapi import Header, HTTPException

from rbac_siem.rbac import (
    AuthenticatedUser,
    AuthenticationRequiredError,
    InvalidIdentityError,
    Role,
)


def resolve_request_user(
    x_user_id: Optional[str] = Header(default=None, alias="X-User-ID"),
    x_user_role: Optional[str] = Header(default=None, alias="X-User-Role"),
) -> AuthenticatedUser:
    """
    Resolve an AuthenticatedUser for FastAPI routes backed by rbac_siem.rbac.

    - When X-User-Role is provided, strictly validates it via Role.parse().
    - When LLM_GUARD_ENFORCE_RBAC=true and X-User-Role is omitted, raises 401.
    - Otherwise falls back to a local default ADMIN identity for seamless local dev.
    """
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
