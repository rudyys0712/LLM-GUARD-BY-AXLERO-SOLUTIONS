"""RBAC Authentication & Dependency Bridge between Role 2 (proxy) and Role 3 (rbac_siem).

Identity and role come only from the server-side API key registry in
``LLM_GUARD_API_KEYS``. Request headers such as ``X-User-ID`` and
``X-User-Role`` are never read. If the registry is missing or malformed, every
request that depends on this module is rejected with HTTP 401 (fail closed).

Permission checks (HTTP 403) stay in ``rbac_siem.rbac.require_permission``.
"""
from __future__ import annotations

import hmac
import logging
import os
from typing import Optional

from fastapi import Header, HTTPException

from rbac_siem.rbac import (
    AuthenticatedUser,
    AuthenticationRequiredError,
    Role,
)

_logger = logging.getLogger(__name__)


def _load_api_key_registry() -> list[tuple[bytes, AuthenticatedUser]]:
    """Parse server-side API keys from LLM_GUARD_API_KEYS.

    Format: comma-separated entries of ``<secret_key>:<ROLE>[:<user_id>]``,
    for example ``<admin-key>:ADMIN:sec-admin,<viewer-key>:VIEWER:soc-viewer``.
    Keys cannot contain ``,`` or ``:``.

    One invalid or duplicated entry rejects the whole registry, so that a
    configuration mistake is never partly applied. Only the entry number is
    logged, never its content.
    """
    registry: list[tuple[bytes, AuthenticatedUser]] = []
    seen: set[bytes] = set()

    entries = os.getenv("LLM_GUARD_API_KEYS", "").split(",")
    for number, entry in enumerate(entries, start=1):
        item = entry.strip()
        if not item:
            continue

        parts = [p.strip() for p in item.split(":")]
        try:
            if len(parts) not in (2, 3) or not parts[0]:
                raise ValueError
            # surrogateescape keeps non-UTF-8 environment bytes from raising.
            key = parts[0].encode("utf-8", "surrogateescape")
            if key in seen:
                raise ValueError
            role = Role.parse(parts[1])
            user_id = parts[2] if len(parts) == 3 and parts[2] else f"key-{role.value.lower()}"
            user = AuthenticatedUser(user_id=user_id, role=role)
        except ValueError:  # includes InvalidRoleError and InvalidIdentityError
            _logger.error(
                "LLM_GUARD_API_KEYS entry %d is invalid; rejecting all API keys",
                number,
            )
            return []

        seen.add(key)
        registry.append((key, user))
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
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> AuthenticatedUser:
    """Authenticate a request by API key (``X-API-Key`` or ``Authorization: Bearer``).

    Returns the server-configured identity bound to the key.

    Raises:
        AuthenticationRequiredError: no key presented, or no usable registry (401).
        HTTPException: the presented key is not recognised (401).
    """
    registry = _load_api_key_registry()
    if not registry:
        _logger.warning("Authentication unavailable: no usable LLM_GUARD_API_KEYS")
        raise AuthenticationRequiredError()

    presented = _extract_presented_key(x_api_key, authorization)
    if not presented:
        raise AuthenticationRequiredError()

    # Compare bytes: compare_digest raises TypeError on non-ASCII str.
    # Starlette decodes header values as latin-1, so this restores the wire bytes.
    try:
        candidate = presented.encode("latin-1")
    except UnicodeEncodeError:
        raise HTTPException(status_code=401, detail="Invalid API key") from None

    matched: Optional[AuthenticatedUser] = None
    for key, user in registry:
        if hmac.compare_digest(candidate, key):
            matched = user

    if matched is None:
        raise HTTPException(status_code=401, detail="Invalid API key")
    return matched
