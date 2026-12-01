"""Access-control engine and FastAPI integration for LLM-Guard RBAC.

TRUST CONTRACT - READ THIS FIRST
================================
This module performs **authorization only**. It never authenticates anyone.

The caller must hand it an :class:`AuthenticatedUser` that was built by the
backend's *existing* authentication layer (session store, verified JWT, OIDC
provider, authentication middleware, ...) from data the server itself
verified. The ``role`` must come from the server-side user store (or from
claims in a token the server verified), never from a request body, query
string, cookie, or header that the client controls.

Nothing in this package reads request headers or bodies for identity, and
there is intentionally no default or demo identity. Until the application
wires up a real identity provider, every protected route answers HTTP 401.

Security behaviors
------------------
* Fail closed: a missing or malformed identity, an unknown permission, an
  unmapped role, or any validation failure results in denial.
* Authorization errors are generic. Details (which permission, which role)
  are available on the exception's ``result`` attribute and in the server
  log, never in ``str(exc)`` or the HTTP response.
* No self-promotion: role changes are authorized by
  :func:`authorize_role_assignment`, which requires ``MANAGE_USERS`` and
  refuses any change to the actor's own role.
"""

import logging
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum, unique
from typing import TYPE_CHECKING, Any, Final

from .permissions import (
    InvalidPermissionError,
    Permission,
    role_has_permission,
)
from .roles import InvalidRoleError, RBACError, Role

if TYPE_CHECKING:  # pragma: no cover - typing only, avoids a hard FastAPI import
    from fastapi import FastAPI

_logger = logging.getLogger(__name__)

_MAX_USER_ID_LENGTH: Final[int] = 128


# --------------------------------------------------------------------------
# Results and exceptions
# --------------------------------------------------------------------------


@unique
class AuthorizationReason(Enum):
    """Machine-readable outcome codes. For logs and tests, not for clients."""

    GRANTED = "granted"
    MISSING_IDENTITY = "missing_identity"
    INVALID_IDENTITY = "invalid_identity"
    UNKNOWN_PERMISSION = "unknown_permission"
    PERMISSION_NOT_GRANTED = "permission_not_granted"
    INVALID_ROLE = "invalid_role"
    INVALID_TARGET = "invalid_target"
    SELF_ROLE_CHANGE = "self_role_change"


@dataclass(frozen=True, slots=True)
class AuthorizationResult:
    """Consistent, immutable outcome of every authorization decision.

    ``bool(result)`` equals ``result.allowed``. Without this, a result object
    would always be truthy and ``if authorize(...):`` would fail open.
    """

    allowed: bool
    reason: AuthorizationReason
    permission: Permission | None = None

    def __bool__(self) -> bool:
        return self.allowed


class AuthenticationRequiredError(RBACError):
    """No usable authenticated identity (maps to HTTP 401)."""

    def __init__(self, result: AuthorizationResult | None = None) -> None:
        super().__init__("Authentication required")
        self.result = result


class AuthorizationDeniedError(RBACError):
    """Authenticated, but not permitted to perform the action (HTTP 403)."""

    def __init__(self, result: AuthorizationResult | None = None) -> None:
        super().__init__("Access denied")
        self.result = result


class InvalidIdentityError(RBACError, ValueError):
    """Raised when constructing an :class:`AuthenticatedUser` from bad data."""

    def __init__(self) -> None:
        super().__init__("Invalid identity")


# --------------------------------------------------------------------------
# Trusted identity
# --------------------------------------------------------------------------


def _is_valid_user_id(value: object) -> bool:
    """Accept only non-empty, bounded, printable ``str`` identifiers.

    ``isprintable()`` rejects control characters such as newlines, which also
    stops log injection through identifiers.
    """
    return (
        type(value) is str
        and 0 < len(value) <= _MAX_USER_ID_LENGTH
        and value.isprintable()
        and value.strip() == value
    )


@dataclass(frozen=True, slots=True)
class AuthenticatedUser:
    """An identity that the backend authentication layer has already verified.

    Only the authentication layer should construct this class, from
    server-verified data. ``role`` must be a :class:`Role` member; convert a
    role loaded from storage with ``Role.parse(...)`` first. Raw strings are
    rejected so that an unvalidated value can never carry privileges.

    Python cannot technically stop other code from instantiating this class.
    The guarantee is a code-review rule: it is created in the authentication
    layer and nowhere else, and never from client-supplied fields.
    """

    user_id: str
    role: Role

    def __post_init__(self) -> None:
        if not _is_valid_user_id(self.user_id):
            raise InvalidIdentityError()
        if not isinstance(self.role, Role):
            raise InvalidRoleError()


# --------------------------------------------------------------------------
# Decision logging (server side only)
# --------------------------------------------------------------------------


def _deny(
    reason: AuthorizationReason,
    *,
    user: AuthenticatedUser | None = None,
    permission: Permission | None = None,
    detail: str = "",
) -> AuthorizationResult:
    """Build a denial result and record it in the server log.

    Only validated values (enum members, a validated user id via ``%r``) or
    type names are logged. Raw attacker-controlled values never are.
    """
    _logger.warning(
        "rbac_denied reason=%s user=%r role=%s permission=%s %s",
        reason.value,
        user.user_id if user is not None else None,
        user.role if user is not None else None,
        permission,
        detail,
    )
    return AuthorizationResult(False, reason, permission)


# --------------------------------------------------------------------------
# Core engine
# --------------------------------------------------------------------------


def authorize(user: object, permission: object) -> AuthorizationResult:
    """Decide whether ``user`` holds ``permission``. Never raises on denial.

    Args:
        user: The trusted :class:`AuthenticatedUser`, or ``None``.
        permission: A :class:`Permission` or its exact string value.

    Returns:
        An :class:`AuthorizationResult`; ``allowed`` is ``True`` only when
        every check passes.
    """
    if user is None:
        return _deny(AuthorizationReason.MISSING_IDENTITY)
    if not isinstance(user, AuthenticatedUser):
        return _deny(
            AuthorizationReason.INVALID_IDENTITY,
            detail=f"type={type(user).__name__}",
        )

    try:
        required = Permission.parse(permission)
    except InvalidPermissionError:
        return _deny(
            AuthorizationReason.UNKNOWN_PERMISSION,
            user=user,
            detail=f"type={type(permission).__name__}",
        )

    # The role is re-validated at decision time as defense in depth.
    try:
        granted = role_has_permission(user.role, required)
    except InvalidRoleError:
        return _deny(AuthorizationReason.INVALID_IDENTITY, user=None)

    if not granted:
        return _deny(
            AuthorizationReason.PERMISSION_NOT_GRANTED,
            user=user,
            permission=required,
        )
    return AuthorizationResult(True, AuthorizationReason.GRANTED, required)


_IDENTITY_FAILURES: Final = frozenset(
    {AuthorizationReason.MISSING_IDENTITY, AuthorizationReason.INVALID_IDENTITY}
)


def enforce(user: object, permission: object) -> AuthenticatedUser:
    """Like :func:`authorize`, but raises instead of returning a denial.

    Returns:
        The same ``user``, now known to hold ``permission``.

    Raises:
        AuthenticationRequiredError: missing or malformed identity (401).
        AuthorizationDeniedError: anything else that is not allowed (403).
    """
    result = authorize(user, permission)
    if result.allowed and isinstance(user, AuthenticatedUser):
        return user
    if result.reason in _IDENTITY_FAILURES:
        raise AuthenticationRequiredError(result)
    raise AuthorizationDeniedError(result)


def has_permission(user: object, permission: object) -> bool:
    """Convenience wrapper returning only the boolean decision."""
    return authorize(user, permission).allowed


# --------------------------------------------------------------------------
# Role assignment (anti self-promotion)
# --------------------------------------------------------------------------


def authorize_role_assignment(
    actor: object, target_user_id: object, new_role: object
) -> AuthorizationResult:
    """Decide whether ``actor`` may set ``target_user_id``'s role to ``new_role``.

    Rules:

    1. The actor must hold ``MANAGE_USERS`` (only ADMIN does).
    2. The actor can never change their own role, so nobody can promote (or
       lock out) themselves.
    3. ``new_role`` must be an exact valid role; anything else is rejected.

    This only *authorizes*. The caller performs the write, and must pass the
    ``target_user_id`` in the same canonical form the user store uses. Policies
    such as "keep at least one ADMIN" belong in the persistence layer.
    """
    base = authorize(actor, Permission.MANAGE_USERS)
    if not base.allowed:
        return base
    if not isinstance(actor, AuthenticatedUser):  # pragma: no cover - unreachable
        return _deny(AuthorizationReason.INVALID_IDENTITY)

    if not _is_valid_user_id(target_user_id):
        return _deny(AuthorizationReason.INVALID_TARGET, user=actor)
    try:
        Role.parse(new_role)
    except InvalidRoleError:
        return _deny(
            AuthorizationReason.INVALID_ROLE,
            user=actor,
            detail=f"type={type(new_role).__name__}",
        )
    if target_user_id == actor.user_id:
        return _deny(
            AuthorizationReason.SELF_ROLE_CHANGE,
            user=actor,
            permission=Permission.MANAGE_USERS,
        )
    return AuthorizationResult(
        True, AuthorizationReason.GRANTED, Permission.MANAGE_USERS
    )


def enforce_role_assignment(
    actor: object, target_user_id: object, new_role: object
) -> Role:
    """Raising variant of :func:`authorize_role_assignment`.

    Returns:
        The validated :class:`Role`. Use this return value for the write, not
        the raw input.

    Raises:
        AuthenticationRequiredError: missing or malformed actor identity.
        InvalidRoleError: ``new_role`` is not an exact valid role (a
            validation error; routes should answer 4xx).
        AuthorizationDeniedError: any other denial, including self-change.
    """
    result = authorize_role_assignment(actor, target_user_id, new_role)
    if result.allowed:
        return Role.parse(new_role)
    if result.reason in _IDENTITY_FAILURES:
        raise AuthenticationRequiredError(result)
    if result.reason is AuthorizationReason.INVALID_ROLE:
        raise InvalidRoleError()
    raise AuthorizationDeniedError(result)


# --------------------------------------------------------------------------
# FastAPI integration (FastAPI is imported lazily; the core needs no web stack)
# --------------------------------------------------------------------------


def get_current_user() -> AuthenticatedUser:
    """INTEGRATION POINT: supply the authenticated user here.

    This default implementation always raises
    :class:`AuthenticationRequiredError`, so an application that forgot to wire
    identity answers 401 everywhere (fail closed). It is not a stand-in for
    authentication.

    Wire it up in the application by overriding it with a dependency that
    returns an :class:`AuthenticatedUser` built by your authentication
    layer, or ``None`` when the request is unauthenticated::

        app.dependency_overrides[get_current_user] = my_auth_dependency

    or pass ``user_dependency=my_auth_dependency`` to
    :func:`require_permission`.
    """
    raise AuthenticationRequiredError()


def require_permission(
    permission: Permission | str,
    *,
    user_dependency: Callable[..., Any] | None = None,
) -> Callable[..., AuthenticatedUser]:
    """Build a FastAPI dependency that enforces ``permission``.

    Usage::

        @router.post("/firewall/config")
        def update_config(
            user: AuthenticatedUser = Depends(
                require_permission(Permission.MODIFY_FIREWALL_CONFIG)
            ),
        ): ...

    The permission is validated when the route is *defined*, so a typo or
    unknown permission fails at import/startup, not silently at request time.

    Responses: HTTP 401 for a missing/invalid identity, HTTP 403 for a
    denial. Both bodies are generic.

    Args:
        permission: A :class:`Permission` (or its exact string value).
        user_dependency: A dependency returning the trusted
            :class:`AuthenticatedUser` (or ``None``). Defaults to
            :func:`get_current_user`.

    Raises:
        InvalidPermissionError: at definition time, for unknown permissions.
    """
    from fastapi import Depends, HTTPException, status

    required = Permission.parse(permission)
    provider = user_dependency if user_dependency is not None else get_current_user

    def dependency(user: object = Depends(provider)) -> AuthenticatedUser:
        try:
            return enforce(user, required)
        except AuthenticationRequiredError:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
            ) from None
        except AuthorizationDeniedError:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied",
            ) from None

    return dependency


def register_exception_handlers(app: "FastAPI") -> None:
    """Map RBAC exceptions raised anywhere in the app to 401/403 responses.

    Needed for exceptions raised inside route bodies (for example by
    :func:`enforce_role_assignment`) and for a ``get_current_user`` that raises
    :class:`AuthenticationRequiredError`. Bodies are generic.
    ``InvalidRoleError``/``InvalidIdentityError`` are deliberately *not*
    mapped: they signal corrupt server-side data or a coding error and surface
    as a logged 500, which still denies access.
    """
    from fastapi import Request
    from fastapi.responses import JSONResponse

    async def _unauthenticated(
        request: Request, exc: AuthenticationRequiredError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=401, content={"detail": "Authentication required"}
        )

    async def _forbidden(
        request: Request, exc: AuthorizationDeniedError
    ) -> JSONResponse:
        return JSONResponse(status_code=403, content={"detail": "Access denied"})

    app.add_exception_handler(AuthenticationRequiredError, _unauthenticated)
    app.add_exception_handler(AuthorizationDeniedError, _forbidden)
