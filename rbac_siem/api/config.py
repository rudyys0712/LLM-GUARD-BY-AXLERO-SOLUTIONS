"""Read-only RBAC configuration API for LLM-Guard (``GET /v1/siem/config``).

Reports each role's permissions as defined by the RBAC package. Nothing here
can change them: only a GET route is declared.

Locked by default: authorization uses ``require_permission`` with the RBAC
package's ``get_current_user``, which rejects every request until the
application overrides it with real authentication. This module reads no
identity headers, parameters or bodies.

The application must include :data:`router` and call
``register_exception_handlers(app)`` so the unauthenticated case returns 401.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from rbac_siem.rbac import (
    Permission,
    Role,
    get_role_permissions,
    require_permission,
)

__all__ = ["RBACConfig", "RoleConfig", "router"]

router = APIRouter(prefix="/v1/siem", tags=["siem"])


class RoleConfig(BaseModel):
    """One role and the permissions explicitly granted to it."""

    role: str
    permissions: list[str]


class RBACConfig(BaseModel):
    """The complete role-to-permission policy."""

    roles: list[RoleConfig]


@router.get(
    "/config",
    response_model=RBACConfig,
    dependencies=[Depends(require_permission(Permission.MANAGE_USERS))],
)
def read_rbac_config() -> RBACConfig:
    """Return every role with its permissions, for ``MANAGE_USERS`` holders.

    Roles keep their declaration order; permissions are sorted by name.
    """
    return RBACConfig(
        roles=[
            RoleConfig(
                role=role.value,
                permissions=sorted(p.value for p in get_role_permissions(role)),
            )
            for role in Role
        ]
    )
