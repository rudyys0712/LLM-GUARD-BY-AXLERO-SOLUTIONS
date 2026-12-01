"""Role-Based Access Control for LLM-Guard.

Public API. Import from here, not from the submodules::

    from rbac_siem.rbac import Permission, Role, AuthenticatedUser, require_permission

Import order inside the package is one-directional
(``roles`` <- ``permissions`` <- ``access_control``), so there are no circular
imports, and importing the package does not require FastAPI.
"""

from .access_control import (
    AuthenticatedUser,
    AuthenticationRequiredError,
    AuthorizationDeniedError,
    AuthorizationReason,
    AuthorizationResult,
    InvalidIdentityError,
    authorize,
    authorize_role_assignment,
    enforce,
    enforce_role_assignment,
    get_current_user,
    has_permission,
    register_exception_handlers,
    require_permission,
)
from .permissions import (
    InvalidPermissionError,
    Permission,
    get_role_permissions,
    role_has_permission,
)
from .roles import InvalidRoleError, RBACError, Role

__all__ = [
    "AuthenticatedUser",
    "AuthenticationRequiredError",
    "AuthorizationDeniedError",
    "AuthorizationReason",
    "AuthorizationResult",
    "InvalidIdentityError",
    "InvalidPermissionError",
    "InvalidRoleError",
    "Permission",
    "RBACError",
    "Role",
    "authorize",
    "authorize_role_assignment",
    "enforce",
    "enforce_role_assignment",
    "get_current_user",
    "get_role_permissions",
    "has_permission",
    "register_exception_handlers",
    "require_permission",
    "role_has_permission",
]
