"""Permissions and the centralized, immutable role-to-permission policy.

Policy rules enforced here:

* **Least privilege / deny by default** - a role has only the permissions
  listed for it below. Anything else, including every permission of an
  unmapped role, is denied.
* **No wildcards, no inheritance** - every role lists its permissions
  explicitly (ADMIN included). Adding a permission to one role never silently
  grants it to another.
* **Immutable at runtime** - the mapping is a read-only ``MappingProxyType``
  over ``frozenset`` values and is never handed out. Accessors return
  ``frozenset`` objects, which cannot be modified.
"""

from collections.abc import Mapping
from enum import Enum, unique
from types import MappingProxyType
from typing import Final, Self

from .roles import InvalidRoleError, RBACError, Role


class InvalidPermissionError(RBACError, ValueError):
    """Raised when a value is not a valid :class:`Permission`.

    The offending value is intentionally not included in the message.
    """

    def __init__(self) -> None:
        super().__init__("Invalid permission")


@unique
class Permission(Enum):
    """Granular actions that can be authorized."""

    VIEW_DASHBOARD = "VIEW_DASHBOARD"
    VIEW_LOGS = "VIEW_LOGS"
    VIEW_RBAC_STATUS = "VIEW_RBAC_STATUS"
    CHANGE_SENSITIVITY = "CHANGE_SENSITIVITY"
    MODIFY_FIREWALL_CONFIG = "MODIFY_FIREWALL_CONFIG"
    MANAGE_USERS = "MANAGE_USERS"
    VIEW_SYSTEM_CONFIG = "VIEW_SYSTEM_CONFIG"

    def __str__(self) -> str:
        return self.value

    @classmethod
    def parse(cls, value: object) -> Self:
        """Strictly convert ``value`` to a :class:`Permission`.

        Accepts only a member or a plain ``str`` that exactly equals a member's
        value (no trimming, case folding, wildcards such as ``"*"``, or
        ``str`` subclasses).

        Raises:
            InvalidPermissionError: for anything else.
        """
        if isinstance(value, cls):
            return value
        if type(value) is str:
            try:
                return cls(value)
            except ValueError:
                pass
        raise InvalidPermissionError() from None


# The single source of truth for the access policy. The dict literal is passed
# straight into MappingProxyType, so no mutable reference to it survives.
_ROLE_PERMISSIONS: Final[Mapping[Role, frozenset[Permission]]] = MappingProxyType(
    {
        Role.ADMIN: frozenset(
            {
                Permission.VIEW_DASHBOARD,
                Permission.VIEW_LOGS,
                Permission.VIEW_RBAC_STATUS,
                Permission.CHANGE_SENSITIVITY,
                Permission.MODIFY_FIREWALL_CONFIG,
                Permission.MANAGE_USERS,
                Permission.VIEW_SYSTEM_CONFIG,
            }
        ),
        Role.ANALYST: frozenset(
            {
                Permission.VIEW_DASHBOARD,
                Permission.VIEW_LOGS,
                Permission.VIEW_RBAC_STATUS,
                Permission.VIEW_SYSTEM_CONFIG,
            }
        ),
        Role.VIEWER: frozenset(
            {
                Permission.VIEW_DASHBOARD,
                Permission.VIEW_LOGS,
                Permission.VIEW_RBAC_STATUS,
            }
        ),
    }
)


def get_role_permissions(role: Role) -> frozenset[Permission]:
    """Return the permissions explicitly granted to ``role``.

    A :class:`Role` with no entry in the policy gets an empty set (deny by
    default). The returned ``frozenset`` is immutable.

    Raises:
        InvalidRoleError: if ``role`` is not a :class:`Role` instance. Raw
            strings are deliberately not accepted at this level.
    """
    if not isinstance(role, Role):
        raise InvalidRoleError()
    return _ROLE_PERMISSIONS.get(role, frozenset())


def role_has_permission(role: Role, permission: Permission) -> bool:
    """Return ``True`` only if ``role`` is explicitly granted ``permission``.

    Raises:
        InvalidRoleError: if ``role`` is not a :class:`Role` instance.
        InvalidPermissionError: if ``permission`` is not a
            :class:`Permission` instance.
    """
    if not isinstance(permission, Permission):
        raise InvalidPermissionError()
    return permission in get_role_permissions(role)
