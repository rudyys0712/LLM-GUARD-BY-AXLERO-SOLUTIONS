"""Role definitions for the LLM-Guard RBAC module.

This is the lowest layer of the package: it imports nothing from the other
RBAC modules, which keeps the import graph acyclic
(``roles`` <- ``permissions`` <- ``access_control``).

Design notes:

* Roles are a closed :class:`enum.Enum`. Anything that is not an exact member
  (or the exact canonical string of a member) is rejected.
* :class:`Role` deliberately does **not** inherit from ``str``. That prevents
  accidental comparisons such as ``role == "ADMIN"`` and keeps raw strings
  from flowing through the authorization layer unvalidated.
* Application code must never branch on a specific role
  (``if user.role is Role.ADMIN``). Ask for a *permission* instead; the
  role-to-permission policy lives in one place (``permissions.py``).
* Adding a role later means adding one member here and one explicit entry in
  ``permissions.py``. An unmapped role is granted nothing (deny by default).
"""

from enum import Enum, unique
from typing import Self


class RBACError(Exception):
    """Base class for every exception raised by the RBAC package."""


class InvalidRoleError(RBACError, ValueError):
    """Raised when a value is not a valid :class:`Role`.

    The offending value is intentionally *not* included in the message: it may
    be attacker-controlled and could end up in logs or HTTP responses.
    """

    def __init__(self) -> None:
        super().__init__("Invalid role")


@unique
class Role(Enum):
    """The closed set of roles a trusted identity may hold."""

    ADMIN = "ADMIN"
    ANALYST = "ANALYST"
    VIEWER = "VIEWER"

    def __str__(self) -> str:
        return self.value

    @classmethod
    def parse(cls, value: object) -> Self:
        """Strictly convert ``value`` to a :class:`Role`.

        Accepts only an existing :class:`Role` member or a plain ``str`` that
        exactly equals a member's value. There is no trimming, case folding,
        or partial matching, so ``"admin"``, ``" ADMIN"``, ``"ADMIN\\n"`` and
        ``"ADMIN,VIEWER"`` are all rejected. ``str`` subclasses are rejected
        too, since they can override equality and hashing.

        Intended for *trusted* data (e.g. a role loaded from your user store).
        Never use it to turn a role sent by a client into a privilege.

        Raises:
            InvalidRoleError: for anything that is not an exact role.
        """
        if isinstance(value, cls):
            return value
        if type(value) is str:
            try:
                return cls(value)
            except ValueError:
                pass
        raise InvalidRoleError() from None
