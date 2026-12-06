"""HTTP API package for the LLM-Guard RBAC/SIEM service.

Importing this package does nothing: no submodule is imported, no router is
built, no environment variable is read and no database is opened. Public
objects are resolved lazily (PEP 562) the first time they are accessed, so
``import rbac_siem.api`` stays cheap and cannot create an import cycle with
``rbac_siem.rbac`` or ``rbac_siem.siem``.

Both route modules name their router ``router``, so the package exposes them
under distinct names:

* ``logs_router``   -> ``rbac_siem.api.logs.router``   (``GET /v1/siem/logs``)
* ``config_router`` -> ``rbac_siem.api.config.router`` (``GET /v1/siem/config``)

Security note: this module adds no authentication, reads no identity headers
and changes no dependency. Both routes stay locked by default through
``require_permission`` and the RBAC package's ``get_current_user``; the
application must still override that dependency and call
``register_exception_handlers(app)``.
"""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # Static analysis only; never executed at runtime.
    from rbac_siem.api.config import RBACConfig, RoleConfig
    from rbac_siem.api.config import router as config_router
    from rbac_siem.api.logs import LogEntry, LogPage, get_siem_storage
    from rbac_siem.api.logs import router as logs_router

__all__ = [
    "RBACConfig",
    "RoleConfig",
    "LogEntry",
    "LogPage",
    "config_router",
    "get_siem_storage",
    "logs_router",
]

# public name -> (submodule, attribute name in that submodule)
_EXPORTS: dict[str, tuple[str, str]] = {
    "RBACConfig": ("config", "RBACConfig"),
    "RoleConfig": ("config", "RoleConfig"),
    "config_router": ("config", "router"),
    "LogEntry": ("logs", "LogEntry"),
    "LogPage": ("logs", "LogPage"),
    "get_siem_storage": ("logs", "get_siem_storage"),
    "logs_router": ("logs", "router"),
}


def __getattr__(name: str) -> Any:
    """Import the owning submodule on first access to a public name."""
    try:
        module_name, attr = _EXPORTS[name]
    except KeyError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None
    value = getattr(import_module(f"{__name__}.{module_name}"), attr)
    globals()[name] = value  # cache so later lookups skip __getattr__
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
