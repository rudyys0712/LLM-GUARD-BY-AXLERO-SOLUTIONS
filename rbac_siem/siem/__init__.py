"""Public interface of the LLM-Guard SIEM package.

This module only re-exports names. Importing it creates no logging handlers,
opens no database connection and touches no files: ``SIEMLogger`` attaches
handlers only when an instance is constructed, and ``SIEMStorage`` opens its
database only when ``initialize()`` is called (or its context manager is
entered).

Event schema:
    ``SecurityEvent``, ``EventType``, ``Severity``, ``EventStatus``,
    ``SecurityEventValidationError``

Logging:
    ``SIEMLogger``, ``SIEMLoggingError``

Storage:
    ``SIEMStorage`` and its errors (``SIEMStorageError`` and subclasses)

Module-level constants and helpers (``DEFAULT_LOGGER_NAME``,
``SEVERITY_LEVELS``, ``level_for_severity``, ``DEFAULT_LIMIT``, ``MAX_LIMIT``)
are not re-exported; import them from ``.logger`` or ``.log_storage``.

Example:
    >>> from rbac_siem.siem import (
    ...     EventStatus, EventType, SIEMLogger, SIEMStorage,
    ...     SecurityEvent, Severity,
    ... )
"""

from .event_schema import (
    EventStatus,
    EventType,
    SecurityEvent,
    SecurityEventValidationError,
    Severity,
)
from .log_storage import (
    DuplicateEventError,
    SIEMStorage,
    SIEMStorageError,
    StorageDatabaseError,
    StorageIntegrityError,
    StorageNotInitializedError,
    StorageValidationError,
)
from .logger import SIEMLogger, SIEMLoggingError

__all__ = [
    # Event schema
    "EventStatus",
    "EventType",
    "SecurityEvent",
    "SecurityEventValidationError",
    "Severity",
    # Logger
    "SIEMLogger",
    "SIEMLoggingError",
    # Storage
    "DuplicateEventError",
    "SIEMStorage",
    "SIEMStorageError",
    "StorageDatabaseError",
    "StorageIntegrityError",
    "StorageNotInitializedError",
    "StorageValidationError",
]
