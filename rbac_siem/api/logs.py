"""Read-only SIEM log API for LLM-Guard (``GET /v1/siem/logs``).

Security model: locked by default
---------------------------------
* Authorization is ``require_permission(Permission.VIEW_LOGS)`` backed by the
  RBAC package's ``get_current_user``. That default always rejects the request,
  so the endpoint answers 401 until the application supplies real
  authentication through ``app.dependency_overrides[get_current_user]``.
* This module reads no identity headers, parameters or bodies.
* Only the fields declared on :class:`LogEntry` are returned. ``metadata``,
  ``reason``, ``user_id`` and ``user_role`` are never copied into a response.

Application requirements
------------------------
* Include :data:`router` in the FastAPI app.
* Call ``register_exception_handlers(app)``; without it the unauthenticated
  case surfaces as a 500 instead of a 401.
* Set ``LLM_GUARD_SIEM_DB`` to the database that events are written to, or
  override :func:`get_siem_storage`. Otherwise the endpoint answers 503.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Final, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import AwareDatetime, BaseModel

from rbac_siem.rbac import Permission, require_permission
from rbac_siem.siem.event_schema import (
    EventStatus,
    EventType,
    SecurityEvent,
    Severity,
)
from rbac_siem.siem.log_storage import (
    SIEMStorage,
    SIEMStorageError,
    StorageDatabaseError,
    StorageValidationError,
)

__all__ = ["LogEntry", "LogPage", "get_siem_storage", "router"]

_logger = logging.getLogger(__name__)

_DB_PATH_ENV: Final[str] = "LLM_GUARD_SIEM_DB"
_DEFAULT_PAGE_SIZE: Final[int] = 50
_MAX_PAGE_SIZE: Final[int] = 200
_MAX_OFFSET: Final[int] = 2**53
_UNAVAILABLE: Final[str] = "Log storage is unavailable"

router = APIRouter(prefix="/v1/siem", tags=["siem"])


class LogEntry(BaseModel):
    """The approved, non-sensitive view of a security event."""

    event_id: str
    timestamp: datetime
    event_type: EventType
    severity: Severity
    status: EventStatus
    action: str
    source: str

    @classmethod
    def from_event(cls, event: SecurityEvent) -> LogEntry:
        """Copy only the approved fields (an explicit allow-list)."""
        return cls(
            event_id=event.event_id,
            timestamp=event.timestamp,
            event_type=event.event_type,
            severity=event.severity,
            status=event.status,
            action=event.action,
            source=event.source,
        )


class LogPage(BaseModel):
    """One page of results; ``total`` counts all events matching the filters."""

    total: int
    limit: int
    offset: int
    logs: list[LogEntry]


def get_siem_storage() -> SIEMStorage:
    """Return an unopened :class:`SIEMStorage` for the configured database.

    There is deliberately no fallback path: guessing one could silently serve
    an empty or unrelated database.

    Raises:
        HTTPException: 503 if the database path is missing or invalid.
    """
    db_path = os.getenv(_DB_PATH_ENV, "").strip()
    if not db_path:
        _logger.error("siem_api storage not configured")
        raise HTTPException(status_code=503, detail=_UNAVAILABLE)
    try:
        return SIEMStorage(db_path=db_path)
    except StorageValidationError:
        _logger.error("siem_api storage configuration invalid")
        raise HTTPException(status_code=503, detail=_UNAVAILABLE) from None


def _to_utc(value: Optional[datetime], name: str) -> Optional[datetime]:
    """Normalise to UTC, rejecting values that fall outside the datetime range."""
    if value is None:
        return None
    try:
        return value.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        raise HTTPException(status_code=422, detail=f"Invalid {name}") from None


# The permission check is a route-level dependency so that it is resolved before
# storage is touched. No user_dependency is passed: get_current_user applies.
@router.get(
    "/logs",
    response_model=LogPage,
    dependencies=[Depends(require_permission(Permission.VIEW_LOGS))],
)
def list_logs(
    event_type: Optional[EventType] = Query(default=None),
    severity: Optional[Severity] = Query(default=None),
    start_time: Optional[AwareDatetime] = Query(
        default=None, description="Inclusive; ISO-8601 with a timezone."
    ),
    end_time: Optional[AwareDatetime] = Query(
        default=None, description="Inclusive; ISO-8601 with a timezone."
    ),
    limit: int = Query(default=_DEFAULT_PAGE_SIZE, ge=1, le=_MAX_PAGE_SIZE),
    offset: int = Query(default=0, ge=0, le=_MAX_OFFSET),
    storage: SIEMStorage = Depends(get_siem_storage),
) -> LogPage:
    """Return security events, newest first, for callers holding ``VIEW_LOGS``.

    ``total`` and ``logs`` are read separately, so they can differ slightly if
    events are written between the two queries.

    Raises:
        HTTPException: 422 for an invalid time range, 503 if storage cannot be
            read, 500 for any other storage failure. Messages are generic.
    """
    start = _to_utc(start_time, "start_time")
    end = _to_utc(end_time, "end_time")
    if start is not None and end is not None and start > end:
        raise HTTPException(
            status_code=422, detail="start_time must not be after end_time"
        )

    filters = {
        "event_type": event_type,
        "severity": severity,
        "start_time": start,
        "end_time": end,
    }
    try:
        with storage:
            total = storage.count_events(**filters)
            events = storage.query_events(
                **filters, limit=limit, offset=offset, newest_first=True
            )
    except StorageValidationError:
        raise HTTPException(status_code=422, detail="Invalid query") from None
    except StorageDatabaseError as exc:
        _logger.error("siem_api storage failure type=%s", type(exc).__name__)
        raise HTTPException(status_code=503, detail=_UNAVAILABLE) from None
    except SIEMStorageError as exc:
        _logger.error("siem_api storage failure type=%s", type(exc).__name__)
        raise HTTPException(status_code=500, detail="Unable to retrieve logs") from None

    return LogPage(
        total=total,
        limit=limit,
        offset=offset,
        logs=[LogEntry.from_event(event) for event in events],
    )
