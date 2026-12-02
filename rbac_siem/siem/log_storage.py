"""Persistent SQLite storage for the LLM-Guard SIEM module.

:class:`SIEMStorage` stores validated :class:`~.event_schema.SecurityEvent`
objects in a local SQLite database (standard-library :mod:`sqlite3`) and reads
them back as validated ``SecurityEvent`` instances.

Design notes
------------
* Standard library only. The schema is imported, never duplicated. Events are
  serialised with ``SecurityEvent.to_json()`` and rebuilt through the public
  ``SecurityEvent(...)`` constructor, so every event that leaves storage has
  passed schema validation again.
* Storage is independent of ``logger.py``. It exposes no ``logging`` handler;
  callers decide whether to log and store the same event.
* All SQL values are bound as parameters. The only SQL text assembled at
  runtime is built from fixed constant fragments and a number of ``?``
  placeholders. No caller-supplied string is ever placed in SQL text.
* Timestamps are stored twice, both in UTC: ``timestamp_us`` (integer
  microseconds since the Unix epoch, used for range queries and ordering) and
  ``timestamp`` (ISO-8601 text taken from the event).
* One connection is shared and guarded by a re-entrant lock, so a single
  ``SIEMStorage`` instance is safe to use from many threads. Writes run in
  ``BEGIN IMMEDIATE`` transactions and are rolled back on any failure.
* The store is append-only: there is no update or delete API.
* Errors never contain the database path, SQL text, event content or rejected
  values. The underlying exception is chained as ``__cause__``.
* The database file is created with owner-only permissions (0o600) on POSIX
  systems.

Security limitations
--------------------
This module does NOT redact anything. It stores exactly what the validated
event contains. The schema's secret checks are best-effort; callers must run
DLP/sanitisation BEFORE building an event and must never put raw prompts,
responses, passwords, API keys, tokens or other secrets into ``reason`` or
``metadata``. Do not assume ``logger.py`` sanitises anything either.

Usage
-----
>>> from rbac_siem.siem.event_schema import (
...     EventStatus, EventType, SecurityEvent, Severity,
... )
>>> from rbac_siem.siem.log_storage import SIEMStorage
>>> with SIEMStorage(db_path="data/siem_events.db") as storage:
...     event = SecurityEvent(
...         event_type=EventType.PROMPT_BLOCKED, severity=Severity.HIGH,
...         action="BLOCK", status=EventStatus.BLOCKED, source="ml_rules",
...         reason="jailbreak rule matched", metadata={"rule": "R-12"},
...     )
...     storage.store_event(event)
...     storage.get_event(event.event_id)
...     storage.query_events(min_severity=Severity.MEDIUM, limit=50)
...     storage.count_events(event_type=EventType.PROMPT_BLOCKED)
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Final, TypeVar

from .event_schema import (
    EventType,
    SecurityEvent,
    SecurityEventValidationError,
    Severity,
)
from enum import Enum

__all__ = [
    "DEFAULT_LIMIT",
    "MAX_LIMIT",
    "DuplicateEventError",
    "SIEMStorage",
    "SIEMStorageError",
    "StorageDatabaseError",
    "StorageIntegrityError",
    "StorageNotInitializedError",
    "StorageValidationError",
]

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------
DEFAULT_LIMIT: Final[int] = 100
MAX_LIMIT: Final[int] = 1000
_MAX_OFFSET: Final[int] = 2**53
_MAX_FILTER_TEXT_LENGTH: Final[int] = 128
_MAX_BUSY_TIMEOUT: Final[float] = 300.0
_MEMORY_DB: Final[str] = ":memory:"
_SCHEMA_VERSION: Final[int] = 1

_EPOCH: Final[datetime] = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MICROSECOND: Final[timedelta] = timedelta(microseconds=1)

_E = TypeVar("_E", bound=Enum)

# --------------------------------------------------------------------------
# SQL (constants only; every value is bound as a parameter)
# --------------------------------------------------------------------------
_CREATE_TABLE_SQL: Final[str] = """
CREATE TABLE IF NOT EXISTS siem_events (
    event_id     TEXT    NOT NULL PRIMARY KEY,
    timestamp_us INTEGER NOT NULL,
    timestamp    TEXT    NOT NULL,
    event_type   TEXT    NOT NULL,
    severity     TEXT    NOT NULL,
    source       TEXT    NOT NULL,
    user_id      TEXT,
    payload      TEXT    NOT NULL
)
"""
_CREATE_INDEX_SQL: Final[tuple[str, ...]] = (
    "CREATE INDEX IF NOT EXISTS idx_siem_events_time "
    "ON siem_events (timestamp_us)",
    "CREATE INDEX IF NOT EXISTS idx_siem_events_type_time "
    "ON siem_events (event_type, timestamp_us)",
    "CREATE INDEX IF NOT EXISTS idx_siem_events_severity_time "
    "ON siem_events (severity, timestamp_us)",
)
_SET_VERSION_SQL: Final[str] = "PRAGMA user_version = 1"  # keep in sync with _SCHEMA_VERSION
_GET_VERSION_SQL: Final[str] = "PRAGMA user_version"
_INSERT_SQL: Final[str] = (
    "INSERT INTO siem_events "
    "(event_id, timestamp_us, timestamp, event_type, severity, source, user_id, payload) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
)
_SELECT_PAYLOAD_SQL: Final[str] = "SELECT payload FROM siem_events WHERE event_id = ?"
_SELECT_COLUMNS: Final[str] = "event_id, timestamp_us, event_type, severity, payload"
_SELECT_BY_ID_SQL: Final[str] = (
    "SELECT " + _SELECT_COLUMNS + " FROM siem_events WHERE event_id = ?"
)
_SELECT_BASE_SQL: Final[str] = "SELECT " + _SELECT_COLUMNS + " FROM siem_events"
_COUNT_BASE_SQL: Final[str] = "SELECT COUNT(*) FROM siem_events"
_ORDER_SQL: Final[Mapping[bool, str]] = {
    True: " ORDER BY timestamp_us DESC, rowid DESC",
    False: " ORDER BY timestamp_us ASC, rowid ASC",
}
_PAGE_SQL: Final[str] = " LIMIT ? OFFSET ?"


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------
class SIEMStorageError(Exception):
    """Base class for all errors raised by :mod:`log_storage`."""


class StorageValidationError(SIEMStorageError, ValueError):
    """An argument or event was invalid. The message names only the argument."""

    def __init__(self, argument: str) -> None:
        self.argument = argument
        super().__init__(f"Invalid value for argument '{argument}'.")


class StorageNotInitializedError(SIEMStorageError):
    """The storage has not been initialised, or has been closed."""


class DuplicateEventError(SIEMStorageError):
    """An event with the same ``event_id`` is already stored.

    Raised when the existing record differs from the new event, or when the
    record is identical and ``ignore_duplicates`` was not requested.
    """


class StorageDatabaseError(SIEMStorageError):
    """A database or filesystem operation failed.

    The message never contains the database path, SQL or event content. The
    original exception is available as ``__cause__``.
    """


class StorageIntegrityError(SIEMStorageError):
    """A stored record is corrupt, tampered with, or fails schema validation."""


# --------------------------------------------------------------------------
# Validation helpers
# --------------------------------------------------------------------------
def _validate_limit(limit: Any) -> int:
    if type(limit) is not int or not 1 <= limit <= MAX_LIMIT:
        raise StorageValidationError("limit")
    return limit


def _validate_offset(offset: Any) -> int:
    if type(offset) is not int or not 0 <= offset <= _MAX_OFFSET:
        raise StorageValidationError("offset")
    return offset


def _validate_event_id(value: Any, name: str = "event_id") -> str:
    """Require a canonical lower-case UUID string (as the schema produces)."""
    if type(value) is not str:
        raise StorageValidationError(name)
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise StorageValidationError(name) from None
    if str(parsed) != value:
        raise StorageValidationError(name)
    return value


def _validate_filter_text(value: Any, name: str) -> str:
    if (
        type(value) is not str
        or not value
        or len(value) > _MAX_FILTER_TEXT_LENGTH
        or "\x00" in value
    ):
        raise StorageValidationError(name)
    return value


def _validate_aware_datetime(value: Any, name: str) -> datetime:
    if not isinstance(value, datetime):
        raise StorageValidationError(name)
    if value.tzinfo is None or value.utcoffset() is None:
        raise StorageValidationError(name)
    return value.astimezone(timezone.utc)


def _to_micros(value: datetime) -> int:
    """Convert an aware datetime to integer microseconds since the UTC epoch."""
    return (value.astimezone(timezone.utc) - _EPOCH) // _MICROSECOND


def _enum_values(value: Any, enum_cls: type[_E], name: str) -> tuple[str, ...]:
    """Normalise one enum member/string, or an iterable of them, to values."""
    if isinstance(value, (enum_cls, str)):
        items: tuple[Any, ...] = (value,)
    elif isinstance(value, Iterable) and not isinstance(value, (bytes, bytearray, Mapping)):
        items = tuple(value)
    else:
        raise StorageValidationError(name)
    if not items:
        raise StorageValidationError(name)

    result: list[str] = []
    for item in items:
        if isinstance(item, enum_cls):
            member = item
        elif type(item) is str:
            try:
                member = enum_cls(item)
            except ValueError:
                raise StorageValidationError(name) from None
        else:
            raise StorageValidationError(name)
        if member.value not in result:
            result.append(member.value)
    return tuple(result)


def _severities_at_or_above(minimum: Any) -> tuple[str, ...]:
    (value,) = _enum_values(minimum, Severity, "min_severity")
    ordered = [member.value for member in Severity]  # declared lowest -> highest
    return tuple(ordered[ordered.index(value):])


# --------------------------------------------------------------------------
# Storage
# --------------------------------------------------------------------------
class SIEMStorage:
    """Thread-safe, append-only SQLite store for :class:`SecurityEvent` objects.

    Args:
        db_path: Path of the SQLite file (``str`` or ``os.PathLike``), or
            ``":memory:"`` for a private in-memory database. The file and its
            parent directory are created by :meth:`initialize` when missing.
        busy_timeout: Seconds to wait for a locked database (``0 < t <= 300``).
        create_dirs: Create missing parent directories (mode 0o700).

    The constructor performs no I/O. Call :meth:`initialize` (or use the
    instance as a context manager) before storing or querying events.

    Raises:
        StorageValidationError: For an invalid constructor argument.
    """

    def __init__(
        self,
        db_path: str | os.PathLike[str] = "siem_events.db",
        *,
        busy_timeout: float = 5.0,
        create_dirs: bool = True,
    ) -> None:
        try:
            raw = os.fspath(db_path)
        except TypeError:
            raise StorageValidationError("db_path") from None
        if type(raw) is not str or not raw or "\x00" in raw:
            raise StorageValidationError("db_path")
        if (
            isinstance(busy_timeout, bool)
            or not isinstance(busy_timeout, (int, float))
            or not 0 < busy_timeout <= _MAX_BUSY_TIMEOUT
        ):
            raise StorageValidationError("busy_timeout")

        self._db_path: str = raw
        self._in_memory: bool = raw == _MEMORY_DB
        self._busy_timeout: float = float(busy_timeout)
        self._create_dirs: bool = bool(create_dirs)
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None

    def __repr__(self) -> str:  # never expose the path
        state = "open" if self._conn is not None else "closed"
        return f"<SIEMStorage {state}>"

    def __enter__(self) -> SIEMStorage:
        self.initialize()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # -- lifecycle --------------------------------------------------------
    def initialize(self) -> None:
        """Open the database and create the table and indexes if missing.

        Safe to call repeatedly; it is a no-op while the storage is open.

        Raises:
            StorageDatabaseError: If the file cannot be prepared or opened, or
                the database was created by a newer, unsupported version.
        """
        with self._lock:
            if self._conn is not None:
                return
            conn: sqlite3.Connection | None = None
            try:
                if not self._in_memory:
                    self._prepare_file()
                conn = sqlite3.connect(
                    self._db_path,
                    timeout=self._busy_timeout,
                    isolation_level=None,  # explicit transactions below
                    check_same_thread=False,  # access is serialised by self._lock
                )
                conn.execute("PRAGMA trusted_schema = OFF")
                if not self._in_memory:
                    conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("PRAGMA synchronous = FULL")
                self._create_schema(conn)
            except (sqlite3.Error, OSError) as exc:
                if conn is not None:
                    self._close_quietly(conn)
                raise StorageDatabaseError("Could not initialize the event database.") from exc
            except BaseException:
                if conn is not None:
                    self._close_quietly(conn)
                raise
            self._conn = conn

    def close(self) -> None:
        """Close the database connection. Idempotent.

        Raises:
            StorageDatabaseError: If the connection fails to close cleanly.
        """
        with self._lock:
            conn, self._conn = self._conn, None
            if conn is None:
                return
            try:
                conn.close()
            except sqlite3.Error as exc:
                raise StorageDatabaseError("Could not close the event database.") from exc

    # -- writing ----------------------------------------------------------
    def store_event(self, event: SecurityEvent, *, ignore_duplicates: bool = False) -> bool:
        """Persist one security event in its own transaction.

        The event is re-validated through the schema's public constructor
        before it is written, so a tampered frozen instance is rejected.

        Args:
            event: The event to store.
            ignore_duplicates: When ``True`` and an *identical* event with the
                same ``event_id`` is already stored, return ``False`` instead
                of raising. A same-ID event with different content always
                raises.

        Returns:
            ``True`` if a new row was written, ``False`` for an ignored
            identical duplicate.

        Raises:
            StorageValidationError: ``event`` is not a valid ``SecurityEvent``.
            DuplicateEventError: The ``event_id`` already exists (see above).
            StorageNotInitializedError: Storage is not open.
            StorageDatabaseError: Any database failure (transaction rolled back).
        """
        checked = self._revalidate(event)
        payload = checked.to_json()
        row = (
            checked.event_id,
            _to_micros(checked.timestamp),
            checked.timestamp.isoformat(timespec="microseconds"),
            checked.event_type.value,
            checked.severity.value,
            checked.source,
            checked.user_id,
            payload,
        )

        inserted = True
        identical = False
        with self._lock:
            conn = self._require_connection()
            try:
                with self._transaction(conn):
                    try:
                        conn.execute(_INSERT_SQL, row)
                    except sqlite3.IntegrityError:
                        existing = conn.execute(_SELECT_PAYLOAD_SQL, (row[0],)).fetchone()
                        if existing is None:
                            raise  # a different constraint failed; not a duplicate
                        inserted = False
                        identical = existing[0] == payload
            except sqlite3.Error as exc:
                raise StorageDatabaseError("Could not store the security event.") from exc

        if not inserted and not (identical and ignore_duplicates):
            raise DuplicateEventError("An event with this event_id already exists.")
        return inserted

    # -- reading ----------------------------------------------------------
    def get_event(self, event_id: str) -> SecurityEvent | None:
        """Return the event with ``event_id``, or ``None`` if it is not stored.

        Raises:
            StorageValidationError: ``event_id`` is not a canonical UUID string.
            StorageNotInitializedError: Storage is not open.
            StorageDatabaseError: Database failure.
            StorageIntegrityError: The stored record is corrupt or invalid.
        """
        valid_id = _validate_event_id(event_id)
        rows = self._fetch(_SELECT_BY_ID_SQL, (valid_id,))
        return self._row_to_event(rows[0]) if rows else None

    def query_events(
        self,
        *,
        event_type: EventType | str | Iterable[EventType | str] | None = None,
        severity: Severity | str | Iterable[Severity | str] | None = None,
        min_severity: Severity | str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        user_id: str | None = None,
        source: str | None = None,
        limit: int = DEFAULT_LIMIT,
        offset: int = 0,
        newest_first: bool = True,
    ) -> list[SecurityEvent]:
        """Return stored events matching every supplied filter (logical AND).

        Args:
            event_type: One or several event types (members or exact strings).
            severity: One or several exact severities.
            min_severity: Match this severity and anything higher. Combined
                with ``severity`` by intersection.
            start_time: Inclusive lower bound (timezone-aware datetime).
            end_time: Inclusive upper bound (timezone-aware datetime).
            user_id: Exact ``user_id`` match.
            source: Exact ``source`` match.
            limit: Page size, ``1 <= limit <= MAX_LIMIT`` (default 100).
            offset: Rows to skip, ``>= 0``.
            newest_first: Order by event time descending (default) or ascending.

        Raises:
            StorageValidationError: Any invalid argument.
            StorageNotInitializedError: Storage is not open.
            StorageDatabaseError: Database failure.
            StorageIntegrityError: A matching record is corrupt or invalid.
        """
        valid_limit = _validate_limit(limit)
        valid_offset = _validate_offset(offset)
        if type(newest_first) is not bool:
            raise StorageValidationError("newest_first")
        built = self._build_filters(
            event_type, severity, min_severity, start_time, end_time, user_id, source
        )
        if built is None:
            return []
        where_sql, params = built
        sql = _SELECT_BASE_SQL + where_sql + _ORDER_SQL[newest_first] + _PAGE_SQL
        rows = self._fetch(sql, (*params, valid_limit, valid_offset))
        return [self._row_to_event(row) for row in rows]

    def count_events(
        self,
        *,
        event_type: EventType | str | Iterable[EventType | str] | None = None,
        severity: Severity | str | Iterable[Severity | str] | None = None,
        min_severity: Severity | str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        user_id: str | None = None,
        source: str | None = None,
    ) -> int:
        """Count stored events matching the same filters as :meth:`query_events`.

        With no filters, returns the total number of stored events.

        Raises:
            StorageValidationError: Any invalid argument.
            StorageNotInitializedError: Storage is not open.
            StorageDatabaseError: Database failure.
        """
        built = self._build_filters(
            event_type, severity, min_severity, start_time, end_time, user_id, source
        )
        if built is None:
            return 0
        where_sql, params = built
        rows = self._fetch(_COUNT_BASE_SQL + where_sql, params)
        total = rows[0][0]
        if type(total) is not int:
            raise StorageIntegrityError("Unexpected result from the event database.")
        return total

    # -- internals --------------------------------------------------------
    def _prepare_file(self) -> None:
        """Create the parent directory and an owner-only database file."""
        path = Path(self._db_path)
        parent = path.parent
        if self._create_dirs and not parent.exists():
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.is_dir():
            raise OSError("db_path is a directory")
        if not path.exists():
            fd = os.open(self._db_path, os.O_WRONLY | os.O_CREAT, 0o600)
            os.close(fd)

    @staticmethod
    def _create_schema(conn: sqlite3.Connection) -> None:
        version = conn.execute(_GET_VERSION_SQL).fetchone()[0]
        if version > _SCHEMA_VERSION:
            raise sqlite3.DatabaseError("unsupported schema version")
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(_CREATE_TABLE_SQL)
            for statement in _CREATE_INDEX_SQL:
                conn.execute(statement)
            conn.execute(_SET_VERSION_SQL)
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")

    @staticmethod
    def _close_quietly(conn: sqlite3.Connection) -> None:
        """Close a half-initialised connection; the caller re-raises the real error."""
        try:
            conn.close()
        except sqlite3.Error:
            pass  # the original failure is being raised and is the useful one

    def _require_connection(self) -> sqlite3.Connection:
        if self._conn is None:
            raise StorageNotInitializedError(
                "Storage is not initialized or has been closed; call initialize()."
            )
        return self._conn

    @staticmethod
    @contextmanager
    def _transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
        """Run a block in ``BEGIN IMMEDIATE``; commit on success, else roll back."""
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        try:
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    def _fetch(self, sql: str, params: tuple[Any, ...]) -> list[tuple[Any, ...]]:
        """Run a read-only statement and return all rows."""
        with self._lock:
            conn = self._require_connection()
            try:
                cursor = conn.execute(sql, params)
                try:
                    return cursor.fetchall()
                finally:
                    cursor.close()
            except sqlite3.Error as exc:
                raise StorageDatabaseError("Could not read from the event database.") from exc

    @staticmethod
    def _revalidate(event: Any) -> SecurityEvent:
        """Type-check the event and rebuild it through the schema constructor."""
        if not isinstance(event, SecurityEvent):
            raise StorageValidationError("event")
        try:
            return SecurityEvent(
                event_type=event.event_type,
                severity=event.severity,
                action=event.action,
                status=event.status,
                source=event.source,
                reason=event.reason,
                user_id=event.user_id,
                user_role=event.user_role,
                metadata=event.metadata,
                event_id=event.event_id,
                timestamp=event.timestamp,
            )
        except SecurityEventValidationError as exc:
            raise StorageValidationError(exc.field_name) from exc
        except Exception as exc:
            raise StorageValidationError("event") from exc

    @staticmethod
    def _build_filters(
        event_type: Any,
        severity: Any,
        min_severity: Any,
        start_time: Any,
        end_time: Any,
        user_id: Any,
        source: Any,
    ) -> tuple[str, tuple[Any, ...]] | None:
        """Build a WHERE clause from constant fragments plus bound parameters.

        Returns ``None`` when the filters can never match anything.
        """
        clauses: list[str] = []
        params: list[Any] = []

        if event_type is not None:
            types = _enum_values(event_type, EventType, "event_type")
            clauses.append("event_type IN (" + ",".join("?" * len(types)) + ")")
            params.extend(types)

        severities: tuple[str, ...] | None = None
        if severity is not None:
            severities = _enum_values(severity, Severity, "severity")
        if min_severity is not None:
            allowed = _severities_at_or_above(min_severity)
            severities = (
                allowed if severities is None else tuple(s for s in severities if s in allowed)
            )
        if severities is not None:
            if not severities:
                return None  # severity and min_severity are mutually exclusive
            clauses.append("severity IN (" + ",".join("?" * len(severities)) + ")")
            params.extend(severities)

        start_us = end_us = None
        if start_time is not None:
            start_us = _to_micros(_validate_aware_datetime(start_time, "start_time"))
            clauses.append("timestamp_us >= ?")
            params.append(start_us)
        if end_time is not None:
            end_us = _to_micros(_validate_aware_datetime(end_time, "end_time"))
            clauses.append("timestamp_us <= ?")
            params.append(end_us)
        if start_us is not None and end_us is not None and start_us > end_us:
            raise StorageValidationError("start_time")

        if user_id is not None:
            clauses.append("user_id = ?")
            params.append(_validate_filter_text(user_id, "user_id"))
        if source is not None:
            clauses.append("source = ?")
            params.append(_validate_filter_text(source, "source"))

        where_sql = " WHERE " + " AND ".join(clauses) if clauses else ""
        return where_sql, tuple(params)

    @staticmethod
    def _row_to_event(row: tuple[Any, ...]) -> SecurityEvent:
        """Rebuild and cross-check an event from a stored row.

        Uses :func:`json.loads` only (no pickle/eval) and re-runs the schema's
        validation, so corrupt or tampered rows raise instead of being trusted.
        """
        try:
            row_id, row_us, row_type, row_severity, payload = row
            data = json.loads(payload)
            if not isinstance(data, dict):
                raise ValueError
            event = SecurityEvent(
                event_type=data["event_type"],
                severity=data["severity"],
                action=data["action"],
                status=data["status"],
                source=data["source"],
                reason=data["reason"],
                user_id=data.get("user_id"),
                user_role=data.get("user_role"),
                metadata=data.get("metadata"),
                event_id=data["event_id"],
                timestamp=datetime.fromisoformat(data["timestamp"]),
            )
        except (
            SecurityEventValidationError,
            ValueError,
            TypeError,
            KeyError,
            RecursionError,
        ) as exc:
            raise StorageIntegrityError("A stored event record is invalid.") from exc

        if (
            event.event_id != row_id
            or event.event_type.value != row_type
            or event.severity.value != row_severity
            or _to_micros(event.timestamp) != row_us
        ):
            raise StorageIntegrityError("A stored event record is inconsistent.")
        return event
