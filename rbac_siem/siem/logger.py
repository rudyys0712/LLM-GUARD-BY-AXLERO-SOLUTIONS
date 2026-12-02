"""SIEM logging front-end for the LLM-Guard SIEM module.

:class:`SIEMLogger` accepts validated :class:`~.event_schema.SecurityEvent`
objects and emits them through the standard :mod:`logging` module as one
single-line, ASCII-only JSON record per event (JSONL-safe).

Design notes
------------
* Standard library only. The event schema is imported, never duplicated;
  serialisation is delegated to ``SecurityEvent.to_json()`` / ``to_dict()``.
* Only :class:`SecurityEvent` instances are accepted. By default each event is
  re-validated through the schema's public constructor before it is logged, so
  an instance whose frozen fields were tampered with (for example through
  ``object.__setattr__``) cannot reach the log.
* Log injection: the emitted line is the schema's ASCII-only JSON, then
  escaped again so it can only contain printable ASCII. The default handler's
  formatter applies the same escaping to the final line. Logger names are
  restricted to a safe character set.
* No file or database I/O happens here. The only handler added by default
  writes to ``sys.stderr``. Persistent storage (``log_storage.py``) should
  attach its own handler(s) to the same logger name, via ``handlers=`` or
  ``logging.getLogger(name).addHandler(...)``. Each record carries the
  detached event dict in ``record.siem_payload``.
* Failures are never swallowed. Invalid events and serialisation or handler
  failures raise :class:`SIEMLoggingError`. Its message never contains event
  content; the original exception is chained as ``__cause__``.

Security limitations
--------------------
This module does NOT redact anything. It logs exactly what the validated event
contains. The schema's secret checks are best-effort; callers must run
DLP/sanitisation BEFORE building an event and must never put raw prompts,
responses, credentials or tokens into ``reason`` or ``metadata``.

Usage
-----
>>> from rbac_siem.siem.event_schema import EventType, SecurityEvent, Severity, EventStatus
>>> from rbac_siem.siem.logger import SIEMLogger
>>> siem = SIEMLogger(name="llm_guard.siem", level="INFO")
>>> siem.log_event(SecurityEvent(
...     event_type=EventType.PROMPT_BLOCKED, severity=Severity.HIGH,
...     action="BLOCK", status=EventStatus.BLOCKED, source="ml_rules",
...     reason="jailbreak rule matched", metadata={"rule": "R-12"},
... ))
"""

from __future__ import annotations

import logging
import re
import sys
import threading
import time
from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import Any, Final

from .event_schema import SecurityEvent, SecurityEventValidationError, Severity

__all__ = [
    "DEFAULT_LOGGER_NAME",
    "SEVERITY_LEVELS",
    "SIEMLogger",
    "SIEMLoggingError",
    "level_for_severity",
]

DEFAULT_LOGGER_NAME: Final[str] = "llm_guard.siem"

# Severity -> stdlib level. LOW is informational noise-wise, so it maps to INFO.
SEVERITY_LEVELS: Final[Mapping[Severity, int]] = MappingProxyType(
    {
        Severity.INFO: logging.INFO,
        Severity.LOW: logging.INFO,
        Severity.MEDIUM: logging.WARNING,
        Severity.HIGH: logging.ERROR,
        Severity.CRITICAL: logging.CRITICAL,
    }
)
# Fail loudly at import time if the schema gains a severity we do not map.
if set(SEVERITY_LEVELS) != set(Severity):  # pragma: no cover - schema drift guard
    raise RuntimeError("SEVERITY_LEVELS does not cover every Severity member.")

_LOGGER_NAME_RE: Final = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}", re.ASCII)
_NON_PRINTABLE_ASCII_RE: Final = re.compile(r"[^\x20-\x7e]")
_HANDLER_MARKER: Final[str] = "_llm_guard_siem_default_handler"
_DEFAULT_HANDLER_NAME: Final[str] = "llm_guard_siem_default"
_LOG_FORMAT: Final[str] = "%(asctime)sZ %(levelname)s %(name)s %(message)s"
_DATE_FORMAT: Final[str] = "%Y-%m-%dT%H:%M:%S"

# Serialises handler/level configuration of shared stdlib loggers, so repeated
# or concurrent construction cannot attach duplicate default handlers.
_CONFIG_LOCK: Final = threading.RLock()

# Handler failures captured on the emitting thread (see _ReportingStreamHandler).
_thread_state: Final = threading.local()


class SIEMLoggingError(RuntimeError):
    """Raised when a security event cannot be validated, serialised or emitted.

    The message never contains event content. The underlying exception, if
    any, is available as ``__cause__``.
    """


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def _escape_non_printable(text: str) -> str:
    """Escape every character outside printable ASCII (log-injection guard)."""

    def repl(match: re.Match[str]) -> str:
        code = ord(match.group())
        return f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"

    return _NON_PRINTABLE_ASCII_RE.sub(repl, text)


def _validate_name(name: Any) -> str:
    if type(name) is not str or not _LOGGER_NAME_RE.fullmatch(name) or name == "root":
        raise ValueError(
            "name must be 1-128 chars of A-Za-z0-9_.- (not starting with '.' or '-') "
            "and must not be 'root'."
        )
    return name


def _validate_level(level: Any) -> int:
    if isinstance(level, bool):
        raise TypeError("level must be an int or a standard level name.")
    if isinstance(level, int):
        value = int(level)
    elif type(level) is str:
        mapped = logging.getLevelNamesMapping().get(level.upper())
        if mapped is None:
            raise ValueError("level is not a recognised logging level name.")
        value = mapped
    else:
        raise TypeError("level must be an int or a standard level name.")
    if value <= logging.NOTSET:
        raise ValueError("level must be greater than NOTSET.")
    return value


def level_for_severity(severity: Severity) -> int:
    """Return the :mod:`logging` level used for a schema :class:`Severity`."""
    return SEVERITY_LEVELS[severity]


def _pending_failures() -> list[BaseException]:
    failures: list[BaseException] | None = getattr(_thread_state, "failures", None)
    if failures is None:
        failures = []
        _thread_state.failures = failures
    return failures


# --------------------------------------------------------------------------
# Default handler / formatter
# --------------------------------------------------------------------------
class _SingleLineFormatter(logging.Formatter):
    """UTC formatter that guarantees one printable-ASCII line per record."""

    def __init__(self) -> None:
        super().__init__(fmt=_LOG_FORMAT, datefmt=_DATE_FORMAT)
        self.converter = time.gmtime

    def format(self, record: logging.LogRecord) -> str:
        return _escape_non_printable(super().format(record))


class _ReportingStreamHandler(logging.StreamHandler):  # type: ignore[type-arg]
    """Stream handler that reports emit failures instead of hiding them.

    The stdlib's default ``handleError`` prints to the (possibly broken)
    stream and carries on. Here the failure is recorded and re-raised to the
    caller of :meth:`SIEMLogger.log_event` *after* every handler has run, so a
    broken stderr cannot stop other handlers (e.g. log storage) from
    receiving the record.
    """

    def handleError(self, record: logging.LogRecord) -> None:  # noqa: N802
        exc = sys.exception()
        if exc is not None:
            _pending_failures().append(exc)


def _build_default_handler() -> logging.Handler:
    handler = _ReportingStreamHandler(sys.stderr)
    handler.set_name(_DEFAULT_HANDLER_NAME)
    handler.setFormatter(_SingleLineFormatter())
    setattr(handler, _HANDLER_MARKER, True)
    return handler


def _has_default_handler(logger: logging.Logger) -> bool:
    return any(getattr(h, _HANDLER_MARKER, False) for h in logger.handlers)


# --------------------------------------------------------------------------
# Logger
# --------------------------------------------------------------------------
class SIEMLogger:
    """Thread-safe SIEM logger for validated :class:`SecurityEvent` objects.

    Args:
        name: Stdlib logger name (``A-Za-z0-9_.-``, max 128 chars). Instances
            created with the same name share one underlying logger, and
            therefore its level and handlers.
        level: Minimum level emitted: a standard level name (``"INFO"``) or an
            int greater than ``NOTSET``. Events below it are dropped after
            validation.
        handlers: Extra :class:`logging.Handler` objects to attach, for
            example the handler provided by ``log_storage.py``.
        add_default_handler: Attach one ``sys.stderr`` handler if this logger
            does not already have it. Pass ``False`` when you supply every
            handler yourself. Repeated construction never adds a second one.
        propagate: Whether records also reach ancestor loggers' handlers. Left
            ``False`` by default to avoid duplicate output.
        revalidate: Re-run schema validation on each event before logging
            (recommended; guards against mutated frozen instances).

    Raises:
        TypeError, ValueError: For invalid constructor arguments.
    """

    def __init__(
        self,
        name: str = DEFAULT_LOGGER_NAME,
        level: int | str = logging.INFO,
        *,
        handlers: Iterable[logging.Handler] | None = None,
        add_default_handler: bool = True,
        propagate: bool = False,
        revalidate: bool = True,
    ) -> None:
        self._name = _validate_name(name)
        level_value = _validate_level(level)
        extra_handlers = tuple(handlers) if handlers is not None else ()
        for handler in extra_handlers:
            if not isinstance(handler, logging.Handler):
                raise TypeError("handlers must contain logging.Handler instances.")

        self._revalidate = bool(revalidate)
        self._lock = threading.RLock()
        self._logger = logging.getLogger(self._name)

        with _CONFIG_LOCK:
            self._logger.setLevel(level_value)
            self._logger.propagate = bool(propagate)
            if add_default_handler and not _has_default_handler(self._logger):
                self._logger.addHandler(_build_default_handler())
            for handler in extra_handlers:
                self._logger.addHandler(handler)  # no-op if already attached

    # -- properties -------------------------------------------------------
    @property
    def name(self) -> str:
        """The stdlib logger name."""
        return self._name

    @property
    def level(self) -> int:
        """The current minimum :mod:`logging` level."""
        return self._logger.level

    def set_level(self, level: int | str) -> None:
        """Change the minimum level (applies to every instance sharing the name)."""
        value = _validate_level(level)
        with self._lock, _CONFIG_LOCK:
            self._logger.setLevel(value)

    # -- public logging API -----------------------------------------------
    def log_event(self, event: SecurityEvent) -> None:
        """Log ``event`` at the level derived from ``event.severity``.

        INFO/LOW -> INFO, MEDIUM -> WARNING, HIGH -> ERROR, CRITICAL -> CRITICAL.

        Raises:
            TypeError: ``event`` is not a :class:`SecurityEvent`.
            SIEMLoggingError: Validation, serialisation or handler failure.
        """
        self._log(None, event)

    def info(self, event: SecurityEvent) -> None:
        """Log ``event`` at INFO, overriding its severity-derived level."""
        self._log(logging.INFO, event)

    def warning(self, event: SecurityEvent) -> None:
        """Log ``event`` at WARNING, overriding its severity-derived level."""
        self._log(logging.WARNING, event)

    def error(self, event: SecurityEvent) -> None:
        """Log ``event`` at ERROR, overriding its severity-derived level."""
        self._log(logging.ERROR, event)

    def critical(self, event: SecurityEvent) -> None:
        """Log ``event`` at CRITICAL, overriding its severity-derived level."""
        self._log(logging.CRITICAL, event)

    # -- internals ----------------------------------------------------------
    def _prepare(self, event: SecurityEvent) -> SecurityEvent:
        """Type-check and (optionally) re-validate the event."""
        if not isinstance(event, SecurityEvent):
            raise TypeError("event must be a SecurityEvent instance.")
        if not self._revalidate:
            return event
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
            raise SIEMLoggingError(
                f"Security event failed validation (field '{exc.field_name}')."
            ) from exc
        except Exception as exc:
            raise SIEMLoggingError("Security event could not be validated.") from exc

    def _log(self, level: int | None, event: SecurityEvent) -> None:
        checked = self._prepare(event)

        try:
            if level is None:
                level = SEVERITY_LEVELS[checked.severity]
            if not self._logger.isEnabledFor(level):
                return
            line = _escape_non_printable(checked.to_json())
            extra = {
                "siem_event_id": checked.event_id,
                "siem_event_type": checked.event_type.value,
                "siem_severity": checked.severity.value,
                "siem_status": checked.status.value,
                "siem_payload": checked.to_dict(),
            }
        except Exception as exc:
            raise SIEMLoggingError("Security event could not be serialised.") from exc

        failures = _pending_failures()
        start = len(failures)
        try:
            # stacklevel=3: _log -> public method -> caller's frame.
            self._logger.log(level, "%s", line, extra=extra, stacklevel=3)
        except Exception as exc:
            del failures[start:]
            raise SIEMLoggingError("Security event could not be emitted.") from exc

        if len(failures) > start:
            cause = failures[start]
            del failures[start:]
            raise SIEMLoggingError("A log handler failed to emit the security event.") from cause
