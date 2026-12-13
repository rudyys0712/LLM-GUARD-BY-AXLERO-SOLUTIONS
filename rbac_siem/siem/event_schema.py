"""Security event schema for the LLM-Guard SIEM module.

Defines :class:`SecurityEvent`, the single validated record shared by the
FastAPI reverse proxy, RBAC/SIEM, DLP pipeline and ML rules modules.

Design notes
------------
* Standard library only (dataclasses + enum); no third-party dependencies.
* Events are immutable and fully validated at construction time. An event
  that exists is a valid event.
* Validation errors name the offending *field* only. They never echo the
  rejected value and never expose internal details (regexes, limits, types).
* ``user_role`` is informational. It MUST be taken from the authenticated
  RBAC context by the caller, never from request input. This schema checks
  only its format; it cannot verify that a role is genuine.

Security limitations (read before relying on this module)
---------------------------------------------------------
The checks on metadata keys and string values (sensitive key names, a few
well-known secret formats) are best-effort, defense-in-depth guards. They do
NOT guarantee that sensitive data cannot leak. Actual redaction of secrets,
PII, prompts and responses MUST be performed by the DLP/sanitization layer
BEFORE an event is created. Callers must pass only short, pre-sanitized
descriptors (rule names, counts, lengths, hashes), never raw prompts,
responses, credentials or tokens.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any, Final, TypeVar

__all__ = [
    "EventStatus",
    "EventType",
    "SecurityEvent",
    "SecurityEventValidationError",
    "Severity",
]

# --------------------------------------------------------------------------
# Limits and patterns
# --------------------------------------------------------------------------
MAX_REASON_LENGTH: Final[int] = 256
MAX_METADATA_KEYS: Final[int] = 20
MAX_METADATA_STRING_LENGTH: Final[int] = 256
MAX_METADATA_LIST_ITEMS: Final[int] = 20
MAX_METADATA_BYTES: Final[int] = 4096
_MAX_SAFE_INT: Final[int] = 2**53

_USER_ID_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@\-]{0,127}", re.ASCII)
_USER_ROLE_RE: Final = re.compile(r"[A-Za-z][A-Za-z0-9_\-]{0,31}", re.ASCII)
_ACTION_RE: Final = re.compile(r"[A-Z][A-Z0-9_]{0,63}", re.ASCII)
_SOURCE_RE: Final = re.compile(r"[a-z][a-z0-9_.\-]{0,63}", re.ASCII)
_META_KEY_RE: Final = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}", re.ASCII)

# Metadata key words that indicate secrets or raw content. Matched against
# underscore-separated segments of the lower-cased key.
_FORBIDDEN_KEY_SEGMENTS: Final[frozenset[str]] = frozenset(
    {
        "password", "passwd", "pwd", "secret", "token", "apikey",
        "credential", "credentials", "cookie", "authorization", "bearer",
        "prompt", "response", "completion",
        "passwords", "secrets", "cookies",
    }
)
_FORBIDDEN_KEY_SUBSTRINGS: Final[tuple[str, ...]] = ("api_key", "private_key", "access_key")

# A few well-known secret shapes. Best-effort only; see module docstring.
_SECRET_VALUE_RES: Final = tuple(
    re.compile(p)
    for p in (
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        r"\bBearer\s+[A-Za-z0-9._~+/=\-]{8,}",
        r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*",
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\bsk-[A-Za-z0-9_\-]{16,}",
        r"\bgh[pousr]_[A-Za-z0-9]{20,}",
        r"\bxox[abprs]-[A-Za-z0-9\-]{10,}",
    )
)

# Word boundaries inside camelCase keys ("accessToken", "APIToken").
_CAMEL_BOUNDARY_RE: Final = re.compile(
    r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", re.ASCII
)

_E = TypeVar("_E", bound=Enum)


# --------------------------------------------------------------------------
# Enums
# --------------------------------------------------------------------------
class EventType(str, Enum):
    """Security event category."""

    PROMPT_BLOCKED = "PROMPT_BLOCKED"
    JAILBREAK_DETECTED = "JAILBREAK_DETECTED"
    PII_DETECTED = "PII_DETECTED"
    UNAUTHORIZED_ACCESS = "UNAUTHORIZED_ACCESS"
    CONFIGURATION_CHANGED = "CONFIGURATION_CHANGED"
    OUTPUT_VALIDATION_FAILED = "OUTPUT_VALIDATION_FAILED"
    REQUEST_ALLOWED = "REQUEST_ALLOWED"
    AUTHORIZATION_FAILED = "AUTHORIZATION_FAILED"


class Severity(str, Enum):
    """Security severity level, lowest to highest."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EventStatus(str, Enum):
    """Event execution status."""

    SUCCESS = "SUCCESS"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------
class SecurityEventValidationError(ValueError):
    """Raised when a security event field fails validation.

    The message identifies only the field name. Rejected values and
    validation rules are deliberately not included.
    """

    def __init__(self, field_name: str) -> None:
        self.field_name = field_name
        super().__init__(f"Invalid value for field '{field_name}'.")


# --------------------------------------------------------------------------
# Validation helpers
# --------------------------------------------------------------------------
def _has_unsafe_chars(value: str) -> bool:
    """Return True if ``value`` has control/format/separator characters.

    Covers CR, LF, tab, NUL, ANSI escape, Unicode line/paragraph separators
    and bidirectional/format controls, all usable for log injection.
    """
    for ch in value:
        cat = unicodedata.category(ch)
        if cat[0] == "C" or cat in ("Zl", "Zp"):
            return True
    return False


def _looks_like_secret(value: str) -> bool:
    return any(rx.search(value) for rx in _SECRET_VALUE_RES)


def _safe_text(value: Any, name: str, max_len: int, *, allow_empty: bool = False) -> str:
    """Validate free text: exact ``str``, bounded, no control chars/secrets."""
    if type(value) is not str:
        raise SecurityEventValidationError(name)
    if len(value) > max_len or (not allow_empty and not value.strip()):
        raise SecurityEventValidationError(name)
    if _has_unsafe_chars(value) or _looks_like_secret(value):
        raise SecurityEventValidationError(name)
    return value


def _pattern_text(value: Any, name: str, pattern: re.Pattern[str]) -> str:
    """Validate an identifier-style string: full-match pattern, not a secret."""
    if (
        type(value) is not str
        or not pattern.fullmatch(value)
        or _looks_like_secret(value)
    ):
        raise SecurityEventValidationError(name)
    return value


def _coerce_enum(value: Any, enum_cls: type[_E], name: str) -> _E:
    """Accept an enum member or its exact string value; reject all else."""
    if isinstance(value, enum_cls):
        return value
    if type(value) is str:
        try:
            return enum_cls(value)
        except ValueError:
            pass
    raise SecurityEventValidationError(name)


def _validate_timestamp(value: Any) -> datetime:
    """Require an aware datetime; normalise to UTC. Naive values rejected."""
    if not isinstance(value, datetime):
        raise SecurityEventValidationError("timestamp")
    if value.tzinfo is None or value.utcoffset() is None:
        raise SecurityEventValidationError("timestamp")
    try:
        return value.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        # e.g. datetime.max with a negative offset has no UTC representation.
        raise SecurityEventValidationError("timestamp") from None


def _validate_event_id(value: Any) -> str:
    """Require a canonical lower-case UUID string."""
    if type(value) is not str:
        raise SecurityEventValidationError("event_id")
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise SecurityEventValidationError("event_id") from None
    if str(parsed) != value:
        raise SecurityEventValidationError("event_id")
    return value


def _validate_scalar(value: Any) -> Any:
    """Validate one metadata scalar. Exact type checks block subclasses."""
    t = type(value)
    if value is None or t is bool:
        return value
    if t is int:
        if abs(value) > _MAX_SAFE_INT:
            raise ValueError
        return value
    if t is float:
        if not math.isfinite(value):
            raise ValueError
        return value
    if t is str:
        if (
            len(value) > MAX_METADATA_STRING_LENGTH
            or _has_unsafe_chars(value)
            or _looks_like_secret(value)
        ):
            raise ValueError
        return value
    raise ValueError


def _key_is_forbidden(key: str) -> bool:
    # Check the key as written and with camelCase split into words.
    for form in (key.lower(), _CAMEL_BOUNDARY_RE.sub("_", key).lower()):
        if any(s in form for s in _FORBIDDEN_KEY_SUBSTRINGS):
            return True
        if any(seg in _FORBIDDEN_KEY_SEGMENTS for seg in form.split("_")):
            return True
    return False


def _validate_metadata(value: Any) -> Mapping[str, Any]:
    """Validate metadata and return an immutable, detached copy.

    Allowed: a flat mapping with identifier-style keys whose values are
    None, bool, int, finite float, short str, or a flat list/tuple of those.
    Nested mappings, nested sequences and arbitrary objects are rejected.
    """
    if value is None:
        return MappingProxyType({})
    if not isinstance(value, Mapping) or len(value) > MAX_METADATA_KEYS:
        raise SecurityEventValidationError("metadata")

    clean: dict[str, Any] = {}
    try:
        for key, item in value.items():
            if type(key) is not str or not _META_KEY_RE.fullmatch(key):
                raise ValueError
            if _key_is_forbidden(key):
                raise ValueError
            if type(item) in (list, tuple):
                if len(item) > MAX_METADATA_LIST_ITEMS:
                    raise ValueError
                clean[key] = tuple(_validate_scalar(x) for x in item)
            else:
                clean[key] = _validate_scalar(item)
        # Size cap on the exact serialised form that will be emitted.
        encoded = json.dumps(
            _jsonable(clean), allow_nan=False, ensure_ascii=True, separators=(",", ":")
        )
    except (ValueError, TypeError, RecursionError):
        raise SecurityEventValidationError("metadata") from None
    if len(encoded.encode("ascii")) > MAX_METADATA_BYTES:
        raise SecurityEventValidationError("metadata")
    return MappingProxyType(clean)


def _jsonable(meta: Mapping[str, Any]) -> dict[str, Any]:
    """Convert validated metadata (tuples) to plain JSON-ready containers."""
    return {k: list(v) if isinstance(v, tuple) else v for k, v in meta.items()}


# --------------------------------------------------------------------------
# Event model
# --------------------------------------------------------------------------
def _new_event_id() -> str:
    return str(uuid.uuid4())


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True, slots=True, kw_only=True)
class SecurityEvent:
    """An immutable, validated SIEM security event.

    Args:
        event_type: :class:`EventType` (or its exact string value).
        severity: :class:`Severity` (or its exact string value).
        action: Upper-case action identifier, e.g. ``"BLOCK"``.
        status: :class:`EventStatus` (or its exact string value).
        source: Lower-case module identifier, e.g. ``"ml_rules"``.
        reason: Short, pre-sanitized explanation (max 256 chars).
        user_id: Optional user identifier (1-128 chars of ``A-Za-z0-9_.:@-``).
        user_role: Optional role taken from the AUTHENTICATED context. Never
            pass a role supplied by the client; it is not verified here.
        metadata: Optional flat mapping of pre-sanitized descriptors. Must
            not contain secrets, raw prompts or raw responses (see module
            docstring).
        event_id: Generated UUID4 by default. Supply only to rehydrate.
        timestamp: Aware datetime, normalised to UTC. Defaults to now (UTC).

    Raises:
        SecurityEventValidationError: If any field is invalid. The message
            contains only the field name.
    """

    event_type: EventType
    severity: Severity
    action: str
    status: EventStatus
    source: str
    reason: str
    user_id: str | None = None
    user_role: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict, repr=False)
    event_id: str = field(default_factory=_new_event_id)
    timestamp: datetime = field(default_factory=_utc_now)

    def __post_init__(self) -> None:
        # Frozen dataclass: assign validated values via object.__setattr__.
        def put(name: str, value: Any) -> None:
            object.__setattr__(self, name, value)

        put("event_id", _validate_event_id(self.event_id))
        put("timestamp", _validate_timestamp(self.timestamp))
        put("event_type", _coerce_enum(self.event_type, EventType, "event_type"))
        put("severity", _coerce_enum(self.severity, Severity, "severity"))
        put("status", _coerce_enum(self.status, EventStatus, "status"))
        put("action", _pattern_text(self.action, "action", _ACTION_RE))
        put("source", _pattern_text(self.source, "source", _SOURCE_RE))
        put("reason", _safe_text(self.reason, "reason", MAX_REASON_LENGTH).strip())
        if self.user_id is not None:
            put("user_id", _pattern_text(self.user_id, "user_id", _USER_ID_RE))
        if self.user_role is not None:
            put("user_role", _pattern_text(self.user_role, "user_role", _USER_ROLE_RE))
        put("metadata", _validate_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dict (plain types only, detached from the event)."""
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(timespec="microseconds"),
            "event_type": self.event_type.value,
            "severity": self.severity.value,
            "user_id": self.user_id,
            "user_role": self.user_role,
            "action": self.action,
            "status": self.status.value,
            "source": self.source,
            "reason": self.reason,
            "metadata": _jsonable(self.metadata),
        }

    def to_json(self) -> str:
        """Return a compact single-line, ASCII-only JSON string (JSONL-safe)."""
        return json.dumps(
            self.to_dict(), allow_nan=False, ensure_ascii=True, separators=(",", ":")
        )
