"""Unit tests for the SIEM module (event schema, logger, storage).

Run from the directory that contains ``rbac_siem/``::

    python -m pytest rbac_siem/tests/test_siem.py -v

Needs only pytest. Storage tests use ``":memory:"`` or ``tmp_path``.
"""

import dataclasses
import json
import logging
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from rbac_siem.siem import (
    DuplicateEventError,
    EventStatus,
    EventType,
    SecurityEvent,
    SecurityEventValidationError,
    Severity,
    SIEMLogger,
    SIEMLoggingError,
    SIEMStorage,
    StorageDatabaseError,
    StorageIntegrityError,
    StorageNotInitializedError,
    StorageValidationError,
)
from rbac_siem.siem.log_storage import MAX_LIMIT
from rbac_siem.siem.logger import level_for_severity

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def make_event(**overrides) -> SecurityEvent:
    values = {
        "event_type": EventType.PROMPT_BLOCKED,
        "severity": Severity.HIGH,
        "action": "BLOCK",
        "status": EventStatus.BLOCKED,
        "source": "ml_rules",
        "reason": "test rule matched",
    }
    values.update(overrides)
    return SecurityEvent(**values)


# ------------------------------- schema --------------------------------


class TestSecurityEvent:
    def test_defaults(self) -> None:
        event = make_event()
        assert str(uuid.UUID(event.event_id)) == event.event_id
        assert event.timestamp.utcoffset() == timedelta(0)
        assert event.user_id is None and event.user_role is None
        assert dict(event.metadata) == {}

    def test_strings_coerce_to_enums_and_values_normalise(self) -> None:
        ist = timezone(timedelta(hours=5, minutes=30))
        event = make_event(
            event_type="PII_DETECTED",
            severity="LOW",
            status="SUCCESS",
            reason="  padded  ",
            timestamp=T0.astimezone(ist),
        )
        assert event.event_type is EventType.PII_DETECTED
        assert event.severity is Severity.LOW
        assert event.status is EventStatus.SUCCESS
        assert event.reason == "padded"
        assert event.timestamp == T0
        assert event.timestamp.utcoffset() == timedelta(0)

    @pytest.mark.parametrize(
        "missing",
        ["event_type", "severity", "action", "status", "source", "reason"],
    )
    def test_required_fields(self, missing: str) -> None:
        values = make_event().to_dict()
        del values["event_id"], values["timestamp"], values[missing]
        with pytest.raises(TypeError):
            SecurityEvent(**values)

    @pytest.mark.parametrize(
        "field_name, bad",
        [
            ("event_type", "prompt_blocked"),
            ("severity", "URGENT"),
            ("status", None),
            ("action", "block"),
            ("source", "ML Rules"),
            ("reason", "   "),
            ("reason", "line1\nline2"),
            ("reason", "x" * 257),
            ("user_id", "bad user"),
            ("user_role", "1admin"),
            ("event_id", "not-a-uuid"),
            ("timestamp", datetime(2026, 1, 1)),
            ("metadata", ["not", "a", "mapping"]),
            ("metadata", {"password": "x"}),
            ("metadata", {"api_key": "x"}),
            ("metadata", {"nested": {"a": 1}}),
            ("metadata", {"score": float("nan")}),
            ("metadata", {f"k{i}": i for i in range(21)}),
        ],
    )
    def test_invalid_values_name_the_field(self, field_name: str, bad: object) -> None:
        with pytest.raises(SecurityEventValidationError) as exc:
            make_event(**{field_name: bad})
        assert exc.value.field_name == field_name

    def test_secret_is_rejected_and_not_echoed(self) -> None:
        fake = "Bearer " + "A" * 20  # synthetic, not a real credential
        with pytest.raises(SecurityEventValidationError) as exc:
            make_event(reason=fake)
        assert fake not in str(exc.value)

    def test_immutable_and_detached(self) -> None:
        source = {"rules": ["R-1"]}
        event = make_event(metadata=source)
        source["rules"].append("R-2")
        assert event.metadata["rules"] == ("R-1",)
        with pytest.raises(dataclasses.FrozenInstanceError):
            event.reason = "changed"
        with pytest.raises(TypeError):
            event.metadata["x"] = 1

    def test_serialisation(self) -> None:
        event = make_event(metadata={"rules": ["R-1"]}, timestamp=T0)
        data = json.loads(event.to_json())
        assert data == event.to_dict()
        assert data["event_type"] == "PROMPT_BLOCKED"
        assert data["metadata"] == {"rules": ["R-1"]}


# ------------------------------- logger --------------------------------


class _Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


class _Broken(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        raise OSError("simulated failure")


@pytest.fixture
def logger_name():
    """A unique stdlib logger name, with its handlers removed afterwards."""
    name = f"test.siem.{uuid.uuid4().hex}"
    yield name
    logger = logging.getLogger(name)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)


@pytest.fixture
def captured(logger_name):
    handler = _Capture()
    siem = SIEMLogger(logger_name, handlers=[handler], add_default_handler=False)
    return siem, handler.records


class TestSIEMLogger:
    @pytest.mark.parametrize("severity", list(Severity))
    def test_level_follows_severity(self, captured, severity: Severity) -> None:
        siem, records = captured
        siem.log_event(make_event(severity=severity))
        assert [r.levelno for r in records] == [level_for_severity(severity)]

    def test_record_content(self, captured) -> None:
        siem, records = captured
        event = make_event(metadata={"rule": "R-12"})
        siem.log_event(event)
        (record,) = records
        assert json.loads(record.getMessage()) == event.to_dict()
        assert record.siem_payload == event.to_dict()
        assert record.siem_event_id == event.event_id

    @pytest.mark.parametrize(
        "method, level",
        [
            ("info", logging.INFO),
            ("warning", logging.WARNING),
            ("error", logging.ERROR),
            ("critical", logging.CRITICAL),
        ],
    )
    def test_explicit_level_methods(self, captured, method: str, level: int) -> None:
        siem, records = captured
        getattr(siem, method)(make_event())
        assert records[0].levelno == level

    def test_events_below_level_are_dropped(self, captured) -> None:
        siem, records = captured
        siem.set_level("CRITICAL")
        siem.log_event(make_event(severity=Severity.HIGH))
        assert records == []

    def test_rejects_non_event(self, captured) -> None:
        siem, records = captured
        with pytest.raises(TypeError):
            siem.log_event({"reason": "not an event"})
        assert records == []

    def test_rejects_tampered_event(self, captured) -> None:
        siem, records = captured
        event = make_event()
        object.__setattr__(event, "reason", "forged\nline")
        with pytest.raises(SIEMLoggingError) as exc:
            siem.log_event(event)
        assert "forged" not in str(exc.value)
        assert records == []

    def test_handler_failure_is_reported(self, logger_name) -> None:
        siem = SIEMLogger(logger_name, handlers=[_Broken()], add_default_handler=False)
        with pytest.raises(SIEMLoggingError) as exc:
            siem.log_event(make_event())
        assert isinstance(exc.value.__cause__, OSError)

    def test_default_handler_added_once(self, logger_name) -> None:
        SIEMLogger(logger_name)
        SIEMLogger(logger_name)
        assert len(logging.getLogger(logger_name).handlers) == 1

    @pytest.mark.parametrize(
        "kwargs, error",
        [
            ({"name": "root"}, ValueError),
            ({"name": "bad name"}, ValueError),
            ({"level": "LOUD"}, ValueError),
            ({"level": 0}, ValueError),
            ({"level": True}, TypeError),
            ({"handlers": [object()]}, TypeError),
        ],
    )
    def test_invalid_constructor_arguments(self, kwargs: dict, error: type) -> None:
        with pytest.raises(error):
            SIEMLogger(**kwargs)


# ------------------------------- storage -------------------------------


@pytest.fixture
def storage():
    with SIEMStorage(":memory:") as store:
        yield store


@pytest.fixture
def populated(storage):
    """Three events, one minute apart, returned oldest first."""
    events = [
        make_event(severity=Severity.LOW, user_id="u-1", timestamp=T0),
        make_event(
            event_type=EventType.PII_DETECTED,
            severity=Severity.HIGH,
            source="dlp",
            user_id="u-2",
            timestamp=T0 + timedelta(minutes=1),
        ),
        make_event(
            severity=Severity.CRITICAL,
            user_id="u-1",
            timestamp=T0 + timedelta(minutes=2),
        ),
    ]
    for event in events:
        storage.store_event(event)
    return storage, events


class TestStorage:
    def test_round_trip(self, storage) -> None:
        event = make_event(
            user_id="u-1", user_role="ANALYST", metadata={"rules": ["R-1"]}
        )
        assert storage.store_event(event) is True
        assert storage.get_event(event.event_id) == event

    def test_unknown_id_returns_none(self, storage) -> None:
        assert storage.get_event(str(uuid.uuid4())) is None

    def test_persists_across_reopen(self, tmp_path) -> None:
        path = tmp_path / "nested" / "siem.db"
        event = make_event()
        with SIEMStorage(path) as store:
            store.store_event(event)
        with SIEMStorage(path) as store:
            assert store.get_event(event.event_id) == event

    def test_duplicates(self, storage) -> None:
        event = make_event()
        storage.store_event(event)
        with pytest.raises(DuplicateEventError):
            storage.store_event(event)
        assert storage.store_event(event, ignore_duplicates=True) is False
        changed = dataclasses.replace(event, reason="different")
        with pytest.raises(DuplicateEventError):
            storage.store_event(changed, ignore_duplicates=True)
        assert storage.count_events() == 1
        assert storage.get_event(event.event_id) == event

    @pytest.mark.parametrize(
        "filters, expected",
        [
            ({}, [0, 1, 2]),
            ({"event_type": EventType.PII_DETECTED}, [1]),
            ({"event_type": ["PII_DETECTED", "PROMPT_BLOCKED"]}, [0, 1, 2]),
            ({"severity": Severity.LOW}, [0]),
            ({"min_severity": Severity.HIGH}, [1, 2]),
            ({"severity": "LOW", "min_severity": "HIGH"}, []),
            ({"user_id": "u-1"}, [0, 2]),
            ({"source": "dlp"}, [1]),
            ({"start_time": T0 + timedelta(minutes=1)}, [1, 2]),
            ({"end_time": T0 + timedelta(minutes=1)}, [0, 1]),
            ({"user_id": "u-1", "min_severity": "HIGH"}, [2]),
            ({"user_id": "u-1' OR '1'='1"}, []),
        ],
    )
    def test_filter_and_count(self, populated, filters: dict, expected: list) -> None:
        storage, events = populated
        found = storage.query_events(newest_first=False, **filters)
        assert found == [events[i] for i in expected]
        assert storage.count_events(**filters) == len(expected)

    def test_ordering_and_pagination(self, populated) -> None:
        storage, events = populated
        assert storage.query_events() == events[::-1]
        assert storage.query_events(limit=1, offset=1) == [events[1]]
        assert storage.query_events(offset=3) == []

    @pytest.mark.parametrize(
        "kwargs, argument",
        [
            ({"limit": 0}, "limit"),
            ({"limit": MAX_LIMIT + 1}, "limit"),
            ({"limit": True}, "limit"),
            ({"offset": -1}, "offset"),
            ({"newest_first": 1}, "newest_first"),
            ({"event_type": "NOPE"}, "event_type"),
            ({"severity": []}, "severity"),
            ({"min_severity": "NOPE"}, "min_severity"),
            ({"start_time": datetime(2026, 1, 1)}, "start_time"),
            ({"start_time": T0 + timedelta(1), "end_time": T0}, "start_time"),
            ({"user_id": ""}, "user_id"),
            ({"source": "a\x00b"}, "source"),
        ],
    )
    def test_invalid_query_arguments(self, storage, kwargs: dict, argument: str) -> None:
        with pytest.raises(StorageValidationError) as exc:
            storage.query_events(**kwargs)
        assert exc.value.argument == argument

    def test_invalid_ids_and_events(self, storage) -> None:
        with pytest.raises(StorageValidationError):
            storage.get_event("not-a-uuid")
        with pytest.raises(StorageValidationError):
            storage.store_event("not an event")
        tampered = make_event()
        object.__setattr__(tampered, "action", "bad action")
        with pytest.raises(StorageValidationError) as exc:
            storage.store_event(tampered)
        assert exc.value.argument == "action"
        assert storage.count_events() == 0

    @pytest.mark.parametrize(
        "kwargs",
        [{"db_path": ""}, {"db_path": 123}, {"busy_timeout": 0}, {"busy_timeout": 301}],
    )
    def test_invalid_constructor_arguments(self, kwargs: dict) -> None:
        with pytest.raises(StorageValidationError):
            SIEMStorage(**{"db_path": ":memory:", **kwargs})

    def test_requires_open_storage(self) -> None:
        store = SIEMStorage(":memory:")
        with pytest.raises(StorageNotInitializedError):
            store.store_event(make_event())
        store.initialize()
        store.close()
        store.close()  # idempotent
        with pytest.raises(StorageNotInitializedError):
            store.count_events()

    def test_unopenable_database(self, tmp_path) -> None:
        with pytest.raises(StorageDatabaseError) as exc:
            SIEMStorage(tmp_path).initialize()  # a directory, not a file
        assert str(tmp_path) not in str(exc.value)

    @pytest.mark.parametrize(
        "statement",
        [
            "UPDATE siem_events SET payload = 'not json'",
            "UPDATE siem_events SET severity = 'INFO'",
        ],
    )
    def test_tampered_row_is_detected(self, tmp_path, statement: str) -> None:
        path = tmp_path / "siem.db"
        event = make_event()
        with SIEMStorage(path) as store:
            store.store_event(event)
            conn = sqlite3.connect(path)
            try:
                with conn:
                    conn.execute(statement)
            finally:
                conn.close()
            with pytest.raises(StorageIntegrityError):
                store.get_event(event.event_id)
