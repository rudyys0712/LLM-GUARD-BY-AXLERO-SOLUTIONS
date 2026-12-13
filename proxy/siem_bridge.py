"""Thread-safe SIEM Bridge connecting Role 2 (proxy) with Role 3 (rbac_siem.siem)."""
from __future__ import annotations

import os
import tempfile
import threading
from pathlib import Path
from typing import Any

from rbac_siem.siem.event_schema import (
    EventStatus,
    EventType,
    SecurityEvent,
    SecurityEventValidationError,
    Severity,
)
from rbac_siem.siem.log_storage import SIEMStorage
from rbac_siem.siem.logger import SIEMLogger



def _default_db_path() -> Path:
    env_path = os.getenv("LLM_GUARD_SIEM_DB", "").strip()
    if env_path:
        return Path(env_path)
    return Path(tempfile.gettempdir()) / "llm_guard_siem_events.db"


def _sanitize_reason(text: str, fallback: str = "Security evaluation recorded.") -> str:
    cleaned = "".join(ch if 32 <= ord(ch) != 127 else " " for ch in (text or "").strip())
    cleaned = " ".join(cleaned.split())
    if not cleaned:
        return fallback
    return cleaned[:200]


def _map_severity(raw: str | None, default: Severity = Severity.INFO) -> Severity:
    if not raw:
        return default
    key = str(raw).strip().upper()
    try:
        return Severity(key)
    except ValueError:
        return default



def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection (OWASP CSV Injection)."""
    if value is None:
        return ""
    text = str(value)
    dangerous_prefixes = ("=", "+", "-", "@", chr(9), chr(13))
    if text and text[0] in dangerous_prefixes:
        return "'" + text
    return text


class ProxySIEMBridge:
    """Thread-safe wrapper around Role 3 SIEMStorage and SIEMLogger."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._lock = threading.Lock()
        self.db_path = Path(db_path) if db_path is not None else _default_db_path()
        self._logger = SIEMLogger(name="llm_guard.proxy", add_default_handler=False)

    def configure_db(self, db_path: str | Path) -> None:
        with self._lock:
            self.db_path = Path(db_path)

    def _build_event(
        self,
        *,
        event_type: EventType,
        severity: Severity,
        action: str,
        status: EventStatus,
        reason: str,
        user_id: str | None = None,
        user_role: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> SecurityEvent:
        safe_meta: dict[str, Any] = {}
        for k, v in (metadata or {}).items():
            if v is None:
                continue
            if isinstance(v, (bool, int, float)):
                safe_meta[str(k)] = v
            else:
                safe_meta[str(k)] = _sanitize_reason(str(v), fallback="n/a")[:120]

        safe_reason = _sanitize_reason(reason)
        try:
            return SecurityEvent(
                event_type=event_type,
                severity=severity,
                action=action.strip().upper(),
                status=status,
                source="proxy-gateway",
                reason=safe_reason,
                user_id=user_id,
                user_role=user_role,
                metadata=safe_meta,
            )
        except SecurityEventValidationError:
            fallback_meta = dict(safe_meta)
            fallback_meta["untrusted_identity_dropped"] = True
            try:
                return SecurityEvent(
                    event_type=event_type,
                    severity=severity,
                    action=action.strip().upper(),
                    status=status,
                    source="proxy-gateway",
                    reason=safe_reason,
                    user_id=None,
                    user_role=None,
                    metadata=fallback_meta,
                )
            except SecurityEventValidationError:
                return SecurityEvent(
                    event_type=event_type,
                    severity=severity,
                    action="PROXY_EVENT",
                    status=status,
                    source="proxy-gateway",
                    reason=safe_reason,
                    user_id=None,
                    user_role=None,
                    metadata=fallback_meta,
                )

    def record_event(
        self,
        *,
        event_type: EventType,
        severity: Severity,
        action: str,
        status: EventStatus,
        reason: str,
        user_id: str | None = None,
        user_role: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> SecurityEvent:
        event = self._build_event(
            event_type=event_type,
            severity=severity,
            action=action.strip().upper(),
            status=status,
            reason=reason,
            user_id=user_id,
            user_role=user_role,
            metadata=metadata,
        )
        with self._lock:
            store = SIEMStorage(db_path=self.db_path)
            store.initialize()
            try:
                store.store_event(event, ignore_duplicates=True)
            finally:
                store.close()
        try:
            self._logger.log_event(event)
        except Exception:
            pass
        return event

    def record_chat_decision(
        self,
        result: dict[str, Any],
        *,
        user_id: str | None = None,
        user_role: str | None = None,
    ) -> SecurityEvent:
        fw = result.get("firewall") or {}
        input_pii = bool((result.get("input_dlp") or {}).get("pii_detected"))
        output_pii = bool((result.get("output_dlp") or {}).get("pii_detected"))
        pii_detected = input_pii or output_pii

        if result.get("blocked"):
            triggered = str(fw.get("triggered_rule") or "")
            event_type = (
                EventType.JAILBREAK_DETECTED
                if ("ML_" in triggered or "JAILBREAK" in triggered or "OVERRIDE" in triggered)
                else EventType.PROMPT_BLOCKED
            )
            severity = _map_severity(fw.get("severity"), default=Severity.HIGH)
            status = EventStatus.BLOCKED
            reason = str(fw.get("reason") or "Prompt blocked by firewall policy.")
        elif pii_detected:
            event_type = EventType.PII_DETECTED
            severity = Severity.MEDIUM
            status = EventStatus.SUCCESS
            reason = "Sensitive PII detected and masked by DLP pipeline."
        else:
            event_type = EventType.REQUEST_ALLOWED
            severity = Severity.INFO
            status = EventStatus.SUCCESS
            reason = "Prompt passed firewall and DLP checks."

        meta = {
            "risk_score": float(fw.get("risk_score", 0.0)),
            "triggered_rule": fw.get("triggered_rule") or "NONE",
            "owasp_category": fw.get("owasp_llm_category") or "NONE",
            "latency_ms": float(result.get("total_latency_ms", 0.0)),
            "pii_detected": pii_detected,
        }
        return self.record_event(
            event_type=event_type,
            severity=severity,
            action="CHAT_PROXY",
            status=status,
            reason=reason,
            user_id=user_id,
            user_role=user_role,
            metadata=meta,
        )

    def record_policy_change(
        self,
        *,
        user_id: str,
        user_role: str,
        updated_fields: list[str],
    ) -> SecurityEvent:
        fields_str = ", ".join(sorted(updated_fields)) if updated_fields else "policy"
        return self.record_event(
            event_type=EventType.CONFIGURATION_CHANGED,
            severity=Severity.LOW,
            action="POLICY_UPDATE",
            status=EventStatus.SUCCESS,
            reason=f"Firewall policy updated ({fields_str}).",
            user_id=user_id,
            user_role=user_role,
            metadata={"updated_fields": fields_str},
        )

    def query_logs(
        self,
        *,
        event_type: EventType | str | list[EventType] | None = None,
        severity: Severity | str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        with self._lock:
            store = SIEMStorage(db_path=self.db_path)
            store.initialize()
            try:
                total = store.count_events(event_type=event_type, severity=severity)
                events = store.query_events(
                    event_type=event_type,
                    severity=severity,
                    limit=limit,
                    offset=offset,
                    newest_first=True,
                )
            finally:
                store.close()
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "logs": [e.to_dict() for e in events],
        }


    def record_policy_reset(
        self,
        *,
        user_id: str,
        user_role: str,
    ) -> SecurityEvent:
        return self.record_event(
            event_type=EventType.CONFIGURATION_CHANGED,
            severity=Severity.LOW,
            action="POLICY_RESET",
            status=EventStatus.SUCCESS,
            reason="Firewall policy reset to default configuration.",
            user_id=user_id,
            user_role=user_role,
            metadata={"reset_to_default": True},
        )

    def summarize_logs(self) -> dict[str, Any]:
        with self._lock:
            store = SIEMStorage(db_path=self.db_path)
            store.initialize()
            try:
                total = store.count_events()
                blocked_total = store.count_events(
                    event_type=[EventType.PROMPT_BLOCKED, EventType.JAILBREAK_DETECTED]
                )
                by_severity = {
                    sev.value: store.count_events(severity=sev) for sev in Severity
                }
                by_event_type = {
                    et.value: store.count_events(event_type=et) for et in EventType
                }
            finally:
                store.close()
        return {
            "total": total,
            "blocked_total": blocked_total,
            "by_severity": by_severity,
            "by_event_type": by_event_type,
        }


    def export_logs_csv(
        self,
        *,
        event_type: EventType | str | list[EventType] | None = None,
        severity: Severity | str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> str:
        import csv
        import io
        import json

        data = self.query_logs(
            event_type=event_type,
            severity=severity,
            limit=limit,
            offset=offset,
        )
        fieldnames = [
            "event_id",
            "timestamp",
            "event_type",
            "severity",
            "status",
            "action",
            "source",
            "user_id",
            "user_role",
            "reason",
            "metadata",
        ]
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for row in data["logs"]:
            meta_json = json.dumps(row.get("metadata") or {}, sort_keys=True, ensure_ascii=False)
            writer.writerow(
                {
                    "event_id": sanitize_csv_cell(row.get("event_id")),
                    "timestamp": sanitize_csv_cell(row.get("timestamp")),
                    "event_type": sanitize_csv_cell(row.get("event_type")),
                    "severity": sanitize_csv_cell(row.get("severity")),
                    "status": sanitize_csv_cell(row.get("status")),
                    "action": sanitize_csv_cell(row.get("action")),
                    "source": sanitize_csv_cell(row.get("source")),
                    "user_id": sanitize_csv_cell(row.get("user_id")),
                    "user_role": sanitize_csv_cell(row.get("user_role")),
                    "reason": sanitize_csv_cell(row.get("reason")),
                    "metadata": sanitize_csv_cell(meta_json),
                }
            )
        return buf.getvalue()
