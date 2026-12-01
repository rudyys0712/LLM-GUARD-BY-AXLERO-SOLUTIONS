"""Thread-safe in-memory telemetry tracker for LLM-Guard Proxy Gateway."""
from __future__ import annotations

import threading
from typing import Any


class ProxyTelemetry:
    """Tracks live request volume, block rates, PII redactions, and average latency."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self.total_requests: int = 0
            self.allowed_requests: int = 0
            self.blocked_requests: int = 0
            self.pii_redacted_requests: int = 0
            self._total_latency_ms: float = 0.0

    def record(
        self,
        allowed: bool,
        latency_ms: float,
        pii_detected: bool = False,
    ) -> None:
        with self._lock:
            self.total_requests += 1
            if allowed:
                self.allowed_requests += 1
            else:
                self.blocked_requests += 1
            if pii_detected:
                self.pii_redacted_requests += 1
            self._total_latency_ms += max(0.0, float(latency_ms))

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            total = self.total_requests
            block_rate = round((self.blocked_requests / total) * 100, 2) if total else 0.0
            avg_latency = round(self._total_latency_ms / total, 3) if total else 0.0
            return {
                "total_requests": total,
                "allowed_requests": self.allowed_requests,
                "blocked_requests": self.blocked_requests,
                "pii_redacted_requests": self.pii_redacted_requests,
                "block_rate_pct": block_rate,
                "avg_latency_ms": avg_latency,
            }
