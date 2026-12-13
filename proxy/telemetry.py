"""Thread-safe in-memory telemetry tracker for LLM-Guard Proxy Gateway."""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any


class ProxyTelemetry:
    """Tracks live request volume, block rates, PII redactions, and bounded latency percentiles."""

    def __init__(self, latency_window: int = 1000) -> None:
        self._lock = threading.Lock()
        self._latency_window = max(10, int(latency_window))
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self._started_at: float = time.monotonic()
            self.total_requests: int = 0
            self.allowed_requests: int = 0
            self.blocked_requests: int = 0
            self.pii_redacted_requests: int = 0
            self._total_latency_ms: float = 0.0
            self._latencies: deque[float] = deque(maxlen=self._latency_window)

    def record(
        self,
        allowed: bool,
        latency_ms: float,
        pii_detected: bool = False,
    ) -> None:
        safe_latency = max(0.0, float(latency_ms))
        with self._lock:
            self.total_requests += 1
            if allowed:
                self.allowed_requests += 1
            else:
                self.blocked_requests += 1
            if pii_detected:
                self.pii_redacted_requests += 1
            self._total_latency_ms += safe_latency
            self._latencies.append(safe_latency)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            total = self.total_requests
            block_rate = round((self.blocked_requests / total) * 100, 2) if total else 0.0
            avg_latency = round(self._total_latency_ms / total, 3) if total else 0.0
            if self._latencies:
                ordered = sorted(self._latencies)
                p95_idx = min(len(ordered) - 1, int(0.95 * (len(ordered) - 1)))
                p95_latency = round(ordered[p95_idx], 3)
                max_latency = round(ordered[-1], 3)
            else:
                p95_latency = 0.0
                max_latency = 0.0
            uptime_seconds = round(max(0.0, time.monotonic() - self._started_at), 2)
            return {
                "total_requests": total,
                "allowed_requests": self.allowed_requests,
                "blocked_requests": self.blocked_requests,
                "pii_redacted_requests": self.pii_redacted_requests,
                "block_rate_pct": block_rate,
                "avg_latency_ms": avg_latency,
                "p95_latency_ms": p95_latency,
                "max_latency_ms": max_latency,
                "uptime_seconds": uptime_seconds,
            }
