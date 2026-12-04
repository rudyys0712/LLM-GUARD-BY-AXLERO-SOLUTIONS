"""Sliding-Window Rate Limiter, Security Headers & Request-ID Middleware for LLM-Guard Proxy."""
from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from typing import Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

EXEMPT_PATHS = frozenset({"/health", "/docs", "/openapi.json", "/redoc"})

SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter per client key."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1, int(window_seconds))
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def configure(self, max_requests: int, window_seconds: int = 60) -> None:
        with self._lock:
            self.max_requests = max(1, int(max_requests))
            self.window_seconds = max(1, int(window_seconds))
            self._buckets.clear()

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    def check(self, client_key: str) -> tuple[bool, int]:
        """Return (allowed, remaining_requests) for the given client key."""
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            bucket = self._buckets.setdefault(client_key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                return False, 0

            bucket.append(now)
            remaining = max(0, self.max_requests - len(bucket))
            return True, remaining


class ProxySecurityMiddleware(BaseHTTPMiddleware):
    """Attaches X-Request-ID, latency, and security headers while enforcing rate limits."""

    def __init__(self, app, limiter: SlidingWindowRateLimiter) -> None:
        super().__init__(app)
        self.limiter = limiter

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        start = time.perf_counter()
        request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:12]

        remaining: int | None = None
        if request.url.path not in EXEMPT_PATHS:
            client_key = (
                request.headers.get("X-Client-ID")
                or (request.client.host if request.client else "unknown")
            )
            allowed, remaining = self.limiter.check(client_key)
            if not allowed:
                elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
                headers = {
                    **SECURITY_HEADERS,
                    "X-Request-ID": request_id,
                    "X-Process-Time-Ms": str(elapsed_ms),
                    "X-RateLimit-Remaining": "0",
                    "Retry-After": str(self.limiter.window_seconds),
                }
                return JSONResponse(
                    status_code=429,
                    content={
                        "detail": "Rate limit exceeded. Too many requests.",
                        "request_id": request_id,
                        "retry_after_seconds": self.limiter.window_seconds,
                    },
                    headers=headers,
                )

        response = await call_next(request)
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        for header_name, header_val in SECURITY_HEADERS.items():
            response.headers.setdefault(header_name, header_val)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Process-Time-Ms"] = str(elapsed_ms)
        if remaining is not None:
            response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response
