"""Sliding-Window Rate Limiter, DoS Payload Guard & Security Headers Middleware."""
from __future__ import annotations

import os
import threading
import time
import uuid
from collections import deque
from typing import Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

EXEMPT_PATHS = frozenset({"/health", "/docs", "/openapi.json", "/redoc"})
MAX_REQUEST_BODY_BYTES = 65_536  # 64 KB OWASP LLM04 DoS guard
BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})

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
    """Enforces DoS body limits (incl. chunked), rate limits, tracing, and security headers."""

    def __init__(
        self,
        app,
        limiter: SlidingWindowRateLimiter,
        max_body_bytes: int = MAX_REQUEST_BODY_BYTES,
    ) -> None:
        super().__init__(app)
        self.limiter = limiter
        self.max_body_bytes = max(1024, int(max_body_bytes))

    def _payload_too_large_response(self, request_id: str, start: float) -> JSONResponse:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        headers = {
            **SECURITY_HEADERS,
            "X-Request-ID": request_id,
            "X-Process-Time-Ms": str(elapsed_ms),
        }
        return JSONResponse(
            status_code=413,
            content={
                "detail": f"Request payload too large. Maximum allowed size is {self.max_body_bytes} bytes.",
                "request_id": request_id,
                "max_bytes": self.max_body_bytes,
            },
            headers=headers,
        )

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        start = time.perf_counter()
        request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:12]

        # 1. Fail-fast Content-Length DoS guard
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > self.max_body_bytes:
                    return self._payload_too_large_response(request_id, start)
            except ValueError:
                pass
        elif request.method in BODY_METHODS:
            # 2. Defend against Transfer-Encoding: chunked bypass (missing Content-Length)
            body = await request.body()
            if len(body) > self.max_body_bytes:
                return self._payload_too_large_response(request_id, start)

        # 3. Sliding-window rate limiting (optional strict IP mode blocks X-Client-ID spoofing)
        remaining: int | None = None
        if request.url.path not in EXEMPT_PATHS:
            strict_ip = (
                os.getenv("LLM_GUARD_STRICT_IP_RATE_LIMIT", "false").strip().lower()
                == "true"
            )
            client_ip = request.client.host if request.client else "unknown"
            client_key = client_ip if strict_ip else (request.headers.get("X-Client-ID") or client_ip)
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
