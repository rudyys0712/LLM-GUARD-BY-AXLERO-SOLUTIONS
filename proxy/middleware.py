"""Sliding-Window Rate Limiter, DoS Payload Guard & Security Headers Middleware."""
from __future__ import annotations

import os
import re
import threading
import time
import uuid
from collections import deque
from typing import Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

EXEMPT_PATHS = frozenset({"/health", "/docs", "/openapi.json", "/redoc"})
DOCS_PATHS = frozenset({"/docs", "/redoc"})
MAX_REQUEST_BODY_BYTES = 65_536  # 64 KB OWASP LLM04 DoS guard
BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})
SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "X-Permitted-Cross-Domain-Policies": "none",
}
API_CSP_HEADER = "default-src 'none'; frame-ancestors 'none'"


def _sanitize_request_id(raw_id: str | None) -> str:
    """Accept only safe alphanumeric/punctuation request IDs to prevent log/header injection."""
    if raw_id:
        candidate = raw_id.strip()
        if SAFE_REQUEST_ID_RE.match(candidate):
            return candidate
    return uuid.uuid4().hex[:12]


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter per client key."""

    def __init__(
        self,
        max_requests: int = 60,
        window_seconds: int = 60,
        max_buckets: int = 10_000,
    ) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1, int(window_seconds))
        self.max_buckets = max(100, int(max_buckets))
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

    def _evict_stale_buckets(self, cutoff: float) -> None:
        stale_keys = [
            key
            for key, bucket in self._buckets.items()
            if not bucket or bucket[-1] <= cutoff
        ]
        for key in stale_keys:
            self._buckets.pop(key, None)
        if len(self._buckets) >= self.max_buckets:
            overflow = len(self._buckets) - self.max_buckets + 1
            for key in list(self._buckets.keys())[:overflow]:
                self._buckets.pop(key, None)

    def check(self, client_key: str) -> tuple[bool, int]:
        """Return (allowed, remaining_requests) for the given client key."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        safe_key = (client_key or "unknown")[:128]

        with self._lock:
            if len(self._buckets) >= self.max_buckets and safe_key not in self._buckets:
                self._evict_stale_buckets(cutoff)

            bucket = self._buckets.setdefault(safe_key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                return False, 0

            bucket.append(now)
            remaining = max(0, self.max_requests - len(bucket))
            return True, remaining


class ProxySecurityMiddleware(BaseHTTPMiddleware):
    """Enforces DoS body limits (incl. chunked), malformed CL checks, rate limits, and security headers."""

    def __init__(
        self,
        app,
        limiter: SlidingWindowRateLimiter,
        max_body_bytes: int = MAX_REQUEST_BODY_BYTES,
    ) -> None:
        super().__init__(app)
        self.limiter = limiter
        self.max_body_bytes = max(1024, int(max_body_bytes))

    def _error_headers(self, request_id: str, start: float, extra: dict[str, str] | None = None) -> dict[str, str]:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        headers = {
            **SECURITY_HEADERS,
            "Content-Security-Policy": API_CSP_HEADER,
            "X-Request-ID": request_id,
            "X-Process-Time-Ms": str(elapsed_ms),
        }
        if extra:
            headers.update(extra)
        return headers

    def _payload_too_large_response(self, request_id: str, start: float) -> JSONResponse:
        return JSONResponse(
            status_code=413,
            content={
                "detail": f"Request payload too large. Maximum allowed size is {self.max_body_bytes} bytes.",
                "request_id": request_id,
                "max_bytes": self.max_body_bytes,
            },
            headers=self._error_headers(request_id, start),
        )

    def _bad_content_length_response(self, request_id: str, start: float) -> JSONResponse:
        return JSONResponse(
            status_code=400,
            content={
                "detail": "Invalid Content-Length header.",
                "request_id": request_id,
            },
            headers=self._error_headers(request_id, start),
        )

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        start = time.perf_counter()
        request_id = _sanitize_request_id(request.headers.get("X-Request-ID"))

        # 1. Validate Content-Length (reject duplicate/malformed headers for HTTP Request Smuggling defense)
        cl_headers = request.headers.getlist("content-length")
        if len(cl_headers) > 1:
            return self._bad_content_length_response(request_id, start)
        if cl_headers:
            try:
                parsed_length = int(cl_headers[0].strip())
            except ValueError:
                return self._bad_content_length_response(request_id, start)
            if parsed_length < 0:
                return self._bad_content_length_response(request_id, start)
            if parsed_length > self.max_body_bytes:
                return self._payload_too_large_response(request_id, start)

        # 2. Always verify actual body size on body-bearing methods (stops chunked & spoofed small-CL bypass)
        if request.method in BODY_METHODS:
            body = await request.body()
            if len(body) > self.max_body_bytes:
                return self._payload_too_large_response(request_id, start)

        # 3. Sliding-window rate limiting (optional strict IP mode blocks X-Client-ID & X-Forwarded-For spoofing)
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
                return JSONResponse(
                    status_code=429,
                    content={
                        "detail": "Rate limit exceeded. Too many requests.",
                        "request_id": request_id,
                        "retry_after_seconds": self.limiter.window_seconds,
                    },
                    headers=self._error_headers(
                        request_id,
                        start,
                        {
                            "X-RateLimit-Remaining": "0",
                            "Retry-After": str(self.limiter.window_seconds),
                        },
                    ),
                )

        response = await call_next(request)
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        for header_name, header_val in SECURITY_HEADERS.items():
            response.headers.setdefault(header_name, header_val)
        if request.url.path not in DOCS_PATHS:
            response.headers.setdefault("Content-Security-Policy", API_CSP_HEADER)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Process-Time-Ms"] = str(elapsed_ms)
        if remaining is not None:
            response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response
